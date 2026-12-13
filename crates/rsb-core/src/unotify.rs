//! Live userspace syscall supervision powered by Linux `seccomp_unotify`.
//!
//! Unlike `ptrace`, `seccomp_unotify` ONLY traps the specific syscalls you mark
//! with [`SeccompAction::UserNotif`], giving near-native performance for all
//! other syscalls while allowing dynamic Rust callbacks to inspect, allow, deny,
//! or spoof return values in real time!

use crate::error::SandboxError;
use crate::policy::SandboxBuilder;
use crate::seccomp_bpf::{SeccompAction, SeccompPolicy};
use rsb_sys::clone3::{CloneArgs, CloneResult, SIGCHLD, clone3};
use rsb_sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
use rsb_sys::rustix::io::{Errno, close};
use rsb_sys::rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
use rsb_sys::seccomp::{
    SECCOMP_FILTER_FLAG_NEW_LISTENER, SockFprog, install_seccomp_filter, set_no_new_privs,
};
use rsb_sys::unotify::{
    SECCOMP_USER_NOTIF_FLAG_CONTINUE, SeccompNotif, SeccompNotifResp, notif_id_valid, notif_recv,
    notif_send, recv_fd, send_fd, unix_socketpair,
};
use rsb_sys::{RawErrno, execve_raw, exit_group};
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;

/// Decision returned by a live `seccomp_unotify` supervisor callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnotifyDecision {
    /// Allow the kernel to execute the intercepted syscall normally.
    ///
    /// # Security Warning (TOCTOU)
    /// Do **not** use `Continue` as a security boundary after inspecting pointer
    /// arguments (such as file paths or `sockaddr` buffers) in the child's memory.
    /// Another thread in the target process can race and mutate that memory between
    /// inspection and kernel execution; `SECCOMP_IOCTL_NOTIF_ID_VALID` only confirms
    /// that the notification ID is still live, not that user memory is unchanged.
    /// For security-critical checks on pointer arguments, deny with [`Self::Errno`]
    /// or perform the operation in the supervisor and return [`Self::ReturnValue`].
    Continue,
    /// Fail the syscall immediately with the given positive Linux errno (e.g. `1` = `EPERM`).
    Errno(i32),
    /// Skip executing the syscall and return a synthetic success value directly to the child.
    ReturnValue(i64),
}

/// Summary returned after a `seccomp_unotify`-supervised command finishes.
#[derive(Debug, Clone)]
pub struct SupervisedReport {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub intercepted_count: u64,
}

/// Run `program` with `args` under live `seccomp_unotify` supervision for `trapped_syscalls`.
///
/// Every time the child invokes a syscall in `trapped_syscalls`, `handler` is called
/// on the host with the full [`SeccompNotif`] (`pid`, `nr`, `args[0..6]`) and returns
/// a [`UnotifyDecision`].
///
/// # Isolation Note
/// This helper installs only the `seccomp_unotify` filter (`namespaces(false)`,
/// `landlock(false)`) and does **not** provide filesystem, namespace, or network
/// isolation on its own. Combine with namespaces and Landlock when running untrusted code.
pub fn run_supervised<I, S, F>(
    program: impl Into<PathBuf>,
    args: I,
    trapped_syscalls: &[u32],
    mut handler: F,
) -> Result<SupervisedReport, SandboxError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
    F: FnMut(&SeccompNotif) -> UnotifyDecision,
{
    #[cfg(target_arch = "x86_64")]
    const SYS_SENDMSG: u32 = 46;
    #[cfg(target_arch = "aarch64")]
    const SYS_SENDMSG: u32 = 211;

    if trapped_syscalls.contains(&SYS_SENDMSG) {
        return Err(SandboxError::InvalidPolicy(
            "cannot trap SYS_sendmsg in run_supervised (required to send seccomp_unotify listener FD via SCM_RIGHTS)".into(),
        ));
    }

    let mut sp = SeccompPolicy {
        enabled: true,
        block_dangerous_syscalls: false,
        block_network_sockets: false,
        block_tiocsti: true,
        extra_denied: Vec::new(),
        allowlist: None,
        default_deny_action: SeccompAction::Errno(1),
    };
    for &nr in trapped_syscalls {
        sp.extra_denied.push((nr, SeccompAction::UserNotif));
    }

    let prepared = SandboxBuilder::new(program)
        .args(args)
        .namespaces(false)
        .landlock(false)
        .seccomp_policy(sp)
        .prepare()?;

    let (parent_sock, child_sock) = unix_socketpair().map_err(|errno| SandboxError::Syscall {
        stage: "socketpair(unotify)",
        errno,
    })?;

    let mut clone_args = CloneArgs {
        flags: 0,
        exit_signal: SIGCHLD,
        ..Default::default()
    };

    let child_sock_raw = child_sock.as_raw_fd();
    let child_pid = match unsafe { clone3(&mut clone_args) } {
        Ok(CloneResult::Child) => {
            drop(parent_sock);
            if set_no_new_privs().is_err() {
                exit_group(127);
            }
            let prog = SockFprog {
                len: prepared.seccomp_bpf.len() as u16,
                filter: prepared.seccomp_bpf.as_ptr(),
            };
            let listener_fd =
                match unsafe { install_seccomp_filter(SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog) } {
                    Ok(fd) => fd as RawFd,
                    Err(e) => {
                        let _ = rsb_sys::rustix::io::write(&child_sock, &e.0.to_ne_bytes());
                        exit_group(127);
                    }
                };
            if send_fd(child_sock_raw, listener_fd).is_err() {
                exit_group(127);
            }
            unsafe { close(listener_fd) };
            let _ = unsafe {
                execve_raw(
                    prepared.program.as_ptr(),
                    prepared.argv_ptrs.as_ptr(),
                    prepared.envp_ptrs.as_ptr(),
                )
            };
            exit_group(127);
        }
        Ok(CloneResult::Parent { child_pid }) => child_pid,
        Err(errno) => {
            return Err(SandboxError::Syscall {
                stage: "clone3(unotify)",
                errno,
            });
        }
    };
    drop(child_sock);

    let pid = Pid::from_raw(child_pid).ok_or(SandboxError::Syscall {
        stage: "unotify(invalid pid)",
        errno: RawErrno(22),
    })?;

    let listener_fd = match recv_fd(parent_sock.as_raw_fd()) {
        Ok(fd) => fd,
        Err(errno) => {
            let _ = kill_process(pid, Signal::KILL);
            let _ = waitpid(Some(pid), WaitOptions::empty());
            return Err(SandboxError::Syscall {
                stage: "recv_fd(seccomp_unotify listener)",
                errno,
            });
        }
    };
    drop(parent_sock);

    let mut intercepted_count: u64 = 0;
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000, // 10ms
    };

    let exit_status = loop {
        // Poll listener FD for incoming syscall notifications or HUP (child exited)
        let mut pfds = [PollFd::new(&listener_fd, PollFlags::IN)];
        let _ = poll(&mut pfds, Some(&ts));

        if pfds[0].revents().contains(PollFlags::IN) {
            match notif_recv(&listener_fd) {
                Ok(notif) => {
                    intercepted_count += 1;
                    let decision = handler(&notif);
                    // Validate notification ID before replying (TOCTOU protection)
                    if notif_id_valid(&listener_fd, notif.id).is_ok() {
                        let resp = match decision {
                            UnotifyDecision::Continue => SeccompNotifResp {
                                id: notif.id,
                                val: 0,
                                error: 0,
                                flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                            },
                            UnotifyDecision::Errno(e) => {
                                let code = e.unsigned_abs().clamp(1, 4095) as i32;
                                SeccompNotifResp {
                                    id: notif.id,
                                    val: 0,
                                    error: -code,
                                    flags: 0,
                                }
                            }
                            UnotifyDecision::ReturnValue(v) => SeccompNotifResp {
                                id: notif.id,
                                val: v,
                                error: 0,
                                flags: 0,
                            },
                        };
                        if let Err(errno) = notif_send(&listener_fd, &resp)
                            && errno != RawErrno(2)
                        {
                            return Err(SandboxError::Syscall {
                                stage: "seccomp_unotify.send",
                                errno,
                            });
                        }
                    }
                }
                Err(RawErrno(2)) => {} // ENOENT: tracee died before recv
                Err(_) => {}
            }
        }

        match waitpid(Some(pid), WaitOptions::NOHANG) {
            Ok(Some((_p, st))) => break st,
            Ok(None) => continue,
            Err(Errno::INTR) => continue,
            Err(e) => {
                return Err(SandboxError::Syscall {
                    stage: "waitpid(unotify)",
                    errno: RawErrno(e.raw_os_error()),
                });
            }
        }
    };

    Ok(SupervisedReport {
        exit_code: exit_status.exit_status(),
        signal: exit_status.terminating_signal(),
        intercepted_count,
    })
}

/// Interactive Human-in-the-Loop (HITL) decision for a paused syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitlDecision {
    AllowOnce,
    AllowAlways,
    DenyOnce(i32),
    DenyAlways(i32),
}

/// Static or HITL-prompting action configured in [`LivePolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivePolicyAction {
    Allow,
    Deny(i32),
    Prompt,
}

/// Declarative rule mapping a syscall number to a [`LivePolicyAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivePolicyRule {
    pub syscall_nr: u32,
    pub action: LivePolicyAction,
}

/// Recorded audit entry for an intercepted `seccomp_unotify` syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnotifyAuditEvent {
    pub pid: u32,
    pub syscall_nr: u32,
    pub decision: UnotifyDecision,
    pub cached: bool,
}

/// Aggregated report returned by [`run_with_live_policy`].
#[derive(Debug, Clone)]
pub struct HitlReport {
    pub supervised: SupervisedReport,
    pub allowed_count: u64,
    pub denied_count: u64,
    pub prompted_count: u64,
    pub events: Vec<UnotifyAuditEvent>,
}

/// Stateful per-syscall live policy and Human-in-the-Loop (HITL) decision cache.
#[derive(Debug, Default, Clone)]
pub struct LivePolicyEngine {
    rules: HashMap<u32, LivePolicyAction>,
    cached: HashMap<u32, UnotifyDecision>,
}

impl LivePolicyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rule(mut self, syscall_nr: u32, action: LivePolicyAction) -> Self {
        self.rules.insert(syscall_nr, action);
        self
    }

    pub fn trapped_syscalls(&self) -> Vec<u32> {
        let mut syscalls: Vec<u32> = self.rules.keys().copied().collect();
        syscalls.sort_unstable();
        syscalls
    }

    /// Evaluate an incoming syscall notification against cached HITL decisions and static rules.
    /// Returns `(decision, was_prompted, was_cached)`.
    pub fn evaluate<F>(
        &mut self,
        notif: &SeccompNotif,
        hitl_prompt: &mut F,
    ) -> (UnotifyDecision, bool, bool)
    where
        F: FnMut(&SeccompNotif) -> HitlDecision,
    {
        let nr = notif.data.nr as u32;
        if let Some(&cached) = self.cached.get(&nr) {
            return (cached, false, true);
        }
        match self
            .rules
            .get(&nr)
            .copied()
            .unwrap_or(LivePolicyAction::Prompt)
        {
            LivePolicyAction::Allow => (UnotifyDecision::Continue, false, false),
            LivePolicyAction::Deny(errno) => (UnotifyDecision::Errno(errno), false, false),
            LivePolicyAction::Prompt => {
                let ans = hitl_prompt(notif);
                let dec = match ans {
                    HitlDecision::AllowOnce => UnotifyDecision::Continue,
                    HitlDecision::AllowAlways => {
                        self.cached.insert(nr, UnotifyDecision::Continue);
                        UnotifyDecision::Continue
                    }
                    HitlDecision::DenyOnce(e) => UnotifyDecision::Errno(e),
                    HitlDecision::DenyAlways(e) => {
                        let d = UnotifyDecision::Errno(e);
                        self.cached.insert(nr, d);
                        d
                    }
                };
                (dec, true, false)
            }
        }
    }
}

/// Execute `program` under live [`LivePolicyEngine`] + HITL `seccomp_unotify` supervision.
pub fn run_with_live_policy<I, S, F>(
    program: impl Into<PathBuf>,
    args: I,
    engine: &mut LivePolicyEngine,
    mut hitl_prompt: F,
) -> Result<HitlReport, SandboxError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
    F: FnMut(&SeccompNotif) -> HitlDecision,
{
    let trapped = engine.trapped_syscalls();
    let mut allowed_count = 0u64;
    let mut denied_count = 0u64;
    let mut prompted_count = 0u64;
    let mut events = Vec::new();

    let supervised = run_supervised(program, args, &trapped, |notif| {
        let (decision, prompted, cached) = engine.evaluate(notif, &mut hitl_prompt);
        if prompted {
            prompted_count += 1;
        }
        match decision {
            UnotifyDecision::Continue | UnotifyDecision::ReturnValue(_) => allowed_count += 1,
            UnotifyDecision::Errno(_) => denied_count += 1,
        }
        events.push(UnotifyAuditEvent {
            pid: notif.pid,
            syscall_nr: notif.data.nr as u32,
            decision,
            cached,
        });
        decision
    })?;

    Ok(HitlReport {
        supervised,
        allowed_count,
        denied_count,
        prompted_count,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_policy_engine_caches_allow_always_and_deny_always() {
        let mut engine = LivePolicyEngine::new()
            .rule(39, LivePolicyAction::Prompt)
            .rule(100, LivePolicyAction::Prompt)
            .rule(200, LivePolicyAction::Deny(1));

        let mut notif = SeccompNotif::default();
        notif.data.nr = 39;
        let mut prompt_calls = 0usize;
        let (d1, p1, c1) = engine.evaluate(&notif, &mut |_| {
            prompt_calls += 1;
            HitlDecision::AllowAlways
        });
        assert_eq!((d1, p1, c1), (UnotifyDecision::Continue, true, false));
        let (d2, p2, c2) = engine.evaluate(&notif, &mut |_| {
            prompt_calls += 1;
            HitlDecision::DenyOnce(1)
        });
        assert_eq!((d2, p2, c2), (UnotifyDecision::Continue, false, true));
        assert_eq!(prompt_calls, 1);

        notif.data.nr = 100;
        let (d3, p3, c3) = engine.evaluate(&notif, &mut |_| HitlDecision::DenyAlways(13));
        assert_eq!((d3, p3, c3), (UnotifyDecision::Errno(13), true, false));
        let (d4, p4, c4) = engine.evaluate(&notif, &mut |_| HitlDecision::AllowOnce);
        assert_eq!((d4, p4, c4), (UnotifyDecision::Errno(13), false, true));

        notif.data.nr = 200;
        let (d5, p5, c5) = engine.evaluate(&notif, &mut |_| HitlDecision::AllowOnce);
        assert_eq!((d5, p5, c5), (UnotifyDecision::Errno(1), false, false));
    }
}

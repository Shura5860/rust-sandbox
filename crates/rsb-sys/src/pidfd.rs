//! Linux `pidfd` primitives (`pidfd_open`, `pidfd_send_signal`, non-blocking `poll`).
//!
//! Enables event-driven async process waiting (`Future`) and race-free signal
//! delivery without PID-reuse hazards.

use crate::rustix::event::{PollFd, PollFlags, Timespec, poll};
use crate::rustix::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use crate::{RawErrno, syscall2, syscall4};

const SYS_PIDFD_SEND_SIGNAL: usize = 424;
const SYS_PIDFD_OPEN: usize = 434;
const PIDFD_NONBLOCK: usize = 0o4000;

/// Owned Linux process file descriptor created via `pidfd_open(2)`.
#[derive(Debug)]
pub struct PidFd(OwnedFd);

impl PidFd {
    /// Open a `pidfd` referencing `pid`. When `nonblock` is `true`, sets `PIDFD_NONBLOCK`.
    pub fn open(pid: i32, nonblock: bool) -> Result<Self, RawErrno> {
        if pid <= 0 {
            return Err(RawErrno(22)); // EINVAL
        }
        let flags = if nonblock { PIDFD_NONBLOCK } else { 0 };
        let ret = unsafe { syscall2(SYS_PIDFD_OPEN, pid as isize as usize, flags) };
        let fd = RawErrno::from_raw_ret(ret)? as RawFd;
        // SAFETY: `pidfd_open` returned a fresh valid file descriptor owned by this process.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Race-free `pidfd_send_signal(2)` on this process descriptor.
    pub fn send_signal(&self, sig: i32) -> Result<(), RawErrno> {
        let ret = unsafe {
            syscall4(
                SYS_PIDFD_SEND_SIGNAL,
                self.0.as_raw_fd() as usize,
                sig as isize as usize,
                0,
                0,
            )
        };
        RawErrno::from_raw_ret(ret).map(|_| ())
    }

    /// Wait up to `timeout_ms` (`< 0` = infinite, `0` = non-blocking) for process exit (`POLLIN`).
    pub fn poll_ready(&self, timeout_ms: i32) -> Result<bool, RawErrno> {
        // SAFETY: `self.0` stays valid for the duration of the borrow.
        let bfd = unsafe { BorrowedFd::borrow_raw(self.0.as_raw_fd()) };
        let mut fds = [PollFd::new(&bfd, PollFlags::IN)];
        let ts = if timeout_ms < 0 {
            None
        } else {
            let ms = timeout_ms as u64;
            Some(Timespec {
                tv_sec: (ms / 1000) as _,
                tv_nsec: ((ms % 1000) * 1_000_000) as _,
            })
        };
        loop {
            match poll(&mut fds, ts.as_ref()) {
                Ok(_) => {
                    return Ok(fds[0]
                        .revents()
                        .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR));
                }
                Err(crate::rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(RawErrno(e.raw_os_error())),
            }
        }
    }
}

impl AsRawFd for PidFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsFd for PidFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn pidfd_open_and_poll_detects_child_exit() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 0.02"])
            .spawn()
            .expect("spawn sh");
        let pidfd = match PidFd::open(child.id() as i32, true) {
            Ok(fd) => fd,
            Err(RawErrno(38)) => {
                // ENOSYS on very old kernels (< 5.3)
                let _ = child.wait();
                return;
            }
            Err(e) => panic!("pidfd_open failed: {e}"),
        };

        assert!(!pidfd.poll_ready(0).unwrap());
        assert!(pidfd.poll_ready(2_000).unwrap());
        let status = child.wait().unwrap();
        assert!(status.success());
    }
}

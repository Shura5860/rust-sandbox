//! Rootless Cgroups v2 resource quota controller (`memory.max`, `cpu.max`, `pids.max`).
//!
//! Discovers the calling process's current cgroup v2 path via `/proc/self/cgroup`.
//! If that subtree is delegated and writable (e.g., under a `systemd` user slice
//! or container cgroup), creates an ephemeral leaf cgroup for each sandboxed child,
//! enforces quotas *before* the child executes user code, reads `memory.peak` on exit,
//! and removes the leaf cgroup on `Drop`.

use crate::error::SandboxError;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resource limits enforced on a sandboxed execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum memory in bytes (`memory.max` in Cgroups v2).
    pub memory_max_bytes: Option<u64>,
    /// Maximum number of processes/threads (`pids.max` — stops fork bombs).
    pub pids_max: Option<u32>,
    /// CPU quota as percentage of a single core (e.g. `25` = 25% of 1 core, `200` = 2 cores).
    pub cpu_quota_percent: Option<u32>,
    /// Optional block I/O bandwidth limit (`io.max`): `(major, minor, rbps, wbps)` where `None` = `max`.
    pub io_max_bps: Option<(u32, u32, Option<u64>, Option<u64>)>,
    /// Wall-clock execution timeout enforced by parent (`SIGKILL` on expiry).
    pub timeout: Option<Duration>,
    /// Open file descriptor soft/hard limit (`RLIMIT_NOFILE`, defaults to `256`).
    pub rlimit_nofile: Option<u64>,
    /// Maximum file size any single file can grow to (`RLIMIT_FSIZE` in bytes).
    pub rlimit_fsize_bytes: Option<u64>,
    /// If `true`, fail when Cgroups v2 limits are requested but the host cgroup is not writable.
    /// If `false` (default), gracefully skip cgroup enforcement and report `cgroup_active = false`.
    pub strict_cgroup: bool,
}

impl ResourceLimits {
    /// Returns `true` if any Cgroups v2 quota (`memory`, `pids`, `cpu`, or `io`) is configured.
    pub fn has_cgroup_quotas(&self) -> bool {
        self.memory_max_bytes.is_some()
            || self.pids_max.is_some()
            || self.cpu_quota_percent.is_some()
            || self.io_max_bps.is_some()
    }
}

/// Active ephemeral Cgroups v2 leaf directory. Automatically cleaned up on `Drop`.
#[derive(Debug)]
pub struct CgroupGuard {
    dir: PathBuf,
    quotas_active: bool,
}

impl CgroupGuard {
    /// Attempt to create an ephemeral leaf cgroup and apply `limits`.
    ///
    /// Returns `Ok(Some(guard))` if created, `Ok(None)` if no cgroup quotas were
    /// requested or if cgroup v2 is not delegated and `strict_cgroup == false`.
    pub fn create(limits: &ResourceLimits) -> Result<Option<Self>, std::io::Error> {
        Self::create_inner(limits, false)
    }

    pub(crate) fn create_for_sandbox(
        limits: &ResourceLimits,
        require_process_cleanup: bool,
    ) -> Result<Option<Self>, std::io::Error> {
        Self::create_inner(limits, require_process_cleanup)
    }

    fn create_inner(
        limits: &ResourceLimits,
        require_process_cleanup: bool,
    ) -> Result<Option<Self>, std::io::Error> {
        if !limits.has_cgroup_quotas() && !require_process_cleanup {
            return Ok(None);
        }

        let Some(parent_dir) = find_writable_cgroup_v2_dir_for(limits) else {
            if limits.strict_cgroup || require_process_cleanup {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    if require_process_cleanup {
                        "strict timeout cleanup requires a writable delegated Cgroups v2 directory"
                    } else {
                        "no writable delegated Cgroups v2 directory found under /sys/fs/cgroup"
                    },
                ));
            }
            return Ok(None);
        };

        let guard = match Self::create_leaf(&parent_dir) {
            Ok(guard) => guard,
            Err(error) if limits.strict_cgroup || require_process_cleanup => return Err(error),
            Err(_) => return Ok(None),
        };
        let applied = match apply_quotas(&guard.dir, limits) {
            Ok(applied) => applied,
            Err(error) => {
                match quota_failure_disposition(limits.strict_cgroup, require_process_cleanup) {
                    QuotaFailureDisposition::Fail => return Err(error),
                    QuotaFailureDisposition::Skip => {
                        drop(guard);
                        return Ok(None);
                    }
                    QuotaFailureDisposition::CleanupOnly => {
                        drop(guard);
                        return Self::create_cleanup_only(&parent_dir).map(Some);
                    }
                }
            }
        };

        if limits.has_cgroup_quotas() && !applied {
            let error = std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "none of the requested Cgroups v2 quotas could be applied",
            );
            match quota_failure_disposition(limits.strict_cgroup, require_process_cleanup) {
                QuotaFailureDisposition::Fail => return Err(error),
                QuotaFailureDisposition::Skip => return Ok(None),
                QuotaFailureDisposition::CleanupOnly => {
                    return Self::create_cleanup_only(&parent_dir).map(Some);
                }
            }
        }

        let mut guard = guard;
        guard.quotas_active = applied;
        if require_process_cleanup {
            Self::validate_cleanup_support(&guard)?;
        }
        Ok(Some(guard))
    }

    fn create_leaf(parent_dir: &Path) -> Result<Self, std::io::Error> {
        let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let leaf = parent_dir.join(format!("rsb-{}-{seq}", std::process::id()));
        fs::create_dir(&leaf)?;
        Ok(Self {
            dir: leaf,
            quotas_active: false,
        })
    }

    fn create_cleanup_only(parent_dir: &Path) -> Result<Self, std::io::Error> {
        let guard = Self::create_leaf(parent_dir)?;
        Self::validate_cleanup_support(&guard)?;
        Ok(guard)
    }

    fn validate_cleanup_support(guard: &Self) -> Result<(), std::io::Error> {
        fs::OpenOptions::new()
            .write(true)
            .open(guard.dir.join("cgroup.kill"))
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("strict timeout cleanup requires writable cgroup.kill: {e}"),
                )
            })?;
        fs::read_to_string(guard.dir.join("cgroup.events")).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("strict timeout cleanup requires readable cgroup.events: {e}"),
            )
        })?;
        Ok(())
    }

    pub(crate) fn quotas_active(&self) -> bool {
        self.quotas_active
    }

    pub(crate) fn kill_all_and_wait(&self) -> Result<(), std::io::Error> {
        fs::write(self.dir.join("cgroup.kill"), b"1\n")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let events = fs::read_to_string(self.dir.join("cgroup.events"))?;
            if events.lines().any(|line| line.trim() == "populated 0") {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "sandbox cgroup remained populated after cgroup.kill",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Move `pid` into this cgroup by writing to `cgroup.procs`.
    pub fn attach_pid(&self, pid: i32) -> Result<(), std::io::Error> {
        fs::write(self.dir.join("cgroup.procs"), format!("{pid}\n"))
    }

    /// Open an `O_PATH | O_CLOEXEC` directory FD for atomic `clone3(CLONE_INTO_CGROUP)`.
    pub fn open_dir_fd(&self) -> Result<rsb_sys::rustix::fd::OwnedFd, std::io::Error> {
        use rsb_sys::rustix::fs::{CWD, Mode, OFlags, openat};
        openat(
            CWD,
            &self.dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
    }

    /// Read peak memory usage in bytes (`memory.peak`, Linux 5.19+), if available.
    pub fn read_memory_peak(&self) -> Option<u64> {
        fs::read_to_string(self.dir.join("memory.peak"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    }

    /// Path to the ephemeral cgroup directory.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Freeze all processes in this cgroup (`cgroup.freeze = 1`).
    pub fn freeze(&self) -> Result<(), SandboxError> {
        freeze_cgroup_dir(&self.dir)
    }

    /// Thaw (resume) all processes in this cgroup (`cgroup.freeze = 0`).
    pub fn thaw(&self) -> Result<(), SandboxError> {
        thaw_cgroup_dir(&self.dir)
    }
}

/// Freeze all processes inside a cgroups v2 directory by writing `1` to `cgroup.freeze`.
pub fn freeze_cgroup_dir(dir: &Path) -> Result<(), SandboxError> {
    fs::write(dir.join("cgroup.freeze"), b"1\n").map_err(|e| {
        SandboxError::InvalidPolicy(format!(
            "cannot freeze cgroup '{}': {e}",
            dir.join("cgroup.freeze").display()
        ))
    })
}

/// Thaw all processes inside a cgroups v2 directory by writing `0` to `cgroup.freeze`.
pub fn thaw_cgroup_dir(dir: &Path) -> Result<(), SandboxError> {
    fs::write(dir.join("cgroup.freeze"), b"0\n").map_err(|e| {
        SandboxError::InvalidPolicy(format!(
            "cannot thaw cgroup '{}': {e}",
            dir.join("cgroup.freeze").display()
        ))
    })
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        let _ = self.kill_all_and_wait();
        let _ = fs::remove_dir(&self.dir);
    }
}

/// Probe `/proc/self/cgroup` and find a writable Cgroups v2 directory whose
/// `cgroup.subtree_control` can delegate controllers to child leaves.
///
/// Under Linux Cgroups v2's *no internal processes* rule, the calling process's own
/// cgroup often has an empty `cgroup.subtree_control`, whereas its parent (e.g. a
/// delegated systemd user slice) has controllers enabled and allows creating sibling
/// leaf cgroups. We prefer a directory with non-empty `cgroup.subtree_control`.
pub fn find_writable_cgroup_v2_dir() -> Option<PathBuf> {
    find_writable_cgroup_v2_dir_for(&ResourceLimits::default())
}

fn find_writable_cgroup_v2_dir_for(limits: &ResourceLimits) -> Option<PathBuf> {
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in content.lines() {
        // Unified cgroup v2 entry has format: `0::/path/to/cgroup`
        if let Some(rel) = line.strip_prefix("0::") {
            let rel_trimmed = rel.trim_start_matches('/');
            let full = if rel_trimmed.is_empty() {
                PathBuf::from("/sys/fs/cgroup")
            } else {
                PathBuf::from("/sys/fs/cgroup").join(rel_trimmed)
            };
            // Prefer sibling creation under `full.parent()` when `full` lacks the
            // requested subtree controllers (no-internal-processes rule), and `parent`
            // has the requested controllers, is writable, and allows `cgroup.procs` migration.
            if !has_requested_controllers(&full, limits)
                && let Some(parent) = full.parent()
                && parent.starts_with("/sys/fs/cgroup")
                && has_requested_controllers(parent, limits)
                && is_procs_writable(parent)
                && is_dir_writable(parent)
            {
                return Some(parent.to_path_buf());
            }
            if full.is_dir() && is_dir_writable(&full) {
                return Some(full);
            }
        }
    }
    None
}

fn has_requested_controllers(dir: &Path, limits: &ResourceLimits) -> bool {
    let Ok(raw) = fs::read_to_string(dir.join("cgroup.subtree_control")) else {
        return false;
    };
    let enabled: Vec<&str> = raw.split_whitespace().collect();
    if enabled.is_empty() {
        return false;
    }
    if !limits.has_cgroup_quotas() {
        return true;
    }
    let has = |name: &str| enabled.contains(&name);
    (!limits.memory_max_bytes.is_some() || has("memory"))
        && (!limits.pids_max.is_some() || has("pids"))
        && (!limits.cpu_quota_percent.is_some() || has("cpu"))
        && (!limits.io_max_bps.is_some() || has("io"))
}

fn is_procs_writable(dir: &Path) -> bool {
    fs::OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .is_ok()
}

fn is_dir_writable(dir: &Path) -> bool {
    let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".rsb-probe-{}-{seq}", std::process::id()));
    match fs::create_dir(&probe) {
        Ok(()) => {
            let _ = fs::remove_dir(&probe);
            true
        }
        Err(_) => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuotaFailureDisposition {
    Fail,
    Skip,
    CleanupOnly,
}

fn quota_failure_disposition(
    strict_cgroup: bool,
    require_process_cleanup: bool,
) -> QuotaFailureDisposition {
    if strict_cgroup {
        QuotaFailureDisposition::Fail
    } else if require_process_cleanup {
        QuotaFailureDisposition::CleanupOnly
    } else {
        QuotaFailureDisposition::Skip
    }
}

fn apply_quotas(dir: &Path, limits: &ResourceLimits) -> Result<bool, std::io::Error> {
    let mut applied_any = false;

    if let Some(mem) = limits.memory_max_bytes {
        fs::write(dir.join("memory.max"), format!("{mem}\n"))?;
        match fs::write(dir.join("memory.swap.max"), b"0\n") {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        applied_any = true;
    }
    if let Some(pids) = limits.pids_max {
        fs::write(dir.join("pids.max"), format!("{pids}\n"))?;
        applied_any = true;
    }
    if let Some(pct) = limits.cpu_quota_percent {
        let period_us: u64 = 100_000;
        let quota_us: u64 = (pct as u64).saturating_mul(1_000).max(1_000);
        fs::write(dir.join("cpu.max"), format!("{quota_us} {period_us}\n"))?;
        applied_any = true;
    }
    if let Some((maj, min, rbps, wbps)) = limits.io_max_bps {
        let r_str = rbps
            .map(|v| v.to_string())
            .unwrap_or_else(|| "max".to_string());
        let w_str = wbps
            .map(|v| v.to_string())
            .unwrap_or_else(|| "max".to_string());
        fs::write(
            dir.join("io.max"),
            format!("{maj}:{min} rbps={r_str} wbps={w_str}\n"),
        )?;
        applied_any = true;
    }
    Ok(applied_any)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_have_no_cgroup_quotas() {
        let lim = ResourceLimits::default();
        assert!(!lim.has_cgroup_quotas());
        assert!(CgroupGuard::create(&lim).unwrap().is_none());
    }

    #[test]
    fn quota_failure_preserves_required_cleanup_boundary() {
        assert_eq!(
            quota_failure_disposition(false, true),
            QuotaFailureDisposition::CleanupOnly
        );
        assert_eq!(
            quota_failure_disposition(true, true),
            QuotaFailureDisposition::Fail
        );
        assert_eq!(
            quota_failure_disposition(false, false),
            QuotaFailureDisposition::Skip
        );
    }

    #[test]
    fn quota_application_is_all_or_none() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "rsb-cgroup-quota-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&base).unwrap();
        fs::write(base.join("memory.max"), b"").unwrap();
        fs::write(base.join("memory.swap.max"), b"").unwrap();
        fs::create_dir(base.join("pids.max")).unwrap();

        let limits = ResourceLimits {
            memory_max_bytes: Some(64 * 1024 * 1024),
            pids_max: Some(32),
            ..Default::default()
        };
        assert!(apply_quotas(&base, &limits).is_err());
        assert_eq!(
            fs::read_to_string(base.join("memory.max")).unwrap(),
            "67108864\n"
        );

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn memory_quota_tolerates_missing_swap_max_file() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "rsb-cgroup-noswap-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&base).unwrap();
        fs::write(base.join("memory.max"), b"").unwrap();

        let limits = ResourceLimits {
            memory_max_bytes: Some(32 * 1024 * 1024),
            ..Default::default()
        };
        assert!(apply_quotas(&base, &limits).expect("missing memory.swap.max should be tolerated"));
        assert_eq!(
            fs::read_to_string(base.join("memory.max")).unwrap(),
            "33554432\n"
        );

        let _ = fs::remove_dir_all(base);
    }
}

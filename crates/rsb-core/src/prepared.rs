//! Pre-compiled sandbox state built in the parent process.
//!
//! Because `rsb-core` is designed to be embedded in multithreaded Rust programs
//! (e.g. Tokio runtimes), the child process created by `clone3` must NEVER
//! allocate heap memory or acquire locks before `execve`.
//!
//! `PreparedSandbox` resolves executables, constructs null-terminated `argv`/`envp`
//! pointer arrays, probes Landlock ABI support, compiles Landlock rule masks,
//! and assembles the Seccomp-BPF bytecode upfront so `child::child_main` is
//! strictly async-signal-safe.

use crate::cgroup::ResourceLimits;
use crate::error::SandboxError;
use crate::policy::{AccessMode, GpuPassthrough, NamespaceConfig, SandboxPolicy};
use rsb_sys::landlock::{self, access_fs, access_net, scope};
use rsb_sys::seccomp::SockFilter;
use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString, c_char};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// A pre-compiled Landlock rule ready for zero-alloc application in the child.
#[derive(Debug)]
pub(crate) struct PreparedLandlockRule {
    pub path: CString,
    pub allowed_access: u64,
    pub no_symlinks: bool,
    pub optional: bool,
}

/// A pre-compiled custom bind mount (`--bind src:dst[:ro|rw]`).
#[derive(Debug)]
pub(crate) struct PreparedBindMount {
    pub src: CString,
    pub dst: CString,
    pub read_only: bool,
    pub is_dir: bool,
}

/// A pre-compiled masked path (`--mask path`).
#[derive(Debug)]
pub(crate) struct PreparedMaskMount {
    pub path: CString,
    pub is_dir: bool,
}

/// A pre-compiled GPU/accelerator device node (`--gpu dri|nvidia|all`).
#[derive(Debug)]
pub(crate) struct PreparedGpuDevice {
    pub src: CString,
    pub rootfs_dst: CString,
}

/// Pre-compiled, reusable sandbox blueprint.
///
/// Can be executed repeatedly without re-resolving paths, re-allocating buffers,
/// or re-compiling Seccomp-BPF bytecode.
#[derive(Debug)]
pub struct PreparedSandbox {
    pub(crate) program: CString,
    // Kept alive so `argv_ptrs` and `envp_ptrs` remain valid.
    _argv_storage: Vec<CString>,
    pub(crate) argv_ptrs: Vec<*const c_char>,
    _envp_storage: Vec<CString>,
    pub(crate) envp_ptrs: Vec<*const c_char>,
    pub(crate) cwd: Option<CString>,
    pub(crate) rootfs: Option<CString>,
    pub(crate) hostname: Option<CString>,
    pub(crate) namespaces: NamespaceConfig,
    pub(crate) landlock_abi: Option<u32>,
    pub(crate) landlock_handled_fs: u64,
    pub(crate) landlock_handled_net: u64,
    pub(crate) landlock_scoped: u64,
    pub(crate) landlock_rules: Vec<PreparedLandlockRule>,
    pub(crate) ephemeral_cow: Vec<PathBuf>,
    pub(crate) cow_tmpfs_size_bytes: Option<u64>,
    pub(crate) bind_mounts: Vec<PreparedBindMount>,
    pub(crate) mask_mounts: Vec<PreparedMaskMount>,
    pub(crate) gpu_devices: Vec<PreparedGpuDevice>,
    pub(crate) isolated_tmp_opts: Option<CString>,
    pub(crate) core_scheduling: bool,
    pub(crate) pdeathsig: bool,
    pub(crate) seccomp_bpf: Vec<SockFilter>,
    pub(crate) limits: ResourceLimits,
}

// SAFETY: Raw pointers in `argv_ptrs` and `envp_ptrs` point exclusively into
// immutable `CString` buffers owned by `_argv_storage` and `_envp_storage`
// inside the same struct, which are never mutated after construction.
unsafe impl Send for PreparedSandbox {}
unsafe impl Sync for PreparedSandbox {}

impl PreparedSandbox {
    /// Compile a declarative `SandboxPolicy` into a `PreparedSandbox`.
    pub fn from_policy(policy: SandboxPolicy) -> Result<Self, SandboxError> {
        if !policy.ephemeral_cow.is_empty() && !policy.namespaces.enabled {
            return Err(SandboxError::InvalidPolicy(
                "ephemeral_cow (--cow) requires namespaces(true); refusing to write directly to host directory".into(),
            ));
        }
        if policy.rootfs.is_some() && !policy.namespaces.enabled {
            return Err(SandboxError::InvalidPolicy(
                "rootfs (--rootfs) requires namespaces(true) for pivot_root".into(),
            ));
        }
        if !policy.bind_mounts.is_empty() && !policy.namespaces.enabled {
            return Err(SandboxError::InvalidPolicy(
                "bind_mounts (--bind) requires namespaces(true)".into(),
            ));
        }
        if !policy.mask_paths.is_empty() && !policy.namespaces.enabled {
            return Err(SandboxError::InvalidPolicy(
                "mask_paths (--mask) requires namespaces(true)".into(),
            ));
        }
        if policy.isolated_tmp_bytes.is_some() && !policy.namespaces.enabled {
            return Err(SandboxError::InvalidPolicy(
                "isolated_tmp (--isolated-tmp-mb) requires namespaces(true)".into(),
            ));
        }
        if policy.namespaces.isolate_time && !policy.namespaces.enabled {
            return Err(SandboxError::InvalidPolicy(
                "isolate_time (CLONE_NEWTIME) requires namespaces(true)".into(),
            ));
        }

        let mut bind_mounts = Vec::with_capacity(policy.bind_mounts.len());
        let mut bind_dst_meta: Vec<(PathBuf, bool, bool)> =
            Vec::with_capacity(policy.bind_mounts.len());
        for bm in &policy.bind_mounts {
            let src_abs = if bm.src.is_absolute() {
                bm.src.clone()
            } else {
                std::env::current_dir()?.join(&bm.src)
            };
            let src_meta = std::fs::metadata(&src_abs).map_err(|e| {
                SandboxError::InvalidPolicy(format!(
                    "cannot stat bind mount source '{}': {e}",
                    bm.src.display()
                ))
            })?;
            let is_dir = src_meta.is_dir();
            let dst_check_path = if let Some(ref root) = policy.rootfs {
                if bm
                    .dst
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "bind destination '{}' cannot contain '..' when rootfs is set",
                        bm.dst.display()
                    )));
                }
                let rel = bm.dst.strip_prefix("/").unwrap_or(&bm.dst);
                root.join(rel)
            } else {
                bm.dst.clone()
            };
            let dst_mount = if policy.rootfs.is_some() {
                let rel = bm.dst.strip_prefix("/").unwrap_or(&bm.dst);
                Path::new(".").join(rel)
            } else {
                bm.dst.clone()
            };
            bind_dst_meta.push((
                bm.dst.clone(),
                is_dir,
                path_chain_has_no_symlinks(&dst_check_path),
            ));
            bind_mounts.push(PreparedBindMount {
                src: os_to_cstring(src_abs.as_os_str())?,
                dst: os_to_cstring(dst_mount.as_os_str())?,
                read_only: bm.read_only,
                is_dir,
            });
        }

        let mut mask_mounts = Vec::with_capacity(policy.mask_paths.len());
        for mp in &policy.mask_paths {
            let (host_check, mount_target) = if let Some(ref root) = policy.rootfs {
                if mp
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "mask path '{}' cannot contain '..' when rootfs is set",
                        mp.display()
                    )));
                }
                let rel = mp.strip_prefix("/").unwrap_or(mp);
                (root.join(rel), Path::new(".").join(rel))
            } else {
                (mp.clone(), mp.clone())
            };
            let meta = std::fs::metadata(&host_check)
                .or_else(|_| std::fs::symlink_metadata(&host_check))
                .map_err(|e| {
                    SandboxError::InvalidPolicy(format!(
                        "cannot stat mask path '{}': {e}",
                        mp.display()
                    ))
                })?;
            mask_mounts.push(PreparedMaskMount {
                path: os_to_cstring(mount_target.as_os_str())?,
                is_dir: meta.is_dir(),
            });
        }

        let isolated_tmp_opts = match policy.isolated_tmp_bytes {
            Some(bytes) => {
                let sz = bytes.max(4096);
                Some(CString::new(format!("size={sz},mode=1777")).map_err(|_| {
                    SandboxError::InvalidPolicy("invalid isolated_tmp tmpfs options".into())
                })?)
            }
            None => None,
        };

        let resolved_program = resolve_executable(&policy.program, policy.rootfs.as_deref())?;
        let program_cstr = os_to_cstring(resolved_program.as_os_str())?;

        // Build argv: [program, arg1, arg2, ..., NULL]
        let mut argv_storage = Vec::with_capacity(1 + policy.args.len());
        argv_storage.push(os_to_cstring(policy.program.as_os_str())?);
        for arg in &policy.args {
            argv_storage.push(os_to_cstring(arg)?);
        }
        let mut argv_ptrs: Vec<*const c_char> = argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(core::ptr::null());

        // Build envp: clean whitelisted defaults unless `inherit_env` is explicitly enabled.
        let mut env_map: BTreeMap<OsString, OsString> = BTreeMap::new();
        if policy.inherit_env {
            for (k, v) in std::env::vars_os() {
                env_map.insert(k, v);
            }
        } else {
            env_map.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
            env_map.insert("HOME".into(), "/tmp".into());
            env_map.insert("TERM".into(), "xterm-256color".into());
            env_map.insert("LANG".into(), "C.UTF-8".into());
        }
        for (k, v) in policy.env {
            env_map.insert(k, v);
        }
        let mut envp_storage = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            if k.is_empty() || k.as_bytes().contains(&b'=') {
                return Err(SandboxError::InvalidPolicy(
                    "environment variable key must be non-empty and cannot contain '='".into(),
                ));
            }
            let mut bytes = Vec::with_capacity(k.len() + 1 + v.len());
            bytes.extend_from_slice(k.as_bytes());
            bytes.push(b'=');
            bytes.extend_from_slice(v.as_bytes());
            let cstr = CString::new(bytes).map_err(|_| {
                SandboxError::InvalidPolicy(
                    "environment variable contains interior NUL byte".into(),
                )
            })?;
            envp_storage.push(cstr);
        }
        let mut envp_ptrs: Vec<*const c_char> = envp_storage.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(core::ptr::null());

        let cwd = match policy.cwd {
            Some(ref p) => Some(os_to_cstring(p.as_os_str())?),
            None => None,
        };

        let rootfs = match policy.rootfs {
            Some(ref p) => Some(os_to_cstring(p.as_os_str())?),
            None => None,
        };

        let hostname = match policy.hostname {
            Some(ref h) if !h.is_empty() => Some(CString::new(h.as_bytes()).map_err(|_| {
                SandboxError::InvalidPolicy("hostname contains interior NUL byte".into())
            })?),
            _ => None,
        };

        let gpu_paths = discover_gpu_devices(policy.gpu_passthrough);
        let mut gpu_devices = Vec::with_capacity(gpu_paths.len());
        for dev_path in &gpu_paths {
            let rel = dev_path.strip_prefix("/").unwrap_or(dev_path);
            let rootfs_dst = Path::new(".").join(rel);
            gpu_devices.push(PreparedGpuDevice {
                src: os_to_cstring(dev_path.as_os_str())?,
                rootfs_dst: os_to_cstring(rootfs_dst.as_os_str())?,
            });
        }

        // Compile Landlock ruleset metadata & per-path access masks in parent
        let (
            landlock_abi,
            landlock_handled_fs,
            landlock_handled_net,
            landlock_scoped,
            landlock_rules,
        ) = if policy.landlock_enabled {
            let abi = landlock::abi_version().map_err(SandboxError::LandlockUnsupported)?;
            let handled = access_fs::handled_for_abi(abi);
            // ABI v4+: also block TCP bind/connect in Landlock when network is disabled
            // (defense-in-depth alongside Seccomp even in `--no-ns` mode).
            let handled_net = if policy.seccomp.block_network_sockets {
                access_net::handled_for_abi(abi)
            } else {
                0
            };
            // ABI v6+: scope abstract UNIX sockets and signals to this Landlock domain.
            let scoped = scope::handled_for_abi(abi);
            let file_mask = access_fs::file_only_mask(abi);

            let mut rules = Vec::with_capacity(policy.fs_rules.len());
            for rule in &policy.fs_rules {
                // When pivoting into a dedicated `rootfs`, reject `..` traversal and resolve
                // metadata against the rootfs directory (using symlink_metadata fallback so
                // absolute symlinks like `/bin/sh -> /bin/busybox` inside rootfs still work).
                let host_check_path = match policy.rootfs {
                    Some(ref root) => {
                        if rule
                            .path
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                        {
                            return Err(SandboxError::InvalidPolicy(format!(
                                "Landlock rule path '{}' cannot contain '..' when rootfs is set",
                                rule.path.display()
                            )));
                        }
                        let rel = rule.path.strip_prefix("/").unwrap_or(&rule.path);
                        root.join(rel)
                    }
                    None => rule.path.clone(),
                };

                let (is_dir, no_symlinks) = if let Some((_, b_is_dir, b_no_sym)) =
                    bind_dst_meta.iter().find(|(dst, _, _)| dst == &rule.path)
                {
                    (*b_is_dir, *b_no_sym)
                } else {
                    let meta = match std::fs::metadata(&host_check_path) {
                        Ok(m) => m,
                        Err(_) if policy.rootfs.is_some() => {
                            match std::fs::symlink_metadata(&host_check_path) {
                                Ok(m) => m,
                                Err(_) => continue,
                            }
                        }
                        Err(e) => {
                            return Err(SandboxError::InvalidPolicy(format!(
                                "cannot stat Landlock rule path '{}': {e}",
                                rule.path.display()
                            )));
                        }
                    };
                    (meta.is_dir(), path_chain_has_no_symlinks(&host_check_path))
                };

                let mut allowed = match rule.access {
                    AccessMode::ReadOnly => access_fs::read_only_for_abi(abi),
                    AccessMode::ReadExec => access_fs::read_exec_for_abi(abi),
                    AccessMode::ReadWrite => access_fs::read_write_for_abi(abi),
                };

                // Landlock returns EINVAL if directory-only access bits are attached
                // to a non-directory file descriptor.
                if !is_dir {
                    allowed &= file_mask;
                }

                if allowed == 0 {
                    continue;
                }

                rules.push(PreparedLandlockRule {
                    path: os_to_cstring(rule.path.as_os_str())?,
                    allowed_access: allowed,
                    no_symlinks,
                    optional: false,
                });
            }

            // When pivoting into a dedicated `rootfs` that has a `/dev` mountpoint,
            // `child_main::setup_minimal_dev()` populates a fresh tmpfs `/dev` with safe
            // virtual devices before Landlock runs. Emit file-only Landlock rules for them
            // without requiring them to exist on disk in `<rootfs>` at `prepare()` time.
            if let Some(ref root) = policy.rootfs
                && root.join("dev").is_dir()
            {
                let virtual_devs: &[(&str, u64)] = &[
                    ("/dev/null", access_fs::read_write_for_abi(abi) & file_mask),
                    ("/dev/zero", access_fs::read_only_for_abi(abi) & file_mask),
                    ("/dev/full", access_fs::read_write_for_abi(abi) & file_mask),
                    ("/dev/random", access_fs::read_only_for_abi(abi) & file_mask),
                    (
                        "/dev/urandom",
                        access_fs::read_only_for_abi(abi) & file_mask,
                    ),
                    ("/dev/tty", access_fs::read_write_for_abi(abi) & file_mask),
                ];
                for &(dev_path, access) in virtual_devs {
                    if access == 0 || !Path::new(dev_path).exists() {
                        continue;
                    }
                    let cpath = os_to_cstring(OsStr::new(dev_path))?;
                    if !rules.iter().any(|r| r.path == cpath) {
                        rules.push(PreparedLandlockRule {
                            path: cpath,
                            allowed_access: access,
                            no_symlinks: path_chain_has_no_symlinks(Path::new(dev_path)),
                            optional: false,
                        });
                    }
                }
            }

            // Grant Landlock device read/write/ioctl_dev access for requested GPU nodes.
            if !gpu_paths.is_empty() {
                let mut dev_access = access_fs::read_write_for_abi(abi) & file_mask;
                if abi >= 5 {
                    dev_access |= access_fs::IOCTL_DEV;
                }
                if dev_access != 0 {
                    for dev_path in &gpu_paths {
                        let cpath = os_to_cstring(dev_path.as_os_str())?;
                        if !rules.iter().any(|r| r.path == cpath) {
                            rules.push(PreparedLandlockRule {
                                path: cpath,
                                allowed_access: dev_access,
                                no_symlinks: path_chain_has_no_symlinks(dev_path),
                                optional: true,
                            });
                        }
                    }
                }
            }

            (Some(abi), handled, handled_net, scoped, rules)
        } else {
            (None, 0, 0, 0, Vec::new())
        };

        // Compile pure-Rust Seccomp-BPF bytecode in parent (zero-alloc in child).
        // Linux `seccomp(SECCOMP_SET_MODE_FILTER)` enforces `BPF_MAXINSNS` (4096).
        const BPF_MAXINSNS: usize = 4096;
        let seccomp_bpf = policy.seccomp.compile();
        if seccomp_bpf.len() > BPF_MAXINSNS {
            return Err(SandboxError::InvalidPolicy(format!(
                "compiled Seccomp-BPF program ({} instructions) exceeds kernel BPF_MAXINSNS ({BPF_MAXINSNS})",
                seccomp_bpf.len()
            )));
        }

        Ok(Self {
            program: program_cstr,
            _argv_storage: argv_storage,
            argv_ptrs,
            _envp_storage: envp_storage,
            envp_ptrs,
            cwd,
            rootfs,
            hostname,
            namespaces: policy.namespaces,
            landlock_abi,
            landlock_handled_fs,
            landlock_handled_net,
            landlock_scoped,
            landlock_rules,
            ephemeral_cow: policy.ephemeral_cow,
            cow_tmpfs_size_bytes: policy.cow_tmpfs_size_bytes,
            bind_mounts,
            mask_mounts,
            gpu_devices,
            isolated_tmp_opts,
            core_scheduling: policy.core_scheduling,
            pdeathsig: policy.pdeathsig,
            seccomp_bpf,
            limits: policy.limits,
        })
    }

    /// Returns the detected Landlock ABI version if Landlock is enabled.
    pub fn landlock_abi(&self) -> Option<u32> {
        self.landlock_abi
    }

    /// Returns the number of compiled Seccomp-BPF instructions (0 if disabled).
    pub fn seccomp_bpf_len(&self) -> usize {
        self.seccomp_bpf.len()
    }
}

fn discover_gpu_devices(mode: GpuPassthrough) -> Vec<PathBuf> {
    let mut devs = Vec::new();
    if mode == GpuPassthrough::None {
        return devs;
    }
    if matches!(mode, GpuPassthrough::Dri | GpuPassthrough::All) {
        if let Ok(entries) = std::fs::read_dir("/dev/dri") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if (s.starts_with("renderD") || s.starts_with("card")) && !entry.path().is_dir() {
                    devs.push(entry.path());
                }
            }
        }
        let kfd = Path::new("/dev/kfd");
        if kfd.exists() && !kfd.is_dir() {
            devs.push(kfd.to_path_buf());
        }
    }
    if matches!(mode, GpuPassthrough::Nvidia | GpuPassthrough::All)
        && let Ok(entries) = std::fs::read_dir("/dev")
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("nvidia") && !entry.path().is_dir() {
                devs.push(entry.path());
            }
        }
    }
    devs.sort();
    devs.dedup();
    devs
}

fn path_chain_has_no_symlinks(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(comp, std::path::Component::RootDir) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    true
}

fn os_to_cstring(s: &OsStr) -> Result<CString, SandboxError> {
    CString::new(s.as_bytes()).map_err(|_| {
        SandboxError::InvalidPolicy("path or argument contains interior NUL byte".into())
    })
}

fn resolve_executable(program: &Path, rootfs: Option<&Path>) -> Result<PathBuf, SandboxError> {
    if let Some(root) = rootfs {
        if program.components().count() > 1 || program.is_absolute() {
            let rel = program.strip_prefix("/").unwrap_or(program);
            let candidate = root.join(rel);
            if candidate.exists() || std::fs::symlink_metadata(&candidate).is_ok() {
                return Ok(PathBuf::from("/").join(rel));
            }
            return Err(SandboxError::CommandNotFound(program.to_path_buf()));
        }
        for dir in ["usr/local/bin", "usr/bin", "bin"] {
            let candidate = root.join(dir).join(program);
            if candidate.is_file()
                || std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink())
            {
                return Ok(PathBuf::from("/").join(dir).join(program));
            }
        }
        return Err(SandboxError::CommandNotFound(program.to_path_buf()));
    }

    if program.components().count() > 1 || program.is_absolute() {
        if program.exists() {
            return Ok(program.to_path_buf());
        }
        return Err(SandboxError::CommandNotFound(program.to_path_buf()));
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        use std::os::unix::fs::PermissionsExt;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(program);
            if let Ok(meta) = std::fs::metadata(&candidate)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                return Ok(candidate);
            }
        }
    }

    Err(SandboxError::CommandNotFound(program.to_path_buf()))
}

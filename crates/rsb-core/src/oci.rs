//! Minimal OCI Runtime Spec v1.0.2 compatibility (`config.json`, `create`,
//! `start`, `state`, `kill`, `delete`, and `run`).
//!
//! Zero external JSON dependencies — includes a bounded, self-contained JSON
//! parser and serializer targeting rootless Linux container bundles.

use crate::cgroup::{freeze_cgroup_dir, thaw_cgroup_dir};
use crate::error::SandboxError;
use crate::policy::{Sandbox, SandboxBuilder};
use crate::sandbox::ExecutionReport;
use rsb_sys::landlock::abi_version as landlock_abi_version;
use rsb_sys::rustix::process::{Pid, WaitOptions, waitpid};
use rsb_sys::{RawErrno, syscall2};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

#[cfg(target_arch = "x86_64")]
const SYS_KILL: usize = 62;
#[cfg(target_arch = "aarch64")]
const SYS_KILL: usize = 129;

const OCI_VERSION: &str = "1.0.2";
const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OciStatus {
    Creating,
    Created,
    Running,
    Paused,
    Stopped,
}

impl OciStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Created => "created",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
        }
    }

    fn parse(s: &str) -> Result<Self, SandboxError> {
        match s {
            "creating" => Ok(Self::Creating),
            "created" => Ok(Self::Created),
            "running" => Ok(Self::Running),
            "paused" => Ok(Self::Paused),
            "stopped" => Ok(Self::Stopped),
            other => Err(SandboxError::InvalidPolicy(format!(
                "invalid OCI container status '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciState {
    pub oci_version: String,
    pub id: String,
    pub status: OciStatus,
    pub pid: Option<i32>,
    pub pid_start_time: Option<u64>,
    pub bundle: String,
}

impl OciState {
    pub fn to_json(&self) -> String {
        let pid_part = self
            .pid
            .map(|p| format!(",\"pid\":{p}"))
            .unwrap_or_default();
        let st_part = self
            .pid_start_time
            .map(|s| format!(",\"pidStartTime\":{s}"))
            .unwrap_or_default();
        format!(
            "{{\"ociVersion\":\"{}\",\"id\":\"{}\",\"status\":\"{}\"{}{},\"bundle\":\"{}\"}}",
            json_escape(&self.oci_version),
            json_escape(&self.id),
            self.status.as_str(),
            pid_part,
            st_part,
            json_escape(&self.bundle),
        )
    }

    fn from_json(input: &str) -> Result<Self, SandboxError> {
        let root = parse_json(input)?;
        let obj = root
            .as_object()
            .ok_or_else(|| SandboxError::InvalidPolicy("OCI state must be a JSON object".into()))?;
        let oci_version = obj
            .get("ociVersion")
            .and_then(JsonValue::as_str)
            .unwrap_or(OCI_VERSION)
            .to_string();
        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| SandboxError::InvalidPolicy("OCI state missing `id`".into()))?
            .to_string();
        let status = obj
            .get("status")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| SandboxError::InvalidPolicy("OCI state missing `status`".into()))?;
        let pid = obj.get("pid").and_then(JsonValue::as_i64).map(|p| p as i32);
        let pid_start_time = obj
            .get("pidStartTime")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u64::try_from(v).ok());
        let bundle = obj
            .get("bundle")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| SandboxError::InvalidPolicy("OCI state missing `bundle`".into()))?
            .to_string();
        Ok(Self {
            oci_version,
            id,
            status: OciStatus::parse(status)?,
            pid,
            pid_start_time,
            bundle,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciRoot {
    pub path: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciRlimit {
    pub typ: String,
    pub soft: u64,
    pub hard: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciProcess {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub rlimits: Vec<OciRlimit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciMount {
    pub destination: String,
    pub typ: String,
    pub source: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciResources {
    pub memory_limit: Option<u64>,
    pub pids_limit: Option<u32>,
    pub cpu_quota: Option<i64>,
    pub cpu_period: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciLinux {
    pub namespaces: Vec<String>,
    pub resources: OciResources,
    pub masked_paths: Vec<String>,
    pub readonly_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciConfig {
    pub oci_version: String,
    pub root: OciRoot,
    pub hostname: String,
    pub process: OciProcess,
    pub mounts: Vec<OciMount>,
    pub linux: OciLinux,
}

impl OciConfig {
    /// Load and parse `<bundle_dir>/config.json`.
    pub fn from_bundle(bundle_dir: &Path) -> Result<Self, SandboxError> {
        let cfg_path = bundle_dir.join("config.json");
        let content = fs::read_to_string(&cfg_path).map_err(|e| {
            SandboxError::InvalidPolicy(format!(
                "failed to read OCI config '{}': {e}",
                cfg_path.display()
            ))
        })?;
        Self::from_json(&content)
    }

    /// Parse an OCI Runtime Spec `config.json` string.
    pub fn from_json(input: &str) -> Result<Self, SandboxError> {
        let val = parse_json(input)?;
        let obj = val.as_object().ok_or_else(|| {
            SandboxError::InvalidPolicy("OCI config.json root must be a JSON object".into())
        })?;

        let oci_version = obj
            .get("ociVersion")
            .and_then(JsonValue::as_str)
            .unwrap_or(OCI_VERSION)
            .to_string();
        let hostname = obj
            .get("hostname")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();

        let mut root = OciRoot::default();
        if let Some(ro) = obj.get("root").and_then(JsonValue::as_object) {
            if let Some(p) = ro.get("path").and_then(JsonValue::as_str) {
                root.path = p.to_string();
            }
            if let Some(b) = ro.get("readonly").and_then(JsonValue::as_bool) {
                root.readonly = b;
            }
        }

        let mut process = OciProcess::default();
        if let Some(po) = obj.get("process").and_then(JsonValue::as_object) {
            if let Some(arr) = po.get("args").and_then(JsonValue::as_array) {
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        SandboxError::InvalidPolicy("process.args entries must be strings".into())
                    })?;
                    process.args.push(s.to_string());
                }
            }
            if let Some(arr) = po.get("env").and_then(JsonValue::as_array) {
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        SandboxError::InvalidPolicy("process.env entries must be strings".into())
                    })?;
                    process.env.push(s.to_string());
                }
            }
            if let Some(cwd) = po.get("cwd").and_then(JsonValue::as_str) {
                process.cwd = cwd.to_string();
            }
            if let Some(rls) = po.get("rlimits").and_then(JsonValue::as_array) {
                for item in rls {
                    let ro = item.as_object().ok_or_else(|| {
                        SandboxError::InvalidPolicy("process.rlimits entry must be object".into())
                    })?;
                    let typ = ro
                        .get("type")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let soft = ro.get("soft").and_then(JsonValue::as_u64).unwrap_or(0);
                    let hard = ro.get("hard").and_then(JsonValue::as_u64).unwrap_or(soft);
                    if !typ.is_empty() {
                        process.rlimits.push(OciRlimit { typ, soft, hard });
                    }
                }
            }
        }
        if process.args.is_empty() {
            return Err(SandboxError::InvalidPolicy(
                "OCI config.json `process.args` must be non-empty".into(),
            ));
        }

        let mut mounts = Vec::new();
        if let Some(arr) = obj.get("mounts").and_then(JsonValue::as_array) {
            for item in arr {
                let mo = item.as_object().ok_or_else(|| {
                    SandboxError::InvalidPolicy("mounts entry must be JSON object".into())
                })?;
                let destination = mo
                    .get("destination")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        SandboxError::InvalidPolicy("mount missing `destination`".into())
                    })?
                    .to_string();
                let typ = mo
                    .get("type")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let source = mo
                    .get("source")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut options = Vec::new();
                if let Some(opts) = mo.get("options").and_then(JsonValue::as_array) {
                    for o in opts {
                        if let Some(s) = o.as_str() {
                            options.push(s.to_string());
                        }
                    }
                }
                mounts.push(OciMount {
                    destination,
                    typ,
                    source,
                    options,
                });
            }
        }

        let mut linux = OciLinux::default();
        if let Some(lo) = obj.get("linux").and_then(JsonValue::as_object) {
            if let Some(ns_arr) = lo.get("namespaces").and_then(JsonValue::as_array) {
                for item in ns_arr {
                    if let Some(no) = item.as_object()
                        && let Some(t) = no.get("type").and_then(JsonValue::as_str)
                    {
                        linux.namespaces.push(t.to_string());
                    }
                }
            }
            if let Some(res) = lo.get("resources").and_then(JsonValue::as_object) {
                if let Some(mem) = res.get("memory").and_then(JsonValue::as_object) {
                    linux.resources.memory_limit = mem
                        .get("limit")
                        .and_then(JsonValue::as_i64)
                        .and_then(|v| (v > 0).then_some(v as u64));
                }
                if let Some(pids) = res.get("pids").and_then(JsonValue::as_object) {
                    linux.resources.pids_limit = pids
                        .get("limit")
                        .and_then(JsonValue::as_i64)
                        .and_then(|v| u32::try_from(v).ok().filter(|&n| n > 0));
                }
                if let Some(cpu) = res.get("cpu").and_then(JsonValue::as_object) {
                    linux.resources.cpu_quota = cpu.get("quota").and_then(JsonValue::as_i64);
                    linux.resources.cpu_period = cpu.get("period").and_then(JsonValue::as_u64);
                }
            }
            if let Some(mp) = lo.get("maskedPaths").and_then(JsonValue::as_array) {
                for p in mp {
                    if let Some(s) = p.as_str() {
                        linux.masked_paths.push(s.to_string());
                    }
                }
            }
            if let Some(rp) = lo.get("readonlyPaths").and_then(JsonValue::as_array) {
                for p in rp {
                    if let Some(s) = p.as_str() {
                        linux.readonly_paths.push(s.to_string());
                    }
                }
            }
        }

        Ok(Self {
            oci_version,
            root,
            hostname,
            process,
            mounts,
            linux,
        })
    }

    /// Convert this OCI configuration into an `rsb-core` [`SandboxBuilder`].
    pub fn to_sandbox_builder(&self, bundle_dir: &Path) -> Result<SandboxBuilder, SandboxError> {
        if self.process.args.is_empty() {
            return Err(SandboxError::InvalidPolicy(
                "OCI config has empty process.args".into(),
            ));
        }

        let has_ns_list = !self.linux.namespaces.is_empty();
        let enable_ns = if has_ns_list {
            self.linux
                .namespaces
                .iter()
                .any(|t| matches!(t.as_str(), "user" | "pid" | "mount" | "uts" | "ipc"))
        } else {
            true
        };
        let isolate_net = if has_ns_list {
            self.linux.namespaces.iter().any(|t| t == "network")
        } else {
            true
        };
        let isolate_time = self.linux.namespaces.iter().any(|t| t == "time");

        let mut builder = Sandbox::builder(&self.process.args[0])
            .args(&self.process.args[1..])
            .namespaces(enable_ns)
            .allow_network(!isolate_net)
            .isolate_time(isolate_time)
            .landlock(landlock_abi_version().is_ok())
            .seccomp(true);

        for kv in &self.process.env {
            let Some((k, v)) = kv.split_once('=') else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "invalid OCI process.env entry '{kv}' (expected KEY=VAL)"
                )));
            };
            builder = builder.env(k, v);
        }
        if !self.process.cwd.is_empty() {
            builder = builder.cwd(&self.process.cwd);
        }
        if !self.hostname.is_empty() {
            builder = builder.hostname(&self.hostname);
        }

        let has_rootfs = !self.root.path.is_empty();
        let rootfs_host_path = if has_rootfs {
            let p = Path::new(&self.root.path);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                bundle_dir.join(p)
            };
            builder = builder.rootfs(&resolved);
            if self.root.readonly {
                builder = builder.ro("/");
            } else {
                builder = builder.rw("/");
            }
            Some(resolved)
        } else {
            builder = builder.allow_system_runtime();
            None
        };

        if let Some(mem) = self.linux.resources.memory_limit {
            builder = builder.memory_limit_bytes(mem);
        }
        if let Some(pids) = self.linux.resources.pids_limit {
            builder = builder.pids_limit(pids);
        }
        if let Some(quota) = self.linux.resources.cpu_quota
            && quota > 0
        {
            let period = self.linux.resources.cpu_period.unwrap_or(100_000).max(1);
            let pct = ((quota as u128 * 100) / period as u128).clamp(1, 1000) as u32;
            builder = builder.cpu_quota_percent(pct);
        }

        for r in &self.process.rlimits {
            match r.typ.as_str() {
                "RLIMIT_NOFILE" => builder = builder.rlimit_nofile(r.hard),
                "RLIMIT_FSIZE" => builder = builder.rlimit_fsize_bytes(r.hard),
                _ => {}
            }
        }

        for m in &self.mounts {
            let is_bind = m.typ == "bind" || m.options.iter().any(|o| o == "bind" || o == "rbind");
            if is_bind && !m.source.is_empty() && !m.destination.is_empty() {
                let src_p = Path::new(&m.source);
                let src = if src_p.is_absolute() {
                    src_p.to_path_buf()
                } else {
                    bundle_dir.join(src_p)
                };
                let ro = m.options.iter().any(|o| o == "ro");
                builder = builder.bind_mount(src, &m.destination, ro);
            } else if m.typ == "tmpfs" && m.destination == "/tmp" && enable_ns {
                let sz = parse_tmpfs_size_opt(&m.options).unwrap_or(64 * 1024 * 1024);
                builder = builder.isolated_tmp_bytes(sz);
            }
        }

        if enable_ns {
            for mp in &self.linux.masked_paths {
                let check = match rootfs_host_path {
                    Some(ref root) => {
                        let rel = Path::new(mp).strip_prefix("/").unwrap_or(Path::new(mp));
                        root.join(rel)
                    }
                    None => PathBuf::from(mp),
                };
                if check.exists() {
                    builder = builder.mask(mp);
                }
            }
        }
        if enable_ns {
            for rp in &self.linux.readonly_paths {
                let check = match rootfs_host_path {
                    Some(ref root) => {
                        let rel = Path::new(rp).strip_prefix("/").unwrap_or(Path::new(rp));
                        root.join(rel)
                    }
                    None => PathBuf::from(rp),
                };
                if check.exists() {
                    builder = builder.bind_mount(&check, rp, true);
                }
            }
        }

        Ok(builder)
    }
}

fn parse_tmpfs_size_opt(options: &[String]) -> Option<u64> {
    for opt in options {
        if let Some(raw) = opt.strip_prefix("size=") {
            let s = raw.trim();
            if let Some(num) = s.strip_suffix(['k', 'K']) {
                return num.parse::<u64>().ok().map(|v| v.saturating_mul(1024));
            }
            if let Some(num) = s.strip_suffix(['m', 'M']) {
                return num
                    .parse::<u64>()
                    .ok()
                    .map(|v| v.saturating_mul(1024 * 1024));
            }
            if let Some(num) = s.strip_suffix(['g', 'G']) {
                return num
                    .parse::<u64>()
                    .ok()
                    .map(|v| v.saturating_mul(1024 * 1024 * 1024));
            }
            return s.parse::<u64>().ok();
        }
    }
    None
}

/// Default state directory root (`$XDG_RUNTIME_DIR/rsb-oci` or `/tmp/rsb-oci-<uid>`).
pub fn default_oci_state_root() -> Result<PathBuf, SandboxError> {
    let uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
    let root = if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
        && PathBuf::from(&xdg).is_absolute()
    {
        PathBuf::from(xdg).join("rsb-oci")
    } else {
        std::env::temp_dir().join(format!("rsb-oci-{uid}"))
    };
    ensure_secure_dir(&root, uid)?;
    Ok(root)
}

fn ensure_secure_dir(path: &Path, uid: u32) -> Result<(), SandboxError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SandboxError::InvalidPolicy(format!(
                    "OCI state root '{}' is not a regular directory",
                    path.display()
                )));
            }
            if meta.uid() != uid || (meta.mode() & 0o077) != 0 {
                return Err(SandboxError::InvalidPolicy(format!(
                    "OCI state root '{}' has unsafe ownership/permissions",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            Ok(())
        }
        Err(e) => Err(SandboxError::Io(e)),
    }
}

fn validate_container_id(id: &str) -> Result<(), SandboxError> {
    if id.is_empty()
        || id.len() > 64
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "invalid OCI container ID '{id}'"
        )));
    }
    Ok(())
}

/// Create an OCI container in `state_root/<id>` without starting its entrypoint yet.
pub fn oci_create(
    state_root: &Path,
    id: &str,
    bundle_dir: &Path,
) -> Result<OciState, SandboxError> {
    validate_container_id(id)?;
    let uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
    if let Some(parent) = state_root.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    ensure_secure_dir(state_root, uid)?;

    let canonical_bundle = fs::canonicalize(bundle_dir).map_err(|e| {
        SandboxError::InvalidPolicy(format!(
            "cannot resolve OCI bundle '{}': {e}",
            bundle_dir.display()
        ))
    })?;
    let cfg = OciConfig::from_bundle(&canonical_bundle)?;
    let _prepared = cfg.to_sandbox_builder(&canonical_bundle)?.prepare()?;

    let cdir = state_root.join(id);
    if cdir.exists() {
        return Err(SandboxError::InvalidPolicy(format!(
            "OCI container '{id}' already exists"
        )));
    }
    fs::DirBuilder::new().mode(0o700).create(&cdir)?;

    let state = OciState {
        oci_version: cfg.oci_version,
        id: id.to_string(),
        status: OciStatus::Created,
        pid: None,
        pid_start_time: None,
        bundle: canonical_bundle.to_string_lossy().into_owned(),
    };
    if let Err(e) = fs::write(cdir.join("state.json"), state.to_json()) {
        let _ = fs::remove_dir_all(&cdir);
        return Err(SandboxError::Io(e));
    }
    Ok(state)
}

/// Start a previously created OCI container in detached mode.
pub fn oci_start(state_root: &Path, id: &str) -> Result<OciState, SandboxError> {
    validate_container_id(id)?;
    let cdir = state_root.join(id);
    let state_path = cdir.join("state.json");
    let raw = fs::read_to_string(&state_path)
        .map_err(|e| SandboxError::InvalidPolicy(format!("OCI container '{id}' not found: {e}")))?;
    let mut state = OciState::from_json(&raw)?;
    if state.status != OciStatus::Created {
        return Err(SandboxError::InvalidPolicy(format!(
            "OCI container '{id}' is '{}', expected 'created'",
            state.status.as_str()
        )));
    }

    let bundle_dir = PathBuf::from(&state.bundle);
    let cfg = OciConfig::from_bundle(&bundle_dir)?;
    let prepared = cfg
        .to_sandbox_builder(&bundle_dir)?
        .pdeathsig(false)
        .prepare()?;
    let (pid, cgroup_path) = prepared.spawn_detached()?;
    if let Some(ref cg_path) = cgroup_path {
        let _ = fs::write(
            cdir.join("cgroup.path"),
            cg_path.to_string_lossy().as_bytes(),
        );
    }
    state.status = OciStatus::Running;
    state.pid = Some(pid);
    state.pid_start_time = read_pid_start_time(pid);
    if let Err(e) = fs::write(&state_path, state.to_json()) {
        for target_pid in resolve_workload_pids(pid) {
            let _ = unsafe { syscall2(SYS_KILL, target_pid as isize as usize, 9) };
        }
        let _ = unsafe { syscall2(SYS_KILL, pid as isize as usize, 9) };
        if let Some(ref cg_path) = cgroup_path {
            let _ = fs::write(cg_path.join("cgroup.kill"), b"1\n");
            let _ = fs::remove_dir(cg_path);
        }
        return Err(SandboxError::Io(e));
    }
    Ok(state)
}

/// Query the live status of an OCI container (`created`, `running`, `paused`, or `stopped`).
pub fn oci_state(state_root: &Path, id: &str) -> Result<OciState, SandboxError> {
    validate_container_id(id)?;
    let cdir = state_root.join(id);
    let state_path = cdir.join("state.json");
    let raw = fs::read_to_string(&state_path)
        .map_err(|e| SandboxError::InvalidPolicy(format!("OCI container '{id}' not found: {e}")))?;
    let mut state = OciState::from_json(&raw)?;
    if matches!(state.status, OciStatus::Running | OciStatus::Paused)
        && let Some(pid) = state.pid
        && !is_pid_alive(pid, state.pid_start_time)
    {
        state.status = OciStatus::Stopped;
        state.pid = None;
        state.pid_start_time = None;
        let _ = fs::write(&state_path, state.to_json());
    }
    Ok(state)
}

/// Pause all processes inside a running OCI container (`cgroup.freeze` or `SIGSTOP` fallback).
pub fn oci_pause(state_root: &Path, id: &str) -> Result<OciState, SandboxError> {
    let mut state = oci_state(state_root, id)?;
    if state.status != OciStatus::Running {
        return Err(SandboxError::InvalidPolicy(format!(
            "cannot pause OCI container '{id}' in status '{}'",
            state.status.as_str()
        )));
    }
    let cdir = state_root.join(id);
    let state_path = cdir.join("state.json");
    let froze_via_cgroup = if let Ok(cg_raw) = fs::read_to_string(cdir.join("cgroup.path")) {
        let cg_dir = PathBuf::from(cg_raw.trim());
        freeze_cgroup_dir(&cg_dir).is_ok()
    } else {
        false
    };
    if !froze_via_cgroup {
        let Some(pid) = state.pid else {
            return Err(SandboxError::InvalidPolicy(format!(
                "OCI container '{id}' has no active PID"
            )));
        };
        const SIGSTOP: usize = 19;
        let targets = resolve_workload_pids(pid);
        let mut last_err = None;
        let mut delivered = false;
        for tpid in targets {
            let ret = unsafe { syscall2(SYS_KILL, tpid as isize as usize, SIGSTOP) };
            match RawErrno::from_raw_ret(ret) {
                Ok(_) => delivered = true,
                Err(e) => last_err = Some(e),
            }
        }
        if !delivered && let Some(errno) = last_err {
            return Err(SandboxError::Syscall {
                stage: "oci.pause",
                errno,
            });
        }
    }
    state.status = OciStatus::Paused;
    fs::write(&state_path, state.to_json())?;
    Ok(state)
}

/// Resume a paused OCI container (`cgroup.freeze = 0` or `SIGCONT` fallback).
pub fn oci_resume(state_root: &Path, id: &str) -> Result<OciState, SandboxError> {
    let mut state = oci_state(state_root, id)?;
    if state.status != OciStatus::Paused {
        return Err(SandboxError::InvalidPolicy(format!(
            "cannot resume OCI container '{id}' in status '{}'",
            state.status.as_str()
        )));
    }
    let cdir = state_root.join(id);
    let state_path = cdir.join("state.json");
    let thawed_via_cgroup = if let Ok(cg_raw) = fs::read_to_string(cdir.join("cgroup.path")) {
        let cg_dir = PathBuf::from(cg_raw.trim());
        thaw_cgroup_dir(&cg_dir).is_ok()
    } else {
        false
    };
    if !thawed_via_cgroup && let Some(pid) = state.pid {
        const SIGCONT: usize = 18;
        let targets = resolve_workload_pids(pid);
        let mut last_err = None;
        let mut delivered = false;
        for tpid in targets {
            let ret = unsafe { syscall2(SYS_KILL, tpid as isize as usize, SIGCONT) };
            match RawErrno::from_raw_ret(ret) {
                Ok(_) => delivered = true,
                Err(e) => last_err = Some(e),
            }
        }
        if !delivered && let Some(errno) = last_err {
            return Err(SandboxError::Syscall {
                stage: "oci.resume",
                errno,
            });
        }
    }
    state.status = OciStatus::Running;
    fs::write(&state_path, state.to_json())?;
    Ok(state)
}

/// Send signal `signal` to a running or paused OCI container.
pub fn oci_kill(state_root: &Path, id: &str, signal: i32) -> Result<(), SandboxError> {
    let state = oci_state(state_root, id)?;
    if !matches!(state.status, OciStatus::Running | OciStatus::Paused) {
        return Err(SandboxError::InvalidPolicy(format!(
            "OCI container '{id}' is not running (status={})",
            state.status.as_str()
        )));
    }
    let Some(pid) = state.pid else {
        return Err(SandboxError::InvalidPolicy(format!(
            "OCI container '{id}' has no active PID"
        )));
    };
    // Target workload child processes first (when PID 1 is mini-init) and also PID itself.
    let mut targets = resolve_workload_pids(pid);
    if !targets.contains(&pid) {
        targets.push(pid);
    }
    let mut last_err = None;
    let mut delivered = false;
    for tpid in targets {
        let ret = unsafe { syscall2(SYS_KILL, tpid as isize as usize, signal as isize as usize) };
        match RawErrno::from_raw_ret(ret) {
            Ok(_) => delivered = true,
            Err(e) => last_err = Some(e),
        }
    }
    if !delivered && let Some(errno) = last_err {
        return Err(SandboxError::Syscall {
            stage: "oci.kill",
            errno,
        });
    }
    let _ = is_pid_alive(pid, state.pid_start_time);
    Ok(())
}

/// Delete an OCI container state directory (requires `force = true` if still running or paused).
pub fn oci_delete(state_root: &Path, id: &str, force: bool) -> Result<(), SandboxError> {
    let state = oci_state(state_root, id)?;
    let cdir = state_root.join(id);
    if matches!(state.status, OciStatus::Running | OciStatus::Paused) {
        if !force {
            return Err(SandboxError::InvalidPolicy(format!(
                "cannot delete active OCI container '{id}' without --force"
            )));
        }
        if let Some(pid) = state.pid {
            for tpid in resolve_workload_pids(pid) {
                let _ = unsafe { syscall2(SYS_KILL, tpid as isize as usize, 9) };
            }
            let _ = unsafe { syscall2(SYS_KILL, pid as isize as usize, 9) };
            for _ in 0..20 {
                if !is_pid_alive(pid, state.pid_start_time) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
    if let Ok(cg_raw) = fs::read_to_string(cdir.join("cgroup.path")) {
        let cg_dir = PathBuf::from(cg_raw.trim());
        let _ = thaw_cgroup_dir(&cg_dir);
        let _ = fs::write(cg_dir.join("cgroup.kill"), b"1\n");
        let events_path = cg_dir.join("cgroup.events");
        for _ in 0..40 {
            if let Ok(ev) = fs::read_to_string(&events_path)
                && ev.lines().any(|l| l.trim() == "populated 0")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = fs::remove_dir(&cg_dir);
    }
    fs::remove_dir_all(&cdir)?;
    Ok(())
}

/// Convenience `oci run`: creates and executes an OCI bundle synchronously, then cleans up.
pub fn oci_run(
    state_root: &Path,
    id: &str,
    bundle_dir: &Path,
) -> Result<ExecutionReport, SandboxError> {
    validate_container_id(id)?;
    let uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
    if let Some(parent) = state_root.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    ensure_secure_dir(state_root, uid)?;

    let canonical_bundle = fs::canonicalize(bundle_dir).map_err(|e| {
        SandboxError::InvalidPolicy(format!(
            "cannot resolve OCI bundle '{}': {e}",
            bundle_dir.display()
        ))
    })?;
    let cfg = OciConfig::from_bundle(&canonical_bundle)?;
    let cdir = state_root.join(id);
    if cdir.exists() {
        return Err(SandboxError::InvalidPolicy(format!(
            "OCI container '{id}' already exists"
        )));
    }
    fs::DirBuilder::new().mode(0o700).create(&cdir)?;
    let res = cfg.to_sandbox_builder(&canonical_bundle)?.run();
    let _ = fs::remove_dir_all(&cdir);
    res
}

fn read_pid_start_time(pid: i32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after_comm) = stat.rsplit_once(") ")?;
    // Field 3 (state) is index 0 in `after_comm`; field 22 (starttime) is index 19.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn resolve_workload_pids(pid: i32) -> Vec<i32> {
    let path = format!("/proc/{pid}/task/{pid}/children");
    if let Ok(raw) = fs::read_to_string(path) {
        let children: Vec<i32> = raw
            .split_whitespace()
            .filter_map(|t| t.parse::<i32>().ok())
            .filter(|&p| p > 0)
            .collect();
        if !children.is_empty() {
            return children;
        }
    }
    vec![pid]
}

fn is_pid_alive(pid: i32, expected_start_time: Option<u64>) -> bool {
    if pid <= 0 {
        return false;
    }
    if let Some(raw_pid) = Pid::from_raw(pid) {
        let _ = waitpid(Some(raw_pid), WaitOptions::NOHANG);
    }
    let stat_path = format!("/proc/{pid}/stat");
    if let Ok(stat) = fs::read_to_string(&stat_path)
        && let Some((_, after_comm)) = stat.rsplit_once(") ")
    {
        if let Some(expected) = expected_start_time
            && let Some(actual) = after_comm
                .split_whitespace()
                .nth(19)
                .and_then(|s| s.parse::<u64>().ok())
            && actual != expected
        {
            return false; // PID was recycled
        }
        if let Some(state_ch) = after_comm.chars().next() {
            return !matches!(state_ch, 'Z' | 'X');
        }
    }
    // Only treat EPERM (1) or ESRCH (3) conservatively: if /proc/<pid>/stat failed,
    // kill(pid, 0) returning Ok means alive, while EPERM cannot prove ownership.
    let ret = unsafe { syscall2(SYS_KILL, pid as isize as usize, 0) };
    RawErrno::from_raw_ret(ret).is_ok()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) if n.is_finite() => Some(*n as i64),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if n.is_finite() && *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &str) -> Result<JsonValue, SandboxError> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(SandboxError::InvalidPolicy(
            "unexpected trailing characters in JSON".into(),
        ));
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, SandboxError> {
        if depth > MAX_JSON_DEPTH {
            return Err(SandboxError::InvalidPolicy(
                "JSON nesting depth exceeds maximum".into(),
            ));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(SandboxError::InvalidPolicy("unexpected end of JSON".into()));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_lit(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false").map(|()| JsonValue::Bool(false)),
            b'n' => self.expect_lit(b"null").map(|()| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(SandboxError::InvalidPolicy(format!(
                "unexpected byte 0x{other:02x} at JSON offset {}",
                self.pos
            ))),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), SandboxError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(SandboxError::InvalidPolicy(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, SandboxError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(SandboxError::InvalidPolicy(format!(
                    "expected string key in JSON object at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(SandboxError::InvalidPolicy(format!(
                    "expected ':' after JSON key at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "expected ',' or '}}' in JSON object at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, SandboxError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            arr.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "expected ',' or ']' in JSON array at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Array(arr))
    }

    fn parse_string(&mut self) -> Result<String, SandboxError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(SandboxError::InvalidPolicy(
                        "unterminated JSON escape".into(),
                    ));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    SandboxError::InvalidPolicy("invalid UTF-16 surrogate".into())
                                })?;
                                out.push(ch);
                                continue;
                            }
                            return Err(SandboxError::InvalidPolicy(
                                "invalid UTF-16 surrogate pair in JSON".into(),
                            ));
                        }
                        let ch = char::from_u32(code as u32).ok_or_else(|| {
                            SandboxError::InvalidPolicy("invalid \\uXXXX codepoint".into())
                        })?;
                        out.push(ch);
                    }
                    _ => {
                        return Err(SandboxError::InvalidPolicy(
                            "invalid JSON string escape".into(),
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(SandboxError::InvalidPolicy(
                    "unescaped control character in JSON string".into(),
                ));
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                    SandboxError::InvalidPolicy("invalid UTF-8 in JSON string".into())
                })?;
                let ch = s.chars().next().ok_or_else(|| {
                    SandboxError::InvalidPolicy("unexpected end of JSON string".into())
                })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(SandboxError::InvalidPolicy(
            "unterminated JSON string".into(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, SandboxError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| SandboxError::InvalidPolicy("truncated \\uXXXX escape".into()))?;
        let s = std::str::from_utf8(slice)
            .map_err(|_| SandboxError::InvalidPolicy("invalid \\uXXXX escape".into()))?;
        self.pos += 4;
        u16::from_str_radix(s, 16)
            .map_err(|_| SandboxError::InvalidPolicy("invalid hex in \\uXXXX".into()))
    }

    fn parse_number(&mut self) -> Result<f64, SandboxError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SandboxError::InvalidPolicy("invalid JSON number".into()))?;
        s.parse::<f64>()
            .map_err(|_| SandboxError::InvalidPolicy(format!("invalid JSON number '{s}'")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp_oci_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "rsb-oci-test-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn oci_config_parses_standard_spec_json() {
        let json = r#"{
            "ociVersion": "1.0.2",
            "hostname": "agent-box",
            "process": {
                "args": ["/bin/sh", "-c", "echo ok"],
                "env": ["PATH=/bin:/usr/bin", "FOO=bar=baz"],
                "cwd": "/tmp",
                "rlimits": [{"type": "RLIMIT_NOFILE", "soft": 128, "hard": 256}]
            },
            "mounts": [
                {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["size=8m"]}
            ],
            "linux": {
                "namespaces": [{"type": "pid"}, {"type": "mount"}, {"type": "user"}, {"type": "network"}],
                "resources": {
                    "memory": {"limit": 134217728},
                    "pids": {"limit": 32},
                    "cpu": {"quota": 50000, "period": 100000}
                }
            }
        }"#;
        let cfg = OciConfig::from_json(json).expect("parse OCI config.json");
        assert_eq!(cfg.hostname, "agent-box");
        assert_eq!(cfg.process.args, vec!["/bin/sh", "-c", "echo ok"]);
        assert_eq!(cfg.process.cwd, "/tmp");
        assert_eq!(cfg.linux.resources.memory_limit, Some(134_217_728));
        assert_eq!(cfg.linux.resources.pids_limit, Some(32));
        let builder = cfg.to_sandbox_builder(Path::new("/tmp")).expect("build");
        let _prepared = builder.prepare().expect("prepare OCI sandbox");
    }

    #[test]
    fn oci_lifecycle_create_start_state_kill_delete() {
        let base = temp_oci_dir("lifecycle");
        let state_root = base.join("state");
        let bundle = base.join("bundle");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            bundle.join("config.json"),
            r#"{
                "ociVersion": "1.0.2",
                "process": { "args": ["/bin/sleep", "30"], "cwd": "/tmp" },
                "linux": { "namespaces": [{"type": "network"}] }
            }"#,
        )
        .unwrap();

        let st1 = oci_create(&state_root, "ctr-1", &bundle).expect("oci_create");
        assert_eq!(st1.status, OciStatus::Created);
        assert!(st1.to_json().contains("\"status\":\"created\""));

        let st2 = oci_start(&state_root, "ctr-1").expect("oci_start");
        assert_eq!(st2.status, OciStatus::Running);
        let pid = st2.pid.expect("running pid");
        assert!(pid > 0);

        let st3 = oci_state(&state_root, "ctr-1").expect("oci_state running");
        assert_eq!(st3.status, OciStatus::Running);

        oci_kill(&state_root, "ctr-1", 9).expect("oci_kill SIGKILL");
        for _ in 0..40 {
            let st = oci_state(&state_root, "ctr-1").expect("poll stopped");
            if st.status == OciStatus::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let st4 = oci_state(&state_root, "ctr-1").expect("oci_state stopped");
        assert_eq!(st4.status, OciStatus::Stopped);

        oci_delete(&state_root, "ctr-1", false).expect("oci_delete");
        assert!(!state_root.join("ctr-1").exists());
        let _ = fs::remove_dir_all(&base);
    }
}

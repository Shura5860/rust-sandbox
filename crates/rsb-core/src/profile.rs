//! Zero-dependency `sandbox.toml` declarative profile parser and serializer.
//!
//! Example `sandbox.toml`:
//! ```toml
//! [isolation]
//! namespaces = true
//! landlock = true
//! seccomp = true
//! allow_network = false
//! auto_system_runtime = true
//!
//! [limits]
//! memory_mb = 256
//! pids = 32
//! cpu_pct = 50
//! timeout_ms = 5000
//!
//! [filesystem]
//! ro = ["/etc/ssl"]
//! ro_data = ["/etc/hosts"]
//! rw = ["./work"]
//! ephemeral_cow = ["./work"]
//! ```

use crate::error::SandboxError;
use crate::policy::{BindMount, GpuPassthrough, SandboxBuilder};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Current supported `sandbox.toml` schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Declarative sandbox profile backed by `sandbox.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxProfile {
    pub schema_version: u32,
    pub namespaces: bool,
    pub landlock: bool,
    pub seccomp: bool,
    pub allow_network: bool,
    pub auto_system_runtime: bool,
    pub isolate_time: bool,
    pub gpu: GpuPassthrough,
    pub hostname: Option<String>,
    pub memory_mb: Option<u64>,
    pub pids: Option<u32>,
    pub cpu_pct: Option<u32>,
    pub fsize_mb: Option<u64>,
    pub cow_size_mb: Option<u64>,
    pub isolated_tmp_mb: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub ro: Vec<PathBuf>,
    pub ro_data: Vec<PathBuf>,
    pub rw: Vec<PathBuf>,
    pub ephemeral_cow: Vec<PathBuf>,
    pub bind: Vec<String>,
    pub mask: Vec<PathBuf>,
    pub rootfs: Option<PathBuf>,
    pub allow_domains: Vec<String>,
    pub allow_cidrs: Vec<String>,
    pub inject_headers: Vec<String>,
    pub port_forwards: Vec<String>,
    pub transparent_tap: bool,
    pub max_egress_bps: Option<u64>,
    pub max_ingress_bps: Option<u64>,
    /// Optional strict Seccomp-BPF syscall allowlist (from `rsb learn --strict`).
    pub allow_syscalls: Option<Vec<u32>>,
}

impl Default for SandboxProfile {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            namespaces: true,
            landlock: true,
            seccomp: true,
            allow_network: false,
            auto_system_runtime: true,
            isolate_time: false,
            gpu: GpuPassthrough::None,
            hostname: Some("rsb".to_string()),
            memory_mb: None,
            pids: None,
            cpu_pct: None,
            fsize_mb: None,
            cow_size_mb: None,
            isolated_tmp_mb: None,
            timeout_ms: None,
            ro: Vec::new(),
            ro_data: Vec::new(),
            rw: Vec::new(),
            ephemeral_cow: Vec::new(),
            bind: Vec::new(),
            mask: Vec::new(),
            rootfs: None,
            allow_domains: Vec::new(),
            allow_cidrs: Vec::new(),
            inject_headers: Vec::new(),
            port_forwards: Vec::new(),
            transparent_tap: false,
            max_egress_bps: None,
            max_ingress_bps: None,
            allow_syscalls: None,
        }
    }
}

impl SandboxProfile {
    /// Return a built-in security preset profile (`python-ai`, `node-build`, `strict-offline`).
    pub fn preset(name: &str) -> Result<Self, SandboxError> {
        match name {
            "python-ai" => Ok(Self {
                namespaces: true,
                landlock: true,
                seccomp: true,
                allow_network: false,
                auto_system_runtime: true,
                memory_mb: Some(512),
                pids: Some(64),
                timeout_ms: Some(10_000),
                ..Default::default()
            }),
            "node-build" => Ok(Self {
                namespaces: true,
                landlock: true,
                seccomp: true,
                allow_network: false,
                auto_system_runtime: true,
                memory_mb: Some(1024),
                pids: Some(128),
                timeout_ms: Some(30_000),
                ..Default::default()
            }),
            "strict-offline" => Ok(Self {
                namespaces: true,
                landlock: true,
                seccomp: true,
                allow_network: false,
                auto_system_runtime: true,
                memory_mb: Some(256),
                pids: Some(32),
                timeout_ms: Some(5_000),
                ..Default::default()
            }),
            other => Err(SandboxError::InvalidPolicy(format!(
                "unknown preset '{other}' (available: python-ai, node-build, strict-offline)"
            ))),
        }
    }

    /// Load and parse a `sandbox.toml` profile from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let content = std::fs::read_to_string(path.as_ref())?;
        Self::from_toml(&content)
    }

    /// Parse a `sandbox.toml` string without external dependencies (supports multiline arrays
    /// and both basic `"..."` and literal `'...'` strings).
    pub fn from_toml(input: &str) -> Result<Self, SandboxError> {
        let mut profile = Self::default();
        let mut section = String::new();
        let mut seen_sections = std::collections::BTreeSet::new();
        let mut seen_keys = std::collections::BTreeSet::new();
        let mut seccomp_mode: Option<String> = None;

        // Pre-join multiline `[...]` arrays while preserving starting line numbers.
        let mut logical_lines: Vec<(usize, String)> = Vec::new();
        let mut acc: Option<(usize, String)> = None;
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let cleaned = strip_comment(raw_line).trim();
            if cleaned.is_empty() {
                continue;
            }
            if let Some((start_no, mut buf)) = acc.take() {
                buf.push(' ');
                buf.push_str(cleaned);
                if has_balanced_array(&buf) {
                    logical_lines.push((start_no, buf));
                } else {
                    acc = Some((start_no, buf));
                }
            } else if let Some((_, rhs)) = cleaned.split_once('=')
                && rhs.trim_start().starts_with('[')
                && !has_balanced_array(cleaned)
            {
                acc = Some((line_no, cleaned.to_string()));
            } else {
                logical_lines.push((line_no, cleaned.to_string()));
            }
        }
        if let Some((start_no, _)) = acc {
            return Err(SandboxError::InvalidPolicy(format!(
                "sandbox.toml line {start_no}: unterminated multiline array `[...]`"
            )));
        }

        for (line_no, line) in logical_lines {
            let line = line.as_str();

            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].trim();
                if !matches!(
                    sec,
                    "isolation" | "limits" | "filesystem" | "network" | "seccomp"
                ) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "sandbox.toml line {line_no}: unknown section `[{sec}]`"
                    )));
                }
                if !seen_sections.insert(sec.to_string()) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "sandbox.toml line {line_no}: duplicate section `[{sec}]`"
                    )));
                }
                section = sec.to_string();
                continue;
            }

            let Some((k, v)) = line.split_once('=') else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "sandbox.toml line {line_no}: expected `key = value`"
                )));
            };
            let key = k.trim();
            let val = v.trim();
            if !seen_keys.insert((section.clone(), key.to_string())) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "sandbox.toml line {line_no}: duplicate key `{section}.{key}`"
                )));
            }

            match (section.as_str(), key) {
                ("", "schema_version") => {
                    let v = parse_u32(val, line_no)?;
                    if v != CURRENT_SCHEMA_VERSION {
                        return Err(SandboxError::InvalidPolicy(format!(
                            "sandbox.toml line {line_no}: unsupported schema_version {v} (expected {CURRENT_SCHEMA_VERSION})"
                        )));
                    }
                    profile.schema_version = v;
                }
                ("isolation", "namespaces") => profile.namespaces = parse_bool(val, line_no)?,
                ("isolation", "landlock") => profile.landlock = parse_bool(val, line_no)?,
                ("isolation", "seccomp") => profile.seccomp = parse_bool(val, line_no)?,
                ("isolation", "allow_network") => profile.allow_network = parse_bool(val, line_no)?,
                ("isolation", "auto_system_runtime") => {
                    profile.auto_system_runtime = parse_bool(val, line_no)?
                }
                ("isolation", "isolate_time") => profile.isolate_time = parse_bool(val, line_no)?,
                ("isolation", "gpu") => {
                    profile.gpu = GpuPassthrough::parse(&parse_string(val, line_no)?)?;
                }
                ("isolation", "hostname") => {
                    let h = parse_string(val, line_no)?;
                    profile.hostname = if h.is_empty() { None } else { Some(h) };
                }
                ("limits", "memory_mb") => profile.memory_mb = Some(parse_u64(val, line_no)?),
                ("limits", "pids") => profile.pids = Some(parse_u32(val, line_no)?),
                ("limits", "cpu_pct") => profile.cpu_pct = Some(parse_u32(val, line_no)?),
                ("limits", "fsize_mb") => profile.fsize_mb = Some(parse_u64(val, line_no)?),
                ("limits", "cow_size_mb") => profile.cow_size_mb = Some(parse_u64(val, line_no)?),
                ("limits", "isolated_tmp_mb") => {
                    profile.isolated_tmp_mb = Some(parse_u64(val, line_no)?)
                }
                ("limits", "timeout_ms") => profile.timeout_ms = Some(parse_u64(val, line_no)?),
                ("filesystem", "ro") => profile.ro = parse_path_array(val, line_no)?,
                ("filesystem", "ro_data") => profile.ro_data = parse_path_array(val, line_no)?,
                ("filesystem", "rw") => profile.rw = parse_path_array(val, line_no)?,
                ("filesystem", "ephemeral_cow") => {
                    profile.ephemeral_cow = parse_path_array(val, line_no)?
                }
                ("filesystem", "bind") => {
                    let specs: Vec<String> = parse_path_array(val, line_no)?
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                    for spec in &specs {
                        parse_bind_spec(spec)?;
                    }
                    profile.bind = specs;
                }
                ("filesystem", "mask") => profile.mask = parse_path_array(val, line_no)?,
                ("filesystem", "rootfs") => {
                    profile.rootfs = Some(PathBuf::from(parse_string(val, line_no)?))
                }
                ("network", "allow_domains") => {
                    profile.allow_domains = parse_path_array(val, line_no)?
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                }
                ("network", "allow_cidrs") => {
                    profile.allow_cidrs = parse_path_array(val, line_no)?
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                }
                ("network", "inject_headers") => {
                    let specs: Vec<String> = parse_path_array(val, line_no)?
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                    for spec in &specs {
                        parse_inject_header_spec(spec)?;
                    }
                    profile.inject_headers = specs;
                }
                ("network", "port_forwards") => {
                    let specs: Vec<String> = parse_path_array(val, line_no)?
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                    for spec in &specs {
                        parse_port_forward_spec(spec)?;
                    }
                    profile.port_forwards = specs;
                }
                ("network", "transparent_tap") => {
                    profile.transparent_tap = parse_bool(val, line_no)?;
                }
                ("network", "max_egress_bps") => {
                    profile.max_egress_bps = Some(parse_u64(val, line_no)?);
                }
                ("network", "max_ingress_bps") => {
                    profile.max_ingress_bps = Some(parse_u64(val, line_no)?);
                }
                ("seccomp", "mode") => {
                    let mode = parse_string(val, line_no)?;
                    if mode != "allowlist" && mode != "denylist" {
                        return Err(SandboxError::InvalidPolicy(format!(
                            "sandbox.toml line {line_no}: seccomp.mode must be `allowlist` or `denylist`"
                        )));
                    }
                    seccomp_mode = Some(mode);
                }
                ("seccomp", "allow_syscalls") => {
                    profile.allow_syscalls = Some(parse_u32_array(val, line_no)?);
                }
                (sec, unknown) => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "sandbox.toml line {line_no}: unknown key `{sec}.{unknown}`"
                    )));
                }
            }
        }

        if let Some(mode) = seccomp_mode {
            if mode == "allowlist" && profile.allow_syscalls.is_none() {
                return Err(SandboxError::InvalidPolicy(
                    "sandbox.toml: seccomp.mode = \"allowlist\" requires `allow_syscalls`".into(),
                ));
            }
            if mode == "denylist" && profile.allow_syscalls.is_some() {
                return Err(SandboxError::InvalidPolicy(
                    "sandbox.toml: seccomp.mode = \"denylist\" cannot be combined with `allow_syscalls`".into(),
                ));
            }
        }

        Ok(profile)
    }

    /// Serialize this profile to a clean, human-readable `sandbox.toml` string.
    pub fn to_toml(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# rust-sandbox security profile\n");
        out.push_str(&format!("schema_version = {}\n\n", self.schema_version));
        out.push_str("[isolation]\n");
        out.push_str(&format!("namespaces = {}\n", self.namespaces));
        out.push_str(&format!("landlock = {}\n", self.landlock));
        out.push_str(&format!("seccomp = {}\n", self.seccomp));
        out.push_str(&format!("allow_network = {}\n", self.allow_network));
        out.push_str(&format!(
            "auto_system_runtime = {}\n",
            self.auto_system_runtime
        ));
        if self.isolate_time {
            out.push_str("isolate_time = true\n");
        }
        if self.gpu != GpuPassthrough::None {
            out.push_str(&format!("gpu = \"{}\"\n", self.gpu.as_str()));
        }
        match &self.hostname {
            Some(h) => out.push_str(&format!("hostname = \"{}\"\n", escape_toml_str(h))),
            None => out.push_str("hostname = \"\"\n"),
        }

        if self.memory_mb.is_some()
            || self.pids.is_some()
            || self.cpu_pct.is_some()
            || self.fsize_mb.is_some()
            || self.cow_size_mb.is_some()
            || self.isolated_tmp_mb.is_some()
            || self.timeout_ms.is_some()
        {
            out.push_str("\n[limits]\n");
            if let Some(m) = self.memory_mb {
                out.push_str(&format!("memory_mb = {m}\n"));
            }
            if let Some(p) = self.pids {
                out.push_str(&format!("pids = {p}\n"));
            }
            if let Some(c) = self.cpu_pct {
                out.push_str(&format!("cpu_pct = {c}\n"));
            }
            if let Some(f) = self.fsize_mb {
                out.push_str(&format!("fsize_mb = {f}\n"));
            }
            if let Some(cs) = self.cow_size_mb {
                out.push_str(&format!("cow_size_mb = {cs}\n"));
            }
            if let Some(it) = self.isolated_tmp_mb {
                out.push_str(&format!("isolated_tmp_mb = {it}\n"));
            }
            if let Some(t) = self.timeout_ms {
                out.push_str(&format!("timeout_ms = {t}\n"));
            }
        }

        out.push_str("\n[filesystem]\n");
        out.push_str(&format!("ro = {}\n", format_path_array(&self.ro)));
        out.push_str(&format!("ro_data = {}\n", format_path_array(&self.ro_data)));
        out.push_str(&format!("rw = {}\n", format_path_array(&self.rw)));
        if !self.ephemeral_cow.is_empty() {
            out.push_str(&format!(
                "ephemeral_cow = {}\n",
                format_path_array(&self.ephemeral_cow)
            ));
        }
        if !self.bind.is_empty() {
            let bind_paths: Vec<PathBuf> = self.bind.iter().map(PathBuf::from).collect();
            out.push_str(&format!("bind = {}\n", format_path_array(&bind_paths)));
        }
        if !self.mask.is_empty() {
            out.push_str(&format!("mask = {}\n", format_path_array(&self.mask)));
        }
        if let Some(ref root) = self.rootfs {
            out.push_str(&format!(
                "rootfs = \"{}\"\n",
                escape_toml_str(&root.to_string_lossy())
            ));
        }
        if !self.allow_domains.is_empty()
            || !self.allow_cidrs.is_empty()
            || !self.inject_headers.is_empty()
            || !self.port_forwards.is_empty()
            || self.transparent_tap
            || self.max_egress_bps.is_some()
            || self.max_ingress_bps.is_some()
        {
            out.push_str("\n[network]\n");
            let dom_paths: Vec<PathBuf> = self.allow_domains.iter().map(PathBuf::from).collect();
            let cidr_paths: Vec<PathBuf> = self.allow_cidrs.iter().map(PathBuf::from).collect();
            out.push_str(&format!(
                "allow_domains = {}\n",
                format_path_array(&dom_paths)
            ));
            out.push_str(&format!(
                "allow_cidrs = {}\n",
                format_path_array(&cidr_paths)
            ));
            if !self.inject_headers.is_empty() {
                let inj_paths: Vec<PathBuf> =
                    self.inject_headers.iter().map(PathBuf::from).collect();
                out.push_str(&format!(
                    "inject_headers = {}\n",
                    format_path_array(&inj_paths)
                ));
            }
            if !self.port_forwards.is_empty() {
                let pf_paths: Vec<PathBuf> = self.port_forwards.iter().map(PathBuf::from).collect();
                out.push_str(&format!(
                    "port_forwards = {}\n",
                    format_path_array(&pf_paths)
                ));
            }
            out.push_str(&format!("transparent_tap = {}\n", self.transparent_tap));
            if let Some(bps) = self.max_egress_bps {
                out.push_str(&format!("max_egress_bps = {bps}\n"));
            }
            if let Some(bps) = self.max_ingress_bps {
                out.push_str(&format!("max_ingress_bps = {bps}\n"));
            }
        }
        if let Some(ref allow) = self.allow_syscalls {
            out.push_str("\n[seccomp]\n");
            out.push_str("mode = \"allowlist\"\n");
            out.push_str(&format!("allow_syscalls = {}\n", format_u32_array(allow)));
        }
        out
    }

    /// Merge another `SandboxProfile` into `self` by taking the union of observed
    /// filesystem paths, network allowlists, and `allow_syscalls`.
    ///
    /// Useful with `rsb learn --merge` to combine multiple runs (e.g. happy path +
    /// failure path + test suite) into a single `sandbox.toml` profile.
    pub fn merge(&mut self, other: &SandboxProfile) {
        self.allow_network |= other.allow_network;
        self.transparent_tap |= other.transparent_tap;
        self.isolate_time |= other.isolate_time;
        if self.gpu == GpuPassthrough::None {
            self.gpu = other.gpu;
        } else if other.gpu != GpuPassthrough::None && self.gpu != other.gpu {
            self.gpu = GpuPassthrough::All;
        }
        if self.hostname.is_none() {
            self.hostname = other.hostname.clone();
        }
        if self.memory_mb.is_none() {
            self.memory_mb = other.memory_mb;
        }
        if self.pids.is_none() {
            self.pids = other.pids;
        }
        if self.cpu_pct.is_none() {
            self.cpu_pct = other.cpu_pct;
        }
        if self.fsize_mb.is_none() {
            self.fsize_mb = other.fsize_mb;
        }
        if self.cow_size_mb.is_none() {
            self.cow_size_mb = other.cow_size_mb;
        }
        if self.isolated_tmp_mb.is_none() {
            self.isolated_tmp_mb = other.isolated_tmp_mb;
        }
        if self.timeout_ms.is_none() {
            self.timeout_ms = other.timeout_ms;
        }
        if self.rootfs.is_none() {
            self.rootfs = other.rootfs.clone();
        }
        if self.max_egress_bps.is_none() {
            self.max_egress_bps = other.max_egress_bps;
        }
        if self.max_ingress_bps.is_none() {
            self.max_ingress_bps = other.max_ingress_bps;
        }

        fn union_sorted<T: Ord + Clone>(dst: &mut Vec<T>, src: &[T]) {
            dst.extend(src.iter().cloned());
            dst.sort();
            dst.dedup();
        }

        union_sorted(&mut self.rw, &other.rw);
        union_sorted(&mut self.ro, &other.ro);
        union_sorted(&mut self.ro_data, &other.ro_data);
        union_sorted(&mut self.ephemeral_cow, &other.ephemeral_cow);
        union_sorted(&mut self.bind, &other.bind);
        union_sorted(&mut self.mask, &other.mask);
        union_sorted(&mut self.allow_domains, &other.allow_domains);
        union_sorted(&mut self.allow_cidrs, &other.allow_cidrs);
        union_sorted(&mut self.inject_headers, &other.inject_headers);
        union_sorted(&mut self.port_forwards, &other.port_forwards);

        // Paths promoted to `rw` do not need to be duplicated in `ro` / `ro_data`;
        // paths in `ro` do not need to be duplicated in `ro_data`.
        self.ro.retain(|p| !self.rw.contains(p));
        self.ro_data
            .retain(|p| !self.rw.contains(p) && !self.ro.contains(p));

        match (&mut self.allow_syscalls, &other.allow_syscalls) {
            (Some(dst), Some(src)) => union_sorted(dst, src),
            (Some(_), None) | (None, Some(_)) => {
                // Merging a strict allowlist with a denylist profile cannot know the
                // syscalls used by the denylist run; fall back safely to denylist mode.
                self.allow_syscalls = None;
            }
            (None, None) => {}
        }
    }

    /// Apply this profile's settings onto a `SandboxBuilder`.
    pub fn apply_to(&self, mut builder: SandboxBuilder) -> SandboxBuilder {
        builder = builder
            .namespaces(self.namespaces)
            .isolate_time(self.isolate_time)
            .gpu_passthrough(self.gpu)
            .landlock(self.landlock)
            .seccomp(self.seccomp)
            .allow_network(self.allow_network);

        if self.transparent_tap {
            builder = builder.transparent_tap();
        }

        if let Some(ref allow) = self.allow_syscalls
            && self.seccomp
        {
            builder = builder.allow_syscalls(allow.clone());
        }

        if self.auto_system_runtime && self.landlock {
            builder = builder.allow_system_runtime();
        }
        if let Some(ref h) = self.hostname {
            builder = builder.hostname(h.clone());
        }
        if let Some(m) = self.memory_mb {
            builder = builder.memory_limit_mb(m);
        }
        if let Some(p) = self.pids {
            builder = builder.pids_limit(p);
        }
        if let Some(c) = self.cpu_pct {
            builder = builder.cpu_quota_percent(c);
        }
        if let Some(f) = self.fsize_mb {
            builder = builder.rlimit_fsize_mb(f);
        }
        if let Some(cs) = self.cow_size_mb {
            builder = builder.cow_tmpfs_size_mb(cs);
        }
        if let Some(it) = self.isolated_tmp_mb {
            builder = builder.isolated_tmp_mb(it);
        }
        if let Some(t) = self.timeout_ms {
            builder = builder.timeout(Duration::from_millis(t));
        }
        for p in &self.ro {
            builder = builder.ro(p);
        }
        for p in &self.ro_data {
            builder = builder.ro_data(p);
        }
        for p in &self.rw {
            builder = builder.rw(p);
        }
        for p in &self.ephemeral_cow {
            builder = builder.ephemeral_cow(p);
        }
        for spec in &self.bind {
            if let Ok(bm) = parse_bind_spec(spec) {
                builder = builder.bind_mount(bm.src, bm.dst, bm.read_only);
            }
        }
        for p in &self.mask {
            builder = builder.mask(p);
        }
        if let Some(ref root) = self.rootfs {
            builder = builder.rootfs(root);
        }
        builder
    }
}

/// Parse a `DOMAIN=HEADER_NAME:HOST_ENV_VAR` host-side credential injection specification.
pub fn parse_inject_header_spec(spec: &str) -> Result<(String, String, String), SandboxError> {
    let Some((domain, rhs)) = spec.split_once('=') else {
        return Err(SandboxError::InvalidPolicy(format!(
            "invalid inject_header spec '{spec}' (expected DOMAIN=HEADER:ENV_VAR)"
        )));
    };
    let Some((header, env_var)) = rhs.split_once(':') else {
        return Err(SandboxError::InvalidPolicy(format!(
            "invalid inject_header spec '{spec}' (expected DOMAIN=HEADER:ENV_VAR)"
        )));
    };
    let (domain, header, env_var) = (domain.trim(), header.trim(), env_var.trim());
    if domain.is_empty() || header.is_empty() || env_var.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "inject_header spec '{spec}' has empty domain, header, or env_var"
        )));
    }
    Ok((domain.to_string(), header.to_string(), env_var.to_string()))
}

/// Parse a `HOST_PORT:GUEST_PORT` inbound port-forward specification.
pub fn parse_port_forward_spec(spec: &str) -> Result<(u16, u16), SandboxError> {
    let Some((h_str, g_str)) = spec.trim().split_once(':') else {
        return Err(SandboxError::InvalidPolicy(format!(
            "invalid port_forward spec '{spec}' (expected HOST_PORT:GUEST_PORT)"
        )));
    };
    let host_port: u16 = h_str.trim().parse().map_err(|_| {
        SandboxError::InvalidPolicy(format!("invalid host port in port_forward '{spec}'"))
    })?;
    let guest_port: u16 = g_str.trim().parse().map_err(|_| {
        SandboxError::InvalidPolicy(format!("invalid guest port in port_forward '{spec}'"))
    })?;
    if host_port == 0 || guest_port == 0 {
        return Err(SandboxError::InvalidPolicy(format!(
            "port_forward spec '{spec}' cannot use port 0"
        )));
    }
    Ok((host_port, guest_port))
}

/// Parse a `SRC:DST[:ro|rw]` bind mount specification into a [`BindMount`].
/// Supports paths containing `:` when unambiguous (e.g. splitting trailing `:ro`/`:rw` first).
pub fn parse_bind_spec(spec: &str) -> Result<BindMount, SandboxError> {
    let (body, read_only) = if let Some(prefix) = spec.strip_suffix(":ro") {
        (prefix, true)
    } else if let Some(prefix) = spec.strip_suffix(":rw") {
        (prefix, false)
    } else {
        (spec, false)
    };
    let (src, dst) = body.split_once(':').ok_or_else(|| {
        SandboxError::InvalidPolicy(format!(
            "invalid bind spec '{spec}' (expected SRC:DST or SRC:DST:ro|rw)"
        ))
    })?;
    if src.is_empty() || dst.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "bind spec '{spec}' has empty source or destination path"
        )));
    }
    Ok(BindMount {
        src: PathBuf::from(src),
        dst: PathBuf::from(dst),
        read_only,
    })
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn has_balanced_array(line: &str) -> bool {
    let mut depth: i32 = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_double && !in_single => depth += 1,
            ']' if !in_double && !in_single => depth -= 1,
            _ => {}
        }
    }
    // Single-line strings cannot span lines in TOML; if an unclosed quote leaves
    // brackets balanced or we already closed all `[...]`, let the line parser report it.
    depth <= 0
}

fn parse_bool(val: &str, line_no: usize) -> Result<bool, SandboxError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(SandboxError::InvalidPolicy(format!(
            "sandbox.toml line {line_no}: expected boolean (`true`/`false`), got `{val}`"
        ))),
    }
}

fn parse_u64(val: &str, line_no: usize) -> Result<u64, SandboxError> {
    val.replace('_', "").parse::<u64>().map_err(|_| {
        SandboxError::InvalidPolicy(format!(
            "sandbox.toml line {line_no}: expected integer, got `{val}`"
        ))
    })
}

fn parse_u32(val: &str, line_no: usize) -> Result<u32, SandboxError> {
    let n = parse_u64(val, line_no)?;
    u32::try_from(n).map_err(|_| {
        SandboxError::InvalidPolicy(format!(
            "sandbox.toml line {line_no}: integer `{val}` exceeds u32::MAX"
        ))
    })
}

fn parse_string(val: &str, line_no: usize) -> Result<String, SandboxError> {
    // Support TOML literal single-quoted strings `'...'` (no escape processing)
    if val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2 {
        let inner = &val[1..val.len() - 1];
        if inner.contains('\'') {
            return Err(SandboxError::InvalidPolicy(format!(
                "sandbox.toml line {line_no}: unescaped `'` inside literal string `{val}`"
            )));
        }
        return Ok(inner.to_string());
    }
    if !(val.starts_with('"') && val.ends_with('"') && val.len() >= 2) {
        return Err(SandboxError::InvalidPolicy(format!(
            "sandbox.toml line {line_no}: expected quoted string, got `{val}`"
        )));
    }
    let inner = &val[1..val.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Err(SandboxError::InvalidPolicy(format!(
                "sandbox.toml line {line_no}: unescaped `\"` inside string `{val}`"
            )));
        }
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some(other) => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "sandbox.toml line {line_no}: unsupported escape `\\{other}`"
                    )));
                }
                None => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "sandbox.toml line {line_no}: unterminated escape sequence in `{val}`"
                    )));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_path_array(val: &str, line_no: usize) -> Result<Vec<PathBuf>, SandboxError> {
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Err(SandboxError::InvalidPolicy(format!(
            "sandbox.toml line {line_no}: expected array `[...]`, got `{val}`"
        )));
    }
    let inner = val[1..val.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
            }
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
            }
            ',' if !in_double && !in_single => {
                let item = cur.trim();
                if item.is_empty() {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "sandbox.toml line {line_no}: unexpected empty element before `,` in array"
                    )));
                }
                items.push(PathBuf::from(parse_string(item, line_no)?));
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let last = cur.trim();
    if !last.is_empty() {
        items.push(PathBuf::from(parse_string(last, line_no)?));
    }

    Ok(items)
}

fn parse_u32_array(val: &str, line_no: usize) -> Result<Vec<u32>, SandboxError> {
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Err(SandboxError::InvalidPolicy(format!(
            "sandbox.toml line {line_no}: expected integer array `[...]`, got `{val}`"
        )));
    }
    let inner = val[1..val.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = inner.split(',').collect();
    let mut items = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        let s = part.trim();
        if s.is_empty() {
            // Allow a single trailing comma (e.g. `[1, 2,]`), reject leading/double commas (`[, 1]`, `[1, , 2]`).
            if idx + 1 == parts.len() {
                continue;
            }
            return Err(SandboxError::InvalidPolicy(format!(
                "sandbox.toml line {line_no}: unexpected empty element before `,` in integer array"
            )));
        }
        let n = parse_u32(s, line_no)?;
        items.push(n);
    }
    Ok(items)
}

fn format_u32_array(nums: &[u32]) -> String {
    let mut out = String::from("[");
    for (idx, n) in nums.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&n.to_string());
    }
    out.push(']');
    out
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {}
            c => out.push(c),
        }
    }
    out
}

fn format_path_array(paths: &[PathBuf]) -> String {
    let mut out = String::from("[");
    for (idx, p) in paths.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push('"');
        out.push_str(&escape_toml_str(&p.to_string_lossy()));
        out.push('"');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_profile_roundtrip() {
        let p = SandboxProfile {
            allow_network: false,
            memory_mb: Some(128),
            pids: Some(32),
            cpu_pct: Some(25),
            fsize_mb: Some(16),
            cow_size_mb: Some(64),
            timeout_ms: Some(3000),
            ro: vec![PathBuf::from("/etc/ssl")],
            rw: vec![PathBuf::from("/tmp/work")],
            ephemeral_cow: vec![PathBuf::from("/tmp/work")],
            ..Default::default()
        };

        let toml = p.to_toml();
        let parsed = SandboxProfile::from_toml(&toml).expect("parse generated toml");
        assert_eq!(parsed, p);

        // Single-quoted literal strings with commas/quotes inside arrays & multiline arrays
        let literal_toml = "[filesystem]\nro = [\n  '/tmp/a,b',\n  '/tmp/a\"b',\n]\n";
        let lit = SandboxProfile::from_toml(literal_toml).expect("parse literal array");
        assert_eq!(
            lit.ro,
            vec![PathBuf::from("/tmp/a,b"), PathBuf::from("/tmp/a\"b")]
        );

        // Double commas must be rejected
        assert!(SandboxProfile::from_toml("[filesystem]\nro = [\"a\", , \"b\"]\n").is_err());
        assert!(SandboxProfile::from_toml("[seccomp]\nallow_syscalls = [1, , 2]\n").is_err());
    }

    #[test]
    fn toml_profile_rejects_unsupported_schema_version() {
        assert!(
            SandboxProfile::from_toml("schema_version = 99\n[isolation]\nnamespaces = true\n")
                .is_err()
        );
    }

    #[test]
    fn merge_profiles_unions_paths_and_syscalls() {
        let mut base = SandboxProfile {
            allow_network: false,
            ro: vec![PathBuf::from("/etc/a"), PathBuf::from("/var/log/app")],
            rw: vec![PathBuf::from("/tmp/out")],
            allow_syscalls: Some(vec![1, 60]),
            ..Default::default()
        };
        let extra = SandboxProfile {
            allow_network: true,
            ro: vec![PathBuf::from("/etc/b")],
            rw: vec![PathBuf::from("/var/log/app"), PathBuf::from("/tmp/err")],
            allow_syscalls: Some(vec![2, 60, 231]),
            ..Default::default()
        };

        base.merge(&extra);
        assert!(base.allow_network);
        assert_eq!(
            base.ro,
            vec![PathBuf::from("/etc/a"), PathBuf::from("/etc/b")]
        );
        assert_eq!(
            base.rw,
            vec![
                PathBuf::from("/tmp/err"),
                PathBuf::from("/tmp/out"),
                PathBuf::from("/var/log/app"),
            ]
        );
        assert_eq!(base.allow_syscalls, Some(vec![1, 2, 60, 231]));
    }

    #[test]
    fn fuzz_toml_profile_parser_never_panics() {
        let nasty_cases = [
            "",
            "=",
            "[",
            "]",
            "[[[]]]",
            "[isolation]\nnamespaces = \"",
            "[isolation]\nhostname = \"unterminated\\",
            "[filesystem]\nro = [\"a\", \"b\\\", \"c\"]",
            "[filesystem]\nro = [\"\"\"\"\"\"",
            "[seccomp]\nallow_syscalls = [9999999999999999999999999999]",
            "[limits]\nmemory_mb = -1",
            "[isolation]\n# comment with \"quotes\" and [brackets]\nnamespaces = true # trailing",
            "\0\0\0[isolation]\nnamespaces = false\0",
        ];
        for case in nasty_cases {
            let _ = SandboxProfile::from_toml(case);
        }

        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789[]=\"#,\\ \n\t_-.";
        let mut state: u64 = 0x517C_C1B7_2722_0A95;
        let mut next_usize = || -> usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };

        for _ in 0..10_000u32 {
            let len = next_usize() % 180;
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                s.push(alphabet[next_usize() % alphabet.len()] as char);
            }
            let _ = SandboxProfile::from_toml(&s);
        }
    }

    #[test]
    fn gpu_passthrough_parses_and_roundtrips_toml() {
        let toml = "[isolation]\ngpu = \"dri\"\n";
        let prof = SandboxProfile::from_toml(toml).unwrap();
        assert_eq!(prof.gpu, GpuPassthrough::Dri);
        let serialized = prof.to_toml();
        assert!(serialized.contains("gpu = \"dri\""));
        let reparsed = SandboxProfile::from_toml(&serialized).unwrap();
        assert_eq!(reparsed.gpu, GpuPassthrough::Dri);

        let toml_nvidia = "[isolation]\ngpu = \"nvidia\"\n";
        let mut p2 = SandboxProfile::from_toml(toml_nvidia).unwrap();
        p2.merge(&prof);
        assert_eq!(p2.gpu, GpuPassthrough::All);

        assert!(SandboxProfile::from_toml("[isolation]\ngpu = \"bogus\"\n").is_err());
    }
}

//! Optional MicroVM backend (`--backend kvm`) supporting Firecracker and
//! Cloud Hypervisor when `/dev/kvm`, a guest kernel image, and a rootfs image
//! are available on the host.

use crate::error::SandboxError;
use crate::policy::SandboxPolicy;
use crate::sandbox::ExecutionReport;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Execution isolation backend selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecutionBackend {
    /// Native Linux namespaces + Landlock + Seccomp + Cgroups v2 (default).
    #[default]
    Process,
    /// Hardware-virtualized KVM MicroVM via Firecracker or Cloud Hypervisor.
    Kvm,
}

impl ExecutionBackend {
    pub fn parse(s: &str) -> Result<Self, SandboxError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "process" | "native" => Ok(Self::Process),
            "kvm" | "microvm" => Ok(Self::Kvm),
            other => Err(SandboxError::InvalidPolicy(format!(
                "invalid execution backend '{other}' (expected process or kvm)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Kvm => "kvm",
        }
    }
}

/// Configuration for launching a MicroVM via Firecracker or Cloud Hypervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmConfig {
    pub hypervisor_bin: PathBuf,
    pub kernel_image: PathBuf,
    pub rootfs_image: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub boot_args: String,
    pub work_dir: Option<PathBuf>,
    pub command: Vec<String>,
}

impl Default for KvmConfig {
    fn default() -> Self {
        Self {
            hypervisor_bin: PathBuf::from("firecracker"),
            kernel_image: PathBuf::new(),
            rootfs_image: PathBuf::new(),
            vcpus: 1,
            memory_mib: 256,
            boot_args: "console=ttyS0 reboot=k panic=1 pci=off".to_string(),
            work_dir: None,
            command: Vec::new(),
        }
    }
}

/// Detect whether `bin` refers to Cloud Hypervisor rather than Firecracker.
pub fn is_cloud_hypervisor(bin: &Path) -> bool {
    bin.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.contains("cloud-hypervisor"))
}

/// Verify `/dev/kvm`, guest kernel/rootfs images, and hypervisor binary availability.
pub fn check_host_support(cfg: &KvmConfig) -> Result<(), SandboxError> {
    if cfg.vcpus == 0 {
        return Err(SandboxError::InvalidPolicy(
            "KVM vcpus must be at least 1".into(),
        ));
    }
    if cfg.memory_mib < 16 {
        return Err(SandboxError::InvalidPolicy(
            "KVM memory_mib must be at least 16 MiB".into(),
        ));
    }
    if cfg.kernel_image.as_os_str().is_empty() || !cfg.kernel_image.is_file() {
        return Err(SandboxError::InvalidPolicy(format!(
            "KVM kernel image not found: '{}'",
            cfg.kernel_image.display()
        )));
    }
    if cfg.rootfs_image.as_os_str().is_empty() || !cfg.rootfs_image.is_file() {
        return Err(SandboxError::InvalidPolicy(format!(
            "KVM rootfs image not found: '{}'",
            cfg.rootfs_image.display()
        )));
    }
    let kvm_path = Path::new("/dev/kvm");
    if !kvm_path.exists() {
        return Err(SandboxError::InvalidPolicy(
            "/dev/kvm not present on this host".into(),
        ));
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .map_err(|e| {
            SandboxError::InvalidPolicy(format!("cannot open /dev/kvm read-write: {e}"))
        })?;
    if resolve_hypervisor_bin(&cfg.hypervisor_bin).is_none() {
        return Err(SandboxError::InvalidPolicy(format!(
            "KVM hypervisor binary '{}' not found in PATH",
            cfg.hypervisor_bin.display()
        )));
    }
    Ok(())
}

/// Generate a Firecracker `--no-api --config-file` JSON configuration.
pub fn firecracker_config_json(cfg: &KvmConfig, mem_mib_override: Option<u32>) -> String {
    let mem_mib = mem_mib_override.unwrap_or(cfg.memory_mib).max(16);
    let boot_args = effective_boot_args(cfg);
    format!(
        "{{\n  \"boot-source\": {{\n    \"kernel_image_path\": \"{}\",\n    \"boot_args\": \"{}\"\n  }},\n  \"drives\": [\n    {{\n      \"drive_id\": \"rootfs\",\n      \"path_on_host\": \"{}\",\n      \"is_root_device\": true,\n      \"is_read_only\": false\n    }}\n  ],\n  \"machine-config\": {{\n    \"vcpu_count\": {},\n    \"mem_size_mib\": {}\n  }}\n}}\n",
        json_escape(&cfg.kernel_image.to_string_lossy()),
        json_escape(&boot_args),
        json_escape(&cfg.rootfs_image.to_string_lossy()),
        cfg.vcpus.max(1),
        mem_mib,
    )
}

/// Generate Cloud Hypervisor CLI arguments corresponding to `cfg`.
pub fn cloud_hypervisor_args(cfg: &KvmConfig, mem_mib_override: Option<u32>) -> Vec<String> {
    let mem_mib = mem_mib_override.unwrap_or(cfg.memory_mib).max(16);
    let boot_args = effective_boot_args(cfg);
    vec![
        "--kernel".into(),
        cfg.kernel_image.to_string_lossy().into_owned(),
        "--disk".into(),
        format!("path={}", cfg.rootfs_image.display()),
        "--cpus".into(),
        format!("boot={}", cfg.vcpus.max(1)),
        "--memory".into(),
        format!("size={mem_mib}M"),
        "--cmdline".into(),
        boot_args,
        "--console".into(),
        "tty".into(),
        "--serial".into(),
        "null".into(),
    ]
}

/// Execute a workload inside a KVM MicroVM via Firecracker or Cloud Hypervisor.
pub fn run_kvm_microvm(
    cfg: &KvmConfig,
    policy: &SandboxPolicy,
    timeout: Option<Duration>,
) -> Result<ExecutionReport, SandboxError> {
    let total_start = Instant::now();
    check_host_support(cfg)?;
    let bin = resolve_hypervisor_bin(&cfg.hypervisor_bin).ok_or_else(|| {
        SandboxError::InvalidPolicy(format!(
            "KVM hypervisor binary '{}' not found",
            cfg.hypervisor_bin.display()
        ))
    })?;

    let mem_mib_override = policy
        .limits
        .memory_max_bytes
        .map(|b| (b / (1024 * 1024)).clamp(16, u32::MAX as u64) as u32);

    let _temp_guard: Option<TempFileGuard>;
    let mut cmd = Command::new(&bin);
    if is_cloud_hypervisor(&bin) {
        _temp_guard = None;
        cmd.args(cloud_hypervisor_args(cfg, mem_mib_override));
    } else {
        let json = firecracker_config_json(cfg, mem_mib_override);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cfg_path =
            std::env::temp_dir().join(format!("rsb-fc-{}-{nonce}.json", std::process::id()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&cfg_path)?;
        let guard = TempFileGuard(cfg_path.clone());
        use std::io::Write as _;
        file.write_all(json.as_bytes())?;
        drop(file);
        _temp_guard = Some(guard);
        cmd.arg("--no-api").arg("--config-file").arg(&cfg_path);
    }
    if let Some(ref wd) = cfg.work_dir {
        cmd.current_dir(wd);
    }
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn()?;
    let setup_time = total_start.elapsed();

    let mut timed_out = false;
    let status = if let Some(limit) = timeout {
        loop {
            match child.try_wait()? {
                Some(s) => break s,
                None if total_start.elapsed() >= limit => {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    } else {
        child.wait()?
    };

    drop(_temp_guard);

    Ok(ExecutionReport {
        exit_code: status.code(),
        signal: status.signal(),
        timed_out,
        setup_time,
        total_time: total_start.elapsed(),
        namespaces_active: false,
        landlock_abi: None,
        seccomp_bpf_insns: 0,
        cgroup_active: false,
        memory_peak_bytes: None,
    })
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn quote_cmdline_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'\\'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn effective_boot_args(cfg: &KvmConfig) -> String {
    if cfg.command.is_empty() {
        cfg.boot_args.clone()
    } else {
        let joined: Vec<String> = cfg.command.iter().map(|s| quote_cmdline_arg(s)).collect();
        format!("{} -- {}", cfg.boot_args.trim_end(), joined.join(" "))
    }
}

fn resolve_hypervisor_bin(bin: &Path) -> Option<PathBuf> {
    if bin.as_os_str().is_empty() {
        return None;
    }
    if bin.components().count() > 1 {
        return is_executable_file(bin).then(|| bin.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firecracker_config_json_and_ch_args_are_valid() {
        let cfg = KvmConfig {
            hypervisor_bin: PathBuf::from("/usr/bin/firecracker"),
            kernel_image: PathBuf::from("/var/lib/rsb/vmlinux"),
            rootfs_image: PathBuf::from("/var/lib/rsb/rootfs.ext4"),
            vcpus: 2,
            memory_mib: 512,
            boot_args: "console=ttyS0 reboot=k panic=1".into(),
            work_dir: None,
            command: vec!["/bin/echo".into(), "hi".into()],
        };
        let fc_json = firecracker_config_json(&cfg, Some(384));
        assert!(fc_json.contains("\"kernel_image_path\": \"/var/lib/rsb/vmlinux\""));
        assert!(fc_json.contains("\"path_on_host\": \"/var/lib/rsb/rootfs.ext4\""));
        assert!(fc_json.contains("\"vcpu_count\": 2"));
        assert!(fc_json.contains("\"mem_size_mib\": 384"));
        assert!(fc_json.contains("/bin/echo hi"));

        let ch_args = cloud_hypervisor_args(&cfg, None);
        assert!(
            ch_args
                .windows(2)
                .any(|w| w == ["--kernel", "/var/lib/rsb/vmlinux"])
        );
        assert!(ch_args.windows(2).any(|w| w == ["--memory", "size=512M"]));
        assert!(ch_args.windows(2).any(|w| w == ["--cpus", "boot=2"]));
        assert!(is_cloud_hypervisor(Path::new(
            "/usr/local/bin/cloud-hypervisor"
        )));
        assert!(!is_cloud_hypervisor(Path::new("firecracker")));
        assert_eq!(
            ExecutionBackend::parse("kvm").unwrap(),
            ExecutionBackend::Kvm
        );
        assert_eq!(
            ExecutionBackend::parse("process").unwrap(),
            ExecutionBackend::Process
        );
    }

    #[test]
    fn kvm_check_rejects_missing_images() {
        let cfg = KvmConfig {
            hypervisor_bin: PathBuf::from("firecracker"),
            kernel_image: PathBuf::from("/nonexistent-rsb-kernel"),
            rootfs_image: PathBuf::from("/nonexistent-rsb-rootfs"),
            ..KvmConfig::default()
        };
        let err = check_host_support(&cfg).unwrap_err();
        assert!(err.to_string().contains("kernel"));

        let base = std::env::temp_dir().join(format!("rsb-kvm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let fake_kern = base.join("vmlinux");
        fs::write(&fake_kern, b"ELF").unwrap();
        let cfg2 = KvmConfig {
            kernel_image: fake_kern,
            rootfs_image: base.join("missing.ext4"),
            ..cfg
        };
        let err2 = check_host_support(&cfg2).unwrap_err();
        assert!(err2.to_string().contains("rootfs"));
        let _ = fs::remove_dir_all(&base);
    }
}

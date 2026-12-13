//! `rsb` — Zero-C-dependency Linux sandbox CLI.
//!
//! ```text
//! rsb info
//! rsb run [OPTIONS] -- <CMD> [ARGS...]
//! rsb ai-exec [OPTIONS] -- <CMD> [ARGS...]
//! rsb learn [--out sandbox.toml] -- <CMD> [ARGS...]
//! ```

use rsb_core::{
    CapturedExecutionReport, CowChangeKind, DaemonServer, ExecutionBackend, GpuPassthrough,
    HitlDecision, KvmConfig, LivePolicyAction, LivePolicyEngine, PoolConfig, PoolJob, Sandbox,
    SandboxError, SandboxProfile, ZygoteConfig, ZygotePool, branch_session_from_snapshot,
    daemon_exec, default_oci_state_root, find_writable_cgroup_v2_dir, init_minimal_rootfs,
    landlock_abi_version, oci_create, oci_delete, oci_kill, oci_pause, oci_resume, oci_run,
    oci_start, oci_state, restore_snapshot, run_kvm_microvm, run_with_live_policy, snapshot_dir,
};
use rsb_net::{BridgeStats, EgressPolicy, EgressProxy, SlirpBridge, SlirpHandle};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEFAULT_AI_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_AI_MAX_OUTPUT_BYTES: usize = 1024 * 1024; // 1 MiB per stream

fn print_usage() {
    eprintln!(
        "\
rsb — rust-sandbox (zero-C-dependency Linux isolation engine)

USAGE:
  rsb <COMMAND> [OPTIONS]

CORE COMMANDS:
  doctor                  Check kernel support and show copy-pasteable fixes
  info                    Print concise host kernel capability summary
  run [OPTS] -- <CMD>     Run a command inside the sandbox
  ai-exec [OPTS] -- <CMD> Run for AI agents (structured JSON stdout + defaults)
  learn [OPTS] -- <CMD>   Trace syscalls/paths via ptrace into sandbox.toml

WORKFLOW & RUNTIME COMMANDS:
  session <ACTION>        Persistent sandbox workspaces (start|exec|ls|snapshot|restore|fork|stop)
  daemon / daemon-exec    Persistent AF_UNIX sandbox server and fast client
  oci <ACTION>            OCI Runtime Spec lifecycle (create|start|state|pause|resume|kill|delete|run)
  supervise --trap <NR>   Live seccomp_unotify interactive HITL supervisor
  rootfs init <DIR>       Bootstrap a minimal pivot_root filesystem skeleton
  completions <SHELL>     Generate shell completions (bash|zsh|fish)
  zygote-bench            Benchmark cold Python vs pre-warmed Zygote fork+exec

QUICK EXAMPLES:
  rsb doctor
  rsb run --rw ./work --stats -- /bin/sh -c 'echo ok > ./work/out.txt'
  rsb ai-exec --preset python-ai -- /usr/bin/python3 -c 'print(6 * 7)'
  rsb learn --strict --out sandbox.toml -- /bin/sh -c 'echo traced'

Run 'rsb <command> --help' for detailed options."
    );
}

fn print_run_usage(ai_mode: bool) {
    let cmd = if ai_mode { "ai-exec" } else { "run" };
    let extra = if ai_mode {
        "Runs with structured JSON output on stdout and safe AI defaults (256 MiB RAM, 32 PIDs, 5s timeout)."
    } else {
        "Executes <COMMAND> directly with inherited stdio."
    };
    eprintln!(
        "\
rsb {cmd} — {extra}

USAGE:
  rsb {cmd} [OPTIONS] -- <COMMAND> [ARGS...]

PROFILES & AUDIT:
  --profile <PATH>       Load declarative sandbox.toml profile
  --preset <NAME>        Built-in preset (python-ai, node-build, strict-offline)
  --audit-log <PATH>     Append structured JSONL audit events to PATH
  --max-output <BYTES>   Max captured stdout/stderr bytes per stream (ai-exec default: 1 MiB)
  --stats                Print setup/total timing & active layers to stderr (rsb run)

FILESYSTEM & MOUNTS:
  --ro <PATH>            Allow read + execute access to PATH (repeatable)
  --ro-data <PATH>       Allow read-only (no execute) access to PATH (repeatable)
  --rw <PATH>            Allow read + write + execute access to PATH (repeatable)
  --cow <PATH>           Mount PATH as ephemeral Copy-on-Write OverlayFS (repeatable)
  --cow-size-mb <MiB>    Cap --cow OverlayFS upperdir via child-private tmpfs in MiB
  --bind <SRC:DST[:ro]>  Bind-mount host SRC onto sandbox DST (optional :ro or :rw)
  --mask <PATH>          Hide sensitive file (/dev/null) or directory (empty ro tmpfs)
  --isolated-tmp-mb <M>  Mount isolated size-capped tmpfs at /tmp (MiB)
  --rootfs <PATH>        Pivot into a dedicated rootfs (pivot_root + masked /proc)
  --cwd <PATH>           Set working directory inside sandbox
  --hostname <NAME>      Set hostname inside UTS namespace (default: rsb)

NETWORK & PROXY:
  --net                  Allow unrestricted host network access (default: blocked)
  --no-net               Force-disable network access (overrides profile allow_network)
  --allow-domain <HOST>  Allow filtered egress only to HOST[:PORT] (repeatable, SSRF+SNI)
  --allow-cidr <CIDR>    Allow filtered egress only to IP/CIDR[:PORT] (repeatable)
  --inject-header <S>    Inject host env secret on plain HTTP (DOMAIN=HEADER:ENV_VAR)
  --port-forward <H:G>   Forward host 127.0.0.1:H into sandbox TCP port G (requires TAP)
  --transparent-tap      Use rootless CLONE_NEWNET + tap0 + smoltcp L2/L3 bridge
  --no-transparent-tap   Disable TAP bridge and use advisory HTTP_PROXY fallback instead
  --max-egress-bps <B>   Cap SlirpBridge outbound bandwidth (bytes/sec)
  --max-ingress-bps <B>  Cap SlirpBridge inbound bandwidth (bytes/sec)

LIMITS:
  --mem-mb <MiB>         Cgroups v2 memory.max limit in MiB
  --pids <N>             Cgroups v2 pids.max limit (fork-bomb protection)
  --cpu-pct <PCT>        Cgroups v2 cpu.max quota (% of 1 core, e.g. 25)
  --fsize-mb <MiB>       RLIMIT_FSIZE max single-file size in MiB
  --timeout-ms <MS>      Wall-clock timeout in ms (ai-exec default: 5000ms)

ISOLATION & BACKENDS:
  --no-ns                Disable Linux namespaces (Landlock + Seccomp mode)
  --no-landlock          Disable Landlock LSM
  --no-seccomp           Disable Seccomp-BPF syscall filtering
  --no-sys-libs          Do not auto-allow standard read-only system runtime paths
  --isolate-time         Enable CLONE_NEWTIME time namespace isolation
  --gpu <MODE>           Expose host GPU nodes (none, dri, nvidia, all)
  --backend <MODE>       Isolation backend (process [default] or kvm MicroVM)
  --kvm-bin <PATH>       Hypervisor binary for --backend kvm (default: firecracker)
  --kvm-kernel <PATH>    Guest kernel image path for --backend kvm
  --kvm-rootfs <PATH>    Guest rootfs disk image path for --backend kvm
  -h, --help             Show this help message"
    );
}

fn find_in_path(bin: &str) -> bool {
    let Some(paths) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&paths).any(|dir| {
        let cand = dir.join(bin);
        std::fs::metadata(&cand).is_ok_and(|m| m.is_file())
    })
}

fn cmd_doctor(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("USAGE: rsb doctor");
        return ExitCode::SUCCESS;
    }
    println!(
        "=== rust-sandbox (rsb v{}) Doctor ===",
        env!("CARGO_PKG_VERSION")
    );
    if let Ok(rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        println!(
            "[OK]   kernel:        {} ({})",
            rel.trim(),
            env::consts::ARCH
        );
    }

    match landlock_abi_version() {
        Ok(abi) if abi >= 6 => println!("[OK]   landlock:      ABI v{abi} (fs + tcp + scope)"),
        Ok(abi) => println!(
            "[OK]   landlock:      ABI v{abi} (supported; kernel >= 6.12 unlocks v6 socket/signal scoping)"
        ),
        Err(e) => println!(
            "[WARN] landlock:      unavailable ({e}) — upgrade to Linux >= 5.13 or enable LSM=landlock"
        ),
    }

    let apparmor_restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .is_ok_and(|s| s.trim() == "1");
    let unpriv_disabled = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        .is_ok_and(|s| s.trim() == "0");

    match Sandbox::builder("/bin/true").allow_system_runtime().run() {
        Ok(rep) if rep.success() => {
            println!(
                "[OK]   namespaces:    full rootless sandbox self-test passed ({:.2}ms)",
                rep.total_time.as_secs_f64() * 1000.0
            );
        }
        Ok(rep) => {
            println!(
                "[WARN] namespaces:    self-test exited unexpectedly (code={:?} sig={:?})",
                rep.exit_code, rep.signal
            );
        }
        Err(e) => {
            if apparmor_restricted {
                println!(
                    "[WARN] namespaces:    blocked by Ubuntu AppArmor ({e})\n       fix: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
                );
            } else if unpriv_disabled {
                println!(
                    "[WARN] namespaces:    unprivileged userns disabled ({e})\n       fix: sudo sysctl -w kernel.unprivileged_userns_clone=1"
                );
            } else {
                println!(
                    "[WARN] namespaces:    unavailable in current environment ({e})\n       workaround: pass --no-ns (uses Landlock + Seccomp without namespaces)"
                );
            }
            match Sandbox::builder("/bin/true")
                .allow_system_runtime()
                .namespaces(false)
                .run()
            {
                Ok(rep) if rep.success() => {
                    println!("[OK]   --no-ns mode:  Landlock + Seccomp self-test passed");
                }
                Ok(rep) => {
                    println!(
                        "[FAIL] --no-ns mode:  self-test exited unexpectedly (code={:?} sig={:?})",
                        rep.exit_code, rep.signal
                    );
                    return ExitCode::from(1);
                }
                Err(err) => {
                    println!("[FAIL] --no-ns mode:  self-test failed ({err})");
                    return ExitCode::from(1);
                }
            }
        }
    }

    match find_writable_cgroup_v2_dir() {
        Some(dir) => println!("[OK]   cgroup_v2:     delegated ({})", dir.display()),
        None => println!(
            "[WARN] cgroup_v2:     not delegated (memory/pids/cpu caps will skip)\n       fix: systemd-run --user --scope -p Delegate=yes -- rsb ..."
        ),
    }

    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
    {
        Ok(_) => println!(
            "[OK]   tap/tun:       /dev/net/tun ready (--transparent-tap & --port-forward)"
        ),
        Err(e) => println!(
            "[WARN] tap/tun:       /dev/net/tun unusable ({e}) — --transparent-tap disabled; --no-transparent-tap falls back to HTTP_PROXY"
        ),
    }

    let kvm_rw = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    let has_hv = find_in_path("firecracker") || find_in_path("cloud-hypervisor");
    if kvm_rw && has_hv {
        println!(
            "[OK]   kvm_microvm:   /dev/kvm and hypervisor binary detected (--backend kvm ready)"
        );
    } else {
        println!(
            "[INFO] kvm_microvm:   optional (--backend kvm requires /dev/kvm rw + firecracker/cloud-hypervisor)"
        );
    }

    let has_dri = std::fs::read_dir("/dev/dri").is_ok_and(|mut it| {
        it.any(|e| e.is_ok_and(|f| f.file_name().to_string_lossy().starts_with("renderD")))
    });
    let has_nv = std::path::Path::new("/dev/nvidiactl").exists();
    if has_dri || has_nv {
        println!(
            "[OK]   gpu:           detected (dri={has_dri}, nvidia={has_nv}) — use --gpu dri|nvidia|all"
        );
    } else {
        println!("[INFO] gpu:           none detected (--gpu optional)");
    }

    ExitCode::SUCCESS
}

fn format_error_hint(err_msg: &str) -> Option<&'static str> {
    if err_msg.contains("strict timeout cleanup requires a writable delegated Cgroups v2 directory")
    {
        return Some(
            "run under a delegated cgroup (systemd-run --user --scope -p Delegate=yes -- rsb ...) or omit --no-ns / --timeout-ms",
        );
    }
    if err_msg.contains("clone3") || err_msg.contains("Operation not permitted") {
        return Some(
            "run 'rsb doctor' (on Ubuntu 24.04: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0, or pass --no-ns)",
        );
    }
    if err_msg.contains("/dev/kvm") || err_msg.contains("KVM") {
        return Some(
            "verify /dev/kvm read-write permissions (usermod -aG kvm $USER) and pass --kvm-kernel / --kvm-rootfs",
        );
    }
    None
}

fn cmd_info() -> ExitCode {
    println!("rust-sandbox (rsb) v{}", env!("CARGO_PKG_VERSION"));
    println!("arch:               {}", env::consts::ARCH);

    if let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        println!("kernel:             {}", release.trim());
    }

    match landlock_abi_version() {
        Ok(abi) => println!("landlock_abi:       v{abi} (supported)"),
        Err(e) => println!("landlock_abi:       unavailable ({e})"),
    }

    match std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        Ok(val) => println!(
            "unpriv_userns:      {}",
            if val.trim() == "1" {
                "enabled"
            } else {
                "disabled"
            }
        ),
        Err(_) => println!("unpriv_userns:      unknown (sysctl not exposed)"),
    }

    if let Ok(val) =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    {
        println!(
            "apparmor_userns:    {}",
            if val.trim() == "1" {
                "restricted (1 — Ubuntu AppArmor may block rootless mount)"
            } else {
                "unrestricted (0)"
            }
        );
    }

    match find_writable_cgroup_v2_dir() {
        Some(dir) => println!("cgroup_v2:          delegated ({})", dir.display()),
        None => println!("cgroup_v2:          not delegated (quotas will gracefully skip)"),
    }

    ExitCode::SUCCESS
}

struct ParsedRunArgs {
    profile_path: Option<PathBuf>,
    preset: Option<String>,
    audit_log: Option<PathBuf>,
    ro_paths: Vec<PathBuf>,
    ro_data_paths: Vec<PathBuf>,
    rw_paths: Vec<PathBuf>,
    cow_paths: Vec<PathBuf>,
    bind_specs: Vec<String>,
    mask_paths: Vec<PathBuf>,
    rootfs: Option<PathBuf>,
    cwd: Option<PathBuf>,
    hostname: Option<String>,
    allow_net: Option<bool>,
    allow_domains: Vec<String>,
    allow_cidrs: Vec<String>,
    inject_headers: Vec<String>,
    port_forwards: Vec<String>,
    transparent_tap: Option<bool>,
    max_egress_bps: Option<u64>,
    max_ingress_bps: Option<u64>,
    use_ns: Option<bool>,
    use_landlock: Option<bool>,
    use_seccomp: Option<bool>,
    auto_sys_libs: Option<bool>,
    mem_mb: Option<u64>,
    pids_max: Option<u32>,
    cpu_pct: Option<u32>,
    fsize_mb: Option<u64>,
    cow_size_mb: Option<u64>,
    isolated_tmp_mb: Option<u64>,
    isolate_time: Option<bool>,
    gpu: Option<GpuPassthrough>,
    backend: ExecutionBackend,
    kvm_bin: Option<PathBuf>,
    kvm_kernel: Option<PathBuf>,
    kvm_rootfs: Option<PathBuf>,
    timeout_ms: Option<u64>,
    ai_mode: bool,
    max_output_bytes: usize,
    show_stats: bool,
    command: Vec<String>,
}

fn parse_run_args(args: &[String], ai_mode: bool) -> Result<Option<ParsedRunArgs>, String> {
    let mut parsed = ParsedRunArgs {
        profile_path: None,
        preset: None,
        audit_log: None,
        ro_paths: Vec::new(),
        ro_data_paths: Vec::new(),
        rw_paths: Vec::new(),
        cow_paths: Vec::new(),
        bind_specs: Vec::new(),
        mask_paths: Vec::new(),
        rootfs: None,
        cwd: None,
        hostname: None,
        allow_net: None,
        allow_domains: Vec::new(),
        allow_cidrs: Vec::new(),
        inject_headers: Vec::new(),
        port_forwards: Vec::new(),
        transparent_tap: None,
        max_egress_bps: None,
        max_ingress_bps: None,
        use_ns: None,
        use_landlock: None,
        use_seccomp: None,
        auto_sys_libs: None,
        mem_mb: None,
        pids_max: None,
        cpu_pct: None,
        fsize_mb: None,
        cow_size_mb: None,
        isolated_tmp_mb: None,
        isolate_time: None,
        gpu: None,
        backend: ExecutionBackend::Process,
        kvm_bin: None,
        kvm_kernel: None,
        kvm_rootfs: None,
        timeout_ms: None,
        ai_mode,
        max_output_bytes: DEFAULT_AI_MAX_OUTPUT_BYTES,
        show_stats: false,
        command: Vec::new(),
    };

    let mut i = 0;
    let mut cmd_start: Option<usize> = None;

    while i < args.len() {
        let raw = args[i].as_str();
        if raw == "--" {
            cmd_start = Some(i + 1);
            break;
        }
        let (flag, eq_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        let take_val = |idx: &mut usize, eq: Option<&str>, err: &str| -> Result<String, String> {
            if let Some(v) = eq {
                Ok(v.to_string())
            } else {
                *idx += 1;
                args.get(*idx).cloned().ok_or_else(|| err.to_string())
            }
        };
        let reject_eq = |flag_name: &str, eq: Option<&str>| -> Result<(), String> {
            if eq.is_some() {
                Err(format!("option '{flag_name}' does not take a value"))
            } else {
                Ok(())
            }
        };

        match flag {
            "-h" | "--help" => {
                reject_eq(flag, eq_val)?;
                print_run_usage(ai_mode);
                return Ok(None);
            }
            "--profile" => {
                parsed.profile_path = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--profile requires a path",
                )?));
            }
            "--preset" => {
                parsed.preset = Some(take_val(
                    &mut i,
                    eq_val,
                    "--preset requires a name (python-ai, node-build, strict-offline)",
                )?);
            }
            "--audit-log" => {
                parsed.audit_log = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--audit-log requires a file path",
                )?));
            }
            "--ro" => {
                parsed.ro_paths.push(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--ro requires a path",
                )?));
            }
            "--ro-data" => {
                parsed.ro_data_paths.push(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--ro-data requires a path",
                )?));
            }
            "--rw" => {
                parsed.rw_paths.push(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--rw requires a path",
                )?));
            }
            "--cow" => {
                parsed.cow_paths.push(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--cow requires a path",
                )?));
            }
            "--bind" => {
                parsed.bind_specs.push(take_val(
                    &mut i,
                    eq_val,
                    "--bind requires SRC:DST[:ro|rw]",
                )?);
            }
            "--mask" => {
                parsed.mask_paths.push(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--mask requires a path",
                )?));
            }
            "--rootfs" => {
                parsed.rootfs = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--rootfs requires a path",
                )?));
            }
            "--cwd" => {
                parsed.cwd = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--cwd requires a path",
                )?));
            }
            "--hostname" => {
                parsed.hostname = Some(take_val(&mut i, eq_val, "--hostname requires a value")?);
            }
            "--mem-mb" => {
                let v = take_val(&mut i, eq_val, "--mem-mb requires an integer")?;
                parsed.mem_mb = Some(v.parse().map_err(|_| format!("invalid --mem-mb: {v}"))?);
            }
            "--pids" => {
                let v = take_val(&mut i, eq_val, "--pids requires an integer")?;
                parsed.pids_max = Some(v.parse().map_err(|_| format!("invalid --pids: {v}"))?);
            }
            "--cpu-pct" => {
                let v = take_val(&mut i, eq_val, "--cpu-pct requires an integer")?;
                parsed.cpu_pct = Some(v.parse().map_err(|_| format!("invalid --cpu-pct: {v}"))?);
            }
            "--fsize-mb" => {
                let v = take_val(&mut i, eq_val, "--fsize-mb requires an integer")?;
                parsed.fsize_mb = Some(v.parse().map_err(|_| format!("invalid --fsize-mb: {v}"))?);
            }
            "--cow-size-mb" => {
                let v = take_val(&mut i, eq_val, "--cow-size-mb requires an integer")?;
                parsed.cow_size_mb = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --cow-size-mb: {v}"))?,
                );
            }
            "--isolated-tmp-mb" => {
                let v = take_val(&mut i, eq_val, "--isolated-tmp-mb requires an integer")?;
                parsed.isolated_tmp_mb = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --isolated-tmp-mb: {v}"))?,
                );
            }
            "--isolate-time" => {
                reject_eq(flag, eq_val)?;
                parsed.isolate_time = Some(true);
            }
            "--gpu" => {
                let v = take_val(&mut i, eq_val, "--gpu requires none, dri, nvidia, or all")?;
                parsed.gpu = Some(GpuPassthrough::parse(&v).map_err(|e| e.to_string())?);
            }
            "--backend" => {
                let v = take_val(&mut i, eq_val, "--backend requires process or kvm")?;
                parsed.backend = ExecutionBackend::parse(&v).map_err(|e| e.to_string())?;
            }
            "--kvm-bin" => {
                parsed.kvm_bin = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--kvm-bin requires a binary path",
                )?));
            }
            "--kvm-kernel" => {
                parsed.kvm_kernel = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--kvm-kernel requires a kernel image path",
                )?));
            }
            "--kvm-rootfs" => {
                parsed.kvm_rootfs = Some(PathBuf::from(take_val(
                    &mut i,
                    eq_val,
                    "--kvm-rootfs requires a rootfs image path",
                )?));
            }
            "--timeout-ms" => {
                let v = take_val(&mut i, eq_val, "--timeout-ms requires an integer")?;
                parsed.timeout_ms = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --timeout-ms: {v}"))?,
                );
            }
            "--max-output" => {
                let v = take_val(&mut i, eq_val, "--max-output requires an integer")?;
                parsed.max_output_bytes = v
                    .parse()
                    .map_err(|_| format!("invalid --max-output: {v}"))?;
            }
            "--net" => {
                reject_eq(flag, eq_val)?;
                parsed.allow_net = Some(true);
            }
            "--allow-domain" => {
                parsed.allow_domains.push(take_val(
                    &mut i,
                    eq_val,
                    "--allow-domain requires a hostname",
                )?);
            }
            "--allow-cidr" => {
                parsed.allow_cidrs.push(take_val(
                    &mut i,
                    eq_val,
                    "--allow-cidr requires a CIDR rule",
                )?);
            }
            "--inject-header" => {
                parsed.inject_headers.push(take_val(
                    &mut i,
                    eq_val,
                    "--inject-header requires DOMAIN=HEADER:ENV_VAR",
                )?);
            }
            "--port-forward" => {
                parsed.port_forwards.push(take_val(
                    &mut i,
                    eq_val,
                    "--port-forward requires HOST_PORT:GUEST_PORT",
                )?);
            }
            "--transparent-tap" => {
                reject_eq(flag, eq_val)?;
                parsed.transparent_tap = Some(true);
            }
            "--no-transparent-tap" => {
                reject_eq(flag, eq_val)?;
                parsed.transparent_tap = Some(false);
            }
            "--max-egress-bps" => {
                let v = take_val(&mut i, eq_val, "--max-egress-bps requires an integer")?;
                parsed.max_egress_bps = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --max-egress-bps: {v}"))?,
                );
            }
            "--max-ingress-bps" => {
                let v = take_val(&mut i, eq_val, "--max-ingress-bps requires an integer")?;
                parsed.max_ingress_bps = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --max-ingress-bps: {v}"))?,
                );
            }
            "--no-net" => {
                reject_eq(flag, eq_val)?;
                parsed.allow_net = Some(false);
            }
            "--no-ns" => {
                reject_eq(flag, eq_val)?;
                parsed.use_ns = Some(false);
            }
            "--no-landlock" => {
                reject_eq(flag, eq_val)?;
                parsed.use_landlock = Some(false);
            }
            "--no-seccomp" => {
                reject_eq(flag, eq_val)?;
                parsed.use_seccomp = Some(false);
            }
            "--no-sys-libs" => {
                reject_eq(flag, eq_val)?;
                parsed.auto_sys_libs = Some(false);
            }
            "--stats" => {
                reject_eq(flag, eq_val)?;
                parsed.show_stats = true;
            }
            other if other.starts_with('-') => return Err(format!("unknown option '{raw}'")),
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
        i += 1;
    }

    let start = cmd_start.ok_or("missing command to execute (use `-- <CMD> [ARGS...]`)")?;
    if start >= args.len() {
        return Err("missing command after `--`".into());
    }
    parsed.command = args[start..].to_vec();
    Ok(Some(parsed))
}

fn build_sandbox(
    p: &ParsedRunArgs,
) -> Result<
    (
        rsb_core::SandboxBuilder,
        Option<EgressProxy>,
        Option<EgressPolicy>,
    ),
    String,
> {
    let mut profile = match (&p.profile_path, &p.preset) {
        (Some(_), Some(_)) => return Err("cannot combine --profile and --preset".into()),
        (Some(path), None) => SandboxProfile::from_file(path).map_err(|e| e.to_string())?,
        (None, Some(name)) => SandboxProfile::preset(name).map_err(|e| e.to_string())?,
        (None, None) => SandboxProfile::default(),
    };

    if let Some(v) = p.allow_net {
        profile.allow_network = v;
    }
    if let Some(v) = p.use_ns {
        profile.namespaces = v;
    }
    if let Some(v) = p.use_landlock {
        profile.landlock = v;
    }
    if let Some(v) = p.use_seccomp {
        profile.seccomp = v;
    }
    if let Some(v) = p.auto_sys_libs {
        profile.auto_system_runtime = v;
    }
    if let Some(ref h) = p.hostname {
        profile.hostname = Some(h.clone());
    }
    if let Some(mb) = p.mem_mb {
        profile.memory_mb = Some(mb);
    }
    if let Some(pids) = p.pids_max {
        profile.pids = Some(pids);
    }
    if let Some(pct) = p.cpu_pct {
        profile.cpu_pct = Some(pct);
    }
    if let Some(mb) = p.fsize_mb {
        profile.fsize_mb = Some(mb);
    }
    if let Some(mb) = p.cow_size_mb {
        profile.cow_size_mb = Some(mb);
    }
    if let Some(mb) = p.isolated_tmp_mb {
        profile.isolated_tmp_mb = Some(mb);
    }
    if let Some(v) = p.isolate_time {
        profile.isolate_time = v;
    }
    if let Some(g) = p.gpu {
        profile.gpu = g;
    }
    if let Some(ms) = p.timeout_ms {
        profile.timeout_ms = Some(ms);
    }
    // Apply `rsb ai-exec` safety defaults ONLY when neither `--profile` nor CLI set them
    if p.ai_mode {
        profile.memory_mb.get_or_insert(256);
        profile.pids.get_or_insert(32);
        profile.timeout_ms.get_or_insert(DEFAULT_AI_TIMEOUT_MS);
    }

    if let Some(bps) = p.max_egress_bps {
        profile.max_egress_bps = Some(bps);
    }
    if let Some(bps) = p.max_ingress_bps {
        profile.max_ingress_bps = Some(bps);
    }
    let mut all_domains = profile.allow_domains.clone();
    all_domains.extend(p.allow_domains.iter().cloned());
    let mut all_cidrs = profile.allow_cidrs.clone();
    all_cidrs.extend(p.allow_cidrs.iter().cloned());
    let mut all_inject = profile.inject_headers.clone();
    all_inject.extend(p.inject_headers.iter().cloned());
    let mut all_port_forwards = profile.port_forwards.clone();
    all_port_forwards.extend(p.port_forwards.iter().cloned());
    if p.transparent_tap == Some(false) && !all_port_forwards.is_empty() {
        return Err("--port-forward cannot be combined with --no-transparent-tap".into());
    }
    let use_transparent_tap = match p.transparent_tap {
        Some(false) => false,
        Some(true) => true,
        None => profile.transparent_tap || !all_port_forwards.is_empty(),
    };

    let has_egress_rules = !all_domains.is_empty()
        || !all_cidrs.is_empty()
        || !all_inject.is_empty()
        || !all_port_forwards.is_empty();
    let egress_policy = if has_egress_rules || use_transparent_tap {
        let mut epol = EgressPolicy::default();
        for d in &all_domains {
            epol = epol.allow_domain(d)?;
        }
        for c in &all_cidrs {
            epol = epol.allow_cidr(c)?;
        }
        for spec in &all_port_forwards {
            let (hp, gp) =
                rsb_core::profile::parse_port_forward_spec(spec).map_err(|e| e.to_string())?;
            epol = epol.forward_port(hp, gp)?;
        }
        for spec in &all_inject {
            let (domain, header, env_var) =
                rsb_core::profile::parse_inject_header_spec(spec).map_err(|e| e.to_string())?;
            if domain.trim_end().ends_with(":443") {
                eprintln!(
                    "rsb: note: --inject-header for '{domain}' only modifies plaintext HTTP (TLS payloads on port 443 are not decrypted/MITM'd)"
                );
            }
            let val = env::var(&env_var).map_err(|_| {
                format!(
                    "host environment variable '{env_var}' for --inject-header '{domain}' is not set"
                )
            })?;
            if val.is_empty() {
                return Err(format!(
                    "host environment variable '{env_var}' for --inject-header '{domain}' is empty"
                ));
            }
            epol = epol.inject_header(&domain, &header, val)?;
        }
        if let Some(bps) = profile.max_egress_bps {
            epol = epol.max_egress_bps(bps);
        }
        if let Some(bps) = profile.max_ingress_bps {
            epol = epol.max_ingress_bps(bps);
        }
        Some(epol)
    } else {
        None
    };

    // Either attach kernel-enforced transparent L2/L3 `SlirpBridge` over rootless `tap0`
    // (default whenever namespaces are enabled and `--allow-domain`/`--allow-cidr` are set),
    // OR fall back to advisory HTTP/HTTPS CONNECT `EgressProxy` only when `--no-ns` is requested.
    let effective_tap = match p.transparent_tap {
        Some(false) => false,
        Some(true) => true,
        None => use_transparent_tap || (egress_policy.is_some() && profile.namespaces),
    };
    let (egress_proxy, tap_policy) = if effective_tap {
        if !profile.namespaces {
            return Err("--transparent-tap requires namespaces (remove --no-ns)".into());
        }
        (None, egress_policy)
    } else if let Some(epol) = egress_policy {
        eprintln!(
            "rsb: warning: --allow-domain/--allow-cidr with --no-ns uses advisory HTTP_PROXY only; direct sockets are NOT blocked without namespaces"
        );
        let proxy = EgressProxy::start(epol)
            .map_err(|e| format!("failed to start egress filter proxy: {e}"))?;
        profile.allow_network = true;
        (Some(proxy), None)
    } else {
        (None, None)
    };

    let mut builder = Sandbox::builder(&p.command[0])
        .args(&p.command[1..])
        .with_profile(&profile);

    if tap_policy.is_some() {
        builder = builder.transparent_tap();
    }

    if let Some(ref proxy) = egress_proxy {
        let url = proxy.proxy_url();
        builder = builder
            .env("HTTP_PROXY", &url)
            .env("HTTPS_PROXY", &url)
            .env("ALL_PROXY", &url)
            .env("http_proxy", &url)
            .env("https_proxy", &url);
    }

    for path in &p.ro_paths {
        builder = builder.ro(path);
    }
    for path in &p.ro_data_paths {
        builder = builder.ro_data(path);
    }
    for path in &p.rw_paths {
        builder = builder.rw(path);
    }
    for path in &p.cow_paths {
        builder = builder.ephemeral_cow(path);
    }
    for spec in &p.bind_specs {
        let bm = rsb_core::profile::parse_bind_spec(spec).map_err(|e| e.to_string())?;
        builder = builder.bind_mount(bm.src, bm.dst, bm.read_only);
    }
    for path in &p.mask_paths {
        builder = builder.mask(path);
    }
    if let Some(ref root) = p.rootfs {
        builder = builder.rootfs(root);
    }
    if let Some(ref dir) = p.cwd {
        builder = builder.cwd(dir);
    }
    if let Some(ms) = p.timeout_ms {
        builder = builder.timeout(Duration::from_millis(ms));
    }

    Ok((builder, egress_proxy, tap_policy))
}

struct TapStatsGuard {
    handle: Option<SlirpHandle>,
    out: Arc<Mutex<Option<BridgeStats>>>,
}

impl Drop for TapStatsGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let stats = handle.stop();
            if let Ok(mut guard) = self.out.lock() {
                *guard = Some(stats);
            }
        }
    }
}

fn spawn_slirp_with_telemetry(
    epol: EgressPolicy,
    tap_fd: std::os::fd::OwnedFd,
    audit_path: Option<PathBuf>,
    cmd: Vec<String>,
    stats_out: Arc<Mutex<Option<BridgeStats>>>,
) -> Result<TapStatsGuard, SandboxError> {
    let mut bridge = SlirpBridge::new(epol);
    if let Some(path) = audit_path {
        bridge = bridge.with_event_hook(move |ev| {
            let ev_json = format!("{{\"net_security_event\":{}}}", ev.to_json());
            append_audit_log(&path, &cmd, &ev_json);
        });
    }
    let handle = bridge.spawn_on_tap(tap_fd).map_err(SandboxError::Io)?;
    Ok(TapStatsGuard {
        handle: Some(handle),
        out: stats_out,
    })
}

fn cmd_run(args: &[String]) -> ExitCode {
    let parsed = match parse_run_args(args, false) {
        Ok(Some(p)) => p,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("rsb: {msg}");
            return ExitCode::from(2);
        }
    };

    if parsed.backend == ExecutionBackend::Kvm {
        let err_json = "{\"ok\":false,\"error\":\"--backend kvm is not supported with rsb ai-exec (use rsb run --backend kvm)\"}";
        if let Some(ref audit_path) = parsed.audit_log {
            append_audit_log(audit_path, &parsed.command, err_json);
        }
        println!("{err_json}");
        return ExitCode::from(2);
    }

    let (builder, _proxy, tap_policy) = match build_sandbox(&parsed) {
        Ok(triple) => triple,
        Err(msg) => {
            eprintln!("rsb: {msg}");
            return ExitCode::from(2);
        }
    };

    let stats_slot = Arc::new(Mutex::new(None));
    let run_res = if parsed.backend == ExecutionBackend::Kvm {
        let mut kvm_cfg = KvmConfig {
            work_dir: parsed.cwd.clone(),
            command: parsed.command.clone(),
            ..KvmConfig::default()
        };
        if let Some(ref b) = parsed.kvm_bin {
            kvm_cfg.hypervisor_bin = b.clone();
        }
        if let Some(ref k) = parsed.kvm_kernel {
            kvm_cfg.kernel_image = k.clone();
        }
        if let Some(ref r) = parsed.kvm_rootfs {
            kvm_cfg.rootfs_image = r.clone();
        }
        if let Some(mb) = parsed.mem_mb {
            kvm_cfg.memory_mib = mb.clamp(16, u32::MAX as u64) as u32;
        }
        let pol = builder.policy();
        if parsed.mem_mb.is_none()
            && let Some(bytes) = pol.limits.memory_max_bytes
        {
            kvm_cfg.memory_mib = (bytes / (1024 * 1024)).clamp(16, u32::MAX as u64) as u32;
        }
        run_kvm_microvm(&kvm_cfg, pol, pol.limits.timeout)
    } else if let Some(epol) = tap_policy {
        let audit_path = parsed.audit_log.clone();
        let cmd = parsed.command.clone();
        let slot_cb = Arc::clone(&stats_slot);
        builder.prepare().and_then(|prep| {
            prep.run_with_tap(move |tap_fd| {
                spawn_slirp_with_telemetry(epol, tap_fd, audit_path, cmd, slot_cb)
            })
        })
    } else {
        builder.run()
    };
    let net_stats = stats_slot.lock().ok().and_then(|g| *g);

    match run_res {
        Ok(report) => {
            if let Some(ref audit_path) = parsed.audit_log {
                let exit_code = report
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "null".into());
                let signal = report
                    .signal
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "null".into());
                let net_stats_json = net_stats
                    .map(|s| s.to_json())
                    .unwrap_or_else(|| "null".into());
                let ev = format!(
                    "{{\"ok\":{},\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"setup_ms\":{:.3},\"total_ms\":{:.3},\"net_stats\":{}}}",
                    report.success(),
                    exit_code,
                    signal,
                    report.timed_out,
                    report.setup_time.as_secs_f64() * 1000.0,
                    report.total_time.as_secs_f64() * 1000.0,
                    net_stats_json,
                );
                append_audit_log(audit_path, &parsed.command, &ev);
            }
            if parsed.show_stats {
                eprint!(
                    "[rsb] setup={:.3}ms total={:.3}ms timed_out={} ns={} landlock={} seccomp_insns={} cgroup={}",
                    report.setup_time.as_secs_f64() * 1000.0,
                    report.total_time.as_secs_f64() * 1000.0,
                    report.timed_out,
                    report.namespaces_active,
                    report
                        .landlock_abi
                        .map(|v| format!("v{v}"))
                        .unwrap_or_else(|| "off".into()),
                    report.seccomp_bpf_insns,
                    report.cgroup_active,
                );
                if let Some(s) = net_stats {
                    eprint!(
                        " dns_allow={} dns_block={} dns_tunnel_block={} tcp_allow={} tcp_block={} sni_block={} http_host_block={}",
                        s.dns_allowed,
                        s.dns_blocked,
                        s.dns_tunnel_blocked,
                        s.tcp_allowed,
                        s.tcp_blocked,
                        s.sni_blocked,
                        s.http_host_blocked
                    );
                }
                eprintln!();
            }
            if report.timed_out {
                ExitCode::from(124)
            } else if let Some(code) = report.exit_code {
                ExitCode::from((code & 0xFF) as u8)
            } else if let Some(sig) = report.signal {
                ExitCode::from(((128 + sig) & 0xFF) as u8)
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            if let Some(ref audit_path) = parsed.audit_log {
                let ev = format!(
                    "{{\"ok\":false,\"error\":\"{}\"}}",
                    json_escape(&e.to_string())
                );
                append_audit_log(audit_path, &parsed.command, &ev);
            }
            eprintln!("rsb error: {e}");
            if let Some(hint) = format_error_hint(&e.to_string()) {
                eprintln!("hint: {hint}");
            }
            ExitCode::from(1)
        }
    }
}

fn cmd_ai_exec(args: &[String]) -> ExitCode {
    let parsed = match parse_run_args(args, true) {
        Ok(Some(p)) => p,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg));
            return ExitCode::from(2);
        }
    };

    if parsed.backend == ExecutionBackend::Kvm {
        let err_json = "{\"ok\":false,\"error\":\"--backend kvm is not supported with rsb ai-exec (use rsb run --backend kvm)\"}";
        if let Some(ref audit_path) = parsed.audit_log {
            append_audit_log(audit_path, &parsed.command, err_json);
        }
        println!("{err_json}");
        return ExitCode::from(2);
    }

    let (builder, _proxy, tap_policy) = match build_sandbox(&parsed) {
        Ok(triple) => triple,
        Err(msg) => {
            let err_json = format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg));
            if let Some(ref audit_path) = parsed.audit_log {
                append_audit_log(audit_path, &parsed.command, &err_json);
            }
            println!("{err_json}");
            return ExitCode::from(2);
        }
    };

    let stats_slot = Arc::new(Mutex::new(None));
    let cap_res = if let Some(epol) = tap_policy {
        let audit_path = parsed.audit_log.clone();
        let cmd = parsed.command.clone();
        let slot_cb = Arc::clone(&stats_slot);
        builder.prepare().and_then(|prep| {
            prep.run_captured_with_tap(parsed.max_output_bytes, move |tap_fd| {
                spawn_slirp_with_telemetry(epol, tap_fd, audit_path, cmd, slot_cb)
            })
        })
    } else {
        builder.run_captured(parsed.max_output_bytes)
    };
    let net_stats = stats_slot.lock().ok().and_then(|g| *g);

    match cap_res {
        Ok(cap) => {
            let json = format_ai_exec_json(&cap, net_stats);
            if let Some(ref audit_path) = parsed.audit_log {
                append_audit_log(audit_path, &parsed.command, &json);
            }
            println!("{json}");
            if cap.report.success() {
                ExitCode::SUCCESS
            } else if cap.report.timed_out {
                ExitCode::from(124)
            } else if let Some(code) = cap.report.exit_code {
                ExitCode::from((code & 0xFF) as u8)
            } else if let Some(sig) = cap.report.signal {
                ExitCode::from(((128 + sig) & 0xFF) as u8)
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            let err_json = format!(
                "{{\"ok\":false,\"error\":\"{}\"}}",
                json_escape(&e.to_string())
            );
            if let Some(ref audit_path) = parsed.audit_log {
                append_audit_log(audit_path, &parsed.command, &err_json);
            }
            println!("{err_json}");
            ExitCode::from(1)
        }
    }
}

fn cmd_learn(args: &[String]) -> ExitCode {
    let mut out_path: Option<PathBuf> = None;
    let mut strict_allowlist = false;
    let mut merge = false;
    let mut i = 0;
    let mut cmd_start: Option<usize> = None;

    while i < args.len() {
        let raw = args[i].as_str();
        if raw == "--" {
            cmd_start = Some(i + 1);
            break;
        }
        let (flag, eq_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        match flag {
            "-h" | "--help" => {
                if eq_val.is_some() {
                    eprintln!("rsb learn: option '{flag}' does not take a value");
                    return ExitCode::from(2);
                }
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--strict" => {
                if eq_val.is_some() {
                    eprintln!("rsb learn: option '--strict' does not take a value");
                    return ExitCode::from(2);
                }
                strict_allowlist = true;
            }
            "--merge" => {
                if eq_val.is_some() {
                    eprintln!("rsb learn: option '--merge' does not take a value");
                    return ExitCode::from(2);
                }
                merge = true;
            }
            "--out" | "-o" => {
                let p = if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        eprintln!("rsb learn: --out requires a file path");
                        return ExitCode::from(2);
                    };
                    v.clone()
                };
                out_path = Some(PathBuf::from(p));
            }
            other if other.starts_with('-') => {
                eprintln!("rsb learn: unknown option '{raw}'");
                return ExitCode::from(2);
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
        i += 1;
    }

    if merge && out_path.is_none() {
        eprintln!("rsb learn: --merge requires --out <PATH>");
        return ExitCode::from(2);
    }

    let Some(start) = cmd_start else {
        eprintln!(
            "rsb learn: missing command (use `rsb learn [--strict] [--merge] [--out sandbox.toml] -- <CMD>`)"
        );
        return ExitCode::from(2);
    };
    let cmd = &args[start..];
    if cmd.is_empty() {
        eprintln!("rsb learn: missing command after `--`");
        return ExitCode::from(2);
    }

    // Load existing profile BEFORE tracing when `--merge` is requested so we can
    // keep `seccomp` mode consistent (`allowlist` vs `denylist`).
    let existing_for_merge = if merge
        && let Some(ref path) = out_path
        && path.exists()
    {
        let existing = match SandboxProfile::from_file(path) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "rsb learn: failed to load existing {} for --merge: {e}",
                    path.display()
                );
                return ExitCode::from(1);
            }
        };
        if existing.allow_syscalls.is_some() && !strict_allowlist {
            eprintln!(
                "[rsb learn] existing profile uses seccomp allowlist; auto-enabling --strict for --merge"
            );
            strict_allowlist = true;
        } else if existing.allow_syscalls.is_none() && strict_allowlist {
            eprintln!(
                "rsb learn: cannot merge --strict allowlist into existing denylist profile {} (re-learn without --merge or without --strict)",
                path.display()
            );
            return ExitCode::from(2);
        }
        Some(existing)
    } else {
        None
    };

    match rsb_core::learn_policy_with_options(&cmd[0], &cmd[1..], strict_allowlist) {
        Ok(report) => {
            eprintln!(
                "[rsb learn] observed {} unique syscalls, {} read paths, {} write paths, network={}, seccomp_mode={}",
                report.observed_syscalls.len(),
                report.read_paths.len(),
                report.write_paths.len(),
                report.network_used,
                if strict_allowlist {
                    "allowlist"
                } else {
                    "denylist"
                }
            );
            let final_profile = if let Some(mut existing) = existing_for_merge {
                existing.merge(&report.profile);
                existing
            } else {
                report.profile
            };

            let toml = final_profile.to_toml();
            if let Some(path) = out_path {
                if let Err(e) = std::fs::write(&path, &toml) {
                    eprintln!("rsb learn: failed to write {}: {e}", path.display());
                    return ExitCode::from(1);
                }
                if merge {
                    eprintln!("[rsb learn] merged profile into {}", path.display());
                } else {
                    eprintln!("[rsb learn] wrote profile to {}", path.display());
                }
            } else {
                print!("{toml}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rsb learn error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Zero-dependency JSON serializer for `rsb ai-exec`.
fn format_ai_exec_json(cap: &CapturedExecutionReport, net_stats: Option<BridgeStats>) -> String {
    let r = &cap.report;
    let exit_code = r
        .exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "null".into());
    let signal = r
        .signal
        .map(|s| s.to_string())
        .unwrap_or_else(|| "null".into());
    let landlock_abi = r
        .landlock_abi
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".into());
    let mem_peak = r
        .memory_peak_bytes
        .map(|b| b.to_string())
        .unwrap_or_else(|| "null".into());
    let net_stats_json = net_stats
        .map(|s| s.to_json())
        .unwrap_or_else(|| "null".into());

    let mut diffs_json = String::from("[");
    for (idx, d) in cap.cow_diffs.iter().enumerate() {
        if idx > 0 {
            diffs_json.push(',');
        }
        let kind = match d.kind {
            CowChangeKind::Added => "added",
            CowChangeKind::Modified => "modified",
            CowChangeKind::Deleted => "deleted",
        };
        diffs_json.push_str(&format!(
            "{{\"target\":\"{}\",\"path\":\"{}\",\"kind\":\"{}\"}}",
            json_escape(&d.target.to_string_lossy()),
            json_escape(&d.rel_path.to_string_lossy()),
            kind,
        ));
    }
    diffs_json.push(']');

    format!(
        "{{\
\"ok\":{},\
\"exit_code\":{},\
\"signal\":{},\
\"timed_out\":{},\
\"setup_ms\":{:.3},\
\"total_ms\":{:.3},\
\"stdout\":\"{}\",\
\"stderr\":\"{}\",\
\"stdout_truncated\":{},\
\"stderr_truncated\":{},\
\"cow_diffs\":{},\
\"net_stats\":{},\
\"isolation\":{{\
\"namespaces\":{},\
\"landlock_abi\":{},\
\"seccomp_bpf_insns\":{},\
\"cgroup_v2\":{},\
\"memory_peak_bytes\":{}\
}}\
}}",
        r.success(),
        exit_code,
        signal,
        r.timed_out,
        r.setup_time.as_secs_f64() * 1000.0,
        r.total_time.as_secs_f64() * 1000.0,
        json_escape(&cap.stdout_lossy()),
        json_escape(&cap.stderr_lossy()),
        cap.stdout_truncated,
        cap.stderr_truncated,
        diffs_json,
        net_stats_json,
        r.namespaces_active,
        landlock_abi,
        r.seccomp_bpf_insns,
        r.cgroup_active,
        mem_peak,
    )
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

fn cmd_zygote_bench(args: &[String]) -> ExitCode {
    let mut use_ns = true;
    let mut iters: usize = 10;
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, eq_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        match flag {
            "-h" | "--help" => {
                if eq_val.is_some() {
                    eprintln!("rsb zygote-bench: option '{flag}' does not take a value");
                    return ExitCode::from(2);
                }
                println!("USAGE: rsb zygote-bench [--no-ns] [--iters <N>]");
                return ExitCode::SUCCESS;
            }
            "--no-ns" => {
                if eq_val.is_some() {
                    eprintln!("rsb zygote-bench: option '--no-ns' does not take a value");
                    return ExitCode::from(2);
                }
                use_ns = false;
            }
            "--iters" => {
                let v = if let Some(val) = eq_val {
                    val.to_string()
                } else {
                    i += 1;
                    let Some(val) = args.get(i) else {
                        eprintln!("rsb zygote-bench: --iters requires an integer");
                        return ExitCode::from(2);
                    };
                    val.clone()
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => iters = n,
                    _ => {
                        eprintln!("rsb zygote-bench: invalid --iters value '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            _ => {
                eprintln!("rsb zygote-bench: unknown option '{raw}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let code = "import json, math; print(json.dumps({'v': math.factorial(10)}))";

    // 1. Measure cold Python inside rsb
    let cold = match Sandbox::builder("/usr/bin/python3")
        .args(["-c", code])
        .namespaces(use_ns)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_network(false)
        .allow_system_runtime()
        .run_captured(64 * 1024)
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rsb zygote-bench (cold) error: {e}");
            return ExitCode::from(1);
        }
    };
    if !cold.report.success() {
        eprintln!(
            "rsb zygote-bench (cold) failed: exit={:?} signal={:?} stderr={}",
            cold.report.exit_code,
            cold.report.signal,
            String::from_utf8_lossy(&cold.stderr)
        );
        return ExitCode::from(1);
    }
    let cold_ms = cold.report.total_time.as_secs_f64() * 1000.0;

    // 2. Start warm Zygote pool
    let cfg = ZygoteConfig {
        namespaces: use_ns,
        landlock: landlock_abi_version().is_ok(),
        ..Default::default()
    };
    let mut pool = match ZygotePool::start_python(cfg) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rsb zygote-bench (zygote start) error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut total_rt_us: u128 = 0;
    let mut total_fork_us: u64 = 0;
    let mut min_rt_us: u128 = u128::MAX;
    let mut min_fork_us: u64 = u64::MAX;

    for _ in 0..iters {
        match pool.exec(code, Duration::from_secs(5)) {
            Ok(res) if res.success() => {
                let rt = res.roundtrip_time.as_micros();
                total_rt_us += rt;
                total_fork_us += res.fork_exec_us;
                min_rt_us = min_rt_us.min(rt);
                min_fork_us = min_fork_us.min(res.fork_exec_us);
            }
            Ok(res) => {
                eprintln!(
                    "zygote worker failed: exit={} stderr={}",
                    res.exit_code, res.stderr
                );
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("zygote exec error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let avg_rt_ms = (total_rt_us as f64) / (iters as f64) / 1000.0;
    let avg_fork_ms = (total_fork_us as f64) / (iters as f64) / 1000.0;
    let min_fork_ms = (min_fork_us as f64) / 1000.0;
    let speedup = cold_ms / avg_rt_ms.max(0.001);

    println!("=== rsb Zygote Benchmark ({iters} warm runs, ns={use_ns}) ===");
    println!("cold Python (rsb ai-exec):  {cold_ms:.3} ms");
    println!(
        "zygote one-time warmup:     {:.3} ms",
        pool.warmup_time.as_secs_f64() * 1000.0
    );
    println!(
        "warm zygote avg roundtrip:  {avg_rt_ms:.3} ms (min {:.3} ms)",
        min_rt_us as f64 / 1000.0
    );
    println!("warm zygote avg fork+exec:  {avg_fork_ms:.3} ms (min {min_fork_ms:.3} ms)");
    println!("speedup vs cold start:      {speedup:.1}x");

    if let Err(e) = pool.shutdown() {
        eprintln!("zygote shutdown error: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn append_audit_log(path: &std::path::Path, cmd: &[String], event_json: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let prog = cmd.first().map(String::as_str).unwrap_or("");
    let line = format!(
        "{{\"ts\":{ts},\"program\":\"{}\",\"event\":{event_json}}}\n",
        json_escape(prog)
    );
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut f) => {
            if let Err(e) = f.write_all(line.as_bytes()) {
                eprintln!(
                    "rsb: warning: failed to write audit log {}: {e}",
                    path.display()
                );
            }
        }
        Err(e) => {
            eprintln!(
                "rsb: warning: failed to open audit log {}: {e}",
                path.display()
            );
        }
    }
}

fn cmd_completions(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("bash") => {
            println!(
                "_rsb() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  if [[ $COMP_CWORD -eq 1 ]]; then\n    COMPREPLY=( $(compgen -W \"doctor info run ai-exec learn session rootfs supervise oci daemon daemon-exec completions zygote-bench\" -- \"$cur\") )\n  else\n    COMPREPLY=( $(compgen -W \"--profile --preset --audit-log --ro --ro-data --rw --cow --cow-size-mb --bind --mask --isolated-tmp-mb --isolate-time --gpu --backend --kvm-bin --kvm-kernel --kvm-rootfs --rootfs --cwd --hostname --net --no-net --allow-domain --allow-cidr --inject-header --port-forward --transparent-tap --no-transparent-tap --max-egress-bps --max-ingress-bps --no-ns --no-landlock --no-seccomp --no-sys-libs --mem-mb --pids --cpu-pct --fsize-mb --timeout-ms --max-output --stats --strict --merge --out --copy --trap --deny-all --bundle -b --root --force -f --out -o --iters --socket --workers\" -- \"$cur\") )\n  fi\n}}\ncomplete -F _rsb rsb"
            );
            ExitCode::SUCCESS
        }
        Some("zsh") => {
            println!(
                "#compdef rsb\n_arguments '1:command:(doctor info run ai-exec learn session rootfs supervise oci daemon daemon-exec completions zygote-bench)' '*:args:_files'"
            );
            ExitCode::SUCCESS
        }
        Some("fish") => {
            println!(
                "complete -c rsb -n '__fish_use_subcommand' -a 'doctor info run ai-exec learn session rootfs supervise oci daemon daemon-exec completions zygote-bench'"
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("USAGE: rsb completions <bash|zsh|fish>");
            ExitCode::from(2)
        }
    }
}

fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn ensure_secure_sessions_root() -> Result<PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(0);
    let root = if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
        && PathBuf::from(&xdg).is_absolute()
    {
        PathBuf::from(xdg).join("rsb-sessions")
    } else {
        std::env::temp_dir().join(format!("rsb-sessions-{uid}"))
    };

    match std::fs::symlink_metadata(&root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "sessions root '{}' is not a regular directory",
                    root.display()
                ));
            }
            if meta.uid() != uid {
                return Err(format!(
                    "sessions root '{}' is owned by uid {}, expected {uid}",
                    root.display(),
                    meta.uid()
                ));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(format!(
                    "sessions root '{}' has unsafe permissions {:o} (expected 0700)",
                    root.display(),
                    meta.mode() & 0o777
                ));
            }
            Ok(root)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|err| {
                    format!("failed to create sessions root '{}': {err}", root.display())
                })?;
            Ok(root)
        }
        Err(e) => Err(format!(
            "failed to inspect sessions root '{}': {e}",
            root.display()
        )),
    }
}

fn generate_session_id() -> String {
    use std::io::Read as _;
    let mut bytes = [0u8; 8];
    let val = if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(&mut bytes).is_ok()
    {
        u64::from_ne_bytes(bytes)
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        nanos ^ ((std::process::id() as u64) << 32) ^ (&bytes as *const [u8; 8] as usize as u64)
    };
    format!("s{val:016x}")
}

fn cmd_session(args: &[String]) -> ExitCode {
    let Some(action) = args.first().map(String::as_str) else {
        eprintln!("USAGE: rsb session <start|exec|ls|snapshot|restore|fork|stop> [ARGS...]");
        return ExitCode::from(2);
    };
    if matches!(action, "-h" | "--help") {
        println!("USAGE: rsb session <start|exec|ls|snapshot|restore|fork|stop> [ARGS...]");
        return ExitCode::SUCCESS;
    }
    let root = match ensure_secure_sessions_root() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rsb session: {e}");
            return ExitCode::from(1);
        }
    };
    match action {
        "start" => {
            let mut preset = "python-ai".to_string();
            let mut i = 1;
            while i < args.len() {
                let raw = args[i].as_str();
                let (flag, eq_val) = if raw.starts_with("--") {
                    match raw.split_once('=') {
                        Some((f, v)) => (f, Some(v)),
                        None => (raw, None),
                    }
                } else {
                    (raw, None)
                };
                match flag {
                    "--preset" => {
                        let p = if let Some(v) = eq_val {
                            v.to_string()
                        } else {
                            i += 1;
                            let Some(v) = args.get(i) else {
                                eprintln!("rsb session start: --preset requires a name");
                                return ExitCode::from(2);
                            };
                            v.clone()
                        };
                        preset = p;
                    }
                    "-h" | "--help" => {
                        println!("USAGE: rsb session start [--preset <NAME>]");
                        return ExitCode::SUCCESS;
                    }
                    _ => {
                        eprintln!("rsb session start: unknown option '{raw}'");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let mut profile = match SandboxProfile::preset(&preset) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("rsb session start: {e}");
                    return ExitCode::from(2);
                }
            };
            let id = generate_session_id();
            let sdir = root.join(&id);
            let work = sdir.join("work");
            {
                use std::os::unix::fs::DirBuilderExt;
                if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&sdir) {
                    eprintln!("rsb session start: failed to create session dir: {e}");
                    return ExitCode::from(1);
                }
                if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&work) {
                    let _ = std::fs::remove_dir_all(&sdir);
                    eprintln!("rsb session start: failed to create work dir: {e}");
                    return ExitCode::from(1);
                }
            }
            profile.rw.push(work.clone());
            if let Err(e) = std::fs::write(sdir.join("profile.toml"), profile.to_toml()) {
                let _ = std::fs::remove_dir_all(&sdir);
                eprintln!("rsb session start: {e}");
                return ExitCode::from(1);
            }
            println!("{id}");
            ExitCode::SUCCESS
        }
        "ls" => {
            if let Ok(entries) = std::fs::read_dir(&root) {
                for e in entries.flatten() {
                    if e.path().is_dir() {
                        println!("{}", e.file_name().to_string_lossy());
                    }
                }
            }
            ExitCode::SUCCESS
        }
        "stop" => {
            let Some(id) = args.get(1) else {
                eprintln!("USAGE: rsb session stop <SESSION_ID>");
                return ExitCode::from(2);
            };
            if !is_valid_session_id(id) {
                eprintln!("rsb session stop: invalid session id '{id}'");
                return ExitCode::from(2);
            }
            let sdir = root.join(id);
            if !sdir.exists() {
                eprintln!("rsb session stop: session '{id}' not found");
                return ExitCode::from(1);
            }
            if let Err(e) = std::fs::remove_dir_all(&sdir) {
                eprintln!("rsb session stop: failed to remove session '{id}': {e}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        "snapshot" => {
            let (Some(id), Some(name)) = (args.get(1), args.get(2)) else {
                eprintln!("USAGE: rsb session snapshot <SESSION_ID> <SNAPSHOT_NAME>");
                return ExitCode::from(2);
            };
            if !is_valid_session_id(id) {
                eprintln!("rsb session snapshot: invalid session id '{id}'");
                return ExitCode::from(2);
            }
            let sdir = root.join(id);
            let work = sdir.join("work");
            if !work.is_dir() {
                eprintln!("rsb session snapshot: session '{id}' not found");
                return ExitCode::from(1);
            }
            match snapshot_dir(&sdir.join("snapshots"), &work, name) {
                Ok(meta) => {
                    println!("{}", meta.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb session snapshot error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "restore" => {
            let (Some(id), Some(name)) = (args.get(1), args.get(2)) else {
                eprintln!("USAGE: rsb session restore <SESSION_ID> <SNAPSHOT_NAME>");
                return ExitCode::from(2);
            };
            if !is_valid_session_id(id) {
                eprintln!("rsb session restore: invalid session id '{id}'");
                return ExitCode::from(2);
            }
            let sdir = root.join(id);
            let work = sdir.join("work");
            if !sdir.is_dir() {
                eprintln!("rsb session restore: session '{id}' not found");
                return ExitCode::from(1);
            }
            match restore_snapshot(&sdir.join("snapshots"), &work, name) {
                Ok(meta) => {
                    println!("{}", meta.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb session restore error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "fork" => {
            let (Some(id), Some(name)) = (args.get(1), args.get(2)) else {
                eprintln!("USAGE: rsb session fork <SESSION_ID> <SNAPSHOT_NAME>");
                return ExitCode::from(2);
            };
            if !is_valid_session_id(id) {
                eprintln!("rsb session fork: invalid session id '{id}'");
                return ExitCode::from(2);
            }
            let sdir = root.join(id);
            if !sdir.is_dir() {
                eprintln!("rsb session fork: session '{id}' not found");
                return ExitCode::from(1);
            }
            let new_id = generate_session_id();
            let new_sdir = root.join(&new_id);
            match branch_session_from_snapshot(&sdir.join("snapshots"), &sdir, name, &new_sdir) {
                Ok(_) => {
                    println!("{new_id}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb session fork error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "exec" => {
            let Some(id) = args.get(1) else {
                eprintln!("USAGE: rsb session exec <SESSION_ID> -- <CMD> [ARGS...]");
                return ExitCode::from(2);
            };
            if !is_valid_session_id(id) {
                eprintln!("rsb session exec: invalid session id '{id}'");
                return ExitCode::from(2);
            }
            for arg in &args[2..] {
                if arg == "--" {
                    break;
                }
                let flag = arg.split_once('=').map(|(f, _)| f).unwrap_or(arg.as_str());
                if flag == "--profile" || flag == "--preset" {
                    eprintln!("rsb session exec: cannot override session profile with '{flag}'");
                    return ExitCode::from(2);
                }
            }
            let sdir = root.join(id);
            let prof_path = sdir.join("profile.toml");
            let work = sdir.join("work");
            if !prof_path.is_file() {
                eprintln!("rsb session exec: session '{id}' not found");
                return ExitCode::from(1);
            }
            let mut forwarded = vec![
                "--profile".to_string(),
                prof_path.to_string_lossy().into_owned(),
                "--cwd".to_string(),
                work.to_string_lossy().into_owned(),
            ];
            forwarded.extend(args[2..].iter().cloned());
            cmd_ai_exec(&forwarded)
        }
        other => {
            eprintln!(
                "rsb session: unknown action '{other}' (expected start, exec, ls, snapshot, restore, fork, stop)"
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_rootfs(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("-h" | "--help") => {
            println!("USAGE: rsb rootfs init <DIR> [--copy <BIN>...]");
            ExitCode::SUCCESS
        }
        Some("init") => {
            let mut dir: Option<PathBuf> = None;
            let mut copy_bins: Vec<PathBuf> = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-h" | "--help" => {
                        println!("USAGE: rsb rootfs init <DIR> [--copy <BIN>...]");
                        return ExitCode::SUCCESS;
                    }
                    "--copy" => {
                        i += 1;
                        let Some(bin) = args.get(i) else {
                            eprintln!("rsb rootfs init: --copy requires a binary path");
                            return ExitCode::from(2);
                        };
                        copy_bins.push(PathBuf::from(bin));
                    }
                    other if other.starts_with('-') => {
                        eprintln!("rsb rootfs init: unknown option '{other}'");
                        return ExitCode::from(2);
                    }
                    pos => {
                        if dir.is_some() {
                            eprintln!("rsb rootfs init: unexpected extra argument '{pos}'");
                            return ExitCode::from(2);
                        }
                        dir = Some(PathBuf::from(pos));
                    }
                }
                i += 1;
            }
            let Some(root) = dir else {
                eprintln!("USAGE: rsb rootfs init <DIR> [--copy <BIN>...]");
                return ExitCode::from(2);
            };
            match init_minimal_rootfs(&root, &copy_bins) {
                Ok(()) => {
                    println!("{}", root.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb rootfs init error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprintln!("USAGE: rsb rootfs init <DIR> [--copy <BIN>...]");
            ExitCode::from(2)
        }
    }
}

fn cmd_supervise(args: &[String]) -> ExitCode {
    let mut trapped: Vec<u32> = Vec::new();
    let mut deny_all = false;
    let mut cmd_start: Option<usize> = None;
    let mut i = 0usize;
    while i < args.len() {
        let raw = args[i].as_str();
        if raw == "--" {
            cmd_start = Some(i + 1);
            break;
        }
        let (flag, eq_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        match flag {
            "-h" | "--help" => {
                println!(
                    "USAGE: rsb supervise --trap <SYSCALL_NR> [--trap ...] [--deny-all] -- <CMD> [ARGS...]"
                );
                return ExitCode::SUCCESS;
            }
            "--trap" => {
                let v = if let Some(val) = eq_val {
                    val.to_string()
                } else {
                    i += 1;
                    let Some(val) = args.get(i) else {
                        eprintln!("rsb supervise: --trap requires a syscall number");
                        return ExitCode::from(2);
                    };
                    val.clone()
                };
                match v.parse::<u32>() {
                    Ok(nr) => trapped.push(nr),
                    Err(_) => {
                        eprintln!("rsb supervise: invalid syscall number '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--deny-all" => {
                if eq_val.is_some() {
                    eprintln!("rsb supervise: --deny-all does not take a value");
                    return ExitCode::from(2);
                }
                deny_all = true;
            }
            other if other.starts_with('-') => {
                eprintln!("rsb supervise: unknown option '{other}'");
                return ExitCode::from(2);
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
        i += 1;
    }

    let Some(start) = cmd_start else {
        eprintln!("rsb supervise: missing command (use `-- <CMD> [ARGS...]`)");
        return ExitCode::from(2);
    };
    if start >= args.len() {
        eprintln!("rsb supervise: missing command after `--`");
        return ExitCode::from(2);
    }
    if trapped.is_empty() {
        eprintln!("rsb supervise: pass at least one `--trap <SYSCALL_NR>`");
        return ExitCode::from(2);
    }

    let mut engine = LivePolicyEngine::new();
    for nr in trapped {
        engine = engine.rule(
            nr,
            if deny_all {
                LivePolicyAction::Deny(1)
            } else {
                LivePolicyAction::Prompt
            },
        );
    }

    let cmd = &args[start..];
    let res = run_with_live_policy(&cmd[0], &cmd[1..], &mut engine, |notif| {
        use std::io::{BufRead, Write};
        eprint!(
            "[rsb hitl] pid={} syscall={} -> [y] allow once / [a] allow always / [n] deny once / [d] deny always: ",
            notif.pid, notif.data.nr
        );
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_err() {
            return HitlDecision::DenyOnce(1);
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => HitlDecision::AllowOnce,
            "a" | "always" => HitlDecision::AllowAlways,
            "d" | "deny-always" => HitlDecision::DenyAlways(1),
            _ => HitlDecision::DenyOnce(1),
        }
    });

    match res {
        Ok(report) => {
            eprintln!(
                "[rsb supervise] intercepted={} allowed={} denied={} prompted={}",
                report.supervised.intercepted_count,
                report.allowed_count,
                report.denied_count,
                report.prompted_count
            );
            if let Some(code) = report.supervised.exit_code {
                ExitCode::from((code & 0xFF) as u8)
            } else if let Some(sig) = report.supervised.signal {
                ExitCode::from(((128 + sig) & 0xFF) as u8)
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("rsb supervise error: {e}");
            ExitCode::from(1)
        }
    }
}

fn parse_oci_signal(spec: &str) -> Result<i32, String> {
    let norm = spec.trim().to_ascii_uppercase();
    if let Ok(n) = norm.parse::<i32>()
        && n > 0
    {
        return Ok(n);
    }
    match norm.strip_prefix("SIG").unwrap_or(&norm) {
        "HUP" => Ok(1),
        "INT" => Ok(2),
        "QUIT" => Ok(3),
        "KILL" => Ok(9),
        "TERM" => Ok(15),
        "STOP" => Ok(19),
        "CONT" => Ok(18),
        "USR1" => Ok(10),
        "USR2" => Ok(12),
        _ => Err(format!("unknown signal '{spec}'")),
    }
}

fn cmd_oci(args: &[String]) -> ExitCode {
    let mut state_root_opt: Option<PathBuf> = None;
    let mut filtered: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let raw = args[i].as_str();
        if raw == "--root" {
            i += 1;
            let Some(p) = args.get(i) else {
                eprintln!("rsb oci: --root requires a directory path");
                return ExitCode::from(2);
            };
            state_root_opt = Some(PathBuf::from(p));
        } else if let Some(val) = raw.strip_prefix("--root=") {
            state_root_opt = Some(PathBuf::from(val));
        } else {
            filtered.push(args[i].clone());
        }
        i += 1;
    }

    let Some(action) = filtered.first().map(String::as_str) else {
        eprintln!(
            "USAGE: rsb oci [--root <DIR>] <create|start|state|pause|resume|kill|delete|run> ..."
        );
        return ExitCode::from(2);
    };
    if matches!(action, "-h" | "--help") {
        println!(
            "USAGE: rsb oci [--root <DIR>] <create|start|state|pause|resume|kill|delete|run> ..."
        );
        return ExitCode::SUCCESS;
    }
    let state_root = match state_root_opt {
        Some(p) => p,
        None => match default_oci_state_root() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("rsb oci error: {e}");
                return ExitCode::from(1);
            }
        },
    };
    let rest = &filtered[1..];

    match action {
        "create" | "run" => {
            let mut bundle: Option<PathBuf> = None;
            let mut pos: Vec<String> = Vec::new();
            let mut j = 0usize;
            while j < rest.len() {
                let raw = rest[j].as_str();
                if raw == "--bundle" || raw == "-b" {
                    j += 1;
                    let Some(p) = rest.get(j) else {
                        eprintln!("rsb oci {action}: --bundle requires a directory");
                        return ExitCode::from(2);
                    };
                    bundle = Some(PathBuf::from(p));
                } else if let Some(v) = raw.strip_prefix("--bundle=") {
                    bundle = Some(PathBuf::from(v));
                } else if raw.starts_with('-') {
                    eprintln!("rsb oci {action}: unknown option '{raw}'");
                    return ExitCode::from(2);
                } else {
                    pos.push(rest[j].clone());
                }
                j += 1;
            }
            let Some(id) = pos.first() else {
                eprintln!("USAGE: rsb oci {action} --bundle <DIR> <CONTAINER_ID>");
                return ExitCode::from(2);
            };
            let bundle_dir = bundle.unwrap_or_else(|| PathBuf::from("."));
            if action == "create" {
                match oci_create(&state_root, id, &bundle_dir) {
                    Ok(st) => {
                        println!("{}", st.to_json());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("rsb oci create error: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                match oci_run(&state_root, id, &bundle_dir) {
                    Ok(report) => {
                        if let Some(code) = report.exit_code {
                            ExitCode::from((code & 0xFF) as u8)
                        } else if let Some(sig) = report.signal {
                            ExitCode::from(((128 + sig) & 0xFF) as u8)
                        } else {
                            ExitCode::FAILURE
                        }
                    }
                    Err(e) => {
                        eprintln!("rsb oci run error: {e}");
                        ExitCode::from(1)
                    }
                }
            }
        }
        "start" => {
            let Some(id) = rest.first() else {
                eprintln!("USAGE: rsb oci start <CONTAINER_ID>");
                return ExitCode::from(2);
            };
            match oci_start(&state_root, id) {
                Ok(st) => {
                    println!("{}", st.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb oci start error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "state" => {
            let Some(id) = rest.first() else {
                eprintln!("USAGE: rsb oci state <CONTAINER_ID>");
                return ExitCode::from(2);
            };
            match oci_state(&state_root, id) {
                Ok(st) => {
                    println!("{}", st.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb oci state error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "pause" => {
            let Some(id) = rest.first() else {
                eprintln!("USAGE: rsb oci pause <CONTAINER_ID>");
                return ExitCode::from(2);
            };
            match oci_pause(&state_root, id) {
                Ok(st) => {
                    println!("{}", st.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb oci pause error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "resume" => {
            let Some(id) = rest.first() else {
                eprintln!("USAGE: rsb oci resume <CONTAINER_ID>");
                return ExitCode::from(2);
            };
            match oci_resume(&state_root, id) {
                Ok(st) => {
                    println!("{}", st.to_json());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rsb oci resume error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "kill" => {
            let Some(id) = rest.first() else {
                eprintln!("USAGE: rsb oci kill <CONTAINER_ID> [SIGNAL]");
                return ExitCode::from(2);
            };
            let sig = match rest.get(1) {
                Some(s) => match parse_oci_signal(s) {
                    Ok(n) => n,
                    Err(msg) => {
                        eprintln!("rsb oci kill: {msg}");
                        return ExitCode::from(2);
                    }
                },
                None => 15, // SIGTERM
            };
            match oci_kill(&state_root, id, sig) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("rsb oci kill error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "delete" => {
            let mut force = false;
            let mut id: Option<String> = None;
            for arg in rest {
                if arg == "--force" || arg == "-f" {
                    force = true;
                } else if arg.starts_with('-') {
                    eprintln!("rsb oci delete: unknown option '{arg}'");
                    return ExitCode::from(2);
                } else {
                    id = Some(arg.clone());
                }
            }
            let Some(id) = id else {
                eprintln!("USAGE: rsb oci delete [--force] <CONTAINER_ID>");
                return ExitCode::from(2);
            };
            match oci_delete(&state_root, &id, force) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("rsb oci delete error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("rsb oci: unknown action '{other}'");
            ExitCode::from(2)
        }
    }
}

fn cmd_daemon(args: &[String]) -> ExitCode {
    let mut socket: Option<PathBuf> = None;
    let mut workers: usize = 4;
    let mut i = 0usize;
    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, eq_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        match flag {
            "-h" | "--help" => {
                println!("USAGE: rsb daemon --socket <PATH> [--workers <N>]");
                return ExitCode::SUCCESS;
            }
            "--socket" => {
                let p = if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        eprintln!("rsb daemon: --socket requires a path");
                        return ExitCode::from(2);
                    };
                    v.clone()
                };
                socket = Some(PathBuf::from(p));
            }
            "--workers" => {
                let w = if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        eprintln!("rsb daemon: --workers requires an integer");
                        return ExitCode::from(2);
                    };
                    v.clone()
                };
                match w.parse::<usize>() {
                    Ok(n) if n > 0 => workers = n,
                    _ => {
                        eprintln!("rsb daemon: invalid --workers '{w}'");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("rsb daemon: unknown option '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(sock) = socket else {
        eprintln!("USAGE: rsb daemon --socket <PATH> [--workers <N>]");
        return ExitCode::from(2);
    };
    eprintln!(
        "[rsb daemon] listening on {} (workers={workers})",
        sock.display()
    );
    match DaemonServer::run_daemon(
        &sock,
        PoolConfig {
            max_workers: workers,
        },
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsb daemon error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_daemon_exec(args: &[String]) -> ExitCode {
    let mut socket: Option<PathBuf> = None;
    let mut preset: Option<String> = Some("strict-offline".to_string());
    let mut namespaces: Option<bool> = None;
    let mut timeout_ms: Option<u64> = Some(DEFAULT_AI_TIMEOUT_MS);
    let mut cmd_start: Option<usize> = None;
    let mut i = 0usize;
    while i < args.len() {
        let raw = args[i].as_str();
        if raw == "--" {
            cmd_start = Some(i + 1);
            break;
        }
        let (flag, eq_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        match flag {
            "-h" | "--help" => {
                println!(
                    "USAGE: rsb daemon-exec --socket <PATH> [--preset <NAME>] [--timeout-ms <MS>] -- <CMD> [ARGS...]"
                );
                return ExitCode::SUCCESS;
            }
            "--socket" => {
                let p = if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        eprintln!("rsb daemon-exec: --socket requires a path");
                        return ExitCode::from(2);
                    };
                    v.clone()
                };
                socket = Some(PathBuf::from(p));
            }
            "--preset" => {
                let p = if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        eprintln!("rsb daemon-exec: --preset requires a name");
                        return ExitCode::from(2);
                    };
                    v.clone()
                };
                preset = Some(p);
            }
            "--no-ns" => {
                if eq_val.is_some() {
                    eprintln!("rsb daemon-exec: --no-ns does not take a value");
                    return ExitCode::from(2);
                }
                namespaces = Some(false);
            }
            "--timeout-ms" => {
                let t = if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        eprintln!("rsb daemon-exec: --timeout-ms requires an integer");
                        return ExitCode::from(2);
                    };
                    v.clone()
                };
                match t.parse::<u64>() {
                    Ok(ms) => timeout_ms = Some(ms),
                    Err(_) => {
                        eprintln!("rsb daemon-exec: invalid --timeout-ms '{t}'");
                        return ExitCode::from(2);
                    }
                }
            }
            other if other.starts_with('-') => {
                eprintln!("rsb daemon-exec: unknown option '{other}'");
                return ExitCode::from(2);
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
        i += 1;
    }
    let (Some(sock), Some(start)) = (socket, cmd_start) else {
        eprintln!(
            "USAGE: rsb daemon-exec --socket <PATH> [--preset <NAME>] [--no-ns] [--timeout-ms <MS>] -- <CMD> [ARGS...]"
        );
        return ExitCode::from(2);
    };
    if start >= args.len() {
        eprintln!("rsb daemon-exec: missing command after `--`");
        return ExitCode::from(2);
    }
    let job = PoolJob {
        program: args[start].clone(),
        args: args[start + 1..].to_vec(),
        preset,
        namespaces,
        timeout_ms,
        ..PoolJob::default()
    };
    match daemon_exec(&sock, &job) {
        Ok(json) => {
            println!("{json}");
            daemon_response_exit_code(&json)
        }
        Err(e) => {
            eprintln!("rsb daemon-exec error: {e}");
            ExitCode::from(1)
        }
    }
}

fn daemon_response_exit_code(json: &str) -> ExitCode {
    if json.contains("\"ok\":true") {
        return ExitCode::SUCCESS;
    }
    if json.contains("\"timed_out\":true") {
        return ExitCode::from(124);
    }
    if let Some(rest) = json.split("\"exit_code\":").nth(1) {
        let num: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        if let Ok(code) = num.parse::<i32>()
            && code != 0
        {
            return ExitCode::from((code & 0xFF) as u8);
        }
    }
    if let Some(rest) = json.split("\"signal\":").nth(1) {
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(sig) = num.parse::<i32>()
            && sig > 0
        {
            return ExitCode::from(((128 + sig) & 0xFF) as u8);
        }
    }
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(subcmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    match subcmd {
        "doctor" => cmd_doctor(&args[1..]),
        "info" => cmd_info(),
        "run" => cmd_run(&args[1..]),
        "ai-exec" => cmd_ai_exec(&args[1..]),
        "learn" => cmd_learn(&args[1..]),
        "session" => cmd_session(&args[1..]),
        "supervise" => cmd_supervise(&args[1..]),
        "rootfs" => cmd_rootfs(&args[1..]),
        "oci" => cmd_oci(&args[1..]),
        "daemon" => cmd_daemon(&args[1..]),
        "daemon-exec" => cmd_daemon_exec(&args[1..]),
        "completions" => cmd_completions(&args[1..]),
        "zygote-bench" => cmd_zygote_bench(&args[1..]),
        "-h" | "--help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("rsb: unknown subcommand '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

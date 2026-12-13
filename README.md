<div align="center">

# `rust-sandbox` (`rsb`)

**Rootless Linux process sandbox in pure Rust**

*Namespaces · Landlock LSM · Seccomp-BPF · Cgroups v2 · OverlayFS CoW · `smoltcp` TAP*

<p>
  <a href="https://github.com/Shura5860/rust-sandbox/actions/workflows/ci.yml">
    <img src="https://github.com/Shura5860/rust-sandbox/actions/workflows/ci.yml/badge.svg" alt="CI Status" />
  </a>
  <a href="https://crates.io/crates/rsb-sandbox">
    <img src="https://img.shields.io/crates/v/rsb-sandbox?style=flat-square&color=d97706" alt="crates.io" />
  </a>
  <a href="https://github.com/Shura5860/rust-sandbox/releases">
    <img src="https://img.shields.io/github/v/release/Shura5860/rust-sandbox?style=flat-square&color=0ea5e9" alt="Latest Release" />
  </a>
  <img src="https://img.shields.io/badge/Rust-1.88%2B-dea584?style=flat-square&logo=rust" alt="Rust 1.88+" />
  <img src="https://img.shields.io/badge/Platform-Linux-222222?style=flat-square&logo=linux" alt="Linux" />
  <a href="LICENSE-MIT">
    <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-2563eb?style=flat-square" alt="License" />
  </a>
</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#rust--python-api">Rust &amp; Python API</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="README.tr.md">Türkçe</a>
</p>

</div>

---

`rsb` runs untrusted binaries, scripts, and AI-agent code inside a rootless Linux sandbox. It talks directly to Linux kernel primitives (namespaces, Landlock, Seccomp-BPF, Cgroups v2, OverlayFS) without shelling out to Docker, `bwrap`, or `libseccomp`, and ships as a static CLI (`rsb`), a Rust library (`rsb-sandbox`), and a C/Python FFI shared library (`librsb_ffi.so`).

## Quick Start

### Install

```bash
# Static x86_64 musl binary (SHA256-verified, installs to ~/.local/bin/rsb)
curl -fsSL https://raw.githubusercontent.com/Shura5860/rust-sandbox/main/packaging/install.sh | sh

# Or install CLI / add Rust crate via Cargo
cargo install rsb-cli
cargo add rsb-sandbox
```

To build the full workspace (`rsb` CLI and `librsb_ffi.so`) from source, run `cargo build --workspace --release` or `nix build`.

### First Run

```bash
# 1. Check kernel support (Landlock, userns, Cgroups v2, TAP, KVM, GPU)
rsb doctor

# 2. Run a command with read-only system libs and one writable directory
rsb run --rw ./work --stats -- /bin/sh -c 'echo hello > ./work/out.txt'

# 3. Run untrusted code in JSON mode with safe AI defaults and audit logging
rsb ai-exec --preset strict-offline --audit-log ./audit.jsonl -- \
  /usr/bin/python3 -c 'print(6 * 7)'
```

Example output (`rsb ai-exec` on Linux `7.3.8-arch1-1`, `x86_64`):

```json
{"ok":true,"exit_code":0,"signal":null,"timed_out":false,"setup_ms":7.458,"total_ms":22.670,"stdout":"42\n","stderr":"","stdout_truncated":false,"stderr_truncated":false,"cow_diffs":[],"net_stats":null,"isolation":{"namespaces":true,"landlock_abi":11,"seccomp_bpf_insns":113,"cgroup_v2":true,"memory_peak_bytes":4182016}}
```

Example `rsb doctor` output:

```text
=== rust-sandbox (rsb v0.3.0) Doctor ===
[OK]   kernel:        7.3.8-arch1-1 (x86_64)
[OK]   landlock:      ABI v11 (fs + tcp + scope)
[OK]   namespaces:    full rootless sandbox self-test passed (8.32ms)
[OK]   cgroup_v2:     delegated (/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice)
[OK]   tap/tun:       /dev/net/tun ready (--transparent-tap & --port-forward)
[INFO] kvm_microvm:   optional (--backend kvm requires /dev/kvm rw + firecracker/cloud-hypervisor)
[OK]   gpu:           detected (dri=true, nvidia=true) — use --gpu dri|nvidia|all
```

### Which command should I use?

| Goal | Command |
| :--- | :--- |
| Check kernel / AppArmor / cgroup readiness | `rsb doctor` |
| Run an interactive binary or shell command | `rsb run --rw ./work -- <CMD>` |
| Run untrusted AI-generated code (JSON output + safe defaults) | `rsb ai-exec --preset python-ai -- <CMD>` |
| Auto-generate a least-privilege `sandbox.toml` | `rsb learn --strict --out sandbox.toml -- <CMD>` |
| Persist files across runs with `snapshot` / `fork` | `rsb session start` -> `exec` / `snapshot` / `fork` |
| Serve high-throughput requests over an `AF_UNIX` pool | `rsb daemon --socket /tmp/rsb.sock --workers 4` |
| Run OCI bundles or KVM MicroVMs | `rsb oci run` / `rsb run --backend kvm` |

## Isolation Flow

```text
Parent (rsb)
  ├─► Cgroups v2 leaf setup (memory.max, memory.swap.max=0, pids.max, cpu.max, io.max)
  ├─► clone3 (USER | PID | MOUNT | IPC | UTS | NET) ──[ENOSYS]──► clone(2) fallback
  │     ├─► OverlayFS CoW (--cow) / pivot_root (--rootfs) + masked /proc & /sys
  │     ├─► RLIMIT_CORE=0, close_range, capability drop, sanitized env
  │     ├─► Landlock LSM (ABI v1–v6+: fs paths, TCP bind/connect, socket/signal scope)
  │     ├─► Seccomp-BPF (cBPF + x32/TIOCSTI block, allowlist, or SECCOMP_RET_USER_NOTIF)
  │     └─► execve(target)
  └─► Optional smoltcp L2/L3 TAP bridge (CLONE_NEWNET + tap0: UDP/53 DNS + TLS SNI + SSRF)
```

## Rust & Python API

### Rust (`rsb-sandbox`)

```rust
use rsb_sandbox::Sandbox;
use std::time::Duration;

fn main() -> Result<(), rsb_sandbox::SandboxError> {
    let out = Sandbox::builder("/usr/bin/python3")
        .args(["-c", "print(6 * 7)"])
        .allow_system_runtime()
        .timeout(Duration::from_secs(5))
        .run_captured(64 * 1024)?;

    println!("{}", out.stdout_lossy());
    Ok(())
}
```

### Python (`bindings/python/rsb.py`)

```python
from bindings.python.rsb import RustSandboxFFI

rsb = RustSandboxFFI()  # loads librsb_ffi.so (or RSB_FFI_LIB)
res = rsb.exec(["/usr/bin/python3", "-c", "print(6 * 7)"], timeout_ms=5000)
print(res["stdout"])
```

See [bindings/c/rsb.h](bindings/c/rsb.h) for the C ABI (`rsb_exec_json`, `rsb_exec_profile_toml_json`, and the Zygote pool functions).

## Core Capabilities

- **Namespaces & Rootfs:** Spawns isolated `USER`, `PID`, `MOUNT`, `IPC`, `UTS`, and `NET` namespaces via `clone3` (with `clone(2)` fallback), runs an internal PID 1 subreaper, masks sensitive `/proc` and `/sys` paths, and supports `--rootfs` (`pivot_root`). See [ARCHITECTURE.md](ARCHITECTURE.md).
- **Landlock LSM (ABI v1–v6+):** Detects kernel ABI support at runtime; enforces path rules (v1+), TCP bind/connect blocking when network is disabled (v4+), and abstract UNIX socket / signal scoping (v6+).
- **Seccomp-BPF & `unotify`:** Pure-Rust classic BPF compiler checking `AUDIT_ARCH` and blocking `x32` ABI, `TIOCSTI`/`TIOCLINUX`, unauthorized socket domains, and optional strict allowlists, plus live userspace syscall supervision (`rsb supervise`).
- **Cgroups v2 & Resource Limits:** Attaches sibling leaves under delegated user slices to enforce `memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`, and `io.max`, combined with `RLIMIT_CORE=0`, `close_range`, and sanitized env defaults.
- **Ephemeral Copy-on-Write (`--cow`):** Mounts rootless `userxattr` OverlayFS over target directories so host files stay intact, reports `added` / `modified` / `deleted` diffs, and cleans up staging layers on exit.
- **Network Egress Filtering (`rsb-net`):** Domain/wildcard and IPv4/IPv6 CIDR allowlists with default SSRF protection via HTTP `CONNECT` proxy or transparent `CLONE_NEWNET` + `tap0` + `smoltcp` bridge (`--transparent-tap`, UDP/53 DNS filter, multi-record TLS SNI check without MITM, optional `--port-forward`).
- **Policy Learning (`rsb learn`):** Traces commands via `ptrace` on `x86_64` and `aarch64` to emit `sandbox.toml` profiles (`--strict` syscall allowlist, `--merge` multi-run union).
- **Sessions, Daemon, OCI & MicroVMs:** Persistent session workspaces (`snapshot`, `restore`, `fork`), concurrent `AF_UNIX` worker daemon (`rsb daemon`), OCI lifecycle (`rsb oci`), GPU passthrough (`--gpu`), and optional `--backend kvm` (`firecracker` / `cloud-hypervisor`).
- **Pre-warmed Zygote Pools:** Fork-on-demand Python and Node.js worker pools inheriting Landlock and Seccomp rules under per-request cgroup limits.

## Common Workflows

```bash
# Learn a strict profile across two runs and replay it
rsb learn --strict --out sandbox.toml -- /bin/sh -c 'echo run1'
rsb learn --merge  --out sandbox.toml -- /bin/sh -c 'echo run2'
rsb run --profile sandbox.toml -- /bin/sh -c 'echo run2'

# Run mutations against a real directory without touching the host copy
rsb ai-exec --cow ./work -- /bin/sh -c 'rm -rf ./work/*; echo temp > ./work/x'

# Transparent L2/L3 network filter (works even for binaries that ignore HTTP_PROXY)
rsb run --transparent-tap --allow-domain example.com:443 -- \
  /usr/bin/curl -sI https://example.com

# Stateful session with snapshot & fork
SID=$(rsb session start --preset python-ai)
rsb session exec "$SID" -- /usr/bin/python3 -c 'open("data.txt","w").write("42")'
rsb session snapshot "$SID" snap1
rsb session fork "$SID" snap1 --branch exp1
rsb session stop "$SID"
```

## Latency & Benchmarks

Measured locally on Linux `7.3.8-arch1-1` (`x86_64`, `ns=true`) using `rsb zygote-bench --iters 10`:

| Metric | Result |
| :--- | :--- |
| Cold Python (`rsb ai-exec`) | `22.405 ms` |
| Zygote one-time warmup | `35.818 ms` |
| Warm Zygote avg roundtrip | `3.031 ms` (min `1.850 ms`) |
| Warm Zygote avg `fork+exec` | `1.125 ms` (min `0.879 ms`) |
| Speedup vs cold start | `7.4x` |

Reproduce locally:

```bash
rsb zygote-bench --iters 10
bash benchmarks/bench.sh 20
```

## Workspace Layout

| Path | Description |
| :--- | :--- |
| `crates/rsb-sandbox` | Unified facade crate (`cargo add rsb-sandbox`) re-exporting `rsb-core`, `rsb-net`, and `rsb-sys`. |
| `crates/rsb-sys` | Raw Linux syscall wrappers (`rustix` `linux_raw`, `clone3`, Landlock, `seccomp`, `ptrace`, `tap`, `unotify`). |
| `crates/rsb-core` | Sandbox engine, cBPF compiler, Cgroups v2, OverlayFS CoW, `sandbox.toml`, `learn`, `snapshot`, `oci`, `microvm`, `daemon`, `ZygotePool`. |
| `crates/rsb-net` | Egress policy, SSRF guard, TLS SNI & DNS parsers, `EgressProxy`, and `smoltcp` `SlirpBridge`. |
| `crates/rsb-ffi` | C ABI shared library (`librsb_ffi.so`). |
| `crates/rsb-cli` | `rsb` CLI (`doctor`, `info`, `run`, `ai-exec`, `learn`, `session`, `daemon`, `oci`, `supervise`, `rootfs`, `completions`, `zygote-bench`). |
| `bindings/` | C header ([bindings/c/rsb.h](bindings/c/rsb.h)) and Python `ctypes` wrapper ([bindings/python/rsb.py](bindings/python/rsb.py)). |
| `fuzz/` | `cargo-fuzz` (`libFuzzer`) targets for TOML profile, TLS SNI, and DNS parsers. |
| `benchmarks/` | Reproducible startup & Zygote latency script ([benchmarks/bench.sh](benchmarks/bench.sh)). |
| `packaging/` | One-line installer ([packaging/install.sh](packaging/install.sh)), Nix flake, systemd unit, and release scripts. |

## Threat Model & Non-Goals

- **Process isolation by default:** Default execution relies on Linux kernel isolation primitives rather than a separate VM kernel. If your threat model includes untrusted code exploiting host kernel syscalls directly, use `--backend kvm` (`firecracker` / `cloud-hypervisor`). See [SECURITY.md](SECURITY.md) for boundaries and disclosure policy.
- **Linux only:** Supports Linux `x86_64` and `aarch64` (Landlock requires Linux `5.13+`; full rootless mode requires unprivileged user namespaces; resource quotas require delegated Cgroups v2). macOS and Windows are non-goals.
- **Fail-closed guarantees:** Requested namespaces fail explicitly rather than silently falling back to `--no-ns`. In non-strict mode, if any requested Cgroups v2 quota cannot be applied, the quota set is skipped and `cgroup_active=false` is reported. Timed `--no-ns` runs and every Zygote request require delegated Cgroups v2 cleanup (`cgroup.kill`), and FFI reports exact runtime state (`namespaces_active`, `landlock_abi`, `seccomp_active`, `seccomp_bpf_insns`, `cgroup_active`, `worker_cgroup_contained`).

## Verification & License

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Tests:** 80 workspace tests + 1 doctest, including 16 adversarial escape checks in `crates/rsb-core/tests/escape_suite.rs`.
- **Delegated-cgroup check:** Zygote execution tests skip when the host runner lacks delegated Cgroups v2; set `RSB_REQUIRE_DELEGATED_CGROUPS=1 cargo test -p rsb-core zygote` to enforce strict runner checks.
- **Fuzzing:** CI runs deterministic parser regression tests; `fuzz/` `cargo-fuzz` targets can be run locally.
- **License:** Dual-licensed under MIT or Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

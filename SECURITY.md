# Security Policy & Vulnerability Disclosure Process

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.2.x` | Yes       |
| `< 0.2` | Security fixes backported as `0.2.x` upgrades |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities, sandbox escapes, SSRF bypasses, or seccomp/Landlock/namespace regressions.**

Please report vulnerabilities privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on `https://github.com/Shura5860/rust-sandbox`).

Include:
1. Affected version / commit SHA and Linux kernel version (`uname -a`, `rsb info` output).
2. Exact command, `sandbox.toml`, or Rust/FFI snippet reproducing the issue.
3. Impact assessment (host filesystem escape, host network/SSRF bypass, symlink TOCTOU, resource exhaustion, etc.).

## Response & CVE SLA

- **Acknowledgment:** within 72 hours of advisory submission.
- **Triage & severity classification:** within 7 days.
- **Patch & coordinated disclosure:** we request a CVE via GitHub Security Advisories when confirmed in a published release, ship a regression test in `crates/rsb-core/tests/escape_suite.rs` or `crates/rsb-net`, and credit the reporter (unless anonymity is requested).

## Threat Model Scope

`rust-sandbox` supports two isolation tiers:

1. **Default Process Tier (`--backend process`):** Rootless Linux `clone3` namespaces (`USER`, `PID`, `NS`, `IPC`, `UTS`, optional `NET`/`TIME`), Landlock LSM (filesystem + TCP/abstract socket/signal scoping), pure-Rust Seccomp-BPF (`NO_NEW_PRIVS`, `RLIMIT_CORE=0`, `close_range`), Cgroups v2 quotas, and userspace `smoltcp` TAP L2/L3/SNI/Host egress filtering. Intended for untrusted scripts, builds, and AI tool calls sharing a host kernel.
2. **Hardware Virtualization Tier (`--backend kvm`):** Recommended when running hostile multi-tenant workloads that require hardware VM separation against Linux kernel 0-day vulnerabilities.

**Out of scope:** Passing `--no-ns`, `--no-landlock`, `--no-seccomp`, `--net`, or `--gpu` explicitly weakens isolation according to user policy. Note that `--allow-domain` with `--no-ns` uses advisory `HTTP_PROXY` only (`SlirpBridge` requires namespaces).

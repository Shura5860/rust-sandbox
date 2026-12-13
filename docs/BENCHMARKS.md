# Reproducible Sandbox Benchmarks

`rust-sandbox` provides a reproducible benchmark harness ([benchmarks/bench.sh](../benchmarks/bench.sh)) that compares cold-start latency across `rsb`, `bubblewrap` (`bwrap --unshare-all`), `unshare`, `nsjail`, and `docker` on identical host hardware, plus `rsb zygote-bench` warm Python worker latency.

## Reproducing Locally

```bash
cargo build --release -p rsb-cli
chmod +x benchmarks/bench.sh packaging/linux/build-deb.sh
./benchmarks/bench.sh --iters 20
```

## What Is Measured

1. **Cold isolation overhead (`/bin/true`):** Full process creation, user/PID/mount/IPC/UTS namespace setup (`clone3`), Landlock ruleset enforcement, Seccomp-BPF filter compilation & install, and exit.
2. **`--no-ns` mode (`/bin/true`):** Landlock + Seccomp-BPF baseline when user namespaces are disabled or unavailable.
3. **Competitor comparison:** Automatically runs `bwrap --ro-bind / / --dev /dev --proc /proc --unshare-all`, `unshare`, `nsjail`, and `docker` if installed on the host, or reports `not installed` / `SKIP` cleanly when absent or restricted.
4. **Warm Zygote Pool (`rsb zygote-bench`):** Measures pre-warmed Python sandbox execution roundtrip and `fork+exec` latency vs. cold Python startup.

> **Methodology note:** Compare numbers only from the same machine and kernel (`uname -r`, delegated cgroups state via `rsb info`), and avoid comparing sandboxed CI runner timings directly against bare-metal numbers.

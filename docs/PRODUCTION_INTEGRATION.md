# Production Integration Blueprints (`rust-sandbox`)

This guide contains deployment-ready architectures, `sandbox.toml` profiles, and embedding templates for integrating `rsb-sandbox` / `rsb` into real-world workloads such as **AURA** (autonomous agent execution), **`aifuzzer`** (fuzz harness isolation), and multi-worker API runners.

---

## 1. AURA / Autonomous AI Agent Runner

**Requirements:**
- Sub-2ms warm execution latency for repeated Python/Node tool calls (`ZygotePool`)
- Zero secret leakage to model-generated code (credential injection + isolated `/tmp`)
- Clean rollback or branching between agent reasoning paths (`rsb session snapshot` / `fork`)

### Profile (`aura-agent.toml`)

```toml
schema_version = 1

[isolation]
namespaces = true
landlock = true
seccomp = true
allow_network = false
auto_system_runtime = true

[limits]
memory_mb = 512
pids = 64
cpu_pct = 100
fsize_mb = 32
isolated_tmp_mb = 64
timeout_ms = 5000

[filesystem]
ephemeral_cow = ["./workspace"]
mask = ["./workspace/.env", "./workspace/.git/config"]

[network]
allow_domains = ["api.openai.com"]
inject_headers = ["api.openai.com=Authorization:OPENAI_BEARER_HEADER"]
transparent_tap = true
max_egress_bps = 1048576
```

### Daemon Worker Pool Integration (Rust)

```rust
use rsb_core::{GenericSandboxPool, PoolConfig, PoolJob};
use std::sync::Arc;

let pool = Arc::new(GenericSandboxPool::new(PoolConfig { max_workers: 8 }));
let results = pool.execute_batch(vec![
    PoolJob {
        program: "/usr/bin/python3".into(),
        args: vec!["-c".into(), "print(1 + 1)".into()],
        preset: Some("python-ai".into()),
        timeout_ms: Some(3000),
        ..PoolJob::default()
    },
]);
```

Or run a dedicated daemon over a Unix socket (`chmod 0600`):

```bash
rsb daemon --socket /run/user/$UID/rsb-aura.sock --workers 8
rsb daemon-exec --socket /run/user/$UID/rsb-aura.sock --preset python-ai -- python3 -c "print('ok')"
```

---

## 2. `aifuzzer` — Untrusted Fuzz Target & Generated Harness Isolation

**Requirements:**
- Zero host filesystem writes when running target binaries or mutated inputs
- Strict syscall allowlisting learned once (`rsb learn --strict --merge`)
- Hard caps on open files, core dumps, file size (`--fsize-mb`), and fork bombs (`--pids`)

### Step 1: Learn minimal profile on seed corpus

```bash
rsb learn --strict --merge --out fuzzer-target.toml -- ./target_bin @@seed1
rsb learn --strict --merge --out fuzzer-target.toml -- ./target_bin @@seed2
```

### Step 2: Execute fuzzing iterations in CoW + strict allowlist mode

```bash
rsb run --profile fuzzer-target.toml \
  --cow ./corpus_workdir \
  --cow-size-mb 32 \
  --fsize-mb 16 \
  --pids 16 \
  --mem-mb 256 \
  --timeout-ms 1000 \
  -- ./target_bin mutated_input.bin
```

For multi-tenant/untrusted kernel-0day isolation of arbitrary native binaries, switch backend via:

```bash
rsb run --backend kvm --kvm-kernel ./vmlinux --kvm-rootfs ./rootfs.ext4 --mem-mb 256 --timeout-ms 2000 -- /bin/target
```

---

## 3. Stateful Agent Checkpoints (`snapshot` & `fork`)

When an AI coding agent edits files across multiple steps and needs speculative branching:

```bash
SID=$(rsb session start --preset python-ai)
rsb session exec "$SID" -- python3 -c "open('step1.txt','w').write('v1')"

# Save clean checkpoint and branch into two independent experiments:
rsb session snapshot "$SID" after-step1
BRANCH_B=$(rsb session fork "$SID" after-step1)

rsb session exec "$SID" -- python3 -c "open('step1.txt','w').write('experiment-A')"
rsb session exec "$BRANCH_B" -- python3 -c "open('step1.txt','w').write('experiment-B')"

# Roll back primary session if needed:
rsb session restore "$SID" after-step1
```

---

## 4. Embedding from Python (`bindings/python/rsb.py` + `librsb_ffi.so`)

```python
from rsb import RustSandboxFFI

client = RustSandboxFFI()
report = client.exec(["/bin/echo", "hello-from-python"], timeout_ms=2000)
assert report["ok"], report
```

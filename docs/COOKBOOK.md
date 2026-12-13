# `rust-sandbox` (`rsb`) Production Cookbook

Practical configurations for common workloads and host setups.

## 1. AI Agent Python Execution (Zygote + Resource Limits)

Run untrusted LLM-generated Python snippets with structured JSON output, memory/PID caps, and single-file size limits:

```sh
rsb ai-exec \
  --mem-mb 256 \
  --pids 32 \
  --fsize-mb 16 \
  --isolated-tmp-mb 16 \
  --timeout-ms 5000 \
  -- /usr/bin/python3 -c "print(sum(range(100)))"
```

## 2. Safe Workspace Edits with `--cow` + `--mask`

Let a tool inspect `./repo` and freely modify files in memory/tmpfs without writing to disk or exposing `.env` / `.git/config`:

```sh
rsb ai-exec \
  --cow ./repo \
  --cow-size-mb 32 \
  --mask ./repo/.env \
  --mask ./repo/.git/config \
  --cwd ./repo \
  -- /bin/sh -c "ls -la && cat .env"
```

## 3. Credential Injection (Secrets Never Enter the Sandbox)

Keep `OPENAI_API_KEY` on the host only while letting sandboxed code call plaintext HTTP endpoints (or an internal HTTP gateway / `HTTP_PROXY`) without reading TLS payloads:

```sh
export OPENAI_BEARER="Bearer sk-..."
rsb run \
  --allow-domain api.openai.com:80 \
  --inject-header "api.openai.com:80=Authorization:OPENAI_BEARER" \
  -- /bin/sh -c 'env | grep OPENAI_BEARER || echo "secret absent from sandbox env"'
```

> **Note:** Transparent TAP header injection rewrites unencrypted HTTP (`http://`) requests before forwarding; for external `https://` APIs without MITM, either route through an HTTP gateway on a trusted host/proxy or use explicit `HTTP_PROXY` plain-HTTP forwarding mode.

To configure header injection, domain filtering, and bandwidth caps directly in `sandbox.toml`:

```toml
schema_version = 1

[isolation]
namespaces = true
landlock = true
seccomp = true

[network]
allow_domains = ["api.openai.com:80"]
inject_headers = ["api.openai.com:80=Authorization:OPENAI_BEARER"]
max_egress_bps = 1048576
max_ingress_bps = 4194304
```

## 4. Untrusted Media / Document Conversion (FFmpeg / Poppler)

Lock down conversion to an input file (`--ro`) and an output staging folder (`--rw`), with isolated `/tmp` and strict CPU/file limits:

```sh
rsb run \
  --ro ./input.pdf \
  --rw ./out \
  --isolated-tmp-mb 64 \
  --mem-mb 512 \
  --fsize-mb 64 \
  --cpu-pct 50 \
  --pids 16 \
  --timeout-ms 15000 \
  -- /usr/bin/pdftoppm -png ./input.pdf ./out/page
```

## 5. Interactive Live Syscall Approval (`rsb supervise` HITL)

Pause on specific syscalls (for example `mkdir` = `83` on x86_64) and decide interactively `[y] allow once / [a] allow always / [n] deny once / [d] deny always`:

```sh
rsb supervise --trap 83 -- /bin/mkdir /tmp/hitl-test
```

Use `--deny-all` for non-interactive policy enforcement.

## 6. Persistent Agent Sessions (`rsb session`)

```sh
SID=$(rsb session start --preset python-ai)
rsb session exec "$SID" -- /usr/bin/python3 -c "open('state.txt','w').write('ok')"
rsb session exec "$SID" -- /usr/bin/python3 -c "print(open('state.txt').read())"
rsb session stop "$SID"
```

## 7. Host Troubleshooting

### Delegated Cgroups v2
If `rsb info` shows `cgroup_v2: not delegated`:

```sh
systemd-run --user --scope -p Delegate=yes -- rsb run --stats -- /bin/true
```

### Ubuntu 24.04 AppArmor User Namespace Restriction
Ubuntu 24.04 ships with `kernel.apparmor_restrict_unprivileged_userns=1`, which blocks unprivileged user namespace mounts. Either run with `--no-ns` (Landlock + Seccomp mode) or configure an AppArmor profile / sysctl on dedicated runner VMs:

```sh
rsb run --no-ns -- /bin/sh -c 'echo "landlock + seccomp active"'
```

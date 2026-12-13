#!/usr/bin/env bash
# Reproducible startup latency benchmark for rust-sandbox (rsb)
# Compares: rsb cold start, rsb warm Python Zygote, and (if installed) bwrap / unshare / nsjail / docker.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RSB="${RSB:-${ROOT_DIR}/target/release/rsb}"
ITERS=20

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iters)
      ITERS="${2:?--iters requires an integer}"
      shift 2
      ;;
    -h|--help)
      echo "USAGE: $0 [--iters <N> | <N>]"
      exit 0
      ;;
    *)
      if [[ "$1" =~ ^[0-9]+$ ]]; then
        ITERS="$1"
        shift
      else
        echo "Unknown argument: $1" >&2
        exit 2
      fi
      ;;
  esac
done

if ! [[ "$ITERS" =~ ^[1-9][0-9]*$ ]]; then
  echo "benchmark error: ITERS must be a positive integer (got '$ITERS')" >&2
  exit 2
fi

if [[ ! -x "$RSB" ]]; then
  (cd "$ROOT_DIR" && cargo build --workspace --release)
fi

echo "=== Host Info ==="
"$RSB" info
echo ""

EXTRA_FLAGS=()
if ! "$RSB" run -- /bin/true >/dev/null 2>&1; then
  echo "Note: unprivileged userns unavailable; falling back to --no-ns (Landlock + Seccomp)."
  EXTRA_FLAGS=(--no-ns)
fi

bench_py() {
  local label="$1"
  shift
  python3 - "$label" "$ITERS" "$@" <<'PY'
import statistics, subprocess, sys, time
label, n, cmd = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
times = []
for _ in range(n):
    t0 = time.perf_counter()
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode != 0:
        print(f"{label:<22} | SKIP (exited {res.returncode} in current host env)")
        sys.exit(0)
    times.append((time.perf_counter() - t0) * 1000.0)
print(f"{label:<22} | iters={n:<3} | avg={statistics.mean(times):6.2f} ms | median={statistics.median(times):6.2f} ms | min={min(times):6.2f} ms")
PY
}

echo "=== 1. Cold-Start Comparison ($ITERS runs, /bin/true) ==="
bench_py "rsb (default/effective)" "$RSB" run "${EXTRA_FLAGS[@]}" -- /bin/true
if [[ ${#EXTRA_FLAGS[@]} -eq 0 ]]; then
  bench_py "rsb (--no-ns)" "$RSB" run --no-ns -- /bin/true
fi

if command -v bwrap >/dev/null 2>&1; then
  bench_py "bubblewrap (bwrap)" bwrap --ro-bind / / --dev /dev --proc /proc --unshare-all /bin/true
else
  printf "%-22s | not installed\n" "bubblewrap (bwrap)"
fi

if command -v unshare >/dev/null 2>&1; then
  bench_py "util-linux (unshare)" unshare --user --map-root-user --pid --fork --mount-proc /bin/true
else
  printf "%-22s | not installed\n" "util-linux (unshare)"
fi

if command -v nsjail >/dev/null 2>&1; then
  bench_py "nsjail" nsjail -Mo --chroot / -- /bin/true
else
  printf "%-22s | not installed\n" "nsjail"
fi

if command -v docker >/dev/null 2>&1; then
  bench_py "docker (alpine)" docker run --rm --network none alpine /bin/true
else
  printf "%-22s | not installed\n" "docker (alpine)"
fi

echo ""
echo "=== 2. rsb Python Zygote Benchmark ($ITERS runs) ==="
CGROUP_RUNNER=()
if "$RSB" info | grep -q "cgroup_v2:          not delegated" \
    && command -v systemd-run >/dev/null 2>&1 \
    && systemd-run --user --scope -p Delegate=yes true >/dev/null 2>&1; then
  CGROUP_RUNNER=(systemd-run --user --scope -p Delegate=yes --quiet --)
fi
"${CGROUP_RUNNER[@]}" "$RSB" zygote-bench "${EXTRA_FLAGS[@]}" --iters "$ITERS" \
  || echo "zygote-bench skipped (requires userns or delegated cgroups v2)"

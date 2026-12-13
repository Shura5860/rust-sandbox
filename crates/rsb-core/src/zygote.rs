//! Pre-warmed Zygote Fork Server for sub-millisecond Python sandbox cloning.
//!
//! Instead of paying ~35–50 ms to cold-start Python and import libraries on every
//! AI agent code execution, `ZygotePool` starts a single warm Python interpreter
//! *already confined* inside `rsb-core` (Landlock + Seccomp-BPF + optional
//! Namespaces/Cgroups).
//!
//! Every `exec(code, timeout)` request triggers a Linux Copy-on-Write `fork()`
//! inside the warm Zygote:
//! - Inherits Landlock + Seccomp-BPF from the kernel at **zero extra syscall cost**.
//! - Gets a completely isolated Copy-on-Write address space (globals/modules
//!   mutated in request #1 never leak to request #2).
//! - Enforces per-request `timeout` (`SIGKILL`) without tearing down the warm pool.

use crate::cgroup::{CgroupGuard, ResourceLimits};
use crate::error::SandboxError;
use crate::policy::Sandbox;
use crate::sandbox::SpawnedSandbox;
use rsb_sys::RawErrno;
use rsb_sys::rustix::io::{Errno, read, write};
use rsb_sys::unotify::{Ucred, recv_with_cred};
use std::collections::HashSet;
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const WORKER_ATTACH_FRAME: u8 = 1;
const WORKER_RESULT_FRAME: u8 = 2;
const WORKER_ATTACHED_ACK: &[u8] = &[3];
const WORKER_REJECTED_ACK: u8 = 4;

/// Configuration for a pre-warmed Python Zygote pool.
#[derive(Debug, Clone)]
pub struct ZygoteConfig {
    pub python_bin: PathBuf,
    pub preload_modules: Vec<String>,
    pub namespaces: bool,
    pub landlock: bool,
    pub seccomp: bool,
    pub allow_network: bool,
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
    pub limits: crate::cgroup::ResourceLimits,
}

impl Default for ZygoteConfig {
    fn default() -> Self {
        Self {
            python_bin: PathBuf::from("/usr/bin/python3"),
            preload_modules: vec![
                "json".into(),
                "math".into(),
                "re".into(),
                "collections".into(),
            ],
            namespaces: true,
            landlock: true,
            seccomp: true,
            allow_network: false,
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            limits: crate::cgroup::ResourceLimits::default(),
        }
    }
}

/// Result of a single forked execution inside a `ZygotePool`.
#[derive(Debug, Clone)]
pub struct ZygoteExecResult {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    /// End-to-end wall-clock round-trip time from Rust host (IPC + CoW fork + exec + IPC).
    pub roundtrip_time: Duration,
    /// Pure fork + execution time measured inside the warm Zygote.
    pub fork_exec_us: u64,
    /// Effective isolation inherited by this worker from its Zygote.
    pub namespaces_active: bool,
    pub landlock_abi: Option<u32>,
    pub seccomp_active: bool,
    /// A request-scoped cgroup was attached and verified empty before returning.
    pub worker_cgroup_contained: bool,
}

impl ZygoteExecResult {
    pub fn success(&self) -> bool {
        !self.timed_out && self.exit_code == 0
    }
}

/// A live, pre-warmed, sandboxed Python/Node Zygote fork server.
pub struct ZygotePool {
    child: SpawnedSandbox,
    proto_sock: OwnedFd,
    zygote_parent_pid: Option<i32>,
    request_limits: ResourceLimits,
    namespaces_active: bool,
    landlock_abi: Option<u32>,
    seccomp_active: bool,
    pub warmup_time: Duration,
}

/// Minimal, zero-dependency Python 3 Zygote bootstrap script.
///
/// Protocol over stdin/stdout (binary 4-byte big-endian length-prefixed frames):
/// - Ready frame: `b"READY"`
/// - Request frame: `u32 timeout_ms` (BE) + UTF-8 Python source code
/// - Worker attach frame: `b"\x01" + u32 namespace_worker_pid` (BE); host resolves it
///   to its PID namespace, attaches a request cgroup, then replies `b"\x03"` or
///   rejects the worker with `b"\x04" + UTF-8 error`
/// - Result frame: `b"\x02" +` response payload
/// - Response payload:
///   `i32 exit_code` (BE) + `u8 timed_out` + `u64 fork_exec_us` (BE)
///   + `u32 stdout_len` (BE) + stdout bytes
///   + `u32 stderr_len` (BE) + stderr bytes
const PYTHON_ZYGOTE_BOOTSTRAP: &str = r#"
import os, sys, struct, time, select, signal, traceback, ctypes

# Probe Landlock ABI v6+ once at Zygote warmup so each forked worker can enter
# a nested LANDLOCK_SCOPE_SIGNAL domain and cannot SIGKILL the parent pool.
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_SCOPE_MASK = 3  # LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
try:
    _libc = ctypes.CDLL(None, use_errno=True)
    _libc.syscall.restype = ctypes.c_long
    _ll_abi = _libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1)
    _LANDLOCK_SCOPE_READY = _ll_abi >= 6
except Exception:
    _libc = None
    _LANDLOCK_SCOPE_READY = False

def _apply_worker_signal_scope():
    if not _LANDLOCK_SCOPE_READY or _libc is None:
        return
    attr = (ctypes.c_uint64 * 3)(0, 0, _LANDLOCK_SCOPE_MASK)
    rs_fd = _libc.syscall(
        _SYS_LANDLOCK_CREATE_RULESET,
        ctypes.byref(attr),
        ctypes.c_size_t(24),
        ctypes.c_uint32(0),
    )
    if rs_fd < 0:
        return
    try:
        _libc.syscall(
            _SYS_LANDLOCK_RESTRICT_SELF,
            ctypes.c_int(rs_fd),
            ctypes.c_uint32(0),
        )
    finally:
        try:
            os.close(rs_fd)
        except OSError:
            pass

def read_exact(fd, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def write_all(fd, data):
    view = memoryview(data)
    sent = 0
    while sent < len(data):
        sent += os.write(fd, view[sent:])

def send_frame(fd, payload):
    write_all(fd, struct.pack(">I", len(payload)) + payload)

def read_frame(fd):
    hdr = read_exact(fd, 4)
    if hdr is None:
        return None
    (length,) = struct.unpack(">I", hdr)
    if length > 16 * 1024 * 1024:
        return None
    return read_exact(fd, length)

# Duplicate protocol FDs away from 0/1 and redirect FD 0 & FD 1 to /dev/null BEFORE
# preloading modules so preload stdout cannot corrupt the binary protocol and forked
# workers cannot read host request bytes from stdin (FD 0)!
proto_in = os.dup(0)
proto_out = os.dup(1)
os.set_inheritable(proto_in, False)
os.set_inheritable(proto_out, False)
_devnull_r = os.open("/dev/null", os.O_RDONLY)
os.dup2(_devnull_r, 0)
os.close(_devnull_r)
_devnull_w = os.open("/dev/null", os.O_WRONLY)
os.dup2(_devnull_w, 1)
os.close(_devnull_w)

# Preload requested modules once into warm address space
for mod in sys.argv[1:]:
    if mod:
        try:
            __import__(mod)
        except Exception:
            pass

send_frame(proto_out, b"READY")

while True:
    hdr = read_exact(proto_in, 4)
    if hdr is None:
        break
    (frame_len,) = struct.unpack(">I", hdr)
    body = read_exact(proto_in, frame_len)
    if body is None or len(body) < 4:
        break

    (timeout_ms,) = struct.unpack(">I", body[:4])
    code = body[4:].decode("utf-8", errors="replace")

    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    gate_r, gate_w = os.pipe()
    t0 = time.perf_counter_ns()
    pid = os.fork()

    if pid == 0:
        # Worker child: inherits Landlock + Seccomp-BPF automatically via kernel!
        # Send the attach frame directly from the worker so the host reads the
        # worker's kernel-translated PID via SCM_CREDENTIALS without /proc scanning.
        os.close(gate_w)
        try:
            os.setpgrp()
        except OSError:
            pass
        send_frame(proto_out, b"\x01" + struct.pack(">I", os.getpid()))
        # CRITICAL: Close host control-channel FDs immediately after sending attach
        # so untrusted Python code CANNOT read/write/spoof the Zygote protocol!
        os.close(proto_in)
        os.close(proto_out)
        # Wait until the host moves this worker into a request-scoped cgroup before
        # executing any untrusted code. Descendants inherit that cgroup.
        go = read_exact(gate_r, 1)
        os.close(gate_r)
        if go != b"G":
            os._exit(125)
        # Isolate worker signals from parent Zygote (Landlock ABI v6+ scoped domain).
        _apply_worker_signal_scope()
        os.close(out_r)
        os.close(err_r)
        os.dup2(out_w, 1)
        os.dup2(err_w, 2)
        os.close(out_w)
        os.close(err_w)
        # Re-open Python sys.stdout/stderr on the new pipes
        sys.stdout = os.fdopen(1, "w", buffering=1)
        sys.stderr = os.fdopen(2, "w", buffering=1)
        exit_code = 0
        try:
            exec(compile(code, "<rsb-zygote>", "exec"), {"__name__": "__main__"})
        except SystemExit as e:
            exit_code = 0 if e.code is None else (e.code if isinstance(e.code, int) else 1)
        except BaseException:
            traceback.print_exc()
            exit_code = 1
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        os._exit(exit_code & 0xFF)
    else:
        os.close(gate_r)
        # Set worker's process group from parent as well to eliminate the pre-setpgrp race.
        try:
            os.setpgid(pid, pid)
        except OSError:
            pass
        attach_reply = read_frame(proto_in)
        if attach_reply == b"\x03":
            t0 = time.perf_counter_ns()
            write_all(gate_w, b"G")
            os.close(gate_w)
        else:
            os.close(gate_w)
            detail = (attach_reply[1:] if attach_reply and attach_reply[:1] == b"\x04"
                      else b"host did not confirm worker cgroup attachment")
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass
            for fd in (out_r, out_w, err_r, err_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            err_buf = b"worker containment setup failed: " + detail
            resp = (
                struct.pack(">iBQI", 125, 0, (time.perf_counter_ns() - t0) // 1000, 0)
                + struct.pack(">I", len(err_buf))
                + err_buf
            )
            send_frame(proto_out, b"\x02" + resp)
            continue
        os.close(out_w)
        os.close(err_w)
        os.set_blocking(out_r, False)
        os.set_blocking(err_r, False)
        out_buf = bytearray()
        err_buf = bytearray()
        open_fds = [out_r, err_r]
        deadline = time.monotonic() + (timeout_ms / 1000.0) if timeout_ms > 0 else None
        timed_out = False
        exit_code = -1
        waited = False

        while True:
            if not waited:
                wpid, st = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    waited = True
                    if os.WIFEXITED(st):
                        exit_code = os.WEXITSTATUS(st)
                    elif os.WIFSIGNALED(st):
                        exit_code = 128 + os.WTERMSIG(st)

            if not waited and deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                # Kill both the process group AND the direct worker PID independently
                # so a pre-setpgrp race can never leave the worker alive.
                try:
                    os.killpg(pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                _, st = os.waitpid(pid, 0)
                waited = True
                exit_code = 128 + os.WTERMSIG(st) if os.WIFSIGNALED(st) else 124
                # Bounded non-blocking drain of any buffered output, then close open FDs
                # immediately so an escaped grandchild holding pipes cannot deadlock us.
                for fd in list(open_fds):
                    try:
                        while True:
                            chunk = os.read(fd, 8192)
                            if not chunk:
                                break
                            if fd == out_r and len(out_buf) < 1048576:
                                out_buf.extend(chunk)
                            elif fd == err_r and len(err_buf) < 1048576:
                                err_buf.extend(chunk)
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                open_fds.clear()
                break

            if open_fds:
                rem = 0.005
                if deadline is not None:
                    rem = max(0.001, min(0.005, deadline - time.monotonic()))
                rlist, _, _ = select.select(open_fds, [], [], rem)
                for fd in rlist:
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        open_fds.remove(fd)
                        os.close(fd)
                    elif fd == out_r:
                        if len(out_buf) < 1048576:
                            out_buf.extend(chunk)
                    else:
                        if len(err_buf) < 1048576:
                            err_buf.extend(chunk)
                # If worker already exited and deadline expired (e.g., grandchild holds pipes),
                # close remaining FDs and break instead of hanging forever.
                if waited and deadline is not None and time.monotonic() >= deadline:
                    for fd in list(open_fds):
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    open_fds.clear()
                    break
            elif waited:
                break
            else:
                time.sleep(0.001)

        fork_exec_us = (time.perf_counter_ns() - t0) // 1000
        resp = (
            struct.pack(">iBQI", exit_code, 1 if timed_out else 0, fork_exec_us, len(out_buf))
            + bytes(out_buf)
            + struct.pack(">I", len(err_buf))
            + bytes(err_buf)
        )
        send_frame(proto_out, b"\x02" + resp)
"#;

/// Configuration for a pre-warmed Node.js Zygote pool.
#[derive(Debug, Clone)]
pub struct NodeZygoteConfig {
    pub node_bin: PathBuf,
    pub namespaces: bool,
    pub landlock: bool,
    pub seccomp: bool,
    pub allow_network: bool,
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
    pub limits: crate::cgroup::ResourceLimits,
}

impl Default for NodeZygoteConfig {
    fn default() -> Self {
        Self {
            node_bin: PathBuf::from("/usr/bin/node"),
            namespaces: true,
            landlock: true,
            seccomp: true,
            allow_network: false,
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            limits: crate::cgroup::ResourceLimits::default(),
        }
    }
}

/// Minimal, zero-dependency Node.js Zygote bootstrap script using the exact same
/// 4-byte big-endian length-prefixed binary protocol as the Python Zygote.
///
/// SECURITY: Does NOT rely on `node:vm` for isolation (since `node:vm` is trivially
/// escapable via `this.constructor.constructor('return process')()`). Instead, each
/// request spawns a separate OS child process, blocks it on stdin until the host
/// confirms request-scoped cgroup attachment, and then sends the code over that pipe.
const NODE_ZYGOTE_BOOTSTRAP: &str = r#"
const fs = require('fs');
const { spawn } = require('child_process');

function writeAll(fd, buf) {
  let off = 0;
  while (off < buf.length) {
    try {
      off += fs.writeSync(fd, buf, off, buf.length - off);
    } catch (e) {
      if (e.code === 'EINTR' || e.code === 'EAGAIN') continue;
      throw e;
    }
  }
}

function sendFrame(buf) {
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32BE(buf.length, 0);
  writeAll(1, hdr);
  writeAll(1, buf);
}

const MAX_FRAME = 16 * 1024 * 1024;
const MAX_OUT = 1024 * 1024;

function readExact(n) {
  if (n > MAX_FRAME) return null;
  const out = Buffer.alloc(n);
  let off = 0;
  while (off < n) {
    try {
      const r = fs.readSync(0, out, off, n - off, null);
      if (r === 0) return null;
      off += r;
    } catch (e) {
      if (e.code === 'EINTR' || e.code === 'EAGAIN') continue;
      return null;
    }
  }
  return out;
}

function readFrame() {
  const hdr = readExact(4);
  if (!hdr) return null;
  const len = hdr.readUInt32BE(0);
  if (len > MAX_FRAME) return null;
  return readExact(len);
}

function runWorker(code, timeoutMs) {
  return new Promise((resolve) => {
    let t0 = process.hrtime.bigint();
    if (code.indexOf('\0') !== -1) {
      return resolve({
        exitCode: 1,
        timedOut: 0,
        elapsedUs: Number((process.hrtime.bigint() - t0) / 1000n),
        outBuf: Buffer.alloc(0),
        errBuf: Buffer.from('code contains NUL byte\n'),
      });
    }
    let child;
    try {
      const workerBootstrap =
        "const fs=require('fs'),Module=require('module'),path=require('path');" +
        "const ab=Buffer.alloc(9);ab.writeUInt32BE(5,0);ab.writeUInt8(1,4);ab.writeUInt32BE(process.pid>>>0,5);" +
        "let ao=0;while(ao<ab.length){try{ao+=fs.writeSync(3,ab,ao,ab.length-ao);}catch(e){if(e.code==='EINTR'||e.code==='EAGAIN')continue;break;}}" +
        "try{fs.closeSync(3);}catch(_){}" +
        "let source='';process.stdin.setEncoding('utf8');" +
        "process.stdin.on('data',chunk=>source+=chunk);" +
        "process.stdin.on('end',async()=>{const fn=path.join(process.cwd(),'rsb-zygote-worker.js');" +
        "const m=new Module(fn);m.filename=fn;m.paths=Module._nodeModulePaths(process.cwd());" +
        "try{m._compile(source,fn);}catch(e){" +
        "const msg=e&&e.message?e.message:'';const ec=e&&e.code?e.code:'';" +
        "if(ec==='ERR_REQUIRE_ASYNC_MODULE'||(e&&e.name==='SyntaxError'&&(" +
        "msg.includes('Cannot use import statement outside a module')||" +
        "msg.includes(\"Unexpected token 'export'\")||" +
        "msg.includes('await is only valid in async functions')))){" +
        "try{await import('data:text/javascript;base64,'+Buffer.from(source,'utf8').toString('base64'));}" +
        "catch(ee){console.error(ee);process.exitCode=1;}" +
        "}else{console.error(e);process.exitCode=1;}}});";
      // Pass FD 1 (proto_sock) as child FD 3 so the worker sends its attach frame
      // directly with its own SCM_CREDENTIALS, then close FD 3 before running user code.
      child = spawn(process.execPath, ['-e', workerBootstrap], {
        stdio: ['pipe', 'pipe', 'pipe', 1],
        detached: true,
      });
    } catch (e) {
      return resolve({
        exitCode: 1,
        timedOut: 0,
        elapsedUs: Number((process.hrtime.bigint() - t0) / 1000n),
        outBuf: Buffer.alloc(0),
        errBuf: Buffer.from(String(e) + '\n'),
      });
    }

    const outChunks = [];
    const errChunks = [];
    let outLen = 0;
    let errLen = 0;
    let timedOut = 0;
    let rejected = false;
    let finished = false;
    let timer = null;
    let rejectTimer = null;

    const finish = (exitCode) => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      if (rejectTimer) clearTimeout(rejectTimer);
      resolve({
        exitCode,
        timedOut,
        elapsedUs: Number((process.hrtime.bigint() - t0) / 1000n),
        outBuf: Buffer.concat(outChunks),
        errBuf: Buffer.concat(errChunks),
      });
    };

    child.stdout.on('data', (chunk) => {
      if (outLen < MAX_OUT) {
        const take = chunk.slice(0, MAX_OUT - outLen);
        outChunks.push(take);
        outLen += take.length;
      }
    });
    child.stderr.on('data', (chunk) => {
      if (errLen < MAX_OUT) {
        const take = chunk.slice(0, MAX_OUT - errLen);
        errChunks.push(take);
        errLen += take.length;
      }
    });
    child.on('error', (e) => {
      errChunks.push(Buffer.from(String(e) + '\n'));
      finish(rejected ? 125 : 1);
    });
    child.on('close', (code, sig) => {
      const ec = rejected
        ? 125
        : (timedOut ? 124 : (typeof code === 'number' ? code : (sig ? 128 : 1)));
      finish(ec);
    });
    child.stdin.on('error', () => {});

    if (!child.pid) {
      rejected = true;
      finish(1);
      return;
    }
    const attachReply = readFrame();
    if (attachReply && attachReply.length === 1 && attachReply[0] === 3) {
      t0 = process.hrtime.bigint();
      child.stdin.end(code);
    } else {
      rejected = true;
      const detail = attachReply && attachReply[0] === 4
        ? attachReply.subarray(1).toString('utf8')
        : 'host did not confirm worker cgroup attachment';
      errChunks.push(Buffer.from(`worker containment setup failed: ${detail}\n`));
      if (child.pid) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch (_) {}
        try { process.kill(child.pid, 'SIGKILL'); } catch (_) {}
      }
      try { child.stdin.destroy(); } catch (_) {}
      rejectTimer = setTimeout(() => finish(125), 200);
      return;
    }

    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = 1;
        if (child.pid) {
          try { process.kill(-child.pid, 'SIGKILL'); } catch (_) {}
          try { process.kill(child.pid, 'SIGKILL'); } catch (_) {}
        }
        try { child.stdout.destroy(); } catch (_) {}
        try { child.stderr.destroy(); } catch (_) {}
        finish(124);
      }, timeoutMs);
    }

  });
}

(async () => {
  sendFrame(Buffer.from('READY'));
  while (true) {
    const hdr = readExact(4);
    if (!hdr) break;
    const len = hdr.readUInt32BE(0);
    if (len > MAX_FRAME) break;
    const body = readExact(len);
    if (!body || body.length < 4) break;

    const timeoutMs = body.readUInt32BE(0);
    const code = body.slice(4).toString('utf8');
    const r = await runWorker(code, timeoutMs);

    const resp = Buffer.alloc(1 + 17 + r.outBuf.length + 4 + r.errBuf.length);
    resp.writeUInt8(2, 0);
    resp.writeInt32BE(r.exitCode, 1);
    resp.writeUInt8(r.timedOut, 5);
    resp.writeBigUInt64BE(BigInt(r.elapsedUs), 6);
    resp.writeUInt32BE(r.outBuf.length, 14);
    r.outBuf.copy(resp, 18);
    resp.writeUInt32BE(r.errBuf.length, 18 + r.outBuf.length);
    r.errBuf.copy(resp, 22 + r.outBuf.length);
    sendFrame(resp);
  }
})();
"#;

impl ZygotePool {
    /// Start a pre-warmed, sandboxed Node.js Zygote pool and wait until `READY`.
    pub fn start_node(cfg: NodeZygoteConfig) -> Result<Self, SandboxError> {
        let t0 = Instant::now();

        let mut builder = Sandbox::builder(&cfg.node_bin)
            .args(["-e", NODE_ZYGOTE_BOOTSTRAP])
            .namespaces(cfg.namespaces)
            .landlock(cfg.landlock)
            .seccomp(cfg.seccomp)
            .allow_network(cfg.allow_network);

        if cfg.landlock {
            builder = builder.allow_system_runtime();
        }
        for p in &cfg.ro_paths {
            builder = builder.ro(p);
        }
        for p in &cfg.rw_paths {
            builder = builder.rw(p);
        }
        if let Some(mem) = cfg.limits.memory_max_bytes {
            builder = builder.memory_limit_bytes(mem);
        }
        // Do not apply `pids_max` on the parent Zygote (PID1 + bootstrap would consume slots
        // before spawning a worker); `pids_max` is enforced per request on `worker_cgroup`.
        if let Some(cpu) = cfg.limits.cpu_quota_percent {
            builder = builder.cpu_quota_percent(cpu);
        }
        if let Some((maj, min, rbps, wbps)) = cfg.limits.io_max_bps {
            builder = builder.io_max_bps(maj, min, rbps, wbps);
        }
        if let Some(nofile) = cfg.limits.rlimit_nofile {
            builder = builder.rlimit_nofile(nofile);
        }
        if let Some(fsize) = cfg.limits.rlimit_fsize_bytes {
            builder = builder.rlimit_fsize_bytes(fsize);
        }
        if cfg.limits.strict_cgroup {
            builder = builder.strict_cgroup(true);
        }

        let (mut child, proto_sock) = builder.prepare()?.spawn_piped_unix()?;
        if let Some(stderr_rx) = child.stderr.take() {
            spawn_stderr_drainer(stderr_rx);
        }

        let (ready, ready_cred) =
            read_frame_cred_deadline(&proto_sock, Some(Instant::now() + Duration::from_secs(10)))?;
        if ready != b"READY" {
            return Err(SandboxError::InvalidPolicy(format!(
                "node zygote failed to initialize: expected READY, got {:?}",
                String::from_utf8_lossy(&ready)
            )));
        }

        Ok(Self {
            child,
            proto_sock,
            zygote_parent_pid: ready_cred.and_then(|c| (c.pid > 0).then_some(c.pid)),
            request_limits: cfg.limits,
            namespaces_active: cfg.namespaces,
            landlock_abi: if cfg.landlock {
                rsb_sys::landlock::abi_version().ok()
            } else {
                None
            },
            seccomp_active: cfg.seccomp,
            warmup_time: t0.elapsed(),
        })
    }

    /// Start a pre-warmed, sandboxed Python 3 Zygote pool and wait until `READY`.
    pub fn start_python(cfg: ZygoteConfig) -> Result<Self, SandboxError> {
        let t0 = Instant::now();

        let mut builder = Sandbox::builder(&cfg.python_bin)
            .args(["-u", "-c", PYTHON_ZYGOTE_BOOTSTRAP])
            .args(&cfg.preload_modules)
            .namespaces(cfg.namespaces)
            .landlock(cfg.landlock)
            .seccomp(cfg.seccomp)
            .allow_network(cfg.allow_network);

        if cfg.landlock {
            builder = builder.allow_system_runtime();
        }
        for p in &cfg.ro_paths {
            builder = builder.ro(p);
        }
        for p in &cfg.rw_paths {
            builder = builder.rw(p);
        }
        if let Some(mem) = cfg.limits.memory_max_bytes {
            builder = builder.memory_limit_bytes(mem);
        }
        // Do not apply `pids_max` on the parent Zygote (PID1 + bootstrap would consume slots
        // before spawning a worker); `pids_max` is enforced per request on `worker_cgroup`.
        if let Some(cpu) = cfg.limits.cpu_quota_percent {
            builder = builder.cpu_quota_percent(cpu);
        }
        if let Some((maj, min, rbps, wbps)) = cfg.limits.io_max_bps {
            builder = builder.io_max_bps(maj, min, rbps, wbps);
        }
        if let Some(nofile) = cfg.limits.rlimit_nofile {
            builder = builder.rlimit_nofile(nofile);
        }
        if let Some(fsize) = cfg.limits.rlimit_fsize_bytes {
            builder = builder.rlimit_fsize_bytes(fsize);
        }
        if cfg.limits.strict_cgroup {
            builder = builder.strict_cgroup(true);
        }

        let (mut child, proto_sock) = builder.prepare()?.spawn_piped_unix()?;
        if let Some(stderr_rx) = child.stderr.take() {
            spawn_stderr_drainer(stderr_rx);
        }

        let (ready, ready_cred) =
            read_frame_cred_deadline(&proto_sock, Some(Instant::now() + Duration::from_secs(10)))?;
        if ready != b"READY" {
            return Err(SandboxError::InvalidPolicy(format!(
                "zygote failed to initialize: expected READY, got {:?}",
                String::from_utf8_lossy(&ready)
            )));
        }

        Ok(Self {
            child,
            proto_sock,
            zygote_parent_pid: ready_cred.and_then(|c| (c.pid > 0).then_some(c.pid)),
            request_limits: cfg.limits,
            namespaces_active: cfg.namespaces,
            landlock_abi: if cfg.landlock {
                rsb_sys::landlock::abi_version().ok()
            } else {
                None
            },
            seccomp_active: cfg.seccomp,
            warmup_time: t0.elapsed(),
        })
    }

    /// Execute code inside a fresh isolated worker of this Zygote.
    pub fn exec(
        &mut self,
        code: &str,
        timeout: Duration,
    ) -> Result<ZygoteExecResult, SandboxError> {
        let t0 = Instant::now();
        let timeout_ms: u32 = if timeout.is_zero() {
            0
        } else {
            timeout.as_millis().clamp(1, u32::MAX as u128) as u32
        };

        let mut payload = Vec::with_capacity(4 + code.len());
        payload.extend_from_slice(&timeout_ms.to_be_bytes());
        payload.extend_from_slice(code.as_bytes());
        if payload.len() > MAX_ZYGOTE_FRAME_BYTES {
            return Err(SandboxError::InvalidPolicy(
                "zygote request exceeds 16 MiB frame limit".into(),
            ));
        }
        if let Err(e) = write_frame(&self.proto_sock, &payload) {
            self.child.kill_and_wait()?;
            return Err(e);
        }

        // Enforce a host-side deadline (worker timeout + 2s grace) so a hung Zygote
        // cannot block the caller indefinitely.
        let host_deadline = if timeout.is_zero() {
            None
        } else {
            Some(Instant::now() + timeout + Duration::from_secs(2))
        };
        let mut worker_cgroup: Option<CgroupGuard> = None;
        let mut containment_error: Option<String> = None;
        let frame = loop {
            let read_deadline = if worker_cgroup.is_none() && containment_error.is_none() {
                Some(host_deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(5)))
            } else {
                host_deadline
            };
            let (frame, attach_cred) =
                match read_frame_cred_deadline(&self.proto_sock, read_deadline) {
                    Ok(pair) => pair,
                    Err(error) => {
                        self.cleanup_failed_request(worker_cgroup.as_ref())?;
                        return Err(error);
                    }
                };

            match frame.first().copied() {
                Some(WORKER_ATTACH_FRAME) => {
                    if frame.len() != 5 || worker_cgroup.is_some() || containment_error.is_some() {
                        self.cleanup_failed_request(worker_cgroup.as_ref())?;
                        return Err(SandboxError::InvalidPolicy(
                            "malformed or duplicate worker attach frame from zygote".into(),
                        ));
                    }
                    let worker_pid =
                        u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as i32;
                    if worker_pid <= 0 {
                        self.cleanup_failed_request(None)?;
                        return Err(SandboxError::InvalidPolicy(
                            "invalid worker pid in zygote attach frame".into(),
                        ));
                    }

                    match CgroupGuard::create_for_sandbox(&self.request_limits, true) {
                        Ok(Some(cgroup)) => {
                            let host_pid = if let Some(cred) = attach_cred
                                && cred.pid > 0
                                && cred.pid != self.child.pid()
                                && Some(cred.pid) != self.zygote_parent_pid
                            {
                                Ok(cred.pid)
                            } else {
                                resolve_worker_pid(self.child.pid(), worker_pid)
                            };
                            match host_pid.and_then(|pid| cgroup.attach_pid(pid)) {
                                Ok(()) => {
                                    if let Err(error) =
                                        write_frame(&self.proto_sock, WORKER_ATTACHED_ACK)
                                    {
                                        self.cleanup_failed_request(Some(&cgroup))?;
                                        return Err(error);
                                    }
                                    worker_cgroup = Some(cgroup);
                                }
                                Err(error) => {
                                    let message =
                                        format!("request cgroup attachment failed: {error}");
                                    let mut rejected = Vec::with_capacity(message.len() + 1);
                                    rejected.push(WORKER_REJECTED_ACK);
                                    rejected.extend_from_slice(message.as_bytes());
                                    if let Err(write_error) =
                                        write_frame(&self.proto_sock, &rejected)
                                    {
                                        self.cleanup_failed_request(None)?;
                                        return Err(write_error);
                                    }
                                    containment_error = Some(message);
                                }
                            }
                        }
                        Ok(None) => {
                            let message =
                                "request-scoped cgroup cleanup is unavailable".to_string();
                            let mut rejected = Vec::with_capacity(message.len() + 1);
                            rejected.push(WORKER_REJECTED_ACK);
                            rejected.extend_from_slice(message.as_bytes());
                            if let Err(write_error) = write_frame(&self.proto_sock, &rejected) {
                                self.cleanup_failed_request(None)?;
                                return Err(write_error);
                            }
                            containment_error = Some(message);
                        }
                        Err(error) => {
                            let message = format!("request cgroup setup failed: {error}");
                            let mut rejected = Vec::with_capacity(message.len() + 1);
                            rejected.push(WORKER_REJECTED_ACK);
                            rejected.extend_from_slice(message.as_bytes());
                            if let Err(write_error) = write_frame(&self.proto_sock, &rejected) {
                                self.cleanup_failed_request(None)?;
                                return Err(write_error);
                            }
                            containment_error = Some(message);
                        }
                    }
                }
                Some(WORKER_RESULT_FRAME)
                    if frame.len() >= 18
                        && (worker_cgroup.is_some() || containment_error.is_some()) =>
                {
                    break frame[1..].to_vec();
                }
                _ => {
                    self.cleanup_failed_request(worker_cgroup.as_ref())?;
                    return Err(SandboxError::InvalidPolicy(
                        "malformed response frame from zygote".into(),
                    ));
                }
            }
        };
        if let Some(cgroup) = worker_cgroup.as_ref()
            && let Err(error) = cgroup.kill_all_and_wait()
        {
            let reported_error = SandboxError::Syscall {
                stage: "zygote.cgroup.kill",
                errno: RawErrno(error.raw_os_error().unwrap_or(5)),
            };
            self.cleanup_failed_request(Some(cgroup))?;
            return Err(reported_error);
        }
        if let Some(error) = containment_error {
            return Err(SandboxError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("zygote worker was not started: {error}"),
            )));
        }
        let resp = frame;
        if resp.len() < 17 {
            self.child.kill_and_wait()?;
            return Err(SandboxError::InvalidPolicy(
                "truncated response frame from zygote".into(),
            ));
        }

        let exit_code = i32::from_be_bytes([resp[0], resp[1], resp[2], resp[3]]);
        let timed_out = resp[4] != 0;
        let fork_exec_us = u64::from_be_bytes([
            resp[5], resp[6], resp[7], resp[8], resp[9], resp[10], resp[11], resp[12],
        ]);
        let out_len = u32::from_be_bytes([resp[13], resp[14], resp[15], resp[16]]) as usize;
        let Some(out_end) = 17usize.checked_add(out_len) else {
            self.child.kill_and_wait()?;
            return Err(SandboxError::InvalidPolicy(
                "invalid stdout length in zygote response".into(),
            ));
        };
        if resp.len() < out_end.saturating_add(4) {
            self.child.kill_and_wait()?;
            return Err(SandboxError::InvalidPolicy(
                "truncated stdout in zygote response".into(),
            ));
        }
        let stdout = String::from_utf8_lossy(&resp[17..out_end]).into_owned();
        let err_len = u32::from_be_bytes([
            resp[out_end],
            resp[out_end + 1],
            resp[out_end + 2],
            resp[out_end + 3],
        ]) as usize;
        let err_start = out_end + 4;
        let Some(err_end) = err_start.checked_add(err_len) else {
            self.child.kill_and_wait()?;
            return Err(SandboxError::InvalidPolicy(
                "invalid stderr length in zygote response".into(),
            ));
        };
        if err_end != resp.len() {
            self.child.kill_and_wait()?;
            return Err(SandboxError::InvalidPolicy(
                "truncated or malformed stderr in zygote response".into(),
            ));
        }
        let stderr = String::from_utf8_lossy(&resp[err_start..err_end]).into_owned();

        Ok(ZygoteExecResult {
            exit_code,
            timed_out,
            stdout,
            stderr,
            roundtrip_time: t0.elapsed(),
            fork_exec_us,
            namespaces_active: self.namespaces_active,
            landlock_abi: self.landlock_abi,
            seccomp_active: self.seccomp_active,
            worker_cgroup_contained: true,
        })
    }

    fn cleanup_failed_request(
        &mut self,
        worker_cgroup: Option<&CgroupGuard>,
    ) -> Result<(), SandboxError> {
        let cgroup_result = worker_cgroup
            .map(CgroupGuard::kill_all_and_wait)
            .transpose()
            .map_err(|e| SandboxError::Syscall {
                stage: "zygote.cgroup.kill",
                errno: RawErrno(e.raw_os_error().unwrap_or(5)),
            });
        let zygote_result = self.child.kill_and_wait();
        cgroup_result?;
        zygote_result
    }

    /// Gracefully terminate the warm Zygote process.
    pub fn shutdown(mut self) -> Result<(), SandboxError> {
        self.child.kill_and_wait()
    }
}

fn write_all_fd(fd: &OwnedFd, mut buf: &[u8]) -> Result<(), SandboxError> {
    while !buf.is_empty() {
        match write(fd, buf) {
            Ok(0) => {
                return Err(SandboxError::Syscall {
                    stage: "write(zygote pipe closed)",
                    errno: RawErrno(32), // EPIPE
                });
            }
            Ok(n) => buf = &buf[n..],
            Err(Errno::INTR) => continue,
            Err(e) => {
                return Err(SandboxError::Syscall {
                    stage: "write(zygote)",
                    errno: RawErrno(e.raw_os_error()),
                });
            }
        }
    }
    Ok(())
}

fn spawn_stderr_drainer(stderr_rx: OwnedFd) {
    let _ = std::thread::Builder::new()
        .name("rsb-zygote-stderr".into())
        .spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match read(&stderr_rx, &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
        });
}

fn read_exact_cred_deadline(
    fd: &OwnedFd,
    buf: &mut [u8],
    deadline: Option<Instant>,
) -> Result<Option<Ucred>, SandboxError> {
    use rsb_sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut filled = 0usize;
    let mut last_cred = None;
    while filled < buf.len() {
        if let Some(dl) = deadline {
            let now = Instant::now();
            if now >= dl {
                return Err(SandboxError::Syscall {
                    stage: "read(zygote host timeout)",
                    errno: RawErrno(110), // ETIMEDOUT
                });
            }
            let rem = dl.saturating_duration_since(now);
            let ts = Timespec {
                tv_sec: rem.as_secs() as i64,
                tv_nsec: rem.subsec_nanos() as i64,
            };
            let mut pfd = [PollFd::new(fd, PollFlags::IN)];
            match poll(&mut pfd, Some(&ts)) {
                Ok(0) => {
                    return Err(SandboxError::Syscall {
                        stage: "read(zygote host timeout)",
                        errno: RawErrno(110), // ETIMEDOUT
                    });
                }
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => {
                    return Err(SandboxError::Syscall {
                        stage: "poll(zygote)",
                        errno: RawErrno(e.raw_os_error()),
                    });
                }
            }
        }
        match recv_with_cred(fd.as_raw_fd(), &mut buf[filled..]) {
            Ok((0, _)) => {
                return Err(SandboxError::Syscall {
                    stage: "read(zygote EOF)",
                    errno: RawErrno(104), // ECONNRESET
                });
            }
            Ok((n, cred)) => {
                filled += n;
                if cred.is_some() {
                    last_cred = cred;
                }
            }
            Err(RawErrno(4)) => continue, // EINTR
            Err(errno) => {
                return Err(SandboxError::Syscall {
                    stage: "recvmsg(zygote)",
                    errno,
                });
            }
        }
    }
    Ok(last_cred)
}

fn write_frame(fd: &OwnedFd, payload: &[u8]) -> Result<(), SandboxError> {
    let len = u32::try_from(payload.len())
        .map_err(|_| SandboxError::InvalidPolicy("zygote frame exceeds u32::MAX".into()))?
        .to_be_bytes();
    write_all_fd(fd, &len)?;
    write_all_fd(fd, payload)
}

const MAX_ZYGOTE_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB anti-OOM cap

fn read_frame_cred_deadline(
    fd: &OwnedFd,
    deadline: Option<Instant>,
) -> Result<(Vec<u8>, Option<Ucred>), SandboxError> {
    let mut hdr = [0u8; 4];
    let hdr_cred = read_exact_cred_deadline(fd, &mut hdr, deadline)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_ZYGOTE_FRAME_BYTES {
        return Err(SandboxError::InvalidPolicy(format!(
            "zygote frame length {len} exceeds maximum allowed ({MAX_ZYGOTE_FRAME_BYTES} bytes)"
        )));
    }
    let mut buf = vec![0u8; len];
    let body_cred = read_exact_cred_deadline(fd, &mut buf, deadline)?;
    Ok((buf, body_cred.or(hdr_cred)))
}

fn resolve_worker_pid(root_pid: i32, namespace_pid: i32) -> Result<i32, std::io::Error> {
    let mut pending = vec![root_pid];
    let mut visited = HashSet::new();
    while let Some(pid) = pending.pop() {
        if !visited.insert(pid) {
            continue;
        }
        let task_dir = Path::new("/proc").join(pid.to_string()).join("task");
        let tasks = match fs::read_dir(task_dir) {
            Ok(tasks) => tasks,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && pid != root_pid => {
                continue;
            }
            Err(error) => return Err(error),
        };
        for task in tasks {
            let task = task?;
            let children_path = task.path().join("children");
            let children = match fs::read_to_string(children_path) {
                Ok(children) => children,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for child_pid in children.split_ascii_whitespace() {
                let Ok(child_pid) = child_pid.parse::<i32>() else {
                    continue;
                };
                let status_path = Path::new("/proc")
                    .join(child_pid.to_string())
                    .join("status");
                match fs::read_to_string(status_path) {
                    Ok(status) => {
                        let innermost_pid = status.lines().find_map(|line| {
                            line.strip_prefix("NSpid:")
                                .and_then(|values| values.split_ascii_whitespace().last())
                                .and_then(|value| value.parse::<i32>().ok())
                        });
                        if innermost_pid == Some(namespace_pid) {
                            return Ok(child_pid);
                        }
                        pending.push(child_pid);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("worker pid {namespace_pid} was not found below zygote pid {root_pid}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::resolve_worker_pid;
    use std::process::Command;

    #[test]
    fn resolves_descendant_pid_for_cgroup_attachment() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("start child process");
        let host_pid = child.id() as i32;
        let resolved = resolve_worker_pid(std::process::id() as i32, host_pid);
        child.kill().expect("kill child process");
        child.wait().expect("reap child process");
        assert_eq!(resolved.expect("resolve child pid"), host_pid);
    }
}

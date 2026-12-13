//! Event-driven `pidfd` async Future, generic multi-worker `GenericSandboxPool`,
//! and zero-dependency `AF_UNIX` daemon orchestrator (`rsb daemon`).

use crate::error::SandboxError;
use crate::policy::Sandbox;
use crate::profile::SandboxProfile;
use rsb_sys::RawErrno;
use rsb_sys::pidfd::PidFd;
use rsb_sys::rustix::event::{PollFd, PollFlags, poll};
use rsb_sys::rustix::fd::OwnedFd;
use rsb_sys::rustix::io::write as rustix_write;
use rsb_sys::rustix::pipe::{PipeFlags, pipe_with};
use std::collections::VecDeque;
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::thread;
use std::time::Duration;

const MAX_DAEMON_LINE_BYTES: usize = 64 * 1024;
const MAX_POOL_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Runtime-agnostic `std::future::Future` resolving when a Linux `PidFd` becomes
/// readable (`POLLIN` on process exit), without busy polling or leaking threads on Drop.
pub struct PidFdFuture {
    pidfd: Option<PidFd>,
    cancel_rx: Option<OwnedFd>,
    cancel_tx: Option<OwnedFd>,
    state: Arc<Mutex<FutureWaitState>>,
}

struct FutureWaitState {
    started: bool,
    done: Option<Result<(), SandboxError>>,
    waker: Option<Waker>,
}

impl PidFdFuture {
    /// Wrap an opened [`PidFd`] into an awaitable `Future`.
    pub fn new(pidfd: PidFd) -> Self {
        let (cancel_rx, cancel_tx) = match pipe_with(PipeFlags::CLOEXEC) {
            Ok((rx, tx)) => (Some(rx), Some(tx)),
            Err(_) => (None, None),
        };
        Self {
            pidfd: Some(pidfd),
            cancel_rx,
            cancel_tx,
            state: Arc::new(Mutex::new(FutureWaitState {
                started: false,
                done: None,
                waker: None,
            })),
        }
    }
}

impl Drop for PidFdFuture {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = rustix_write(&tx, b"x");
            drop(tx);
        }
    }
}

impl Future for PidFdFuture {
    type Output = Result<(), SandboxError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut fd_to_spawn = None;
        let mut rx_to_spawn = None;
        {
            let mut guard = this
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(res) = guard.done.take() {
                return Poll::Ready(res);
            }
            guard.waker = Some(cx.waker().clone());
            if !guard.started {
                guard.started = true;
                fd_to_spawn = this.pidfd.take();
                rx_to_spawn = this.cancel_rx.take();
                if fd_to_spawn.is_none() {
                    return Poll::Ready(Err(SandboxError::InvalidPolicy(
                        "PidFdFuture polled after missing PidFd".into(),
                    )));
                }
            }
        }
        if let Some(fd) = fd_to_spawn {
            let state = Arc::clone(&this.state);
            thread::spawn(move || {
                let wait_res = if let Some(ref crx) = rx_to_spawn {
                    loop {
                        let mut pfds = [
                            PollFd::new(&fd, PollFlags::IN),
                            PollFd::new(crx, PollFlags::IN),
                        ];
                        match poll(&mut pfds, None) {
                            Ok(_) => {
                                if pfds[1].revents().intersects(PollFlags::IN | PollFlags::HUP) {
                                    // Future was dropped; exit waiter thread cleanly.
                                    return;
                                }
                                if pfds[0]
                                    .revents()
                                    .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                                {
                                    break Ok(());
                                }
                            }
                            Err(rsb_sys::rustix::io::Errno::INTR) => continue,
                            Err(e) => {
                                break Err(SandboxError::Syscall {
                                    stage: "pidfd.poll",
                                    errno: RawErrno(e.raw_os_error()),
                                });
                            }
                        }
                    }
                } else {
                    fd.poll_ready(-1)
                        .map(|_| ())
                        .map_err(|errno| SandboxError::Syscall {
                            stage: "pidfd.poll",
                            errno,
                        })
                };
                let mut st = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st.done = Some(wait_res);
                if let Some(w) = st.waker.take() {
                    w.wake();
                }
            });
        }
        Poll::Pending
    }
}

/// Minimal single-future executor (`block_on`) with zero external async runtime dependency.
pub fn block_on_future<F: Future>(mut fut: F) -> F::Output {
    struct NotifyFlag {
        ready: Mutex<bool>,
        cv: Condvar,
    }

    unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
        // SAFETY: `ptr` points to a leaked/Arc raw pointer created via `Arc::into_raw`.
        unsafe { Arc::increment_strong_count(ptr as *const NotifyFlag) };
        RawWaker::new(ptr, &VTABLE)
    }
    unsafe fn wake_fn(ptr: *const ()) {
        // SAFETY: `ptr` was created from `Arc::into_raw`; wake consumes one refcount.
        let arc = unsafe { Arc::from_raw(ptr as *const NotifyFlag) };
        if let Ok(mut g) = arc.ready.lock() {
            *g = true;
            arc.cv.notify_all();
        }
    }
    unsafe fn wake_by_ref_fn(ptr: *const ()) {
        // SAFETY: `ptr` points to a valid `NotifyFlag` Arc target; refcount unchanged.
        let arc = unsafe { &*(ptr as *const NotifyFlag) };
        if let Ok(mut g) = arc.ready.lock() {
            *g = true;
            arc.cv.notify_all();
        }
    }
    unsafe fn drop_fn(ptr: *const ()) {
        // SAFETY: `ptr` was created from `Arc::into_raw`.
        drop(unsafe { Arc::from_raw(ptr as *const NotifyFlag) });
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_by_ref_fn, drop_fn);

    let flag = Arc::new(NotifyFlag {
        ready: Mutex::new(false),
        cv: Condvar::new(),
    });
    let raw = RawWaker::new(Arc::into_raw(Arc::clone(&flag)) as *const (), &VTABLE);
    // SAFETY: `VTABLE` upholds `RawWaker` refcounting and thread-safety invariants.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);

    // SAFETY: `fut` is stack-pinned and never moved after pinning.
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
        let mut g = flag
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*g {
            g = flag
                .cv
                .wait(g)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *g = false;
    }
}

/// Configuration for [`GenericSandboxPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolConfig {
    /// Maximum concurrent sandbox executions permitted across workers.
    pub max_workers: usize,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self { max_workers: 4 }
    }
}

/// Declarative job submitted to [`GenericSandboxPool`] or [`DaemonServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolJob {
    pub program: String,
    pub args: Vec<String>,
    pub preset: Option<String>,
    pub namespaces: Option<bool>,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: usize,
}

impl Default for PoolJob {
    fn default() -> Self {
        Self {
            program: String::new(),
            args: Vec::new(),
            preset: Some("strict-offline".to_string()),
            namespaces: None,
            timeout_ms: None,
            max_output_bytes: 256 * 1024,
        }
    }
}

impl PoolJob {
    /// Serialize this job to a compact single-line JSON string.
    pub fn to_json(&self) -> String {
        let mut args_json = String::from("[");
        for (idx, arg) in self.args.iter().enumerate() {
            if idx > 0 {
                args_json.push(',');
            }
            args_json.push('"');
            args_json.push_str(&json_escape(arg));
            args_json.push('"');
        }
        args_json.push(']');

        let preset_part = match &self.preset {
            Some(p) => format!(",\"preset\":\"{}\"", json_escape(p)),
            None => ",\"preset\":null".to_string(),
        };
        let ns_part = match self.namespaces {
            Some(b) => format!(",\"namespaces\":{b}"),
            None => String::new(),
        };
        let timeout_part = match self.timeout_ms {
            Some(ms) => format!(",\"timeout_ms\":{ms}"),
            None => ",\"timeout_ms\":null".to_string(),
        };
        format!(
            "{{\"program\":\"{}\",\"args\":{}{}{}{},\"max_output_bytes\":{}}}",
            json_escape(&self.program),
            args_json,
            preset_part,
            ns_part,
            timeout_part,
            self.max_output_bytes
        )
    }

    /// Parse a single-line JSON object describing a [`PoolJob`].
    pub fn from_json(input: &str) -> Result<Self, SandboxError> {
        let trimmed = input.trim();
        let inner = trimmed
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .ok_or_else(|| {
                SandboxError::InvalidPolicy("daemon request must be JSON object".into())
            })?;
        let mut job = Self::default();
        let mut saw_program = false;

        for (k, v) in split_top_level_kv(inner)? {
            match k.as_str() {
                "program" => {
                    job.program = parse_json_str(&v)?;
                    saw_program = !job.program.is_empty();
                }
                "args" => {
                    job.args = parse_json_str_array(&v)?;
                }
                "preset" => {
                    let trimmed_v = v.trim();
                    job.preset = if trimmed_v == "null" {
                        None
                    } else {
                        Some(parse_json_str(trimmed_v)?)
                    };
                }
                "namespaces" => {
                    let trimmed_v = v.trim();
                    job.namespaces = match trimmed_v {
                        "null" => None,
                        "true" => Some(true),
                        "false" => Some(false),
                        other => {
                            return Err(SandboxError::InvalidPolicy(format!(
                                "invalid daemon namespaces '{other}'"
                            )));
                        }
                    };
                }
                "timeout_ms" => {
                    let trimmed_v = v.trim();
                    job.timeout_ms = if trimmed_v == "null" {
                        None
                    } else {
                        Some(trimmed_v.parse::<u64>().map_err(|_| {
                            SandboxError::InvalidPolicy(format!(
                                "invalid daemon timeout_ms '{trimmed_v}'"
                            ))
                        })?)
                    };
                }
                "max_output_bytes" => {
                    let trimmed_v = v.trim();
                    job.max_output_bytes = trimmed_v.parse::<usize>().map_err(|_| {
                        SandboxError::InvalidPolicy(format!(
                            "invalid daemon max_output_bytes '{trimmed_v}'"
                        ))
                    })?;
                }
                _ => {}
            }
        }
        if !saw_program {
            return Err(SandboxError::InvalidPolicy(
                "daemon request missing non-empty `program`".into(),
            ));
        }
        Ok(job)
    }
}

/// Structured result emitted by [`GenericSandboxPool`] and [`DaemonServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolJobResult {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
}

impl PoolJobResult {
    pub fn to_json(&self) -> String {
        let code = self
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "null".to_string());
        let sig = self
            .signal
            .map(|s| s.to_string())
            .unwrap_or_else(|| "null".to_string());
        let err = self
            .error
            .as_ref()
            .map(|e| format!("\"{}\"", json_escape(e)))
            .unwrap_or_else(|| "null".to_string());
        format!(
            "{{\"ok\":{},\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"stdout\":\"{}\",\"stderr\":\"{}\",\"error\":{}}}",
            self.ok,
            code,
            sig,
            self.timed_out,
            json_escape(&self.stdout),
            json_escape(&self.stderr),
            err
        )
    }
}

/// Language-agnostic bounded worker pool executing sandboxed commands with concurrency limits.
pub struct GenericSandboxPool {
    max_workers: usize,
    active: Mutex<usize>,
    cv: Condvar,
}

impl GenericSandboxPool {
    pub fn new(config: PoolConfig) -> Self {
        Self {
            max_workers: config.max_workers.max(1),
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    /// Acquire a worker slot, run `job` inside an isolated sandbox, and release the slot.
    pub fn execute(&self, job: &PoolJob) -> PoolJobResult {
        struct SlotGuard<'a>(&'a GenericSandboxPool);
        impl Drop for SlotGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut n) = self.0.active.lock() {
                    *n = n.saturating_sub(1);
                    self.0.cv.notify_one();
                }
            }
        }

        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *active >= self.max_workers {
            active = self
                .cv
                .wait(active)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *active += 1;
        drop(active);
        let _guard = SlotGuard(self);

        execute_pool_job(job)
    }

    /// Execute `jobs` concurrently using at most `max_workers` worker threads, preserving order.
    pub fn execute_batch(self: &Arc<Self>, jobs: Vec<PoolJob>) -> Vec<PoolJobResult> {
        let total = jobs.len();
        if total == 0 {
            return Vec::new();
        }
        let worker_count = self.max_workers.min(total).max(1);
        let queue = Arc::new(Mutex::new(
            jobs.into_iter().enumerate().collect::<VecDeque<_>>(),
        ));
        let results: Arc<Mutex<Vec<Option<PoolJobResult>>>> =
            Arc::new(Mutex::new(vec![None; total]));

        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let pool = Arc::clone(self);
            let q = Arc::clone(&queue);
            let out = Arc::clone(&results);
            handles.push(thread::spawn(move || {
                loop {
                    let next = {
                        let mut g = q.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        g.pop_front()
                    };
                    let Some((idx, job)) = next else {
                        break;
                    };
                    let res = pool.execute(&job);
                    let mut out_g = out
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    out_g[idx] = Some(res);
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }

        let mut final_guard = results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        final_guard
            .drain(..)
            .map(|opt| {
                opt.unwrap_or_else(|| PoolJobResult {
                    ok: false,
                    exit_code: None,
                    signal: None,
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some("sandbox pool worker panicked".into()),
                })
            })
            .collect()
    }
}

fn execute_pool_job(job: &PoolJob) -> PoolJobResult {
    let mut profile = match job.preset.as_deref() {
        Some(name) => match SandboxProfile::preset(name) {
            Ok(p) => p,
            Err(e) => {
                return PoolJobResult {
                    ok: false,
                    exit_code: None,
                    signal: None,
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some(e.to_string()),
                };
            }
        },
        None => SandboxProfile::default(),
    };
    if let Some(ns) = job.namespaces {
        profile.namespaces = ns;
    }
    let mut builder = profile
        .apply_to(Sandbox::builder(&job.program))
        .args(&job.args);
    if let Some(ms) = job.timeout_ms {
        builder = builder.timeout(Duration::from_millis(ms));
    }
    let max_out = job.max_output_bytes.clamp(1024, MAX_POOL_OUTPUT_BYTES);
    match builder.run_captured(max_out) {
        Ok(cap) => PoolJobResult {
            ok: cap.report.success(),
            exit_code: cap.report.exit_code,
            signal: cap.report.signal,
            timed_out: cap.report.timed_out,
            stdout: cap.stdout_lossy().into_owned(),
            stderr: cap.stderr_lossy().into_owned(),
            error: None,
        },
        Err(e) => PoolJobResult {
            ok: false,
            exit_code: None,
            signal: None,
            timed_out: false,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(e.to_string()),
        },
    }
}

/// Long-lived `AF_UNIX` daemon serving sandbox execution requests over newline-delimited JSON.
pub struct DaemonServer;

impl DaemonServer {
    /// Listen on `socket_path` until `stop` becomes `true`, executing requests via [`GenericSandboxPool`].
    pub fn run_daemon_until(
        socket_path: &Path,
        config: PoolConfig,
        stop: Arc<AtomicBool>,
    ) -> Result<(), SandboxError> {
        if socket_path.exists() {
            let meta = std::fs::symlink_metadata(socket_path)?;
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                std::fs::remove_file(socket_path)?;
            } else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "daemon socket path '{}' already exists and is not a socket",
                    socket_path.display()
                )));
            }
        }
        // Bind to a private sibling path, restrict to 0o600, then atomically rename into place
        // so other local users never observe a pre-chmod listening socket.
        let parent = socket_path.parent().unwrap_or_else(|| Path::new("."));
        let tmp_sock = parent.join(format!(".rsb-daemon-tmp-{}.sock", std::process::id()));
        if tmp_sock.exists() {
            let _ = std::fs::remove_file(&tmp_sock);
        }
        let listener = UnixListener::bind(&tmp_sock)?;
        if let Err(e) = std::fs::set_permissions(&tmp_sock, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&tmp_sock);
            return Err(SandboxError::Io(e));
        }
        if let Err(e) = std::fs::rename(&tmp_sock, socket_path) {
            let _ = std::fs::remove_file(&tmp_sock);
            return Err(SandboxError::Io(e));
        }
        listener.set_nonblocking(true)?;

        let pool = Arc::new(GenericSandboxPool::new(config));
        let max_clients = config.max_workers.max(1).saturating_mul(4).max(16);
        let active_clients = Arc::new(AtomicUsize::new(0));
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if active_clients.load(Ordering::Acquire) >= max_clients {
                        drop(stream);
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    active_clients.fetch_add(1, Ordering::AcqRel);
                    let p = Arc::clone(&pool);
                    let clients = Arc::clone(&active_clients);
                    thread::spawn(move || {
                        struct ClientGuard(Arc<AtomicUsize>);
                        impl Drop for ClientGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _guard = ClientGuard(clients);
                        let _ = handle_daemon_client(stream, &p);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = std::fs::remove_file(socket_path);
                    return Err(SandboxError::Io(e));
                }
            }
        }
        let _ = std::fs::remove_file(socket_path);
        Ok(())
    }

    /// Run the Unix-socket daemon indefinitely.
    pub fn run_daemon(socket_path: &Path, config: PoolConfig) -> Result<(), SandboxError> {
        let stop = Arc::new(AtomicBool::new(false));
        Self::run_daemon_until(socket_path, config, stop)
    }
}

fn handle_daemon_client(stream: UnixStream, pool: &GenericSandboxPool) -> Result<(), SandboxError> {
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take((MAX_DAEMON_LINE_BYTES + 1) as u64)
            .read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let resp = if line.len() > MAX_DAEMON_LINE_BYTES {
            PoolJobResult {
                ok: false,
                exit_code: None,
                signal: None,
                timed_out: false,
                stdout: String::new(),
                stderr: String::new(),
                error: Some("daemon request exceeds 64 KiB line limit".into()),
            }
            .to_json()
        } else {
            match PoolJob::from_json(&line) {
                Ok(job) => pool.execute(&job).to_json(),
                Err(e) => PoolJobResult {
                    ok: false,
                    exit_code: None,
                    signal: None,
                    timed_out: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some(e.to_string()),
                }
                .to_json(),
            }
        };
        writer.write_all(resp.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

/// Submit a single [`PoolJob`] to a running [`DaemonServer`] over its `AF_UNIX` socket.
pub fn daemon_exec(socket_path: &Path, job: &PoolJob) -> Result<String, SandboxError> {
    let mut stream = UnixStream::connect(socket_path)?;
    let req = job.to_json();
    stream.write_all(req.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    let n = reader.read_line(&mut resp)?;
    if n == 0 {
        return Err(SandboxError::Syscall {
            stage: "daemon.read_response",
            errno: RawErrno(104), // ECONNRESET
        });
    }
    Ok(resp.trim_end_matches(['\r', '\n']).to_string())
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

fn split_top_level_kv(inner: &str) -> Result<Vec<(String, String)>, SandboxError> {
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'"' {
            return Err(SandboxError::InvalidPolicy(
                "expected quoted JSON key in daemon request".into(),
            ));
        }
        let (key, next_i) = read_quoted(bytes, i)?;
        i = next_i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            return Err(SandboxError::InvalidPolicy(
                "expected `:` after JSON key in daemon request".into(),
            ));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val_start = i;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'[' | b'{' => depth += 1,
                    b']' | b'}' => depth = depth.saturating_sub(1),
                    b',' if depth == 0 => break,
                    _ => {}
                }
            }
            i += 1;
        }
        let val = inner[val_start..i].trim().to_string();
        out.push((key, val));
    }
    Ok(out)
}

fn read_quoted(bytes: &[u8], start: usize) -> Result<(String, usize), SandboxError> {
    let mut i = start + 1;
    let mut s = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated escape in JSON string".into(),
                ));
            }
            match bytes[i] {
                b'"' => {
                    s.push('"');
                    i += 1;
                }
                b'\\' => {
                    s.push('\\');
                    i += 1;
                }
                b'n' => {
                    s.push('\n');
                    i += 1;
                }
                b'r' => {
                    s.push('\r');
                    i += 1;
                }
                b't' => {
                    s.push('\t');
                    i += 1;
                }
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return Err(SandboxError::InvalidPolicy(
                            "truncated \\uXXXX escape in JSON string".into(),
                        ));
                    }
                    let hex = core::str::from_utf8(&bytes[i + 1..i + 5]).map_err(|_| {
                        SandboxError::InvalidPolicy("invalid \\uXXXX escape in JSON string".into())
                    })?;
                    let code = u32::from_str_radix(hex, 16).map_err(|_| {
                        SandboxError::InvalidPolicy(format!("invalid \\u{hex} escape in JSON"))
                    })?;
                    let ch = char::from_u32(code).ok_or_else(|| {
                        SandboxError::InvalidPolicy(format!("invalid unicode scalar U+{code:04X}"))
                    })?;
                    s.push(ch);
                    i += 5;
                }
                other if other.is_ascii() => {
                    s.push(other as char);
                    i += 1;
                }
                _ => {
                    let rest = core::str::from_utf8(&bytes[i..])
                        .map_err(|_| SandboxError::InvalidPolicy("invalid UTF-8 in JSON".into()))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| SandboxError::InvalidPolicy("truncated UTF-8".into()))?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else if b == b'"' {
            return Ok((s, i + 1));
        } else {
            let rest = core::str::from_utf8(&bytes[i..])
                .map_err(|_| SandboxError::InvalidPolicy("invalid UTF-8 in JSON".into()))?;
            let ch = rest
                .chars()
                .next()
                .ok_or_else(|| SandboxError::InvalidPolicy("truncated UTF-8".into()))?;
            s.push(ch);
            i += ch.len_utf8();
        }
    }
    Err(SandboxError::InvalidPolicy(
        "unterminated JSON string".into(),
    ))
}

fn parse_json_str(val: &str) -> Result<String, SandboxError> {
    let trimmed = val.trim();
    let bytes = trimmed.as_bytes();
    if !bytes.starts_with(b"\"") {
        return Err(SandboxError::InvalidPolicy(format!(
            "expected JSON string, got '{trimmed}'"
        )));
    }
    let (s, end) = read_quoted(bytes, 0)?;
    if end != bytes.len() {
        return Err(SandboxError::InvalidPolicy(format!(
            "trailing characters in JSON string '{trimmed}'"
        )));
    }
    Ok(s)
}

fn parse_json_str_array(val: &str) -> Result<Vec<String>, SandboxError> {
    let trimmed = val.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| SandboxError::InvalidPolicy("args must be JSON array".into()))?;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'"' {
            return Err(SandboxError::InvalidPolicy(
                "args elements must be strings".into(),
            ));
        }
        let (s, next_i) = read_quoted(bytes, i)?;
        out.push(s);
        i = next_i;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn pidfd_future_resolves_when_child_exits() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 0.02"])
            .spawn()
            .expect("spawn sh");
        let pidfd = match PidFd::open(child.id() as i32, true) {
            Ok(fd) => fd,
            Err(RawErrno(38)) => {
                let _ = child.wait();
                return;
            }
            Err(e) => panic!("pidfd_open failed: {e}"),
        };

        block_on_future(PidFdFuture::new(pidfd)).expect("PidFdFuture wait");
        let status = child.wait().unwrap();
        assert!(status.success());
    }

    #[test]
    fn generic_pool_and_unix_daemon_execute_jobs_concurrently() {
        let pool = Arc::new(GenericSandboxPool::new(PoolConfig { max_workers: 2 }));
        // Use `--no-ns` (`namespaces: Some(false)`) when running inside restricted outer test sandboxes
        // that deny `clone3(CLONE_NEWUSER)` with ENOSYS, while still exercising full Landlock + Seccomp.
        let can_ns = Sandbox::builder("/bin/true")
            .run()
            .is_ok_and(|r| r.success());
        let ns_flag = Some(can_ns);
        let timeout_ms = if can_ns || crate::cgroup::find_writable_cgroup_v2_dir().is_some() {
            Some(5_000)
        } else {
            None
        };
        let results = pool.execute_batch(vec![
            PoolJob {
                program: "/bin/echo".into(),
                args: vec!["one".into()],
                preset: None,
                namespaces: ns_flag,
                timeout_ms,
                ..PoolJob::default()
            },
            PoolJob {
                program: "/bin/echo".into(),
                args: vec!["two".into()],
                preset: None,
                namespaces: ns_flag,
                timeout_ms,
                ..PoolJob::default()
            },
        ]);
        assert!(
            results[0].ok && results[0].stdout.trim() == "one",
            "res0={:?}",
            results[0]
        );
        assert!(
            results[1].ok && results[1].stdout.trim() == "two",
            "res1={:?}",
            results[1]
        );

        // Test live Unix socket daemon server & client roundtrip.
        let sock_path =
            std::env::temp_dir().join(format!("rsb-daemon-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let stop = Arc::new(AtomicBool::new(false));
        let srv_sock = sock_path.clone();
        let srv_stop = Arc::clone(&stop);
        let srv_thread = thread::spawn(move || {
            DaemonServer::run_daemon_until(&srv_sock, PoolConfig { max_workers: 2 }, srv_stop)
        });

        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let job = PoolJob {
            program: "/bin/echo".into(),
            args: vec!["daemon-ok".into()],
            preset: None,
            namespaces: ns_flag,
            timeout_ms,
            ..PoolJob::default()
        };
        let resp = daemon_exec(&sock_path, &job).expect("daemon_exec");
        assert!(resp.contains("\"ok\":true"), "daemon resp={resp}");
        assert!(resp.contains("daemon-ok"), "daemon resp={resp}");

        stop.store(true, Ordering::Release);
        srv_thread.join().unwrap().unwrap();
        assert!(!sock_path.exists());
    }
}

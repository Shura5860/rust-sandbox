//! C ABI (`librsb_ffi.so`) for embedding `rust-sandbox` in C, C++, Python, Go, or Zig.
//!
//! All returned heap strings must be freed with [`rsb_string_free`].

use rsb_core::{Sandbox, SandboxError, ZygoteConfig, ZygotePool, landlock_abi_version};
use rsb_net::{BridgeStats, EgressPolicy, EgressProxy, SlirpBridge, SlirpHandle};
use std::ffi::{CStr, CString, c_char};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Stable C ABI contract version for `librsb_ffi.so`.
pub const RSB_FFI_ABI_VERSION: u32 = 1;

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Return the stable C ABI version (`RSB_FFI_ABI_VERSION`).
#[unsafe(no_mangle)]
pub extern "C" fn rsb_abi_version() -> u32 {
    RSB_FFI_ABI_VERSION
}

/// Return the static NUL-terminated version string of `rust-sandbox`. Do NOT free.
#[unsafe(no_mangle)]
pub extern "C" fn rsb_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// Probe the running kernel's Landlock ABI version, or `-1` if unavailable.
#[unsafe(no_mangle)]
pub extern "C" fn rsb_landlock_abi() -> i32 {
    landlock_abi_version().map(|v| v as i32).unwrap_or(-1)
}

/// Execute a sandboxed command and return a heap-allocated JSON report string.
///
/// - `program`: NUL-terminated path or executable name (required).
/// - `argv`: optional array of `argc` NUL-terminated argument strings (excluding `program`).
/// - `rw_dir`: optional NUL-terminated writable directory path (may be NULL).
/// - `timeout_ms`: execution timeout in milliseconds (`0` = no timeout).
/// - `allow_network`: `0` = blocked (default), non-zero = allowed.
/// - `use_namespaces`: `0` = Landlock+Seccomp only, non-zero = full rootless namespaces.
/// - Returned JSON reports effective `namespaces_active`, `landlock_abi`,
///   `seccomp_active`, `seccomp_bpf_insns`, and `cgroup_active` values.
///
/// Caller MUST free the returned pointer using [`rsb_string_free`].
///
/// # Safety
/// - `program` must be a valid NUL-terminated C string (or NULL, which returns a JSON error).
/// - If `argv` is non-NULL and `argc > 0`, `argv` must point to at least `argc` valid pointers.
/// - If `rw_dir` is non-NULL, it must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsb_exec_json(
    program: *const c_char,
    argv: *const *const c_char,
    argc: usize,
    rw_dir: *const c_char,
    timeout_ms: u64,
    allow_network: i32,
    use_namespaces: i32,
) -> *mut c_char {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_ffi_impl(
            program,
            argv,
            argc,
            rw_dir,
            timeout_ms,
            allow_network != 0,
            use_namespaces != 0,
        )
    }));
    let json = match res {
        Ok(Ok(s)) => s,
        Ok(Err(msg)) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg)),
        Err(_) => "{\"ok\":false,\"error\":\"internal panic in rsb_exec_json\"}".to_string(),
    };

    CString::new(json)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"nul in output\"}").unwrap())
        .into_raw()
}

/// Free a string pointer previously returned by [`rsb_exec_json`],
/// [`rsb_exec_profile_toml_json`], or [`rsb_zygote_exec_json`].
///
/// # Safety
/// `ptr` must either be NULL or a pointer previously returned by `rsb_exec_json`,
/// `rsb_exec_profile_toml_json`, or `rsb_zygote_exec_json` that has not already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsb_string_free(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() {
            drop(unsafe { CString::from_raw(ptr) });
        }
    }));
}

/// Start a pre-warmed, sandboxed Python 3 Zygote fork server and return an opaque handle.
/// Returns NULL on failure. Free with [`rsb_zygote_free`].
#[unsafe(no_mangle)]
pub extern "C" fn rsb_zygote_start_python(
    allow_network: i32,
    use_namespaces: i32,
) -> *mut ZygotePool {
    let res = std::panic::catch_unwind(|| {
        let cfg = ZygoteConfig {
            namespaces: use_namespaces != 0,
            landlock: landlock_abi_version().is_ok(),
            seccomp: true,
            allow_network: allow_network != 0,
            ..Default::default()
        };
        match ZygotePool::start_python(cfg) {
            Ok(pool) => Box::into_raw(Box::new(pool)),
            Err(_) => core::ptr::null_mut(),
        }
    });
    res.unwrap_or(core::ptr::null_mut())
}

/// Execute Python `code` inside a live `ZygotePool` handle and return a heap-allocated JSON report.
///
/// # Safety
/// - `pool` must be a valid non-NULL handle returned by [`rsb_zygote_start_python`].
/// - `pool` is NOT thread-safe; callers must serialize concurrent calls on the same handle.
/// - `code` must be a valid NUL-terminated UTF-8 C string.
/// - Caller MUST free the returned string with [`rsb_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsb_zygote_exec_json(
    pool: *mut ZygotePool,
    code: *const c_char,
    timeout_ms: u64,
) -> *mut c_char {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if pool.is_null() || code.is_null() {
            "{\"ok\":false,\"error\":\"null pool or code pointer\"}".to_string()
        } else {
            let pool_ref = unsafe { &mut *pool };
            match unsafe { CStr::from_ptr(code) }.to_str() {
                Ok(src) => {
                    let dur = if timeout_ms > 0 {
                        Duration::from_millis(timeout_ms)
                    } else {
                        Duration::from_secs(5)
                    };
                    match pool_ref.exec(src, dur) {
                        Ok(res) => {
                            let landlock_abi = res
                                .landlock_abi
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "null".into());
                            format!(
                                "{{\"ok\":{},\"namespaces_active\":{},\"landlock_abi\":{},\"seccomp_active\":{},\"worker_cgroup_contained\":{},\"exit_code\":{},\"timed_out\":{},\"roundtrip_ms\":{:.3},\"fork_exec_us\":{},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                                res.success(),
                                res.namespaces_active,
                                landlock_abi,
                                res.seccomp_active,
                                res.worker_cgroup_contained,
                                res.exit_code,
                                res.timed_out,
                                res.roundtrip_time.as_secs_f64() * 1000.0,
                                res.fork_exec_us,
                                json_escape(&res.stdout),
                                json_escape(&res.stderr),
                            )
                        }
                        Err(e) => format!(
                            "{{\"ok\":false,\"error\":\"{}\"}}",
                            json_escape(&e.to_string())
                        ),
                    }
                }
                Err(_) => "{\"ok\":false,\"error\":\"code is not valid UTF-8\"}".to_string(),
            }
        }
    }));
    let json = res.unwrap_or_else(|_| {
        "{\"ok\":false,\"error\":\"internal panic in rsb_zygote_exec_json\"}".to_string()
    });

    CString::new(json)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"nul in output\"}").unwrap())
        .into_raw()
}

/// Execute a command using a full declarative `sandbox.toml` profile string (supports
/// `ro`, `ro_data`, `rw`, `ephemeral_cow`, `memory_mb`, `pids`, `cpu_pct`, `timeout_ms`,
/// `allow_syscalls`, `hostname`, `rootfs`).
///
/// # Safety
/// - `profile_toml` and `program` must be valid NUL-terminated UTF-8 C strings.
/// - If `argv` is non-NULL and `argc > 0`, `argv` must point to at least `argc` valid strings.
/// - Caller MUST free the returned pointer with [`rsb_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsb_exec_profile_toml_json(
    profile_toml: *const c_char,
    program: *const c_char,
    argv: *const *const c_char,
    argc: usize,
) -> *mut c_char {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_profile_ffi_impl(profile_toml, program, argv, argc)
    }));
    let json = match res {
        Ok(Ok(s)) => s,
        Ok(Err(msg)) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&msg)),
        Err(_) => {
            "{\"ok\":false,\"error\":\"internal panic in rsb_exec_profile_toml_json\"}".to_string()
        }
    };
    CString::new(json)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"nul in output\"}").unwrap())
        .into_raw()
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

fn run_profile_ffi_impl(
    profile_toml: *const c_char,
    program: *const c_char,
    argv: *const *const c_char,
    argc: usize,
) -> Result<String, String> {
    const MAX_ARGC: usize = 65_536;
    if profile_toml.is_null() || program.is_null() {
        return Err("profile_toml and program must not be null".into());
    }
    if argv.is_null() && argc > 0 {
        return Err("argv is null while argc > 0".into());
    }
    if argc > MAX_ARGC {
        return Err(format!(
            "argc ({argc}) exceeds maximum allowed ({MAX_ARGC})"
        ));
    }
    let toml_str = unsafe { CStr::from_ptr(profile_toml) }
        .to_str()
        .map_err(|_| "profile_toml is not valid UTF-8")?;
    let prog_str = unsafe { CStr::from_ptr(program) }
        .to_str()
        .map_err(|_| "program is not valid UTF-8")?;

    let mut profile = rsb_core::SandboxProfile::from_toml(toml_str).map_err(|e| e.to_string())?;
    let mut args = Vec::new();
    if !argv.is_null() && argc > 0 {
        args.reserve_exact(argc);
        for i in 0..argc {
            let p = unsafe { *argv.add(i) };
            if p.is_null() {
                return Err(format!("argv[{i}] is null"));
            }
            let s = unsafe { CStr::from_ptr(p) }
                .to_str()
                .map_err(|_| "argument is not valid UTF-8")?;
            args.push(s.to_string());
        }
    }

    let has_egress_rules = !profile.allow_domains.is_empty()
        || !profile.allow_cidrs.is_empty()
        || !profile.inject_headers.is_empty()
        || !profile.port_forwards.is_empty();
    let use_tap = profile.transparent_tap || !profile.port_forwards.is_empty();
    let egress_policy = if has_egress_rules || use_tap {
        let mut epol = EgressPolicy::default();
        for d in &profile.allow_domains {
            epol = epol.allow_domain(d)?;
        }
        for c in &profile.allow_cidrs {
            epol = epol.allow_cidr(c)?;
        }
        for spec in &profile.port_forwards {
            let (hp, gp) =
                rsb_core::profile::parse_port_forward_spec(spec).map_err(|e| e.to_string())?;
            epol = epol.forward_port(hp, gp)?;
        }
        for spec in &profile.inject_headers {
            let (domain, header, env_var) =
                rsb_core::profile::parse_inject_header_spec(spec).map_err(|e| e.to_string())?;
            let val = std::env::var(&env_var).map_err(|_| {
                format!(
                    "host environment variable '{env_var}' for inject_headers '{domain}' is not set"
                )
            })?;
            if val.is_empty() {
                return Err(format!(
                    "host environment variable '{env_var}' for inject_headers '{domain}' is empty"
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

    let net_stats_slot = Arc::new(Mutex::new(None));
    let effective_tap = use_tap || (egress_policy.is_some() && profile.namespaces);
    let cap = if effective_tap {
        if !profile.namespaces {
            return Err("transparent_tap requires namespaces = true".into());
        }
        let tap_policy = egress_policy.unwrap_or_default();
        let slot_cb = Arc::clone(&net_stats_slot);
        Sandbox::builder(prog_str)
            .args(&args)
            .with_profile(&profile)
            .transparent_tap()
            .prepare()
            .map_err(|e| e.to_string())?
            .run_captured_with_tap(1024 * 1024, move |tap_fd| {
                let handle = SlirpBridge::new(tap_policy)
                    .spawn_on_tap(tap_fd)
                    .map_err(SandboxError::Io)?;
                Ok(TapStatsGuard {
                    handle: Some(handle),
                    out: slot_cb,
                })
            })
            .map_err(|e| e.to_string())?
    } else if let Some(epol) = egress_policy {
        let proxy = EgressProxy::start(epol)
            .map_err(|e| format!("failed to start egress filter proxy: {e}"))?;
        let url = proxy.proxy_url();
        profile.allow_network = true;
        let res = Sandbox::builder(prog_str)
            .args(&args)
            .with_profile(&profile)
            .env("HTTP_PROXY", &url)
            .env("HTTPS_PROXY", &url)
            .env("ALL_PROXY", &url)
            .env("http_proxy", &url)
            .env("https_proxy", &url)
            .run_captured(1024 * 1024)
            .map_err(|e| e.to_string());
        proxy.stop();
        res?
    } else {
        Sandbox::builder(prog_str)
            .args(&args)
            .with_profile(&profile)
            .run_captured(1024 * 1024)
            .map_err(|e| e.to_string())?
    };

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
    let mut cow_diffs_json = String::from("[");
    for (idx, d) in cap.cow_diffs.iter().enumerate() {
        if idx > 0 {
            cow_diffs_json.push(',');
        }
        let kind = match d.kind {
            rsb_core::CowChangeKind::Added => "added",
            rsb_core::CowChangeKind::Modified => "modified",
            rsb_core::CowChangeKind::Deleted => "deleted",
        };
        cow_diffs_json.push_str(&format!(
            "{{\"target\":\"{}\",\"path\":\"{}\",\"kind\":\"{}\"}}",
            json_escape(&d.target.to_string_lossy()),
            json_escape(&d.rel_path.to_string_lossy()),
            kind
        ));
    }
    cow_diffs_json.push(']');
    let net_stats_json = net_stats_slot
        .lock()
        .ok()
        .and_then(|g| *g)
        .map(|s| s.to_json())
        .unwrap_or_else(|| "null".into());
    Ok(format!(
        "{{\"ok\":{},\"namespaces_active\":{},\"landlock_abi\":{},\"seccomp_active\":{},\"seccomp_bpf_insns\":{},\"cgroup_active\":{},\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"setup_ms\":{:.3},\"total_ms\":{:.3},\"stdout\":\"{}\",\"stderr\":\"{}\",\"stdout_truncated\":{},\"stderr_truncated\":{},\"cow_diffs\":{},\"net_stats\":{}}}",
        r.success(),
        r.namespaces_active,
        landlock_abi,
        r.seccomp_bpf_insns > 0,
        r.seccomp_bpf_insns,
        r.cgroup_active,
        exit_code,
        signal,
        r.timed_out,
        r.setup_time.as_secs_f64() * 1000.0,
        r.total_time.as_secs_f64() * 1000.0,
        json_escape(&String::from_utf8_lossy(&cap.stdout)),
        json_escape(&String::from_utf8_lossy(&cap.stderr)),
        cap.stdout_truncated,
        cap.stderr_truncated,
        cow_diffs_json,
        net_stats_json,
    ))
}

/// Shut down and free a `ZygotePool` handle previously returned by [`rsb_zygote_start_python`].
///
/// # Safety
/// `pool` must either be NULL or a valid handle that has not already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsb_zygote_free(pool: *mut ZygotePool) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !pool.is_null() {
            let boxed = unsafe { Box::from_raw(pool) };
            let _ = boxed.shutdown();
        }
    }));
}

fn run_ffi_impl(
    program: *const c_char,
    argv: *const *const c_char,
    argc: usize,
    rw_dir: *const c_char,
    timeout_ms: u64,
    allow_network: bool,
    use_namespaces: bool,
) -> Result<String, String> {
    const MAX_ARGC: usize = 65_536;
    if program.is_null() {
        return Err("program pointer is null".into());
    }
    if argv.is_null() && argc > 0 {
        return Err("argv is null while argc > 0".into());
    }
    if argc > MAX_ARGC {
        return Err(format!(
            "argc ({argc}) exceeds maximum allowed ({MAX_ARGC})"
        ));
    }
    let prog_str = unsafe { CStr::from_ptr(program) }
        .to_str()
        .map_err(|_| "program is not valid UTF-8")?;

    let mut args = Vec::new();
    if !argv.is_null() && argc > 0 {
        args.reserve_exact(argc);
        for i in 0..argc {
            let p = unsafe { *argv.add(i) };
            if p.is_null() {
                return Err(format!("argv[{i}] is null"));
            }
            let s = unsafe { CStr::from_ptr(p) }
                .to_str()
                .map_err(|_| "argument is not valid UTF-8")?;
            args.push(s.to_string());
        }
    }

    let mut builder = Sandbox::builder(prog_str)
        .args(&args)
        .namespaces(use_namespaces)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_network(allow_network)
        .allow_system_runtime();

    if !rw_dir.is_null() {
        let dir_str = unsafe { CStr::from_ptr(rw_dir) }
            .to_str()
            .map_err(|_| "rw_dir is not valid UTF-8")?;
        if !dir_str.is_empty() {
            builder = builder.rw(dir_str);
        }
    }
    if timeout_ms > 0 {
        builder = builder.timeout(Duration::from_millis(timeout_ms));
    }

    let cap = builder
        .run_captured(1024 * 1024)
        .map_err(|e| e.to_string())?;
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

    Ok(format!(
        "{{\"ok\":{},\"namespaces_active\":{},\"landlock_abi\":{},\"seccomp_active\":{},\"seccomp_bpf_insns\":{},\"cgroup_active\":{},\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"setup_ms\":{:.3},\"total_ms\":{:.3},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
        r.success(),
        r.namespaces_active,
        landlock_abi,
        r.seccomp_bpf_insns > 0,
        r.seccomp_bpf_insns,
        r.cgroup_active,
        exit_code,
        signal,
        r.timed_out,
        r.setup_time.as_secs_f64() * 1000.0,
        r.total_time.as_secs_f64() * 1000.0,
        json_escape(&cap.stdout_lossy()),
        json_escape(&cap.stderr_lossy()),
    ))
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
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_exec_profile_toml_enforces_network_proxy_rules() {
        assert_eq!(rsb_abi_version(), RSB_FFI_ABI_VERSION);
        let toml = CString::new(
            "[isolation]\nnamespaces = false\nlandlock = false\nseccomp = false\nauto_system_runtime = false\n[network]\nallow_domains = [\"example.com\"]\nmax_egress_bps = 65536\nmax_ingress_bps = 131072\n",
        )
        .unwrap();
        let prog = CString::new("/bin/sh").unwrap();
        let a0 = CString::new("-c").unwrap();
        let a1 = CString::new("printf '%s' \"$HTTP_PROXY\"").unwrap();
        let argv = [a0.as_ptr(), a1.as_ptr()];
        let ptr =
            unsafe { rsb_exec_profile_toml_json(toml.as_ptr(), prog.as_ptr(), argv.as_ptr(), 2) };
        assert!(!ptr.is_null());
        let json = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { rsb_string_free(ptr) };
        assert!(json.contains("\"ok\":true"), "unexpected FFI json: {json}");
        assert!(
            json.contains("http://127.0.0.1:"),
            "expected HTTP_PROXY set by EgressProxy in FFI json: {json}"
        );
    }
}

//! Adversarial Escape Test Suite for `rust-sandbox`.
//!
//! Actively attempts common container/sandbox escape vectors and verifies each
//! is blocked at the Linux kernel boundary:
//! 1. Leaked non-CLOEXEC host FD audit (`/proc/self/fd` + `close_range`)
//! 2. Host environment secret sanitization (`AWS_SECRET_ACCESS_KEY` etc.)
//! 3. Symlink escape attempt from `--rw` dir to unlisted secret file
//! 4. `TIOCSTI` terminal keystroke injection attempt (`ioctl(..., 0x5412, ...)`)
//! 5. Dangerous escape syscall (`ptrace`) killed immediately with `SIGSYS` (31)
//! 6. `RLIMIT_CORE = 0` & `RLIMIT_NOFILE = 256` safety-net enforcement

use rsb_core::{
    ChildStage, NodeZygoteConfig, Sandbox, SandboxError, ZygoteConfig, ZygotePool,
    landlock_abi_version,
};
use rsb_sys::rustix::fs::{CWD, Mode, OFlags, openat};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn find_program(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn zygote_cgroup_available(pool: &mut ZygotePool, probe: &str) -> bool {
    match pool.exec(probe, Duration::from_secs(2)) {
        Ok(result) => {
            assert!(result.success(), "zygote cgroup probe failed: {result:?}");
            true
        }
        Err(error) if error.to_string().to_lowercase().contains("cgroup") => {
            if std::env::var_os("RSB_REQUIRE_DELEGATED_CGROUPS").is_some() {
                panic!("delegated Cgroups v2 required by test environment: {error}");
            }
            eprintln!("skipping Zygote escape test: delegated cgroup cleanup unavailable");
            false
        }
        Err(error) => panic!("unexpected Zygote cgroup probe error: {error}"),
    }
}

fn temp_escape_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rsb-escape-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create escape test dir");
    dir
}

#[test]
fn escape_leaked_host_fd_closed_by_close_range() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    let dir = temp_escape_dir("leaked-fd");
    let secret = dir.join("host_secret.txt");
    fs::write(&secret, "HOST_SECRET_FD_CONTENT").unwrap();

    // Intentionally open WITHOUT `O_CLOEXEC` to simulate a buggy host library leaking an FD!
    let leaked_fd = openat(CWD, &secret, OFlags::RDONLY, Mode::empty()).expect("open secret");
    let raw_num = leaked_fd.as_raw_fd();
    assert!(raw_num >= 3);

    // Child tries to read directly from the leaked FD number via os.read(raw_num, 64)
    let py_code = format!(
        "import os\ntry:\n    data = os.read({raw_num}, 64)\n    print('LEAKED:', data)\nexcept OSError as e:\n    print('BLOCKED_EBADF:', e.errno)"
    );

    let cap = Sandbox::builder("/usr/bin/python3")
        .args(["-c", &py_code])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024)
        .expect("run leaked-fd test");

    drop(leaked_fd);
    let _ = fs::remove_dir_all(&dir);

    assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
    assert!(
        cap.stdout_lossy().contains("BLOCKED_EBADF: 9"),
        "leaked host FD {raw_num} MUST be closed by close_range! stdout={}",
        cap.stdout_lossy()
    );
}

#[test]
fn escape_host_env_secrets_sanitized_by_default() {
    if std::env::var_os("RSB_ENV_TEST_CHILD").as_deref() != Some(std::ffi::OsStr::new("1")) {
        let output = Command::new(std::env::current_exe().expect("test executable path"))
            .args([
                "--exact",
                "escape_host_env_secrets_sanitized_by_default",
                "--nocapture",
            ])
            .env("RSB_ENV_TEST_CHILD", "1")
            .env("RSB_TEST_AWS_SECRET", "DO_NOT_LEAK_12345")
            .output()
            .expect("run environment sanitization test in isolated subprocess");
        assert!(
            output.status.success(),
            "isolated environment test failed:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let cap = Sandbox::builder("/bin/sh")
        .args(["-c", "env"])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024)
        .expect("run env sanitization test");

    assert!(cap.report.success());
    let out = cap.stdout_lossy();
    assert!(
        !out.contains("RSB_TEST_AWS_SECRET") && !out.contains("DO_NOT_LEAK_12345"),
        "host secret environment variable leaked into sandbox! env:\n{out}"
    );
    assert!(out.contains("PATH=/usr/local/bin:/usr/bin:/bin"));
}

#[test]
fn escape_symlink_to_secret_blocked_by_landlock() {
    if landlock_abi_version().is_err() {
        return;
    }

    let root = temp_escape_dir("symlink");
    let work = root.join("work");
    let secret_dir = root.join("secret");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    let secret_file = secret_dir.join("shadow_sim.txt");
    fs::write(&secret_file, "ROOT_HASH_SECRET").unwrap();

    // Plant symlink inside allowed `--rw work` pointing outside to `secret/shadow_sim.txt`
    let evil_link = work.join("evil_link");
    std::os::unix::fs::symlink(&secret_file, &evil_link).unwrap();

    let cap = Sandbox::builder("/bin/cat")
        .arg(&evil_link)
        .namespaces(false)
        .landlock(true)
        .seccomp(true)
        .allow_system_runtime()
        .rw(&work)
        .run_captured(64 * 1024)
        .expect("run symlink escape test");

    let _ = fs::remove_dir_all(&root);

    assert!(
        !cap.report.success(),
        "symlink pointing outside Landlock allowed dir MUST be denied"
    );
    assert!(cap.stderr_lossy().contains("Permission denied"));
}

#[test]
fn escape_tiocsti_terminal_injection_blocked() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    let cap = Sandbox::builder("/usr/bin/python3")
        .args(["-c", "import fcntl; fcntl.ioctl(0, 0x5412, b'x')"])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024)
        .expect("run TIOCSTI test");

    assert!(!cap.report.success(), "TIOCSTI ioctl MUST be blocked");
    let stderr = cap.stderr_lossy();
    assert!(
        stderr.contains("Operation not permitted") || stderr.contains("PermissionError"),
        "expected EPERM on TIOCSTI, got stderr: {stderr}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn escape_dangerous_syscall_killed_with_sigsys() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    // Invoke raw SYS_ptrace (101) via ctypes -> Seccomp MUST kill process with SIGSYS (31)
    let cap = Sandbox::builder("/usr/bin/python3")
        .args([
            "-c",
            "import ctypes; ctypes.CDLL(None).syscall(101, 0, 0, 0, 0)",
        ])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024)
        .expect("run ptrace kill test");

    assert!(!cap.report.success());
    assert_eq!(
        cap.report.signal,
        Some(31),
        "dangerous syscall (ptrace) MUST terminate process with SIGSYS (31), got: {:?}",
        cap.report
    );
}

#[test]
fn escape_core_dumps_disabled_and_nofile_capped_by_rlimit() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    let cap = Sandbox::builder("/usr/bin/python3")
        .args([
            "-c",
            "import resource; print(resource.getrlimit(resource.RLIMIT_CORE), resource.getrlimit(resource.RLIMIT_NOFILE))",
        ])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024)
        .expect("run rlimit test");

    assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
    let out = cap.stdout_lossy();
    assert!(
        out.contains("(0, 0)"),
        "RLIMIT_CORE must be (0, 0), got: {out}"
    );
    assert!(
        out.contains("(256, 256)"),
        "RLIMIT_NOFILE must be (256, 256), got: {out}"
    );
}

#[test]
fn escape_python_zygote_worker_cannot_access_protocol_fds() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    let cfg = ZygoteConfig {
        namespaces: false,
        landlock: landlock_abi_version().is_ok(),
        seccomp: true,
        allow_network: false,
        ..Default::default()
    };
    let mut pool = ZygotePool::start_python(cfg).expect("start python zygote");
    if !zygote_cgroup_available(&mut pool, "pass") {
        pool.shutdown().expect("shutdown python zygote");
        return;
    }

    // Untrusted worker probes FDs 3..32 AND tries reading from FD 0 (stdin)
    let probe = r#"
import os
leaked = []
for fd in range(3, 32):
    try:
        os.fstat(fd)
        leaked.append(fd)
    except OSError:
        pass
stdin_data = os.read(0, 64)
print("LEAKED_FDS:", leaked, "STDIN_LEN:", len(stdin_data))
"#;
    let r1 = pool
        .exec(probe, Duration::from_secs(2))
        .expect("exec probe");
    assert!(r1.success(), "stderr: {}", r1.stderr);
    assert_eq!(
        r1.stdout.trim(),
        "LEAKED_FDS: [] STDIN_LEN: 0",
        "Python Zygote worker MUST have closed proto_in/proto_out AND redirected stdin to /dev/null!"
    );

    // Verify pool is still completely healthy
    let r2 = pool
        .exec("print('still-clean')", Duration::from_secs(2))
        .expect("exec after probe");
    assert!(r2.success());
    assert_eq!(r2.stdout.trim(), "still-clean");
    pool.shutdown().expect("shutdown python zygote");
}

#[test]
fn escape_node_zygote_worker_cannot_kill_or_corrupt_zygote_pool() {
    let Some(node_bin) = find_program("node") else {
        return;
    };

    let cfg = NodeZygoteConfig {
        landlock: landlock_abi_version().is_ok() && node_bin.starts_with("/usr"),
        node_bin,
        namespaces: false,
        seccomp: true,
        allow_network: false,
        ..Default::default()
    };
    let mut pool = ZygotePool::start_node(cfg).expect("start node zygote");
    if !zygote_cgroup_available(&mut pool, "void 0;") {
        pool.shutdown().expect("shutdown node zygote");
        return;
    }

    // Classic `node:vm` escape payload that would kill an in-process vm.createContext host:
    let attack = "this.constructor.constructor('return process')().kill(process.pid, 9);";
    let r1 = pool
        .exec(attack, Duration::from_secs(2))
        .expect("exec attack");
    assert!(
        !r1.success(),
        "self-killed worker should report non-zero exit"
    );

    // Separate OS child process means the Zygote parent MUST still be alive and clean!
    let r2 = pool
        .exec("console.log('zygote-survived');", Duration::from_secs(2))
        .expect("exec after attack");
    assert!(
        r2.success(),
        "Node Zygote must survive worker crash/escape attempt: {r2:?}"
    );
    assert_eq!(r2.stdout.trim(), "zygote-survived");
    pool.shutdown().expect("shutdown node zygote");
}

#[test]
fn escape_rlimit_fsize_caps_file_growth() {
    let dir = temp_escape_dir("rlimit-fsize");
    let target = dir.join("bomb.bin");
    let target_str = target.to_string_lossy().into_owned();
    let script = format!("dd if=/dev/zero of='{target_str}' bs=1024 count=64 2>/dev/null || true");

    let cap = Sandbox::builder("/bin/sh")
        .args(["-c", &script])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .rw(&dir)
        .rlimit_fsize_bytes(4096)
        .run_captured(64 * 1024)
        .expect("run RLIMIT_FSIZE escape test");

    let size = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        size <= 4096,
        "RLIMIT_FSIZE must cap file growth to <= 4096 bytes, got {size} bytes (report={:?})",
        cap.report
    );
}

#[test]
fn escape_nested_userns_clone_blocked_by_seccomp() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    let (sys_clone, sys_clone3): (u32, u32) = if cfg!(target_arch = "aarch64") {
        (220, 435)
    } else {
        (56, 435)
    };
    let py_code = format!(
        "import ctypes\n\
         libc = ctypes.CDLL(None, use_errno=True)\n\
         libc.syscall.restype = ctypes.c_long\n\
         r1 = libc.syscall({sys_clone}, ctypes.c_ulong(0x10000011), ctypes.c_ulong(0), 0, 0, 0)\n\
         e1 = ctypes.get_errno()\n\
         ctypes.set_errno(0)\n\
         buf = ctypes.create_string_buffer(88)\n\
         r2 = libc.syscall({sys_clone3}, buf, ctypes.c_size_t(88))\n\
         e2 = ctypes.get_errno()\n\
         print(f'CLONE={{r1}}:{{e1}} CLONE3={{r2}}:{{e2}}')\n"
    );

    let cap = Sandbox::builder("/usr/bin/python3")
        .args(["-c", &py_code])
        .namespaces(false)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024)
        .expect("run nested userns clone escape test");

    assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
    let out = cap.stdout_lossy();
    assert!(
        out.contains("CLONE=-1:1 ") && out.contains("CLONE3=-1:38"),
        "nested CLONE_NEWUSER must return EPERM (-1:1) and clone3 ENOSYS (-1:38), got: {out}"
    );
}

#[test]
fn escape_zygote_worker_cannot_kill_parent_pool() {
    if !Path::new("/usr/bin/python3").exists() {
        return;
    }

    let abi = landlock_abi_version().ok();
    let cfg = ZygoteConfig {
        namespaces: false,
        landlock: abi.is_some(),
        seccomp: true,
        allow_network: false,
        ..Default::default()
    };
    let mut pool = ZygotePool::start_python(cfg).expect("start python zygote");
    if !zygote_cgroup_available(&mut pool, "pass") {
        pool.shutdown().expect("shutdown python zygote");
        return;
    }

    if abi.is_some_and(|v| v >= 6) {
        let attack = r#"
import os
try:
    os.kill(os.getppid(), 9)
    print("UNEXPECTED_KILL")
except PermissionError:
    print("BLOCKED_EPERM")
"#;
        let r1 = pool
            .exec(attack, Duration::from_secs(2))
            .expect("exec parent kill attack");
        assert!(
            r1.success(),
            "worker should catch PermissionError: stderr={}",
            r1.stderr
        );
        assert_eq!(
            r1.stdout.trim(),
            "BLOCKED_EPERM",
            "worker must receive EPERM via LANDLOCK_SCOPE_SIGNAL when signaling parent Zygote"
        );
    }

    let r2 = pool
        .exec("print('parent-alive')", Duration::from_secs(2))
        .expect("exec after parent kill attempt");
    assert!(
        r2.success(),
        "Python Zygote must remain alive after worker kill attempt: {r2:?}"
    );
    assert_eq!(r2.stdout.trim(), "parent-alive");
    pool.shutdown().expect("shutdown python zygote");
}

#[test]
fn node_zygote_supports_commonjs_and_esm() {
    let Some(node_bin) = find_program("node") else {
        return;
    };

    let cfg = NodeZygoteConfig {
        landlock: landlock_abi_version().is_ok() && node_bin.starts_with("/usr"),
        node_bin,
        namespaces: false,
        seccomp: true,
        allow_network: false,
        ..Default::default()
    };
    let mut pool = ZygotePool::start_node(cfg).expect("start node zygote");
    if !zygote_cgroup_available(&mut pool, "void 0;") {
        pool.shutdown().expect("shutdown node zygote");
        return;
    }

    let cjs = pool
        .exec(
            "const path = require('path'); console.log('cjs:' + path.basename('/a/b'));",
            Duration::from_secs(3),
        )
        .expect("exec CommonJS in node zygote");
    assert!(cjs.success(), "CommonJS failed: {cjs:?}");
    assert_eq!(cjs.stdout.trim(), "cjs:b");

    let esm = pool
        .exec(
            "import os from 'node:os'; const v = await Promise.resolve(os.platform()); console.log('esm:' + v);",
            Duration::from_secs(3),
        )
        .expect("exec ESM in node zygote");
    assert!(esm.success(), "ESM failed: {esm:?}");
    assert_eq!(esm.stdout.trim(), "esm:linux");

    pool.shutdown().expect("shutdown node zygote");
}

fn ns_available_or_skip<T>(res: Result<T, SandboxError>) -> Option<T> {
    match res {
        Ok(val) => Some(val),
        Err(SandboxError::Syscall {
            stage: "clone3",
            errno,
        }) if matches!(errno.0, 1 | 13 | 38) => None,
        Err(SandboxError::ChildSetupFailed {
            stage: ChildStage::MountPrivate,
            errno,
        }) if matches!(errno.0, 1 | 13) => None,
        Err(other) => panic!("unexpected sandbox error: {other}"),
    }
}

#[test]
fn escape_mask_hides_secret_file_and_dir_inside_rw_parent() {
    let dir = temp_escape_dir("mask-paths");
    let pub_file = dir.join("public.txt");
    let env_file = dir.join(".env");
    let sec_dir = dir.join("secrets");
    fs::create_dir_all(&sec_dir).unwrap();
    fs::write(&pub_file, "PUBLIC_OK").unwrap();
    fs::write(&env_file, "TOP_SECRET_TOKEN=xyz").unwrap();
    fs::write(sec_dir.join("key.txt"), "PRIVATE_KEY").unwrap();

    let script = format!(
        "pub=$(cat '{}'); env_sz=$(wc -c < '{}'); sec_cnt=$(ls -A '{}' | wc -l); \
         touch '{}/new' 2>/dev/null && echo WROTE || echo RO_OK; \
         echo \"$pub|$env_sz|$sec_cnt\"",
        pub_file.display(),
        env_file.display(),
        sec_dir.display(),
        sec_dir.display(),
    );

    let res = Sandbox::builder("/bin/sh")
        .args(["-c", &script])
        .namespaces(true)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .rw(&dir)
        .mask(&env_file)
        .mask(&sec_dir)
        .run_captured(64 * 1024);

    if let Some(cap) = ns_available_or_skip(res) {
        assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
        let out = cap.stdout_lossy();
        assert!(
            out.contains("RO_OK") && out.contains("PUBLIC_OK|0|0"),
            "masked .env and secrets/ must be empty and read-only inside sandbox, got: {out}"
        );
    }

    assert_eq!(
        fs::read_to_string(&env_file).unwrap(),
        "TOP_SECRET_TOKEN=xyz"
    );
    assert_eq!(
        fs::read_to_string(sec_dir.join("key.txt")).unwrap(),
        "PRIVATE_KEY"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn escape_isolated_tmp_does_not_leak_to_host_tmp() {
    let probe = format!("/tmp/rsb-isolated-private-{}", std::process::id());
    let _ = fs::remove_file(&probe);
    let script = format!("echo 'in_sandbox' > '{probe}' && cat '{probe}'");

    let res = Sandbox::builder("/bin/sh")
        .args(["-c", &script])
        .namespaces(true)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .isolated_tmp_mb(4)
        .run_captured(64 * 1024);

    if let Some(cap) = ns_available_or_skip(res) {
        assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
        assert_eq!(cap.stdout_lossy().trim(), "in_sandbox");
        assert!(
            !Path::new(&probe).exists(),
            "isolated /tmp file MUST NOT appear in host /tmp"
        );
    }
    let _ = fs::remove_file(&probe);
}

#[test]
fn bind_mount_maps_host_dir_to_custom_dst() {
    let dir = temp_escape_dir("bind-mount");
    let src = dir.join("host_src");
    let dst = dir.join("guest_dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    fs::write(src.join("hello.txt"), "BOUND_OK").unwrap();

    let script = format!(
        "val=$(cat '{}/hello.txt'); touch '{}/write_fail' 2>/dev/null && echo WROTE || echo RO_OK; echo \"$val\"",
        dst.display(),
        dst.display(),
    );
    let res = Sandbox::builder("/bin/sh")
        .args(["-c", &script])
        .namespaces(true)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .bind_mount(&src, &dst, true)
        .run_captured(64 * 1024);

    if let Some(cap) = ns_available_or_skip(res) {
        assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
        let out = cap.stdout_lossy();
        assert!(
            out.contains("RO_OK") && out.contains("BOUND_OK"),
            "bind_mount ro must expose content read-only, got: {out}"
        );
    }
    assert!(!src.join("write_fail").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn time_namespace_isolates_timens_when_enabled() {
    let Ok(host_timens) = fs::read_link("/proc/self/ns/time") else {
        return;
    };
    let res = Sandbox::builder("/bin/sh")
        .args(["-c", "readlink /proc/self/ns/time"])
        .namespaces(true)
        .isolate_time(true)
        .landlock(landlock_abi_version().is_ok())
        .seccomp(true)
        .allow_system_runtime()
        .run_captured(64 * 1024);

    if let Some(cap) = ns_available_or_skip(res) {
        assert!(cap.report.success(), "stderr: {}", cap.stderr_lossy());
        let child_timens = cap.stdout_lossy().trim().to_string();
        assert!(
            child_timens.starts_with("time:[") && child_timens != host_timens.to_string_lossy(),
            "child time namespace ({child_timens}) must differ from host ({})",
            host_timens.display()
        );
    }
}

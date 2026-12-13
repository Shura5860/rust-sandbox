//! Helpers for preparing minimal root filesystems for `pivot_root` sandboxes.
//!
//! Creates an unprivileged FHS skeleton (`bin`, `usr/bin`, `lib`, `lib64`, `etc`,
//! `proc`, `dev`, `tmp`, `work`) and minimal identity/resolver files so `--rootfs`
//! can run static or minimal binaries without exposing the host `/etc/passwd` or `/usr`.

use crate::error::SandboxError;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Create a minimal FHS rootfs skeleton at `root` and optionally copy executable
/// binaries into `root/bin/<basename>`.
///
/// Existing `/etc/{passwd,group,hosts,resolv.conf}` files inside `root` are
/// preserved untouched so re-running `init_minimal_rootfs` is idempotent.
pub fn init_minimal_rootfs(root: &Path, copy_bins: &[PathBuf]) -> Result<(), SandboxError> {
    if root.as_os_str().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "rootfs path must not be empty".into(),
        ));
    }

    fs::create_dir_all(root)?;
    let dirs = [
        ("bin", 0o755),
        ("usr", 0o755),
        ("usr/bin", 0o755),
        ("lib", 0o755),
        ("lib64", 0o755),
        ("etc", 0o755),
        ("proc", 0o755),
        ("dev", 0o755),
        ("tmp", 0o1777),
        ("work", 0o755),
    ];

    for (rel, mode) in dirs {
        let dir = root.join(rel);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
    }

    write_if_missing(
        &root.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
    )?;
    write_if_missing(&root.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n")?;
    write_if_missing(&root.join("etc/hosts"), "127.0.0.1\tlocalhost\n")?;
    write_if_missing(&root.join("etc/resolv.conf"), "")?;

    let bin_dir = root.join("bin");
    for src in copy_bins {
        let meta = fs::metadata(src).map_err(|e| {
            SandboxError::InvalidPolicy(format!(
                "cannot stat binary '{}' for rootfs: {e}",
                src.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(SandboxError::InvalidPolicy(format!(
                "binary path '{}' is not a regular file",
                src.display()
            )));
        }
        let Some(name) = src.file_name() else {
            return Err(SandboxError::InvalidPolicy(format!(
                "binary path '{}' has no filename",
                src.display()
            )));
        };
        let dst = bin_dir.join(name);
        fs::copy(src, &dst)?;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
    }

    Ok(())
}

fn write_if_missing(path: &Path, content: &str) -> Result<(), SandboxError> {
    if fs::symlink_metadata(path).is_err() {
        fs::write(path, content)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::init_minimal_rootfs;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "rsb-rootfs-test-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn init_minimal_rootfs_creates_skeleton_and_copies_binary() {
        let base = temp_dir("init");
        let root = base.join("rootfs");
        let dummy_bin = base.join("tool");
        fs::write(&dummy_bin, b"#!/bin/sh\necho ok\n").unwrap();

        init_minimal_rootfs(&root, std::slice::from_ref(&dummy_bin)).unwrap();

        for sub in [
            "bin", "usr/bin", "lib", "lib64", "etc", "proc", "dev", "tmp", "work",
        ] {
            assert!(root.join(sub).is_dir(), "missing dir {sub}");
        }
        let tmp_mode = fs::metadata(root.join("tmp")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(tmp_mode, 0o1777);
        assert!(root.join("etc/passwd").is_file());
        assert!(root.join("etc/group").is_file());
        assert!(root.join("etc/hosts").is_file());
        assert!(root.join("etc/resolv.conf").is_file());

        let copied = root.join("bin/tool");
        assert!(copied.is_file());
        let bin_mode = fs::metadata(&copied).unwrap().permissions().mode() & 0o777;
        assert_eq!(bin_mode, 0o755);

        let _ = fs::remove_dir_all(&base);
    }
}

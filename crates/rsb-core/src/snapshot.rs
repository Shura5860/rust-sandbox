//! Directory snapshot, restore, and isolated session branching primitives.
//!
//! Uses Linux `std::fs::copy` (`copy_file_range`, allowing zero-copy CoW reflinks
//! on Btrfs/XFS while transparently falling back to regular copies on ext4/tmpfs)
//! alongside symlink and mode preservation.

use crate::error::SandboxError;
use crate::profile::SandboxProfile;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Metadata captured when creating a directory snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub name: String,
    pub source_dir: String,
    pub created_epoch_secs: u64,
    pub file_count: u64,
    pub total_bytes: u64,
}

impl SnapshotMeta {
    /// Serialize metadata to a compact JSON object.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"sourceDir\":\"{}\",\"createdEpochSecs\":{},\"fileCount\":{},\"totalBytes\":{}}}",
            json_escape(&self.name),
            json_escape(&self.source_dir),
            self.created_epoch_secs,
            self.file_count,
            self.total_bytes,
        )
    }
}

/// Validate a snapshot name (`1..=64` ASCII `[A-Za-z0-9._-]`, not starting with `-` or `.`).
pub fn validate_snapshot_name(name: &str) -> Result<(), SandboxError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "invalid snapshot name '{name}'"
        )));
    }
    Ok(())
}

/// Create a named snapshot of `source_dir` inside `snapshot_root/<name>/data`.
pub fn snapshot_dir(
    snapshot_root: &Path,
    source_dir: &Path,
    name: &str,
) -> Result<SnapshotMeta, SandboxError> {
    validate_snapshot_name(name)?;
    if !source_dir.is_dir() {
        return Err(SandboxError::InvalidPolicy(format!(
            "snapshot source '{}' is not a directory",
            source_dir.display()
        )));
    }
    fs::create_dir_all(snapshot_root)?;
    let _ = fs::set_permissions(snapshot_root, fs::Permissions::from_mode(0o700));

    let final_dir = snapshot_root.join(name);
    if final_dir.exists() {
        return Err(SandboxError::InvalidPolicy(format!(
            "snapshot '{name}' already exists"
        )));
    }

    let pid = std::process::id();
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = snapshot_root.join(format!(".staging-{name}-{pid}-{seq}"));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    let data_dir = staging.join("data");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&data_dir)?;

    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    if let Err(e) = copy_tree_recursive(source_dir, &data_dir, &mut file_count, &mut total_bytes) {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }

    let created_epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = SnapshotMeta {
        name: name.to_string(),
        source_dir: source_dir.to_string_lossy().into_owned(),
        created_epoch_secs,
        file_count,
        total_bytes,
    };
    if let Err(e) = fs::write(staging.join("meta.json"), meta.to_json()) {
        let _ = fs::remove_dir_all(&staging);
        return Err(SandboxError::Io(e));
    }
    if let Err(e) = fs::rename(&staging, &final_dir) {
        let _ = fs::remove_dir_all(&staging);
        return Err(SandboxError::Io(e));
    }
    Ok(meta)
}

/// Restore snapshot `name` from `snapshot_root` into `target_dir`, replacing its contents.
pub fn restore_snapshot(
    snapshot_root: &Path,
    target_dir: &Path,
    name: &str,
) -> Result<SnapshotMeta, SandboxError> {
    validate_snapshot_name(name)?;
    let snap_dir = snapshot_root.join(name);
    let data_dir = snap_dir.join("data");
    if !data_dir.is_dir() {
        return Err(SandboxError::InvalidPolicy(format!(
            "snapshot '{name}' not found under '{}'",
            snapshot_root.display()
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(target_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(SandboxError::InvalidPolicy(format!(
                "restore target '{}' must be a real directory (not a symlink)",
                target_dir.display()
            )));
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(target_dir)?;
    }

    // Stage restored tree under `snapshot_root` before clearing `target_dir` so any copy error
    // leaves `target_dir` intact.
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = snapshot_root.join(format!(".restore-{name}-{}-{seq}", std::process::id()));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&staging)?;

    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    if let Err(e) = copy_tree_recursive(&data_dir, &staging, &mut file_count, &mut total_bytes) {
        let _ = clear_dir_contents(&staging);
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }

    clear_dir_contents(target_dir)?;
    for entry in fs::read_dir(&staging)? {
        let entry = entry?;
        let from = entry.path();
        let to = target_dir.join(entry.file_name());
        if fs::rename(&from, &to).is_err() {
            let mut fc = 0u64;
            let mut tb = 0u64;
            let meta = fs::symlink_metadata(&from)?;
            if meta.file_type().is_dir() {
                fs::DirBuilder::new().mode(0o700).create(&to)?;
                copy_tree_recursive(&from, &to, &mut fc, &mut tb)?;
                let _ = fs::set_permissions(&to, fs::Permissions::from_mode(meta.mode() & 0o7777));
            } else {
                copy_entry(&from, &to, &meta, &mut fc, &mut tb)?;
            }
        }
    }
    let _ = clear_dir_contents(&staging);
    let _ = fs::remove_dir_all(&staging);

    let created_epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(SnapshotMeta {
        name: name.to_string(),
        source_dir: data_dir.to_string_lossy().into_owned(),
        created_epoch_secs,
        file_count,
        total_bytes,
    })
}

/// Branch a new isolated session directory from an existing session's snapshot.
///
/// Restores `snapshot_root/<snapshot_name>/data` into `new_session_dir/work` and,
/// if `source_session_dir/profile.toml` exists, parses and rewrites its `rw` work path
/// cleanly to `new_session_dir/work`.
pub fn branch_session_from_snapshot(
    snapshot_root: &Path,
    source_session_dir: &Path,
    snapshot_name: &str,
    new_session_dir: &Path,
) -> Result<SnapshotMeta, SandboxError> {
    validate_snapshot_name(snapshot_name)?;
    if new_session_dir.exists() {
        return Err(SandboxError::InvalidPolicy(format!(
            "target session directory '{}' already exists",
            new_session_dir.display()
        )));
    }
    let data_dir = snapshot_root.join(snapshot_name).join("data");
    if !data_dir.is_dir() {
        return Err(SandboxError::InvalidPolicy(format!(
            "snapshot '{snapshot_name}' not found under '{}'",
            snapshot_root.display()
        )));
    }

    fs::DirBuilder::new().mode(0o700).create(new_session_dir)?;
    let new_work = new_session_dir.join("work");
    let meta = match restore_snapshot(snapshot_root, &new_work, snapshot_name) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_dir_all(new_session_dir);
            return Err(e);
        }
    };

    let src_profile = source_session_dir.join("profile.toml");
    if src_profile.is_file() {
        let old_work = source_session_dir.join("work");
        let old_work_canon = fs::canonicalize(&old_work).ok();
        let new_work_abs = fs::canonicalize(&new_work).unwrap_or_else(|_| new_work.to_path_buf());
        match fs::read_to_string(&src_profile)
            .map_err(SandboxError::Io)
            .and_then(|toml| SandboxProfile::from_toml(&toml))
        {
            Ok(mut prof) => {
                for p in &mut prof.rw {
                    if *p == old_work
                        || old_work_canon.as_ref().is_some_and(|c| c == p)
                        || fs::canonicalize(&*p)
                            .ok()
                            .is_some_and(|pc| old_work_canon.as_ref() == Some(&pc))
                    {
                        *p = new_work_abs.clone();
                    }
                }
                if !prof.rw.contains(&new_work_abs) {
                    prof.rw.push(new_work_abs);
                }
                if let Err(e) = fs::write(new_session_dir.join("profile.toml"), prof.to_toml()) {
                    let _ = fs::remove_dir_all(new_session_dir);
                    return Err(SandboxError::Io(e));
                }
            }
            Err(e) => {
                let _ = fs::remove_dir_all(new_session_dir);
                return Err(e);
            }
        }
    }

    Ok(meta)
}

fn clear_dir_contents(dir: &Path) -> Result<(), SandboxError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
            clear_dir_contents(&path)?;
            fs::remove_dir(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn copy_entry(
    src_path: &Path,
    dst_path: &Path,
    meta: &fs::Metadata,
    file_count: &mut u64,
    total_bytes: &mut u64,
) -> Result<(), SandboxError> {
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(src_path)?;
        symlink(target, dst_path)?;
        *file_count += 1;
    } else if ft.is_file() {
        let copied = fs::copy(src_path, dst_path)?;
        let mode = meta.mode() & 0o7777;
        let _ = fs::set_permissions(dst_path, fs::Permissions::from_mode(mode));
        *file_count += 1;
        *total_bytes = total_bytes.saturating_add(copied);
    } else {
        return Err(SandboxError::InvalidPolicy(format!(
            "unsupported special file type in snapshot tree: '{}'",
            src_path.display()
        )));
    }
    Ok(())
}

fn copy_tree_recursive(
    src: &Path,
    dst: &Path,
    file_count: &mut u64,
    total_bytes: &mut u64,
) -> Result<(), SandboxError> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();

        if ft.is_dir() {
            let mode = meta.mode() & 0o7777;
            // Create writable (`0o700`) first so read-only source subdirs (`0o555`) can be populated
            // before restoring the exact directory permissions.
            fs::DirBuilder::new().mode(0o700).create(&dst_path)?;
            copy_tree_recursive(&src_path, &dst_path, file_count, total_bytes)?;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode));
        } else {
            copy_entry(&src_path, &dst_path, &meta, file_count, total_bytes)?;
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_restore_and_branch_session_are_isolated() {
        let base = std::env::temp_dir().join(format!("rsb-snap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let src_session = base.join("s1");
        let src_work = src_session.join("work");
        let nested = src_work.join("sub");
        fs::create_dir_all(&nested).unwrap();
        fs::write(src_work.join("state.txt"), "v1").unwrap();
        fs::write(nested.join("data.bin"), b"abc123").unwrap();
        fs::write(
            src_session.join("profile.toml"),
            format!(
                "schema_version = 1\n[filesystem]\nrw = [\"{}\"]\n",
                src_work.display()
            ),
        )
        .unwrap();

        let snap_root = src_session.join("snapshots");
        let meta = snapshot_dir(&snap_root, &src_work, "ckpt1").unwrap();
        assert_eq!(meta.name, "ckpt1");
        assert_eq!(meta.file_count, 2);
        assert_eq!(meta.total_bytes, 8);
        assert!(meta.to_json().contains("\"name\":\"ckpt1\""));

        // Mutate original workspace and add an extra file.
        fs::write(src_work.join("state.txt"), "v2-mutated").unwrap();
        fs::write(src_work.join("extra.txt"), "remove-me").unwrap();

        // Branch before restoring to make sure snapshot remained clean.
        let branched_session = base.join("s2");
        branch_session_from_snapshot(&snap_root, &src_session, "ckpt1", &branched_session).unwrap();
        let branched_work = branched_session.join("work");
        assert_eq!(
            fs::read_to_string(branched_work.join("state.txt")).unwrap(),
            "v1"
        );
        assert!(!branched_work.join("extra.txt").exists());
        let branched_toml = fs::read_to_string(branched_session.join("profile.toml")).unwrap();
        assert!(branched_toml.contains(&branched_work.display().to_string()));
        assert!(!branched_toml.contains(&src_work.display().to_string()));

        // Modify branched work and verify original + restore remain unaffected.
        fs::write(branched_work.join("state.txt"), "branch-only").unwrap();

        restore_snapshot(&snap_root, &src_work, "ckpt1").unwrap();
        assert_eq!(
            fs::read_to_string(src_work.join("state.txt")).unwrap(),
            "v1"
        );
        assert_eq!(fs::read(src_work.join("sub/data.bin")).unwrap(), b"abc123");
        assert!(!src_work.join("extra.txt").exists());

        // Bad names rejected.
        assert!(validate_snapshot_name("../escape").is_err());
        assert!(validate_snapshot_name("-bad").is_err());

        let _ = fs::remove_dir_all(&base);
    }
}

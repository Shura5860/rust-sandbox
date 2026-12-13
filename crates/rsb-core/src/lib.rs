//! `rsb-core` — Zero-C-dependency, embeddable Linux isolation engine.
//!
//! Combines rootless Linux namespaces (`clone3`), Landlock LSM, pure-Rust
//! Seccomp-BPF syscall filtering, rootless Cgroups v2 quotas, ephemeral CoW
//! OverlayFS, declarative `sandbox.toml` profiles, and `ptrace`-based automatic
//! policy learning (`learn_policy`) into a single embeddable Rust crate.

#![cfg(target_os = "linux")]

pub mod cgroup;
mod child;
pub mod daemon;
pub mod error;
pub mod learn;
pub mod microvm;
pub mod oci;
pub mod overlay;
pub mod policy;
pub mod prepared;
pub mod profile;
pub mod rootfs;
pub mod sandbox;
pub mod seccomp_bpf;
pub mod snapshot;
pub mod unotify;
pub mod zygote;

pub use cgroup::{ResourceLimits, find_writable_cgroup_v2_dir, freeze_cgroup_dir, thaw_cgroup_dir};
pub use daemon::{
    DaemonServer, GenericSandboxPool, PidFdFuture, PoolConfig, PoolJob, PoolJobResult,
    block_on_future, daemon_exec,
};
pub use error::{ChildStage, SandboxError};
pub use learn::{LearnReport, learn_policy, learn_policy_with_options};
pub use microvm::{ExecutionBackend, KvmConfig, check_host_support, run_kvm_microvm};
pub use oci::{
    OciConfig, OciLinux, OciMount, OciProcess, OciResources, OciRlimit, OciRoot, OciState,
    OciStatus, default_oci_state_root, oci_create, oci_delete, oci_kill, oci_pause, oci_resume,
    oci_run, oci_start, oci_state,
};
pub use overlay::{CowChange, CowChangeKind};
pub use policy::{
    AccessMode, BindMount, FsRule, GpuPassthrough, NamespaceConfig, Sandbox, SandboxBuilder,
    SandboxPolicy,
};
pub use prepared::PreparedSandbox;
pub use profile::{CURRENT_SCHEMA_VERSION, SandboxProfile};
pub use rootfs::init_minimal_rootfs;
pub use rsb_sys::landlock::abi_version as landlock_abi_version;
pub use sandbox::{CapturedExecutionReport, ExecutionReport, SpawnedSandbox};
pub use seccomp_bpf::{SeccompAction, SeccompPolicy};
pub use snapshot::{
    SnapshotMeta, branch_session_from_snapshot, restore_snapshot, snapshot_dir,
    validate_snapshot_name,
};
pub use unotify::{
    HitlDecision, HitlReport, LivePolicyAction, LivePolicyEngine, LivePolicyRule, SupervisedReport,
    UnotifyAuditEvent, UnotifyDecision, run_supervised, run_with_live_policy,
};
pub use zygote::{NodeZygoteConfig, ZygoteConfig, ZygoteExecResult, ZygotePool};

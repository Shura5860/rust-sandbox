# Running `rsb` Inside a KVM MicroVM (Defense in Depth)

`rust-sandbox` (`rsb`) is a rootless Linux process sandbox built on user namespaces, Landlock, Seccomp-BPF, cgroups v2, OverlayFS, and a userspace `smoltcp` TAP bridge. Because sandboxed processes still make syscalls into the host Linux kernel, a shared-kernel sandbox cannot prevent kernel 0-day privilege escalation on its own.

For multi-tenant workloads running hostile or arbitrary native binaries, run `rsb` **inside** a KVM microVM (Firecracker or Cloud Hypervisor):

```text
Host Linux Kernel + KVM Hypervisor
 └─ MicroVM (per-tenant guest kernel + virtio-net/vsock)
     └─ rsb ai-exec / ZygotePool (per-tool-call process isolation)
         ├─ CLONE_NEWUSER / PID / NS / IPC / UTS / NET
         ├─ Landlock + Seccomp-BPF + cgroups v2
         └─ SlirpBridge (DNS + TLS SNI + HTTP Host + SSRF guard)
```

## Why Layer Both?

- **VM boundary** contains Linux kernel exploits, Spectre/side-channel attacks across tenants, and `/dev/net/tun` / OverlayFS kernel exposure.
- **Process boundary (`rsb`)** isolates individual tool calls, script runs, and dependencies inside the VM in ~1–2 ms (Zygote) or ~3–6 ms (cold start), enforcing fine-grained filesystem (`ro`/`rw`/`--cow`), domain/CIDR, and cgroup limits without booting a fresh VM per call.

## Preparing a Minimal Guest Rootfs for `rsb --rootfs`

Use the built-in helper to create a clean skeleton rootfs without leaking the host `/etc/passwd`, `/usr`, or user list:

```sh
rsb rootfs init /var/lib/rsb-rootfs --copy /usr/bin/busybox
rsb run --rootfs /var/lib/rsb-rootfs -- /bin/busybox echo "isolated rootfs"
```

When using `--rootfs` together with dynamically linked binaries, copy or bind only the required `.so` libraries and interpreter (`ld-linux-*.so*`) into `lib` / `lib64` instead of exposing all of host `/usr`.

## MicroVM Guest Requirements

If deploying `rsb` inside a Firecracker or Cloud Hypervisor guest kernel, ensure the guest kernel enables:

1. `CONFIG_USER_NS=y`, `CONFIG_NAMESPACES=y`, `CONFIG_PID_NS=y`, `CONFIG_NET_NS=y`
2. `CONFIG_SECURITY_LANDLOCK=y` (kernel >= 5.13; >= 6.12 for ABI v6 IPC scope)
3. `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y`
4. `CONFIG_CGROUPS=y` with delegated cgroup v2 (`Delegate=yes` under systemd)
5. `CONFIG_OVERLAY_FS=y` (with unprivileged userns overlay support, kernel >= 5.11)
6. `CONFIG_TUN=y` (if using `--transparent-tap` / `SlirpBridge`)

Verify inside the guest with:

```sh
rsb info
```

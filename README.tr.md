<div align="center">

# `rust-sandbox` (`rsb`)

**Saf Rust ile root yetkisi gerektirmeyen Linux süreç sandbox motoru**

*Namespaces · Landlock LSM · Seccomp-BPF · Cgroups v2 · OverlayFS CoW · `smoltcp` TAP*

<p>
  <a href="https://github.com/Shura5860/rust-sandbox/actions/workflows/ci.yml">
    <img src="https://github.com/Shura5860/rust-sandbox/actions/workflows/ci.yml/badge.svg" alt="CI Status" />
  </a>
  <a href="https://crates.io/crates/rsb-sandbox">
    <img src="https://img.shields.io/crates/v/rsb-sandbox?style=flat-square&color=d97706" alt="crates.io" />
  </a>
  <a href="https://github.com/Shura5860/rust-sandbox/releases">
    <img src="https://img.shields.io/github/v/release/Shura5860/rust-sandbox?style=flat-square&color=0ea5e9" alt="Latest Release" />
  </a>
  <img src="https://img.shields.io/badge/Rust-1.88%2B-dea584?style=flat-square&logo=rust" alt="Rust 1.88+" />
  <img src="https://img.shields.io/badge/Platform-Linux-222222?style=flat-square&logo=linux" alt="Linux" />
  <a href="LICENSE-MIT">
    <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-2563eb?style=flat-square" alt="License" />
  </a>
</p>

<p>
  <a href="#hızlı-başlangıç">Hızlı Başlangıç</a> ·
  <a href="#rust-ve-python-api">Rust &amp; Python API</a> ·
  <a href="ARCHITECTURE.md">Mimari</a> ·
  <a href="SECURITY.md">Güvenlik</a> ·
  <a href="CHANGELOG.md">Değişiklikler</a> ·
  <a href="README.md">English</a>
</p>

</div>

---

`rsb`, güvenilmeyen ikili dosyaları, betikleri ve yapay zeka ajanı kodlarını root yetkisi olmadan izole eden bir Linux sandbox motorudur. Docker, `bwrap` veya `libseccomp` çağırmadan doğrudan Linux çekirdek primitifleriyle (namespaces, Landlock, Seccomp-BPF, Cgroups v2, OverlayFS) konuşur; statik CLI (`rsb`), Rust kütüphanesi (`rsb-sandbox`) ve C/Python FFI paylaşımlı kütüphanesi (`librsb_ffi.so`) olarak kullanılabilir.

## Hızlı Başlangıç

### Kurulum

```bash
# Tek satırda statik x86_64 musl kurulumu (SHA256 doğrulamalı, ~/.local/bin/rsb)
curl -fsSL https://raw.githubusercontent.com/Shura5860/rust-sandbox/main/packaging/install.sh | sh

# Veya Cargo ile CLI / Rust kütüphanesi kurulumu
cargo install rsb-cli
cargo add rsb-sandbox
```

Tüm çalışma alanını (`rsb` CLI ve `librsb_ffi.so`) kaynaktan derlemek için `cargo build --workspace --release` veya Nix ile `nix build` kullanabilirsiniz.

### İlk Çalıştırma

```bash
# 1. Çekirdek hazırlığını kontrol edin (Landlock, userns, Cgroups v2, TAP, KVM, GPU)
rsb doctor

# 2. Salt-okunur sistem kütüphaneleri ve tek yazılabilir dizinle komut çalıştırın
rsb run --rw ./work --stats -- /bin/sh -c 'echo merhaba > ./work/out.txt'

# 3. Güvenli AI varsayılanları, JSON çıktı ve denetim kaydıyla kod yürütün
rsb ai-exec --preset strict-offline --audit-log ./audit.jsonl -- \
  /usr/bin/python3 -c 'print(6 * 7)'
```

Örnek çıktı (Linux `7.3.8-arch1-1`, `x86_64` üzerinde `rsb ai-exec`):

```json
{"ok":true,"exit_code":0,"signal":null,"timed_out":false,"setup_ms":7.458,"total_ms":22.670,"stdout":"42\n","stderr":"","stdout_truncated":false,"stderr_truncated":false,"cow_diffs":[],"net_stats":null,"isolation":{"namespaces":true,"landlock_abi":11,"seccomp_bpf_insns":113,"cgroup_v2":true,"memory_peak_bytes":4182016}}
```

Örnek `rsb doctor` çıktısı:

```text
=== rust-sandbox (rsb v0.3.0) Doctor ===
[OK]   kernel:        7.3.8-arch1-1 (x86_64)
[OK]   landlock:      ABI v11 (fs + tcp + scope)
[OK]   namespaces:    full rootless sandbox self-test passed (8.32ms)
[OK]   cgroup_v2:     delegated (/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice)
[OK]   tap/tun:       /dev/net/tun ready (--transparent-tap & --port-forward)
[INFO] kvm_microvm:   optional (--backend kvm requires /dev/kvm rw + firecracker/cloud-hypervisor)
[OK]   gpu:           detected (dri=true, nvidia=true) — use --gpu dri|nvidia|all
```

### Hangi komutu kullanmalıyım?

| Amaç | Komut |
| :--- | :--- |
| Çekirdek / AppArmor / cgroup uyumluluğunu kontrol etmek | `rsb doctor` |
| Etkileşimli bir ikili dosya veya kabuk komutu çalıştırmak | `rsb run --rw ./work -- <CMD>` |
| Güvenilmeyen AI kodunu çalıştırmak (JSON çıktı + güvenli limitler) | `rsb ai-exec --preset python-ai -- <CMD>` |
| Komut davranışından otomatik en dar `sandbox.toml` üretmek | `rsb learn --strict --out sandbox.toml -- <CMD>` |
| Çalıştırmalar arasında dosyaları `snapshot` / `fork` ile korumak | `rsb session start` -> `exec` / `snapshot` / `fork` |
| Yüksek hacimli istekleri `AF_UNIX` havuzu üzerinden işlemek | `rsb daemon --socket /tmp/rsb.sock --workers 4` |
| OCI paketlerini veya KVM MicroVM'leri çalıştırmak | `rsb oci run` / `rsb run --backend kvm` |

## İzolasyon Akışı

```text
Parent (rsb)
  ├─► Cgroups v2 yaprağı (memory.max, memory.swap.max=0, pids.max, cpu.max, io.max)
  ├─► clone3 (USER | PID | MOUNT | IPC | UTS | NET) ──[ENOSYS]──► clone(2) yedeği
  │     ├─► OverlayFS CoW (--cow) / pivot_root (--rootfs) + maskelenmiş /proc & /sys
  │     ├─► RLIMIT_CORE=0, close_range, yetki düşürme, temizlenmiş ortam değişkenleri
  │     ├─► Landlock LSM (ABI v1–v6+: dosya yolları, TCP bind/connect, soket/sinyal kapsamı)
  │     ├─► Seccomp-BPF (cBPF + x32/TIOCSTI engeli, allowlist veya SECCOMP_RET_USER_NOTIF)
  │     └─► execve(hedef)
  └─► Opsiyonel smoltcp L2/L3 TAP köprüsü (CLONE_NEWNET + tap0: UDP/53 DNS + TLS SNI + SSRF)
```

## Rust ve Python API

### Rust (`rsb-sandbox`)

```rust
use rsb_sandbox::Sandbox;
use std::time::Duration;

fn main() -> Result<(), rsb_sandbox::SandboxError> {
    let out = Sandbox::builder("/usr/bin/python3")
        .args(["-c", "print(6 * 7)"])
        .allow_system_runtime()
        .timeout(Duration::from_secs(5))
        .run_captured(64 * 1024)?;

    println!("{}", out.stdout_lossy());
    Ok(())
}
```

### Python (`bindings/python/rsb.py`)

```python
from bindings.python.rsb import RustSandboxFFI

rsb = RustSandboxFFI()  # librsb_ffi.so (veya RSB_FFI_LIB) yükler
res = rsb.exec(["/usr/bin/python3", "-c", "print(6 * 7)"], timeout_ms=5000)
print(res["stdout"])
```

C ABI ayrıntıları için [bindings/c/rsb.h](bindings/c/rsb.h) dosyasına bakabilirsiniz (`rsb_exec_json`, `rsb_exec_profile_toml_json` ve Zygote havuz fonksiyonları).

## Temel Yetenekler

- **Namespace & Rootfs:** `clone3` (gerektiğinde `clone(2)` yedeği) ile `USER`, `PID`, `MOUNT`, `IPC`, `UTS` ve `NET` namespace'leri açar, iç PID 1 subreaper çalıştırır, hassas `/proc` ve `/sys` yollarını maskeler ve `--rootfs` (`pivot_root`) destekler. Ayrıntılar: [ARCHITECTURE.md](ARCHITECTURE.md).
- **Landlock LSM (ABI v1–v6+):** Çalışan çekirdeğin ABI sürümünü algılar; dosya yolu kuralları (v1+), ağ kapalıyken TCP bind/connect engellemesi (v4+) ve abstract UNIX soket / sinyal kapsam izolasyonu (v6+) uygular.
- **Seccomp-BPF & `unotify`:** `AUDIT_ARCH` doğrulaması, `x32` ABI ve `TIOCSTI`/`TIOCLINUX` engellemesi, soket domain filtresi ve katı allowlist sunan saf Rust cBPF derleyicisi; ek olarak `rsb supervise` ile canlı `SECCOMP_RET_USER_NOTIF` denetimi.
- **Cgroups v2 & Sınırlar:** Delege edilmiş user slice altında kardeş yaprak açarak `memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max` ve `io.max` kotalarını `RLIMIT_CORE=0`, `close_range` ve temizlenmiş ortam değişkenleriyle uygular.
- **Geçici Copy-on-Write (`--cow`):** Hedef dizinlere rootless `userxattr` OverlayFS bağlar; host kopyasına dokunmadan `added` / `modified` / `deleted` değişikliklerini raporlar ve çıkışta katmanı siler.
- **Ağ Çıkış Filtresi (`rsb-net`):** Varsayılan SSRF korumalı domain/wildcard ve IPv4/IPv6 CIDR izin listeleri; HTTP `CONNECT` proxy veya `CLONE_NEWNET` + `tap0` + `smoltcp` L2/L3 köprüsü (`--transparent-tap`, UDP/53 DNS filtresi, MITM olmadan TLS SNI doğrulaması, opsiyonel `--port-forward`).
- **Politika Öğrenme (`rsb learn`):** `x86_64` ve `aarch64` üzerinde komutu `ptrace` ile izleyip `sandbox.toml` üretir (`--strict` syscall allowlist, `--merge` çoklu koşu birleştirme).
- **Oturumlar, Daemon, OCI ve MicroVM:** `snapshot`/`restore`/`fork` destekli kalıcı oturumlar (`rsb session`), eşzamanlı `AF_UNIX` daemon (`rsb daemon`), OCI yaşam döngüsü (`rsb oci`), `--gpu` ve opsiyonel `--backend kvm` (`firecracker` / `cloud-hypervisor`).
- **Önceden Isıtılmış Zygote Havuzları:** İstek başına cgroup sınırları altında Landlock ve Seccomp devralan sıcak Python ve Node.js işçi havuzları.

## Sık Kullanılan Akışlar

```bash
# İki koşudan katı profil öğrenip tekrar çalıştırma
rsb learn --strict --out sandbox.toml -- /bin/sh -c 'echo run1'
rsb learn --merge  --out sandbox.toml -- /bin/sh -c 'echo run2'
rsb run --profile sandbox.toml -- /bin/sh -c 'echo run2'

# Host dizinine dokunmadan geçici CoW testi
rsb ai-exec --cow ./work -- /bin/sh -c 'rm -rf ./work/*; echo temp > ./work/x'

# HTTP_PROXY'yi yoksayabilen ikililer için şeffaf L2/L3 ağ filtresi
rsb run --transparent-tap --allow-domain example.com:443 -- \
  /usr/bin/curl -sI https://example.com

# Snapshot ve fork destekli durum koruyan oturum
SID=$(rsb session start --preset python-ai)
rsb session exec "$SID" -- /usr/bin/python3 -c 'open("data.txt","w").write("42")'
rsb session snapshot "$SID" snap1
rsb session fork "$SID" snap1 --branch exp1
rsb session stop "$SID"
```

## Gecikme ve Ölçümler

Linux `7.3.8-arch1-1` (`x86_64`, `ns=true`) üzerinde `rsb zygote-bench --iters 10` ile ölçülen değerler:

| Metrik | Sonuç |
| :--- | :--- |
| Soğuk Python (`rsb ai-exec`) | `22.405 ms` |
| Zygote tek seferlik ısınma | `35.818 ms` |
| Sıcak Zygote ort. gidiş-dönüş | `3.031 ms` (en düşük `1.850 ms`) |
| Sıcak Zygote ort. `fork+exec` | `1.125 ms` (en düşük `0.879 ms`) |
| Soğuk başlangıca göre hızlanma | `7.4x` |

Yerelde tekrarlamak için:

```bash
rsb zygote-bench --iters 10
bash benchmarks/bench.sh 20
```

## Çalışma Alanı Yapısı

| Yol | Açıklama |
| :--- | :--- |
| `crates/rsb-sandbox` | `rsb-core`, `rsb-net` ve `rsb-sys` bileşenlerini tek çatı altında sunan ana crate (`cargo add rsb-sandbox`). |
| `crates/rsb-sys` | Ham Linux syscall sarmalayıcıları (`rustix` `linux_raw`, `clone3`, Landlock, `seccomp`, `ptrace`, `tap`, `unotify`). |
| `crates/rsb-core` | Sandbox motoru, cBPF derleyicisi, Cgroups v2, OverlayFS CoW, `sandbox.toml`, `learn`, `snapshot`, `oci`, `microvm`, `daemon`, `ZygotePool`. |
| `crates/rsb-net` | Ağ çıkış politikası, SSRF koruması, TLS SNI ve DNS ayrıştırıcıları, `EgressProxy`, `smoltcp` `SlirpBridge`. |
| `crates/rsb-ffi` | C ABI paylaşımlı kütüphanesi (`librsb_ffi.so`). |
| `crates/rsb-cli` | `rsb` CLI (`doctor`, `info`, `run`, `ai-exec`, `learn`, `session`, `daemon`, `oci`, `supervise`, `rootfs`, `completions`, `zygote-bench`). |
| `bindings/` | C başlık dosyası ([bindings/c/rsb.h](bindings/c/rsb.h)) ve Python `ctypes` sarmalayıcısı ([bindings/python/rsb.py](bindings/python/rsb.py)). |
| `fuzz/` | TOML profil, TLS SNI ve DNS ayrıştırıcıları için `cargo-fuzz` (`libFuzzer`) hedefleri. |
| `benchmarks/` | Tekrarlanabilir başlangıç ve Zygote gecikme ölçüm betiği ([benchmarks/bench.sh](benchmarks/bench.sh)). |
| `packaging/` | Tek satır kurulum betiği ([packaging/install.sh](packaging/install.sh)), Nix flake, systemd birimi ve sürüm betikleri. |

## Tehdit Modeli ve Kapsam Dışı Alanlar

- **Varsayılan süreç izolasyonu:** Varsayılan mod ayrı bir VM çekirdeği yerine Linux çekirdeğinin kendi izolasyon primitiflerini kullanır. Tehdit modeliniz doğrudan host çekirdek syscall istismarlarına karşı donanım VM yalıtımı gerektiriyorsa `--backend kvm` (`firecracker` / `cloud-hypervisor`) kullanın. Sınırlar ve bildirim politikası için [SECURITY.md](SECURITY.md) dosyasına bakın.
- **Yalnızca Linux:** `x86_64` ve `aarch64` mimarilerini destekler (Landlock için Linux `5.13+`, rootless mod için yetkisiz user namespaces, kaynak kotaları için delege edilmiş Cgroups v2 gerekir). macOS ve Windows hedeflenmez.
- **Fail-closed garantileri:** İstenen namespace'ler kurulamazsa sessizce `--no-ns` moduna düşmek yerine açıkça hata döner. Strict olmayan modda istenen Cgroups v2 kotalarından biri uygulanamazsa kota grubunun tamamı atlanır ve `cgroup_active=false` raporlanır. Zaman aşımlı `--no-ns` ve tüm Zygote istekleri delege edilmiş `cgroup.kill` cleanup gerektirir; FFI efektif izolasyon durumunu (`namespaces_active`, `landlock_abi`, `seccomp_active`, `seccomp_bpf_insns`, `cgroup_active`, `worker_cgroup_contained`) doğrudan döndürür.

## Doğrulama ve Lisans

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Testler:** `crates/rsb-core/tests/escape_suite.rs` içindeki 16 kaçış testi dahil toplam 80 çalışma alanı testi ve 1 doctest.
- **Delege cgroup denetimi:** Runner üzerinde delege edilmiş Cgroups v2 yoksa Zygote çalıştırma testleri atlanır; sıkı doğrulama için `RSB_REQUIRE_DELEGATED_CGROUPS=1 cargo test -p rsb-core zygote` çalıştırın.
- **Fuzzing:** CI deterministik ayrıştırıcı regresyon testlerini koşar; `fuzz/` altındaki `cargo-fuzz` hedefleri yerelde çalıştırılabilir.
- **Lisans:** MIT veya Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

//! Transparent pure-Rust L2/L3 userspace network bridge (`smoltcp` + `EgressPolicy`).
//!
//! Acts as a rootless slirp-like virtual gateway (`10.0.2.2/24`) for a sandboxed
//! `CLONE_NEWNET` namespace:
//! - Terminates Ethernet/ARP/IPv4/UDP/TCP in userspace via `smoltcp` (`any_ip = true`)
//!   so **even binaries that ignore `HTTP_PROXY`** are transparently filtered!
//! - **UDP/53 DNS Filter:** Intercepts DNS queries, rejects disallowed domains with
//!   RFC 1035 `REFUSED`, resolves allowed domains on the host, filters out SSRF IPs,
//!   and caches `Ipv4Addr -> domain` for subsequent TCP connections.
//! - **TCP L3/L4/SNI Bridge:** Inspects every incoming TCP `SYN` destination `(dst_ip, dst_port)`
//!   against `EgressPolicy` (including SSRF hard-block on `169.254.169.254`, `127.0.0.0/8`,
//!   RFC1918). Allowed connections are terminated in `smoltcp`, verified via `extract_tls_sni`
//!   on port 443, and relayed to a real host `TcpStream`.

use crate::dns::{
    DnsQuery, build_dns_a_response, build_dns_aaaa_response, build_dns_refused, parse_dns_query,
};
use crate::policy::{
    EgressPolicy, PortForward, earliest_http_header_end, inject_http_headers_with_options,
};
use crate::sni::{MAX_CLIENT_HELLO_BYTES, extract_tls_sni, tls_record_expected_len};
use rsb_sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
use rsb_sys::rustix::fd::{BorrowedFd, FromRawFd, IntoRawFd};
use rsb_sys::{RawErrno, syscall3, syscall5};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, IpAddress, IpCidr, IpProtocol, Ipv4Packet,
    Ipv6Packet, TcpPacket,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(target_arch = "x86_64")]
const SYS_SOCKET: usize = 41;
#[cfg(target_arch = "x86_64")]
const SYS_CONNECT: usize = 42;
#[cfg(target_arch = "x86_64")]
const SYS_GETSOCKOPT: usize = 55;

#[cfg(target_arch = "aarch64")]
const SYS_SOCKET: usize = 198;
#[cfg(target_arch = "aarch64")]
const SYS_CONNECT: usize = 203;
#[cfg(target_arch = "aarch64")]
const SYS_GETSOCKOPT: usize = 209;

const AF_INET: usize = 2;
const AF_INET6: usize = 10;
const SOCK_STREAM: usize = 1;
const SOCK_NONBLOCK: usize = 0o4000;
const SOCK_CLOEXEC: usize = 0o2000000;
const SOL_SOCKET: usize = 1;
const SO_ERROR: usize = 4;
const EINPROGRESS: i32 = 115;

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

fn connect_tcp_nonblocking(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    let ret = unsafe {
        syscall3(
            SYS_SOCKET,
            domain,
            SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
            0,
        )
    };
    let fd = RawErrno::from_raw_ret(ret).map_err(|e| e.to_io_error())? as RawFd;
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let cret = match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0; 8],
            };
            unsafe {
                syscall3(
                    SYS_CONNECT,
                    owned.as_raw_fd() as usize,
                    &sa as *const SockAddrIn as usize,
                    core::mem::size_of::<SockAddrIn>(),
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                syscall3(
                    SYS_CONNECT,
                    owned.as_raw_fd() as usize,
                    &sa as *const SockAddrIn6 as usize,
                    core::mem::size_of::<SockAddrIn6>(),
                )
            }
        }
    };

    match RawErrno::from_raw_ret(cret) {
        Ok(_) => {
            let stream = unsafe { TcpStream::from_raw_fd(owned.into_raw_fd()) };
            Ok((stream, true))
        }
        Err(RawErrno(EINPROGRESS)) => {
            let stream = unsafe { TcpStream::from_raw_fd(owned.into_raw_fd()) };
            Ok((stream, false))
        }
        Err(e) => Err(e.to_io_error()),
    }
}

fn take_socket_error(fd: RawFd) -> io::Result<()> {
    let mut err: i32 = 0;
    let mut len: u32 = core::mem::size_of::<i32>() as u32;
    let ret = unsafe {
        syscall5(
            SYS_GETSOCKOPT,
            fd as usize,
            SOL_SOCKET,
            SO_ERROR,
            &mut err as *mut i32 as usize,
            &mut len as *mut u32 as usize,
        )
    };
    RawErrno::from_raw_ret(ret).map_err(|e| e.to_io_error())?;
    if err == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(err))
    }
}

/// Default virtual gateway IPv4 address (`10.0.2.2`).
pub const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Default guest sandbox IPv4 address (`10.0.2.15`).
pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// Default virtual gateway ULA IPv6 address (`fd00:7273:6200::1`).
pub const GATEWAY_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x7273, 0x6200, 0, 0, 0, 0, 1);
/// Default guest sandbox ULA IPv6 address (`fd00:7273:6200::2`).
pub const GUEST_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x7273, 0x6200, 0, 0, 0, 0, 2);
/// Default virtual gateway MAC address.
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

/// Classification for real-time network policy enforcement events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventKind {
    DnsBlocked,
    DnsTunnelBlocked,
    TcpBlocked,
    SniBlocked,
    HttpHostBlocked,
}

impl NetEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsBlocked => "dns_blocked",
            Self::DnsTunnelBlocked => "dns_tunnel_blocked",
            Self::TcpBlocked => "tcp_blocked",
            Self::SniBlocked => "sni_blocked",
            Self::HttpHostBlocked => "http_host_blocked",
        }
    }
}

/// Structured event emitted by `SlirpBridge` when a DNS/TCP/SNI/HTTP request is blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSecurityEvent {
    pub ts_unix_ms: u64,
    pub kind: NetEventKind,
    pub target: String,
    pub detail: String,
}

impl NetSecurityEvent {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ts_unix_ms\":{},\"kind\":\"{}\",\"target\":\"{}\",\"detail\":\"{}\"}}",
            self.ts_unix_ms,
            self.kind.as_str(),
            json_escape_str(&self.target),
            json_escape_str(&self.detail),
        )
    }
}

fn json_escape_str(s: &str) -> String {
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

/// Counters exposed by `SlirpBridge` for observability and testing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BridgeStats {
    pub dns_allowed: u64,
    pub dns_blocked: u64,
    pub dns_tunnel_blocked: u64,
    pub tcp_allowed: u64,
    pub tcp_blocked: u64,
    pub sni_blocked: u64,
    pub http_host_blocked: u64,
}

impl BridgeStats {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"dns_allowed\":{},\"dns_blocked\":{},\"dns_tunnel_blocked\":{},\"tcp_allowed\":{},\"tcp_blocked\":{},\"sni_blocked\":{},\"http_host_blocked\":{}}}",
            self.dns_allowed,
            self.dns_blocked,
            self.dns_tunnel_blocked,
            self.tcp_allowed,
            self.tcp_blocked,
            self.sni_blocked,
            self.http_host_blocked,
        )
    }
}

/// Queue-backed Ethernet `smoltcp::phy::Device` that can be driven by either a real
/// Linux TAP FD or an in-memory virtual wire (for deterministic tests).
pub struct QueueEthernetDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl QueueEthernetDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }

    /// Push a raw Ethernet frame received from the guest (or TAP FD).
    pub fn push_rx(&mut self, frame: Vec<u8>) {
        self.rx_queue.push_back(frame);
    }

    /// Pop a raw Ethernet frame generated by `smoltcp` to send back to the guest (or TAP FD).
    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

pub struct QueueRxToken(Vec<u8>);

impl RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for QueueTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for QueueEthernetDevice {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.pop_front()?;
        Some((QueueRxToken(frame), QueueTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

enum UpstreamState {
    Idle,
    Connecting { stream: TcpStream, started: Instant },
    Connected(TcpStream),
    Closed,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    rate_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new_bps(bps: u64, now: Instant) -> Self {
        if bps == 0 {
            return Self {
                rate_per_sec: 0.0,
                capacity: 0.0,
                tokens: 0.0,
                last_refill: now,
            };
        }
        let rate = bps as f64;
        let capacity = (rate / 4.0).clamp(4096.0_f64.min(rate), rate);
        Self {
            rate_per_sec: rate,
            capacity,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn new_rate(rate_per_sec: f64, capacity: f64, now: Instant) -> Self {
        Self {
            rate_per_sec,
            capacity,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn available(&self) -> usize {
        if self.tokens < 1.0 {
            0
        } else {
            self.tokens.floor() as usize
        }
    }

    fn consume(&mut self, amount: usize) {
        self.tokens = (self.tokens - amount as f64).max(0.0);
    }
}

struct ActiveTcpConn {
    handle: SocketHandle,
    dst_ip: IpAddr,
    dst_port: u16,
    pending_syn: Option<(IpAddr, u16)>,
    validated_domains: Vec<String>,
    l7_checked: bool,
    l7_buf: Vec<u8>,
    tx_pending: VecDeque<u8>,
    guest_eof_sent: bool,
    upstream_eof: bool,
    upstream: UpstreamState,
    last_activity: Instant,
}

struct DnsJob {
    raw_query: Vec<u8>,
    q: DnsQuery,
    meta: udp::UdpMetadata,
    block_private_ips: bool,
    reply_tx: Sender<AsyncDnsReply>,
}

struct DnsQueue {
    pending: VecDeque<DnsJob>,
    closed: bool,
}

struct AsyncDnsReply {
    meta: udp::UdpMetadata,
    qname: String,
    resolved_ips: Vec<IpAddr>,
    response_bytes: Vec<u8>,
}

const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const DNS_POOL_WORKERS: usize = 4;
const MAX_PENDING_DNS: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HTTP_HEADER_BYTES: usize = 8192;

/// Transparent L2/L3 `smoltcp` userspace network bridge enforcing [`EgressPolicy`].
pub struct SlirpBridge {
    pub policy: EgressPolicy,
    pub stats: BridgeStats,
    pub device: QueueEthernetDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    dns_handle: SocketHandle,
    dns_tx: Sender<AsyncDnsReply>,
    dns_rx: Receiver<AsyncDnsReply>,
    dns_pool_started: bool,
    dns_queue: Arc<(Mutex<DnsQueue>, Condvar)>,
    /// Multi-domain TTL cache (`ip -> [(domain, expires_at)]`) so shared CDN IPs
    /// serving multiple allowed domains never overwrite each other's SNI/Host validation.
    dns_cache: HashMap<IpAddr, Vec<(String, Instant)>>,
    dns_rate_bucket: Option<(u32, TokenBucket)>,
    dns_unique_window: (Instant, HashSet<String>),
    tcp_conns: Vec<ActiveTcpConn>,
    inbound_listeners: Vec<(PortForward, TcpListener)>,
    inbound_bind_errors: Vec<String>,
    next_ephemeral_port: u16,
    egress_bucket: Option<(u64, TokenBucket)>,
    ingress_bucket: Option<(u64, TokenBucket)>,
    event_hook: Option<Arc<dyn Fn(NetSecurityEvent) + Send + Sync>>,
    #[cfg(test)]
    upstream_override: Option<SocketAddr>,
}

impl Drop for SlirpBridge {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.dns_queue;
        if let Ok(mut guard) = lock.lock() {
            guard.closed = true;
            guard.pending.clear();
            cvar.notify_all();
        }
    }
}

impl SlirpBridge {
    /// Create a new `SlirpBridge` virtual gateway (`10.0.2.2/24`, `any_ip = true`).
    pub fn new(policy: EgressPolicy) -> Self {
        let mut device = QueueEthernetDevice::new(1500);
        let cfg = Config::new(EthernetAddress(GATEWAY_MAC).into());
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GATEWAY_IP), 24));
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(GATEWAY_IPV6), 64));
        });
        // `any_ip = true` + default IPv4/IPv6 routes pointing to the virtual gateway allow smoltcp
        // to transparently terminate TCP/UDP for ANY remote IPv4/IPv6 destination!
        let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IP);
        let _ = iface.routes_mut().add_default_ipv6_route(GATEWAY_IPV6);
        iface.set_any_ip(true);

        let mut sockets = SocketSet::new(Vec::new());

        // Bind built-in dual-stack UDP/53 DNS filter socket
        let dns_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 4096]);
        let dns_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 4096]);
        let mut dns_sock = udp::Socket::new(dns_rx, dns_tx);
        let _ = dns_sock.bind(53);
        let dns_handle = sockets.add(dns_sock);

        let mut inbound_listeners = Vec::with_capacity(policy.port_forwards.len());
        let mut inbound_bind_errors = Vec::new();
        for &pf in &policy.port_forwards {
            match TcpListener::bind(("127.0.0.1", pf.host_port)) {
                Ok(listener) => match listener.set_nonblocking(true) {
                    Ok(()) => inbound_listeners.push((pf, listener)),
                    Err(e) => inbound_bind_errors
                        .push(format!("port_forward {pf}: set_nonblocking failed: {e}")),
                },
                Err(e) => {
                    inbound_bind_errors.push(format!("port_forward {pf}: bind failed: {e}"));
                }
            }
        }

        let (dns_tx, dns_rx) = mpsc::channel();
        let now = Instant::now();

        Self {
            policy,
            stats: BridgeStats::default(),
            device,
            iface,
            sockets,
            dns_handle,
            dns_tx,
            dns_rx,
            dns_pool_started: false,
            dns_queue: Arc::new((
                Mutex::new(DnsQueue {
                    pending: VecDeque::new(),
                    closed: false,
                }),
                Condvar::new(),
            )),
            dns_cache: HashMap::new(),
            dns_rate_bucket: None,
            dns_unique_window: (now, HashSet::new()),
            tcp_conns: Vec::new(),
            inbound_listeners,
            inbound_bind_errors,
            next_ephemeral_port: 42_000,
            egress_bucket: None,
            ingress_bucket: None,
            event_hook: None,
            #[cfg(test)]
            upstream_override: None,
        }
    }

    /// Return any host bind errors encountered when initializing `--port-forward` listeners.
    pub fn inbound_bind_errors(&self) -> &[String] {
        &self.inbound_bind_errors
    }

    /// Register a callback invoked synchronously whenever `SlirpBridge` blocks a packet or query.
    pub fn with_event_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn(NetSecurityEvent) + Send + Sync + 'static,
    {
        self.event_hook = Some(Arc::new(hook));
        self
    }

    fn emit_event(&self, kind: NetEventKind, target: String, detail: String) {
        emit_net_event(&self.event_hook, kind, target, detail);
    }

    /// Feed a raw Ethernet frame from the sandbox (TAP FD or virtual wire) into the bridge.
    ///
    /// Performs L3/L4 `EgressPolicy` inspection on TCP `SYN` frames *before* `smoltcp`
    /// even sees them, so disallowed destinations are dropped with zero host socket activity.
    pub fn ingest_guest_frame(&mut self, frame: Vec<u8>) {
        if let Some((src_ip, src_port, dst_ip, dst_port)) = inspect_tcp_syn(&frame) {
            let now = Instant::now();
            let cached_domains: Vec<String> = self
                .dns_cache
                .get(&dst_ip)
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|(_, exp)| *exp > now)
                        .map(|(d, _)| d.clone())
                        .collect()
                })
                .unwrap_or_default();

            let allowed_domains: Vec<String> = cached_domains
                .into_iter()
                .filter(|d| self.policy.check_ip(dst_ip, dst_port, Some(d)).is_allowed())
                .collect();

            let allowed = if !allowed_domains.is_empty() {
                true
            } else {
                self.policy.check_ip(dst_ip, dst_port, None).is_allowed()
            };

            if !allowed {
                self.stats.tcp_blocked += 1;
                self.emit_event(
                    NetEventKind::TcpBlocked,
                    format!("{dst_ip}:{dst_port}"),
                    "IP/port blocked by EgressPolicy or SSRF guard".into(),
                );
                // Silently drop SYN — host never touches the network!
                return;
            }
            self.stats.tcp_allowed += 1;
            self.ensure_tcp_listener(src_ip, src_port, dst_ip, dst_port, allowed_domains);
        }

        self.device.push_rx(frame);
    }

    /// Advance the `smoltcp` state machine, process DNS queries, accept inbound port forwards,
    /// and relay active TCP streams.
    pub fn poll(&mut self, now_ms: i64) {
        let ts = SmolInstant::from_millis(now_ms);
        self.iface.poll(ts, &mut self.device, &mut self.sockets);
        self.process_dns();
        self.accept_inbound_port_forwards();
        self.relay_tcp_streams();
        // Second poll flushes any generated DNS/TCP TX frames immediately
        self.iface.poll(ts, &mut self.device, &mut self.sockets);
    }

    /// Pop the next outbound Ethernet frame destined for the guest TAP device.
    pub fn next_host_frame(&mut self) -> Option<Vec<u8>> {
        self.device.pop_tx()
    }

    /// Spawn a background thread driving this `SlirpBridge` over a live Linux TAP FD
    /// (received from a rootless `CLONE_NEWNET` child via `SCM_RIGHTS`).
    pub fn spawn_on_tap(mut self, tap_fd: OwnedFd) -> io::Result<SlirpHandle> {
        use rsb_sys::rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        use rsb_sys::rustix::io::{Errno, read, write};

        for err in &self.inbound_bind_errors {
            eprintln!("rsb-net: warning: {err}");
        }

        let flags =
            fcntl_getfl(&tap_fd).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        fcntl_setfl(&tap_fd, flags | OFlags::NONBLOCK)
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            let start = Instant::now();
            let mut rx_buf = [0u8; 2048];
            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 5_000_000, // 5ms poll tick
            };

            let mut tx_retry: VecDeque<Vec<u8>> = VecDeque::new();
            while !shutdown_bg.load(Ordering::Relaxed) {
                let events = if tx_retry.is_empty() {
                    PollFlags::IN
                } else {
                    PollFlags::IN | PollFlags::OUT
                };
                let now = Instant::now();
                let egress_throttled = self.egress_bucket.as_mut().is_some_and(|(_, b)| {
                    b.refill(now);
                    b.available() == 0
                });
                let ingress_throttled = self.ingress_bucket.as_mut().is_some_and(|(_, b)| {
                    b.refill(now);
                    b.available() == 0
                });

                let mut watch_raw: Vec<(RawFd, PollFlags)> = Vec::new();
                for (_, listener) in &self.inbound_listeners {
                    watch_raw.push((listener.as_raw_fd(), PollFlags::IN));
                }
                for c in &self.tcp_conns {
                    match &c.upstream {
                        UpstreamState::Connecting { stream, .. } => {
                            watch_raw.push((
                                stream.as_raw_fd(),
                                PollFlags::OUT | PollFlags::ERR | PollFlags::HUP,
                            ));
                        }
                        UpstreamState::Connected(stream) => {
                            let mut f = PollFlags::empty();
                            let sock = self.sockets.get::<tcp::Socket>(c.handle);
                            if !c.upstream_eof
                                && !ingress_throttled
                                && sock.can_send()
                                && sock.send_queue() < sock.send_capacity()
                            {
                                f |= PollFlags::IN;
                            }
                            if !c.tx_pending.is_empty() && !egress_throttled {
                                f |= PollFlags::OUT;
                            }
                            if !f.is_empty() {
                                watch_raw.push((stream.as_raw_fd(), f));
                            }
                        }
                        UpstreamState::Idle | UpstreamState::Closed => {}
                    }
                }
                let watch_borrowed: Vec<(BorrowedFd<'_>, PollFlags)> = watch_raw
                    .iter()
                    .map(|&(raw, fl)| (unsafe { BorrowedFd::borrow_raw(raw) }, fl))
                    .collect();
                let mut pfds: Vec<PollFd<'_>> = Vec::with_capacity(1 + watch_borrowed.len());
                pfds.push(PollFd::new(&tap_fd, events));
                for (fd, fl) in &watch_borrowed {
                    pfds.push(PollFd::new(fd, *fl));
                }
                let _ = poll(&mut pfds, Some(&ts));

                // Drain up to 64 Ethernet frames per tick when outbound backpressure allows,
                // so a guest packet flood cannot starve `self.poll()` or drop outbound frames.
                if tx_retry.len() < 256 {
                    for _ in 0..64 {
                        match read(&tap_fd, &mut rx_buf) {
                            Ok(0) => return self.stats,
                            Ok(n) => self.ingest_guest_frame(rx_buf[..n].to_vec()),
                            Err(Errno::AGAIN | Errno::INTR) => break,
                            Err(_) => return self.stats,
                        }
                    }
                }

                let now_ms = start.elapsed().as_millis() as i64;
                self.poll(now_ms);

                // Flush outbound Ethernet frames, re-queuing on EAGAIN instead of dropping.
                while tx_retry.len() < 256 {
                    let Some(frame) = self.next_host_frame() else {
                        break;
                    };
                    tx_retry.push_back(frame);
                }
                while let Some(frame) = tx_retry.front() {
                    match write(&tap_fd, frame) {
                        Ok(_) => {
                            tx_retry.pop_front();
                        }
                        Err(Errno::AGAIN) => break,
                        Err(Errno::INTR) => continue,
                        Err(_) => {
                            tx_retry.pop_front();
                        }
                    }
                }
            }
            self.stats
        });

        Ok(SlirpHandle {
            shutdown,
            handle: Some(handle),
        })
    }

    fn ensure_tcp_listener(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        validated_domains: Vec<String>,
    ) {
        // Cap concurrent TCP flows to prevent host OOM from guest SYN floods.
        const MAX_TCP_CONNS: usize = 128;
        if self.tcp_conns.len() >= MAX_TCP_CONNS {
            return;
        }
        // Only deduplicate SYN retransmits for the exact same 4-tuple so concurrent
        // connections to the same (dst_ip, dst_port) in the same batch each get a
        // listening socket and are not rejected with TCP RST.
        for c in &mut self.tcp_conns {
            let sock = self.sockets.get::<tcp::Socket>(c.handle);
            if c.dst_ip == dst_ip
                && c.dst_port == dst_port
                && sock.state() == tcp::State::Listen
                && c.pending_syn == Some((src_ip, src_port))
            {
                for d in validated_domains {
                    if !c
                        .validated_domains
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&d))
                    {
                        c.validated_domains.push(d);
                    }
                }
                return;
            }
        }

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        let endpoint = (ip_to_smol(dst_ip), dst_port);
        if sock.listen(endpoint).is_ok() {
            let handle = self.sockets.add(sock);
            self.tcp_conns.push(ActiveTcpConn {
                handle,
                dst_ip,
                dst_port,
                pending_syn: Some((src_ip, src_port)),
                validated_domains,
                l7_checked: false,
                l7_buf: Vec::new(),
                tx_pending: VecDeque::new(),
                guest_eof_sent: false,
                upstream_eof: false,
                upstream: UpstreamState::Idle,
                last_activity: Instant::now(),
            });
        }
    }

    fn alloc_inbound_ephemeral_port(&mut self) -> Option<u16> {
        const PORT_START: u16 = 42_000;
        const PORT_END: u16 = 60_000;
        let span = PORT_END - PORT_START + 1;
        for _ in 0..span {
            let cand = self.next_ephemeral_port;
            self.next_ephemeral_port = if cand >= PORT_END {
                PORT_START
            } else {
                cand + 1
            };
            let in_use = self.tcp_conns.iter().any(|c| {
                let s = self.sockets.get::<tcp::Socket>(c.handle);
                s.local_endpoint().is_some_and(|ep| ep.port == cand)
            });
            if !in_use {
                return Some(cand);
            }
        }
        None
    }

    fn accept_inbound_port_forwards(&mut self) {
        const MAX_TCP_CONNS: usize = 128;
        for idx in 0..self.inbound_listeners.len() {
            let pf = self.inbound_listeners[idx].0;
            loop {
                if self.tcp_conns.len() >= MAX_TCP_CONNS {
                    return;
                }
                match self.inbound_listeners[idx].1.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(true).is_err() {
                            continue;
                        }
                        let Some(local_port) = self.alloc_inbound_ephemeral_port() else {
                            continue;
                        };
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        if sock
                            .connect(
                                self.iface.context(),
                                (IpAddress::Ipv4(GUEST_IP), pf.guest_port),
                                (IpAddress::Ipv4(GATEWAY_IP), local_port),
                            )
                            .is_ok()
                        {
                            let handle = self.sockets.add(sock);
                            self.tcp_conns.push(ActiveTcpConn {
                                handle,
                                dst_ip: IpAddr::V4(GUEST_IP),
                                dst_port: pf.guest_port,
                                pending_syn: None,
                                validated_domains: Vec::new(),
                                l7_checked: true,
                                l7_buf: Vec::new(),
                                tx_pending: VecDeque::new(),
                                guest_eof_sent: false,
                                upstream_eof: false,
                                upstream: UpstreamState::Connected(stream),
                                last_activity: Instant::now(),
                            });
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    }

    fn ensure_dns_pool_started(&mut self) {
        if self.dns_pool_started {
            return;
        }
        self.dns_pool_started = true;
        for idx in 0..DNS_POOL_WORKERS {
            let queue = Arc::clone(&self.dns_queue);
            let _ = thread::Builder::new()
                .name(format!("rsb-slirp-dns-{idx}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let (lock, cvar) = &*queue;
                            let Ok(mut guard) = lock.lock() else {
                                break;
                            };
                            while guard.pending.is_empty() && !guard.closed {
                                let Ok(g) = cvar.wait(guard) else {
                                    return;
                                };
                                guard = g;
                            }
                            if guard.closed {
                                break;
                            }
                            guard.pending.pop_front()
                        };
                        let Some(job) = job else {
                            continue;
                        };
                        let mut allowed_v4 = Vec::new();
                        let mut allowed_v6 = Vec::new();
                        if let Ok(addrs) = (job.q.qname.as_str(), 0u16).to_socket_addrs() {
                            for sa in addrs {
                                if job.block_private_ips
                                    && crate::policy::is_private_or_metadata(sa.ip())
                                {
                                    continue;
                                }
                                match sa.ip() {
                                    IpAddr::V4(v4) => allowed_v4.push(v4),
                                    IpAddr::V6(v6) => allowed_v6.push(v6),
                                }
                            }
                        }
                        let (resolved_ips, response_bytes) = if allowed_v4.is_empty()
                            && allowed_v6.is_empty()
                        {
                            (Vec::new(), build_dns_refused(&job.raw_query, &job.q))
                        } else if job.q.qtype == 28 || (job.q.qtype == 255 && allowed_v4.is_empty())
                        {
                            let ips: Vec<IpAddr> =
                                allowed_v6.iter().copied().map(IpAddr::V6).collect();
                            (
                                ips,
                                build_dns_aaaa_response(&job.raw_query, &job.q, &allowed_v6),
                            )
                        } else {
                            let ips: Vec<IpAddr> =
                                allowed_v4.iter().copied().map(IpAddr::V4).collect();
                            (
                                ips,
                                build_dns_a_response(&job.raw_query, &job.q, &allowed_v4),
                            )
                        };
                        let _ = job.reply_tx.send(AsyncDnsReply {
                            meta: job.meta,
                            qname: job.q.qname,
                            resolved_ips,
                            response_bytes,
                        });
                    }
                });
        }
    }

    fn check_dns_tunneling(&mut self, qname: &str, now: Instant) -> bool {
        if qname.len() > self.policy.dns_max_qname_len {
            return false;
        }
        if qname
            .split('.')
            .any(|label| label.len() > self.policy.dns_max_label_len)
        {
            return false;
        }
        if let Some(qps) = self.policy.dns_max_queries_per_sec {
            if qps == 0 {
                return false;
            }
            let reset = match self.dns_rate_bucket {
                Some((rate, _)) => rate != qps,
                None => true,
            };
            if reset {
                self.dns_rate_bucket = Some((
                    qps,
                    TokenBucket::new_rate(qps as f64, (qps as f64).max(1.0), now),
                ));
            }
            if let Some((_, ref mut bucket)) = self.dns_rate_bucket {
                bucket.refill(now);
                if bucket.available() < 1 {
                    return false;
                }
                bucket.consume(1);
            }
        }
        if let Some(max_unique) = self.policy.dns_max_unique_subdomains_per_min {
            if now.duration_since(self.dns_unique_window.0) >= Duration::from_secs(60) {
                self.dns_unique_window.0 = now;
                self.dns_unique_window.1.clear();
            }
            let key = qname.to_ascii_lowercase();
            if !self.dns_unique_window.1.contains(&key) {
                if self.dns_unique_window.1.len() >= max_unique as usize {
                    return false;
                }
                self.dns_unique_window.1.insert(key);
            }
        }
        true
    }

    fn process_dns(&mut self) {
        let now = Instant::now();
        let mut incoming_queries: Vec<(udp::UdpMetadata, DnsQuery, Vec<u8>)> = Vec::new();
        {
            let sock = self.sockets.get_mut::<udp::Socket>(self.dns_handle);
            while let Ok((data, meta)) = sock.recv() {
                if let Some(q) = parse_dns_query(data) {
                    incoming_queries.push((meta, q, data.to_vec()));
                }
            }
        }

        let mut immediate_replies: Vec<(udp::UdpMetadata, Vec<u8>)> = Vec::new();
        for (meta, q, raw_query) in incoming_queries {
            if !self.policy.check_domain(&q.qname, None).is_allowed() {
                self.stats.dns_blocked += 1;
                self.emit_event(
                    NetEventKind::DnsBlocked,
                    q.qname.clone(),
                    "domain not in allowlist".into(),
                );
                immediate_replies.push((meta, build_dns_refused(&raw_query, &q)));
                continue;
            }
            if !self.check_dns_tunneling(&q.qname, now) {
                self.stats.dns_tunnel_blocked += 1;
                self.stats.dns_blocked += 1;
                self.emit_event(
                    NetEventKind::DnsTunnelBlocked,
                    q.qname.clone(),
                    "DNS query length, label length, or rate limit exceeded".into(),
                );
                immediate_replies.push((meta, build_dns_refused(&raw_query, &q)));
                continue;
            }
            self.stats.dns_allowed += 1;
            // Support IPv4 `A` (1), IPv6 `AAAA` (28), and `ANY` (255); for unsupported
            // RR types like `HTTPS` (65), return NOERROR + 0 answers immediately.
            if !matches!(q.qtype, 1 | 28 | 255) {
                immediate_replies.push((meta, build_dns_a_response(&raw_query, &q, &[])));
                continue;
            }
            self.ensure_dns_pool_started();
            let fallback_refused = build_dns_refused(&raw_query, &q);
            let job = DnsJob {
                raw_query,
                q,
                meta,
                block_private_ips: self.policy.block_private_ips,
                reply_tx: self.dns_tx.clone(),
            };
            let (lock, cvar) = &*self.dns_queue;
            let queued = if let Ok(mut guard) = lock.lock() {
                if guard.closed || guard.pending.len() >= MAX_PENDING_DNS {
                    false
                } else {
                    guard.pending.push_back(job);
                    cvar.notify_one();
                    true
                }
            } else {
                false
            };
            if !queued {
                immediate_replies.push((meta, fallback_refused));
            }
        }

        // Drain completed async DNS lookups and update multi-domain TTL `dns_cache`
        let now = Instant::now();
        let expires = now + DNS_CACHE_TTL;
        while let Ok(reply) = self.dns_rx.try_recv() {
            if self.dns_cache.len() >= 1024 {
                self.dns_cache.retain(|_, entries| {
                    entries.retain(|(_, exp)| *exp > now);
                    !entries.is_empty()
                });
                if self.dns_cache.len() >= 1024
                    && let Some(oldest_ip) = self
                        .dns_cache
                        .iter()
                        .min_by_key(|(_, entries)| {
                            entries.iter().map(|(_, exp)| *exp).max().unwrap_or(now)
                        })
                        .map(|(&ip, _)| ip)
                {
                    self.dns_cache.remove(&oldest_ip);
                }
            }
            for ip in reply.resolved_ips {
                let entries = self.dns_cache.entry(ip).or_default();
                entries.retain(|(d, exp)| *exp > now && !d.eq_ignore_ascii_case(&reply.qname));
                if entries.len() >= 16 {
                    entries.remove(0);
                }
                entries.push((reply.qname.clone(), expires));
            }
            immediate_replies.push((reply.meta, reply.response_bytes));
        }

        let sock = self.sockets.get_mut::<udp::Socket>(self.dns_handle);
        for (meta, resp) in immediate_replies {
            let _ = sock.send_slice(&resp, meta);
        }
    }

    fn relay_tcp_streams(&mut self) {
        let mut to_remove = Vec::new();
        let mut tmp = [0u8; 4096];
        let now = Instant::now();

        sync_bps_bucket(&mut self.egress_bucket, self.policy.max_egress_bps, now);
        sync_bps_bucket(&mut self.ingress_bucket, self.policy.max_ingress_bps, now);

        for (idx, conn) in self.tcp_conns.iter_mut().enumerate() {
            let sock = self.sockets.get_mut::<tcp::Socket>(conn.handle);

            // Clean up fully closed sockets
            if sock.state() == tcp::State::Closed {
                to_remove.push(idx);
                continue;
            }

            // Evict lingering half-open / idle sockets to prevent resource exhaustion
            if now.duration_since(conn.last_activity) > CONN_IDLE_TIMEOUT {
                sock.abort();
                conn.upstream = UpstreamState::Closed;
                continue;
            }

            // 1. Poll any in-flight non-blocking upstream TCP connect
            let connect_done: Option<bool> = match conn.upstream {
                UpstreamState::Connecting {
                    ref stream,
                    started,
                } => {
                    if now.duration_since(started) > CONNECT_TIMEOUT {
                        Some(false)
                    } else {
                        let mut pfd = [PollFd::new(
                            stream,
                            PollFlags::OUT | PollFlags::ERR | PollFlags::HUP,
                        )];
                        let zero_ts = Timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        match poll(&mut pfd, Some(&zero_ts)) {
                            Ok(n) if n > 0 => Some(take_socket_error(stream.as_raw_fd()).is_ok()),
                            _ => None,
                        }
                    }
                }
                _ => None,
            };
            match connect_done {
                Some(true) => {
                    let prev = std::mem::replace(&mut conn.upstream, UpstreamState::Idle);
                    if let UpstreamState::Connecting { stream, .. } = prev {
                        conn.upstream = UpstreamState::Connected(stream);
                        conn.last_activity = now;
                    }
                }
                Some(false) => {
                    // Let the next `iface.poll()` emit TCP RST before reaping on Closed
                    sock.abort();
                    conn.upstream = UpstreamState::Closed;
                    continue;
                }
                None => {}
            }

            // 2. Guest -> Host relay (bounded `tx_pending` for TCP backpressure, plus
            //    TLS ClientHello SNI verification up to MAX_CLIENT_HELLO_BYTES and
            //    port 80 plaintext HTTP `Host:` header validation)
            const MAX_TX_PENDING: usize = 64 * 1024;
            if !matches!(conn.upstream, UpstreamState::Closed)
                && sock.can_recv()
                && conn.tx_pending.len() < MAX_TX_PENDING
            {
                let recv_bytes: Vec<u8> = sock
                    .recv(|buf| {
                        let copy = buf.to_vec();
                        (buf.len(), copy)
                    })
                    .unwrap_or_default();

                if !recv_bytes.is_empty() {
                    conn.last_activity = now;
                    let has_port_inject = !conn.validated_domains.is_empty()
                        && self.policy.inject_headers.iter().any(|r| {
                            conn.validated_domains
                                .iter()
                                .any(|d| r.domain.matches_domain(d, Some(conn.dst_port)))
                        });
                    let check_http = (conn.dst_port == 80 && self.policy.verify_http_host)
                        || (conn.dst_port != 443 && has_port_inject);
                    let inspect_l7 = !conn.l7_checked
                        && !conn.validated_domains.is_empty()
                        && (self.policy.verify_tls_sni || check_http);

                    if inspect_l7 {
                        conn.l7_buf.extend_from_slice(&recv_bytes);
                        let is_tls_prefix = conn.l7_buf[0] == 0x16
                            && (conn.l7_buf.len() < 2 || conn.l7_buf[1] == 0x03);
                        let is_tls_handshake = conn.l7_buf.len() >= 2
                            && conn.l7_buf[0] == 0x16
                            && conn.l7_buf[1] == 0x03;

                        if (conn.dst_port == 443 || is_tls_prefix) && self.policy.verify_tls_sni {
                            let ready = conn.l7_buf.len() >= MAX_CLIENT_HELLO_BYTES
                                || !is_tls_prefix
                                || tls_record_expected_len(&conn.l7_buf).is_some_and(|need| {
                                    conn.l7_buf.len() >= need.min(MAX_CLIENT_HELLO_BYTES)
                                });
                            if ready {
                                conn.l7_checked = true;
                                if conn.dst_port == 443 || is_tls_handshake {
                                    let extracted_sni = extract_tls_sni(&conn.l7_buf);
                                    let valid = match extracted_sni {
                                        Some(ref sni) => {
                                            conn.validated_domains.iter().any(|expected| {
                                                sni.eq_ignore_ascii_case(
                                                    expected.trim_end_matches('.'),
                                                )
                                            }) && self
                                                .policy
                                                .check_domain(sni, Some(conn.dst_port))
                                                .is_allowed()
                                        }
                                        None => false,
                                    };
                                    if !valid {
                                        self.stats.sni_blocked += 1;
                                        let target = format!("{}:{}", conn.dst_ip, conn.dst_port);
                                        let detail = match extracted_sni {
                                            Some(s) => format!(
                                                "TLS SNI '{s}' did not match allowed domain"
                                            ),
                                            None => {
                                                "missing or unparseable TLS ClientHello SNI".into()
                                            }
                                        };
                                        emit_net_event(
                                            &self.event_hook,
                                            NetEventKind::SniBlocked,
                                            target,
                                            detail,
                                        );
                                        sock.abort();
                                        conn.upstream = UpstreamState::Closed;
                                        continue;
                                    }
                                }
                                conn.tx_pending.extend(conn.l7_buf.drain(..));
                            }
                        } else if check_http {
                            match extract_http_host(&conn.l7_buf) {
                                Ok(Some(host)) => {
                                    conn.l7_checked = true;
                                    let enforce_host =
                                        conn.dst_port == 80 && self.policy.verify_http_host;
                                    if enforce_host {
                                        let valid = conn.validated_domains.iter().any(|expected| {
                                            host.eq_ignore_ascii_case(
                                                expected.trim_end_matches('.'),
                                            )
                                        }) && self
                                            .policy
                                            .check_domain(&host, Some(conn.dst_port))
                                            .is_allowed();
                                        if !valid {
                                            self.stats.http_host_blocked += 1;
                                            emit_net_event(
                                                &self.event_hook,
                                                NetEventKind::HttpHostBlocked,
                                                host,
                                                format!(
                                                    "HTTP Host mismatch on port {}",
                                                    conn.dst_port
                                                ),
                                            );
                                            sock.abort();
                                            conn.upstream = UpstreamState::Closed;
                                            continue;
                                        }
                                    }
                                    let injected =
                                        self.policy.headers_for_domain(&host, Some(conn.dst_port));
                                    // Always force `Connection: close` on inspected HTTP streams so
                                    // pipelined/keep-alive requests on shared proxy IPs cannot bypass
                                    // single-request `Host:` validation or credential scoping.
                                    if let Some(rewritten) = inject_http_headers_with_options(
                                        &conn.l7_buf,
                                        &injected,
                                        true,
                                    ) {
                                        conn.l7_buf = rewritten;
                                    }
                                    conn.tx_pending.extend(conn.l7_buf.drain(..));
                                }
                                Ok(None) => {}
                                Err(()) => {
                                    conn.l7_checked = true;
                                    self.stats.http_host_blocked += 1;
                                    emit_net_event(
                                        &self.event_hook,
                                        NetEventKind::HttpHostBlocked,
                                        format!("{}:{}", conn.dst_ip, conn.dst_port),
                                        "missing, duplicate, or invalid HTTP Host header".into(),
                                    );
                                    sock.abort();
                                    conn.upstream = UpstreamState::Closed;
                                    continue;
                                }
                            }
                        } else {
                            conn.l7_checked = true;
                            conn.tx_pending.extend(conn.l7_buf.drain(..));
                        }
                    } else {
                        conn.l7_checked = true;
                        conn.tx_pending.extend(recv_bytes);
                    }
                }
            }

            // 3. Initiate non-blocking upstream connect (zero extra threads):
            //    - On port 443 with SNI or inspected plaintext HTTP streams, wait for L7 check first.
            //    - On all other ports, connect immediately on Established/CloseWait
            //      so server-speaks-first protocols (SSH, SMTP, IMAP, MySQL) never deadlock,
            //      while step 2 still enforces SNI on the first guest->host bytes if TLS is spoken.
            let has_port_inject = !conn.validated_domains.is_empty()
                && self.policy.inject_headers.iter().any(|r| {
                    conn.validated_domains
                        .iter()
                        .any(|d| r.domain.matches_domain(d, Some(conn.dst_port)))
                });
            let wait_for_l7 = !conn.validated_domains.is_empty()
                && ((conn.dst_port == 443 && self.policy.verify_tls_sni)
                    || (conn.dst_port == 80 && self.policy.verify_http_host)
                    || (conn.dst_port != 443 && has_port_inject));
            let ready_to_connect = if wait_for_l7 {
                conn.l7_checked && !conn.tx_pending.is_empty()
            } else {
                matches!(
                    sock.state(),
                    tcp::State::Established | tcp::State::CloseWait
                )
            };
            if ready_to_connect && matches!(conn.upstream, UpstreamState::Idle) {
                #[cfg(test)]
                let addr = self
                    .upstream_override
                    .unwrap_or_else(|| SocketAddr::new(conn.dst_ip, conn.dst_port));
                #[cfg(not(test))]
                let addr = SocketAddr::new(conn.dst_ip, conn.dst_port);

                match connect_tcp_nonblocking(addr) {
                    Ok((stream, true)) => {
                        conn.upstream = UpstreamState::Connected(stream);
                        conn.last_activity = now;
                    }
                    Ok((stream, false)) => {
                        conn.upstream = UpstreamState::Connecting {
                            stream,
                            started: now,
                        };
                    }
                    Err(_) => {
                        sock.abort();
                        conn.upstream = UpstreamState::Closed;
                    }
                }
            }

            // 4. Flush pending guest->host bytes (with token-bucket egress throttle)
            if let UpstreamState::Connected(ref mut up) = conn.upstream {
                while !conn.tx_pending.is_empty() {
                    let budget = match self.egress_bucket {
                        Some((_, ref bucket)) => bucket.available(),
                        None => usize::MAX,
                    };
                    if budget == 0 {
                        break;
                    }
                    let (front, _) = conn.tx_pending.as_slices();
                    let to_write = &front[..front.len().min(budget)];
                    match up.write(to_write) {
                        Ok(0) => {
                            sock.close();
                            conn.tx_pending.clear();
                            conn.upstream = UpstreamState::Closed;
                            break;
                        }
                        Ok(n) => {
                            conn.tx_pending.drain(..n);
                            if let Some((_, ref mut bucket)) = self.egress_bucket {
                                bucket.consume(n);
                            }
                            conn.last_activity = now;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            sock.close();
                            conn.tx_pending.clear();
                            conn.upstream = UpstreamState::Closed;
                            break;
                        }
                    }
                }
            }

            // Propagate guest half-close (FIN / CloseWait) to upstream once pending writes drain
            if sock.state() == tcp::State::CloseWait
                && conn.tx_pending.is_empty()
                && !conn.guest_eof_sent
                && let UpstreamState::Connected(ref mut up) = conn.upstream
            {
                let _ = up.shutdown(Shutdown::Write);
                conn.guest_eof_sent = true;
            }

            // 5. Host -> Guest relay: cap `up.read` to smoltcp's free TX capacity and
            //    optional token-bucket ingress bandwidth limit so `sock.send_slice`
            //    NEVER drops partial bytes and corrupts TLS/TCP streams!
            if !conn.upstream_eof
                && let UpstreamState::Connected(ref mut up) = conn.upstream
                && sock.can_send()
            {
                let free = sock.send_capacity().saturating_sub(sock.send_queue());
                let ingress_budget = match self.ingress_bucket {
                    Some((_, ref bucket)) => bucket.available(),
                    None => usize::MAX,
                };
                let max_read = free.min(tmp.len()).min(ingress_budget);
                if max_read > 0 {
                    match up.read(&mut tmp[..max_read]) {
                        Ok(0) => {
                            // Peer performed write-half EOF (`SHUT_WR`). Send FIN to guest
                            // while keeping `up` alive so guest's reply can still flush!
                            conn.upstream_eof = true;
                            sock.close();
                        }
                        Ok(n) => {
                            let _ = sock.send_slice(&tmp[..n]);
                            if let Some((_, ref mut bucket)) = self.ingress_bucket {
                                bucket.consume(n);
                            }
                            conn.last_activity = now;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => {
                            sock.abort();
                            conn.upstream = UpstreamState::Closed;
                        }
                    }
                }
            }
        }

        for idx in to_remove.into_iter().rev() {
            let conn = self.tcp_conns.swap_remove(idx);
            self.sockets.remove(conn.handle);
        }
    }
}

fn emit_net_event(
    hook: &Option<Arc<dyn Fn(NetSecurityEvent) + Send + Sync>>,
    kind: NetEventKind,
    target: String,
    detail: String,
) {
    if let Some(cb) = hook {
        let ts_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        cb(NetSecurityEvent {
            ts_unix_ms,
            kind,
            target,
            detail,
        });
    }
}

fn sync_bps_bucket(slot: &mut Option<(u64, TokenBucket)>, configured: Option<u64>, now: Instant) {
    match configured {
        Some(bps) => {
            let needs_init = match slot {
                Some((rate, _)) => *rate != bps,
                None => true,
            };
            if needs_init {
                *slot = Some((bps, TokenBucket::new_bps(bps, now)));
            } else if let Some((_, bucket)) = slot {
                bucket.refill(now);
            }
        }
        None => *slot = None,
    }
}

/// Extract and validate the HTTP/1.x `Host:` header from a buffered client request.
///
/// Returns:
/// - `Ok(None)` if the end of headers (`\r\n\r\n` or `\n\n`) has not arrived yet
/// - `Ok(Some(host))` if a single valid `Host:` header was present
/// - `Err(())` if headers exceed [`MAX_HTTP_HEADER_BYTES`], are non-UTF-8, lack `Host:`,
///   contain duplicate `Host:` headers, or contain smuggling characters (`@`, `/`, whitespace).
fn extract_http_host(buf: &[u8]) -> Result<Option<String>, ()> {
    let Some((end, _, _)) = earliest_http_header_end(buf) else {
        return if buf.len() >= MAX_HTTP_HEADER_BYTES {
            Err(())
        } else {
            Ok(None)
        };
    };
    if end > MAX_HTTP_HEADER_BYTES {
        return Err(());
    }
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| ())?;
    let mut lines = text.lines();
    let req_line = lines.next().ok_or(())?.trim_end_matches('\r');
    // Reject absolute-form proxy URIs on transparent port 80/HTTP streams to block URI/Host smuggling.
    if let Some((_, rest)) = req_line.split_once(' ') {
        let target = rest.split_once(' ').map(|(t, _)| t).unwrap_or(rest);
        if target.contains("://") {
            return Err(());
        }
    }
    let mut found_host: Option<String> = None;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("host") {
            continue;
        }
        if found_host.is_some() {
            return Err(()); // Reject duplicate Host headers (request smuggling guard)
        }
        let raw = val.trim();
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'?' | b'@'))
        {
            return Err(());
        }
        let host = if let Some(rest) = raw.strip_prefix('[') {
            let Some((inside, after)) = rest.split_once(']') else {
                return Err(());
            };
            if let Some(p) = after.strip_prefix(':') {
                if p.parse::<u16>().is_err() {
                    return Err(());
                }
            } else if !after.is_empty() {
                return Err(());
            }
            inside
        } else if let Some((h, p)) = raw.split_once(':') {
            if h.is_empty() || p.parse::<u16>().is_err() {
                return Err(());
            }
            h
        } else {
            raw
        };
        if host.is_empty() {
            return Err(());
        }
        found_host = Some(host.to_ascii_lowercase());
    }
    found_host.map(Some).ok_or(())
}

/// Handle to a running background `SlirpBridge` thread attached to a live TAP device.
pub struct SlirpHandle {
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<BridgeStats>>,
}

impl SlirpHandle {
    /// Stop the TAP bridge thread and return final traffic/policy counters.
    pub fn stop(mut self) -> BridgeStats {
        self.shutdown.store(true, Ordering::Relaxed);
        self.handle
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for SlirpHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Convert a `std::net::IpAddr` to a `smoltcp::wire::IpAddress`.
fn ip_to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

/// Inspect a raw Ethernet frame; if it is an IPv4 or IPv6 TCP `SYN` (without `ACK`),
/// return `Some((src_ip, src_port, dst_ip, dst_port))`.
fn inspect_tcp_syn(frame: &[u8]) -> Option<(IpAddr, u16, IpAddr, u16)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    match eth.ethertype() {
        EthernetProtocol::Ipv4 => {
            let ipv4 = Ipv4Packet::new_checked(eth.payload()).ok()?;
            if ipv4.frag_offset() != 0 || ipv4.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp_pkt = TcpPacket::new_checked(ipv4.payload()).ok()?;
            if tcp_pkt.syn() && !tcp_pkt.ack() {
                return Some((
                    IpAddr::V4(ipv4.src_addr()),
                    tcp_pkt.src_port(),
                    IpAddr::V4(ipv4.dst_addr()),
                    tcp_pkt.dst_port(),
                ));
            }
            None
        }
        EthernetProtocol::Ipv6 => {
            let ipv6 = Ipv6Packet::new_checked(eth.payload()).ok()?;
            let mut next = ipv6.next_header();
            let mut payload = ipv6.payload();
            for _ in 0..8 {
                match next {
                    IpProtocol::Tcp => {
                        let tcp_pkt = TcpPacket::new_checked(payload).ok()?;
                        if tcp_pkt.syn() && !tcp_pkt.ack() {
                            return Some((
                                IpAddr::V6(ipv6.src_addr()),
                                tcp_pkt.src_port(),
                                IpAddr::V6(ipv6.dst_addr()),
                                tcp_pkt.dst_port(),
                            ));
                        }
                        return None;
                    }
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    IpProtocol::HopByHop | IpProtocol::Ipv6Route | IpProtocol::Ipv6Opts => {
                        if payload.len() < 8 {
                            return None;
                        }
                        let hdr_len = (payload[1] as usize + 1) * 8;
                        if payload.len() < hdr_len {
                            return None;
                        }
                        next = IpProtocol::from(payload[0]);
                        payload = &payload[hdr_len..];
                    }
                    // Fragment Header (44): only offset 0 contains TCP header
                    IpProtocol::Ipv6Frag => {
                        if payload.len() < 8 {
                            return None;
                        }
                        let frag_off = ((payload[2] as u16) << 8 | payload[3] as u16) & 0xFFF8;
                        if frag_off != 0 {
                            return None;
                        }
                        next = IpProtocol::from(payload[0]);
                        payload = &payload[8..];
                    }
                    _ => return None,
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// Build a simulated guest `smoltcp` stack (`10.0.2.15/24`, default gw `10.0.2.2`).
    fn make_guest() -> (QueueEthernetDevice, Interface, SocketSet<'static>) {
        let mut dev = QueueEthernetDevice::new(1500);
        let cfg = Config::new(EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x15]).into());
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GUEST_IP), 24));
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(GUEST_IPV6), 64));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(GATEWAY_IP)
            .unwrap();
        let _ = iface.routes_mut().add_default_ipv6_route(GATEWAY_IPV6);
        (dev, iface, SocketSet::new(Vec::new()))
    }

    fn pump(
        guest_dev: &mut QueueEthernetDevice,
        guest_iface: &mut Interface,
        guest_socks: &mut SocketSet<'static>,
        bridge: &mut SlirpBridge,
        t_ms: i64,
    ) {
        let ts = SmolInstant::from_millis(t_ms);
        guest_iface.poll(ts, guest_dev, guest_socks);
        while let Some(f) = guest_dev.pop_tx() {
            bridge.ingest_guest_frame(f);
        }
        bridge.poll(t_ms);
        while let Some(f) = bridge.next_host_frame() {
            guest_dev.push_rx(f);
        }
        guest_iface.poll(ts, guest_dev, guest_socks);
    }

    #[test]
    fn slirp_bridge_refuses_disallowed_dns_and_blocks_ssrf_metadata_syn() {
        let pol = EgressPolicy::default()
            .allow_domain("api.openai.com")
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        // 1. Guest sends UDP/53 DNS query for `evil.com` -> must receive REFUSED (RCODE=5)
        let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 1024]);
        let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 1024]);
        let mut g_udp = udp::Socket::new(udp_rx, udp_tx);
        g_udp.bind(40053).unwrap();
        let udp_h = g_socks.add(g_udp);

        let mut query = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        query.push(4);
        query.extend_from_slice(b"evil");
        query.push(3);
        query.extend_from_slice(b"com");
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());

        g_socks
            .get_mut::<udp::Socket>(udp_h)
            .send_slice(&query, (IpAddress::Ipv4(GATEWAY_IP), 53))
            .unwrap();

        // 2. Guest also attempts TCP SYN to cloud metadata 169.254.169.254:80 (SSRF!)
        let tcp_rx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let tcp_tx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let tcp_h = g_socks.add(tcp::Socket::new(tcp_rx, tcp_tx));
        g_socks
            .get_mut::<tcp::Socket>(tcp_h)
            .connect(
                g_iface.context(),
                (IpAddress::v4(169, 254, 169, 254), 80),
                45001,
            )
            .unwrap();

        let mut dns_reply = None;
        for step in 0..20 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 10,
            );
            if let Ok((data, _)) = g_socks.get_mut::<udp::Socket>(udp_h).recv() {
                dns_reply = Some(data.to_vec());
            }
        }

        let resp = dns_reply.expect("expected DNS REFUSED reply from SlirpBridge");
        assert_eq!(&resp[0..2], &[0xAB, 0xCD]);
        assert_eq!(resp[3] & 0x0F, 5, "expected RCODE=5 (REFUSED)");
        assert_eq!(bridge.stats.dns_blocked, 1);
        assert!(
            bridge.stats.tcp_blocked >= 1,
            "expected SSRF TCP SYN to 169.254.169.254:80 to be blocked"
        );
        assert_eq!(bridge.stats.tcp_allowed, 0);
    }

    #[test]
    fn slirp_bridge_relays_allowed_tcp_over_l2_ethernet_to_host() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        let pol = EgressPolicy::default()
            .allow_cidr(&format!("203.0.113.10/32:{port}"))
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        bridge.upstream_override = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        let tcp_rx = tcp::SocketBuffer::new(vec![0u8; 8192]);
        let tcp_tx = tcp::SocketBuffer::new(vec![0u8; 8192]);
        let tcp_h = g_socks.add(tcp::Socket::new(tcp_rx, tcp_tx));
        g_socks
            .get_mut::<tcp::Socket>(tcp_h)
            .connect(
                g_iface.context(),
                (IpAddress::v4(203, 0, 113, 10), port),
                45002,
            )
            .unwrap();

        let mut sent = false;
        let mut received = Vec::new();
        for step in 0..80 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 50,
            );
            let s = g_socks.get_mut::<tcp::Socket>(tcp_h);
            if !sent && s.can_send() {
                s.send_slice(b"hello-over-smoltcp-l2").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let chunk: Vec<u8> = s.recv(|b| (b.len(), b.to_vec())).unwrap();
                received.extend_from_slice(&chunk);
                if received.len() >= 21 {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }

        let g_state = g_socks.get::<tcp::Socket>(tcp_h).state();
        let b_states: Vec<_> = bridge
            .tcp_conns
            .iter()
            .map(|c| {
                (
                    c.dst_ip,
                    c.dst_port,
                    bridge.sockets.get::<tcp::Socket>(c.handle).state(),
                    matches!(c.upstream, UpstreamState::Connected(_)),
                )
            })
            .collect();
        assert_eq!(
            received, b"hello-over-smoltcp-l2",
            "stats={:?} g_state={:?} b_states={:?} sent={sent}",
            bridge.stats, g_state, b_states
        );
        assert_eq!(bridge.stats.tcp_allowed, 1);
        assert_eq!(bridge.stats.tcp_blocked, 0);
        let _ = server.join();
    }

    fn make_dns_query(tx_id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![
            (tx_id >> 8) as u8,
            tx_id as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for label in qname.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn slirp_bridge_blocks_port_80_http_host_mismatch_and_allows_match() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let real_port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        let pol = EgressPolicy::default()
            .allow_domain("api.example.com")
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        bridge.upstream_override =
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), real_port));
        let dst_ip = Ipv4Addr::new(203, 0, 113, 20);
        bridge.dns_cache.insert(
            IpAddr::V4(dst_ip),
            vec![(
                "api.example.com".to_string(),
                Instant::now() + Duration::from_secs(60),
            )],
        );
        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        // 1. Spoofed HTTP Host header on port 80 must be aborted before any host connect()
        let bad_h = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(bad_h)
            .connect(g_iface.context(), (IpAddress::Ipv4(dst_ip), 80), 45100)
            .unwrap();
        let mut sent_bad = false;
        for step in 0..30 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 20,
            );
            let s = g_socks.get_mut::<tcp::Socket>(bad_h);
            if !sent_bad && s.can_send() {
                s.send_slice(b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n")
                    .unwrap();
                sent_bad = true;
            }
            if bridge.stats.http_host_blocked >= 1 {
                break;
            }
        }
        assert_eq!(bridge.stats.http_host_blocked, 1);

        // 2. Matching Host: api.example.com on port 80 relays cleanly
        let ok_h = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 8192]),
            tcp::SocketBuffer::new(vec![0u8; 8192]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(ok_h)
            .connect(g_iface.context(), (IpAddress::Ipv4(dst_ip), 80), 45101)
            .unwrap();
        let req = b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let expected = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
        let mut sent_ok = false;
        let mut received = Vec::new();
        for step in 30..120 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 30,
            );
            let s = g_socks.get_mut::<tcp::Socket>(ok_h);
            if !sent_ok && s.can_send() {
                s.send_slice(req).unwrap();
                sent_ok = true;
            }
            if s.can_recv() {
                let chunk: Vec<u8> = s.recv(|b| (b.len(), b.to_vec())).unwrap();
                received.extend_from_slice(&chunk);
                if received.len() >= expected.len() {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(received, expected);
        assert_eq!(bridge.stats.http_host_blocked, 1);
        let _ = server.join();
    }

    #[test]
    fn slirp_bridge_blocks_dns_tunneling_long_label_and_rate_limit() {
        let pol = EgressPolicy::default()
            .allow_domain("*.example.com")
            .unwrap()
            .dns_max_label_len(12)
            .dns_max_queries_per_sec(Some(2))
            .dns_max_unique_subdomains_per_min(Some(2));
        let mut bridge = SlirpBridge::new(pol);
        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 4096]);
        let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 4096]);
        let mut g_udp = udp::Socket::new(udp_rx, udp_tx);
        g_udp.bind(40054).unwrap();
        let udp_h = g_socks.add(g_udp);

        let queries = [
            make_dns_query(0x1001, "abcdefghijklm.example.com", 65), // > 12-byte label
            make_dns_query(0x1002, "s1.example.com", 65),
            make_dns_query(0x1003, "s2.example.com", 65),
            make_dns_query(0x1004, "s3.example.com", 65), // hits rate/unique limit
        ];

        for q in &queries {
            g_socks
                .get_mut::<udp::Socket>(udp_h)
                .send_slice(q, (IpAddress::Ipv4(GATEWAY_IP), 53))
                .unwrap();
        }

        let mut replies = Vec::new();
        for step in 0..30 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 10,
            );
            while let Ok((data, _)) = g_socks.get_mut::<udp::Socket>(udp_h).recv() {
                replies.push(data.to_vec());
            }
            if replies.len() == queries.len() {
                break;
            }
        }

        assert_eq!(replies.len(), 4);
        assert_eq!(replies[0][3] & 0x0F, 5, "long label must be REFUSED");
        assert_eq!(replies[1][3] & 0x0F, 0, "first valid query must succeed");
        assert_eq!(replies[2][3] & 0x0F, 0, "second valid query must succeed");
        assert_eq!(replies[3][3] & 0x0F, 5, "rate/unique flood must be REFUSED");
        assert_eq!(bridge.stats.dns_tunnel_blocked, 2);
        assert_eq!(bridge.stats.dns_blocked, 2);
        assert_eq!(bridge.stats.dns_allowed, 2);
    }

    #[test]
    fn token_bucket_caps_burst_and_refills_smoothly() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new_bps(10_000, t0);
        // Initial burst capacity is rate/4 = 2500 (since 2500 < 4096, wait: clamped to min(4096, 10000) = 4096)
        assert_eq!(bucket.available(), 4096);
        bucket.consume(4096);
        assert_eq!(bucket.available(), 0);
        bucket.refill(t0 + Duration::from_millis(200));
        // 10_000 B/s * 0.2s = 2000 bytes refilled
        assert!((1999..=2001).contains(&bucket.available()));
    }

    #[test]
    fn slirp_bridge_emits_structured_security_events() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let pol = EgressPolicy::default()
            .allow_domain("api.example.com")
            .unwrap();
        let mut bridge = SlirpBridge::new(pol).with_event_hook(move |ev| {
            events_cb.lock().unwrap().push(ev);
        });
        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 1024]);
        let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 1024]);
        let mut g_udp = udp::Socket::new(udp_rx, udp_tx);
        g_udp.bind(40055).unwrap();
        let udp_h = g_socks.add(g_udp);

        let q = make_dns_query(0x2222, "blocked.evil.com", 1);
        g_socks
            .get_mut::<udp::Socket>(udp_h)
            .send_slice(&q, (IpAddress::Ipv4(GATEWAY_IP), 53))
            .unwrap();

        let tcp_h = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(tcp_h)
            .connect(
                g_iface.context(),
                (IpAddress::v4(169, 254, 169, 254), 80),
                45200,
            )
            .unwrap();

        for step in 0..10 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 10,
            );
        }

        let captured = events.lock().unwrap();
        assert!(
            captured
                .iter()
                .any(|e| e.kind == NetEventKind::DnsBlocked && e.target == "blocked.evil.com"),
            "expected DnsBlocked event: {captured:?}"
        );
        assert!(
            captured
                .iter()
                .any(|e| e.kind == NetEventKind::TcpBlocked && e.target == "169.254.169.254:80"),
            "expected TcpBlocked event: {captured:?}"
        );
        let first_json = captured[0].to_json();
        assert!(first_json.contains("\"kind\":\""));
        assert!(bridge.stats.to_json().contains("\"dns_blocked\":1"));
    }

    #[test]
    fn fuzz_slirp_ingest_guest_frame_never_panics() {
        let pol = EgressPolicy::default()
            .allow_domain("*.example.com")
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u8 = || -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };

        for step in 0..5_000i64 {
            let len = (next_u8() as usize) % 256;
            let mut frame = Vec::with_capacity(len);
            for _ in 0..len {
                frame.push(next_u8());
            }
            bridge.ingest_guest_frame(frame);
            if step % 16 == 0 {
                bridge.poll(step);
                while bridge.next_host_frame().is_some() {}
            }
        }
    }

    #[test]
    fn slirp_bridge_injects_http_credentials_only_for_matching_domain() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let real_port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = s.read(&mut buf) {
                        let _ = s.write_all(&buf[..n]);
                    }
                }
            }
        });

        let pol = EgressPolicy::default()
            .allow_domain("api.openai.com")
            .unwrap()
            .allow_domain("other.example.com")
            .unwrap()
            .inject_header("api.openai.com", "Authorization", "Bearer tap-host-secret")
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        bridge.upstream_override =
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), real_port));
        let ip_openai = Ipv4Addr::new(203, 0, 113, 30);
        let ip_other = Ipv4Addr::new(203, 0, 113, 31);
        let exp = Instant::now() + Duration::from_secs(60);
        bridge
            .dns_cache
            .insert(IpAddr::V4(ip_openai), vec![("api.openai.com".into(), exp)]);
        bridge.dns_cache.insert(
            IpAddr::V4(ip_other),
            vec![("other.example.com".into(), exp)],
        );

        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        let h1 = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 8192]),
            tcp::SocketBuffer::new(vec![0u8; 8192]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(h1)
            .connect(g_iface.context(), (IpAddress::Ipv4(ip_openai), 80), 45300)
            .unwrap();

        let h2 = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 8192]),
            tcp::SocketBuffer::new(vec![0u8; 8192]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(h2)
            .connect(g_iface.context(), (IpAddress::Ipv4(ip_other), 80), 45301)
            .unwrap();

        let mut sent1 = false;
        let mut sent2 = false;
        let mut rec1 = Vec::new();
        let mut rec2 = Vec::new();
        for step in 0..120 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 30,
            );
            let s1 = g_socks.get_mut::<tcp::Socket>(h1);
            if !sent1 && s1.can_send() {
                s1.send_slice(
                    b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer fake\r\n\r\n",
                )
                .unwrap();
                sent1 = true;
            }
            if s1.can_recv() {
                let c: Vec<u8> = s1.recv(|b| (b.len(), b.to_vec())).unwrap();
                rec1.extend_from_slice(&c);
            }
            let s2 = g_socks.get_mut::<tcp::Socket>(h2);
            if !sent2 && s2.can_send() {
                s2.send_slice(b"GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n")
                    .unwrap();
                sent2 = true;
            }
            if s2.can_recv() {
                let c: Vec<u8> = s2.recv(|b| (b.len(), b.to_vec())).unwrap();
                rec2.extend_from_slice(&c);
            }
            if !rec1.is_empty() && !rec2.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        let s1_str = String::from_utf8_lossy(&rec1);
        let s2_str = String::from_utf8_lossy(&rec2);
        assert!(
            s1_str.contains("Authorization: Bearer tap-host-secret") && !s1_str.contains("fake"),
            "s1={s1_str}"
        );
        assert!(!s2_str.contains("tap-host-secret"), "s2={s2_str}");
        let _ = server.join();
    }

    #[test]
    fn slirp_bridge_filters_and_relays_ipv6_tcp_and_blocks_ssrf_ipv6() {
        let srv = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let srv_port = srv.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut conn, _)) = srv.accept() {
                let mut buf = [0u8; 64];
                let n = conn.read(&mut buf).unwrap_or(0);
                let _ = conn.write_all(&buf[..n]);
            }
        });

        let allowed_v6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let pol = EgressPolicy::default()
            .allow_cidr("[2001:db8::]/32:9000")
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        bridge.upstream_override = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), srv_port));

        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        // 1. Disallowed IPv6 ULA/loopback must be blocked by SSRF guard.
        let blocked_handle = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(blocked_handle)
            .connect(
                g_iface.context(),
                (IpAddress::Ipv6("::1".parse().unwrap()), 9000),
                46001,
            )
            .unwrap();

        // 2. Allowed global-unicast IPv6 + port 9000 must succeed and relay echo.
        let ok_handle = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(ok_handle)
            .connect(
                g_iface.context(),
                (IpAddress::Ipv6(allowed_v6), 9000),
                46002,
            )
            .unwrap();

        let mut sent = false;
        let mut echoed = Vec::new();
        for step in 0..100 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 30,
            );
            let s = g_socks.get_mut::<tcp::Socket>(ok_handle);
            if !sent && s.can_send() {
                s.send_slice(b"ipv6-ok").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let c: Vec<u8> = s.recv(|b| (b.len(), b.to_vec())).unwrap();
                echoed.extend_from_slice(&c);
                if echoed == b"ipv6-ok" {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(bridge.stats.tcp_blocked >= 1);
        assert_eq!(echoed, b"ipv6-ok");
        let _ = server.join();
    }

    #[test]
    fn slirp_bridge_inbound_port_forward_reaches_guest_listener() {
        // Reserve an ephemeral free host port, release it, then let SlirpBridge bind it.
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let host_port = probe.local_addr().unwrap().port();
        drop(probe);

        let pol = EgressPolicy::default()
            .forward_port(host_port, 3000)
            .unwrap();
        let mut bridge = SlirpBridge::new(pol);
        let (mut g_dev, mut g_iface, mut g_socks) = make_guest();

        let guest_listen = g_socks.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        ));
        g_socks
            .get_mut::<tcp::Socket>(guest_listen)
            .listen(3000)
            .unwrap();

        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, host_port)).unwrap();
            stream.write_all(b"ping").unwrap();
            let mut reply = [0u8; 16];
            let n = stream.read(&mut reply).unwrap();
            reply[..n].to_vec()
        });

        let mut got = Vec::new();
        for step in 0..120 {
            pump(
                &mut g_dev,
                &mut g_iface,
                &mut g_socks,
                &mut bridge,
                step * 20,
            );
            let gs = g_socks.get_mut::<tcp::Socket>(guest_listen);
            if gs.can_recv() {
                let data: Vec<u8> = gs.recv(|b| (b.len(), b.to_vec())).unwrap();
                got.extend_from_slice(&data);
                if gs.can_send() {
                    let _ = gs.send_slice(b"pong");
                }
            }
            thread::sleep(Duration::from_millis(2));
        }

        let client_reply = client.join().unwrap();
        assert_eq!(got, b"ping");
        assert_eq!(client_reply, b"pong");
    }
}

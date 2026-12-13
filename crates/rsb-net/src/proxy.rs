//! Pure-Rust filtering HTTP/HTTPS `CONNECT` egress proxy with:
//! - Domain allowlist enforcement (`EgressPolicy::check_domain`)
//! - Post-DNS SSRF protection (`EgressPolicy::check_ip` blocks `127.0.0.0/8`,
//!   `169.254.169.254`, RFC1918 LANs even if an allowed domain rebinds to them!)
//! - Optional TLS `ClientHello` SNI verification (`extract_tls_sni`) on port 443
//!   to prevent shared-CDN host spoofing without MITM decryption.

use crate::policy::EgressPolicy;
use crate::sni::{MAX_CLIENT_HELLO_BYTES, extract_tls_sni, tls_record_expected_len};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_HEADER_LINE_BYTES: usize = 4096;
const MAX_HEADER_COUNT: usize = 64;

struct ConnSlot(Arc<AtomicUsize>);
impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

type ActiveConnections = Arc<Mutex<HashMap<usize, Vec<TcpStream>>>>;

struct ConnectionGuard {
    id: usize,
    connections: ActiveConnections,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

/// Running background filtering egress proxy bound on `127.0.0.1:<ephemeral_port>`.
pub struct EgressProxy {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    #[cfg(test)]
    active_conns: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl EgressProxy {
    /// Start the filtering egress proxy on an ephemeral loopback port.
    pub fn start(policy: EgressPolicy) -> io::Result<Self> {
        Self::start_inner(policy, None)
    }

    #[cfg(test)]
    pub(crate) fn start_with_override(
        policy: EgressPolicy,
        upstream: SocketAddr,
    ) -> io::Result<Self> {
        Self::start_inner(policy, Some(upstream))
    }

    fn start_inner(
        policy: EgressPolicy,
        upstream_override: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let policy = Arc::new(policy);

        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_conns_bg = Arc::clone(&active_conns);
        let next_connection_id = Arc::new(AtomicUsize::new(0));
        let connections: ActiveConnections = Arc::new(Mutex::new(HashMap::new()));

        let handle = thread::spawn(move || {
            let mut handlers: Vec<JoinHandle<()>> = Vec::new();
            while !shutdown_bg.load(Ordering::SeqCst) {
                let mut index = 0;
                while index < handlers.len() {
                    if handlers[index].is_finished() {
                        let handler = handlers.swap_remove(index);
                        let _ = handler.join();
                    } else {
                        index += 1;
                    }
                }
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let prev = active_conns_bg.fetch_add(1, Ordering::Relaxed);
                        if prev >= MAX_CONCURRENT_CONNS {
                            active_conns_bg.fetch_sub(1, Ordering::Relaxed);
                            let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\n\r\n");
                            continue;
                        }
                        let slot = ConnSlot(Arc::clone(&active_conns_bg));
                        let id = next_connection_id.fetch_add(1, Ordering::Relaxed);
                        let control = match stream.try_clone() {
                            Ok(control) => control,
                            Err(_) => {
                                drop(slot);
                                continue;
                            }
                        };
                        connections
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(id, vec![control]);
                        let pol = Arc::clone(&policy);
                        let connection_registry = Arc::clone(&connections);
                        let connection_shutdown = Arc::clone(&shutdown_bg);
                        let spawned =
                            thread::Builder::new()
                                .name("rsb-proxy-conn".into())
                                .spawn(move || {
                                    let _slot = slot;
                                    let _connection_guard = ConnectionGuard {
                                        id,
                                        connections: connection_registry.clone(),
                                    };
                                    let _ = handle_client(
                                        stream,
                                        &pol,
                                        &connection_registry,
                                        id,
                                        &connection_shutdown,
                                        upstream_override,
                                    );
                                });
                        match spawned {
                            Ok(handler) => handlers.push(handler),
                            Err(_) => {
                                connections
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&id);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }

            let active_sockets = {
                let mut active = connections.lock().unwrap_or_else(|e| e.into_inner());
                active
                    .drain()
                    .flat_map(|(_, sockets)| sockets)
                    .collect::<Vec<_>>()
            };
            for socket in active_sockets {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
            for handler in handlers {
                let _ = handler.join();
            }
        });

        Ok(Self {
            addr,
            shutdown,
            #[cfg(test)]
            active_conns,
            handle: Some(handle),
        })
    }

    /// Local `SocketAddr` (`127.0.0.1:<port>`).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// URL suitable for `HTTP_PROXY` / `HTTPS_PROXY` environment variables.
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stop accepting new connections and join the accept loop.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_client(
    mut client: TcpStream,
    policy: &EgressPolicy,
    connections: &ActiveConnections,
    connection_id: usize,
    shutdown: &AtomicBool,
    upstream_override: Option<SocketAddr>,
) -> io::Result<()> {
    let _ = client.set_nonblocking(false);
    // Enforce an absolute wall-clock deadline across the entire HTTP header read phase
    // so a slowloris client trickling 1 byte every 9s cannot hold connection slots for days.
    let header_deadline = Instant::now() + Duration::from_secs(10);
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    match read_bounded_line(
        &mut reader,
        &mut request_line,
        MAX_HEADER_LINE_BYTES,
        header_deadline,
    )? {
        BoundedLine::Eof => return Ok(()),
        BoundedLine::Timeout => {
            let _ = client.write_all(b"HTTP/1.1 408 Request Timeout\r\n\r\n");
            return Ok(());
        }
        BoundedLine::TooLong => {
            client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")?;
            return Ok(());
        }
        BoundedLine::Ok => {}
    }

    // Drain remaining HTTP headers with strict line-length, header-count, and total-time bounds
    let mut hdr = String::new();
    let mut req_headers: Vec<String> = Vec::new();
    let mut hdr_count = 0usize;
    let mut saw_end_of_headers = false;
    loop {
        hdr.clear();
        match read_bounded_line(
            &mut reader,
            &mut hdr,
            MAX_HEADER_LINE_BYTES,
            header_deadline,
        )? {
            BoundedLine::Eof => break,
            BoundedLine::Timeout => {
                let _ = client.write_all(b"HTTP/1.1 408 Request Timeout\r\n\r\n");
                return Ok(());
            }
            BoundedLine::TooLong => {
                client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")?;
                return Ok(());
            }
            BoundedLine::Ok => {
                if hdr == "\r\n" || hdr == "\n" {
                    saw_end_of_headers = true;
                    break;
                }
                hdr_count += 1;
                if hdr_count > MAX_HEADER_COUNT {
                    client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")?;
                    return Ok(());
                }
                req_headers.push(hdr.trim_end_matches(['\r', '\n']).to_string());
            }
        }
    }
    if !saw_end_of_headers {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
        return Ok(());
    }

    if parts[0].eq_ignore_ascii_case("CONNECT") {
        let target = parts[1];
        let Some((host, port_str)) = target.rsplit_once(':') else {
            client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
            return Ok(());
        };
        let Ok(port) = port_str.parse::<u16>() else {
            client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
            return Ok(());
        };
        let host = host.trim_matches(|c| c == '[' || c == ']');

        let (validated_domain, resolved_addrs) =
            match resolve_allowed_addrs(host, port, policy, upstream_override) {
                Ok(pair) => pair,
                Err(resp) => {
                    client.write_all(resp)?;
                    return Ok(());
                }
            };

        // Acknowledge tunnel establishment
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.flush()?;

        // 3. Only buffer initial client bytes BEFORE connecting upstream on port 443
        //    when TLS SNI verification is active; on non-443 ports connect upstream
        //    immediately so server-speaks-first protocols (SSH, SMTP, IMAP, MySQL)
        //    do not deadlock, while still inspecting first client->upstream bytes for
        //    TLS SNI inside the client->upstream relay thread.
        let check_sni_before_connect =
            port == 443 && policy.verify_tls_sni && validated_domain.is_some();
        let mut first_buf = Vec::new();
        if check_sni_before_connect {
            let sni_deadline = Instant::now() + Duration::from_secs(10);
            first_buf.reserve(512);
            let mut chunk = [0u8; 4096];
            loop {
                let now = Instant::now();
                if now >= sni_deadline {
                    return Ok(());
                }
                let _ = reader
                    .get_ref()
                    .set_read_timeout(Some(sni_deadline.saturating_duration_since(now)));
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                first_buf.extend_from_slice(&chunk[..n]);
                if first_buf.len() >= MAX_CLIENT_HELLO_BYTES {
                    break;
                }
                // If initial bytes are not TLS Handshake (0x16 0x03), stop buffering immediately
                if first_buf[0] != 0x16 || (first_buf.len() >= 2 && first_buf[1] != 0x03) {
                    break;
                }
                if let Some(expected_len) = tls_record_expected_len(&first_buf)
                    && first_buf.len() >= expected_len.min(MAX_CLIENT_HELLO_BYTES)
                {
                    break;
                }
            }
            if first_buf.is_empty() {
                return Ok(());
            }

            if let Some(expected_host) = validated_domain {
                let expected_norm = expected_host.trim_end_matches('.');
                match extract_tls_sni(&first_buf) {
                    Some(ref sni)
                        if sni.eq_ignore_ascii_case(expected_norm)
                            && policy.check_domain(sni, Some(port)).is_allowed() => {}
                    _ => {
                        // SNI mismatch, ECH, or missing SNI on HTTPS tunnel -> drop immediately!
                        return Ok(());
                    }
                }
            }
        }

        // 4. Connect upstream (trying all allowed dual-stack addresses) and relay bidirectionally
        let mut upstream_opt = None;
        for addr in &resolved_addrs {
            if let Ok(s) = TcpStream::connect_timeout(addr, Duration::from_secs(5)) {
                upstream_opt = Some(s);
                break;
            }
        }
        let Some(mut upstream) = upstream_opt else {
            return Ok(());
        };
        let upstream_control = upstream.try_clone()?;
        {
            let mut active = connections.lock().unwrap_or_else(|e| e.into_inner());
            if shutdown.load(Ordering::SeqCst) {
                let _ = upstream.shutdown(std::net::Shutdown::Both);
                return Ok(());
            }
            if let Some(sockets) = active.get_mut(&connection_id) {
                sockets.push(upstream_control);
            } else {
                let _ = upstream.shutdown(std::net::Shutdown::Both);
                return Ok(());
            }
        }
        if !first_buf.is_empty() {
            let _ = upstream.set_write_timeout(Some(Duration::from_secs(10)));
            upstream.write_all(&first_buf)?;
        }

        // Handshake and SNI validation are complete; switch from the 10s handshake
        // timeout to a 5-minute tunnel idle timeout so long downloads/streams do not
        // prematurely half-close while idle connections still time out cleanly.
        let tunnel_idle = Some(Duration::from_secs(300));
        let _ = client.set_read_timeout(tunnel_idle);
        let _ = client.set_write_timeout(tunnel_idle);
        let _ = upstream.set_read_timeout(tunnel_idle);
        let _ = upstream.set_write_timeout(tunnel_idle);

        let mut c_read = reader;
        let mut c_write = client;
        let mut u_read = upstream.try_clone()?;
        let mut u_write = upstream;

        let defer_sni_check = !check_sni_before_connect && policy.verify_tls_sni;
        let expected_domain_owned = if defer_sni_check {
            validated_domain.map(|h| h.trim_end_matches('.').to_string())
        } else {
            None
        };
        let policy_clone = if expected_domain_owned.is_some() {
            Some(policy.clone())
        } else {
            None
        };

        let t1 = thread::Builder::new()
            .name("rsb-proxy-c2u".into())
            .spawn(move || {
                if let (Some(expected_norm), Some(pol)) = (expected_domain_owned, policy_clone) {
                    let mut buf = Vec::with_capacity(512);
                    let mut chunk = [0u8; 4096];
                    loop {
                        match c_read.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.len() >= MAX_CLIENT_HELLO_BYTES {
                                    break;
                                }
                                if buf[0] != 0x16 || (buf.len() >= 2 && buf[1] != 0x03) {
                                    break;
                                }
                                if let Some(expected_len) = tls_record_expected_len(&buf)
                                    && buf.len() >= expected_len.min(MAX_CLIENT_HELLO_BYTES)
                                {
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = u_write.shutdown(std::net::Shutdown::Both);
                                return;
                            }
                        }
                    }
                    if buf.is_empty() {
                        let _ = u_write.shutdown(std::net::Shutdown::Write);
                        return;
                    }
                    let is_tls_handshake = buf.len() >= 2 && buf[0] == 0x16 && buf[1] == 0x03;
                    if is_tls_handshake {
                        let valid = match extract_tls_sni(&buf) {
                            Some(ref sni) => {
                                sni.eq_ignore_ascii_case(&expected_norm)
                                    && pol.check_domain(sni, Some(port)).is_allowed()
                            }
                            None => false,
                        };
                        if !valid {
                            let _ = u_write.shutdown(std::net::Shutdown::Both);
                            return;
                        }
                    }
                    if u_write.write_all(&buf).is_err() {
                        let _ = u_write.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                }
                let _ = io::copy(&mut c_read, &mut u_write);
                let _ = u_write.shutdown(std::net::Shutdown::Write);
            });
        let _ = io::copy(&mut u_read, &mut c_write);
        let _ = c_write.shutdown(std::net::Shutdown::Write);
        if let Ok(h) = t1 {
            let _ = h.join();
        }
    } else if is_supported_http_method(parts[0]) {
        handle_http_forward(
            &mut client,
            &mut reader,
            parts[0],
            parts[1],
            &req_headers,
            policy,
            connections,
            connection_id,
            shutdown,
            upstream_override,
        )?;
    } else {
        client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")?;
    }

    Ok(())
}

fn is_supported_http_method(m: &str) -> bool {
    matches!(
        m.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
    )
}

fn resolve_allowed_addrs<'a>(
    host: &'a str,
    port: u16,
    policy: &EgressPolicy,
    upstream_override: Option<SocketAddr>,
) -> Result<(Option<&'a str>, Vec<SocketAddr>), &'static [u8]> {
    let (validated_domain, direct_ip) = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            if !policy.check_ip(ip, port, None).is_allowed() {
                return Err(b"HTTP/1.1 403 Forbidden\r\nX-RSB-Reason: ip-denied\r\n\r\n");
            }
            (None, Some(ip))
        }
        Err(_) => {
            if !policy.check_domain(host, Some(port)).is_allowed() {
                return Err(b"HTTP/1.1 403 Forbidden\r\nX-RSB-Reason: domain-denied\r\n\r\n");
            }
            (Some(host), None)
        }
    };

    if let Some(ov) = upstream_override {
        return Ok((validated_domain, vec![ov]));
    }

    let resolved_addrs: Vec<SocketAddr> = if let Some(ip) = direct_ip {
        vec![SocketAddr::new(ip, port)]
    } else {
        let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
            Ok(it) => it.collect(),
            Err(_) => return Err(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"),
        };
        let allowed: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|a| policy.check_ip(a.ip(), port, validated_domain).is_allowed())
            .collect();
        if allowed.is_empty() {
            return Err(b"HTTP/1.1 403 Forbidden\r\nX-RSB-Reason: ssrf-blocked\r\n\r\n");
        }
        allowed
    };
    Ok((validated_domain, resolved_addrs))
}

#[allow(clippy::too_many_arguments)]
fn handle_http_forward(
    client: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    method: &str,
    raw_uri: &str,
    req_headers: &[String],
    policy: &EgressPolicy,
    connections: &ActiveConnections,
    connection_id: usize,
    shutdown: &AtomicBool,
    upstream_override: Option<SocketAddr>,
) -> io::Result<()> {
    let Some((host, port, origin_path)) = parse_http_proxy_uri(raw_uri) else {
        client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
        return Ok(());
    };

    let mut seen_host = false;
    let mut content_length: Option<usize> = None;
    for line in req_headers {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name_t = name.trim();
        let val_t = val.trim();
        if name_t.eq_ignore_ascii_case("host") {
            if seen_host {
                client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
                return Ok(());
            }
            seen_host = true;
            let hdr_host = strip_host_port(val_t).unwrap_or("");
            if !hdr_host.eq_ignore_ascii_case(host) {
                client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
                return Ok(());
            }
        } else if name_t.eq_ignore_ascii_case("transfer-encoding") {
            client.write_all(b"HTTP/1.1 501 Not Implemented\r\n\r\n")?;
            return Ok(());
        } else if name_t.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
                return Ok(());
            }
            let Ok(cl) = val_t.parse::<usize>() else {
                client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")?;
                return Ok(());
            };
            content_length = Some(cl);
        }
    }
    let content_length = content_length.unwrap_or(0);

    let (_, resolved_addrs) = match resolve_allowed_addrs(host, port, policy, upstream_override) {
        Ok(pair) => pair,
        Err(resp) => {
            client.write_all(resp)?;
            return Ok(());
        }
    };

    let injected = policy.headers_for_domain(host, Some(port));
    let mut out_hdr = format!("{method} {origin_path} HTTP/1.1\r\n");
    if !seen_host {
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        if port == 80 {
            out_hdr.push_str(&format!("Host: {host_fmt}\r\n"));
        } else {
            out_hdr.push_str(&format!("Host: {host_fmt}:{port}\r\n"));
        }
    }
    for line in req_headers {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let n = name.trim();
        if n.eq_ignore_ascii_case("proxy-connection")
            || n.eq_ignore_ascii_case("proxy-authorization")
            || n.eq_ignore_ascii_case("connection")
            || injected
                .iter()
                .any(|(inj_name, _)| inj_name.eq_ignore_ascii_case(n))
        {
            continue;
        }
        out_hdr.push_str(line);
        out_hdr.push_str("\r\n");
    }
    out_hdr.push_str("Connection: close\r\n");
    for &(name, val) in &injected {
        out_hdr.push_str(&format!("{name}: {val}\r\n"));
    }
    out_hdr.push_str("\r\n");

    let mut upstream_opt = None;
    for addr in &resolved_addrs {
        if let Ok(s) = TcpStream::connect_timeout(addr, Duration::from_secs(5)) {
            upstream_opt = Some(s);
            break;
        }
    }
    let Some(mut upstream) = upstream_opt else {
        client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")?;
        return Ok(());
    };
    let upstream_control = upstream.try_clone()?;
    {
        let mut active = connections.lock().unwrap_or_else(|e| e.into_inner());
        if shutdown.load(Ordering::SeqCst) {
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Ok(());
        }
        if let Some(sockets) = active.get_mut(&connection_id) {
            sockets.push(upstream_control);
        } else {
            let _ = upstream.shutdown(std::net::Shutdown::Both);
            return Ok(());
        }
    }

    let idle = Some(Duration::from_secs(60));
    let _ = upstream.set_read_timeout(idle);
    let _ = upstream.set_write_timeout(idle);
    let _ = client.set_read_timeout(idle);
    let _ = client.set_write_timeout(idle);

    upstream.write_all(out_hdr.as_bytes())?;
    if content_length > 0 {
        let mut body_reader = reader.take(content_length as u64);
        io::copy(&mut body_reader, &mut upstream)?;
    }
    upstream.flush()?;
    let _ = io::copy(&mut upstream, client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn parse_http_proxy_uri(raw: &str) -> Option<(&str, u16, &str)> {
    let rest = if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
        &raw[7..]
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (inside, after) = after_open.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            80
        } else {
            return None;
        };
        (inside, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, p.parse::<u16>().ok()?)
    } else {
        (authority, 80)
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

fn strip_host_port(val: &str) -> Option<&str> {
    if let Some(after_open) = val.strip_prefix('[') {
        let (inside, after) = after_open.split_once(']')?;
        if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?;
        } else if !after.is_empty() {
            return None;
        }
        Some(inside)
    } else if let Some((h, p)) = val.split_once(':') {
        p.parse::<u16>().ok()?;
        Some(h)
    } else {
        Some(val)
    }
}

enum BoundedLine {
    Ok,
    Eof,
    TooLong,
    Timeout,
}

fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    out: &mut String,
    max_bytes: usize,
    deadline: Instant,
) -> io::Result<BoundedLine> {
    let mut total = 0usize;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(BoundedLine::Timeout);
        }
        let _ = reader
            .get_ref()
            .set_read_timeout(Some(deadline.saturating_duration_since(now)));
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(BoundedLine::Timeout);
            }
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(if total == 0 {
                BoundedLine::Eof
            } else {
                BoundedLine::Ok
            });
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if total + take > max_bytes {
                reader.consume(take);
                return Ok(BoundedLine::TooLong);
            }
            out.push_str(&String::from_utf8_lossy(&avail[..take]));
            reader.consume(take);
            return Ok(BoundedLine::Ok);
        }
        let len = avail.len();
        if total + len > max_bytes {
            reader.consume(len);
            return Ok(BoundedLine::TooLong);
        }
        out.push_str(&String::from_utf8_lossy(avail));
        total += len;
        reader.consume(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sni::tests::build_test_client_hello;

    #[test]
    fn proxy_blocks_disallowed_domain_and_ssrf_loopback() {
        let pol = EgressPolicy::default()
            .allow_domain("api.openai.com:443")
            .unwrap();
        let proxy = EgressProxy::start(pol).expect("start proxy");

        // 1. Disallowed domain -> 403 Forbidden (domain-denied)
        let mut c1 = TcpStream::connect(proxy.addr()).unwrap();
        c1.write_all(
            b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n",
        )
        .unwrap();
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.contains("403 Forbidden"), "got: {resp1}");
        assert!(resp1.contains("domain-denied"), "got: {resp1}");

        // 2. Direct metadata IP -> 403 Forbidden (ip-denied)
        let mut c2 = TcpStream::connect(proxy.addr()).unwrap();
        c2.write_all(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
            .unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.contains("403 Forbidden"), "got: {resp2}");
        assert!(resp2.contains("ip-denied"), "got: {resp2}");

        proxy.stop();
    }

    #[test]
    fn proxy_enforces_tls_sni_match_on_allowed_tunnel() {
        // Start a dummy local echo server on 127.0.0.1:<port> and allow loopback ONLY for this test
        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut buf = [0u8; 512];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        let pol = EgressPolicy::default()
            .block_private_ips(false)
            .allow_domain(&format!("localhost:{echo_port}"))
            .unwrap();
        let proxy = EgressProxy::start(pol).unwrap();

        let mut client = TcpStream::connect(proxy.addr()).unwrap();
        client
            .write_all(
                format!(
                    "CONNECT localhost:{echo_port} HTTP/1.1\r\nHost: localhost:{echo_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();

        let mut hdr_buf = [0u8; 64];
        let n = client.read(&mut hdr_buf).unwrap();
        assert!(String::from_utf8_lossy(&hdr_buf[..n]).contains("200 Connection Established"));

        let hello = build_test_client_hello("localhost");
        client.write_all(&hello).unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);

        proxy.stop();
        let _ = echo_handle.join();
    }

    #[test]
    fn proxy_stop_closes_active_connection_handlers() {
        let proxy = EgressProxy::start(EgressPolicy::default()).expect("start proxy");
        let active_conns = Arc::clone(&proxy.active_conns);
        let mut client = TcpStream::connect(proxy.addr()).expect("connect to proxy");
        client
            .write_all(b"CONNECT unfinished")
            .expect("send incomplete request");
        let deadline = Instant::now() + Duration::from_secs(1);
        while active_conns.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            active_conns.load(Ordering::Relaxed),
            1,
            "proxy should have accepted the incomplete request"
        );

        let started = Instant::now();
        proxy.stop();
        assert_eq!(active_conns.load(Ordering::Relaxed), 0);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "proxy shutdown should close and join active handlers promptly"
        );
    }

    #[test]
    fn proxy_stop_closes_active_tunnel_sockets() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
        let upstream_handle = thread::spawn(move || {
            let (mut upstream, _) = upstream_listener.accept().expect("accept upstream");
            accepted_tx.send(()).expect("signal accepted upstream");
            let mut byte = [0u8; 1];
            let _ = upstream.read(&mut byte);
        });

        let policy = EgressPolicy::default()
            .block_private_ips(false)
            .allow_domain(&format!("localhost:{}", upstream_addr.port()))
            .expect("allow local test upstream");
        let proxy = EgressProxy::start(policy).expect("start proxy");
        let mut client = TcpStream::connect(proxy.addr()).expect("connect to proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client
            .write_all(
                format!(
                    "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
                    upstream_addr.port(),
                    upstream_addr.port()
                )
                .as_bytes(),
            )
            .expect("send CONNECT request");

        let mut response = [0u8; 128];
        let read = client.read(&mut response).expect("read proxy response");
        assert!(String::from_utf8_lossy(&response[..read]).contains("200 Connection Established"));
        accepted_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("proxy should connect to upstream");

        let started = Instant::now();
        proxy.stop();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "proxy shutdown should close both sides of an active tunnel"
        );
        upstream_handle.join().expect("join upstream server");
    }

    #[test]
    fn proxy_injects_credentials_only_for_matching_domain() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (req_tx, req_rx) = std::sync::mpsc::channel::<String>();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = upstream_listener.accept().expect("accept upstream");
                s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                req_tx
                    .send(String::from_utf8_lossy(&buf).into_owned())
                    .unwrap();
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
            }
        });

        let pol = EgressPolicy::default()
            .block_private_ips(false)
            .allow_domain("api.openai.com")
            .unwrap()
            .allow_domain("other.example.com")
            .unwrap()
            .inject_header("api.openai.com", "Authorization", "Bearer real-host-secret")
            .unwrap();
        let proxy = EgressProxy::start_with_override(pol, upstream_addr).unwrap();

        // 1. Matching domain: spoofed client Authorization MUST be replaced by host secret!
        let mut c1 = TcpStream::connect(proxy.addr()).unwrap();
        c1.write_all(
            b"GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer spoofed\r\n\r\n",
        )
        .unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).unwrap();
        assert!(r1.contains("200 OK"), "r1={r1}");
        let up1 = req_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            up1.contains("Authorization: Bearer real-host-secret"),
            "up1={up1}"
        );
        assert!(!up1.contains("spoofed"), "spoofed header leaked: {up1}");

        // 2. Different allowed domain: MUST NOT receive api.openai.com secret!
        let mut c2 = TcpStream::connect(proxy.addr()).unwrap();
        c2.write_all(
            b"GET http://other.example.com/public HTTP/1.1\r\nHost: other.example.com\r\n\r\n",
        )
        .unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).unwrap();
        assert!(r2.contains("200 OK"), "r2={r2}");
        let up2 = req_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            !up2.contains("real-host-secret"),
            "secret leaked cross-domain: {up2}"
        );

        proxy.stop();
        server.join().unwrap();
    }
}

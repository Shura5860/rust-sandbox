//! Declarative L3/L4/L7 network egress policy with built-in SSRF protection.
//!
//! Supports:
//! - Domain allowlisting with exact (`api.openai.com`) and wildcard (`*.openai.com`) rules
//! - IPv4/IPv6 CIDR + optional port allowlisting (`203.0.113.10/32:443`)
//! - Default-on SSRF hard block (`127.0.0.0/8`, `169.254.0.0/16` cloud metadata,
//!   RFC1918 private LANs, CGNAT `100.64.0.0/10`, IPv6 `::1`, `fc00::/7`, `fe80::/10`,
//!   and IPv4-mapped IPv6 `::ffff:127.0.0.1`)

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An L3/L4 CIDR + optional port rule (e.g. `203.0.113.10/32:443` or `198.51.100.0/24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrRule {
    pub network: IpAddr,
    pub prefix_len: u8,
    pub port: Option<u16>,
}

impl CidrRule {
    /// Parse `IP[/PREFIX][:PORT]` (supports IPv4 and bracketed `[IPv6]/PREFIX:PORT`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let s = spec.trim();
        if s.is_empty() {
            return Err("empty CIDR rule".into());
        }

        // Handle bracketed IPv6:
        // `[2001:db8::/32]:443`, `[2001:db8::]:443`, `[2001:db8::]/32:443`, `[2001:db8::]/32`
        if let Some(rest) = s.strip_prefix('[') {
            let Some((inside, after)) = rest.split_once(']') else {
                return Err(format!("unclosed `[` in CIDR rule '{s}'"));
            };
            let (ip_str, inside_prefix) = match inside.split_once('/') {
                Some((ip, pre)) => (
                    ip,
                    Some(
                        pre.parse::<u8>()
                            .map_err(|_| format!("invalid prefix '{pre}'"))?,
                    ),
                ),
                None => (inside, None),
            };
            let (after_prefix, port) = if let Some(after_slash) = after.strip_prefix('/') {
                if inside_prefix.is_some() {
                    return Err(format!("duplicate prefix length in '{s}'"));
                }
                let (pre_str, port_opt) = match after_slash.split_once(':') {
                    Some((pre, p)) => (
                        pre,
                        Some(
                            p.parse::<u16>()
                                .map_err(|_| format!("invalid port '{p}'"))?,
                        ),
                    ),
                    None => (after_slash, None),
                };
                let pre = pre_str
                    .parse::<u8>()
                    .map_err(|_| format!("invalid prefix '{pre_str}'"))?;
                (Some(pre), port_opt)
            } else if let Some(p) = after.strip_prefix(':') {
                (
                    None,
                    Some(
                        p.parse::<u16>()
                            .map_err(|_| format!("invalid port '{p}'"))?,
                    ),
                )
            } else if after.is_empty() {
                (None, None)
            } else {
                return Err(format!("unexpected trailing characters in '{s}'"));
            };
            let prefix = inside_prefix.or(after_prefix).unwrap_or(128);
            let v6: Ipv6Addr = ip_str
                .parse()
                .map_err(|_| format!("invalid IPv6 address '{ip_str}'"))?;
            if prefix > 128 {
                return Err(format!("IPv6 prefix length {prefix} > 128"));
            }
            return Ok(Self {
                network: IpAddr::V6(v6),
                prefix_len: prefix,
                port,
            });
        }

        // IPv4: `a.b.c.d`, `a.b.c.d/24`, `a.b.c.d:443`, `a.b.c.d/32:443`
        let (addr_part, port) = match s.rsplit_once(':') {
            Some((left, right)) if !left.contains(':') => {
                let p = right
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{right}' in '{s}'"))?;
                (left, Some(p))
            }
            _ => (s, None),
        };

        let (ip_str, prefix_opt) = match addr_part.split_once('/') {
            Some((ip, pre)) => (
                ip,
                Some(
                    pre.parse::<u8>()
                        .map_err(|_| format!("invalid prefix '{pre}' in '{s}'"))?,
                ),
            ),
            None => (addr_part, None),
        };

        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IP address '{ip_str}' in '{s}'"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = prefix_opt.unwrap_or(max_bits);
        if prefix_len > max_bits {
            return Err(format!("prefix length {prefix_len} > {max_bits} in '{s}'"));
        }

        Ok(Self {
            network: ip,
            prefix_len,
            port,
        })
    }

    /// Returns `true` if `(ip, port)` matches this CIDR + port rule.
    pub fn matches(&self, ip: IpAddr, port: u16) -> bool {
        if let Some(req_port) = self.port
            && req_port != port
        {
            return false;
        }
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

/// Domain allowlist pattern (`api.openai.com` or `*.openai.com`), optionally with `:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRule {
    pub pattern: String,
    pub port: Option<u16>,
}

impl DomainRule {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let s = spec.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Err("empty domain rule".into());
        }
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) => {
                let port_num = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{p}' in domain rule '{s}'"))?;
                (h, Some(port_num))
            }
            None => (s.as_str(), None),
        };
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return Err(format!("invalid empty hostname in '{s}'"));
        }
        Ok(Self {
            pattern: host.to_string(),
            port,
        })
    }

    pub fn matches_domain(&self, host: &str, port: Option<u16>) -> bool {
        if let (Some(req), Some(actual)) = (self.port, port)
            && req != actual
        {
            return false;
        }
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = self.pattern.strip_prefix("*.") {
            // `*.openai.com` matches `api.openai.com` and `a.b.openai.com`, not `evilopenai.com`
            h.len() > suffix.len() + 1
                && h.ends_with(suffix)
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
        } else {
            h == self.pattern
        }
    }
}

/// Policy decision returned by `EgressPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    Allow,
    Deny(&'static str),
}

impl EgressDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

impl fmt::Display for EgressDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("allow"),
            Self::Deny(reason) => write!(f, "deny ({reason})"),
        }
    }
}

/// Domain-scoped HTTP credential header injection rule.
///
/// Secrets stay strictly on the host side (`EgressProxy` / `SlirpBridge`) and are
/// injected only into outbound requests matching `domain`; sandboxed code never
/// sees `header_value` in environment variables or config files.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialRule {
    pub domain: DomainRule,
    pub header_name: String,
    pub header_value: String,
}

impl fmt::Debug for CredentialRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRule")
            .field("domain", &self.domain)
            .field("header_name", &self.header_name)
            .field("header_value", &"[REDACTED]")
            .finish()
    }
}

/// An inbound host-to-sandbox TCP port forward rule (`HOST_PORT:GUEST_PORT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortForward {
    pub host_port: u16,
    pub guest_port: u16,
}

impl PortForward {
    /// Parse `HOST_PORT:GUEST_PORT` (both ports must be non-zero).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let s = spec.trim();
        let (h_str, g_str) = s.split_once(':').ok_or_else(|| {
            format!("invalid port forward '{spec}' (expected HOST_PORT:GUEST_PORT)")
        })?;
        let host_port: u16 = h_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid host port in '{spec}'"))?;
        let guest_port: u16 = g_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid guest port in '{spec}'"))?;
        if host_port == 0 || guest_port == 0 {
            return Err(format!("port forward '{spec}' cannot use port 0"));
        }
        Ok(Self {
            host_port,
            guest_port,
        })
    }
}

impl fmt::Display for PortForward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host_port, self.guest_port)
    }
}

/// Declarative L3/L4/L7 network egress policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    pub allow_domains: Vec<DomainRule>,
    pub allow_cidrs: Vec<CidrRule>,
    /// Host-side HTTP headers injected exclusively into requests matching `domain`.
    pub inject_headers: Vec<CredentialRule>,
    /// Controlled inbound host-to-sandbox TCP port forwards (`127.0.0.1:HOST -> guest:GUEST`).
    pub port_forwards: Vec<PortForward>,
    /// Block loopback, link-local / cloud metadata (`169.254.169.254`), RFC1918 LANs,
    /// and IPv6 transition/embedded-IPv4 encodings (IPv4-mapped, NAT64, 6to4, Teredo).
    ///
    /// When `true` (the default), this check is fail-closed and **takes precedence over
    /// both `allow_domains` and `allow_cidrs`**. Set `.block_private_ips(false)` explicitly
    /// if you intend to allow traffic to a private or loopback CIDR.
    pub block_private_ips: bool,
    /// Require TLS SNI to match the requested domain on port 443 (and any TLS port).
    pub verify_tls_sni: bool,
    /// Require plaintext HTTP `Host:` header to match the requested domain on port 80.
    pub verify_http_host: bool,
    /// Optional egress bandwidth cap in bytes/sec enforced by `SlirpBridge`.
    pub max_egress_bps: Option<u64>,
    /// Optional ingress bandwidth cap in bytes/sec enforced by `SlirpBridge`.
    pub max_ingress_bps: Option<u64>,
    /// Maximum allowed total DNS QNAME length (anti-DNS-tunneling guard).
    pub dns_max_qname_len: usize,
    /// Maximum allowed single DNS label length (anti-DNS-tunneling guard).
    pub dns_max_label_len: usize,
    /// Maximum allowed DNS queries per second (anti-DNS-tunneling rate limit).
    pub dns_max_queries_per_sec: Option<u32>,
    /// Maximum distinct DNS QNAMEs permitted per 60-second rolling window.
    pub dns_max_unique_subdomains_per_min: Option<u32>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allow_domains: Vec::new(),
            allow_cidrs: Vec::new(),
            inject_headers: Vec::new(),
            port_forwards: Vec::new(),
            block_private_ips: true,
            verify_tls_sni: true,
            verify_http_host: true,
            max_egress_bps: None,
            max_ingress_bps: None,
            dns_max_qname_len: 128,
            dns_max_label_len: 48,
            dns_max_queries_per_sec: Some(120),
            dns_max_unique_subdomains_per_min: Some(60),
        }
    }
}

impl EgressPolicy {
    pub fn verify_http_host(mut self, verify: bool) -> Self {
        self.verify_http_host = verify;
        self
    }
    pub fn max_egress_bps(mut self, bps: u64) -> Self {
        self.max_egress_bps = Some(bps);
        self
    }
    pub fn max_ingress_bps(mut self, bps: u64) -> Self {
        self.max_ingress_bps = Some(bps);
        self
    }
    pub fn dns_max_qname_len(mut self, len: usize) -> Self {
        self.dns_max_qname_len = len;
        self
    }
    pub fn dns_max_label_len(mut self, len: usize) -> Self {
        self.dns_max_label_len = len;
        self
    }
    pub fn dns_max_queries_per_sec(mut self, qps: Option<u32>) -> Self {
        self.dns_max_queries_per_sec = qps;
        self
    }
    pub fn dns_max_unique_subdomains_per_min(mut self, max_unique: Option<u32>) -> Self {
        self.dns_max_unique_subdomains_per_min = max_unique;
        self
    }
    pub fn allow_domain(mut self, spec: &str) -> Result<Self, String> {
        self.allow_domains.push(DomainRule::parse(spec)?);
        Ok(self)
    }

    pub fn allow_cidr(mut self, spec: &str) -> Result<Self, String> {
        self.allow_cidrs.push(CidrRule::parse(spec)?);
        Ok(self)
    }

    /// Expose a sandbox TCP listener port (`guest_port`) on host loopback `127.0.0.1:host_port`.
    pub fn forward_port(mut self, host_port: u16, guest_port: u16) -> Result<Self, String> {
        if host_port == 0 || guest_port == 0 {
            return Err("port_forward cannot use port 0".into());
        }
        self.port_forwards.push(PortForward {
            host_port,
            guest_port,
        });
        Ok(self)
    }

    pub fn block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
    }

    /// Inject `header_name: header_value` on the host side for outbound requests matching `domain_spec`.
    pub fn inject_header(
        mut self,
        domain_spec: &str,
        header_name: &str,
        header_value: impl Into<String>,
    ) -> Result<Self, String> {
        let domain = DomainRule::parse(domain_spec)?;
        let name = header_name.trim();
        let valid_token = !name.is_empty()
            && name.bytes().all(|b| {
                matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                        | b'0'..=b'9'
                        | b'A'..=b'Z'
                        | b'a'..=b'z'
                )
            });
        if !valid_token {
            return Err(format!("invalid HTTP header name '{header_name}'"));
        }
        let val = header_value.into();
        if val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(format!(
                "invalid control character in value for header '{name}'"
            ));
        }
        self.inject_headers.push(CredentialRule {
            domain,
            header_name: name.to_string(),
            header_value: val,
        });
        Ok(self)
    }

    /// Return all host-injected `(header_name, header_value)` pairs matching `(host, port)`.
    pub fn headers_for_domain(&self, host: &str, port: Option<u16>) -> Vec<(&str, &str)> {
        self.inject_headers
            .iter()
            .filter(|r| r.domain.matches_domain(host, port))
            .map(|r| (r.header_name.as_str(), r.header_value.as_str()))
            .collect()
    }

    /// Check if a DNS query or CONNECT request for `domain` (with optional `port`) is permitted.
    pub fn check_domain(&self, domain: &str, port: Option<u16>) -> EgressDecision {
        if self
            .allow_domains
            .iter()
            .any(|r| r.matches_domain(domain, port))
        {
            EgressDecision::Allow
        } else {
            EgressDecision::Deny("domain not in allowlist")
        }
    }

    /// Check if connecting to a resolved `(ip, port)` is permitted.
    ///
    /// When `validated_domain` is `Some`, the domain was already approved by `check_domain`,
    /// so we still enforce SSRF protection (`block_private_ips`) to prevent DNS rebinding!
    pub fn check_ip(
        &self,
        ip: IpAddr,
        port: u16,
        validated_domain: Option<&str>,
    ) -> EgressDecision {
        if self.block_private_ips && is_private_or_metadata(ip) {
            return EgressDecision::Deny("private/loopback/metadata IP blocked (SSRF guard)");
        }
        if let Some(domain) = validated_domain {
            return self.check_domain(domain, Some(port));
        }
        if self.allow_cidrs.iter().any(|r| r.matches(ip, port)) {
            EgressDecision::Allow
        } else {
            EgressDecision::Deny("IP/port not in CIDR allowlist")
        }
    }
}

pub(crate) fn earliest_http_header_end(buf: &[u8]) -> Option<(usize, usize, &'static str)> {
    let candidates: &[(&[u8], &'static str)] = &[
        (b"\r\n\r\n", "\r\n"),
        (b"\n\r\n", "\r\n"),
        (b"\r\n\n", "\n"),
        (b"\n\n", "\n"),
    ];
    let mut best: Option<(usize, usize, &'static str)> = None;
    for &(pat, sep) in candidates {
        if let Some(pos) = buf.windows(pat.len()).position(|w| w == pat)
            && best.is_none_or(|(b_pos, _, _)| pos < b_pos)
        {
            best = Some((pos, pat.len(), sep));
        }
    }
    best
}

/// Rewrite a buffered HTTP/1.x request so host-side credentials in `injected` are
/// inserted before the header terminator while stripping any client-supplied
/// headers with the same names (case-insensitive anti-spoofing guard).
pub fn inject_http_headers(raw_request: &[u8], injected: &[(&str, &str)]) -> Option<Vec<u8>> {
    inject_http_headers_with_options(raw_request, injected, false)
}

pub(crate) fn inject_http_headers_with_options(
    raw_request: &[u8],
    injected: &[(&str, &str)],
    force_close: bool,
) -> Option<Vec<u8>> {
    if injected.is_empty() && !force_close {
        return None;
    }
    let (hdr_end, _, sep) = earliest_http_header_end(raw_request)?;
    let head = std::str::from_utf8(&raw_request[..hdr_end]).ok()?;
    let tail = &raw_request[hdr_end..];

    let mut out = String::with_capacity(raw_request.len() + 128);
    let mut lines = head.split('\n');
    let req_line = lines.next()?.trim_end_matches('\r');
    out.push_str(req_line);
    let mut skipping_continuation = false;
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with(' ') || trimmed.starts_with('\t') {
            if skipping_continuation {
                continue;
            }
            out.push_str(sep);
            out.push_str(trimmed);
            continue;
        }
        skipping_continuation = false;
        if let Some((name, _)) = trimmed.split_once(':') {
            let n = name.trim();
            if (force_close && n.eq_ignore_ascii_case("connection"))
                || injected
                    .iter()
                    .any(|(inj_name, _)| inj_name.eq_ignore_ascii_case(n))
            {
                skipping_continuation = true;
                continue;
            }
        }
        out.push_str(sep);
        out.push_str(trimmed);
    }
    if force_close {
        out.push_str(sep);
        out.push_str("Connection: close");
    }
    for &(name, val) in injected {
        out.push_str(sep);
        out.push_str(name);
        out.push_str(": ");
        out.push_str(val);
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(tail);
    Some(bytes)
}

/// Returns `true` for loopback, cloud metadata (`169.254.0.0/16`), RFC1918 private LANs,
/// CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`), IPv6 ULA/link-local/site-local,
/// and IPv6 transition encodings that embed private IPv4 addresses (IPv4-mapped `::ffff:0:0/96`,
/// IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4 `2002::/16`,
/// and Teredo `2001::/32`).
pub fn is_private_or_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_v4(mapped);
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d, excluding :: and ::1 handled below)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
                && (seg[6] != 0 || seg[7] > 1)
            {
                let embedded = Ipv4Addr::from(((seg[6] as u32) << 16) | (seg[7] as u32));
                if is_private_v4(embedded) {
                    return true;
                }
            }
            // RFC 2765 SIIT IPv4-translated IPv6 (::ffff:0:a.b.c.d)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0xffff
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::from(((seg[6] as u32) << 16) | (seg[7] as u32));
                if is_private_v4(embedded) {
                    return true;
                }
            }
            // Well-known NAT64 prefix (64:ff9b::/96) embedding IPv4 in the last 32 bits
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::from(((seg[6] as u32) << 16) | (seg[7] as u32));
                if is_private_v4(embedded) {
                    return true;
                }
            }
            // Local-use NAT64 prefix (64:ff9b:1::/48, RFC 8215)
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
                return true;
            }
            // 6to4 (2002::/16) embedding IPv4 in bits 16..48
            if seg[0] == 0x2002 {
                let embedded = Ipv4Addr::from(((seg[1] as u32) << 16) | (seg[2] as u32));
                if is_private_v4(embedded) {
                    return true;
                }
            }
            // Teredo tunneling (2001:0000::/32) — block conservatively as NAT-traversal tunnel
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique Local Address (fc00::/7)
                || (seg[0] & 0xfe00) == 0xfc00
                // Link-local (fe80::/10)
                || (seg[0] & 0xffc0) == 0xfe80
                // Deprecated site-local (fec0::/10)
                || (seg[0] & 0xffc0) == 0xfec0
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()          // 127.0.0.0/8
        || v4.is_private()    // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure metadata!)
        || v4.is_broadcast()
        || v4.is_multicast()
        || a == 0             // 0.0.0.0/8
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 (CGNAT)
        || (a == 192 && b == 0 && c == 0)        // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 88 && c == 99)      // 192.88.99.0/24 (deprecated 6to4 relay)
        || (a == 198 && (b == 18 || b == 19))    // 198.18.0.0/15 (benchmarking)
        || a >= 240 // 240.0.0.0/4 (reserved / Class E)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_exact_and_wildcard_matching() {
        let pol = EgressPolicy::default()
            .allow_domain("api.openai.com:443")
            .unwrap()
            .allow_domain("*.pypi.org")
            .unwrap();

        assert!(pol.check_domain("api.openai.com", Some(443)).is_allowed());
        assert!(!pol.check_domain("api.openai.com", Some(80)).is_allowed());
        assert!(pol.check_domain("files.pypi.org", Some(443)).is_allowed());
        assert!(!pol.check_domain("evilpypi.org", Some(443)).is_allowed());
        assert!(!pol.check_domain("evil.com", Some(443)).is_allowed());
    }

    #[test]
    fn ssrf_blocks_metadata_loopback_and_ipv4_mapped_v6() {
        let pol = EgressPolicy::default()
            .allow_domain("api.openai.com:443")
            .unwrap()
            .allow_cidr("203.0.113.10/32:443")
            .unwrap();

        assert!(
            pol.check_ip("203.0.113.10".parse().unwrap(), 443, None)
                .is_allowed()
        );
        assert!(
            !pol.check_ip("203.0.113.10".parse().unwrap(), 80, None)
                .is_allowed()
        );
        // DomainRule port restriction must be enforced even when domain was validated via DNS
        assert!(
            pol.check_ip("1.1.1.1".parse().unwrap(), 443, Some("api.openai.com"))
                .is_allowed()
        );
        assert!(
            !pol.check_ip("1.1.1.1".parse().unwrap(), 80, Some("api.openai.com"))
                .is_allowed()
        );

        // Even with a validated domain (DNS rebinding attack!), private/metadata IPs are blocked!
        assert!(
            !pol.check_ip(
                "169.254.169.254".parse().unwrap(),
                80,
                Some("api.openai.com")
            )
            .is_allowed()
        );
        assert!(
            !pol.check_ip("127.0.0.1".parse().unwrap(), 443, Some("api.openai.com"))
                .is_allowed()
        );
        assert!(
            !pol.check_ip("10.0.0.5".parse().unwrap(), 443, Some("api.openai.com"))
                .is_allowed()
        );
        assert!(
            !pol.check_ip(
                "::ffff:169.254.169.254".parse().unwrap(),
                80,
                Some("api.openai.com")
            )
            .is_allowed()
        );
        // NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), 6to4 (2002::/16), Teredo (2001::/32), IPv4-compatible
        assert!(
            !pol.check_ip(
                "64:ff9b::169.254.169.254".parse().unwrap(),
                80,
                Some("api.openai.com")
            )
            .is_allowed()
        );
        assert!(
            !pol.check_ip("64:ff9b:1::1".parse().unwrap(), 80, Some("api.openai.com"))
                .is_allowed()
        );
        assert!(
            !pol.check_ip(
                "2002:a9fe:a9fe::1".parse().unwrap(),
                80,
                Some("api.openai.com")
            )
            .is_allowed()
        );
        assert!(
            !pol.check_ip(
                "2002:7f00:0001::1".parse().unwrap(),
                443,
                Some("api.openai.com")
            )
            .is_allowed()
        );
        assert!(
            !pol.check_ip("2001::1".parse().unwrap(), 443, Some("api.openai.com"))
                .is_allowed()
        );
        assert!(
            !pol.check_ip("::127.0.0.1".parse().unwrap(), 443, Some("api.openai.com"))
                .is_allowed()
        );
        // Public NAT64 / 6to4 destinations remain allowed when domain is validated
        assert!(
            pol.check_ip(
                "64:ff9b::1.1.1.1".parse().unwrap(),
                443,
                Some("api.openai.com")
            )
            .is_allowed()
        );
        assert!(
            pol.check_ip(
                "2002:0101:0101::1".parse().unwrap(),
                443,
                Some("api.openai.com")
            )
            .is_allowed()
        );

        // Bracketed IPv6 CIDR rules: `[IPv6]/PREFIX:PORT` and `[IPv6]/PREFIX`
        let r1 = CidrRule::parse("[2001:db8::]/32:443").unwrap();
        assert_eq!(r1.prefix_len, 32);
        assert_eq!(r1.port, Some(443));
        assert!(r1.matches("2001:db8::1".parse().unwrap(), 443));
        assert!(!r1.matches("2001:db8::1".parse().unwrap(), 80));
        let r2 = CidrRule::parse("[2001:db8::]/32").unwrap();
        assert_eq!(r2.prefix_len, 32);
        assert_eq!(r2.port, None);
    }

    #[test]
    fn credential_rule_redacts_debug_and_rejects_crlf() {
        let pol = EgressPolicy::default()
            .inject_header("api.example.com", "Authorization", "Bearer sk-secret-123")
            .unwrap();
        let dbg = format!("{pol:?}");
        assert!(!dbg.contains("sk-secret-123"));
        assert!(dbg.contains("[REDACTED]"));

        assert!(
            EgressPolicy::default()
                .inject_header("api.example.com", "Bad Header", "val")
                .is_err()
        );
        assert!(
            EgressPolicy::default()
                .inject_header("api.example.com", "Authorization", "Bearer ok\r\nEvil: 1")
                .is_err()
        );
    }
}

use crate::config::{DnsConfig, DnsUpstreamMode, CellularCurseConfig};
use crate::darwin;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
#[cfg(feature = "encrypted-dns")]
use tokio::net::TcpSocket;

static DNS_CACHE_EPOCH: AtomicU64 = AtomicU64::new(1);

pub fn flush_dns_cache() -> u64 {
    DNS_CACHE_EPOCH.fetch_add(1, Ordering::Relaxed) + 1
}

/// Parses the minimum TTL across Answer resource records (clamped to 10..=3600s).
pub fn extract_min_dns_ttl(packet: &[u8]) -> u64 {
    if packet.len() < 12 {
        return 60;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return 30;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = match skip_dns_name(packet, pos) {
            Some(p) => p + 4,
            None => return 60,
        };
        if pos > packet.len() {
            return 60;
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        pos = match skip_dns_name(packet, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > packet.len() {
            break;
        }
        let ttl = u32::from_be_bytes([packet[pos + 4], packet[pos + 5], packet[pos + 6], packet[pos + 7]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > packet.len() {
            break;
        }
        min_ttl = Some(min_ttl.map(|m| m.min(ttl)).unwrap_or(ttl));
    }
    u64::from(min_ttl.unwrap_or(60)).clamp(10, 3600)
}
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

#[cfg(feature = "encrypted-dns")]
use std::sync::Once;
#[cfg(feature = "encrypted-dns")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "encrypted-dns")]
use tokio::net::TcpStream;

#[cfg(feature = "encrypted-dns")]
static RUSTLS_INIT: Once = Once::new();

/// Ensures rustls ring crypto provider is registered safely (idempotent).
#[allow(deprecated)]
pub fn init_tls_provider() {
    #[cfg(feature = "encrypted-dns")]
    {
        RUSTLS_INIT.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }
}

pub fn is_encrypted_dns_compiled() -> bool {
    cfg!(feature = "encrypted-dns")
}

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

static SHARED_DNS_CACHE: OnceLock<Arc<RwLock<HashMap<(String, u16), CacheEntry>>>> =
    OnceLock::new();

fn shared_dns_cache() -> Arc<RwLock<HashMap<(String, u16), CacheEntry>>> {
    Arc::clone(SHARED_DNS_CACHE.get_or_init(|| Arc::new(RwLock::new(HashMap::new()))))
}

fn find_question_end(packet: &[u8]) -> Option<usize> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut steps = 0usize;
    while pos < packet.len() && steps < 128 {
        steps += 1;
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > packet.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    Some(pos + 4)
}

pub fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    let mut steps = 0usize;
    while pos < packet.len() && steps < 128 {
        steps += 1;
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > packet.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&packet[pos..pos + len]).to_ascii_lowercase();
        labels.push(label);
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    Some(DnsQuestion {
        qname: labels.join("."),
        qtype,
        qclass,
    })
}

pub fn build_empty_noerror_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let end = find_question_end(query).unwrap_or(query.len());
    let mut resp = query[..end].to_vec();
    resp[2] = (query[2] & 0x01) | 0x80;
    resp[3] = 0x80;
    resp[4] = 0;
    resp[5] = 1;
    resp[6..12].fill(0);
    resp
}

pub fn build_nxdomain_response(query: &[u8]) -> Vec<u8> {
    let mut resp = build_empty_noerror_response(query);
    if resp.len() >= 4 {
        resp[3] = 0x83;
    }
    resp
}

pub fn build_a_record_response_ttl(query: &[u8], ip: Ipv4Addr, ttl_secs: u32) -> Option<Vec<u8>> {
    let q_end = find_question_end(query)?;
    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&query[..q_end]);
    resp[2] = (query[2] & 0x01) | 0x80;
    resp[3] = 0x80;
    resp[4] = 0;
    resp[5] = 1;
    resp[6] = 0;
    resp[7] = 1;
    resp[8..12].fill(0);
    let ttl_b = ttl_secs.to_be_bytes();
    resp.extend_from_slice(&[
        0xC0, 0x0C, // Name pointer to offset 12
        0x00, 0x01, // Type A
        0x00, 0x01, // Class IN
        ttl_b[0], ttl_b[1], ttl_b[2], ttl_b[3],
        0x00, 0x04, // RDLENGTH 4
    ]);
    resp.extend_from_slice(&ip.octets());
    Some(resp)
}

pub fn build_aaaa_record_response_ttl(query: &[u8], ip: Ipv6Addr, ttl_secs: u32) -> Option<Vec<u8>> {
    let q_end = find_question_end(query)?;
    let mut resp = Vec::with_capacity(q_end + 28);
    resp.extend_from_slice(&query[..q_end]);
    resp[2] = (query[2] & 0x01) | 0x80;
    resp[3] = 0x80;
    resp[4] = 0;
    resp[5] = 1;
    resp[6] = 0;
    resp[7] = 1;
    resp[8..12].fill(0);
    let ttl_b = ttl_secs.to_be_bytes();
    resp.extend_from_slice(&[
        0xC0, 0x0C, // Name pointer to offset 12
        0x00, 0x1C, // Type AAAA (28)
        0x00, 0x01, // Class IN
        ttl_b[0], ttl_b[1], ttl_b[2], ttl_b[3],
        0x00, 0x10, // RDLENGTH 16
    ]);
    resp.extend_from_slice(&ip.octets());
    Some(resp)
}

/// Builds an instant zero-IP / empty-NOERROR / NXDOMAIN block reply for an ad/tracker/popup domain
/// so Safari & Chrome fail immediately (<1ms) with zero connection hang or DNS suffix retries.
pub fn build_adblock_dns_response(query: &[u8], qtype: u16) -> Vec<u8> {
    match qtype {
        1 => build_a_record_response_ttl(query, Ipv4Addr::UNSPECIFIED, 30)
            .unwrap_or_else(|| build_nxdomain_response(query)),
        28 => build_aaaa_record_response_ttl(query, Ipv6Addr::UNSPECIFIED, 30)
            .unwrap_or_else(|| build_nxdomain_response(query)),
        64 | 65 => build_empty_noerror_response(query),
        _ => build_nxdomain_response(query),
    }
}

fn build_a_record_response(query: &[u8], ip: Ipv4Addr) -> Option<Vec<u8>> {
    build_a_record_response_ttl(query, ip, 60)
}

pub fn is_hardcoded_doh_domain(qname: &str) -> bool {
    let h = qname.to_ascii_lowercase();
    const DOH_HOSTS: &[&str] = &[
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "doh.dns.apple.com",
        "canary.mask.apple-dns.net",
    ];
    DOH_HOSTS
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// Like `is_hardcoded_doh_domain`, but always exempts the user's own configured DoT/DoH upstream SNIs.
pub fn is_hardcoded_doh_domain_for_cfg(qname: &str, dns_cfg: &DnsConfig) -> bool {
    let h = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    for own in [&dns_cfg.dot_sni, &dns_cfg.dot_secondary_sni, &dns_cfg.doh_sni] {
        let o = own.trim().trim_end_matches('.').to_ascii_lowercase();
        if !o.is_empty() && h == o {
            return false;
        }
    }
    is_hardcoded_doh_domain(&h)
}

/// Parses an HTTPS DoH URL into (host, port, path).
pub fn parse_doh_url(url: &str) -> Option<(String, u16, String)> {
    let stripped = url.trim().strip_prefix("https://")?;
    let (authority, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/dns-query"),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let h = &authority[1..end];
        let rest = &authority[end + 1..];
        let p = rest
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(443);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 443)
    };
    let clean_path = if path.is_empty() { "/dns-query" } else { path };
    Some((host, port, clean_path.to_string()))
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_end = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_end]).ok()?.trim();
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16).ok()?;
        pos += rel_end + 2;
        if size == 0 {
            return Some(out);
        }
        if pos + size > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Some(out)
}

/// Extracts DNS wire bytes from an HTTP/1.1 DoH response (supports Content-Length and chunked).
pub fn decode_http_dns_response(raw: &[u8]) -> Option<Vec<u8>> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let status_line = head.lines().next()?;
    let status_code = status_line.split_whitespace().nth(1)?;
    if status_code != "200" {
        return None;
    }
    let body = &raw[sep + 4..];
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let payload = if is_chunked {
        decode_chunked_body(body)?
    } else {
        body.to_vec()
    };
    if payload.len() >= 12 {
        Some(payload)
    } else {
        None
    }
}

#[cfg(feature = "encrypted-dns")]
#[allow(deprecated)]
fn build_rustls_client_config(alpn: Vec<Vec<u8>>) -> Option<Arc<rustls::ClientConfig>> {
    static DOT_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static DOH_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let make = |protos: Vec<Vec<u8>>| -> Option<Arc<rustls::ClientConfig>> {
        init_tls_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        tls_cfg.alpn_protocols = protos;
        Some(Arc::new(tls_cfg))
    };
    if alpn.len() == 1 && alpn[0] == b"dot" {
        if let Some(c) = DOT_CFG.get() {
            return Some(Arc::clone(c));
        }
        let created = make(alpn)?;
        let _ = DOT_CFG.set(Arc::clone(&created));
        return Some(created);
    }
    if alpn.len() == 1 && alpn[0] == b"http/1.1" {
        if let Some(c) = DOH_CFG.get() {
            return Some(Arc::clone(c));
        }
        let created = make(alpn)?;
        let _ = DOH_CFG.set(Arc::clone(&created));
        return Some(created);
    }
    make(alpn)
}

/// Maps well-known public IPv4 DNS resolvers to their native IPv6 equivalents for IPv6-only/NAT64 networks.
pub fn known_v6_dns_for_v4(v4: Ipv4Addr) -> Option<Ipv6Addr> {
    match v4.octets() {
        [1, 1, 1, 1] => "2606:4700:4700::1111".parse().ok(),
        [1, 0, 0, 1] => "2606:4700:4700::1001".parse().ok(),
        [8, 8, 8, 8] => "2001:4860:4860::8888".parse().ok(),
        [8, 8, 4, 4] => "2001:4860:4860::8844".parse().ok(),
        [9, 9, 9, 9] => "2620:fe::fe".parse().ok(),
        [149, 112, 112, 112] => "2620:fe::9".parse().ok(),
        [94, 140, 14, 14] => "2a10:50c0::ad1:ff".parse().ok(),
        [94, 140, 15, 15] => "2a10:50c0::ad2:ff".parse().ok(),
        _ => None,
    }
}

/// Expands a literal IP:port DNS target with native IPv6 and synthesized NAT64 IPv6 candidates when on NAT64.
pub fn expand_dns_targets(addr_str: &str, nat64_prefix: Option<[u8; 12]>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let trimmed = addr_str.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        match sa.ip() {
            IpAddr::V4(v4) => {
                if let Some(prefix) = nat64_prefix {
                    if let Some(v6_native) = known_v6_dns_for_v4(v4) {
                        out.push(SocketAddr::new(IpAddr::V6(v6_native), sa.port()));
                    }
                    let synth = darwin::synthesize_nat64_v6(v4, prefix);
                    let synth_sa = SocketAddr::new(IpAddr::V6(synth), sa.port());
                    if !out.contains(&synth_sa) {
                        out.push(synth_sa);
                    }
                    out.push(sa);
                } else {
                    out.push(sa);
                    if let Some(v6_native) = known_v6_dns_for_v4(v4) {
                        out.push(SocketAddr::new(IpAddr::V6(v6_native), sa.port()));
                    }
                }
            }
            IpAddr::V6(_) => {
                out.push(sa);
            }
        }
    }
    out
}

#[cfg(feature = "encrypted-dns")]
async fn connect_dns_tcp_bound(addr_str: &str, uplink: &str, ipv6_only: bool) -> Option<TcpStream> {
    let nat64_prefix = darwin::cached_nat64_prefix();
    let mut candidates = expand_dns_targets(addr_str, nat64_prefix);
    if candidates.is_empty() {
        if let Ok(addrs) = tokio::net::lookup_host(addr_str).await {
            for a in addrs {
                if !candidates.contains(&a) {
                    candidates.push(a);
                }
            }
        }
    }
    if ipv6_only {
        if let Ok(SocketAddr::V4(sa4)) = addr_str.trim().parse::<SocketAddr>() {
            let synth = darwin::synthesize_nat64_v6(
                *sa4.ip(),
                nat64_prefix.unwrap_or(darwin::WELL_KNOWN_NAT64_PREFIX),
            );
            let synth_sa = SocketAddr::new(IpAddr::V6(synth), sa4.port());
            if !candidates.contains(&synth_sa) {
                candidates.push(synth_sa);
            }
        }
    }
    for target in candidates {
        if ipv6_only && target.is_ipv4() {
            continue;
        }
        let sock = match if target.is_ipv6() {
            TcpSocket::new_v6()
        } else {
            TcpSocket::new_v4()
        } {
            Ok(s) => s,
            Err(_) => continue,
        };
        #[cfg(unix)]
        if !uplink.is_empty() && uplink != "lo0" {
            let _ = darwin::bind_socket_if(sock.as_raw_fd(), target.is_ipv6(), uplink);
        }
        if let Ok(Ok(tcp)) =
            tokio::time::timeout(Duration::from_millis(1600), sock.connect(target)).await
        {
            let _ = tcp.set_nodelay(true);
            return Some(tcp);
        }
    }
    None
}

/// Persistent idle DoT TLS connection pool (up to 4 keep-alive streams per (server, sni), 45s idle TTL).
/// Streams are popped before I/O and pushed back after completion so the lock is never held across `.await`.
#[cfg(feature = "encrypted-dns")]
type DotTlsStream = tokio_rustls::client::TlsStream<TcpStream>;

#[cfg(feature = "encrypted-dns")]
static DOT_POOL: OnceLock<std::sync::Mutex<HashMap<(String, String), Vec<(DotTlsStream, Instant)>>>> =
    OnceLock::new();

#[cfg(feature = "encrypted-dns")]
fn dot_pool() -> &'static std::sync::Mutex<HashMap<(String, String), Vec<(DotTlsStream, Instant)>>> {
    DOT_POOL.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

#[cfg(feature = "encrypted-dns")]
fn pop_pooled_dot(server_addr: &str, sni: &str) -> Option<DotTlsStream> {
    let mut guard = dot_pool().lock().ok()?;
    let list = guard.get_mut(&(server_addr.to_string(), sni.to_string()))?;
    let now = Instant::now();
    while let Some((stream, last_used)) = list.pop() {
        if now.saturating_duration_since(last_used) < Duration::from_secs(45) {
            return Some(stream);
        }
    }
    None
}

#[cfg(feature = "encrypted-dns")]
fn push_pooled_dot(server_addr: &str, sni: &str, stream: DotTlsStream) {
    if let Ok(mut guard) = dot_pool().lock() {
        let entry = guard
            .entry((server_addr.to_string(), sni.to_string()))
            .or_default();
        if entry.len() < 4 {
            entry.push((stream, Instant::now()));
        }
    }
}

#[cfg(feature = "encrypted-dns")]
async fn exchange_dot_on_stream(tls: &mut DotTlsStream, query: &[u8]) -> Option<Vec<u8>> {
    let len_prefix = (query.len() as u16).to_be_bytes();
    tls.write_all(&len_prefix).await.ok()?;
    tls.write_all(query).await.ok()?;
    tls.flush().await.ok()?;

    let mut resp_len_buf = [0u8; 2];
    tls.read_exact(&mut resp_len_buf).await.ok()?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if !(12..=16384).contains(&resp_len) {
        return None;
    }
    let mut resp = vec![0u8; resp_len];
    tls.read_exact(&mut resp).await.ok()?;
    Some(resp)
}

/// RFC 7858 DNS-over-TLS (DoT) using rustls + tokio-rustls + webpki-roots with persistent connection pooling.
#[cfg(feature = "encrypted-dns")]
async fn forward_dot(query: &[u8], server_addr: &str, sni: &str) -> Option<Vec<u8>> {
    if query.len() > u16::MAX as usize || server_addr.trim().is_empty() {
        return None;
    }
    let addr_key = server_addr.trim();
    let server_name_str = if sni.trim().is_empty() {
        addr_key
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(addr_key)
    } else {
        sni.trim()
    };

    // 1. Fast path: reuse an existing pooled keep-alive TLS stream (~15ms vs ~300ms full handshake)
    if let Some(mut pooled) = pop_pooled_dot(addr_key, server_name_str) {
        if let Ok(Some(resp)) =
            tokio::time::timeout(Duration::from_millis(2500), exchange_dot_on_stream(&mut pooled, query)).await
        {
            push_pooled_dot(addr_key, server_name_str, pooled);
            return Some(resp);
        }
        // Stale/closed pooled stream: drop and transparently reconnect below
    }

    // 2. Cold path: open a fresh TCP+TLS 1.3 connection and save it in the pool on success
    let tls_cfg = build_rustls_client_config(vec![b"dot".to_vec()])?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let server_name =
        tokio_rustls::rustls::pki_types::ServerName::try_from(server_name_str.to_string()).ok()?;

    let io_future = async {
        let uplink_if = darwin::cached_uplink_iface();
        let has_uplink = !uplink_if.is_empty() && uplink_if != "lo0";
        let tcp = match connect_dns_tcp_bound(addr_key, &uplink_if, false).await {
            Some(s) => s,
            None => connect_dns_tcp_bound(addr_key, "", has_uplink).await?,
        };
        let mut tls = connector.connect(server_name, tcp).await.ok()?;
        let resp = exchange_dot_on_stream(&mut tls, query).await?;
        Some((tls, resp))
    };

    let (tls, resp) = tokio::time::timeout(Duration::from_millis(3500), io_future)
        .await
        .ok()
        .flatten()?;
    push_pooled_dot(addr_key, server_name_str, tls);
    Some(resp)
}

/// RFC 8484 DNS-over-HTTPS (DoH POST application/dns-message) using rustls + tokio-rustls.
#[cfg(feature = "encrypted-dns")]
async fn forward_doh(query: &[u8], doh_url: &str, doh_sni: &str) -> Option<Vec<u8>> {
    let (host, port, path) = parse_doh_url(doh_url)?;
    let sni = if doh_sni.trim().is_empty() {
        host.as_str()
    } else {
        doh_sni.trim()
    };
    let tls_cfg = build_rustls_client_config(vec![b"http/1.1".to_vec()])?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let server_name =
        tokio_rustls::rustls::pki_types::ServerName::try_from(sni.to_string()).ok()?;
    let dial_addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let io_future = async {
        let uplink_if = darwin::cached_uplink_iface();
        let has_uplink = !uplink_if.is_empty() && uplink_if != "lo0";
        let tcp = match connect_dns_tcp_bound(&dial_addr, &uplink_if, false).await {
            Some(s) => s,
            None => connect_dns_tcp_bound(&dial_addr, "", has_uplink).await?,
        };
        let mut tls = connector.connect(server_name, tcp).await.ok()?;
        let req_head = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {sni}\r\n\
             Accept: application/dns-message\r\n\
             Content-Type: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            query.len()
        );
        tls.write_all(req_head.as_bytes()).await.ok()?;
        tls.write_all(query).await.ok()?;
        tls.flush().await.ok()?;

        let mut raw = Vec::with_capacity(2048);
        let mut chunk = [0u8; 2048];
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > 65536 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        decode_http_dns_response(&raw)
    };

    tokio::time::timeout(Duration::from_millis(4000), io_future)
        .await
        .ok()
        .flatten()
}

#[cfg(not(feature = "encrypted-dns"))]
async fn forward_dot(_query: &[u8], _server_addr: &str, _sni: &str) -> Option<Vec<u8>> {
    None
}

#[cfg(not(feature = "encrypted-dns"))]
async fn forward_doh(_query: &[u8], _doh_url: &str, _doh_sni: &str) -> Option<Vec<u8>> {
    None
}

async fn forward_upstream(query: &[u8], dns_cfg: &DnsConfig) -> Option<Vec<u8>> {
    match dns_cfg.upstream_mode {
        DnsUpstreamMode::Dot => {
            if let Some(r) = forward_dot(query, &dns_cfg.dot_primary, &dns_cfg.dot_sni).await {
                return Some(r);
            }
            if let Some(r) =
                forward_dot(query, &dns_cfg.dot_secondary, &dns_cfg.dot_secondary_sni).await
            {
                return Some(r);
            }
            if let Some(r) = forward_doh(query, &dns_cfg.doh_url, &dns_cfg.doh_sni).await {
                return Some(r);
            }
            if dns_cfg.fallback_to_udp {
                return forward_udp_pair(query, dns_cfg).await;
            }
            None
        }
        DnsUpstreamMode::Doh => {
            if let Some(r) = forward_doh(query, &dns_cfg.doh_url, &dns_cfg.doh_sni).await {
                return Some(r);
            }
            if let Some(r) = forward_dot(query, &dns_cfg.dot_primary, &dns_cfg.dot_sni).await {
                return Some(r);
            }
            if dns_cfg.fallback_to_udp {
                return forward_udp_pair(query, dns_cfg).await;
            }
            None
        }
        DnsUpstreamMode::Udp => forward_udp_pair(query, dns_cfg).await,
    }
}

async fn forward_udp_pair(query: &[u8], dns_cfg: &DnsConfig) -> Option<Vec<u8>> {
    match forward_udp(query, &dns_cfg.upstream_primary).await {
        Some(r) => Some(r),
        None => forward_udp(query, &dns_cfg.upstream_secondary).await,
    }
}

pub async fn run_smart_dns_server(
    bind_addr: String,
    cfg: Arc<RwLock<CellularCurseConfig>>,
) -> Result<(), String> {
    init_tls_provider();
    let socket = UdpSocket::bind(&bind_addr)
        .await
        .map_err(|e| format!("DNS bind {bind_addr} failed: {e}"))?;
    let socket = Arc::new(socket);
    let cache = shared_dns_cache();

    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let query = buf[..len].to_vec();
        let sock_clone = Arc::clone(&socket);
        let cfg_clone = Arc::clone(&cfg);
        let cache_clone = Arc::clone(&cache);

        tokio::spawn(async move {
            let Some(q) = parse_dns_question(&query) else {
                return;
            };
            let cfg_now = cfg_clone.read().await.clone();
            if !cfg_now.dns.enabled {
                if let Some(mut resp) = forward_udp_pair(&query, &cfg_now.dns).await {
                    if resp.len() >= 2 && query.len() >= 2 {
                        resp[0] = query[0];
                        resp[1] = query[1];
                    }
                    let _ = sock_clone.send_to(&resp, peer).await;
                }
                return;
            }

            // Built-in Ad, Tracker & Pop-up/Threat blocking BEFORE cache & upstream
            if cfg_now.adblock.enabled {
                let dev_label = if peer.ip().is_loopback() {
                    "iPhone".to_string()
                } else {
                    peer.ip().to_string()
                };
                if crate::adblock::check_and_record_global(&q.qname, &dev_label, None).is_some() {
                    let resp = build_adblock_dns_response(&query, q.qtype);
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }
            }

            if cfg_now.dns.block_hardcoded_doh && is_hardcoded_doh_domain_for_cfg(&q.qname, &cfg_now.dns) {
                let resp = build_nxdomain_response(&query);
                let _ = sock_clone.send_to(&resp, peer).await;
                return;
            }

            if let Some(rule) = cfg_now.match_rule(&q.qname, "") {
                if rule.blocked {
                    let resp = build_nxdomain_response(&query);
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }
                if q.qtype == 28 && rule.strip_aaaa {
                    let resp = build_empty_noerror_response(&query);
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }
                if q.qtype == 1 {
                    if let Some(ref ip_str) = rule.pinned_ip {
                        if let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() {
                            if let Some(resp) = build_a_record_response(&query, ip) {
                                let _ = sock_clone.send_to(&resp, peer).await;
                                return;
                            }
                        }
                    }
                }
            }

            if cfg_now.proxy.block_metered_updates
                && CellularCurseConfig::is_metered_update_domain(&q.qname)
            {
                let resp = build_nxdomain_response(&query);
                let _ = sock_clone.send_to(&resp, peer).await;
                return;
            }

            let is_client_peer = !peer.ip().is_loopback();

            // Respond to WPAD auto-discovery queries from hotspot clients with the hotspot gateway IPv4
            if is_client_peer
                && q.qtype == 1
                && (q.qname == "wpad" || q.qname == "wpad.local" || q.qname == "wpad.lan")
            {
                let hs_if = if cfg_now.proxy.hotspot_interface.trim().is_empty() {
                    "bridge100"
                } else {
                    cfg_now.proxy.hotspot_interface.trim()
                };
                let gw_ip = darwin::interface_ipv4_addr(hs_if)
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                    .unwrap_or_else(|| Ipv4Addr::new(172, 20, 10, 1));
                if let Some(resp) = build_a_record_response(&query, gw_ip) {
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }
            }

            let nat64_active = darwin::cached_nat64_prefix().is_some();
            let peer_blocks_v6 = cfg_now.ipv6.strip_aaaa_globally
                || (is_client_peer && cfg_now.effective_block_clients_ipv6())
                || (!is_client_peer && cfg_now.effective_block_iphone_ipv6(nat64_active));

            // Block AAAA (28) when IPv6 is disabled, and strip HTTPS/SVCB (65/64) when IPv6 or QUIC is blocked
            // so iPhone Safari/apps cannot bypass AdGuard/utun via ipv6hint, alpn=h3, or ECH.
            if (peer_blocks_v6 && (q.qtype == 28 || q.qtype == 65 || q.qtype == 64))
                || (cfg_now.proxy.block_quic_udp443 && (q.qtype == 65 || q.qtype == 64))
            {
                let resp = build_empty_noerror_response(&query);
                let _ = sock_clone.send_to(&resp, peer).await;
                return;
            }

            // Local CDN DNS: PlayStation/Epic download hosts -> carrier DNS (nearest edge).
            // Runs AFTER adblock / DoH / rules / metered / AAAA-HTTPS stripping above, so the
            // filter order is preserved; only the upstream resolver changes.
            if crate::local_cdn::cfg_matches(&cfg_now, &q.qname) {
                let dns_cfg = cfg_now.dns.clone();
                let qn = q.qname.clone();
                let qt = q.qtype;
                let query_up = query.clone();
                if let Some(mut resp) = crate::local_cdn::resolve_local_or_upstream(&query, &qn, qt, move || async move {
                    forward_upstream(&query_up, &dns_cfg).await
                })
                .await
                {
                    if resp.len() >= 2 && query.len() >= 2 {
                        resp[0] = query[0];
                        resp[1] = query[1];
                    }
                    let _ = sock_clone.send_to(&resp, peer).await;
                }
                return;
            }

            let epoch = DNS_CACHE_EPOCH.load(Ordering::Relaxed);
            let key = (format!("{epoch}:{}", q.qname), q.qtype);
            let mut stale_candidate: Option<Vec<u8>> = None;
            {
                let guard = cache_clone.read().await;
                if let Some(entry) = guard.get(&key) {
                    if Instant::now() < entry.expires_at {
                        let mut resp = entry.response.clone();
                        if resp.len() >= 2 && query.len() >= 2 {
                            resp[0] = query[0];
                            resp[1] = query[1];
                        }
                        let _ = sock_clone.send_to(&resp, peer).await;
                        return;
                    } else if cfg_now.dns.serve_stale {
                        stale_candidate = Some(entry.response.clone());
                    }
                }
            }

            let upstream_resp = forward_upstream(&query, &cfg_now.dns).await;

            if let Some(mut resp) = upstream_resp {
                if resp.len() >= 12 {
                    let rcode = resp[3] & 0x0F;
                    if rcode == 0 || rcode == 3 {
                        let mut w = cache_clone.write().await;
                        if w.len() > 1024 {
                            let now = Instant::now();
                            w.retain(|_, v| now < v.expires_at);
                            if w.len() > 1024 {
                                w.clear();
                            }
                        }
                        let ttl_secs = if rcode == 3 { 15 } else { extract_min_dns_ttl(&resp) };
                        w.insert(
                            key,
                            CacheEntry {
                                response: resp.clone(),
                                expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                            },
                        );
                    }
                    resp[0] = query[0];
                    resp[1] = query[1];
                    let _ = sock_clone.send_to(&resp, peer).await;
                    return;
                }
            }

            if let Some(mut stale) = stale_candidate {
                if stale.len() >= 2 && query.len() >= 2 {
                    stale[0] = query[0];
                    stale[1] = query[1];
                }
                let _ = sock_clone.send_to(&stale, peer).await;
            }
        });
    }
}

async fn forward_udp_once(
    query: &[u8],
    upstream: &str,
    uplink_if: Option<&str>,
    ipv6_only: bool,
) -> Option<Vec<u8>> {
    let nat64_prefix = darwin::cached_nat64_prefix();
    let mut targets = expand_dns_targets(upstream, nat64_prefix);
    if targets.is_empty() {
        if let Ok(addrs) = tokio::net::lookup_host(upstream).await {
            targets.extend(addrs);
        }
    }
    for target in targets {
        if ipv6_only && target.is_ipv4() {
            continue;
        }
        let bind_local = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let Ok(sock) = UdpSocket::bind(bind_local).await else {
            continue;
        };
        #[cfg(unix)]
        if let Some(ifname) = uplink_if {
            if !ifname.is_empty() && ifname != "lo0" {
                let _ = darwin::bind_socket_if(sock.as_raw_fd(), target.is_ipv6(), ifname);
            }
        }
        #[cfg(not(unix))]
        let _ = uplink_if;
        if sock.send_to(query, target).await.is_err() {
            continue;
        }
        let mut resp = vec![0u8; 4096];
        let recv = tokio::time::timeout(Duration::from_millis(1600), sock.recv_from(&mut resp)).await;
        if let Ok(Ok((n, _))) = recv {
            resp.truncate(n);
            return Some(resp);
        }
    }
    None
}

async fn forward_udp(query: &[u8], upstream: &str) -> Option<Vec<u8>> {
    let uplink = darwin::cached_uplink_iface();
    let has_uplink = !uplink.is_empty() && uplink != "lo0";
    if has_uplink {
        if let Some(r) = forward_udp_once(query, upstream, Some(&uplink), false).await {
            return Some(r);
        }
    }
    forward_udp_once(query, upstream, None, has_uplink).await
}


pub fn build_dns_query(host: &str, qtype: u16) -> Option<Vec<u8>> {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(clean.len() + 24);
    pkt.extend_from_slice(&[
        0x4E, 0x50, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Some(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= pkt.len() { Some(pos + 2) } else { None };
        }
        pos += 1 + (len as usize);
        if pos > pkt.len() {
            return None;
        }
    }
    None
}

fn parse_dns_ip_answers_raw(resp: &[u8]) -> (Vec<IpAddr>, bool) {
    let mut ips = Vec::new();
    let mut saw_unspecified = false;
    if resp.len() < 12 {
        return (ips, false);
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return (ips, false);
        };
        if next + 4 > resp.len() {
            return (ips, false);
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, pos) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            ));
            if ip.is_unspecified() {
                saw_unspecified = true;
            } else if !ips.contains(&ip) {
                ips.push(ip);
            }
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[rdata_start..rdata_end]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            if ip.is_unspecified() {
                saw_unspecified = true;
            } else if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        pos = rdata_end;
    }
    (ips, saw_unspecified)
}

#[allow(dead_code)]
fn parse_dns_ip_answers(resp: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if resp.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return ips;
        };
        if next + 4 > resp.len() {
            return ips;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, pos) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            ));
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[rdata_start..rdata_end]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        pos = rdata_end;
    }
    ips
}

/// Resolves a hostname directly against configured upstream DNS (DoT/DoH/UDP),
/// bypassing OS mDNSResponder to prevent proxy/AdGuard deadlocks.
/// Classification of a DNS reply from the user's configured upstream (e.g. AdGuard DoT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectDnsResult {
    /// Upstream returned usable non-unspecified IP addresses.
    Resolved(Vec<IpAddr>),
    /// Upstream intentionally blocked the domain (0.0.0.0 / :: sinkhole or NXDOMAIN).
    /// Callers MUST NOT fall back to Cloudflare 1.1.1.1 or OS lookup_host(), which would unblock ads!
    BlockedByUpstream,
    /// Transport timeout/error or server failure (SERVFAIL/REFUSED/FORMERR).
    Failed,
}

/// Classifies a raw DNS wire response from the user's configured upstream.
pub fn classify_upstream_dns_response(resp: &[u8]) -> DirectDnsResult {
    if resp.len() < 12 {
        return DirectDnsResult::Failed;
    }
    let rcode = resp[3] & 0x0F;
    if rcode == 3 {
        return DirectDnsResult::BlockedByUpstream;
    }
    if rcode != 0 {
        return DirectDnsResult::Failed;
    }
    let (usable, saw_unspecified) = parse_dns_ip_answers_raw(resp);
    if saw_unspecified {
        return DirectDnsResult::BlockedByUpstream;
    }
    if usable.is_empty() {
        DirectDnsResult::Failed
    } else {
        DirectDnsResult::Resolved(usable)
    }
}

/// Returns true iff a DNS response has RCODE=NOERROR (0) and at least one non-unspecified,
/// non-loopback IP answer.
pub fn is_usable_dns_ip_response(resp: &[u8]) -> bool {
    matches!(classify_upstream_dns_response(resp), DirectDnsResult::Resolved(ips) if ips.iter().any(|ip| !ip.is_loopback()))
}

async fn resolve_qtype_cached_checked(host: &str, qt: u16, dns_cfg: &DnsConfig) -> DirectDnsResult {
    let qname = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if qname.is_empty() {
        return DirectDnsResult::Failed;
    }
    let epoch = DNS_CACHE_EPOCH.load(Ordering::Relaxed);
    let key = (format!("{epoch}:{qname}"), qt);
    let cache = shared_dns_cache();
    {
        let guard = cache.read().await;
        if let Some(entry) = guard.get(&key) {
            if Instant::now() < entry.expires_at {
                return classify_upstream_dns_response(&entry.response);
            }
        }
    }
    let Some(query) = build_dns_query(&qname, qt) else {
        return DirectDnsResult::Failed;
    };
    // Strictly respect the user's configured upstream (e.g. AdGuard DoT).
    // forward_upstream() already fails over dot_primary -> dot_secondary -> doh_url -> UDP on transport failure.
    // NEVER fall back to an unconfigured resolver (like 1.1.1.1) when upstream returns 0.0.0.0/::/NXDOMAIN!
    let Some(r) = forward_upstream(&query, dns_cfg).await else {
        return DirectDnsResult::Failed;
    };
    if r.len() >= 12 {
        let rcode = r[3] & 0x0F;
        if rcode == 0 || rcode == 3 {
            let ttl_secs = if rcode == 3 { 15 } else { extract_min_dns_ttl(&r) };
            let mut w = cache.write().await;
            if w.len() > 1024 {
                let now = Instant::now();
                w.retain(|_, v| now < v.expires_at);
                if w.len() > 1024 {
                    w.clear();
                }
            }
            w.insert(
                key,
                CacheEntry {
                    response: r.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                },
            );
        }
    }
    classify_upstream_dns_response(&r)
}

async fn resolve_qtype_cached(host: &str, qt: u16, dns_cfg: &DnsConfig) -> Vec<IpAddr> {
    match resolve_qtype_cached_checked(host, qt, dns_cfg).await {
        DirectDnsResult::Resolved(ips) => ips,
        _ => Vec::new(),
    }
}

/// Resolves a hostname against the user's configured upstream while distinguishing intentional
/// ad-block/filter responses (0.0.0.0 / :: / NXDOMAIN) from transport failures.
pub async fn resolve_host_direct_checked(
    host: &str,
    dns_cfg: &DnsConfig,
    include_v6: bool,
) -> DirectDnsResult {
    if include_v6 {
        let (r4, r6) = tokio::join!(
            resolve_qtype_cached_checked(host, 1, dns_cfg),
            resolve_qtype_cached_checked(host, 28, dns_cfg)
        );
        // If either A or AAAA was explicitly blocked by upstream (0.0.0.0 / :: / NXDOMAIN) and the other has no usable IPs, treat as blocked!
        let mut ips = Vec::new();
        let mut blocked = false;
        for res in [r4, r6] {
            match res {
                DirectDnsResult::Resolved(v) => {
                    for ip in v {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                DirectDnsResult::BlockedByUpstream => blocked = true,
                DirectDnsResult::Failed => {}
            }
        }
        if !ips.is_empty() {
            DirectDnsResult::Resolved(ips)
        } else if blocked {
            DirectDnsResult::BlockedByUpstream
        } else {
            DirectDnsResult::Failed
        }
    } else {
        resolve_qtype_cached_checked(host, 1, dns_cfg).await
    }
}

pub async fn resolve_host_direct(host: &str, dns_cfg: &DnsConfig, include_v6: bool) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if include_v6 {
        let (v4, v6) = tokio::join!(
            resolve_qtype_cached(host, 1, dns_cfg),
            resolve_qtype_cached(host, 28, dns_cfg)
        );
        for ip in v4.into_iter().chain(v6.into_iter()) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    } else {
        for ip in resolve_qtype_cached(host, 1, dns_cfg).await {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_aaaa_query_and_builds_empty_noerror() {
        let pkt: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x1c, 0x00, 0x01,
        ];
        let q = parse_dns_question(&pkt).expect("valid dns query");
        assert_eq!(q.qname, "example.com");
        assert_eq!(q.qtype, 28);
        let resp = build_empty_noerror_response(&pkt);
        assert_eq!(resp[0], 0x12);
        assert_eq!(resp[1], 0x34);
        assert_eq!(resp[2] & 0x80, 0x80);
    }

    #[test]
    fn builds_pinned_a_record_response() {
        let pkt: Vec<u8> = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let resp = build_a_record_response(&pkt, Ipv4Addr::new(1, 2, 3, 4)).expect("a record");
        assert_eq!(resp[0], 0xAB);
        assert_eq!(resp[1], 0xCD);
        assert_eq!(resp[7], 1);
        assert_eq!(&resp[resp.len() - 4..], &[1, 2, 3, 4]);
    }

    #[test]
    fn parses_doh_urls_correctly() {
        assert_eq!(
            parse_doh_url("https://1.1.1.1/dns-query"),
            Some(("1.1.1.1".to_string(), 443, "/dns-query".to_string()))
        );
        assert_eq!(
            parse_doh_url("https://dns.google:8443/resolve"),
            Some(("dns.google".to_string(), 8443, "/resolve".to_string()))
        );
        assert_eq!(
            parse_doh_url("https://[2606:4700:4700::1111]/dns-query"),
            Some((
                "2606:4700:4700::1111".to_string(),
                443,
                "/dns-query".to_string()
            ))
        );
    }

    #[test]
    fn decodes_http_doh_responses_plain_and_chunked() {
        let wire = vec![0xAA; 20];
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n".to_vec();
        raw.extend_from_slice(&wire);
        assert_eq!(decode_http_dns_response(&raw), Some(wire.clone()));

        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n14\r\n".to_vec();
        chunked.extend_from_slice(&wire);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(decode_http_dns_response(&chunked), Some(wire));
    }

    #[cfg(feature = "encrypted-dns")]
    #[test]
    fn builds_rustls_client_config_successfully() {
        let cfg = build_rustls_client_config(vec![b"dot".to_vec()]);
        assert!(cfg.is_some());
    }

    #[test]
    fn expands_dns_targets_with_nat64_and_native_v6() {
        let wkp = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
        let targets = expand_dns_targets("1.1.1.1:853", Some(wkp));
        assert!(targets.len() >= 3);
        assert!(targets[0].is_ipv6());
        assert_eq!(targets[0].ip().to_string(), "2606:4700:4700::1111");
        assert_eq!(targets[1].ip().to_string(), "64:ff9b::101:101");
        assert_eq!(targets[2].ip().to_string(), "1.1.1.1");
    }
}

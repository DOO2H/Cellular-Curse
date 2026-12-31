//! Local CDN DNS: resolve PlayStation / Epic download CDN hostnames through the
//! carrier's own DNS (on the cellular uplink) so the CDN geo-steers to the nearest
//! in-country / ISP-embedded edge instead of the node chosen for the encrypted
//! upstream resolver (e.g. AdGuard DoT).

use crate::config::CellularCurseConfig;
use crate::darwin;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::os::fd::AsRawFd;

pub fn default_local_dns_domains() -> Vec<String> {
    [
        "*.dl.playstation.net",
        "gst.prod.dl.playstation.net",
        "gs2.ww.prod.dl.playstation.net",
        "sgst.prod.dl.playstation.net",
        "gs-sec.ww.np.dl.playstation.net",
        "uef.np.dl.playstation.net",
        "psnobj.prod.dl.playstation.net",
        "tmdb.np.dl.playstation.net",
        "*.sonycoment.loris-e.llnwd.net",
        "*.gs2-ww-prod.psn.akadns.net",
        "*.psn.akadns.net",
        "*.dl.playstation.net.edgesuite.net",
        "download.epicgames.com",
        "download2.epicgames.com",
        "download3.epicgames.com",
        "download4.epicgames.com",
        "fastly-download.epicgames.com",
        "epicgames-download1.akamaized.net",
        "egdownload.fastly-edge.com",
        "*.epicgamescdn.com",
        "cdn1.epicgames.com",
        "cdn2.epicgames.com",
        "cdn.unrealengine.com",
        "cdn1.unrealengine.com",
        "cdn2.unrealengine.com",
        "cdn3.unrealengine.com",
        // Online game services (resolve via carrier DNS for regional matchmaking / game servers)
        "*.playstation.net",
        "*.np.playstation.net",
        "*.sonyentertainmentnetwork.com",
        "*.epicgames.com",
        "*.epicgames.dev",
        "*.fortnite.com",
        "*.ol.epicgames.com",
        "*.activision.com",
        "*.demonware.net",
        "*.ea.com",
        "*.ubi.com",
        "*.ubisoft.com",
        "*.riotgames.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn domain_matches(host: &str, patterns: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    patterns.iter().any(|p| {
        let mut p = p.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(rest) = p.strip_prefix("*.") {
            p = rest.to_string();
        }
        let p = p.trim_start_matches('.').to_string();
        !p.is_empty() && (h == p || h.ends_with(&format!(".{p}")))
    })
}

#[derive(Clone, Debug)]
struct Policy {
    enabled: bool,
    domains: Vec<String>,
}

fn policy() -> &'static RwLock<Policy> {
    static P: OnceLock<RwLock<Policy>> = OnceLock::new();
    P.get_or_init(|| {
        RwLock::new(Policy {
            enabled: true,
            domains: default_local_dns_domains(),
        })
    })
}

pub fn update_policy(cfg: &CellularCurseConfig) {
    if let Ok(mut p) = policy().write() {
        p.enabled = cfg.dns.local_cdn_dns_enabled;
        p.domains = cfg.dns.local_dns_domains.clone();
    }
}

pub fn is_local_cdn_domain(host: &str) -> bool {
    let Ok(p) = policy().read() else { return false };
    p.enabled && domain_matches(host, &p.domains)
}

pub fn cfg_matches(cfg: &CellularCurseConfig, host: &str) -> bool {
    cfg.dns.local_cdn_dns_enabled && domain_matches(host, &cfg.dns.local_dns_domains)
}

static LOCAL_RESOLVED: AtomicU64 = AtomicU64::new(0);
static FALLBACK_UPSTREAM: AtomicU64 = AtomicU64::new(0);
static DIRECT_EDGE_CONNECTS: AtomicU64 = AtomicU64::new(0);
static DISCOVERY_STARTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct CarrierDnsState {
    pub servers: Vec<String>,
    pub source: String,
    pub uplink_iface: String,
    pub uplink_ipv4: String,
    pub updated_unix: u64,
}

fn carrier_state() -> &'static RwLock<CarrierDnsState> {
    static S: OnceLock<RwLock<CarrierDnsState>> = OnceLock::new();
    S.get_or_init(|| RwLock::new(CarrierDnsState::default()))
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct LocalCdnStatus {
    pub enabled: bool,
    pub domains_count: usize,
    pub carrier_dns_servers: Vec<String>,
    pub carrier_dns_source: String,
    pub uplink_iface: String,
    pub uplink_ipv4: String,
    pub local_resolved_queries: u64,
    pub fallback_upstream_queries: u64,
    pub direct_edge_connects: u64,
}

pub fn status_snapshot() -> LocalCdnStatus {
    let (enabled, domains_count) = policy()
        .read()
        .map(|p| (p.enabled, p.domains.len()))
        .unwrap_or((false, 0));
    let st = carrier_state().read().map(|s| s.clone()).unwrap_or_default();
    LocalCdnStatus {
        enabled,
        domains_count,
        carrier_dns_servers: st.servers,
        carrier_dns_source: if st.source.is_empty() { "not_discovered_yet".into() } else { st.source },
        uplink_iface: st.uplink_iface,
        uplink_ipv4: st.uplink_ipv4,
        local_resolved_queries: LOCAL_RESOLVED.load(Ordering::Relaxed),
        fallback_upstream_queries: FALLBACK_UPSTREAM.load(Ordering::Relaxed),
        direct_edge_connects: DIRECT_EDGE_CONNECTS.load(Ordering::Relaxed),
    }
}

pub fn note_direct_edge_connect() {
    DIRECT_EDGE_CONNECTS.fetch_add(1, Ordering::Relaxed);
}

fn is_bad_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || v4 == Ipv4Addr::new(172, 20, 10, 1)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn parse_server_token(tok: &str) -> Option<SocketAddr> {
    let t = tok.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(sa) = t.parse::<SocketAddr>() {
        return if is_bad_dns_ip(sa.ip()) { None } else { Some(sa) };
    }
    let clean = t.split('%').next().unwrap_or(t);
    clean
        .parse::<IpAddr>()
        .ok()
        .filter(|ip| !is_bad_dns_ip(*ip))
        .map(|ip| SocketAddr::new(ip, 53))
}

fn discover_once() -> CarrierDnsState {
    let uplink = darwin::cached_uplink_iface();
    let uplink_v4 = darwin::interface_ipv4_addr(&uplink).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut st = CarrierDnsState {
        uplink_iface: uplink.clone(),
        uplink_ipv4: uplink_v4,
        updated_unix: now,
        ..Default::default()
    };

    if let Ok(env) = std::env::var("CELLULAR_CURSE_CARRIER_DNS") {
        let servers: Vec<String> = env
            .split(',')
            .filter_map(parse_server_token)
            .map(|s| s.to_string())
            .collect();
        if !servers.is_empty() {
            st.servers = servers;
            st.source = "env_override".into();
            return st;
        }
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        let text = darwin::sc_copy_dns_servers_text();
        let mut preferred = Vec::new();
        let mut cellular = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 3 {
                continue;
            }
            let Some(sa) = parse_server_token(parts[2]) else { continue };
            let ifname = parts[1].trim();
            let s = sa.to_string();
            if !uplink.is_empty() && ifname == uplink {
                if !preferred.contains(&s) {
                    preferred.push(s);
                }
            } else if ifname.starts_with("pdp_ip") && !cellular.contains(&s) {
                cellular.push(s);
            }
        }
        if !preferred.is_empty() {
            st.servers = preferred;
            st.source = format!("scdynamicstore:{uplink}");
            return st;
        }
        if !cellular.is_empty() {
            st.servers = cellular;
            st.source = "scdynamicstore:pdp_ip".into();
            return st;
        }
    }

    if let Ok(rc) = std::fs::read_to_string("/etc/resolv.conf") {
        let mut servers = Vec::new();
        for line in rc.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("nameserver") {
                if let Some(sa) = rest.split_whitespace().next().and_then(parse_server_token) {
                    let s = sa.to_string();
                    if !servers.contains(&s) {
                        servers.push(s);
                    }
                }
            }
        }
        if !servers.is_empty() {
            st.servers = servers;
            st.source = "resolv.conf".into();
            return st;
        }
    }

    st.source = "none_found_fallback_upstream".into();
    st
}

pub fn refresh_carrier_dns() -> CarrierDnsState {
    let st = discover_once();
    if let Ok(mut g) = carrier_state().write() {
        *g = st.clone();
    }
    st
}

pub fn current_carrier_dns() -> CarrierDnsState {
    let st = carrier_state().read().map(|s| s.clone()).unwrap_or_default();
    if st.updated_unix == 0 {
        return refresh_carrier_dns();
    }
    st
}

pub fn start_discovery_task() {
    if DISCOVERY_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    refresh_carrier_dns();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let _ = tokio::task::spawn_blocking(refresh_carrier_dns).await;
        }
    });
}

struct CacheEntry {
    response: Vec<u8>,
    expires: Instant,
}

fn cache() -> &'static RwLock<std::collections::HashMap<(String, u16), CacheEntry>> {
    static C: OnceLock<RwLock<std::collections::HashMap<(String, u16), CacheEntry>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(std::collections::HashMap::new()))
}

async fn query_server(query: &[u8], server: SocketAddr, uplink: &str) -> Option<Vec<u8>> {
    let bind_local = if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = tokio::net::UdpSocket::bind(bind_local).await.ok()?;
    #[cfg(unix)]
    if !uplink.is_empty() && uplink != "lo0" && uplink != "auto" {
        let _ = darwin::bind_socket_if(sock.as_raw_fd(), server.is_ipv6(), uplink);
    }
    #[cfg(not(unix))]
    let _ = uplink;
    sock.send_to(query, server).await.ok()?;
    let mut resp = vec![0u8; 4096];
    let (n, from) = tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut resp))
        .await
        .ok()?
        .ok()?;
    if from.ip() != server.ip() || n < 12 {
        return None;
    }
    if query.len() >= 2 && (resp[0] != query[0] || resp[1] != query[1]) {
        return None;
    }
    resp.truncate(n);
    Some(resp)
}

pub async fn forward_to_carrier(query: &[u8]) -> Option<Vec<u8>> {
    let st = current_carrier_dns();
    if st.servers.is_empty() {
        return None;
    }
    let uplink = if st.uplink_iface.is_empty() {
        darwin::cached_uplink_iface()
    } else {
        st.uplink_iface.clone()
    };
    let mut servers: Vec<SocketAddr> = st.servers.iter().filter_map(|s| s.parse().ok()).collect();
    servers.sort_by_key(|s| if s.is_ipv4() { 0 } else { 1 });
    for srv in servers {
        if let Some(r) = query_server(query, srv, &uplink).await {
            let rcode = r[3] & 0x0f;
            if rcode == 0 || rcode == 3 {
                return Some(r);
            }
        }
    }
    None
}

pub async fn resolve_local_or_upstream<F, Fut>(
    query: &[u8],
    qname: &str,
    qtype: u16,
    upstream: F,
) -> Option<Vec<u8>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let key = (qname.trim_end_matches('.').to_ascii_lowercase(), qtype);
    if let Ok(c) = cache().read() {
        if let Some(e) = c.get(&key) {
            if Instant::now() < e.expires {
                LOCAL_RESOLVED.fetch_add(1, Ordering::Relaxed);
                let mut r = e.response.clone();
                if r.len() >= 2 && query.len() >= 2 {
                    r[0] = query[0];
                    r[1] = query[1];
                }
                return Some(r);
            }
        }
    }
    if let Some(resp) = forward_to_carrier(query).await {
        LOCAL_RESOLVED.fetch_add(1, Ordering::Relaxed);
        let ttl = crate::dns::extract_min_dns_ttl(&resp).clamp(15, 600);
        if let Ok(mut c) = cache().write() {
            if c.len() > 512 {
                let now = Instant::now();
                c.retain(|_, v| now < v.expires);
            }
            c.insert(
                key,
                CacheEntry {
                    response: resp.clone(),
                    expires: Instant::now() + Duration::from_secs(ttl),
                },
            );
        }
        return Some(resp);
    }
    FALLBACK_UPSTREAM.fetch_add(1, Ordering::Relaxed);
    upstream().await
}

pub async fn resolve_a_via_carrier(host: &str) -> Vec<IpAddr> {
    let Some(q) = crate::dns::build_dns_query(host, 1) else {
        return Vec::new();
    };
    let Some(resp) = forward_to_carrier(&q).await else {
        return Vec::new();
    };
    parse_a_records(&resp).into_iter().map(IpAddr::V4).collect()
}

pub fn parse_a_records(d: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if d.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([d[4], d[5]]) as usize;
    let an = u16::from_be_bytes([d[6], d[7]]) as usize;
    let mut i = 12usize;
    let skip_name = |d: &[u8], mut i: usize| -> Option<usize> {
        loop {
            let b = *d.get(i)?;
            if b & 0xc0 == 0xc0 {
                return Some(i + 2);
            }
            if b == 0 {
                return Some(i + 1);
            }
            i += 1 + b as usize;
        }
    };
    for _ in 0..qd {
        i = match skip_name(d, i) {
            Some(n) => n + 4,
            None => return out,
        };
    }
    for _ in 0..an {
        i = match skip_name(d, i) {
            Some(n) => n,
            None => return out,
        };
        if i + 10 > d.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([d[i], d[i + 1]]);
        let rdlen = u16::from_be_bytes([d[i + 8], d[i + 9]]) as usize;
        i += 10;
        if i + rdlen > d.len() {
            return out;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(d[i], d[i + 1], d[i + 2], d[i + 3]));
        }
        i += rdlen;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_list_matches_playstation_and_epic_download_hosts() {
        let d = default_local_dns_domains();
        for h in [
            "gst.prod.dl.playstation.net",
            "gs2.ww.prod.dl.playstation.net",
            "sgst.prod.dl.playstation.net.",
            "GS-SEC.ww.np.dl.playstation.net",
            "uef.np.dl.playstation.net",
            "gs2.sonycoment.loris-e.llnwd.net",
            "download.epicgames.com",
            "fastly-download.epicgames.com",
            "epicgames-download1.akamaized.net",
            "download4.epicgames.com",
        ] {
            assert!(domain_matches(h, &d), "{h} should match");
        }
        for h in ["example.com", "dl.playstation.net.evil.com", "notepicgames.com"] {
            assert!(!domain_matches(h, &d), "{h} should NOT match");
        }
        for h in [
            "auth.api.sonyentertainmentnetwork.com",
            "ps5.np.playstation.net",
            "fngw-mcp-gc-livefn.ol.epicgames.com",
            "prod.demonware.net",
            "accounts.ea.com",
            "public-ubiservices.ubi.com",
            "riotgames.com",
            "www.activision.com",
            "ubisoft.com",
            "fortnite.com",
        ] {
            assert!(domain_matches(h, &d), "{h} should match");
        }
    }

    #[test]
    fn bad_dns_servers_are_rejected() {
        assert!(parse_server_token("127.0.0.1").is_none());
        assert!(parse_server_token("198.18.0.1").is_none());
        assert!(parse_server_token("::1").is_none());
        assert_eq!(parse_server_token("10.20.30.40").unwrap().to_string(), "10.20.30.40:53");
        assert_eq!(parse_server_token("10.20.30.40:5353").unwrap().port(), 5353);
    }
}

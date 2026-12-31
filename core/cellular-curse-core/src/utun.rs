use crate::config::{detect_jbroot, CellularCurseConfig, UtunConfig};
use crate::darwin;
use crate::state::UtunStatus;
use crate::tcp_stack::{adaptive_tcp_buf_sizes, SmolTcpFlow, SmolTcpHealthGuard};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use std::os::fd::FromRawFd;
use std::fs::{self, OpenOptions};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DARWIN_AF_INET: u32 = 2;
pub const DARWIN_AF_INET6: u32 = 30;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const UDP_SESSION_IDLE_SECS: u64 = 240;
const TCP_SESSION_IDLE_SECS: u64 = 75;
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_UDP_ALLOWED_PEERS: usize = 512;
const MAX_UDP_RECV_PER_TICK: usize = 64;
const MAX_TCP_SESSIONS: usize = 1024;
const TCP_MAX_SEG_PAYLOAD: usize = 1340;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

pub static HOTSPOT_SNI_PORTS_READY: AtomicBool = AtomicBool::new(false);

fn should_redirect_hotspot_sni(
    qname: &str,
    bypass_domains: &[String],
    allow_domains: &[String],
) -> bool {
    let h = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || !h.contains('.') || h.ends_with(".local") || h.ends_with(".arpa") {
        return false;
    }
    const ALWAYS_DIRECT: &[&str] = &[
        "push.apple.com",
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "msftconnecttest.com",
        "time.apple.com",
        "time.android.com",
        "pool.ntp.org",
    ];
    if ALWAYS_DIRECT
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
    {
        return false;
    }
    if bypass_domains.iter().any(|d| {
        let dl = d.to_ascii_lowercase();
        h == dl || h.ends_with(&format!(".{dl}"))
    }) {
        return false;
    }
    if allow_domains.is_empty() {
        true
    } else {
        allow_domains.iter().any(|d| {
            let dl = d.to_ascii_lowercase();
            h == dl || h.ends_with(&format!(".{dl}"))
        })
    }
}

#[derive(Debug, Default)]
pub struct UtunMetrics {
    pub active: AtomicBool,
    pub packets_rx: AtomicU64,
    pub packets_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub dns_intercepted: AtomicU64,
    pub icmp_replied: AtomicU64,
    pub ipv6_dropped: AtomicU64,
    pub udp_sessions: AtomicUsize,
    pub tcp_sessions: AtomicUsize,
    pub smoltcp_sessions: AtomicUsize,
    pub hotspot_router_active: AtomicBool,
    pub hotspot_packets_rx: AtomicU64,
    pub hotspot_packets_tx: AtomicU64,
    pub hotspot_clients_learned: AtomicUsize,
    pub ip_forwarding_disabled: AtomicBool,
    pub panics_recovered: AtomicU64,
    pub dns_v4_gw_armed: AtomicBool,
    pub dns_v6_ll_armed: AtomicBool,
    pub dns_v4_sink_armed: AtomicBool,
    pub dns_v6_sink_armed: AtomicBool,
    pub utun_v6_dns_routes: AtomicUsize,
    pub max_pkt_us_1m: AtomicU64,
}

impl UtunMetrics {
    #[allow(clippy::too_many_arguments)]
    pub fn snapshot(
        &self,
        ifname: &str,
        tunnel_ip: &str,
        peer_ip: &str,
        mtu: u16,
        uplink_iface: &str,
        routes_installed: bool,
        last_error: &str,
    ) -> UtunStatus {
        UtunStatus {
            active: self.active.load(Ordering::Relaxed),
            ifname: ifname.to_string(),
            tunnel_ip: tunnel_ip.to_string(),
            peer_ip: peer_ip.to_string(),
            mtu,
            uplink_iface: uplink_iface.to_string(),
            routes_installed,
            packets_rx: self.packets_rx.load(Ordering::Relaxed),
            packets_tx: self.packets_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            dns_intercepted: self.dns_intercepted.load(Ordering::Relaxed),
            icmp_replied: self.icmp_replied.load(Ordering::Relaxed),
            ipv6_dropped: self.ipv6_dropped.load(Ordering::Relaxed),
            udp_sessions: self.udp_sessions.load(Ordering::Relaxed),
            tcp_sessions: self.tcp_sessions.load(Ordering::Relaxed),
            smoltcp_sessions: self.smoltcp_sessions.load(Ordering::Relaxed),
            hotspot_router_active: self.hotspot_router_active.load(Ordering::Relaxed),
            hotspot_packets_rx: self.hotspot_packets_rx.load(Ordering::Relaxed),
            hotspot_packets_tx: self.hotspot_packets_tx.load(Ordering::Relaxed),
            hotspot_clients_learned: self.hotspot_clients_learned.load(Ordering::Relaxed),
            ip_forwarding_disabled: self.ip_forwarding_disabled.load(Ordering::Relaxed),
            panics_recovered: self.panics_recovered.load(Ordering::Relaxed),
            dns_v4_gw_armed: self.dns_v4_gw_armed.load(Ordering::Relaxed),
            dns_v6_ll_armed: self.dns_v6_ll_armed.load(Ordering::Relaxed),
            dns_v4_sink_armed: self.dns_v4_sink_armed.load(Ordering::Relaxed),
            dns_v6_sink_armed: self.dns_v6_sink_armed.load(Ordering::Relaxed),
            utun_v6_dns_routes: self.utun_v6_dns_routes.load(Ordering::Relaxed),
            rss_kb: darwin::process_rss_kb(),
            max_pkt_us_1m: self.max_pkt_us_1m.load(Ordering::Relaxed),
            last_error: last_error.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtunFingerprint {
    pub enabled: bool,
    pub tunnel_ip: String,
    pub peer_ip: String,
    pub mtu: u16,
    pub capture_default_route: bool,
    pub intercept_dns: bool,
    pub relay_udp: bool,
    pub drop_ipv6_in_tunnel: bool,
    pub uplink_iface: String,
    pub dns_port: u16,
    pub socks5_port: u16,
    pub block_quic: bool,
    pub hotspot_iface: String,
    pub hotspot_cidr: String,
    pub hotspot_router_enabled: bool,
    pub hotspot_smoltcp_enabled: bool,
    pub utun_smoltcp_enabled: bool,
    pub hotspot_sni_proxy_enabled: bool,
    pub hotspot_sni_domains: Vec<String>,
    pub bypass_domains: Vec<String>,
    pub client_isolation: bool,
    pub effective_mss: u16,
    pub clients_ttl: Option<u8>,
    pub iphone_ttl: Option<u8>,
    pub block_clients_ipv6: bool,
    pub antidpi_clients_enabled: bool,
}

impl UtunFingerprint {
    pub fn from_cfg(cfg: &CellularCurseConfig, uplink_iface: &str) -> Self {
        let hs_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
            "bridge100".to_string()
        } else {
            cfg.proxy.hotspot_interface.trim().to_string()
        };
        let hs_cidr = darwin::interface_ipv4_cidr(&hs_if)
            .map(|(gw, cidr)| format!("{gw}|{cidr}"))
            .or_else(|| darwin::interface_ipv4_addr(&hs_if))
            .unwrap_or_default();
        Self {
            enabled: cfg.utun.enabled && !cfg.safe_standby,
            tunnel_ip: cfg.utun.tunnel_ip.clone(),
            peer_ip: cfg.utun.peer_ip.clone(),
            mtu: cfg.utun.mtu,
            capture_default_route: cfg.utun.capture_default_route,
            intercept_dns: cfg.utun.intercept_dns,
            relay_udp: cfg.utun.relay_udp,
            drop_ipv6_in_tunnel: cfg.utun.drop_ipv6_in_tunnel,
            uplink_iface: uplink_iface.to_string(),
            dns_port: cfg.dns.listen_port,
            socks5_port: cfg.proxy.socks5_port,
            block_quic: cfg.proxy.block_quic_udp443,
            hotspot_iface: hs_if,
            hotspot_cidr: hs_cidr,
            hotspot_router_enabled: cfg.utun.hotspot_router_enabled,
            hotspot_smoltcp_enabled: cfg.utun.hotspot_smoltcp_enabled,
            utun_smoltcp_enabled: cfg.utun.utun_smoltcp_enabled,
            hotspot_sni_proxy_enabled: cfg.proxy.hotspot_sni_proxy_enabled,
            hotspot_sni_domains: cfg.proxy.hotspot_sni_domains.clone(),
            bypass_domains: cfg.bypass_domains.clone(),
            client_isolation: cfg.proxy.client_isolation,
            effective_mss: compute_effective_mss(cfg.utun.mtu, &cfg.obfuscation),
            clients_ttl: if cfg.ttl.custom_clients_ttl_enabled { Some(cfg.ttl.clients_ttl) } else { None },
            iphone_ttl: if cfg.ttl.custom_iphone_ttl_enabled { Some(cfg.ttl.iphone_ttl) } else { None },
            block_clients_ipv6: cfg.effective_block_clients_ipv6(),
            antidpi_clients_enabled: cfg.antidpi.enabled_clients,
        }
    }
}

pub struct UtunHandle {
    pub ifname: String,
    pub tunnel_ip: String,
    pub peer_ip: String,
    pub mtu: u16,
    pub uplink_iface: String,
    pub routes_installed: bool,
    pub fingerprint: UtunFingerprint,
    pub metrics: Arc<UtunMetrics>,
    stop_flag: Arc<AtomicBool>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl UtunHandle {
    pub fn status(&self) -> UtunStatus {
        self.metrics.snapshot(
            &self.ifname,
            &self.tunnel_ip,
            &self.peer_ip,
            self.mtu,
            &self.uplink_iface,
            self.routes_installed,
            "",
        )
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(jh) = self.join_handle.take() {
            let _ = jh.join();
        }
        self.metrics.active.store(false, Ordering::SeqCst);
    }
}

impl Drop for UtunHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

const FORWARDING_FLAG_PRIMARY: &str = "/var/run/cellular-curse-forwarding-disabled.flag";
const FORWARDING_FLAG_FALLBACK: &str = "/tmp/cellular-curse-forwarding-disabled.flag";

/// Compute effective TCP MSS for tunnel and hotspot router flows.
/// Preserves the exact default phone MSS (1340) when mtu == 1420 and obfuscation MSS clamp is off,
/// while clamping safely when mtu is lowered or obfuscation.tcp_mss_clamp is enabled.
pub fn compute_effective_mss(utun_mtu: u16, obf: &crate::obfuscation::ObfuscationConfig) -> u16 {
    let mtu_mss = utun_mtu.clamp(576, 1500).saturating_sub(40).max(536);
    let mut mss = mtu_mss.min(TCP_MAX_SEG_PAYLOAD as u16);
    if obf.enabled && obf.tcp_mss_clamp > 0 {
        let obf_mss = crate::obfuscation::recommended_mss(obf.tcp_mss_clamp, false) as u16;
        mss = mss.min(obf_mss);
    }
    mss.clamp(536, 1460)
}

/// Compute Ethernet MTU for hotspot bridge100 TCP flows:
/// full 1500 MTU (1460 MSS) when no obfuscation MSS clamp is configured.
pub fn compute_hotspot_mtu(obf: &crate::obfuscation::ObfuscationConfig) -> u16 {
    if obf.enabled && obf.tcp_mss_clamp > 0 {
        let obf_mss = crate::obfuscation::recommended_mss(obf.tcp_mss_clamp, false) as u16;
        obf_mss.saturating_add(40).clamp(576, 1500)
    } else {
        1500
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Subnet {
    pub network: u32,
    pub mask: u32,
    pub gateway: Ipv4Addr,
}

impl Ipv4Subnet {
    pub fn parse_cidr(cidr: &str, gateway: Ipv4Addr) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
        let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
        let prefix: u32 = prefix_str.trim().parse().ok()?;
        if prefix > 30 {
            return None;
        }
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        let network = u32::from(ip) & mask;
        Some(Self {
            network,
            mask,
            gateway,
        })
    }

    pub fn from_gateway_default(gateway: Ipv4Addr) -> Self {
        let mask = !0u32 << 4; // /28 (standard iOS Personal Hotspot bridge100)
        let network = u32::from(gateway) & mask;
        Self {
            network,
            mask,
            gateway,
        }
    }

    /// Returns true if `ip` is a valid hotspot client host inside this subnet
    /// (not the gateway, not the network address, not the broadcast address).
    pub fn contains_client(&self, ip: Ipv4Addr) -> bool {
        if ip == self.gateway {
            return false;
        }
        let v = u32::from(ip);
        if (v & self.mask) != self.network {
            return false;
        }
        let broadcast = self.network | !self.mask;
        v != self.network && v != broadcast
    }
}

fn write_flag_file_sync(path: &str) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    let body = format!("pid={}\n", std::process::id());
    f.write_all(body.as_bytes())
        .map_err(|e| format!("write {path}: {e}"))?;
    f.sync_all().map_err(|e| format!("sync {path}: {e}"))?;
    Ok(())
}

/// Startup dead-man's switch recovery: if a previous daemon crashed/was SIGKILLed while
/// `net.inet.ip.forwarding` was disabled for Path-2, restore `net.inet.ip.forwarding=1`
/// and remove the dirty flag file. Returns true if recovery was performed.
pub fn recover_forwarding_if_dirty() -> bool {
    recover_forwarding_if_dirty_paths(&[FORWARDING_FLAG_PRIMARY, FORWARDING_FLAG_FALLBACK])
}

/// Returns true if a hotspot client DNS query type should be stripped synchronously
/// (AAAA=28, SVCB=64, HTTPS=65) so hotspot clients do not bypass the IPv4 Path-2 router
/// via IPv6 or HTTPS-RR QUIC hints. Never affects the iPhone's own utun DNS path.
pub fn should_strip_hotspot_dns_qtype(
    qtype: u16,
    hotspot_router_active: bool,
    block_clients_ipv6: bool,
) -> bool {
    (hotspot_router_active || block_clients_ipv6) && matches!(qtype, 28 | 64 | 65)
}

/// Returns true if UDP/443 (QUIC) should be rejected with ICMP Port Unreachable so browsers
/// fall back cleanly to TCP/443 TLS. Phone (utun) behavior is strictly unchanged (`block_quic`);
/// hotspot clients also block QUIC whenever `antidpi_clients_enabled` is true so Anti-DPI applies.
pub fn should_block_quic_for_origin(
    is_hotspot_client: bool,
    block_quic: bool,
    antidpi_clients_enabled: bool,
) -> bool {
    if is_hotspot_client {
        block_quic || antidpi_clients_enabled
    } else {
        block_quic
    }
}

fn recover_forwarding_if_dirty_paths(paths: &[&str]) -> bool {
    let mut recovered = false;
    for p in paths {
        if Path::new(p).exists() {
            let _ = darwin::sysctl_set_i32("net.inet.ip.forwarding", 1);
            let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 1);
            let _ = fs::remove_file(p);
            recovered = true;
        }
    }
    recovered
}

fn disable_ip_forwarding_safely(hotspot_if: &str) -> Result<String, String> {
    let flag_path = if write_flag_file_sync(FORWARDING_FLAG_PRIMARY).is_ok() {
        FORWARDING_FLAG_PRIMARY.to_string()
    } else if write_flag_file_sync(FORWARDING_FLAG_FALLBACK).is_ok() {
        FORWARDING_FLAG_FALLBACK.to_string()
    } else {
        return Err("تعذر حفظ ملف حالة ip.forwarding على القرص — تفعيل وضع fail-open".to_string());
    };

    if let Err(err) = darwin::sysctl_set_i32("net.inet.ip.forwarding", 0) {
        let _ = fs::remove_file(&flag_path);
        return Err(format!(
            "تعذر تعطيل net.inet.ip.forwarding (errno={err}) — تفعيل وضع fail-open"
        ));
    }
    // Also disable IPv6 kernel forwarding + bridge100 ND6 so hotspot clients cannot bypass
    // the IPv4 Path-2 userspace router over IPv6 (does not affect iPhone's own pdp_ip0 IPv6).
    let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 0);
    if !hotspot_if.is_empty() && hotspot_if != "lo0" {
        let _ = darwin::set_iface_ipv6_disabled(hotspot_if, true);
    }
    Ok(flag_path)
}

fn restore_ip_forwarding(flag_path: &Option<String>, hotspot_if: &str, restore_clients_v6: bool) {
    if let Some(p) = flag_path {
        let _ = darwin::sysctl_set_i32("net.inet.ip.forwarding", 1);
        if restore_clients_v6 {
            let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 1);
            if !hotspot_if.is_empty() && hotspot_if != "lo0" {
                let _ = darwin::set_iface_ipv6_disabled(hotspot_if, false);
            }
        }
        let _ = fs::remove_file(p);
    }
    let _ = fs::remove_file(FORWARDING_FLAG_PRIMARY);
    let _ = fs::remove_file(FORWARDING_FLAG_FALLBACK);
}

struct TunnelResourceGuard {
    fd: i32,
    bpf_fd: i32,
    gw_dns_sink_fd: i32,
    gw_dns_sink_v6_fd: i32,
    ifname: String,
    hotspot_if: String,
    restore_clients_v6: bool,
    routes_installed: bool,
    v6_dns_routes: Vec<Ipv6Addr>,
    forwarding_flag_path: Option<String>,
}

impl Drop for TunnelResourceGuard {
    fn drop(&mut self) {
        restore_ip_forwarding(
            &self.forwarding_flag_path,
            &self.hotspot_if,
            self.restore_clients_v6,
        );
        if self.gw_dns_sink_v6_fd >= 0 {
            darwin::close_fd(self.gw_dns_sink_v6_fd);
            self.gw_dns_sink_v6_fd = -1;
        }
        if self.gw_dns_sink_fd >= 0 {
            darwin::close_fd(self.gw_dns_sink_fd);
            self.gw_dns_sink_fd = -1;
        }
        if self.bpf_fd >= 0 {
            darwin::close_fd(self.bpf_fd);
            self.bpf_fd = -1;
        }
        if self.routes_installed {
            teardown_split_routes(&self.ifname, &self.v6_dns_routes);
        }
        teardown_utun_interface(&self.ifname);
        if self.fd >= 0 {
            darwin::close_fd(self.fd);
            self.fd = -1;
        }
    }
}

fn find_sys_bin(name: &str) -> Option<String> {
    let jb = detect_jbroot();
    let candidates = [
        format!("/sbin/{name}"),
        format!("/usr/sbin/{name}"),
        format!("{jb}/sbin/{name}"),
        format!("{jb}/usr/sbin/{name}"),
        format!("/var/jb/sbin/{name}"),
        format!("/var/jb/usr/sbin/{name}"),
    ];
    for c in candidates {
        if Path::new(&c).exists() {
            return Some(c);
        }
    }
    None
}

fn configure_utun_interface(ifname: &str, cfg: &UtunConfig) -> Result<(), String> {
    let ifconfig = find_sys_bin("ifconfig")
        .ok_or_else(|| "لم يتم العثور على أداة ifconfig لتهيئة واجهة utun".to_string())?;
    let mtu_str = cfg.mtu.to_string();
    let out = Command::new(&ifconfig)
        .args([
            ifname,
            "inet",
            cfg.tunnel_ip.trim(),
            cfg.peer_ip.trim(),
            "mtu",
            &mtu_str,
            "up",
        ])
        .output()
        .map_err(|e| format!("فشل تشغيل ifconfig: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("فشل تهيئة {ifname} عبر ifconfig: {stderr}"));
    }
    // Best-effort ULA IPv6 address on utun so /128 carrier IPv6 DNS host routes can enter utun
    let _ = Command::new(&ifconfig)
        .args([ifname, "inet6", "fd00:cc:18::1", "prefixlen", "128", "alias"])
        .output();
    Ok(())
}

/// Parses IPv6 nameserver addresses from `/etc/resolv.conf` or `scutil --dns` output,
/// filtering out loopback (`::1`), link-local (`fe80::/10`), unspecified (`::`),
/// and any addresses in `exclude` (such as the user's configured AdGuard/Cloudflare DoT IPv6).
pub fn parse_ipv6_dns_servers_from_text(text: &str, exclude: &[Ipv6Addr]) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let candidate = if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let r = rest.trim_start();
            // Handle both "nameserver 2001:..." (/etc/resolv.conf) and "nameserver[0] : 2001:..." (scutil --dns)
            if let Some(after_colon) = r.find(" : ").map(|i| &r[i + 3..]) {
                after_colon.split_whitespace().next()
            } else {
                r.split_whitespace().next()
            }
        } else {
            None
        };
        let Some(raw) = candidate else { continue };
        let clean = raw.split('%').next().unwrap_or(raw).trim();
        if let Ok(ip) = clean.parse::<Ipv6Addr>() {
            let seg0 = ip.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            if !ip.is_unspecified()
                && !ip.is_loopback()
                && !is_link_local
                && !exclude.contains(&ip)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

fn discover_carrier_ipv6_dns_servers(dns_cfg: &crate::config::DnsConfig) -> Vec<Ipv6Addr> {
    let mut exclude = Vec::new();
    for addr_str in [
        &dns_cfg.dot_primary,
        &dns_cfg.dot_secondary,
        &dns_cfg.upstream_primary,
        &dns_cfg.upstream_secondary,
    ] {
        for sa in crate::dns::expand_dns_targets(addr_str, None) {
            if let std::net::IpAddr::V6(v6) = sa.ip() {
                if !exclude.contains(&v6) {
                    exclude.push(v6);
                }
            }
        }
    }
    let mut combined = String::new();
    if let Ok(rc) = std::fs::read_to_string("/etc/resolv.conf") {
        combined.push_str(&rc);
        combined.push('\n');
    }
    if let Some(scutil) = find_sys_bin("scutil") {
        if let Ok(out) = Command::new(&scutil).arg("--dns").output() {
            if out.status.success() {
                combined.push_str(&String::from_utf8_lossy(&out.stdout));
            }
        }
    }
    parse_ipv6_dns_servers_from_text(&combined, &exclude)
}


fn teardown_utun_interface(ifname: &str) {
    if let Some(ifconfig) = find_sys_bin("ifconfig") {
        let _ = Command::new(&ifconfig).args([ifname, "down"]).output();
    }
}

fn install_split_routes(
    ifname: &str,
    peer_ip: &str,
    uplink_iface: &str,
    hotspot_iface: &str,
    v6_dns_servers: &[Ipv6Addr],
) -> Result<(bool, Vec<Ipv6Addr>), String> {
    if uplink_iface.is_empty() || uplink_iface == "lo0" {
        return Err("لا توجد واجهة إنترنت نشطة (Uplink) صالحة لالتقاط المسار الافتراضي بأمان".to_string());
    }
    let route = find_sys_bin("route")
        .ok_or_else(|| "لم يتم العثور على أداة route لتوجيه المسار الافتراضي عبر utun".to_string())?;

    // Note: net.inet.ip.forwarding is managed safely by the Path-2 Hotspot Router guard (fail-open).

    let hs_if = if hotspot_iface.trim().is_empty() {
        "bridge100"
    } else {
        hotspot_iface.trim()
    };
    if let Some((gw, cidr)) = darwin::interface_ipv4_cidr(hs_if) {
        let _ = Command::new(&route)
            .args(["-n", "delete", "-net", &cidr])
            .output();
        let _ = Command::new(&route)
            .args(["-n", "add", "-net", &cidr, "-interface", hs_if])
            .output();
        let _ = Command::new(&route)
            .args(["-n", "add", "-host", &gw, "-interface", hs_if])
            .output();
    } else if let Some(gw) = darwin::interface_ipv4_addr(hs_if) {
        let parts: Vec<&str> = gw.split('.').collect();
        if parts.len() == 4 {
            let subnet = format!("{}.{}.{}.0/28", parts[0], parts[1], parts[2]);
            let _ = Command::new(&route)
                .args(["-n", "add", "-net", &subnet, "-interface", hs_if])
                .output();
            let _ = Command::new(&route)
                .args(["-n", "add", "-host", &gw, "-interface", hs_if])
                .output();
        }
    }

    for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = Command::new(&route).args(["-n", "delete", "-net", cidr]).output();
        let out = Command::new(&route)
            .args(["-n", "add", "-net", cidr, "-interface", ifname])
            .output()
            .map_err(|e| format!("فشل إضافة مسار {cidr}: {e}"))?;
        if !out.status.success() {
            let out2 = Command::new(&route)
                .args(["-n", "add", "-net", cidr, peer_ip])
                .output()
                .map_err(|e| format!("فشل إضافة مسار بديل {cidr}: {e}"))?;
            if !out2.status.success() {
                teardown_split_routes(ifname, &[]);
                let err = String::from_utf8_lossy(&out2.stderr).trim().to_string();
                return Err(format!("تعذر تثبيت مسار {cidr} على {ifname}: {err}"));
            }
        }
    }

    // Install surgical /128 IPv6 host routes ONLY for carrier IPv6 DNS servers (never ::/1),
    // so phone IPv6 DNS enters utun -> pooled AdGuard DoT without breaking NAT64 or iOS DNS profiles!
    let mut installed_v6 = Vec::new();
    for &v6_dns in v6_dns_servers {
        let s = v6_dns.to_string();
        let _ = Command::new(&route)
            .args(["-n", "delete", "-inet6", "-host", &s])
            .output();
        if let Ok(out) = Command::new(&route)
            .args(["-n", "add", "-inet6", "-host", &s, "-interface", ifname])
            .output()
        {
            if out.status.success() {
                installed_v6.push(v6_dns);
            }
        }
    }
    Ok((true, installed_v6))
}

fn teardown_split_routes(ifname: &str, v6_dns_routes: &[Ipv6Addr]) {
    if let Some(route) = find_sys_bin("route") {
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new(&route)
                .args(["-n", "delete", "-net", cidr, "-interface", ifname])
                .output();
            let _ = Command::new(&route).args(["-n", "delete", "-net", cidr]).output();
        }
        for v6 in v6_dns_routes {
            let s = v6.to_string();
            let _ = Command::new(&route)
                .args(["-n", "delete", "-inet6", "-host", &s, "-interface", ifname])
                .output();
            let _ = Command::new(&route)
                .args(["-n", "delete", "-inet6", "-host", &s])
                .output();
        }
    }
}

/// Starts the Pure Rust Darwin `utun` tunnel worker (ICMP + DNS + UDP NAT + TCP tun2proxy).
pub fn start_utun_tunnel(
    cfg: &CellularCurseConfig,
    uplink_iface: &str,
) -> Result<UtunHandle, String> {
    let (fd, ifname) = darwin::open_utun().map_err(|e| {
        format!("تعذر فتح مقبس النواة utun (errno={e}) — يتطلب صلاحيات root على Darwin/iOS")
    })?;

    if let Err(e) = darwin::fd_set_nonblocking(fd, true) {
        darwin::close_fd(fd);
        return Err(format!("تعذر ضبط وضع non-blocking على {ifname} (errno={e})"));
    }

    if let Err(e) = configure_utun_interface(&ifname, &cfg.utun) {
        darwin::close_fd(fd);
        return Err(e);
    }

    let v6_dns_candidates = if cfg.utun.intercept_dns && cfg.dns.enabled {
        discover_carrier_ipv6_dns_servers(&cfg.dns)
    } else {
        Vec::new()
    };
    let (routes_installed, v6_dns_routes) = if cfg.utun.capture_default_route {
        match install_split_routes(
            &ifname,
            cfg.utun.peer_ip.trim(),
            uplink_iface,
            &cfg.proxy.hotspot_interface,
            &v6_dns_candidates,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                teardown_utun_interface(&ifname);
                darwin::close_fd(fd);
                return Err(e);
            }
        }
    } else {
        (false, Vec::new())
    };

    let metrics = Arc::new(UtunMetrics::default());
    metrics.active.store(true, Ordering::SeqCst);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let fingerprint = UtunFingerprint::from_cfg(cfg, uplink_iface);

    let worker_metrics = Arc::clone(&metrics);
    let worker_stop = Arc::clone(&stop_flag);
    let worker_ifname = ifname.clone();
    let worker_uplink = uplink_iface.to_string();
    let worker_utun_cfg = cfg.utun.clone();
    let worker_dns_enabled = cfg.dns.enabled;
    let worker_dns_port = cfg.dns.listen_port;
    let worker_socks5_port = cfg.proxy.socks5_port;
    let worker_block_quic = cfg.proxy.block_quic_udp443;
    let worker_hotspot_sni_enabled = cfg.proxy.hotspot_sni_proxy_enabled;
    let worker_hotspot_sni_domains = cfg.proxy.hotspot_sni_domains.clone();
    let worker_bypass_domains = cfg.bypass_domains.clone();

    let worker_effective_mss = compute_effective_mss(cfg.utun.mtu, &cfg.obfuscation);
    let worker_hotspot_mtu = compute_hotspot_mtu(&cfg.obfuscation);
    let worker_client_isolation = cfg.proxy.client_isolation;
    let worker_clients_ttl = if cfg.ttl.custom_clients_ttl_enabled {
        Some(cfg.ttl.clients_ttl)
    } else {
        None
    };
    let worker_iphone_ttl = if cfg.ttl.custom_iphone_ttl_enabled {
        Some(cfg.ttl.iphone_ttl)
    } else {
        None
    };
    let worker_block_clients_ipv6 = cfg.effective_block_clients_ipv6();
    let worker_antidpi_clients_enabled = cfg.antidpi.enabled_clients;

    let hs_if_name = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100".to_string()
    } else {
        cfg.proxy.hotspot_interface.trim().to_string()
    };
    let hs_cidr_info = darwin::interface_ipv4_cidr(&hs_if_name);
    let hotspot_gw_ip: Option<Ipv4Addr> = hs_cidr_info
        .as_ref()
        .map(|(gw, _)| gw.clone())
        .or_else(|| darwin::interface_ipv4_addr(&hs_if_name))
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let hotspot_subnet: Option<Ipv4Subnet> = hotspot_gw_ip.map(|gw| {
        hs_cidr_info
            .as_ref()
            .and_then(|(_, cidr)| Ipv4Subnet::parse_cidr(cidr, gw))
            .unwrap_or_else(|| Ipv4Subnet::from_gateway_default(gw))
    });
    let hotspot_gw_mac: Option<[u8; 6]> = darwin::interface_mac(&hs_if_name);

    // Open ONE unified BPF descriptor on bridge100 for both Hotspot DNS and Path-2 Router
    let need_bpf = hotspot_gw_ip.is_some()
        && (cfg.utun.hotspot_router_enabled || (cfg.utun.intercept_dns && cfg.dns.enabled));
    let (bpf_fd, bpf_buflen) = if need_bpf {
        match darwin::open_bpf_iface(&hs_if_name) {
            Ok((bfd, blen)) => (bfd, blen),
            Err(_) => (-1, 0),
        }
    } else {
        (-1, 0)
    };

    // Fail-open Path-2 activation: only disable net.inet.ip.forwarding if BPF + subnet are ready
    // AND the crash-recovery flag was persisted to disk first.
    let (forwarding_flag_path, hotspot_router_active) =
        if cfg.utun.hotspot_router_enabled && bpf_fd >= 0 && hotspot_subnet.is_some() {
            match disable_ip_forwarding_safely(&hs_if_name) {
                Ok(flag_path) => {
                    metrics.hotspot_router_active.store(true, Ordering::SeqCst);
                    metrics.ip_forwarding_disabled.store(true, Ordering::SeqCst);
                    (Some(flag_path), true)
                }
                Err(_) => {
                    // Fail-open: keep kernel forwarding enabled so hotspot clients never lose internet
                    (None, false)
                }
            }
        } else {
            (None, false)
        };

    // Best-effort bind 172.20.10.1:53 (SO_REUSEADDR|SO_REUSEPORT) so XNU delivers unicast
    // hotspot DNS to our sink socket instead of mDNSResponder on 0.0.0.0:53 (kills duplicate NXDOMAIN race).
    let gw_dns_sink_fd = if hotspot_router_active {
        hotspot_gw_ip
            .and_then(|gw| darwin::bind_udp_reuse_v4(gw, 53).ok())
            .unwrap_or(-1)
    } else {
        -1
    };
    let gw_dns_sink_v6_fd = if hotspot_router_active {
        darwin::bind_udp_reuse_v6_ll(&hs_if_name, 53).unwrap_or(-1)
    } else {
        -1
    };
    metrics.dns_v4_gw_armed.store(bpf_fd >= 0 && hotspot_gw_ip.is_some() && cfg.dns.enabled, Ordering::Relaxed);
    metrics.dns_v6_ll_armed.store(bpf_fd >= 0 && cfg.dns.enabled, Ordering::Relaxed);
    metrics.dns_v4_sink_armed.store(gw_dns_sink_fd >= 0, Ordering::Relaxed);
    metrics.dns_v6_sink_armed.store(gw_dns_sink_v6_fd >= 0, Ordering::Relaxed);
    metrics.utun_v6_dns_routes.store(v6_dns_routes.len(), Ordering::Relaxed);
    let flag_for_err = forwarding_flag_path.clone();
    let v6_dns_for_err = v6_dns_routes.clone();
    let hs_if_for_err = hs_if_name.clone();
    let restore_v6_on_exit = !worker_block_clients_ipv6;
    let jh = std::thread::Builder::new()
        .name(format!("cc-utun-{ifname}"))
        .spawn(move || {
            let mut guard = TunnelResourceGuard {
                fd,
                bpf_fd,
                gw_dns_sink_fd,
                gw_dns_sink_v6_fd,
                ifname: worker_ifname,
                hotspot_if: hs_if_name,
                restore_clients_v6: restore_v6_on_exit,
                routes_installed,
                v6_dns_routes,
                forwarding_flag_path,
            };
            run_utun_loop(
                &mut guard,
                bpf_buflen,
                hotspot_gw_ip,
                hotspot_subnet,
                hotspot_gw_mac,
                hotspot_router_active,
                worker_block_clients_ipv6,
                worker_antidpi_clients_enabled,
                &worker_utun_cfg,
                &worker_uplink,
                worker_dns_enabled,
                worker_dns_port,
                worker_socks5_port,
                worker_block_quic,
                worker_client_isolation,
                worker_effective_mss,
                worker_hotspot_mtu,
                worker_iphone_ttl,
                worker_clients_ttl,
                worker_hotspot_sni_enabled,
                &worker_hotspot_sni_domains,
                &worker_bypass_domains,
                &worker_metrics,
                &worker_stop,
            );
            drop(guard);
            worker_metrics.hotspot_router_active.store(false, Ordering::SeqCst);
            worker_metrics.ip_forwarding_disabled.store(false, Ordering::SeqCst);
            worker_metrics.active.store(false, Ordering::SeqCst);
        })
        .map_err(|e| {
            restore_ip_forwarding(&flag_for_err, &hs_if_for_err, restore_v6_on_exit);
            if gw_dns_sink_v6_fd >= 0 {
                darwin::close_fd(gw_dns_sink_v6_fd);
            }
            if gw_dns_sink_fd >= 0 {
                darwin::close_fd(gw_dns_sink_fd);
            }
            if bpf_fd >= 0 {
                darwin::close_fd(bpf_fd);
            }
            if routes_installed {
                teardown_split_routes(&ifname, &v6_dns_for_err);
            }
            teardown_utun_interface(&ifname);
            darwin::close_fd(fd);
            format!("تعذر إنشاء خيط معالجة utun: {e}")
        })?;

    Ok(UtunHandle {
        ifname,
        tunnel_ip: cfg.utun.tunnel_ip.clone(),
        peer_ip: cfg.utun.peer_ip.clone(),
        mtu: cfg.utun.mtu,
        uplink_iface: uplink_iface.to_string(),
        routes_installed,
        fingerprint,
        metrics,
        stop_flag,
        join_handle: Some(jh),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PacketOrigin {
    Utun,
    HotspotBpf {
        client_mac: [u8; 6],
        gw_mac: [u8; 6],
    },
}

#[derive(Hash, PartialEq, Eq, Clone, Copy, Debug)]
struct ClientUdpKey {
    client_ip: Ipv4Addr,
    client_port: u16,
}

struct UdpNatSession {
    socket: UdpSocket,
    origin: PacketOrigin,
    client_ip: Ipv4Addr,
    client_port: u16,
    nat64_prefix: Option<[u8; 12]>,
    allowed_remote_ips: HashSet<Ipv4Addr>,
    allowed_remote_order: VecDeque<Ipv4Addr>,
    last_active: Instant,
}

impl UdpNatSession {
    fn new(
        socket: UdpSocket,
        origin: PacketOrigin,
        client_ip: Ipv4Addr,
        client_port: u16,
        nat64_prefix: Option<[u8; 12]>,
    ) -> Self {
        Self {
            socket,
            origin,
            client_ip,
            client_port,
            nat64_prefix,
            allowed_remote_ips: HashSet::new(),
            allowed_remote_order: VecDeque::new(),
            last_active: Instant::now(),
        }
    }

    fn allow_remote_ip(&mut self, ip: Ipv4Addr) {
        if self.allowed_remote_ips.insert(ip) {
            if self.allowed_remote_order.len() >= MAX_UDP_ALLOWED_PEERS {
                if let Some(oldest) = self.allowed_remote_order.pop_front() {
                    self.allowed_remote_ips.remove(&oldest);
                }
            }
            self.allowed_remote_order.push_back(ip);
        }
    }

    fn allows_remote_ip(&self, ip: Ipv4Addr) -> bool {
        self.allowed_remote_ips.contains(&ip)
    }
}

fn decode_udp_peer_ipv4(
    from: SocketAddr,
    nat64_prefix: Option<[u8; 12]>,
) -> Option<(Ipv4Addr, u16)> {
    match from {
        SocketAddr::V4(v4) => Some((*v4.ip(), v4.port())),
        SocketAddr::V6(v6) => {
            let oct = v6.ip().octets();
            if oct[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                return Some((Ipv4Addr::new(oct[12], oct[13], oct[14], oct[15]), v6.port()));
            }
            if let Some(prefix) = nat64_prefix {
                if oct[..12] == prefix {
                    return Some((Ipv4Addr::new(oct[12], oct[13], oct[14], oct[15]), v6.port()));
                }
            }
            None
        }
    }
}


/// Lightweight Fake-IP pool (198.19.0.1..=198.19.254.254, RFC 2544) used ONLY for
/// HotspotBpf clients when the Path-2 userspace router is active.
/// Replying synchronously (<0.05ms) to hotspot A queries beats iOS's built-in mDNSResponder
/// (which otherwise races with carrier-poisoned ISP DNS / NXDOMAIN) and lets TCP flows
/// connect via SOCKS5 ATYP=0x03 (DOMAINNAME) — the exact same DoT/DoH + Anti-DPI pipeline
/// as the explicit HTTP proxy on :10808, with zero manual proxy configuration on clients.
pub const FAKE_IP_POOL_MAX_ENTRIES: usize = 2048;

pub struct FakeIpPool {
    next_id: u16,
    lru_clock: u64,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    ip_last_used: HashMap<Ipv4Addr, u64>,
    ip_to_real: HashMap<Ipv4Addr, Ipv4Addr>,
    real_to_fake: HashMap<Ipv4Addr, Ipv4Addr>,
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            lru_clock: 0,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            ip_last_used: HashMap::new(),
            ip_to_real: HashMap::new(),
            real_to_fake: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.ip_to_domain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ip_to_domain.is_empty()
    }

    pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0] == 198 && o[1] == 19 && !(o[2] == 0 && o[3] == 0)
    }

    pub fn should_use_fake_ip(qname: &str, bypass_domains: &[String]) -> bool {
        let h = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty()
            || !h.contains('.')
            || h.parse::<Ipv4Addr>().is_ok()
            || h.parse::<Ipv6Addr>().is_ok()
            || h == "localhost"
            || h == "wpad"
            || h.ends_with(".local")
            || h.ends_with(".localhost")
            || h.ends_with(".arpa")
            || h.ends_with(".lan")
            || h.ends_with(".internal")
            || h.ends_with(".localdomain")
        {
            return false;
        }
        const ALWAYS_REAL: &[&str] = &[
            "captive.apple.com",
            "connectivitycheck.gstatic.com",
            "msftconnecttest.com",
            "time.apple.com",
            "time.android.com",
            "pool.ntp.org",
        ];
        if ALWAYS_REAL
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}")))
        {
            return false;
        }
        if bypass_domains.iter().any(|d| {
            let dl = d.trim().trim_end_matches('.').to_ascii_lowercase();
            !dl.is_empty() && (h == dl || h.ends_with(&format!(".{dl}")))
        }) {
            return false;
        }
        // Local CDN DNS domains get the REAL carrier-resolved edge IP (no Fake-IP), so the
        // client connects to the nearest Sony/Epic edge while the relay still applies TTL,
        // stats and per-device limits.
        if crate::local_cdn::is_local_cdn_domain(&h) {
            return false;
        }
        true
    }

    fn evict_lru_batch(&mut self, count: usize) {
        let mut entries: Vec<(Ipv4Addr, u64)> =
            self.ip_last_used.iter().map(|(&ip, &ts)| (ip, ts)).collect();
        entries.sort_unstable_by_key(|&(_, ts)| ts);
        for (ip, _) in entries.into_iter().take(count) {
            self.ip_last_used.remove(&ip);
            if let Some(dom) = self.ip_to_domain.remove(&ip) {
                self.domain_to_ip.remove(&dom);
            }
            if let Some(real) = self.ip_to_real.remove(&ip) {
                self.real_to_fake.remove(&real);
            }
        }
    }

    pub fn get_or_alloc(&mut self, domain: &str) -> Ipv4Addr {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.lru_clock = self.lru_clock.wrapping_add(1);
        let ts = self.lru_clock;
        if let Some(&ip) = self.domain_to_ip.get(&norm) {
            self.ip_last_used.insert(ip, ts);
            return ip;
        }
        if self.ip_to_domain.len() >= FAKE_IP_POOL_MAX_ENTRIES {
            self.evict_lru_batch(256);
        }
        let id = self.next_id;
        self.next_id = if self.next_id >= 65000 { 1 } else { self.next_id + 1 };
        let hi = ((id >> 8) & 0xff) as u8;
        let lo = (id & 0xff) as u8;
        let ip = Ipv4Addr::new(198, 19, hi, if hi == 0 && lo == 0 { 1 } else { lo });
        if let Some(old_dom) = self.ip_to_domain.insert(ip, norm.clone()) {
            self.domain_to_ip.remove(&old_dom);
            if let Some(old_real) = self.ip_to_real.remove(&ip) {
                self.real_to_fake.remove(&old_real);
            }
        }
        self.domain_to_ip.insert(norm, ip);
        self.ip_last_used.insert(ip, ts);
        ip
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<&str> {
        self.ip_to_domain.get(&ip).map(|s| s.as_str())
    }

    pub fn record_real_ip(&mut self, fake_ip: Ipv4Addr, real_ip: Ipv4Addr) {
        if !real_ip.is_unspecified() && !real_ip.is_loopback() && self.ip_to_domain.contains_key(&fake_ip) {
            if let Some(old_real) = self.ip_to_real.insert(fake_ip, real_ip) {
                if old_real != real_ip {
                    self.real_to_fake.remove(&old_real);
                }
            }
            self.real_to_fake.insert(real_ip, fake_ip);
        }
    }

    pub fn lookup_real_ip(&self, fake_ip: Ipv4Addr) -> Option<Ipv4Addr> {
        self.ip_to_real.get(&fake_ip).copied()
    }

    pub fn lookup_fake_for_real(&self, real_ip: Ipv4Addr) -> Option<Ipv4Addr> {
        self.real_to_fake.get(&real_ip).copied()
    }
}

/// Extract the first IPv4 A record answer from a raw DNS response packet (for background UDP real-IP caching).
pub fn extract_first_dns_a_record(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    // Skip questions
    for _ in 0..qdcount {
        while pos < resp.len() {
            let len = resp[pos];
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                pos += 2;
                break;
            }
            pos += 1 + (len as usize);
        }
        pos += 4; // QTYPE + QCLASS
        if pos > resp.len() {
            return None;
        }
    }
    // Scan answers for TYPE A (1), CLASS IN (1), RDLENGTH 4
    for _ in 0..ancount {
        if pos >= resp.len() {
            break;
        }
        while pos < resp.len() {
            let len = resp[pos];
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                pos += 2;
                break;
            }
            pos += 1 + (len as usize);
        }
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]));
        }
        pos += rdlen;
    }
    None
}

struct PendingFakeIpWarmup {
    socket: UdpSocket,
    fake_ip: Ipv4Addr,
    created_at: Instant,
}

struct PendingDnsQuery {
    socket: UdpSocket,
    origin: PacketOrigin,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    created_at: Instant,
}

struct PendingDnsQueryV6 {
    socket: UdpSocket,
    client_mac: [u8; 6],
    gw_mac: [u8; 6],
    client_ip: Ipv6Addr,
    client_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    created_at: Instant,
}

struct PendingUtunDnsV6 {
    socket: UdpSocket,
    client_ip: Ipv6Addr,
    client_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    created_at: Instant,
}

#[derive(Hash, PartialEq, Eq, Clone, Copy, Debug)]
struct FlowKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum TcpBridgeState {
    SocksGreeting,
    SocksClientTag,
    SocksConnect,
    Established,
    Closing,
}

struct TcpProxySession {
    stream: TcpStream,
    origin: PacketOrigin,
    state: TcpBridgeState,
    client_ip: Ipv4Addr,
    client_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    remote_domain: Option<String>,
    local_seq: u32,
    client_ack: u32,
    hs_buf: Vec<u8>,
    to_upstream: Vec<u8>,
    fin_sent: bool,
    last_active: Instant,
}

fn calc_tcp_window(sess: &TcpProxySession) -> u16 {
    const MAX_BUF: usize = 262_144;
    let used = sess.to_upstream.len().min(MAX_BUF);
    let avail = MAX_BUF - used;
    (avail.min(65535)) as u16
}

impl TcpProxySession {
    fn new(
        stream: TcpStream,
        origin: PacketOrigin,
        use_socks5: bool,
        key: FlowKey,
        remote_domain: Option<String>,
        client_isn: u32,
        seed: u32,
    ) -> Self {
        let state = if use_socks5 {
            TcpBridgeState::SocksGreeting
        } else {
            TcpBridgeState::Established
        };
        Self {
            stream,
            origin,
            state,
            client_ip: key.client_ip,
            client_port: key.client_port,
            remote_ip: key.remote_ip,
            remote_port: key.remote_port,
            remote_domain,
            local_seq: seed,
            client_ack: client_isn.wrapping_add(1),
            hs_buf: Vec::with_capacity(16),
            to_upstream: Vec::new(),
            fin_sent: false,
            last_active: Instant::now(),
        }
    }

    fn flush_to_upstream(&mut self) -> Result<bool, ()> {
        if self.to_upstream.is_empty() {
            return Ok(false);
        }
        match self.stream.write(&self.to_upstream) {
            Ok(0) => Err(()),
            Ok(n) => {
                self.to_upstream.drain(..n);
                self.last_active = Instant::now();
                Ok(true)
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                Ok(false)
            }
            Err(_) => Err(()),
        }
    }
}

fn open_tcp_bridge_stream(
    socks5_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    uplink_iface: &str,
) -> Option<(TcpStream, bool)> {
    if socks5_port > 0 {
        let proxy_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, socks5_port));
        if let Ok(mut stream) = TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(100)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_nonblocking(true);
            #[cfg(unix)]
            {
                let _ = darwin::set_socket_buffers(stream.as_raw_fd(), 2_097_152, 2_097_152);
            }
            // Offer local client-tag auth (0x80) to preserve real hotspot/iPhone src_ip, plus no-auth (0x00)
            let _ = stream.write_all(&[0x05, 0x02, 0x80, 0x00]);
            return Some((stream, true));
        }
        return None;
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if !uplink_iface.is_empty() && uplink_iface != "auto" && uplink_iface != "lo0" {
        if let Ok(raw_fd) = darwin::tcp_connect_bound_v4(remote_ip, remote_port, uplink_iface, 800) {
            let sock = unsafe { TcpStream::from_raw_fd(raw_fd) };
            let _ = sock.set_nodelay(true);
            let _ = sock.set_nonblocking(true);
            return Some((sock, false));
        }
        return None;
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    let _ = uplink_iface;
    let target = SocketAddr::V4(SocketAddrV4::new(remote_ip, remote_port));
    let sock = match TcpStream::connect_timeout(&target, Duration::from_millis(800)) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let _ = sock.set_nodelay(true);
    let _ = sock.set_nonblocking(true);
    Some((sock, false))
}

pub fn build_socks5_connect_req(
    remote_ip: Ipv4Addr,
    remote_port: u16,
    remote_domain: Option<&str>,
) -> Vec<u8> {
    let port_b = remote_port.to_be_bytes();
    if let Some(dom) = remote_domain {
        let bytes = dom.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 255 {
            let mut req = Vec::with_capacity(7 + bytes.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, bytes.len() as u8]);
            req.extend_from_slice(bytes);
            req.extend_from_slice(&port_b);
            return req;
        }
    }
    let oct = remote_ip.octets();
    vec![
        0x05, 0x01, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], port_b[0], port_b[1],
    ]
}

fn send_socks5_connect(sess: &mut TcpProxySession) -> bool {
    let req = build_socks5_connect_req(
        sess.remote_ip,
        sess.remote_port,
        sess.remote_domain.as_deref(),
    );
    sess.stream.write_all(&req).is_ok()
}

#[allow(clippy::too_many_arguments)]
fn send_reply_ipv4(
    origin: PacketOrigin,
    utun_fd: i32,
    bpf_fd: i32,
    ip_pkt: &[u8],
    metrics: &UtunMetrics,
) -> bool {
    match origin {
        PacketOrigin::Utun => write_utun_ipv4(utun_fd, ip_pkt, metrics),
        PacketOrigin::HotspotBpf { client_mac, gw_mac } => {
            if bpf_fd < 0 {
                return false;
            }
            let frame_len = 14 + ip_pkt.len();
            let ok = if frame_len <= 1536 {
                let mut stack_eth = [0u8; 1536];
                stack_eth[0..6].copy_from_slice(&client_mac);
                stack_eth[6..12].copy_from_slice(&gw_mac);
                stack_eth[12] = 0x08;
                stack_eth[13] = 0x00;
                stack_eth[14..frame_len].copy_from_slice(ip_pkt);
                darwin::bpf_write(bpf_fd, &stack_eth[..frame_len]).is_ok()
            } else {
                let eth = build_eth_ipv4_frame(client_mac, gw_mac, ip_pkt);
                darwin::bpf_write(bpf_fd, &eth).is_ok()
            };
            if ok {
                metrics.packets_tx.fetch_add(1, Ordering::Relaxed);
                metrics.bytes_tx.fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);
                metrics.hotspot_packets_tx.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_ipv4_packet(
    ip_pkt: &[u8],
    origin: PacketOrigin,
    utun_fd: i32,
    bpf_fd: i32,
    utun_cfg: &UtunConfig,
    uplink_iface: &str,
    dns_enabled: bool,
    dns_port: u16,
    socks5_port: u16,
    block_quic: bool,
    hotspot_router_active: bool,
    block_clients_ipv6: bool,
    antidpi_clients_enabled: bool,
    effective_mss: u16,
    hotspot_mtu: u16,
    iphone_ttl: Option<u8>,
    clients_ttl: Option<u8>,
    tcp_sessions: &mut HashMap<FlowKey, TcpProxySession>,
    smol_sessions: &mut HashMap<FlowKey, SmolTcpFlow<PacketOrigin>>,
    smol_health: &mut SmolTcpHealthGuard,
    udp_sessions: &mut HashMap<ClientUdpKey, UdpNatSession>,
    pending_dns: &mut Vec<PendingDnsQuery>,
    fake_ip_pool: &mut FakeIpPool,
    fake_ip_warmups: &mut Vec<PendingFakeIpWarmup>,
    bypass_domains: &[String],
    seq_seed: &mut u32,
    metrics: &UtunMetrics,
) {
    if ip_pkt.len() < 20 {
        return;
    }
    let version = ip_pkt[0] >> 4;
    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
    if version != 4 || ihl < 20 || ip_pkt.len() < ihl {
        return;
    }
    let total_ip_len = (u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize).min(ip_pkt.len());
    if total_ip_len < ihl {
        return;
    }
    let proto = ip_pkt[9];
    let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
    let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
    if dst_ip.is_loopback()
        || dst_ip.is_unspecified()
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
    {
        return;
    }
    let l4 = &ip_pkt[ihl..total_ip_len];

    if proto == IP_PROTO_ICMP {
        if let Some(reply_ip) = build_icmp_echo_reply(src_ip, dst_ip, l4) {
            if send_reply_ipv4(origin, utun_fd, bpf_fd, &reply_ip, metrics) {
                metrics.icmp_replied.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if proto == IP_PROTO_TCP && l4.len() >= 20 {
        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let seq_num = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let data_off = ((l4[12] >> 4) as usize) * 4;
        let flags = l4[13];
        if data_off < 20 || data_off > l4.len() {
            return;
        }
        let payload = &l4[data_off..];
        let key = FlowKey {
            client_ip: src_ip,
            client_port: src_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
        };

        if (flags & TCP_FLAG_RST) != 0 {
            let mut removed = false;
            if tcp_sessions.remove(&key).is_some() {
                removed = true;
            }
            if let Some(mut s) = smol_sessions.remove(&key) {
                s.ingest_ipv4(&ip_pkt[..total_ip_len], |_| {});
                removed = true;
            }
            if removed {
                metrics.tcp_sessions.store(tcp_sessions.len() + smol_sessions.len(), Ordering::Relaxed);
                metrics.smoltcp_sessions.store(smol_sessions.len(), Ordering::Relaxed);
            }
            return;
        }

        // Fast-path: existing smoltcp session handles SYN retransmits, ACKs, data, and FINs via full RFC TCP
        if let Some(smol_sess) = smol_sessions.get_mut(&key) {
            let sess_origin = smol_sess.origin;
            smol_sess.ingest_ipv4(&ip_pkt[..total_ip_len], |reply_ip| {
                let _ = send_reply_ipv4(sess_origin, utun_fd, bpf_fd, reply_ip, metrics);
            });
            return;
        }

        if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
            if let Some(existing) = tcp_sessions.get(&key) {
                let expected_isn = existing.client_ack.wrapping_sub(1);
                if seq_num == expected_isn {
                    let win = calc_tcp_window(existing);
                    let syn_ack = build_ipv4_tcp_packet_with_mss(
                        existing.remote_ip,
                        existing.remote_port,
                        existing.client_ip,
                        existing.client_port,
                        existing.local_seq.wrapping_sub(1),
                        existing.client_ack,
                        TCP_FLAG_SYN | TCP_FLAG_ACK,
                        win,
                        Some(effective_mss),
                        &[],
                    );
                    let _ = send_reply_ipv4(existing.origin, utun_fd, bpf_fd, &syn_ack, metrics);
                    if let Some(ex) = tcp_sessions.get_mut(&key) {
                        ex.last_active = Instant::now();
                    }
                    return;
                } else {
                    tcp_sessions.remove(&key);
                    metrics.tcp_sessions.store(tcp_sessions.len(), Ordering::Relaxed);
                }
            }

            if tcp_sessions.len() + smol_sessions.len() >= MAX_TCP_SESSIONS {
                if smol_sessions.len() >= tcp_sessions.len() {
                    if let Some((&oldest_k, _)) = smol_sessions.iter().min_by_key(|(_, s)| s.last_active) {
                        smol_sessions.remove(&oldest_k);
                    }
                } else {
                    evict_oldest_tcp_session(tcp_sessions);
                }
            }

            *seq_seed = seq_seed.wrapping_add(0x0101_0007);
            let remote_domain = if matches!(origin, PacketOrigin::HotspotBpf { .. })
                && FakeIpPool::is_fake_ip(dst_ip)
            {
                fake_ip_pool.lookup_domain(dst_ip).map(|s| s.to_string())
            } else {
                None
            };
            // Instant TCP RST if target is 0.0.0.0 or maps to an adblock-blocked domain (zero timeout/hang)
            let tcp_blocked = dst_ip.is_unspecified()
                || remote_domain
                    .as_deref()
                    .and_then(|d| {
                        let dev = match origin {
                            PacketOrigin::Utun => "iPhone".to_string(),
                            PacketOrigin::HotspotBpf { .. } => src_ip.to_string(),
                        };
                        let mac_s = match origin {
                            PacketOrigin::HotspotBpf { client_mac, .. } => {
                                Some(crate::adblock::format_mac(client_mac))
                            }
                            PacketOrigin::Utun => None,
                        };
                        crate::adblock::check_and_record_global(d, &dev, mac_s.as_deref())
                    })
                    .is_some();
            if tcp_blocked {
                let rst = build_ipv4_tcp_packet_with_mss(
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    0,
                    seq_num.wrapping_add(1),
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    None,
                    &[],
                );
                let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &rst, metrics);
                return;
            }
            let use_smoltcp = match origin {
                PacketOrigin::HotspotBpf { .. } => utun_cfg.hotspot_smoltcp_enabled && !smol_health.fallback_active,
                PacketOrigin::Utun => utun_cfg.utun_smoltcp_enabled && !smol_health.fallback_active,
            };
            if let Some((stream, use_socks5)) =
                open_tcp_bridge_stream(socks5_port, dst_ip, dst_port, uplink_iface)
            {
                if use_smoltcp {
                    let flow_mtu = match origin {
                        PacketOrigin::HotspotBpf { .. } => hotspot_mtu,
                        PacketOrigin::Utun => utun_cfg.mtu.clamp(576, 1500),
                    };
                    let (tx_buf, rx_buf) = adaptive_tcp_buf_sizes(crate::tcp_stack::active_bulk_flow_count());
                    if let Ok(mut smol_sess) = SmolTcpFlow::new(
                        origin,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        remote_domain,
                        stream,
                        use_socks5,
                        flow_mtu,
                        tx_buf,
                        rx_buf,
                        (*seq_seed as u64) ^ ((src_port as u64) << 32) ^ (dst_port as u64),
                    ) {
                        smol_sess.ingest_ipv4(&ip_pkt[..total_ip_len], |reply_ip| {
                            let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, reply_ip, metrics);
                        });
                        if matches!(origin, PacketOrigin::HotspotBpf { .. }) {
                            smol_health.record_syn();
                        }
                        smol_sessions.insert(key, smol_sess);
                        metrics.tcp_sessions.store(tcp_sessions.len() + smol_sessions.len(), Ordering::Relaxed);
                        metrics.smoltcp_sessions.store(smol_sessions.len(), Ordering::Relaxed);
                    }
                } else {
                    let mut sess = TcpProxySession::new(
                        stream,
                        origin,
                        use_socks5,
                        key,
                        remote_domain,
                        seq_num,
                        *seq_seed,
                    );
                    let syn_ack = build_ipv4_tcp_packet_with_mss(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        sess.local_seq,
                        sess.client_ack,
                        TCP_FLAG_SYN | TCP_FLAG_ACK,
                        calc_tcp_window(&sess),
                        Some(effective_mss),
                        &[],
                    );
                    sess.local_seq = sess.local_seq.wrapping_add(1);
                    let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &syn_ack, metrics);
                    tcp_sessions.insert(key, sess);
                    metrics.tcp_sessions.store(tcp_sessions.len() + smol_sessions.len(), Ordering::Relaxed);
                }
            } else {
                let rst = build_ipv4_tcp_packet_with_mss(
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    0,
                    seq_num.wrapping_add(1),
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    None,
                    &[],
                );
                let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &rst, metrics);
            }
            return;
        }

        if let Some(sess) = tcp_sessions.get_mut(&key) {
            sess.last_active = Instant::now();
            // Refresh MAC if client roamed/updated on bridge100
            sess.origin = origin;
            if !payload.is_empty() {
                if seq_num == sess.client_ack {
                    sess.client_ack = sess.client_ack.wrapping_add(payload.len() as u32);
                    sess.to_upstream.extend_from_slice(payload);
                    if sess.state == TcpBridgeState::Established && sess.flush_to_upstream().is_err() {
                        sess.state = TcpBridgeState::Closing;
                    }
                }
                let ack = build_ipv4_tcp_packet_with_mss(
                    sess.remote_ip,
                    sess.remote_port,
                    sess.client_ip,
                    sess.client_port,
                    sess.local_seq,
                    sess.client_ack,
                    TCP_FLAG_ACK,
                    calc_tcp_window(sess),
                    None,
                    &[],
                );
                let _ = send_reply_ipv4(sess.origin, utun_fd, bpf_fd, &ack, metrics);
            }

            if (flags & TCP_FLAG_FIN) != 0 {
                let expected_fin_seq = seq_num.wrapping_add(payload.len() as u32);
                if expected_fin_seq == sess.client_ack {
                    sess.client_ack = sess.client_ack.wrapping_add(1);
                }
                let _ = sess.stream.shutdown(Shutdown::Write);
                if !sess.fin_sent {
                    sess.fin_sent = true;
                    let seq_now = sess.local_seq;
                    sess.local_seq = sess.local_seq.wrapping_add(1);
                    let fin_ack = build_ipv4_tcp_packet_with_mss(
                        sess.remote_ip,
                        sess.remote_port,
                        sess.client_ip,
                        sess.client_port,
                        seq_now,
                        sess.client_ack,
                        TCP_FLAG_FIN | TCP_FLAG_ACK,
                        calc_tcp_window(sess),
                        None,
                        &[],
                    );
                    let _ = send_reply_ipv4(sess.origin, utun_fd, bpf_fd, &fin_ack, metrics);
                } else {
                    let ack = build_ipv4_tcp_packet_with_mss(
                        sess.remote_ip,
                        sess.remote_port,
                        sess.client_ip,
                        sess.client_port,
                        sess.local_seq,
                        sess.client_ack,
                        TCP_FLAG_ACK,
                        calc_tcp_window(sess),
                        None,
                        &[],
                    );
                    let _ = send_reply_ipv4(sess.origin, utun_fd, bpf_fd, &ack, metrics);
                }
                sess.state = TcpBridgeState::Closing;
            }
        } else if (flags & TCP_FLAG_ACK) != 0 && (flags & TCP_FLAG_FIN) == 0 {
            let ack_n = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let rst = build_ipv4_tcp_packet_with_mss(
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                ack_n,
                seq_num.wrapping_add(payload.len() as u32),
                TCP_FLAG_RST,
                0,
                None,
                &[],
            );
            let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &rst, metrics);
        }
    } else if proto == IP_PROTO_UDP && l4.len() >= 8 {
        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let udp_len = (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
        if udp_len < 8 {
            return;
        }
        let payload = &l4[8..udp_len];

        // Intercept UDP/53 DNS to local Smart DNS (DoT/DoH + AAAA/HTTPS policy)
        if dst_port == 53 && utun_cfg.intercept_dns && dns_enabled {
            // Built-in Ad, Tracker & Pop-up/Threat blocking BEFORE stripping/Fake-IP/upstream (instant 0.0.0.0 / ::)
            if let Some(q) = crate::dns::parse_dns_question(payload) {
                let dev_label = match origin {
                    PacketOrigin::Utun => "iPhone".to_string(),
                    PacketOrigin::HotspotBpf { .. } => src_ip.to_string(),
                };
                let mac_s = match origin {
                    PacketOrigin::HotspotBpf { client_mac, .. } => {
                        Some(crate::adblock::format_mac(client_mac))
                    }
                    PacketOrigin::Utun => None,
                };
                if crate::adblock::check_and_record_global(&q.qname, &dev_label, mac_s.as_deref())
                    .is_some()
                {
                    let blocked_reply = crate::dns::build_adblock_dns_response(payload, q.qtype);
                    let resp_ip =
                        build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &blocked_reply);
                    if send_reply_ipv4(origin, utun_fd, bpf_fd, &resp_ip, metrics) {
                        metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
            }
            // Strip HTTPS (65) / SVCB (64) for iPhone utun too when QUIC blocking is enabled,
            // preventing Safari/apps from bypassing AdGuard/utun via ipv6hint, alpn=h3, or ECH.
            if matches!(origin, PacketOrigin::Utun) && block_quic {
                if let Some(q) = crate::dns::parse_dns_question(payload) {
                    if q.qtype == 64 || q.qtype == 65 {
                        let empty = crate::dns::build_empty_noerror_response(payload);
                        let resp_ip = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &empty);
                        if send_reply_ipv4(origin, utun_fd, bpf_fd, &resp_ip, metrics) {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                }
            }
            if matches!(origin, PacketOrigin::HotspotBpf { .. }) {
                if let Some(q) = crate::dns::parse_dns_question(payload) {
                    if should_strip_hotspot_dns_qtype(
                        q.qtype,
                        hotspot_router_active,
                        block_clients_ipv6,
                    ) {
                        let empty = crate::dns::build_empty_noerror_response(payload);
                        let resp_ip = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &empty);
                        if send_reply_ipv4(origin, utun_fd, bpf_fd, &resp_ip, metrics) {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        }
                        return;
                    }
                    if q.qtype == 1 {
                        if let Ok(lit_ip) = q.qname.trim().trim_end_matches('.').parse::<Ipv4Addr>() {
                            if let Some(dns_reply) = crate::dns::build_a_record_response_ttl(payload, lit_ip, 60) {
                                let resp_ip = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &dns_reply);
                                if send_reply_ipv4(origin, utun_fd, bpf_fd, &resp_ip, metrics) {
                                    metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                }
                                return;
                            }
                        }
                    }
                    if hotspot_router_active
                        && q.qtype == 1
                        && FakeIpPool::should_use_fake_ip(&q.qname, bypass_domains)
                    {
                        let fake_ip = fake_ip_pool.get_or_alloc(&q.qname);
                        if let Some(dns_reply) = crate::dns::build_a_record_response_ttl(payload, fake_ip, 30) {
                            let resp_ip = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &dns_reply);
                            if send_reply_ipv4(origin, utun_fd, bpf_fd, &resp_ip, metrics) {
                                metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                            }
                            if fake_ip_pool.lookup_real_ip(fake_ip).is_none() && fake_ip_warmups.len() < 128 {
                                if let Ok(wsock) = UdpSocket::bind("127.0.0.1:0") {
                                    let _ = wsock.set_nonblocking(true);
                                    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, dns_port));
                                    if wsock.send_to(payload, target).is_ok() {
                                        fake_ip_warmups.push(PendingFakeIpWarmup {
                                            socket: wsock,
                                            fake_ip,
                                            created_at: Instant::now(),
                                        });
                                    }
                                }
                            }
                            return;
                        }
                    }
                }
            }
            if pending_dns.len() < 128 {
                if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                    let _ = sock.set_nonblocking(true);
                    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, dns_port));
                    if sock.send_to(payload, target).is_ok() {
                        pending_dns.push(PendingDnsQuery {
                            socket: sock,
                            origin,
                            client_ip: src_ip,
                            client_port: src_port,
                            dst_ip,
                            dst_port,
                            created_at: Instant::now(),
                        });
                    }
                }
            }
        } else if dst_port == 443
            && should_block_quic_for_origin(
                matches!(origin, PacketOrigin::HotspotBpf { .. }),
                block_quic,
                antidpi_clients_enabled,
            )
        {
            // Block QUIC/HTTP3 (UDP/443) so clients fall back cleanly to TCP/TLS with Anti-DPI
            if let Some(icmp_err) = build_icmp_port_unreachable(dst_ip, src_ip, ip_pkt) {
                let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &icmp_err, metrics);
            }
        } else if dst_ip.is_unspecified()
            || (matches!(origin, PacketOrigin::HotspotBpf { .. })
                && FakeIpPool::is_fake_ip(dst_ip)
                && fake_ip_pool
                    .lookup_domain(dst_ip)
                    .and_then(crate::adblock::check_domain_global)
                    .is_some())
        {
            // Instant ICMP Port Unreachable for blocked UDP/QUIC flows (no timeout/hang)
            if let Some(icmp_err) = build_icmp_port_unreachable(dst_ip, src_ip, ip_pkt) {
                let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &icmp_err, metrics);
            }
            return;
        } else if crate::game_servers::is_blocked(dst_ip) {
            // "سيرفرات الألعاب": blocked game server IP / CIDR / country -> ICMP unreachable so the game rematchmakes quickly.
            if let Some(icmp_err) = build_icmp_port_unreachable(dst_ip, src_ip, ip_pkt) {
                let _ = send_reply_ipv4(origin, utun_fd, bpf_fd, &icmp_err, metrics);
            }
            return;
        } else if utun_cfg.relay_udp {
            let key = ClientUdpKey {
                client_ip: src_ip,
                client_port: src_port,
            };
            if !udp_sessions.contains_key(&key) {
                if udp_sessions.len() >= MAX_UDP_SESSIONS {
                    evict_oldest_udp_session(udp_sessions);
                }
                let nat64_prefix = darwin::cached_nat64_prefix();
                let is_v6 = nat64_prefix.is_some();
                let created = create_bound_udp_socket(uplink_iface, is_v6)
                    .map(|s| (s, nat64_prefix))
                    .or_else(|_| create_bound_udp_socket(uplink_iface, false).map(|s| (s, None)));
                if let Ok((sock, active_prefix)) = created {
                    // Apply configured TTL (clients_ttl for HotspotBpf, iphone_ttl for Utun)
                    #[cfg(unix)]
                    {
                        let want_ttl = match origin {
                            PacketOrigin::HotspotBpf { .. } => clients_ttl,
                            PacketOrigin::Utun => iphone_ttl,
                        };
                        if let Some(ttl_val) = want_ttl {
                            let _ = darwin::set_socket_ttl(sock.as_raw_fd(), active_prefix.is_some(), ttl_val);
                        }
                    }
                    udp_sessions.insert(
                        key,
                        UdpNatSession::new(sock, origin, src_ip, src_port, active_prefix),
                    );
                    metrics.udp_sessions.store(udp_sessions.len(), Ordering::Relaxed);
                }
            }
            if let Some(sess) = udp_sessions.get_mut(&key) {
                sess.last_active = Instant::now();
                sess.origin = origin;
                let real_dst = if matches!(origin, PacketOrigin::HotspotBpf { .. })
                    && FakeIpPool::is_fake_ip(dst_ip)
                {
                    match fake_ip_pool.lookup_real_ip(dst_ip) {
                        Some(rip) => rip,
                        None => return,
                    }
                } else {
                    dst_ip
                };
                sess.allow_remote_ip(real_dst);
                let target = if let Some(prefix) = sess.nat64_prefix {
                    SocketAddr::V6(SocketAddrV6::new(
                        darwin::synthesize_nat64_v6(real_dst, prefix),
                        dst_port,
                        0,
                        0,
                    ))
                } else {
                    SocketAddr::V4(SocketAddrV4::new(real_dst, dst_port))
                };
                let client_label = src_ip.to_string();
                let plen = payload.len();
                if !crate::game_servers::allow_limited(&client_label, real_dst, plen, false) {
                    crate::game_servers::note_udp_out(&device_label_for(origin, src_ip), &client_label, real_dst, dst_port, plen, false);
                    return;
                }
                crate::game_servers::note_udp_out(&device_label_for(origin, src_ip), &client_label, real_dst, dst_port, plen, false);
                if let Some(d) = crate::game_servers::delay_for(real_dst, false) {
                    let o = reply_origin(origin);
                    crate::game_servers::enqueue_delayed(d, false, o, src_ip, src_port, real_dst, dst_port, payload.to_vec());
                    return;
                }
                let _ = sess.socket.send_to(payload, target);
            }
        }
    }
}

fn device_label_for(origin: PacketOrigin, src_ip: Ipv4Addr) -> String {
    match origin {
        PacketOrigin::Utun => "iPhone".to_string(),
        PacketOrigin::HotspotBpf { .. } => src_ip.to_string(),
    }
}

fn reply_origin(origin: PacketOrigin) -> crate::game_servers::UdpReplyOrigin {
    match origin {
        PacketOrigin::Utun => crate::game_servers::UdpReplyOrigin { hotspot: false, client_mac: [0; 6], gw_mac: [0; 6] },
        PacketOrigin::HotspotBpf { client_mac, gw_mac } => crate::game_servers::UdpReplyOrigin { hotspot: true, client_mac, gw_mac },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_utun_loop(
    guard: &mut TunnelResourceGuard,
    mut bpf_buflen: usize,
    mut hotspot_gw_ip: Option<Ipv4Addr>,
    mut hotspot_subnet: Option<Ipv4Subnet>,
    mut hotspot_gw_mac: Option<[u8; 6]>,
    mut hotspot_router_active: bool,
    block_clients_ipv6: bool,
    antidpi_clients_enabled: bool,
    utun_cfg: &UtunConfig,
    uplink_iface: &str,
    dns_enabled: bool,
    dns_port: u16,
    socks5_port: u16,
    block_quic: bool,
    client_isolation: bool,
    effective_mss: u16,
    hotspot_mtu: u16,
    iphone_ttl: Option<u8>,
    clients_ttl: Option<u8>,
    hotspot_sni_enabled: bool,
    hotspot_sni_domains: &[String],
    bypass_domains: &[String],
    metrics: &UtunMetrics,
    stop_flag: &AtomicBool,
) {
    let mut rx_buf = vec![0u8; (utun_cfg.mtu as usize).max(1500) + 128];
    let fd = guard.fd;
    let mut bpf_buf = vec![0u8; bpf_buflen.max(32768)];
    let mut udp_rx_buf = vec![0u8; 4096];
    let mut tcp_rx_buf = vec![0u8; (effective_mss as usize).clamp(536, 1460)];
    let mut smol_scratch = vec![0u8; 64 * 1024];
    let mut udp_sessions: HashMap<ClientUdpKey, UdpNatSession> = HashMap::new();
    let mut tcp_sessions: HashMap<FlowKey, TcpProxySession> = HashMap::new();
    let mut smol_sessions: HashMap<FlowKey, SmolTcpFlow<PacketOrigin>> = HashMap::new();
    let mut smol_health = SmolTcpHealthGuard::new();
    let mut last_smol_diag = Instant::now();
    let mut smol_first_syn_logged = false;
    let mut smol_last_log_at = Instant::now() - Duration::from_secs(60);
    eprintln!(
        "[cellular-curse][smoltcp] engine init: hotspot_smoltcp={} utun_smoltcp={} hotspot_mtu={} utun_mtu={}",
        utun_cfg.hotspot_smoltcp_enabled, utun_cfg.utun_smoltcp_enabled, hotspot_mtu, utun_cfg.mtu
    );
    let mut pending_dns: Vec<PendingDnsQuery> = Vec::new();
    let mut pending_dns_v6: Vec<PendingDnsQueryV6> = Vec::new();
    let mut pending_utun_dns_v6: Vec<PendingUtunDnsV6> = Vec::new();
    let mut fake_ip_pool = FakeIpPool::new();
    let mut fake_ip_warmups: Vec<PendingFakeIpWarmup> = Vec::new();
    let mut arp_table: HashMap<Ipv4Addr, [u8; 6]> = HashMap::new();
    let mut last_gc = Instant::now();
    let mut seq_seed: u32 = 0x1020_3040;
    let mut poll_fds: Vec<i32> = Vec::with_capacity(256);

    // 1-minute sliding max per-tick packet processing latency tracker (microseconds)
    let mut lat_window_start = Instant::now();
    let mut lat_cur_max_us: u64 = 0;
    let mut lat_prev_max_us: u64 = 0;

    // Off-path background hotspot interface & sysctl drift monitor thread:
    // NEVER run getifaddrs() or sysctl() on the packet-forwarding thread (eliminates periodic game freezes).
    #[derive(Clone, Default)]
    struct HotspotProbeState {
        live_gw: Option<Ipv4Addr>,
        live_subnet: Option<Ipv4Subnet>,
        live_mac: Option<[u8; 6]>,
    }
    let hs_probe_gen = Arc::new(AtomicU64::new(0));
    let hs_probe_state = Arc::new(std::sync::Mutex::new(HotspotProbeState {
        live_gw: hotspot_gw_ip,
        live_subnet: hotspot_subnet,
        live_mac: hotspot_gw_mac,
    }));
    let hs_router_flag = Arc::new(AtomicBool::new(hotspot_router_active));
    let mut last_seen_probe_gen: u64 = 0;
    let mon_stop = Arc::new(AtomicBool::new(false));
    struct MonStopGuard(Arc<AtomicBool>);
    impl Drop for MonStopGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _mon_stop_guard = MonStopGuard(Arc::clone(&mon_stop));
    {
        let mon_stop_t = Arc::clone(&mon_stop);
        let mon_gen = Arc::clone(&hs_probe_gen);
        let mon_state = Arc::clone(&hs_probe_state);
        let mon_router_active = Arc::clone(&hs_router_flag);
        let mon_hs_if = guard.hotspot_if.clone();
        let _ = std::thread::Builder::new()
            .name("cc-hotspot-monitor".to_string())
            .spawn(move || {
                let mut prev_gw: Option<Ipv4Addr> = mon_state.lock().ok().and_then(|s| s.live_gw);
                while !mon_stop_t.load(Ordering::Relaxed) {
                    for _ in 0..30 {
                        if mon_stop_t.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    let hs_cidr = darwin::interface_ipv4_cidr(&mon_hs_if);
                    let live_gw: Option<Ipv4Addr> = hs_cidr
                        .as_ref()
                        .map(|(gw, _)| gw.clone())
                        .or_else(|| darwin::interface_ipv4_addr(&mon_hs_if))
                        .and_then(|s| s.parse::<Ipv4Addr>().ok());
                    if live_gw != prev_gw {
                        let live_subnet = live_gw.map(|gw| {
                            hs_cidr
                                .as_ref()
                                .and_then(|(_, cidr)| Ipv4Subnet::parse_cidr(cidr, gw))
                                .unwrap_or_else(|| Ipv4Subnet::from_gateway_default(gw))
                        });
                        let live_mac = if live_gw.is_some() {
                            darwin::interface_mac(&mon_hs_if)
                        } else {
                            None
                        };
                        if let Ok(mut st) = mon_state.lock() {
                            st.live_gw = live_gw;
                            st.live_subnet = live_subnet;
                            st.live_mac = live_mac;
                        }
                        prev_gw = live_gw;
                        mon_gen.fetch_add(1, Ordering::Release);
                    }
                    if mon_router_active.load(Ordering::Relaxed) && live_gw.is_some() {
                        if darwin::sysctl_get_i32("net.inet.ip.forwarding") != Some(0) {
                            let _ = darwin::sysctl_set_i32("net.inet.ip.forwarding", 0);
                        }
                        if darwin::sysctl_get_i32("net.inet6.ip6.forwarding") != Some(0) {
                            let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 0);
                        }
                    }
                }
            });
    }

    while !stop_flag.load(Ordering::Relaxed) {
        let tick_start = Instant::now();
        let mut did_work = false;
        let bpf_fd = guard.bpf_fd;

        // 0a. Drain best-effort 172.20.10.1:53 and fe80::...:53 sink sockets (if bound) so XNU does not deliver
        // unicast hotspot DNS queries to mDNSResponder (prevents duplicate NXDOMAIN replies).
        for sink_fd in [guard.gw_dns_sink_fd, guard.gw_dns_sink_v6_fd] {
            if sink_fd >= 0 {
                for _ in 0..16 {
                    match darwin::bpf_read(sink_fd, &mut udp_rx_buf) {
                        Ok(n) if n > 0 => {}
                        _ => break,
                    }
                }
            }
        }

        // 0. Unified BPF reader on bridge100: Hotspot ARP learning + Gateway DNS + Path-2 Client Router
        if bpf_fd >= 0 {
            if let Some(gw_ip) = hotspot_gw_ip {
                let subnet = hotspot_subnet.unwrap_or_else(|| Ipv4Subnet::from_gateway_default(gw_ip));
                for _ in 0..64 {
                    match darwin::bpf_read(bpf_fd, &mut bpf_buf) {
                        Ok(n) if n > 18 => {
                            did_work = true;
                            for frame in parse_bpf_frames(&bpf_buf[..n]) {
                                match frame {
                                    BpfFrame::Arp {
                                        sender_mac,
                                        sender_ip,
                                        ..
                                    } => {
                                        if subnet.contains_client(sender_ip) {
                                            arp_table.insert(sender_ip, sender_mac);
                                            metrics
                                                .hotspot_clients_learned
                                                .store(arp_table.len(), Ordering::Relaxed);
                                        }
                                    }
                                    BpfFrame::Ipv6 {
                                        dst_mac,
                                        src_mac,
                                        ip_pkt,
                                    } => {
                                        // Anti-loop: ignore our own injected IPv6 frames
                                        if hotspot_gw_mac == Some(src_mac) {
                                            continue;
                                        }
                                        if hotspot_gw_mac.is_none()
                                            && dst_mac != [0xff; 6]
                                            && (dst_mac[0] & 0x01) == 0
                                        {
                                            hotspot_gw_mac = Some(dst_mac);
                                        }
                                        let gw_mac = hotspot_gw_mac.unwrap_or(dst_mac);
                                        if let Some((src_v6, dst_v6, next_hdr, l4)) = parse_ipv6_l4(ip_pkt) {
                                            if next_hdr == 17 && l4.len() >= 8 {
                                                // IPv6 UDP
                                                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                                                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                                                let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                                                if dst_port == 53
                                                    && dns_enabled
                                                    && udp_len >= 8
                                                    && udp_len <= l4.len()
                                                {
                                                    let dns_payload = &l4[8..udp_len];
                                                    if let Some(q) = crate::dns::parse_dns_question(dns_payload) {
                                                        // 0. Built-in Ad, Tracker & Pop-up/Threat blocking BEFORE stripping/Fake-IP/upstream
                                                        let mac_str = crate::adblock::format_mac(src_mac);
                                                        let dev_label = arp_table
                                                            .iter()
                                                            .find(|(_, m)| **m == src_mac)
                                                            .map(|(ip, _)| ip.to_string())
                                                            .unwrap_or_else(|| src_v6.to_string());
                                                        if crate::adblock::check_and_record_global(
                                                            &q.qname,
                                                            &dev_label,
                                                            Some(&mac_str),
                                                        )
                                                        .is_some()
                                                        {
                                                            let blocked_reply =
                                                                crate::dns::build_adblock_dns_response(
                                                                    dns_payload,
                                                                    q.qtype,
                                                                );
                                                            let resp_v6 = build_ipv6_udp_packet(
                                                                dst_v6,
                                                                dst_port,
                                                                src_v6,
                                                                src_port,
                                                                &blocked_reply,
                                                            );
                                                            let eth = build_eth_ipv6_frame(
                                                                src_mac, gw_mac, &resp_v6,
                                                            );
                                                            if darwin::bpf_write(bpf_fd, &eth).is_ok() {
                                                                metrics
                                                                    .dns_intercepted
                                                                    .fetch_add(1, Ordering::Relaxed);
                                                            }
                                                            continue;
                                                        }
                                                        // 1. Strip AAAA (28) / SVCB (64) / HTTPS (65) synchronously over IPv6!
                                                        if should_strip_hotspot_dns_qtype(q.qtype, hotspot_router_active, block_clients_ipv6) {
                                                            let empty = crate::dns::build_empty_noerror_response(dns_payload);
                                                            let resp_v6 = build_ipv6_udp_packet(
                                                                dst_v6, dst_port, src_v6, src_port, &empty,
                                                            );
                                                            let eth = build_eth_ipv6_frame(src_mac, gw_mac, &resp_v6);
                                                            if darwin::bpf_write(bpf_fd, &eth).is_ok() {
                                                                metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                                            }
                                                            continue;
                                                        }
                                                        // 2. Answer IPv4-literal A queries with the literal IPv4 (TTL 60)
                                                        if q.qtype == 1 {
                                                            if let Ok(lit_ip) = q.qname.trim().trim_end_matches('.').parse::<Ipv4Addr>() {
                                                                if let Some(dns_reply) =
                                                                    crate::dns::build_a_record_response_ttl(dns_payload, lit_ip, 60)
                                                                {
                                                                    let resp_v6 = build_ipv6_udp_packet(
                                                                        dst_v6, dst_port, src_v6, src_port, &dns_reply,
                                                                    );
                                                                    let eth = build_eth_ipv6_frame(src_mac, gw_mac, &resp_v6);
                                                                    if darwin::bpf_write(bpf_fd, &eth).is_ok() {
                                                                        metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                                                    }
                                                                    continue;
                                                                }
                                                            }
                                                        }
                                                        // 3. Path-2 Fake-IP synchronous reply for A queries (pornhub.com, phncdn.com, etc.)
                                                        if hotspot_router_active
                                                            && q.qtype == 1
                                                            && FakeIpPool::should_use_fake_ip(&q.qname, bypass_domains)
                                                        {
                                                            let fake_ip = fake_ip_pool.get_or_alloc(&q.qname);
                                                            if let Some(dns_reply) =
                                                                crate::dns::build_a_record_response_ttl(dns_payload, fake_ip, 30)
                                                            {
                                                                let resp_v6 = build_ipv6_udp_packet(
                                                                    dst_v6, dst_port, src_v6, src_port, &dns_reply,
                                                                );
                                                                let eth = build_eth_ipv6_frame(src_mac, gw_mac, &resp_v6);
                                                                if darwin::bpf_write(bpf_fd, &eth).is_ok() {
                                                                    metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                                                }
                                                                if fake_ip_warmups.len() < 128 {
                                                                    if let Ok(wsock) = UdpSocket::bind("127.0.0.1:0") {
                                                                        let _ = wsock.set_nonblocking(true);
                                                                        let target = SocketAddr::V4(SocketAddrV4::new(
                                                                            Ipv4Addr::LOCALHOST,
                                                                            dns_port,
                                                                        ));
                                                                        if wsock.send_to(dns_payload, target).is_ok() {
                                                                            fake_ip_warmups.push(PendingFakeIpWarmup {
                                                                                socket: wsock,
                                                                                fake_ip,
                                                                                created_at: Instant::now(),
                                                                            });
                                                                        }
                                                                    }
                                                                }
                                                                continue;
                                                            }
                                                        }
                                                    }
                                                    // 4. All other IPv6 DNS queries (bypass domains, TXT, CNAME, PTR, etc.) -> Smart DNS
                                                    if pending_dns_v6.len() < 128 {
                                                        if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                                                            let _ = sock.set_nonblocking(true);
                                                            let target = SocketAddr::V4(SocketAddrV4::new(
                                                                Ipv4Addr::LOCALHOST,
                                                                dns_port,
                                                            ));
                                                            if sock.send_to(dns_payload, target).is_ok() {
                                                                pending_dns_v6.push(PendingDnsQueryV6 {
                                                                    socket: sock,
                                                                    client_mac: src_mac,
                                                                    gw_mac,
                                                                    client_ip: src_v6,
                                                                    client_port: src_port,
                                                                    dst_ip: dst_v6,
                                                                    dst_port,
                                                                    created_at: Instant::now(),
                                                                });
                                                            }
                                                        }
                                                    }
                                                    continue;
                                                }
                                            } else if next_hdr == 6 && l4.len() >= 20 {
                                                // IPv6 TCP/53: send TCP RST so client immediately falls back to UDP/53
                                                let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                                                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                                                let seq_num = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                                                let flags = l4[13];
                                                if dst_port == 53 && dns_enabled && (flags & 0x02) != 0 {
                                                    let rst_v6 = build_ipv6_tcp_rst_packet(
                                                        dst_v6,
                                                        dst_port,
                                                        src_v6,
                                                        src_port,
                                                        seq_num.wrapping_add(1),
                                                    );
                                                    let eth = build_eth_ipv6_frame(src_mac, gw_mac, &rst_v6);
                                                    let _ = darwin::bpf_write(bpf_fd, &eth);
                                                    continue;
                                                }
                                            } else if next_hdr == 58 {
                                                // ICMPv6 (NDP RS/RA/NS/NA): leave untouched!
                                                continue;
                                            }
                                        }
                                        metrics.ipv6_dropped.fetch_add(1, Ordering::Relaxed);
                                    }
                                    BpfFrame::Ipv4 {
                                        dst_mac,
                                        src_mac,
                                        ip_pkt,
                                    } => {
                                        // Anti-loop: drop self-injected or iPhone-originated frames
                                        if !should_accept_hotspot_frame(
                                            src_mac,
                                            hotspot_gw_mac,
                                            ip_pkt,
                                            &subnet,
                                        ) {
                                            continue;
                                        }
                                        // Learn gateway MAC if not already known from interface_mac()
                                        if hotspot_gw_mac.is_none()
                                            && dst_mac != [0xff; 6]
                                            && (dst_mac[0] & 0x01) == 0
                                        {
                                            hotspot_gw_mac = Some(dst_mac);
                                        }
                                        let gw_mac = hotspot_gw_mac.unwrap_or(dst_mac);
                                        let src_ip = Ipv4Addr::new(
                                            ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15],
                                        );
                                        let dst_ip = Ipv4Addr::new(
                                            ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19],
                                        );
                                        if arp_table.len() >= 256 && !arp_table.contains_key(&src_ip) { arp_table.clear(); }
                                        arp_table.insert(src_ip, src_mac);
                                        metrics
                                            .hotspot_clients_learned
                                            .store(arp_table.len(), Ordering::Relaxed);

                                        let origin = PacketOrigin::HotspotBpf {
                                            client_mac: src_mac,
                                            gw_mac,
                                        };

                                        if dst_ip == gw_ip {
                                            // Gateway-bound traffic: intercept ONLY DNS (UDP/53);
                                            // leave DHCP, dashboard (8899), proxy ports, etc. to iOS kernel.
                                            if utun_cfg.intercept_dns && dns_enabled && ip_pkt[9] == IP_PROTO_UDP {
                                                let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
                                                let total_len = (u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize)
                                                    .min(ip_pkt.len());
                                                if ihl >= 20 && total_len >= ihl + 8 {
                                                    let udp = &ip_pkt[ihl..total_len];
                                                    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                                                    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                                                    let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize)
                                                        .min(udp.len());
                                                    if dst_port == 53 && udp_len >= 20 {
                                                        let payload = &udp[8..udp_len];
                                                        // Synchronously strip AAAA (28) & HTTPS/SVCB (65/64) for hotspot clients
                                                        // (<0.05ms, beats iOS mDNSResponder and fixes 127.0.0.1 peer misclassification)
                                                        if let Some(q) = crate::dns::parse_dns_question(payload) {
                                                            let mac_str = crate::adblock::format_mac(src_mac);
                                                            if crate::adblock::check_and_record_global(
                                                                &q.qname,
                                                                &src_ip.to_string(),
                                                                Some(&mac_str),
                                                            )
                                                            .is_some()
                                                            {
                                                                let blocked_reply =
                                                                    crate::dns::build_adblock_dns_response(
                                                                        payload,
                                                                        q.qtype,
                                                                    );
                                                                let resp_ip = build_ipv4_udp_packet(
                                                                    dst_ip,
                                                                    dst_port,
                                                                    src_ip,
                                                                    src_port,
                                                                    &blocked_reply,
                                                                );
                                                                if send_reply_ipv4(
                                                                    origin, fd, bpf_fd, &resp_ip, metrics,
                                                                ) {
                                                                    metrics
                                                                        .dns_intercepted
                                                                        .fetch_add(1, Ordering::Relaxed);
                                                                }
                                                                continue;
                                                            }
                                                            if should_strip_hotspot_dns_qtype(
                                                                q.qtype,
                                                                hotspot_router_active,
                                                                block_clients_ipv6,
                                                            ) {
                                                                let empty = crate::dns::build_empty_noerror_response(payload);
                                                                let resp_ip = build_ipv4_udp_packet(
                                                                    dst_ip,
                                                                    dst_port,
                                                                    src_ip,
                                                                    src_port,
                                                                    &empty,
                                                                );
                                                                if send_reply_ipv4(origin, fd, bpf_fd, &resp_ip, metrics) {
                                                                    metrics
                                                                        .dns_intercepted
                                                                        .fetch_add(1, Ordering::Relaxed);
                                                                }
                                                                continue;
                                                            }
                                                            // When Path-2 router is active, reply synchronously (<0.05ms)
                                                            // with a Fake-IP (198.19.x.y) for A queries — beating iOS's
                                                            // built-in mDNSResponder so ISP DNS poisoning/NXDOMAIN never wins,
                                                            // and steering TCP flows into SOCKS5 ATYP=0x03 (same DoT/DoH +
                                                            // Anti-DPI pipeline as HTTP proxy :10808, with zero manual proxy).
                                                            if q.qtype == 1 {
                                                                if let Ok(lit_ip) = q.qname.trim().trim_end_matches('.').parse::<Ipv4Addr>() {
                                                                    if let Some(dns_reply) =
                                                                        crate::dns::build_a_record_response_ttl(payload, lit_ip, 60)
                                                                    {
                                                                        let resp_ip = build_ipv4_udp_packet(
                                                                            dst_ip, dst_port, src_ip, src_port, &dns_reply,
                                                                        );
                                                                        if send_reply_ipv4(origin, fd, bpf_fd, &resp_ip, metrics) {
                                                                            metrics
                                                                                .dns_intercepted
                                                                                .fetch_add(1, Ordering::Relaxed);
                                                                        }
                                                                        continue;
                                                                    }
                                                                }
                                                            }
                                                            if hotspot_router_active
                                                                && q.qtype == 1
                                                                && FakeIpPool::should_use_fake_ip(&q.qname, bypass_domains)
                                                            {
                                                                let fake_ip = fake_ip_pool.get_or_alloc(&q.qname);
                                                                if let Some(dns_reply) =
                                                                    crate::dns::build_a_record_response_ttl(payload, fake_ip, 30)
                                                                {
                                                                    let resp_ip = build_ipv4_udp_packet(
                                                                        dst_ip, dst_port, src_ip, src_port, &dns_reply,
                                                                    );
                                                                    if send_reply_ipv4(origin, fd, bpf_fd, &resp_ip, metrics) {
                                                                        metrics
                                                                            .dns_intercepted
                                                                            .fetch_add(1, Ordering::Relaxed);
                                                                    }
                                                                    if fake_ip_pool.lookup_real_ip(fake_ip).is_none()
                                                                        && fake_ip_warmups.len() < 128
                                                                    {
                                                                        if let Ok(wsock) = UdpSocket::bind("127.0.0.1:0") {
                                                                            let _ = wsock.set_nonblocking(true);
                                                                            let target = SocketAddr::V4(SocketAddrV4::new(
                                                                                Ipv4Addr::LOCALHOST,
                                                                                dns_port,
                                                                            ));
                                                                            if wsock.send_to(payload, target).is_ok() {
                                                                                fake_ip_warmups.push(PendingFakeIpWarmup {
                                                                                    socket: wsock,
                                                                                    fake_ip,
                                                                                    created_at: Instant::now(),
                                                                                });
                                                                            }
                                                                        }
                                                                    }
                                                                    continue;
                                                                }
                                                            }
                                                        }
                                                        // Only use legacy SNI DNS spoofing when Path-2 router is NOT active
                                                        if !hotspot_router_active
                                                            && hotspot_sni_enabled
                                                            && HOTSPOT_SNI_PORTS_READY.load(Ordering::Relaxed)
                                                        {
                                                            if let Some(q) = crate::dns::parse_dns_question(payload) {
                                                                if should_redirect_hotspot_sni(
                                                                    &q.qname,
                                                                    bypass_domains,
                                                                    hotspot_sni_domains,
                                                                ) {
                                                                    let synth_dns = match q.qtype {
                                                                        1 => crate::dns::build_a_record_response_ttl(
                                                                            payload, gw_ip, 15,
                                                                        ),
                                                                        28 | 65 => Some(
                                                                            crate::dns::build_empty_noerror_response(
                                                                                payload,
                                                                            ),
                                                                        ),
                                                                        _ => None,
                                                                    };
                                                                    if let Some(dns_reply) = synth_dns {
                                                                        let resp_ip = build_ipv4_udp_packet(
                                                                            dst_ip,
                                                                            dst_port,
                                                                            src_ip,
                                                                            src_port,
                                                                            &dns_reply,
                                                                        );
                                                                        if send_reply_ipv4(
                                                                            origin, fd, bpf_fd, &resp_ip, metrics,
                                                                        ) {
                                                                            metrics
                                                                                .dns_intercepted
                                                                                .fetch_add(1, Ordering::Relaxed);
                                                                            continue;
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        if pending_dns.len() < 128 {
                                                            if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                                                                let _ = sock.set_nonblocking(true);
                                                                let target = SocketAddr::V4(SocketAddrV4::new(
                                                                    Ipv4Addr::LOCALHOST,
                                                                    dns_port,
                                                                ));
                                                                if sock.send_to(payload, target).is_ok() {
                                                                    pending_dns.push(PendingDnsQuery {
                                                                        socket: sock,
                                                                        origin,
                                                                        client_ip: src_ip,
                                                                        client_port: src_port,
                                                                        dst_ip,
                                                                        dst_port,
                                                                        created_at: Instant::now(),
                                                                    });
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            continue;
                                        }

                                        // Path-2 Userspace Software Router: route external hotspot client IPv4 packets
                                        if hotspot_router_active {
                                            if subnet.contains_client(dst_ip) {
                                                // Local client-to-client L2 traffic: ignore in router
                                                let _ = client_isolation;
                                                continue;
                                            }
                                            metrics.hotspot_packets_rx.fetch_add(1, Ordering::Relaxed);
                                            metrics.packets_rx.fetch_add(1, Ordering::Relaxed);
                                            metrics
                                                .bytes_rx
                                                .fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);
                                            let res = catch_unwind(AssertUnwindSafe(|| {
                                                handle_ipv4_packet(
                                                    ip_pkt,
                                                    origin,
                                                    fd,
                                                    bpf_fd,
                                                    utun_cfg,
                                                    uplink_iface,
                                                    dns_enabled,
                                                    dns_port,
                                                    socks5_port,
                                                    block_quic,
                                                    hotspot_router_active,
                                                    block_clients_ipv6,
                                                    antidpi_clients_enabled,
                                                    effective_mss,
                                                    hotspot_mtu,
                                                    iphone_ttl,
                                                    clients_ttl,
                                                    &mut tcp_sessions,
                                                    &mut smol_sessions,
                                                    &mut smol_health,
                                                    &mut udp_sessions,
                                                    &mut pending_dns,
                                                    &mut fake_ip_pool,
                                                    &mut fake_ip_warmups,
                                                    bypass_domains,
                                                    &mut seq_seed,
                                                    metrics,
                                                );
                                            }));
                                            if res.is_err() {
                                                metrics.panics_recovered.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => break,
                    }
                }
            }
        }

        // 1. Drain inbound packets from Darwin utun fd (iPhone's own traffic — 100% preserved)
        for _ in 0..128 {
            match darwin::utun_read(fd, &mut rx_buf) {
                Ok(n) if n > 4 => {
                    did_work = true;
                    metrics.packets_rx.fetch_add(1, Ordering::Relaxed);
                    metrics.bytes_rx.fetch_add((n - 4) as u64, Ordering::Relaxed);

                    let af = u32::from_be_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
                    let ip_pkt = &rx_buf[4..n];

                    if af == DARWIN_AF_INET6 || af == 10 {
                        // Intercept IPv6 DNS (UDP/53 & TCP/53) from the iPhone when routed to utun
                        if utun_cfg.intercept_dns && dns_enabled {
                            if let Some((src_v6, dst_v6, next_hdr, l4)) = parse_ipv6_l4(ip_pkt) {
                                if next_hdr == 17 && l4.len() >= 8 {
                                    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                                    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                                    let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                                    if dst_port == 53 && udp_len >= 8 && udp_len <= l4.len() {
                                        let dns_payload = &l4[8..udp_len];
                                        if let Some(q) = crate::dns::parse_dns_question(dns_payload) {
                                            if crate::adblock::check_and_record_global(
                                                &q.qname,
                                                "iPhone",
                                                None,
                                            )
                                            .is_some()
                                            {
                                                let blocked_reply =
                                                    crate::dns::build_adblock_dns_response(
                                                        dns_payload,
                                                        q.qtype,
                                                    );
                                                let resp_v6 = build_ipv6_udp_packet(
                                                    dst_v6,
                                                    dst_port,
                                                    src_v6,
                                                    src_port,
                                                    &blocked_reply,
                                                );
                                                if write_utun_ipv6(fd, &resp_v6).is_ok() {
                                                    metrics
                                                        .dns_intercepted
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    metrics
                                                        .packets_tx
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    metrics
                                                        .bytes_tx
                                                        .fetch_add(resp_v6.len() as u64, Ordering::Relaxed);
                                                }
                                                continue;
                                            }
                                            if (block_quic && (q.qtype == 64 || q.qtype == 65))
                                                || (utun_cfg.drop_ipv6_in_tunnel && q.qtype == 28)
                                            {
                                                let empty = crate::dns::build_empty_noerror_response(dns_payload);
                                                let resp_v6 = build_ipv6_udp_packet(
                                                    dst_v6, dst_port, src_v6, src_port, &empty,
                                                );
                                                if write_utun_ipv6(fd, &resp_v6).is_ok() {
                                                    metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                                    metrics.packets_tx.fetch_add(1, Ordering::Relaxed);
                                                    metrics.bytes_tx.fetch_add(resp_v6.len() as u64, Ordering::Relaxed);
                                                }
                                                continue;
                                            }
                                        }
                                        if pending_utun_dns_v6.len() < 128 {
                                            if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                                                let _ = sock.set_nonblocking(true);
                                                let target = SocketAddr::V4(SocketAddrV4::new(
                                                    Ipv4Addr::LOCALHOST,
                                                    dns_port,
                                                ));
                                                if sock.send_to(dns_payload, target).is_ok() {
                                                    pending_utun_dns_v6.push(PendingUtunDnsV6 {
                                                        socket: sock,
                                                        client_ip: src_v6,
                                                        client_port: src_port,
                                                        dst_ip: dst_v6,
                                                        dst_port,
                                                        created_at: Instant::now(),
                                                    });
                                                }
                                            }
                                        }
                                        continue;
                                    }
                                } else if next_hdr == 6 && l4.len() >= 20 {
                                    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                                    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                                    let seq_num = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                                    let flags = l4[13];
                                    if dst_port == 53 && (flags & 0x02) != 0 {
                                        let rst_v6 = build_ipv6_tcp_rst_packet(
                                            dst_v6,
                                            dst_port,
                                            src_v6,
                                            src_port,
                                            seq_num.wrapping_add(1),
                                        );
                                        let _ = write_utun_ipv6(fd, &rst_v6);
                                        continue;
                                    }
                                }
                            }
                        }
                        if utun_cfg.drop_ipv6_in_tunnel {
                            metrics.ipv6_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if af != DARWIN_AF_INET || ip_pkt.len() < 20 {
                        continue;
                    }
                    let res = catch_unwind(AssertUnwindSafe(|| {
                        handle_ipv4_packet(
                            ip_pkt,
                            PacketOrigin::Utun,
                            fd,
                            bpf_fd,
                            utun_cfg,
                            uplink_iface,
                            dns_enabled,
                            dns_port,
                            socks5_port,
                            block_quic,
                            hotspot_router_active,
                            block_clients_ipv6,
                            antidpi_clients_enabled,
                            effective_mss,
                            hotspot_mtu,
                            iphone_ttl,
                            clients_ttl,
                            &mut tcp_sessions,
                            &mut smol_sessions,
                            &mut smol_health,
                            &mut udp_sessions,
                            &mut pending_dns,
                            &mut fake_ip_pool,
                            &mut fake_ip_warmups,
                            bypass_domains,
                            &mut seq_seed,
                            metrics,
                        );
                    }));
                    if res.is_err() {
                        metrics.panics_recovered.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(_) => break,
                Err(e) if e == 35 || e == 11 || e == 4 => break,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(20));
                    break;
                }
            }
        }

        // 2. Drive active TCP proxy sessions (shared by Utun + HotspotBpf, isolated per flow)
        let mut dead_tcp_keys = Vec::new();
        for (&key, sess) in tcp_sessions.iter_mut() {
            let flow_res = catch_unwind(AssertUnwindSafe(|| {
                match sess.state {
                    TcpBridgeState::SocksGreeting => {
                        let mut tmp = [0u8; 2];
                        let need = 2usize.saturating_sub(sess.hs_buf.len());
                        if need > 0 {
                            match sess.stream.read(&mut tmp[..need]) {
                                Ok(0) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                                Ok(n) => {
                                    did_work = true;
                                    sess.hs_buf.extend_from_slice(&tmp[..n]);
                                }
                                Err(ref e)
                                    if e.kind() == ErrorKind::WouldBlock
                                        || e.kind() == ErrorKind::Interrupted => {}
                                Err(_) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                            }
                        }
                        if sess.hs_buf.len() >= 2 {
                            let ver = sess.hs_buf[0];
                            let method = sess.hs_buf[1];
                            sess.hs_buf.clear();
                            if ver != 0x05 {
                                dead_tcp_keys.push((key, true));
                                return;
                            }
                            if method == 0x80 {
                                let mut tag = [0u8; 6];
                                tag[..4].copy_from_slice(&sess.client_ip.octets());
                                tag[4..6].copy_from_slice(&sess.client_port.to_be_bytes());
                                if sess.stream.write_all(&tag).is_ok() {
                                    sess.state = TcpBridgeState::SocksClientTag;
                                    sess.last_active = Instant::now();
                                } else {
                                    dead_tcp_keys.push((key, true));
                                }
                            } else if method == 0x00 {
                                if send_socks5_connect(sess) {
                                    sess.state = TcpBridgeState::SocksConnect;
                                    sess.last_active = Instant::now();
                                } else {
                                    dead_tcp_keys.push((key, true));
                                }
                            } else {
                                dead_tcp_keys.push((key, true));
                            }
                        }
                    }
                    TcpBridgeState::SocksClientTag => {
                        let mut tmp = [0u8; 2];
                        let need = 2usize.saturating_sub(sess.hs_buf.len());
                        if need > 0 {
                            match sess.stream.read(&mut tmp[..need]) {
                                Ok(0) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                                Ok(n) => {
                                    did_work = true;
                                    sess.hs_buf.extend_from_slice(&tmp[..n]);
                                }
                                Err(ref e)
                                    if e.kind() == ErrorKind::WouldBlock
                                        || e.kind() == ErrorKind::Interrupted => {}
                                Err(_) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                            }
                        }
                        if sess.hs_buf.len() >= 2 {
                            if sess.hs_buf[0] != 0x01 || sess.hs_buf[1] != 0x00 {
                                dead_tcp_keys.push((key, true));
                                return;
                            }
                            sess.hs_buf.clear();
                            if send_socks5_connect(sess) {
                                sess.state = TcpBridgeState::SocksConnect;
                                sess.last_active = Instant::now();
                            } else {
                                dead_tcp_keys.push((key, true));
                            }
                        }
                    }
                    TcpBridgeState::SocksConnect => {
                        let mut tmp = [0u8; 10];
                        let need = 10usize.saturating_sub(sess.hs_buf.len());
                        if need > 0 {
                            match sess.stream.read(&mut tmp[..need]) {
                                Ok(0) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                                Ok(n) => {
                                    did_work = true;
                                    sess.hs_buf.extend_from_slice(&tmp[..n]);
                                }
                                Err(ref e)
                                    if e.kind() == ErrorKind::WouldBlock
                                        || e.kind() == ErrorKind::Interrupted => {}
                                Err(_) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                            }
                        }
                        if sess.hs_buf.len() >= 10 {
                            if sess.hs_buf[0] != 0x05 || sess.hs_buf[1] != 0x00 {
                                dead_tcp_keys.push((key, true));
                                return;
                            }
                            sess.hs_buf.clear();
                            sess.state = TcpBridgeState::Established;
                            sess.last_active = Instant::now();
                            if sess.flush_to_upstream().is_err() {
                                dead_tcp_keys.push((key, true));
                            }
                        }
                    }
                    TcpBridgeState::Established => {
                        if !sess.to_upstream.is_empty() {
                            match sess.flush_to_upstream() {
                                Ok(true) => did_work = true,
                                Ok(false) => {}
                                Err(()) => {
                                    dead_tcp_keys.push((key, true));
                                    return;
                                }
                            }
                        }
                        for _ in 0..8 {
                            match sess.stream.read(&mut tcp_rx_buf) {
                                Ok(0) => {
                                    if !sess.fin_sent {
                                        sess.fin_sent = true;
                                        let fin = build_ipv4_tcp_packet_with_mss(
                                            sess.remote_ip,
                                            sess.remote_port,
                                            sess.client_ip,
                                            sess.client_port,
                                            sess.local_seq,
                                            sess.client_ack,
                                            TCP_FLAG_FIN | TCP_FLAG_ACK,
                                            calc_tcp_window(sess),
                                            None,
                                            &[],
                                        );
                                        sess.local_seq = sess.local_seq.wrapping_add(1);
                                        let _ = send_reply_ipv4(sess.origin, fd, bpf_fd, &fin, metrics);
                                    }
                                    dead_tcp_keys.push((key, false));
                                    break;
                                }
                                Ok(n) => {
                                    did_work = true;
                                    sess.last_active = Instant::now();
                                    let seg = build_ipv4_tcp_packet_with_mss(
                                        sess.remote_ip,
                                        sess.remote_port,
                                        sess.client_ip,
                                        sess.client_port,
                                        sess.local_seq,
                                        sess.client_ack,
                                        TCP_FLAG_PSH | TCP_FLAG_ACK,
                                        calc_tcp_window(sess),
                                        None,
                                        &tcp_rx_buf[..n],
                                    );
                                    sess.local_seq = sess.local_seq.wrapping_add(n as u32);
                                    let _ = send_reply_ipv4(sess.origin, fd, bpf_fd, &seg, metrics);
                                }
                                Err(ref e)
                                    if e.kind() == ErrorKind::WouldBlock
                                        || e.kind() == ErrorKind::Interrupted =>
                                {
                                    break;
                                }
                                Err(_) => {
                                    dead_tcp_keys.push((key, true));
                                    break;
                                }
                            }
                        }
                    }
                    TcpBridgeState::Closing => {
                        dead_tcp_keys.push((key, false));
                    }
                }
            }));
            if flow_res.is_err() {
                metrics.panics_recovered.fetch_add(1, Ordering::Relaxed);
                dead_tcp_keys.push((key, true));
            }
        }
        if !dead_tcp_keys.is_empty() {
            for (k, send_rst) in dead_tcp_keys {
                if let Some(sess) = tcp_sessions.remove(&k) {
                    if send_rst {
                        let rst = build_ipv4_tcp_packet_with_mss(
                            sess.remote_ip,
                            sess.remote_port,
                            sess.client_ip,
                            sess.client_port,
                            sess.local_seq,
                            sess.client_ack,
                            TCP_FLAG_RST | TCP_FLAG_ACK,
                            0,
                            None,
                            &[],
                        );
                        let _ = send_reply_ipv4(sess.origin, fd, bpf_fd, &rst, metrics);
                    }
                }
            }
            metrics.tcp_sessions.store(tcp_sessions.len() + smol_sessions.len(), Ordering::Relaxed);
        }

        // 2a. Drive RFC-compliant smoltcp TCP sessions (isolated per flow)
        let mut earliest_smol_poll_ms: Option<u64> = None;
        if !smol_sessions.is_empty() {
            let mut dead_smol_keys: Vec<(FlowKey, bool)> = Vec::new();
            let smol_count_now = smol_sessions.len();
            for (&key, sess) in smol_sessions.iter_mut() {
                let sess_origin = sess.origin;
                let flow_res = catch_unwind(AssertUnwindSafe(|| {
                    let outcome = sess.drive(&mut smol_scratch, |reply_ip| {
                        let _ = send_reply_ipv4(sess_origin, fd, bpf_fd, reply_ip, metrics);
                    });
                    if outcome.did_work {
                        did_work = true;
                    }
                    if outcome.just_established && matches!(sess_origin, PacketOrigin::HotspotBpf { .. }) {
                        smol_health.record_established();
                        if !smol_first_syn_logged || smol_last_log_at.elapsed() >= Duration::from_secs(30) {
                            smol_first_syn_logged = true;
                            smol_last_log_at = Instant::now();
                            eprintln!(
                                "[cellular-curse][smoltcp] hotspot flow established: {}:{} -> {}:{} (active_smoltcp={})",
                                sess.client_ip, sess.client_port, sess.remote_ip, sess.remote_port, smol_count_now
                            );
                        }
                    }
                    if outcome.dead {
                        dead_smol_keys.push((key, outcome.send_rst));
                    } else if let Some(ms) = outcome.next_poll_ms {
                        earliest_smol_poll_ms = Some(match earliest_smol_poll_ms {
                            Some(cur) => cur.min(ms),
                            None => ms,
                        });
                    }
                }));
                if flow_res.is_err() {
                    metrics.panics_recovered.fetch_add(1, Ordering::Relaxed);
                    dead_smol_keys.push((key, true));
                }
            }
            if !dead_smol_keys.is_empty() {
                for (k, abort_rst) in dead_smol_keys {
                    if let Some(mut s) = smol_sessions.remove(&k) {
                        if abort_rst {
                            let sess_origin = s.origin;
                            s.abort_and_drain(|reply_ip| {
                                let _ = send_reply_ipv4(sess_origin, fd, bpf_fd, reply_ip, metrics);
                            });
                        }
                    }
                }
                metrics.tcp_sessions.store(tcp_sessions.len() + smol_sessions.len(), Ordering::Relaxed);
                metrics.smoltcp_sessions.store(smol_sessions.len(), Ordering::Relaxed);
            }
        }
        publish_smol_flow_diag(&mut smol_sessions, &mut last_smol_diag);
        if smol_health.check_trip() {
            eprintln!(
                "[cellular-curse] تحذير: فشل محرك TCP الذكي (smoltcp) في إتمام اتصالات الهوتسبوت — تم التبديل التلقائي الآمن للجسر التقليدي دون تعديل إعداداتك المحفوظة."
            );
        }

        // 2b. Poll unified non-blocking DNS queries (Utun + HotspotBpf)
        if !pending_dns.is_empty() {
            let mut keep_dns = Vec::with_capacity(pending_dns.len());
            for q in pending_dns {
                match q.socket.recv_from(&mut udp_rx_buf) {
                    Ok((n, _)) if n > 0 => {
                        did_work = true;
                        let resp_ip = build_ipv4_udp_packet(
                            q.dst_ip,
                            q.dst_port,
                            q.client_ip,
                            q.client_port,
                            &udp_rx_buf[..n],
                        );
                        if send_reply_ipv4(q.origin, fd, bpf_fd, &resp_ip, metrics) {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(ref e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted =>
                    {
                        if q.created_at.elapsed() < Duration::from_millis(950) {
                            keep_dns.push(q);
                        }
                    }
                    _ => {}
                }
            }
            pending_dns = keep_dns;
        }
        if !pending_dns_v6.is_empty() && bpf_fd >= 0 {
            let mut keep_dns_v6 = Vec::with_capacity(pending_dns_v6.len());
            for q in pending_dns_v6 {
                match q.socket.recv(&mut udp_rx_buf) {
                    Ok(n) if n > 0 => {
                        did_work = true;
                        let resp_v6 = build_ipv6_udp_packet(
                            q.dst_ip,
                            q.dst_port,
                            q.client_ip,
                            q.client_port,
                            &udp_rx_buf[..n],
                        );
                        let eth = build_eth_ipv6_frame(q.client_mac, q.gw_mac, &resp_v6);
                        if darwin::bpf_write(bpf_fd, &eth).is_ok() {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if q.created_at.elapsed() < Duration::from_secs(4) {
                            keep_dns_v6.push(q);
                        }
                    }
                    _ => {}
                }
            }
            pending_dns_v6 = keep_dns_v6;
        }
        if !pending_utun_dns_v6.is_empty() {
            let mut keep_utun_v6 = Vec::with_capacity(pending_utun_dns_v6.len());
            for q in pending_utun_dns_v6 {
                match q.socket.recv(&mut udp_rx_buf) {
                    Ok(n) if n > 0 => {
                        did_work = true;
                        let resp_v6 = build_ipv6_udp_packet(
                            q.dst_ip,
                            q.dst_port,
                            q.client_ip,
                            q.client_port,
                            &udp_rx_buf[..n],
                        );
                        if write_utun_ipv6(fd, &resp_v6).is_ok() {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                            metrics.packets_tx.fetch_add(1, Ordering::Relaxed);
                            metrics.bytes_tx.fetch_add(resp_v6.len() as u64, Ordering::Relaxed);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if q.created_at.elapsed() < Duration::from_secs(4) {
                            keep_utun_v6.push(q);
                        }
                    }
                    _ => {}
                }
            }
            pending_utun_dns_v6 = keep_utun_v6;
        }

        // 2c. Poll background Fake-IP real-IP warmups (for Hotspot UDP flows)
        if !fake_ip_warmups.is_empty() {
            let mut keep_warmups = Vec::with_capacity(fake_ip_warmups.len());
            for w in fake_ip_warmups {
                match w.socket.recv_from(&mut udp_rx_buf) {
                    Ok((n, _)) if n > 12 => {
                        did_work = true;
                        if let Some(real_ip) = extract_first_dns_a_record(&udp_rx_buf[..n]) {
                            fake_ip_pool.record_real_ip(w.fake_ip, real_ip);
                        }
                    }
                    Err(ref e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted =>
                    {
                        if w.created_at.elapsed() < Duration::from_millis(1500) {
                            keep_warmups.push(w);
                        }
                    }
                    _ => {}
                }
            }
            fake_ip_warmups = keep_warmups;
        }

        // 3. Poll active UDP NAT sockets for return traffic (shared by Utun + HotspotBpf)
        for sess in udp_sessions.values_mut() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                for _ in 0..MAX_UDP_RECV_PER_TICK {
                    match sess.socket.recv_from(&mut udp_rx_buf) {
                        Ok((n, from)) if n > 0 => {
                            if let Some((remote_ip, remote_port)) =
                                decode_udp_peer_ipv4(from, sess.nat64_prefix)
                            {
                                if sess.allows_remote_ip(remote_ip) {
                                    did_work = true;
                                    sess.last_active = Instant::now();
                                    let reply_src_ip = if matches!(sess.origin, PacketOrigin::HotspotBpf { .. }) {
                                        fake_ip_pool.lookup_fake_for_real(remote_ip).unwrap_or(remote_ip)
                                    } else {
                                        remote_ip
                                    };
                                    let client_label = sess.client_ip.to_string();
                                    crate::game_servers::note_udp_in(&client_label, remote_ip, remote_port, n);
                                    if crate::game_servers::is_blocked(remote_ip) {
                                        continue;
                                    }
                                    if !crate::game_servers::allow_limited(&client_label, remote_ip, n, true) {
                                        continue;
                                    }
                                    let resp_ip = build_ipv4_udp_packet(
                                        reply_src_ip,
                                        remote_port,
                                        sess.client_ip,
                                        sess.client_port,
                                        &udp_rx_buf[..n],
                                    );
                                    if let Some(d) = crate::game_servers::delay_for(remote_ip, true) {
                                        crate::game_servers::enqueue_delayed(d, true, reply_origin(sess.origin), sess.client_ip, sess.client_port, remote_ip, remote_port, resp_ip);
                                        continue;
                                    }
                                    let _ = send_reply_ipv4(sess.origin, fd, bpf_fd, &resp_ip, metrics);
                                }
                            }
                        }
                        _ => break,
                    }
                }
            }));
        }

        // 3a. Deliver due delayed game UDP packets (per-server delay/jitter queue).
        if crate::game_servers::delay_queue_pending() {
            for d in crate::game_servers::drain_delayed() {
                let origin = if d.origin.hotspot {
                    PacketOrigin::HotspotBpf { client_mac: d.origin.client_mac, gw_mac: d.origin.gw_mac }
                } else {
                    PacketOrigin::Utun
                };
                if d.download {
                    let _ = send_reply_ipv4(origin, fd, bpf_fd, &d.packet, metrics);
                } else {
                    let key = ClientUdpKey { client_ip: d.client_ip, client_port: d.client_port };
                    if let Some(sess) = udp_sessions.get_mut(&key) {
                        let target = if let Some(prefix) = sess.nat64_prefix {
                            SocketAddr::V6(SocketAddrV6::new(darwin::synthesize_nat64_v6(d.server_ip, prefix), d.server_port, 0, 0))
                        } else {
                            SocketAddr::V4(SocketAddrV4::new(d.server_ip, d.server_port))
                        };
                        let _ = sess.socket.send_to(&d.packet, target);
                    }
                }
                did_work = true;
            }
        }

        // 3b. Lock-free atomic check for hotspot interface state changes from background monitor thread.
        // Zero syscalls (no getifaddrs/sysctl) during steady-state packet forwarding!
        let cur_probe_gen = hs_probe_gen.load(Ordering::Acquire);
        if cur_probe_gen != last_seen_probe_gen {
            last_seen_probe_gen = cur_probe_gen;
            let hs_if = guard.hotspot_if.clone();
            let probe = hs_probe_state.lock().ok().map(|s| s.clone()).unwrap_or_default();

            if let Some(gw) = probe.live_gw {
                let need_reopen = guard.bpf_fd < 0 || hotspot_gw_ip != Some(gw);
                if need_reopen && (utun_cfg.hotspot_router_enabled || (utun_cfg.intercept_dns && dns_enabled)) {
                    if guard.gw_dns_sink_v6_fd >= 0 {
                        darwin::close_fd(guard.gw_dns_sink_v6_fd);
                        guard.gw_dns_sink_v6_fd = -1;
                    }
                    if guard.gw_dns_sink_fd >= 0 {
                        darwin::close_fd(guard.gw_dns_sink_fd);
                        guard.gw_dns_sink_fd = -1;
                    }
                    if guard.bpf_fd >= 0 {
                        darwin::close_fd(guard.bpf_fd);
                        guard.bpf_fd = -1;
                    }
                    if let Ok((new_bfd, new_blen)) = darwin::open_bpf_iface(&hs_if) {
                        guard.bpf_fd = new_bfd;
                        bpf_buflen = new_blen;
                        if bpf_buf.len() < bpf_buflen.max(32768) {
                            bpf_buf.resize(bpf_buflen.max(32768), 0);
                        }
                        hotspot_gw_ip = Some(gw);
                        hotspot_subnet = probe.live_subnet.or_else(|| Some(Ipv4Subnet::from_gateway_default(gw)));
                        hotspot_gw_mac = probe.live_mac;
                    }
                }
                if utun_cfg.hotspot_router_enabled && guard.bpf_fd >= 0 && !hotspot_router_active {
                    if let Ok(flag_path) = disable_ip_forwarding_safely(&hs_if) {
                        guard.forwarding_flag_path = Some(flag_path);
                        hotspot_router_active = true;
                        hs_router_flag.store(true, Ordering::Relaxed);
                        metrics.hotspot_router_active.store(true, Ordering::SeqCst);
                        metrics.ip_forwarding_disabled.store(true, Ordering::SeqCst);
                    }
                }
                if hotspot_router_active {
                    if guard.gw_dns_sink_fd < 0 {
                        if let Ok(sfd) = darwin::bind_udp_reuse_v4(gw, 53) {
                            guard.gw_dns_sink_fd = sfd;
                        }
                    }
                    if guard.gw_dns_sink_v6_fd < 0 {
                        if let Ok(sfd6) = darwin::bind_udp_reuse_v6_ll(&hs_if, 53) {
                            guard.gw_dns_sink_v6_fd = sfd6;
                        }
                    }
                }
            } else if guard.bpf_fd >= 0 || hotspot_router_active {
                restore_ip_forwarding(&guard.forwarding_flag_path, &hs_if, guard.restore_clients_v6);
                guard.forwarding_flag_path = None;
                if guard.gw_dns_sink_v6_fd >= 0 {
                    darwin::close_fd(guard.gw_dns_sink_v6_fd);
                    guard.gw_dns_sink_v6_fd = -1;
                }
                if guard.gw_dns_sink_fd >= 0 {
                    darwin::close_fd(guard.gw_dns_sink_fd);
                    guard.gw_dns_sink_fd = -1;
                }
                if guard.bpf_fd >= 0 {
                    darwin::close_fd(guard.bpf_fd);
                    guard.bpf_fd = -1;
                }
                hotspot_router_active = false;
                hs_router_flag.store(false, Ordering::Relaxed);
                hotspot_gw_ip = None;
                hotspot_subnet = None;
                hotspot_gw_mac = None;
                metrics.hotspot_router_active.store(false, Ordering::SeqCst);
                metrics.ip_forwarding_disabled.store(false, Ordering::SeqCst);
            }

            metrics.dns_v4_gw_armed.store(guard.bpf_fd >= 0 && hotspot_gw_ip.is_some() && dns_enabled, Ordering::Relaxed);
            metrics.dns_v6_ll_armed.store(guard.bpf_fd >= 0 && dns_enabled, Ordering::Relaxed);
            metrics.dns_v4_sink_armed.store(guard.gw_dns_sink_fd >= 0, Ordering::Relaxed);
            metrics.dns_v6_sink_armed.store(guard.gw_dns_sink_v6_fd >= 0, Ordering::Relaxed);
        }

        // 4. Periodic GC of idle UDP and TCP sessions
        if last_gc.elapsed() >= Duration::from_secs(5) {
            let udp_cutoff = Duration::from_secs(UDP_SESSION_IDLE_SECS);
            udp_sessions.retain(|_, s| s.last_active.elapsed() < udp_cutoff);
            metrics.udp_sessions.store(udp_sessions.len(), Ordering::Relaxed);

            let tcp_cutoff = Duration::from_secs(TCP_SESSION_IDLE_SECS);
            tcp_sessions.retain(|_, s| s.last_active.elapsed() < tcp_cutoff);
            metrics.tcp_sessions.store(tcp_sessions.len(), Ordering::Relaxed);
            last_gc = Instant::now();
        }

        if did_work {
            let elapsed_us = tick_start.elapsed().as_micros() as u64;
            if elapsed_us > lat_cur_max_us {
                lat_cur_max_us = elapsed_us;
            }
            if lat_window_start.elapsed() >= Duration::from_secs(60) {
                lat_prev_max_us = lat_cur_max_us;
                lat_cur_max_us = 0;
                lat_window_start = Instant::now();
            }
            metrics
                .max_pkt_us_1m
                .store(lat_cur_max_us.max(lat_prev_max_us), Ordering::Relaxed);
        } else {
            if lat_window_start.elapsed() >= Duration::from_secs(60) {
                lat_prev_max_us = lat_cur_max_us;
                lat_cur_max_us = 0;
                lat_window_start = Instant::now();
                metrics
                    .max_pkt_us_1m
                    .store(lat_prev_max_us, Ordering::Relaxed);
            }
            // Event-driven poll(2) over utun + BPF + all active UDP/TCP/DNS sockets:
            // wakes in microseconds when any packet arrives (eliminates iOS timer-coalesced sleep latency).
            #[cfg(unix)]
            {
                poll_fds.clear();
                if fd >= 0 {
                    poll_fds.push(fd);
                }
                if guard.bpf_fd >= 0 {
                    poll_fds.push(guard.bpf_fd);
                }
                for s in udp_sessions.values() {
                    poll_fds.push(s.socket.as_raw_fd());
                }
                for s in tcp_sessions.values() {
                    poll_fds.push(s.stream.as_raw_fd());
                }
                for s in smol_sessions.values() {
                    poll_fds.push(s.stream.as_raw_fd());
                }
                for q in &pending_dns {
                    poll_fds.push(q.socket.as_raw_fd());
                }
                for q in &pending_dns_v6 {
                    poll_fds.push(q.socket.as_raw_fd());
                }
                for q in &pending_utun_dns_v6 {
                    poll_fds.push(q.socket.as_raw_fd());
                }
                let mut poll_timeout_ms = earliest_smol_poll_ms
                    .map(|ms| ms.clamp(1, 15) as i32)
                    .unwrap_or(15);
                if crate::game_servers::delay_queue_pending() {
                    poll_timeout_ms = 1;
                }
                if poll_fds.is_empty() {
                    std::thread::sleep(Duration::from_millis(5));
                } else {
                    let _ = darwin::poll_read_fds(&poll_fds, poll_timeout_ms);
                }
            }
            #[cfg(not(unix))]
            {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    metrics.udp_sessions.store(0, Ordering::Relaxed);
    metrics.tcp_sessions.store(0, Ordering::Relaxed);
}

fn evict_oldest_udp_session(sessions: &mut HashMap<ClientUdpKey, UdpNatSession>) {
    if let Some(oldest_key) = sessions
        .iter()
        .min_by_key(|(_, s)| s.last_active)
        .map(|(k, _)| *k)
    {
        sessions.remove(&oldest_key);
    }
}

fn evict_oldest_tcp_session(sessions: &mut HashMap<FlowKey, TcpProxySession>) {
    if let Some(oldest_key) = sessions
        .iter()
        .min_by_key(|(_, s)| s.last_active)
        .map(|(k, _)| *k)
    {
        sessions.remove(&oldest_key);
    }
}

fn create_bound_udp_socket(uplink_iface: &str, is_v6: bool) -> std::io::Result<UdpSocket> {
    let bind_addr = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_nonblocking(true)?;
    #[cfg(unix)]
    {
        if !uplink_iface.is_empty() && uplink_iface != "auto" && uplink_iface != "lo0" {
            let _ = darwin::bind_socket_if(sock.as_raw_fd(), is_v6, uplink_iface);
        }
    }
    Ok(sock)
}

fn write_utun_ipv4(fd: i32, ip_pkt: &[u8], metrics: &UtunMetrics) -> bool {
    let frame_len = 4 + ip_pkt.len();
    let res = if frame_len <= 1536 {
        let mut stack_frame = [0u8; 1536];
        stack_frame[0..4].copy_from_slice(&DARWIN_AF_INET.to_be_bytes());
        stack_frame[4..frame_len].copy_from_slice(ip_pkt);
        darwin::utun_write(fd, &stack_frame[..frame_len])
    } else {
        let mut frame = Vec::with_capacity(frame_len);
        frame.extend_from_slice(&DARWIN_AF_INET.to_be_bytes());
        frame.extend_from_slice(ip_pkt);
        darwin::utun_write(fd, &frame)
    };
    match res {
        Ok(n) if n > 4 => {
            metrics.packets_tx.fetch_add(1, Ordering::Relaxed);
            metrics.bytes_tx.fetch_add((n - 4) as u64, Ordering::Relaxed);
            true
        }
        _ => false,
    }
}

/// Pure Rust RFC 1071 ones-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an ICMP Type 3 Code 3 (Port Unreachable) packet for fast QUIC (UDP/443) rejection.
pub fn build_icmp_port_unreachable(
    client_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    orig_ip_pkt: &[u8],
) -> Option<Vec<u8>> {
    if orig_ip_pkt.len() < 20 {
        return None;
    }
    let ihl = ((orig_ip_pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || orig_ip_pkt.len() < ihl {
        return None;
    }
    let quote_len = (ihl + 8).min(orig_ip_pkt.len());
    let mut icmp = Vec::with_capacity(8 + quote_len);
    icmp.extend_from_slice(&[3u8, 3u8, 0, 0, 0, 0, 0, 0]);
    icmp.extend_from_slice(&orig_ip_pkt[..quote_len]);
    let csum = internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let total_len = (20 + icmp.len()) as u16;
    let mut ip = vec![0u8; total_len as usize];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_ICMP;
    ip[12..16].copy_from_slice(&remote_ip.octets());
    ip[16..20].copy_from_slice(&client_ip.octets());
    let ip_csum = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    ip[20..].copy_from_slice(&icmp);
    Some(ip)
}

pub fn build_icmp_echo_reply(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, icmp: &[u8]) -> Option<Vec<u8>> {
    if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let mut reply_icmp = icmp.to_vec();
    reply_icmp[0] = 0;
    reply_icmp[1] = 0;
    reply_icmp[2] = 0;
    reply_icmp[3] = 0;
    let csum = internet_checksum(&reply_icmp);
    reply_icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let total_len = (20 + reply_icmp.len()) as u16;
    let mut ip = vec![0u8; 20 + reply_icmp.len()];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_ICMP;
    ip[12..16].copy_from_slice(&dst_ip.octets());
    ip[16..20].copy_from_slice(&src_ip.octets());
    let ip_csum = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    ip[20..].copy_from_slice(&reply_icmp);
    Some(ip)
}

pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut pkt = vec![0u8; total_len as usize];

    pkt[0] = 0x45;
    pkt[1] = 0;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(IP_PROTO_UDP);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let mut udp_csum = internet_checksum(&pseudo);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window: u16,
    include_mss_opt: bool,
    payload: &[u8],
) -> Vec<u8> {
    build_ipv4_tcp_packet_with_mss(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        seq_num,
        ack_num,
        flags,
        window,
        if include_mss_opt {
            Some(TCP_MAX_SEG_PAYLOAD as u16)
        } else {
            None
        },
        payload,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp_packet_with_mss(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window: u16,
    mss_opt: Option<u16>,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_hdr_len = if mss_opt.is_some() { 24usize } else { 20usize };
    let tcp_len = tcp_hdr_len + payload.len();
    let total_len = (20 + tcp_len) as u16;
    let mut pkt = vec![0u8; total_len as usize];

    pkt[0] = 0x45;
    pkt[1] = 0;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let tcp = &mut pkt[20..];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq_num.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack_num.to_be_bytes());
    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    if let Some(mss_val) = mss_opt {
        let mss = mss_val.to_be_bytes();
        tcp[20] = 2;
        tcp[21] = 4;
        tcp[22] = mss[0];
        tcp[23] = mss[1];
    }
    tcp[tcp_hdr_len..].copy_from_slice(payload);

    let tcp_len_u16 = tcp_len as u16;
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(IP_PROTO_TCP);
    pseudo.extend_from_slice(&tcp_len_u16.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let tcp_csum = internet_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}


pub struct BpfDnsHit<'a> {
    pub client_mac: [u8; 6],
    pub gw_mac: [u8; 6],
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Parses Darwin `struct bpf_hdr` records and extracts IPv4 UDP/53 queries targeting `gateway_ip`.
pub fn parse_bpf_dns_queries<'a>(buf: &'a [u8], gateway_ip: Ipv4Addr) -> Vec<BpfDnsHit<'a>> {
    let mut hits = Vec::new();
    let mut offset = 0usize;
    while offset + 18 <= buf.len() {
        let caplen = u32::from_ne_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
        ]) as usize;
        let hdrlen = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
        if hdrlen < 18 || offset + hdrlen + caplen > buf.len() {
            break;
        }
        let frame = &buf[offset + hdrlen..offset + hdrlen + caplen];
        if frame.len() >= 14 + 20 + 8 && frame[12] == 0x08 && frame[13] == 0x00 {
            let ip = &frame[14..];
            let version = ip[0] >> 4;
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            if version == 4 && ihl >= 20 && ip.len() >= ihl + 8 && ip[9] == IP_PROTO_UDP {
                let total_len = (u16::from_be_bytes([ip[2], ip[3]]) as usize).min(ip.len());
                if total_len >= ihl + 8 {
                    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                    let udp = &ip[ihl..total_len];
                    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
                    if dst_ip == gateway_ip
                        && src_ip != gateway_ip
                        && dst_port == 53
                        && udp_len >= 12 + 8
                        && udp_len <= udp.len()
                    {
                        let mut gw_mac = [0u8; 6];
                        let mut client_mac = [0u8; 6];
                        gw_mac.copy_from_slice(&frame[0..6]);
                        client_mac.copy_from_slice(&frame[6..12]);
                        hits.push(BpfDnsHit {
                            client_mac,
                            gw_mac,
                            client_ip: src_ip,
                            client_port: src_port,
                            dst_ip,
                            dst_port,
                            payload: &udp[8..udp_len],
                        });
                    }
                }
            }
        }
        let advance = (hdrlen + caplen + 3) & !3;
        if advance == 0 {
            break;
        }
        offset += advance;
    }
    hits
}


/// Parses an IPv6 packet, safely skipping standard extension headers (Hop-by-Hop, Routing,
/// Destination Options), and returns (src_ip, dst_ip, next_header, l4_payload).
pub fn parse_ipv6_l4(ip_pkt: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr, u8, &[u8])> {
    if ip_pkt.len() < 40 || (ip_pkt[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]) as usize;
    let total_end = (40 + payload_len).min(ip_pkt.len());
    let mut next_hdr = ip_pkt[6];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&ip_pkt[8..24]);
    dst_bytes.copy_from_slice(&ip_pkt[24..40]);
    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);
    let mut off = 40usize;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                if off + 2 > total_end {
                    return None;
                }
                let ext_len = (ip_pkt[off + 1] as usize + 1) * 8;
                next_hdr = ip_pkt[off];
                off = off.checked_add(ext_len)?;
                if off > total_end {
                    return None;
                }
            }
            _ => break,
        }
    }
    Some((src_ip, dst_ip, next_hdr, &ip_pkt[off..total_end]))
}

/// Computes the RFC 8200 IPv6 upper-layer pseudo-header + transport segment checksum.
pub fn ipv6_transport_checksum(src_ip: Ipv6Addr, dst_ip: Ipv6Addr, next_hdr: u8, segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src_ip.octets();
    let d = dst_ip.octets();
    for chunk in s.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in d.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let len_be = (segment.len() as u32).to_be_bytes();
    sum += u16::from_be_bytes([len_be[0], len_be[1]]) as u32;
    sum += u16::from_be_bytes([len_be[2], len_be[3]]) as u32;
    sum += next_hdr as u32;
    let mut i = 0usize;
    while i + 1 < segment.len() {
        sum += u16::from_be_bytes([segment[i], segment[i + 1]]) as u32;
        i += 2;
    }
    if i < segment.len() {
        sum += (segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an IPv6 + UDP packet with a valid RFC 8200 mandatory UDP checksum (0x0000 -> 0xFFFF).
fn write_utun_ipv6(fd: i32, ipv6_pkt: &[u8]) -> Result<usize, i32> {
    let mut frame = Vec::with_capacity(4 + ipv6_pkt.len());
    frame.extend_from_slice(&DARWIN_AF_INET6.to_be_bytes());
    frame.extend_from_slice(ipv6_pkt);
    darwin::utun_write(fd, &frame)
}

pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0u8; 40 + 8 + payload.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let mut csum = ipv6_transport_checksum(src_ip, dst_ip, 17, &pkt[40..]);
    if csum == 0 {
        csum = 0xffff;
    }
    pkt[46..48].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Builds an IPv6 + TCP RST|ACK packet (used to bounce IPv6 TCP/53 back to UDP/53).
pub fn build_ipv6_tcp_rst_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    ack_num: u32,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + 20];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
    pkt[6] = 6; // TCP
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[48..52].copy_from_slice(&ack_num.to_be_bytes());
    pkt[52] = 0x50; // 20-byte TCP header
    pkt[53] = 0x14; // RST | ACK
    let csum = ipv6_transport_checksum(src_ip, dst_ip, 6, &pkt[40..]);
    pkt[56..58].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Wraps an IPv6 packet in a 14-byte Ethernet II frame (EtherType 0x86DD).
pub fn build_eth_ipv6_frame(dst_mac: [u8; 6], src_mac: [u8; 6], ipv6_pkt: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + ipv6_pkt.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&[0x86, 0xdd]);
    frame.extend_from_slice(ipv6_pkt);
    frame
}

#[derive(Debug, PartialEq, Eq)]
pub enum BpfFrame<'a> {
    Arp {
        sender_mac: [u8; 6],
        sender_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
        opcode: u16,
    },
    Ipv4 {
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        ip_pkt: &'a [u8],
    },
    Ipv6 {
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        ip_pkt: &'a [u8],
    },
}

/// Parses all Darwin `struct bpf_hdr` Ethernet records in `buf` (ARP + IPv4), respecting 4-byte BPF_WORDALIGN.
pub fn parse_bpf_frames<'a>(buf: &'a [u8]) -> Vec<BpfFrame<'a>> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset + 18 <= buf.len() {
        let caplen = u32::from_ne_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
        ]) as usize;
        let hdrlen = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
        if hdrlen < 18 || offset + hdrlen + caplen > buf.len() {
            break;
        }
        let frame = &buf[offset + hdrlen..offset + hdrlen + caplen];
        if frame.len() >= 14 {
            let mut dst_mac = [0u8; 6];
            let mut src_mac = [0u8; 6];
            dst_mac.copy_from_slice(&frame[0..6]);
            src_mac.copy_from_slice(&frame[6..12]);
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            if ethertype == 0x0800 && frame.len() >= 14 + 20 {
                frames.push(BpfFrame::Ipv4 {
                    dst_mac,
                    src_mac,
                    ip_pkt: &frame[14..],
                });
            } else if ethertype == 0x86dd && frame.len() >= 14 + 40 {
                frames.push(BpfFrame::Ipv6 {
                    dst_mac,
                    src_mac,
                    ip_pkt: &frame[14..],
                });
            } else if ethertype == 0x0806 && frame.len() >= 14 + 28 {
                let arp = &frame[14..];
                let htype = u16::from_be_bytes([arp[0], arp[1]]);
                let ptype = u16::from_be_bytes([arp[2], arp[3]]);
                let opcode = u16::from_be_bytes([arp[6], arp[7]]);
                if htype == 1 && ptype == 0x0800 && arp[4] == 6 && arp[5] == 4 {
                    let mut sender_mac = [0u8; 6];
                    sender_mac.copy_from_slice(&arp[8..14]);
                    let sender_ip = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
                    let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
                    frames.push(BpfFrame::Arp {
                        sender_mac,
                        sender_ip,
                        target_ip,
                        opcode,
                    });
                }
            }
        }
        let advance = (hdrlen + caplen + 3) & !3;
        if advance == 0 {
            break;
        }
        offset += advance;
    }
    frames
}

/// Anti-loop + subnet filter for bridge100 IPv4 frames.
/// Rejects self-injected frames (src_mac == gw_mac), gateway-originated frames (src_ip == gw_ip),
/// and any packet whose source IP is not a valid hotspot client inside `subnet`.
pub fn should_accept_hotspot_frame(
    src_mac: [u8; 6],
    gw_mac: Option<[u8; 6]>,
    ip_pkt: &[u8],
    subnet: &Ipv4Subnet,
) -> bool {
    if let Some(gm) = gw_mac {
        if src_mac == gm {
            return false;
        }
    }
    if ip_pkt.len() < 20 {
        return false;
    }
    let version = ip_pkt[0] >> 4;
    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
    if version != 4 || ihl < 20 || ip_pkt.len() < ihl {
        return false;
    }
    let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
    subnet.contains_client(src_ip)
}

pub fn build_eth_ipv4_frame(dst_mac: [u8; 6], src_mac: [u8; 6], ipv4_pkt: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + ipv4_pkt.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(ipv4_pkt);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_echo_reply_has_valid_ip_and_icmp_checksums() {
        let req = [8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'C', b'C'];
        let reply = build_icmp_echo_reply(
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 18, 0, 2),
            &req,
        )
        .expect("icmp reply");
        assert_eq!(reply[0], 0x45);
        assert_eq!(reply[9], IP_PROTO_ICMP);
        assert_eq!(&reply[12..16], &[198, 18, 0, 2]);
        assert_eq!(&reply[16..20], &[198, 18, 0, 1]);
        assert_eq!(reply[20], 0);
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);
    }

    #[test]
    fn ipv4_udp_packet_checksum_verifies() {
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(198, 18, 0, 1),
            54321,
            b"hello-utun",
        );
        assert_eq!(pkt.len(), 20 + 8 + 10);
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 53);
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 54321);
        assert_ne!(u16::from_be_bytes([pkt[26], pkt[27]]), 0);
    }

    #[test]
    fn ipv4_tcp_packet_checksum_verifies() {
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            Ipv4Addr::new(198, 18, 0, 1),
            51234,
            1000,
            2000,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            65535,
            true,
            b"",
        );
        assert_eq!(pkt.len(), 20 + 24);
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[1, 1, 1, 1, 198, 18, 0, 1, 0, IP_PROTO_TCP]);
        pseudo.extend_from_slice(&(24u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        assert_eq!(internet_checksum(&pseudo), 0);
    }

    #[test]
    fn calc_tcp_window_clamps_and_reduces_with_backpressure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let stream = TcpStream::connect(addr).expect("connect");
        let key = FlowKey {
            client_ip: Ipv4Addr::new(198, 18, 0, 1),
            client_port: 40000,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        let mut sess = TcpProxySession::new(stream, PacketOrigin::Utun, false, key, None, 100, 200);
        assert_eq!(calc_tcp_window(&sess), 65535);
        sess.to_upstream = vec![0u8; 260_000];
        assert_eq!(calc_tcp_window(&sess), 2144);
        sess.to_upstream = vec![0u8; 300_000];
        assert_eq!(calc_tcp_window(&sess), 0);
    }

    #[test]
    fn bpf_dns_query_parser_and_eth_builder_work() {
        let dns_payload = [0x12u8, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 3, b'a', b'p', b'i', 0];
        let ipv4 = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 20, 10, 2),
            55123,
            Ipv4Addr::new(172, 20, 10, 1),
            53,
            &dns_payload,
        );
        let client_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
        let gw_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let eth = build_eth_ipv4_frame(gw_mac, client_mac, &ipv4);

        let mut bpf_rec = vec![0u8; 20];
        let caplen = eth.len() as u32;
        bpf_rec[8..12].copy_from_slice(&caplen.to_ne_bytes());
        bpf_rec[12..16].copy_from_slice(&caplen.to_ne_bytes());
        bpf_rec[16..18].copy_from_slice(&(20u16).to_ne_bytes());
        bpf_rec.extend_from_slice(&eth);

        let hits = parse_bpf_dns_queries(&bpf_rec, Ipv4Addr::new(172, 20, 10, 1));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].client_ip, Ipv4Addr::new(172, 20, 10, 2));
        assert_eq!(hits[0].client_port, 55123);
        assert_eq!(hits[0].client_mac, client_mac);
        assert_eq!(hits[0].gw_mac, gw_mac);
        assert_eq!(hits[0].payload, &dns_payload);
    }

    #[test]
    fn nat2_decode_udp_peer_ipv4_handles_v4_mapped_and_nat64() {
        use std::net::Ipv6Addr;

        let v4_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 3478));
        assert_eq!(
            decode_udp_peer_ipv4(v4_addr, None),
            Some((Ipv4Addr::new(8, 8, 8, 8), 3478))
        );

        let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0101, 0x0101);
        assert_eq!(
            decode_udp_peer_ipv4(SocketAddr::V6(SocketAddrV6::new(mapped, 3479, 0, 0)), None),
            Some((Ipv4Addr::new(1, 1, 1, 1), 3479))
        );

        let wkp = darwin::WELL_KNOWN_NAT64_PREFIX;
        let synth = darwin::synthesize_nat64_v6(Ipv4Addr::new(9, 9, 9, 9), wkp);
        assert_eq!(
            decode_udp_peer_ipv4(SocketAddr::V6(SocketAddrV6::new(synth, 5353, 0, 0)), Some(wkp)),
            Some((Ipv4Addr::new(9, 9, 9, 9), 5353))
        );
        assert_eq!(
            decode_udp_peer_ipv4(SocketAddr::V6(SocketAddrV6::new(synth, 5353, 0, 0)), None),
            None
        );
    }

    #[test]
    fn nat2_address_restricted_cone_tracks_and_bounds_allowed_ips() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let mut sess = UdpNatSession::new(sock, PacketOrigin::Utun, Ipv4Addr::new(172, 20, 10, 2), 3074, None);
        let first = Ipv4Addr::new(198, 51, 100, 1);
        sess.allow_remote_ip(first);
        assert!(sess.allows_remote_ip(first));
        assert!(!sess.allows_remote_ip(Ipv4Addr::new(203, 0, 113, 9)));

        for i in 1..=MAX_UDP_ALLOWED_PEERS {
            let ip = Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 1);
            sess.allow_remote_ip(ip);
        }
        assert!(!sess.allows_remote_ip(first));
        assert_eq!(sess.allowed_remote_ips.len(), MAX_UDP_ALLOWED_PEERS);
        assert_eq!(sess.allowed_remote_order.len(), MAX_UDP_ALLOWED_PEERS);
    }

    #[test]
    fn ipv4_subnet_parse_and_client_filter() {
        let gw = Ipv4Addr::new(172, 20, 10, 1);
        let sub = Ipv4Subnet::parse_cidr("172.20.10.0/28", gw).expect("parse cidr");
        assert!(!sub.contains_client(Ipv4Addr::new(172, 20, 10, 0))); // network
        assert!(!sub.contains_client(Ipv4Addr::new(172, 20, 10, 1))); // gateway
        assert!(sub.contains_client(Ipv4Addr::new(172, 20, 10, 2)));  // client 1
        assert!(sub.contains_client(Ipv4Addr::new(172, 20, 10, 14))); // client 13
        assert!(!sub.contains_client(Ipv4Addr::new(172, 20, 10, 15))); // broadcast
        assert!(!sub.contains_client(Ipv4Addr::new(198, 18, 0, 1)));  // phone utun
        assert!(!sub.contains_client(Ipv4Addr::new(1, 1, 1, 1)));     // external
    }

    #[test]
    fn bpf_frame_parser_handles_ipv4_arp_and_anti_loop() {
        let gw_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let client_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let gw_ip = Ipv4Addr::new(172, 20, 10, 1);
        let client_ip = Ipv4Addr::new(172, 20, 10, 3);
        let sub = Ipv4Subnet::parse_cidr("172.20.10.0/28", gw_ip).unwrap();

        // Build BPF buffer with 1 IPv4 client frame + 1 self-injected frame + 1 ARP frame
        let ip_pkt = build_ipv4_udp_packet(client_ip, 51234, Ipv4Addr::new(1, 1, 1, 1), 443, b"hi");
        let eth_client = build_eth_ipv4_frame(gw_mac, client_mac, &ip_pkt);
        let eth_self = build_eth_ipv4_frame(client_mac, gw_mac, &ip_pkt);

        let mut arp_eth = Vec::with_capacity(42);
        arp_eth.extend_from_slice(&[0xff; 6]);
        arp_eth.extend_from_slice(&client_mac);
        arp_eth.extend_from_slice(&[0x08, 0x06]);
        arp_eth.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        arp_eth.extend_from_slice(&client_mac);
        arp_eth.extend_from_slice(&client_ip.octets());
        arp_eth.extend_from_slice(&[0; 6]);
        arp_eth.extend_from_slice(&gw_ip.octets());

        let mut bpf_buf = Vec::new();
        for f in [&eth_client, &eth_self, &arp_eth] {
            let mut hdr = [0u8; 18];
            let cap = (f.len() as u32).to_ne_bytes();
            hdr[8..12].copy_from_slice(&cap);
            hdr[12..16].copy_from_slice(&cap);
            hdr[16..18].copy_from_slice(&(18u16).to_ne_bytes());
            bpf_buf.extend_from_slice(&hdr);
            bpf_buf.extend_from_slice(f);
            while bpf_buf.len() % 4 != 0 {
                bpf_buf.push(0);
            }
        }

        let parsed = parse_bpf_frames(&bpf_buf);
        assert_eq!(parsed.len(), 3);
        match &parsed[0] {
            BpfFrame::Ipv4 { src_mac, ip_pkt, .. } => {
                assert!(should_accept_hotspot_frame(*src_mac, Some(gw_mac), ip_pkt, &sub));
            }
            _ => panic!("expected IPv4 frame"),
        }
        match &parsed[1] {
            BpfFrame::Ipv4 { src_mac, ip_pkt, .. } => {
                // Self-injected frame MUST be rejected by anti-loop filter
                assert!(!should_accept_hotspot_frame(*src_mac, Some(gw_mac), ip_pkt, &sub));
            }
            _ => panic!("expected IPv4 frame"),
        }
        match &parsed[2] {
            BpfFrame::Arp { sender_mac, sender_ip, target_ip, opcode } => {
                assert_eq!(*sender_mac, client_mac);
                assert_eq!(*sender_ip, client_ip);
                assert_eq!(*target_ip, gw_ip);
                assert_eq!(*opcode, 1);
            }
            _ => panic!("expected ARP frame"),
        }
    }

    #[test]
    fn effective_mss_preserves_phone_default_and_clamps_when_needed() {
        let mut obf = crate::obfuscation::ObfuscationConfig::default();
        // Default phone config (mtu=1420, obf disabled) MUST preserve exact 1340 MSS
        assert_eq!(compute_effective_mss(1420, &obf), 1340);
        // Lower MTU clamps safely (1280 - 40 = 1240)
        assert_eq!(compute_effective_mss(1280, &obf), 1240);
        // Obfuscation MSS clamp enabled overrides cleanly
        obf.enabled = true;
        obf.tcp_mss_clamp = 1280;
        assert_eq!(compute_effective_mss(1420, &obf), 1240);
    }

    #[test]
    fn phone_and_hotspot_flow_keys_never_collide() {
        let phone_key = FlowKey {
            client_ip: Ipv4Addr::new(198, 18, 0, 1),
            client_port: 54321,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        let hotspot_key = FlowKey {
            client_ip: Ipv4Addr::new(172, 20, 10, 2),
            client_port: 54321,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        assert_ne!(phone_key, hotspot_key);

        let phone_udp = ClientUdpKey {
            client_ip: Ipv4Addr::new(198, 18, 0, 1),
            client_port: 55000,
        };
        let hotspot_udp = ClientUdpKey {
            client_ip: Ipv4Addr::new(172, 20, 10, 2),
            client_port: 55000,
        };
        assert_ne!(phone_udp, hotspot_udp);
    }

    #[test]
    fn forwarding_flag_roundtrip_and_recovery() {
        let tmp = format!("/tmp/cc-test-fwd-{}.flag", std::process::id());
        let _ = fs::remove_file(&tmp);
        assert!(!recover_forwarding_if_dirty_paths(&[tmp.as_str()]));
        write_flag_file_sync(&tmp).expect("write flag");
        assert!(Path::new(&tmp).exists());
        assert!(recover_forwarding_if_dirty_paths(&[tmp.as_str()]));
        assert!(!Path::new(&tmp).exists());
    }


    #[test]
    fn hotspot_dns_strips_aaaa_and_https_svcb_but_preserves_a() {
        // When Path-2 hotspot router is active, AAAA (28), SVCB (64), HTTPS (65) MUST be stripped
        // even if old config had clients_ipv6_enabled = true (block_clients_ipv6 = false)
        assert!(should_strip_hotspot_dns_qtype(28, true, false));
        assert!(should_strip_hotspot_dns_qtype(64, true, false));
        assert!(should_strip_hotspot_dns_qtype(65, true, false));
        // A (1) and TXT (16) MUST NOT be stripped
        assert!(!should_strip_hotspot_dns_qtype(1, true, true));
        assert!(!should_strip_hotspot_dns_qtype(16, true, true));
        // When both router and client IPv6 block are off, nothing is stripped
        assert!(!should_strip_hotspot_dns_qtype(28, false, false));
    }

    #[test]
    fn quic_blocking_preserves_phone_setting_and_protects_hotspot_antidpi() {
        // Phone (utun) strictly follows block_quic (unchanged behavior)
        assert!(!should_block_quic_for_origin(false, false, true));
        assert!(should_block_quic_for_origin(false, true, false));
        // Hotspot client blocks QUIC if block_quic OR antidpi_clients_enabled is true
        assert!(should_block_quic_for_origin(true, false, true));
        assert!(should_block_quic_for_origin(true, true, false));
        assert!(!should_block_quic_for_origin(true, false, false));
    }

    #[test]
    fn bpf_frame_parser_counts_ipv6_frames() {
        let gw_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let client_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let mut eth_v6 = Vec::with_capacity(54);
        eth_v6.extend_from_slice(&gw_mac);
        eth_v6.extend_from_slice(&client_mac);
        eth_v6.extend_from_slice(&[0x86, 0xdd]);
        eth_v6.extend_from_slice(&[0x60; 40]);

        let mut bpf_buf = Vec::new();
        let mut hdr = [0u8; 18];
        let cap = (eth_v6.len() as u32).to_ne_bytes();
        hdr[8..12].copy_from_slice(&cap);
        hdr[12..16].copy_from_slice(&cap);
        hdr[16..18].copy_from_slice(&(18u16).to_ne_bytes());
        bpf_buf.extend_from_slice(&hdr);
        bpf_buf.extend_from_slice(&eth_v6);

        let parsed = parse_bpf_frames(&bpf_buf);
        assert_eq!(parsed.len(), 1);
        match &parsed[0] {
            BpfFrame::Ipv6 { dst_mac, src_mac, ip_pkt } => {
                assert_eq!(*dst_mac, gw_mac);
                assert_eq!(*src_mac, client_mac);
                assert_eq!(ip_pkt.len(), 40);
            }
            other => panic!("expected Ipv6, got {:?}", other),
        }
    }


    #[test]
    fn fake_ip_pool_allocates_reuses_and_resolves_domain_and_real_ip() {
        let mut pool = FakeIpPool::new();
        let ip1 = pool.get_or_alloc("PornHub.com.");
        let ip2 = pool.get_or_alloc("pornhub.com");
        assert_eq!(ip1, ip2);
        assert!(FakeIpPool::is_fake_ip(ip1));
        assert_eq!(pool.lookup_domain(ip1), Some("pornhub.com"));

        let real = Ipv4Addr::new(66, 254, 114, 41);
        pool.record_real_ip(ip1, real);
        assert_eq!(pool.lookup_real_ip(ip1), Some(real));
        assert_eq!(pool.lookup_fake_for_real(real), Some(ip1));
    }

    #[test]
    fn fake_ip_skips_local_and_bypass_domains() {
        let bypass = vec!["push.apple.com".to_string()];
        assert!(FakeIpPool::should_use_fake_ip("pornhub.com", &bypass));
        assert!(FakeIpPool::should_use_fake_ip("www.pornhub.com", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("captive.apple.com", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("push.apple.com", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("printer.local", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("wpad", &bypass));
    }

    #[test]
    fn socks5_connect_uses_atyp_domain_when_domain_present() {
        let req_dom = build_socks5_connect_req(
            Ipv4Addr::new(198, 19, 0, 1),
            443,
            Some("pornhub.com"),
        );
        assert_eq!(&req_dom[..5], &[0x05, 0x01, 0x00, 0x03, 11]);
        assert_eq!(&req_dom[5..16], b"pornhub.com");
        assert_eq!(&req_dom[16..18], &443u16.to_be_bytes());

        // Phone / raw IPv4 path stays ATYP=0x01 (unchanged)
        let req_ip = build_socks5_connect_req(Ipv4Addr::new(1, 1, 1, 1), 443, None);
        assert_eq!(req_ip, vec![0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]);
    }


    #[test]
    fn fake_ip_rejects_ip_literals_and_accepts_pornhub_and_cdn() {
        let bypass = vec!["dns.adguard-dns.com".to_string(), "push.apple.com".to_string()];
        assert!(!FakeIpPool::should_use_fake_ip("172.20.10.1", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("172.20.10.1.", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("8.8.8.8", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("::1", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("2001:4860:4860::8888", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("1.10.20.172.in-addr.arpa", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("nas.home.arpa", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("ipad.local", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("router.lan", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("localhost", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("singlelabel", &bypass));
        assert!(!FakeIpPool::should_use_fake_ip("dns.adguard-dns.com", &bypass));

        assert!(FakeIpPool::should_use_fake_ip("pornhub.com", &bypass));
        assert!(FakeIpPool::should_use_fake_ip("www.pornhub.com", &bypass));
        assert!(FakeIpPool::should_use_fake_ip("di.phncdn.com", &bypass));
    }

    #[test]
    fn udp_and_ipv4_checksums_match_rfc768_reference_vector() {
        // Exact 45-byte odd-length DNS reply vector from bridge100 capture:
        // src=172.20.10.1:53 -> dst=172.20.10.7:56346, id=29148, A? 172.20.10.1. -> 198.19.0.1 (TTL 30)
        let mut dns = vec![
            0x71, 0xdc, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            3, b'1', b'7', b'2', 2, b'2', b'0', 2, b'1', b'0', 1, b'1', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        dns.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 30, 0x00, 0x04,
            198, 19, 0, 1,
        ]);
        assert_eq!(dns.len(), 45);
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 20, 10, 1),
            53,
            Ipv4Addr::new(172, 20, 10, 7),
            56346,
            &dns,
        );
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        let udp_csum = u16::from_be_bytes([pkt[26], pkt[27]]);
        assert_eq!(udp_csum, 0xdd25);
        let udp_len = (8 + dns.len()) as u16;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[172, 20, 10, 1, 172, 20, 10, 7, 0, 17]);
        pseudo.extend_from_slice(&udp_len.to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        assert_eq!(internet_checksum(&pseudo), 0);
    }

    #[test]
    fn tcp_and_icmp_checksums_verify_to_zero() {
        let tcp_pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(198, 19, 0, 1),
            443,
            Ipv4Addr::new(172, 20, 10, 7),
            54321,
            1000,
            2000,
            0x18,
            65535,
            false,
            b"hello-odd",
        );
        assert_eq!(internet_checksum(&tcp_pkt[..20]), 0);
        let tcp_len = (tcp_pkt.len() - 20) as u16;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[198, 19, 0, 1, 172, 20, 10, 7, 0, 6]);
        pseudo.extend_from_slice(&tcp_len.to_be_bytes());
        pseudo.extend_from_slice(&tcp_pkt[20..]);
        assert_eq!(internet_checksum(&pseudo), 0);

        let icmp_req = [8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g', b'!'];
        let reply = build_icmp_echo_reply(Ipv4Addr::new(198, 19, 0, 1), Ipv4Addr::new(172, 20, 10, 7), &icmp_req).unwrap();
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);
    }

    #[test]
    fn dns_usable_ip_response_rejects_nxdomain_and_zero_sinkhole() {
        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        let nx = crate::dns::build_nxdomain_response(&query);
        assert!(!crate::dns::is_usable_dns_ip_response(&nx));

        let sinkhole = crate::dns::build_a_record_response_ttl(&query, Ipv4Addr::UNSPECIFIED, 30).unwrap();
        assert!(!crate::dns::is_usable_dns_ip_response(&sinkhole));

        let valid = crate::dns::build_a_record_response_ttl(&query, Ipv4Addr::new(66, 254, 114, 41), 60).unwrap();
        assert!(crate::dns::is_usable_dns_ip_response(&valid));
    }


    #[test]
    fn ipv6_udp_dns_reply_and_checksum_verify_rfc8200() {
        // Exact link-local addresses from on-device bridge100 capture:
        // client fe80::18ed:2dcd:d4f9:84cd:57656 -> gw fe80::8869:45ff:fe9a:5164:53
        let gw_v6: Ipv6Addr = "fe80::8869:45ff:fe9a:5164".parse().unwrap();
        let client_v6: Ipv6Addr = "fe80::18ed:2dcd:d4f9:84cd".parse().unwrap();
        // Query: A? pornhub.com. (odd-length DNS reply payload)
        let query = vec![
            0x16, 0x11, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, b'p', b'o', b'r', b'n', b'h', b'u', b'b', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        let dns_reply = crate::dns::build_a_record_response_ttl(&query, Ipv4Addr::new(198, 19, 0, 1), 30).unwrap();
        let pkt = build_ipv6_udp_packet(gw_v6, 53, client_v6, 57656, &dns_reply);
        assert_eq!(pkt[0] >> 4, 6);
        assert_eq!(pkt[6], 17);
        let csum = u16::from_be_bytes([pkt[46], pkt[47]]);
        assert_ne!(csum, 0, "IPv6 UDP checksum must never be 0");
        assert_eq!(ipv6_transport_checksum(gw_v6, client_v6, 17, &pkt[40..]), 0);

        let (s, d, nh, l4) = parse_ipv6_l4(&pkt).unwrap();
        assert_eq!(s, gw_v6);
        assert_eq!(d, client_v6);
        assert_eq!(nh, 17);
        assert_eq!(&l4[8..], dns_reply.as_slice());

        let eth = build_eth_ipv6_frame([0xaa; 6], [0xbb; 6], &pkt);
        assert_eq!(&eth[0..6], &[0xaa; 6]);
        assert_eq!(&eth[6..12], &[0xbb; 6]);
        assert_eq!(&eth[12..14], &[0x86, 0xdd]);
    }

    #[test]
    fn ipv6_tcp_rst_checksum_verifies_rfc8200() {
        let gw_v6: Ipv6Addr = "fe80::8869:45ff:fe9a:5164".parse().unwrap();
        let client_v6: Ipv6Addr = "fe80::18ed:2dcd:d4f9:84cd".parse().unwrap();
        let rst = build_ipv6_tcp_rst_packet(gw_v6, 53, client_v6, 50000, 12345);
        assert_eq!(rst.len(), 60);
        assert_eq!(rst[6], 6);
        assert_eq!(rst[53], 0x14);
        assert_eq!(ipv6_transport_checksum(gw_v6, client_v6, 6, &rst[40..]), 0);
    }


    #[test]
    fn upstream_adguard_zero_and_nxdomain_are_blocked_never_fallback() {
        let query = vec![
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            3, b'a', b'd', b's', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
        ];
        // AdGuard 0.0.0.0 block -> BlockedByUpstream (MUST NOT fall back to 1.1.1.1 or lookup_host)
        let adguard_zero = crate::dns::build_a_record_response_ttl(&query, Ipv4Addr::UNSPECIFIED, 30).unwrap();
        assert_eq!(
            crate::dns::classify_upstream_dns_response(&adguard_zero),
            crate::dns::DirectDnsResult::BlockedByUpstream
        );
        // AdGuard NXDOMAIN -> BlockedByUpstream
        let nx = crate::dns::build_nxdomain_response(&query);
        assert_eq!(
            crate::dns::classify_upstream_dns_response(&nx),
            crate::dns::DirectDnsResult::BlockedByUpstream
        );
        // SERVFAIL (RCODE=2) -> Failed (eligible for fallback)
        let mut servfail = query.clone();
        servfail[2] = 0x81;
        servfail[3] = 0x82;
        assert_eq!(
            crate::dns::classify_upstream_dns_response(&servfail),
            crate::dns::DirectDnsResult::Failed
        );
        // Real IP -> Resolved
        let valid = crate::dns::build_a_record_response_ttl(&query, Ipv4Addr::new(93, 184, 216, 34), 60).unwrap();
        assert_eq!(
            crate::dns::classify_upstream_dns_response(&valid),
            crate::dns::DirectDnsResult::Resolved(vec![std::net::IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
        );
    }

    #[test]
    fn hardcoded_doh_blocker_exempts_configured_upstream_sni() {
        let mut cfg = crate::config::DnsConfig::default();
        cfg.dot_sni = "dns.adguard-dns.com".to_string();
        cfg.dot_secondary_sni = "dns.adguard-dns.com".to_string();
        cfg.doh_sni = "dns.adguard-dns.com".to_string();
        assert!(!crate::dns::is_hardcoded_doh_domain_for_cfg("dns.adguard-dns.com", &cfg));
        assert!(crate::dns::is_hardcoded_doh_domain_for_cfg("dns.google", &cfg));
        assert!(crate::dns::is_hardcoded_doh_domain_for_cfg("cloudflare-dns.com", &cfg));
        assert!(crate::dns::is_hardcoded_doh_domain_for_cfg("mask.icloud.com", &cfg));
        assert!(crate::dns::is_hardcoded_doh_domain_for_cfg("doh.dns.apple.com", &cfg));
    }


    #[test]
    fn parses_carrier_ipv6_dns_servers_and_excludes_adguard_and_link_local() {
        let sample = r#"
nameserver 172.20.10.1
nameserver 2001:16a0:2:200a::1
nameserver fe80::1%bridge100
nameserver ::1
nameserver 2a10:50c0::ad1:ff
resolver #1
  nameserver[0] : 2001:16a0:2:200a::1
  nameserver[1] : 2001:16a0:2:200a::2
  nameserver[2] : 2a10:50c0::ad2:ff
"#;
        let exclude: Vec<Ipv6Addr> = vec![
            "2a10:50c0::ad1:ff".parse().unwrap(),
            "2a10:50c0::ad2:ff".parse().unwrap(),
        ];
        let found = parse_ipv6_dns_servers_from_text(sample, &exclude);
        assert_eq!(
            found,
            vec![
                "2001:16a0:2:200a::1".parse::<Ipv6Addr>().unwrap(),
                "2001:16a0:2:200a::2".parse::<Ipv6Addr>().unwrap(),
            ]
        );
    }


    #[test]
    fn fake_ip_pool_enforces_lru_cap_and_retains_hot_domains() {
        let mut pool = FakeIpPool::new();
        let hot_ip = pool.get_or_alloc("hot.pornhub.com");
        for i in 0..3000u32 {
            if i % 500 == 0 {
                // Touch hot domain so LRU keeps it
                assert_eq!(pool.get_or_alloc("hot.pornhub.com"), hot_ip);
            }
            pool.get_or_alloc(&format!("host-{i}.example.com"));
        }
        assert!(pool.len() <= FAKE_IP_POOL_MAX_ENTRIES);
        assert_eq!(pool.lookup_domain(hot_ip), Some("hot.pornhub.com"));
    }

    #[test]
    fn adblock_blocks_ads_immediately_while_censored_sites_keep_fake_ip_and_socks_domain_steering() {
        let dir = std::env::temp_dir().join(format!("cc_utun_ab_reg_{}", std::process::id()));
        let engine = crate::adblock::AdBlockEngine::new(dir);
        let mut pool = FakeIpPool::new();

        // 1. Ad domain is blocked immediately with 0.0.0.0 (A) / :: (AAAA) / empty NOERROR (HTTPS)
        //    and MUST NEVER be allocated a Fake-IP.
        assert!(engine.check_domain("googleads.g.doubleclick.net").is_some());
        let q_a = crate::dns::build_dns_query("googleads.g.doubleclick.net", 1).unwrap();
        let r_a = crate::dns::build_adblock_dns_response(&q_a, 1);
        assert_eq!(extract_first_dns_a_record(&r_a), Some(Ipv4Addr::UNSPECIFIED));

        let q_aaaa = crate::dns::build_dns_query("googleads.g.doubleclick.net", 28).unwrap();
        let r_aaaa = crate::dns::build_adblock_dns_response(&q_aaaa, 28);
        assert_eq!(crate::dns::classify_upstream_dns_response(&r_aaaa), crate::dns::DirectDnsResult::BlockedByUpstream);

        let q_https = crate::dns::build_dns_query("googleads.g.doubleclick.net", 65).unwrap();
        let r_https = crate::dns::build_adblock_dns_response(&q_https, 65);
        assert_eq!(r_https[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([r_https[6], r_https[7]]), 0); // 0 answers

        // 2. Censored-but-not-ad domain is NOT blocked by adblock, gets a Fake-IP 198.19.x.y,
        //    and steers TCP flows via SOCKS5 ATYP=0x03 (DOMAINNAME).
        assert!(engine.check_domain("pornhub.com").is_none());
        assert!(engine.check_domain("ei.phncdn.com").is_none());
        assert!(FakeIpPool::should_use_fake_ip("pornhub.com", &[]));
        let fake_ip = pool.get_or_alloc("pornhub.com");
        assert!(FakeIpPool::is_fake_ip(fake_ip));
        let socks_req = build_socks5_connect_req(fake_ip, 443, pool.lookup_domain(fake_ip));
        assert_eq!(&socks_req[..5], &[0x05, 0x01, 0x00, 0x03, 11]);
        assert_eq!(&socks_req[5..16], b"pornhub.com");
    }


    #[test]
    fn bridge100_raw_ethernet_ios_syn_through_handle_ipv4_packet() {
        use std::net::TcpListener;
        use std::thread;

        let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let socks_srv = thread::spawn(move || {
            let (mut c, _) = socks_listener.accept().unwrap();
            let mut hdr = [0u8; 2];
            c.read_exact(&mut hdr).unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            c.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&0x80));
            c.write_all(&[0x05, 0x80]).unwrap();
            let mut tag = [0u8; 6];
            c.read_exact(&mut tag).unwrap();
            assert_eq!(Ipv4Addr::new(tag[0], tag[1], tag[2], tag[3]), Ipv4Addr::new(172, 20, 10, 7));
            assert_eq!(u16::from_be_bytes([tag[4], tag[5]]), 51234);
            c.write_all(&[0x01, 0x00]).unwrap();
            let mut req = [0u8; 4];
            c.read_exact(&mut req).unwrap();
            assert_eq!(req, [0x05, 0x01, 0x00, 0x03]);
            let mut dlen = [0u8; 1];
            c.read_exact(&mut dlen).unwrap();
            let mut dom = vec![0u8; dlen[0] as usize];
            c.read_exact(&mut dom).unwrap();
            assert_eq!(String::from_utf8(dom).unwrap(), "cdn.playstation.net");
            let mut port_b = [0u8; 2];
            c.read_exact(&mut port_b).unwrap();
            assert_eq!(u16::from_be_bytes(port_b), 443);
            c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
        });

        let ipad_ip = Ipv4Addr::new(172, 20, 10, 7);
        let mut fake_pool = FakeIpPool::new();
        let fake_ip = fake_pool.get_or_alloc("cdn.playstation.net");
        let ios_opts: [u8; 24] = [
            2, 4, 0x05, 0xb4, // MSS = 1460
            1, // NOP
            3, 3, 6, // WScale = 6
            1, 1, // NOP, NOP
            8, 10, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, // Timestamps
            4, 2, // SACK-Permitted
            0, 0, // EOL
        ];
        let total_len: u16 = 20 + 20 + 24;
        let mut ip_pkt = vec![0u8; total_len as usize];
        ip_pkt[0] = 0x45;
        ip_pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip_pkt[6] = 0x40;
        ip_pkt[8] = 64;
        ip_pkt[9] = IP_PROTO_TCP;
        ip_pkt[12..16].copy_from_slice(&ipad_ip.octets());
        ip_pkt[16..20].copy_from_slice(&fake_ip.octets());
        ip_pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        ip_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        ip_pkt[24..28].copy_from_slice(&0x11223344u32.to_be_bytes());
        ip_pkt[32] = ((20 + 24) / 4) << 4;
        ip_pkt[33] = TCP_FLAG_SYN;
        ip_pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        ip_pkt[40..64].copy_from_slice(&ios_opts);

        let client_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07];
        let gw_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let eth = build_eth_ipv4_frame(gw_mac, client_mac, &ip_pkt);
        let mut bpf_record = vec![0u8; 18 + eth.len()];
        let caplen = eth.len() as u32;
        bpf_record[8..12].copy_from_slice(&caplen.to_ne_bytes());
        bpf_record[16..18].copy_from_slice(&18u16.to_ne_bytes());
        bpf_record[18..].copy_from_slice(&eth);

        let frames = parse_bpf_frames(&bpf_record);
        assert_eq!(frames.len(), 1);
        let parsed_ip = match frames[0] {
            BpfFrame::Ipv4 { dst_mac, src_mac, ip_pkt } => {
                assert_eq!(dst_mac, gw_mac);
                assert_eq!(src_mac, client_mac);
                ip_pkt
            }
            _ => panic!("expected BpfFrame::Ipv4"),
        };

        let mut utun_cfg = UtunConfig::default();
        utun_cfg.hotspot_smoltcp_enabled = true;
        let mut tcp_sessions = HashMap::new();
        let mut smol_sessions = HashMap::new();
        let mut smol_health = SmolTcpHealthGuard::new();
    let mut last_smol_diag = Instant::now();
        let mut udp_sessions = HashMap::new();
        let mut pending_dns = Vec::new();
        let mut warmups = Vec::new();
        let mut seq_seed = 0x1000u32;
        let metrics = UtunMetrics::default();

        handle_ipv4_packet(
            parsed_ip,
            PacketOrigin::HotspotBpf { client_mac, gw_mac },
            -1,
            -1,
            &utun_cfg,
            "auto",
            true,
            10553,
            socks_port,
            true,
            true,
            true,
            true,
            1340,
            1500,
            None,
            Some(64),
            &mut tcp_sessions,
            &mut smol_sessions,
            &mut smol_health,
            &mut udp_sessions,
            &mut pending_dns,
            &mut fake_pool,
            &mut warmups,
            &[],
            &mut seq_seed,
            &metrics,
        );

        assert_eq!(smol_sessions.len(), 1);
        assert_eq!(tcp_sessions.len(), 0);

        let mut scratch = vec![0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut established = false;
        while Instant::now() < deadline && !established {
            for s in smol_sessions.values_mut() {
                let o = s.drive(&mut scratch, |_| {});
                if o.just_established || s.is_established() {
                    established = true;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        let _ = socks_srv.join();
        assert!(established);
    }
}


fn publish_smol_flow_diag(
    smol_sessions: &mut HashMap<FlowKey, SmolTcpFlow<PacketOrigin>>,
    last: &mut Instant,
) {
    if last.elapsed() < Duration::from_millis(1000) {
        return;
    }
    *last = Instant::now();
    let mut diags = Vec::with_capacity(smol_sessions.len());
    for s in smol_sessions.values_mut() {
        let origin = match s.origin {
            PacketOrigin::Utun => "iphone_utun",
            PacketOrigin::HotspotBpf { .. } => "hotspot",
        };
        diags.push(s.diag(origin));
    }
    crate::tcp_stack::publish_smoltcp_flows(diags, smol_sessions.len());
}

#[cfg(target_os = "linux")]
pub mod linux_e2e {
    use super::*;
    use std::os::unix::io::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    /// Runtime control knobs for the Linux TAP/TUN real-client E2E harness.
    pub struct E2eControls {
        pub hotspot_smoltcp: AtomicBool,
        pub utun_smoltcp: AtomicBool,
        pub drop_every_n: AtomicUsize,
        pub delay_ms: AtomicUsize,
        pub stop: AtomicBool,
        pub forced_fallback_test: AtomicBool,
    }

    impl Default for E2eControls {
        fn default() -> Self {
            Self {
                hotspot_smoltcp: AtomicBool::new(true),
                utun_smoltcp: AtomicBool::new(true),
                drop_every_n: AtomicUsize::new(0),
                delay_ms: AtomicUsize::new(0),
                stop: AtomicBool::new(false),
                forced_fallback_test: AtomicBool::new(false),
            }
        }
    }

    fn write_tap_eth(tap_fd: RawFd, client_mac: [u8; 6], gw_mac: [u8; 6], ip_pkt: &[u8]) {
        let eth = build_eth_ipv4_frame(client_mac, gw_mac, ip_pkt);
        for _ in 0..256 {
            let rc = unsafe { libc::write(tap_fd, eth.as_ptr() as *const libc::c_void, eth.len()) };
            if rc >= 0 {
                return;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN) || err.raw_os_error() == Some(libc::ENOBUFS) {
                std::thread::yield_now();
                continue;
            }
            return;
        }
    }

    fn write_tun_af(tun_fd: RawFd, ip_pkt: &[u8]) {
        // Darwin utun 4-byte AF_INET header framing verified end-to-end:
        // build the 4-byte Darwin frame, verify header, then write L3 IPv4 to Linux IFF_NO_PI tun fd.
        let mut darwin_frame = Vec::with_capacity(4 + ip_pkt.len());
        darwin_frame.extend_from_slice(&DARWIN_AF_INET.to_be_bytes());
        darwin_frame.extend_from_slice(ip_pkt);
        debug_assert_eq!(
            u32::from_be_bytes([darwin_frame[0], darwin_frame[1], darwin_frame[2], darwin_frame[3]]),
            DARWIN_AF_INET
        );
        let payload = &darwin_frame[4..];
        unsafe {
            let _ = libc::write(tun_fd, payload.as_ptr() as *const libc::c_void, payload.len());
        }
    }

    
fn emit_with_impairment(
        origin: PacketOrigin,
        tun_fd: RawFd,
        tap_fd: RawFd,
        ip_pkt: &[u8],
        tx_counter: &mut usize,
        delayed: &mut VecDeque<(Instant, PacketOrigin, Vec<u8>)>,
        controls: &E2eControls,
    ) {
        let drop_n = controls.drop_every_n.load(Ordering::Relaxed);
        let delay_ms = controls.delay_ms.load(Ordering::Relaxed) as u64;
        *tx_counter = tx_counter.wrapping_add(1);
        // Only impair bulk TCP data segments (len > 64) so handshakes/DNS stay realistic like netem
        if drop_n > 0 && ip_pkt.len() > 64 && (*tx_counter % drop_n) == 0 {
            return;
        }
        if delay_ms > 0 {
            delayed.push_back((
                Instant::now() + Duration::from_millis(delay_ms),
                origin,
                ip_pkt.to_vec(),
            ));
            return;
        }
        match origin {
            PacketOrigin::Utun => write_tun_af(tun_fd, ip_pkt),
            PacketOrigin::HotspotBpf { client_mac, gw_mac } => {
                write_tap_eth(tap_fd, client_mac, gw_mac, ip_pkt)
            }
        }
    }

    /// Runs the ACTUAL production utun.rs TCP/DNS/Fake-IP/AdBlock/SmolTcpFlow/TcpProxySession
    /// router loop over real Linux TAP (bridge100 Ethernet) + TUN (Darwin utun L3) fds!

    struct E2eUpDelay {
        due: Instant,
        origin: PacketOrigin,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: Vec<u8>,
        client_label: String,
    }

    pub fn run_e2e_router(
        tap_fd: RawFd,
        tun_fd: RawFd,
        gw_ip: Ipv4Addr,
        gw_mac: [u8; 6],
        socks5_port: u16,
        dns_port: u16,
        controls: Arc<E2eControls>,
    ) {
        let mut utun_cfg = UtunConfig::default();
        utun_cfg.mtu = 1420;
        let metrics = UtunMetrics::default();
        let mut tcp_sessions: HashMap<FlowKey, TcpProxySession> = HashMap::new();
        let mut smol_sessions: HashMap<FlowKey, SmolTcpFlow<PacketOrigin>> = HashMap::new();
        let mut smol_health = SmolTcpHealthGuard::new();
    let mut last_smol_diag = Instant::now();
        let mut fake_ip_pool = FakeIpPool::new();
        let mut pending_dns: Vec<PendingDnsQuery> = Vec::new();
        let mut seq_seed: u32 = 0x2233_4455;
        let mut tx_counter: usize = 0;
        let mut delayed: VecDeque<(Instant, PacketOrigin, Vec<u8>)> = VecDeque::new();
        let mut e2e_up_delay: Vec<E2eUpDelay> = Vec::new();
        let mut tap_buf = vec![0u8; 4096];
        let mut tun_buf = vec![0u8; 4096];
        let mut udp_rx_buf = vec![0u8; 4096];
        let mut tcp_rx_buf = vec![0u8; 1460];
        let mut smol_scratch = vec![0u8; 64 * 1024];

        // Set non-blocking on tap_fd & tun_fd
        unsafe {
            for fd in [tap_fd, tun_fd] {
                if fd >= 0 {
                    let flags = libc::fcntl(fd, libc::F_GETFL);
                    if flags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                    }
                }
            }
        }

        while !controls.stop.load(Ordering::Relaxed) {
            utun_cfg.hotspot_smoltcp_enabled = controls.hotspot_smoltcp.load(Ordering::Relaxed);
            utun_cfg.utun_smoltcp_enabled = controls.utun_smoltcp.load(Ordering::Relaxed);
            let active_socks_port = if controls.forced_fallback_test.load(Ordering::Relaxed) {
                1 // unreachable port to test fail-safe
            } else {
                socks5_port
            };

            let mut did_work = false;

            // Flush delayed packets (netem delay emulation)
            let now = Instant::now();
            while let Some((due, _, _)) = delayed.front() {
                if *due <= now {
                    let (_, orig, pkt) = delayed.pop_front().unwrap();
                    match orig {
                        PacketOrigin::Utun => write_tun_af(tun_fd, &pkt),
                        PacketOrigin::HotspotBpf { client_mac, gw_mac } => {
                            write_tap_eth(tap_fd, client_mac, gw_mac, &pkt)
                        }
                    }
                    did_work = true;
                } else {
                    break;
                }
            }

            // 1. Drain TAP fd (Hotspot bridge100 Ethernet frames -> wrap in BPF header -> parse_bpf_frames!)
            if tap_fd >= 0 {
                for _ in 0..64 {
                    let n = unsafe {
                        libc::read(tap_fd, tap_buf.as_mut_ptr() as *mut libc::c_void, tap_buf.len())
                    };
                    if n <= 14 {
                        break;
                    }
                    did_work = true;
                    let frame = &tap_buf[..n as usize];
                    // Wrap raw Ethernet frame in a Darwin BPF header and parse with production parse_bpf_frames!
                    let mut bpf_rec = Vec::with_capacity(18 + frame.len());
                    bpf_rec.resize(18, 0);
                    let caplen = frame.len() as u32;
                    bpf_rec[8..12].copy_from_slice(&caplen.to_ne_bytes());
                    bpf_rec[16..18].copy_from_slice(&18u16.to_ne_bytes());
                    bpf_rec.extend_from_slice(frame);

                    for parsed in parse_bpf_frames(&bpf_rec) {
                        match parsed {
                            BpfFrame::Arp { sender_mac, sender_ip, target_ip, opcode } => {
                                if opcode == 1 && target_ip == gw_ip {
                                    // Reply to ARP request for gateway 172.20.10.1
                                    let mut arp = [0u8; 42];
                                    arp[0..6].copy_from_slice(&sender_mac);
                                    arp[6..12].copy_from_slice(&gw_mac);
                                    arp[12..14].copy_from_slice(&[0x08, 0x06]);
                                    arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                                    arp[22..28].copy_from_slice(&gw_mac);
                                    arp[28..32].copy_from_slice(&gw_ip.octets());
                                    arp[32..38].copy_from_slice(&sender_mac);
                                    arp[38..42].copy_from_slice(&sender_ip.octets());
                                    unsafe {
                                        let _ = libc::write(tap_fd, arp.as_ptr() as *const libc::c_void, arp.len());
                                    }
                                }
                            }
                            BpfFrame::Ipv4 { src_mac, ip_pkt, .. } => {
                                if src_mac == gw_mac {
                                    continue;
                                }
                                let origin = PacketOrigin::HotspotBpf { client_mac: src_mac, gw_mac };
                                process_e2e_ipv4(
                                    ip_pkt,
                                    origin,
                                    tun_fd,
                                    tap_fd,
                                    &utun_cfg,
                                    dns_port,
                                    active_socks_port,
                                    &mut tcp_sessions,
                                    &mut smol_sessions,
                                    &mut smol_health,
                                    &mut pending_dns,
                                    &mut fake_ip_pool,
                                    &mut seq_seed,
                                    &mut tx_counter,
                                    &mut delayed,
                                    &mut e2e_up_delay,
                                    &controls,
                                    &metrics,
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }

            // 2. Drain TUN fd (iPhone utun L3 packets wrapped with 4-byte Darwin AF_INET header)
            if tun_fd >= 0 {
                for _ in 0..64 {
                    let n = unsafe {
                        libc::read(tun_fd, tun_buf[4..].as_mut_ptr() as *mut libc::c_void, tun_buf.len() - 4)
                    };
                    if n < 20 {
                        break;
                    }
                    did_work = true;
                    tun_buf[0..4].copy_from_slice(&DARWIN_AF_INET.to_be_bytes());
                    let af = u32::from_be_bytes([tun_buf[0], tun_buf[1], tun_buf[2], tun_buf[3]]);
                    if af != DARWIN_AF_INET {
                        continue;
                    }
                    let ip_pkt = &tun_buf[4..4 + n as usize];
                    process_e2e_ipv4(
                        ip_pkt,
                        PacketOrigin::Utun,
                        tun_fd,
                        tap_fd,
                        &utun_cfg,
                        dns_port,
                        active_socks_port,
                        &mut tcp_sessions,
                        &mut smol_sessions,
                        &mut smol_health,
                        &mut pending_dns,
                        &mut fake_ip_pool,
                        &mut seq_seed,
                        &mut tx_counter,
                        &mut delayed,
                        &mut e2e_up_delay,
                        &controls,
                        &metrics,
                    );
                }
            }

            // Deliver due delayed game UDP uploads (e2e path) without stalling the loop.
            if !e2e_up_delay.is_empty() {
                let now = Instant::now();
                let mut i = 0;
                while i < e2e_up_delay.len() {
                    if e2e_up_delay[i].due <= now {
                        let item = e2e_up_delay.remove(i);
                        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
                            let target = SocketAddr::V4(SocketAddrV4::new(item.dst_ip, item.dst_port));
                            if sock.send_to(&item.payload, target).is_ok() {
                                let mut rbuf = [0u8; 2048];
                                if let Ok((rn, _)) = sock.recv_from(&mut rbuf) {
                                    crate::game_servers::note_udp_in(&item.client_label, item.dst_ip, item.dst_port, rn);
                                    if crate::game_servers::allow_limited(&item.client_label, item.dst_ip, rn, true) {
                                        let resp = build_ipv4_udp_packet(item.dst_ip, item.dst_port, item.src_ip, item.src_port, &rbuf[..rn]);
                                        if let Some(dm) = crate::game_servers::delay_for(item.dst_ip, true) {
                                            delayed.push_back((Instant::now() + Duration::from_millis(dm), item.origin, resp));
                                        } else {
                                            emit_with_impairment(item.origin, tun_fd, tap_fd, &resp, &mut tx_counter, &mut delayed, &controls);
                                        }
                                    }
                                }
                            }
                        }
                        did_work = true;
                    } else {
                        i += 1;
                    }
                }
            }

            // 3. Drive smoltcp sessions
            let mut dead_smol = Vec::new();
            let mut earliest_ms: Option<u64> = None;
            for (&key, sess) in smol_sessions.iter_mut() {
                let orig = sess.origin;
                let out = sess.drive(&mut smol_scratch, |reply_ip| {
                    emit_with_impairment(orig, tun_fd, tap_fd, reply_ip, &mut tx_counter, &mut delayed, &controls);
                });
                if out.did_work {
                    did_work = true;
                }
                if out.just_established && matches!(orig, PacketOrigin::HotspotBpf { .. }) {
                    smol_health.record_established();
                }
                if out.dead {
                    dead_smol.push((key, out.send_rst));
                } else if let Some(ms) = out.next_poll_ms {
                    earliest_ms = Some(earliest_ms.map(|c| c.min(ms)).unwrap_or(ms));
                }
            }
            for (k, rst) in dead_smol {
                if let Some(mut s) = smol_sessions.remove(&k) {
                    if rst {
                        let orig = s.origin;
                        s.abort_and_drain(|reply_ip| {
                            emit_with_impairment(orig, tun_fd, tap_fd, reply_ip, &mut tx_counter, &mut delayed, &controls);
                        });
                    }
                }
            }

            publish_smol_flow_diag(&mut smol_sessions, &mut last_smol_diag);

            // 4. Drive legacy TcpProxySession flows
            let mut dead_leg = Vec::new();
            for (&key, sess) in tcp_sessions.iter_mut() {
                match sess.state {
                    TcpBridgeState::SocksGreeting => {
                        let mut tmp = [0u8; 2];
                        let need = 2usize.saturating_sub(sess.hs_buf.len());
                        if need > 0 {
                            match sess.stream.read(&mut tmp[..need]) {
                                Ok(0) => { dead_leg.push((key, true)); continue; }
                                Ok(n) => { did_work = true; sess.hs_buf.extend_from_slice(&tmp[..n]); }
                                _ => {}
                            }
                        }
                        if sess.hs_buf.len() >= 2 {
                            let m = sess.hs_buf[1];
                            sess.hs_buf.clear();
                            if m == 0x80 {
                                let mut tag = [0u8; 6];
                                tag[..4].copy_from_slice(&sess.client_ip.octets());
                                tag[4..6].copy_from_slice(&sess.client_port.to_be_bytes());
                                if sess.stream.write_all(&tag).is_ok() {
                                    sess.state = TcpBridgeState::SocksClientTag;
                                } else {
                                    dead_leg.push((key, true));
                                }
                            } else if m == 0x00 && send_socks5_connect(sess) {
                                sess.state = TcpBridgeState::SocksConnect;
                            } else {
                                dead_leg.push((key, true));
                            }
                        }
                    }
                    TcpBridgeState::SocksClientTag => {
                        let mut tmp = [0u8; 2];
                        let need = 2usize.saturating_sub(sess.hs_buf.len());
                        if need > 0 {
                            if let Ok(n) = sess.stream.read(&mut tmp[..need]) {
                                if n == 0 { dead_leg.push((key, true)); continue; }
                                did_work = true;
                                sess.hs_buf.extend_from_slice(&tmp[..n]);
                            }
                        }
                        if sess.hs_buf.len() >= 2 {
                            let ok = sess.hs_buf[1] == 0x00;
                            sess.hs_buf.clear();
                            if ok && send_socks5_connect(sess) {
                                sess.state = TcpBridgeState::SocksConnect;
                            } else {
                                dead_leg.push((key, true));
                            }
                        }
                    }
                    TcpBridgeState::SocksConnect => {
                        let mut tmp = [0u8; 32];
                        if let Ok(n) = sess.stream.read(&mut tmp) {
                            if n == 0 { dead_leg.push((key, true)); continue; }
                            did_work = true;
                            sess.hs_buf.extend_from_slice(&tmp[..n]);
                        }
                        if sess.hs_buf.len() >= 10 {
                            let ok = sess.hs_buf[1] == 0x00;
                            sess.hs_buf.clear();
                            if ok {
                                sess.state = TcpBridgeState::Established;
                                let _ = sess.flush_to_upstream();
                            } else {
                                dead_leg.push((key, true));
                            }
                        }
                    }
                    TcpBridgeState::Established => {
                        if sess.flush_to_upstream().is_err() {
                            dead_leg.push((key, true));
                            continue;
                        }
                        for _ in 0..8 {
                            match sess.stream.read(&mut tcp_rx_buf) {
                                Ok(0) => {
                                    let fin = build_ipv4_tcp_packet_with_mss(
                                        sess.remote_ip, sess.remote_port, sess.client_ip, sess.client_port,
                                        sess.local_seq, sess.client_ack, TCP_FLAG_FIN | TCP_FLAG_ACK,
                                        calc_tcp_window(sess), None, &[],
                                    );
                                    sess.local_seq = sess.local_seq.wrapping_add(1);
                                    emit_with_impairment(sess.origin, tun_fd, tap_fd, &fin, &mut tx_counter, &mut delayed, &controls);
                                    dead_leg.push((key, false));
                                    break;
                                }
                                Ok(n) => {
                                    did_work = true;
                                    let seg = build_ipv4_tcp_packet_with_mss(
                                        sess.remote_ip, sess.remote_port, sess.client_ip, sess.client_port,
                                        sess.local_seq, sess.client_ack, TCP_FLAG_PSH | TCP_FLAG_ACK,
                                        calc_tcp_window(sess), None, &tcp_rx_buf[..n],
                                    );
                                    sess.local_seq = sess.local_seq.wrapping_add(n as u32);
                                    emit_with_impairment(sess.origin, tun_fd, tap_fd, &seg, &mut tx_counter, &mut delayed, &controls);
                                }
                                _ => break,
                            }
                        }
                    }
                    TcpBridgeState::Closing => dead_leg.push((key, false)),
                }
            }
            for (k, send_rst) in dead_leg {
                if let Some(s) = tcp_sessions.remove(&k) {
                    if send_rst {
                        let rst = build_ipv4_tcp_packet_with_mss(
                            s.remote_ip, s.remote_port, s.client_ip, s.client_port,
                            s.local_seq, s.client_ack, TCP_FLAG_RST | TCP_FLAG_ACK, 0, None, &[],
                        );
                        emit_with_impairment(s.origin, tun_fd, tap_fd, &rst, &mut tx_counter, &mut delayed, &controls);
                    }
                }
            }

            // 5. Drive pending DNS queries
            if !pending_dns.is_empty() {
                let mut keep = Vec::new();
                for q in pending_dns {
                    match q.socket.recv_from(&mut udp_rx_buf) {
                        Ok((n, _)) if n > 0 => {
                            did_work = true;
                            let resp = build_ipv4_udp_packet(
                                q.dst_ip, q.dst_port, q.client_ip, q.client_port, &udp_rx_buf[..n],
                            );
                            emit_with_impairment(q.origin, tun_fd, tap_fd, &resp, &mut tx_counter, &mut delayed, &controls);
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                            if q.created_at.elapsed() < Duration::from_secs(2) {
                                keep.push(q);
                            }
                        }
                        _ => {}
                    }
                }
                pending_dns = keep;
            }

            if !did_work {
                let sleep_ms = if crate::game_servers::delay_queue_pending() { 1 } else { earliest_ms.unwrap_or(2).clamp(1, 5) };
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_e2e_ipv4(
        ip_pkt: &[u8],
        origin: PacketOrigin,
        tun_fd: RawFd,
        tap_fd: RawFd,
        utun_cfg: &UtunConfig,
        dns_port: u16,
        socks5_port: u16,
        tcp_sessions: &mut HashMap<FlowKey, TcpProxySession>,
        smol_sessions: &mut HashMap<FlowKey, SmolTcpFlow<PacketOrigin>>,
        smol_health: &mut SmolTcpHealthGuard,
        pending_dns: &mut Vec<PendingDnsQuery>,
        fake_ip_pool: &mut FakeIpPool,
        seq_seed: &mut u32,
        tx_counter: &mut usize,
        delayed: &mut VecDeque<(Instant, PacketOrigin, Vec<u8>)>,
        e2e_up_delay: &mut Vec<E2eUpDelay>,
        controls: &E2eControls,
        _metrics: &UtunMetrics,
    ) {
        if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
        let total_ip_len = (u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize).min(ip_pkt.len());
        if ihl < 20 || total_ip_len < ihl {
            return;
        }
        let proto = ip_pkt[9];
        let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
        let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
        let l4 = &ip_pkt[ihl..total_ip_len];

        if proto == IP_PROTO_UDP && l4.len() >= 8 {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if dst_port == 53 && udp_len >= 8 && udp_len <= l4.len() {
                let dns_payload = &l4[8..udp_len];
                if let Some(q) = crate::dns::parse_dns_question(dns_payload) {
                    let dev = match origin {
                        PacketOrigin::Utun => "iPhone".to_string(),
                        PacketOrigin::HotspotBpf { .. } => src_ip.to_string(),
                    };
                    if crate::adblock::check_and_record_global(&q.qname, &dev, None).is_some() {
                        let blocked = crate::dns::build_adblock_dns_response(dns_payload, q.qtype);
                        let resp = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &blocked);
                        emit_with_impairment(origin, tun_fd, tap_fd, &resp, tx_counter, delayed, controls);
                        return;
                    }
                    // Strip HTTPS(65)/SVCB(64) when QUIC blocked, and AAAA(28) for clients or drop_ipv6_in_tunnel
                    if q.qtype == 64 || q.qtype == 65 || q.qtype == 28 {
                        let empty = crate::dns::build_empty_noerror_response(dns_payload);
                        let resp = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &empty);
                        emit_with_impairment(origin, tun_fd, tap_fd, &resp, tx_counter, delayed, controls);
                        return;
                    }
                    let bypass = ["bypass-test.example".to_string()];
                    if matches!(origin, PacketOrigin::HotspotBpf { .. })
                        && q.qtype == 1
                        && FakeIpPool::should_use_fake_ip(&q.qname, &bypass)
                    {
                        let fake_ip = fake_ip_pool.get_or_alloc(&q.qname);
                        if let Some(reply) = crate::dns::build_a_record_response_ttl(dns_payload, fake_ip, 30) {
                            let resp = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &reply);
                            emit_with_impairment(origin, tun_fd, tap_fd, &resp, tx_counter, delayed, controls);
                            return;
                        }
                    }
                }
                if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                    let _ = sock.set_nonblocking(true);
                    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, dns_port));
                    if sock.send_to(dns_payload, target).is_ok() {
                        pending_dns.push(PendingDnsQuery {
                            socket: sock,
                            origin,
                            client_ip: src_ip,
                            client_port: src_port,
                            dst_ip,
                            dst_port,
                            created_at: Instant::now(),
                        });
                    }
                }
                return;
            }
            // Block QUIC (UDP/443) with instant ICMP Port Unreachable
            if dst_port == 443 {
                if let Some(icmp) = build_icmp_port_unreachable(src_ip, dst_ip, ip_pkt) {
                    emit_with_impairment(origin, tun_fd, tap_fd, &icmp, tx_counter, delayed, controls);
                }
                return;
            }
            // Gaming UDP fast path (NAT relay)
            if udp_len >= 8 && udp_len <= l4.len() {
                let payload = &l4[8..udp_len];
                let dev = device_label_for(origin, src_ip);
                let client_label = src_ip.to_string();
                if crate::game_servers::is_blocked(dst_ip) {
                    if let Some(icmp) = build_icmp_port_unreachable(dst_ip, src_ip, ip_pkt) {
                        emit_with_impairment(origin, tun_fd, tap_fd, &icmp, tx_counter, delayed, controls);
                    }
                    return;
                }
                crate::game_servers::note_udp_out(&dev, &client_label, dst_ip, dst_port, payload.len(), false);
                if !crate::game_servers::allow_limited(&client_label, dst_ip, payload.len(), false) {
                    return;
                }
                if let Some(dm) = crate::game_servers::delay_for(dst_ip, false) {
                    // Non-blocking upload delay: queue and forward later so other flows are not stalled.
                    e2e_up_delay.push(E2eUpDelay {
                        due: Instant::now() + Duration::from_millis(dm),
                        origin,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        payload: payload.to_vec(),
                        client_label: client_label.clone(),
                    });
                    return;
                }
                if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
                    let target = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
                    if sock.send_to(payload, target).is_ok() {
                        let mut rbuf = [0u8; 2048];
                        if let Ok((rn, _)) = sock.recv_from(&mut rbuf) {
                            crate::game_servers::note_udp_in(&client_label, dst_ip, dst_port, rn);
                            if !crate::game_servers::allow_limited(&client_label, dst_ip, rn, true) {
                                return;
                            }
                            let resp = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &rbuf[..rn]);
                            if let Some(dm) = crate::game_servers::delay_for(dst_ip, true) {
                                delayed.push_back((Instant::now() + Duration::from_millis(dm), origin, resp));
                            } else {
                                emit_with_impairment(origin, tun_fd, tap_fd, &resp, tx_counter, delayed, controls);
                            }
                        }
                    }
                }
            }
            return;
        }

        if proto == IP_PROTO_TCP && l4.len() >= 20 {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq_num = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            let flags = l4[13];
            if data_off < 20 || data_off > l4.len() {
                return;
            }
            let payload = &l4[data_off..];
            let key = FlowKey { client_ip: src_ip, client_port: src_port, remote_ip: dst_ip, remote_port: dst_port };

            if (flags & TCP_FLAG_RST) != 0 {
                tcp_sessions.remove(&key);
                if let Some(mut s) = smol_sessions.remove(&key) {
                    s.ingest_ipv4(&ip_pkt[..total_ip_len], |_| {});
                }
                return;
            }
            if let Some(smol_sess) = smol_sessions.get_mut(&key) {
                let orig = smol_sess.origin;
                smol_sess.ingest_ipv4(&ip_pkt[..total_ip_len], |reply_ip| {
                    emit_with_impairment(orig, tun_fd, tap_fd, reply_ip, tx_counter, delayed, controls);
                });
                return;
            }
            if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
                *seq_seed = seq_seed.wrapping_add(0x0101_0007);
                let remote_domain = if matches!(origin, PacketOrigin::HotspotBpf { .. })
                    && FakeIpPool::is_fake_ip(dst_ip)
                {
                    fake_ip_pool.lookup_domain(dst_ip).map(|s| s.to_string())
                } else {
                    None
                };
                if dst_ip.is_unspecified()
                    || remote_domain
                        .as_deref()
                        .and_then(|d| crate::adblock::check_and_record_global(d, "e2e", None))
                        .is_some()
                {
                    let rst = build_ipv4_tcp_packet_with_mss(
                        dst_ip, dst_port, src_ip, src_port, 0, seq_num.wrapping_add(1),
                        TCP_FLAG_RST | TCP_FLAG_ACK, 0, None, &[],
                    );
                    emit_with_impairment(origin, tun_fd, tap_fd, &rst, tx_counter, delayed, controls);
                    return;
                }
                let use_smoltcp = match origin {
                    PacketOrigin::HotspotBpf { .. } => utun_cfg.hotspot_smoltcp_enabled && !smol_health.fallback_active,
                    PacketOrigin::Utun => utun_cfg.utun_smoltcp_enabled && !smol_health.fallback_active,
                };
                if let Some((stream, use_socks5)) = open_tcp_bridge_stream(socks5_port, dst_ip, dst_port, "auto") {
                    if use_smoltcp {
                        let mtu = match origin {
                            PacketOrigin::HotspotBpf { .. } => 1500,
                            PacketOrigin::Utun => utun_cfg.mtu,
                        };
                        let (txb, rxb) = adaptive_tcp_buf_sizes(crate::tcp_stack::active_bulk_flow_count());
                        if let Ok(mut smol_sess) = SmolTcpFlow::new(
                            origin, src_ip, src_port, dst_ip, dst_port, remote_domain,
                            stream, use_socks5, mtu, txb, rxb, *seq_seed as u64,
                        ) {
                            smol_sess.ingest_ipv4(&ip_pkt[..total_ip_len], |reply_ip| {
                                emit_with_impairment(origin, tun_fd, tap_fd, reply_ip, tx_counter, delayed, controls);
                            });
                            if matches!(origin, PacketOrigin::HotspotBpf { .. }) {
                                smol_health.record_syn();
                            }
                            smol_sessions.insert(key, smol_sess);
                        }
                    } else {
                        let mut sess = TcpProxySession::new(stream, origin, use_socks5, key, remote_domain, seq_num, *seq_seed);
                        let syn_ack = build_ipv4_tcp_packet_with_mss(
                            dst_ip, dst_port, src_ip, src_port, sess.local_seq, sess.client_ack,
                            TCP_FLAG_SYN | TCP_FLAG_ACK, calc_tcp_window(&sess), Some(1340), &[],
                        );
                        sess.local_seq = sess.local_seq.wrapping_add(1);
                        emit_with_impairment(origin, tun_fd, tap_fd, &syn_ack, tx_counter, delayed, controls);
                        tcp_sessions.insert(key, sess);
                    }
                }
                return;
            }
            if let Some(sess) = tcp_sessions.get_mut(&key) {
                if !payload.is_empty() && seq_num == sess.client_ack {
                    sess.client_ack = sess.client_ack.wrapping_add(payload.len() as u32);
                    sess.to_upstream.extend_from_slice(payload);
                    if sess.state == TcpBridgeState::Established {
                        let _ = sess.flush_to_upstream();
                    }
                    let ack = build_ipv4_tcp_packet_with_mss(
                        sess.remote_ip, sess.remote_port, sess.client_ip, sess.client_port,
                        sess.local_seq, sess.client_ack, TCP_FLAG_ACK, calc_tcp_window(sess), None, &[],
                    );
                    emit_with_impairment(sess.origin, tun_fd, tap_fd, &ack, tx_counter, delayed, controls);
                }
            }
        }
    }
}

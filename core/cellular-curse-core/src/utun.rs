use crate::config::{detect_jbroot, CellularCurseConfig, UtunConfig};
use crate::darwin;
use crate::state::UtunStatus;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use std::os::fd::FromRawFd;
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
const UDP_SESSION_IDLE_SECS: u64 = 120;
const TCP_SESSION_IDLE_SECS: u64 = 75;
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_UDP_ALLOWED_PEERS: usize = 512;
const MAX_UDP_RECV_PER_TICK: usize = 16;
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
    pub hotspot_sni_proxy_enabled: bool,
    pub hotspot_sni_domains: Vec<String>,
    pub bypass_domains: Vec<String>,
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
            hotspot_sni_proxy_enabled: cfg.proxy.hotspot_sni_proxy_enabled,
            hotspot_sni_domains: cfg.proxy.hotspot_sni_domains.clone(),
            bypass_domains: cfg.bypass_domains.clone(),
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

struct TunnelResourceGuard {
    fd: i32,
    bpf_fd: i32,
    ifname: String,
    routes_installed: bool,
}

impl Drop for TunnelResourceGuard {
    fn drop(&mut self) {
        if self.bpf_fd >= 0 {
            darwin::close_fd(self.bpf_fd);
            self.bpf_fd = -1;
        }
        if self.routes_installed {
            teardown_split_routes(&self.ifname);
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
    Ok(())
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
) -> Result<bool, String> {
    if uplink_iface.is_empty() || uplink_iface == "lo0" {
        return Err("لا توجد واجهة إنترنت نشطة (Uplink) صالحة لالتقاط المسار الافتراضي بأمان".to_string());
    }
    let route = find_sys_bin("route")
        .ok_or_else(|| "لم يتم العثور على أداة route لتوجيه المسار الافتراضي عبر utun".to_string())?;

    // Ensure IPv4 kernel forwarding is enabled so Hotspot clients on bridge100 route cleanly into utun
    let _ = darwin::sysctl_set_i32("net.inet.ip.forwarding", 1);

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
                teardown_split_routes(ifname);
                let err = String::from_utf8_lossy(&out2.stderr).trim().to_string();
                return Err(format!("تعذر تثبيت مسار {cidr} على {ifname}: {err}"));
            }
        }
    }
    Ok(true)
}

fn teardown_split_routes(ifname: &str) {
    if let Some(route) = find_sys_bin("route") {
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new(&route)
                .args(["-n", "delete", "-net", cidr, "-interface", ifname])
                .output();
            let _ = Command::new(&route).args(["-n", "delete", "-net", cidr]).output();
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

    let routes_installed = if cfg.utun.capture_default_route {
        match install_split_routes(
            &ifname,
            cfg.utun.peer_ip.trim(),
            uplink_iface,
            &cfg.proxy.hotspot_interface,
        ) {
            Ok(installed) => installed,
            Err(e) => {
                teardown_utun_interface(&ifname);
                darwin::close_fd(fd);
                return Err(e);
            }
        }
    } else {
        false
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

    let hs_if_name = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100".to_string()
    } else {
        cfg.proxy.hotspot_interface.trim().to_string()
    };
    let hotspot_gw_ip: Option<Ipv4Addr> = darwin::interface_ipv4_cidr(&hs_if_name)
        .map(|(gw, _)| gw)
        .or_else(|| darwin::interface_ipv4_addr(&hs_if_name))
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let (bpf_fd, bpf_buflen) = if cfg.utun.intercept_dns && cfg.dns.enabled && hotspot_gw_ip.is_some() {
        match darwin::open_bpf_iface(&hs_if_name) {
            Ok((bfd, blen)) => (bfd, blen),
            Err(_) => (-1, 0),
        }
    } else {
        (-1, 0)
    };

    let jh = std::thread::Builder::new()
        .name(format!("cc-utun-{ifname}"))
        .spawn(move || {
            let guard = TunnelResourceGuard {
                fd,
                bpf_fd,
                ifname: worker_ifname,
                routes_installed,
            };
            run_utun_loop(
                guard.fd,
                guard.bpf_fd,
                bpf_buflen,
                hotspot_gw_ip,
                &worker_utun_cfg,
                &worker_uplink,
                worker_dns_enabled,
                worker_dns_port,
                worker_socks5_port,
                worker_block_quic,
                worker_hotspot_sni_enabled,
                &worker_hotspot_sni_domains,
                &worker_bypass_domains,
                &worker_metrics,
                &worker_stop,
            );
            worker_metrics.active.store(false, Ordering::SeqCst);
        })
        .map_err(|e| {
            if bpf_fd >= 0 {
                darwin::close_fd(bpf_fd);
            }
            if routes_installed {
                teardown_split_routes(&ifname);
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

#[derive(Hash, PartialEq, Eq, Clone, Copy, Debug)]
struct ClientUdpKey {
    client_ip: Ipv4Addr,
    client_port: u16,
}

struct UdpNatSession {
    socket: UdpSocket,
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
        client_ip: Ipv4Addr,
        client_port: u16,
        nat64_prefix: Option<[u8; 12]>,
    ) -> Self {
        Self {
            socket,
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

struct PendingDnsQuery {
    socket: UdpSocket,
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    created_at: Instant,
}

struct PendingBpfDnsQuery {
    socket: UdpSocket,
    client_mac: [u8; 6],
    gw_mac: [u8; 6],
    client_ip: Ipv4Addr,
    client_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    created_at: Instant,
}

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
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
    state: TcpBridgeState,
    client_ip: Ipv4Addr,
    client_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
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
        use_socks5: bool,
        key: FlowKey,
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
            state,
            client_ip: key.client_ip,
            client_port: key.client_port,
            remote_ip: key.remote_ip,
            remote_port: key.remote_port,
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
        if let Ok(mut stream) = TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(300)) {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_nonblocking(true);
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

fn send_socks5_connect(sess: &mut TcpProxySession) -> bool {
    let oct = sess.remote_ip.octets();
    let port_b = sess.remote_port.to_be_bytes();
    let req = [
        0x05, 0x01, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], port_b[0], port_b[1],
    ];
    sess.stream.write_all(&req).is_ok()
}

#[allow(clippy::too_many_arguments)]
fn run_utun_loop(
    fd: i32,
    bpf_fd: i32,
    bpf_buflen: usize,
    hotspot_gw_ip: Option<Ipv4Addr>,
    utun_cfg: &UtunConfig,
    uplink_iface: &str,
    dns_enabled: bool,
    dns_port: u16,
    socks5_port: u16,
    block_quic: bool,
    hotspot_sni_enabled: bool,
    hotspot_sni_domains: &[String],
    bypass_domains: &[String],
    metrics: &UtunMetrics,
    stop_flag: &AtomicBool,
) {
    let mut rx_buf = vec![0u8; (utun_cfg.mtu as usize).max(1500) + 128];
    let mut bpf_buf = if bpf_fd >= 0 {
        vec![0u8; bpf_buflen.max(32768)]
    } else {
        Vec::new()
    };
    let mut udp_rx_buf = vec![0u8; 4096];
    let mut tcp_rx_buf = vec![0u8; TCP_MAX_SEG_PAYLOAD];
    let mut udp_sessions: HashMap<ClientUdpKey, UdpNatSession> = HashMap::new();
    let mut tcp_sessions: HashMap<FlowKey, TcpProxySession> = HashMap::new();
    let mut pending_dns: Vec<PendingDnsQuery> = Vec::new();
    let mut pending_bpf_dns: Vec<PendingBpfDnsQuery> = Vec::new();
    let mut last_gc = Instant::now();
    let mut seq_seed: u32 = 0x1020_3040;

    while !stop_flag.load(Ordering::Relaxed) {
        let mut did_work = false;

        // 0. Drain Hotspot bridge100 local-gateway DNS (UDP/53 -> 172.20.10.1) via Darwin BPF
        if bpf_fd >= 0 && utun_cfg.intercept_dns && dns_enabled {
            if let Some(gw_ip) = hotspot_gw_ip {
                for _ in 0..8 {
                    match darwin::bpf_read(bpf_fd, &mut bpf_buf) {
                        Ok(n) if n > 18 => {
                            did_work = true;
                            for hit in parse_bpf_dns_queries(&bpf_buf[..n], gw_ip) {
                                if hotspot_sni_enabled && HOTSPOT_SNI_PORTS_READY.load(Ordering::Relaxed) {
                                    if let Some(q) = crate::dns::parse_dns_question(hit.payload) {
                                        if should_redirect_hotspot_sni(&q.qname, bypass_domains, hotspot_sni_domains) {
                                            let synth_dns = match q.qtype {
                                                1 => crate::dns::build_a_record_response_ttl(hit.payload, gw_ip, 15),
                                                28 | 65 => Some(crate::dns::build_empty_noerror_response(hit.payload)),
                                                _ => None,
                                            };
                                            if let Some(dns_reply) = synth_dns {
                                                let resp_ip = build_ipv4_udp_packet(
                                                    hit.dst_ip,
                                                    hit.dst_port,
                                                    hit.client_ip,
                                                    hit.client_port,
                                                    &dns_reply,
                                                );
                                                let eth = build_eth_ipv4_frame(hit.client_mac, hit.gw_mac, &resp_ip);
                                                if darwin::bpf_write(bpf_fd, &eth).is_ok() {
                                                    metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                                if pending_bpf_dns.len() < 256 {
                                    if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                                        let _ = sock.set_nonblocking(true);
                                        let target = SocketAddr::V4(SocketAddrV4::new(
                                            Ipv4Addr::LOCALHOST,
                                            dns_port,
                                        ));
                                        if sock.send_to(hit.payload, target).is_ok() {
                                            pending_bpf_dns.push(PendingBpfDnsQuery {
                                                socket: sock,
                                                client_mac: hit.client_mac,
                                                gw_mac: hit.gw_mac,
                                                client_ip: hit.client_ip,
                                                client_port: hit.client_port,
                                                dst_ip: hit.dst_ip,
                                                dst_port: hit.dst_port,
                                                created_at: Instant::now(),
                                            });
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

        // 1. Drain inbound packets from Darwin utun fd
        for _ in 0..128 {
            match darwin::utun_read(fd, &mut rx_buf) {
                Ok(n) if n > 4 => {
                    did_work = true;
                    metrics.packets_rx.fetch_add(1, Ordering::Relaxed);
                    metrics.bytes_rx.fetch_add((n - 4) as u64, Ordering::Relaxed);

                    let af = u32::from_be_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
                    let ip_pkt = &rx_buf[4..n];

                    if af == DARWIN_AF_INET6 || af == 10 {
                        if utun_cfg.drop_ipv6_in_tunnel {
                            metrics.ipv6_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if af != DARWIN_AF_INET || ip_pkt.len() < 20 {
                        continue;
                    }
                    let version = ip_pkt[0] >> 4;
                    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
                    if version != 4 || ihl < 20 || ip_pkt.len() < ihl {
                        continue;
                    }
                    let total_ip_len = (u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize).min(ip_pkt.len());
                    if total_ip_len < ihl {
                        continue;
                    }
                    let proto = ip_pkt[9];
                    let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
                    let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
                    if dst_ip.is_loopback()
                        || dst_ip.is_unspecified()
                        || dst_ip.is_multicast()
                        || dst_ip.is_broadcast()
                    {
                        continue;
                    }
                    let l4 = &ip_pkt[ihl..total_ip_len];

                    if proto == IP_PROTO_ICMP {
                        if let Some(reply_ip) = build_icmp_echo_reply(src_ip, dst_ip, l4) {
                            if write_utun_ipv4(fd, &reply_ip, metrics) {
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
                            continue;
                        }
                        let payload = &l4[data_off..];
                        let key = FlowKey {
                            client_ip: src_ip,
                            client_port: src_port,
                            remote_ip: dst_ip,
                            remote_port: dst_port,
                        };

                        if (flags & TCP_FLAG_RST) != 0 {
                            if tcp_sessions.remove(&key).is_some() {
                                metrics.tcp_sessions.store(tcp_sessions.len(), Ordering::Relaxed);
                            }
                            continue;
                        }

                        if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
                            if let Some(existing) = tcp_sessions.get(&key) {
                                let expected_isn = existing.client_ack.wrapping_sub(1);
                                if seq_num == expected_isn {
                                    let win = calc_tcp_window(existing);
                                    let syn_ack = build_ipv4_tcp_packet(
                                        existing.remote_ip,
                                        existing.remote_port,
                                        existing.client_ip,
                                        existing.client_port,
                                        existing.local_seq.wrapping_sub(1),
                                        existing.client_ack,
                                        TCP_FLAG_SYN | TCP_FLAG_ACK,
                                        win,
                                        true,
                                        &[],
                                    );
                                    let _ = write_utun_ipv4(fd, &syn_ack, metrics);
                                    if let Some(ex) = tcp_sessions.get_mut(&key) {
                                        ex.last_active = Instant::now();
                                    }
                                    continue;
                                } else {
                                    tcp_sessions.remove(&key);
                                    metrics.tcp_sessions.store(tcp_sessions.len(), Ordering::Relaxed);
                                }
                            }

                            if tcp_sessions.len() >= MAX_TCP_SESSIONS {
                                evict_oldest_tcp_session(&mut tcp_sessions);
                            }

                            seq_seed = seq_seed.wrapping_add(0x0101_0007);
                            if let Some((stream, use_socks5)) =
                                open_tcp_bridge_stream(socks5_port, dst_ip, dst_port, uplink_iface)
                            {
                                let mut sess =
                                    TcpProxySession::new(stream, use_socks5, key, seq_num, seq_seed);
                                let syn_ack = build_ipv4_tcp_packet(
                                    dst_ip,
                                    dst_port,
                                    src_ip,
                                    src_port,
                                    sess.local_seq,
                                    sess.client_ack,
                                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                                    calc_tcp_window(&sess),
                                    true,
                                    &[],
                                );
                                sess.local_seq = sess.local_seq.wrapping_add(1);
                                let _ = write_utun_ipv4(fd, &syn_ack, metrics);
                                tcp_sessions.insert(key, sess);
                                metrics.tcp_sessions.store(tcp_sessions.len(), Ordering::Relaxed);
                            } else {
                                let rst = build_ipv4_tcp_packet(
                                    dst_ip,
                                    dst_port,
                                    src_ip,
                                    src_port,
                                    0,
                                    seq_num.wrapping_add(1),
                                    TCP_FLAG_RST | TCP_FLAG_ACK,
                                    0,
                                    false,
                                    &[],
                                );
                                let _ = write_utun_ipv4(fd, &rst, metrics);
                            }
                            continue;
                        }

                        if let Some(sess) = tcp_sessions.get_mut(&key) {
                            sess.last_active = Instant::now();
                            if !payload.is_empty() {
                                if seq_num == sess.client_ack {
                                    sess.client_ack = sess.client_ack.wrapping_add(payload.len() as u32);
                                    sess.to_upstream.extend_from_slice(payload);
                                    if sess.state == TcpBridgeState::Established
                                        && sess.flush_to_upstream().is_err()
                                    {
                                        sess.state = TcpBridgeState::Closing;
                                    }
                                }
                                let ack = build_ipv4_tcp_packet(
                                    sess.remote_ip,
                                    sess.remote_port,
                                    sess.client_ip,
                                    sess.client_port,
                                    sess.local_seq,
                                    sess.client_ack,
                                    TCP_FLAG_ACK,
                                    calc_tcp_window(sess),
                                    false,
                                    &[],
                                );
                                let _ = write_utun_ipv4(fd, &ack, metrics);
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
                                    let fin_ack = build_ipv4_tcp_packet(
                                        sess.remote_ip,
                                        sess.remote_port,
                                        sess.client_ip,
                                        sess.client_port,
                                        seq_now,
                                        sess.client_ack,
                                        TCP_FLAG_FIN | TCP_FLAG_ACK,
                                        calc_tcp_window(sess),
                                        false,
                                        &[],
                                    );
                                    let _ = write_utun_ipv4(fd, &fin_ack, metrics);
                                } else {
                                    let ack = build_ipv4_tcp_packet(
                                        sess.remote_ip,
                                        sess.remote_port,
                                        sess.client_ip,
                                        sess.client_port,
                                        sess.local_seq,
                                        sess.client_ack,
                                        TCP_FLAG_ACK,
                                        65535,
                                        false,
                                        &[],
                                    );
                                    let _ = write_utun_ipv4(fd, &ack, metrics);
                                }
                                sess.state = TcpBridgeState::Closing;
                            }
                        }
                    } else if proto == IP_PROTO_UDP && l4.len() >= 8 {
                        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                        let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                        if udp_len < 8 || udp_len > l4.len() {
                            continue;
                        }
                        let payload = &l4[8..udp_len];

                        if dst_port == 443 && block_quic {
                            // Fast-reject QUIC (UDP/443) with ICMP Port Unreachable so browsers/apps fall back to TCP/TLS immediately
                            if let Some(unreach) =
                                build_icmp_port_unreachable(src_ip, dst_ip, &ip_pkt[..total_ip_len])
                            {
                                let _ = write_utun_ipv4(fd, &unreach, metrics);
                            }
                            continue;
                        }

                        if dst_port == 53 && utun_cfg.intercept_dns && dns_enabled {
                            if pending_dns.len() < 256 {
                                if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
                                    let _ = sock.set_nonblocking(true);
                                    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, dns_port));
                                    if sock.send_to(payload, target).is_ok() {
                                        pending_dns.push(PendingDnsQuery {
                                            socket: sock,
                                            client_ip: src_ip,
                                            client_port: src_port,
                                            dst_ip,
                                            dst_port,
                                            created_at: Instant::now(),
                                        });
                                    }
                                }
                            }
                            continue;
                        }

                        if utun_cfg.relay_udp {
                            let key = ClientUdpKey {
                                client_ip: src_ip,
                                client_port: src_port,
                            };
                            if !udp_sessions.contains_key(&key) {
                                if udp_sessions.len() >= MAX_UDP_SESSIONS {
                                    evict_oldest_udp_session(&mut udp_sessions);
                                }
                                let nat64_prefix = darwin::cached_nat64_prefix();
                                let sock_res = if nat64_prefix.is_some() {
                                    create_bound_udp_socket(uplink_iface, true)
                                        .map(|s| (s, nat64_prefix))
                                        .or_else(|_| {
                                            create_bound_udp_socket(uplink_iface, false)
                                                .map(|s| (s, None))
                                        })
                                } else {
                                    create_bound_udp_socket(uplink_iface, false)
                                        .map(|s| (s, None))
                                };
                                if let Ok((sock, used_prefix)) = sock_res {
                                    udp_sessions.insert(
                                        key,
                                        UdpNatSession::new(sock, src_ip, src_port, used_prefix),
                                    );
                                    metrics.udp_sessions.store(udp_sessions.len(), Ordering::Relaxed);
                                }
                            }
                            if let Some(sess) = udp_sessions.get_mut(&key) {
                                sess.last_active = Instant::now();
                                sess.allow_remote_ip(dst_ip);
                                let target = if let Some(prefix) = sess.nat64_prefix {
                                    SocketAddr::V6(SocketAddrV6::new(
                                        darwin::synthesize_nat64_v6(dst_ip, prefix),
                                        dst_port,
                                        0,
                                        0,
                                    ))
                                } else {
                                    SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port))
                                };
                                let _ = sess.socket.send_to(payload, target);
                            }
                        }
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

        // 2. Drive active TCP proxy sessions
        let mut dead_tcp_keys = Vec::new();
        for (&key, sess) in tcp_sessions.iter_mut() {
            match sess.state {
                TcpBridgeState::SocksGreeting => {
                    let mut tmp = [0u8; 2];
                    let need = 2usize.saturating_sub(sess.hs_buf.len());
                    match sess.stream.read(&mut tmp[..need.max(1)]) {
                        Ok(0) => {
                            dead_tcp_keys.push((key, true));
                            continue;
                        }
                        Ok(n) => {
                            did_work = true;
                            sess.hs_buf.extend_from_slice(&tmp[..n]);
                            if sess.hs_buf.len() >= 2 {
                                if sess.hs_buf[0] != 0x05 {
                                    dead_tcp_keys.push((key, true));
                                    continue;
                                }
                                let chosen = sess.hs_buf[1];
                                sess.hs_buf.clear();
                                if chosen == 0x80 {
                                    let c_oct = sess.client_ip.octets();
                                    let c_port = sess.client_port.to_be_bytes();
                                    let tag = [
                                        c_oct[0], c_oct[1], c_oct[2], c_oct[3], c_port[0], c_port[1],
                                    ];
                                    if sess.stream.write_all(&tag).is_err() {
                                        dead_tcp_keys.push((key, true));
                                        continue;
                                    }
                                    sess.state = TcpBridgeState::SocksClientTag;
                                    sess.last_active = Instant::now();
                                } else if chosen == 0x00 {
                                    if !send_socks5_connect(sess) {
                                        dead_tcp_keys.push((key, true));
                                        continue;
                                    }
                                    sess.state = TcpBridgeState::SocksConnect;
                                    sess.last_active = Instant::now();
                                } else {
                                    dead_tcp_keys.push((key, true));
                                    continue;
                                }
                            }
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            dead_tcp_keys.push((key, true));
                            continue;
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
                                continue;
                            }
                            Ok(n) => {
                                did_work = true;
                                sess.hs_buf.extend_from_slice(&tmp[..n]);
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                            Err(_) => {
                                dead_tcp_keys.push((key, true));
                                continue;
                            }
                        }
                    }
                    if sess.hs_buf.len() >= 2 {
                        if sess.hs_buf[0] != 0x01 || sess.hs_buf[1] != 0x00 {
                            dead_tcp_keys.push((key, true));
                            continue;
                        }
                        sess.hs_buf.clear();
                        if !send_socks5_connect(sess) {
                            dead_tcp_keys.push((key, true));
                            continue;
                        }
                        sess.state = TcpBridgeState::SocksConnect;
                        sess.last_active = Instant::now();
                    }
                }
                TcpBridgeState::SocksConnect => {
                    let mut tmp = [0u8; 10];
                    let need = 10usize.saturating_sub(sess.hs_buf.len());
                    if need > 0 {
                        match sess.stream.read(&mut tmp[..need]) {
                            Ok(0) => {
                                dead_tcp_keys.push((key, true));
                                continue;
                            }
                            Ok(n) => {
                                did_work = true;
                                sess.hs_buf.extend_from_slice(&tmp[..n]);
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                            Err(_) => {
                                dead_tcp_keys.push((key, true));
                                continue;
                            }
                        }
                    }
                    if sess.hs_buf.len() >= 10 {
                        if sess.hs_buf[0] != 0x05 || sess.hs_buf[1] != 0x00 {
                            dead_tcp_keys.push((key, true));
                            continue;
                        }
                        sess.hs_buf.clear();
                        sess.state = TcpBridgeState::Established;
                        sess.last_active = Instant::now();
                        if sess.flush_to_upstream().is_err() {
                            dead_tcp_keys.push((key, true));
                            continue;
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
                                continue;
                            }
                        }
                    }
                    for _ in 0..8 {
                        match sess.stream.read(&mut tcp_rx_buf) {
                            Ok(0) => {
                                if !sess.fin_sent {
                                    sess.fin_sent = true;
                                    let fin = build_ipv4_tcp_packet(
                                        sess.remote_ip,
                                        sess.remote_port,
                                        sess.client_ip,
                                        sess.client_port,
                                        sess.local_seq,
                                        sess.client_ack,
                                        TCP_FLAG_FIN | TCP_FLAG_ACK,
                                        calc_tcp_window(sess),
                                        false,
                                        &[],
                                    );
                                    sess.local_seq = sess.local_seq.wrapping_add(1);
                                    let _ = write_utun_ipv4(fd, &fin, metrics);
                                }
                                dead_tcp_keys.push((key, false));
                                break;
                            }
                            Ok(n) => {
                                did_work = true;
                                sess.last_active = Instant::now();
                                let seg = build_ipv4_tcp_packet(
                                    sess.remote_ip,
                                    sess.remote_port,
                                    sess.client_ip,
                                    sess.client_port,
                                    sess.local_seq,
                                    sess.client_ack,
                                    TCP_FLAG_PSH | TCP_FLAG_ACK,
                                    calc_tcp_window(sess),
                                    false,
                                    &tcp_rx_buf[..n],
                                );
                                sess.local_seq = sess.local_seq.wrapping_add(n as u32);
                                let _ = write_utun_ipv4(fd, &seg, metrics);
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
        }
        if !dead_tcp_keys.is_empty() {
            for (k, send_rst) in dead_tcp_keys {
                if let Some(sess) = tcp_sessions.remove(&k) {
                    if send_rst {
                        let rst = build_ipv4_tcp_packet(
                            sess.remote_ip,
                            sess.remote_port,
                            sess.client_ip,
                            sess.client_port,
                            sess.local_seq,
                            sess.client_ack,
                            TCP_FLAG_RST | TCP_FLAG_ACK,
                            0,
                            false,
                            &[],
                        );
                        let _ = write_utun_ipv4(fd, &rst, metrics);
                    }
                }
            }
            metrics.tcp_sessions.store(tcp_sessions.len(), Ordering::Relaxed);
        }

        // 2b. Poll non-blocking DNS queries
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
                        if write_utun_ipv4(fd, &resp_ip, metrics) {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                        if q.created_at.elapsed() < Duration::from_millis(950) {
                            keep_dns.push(q);
                        }
                    }
                    _ => {}
                }
            }
            pending_dns = keep_dns;
        }

        // 3. Poll active UDP NAT sockets for return traffic (NAT Type 2: EIM + Address-Restricted Cone)
        for sess in udp_sessions.values_mut() {
            for _ in 0..MAX_UDP_RECV_PER_TICK {
                match sess.socket.recv_from(&mut udp_rx_buf) {
                    Ok((n, from)) if n > 0 => {
                        if let Some((remote_ip, remote_port)) =
                            decode_udp_peer_ipv4(from, sess.nat64_prefix)
                        {
                            if sess.allows_remote_ip(remote_ip) {
                                did_work = true;
                                sess.last_active = Instant::now();
                                let resp_ip = build_ipv4_udp_packet(
                                    remote_ip,
                                    remote_port,
                                    sess.client_ip,
                                    sess.client_port,
                                    &udp_rx_buf[..n],
                                );
                                let _ = write_utun_ipv4(fd, &resp_ip, metrics);
                            }
                        }
                    }
                    _ => break,
                }
            }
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

        // 2c. Poll non-blocking Hotspot BPF DNS responses and inject back on bridge100
        if bpf_fd >= 0 && !pending_bpf_dns.is_empty() {
            let mut keep_bpf_dns = Vec::with_capacity(pending_bpf_dns.len());
            for q in pending_bpf_dns {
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
                        let eth_frame = build_eth_ipv4_frame(q.client_mac, q.gw_mac, &resp_ip);
                        if darwin::bpf_write(bpf_fd, &eth_frame).is_ok() {
                            metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(ref e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted =>
                    {
                        if q.created_at.elapsed() < Duration::from_millis(950) {
                            keep_bpf_dns.push(q);
                        }
                    }
                    _ => {}
                }
            }
            pending_bpf_dns = keep_bpf_dns;
        }

        if !did_work {
            std::thread::sleep(Duration::from_millis(1));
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
    let mut frame = Vec::with_capacity(4 + ip_pkt.len());
    frame.extend_from_slice(&DARWIN_AF_INET.to_be_bytes());
    frame.extend_from_slice(ip_pkt);
    match darwin::utun_write(fd, &frame) {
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
    let tcp_hdr_len = if include_mss_opt { 24usize } else { 20usize };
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
    if include_mss_opt {
        let mss = (TCP_MAX_SEG_PAYLOAD as u16).to_be_bytes();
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
        let mut sess = TcpProxySession::new(stream, false, key, 100, 200);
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
        let mut sess = UdpNatSession::new(sock, Ipv4Addr::new(172, 20, 10, 2), 3074, None);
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
}

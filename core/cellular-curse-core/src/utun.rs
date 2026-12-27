use crate::config::{detect_jbroot, CellularCurseConfig, UtunConfig};
use crate::darwin;
use crate::state::UtunStatus;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DARWIN_AF_INET: u32 = 2;
pub const DARWIN_AF_INET6: u32 = 30;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_UDP: u8 = 17;
const UDP_SESSION_IDLE_SECS: u64 = 45;
const MAX_UDP_SESSIONS: usize = 256;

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
}

impl UtunMetrics {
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
    pub block_quic: bool,
}

impl UtunFingerprint {
    pub fn from_cfg(cfg: &CellularCurseConfig, uplink_iface: &str) -> Self {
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
            block_quic: cfg.proxy.block_quic_udp443,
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
    ifname: String,
    routes_installed: bool,
}

impl Drop for TunnelResourceGuard {
    fn drop(&mut self) {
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

fn install_split_routes(ifname: &str, peer_ip: &str) -> Result<bool, String> {
    let route = find_sys_bin("route")
        .ok_or_else(|| "لم يتم العثور على أداة route لتوجيه المسار الافتراضي عبر utun".to_string())?;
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

/// Starts the Pure Rust Darwin `utun` tunnel worker.
/// Prevents routing loops by binding all relayed outbound sockets directly to `uplink_iface`.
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
        match install_split_routes(&ifname, cfg.utun.peer_ip.trim()) {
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
    let worker_block_quic = cfg.proxy.block_quic_udp443;

    let jh = std::thread::Builder::new()
        .name(format!("cc-utun-{ifname}"))
        .spawn(move || {
            let guard = TunnelResourceGuard {
                fd,
                ifname: worker_ifname,
                routes_installed,
            };
            run_utun_loop(
                guard.fd,
                &worker_utun_cfg,
                &worker_uplink,
                worker_dns_enabled,
                worker_dns_port,
                worker_block_quic,
                &worker_metrics,
                &worker_stop,
            );
            worker_metrics.active.store(false, Ordering::SeqCst);
        })
        .map_err(|e| {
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

struct UdpNatSession {
    socket: UdpSocket,
    client_ip: Ipv4Addr,
    client_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    last_active: Instant,
}

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct UdpFlowKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

#[allow(clippy::too_many_arguments)]
fn run_utun_loop(
    fd: i32,
    utun_cfg: &UtunConfig,
    uplink_iface: &str,
    dns_enabled: bool,
    dns_port: u16,
    block_quic: bool,
    metrics: &UtunMetrics,
    stop_flag: &AtomicBool,
) {
    let mut rx_buf = vec![0u8; (utun_cfg.mtu as usize).max(1500) + 128];
    let mut udp_rx_buf = vec![0u8; 4096];
    let mut sessions: HashMap<UdpFlowKey, UdpNatSession> = HashMap::new();
    let mut last_gc = Instant::now();

    while !stop_flag.load(Ordering::Relaxed) {
        let mut did_work = false;

        // 1. Drain inbound packets from Darwin utun fd
        for _ in 0..32 {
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
                    let proto = ip_pkt[9];
                    let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
                    let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
                    let l4 = &ip_pkt[ihl..];

                    if proto == IP_PROTO_ICMP {
                        if let Some(reply_ip) = build_icmp_echo_reply(src_ip, dst_ip, l4) {
                            if write_utun_ipv4(fd, &reply_ip, metrics) {
                                metrics.icmp_replied.fetch_add(1, Ordering::Relaxed);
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
                            continue;
                        }

                        if dst_port == 53 && utun_cfg.intercept_dns && dns_enabled {
                            if let Some(dns_resp) = query_local_dns(dns_port, payload) {
                                let resp_ip =
                                    build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &dns_resp);
                                if write_utun_ipv4(fd, &resp_ip, metrics) {
                                    metrics.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            continue;
                        }

                        if utun_cfg.relay_udp {
                            let key = UdpFlowKey {
                                client_ip: src_ip,
                                client_port: src_port,
                                remote_ip: dst_ip,
                                remote_port: dst_port,
                            };
                            if !sessions.contains_key(&key) {
                                if sessions.len() >= MAX_UDP_SESSIONS {
                                    evict_oldest_session(&mut sessions);
                                }
                                if let Ok(sock) = create_bound_udp_socket(uplink_iface) {
                                    sessions.insert(
                                        key,
                                        UdpNatSession {
                                            socket: sock,
                                            client_ip: src_ip,
                                            client_port: src_port,
                                            remote_ip: dst_ip,
                                            remote_port: dst_port,
                                            last_active: Instant::now(),
                                        },
                                    );
                                    metrics.udp_sessions.store(sessions.len(), Ordering::Relaxed);
                                }
                            }
                            if let Some(sess) = sessions.get_mut(&key) {
                                sess.last_active = Instant::now();
                                let target = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
                                let _ = sess.socket.send_to(payload, target);
                            }
                        }
                    }
                }
                Ok(_) => break,
                Err(e) if e == 35 || e == 11 || e == 4 => break, // EAGAIN/EWOULDBLOCK/EINTR
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(20));
                    break;
                }
            }
        }

        // 2. Poll active UDP NAT sockets for return traffic
        for sess in sessions.values_mut() {
            match sess.socket.recv_from(&mut udp_rx_buf) {
                Ok((n, _from)) if n > 0 => {
                    did_work = true;
                    sess.last_active = Instant::now();
                    let resp_ip = build_ipv4_udp_packet(
                        sess.remote_ip,
                        sess.remote_port,
                        sess.client_ip,
                        sess.client_port,
                        &udp_rx_buf[..n],
                    );
                    let _ = write_utun_ipv4(fd, &resp_ip, metrics);
                }
                _ => {}
            }
        }

        // 3. Periodic GC of idle UDP NAT sessions
        if last_gc.elapsed() >= Duration::from_secs(5) {
            let cutoff = Duration::from_secs(UDP_SESSION_IDLE_SECS);
            sessions.retain(|_, s| s.last_active.elapsed() < cutoff);
            metrics.udp_sessions.store(sessions.len(), Ordering::Relaxed);
            last_gc = Instant::now();
        }

        if !did_work {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    metrics.udp_sessions.store(0, Ordering::Relaxed);
}

fn evict_oldest_session(sessions: &mut HashMap<UdpFlowKey, UdpNatSession>) {
    if let Some(oldest_key) = sessions
        .iter()
        .min_by_key(|(_, s)| s.last_active)
        .map(|(k, _)| *k)
    {
        sessions.remove(&oldest_key);
    }
}

fn create_bound_udp_socket(uplink_iface: &str) -> std::io::Result<UdpSocket> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_nonblocking(true)?;
    #[cfg(unix)]
    {
        if !uplink_iface.is_empty() && uplink_iface != "auto" && uplink_iface != "lo0" {
            let _ = darwin::bind_socket_if(sock.as_raw_fd(), false, uplink_iface);
        }
    }
    Ok(sock)
}

fn query_local_dns(dns_port: u16, query: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(900)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(400)));
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, dns_port));
    sock.send_to(query, target).ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    Some(buf[..n].to_vec())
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

pub fn build_icmp_echo_reply(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, icmp: &[u8]) -> Option<Vec<u8>> {
    // ICMP Echo Request: type=8, code=0, min 8 bytes
    if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let mut reply_icmp = icmp.to_vec();
    reply_icmp[0] = 0; // Echo Reply
    reply_icmp[1] = 0;
    reply_icmp[2] = 0;
    reply_icmp[3] = 0;
    let csum = internet_checksum(&reply_icmp);
    reply_icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let total_len = (20 + reply_icmp.len()) as u16;
    let mut ip = vec![0u8; 20 + reply_icmp.len()];
    ip[0] = 0x45; // IPv4, IHL=5
    ip[1] = 0;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip[8] = 64; // TTL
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

    // IPv4 header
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

    // UDP header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    // UDP checksum with IPv4 pseudo-header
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
        assert_eq!(reply[20], 0); // Echo Reply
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
}

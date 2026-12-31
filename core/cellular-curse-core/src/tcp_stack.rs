//! RFC-compliant userspace TCP bridge powered by `smoltcp`.
//!
//! Replaces the stateless hand-rolled TCP bridge for hotspot clients (and optionally
//! the iPhone's own utun path via config toggle) with a full TCP state machine:
//! - RFC 7323 TCP Window Scaling (256–512 KB windows per flow)
//! - Client ACK & advertised receive-window tracking
//! - Retransmission buffer, fast retransmit, RTO recovery, and out-of-order reassembly
//! - Congestion control (Cubic/Reno)
//! - Full 1460-byte MSS on Ethernet/bridge100 (unless obfuscation MSS clamp is active)
//! - 100% preservation of SOCKS5 0x80 client-IP tagging and ATYP=0x03 Fake-IP domain steering.

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{CongestionControl, Socket as SmolSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::time::Instant;

/// Maximum bytes pumped upstream -> smoltcp TX buffer per tick per flow.
const MAX_DOWNSTREAM_PUMP_PER_TICK: usize = 512 * 1024;
/// Maximum bytes pumped smoltcp RX buffer -> upstream per tick per flow.
const MAX_UPSTREAM_PUMP_PER_TICK: usize = 256 * 1024;
/// Idle timeout for established/closing flows before forced cleanup (seconds).
pub const SMOLTCP_SESSION_IDLE_SECS: u64 = 90;

static LOW_LATENCY_WHILE_DOWNLOADING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_low_latency_while_downloading(on: bool) {
    LOW_LATENCY_WHILE_DOWNLOADING.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn low_latency_while_downloading() -> bool {
    static ENV: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let forced = *ENV.get_or_init(|| {
        matches!(
            std::env::var("CELLULAR_CURSE_LOW_LATENCY").unwrap_or_default().trim(),
            "1" | "true" | "on"
        )
    });
    forced || LOW_LATENCY_WHILE_DOWNLOADING.load(std::sync::atomic::Ordering::Relaxed)
}

fn low_latency_bdp_bytes(rtt_ms: u32) -> usize {
    let rtt = rtt_ms.max(3) as u64;
    let bdp = 14_000u64.saturating_mul(rtt);
    (bdp as usize).max(32 * 1024)
}

fn selected_congestion_control() -> CongestionControl {
    static CC: std::sync::OnceLock<CongestionControl> = std::sync::OnceLock::new();
    *CC.get_or_init(|| {
        match std::env::var("CELLULAR_CURSE_SMOLTCP_CC")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "cubic" => CongestionControl::Cubic,
            "reno" => CongestionControl::Reno,
            // Default: CongestionControl::None on the 1-hop local Wi-Fi/USB LAN (bridge100/utun).
            // smoltcp 0.12's Cubic has a unit bug (w_max in bytes with C=0.4 in segments) and
            // shrinks cwnd on every dupack, collapsing throughput under random Wi-Fi loss.
            // With None, in-flight bytes are bounded by min(client_rwnd, adaptive tx_buf),
            // fast-retransmit (3 dupacks) and 10 ms min-RTO remain active, and real WAN
            // congestion control runs in the iOS kernel TCP stack on the cellular uplink.
            _ => CongestionControl::None,
        }
    })
}

/// Adaptive ring buffer sizes based on ACTIVE BULK flow count (not total sessions).
/// Idle/background flows (PS5 menus, iPad/iPhone keep-alives) must not shrink the
/// window of download flows. Returns (tx_to_client, rx_from_client).
///
/// Download throughput is bounded by the TX buffer / RTT: at 30 ms RTT a 64 KB TX
/// buffer caps one flow near 2 MB/s, 256 KB near 8.5 MB/s, 512 KB near 17 MB/s.
pub fn adaptive_tcp_buf_sizes(bulk_flows: usize) -> (usize, usize) {

    if bulk_flows < 24 {
        (512 * 1024, 128 * 1024)
    } else if bulk_flows < 64 {
        (384 * 1024, 128 * 1024)
    } else {
        // Extreme bulk concurrency: still far above the old 64 KB cliff.
        (256 * 1024, 64 * 1024)
    }
}

/// Bytes downloaded (upstream -> client) within the recent window for a flow to count as bulk.
pub const BULK_FLOW_BYTES_THRESHOLD: u64 = 64 * 1024;
pub const BULK_FLOW_WINDOW: std::time::Duration = std::time::Duration::from_secs(3);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SmolTcpFlowDiag {
    pub client: String,
    pub remote: String,
    pub domain: String,
    pub origin: String,
    pub tx_buf_kb: usize,
    pub rx_buf_kb: usize,
    pub bytes_to_client: u64,
    pub recent_kbps: u64,
    pub bulk: bool,
    /// Estimated congestion window proxy: bytes in flight (highest sent seq - highest ACK).
    pub in_flight_bytes: u32,
    pub max_in_flight_bytes: u32,
    pub client_window_bytes: u32,
    pub rtt_ms: u32,
    pub retransmits: u32,
    pub idle_ms: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SmolTcpFlowsSnapshot {
    pub total_sessions: usize,
    pub bulk_sessions: usize,
    pub next_tx_buf_kb: usize,
    pub next_rx_buf_kb: usize,
    pub top_flows: Vec<SmolTcpFlowDiag>,
}

fn flows_registry() -> &'static std::sync::Mutex<SmolTcpFlowsSnapshot> {
    static R: std::sync::OnceLock<std::sync::Mutex<SmolTcpFlowsSnapshot>> = std::sync::OnceLock::new();
    R.get_or_init(|| std::sync::Mutex::new(SmolTcpFlowsSnapshot::default()))
}

static BULK_FLOW_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Number of smoltcp flows that recently transferred bulk data (used for buffer sizing).
pub fn active_bulk_flow_count() -> usize {
    BULK_FLOW_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn publish_smoltcp_flows(mut flows: Vec<SmolTcpFlowDiag>, total_sessions: usize) {
    let bulk = flows.iter().filter(|f| f.bulk).count();
    BULK_FLOW_COUNT.store(bulk, std::sync::atomic::Ordering::Relaxed);
    flows.sort_by(|a, b| b.recent_kbps.cmp(&a.recent_kbps).then(b.bytes_to_client.cmp(&a.bytes_to_client)));
    flows.truncate(8);
    let (tx, rx) = adaptive_tcp_buf_sizes(bulk);
    if let Ok(mut g) = flows_registry().lock() {
        *g = SmolTcpFlowsSnapshot {
            total_sessions,
            bulk_sessions: bulk,
            next_tx_buf_kb: tx / 1024,
            next_rx_buf_kb: rx / 1024,
            top_flows: flows,
        };
    }
}

pub fn smoltcp_flows_snapshot() -> SmolTcpFlowsSnapshot {
    flows_registry().lock().map(|g| g.clone()).unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocksState {
    Greeting,
    AuthTag,
    Connect,
    Established,
}

/// Minimal in-memory L3 (IPv4) Device for a single per-flow smoltcp Interface.
struct FlowDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl FlowDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.clamp(576, 1500),
            rx_queue: VecDeque::with_capacity(8),
            tx_queue: VecDeque::with_capacity(32),
        }
    }
}

struct FlowRxToken(Vec<u8>);

impl RxToken for FlowRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct FlowTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for FlowTxToken<'a> {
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

impl Device for FlowDevice {
    type RxToken<'a> = FlowRxToken where Self: 'a;
    type TxToken<'a> = FlowTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((FlowRxToken(pkt), FlowTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(FlowTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Always compute valid IPv4/TCP checksums on TX; do NOT drop inbound XNU bridge100/utun
        // packets that arrive via BPF with hardware-offloaded/partial RX checksums.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps
    }
}

/// Result of driving a single `SmolTcpFlow` tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct DriveOutcome {
    pub did_work: bool,
    pub dead: bool,
    pub send_rst: bool,
    pub just_established: bool,
    pub next_poll_ms: Option<u64>,
}

/// Automatic runtime fail-safe for the smoltcp hotspot TCP engine.
/// If >= `FAIL_SYN_THRESHOLD` SYNs occur over >= `MIN_WINDOW_SECS` with ZERO flows
/// reaching Established, trips runtime fallback to the legacy bridge without touching config.toml.
#[derive(Debug)]
pub struct SmolTcpHealthGuard {
    window_start: Instant,
    syns_in_window: u32,
    established_in_window: u32,
    pub fallback_active: bool,
}

impl SmolTcpHealthGuard {
    pub const FAIL_SYN_THRESHOLD: u32 = 8;
    pub const MIN_WINDOW_SECS: u64 = 5;
    pub const WINDOW_RESET_SECS: u64 = 30;

    pub fn new() -> Self {
        Self {
            window_start: Instant::now(),
            syns_in_window: 0,
            established_in_window: 0,
            fallback_active: false,
        }
    }

    pub fn record_syn(&mut self) {
        if self.window_start.elapsed().as_secs() >= Self::WINDOW_RESET_SECS {
            self.window_start = Instant::now();
            self.syns_in_window = 0;
            self.established_in_window = 0;
        }
        self.syns_in_window = self.syns_in_window.saturating_add(1);
    }

    pub fn record_established(&mut self) {
        self.established_in_window = self.established_in_window.saturating_add(1);
    }

    /// Returns `true` on the exact transition into fallback mode (so caller can log once).
    pub fn check_trip_with_elapsed(&mut self, elapsed_secs: u64) -> bool {
        if self.fallback_active {
            return false;
        }
        if self.syns_in_window >= Self::FAIL_SYN_THRESHOLD
            && self.established_in_window == 0
            && elapsed_secs >= Self::MIN_WINDOW_SECS
        {
            self.fallback_active = true;
            return true;
        }
        false
    }

    pub fn check_trip(&mut self) -> bool {
        let elapsed = self.window_start.elapsed().as_secs();
        self.check_trip_with_elapsed(elapsed)
    }
}

/// Per-flow RFC-compliant userspace TCP session bridging L3 IPv4 packets <-> upstream TcpStream.
pub struct SmolTcpFlow<O: Copy> {
    pub origin: O,
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub remote_domain: Option<String>,
    pub stream: TcpStream,
    socks_state: SocksState,
    hs_buf: Vec<u8>,
    to_upstream: Vec<u8>,
    upstream_eof: bool,
    client_fin_forwarded: bool,
    device: FlowDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    epoch: Instant,
    smol_clock_bias_us: i64,
    rto_boosts: u32,
    last_client_rx: Instant,
    pub last_active: Instant,
    tx_buf_bytes: usize,
    rx_buf_bytes: usize,
    bytes_to_client: u64,
    window_bytes: u64,
    window_start: Instant,
    recent_bytes: u64,
    highest_sent: Option<u32>,
    highest_acked: Option<u32>,
    in_flight: u32,
    max_in_flight: u32,
    client_window: u32,
    client_wscale: u8,
    rtt_ms: u32,
    rtt_sample: Option<(u32, Instant)>,
    retransmits: u32,
}

fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Parse (seq, ack, payload_len, window, wscale) from an IPv4/TCP packet.
fn parse_tcp_meta(pkt: &[u8]) -> Option<(u32, u32, usize, u16, Option<u8>)> {
    if pkt.len() < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if total < ihl + 20 {
        return None;
    }
    let t = &pkt[ihl..total];
    let doff = ((t[12] >> 4) as usize) * 4;
    if doff < 20 || t.len() < doff {
        return None;
    }
    let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
    let ack = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
    let win = u16::from_be_bytes([t[14], t[15]]);
    let mut wscale = None;
    let mut i = 20;
    while i < doff {
        match t[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let l = *t.get(i + 1)? as usize;
                if l < 2 || i + l > doff {
                    break;
                }
                if kind == 3 && l == 3 {
                    wscale = Some(t[i + 2]);
                }
                i += l;
            }
        }
    }
    let mut payload = t.len() - doff;
    if t[13] & 0x02 != 0 {
        payload += 1; // SYN
    }
    if t[13] & 0x01 != 0 {
        payload += 1; // FIN
    }
    Some((seq, ack, payload, win, wscale))
}

impl<O: Copy> SmolTcpFlow<O> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        origin: O,
        client_ip: Ipv4Addr,
        client_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        remote_domain: Option<String>,
        stream: TcpStream,
        use_socks5: bool,
        mtu: u16,
        tx_buf_bytes: usize,
        rx_buf_bytes: usize,
        seed: u64,
    ) -> Result<Self, String> {
        let epoch = Instant::now();
        let now = SmolInstant::from_micros(0);
        let mut device = FlowDevice::new(mtu as usize);

        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = seed;
        let mut iface = Interface::new(cfg, &mut device, now);
        iface.set_any_ip(true);
        let oct = remote_ip.octets();
        let smol_remote = Ipv4Address::new(oct[0], oct[1], oct[2], oct[3]);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(smol_remote), 0));
        });

        let rx_buf = SocketBuffer::new(vec![0u8; rx_buf_bytes.max(16 * 1024)]);
        let tx_buf = SocketBuffer::new(vec![0u8; tx_buf_bytes.max(32 * 1024)]);
        let mut socket = SmolSocket::new(rx_buf, tx_buf);
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket.set_keep_alive(None);
        socket.set_timeout(None);
        socket.set_congestion_control(selected_congestion_control());
        socket
            .listen((IpAddress::Ipv4(smol_remote), remote_port))
            .map_err(|e| format!("smoltcp listen failed: {e:?}"))?;

        let mut sockets = SocketSet::new(Vec::with_capacity(1));
        let handle = sockets.add(socket);

        Ok(Self {
            origin,
            client_ip,
            client_port,
            remote_ip,
            remote_port,
            remote_domain,
            stream,
            socks_state: if use_socks5 {
                SocksState::Greeting
            } else {
                SocksState::Established
            },
            hs_buf: Vec::with_capacity(16),
            to_upstream: Vec::new(),
            upstream_eof: false,
            client_fin_forwarded: false,
            device,
            iface,
            sockets,
            handle,
            epoch,
            smol_clock_bias_us: 0,
            rto_boosts: 0,
            last_client_rx: epoch,
            last_active: epoch,
            tx_buf_bytes: tx_buf_bytes.max(32 * 1024),
            rx_buf_bytes: rx_buf_bytes.max(16 * 1024),
            bytes_to_client: 0,
            window_bytes: 0,
            window_start: epoch,
            recent_bytes: 0,
            highest_sent: None,
            highest_acked: None,
            in_flight: 0,
            max_in_flight: 0,
            client_window: 0,
            client_wscale: 0,
            rtt_ms: 0,
            rtt_sample: None,
            retransmits: 0,
        })
    }

    #[inline]
    fn smol_now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64 + self.smol_clock_bias_us)
    }

    /// Feed an inbound IPv4 TCP packet from the client into smoltcp and immediately
    /// emit any outbound IPv4 replies (SYN-ACK, ACKs, fast retransmits, data).
    pub fn ingest_ipv4(&mut self, ip_pkt: &[u8], mut emit: impl FnMut(&[u8])) -> bool {
        if ip_pkt.len() < 20 {
            return false;
        }
        let ip_len = (u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize).min(ip_pkt.len());
        if ip_len < 20 {
            return false;
        }
        let now_wall = Instant::now();
        self.last_active = now_wall;
        self.last_client_rx = now_wall;
        self.rto_boosts = 0;
        self.note_client_packet(&ip_pkt[..ip_len]);
        self.device.rx_queue.push_back(ip_pkt[..ip_len].to_vec());
        let now = self.smol_now();
        let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);
        let mut emitted = false;
        while let Some(out) = self.device.tx_queue.pop_front() {
            self.note_server_packet(&out);
            emit(&out);
            emitted = true;
        }
        emitted
    }

    /// Drive SOCKS5 handshake, bidirectional data transfer, and smoltcp timers.
    pub fn drive(&mut self, scratch: &mut [u8], mut emit: impl FnMut(&[u8])) -> DriveOutcome {
        let mut out = DriveOutcome::default();

        // 1. Drive SOCKS5 handshake if not yet Established
        match self.socks_state {
            SocksState::Greeting => {
                let mut tmp = [0u8; 2];
                let need = 2usize.saturating_sub(self.hs_buf.len());
                if need > 0 {
                    match self.stream.read(&mut tmp[..need]) {
                        Ok(0) => {
                            out.dead = true;
                            return out;
                        }
                        Ok(n) => {
                            out.did_work = true;
                            self.hs_buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            out.dead = true;
                            return out;
                        }
                    }
                }
                if self.hs_buf.len() == 2 {
                    if self.hs_buf[0] != 0x05 {
                        out.dead = true;
                        return out;
                    }
                    let method = self.hs_buf[1];
                    self.hs_buf.clear();
                    if method == 0x80 {
                        // Exact 6-byte binary client-IP tag expected by main.rs handle_socks5_client:
                        // [ip0, ip1, ip2, ip3, port_hi, port_lo]
                        let mut tag = [0u8; 6];
                        tag[..4].copy_from_slice(&self.client_ip.octets());
                        tag[4..6].copy_from_slice(&self.client_port.to_be_bytes());
                        if self.stream.write_all(&tag).is_err() {
                            out.dead = true;
                            out.send_rst = true;
                            return out;
                        }
                        self.socks_state = SocksState::AuthTag;
                        out.did_work = true;
                    } else if method == 0x00 {
                        if !self.send_socks5_connect() {
                            out.dead = true;
                            out.send_rst = true;
                            return out;
                        }
                        self.socks_state = SocksState::Connect;
                        out.did_work = true;
                    } else {
                        out.dead = true;
                        out.send_rst = true;
                        return out;
                    }
                }
            }
            SocksState::AuthTag => {
                let mut tmp = [0u8; 2];
                let need = 2usize.saturating_sub(self.hs_buf.len());
                if need > 0 {
                    match self.stream.read(&mut tmp[..need]) {
                        Ok(0) => {
                            out.dead = true;
                            return out;
                        }
                        Ok(n) => {
                            out.did_work = true;
                            self.hs_buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            out.dead = true;
                            return out;
                        }
                    }
                }
                if self.hs_buf.len() == 2 {
                    if self.hs_buf[0] != 0x01 || self.hs_buf[1] != 0x00 {
                        out.dead = true;
                        return out;
                    }
                    self.hs_buf.clear();
                    if !self.send_socks5_connect() {
                        out.dead = true;
                        return out;
                    }
                    self.socks_state = SocksState::Connect;
                    out.did_work = true;
                }
            }
            SocksState::Connect => {
                let mut tmp = [0u8; 64];
                match self.stream.read(&mut tmp) {
                    Ok(0) => {
                        out.dead = true;
                        return out;
                    }
                    Ok(n) => {
                        out.did_work = true;
                        self.hs_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(ref e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        out.dead = true;
                        return out;
                    }
                }
                if self.hs_buf.len() >= 4 {
                    if self.hs_buf[0] != 0x05 || self.hs_buf[1] != 0x00 {
                        out.dead = true;
                        out.send_rst = true;
                        return out;
                    }
                    let needed = match self.hs_buf[3] {
                        0x01 => 10,
                        0x03 if self.hs_buf.len() >= 5 => 7 + self.hs_buf[4] as usize,
                        0x04 => 22,
                        _ => usize::MAX,
                    };
                    if self.hs_buf.len() >= needed {
                        self.hs_buf.clear();
                        self.socks_state = SocksState::Established;
                        self.last_active = Instant::now();
                        out.did_work = true;
                        out.just_established = true;
                    }
                }
            }
            SocksState::Established => {}
        }

        // 2. If Established, pump data bidirectionally
        if self.socks_state == SocksState::Established {
            // 2a. Flush any buffered client->upstream bytes first
            if !self.to_upstream.is_empty() {
                match self.stream.write(&self.to_upstream) {
                    Ok(0) => {
                        out.dead = true;
                        return out;
                    }
                    Ok(n) => {
                        self.to_upstream.drain(..n);
                        self.last_active = Instant::now();
                        out.did_work = true;
                    }
                    Err(ref e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        out.dead = true;
                        return out;
                    }
                }
            }

            // 2b. Pull from smoltcp RX buffer -> upstream TcpStream
            if self.to_upstream.is_empty() {
                let mut pumped_up = 0usize;
                while pumped_up < MAX_UPSTREAM_PUMP_PER_TICK {
                    let socket = self.sockets.get_mut::<SmolSocket>(self.handle);
                    if !socket.can_recv() {
                        break;
                    }
                    let mut pulled = 0usize;
                    let recv_res = socket.recv(|data| {
                        let take = data.len().min(scratch.len()).min(MAX_UPSTREAM_PUMP_PER_TICK - pumped_up);
                        scratch[..take].copy_from_slice(&data[..take]);
                        pulled = take;
                        (take, ())
                    });
                    if recv_res.is_err() || pulled == 0 {
                        break;
                    }
                    pumped_up += pulled;
                    self.last_active = Instant::now();
                    out.did_work = true;
                    match self.stream.write(&scratch[..pulled]) {
                        Ok(0) => {
                            out.dead = true;
                            return out;
                        }
                        Ok(n) if n < pulled => {
                            self.to_upstream.extend_from_slice(&scratch[n..pulled]);
                            break;
                        }
                        Ok(_) => {}
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted =>
                        {
                            self.to_upstream.extend_from_slice(&scratch[..pulled]);
                            break;
                        }
                        Err(_) => {
                            out.dead = true;
                            return out;
                        }
                    }
                }
            }

            // 2c. If client sent FIN and we drained all RX bytes, half-close upstream write
            {
                let socket = self.sockets.get::<SmolSocket>(self.handle);
                if !self.client_fin_forwarded
                    && self.to_upstream.is_empty()
                    && !socket.can_recv()
                    && matches!(
                        socket.state(),
                        TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::TimeWait | TcpState::Closed
                    )
                {
                    let _ = self.stream.shutdown(Shutdown::Write);
                    self.client_fin_forwarded = true;
                }
            }

            // 2d. Pull from upstream TcpStream -> smoltcp TX buffer (up to free window!)
            if !self.upstream_eof {
                let mut pumped_dn = 0usize;
                while pumped_dn < MAX_DOWNSTREAM_PUMP_PER_TICK {
                    let free_space = {
                        let socket = self.sockets.get::<SmolSocket>(self.handle);
                        if !socket.can_send() {
                            0
                        } else {
                            let mut free = socket.send_capacity().saturating_sub(socket.send_queue());
                            if low_latency_while_downloading() {
                                let cap = low_latency_bdp_bytes(self.rtt_ms);
                                free = free.min(cap.saturating_sub(socket.send_queue()));
                            }
                            free
                        }
                    };
                    if free_space == 0 {
                        break;
                    }
                    let want = free_space
                        .min(scratch.len())
                        .min(MAX_DOWNSTREAM_PUMP_PER_TICK - pumped_dn);
                    match self.stream.read(&mut scratch[..want]) {
                        Ok(0) => {
                            self.upstream_eof = true;
                            let socket = self.sockets.get_mut::<SmolSocket>(self.handle);
                            socket.close();
                            out.did_work = true;
                            break;
                        }
                        Ok(n) => {
                            let socket = self.sockets.get_mut::<SmolSocket>(self.handle);
                            let _ = socket.send_slice(&scratch[..n]);
                            pumped_dn += n;
                            self.last_active = Instant::now();
                            out.did_work = true;
                        }
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::Interrupted =>
                        {
                            break;
                        }
                        Err(_) => {
                            self.upstream_eof = true;
                            let socket = self.sockets.get_mut::<SmolSocket>(self.handle);
                            if socket.send_queue() > 0 {
                                socket.close();
                            } else {
                                socket.abort();
                            }
                            out.did_work = true;
                            break;
                        }
                    }
                }
            }
        }

        // 3. Poll smoltcp (emits data segments, ACKs, retransmissions, FIN/RST)
        let now = self.smol_now();
        let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);
        while let Some(pkt) = self.device.tx_queue.pop_front() {
            self.note_server_packet(&pkt);
            emit(&pkt);
            out.did_work = true;
        }

        // 4. Compute next timer delay, cap runaway LAN RTO, & check termination
        let (state, unacked) = {
            let s = self.sockets.get::<SmolSocket>(self.handle);
            (s.state(), s.send_queue())
        };
        if state == TcpState::Closed
            || (state == TcpState::TimeWait && self.device.tx_queue.is_empty())
            || self.last_active.elapsed().as_secs() > SMOLTCP_SESSION_IDLE_SECS
        {
            out.dead = true;
        } else if let Some(delay) = self.iface.poll_delay(now, &self.sockets) {
            let delay_ms = delay.total_millis();
            // smoltcp 0.12's RttEstimator increments rto_count on fast retransmits and doubles
            // rtt up to 10,000 ms, freezing flows for 10s on a 3ms Wi-Fi LAN. Cap effective
            // LAN RTO to 40..320 ms (gentle backoff) when unacked data is waiting for client ACKs.
            let cap_ms: u64 = (40u64 << self.rto_boosts.min(3)).min(320);
            if unacked > 0
                && matches!(state, TcpState::Established | TcpState::CloseWait | TcpState::FinWait1)
                && delay_ms > cap_ms
            {
                let since_rx = self.last_client_rx.elapsed().as_millis() as u64;
                if since_rx >= cap_ms {
                    self.smol_clock_bias_us = self.smol_clock_bias_us.saturating_add(delay.total_micros() as i64 + 1000);
                    self.rto_boosts = self.rto_boosts.saturating_add(1);
                    self.last_client_rx = Instant::now();
                    let now2 = self.smol_now();
                    let _ = self.iface.poll(now2, &mut self.device, &mut self.sockets);
                    while let Some(pkt) = self.device.tx_queue.pop_front() {
                        self.note_server_packet(&pkt);
                        emit(&pkt);
                        out.did_work = true;
                    }
                    out.next_poll_ms = Some(5);
                } else {
                    out.next_poll_ms = Some((cap_ms - since_rx).max(1));
                }
            } else {
                out.next_poll_ms = Some(delay_ms);
            }
        }

        out
    }


    fn note_client_packet(&mut self, pkt: &[u8]) {
        let Some((_, ack, _, win, wscale)) = parse_tcp_meta(pkt) else { return };
        if let Some(ws) = wscale {
            self.client_wscale = ws.min(14);
        }
        self.client_window = (win as u32) << self.client_wscale;
        match self.highest_acked {
            Some(h) if !seq_after(ack, h) => {}
            _ => {
                self.highest_acked = Some(ack);
                if let Some((sample_seq, at)) = self.rtt_sample {
                    if !seq_after(sample_seq, ack) {
                        let ms = at.elapsed().as_millis() as u32;
                        self.rtt_ms = if self.rtt_ms == 0 { ms } else { (self.rtt_ms * 7 + ms) / 8 };
                        self.rtt_sample = None;
                    }
                }
            }
        }
        self.recompute_in_flight();
    }

    fn note_server_packet(&mut self, pkt: &[u8]) {
        let Some((seq, _, payload, _, _)) = parse_tcp_meta(pkt) else { return };
        if payload == 0 {
            return;
        }
        let end = seq.wrapping_add(payload as u32);
        match self.highest_sent {
            Some(h) if !seq_after(end, h) => {
                self.retransmits = self.retransmits.saturating_add(1);
            }
            _ => {
                let fresh = match self.highest_sent {
                    Some(h) => end.wrapping_sub(h),
                    None => payload as u32,
                };
                self.bytes_to_client += fresh as u64;
                self.window_bytes += fresh as u64;
                self.highest_sent = Some(end);
                if self.rtt_sample.is_none() {
                    self.rtt_sample = Some((end, Instant::now()));
                }
            }
        }
        self.recompute_in_flight();
    }

    fn recompute_in_flight(&mut self) {
        if let (Some(s), Some(a)) = (self.highest_sent, self.highest_acked) {
            let d = s.wrapping_sub(a);
            self.in_flight = if d < 16 * 1024 * 1024 { d } else { 0 };
            self.max_in_flight = self.max_in_flight.max(self.in_flight);
        }
    }

    pub fn is_bulk(&self) -> bool {
        self.recent_bytes >= BULK_FLOW_BYTES_THRESHOLD && self.last_active.elapsed() < BULK_FLOW_WINDOW
    }

    pub fn diag(&mut self, origin: &str) -> SmolTcpFlowDiag {
        let el = self.window_start.elapsed();
        if el >= std::time::Duration::from_secs(1) {
            self.recent_bytes = (self.window_bytes as f64 / el.as_secs_f64()) as u64;
            self.window_bytes = 0;
            self.window_start = Instant::now();
        }
        SmolTcpFlowDiag {
            client: format!("{}:{}", self.client_ip, self.client_port),
            remote: format!("{}:{}", self.remote_ip, self.remote_port),
            domain: self.remote_domain.clone().unwrap_or_default(),
            origin: origin.to_string(),
            tx_buf_kb: self.tx_buf_bytes / 1024,
            rx_buf_kb: self.rx_buf_bytes / 1024,
            bytes_to_client: self.bytes_to_client,
            recent_kbps: self.recent_bytes * 8 / 1000,
            bulk: self.recent_bytes >= BULK_FLOW_BYTES_THRESHOLD,
            in_flight_bytes: self.in_flight,
            max_in_flight_bytes: self.max_in_flight,
            client_window_bytes: self.client_window,
            rtt_ms: self.rtt_ms,
            retransmits: self.retransmits,
            idle_ms: self.last_active.elapsed().as_millis() as u64,
        }
    }

    pub fn is_established(&self) -> bool {
        self.socks_state == SocksState::Established
    }

    pub fn abort_and_drain(&mut self, mut emit: impl FnMut(&[u8])) {
        let socket = self.sockets.get_mut::<SmolSocket>(self.handle);
        socket.abort();
        let now = self.smol_now();
        let _ = self.iface.poll(now, &mut self.device, &mut self.sockets);
        while let Some(pkt) = self.device.tx_queue.pop_front() {
            emit(&pkt);
        }
    }

    fn send_socks5_connect(&mut self) -> bool {
        let req = build_socks5_connect_req_inner(
            self.remote_ip,
            self.remote_port,
            self.remote_domain.as_deref(),
        );
        self.stream.write_all(&req).is_ok()
    }
}

fn build_socks5_connect_req_inner(
    remote_ip: Ipv4Addr,
    remote_port: u16,
    remote_domain: Option<&str>,
) -> Vec<u8> {
    if let Some(dom) = remote_domain {
        let trimmed = dom.trim().trim_end_matches('.');
        if !trimmed.is_empty() && trimmed.len() <= 253 {
            let bytes = trimmed.as_bytes();
            let mut req = Vec::with_capacity(7 + bytes.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, bytes.len() as u8]);
            req.extend_from_slice(bytes);
            req.extend_from_slice(&remote_port.to_be_bytes());
            return req;
        }
    }
    let o = remote_ip.octets();
    let p = remote_port.to_be_bytes();
    vec![0x05, 0x01, 0x00, 0x01, o[0], o[1], o[2], o[3], p[0], p[1]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    /// Helper: builds a real smoltcp client stack (simulating PlayStation / iPad)
    /// that connects to `remote_ip:remote_port` and downloads `total_bytes` through
    /// a simulated link with configurable packet loss and reordering.
    struct SimClient {
        device: FlowDevice,
        iface: Interface,
        sockets: SocketSet<'static>,
        handle: SocketHandle,
        epoch: Instant,
    }

    impl SimClient {
        fn new(client_ip: Ipv4Addr, mtu: usize) -> Self {
            let epoch = Instant::now();
            let now = SmolInstant::from_micros(0);
            let mut device = FlowDevice::new(mtu);
            let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
            cfg.random_seed = 0xCAFE_BABE;
            let mut iface = Interface::new(cfg, &mut device, now);
            let oct = client_ip.octets();
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(oct[0], oct[1], oct[2], oct[3])),
                    0,
                ));
            });
            let rx_buf = SocketBuffer::new(vec![0u8; 512 * 1024]);
            let tx_buf = SocketBuffer::new(vec![0u8; 128 * 1024]);
            let mut sock = SmolSocket::new(rx_buf, tx_buf);
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(None);
            let mut sockets = SocketSet::new(Vec::with_capacity(1));
            let handle = sockets.add(sock);
            Self {
                device,
                iface,
                sockets,
                handle,
                epoch,
            }
        }

        fn now(&self) -> SmolInstant {
            SmolInstant::from_micros(self.epoch.elapsed().as_micros() as i64)
        }

        fn connect(&mut self, remote_ip: Ipv4Addr, remote_port: u16, local_port: u16) {
            let o = remote_ip.octets();
            let sock = self.sockets.get_mut::<SmolSocket>(self.handle);
            sock.connect(
                self.iface.context(),
                (IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])), remote_port),
                local_port,
            )
            .expect("client connect");
        }
    }

    fn run_smoltcp_transfer(
        total_bytes: usize,
        drop_every_n: usize,
        reorder_every_n: usize,
    ) -> (usize, Duration, usize, usize) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind server");
        let srv_addr = listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let _ = conn.set_nodelay(true);
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut sent = 0usize;
            while sent < total_bytes {
                let n = (total_bytes - sent).min(chunk.len());
                if conn.write_all(&chunk[..n]).is_err() {
                    break;
                }
                sent += n;
            }
            let _ = conn.shutdown(Shutdown::Write);
        });

        let upstream = TcpStream::connect(srv_addr).expect("connect server");
        upstream.set_nodelay(true).unwrap();
        upstream.set_nonblocking(true).unwrap();

        let client_ip = Ipv4Addr::new(172, 20, 10, 2);
        let remote_ip = Ipv4Addr::new(203, 0, 113, 10);
        let remote_port = 80u16;
        let client_port = 54321u16;

        let mut flow = SmolTcpFlow::new(
            (),
            client_ip,
            client_port,
            remote_ip,
            remote_port,
            None,
            upstream,
            false, // direct loopback upstream (no SOCKS5 wrapper needed for pure TCP bench)
            1500,
            512 * 1024,
            128 * 1024,
            0x1234_5678,
        )
        .expect("SmolTcpFlow::new");

        let mut client = SimClient::new(client_ip, 1500);
        client.connect(remote_ip, remote_port, client_port);

        let mut scratch = vec![0u8; 64 * 1024];
        let mut received = 0usize;
        let mut tx_pkts = 0usize;
        let mut dropped_pkts = 0usize;
        let mut delayed_pkt: Option<Vec<u8>> = None;
        let start = Instant::now();
        let deadline = start + Duration::from_secs(15);

        while received < total_bytes && Instant::now() < deadline {
            // Poll client -> packets to flow
            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            let mut to_client: Vec<Vec<u8>> = Vec::new();
            while let Some(pkt) = client.device.tx_queue.pop_front() {
                flow.ingest_ipv4(&pkt, |reply| to_client.push(reply.to_vec()));
            }

            // Drive flow -> packets to client
            let outcome = flow.drive(&mut scratch, |reply| to_client.push(reply.to_vec()));

            // Deliver packets to client with optional induced loss & reordering
            for pkt in to_client {
                tx_pkts += 1;
                // Only drop/reorder data packets (len > 40) after handshake so test measures bulk recovery
                let is_data = pkt.len() > 44;
                if drop_every_n > 0 && is_data && tx_pkts % drop_every_n == 0 {
                    dropped_pkts += 1;
                    continue;
                }
                if reorder_every_n > 0 && is_data && tx_pkts % reorder_every_n == 0 {
                    if let Some(prev) = delayed_pkt.replace(pkt) {
                        client.device.rx_queue.push_back(prev);
                    }
                    continue;
                }
                client.device.rx_queue.push_back(pkt);
                if let Some(prev) = delayed_pkt.take() {
                    client.device.rx_queue.push_back(prev);
                }
            }

            // Drain client RX
            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            let sock = client.sockets.get_mut::<SmolSocket>(client.handle);
            while sock.can_recv() {
                let _ = sock.recv(|data| {
                    received += data.len();
                    (data.len(), ())
                });
            }

            if !outcome.did_work && client.device.tx_queue.is_empty() && client.device.rx_queue.is_empty() {
                let sleep_ms = outcome.next_poll_ms.unwrap_or(2).min(5).max(1);
                thread::sleep(Duration::from_millis(sleep_ms));
            }
        }

        let elapsed = start.elapsed();
        let _ = server_thread.join();
        (received, elapsed, tx_pkts, dropped_pkts)
    }

    #[test]
    fn smoltcp_clean_transfer_high_throughput() {
        let total = 8 * 1024 * 1024; // 8 MB
        let (rx, elapsed, pkts, drops) = run_smoltcp_transfer(total, 0, 0);
        let mb_s = (rx as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(0.0001);
        println!(
            "[BENCH smoltcp clean] {} bytes in {:?} => {:.1} MB/s ({} pkts, {} drops)",
            rx, elapsed, mb_s, pkts, drops
        );
        assert_eq!(rx, total, "must transfer all 8 MB cleanly");
        assert!(mb_s > 5.0, "expected >5 MB/s in debug/local bench, got {:.1}", mb_s);
    }

    #[test]
    fn smoltcp_recovers_under_packet_loss_and_reordering() {
        let total = 2 * 1024 * 1024; // 2 MB with 2% packet loss + 5% reordering
        let (rx, elapsed, pkts, drops) = run_smoltcp_transfer(total, 50, 20);
        let mb_s = (rx as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(0.0001);
        println!(
            "[BENCH smoltcp loss+reorder] {} bytes in {:?} => {:.1} MB/s ({} pkts, {} induced drops)",
            rx, elapsed, mb_s, pkts, drops
        );
        assert_eq!(rx, total, "smoltcp must recover from 2% packet loss + 5% reordering without stalling");
        assert!(drops > 10, "expected induced drops to actually trigger");
    }

    #[test]
    fn adaptive_buf_sizes_scale_for_concurrency() {
        assert_eq!(adaptive_tcp_buf_sizes(4), (512 * 1024, 128 * 1024));
        assert_eq!(adaptive_tcp_buf_sizes(64), (256 * 1024, 64 * 1024));
    }

    #[test]
    fn health_guard_trips_on_repeated_failed_syns_and_resets_when_healthy() {
        let mut g = SmolTcpHealthGuard::new();
        for _ in 0..8 {
            g.record_syn();
        }
        // Too early (< 5s) -> does not trip
        assert!(!g.check_trip_with_elapsed(2));
        // After 5s with 8 SYNs and 0 established -> trips once
        assert!(g.check_trip_with_elapsed(6));
        assert!(g.fallback_active);
        // Subsequent checks return false (log once)
        assert!(!g.check_trip_with_elapsed(10));

        // Healthy case: at least 1 established -> never trips
        let mut ok = SmolTcpHealthGuard::new();
        for _ in 0..12 {
            ok.record_syn();
        }
        ok.record_established();
        assert!(!ok.check_trip_with_elapsed(10));
        assert!(!ok.fallback_active);
    }

    /// Realistic bridge100 reproduction test:
    /// - Real SOCKS5 server expecting exact main.rs 0x80 6-byte binary client-IP tag + ATYP=0x03 domain
    /// - Fake-IP destination 198.19.0.10:80 mapped to "example.test"
    /// - Inbound client packets with 6-byte Ethernet trailing padding AND zeroed/offloaded RX checksums
    /// - Full HTTP/1.1 GET -> 200 OK exchange verified end-to-end!
    #[test]
    fn bridge100_socks5_0x80_fakeip_padded_offloaded_http_roundtrip() {
        // 1. Start mock HTTP origin server
        let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_srv = thread::spawn(move || {
            let (mut conn, _) = http_listener.accept().unwrap();
            let mut req = [0u8; 512];
            let n = conn.read(&mut req).unwrap_or(0);
            assert!(std::str::from_utf8(&req[..n]).unwrap_or("").starts_with("GET /ok HTTP/1.1"));
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nHELLO_IPAD!");
            let _ = conn.shutdown(Shutdown::Write);
        });

        // 2. Start mock SOCKS5 server speaking the EXACT main.rs handle_socks5_client protocol!
        let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_srv = thread::spawn(move || {
            let (mut c, _) = socks_listener.accept().unwrap();
            c.set_nodelay(true).unwrap();
            let mut hdr = [0u8; 2];
            c.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x05);
            let mut methods = vec![0u8; hdr[1] as usize];
            c.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&0x80));
            c.write_all(&[0x05, 0x80]).unwrap();

            // Exact 6-byte binary tag: [172, 20, 10, 7, port_hi, port_lo]
            let mut tag = [0u8; 6];
            c.read_exact(&mut tag).unwrap();
            assert_eq!(Ipv4Addr::new(tag[0], tag[1], tag[2], tag[3]), Ipv4Addr::new(172, 20, 10, 7));
            assert_eq!(u16::from_be_bytes([tag[4], tag[5]]), 54325);
            c.write_all(&[0x01, 0x00]).unwrap();

            // Exact SOCKS5 CONNECT with ATYP=0x03 domain ("example.test")
            let mut req = [0u8; 4];
            c.read_exact(&mut req).unwrap();
            assert_eq!(req, [0x05, 0x01, 0x00, 0x03]);
            let mut dlen = [0u8; 1];
            c.read_exact(&mut dlen).unwrap();
            let mut dom = vec![0u8; dlen[0] as usize];
            c.read_exact(&mut dom).unwrap();
            assert_eq!(String::from_utf8(dom).unwrap(), "example.test");
            let mut port_b = [0u8; 2];
            c.read_exact(&mut port_b).unwrap();
            assert_eq!(u16::from_be_bytes(port_b), 80);

            c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();

            // Relay to HTTP origin
            let mut up = TcpStream::connect(http_addr).unwrap();
            up.set_nodelay(true).unwrap();
            let mut buf = [0u8; 1024];
            let n = c.read(&mut buf).unwrap();
            up.write_all(&buf[..n]).unwrap();
            let m = up.read(&mut buf).unwrap();
            c.write_all(&buf[..m]).unwrap();
            let _ = c.shutdown(Shutdown::Write);
        });

        // 3. Open non-blocking SOCKS5 client stream exactly as utun.rs open_tcp_bridge_stream does
        let mut upstream = TcpStream::connect(socks_addr).unwrap();
        upstream.set_nodelay(true).unwrap();
        upstream.set_nonblocking(true).unwrap();
        upstream.write_all(&[0x05, 0x02, 0x80, 0x00]).unwrap();

        let ipad_ip = Ipv4Addr::new(172, 20, 10, 7);
        let fake_ip = Ipv4Addr::new(198, 19, 0, 10);
        let mut flow = SmolTcpFlow::new(
            (),
            ipad_ip,
            54325,
            fake_ip,
            80,
            Some("example.test".to_string()),
            upstream,
            true, // REAL SOCKS5 path!
            1500,
            256 * 1024,
            64 * 1024,
            0xBEEF,
        )
        .unwrap();

        let mut client = SimClient::new(ipad_ip, 1500);
        client.connect(fake_ip, 80, 54325);
        let mut scratch = vec![0u8; 16 * 1024];
        let mut sent_http = false;
        let mut resp = Vec::new();
        let mut saw_established = false;
        let deadline = Instant::now() + Duration::from_secs(5);

        while Instant::now() < deadline {
            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            while let Some(mut pkt) = client.device.tx_queue.pop_front() {
                // Simulate XNU bridge100 hardware checksum offload (zeroed TCP checksum) + Ethernet 46B min padding!
                if pkt.len() >= 38 {
                    pkt[36] = 0;
                    pkt[37] = 0;
                }
                if pkt.len() < 46 {
                    pkt.resize(46, 0);
                }
                flow.ingest_ipv4(&pkt, |reply| client.device.rx_queue.push_back(reply.to_vec()));
            }

            let out = flow.drive(&mut scratch, |reply| client.device.rx_queue.push_back(reply.to_vec()));
            if out.just_established {
                saw_established = true;
            }

            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            let sock = client.sockets.get_mut::<SmolSocket>(client.handle);
            if !sent_http && sock.can_send() {
                let _ = sock.send_slice(b"GET /ok HTTP/1.1\r\nHost: example.test\r\n\r\n");
                sent_http = true;
            }
            while sock.can_recv() {
                let _ = sock.recv(|d| {
                    resp.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if resp.ends_with(b"HELLO_IPAD!") {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let _ = socks_srv.join();
        let _ = http_srv.join();
        assert!(saw_established, "flow must reach SOCKS5 Established");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK") && resp_str.contains("HELLO_IPAD!"), "got: {resp_str}");
    }

    /// Minimal faithful replica of the legacy stateless bridge's send behavior (8 segments/tick,
    /// ignores client ACKs/window, no retransmit buffer) to measure before/after under induced loss.
    fn run_legacy_stateless_under_loss(total_bytes: usize, drop_every_n: usize) -> (usize, Duration, bool) {
        let client_ip = Ipv4Addr::new(172, 20, 10, 2);
        let remote_ip = Ipv4Addr::new(203, 0, 113, 10);
        let remote_port = 80u16;
        let client_port = 54322u16;

        let mut client = SimClient::new(client_ip, 1500);
        client.connect(remote_ip, remote_port, client_port);

        let mut server_seq: u32 = 0x1000_0000;
        let mut client_ack: u32 = 0;
        let mut established = false;
        let mut sent_bytes = 0usize;
        let mut received = 0usize;
        let mut tx_pkts = 0usize;
        let start = Instant::now();
        let deadline = start + Duration::from_millis(600);
        let payload = vec![0x5Au8; 1380];

        while received < total_bytes && Instant::now() < deadline {
            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            while let Some(pkt) = client.device.tx_queue.pop_front() {
                if pkt.len() >= 40 && pkt[9] == 6 {
                    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                    let flags = pkt[ihl + 13];
                    let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
                    if (flags & 0x02) != 0 && !established {
                        client_ack = seq.wrapping_add(1);
                        let syn_ack = build_raw_ipv4_tcp(
                            remote_ip, remote_port, client_ip, client_port,
                            server_seq, client_ack, 0x12, 65535, &[],
                        );
                        server_seq = server_seq.wrapping_add(1);
                        client.device.rx_queue.push_back(syn_ack);
                        established = true;
                    }
                    // Legacy bridge ignores pure ACKs / dup-ACKs completely!
                }
            }

            if established && sent_bytes < total_bytes {
                // Legacy 8-segment/tick blind blast
                for _ in 0..8 {
                    if sent_bytes >= total_bytes {
                        break;
                    }
                    let take = (total_bytes - sent_bytes).min(payload.len());
                    let seg = build_raw_ipv4_tcp(
                        remote_ip, remote_port, client_ip, client_port,
                        server_seq, client_ack, 0x18, 65535, &payload[..take],
                    );
                    server_seq = server_seq.wrapping_add(take as u32);
                    sent_bytes += take;
                    tx_pkts += 1;
                    if drop_every_n > 0 && tx_pkts % drop_every_n == 0 {
                        continue; // dropped forever — legacy has no retransmit!
                    }
                    client.device.rx_queue.push_back(seg);
                }
            }

            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            let sock = client.sockets.get_mut::<SmolSocket>(client.handle);
            while sock.can_recv() {
                let _ = sock.recv(|data| {
                    received += data.len();
                    (data.len(), ())
                });
            }
            if sent_bytes >= total_bytes {
                thread::sleep(Duration::from_millis(2));
            }
        }
        let stalled = received < total_bytes;
        (received, start.elapsed(), stalled)
    }

    fn build_raw_ipv4_tcp(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 40 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let t = &mut pkt[20..];
        t[0..2].copy_from_slice(&src_port.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 0x50;
        t[13] = flags;
        t[14..16].copy_from_slice(&win.to_be_bytes());
        t[20..].copy_from_slice(payload);
        let tcp_csum = tcp_checksum(src_ip, dst_ip, t);
        t[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn ipv4_checksum(hdr: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in hdr.chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in src.octets().chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        for chunk in dst.octets().chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        sum += 6u32;
        sum += tcp.len() as u32;
        for chunk in tcp.chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn benchmark_legacy_stalls_vs_smoltcp_completes_and_measures_latency() {
        let total = 2 * 1024 * 1024;
        // 1. Legacy stateless bridge under 2% loss: MUST stall after first dropped segment!
        let (leg_rx, leg_elapsed, leg_stalled) = run_legacy_stateless_under_loss(total, 50);
        println!(
            "[BENCH legacy 2% loss] {}/{} bytes in {:?} (stalled={})",
            leg_rx, total, leg_elapsed, leg_stalled
        );
        assert!(leg_stalled, "legacy stateless bridge stalls permanently on packet loss");

        // 2. Measure per-packet processing latency of smoltcp ingest + drive (200 small ping-pong packets)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let echo_srv = thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let _ = c.set_nodelay(true);
            let mut b = [0u8; 64];
            while let Ok(n) = c.read(&mut b) {
                if n == 0 { break; }
                if c.write_all(&b[..n]).is_err() { break; }
            }
        });
        let upstream = TcpStream::connect(srv_addr).unwrap();
        upstream.set_nodelay(true).unwrap();
        upstream.set_nonblocking(true).unwrap();

        let client_ip = Ipv4Addr::new(172, 20, 10, 2);
        let remote_ip = Ipv4Addr::new(203, 0, 113, 11);
        let mut flow = SmolTcpFlow::new(
            (), client_ip, 55000, remote_ip, 443, None, upstream, false, 1500, 256 * 1024, 64 * 1024, 0x9999,
        ).unwrap();
        let mut client = SimClient::new(client_ip, 1500);
        client.connect(remote_ip, 443, 55000);
        let mut scratch = vec![0u8; 8192];

        // Complete 3-way handshake
        for _ in 0..10 {
            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            while let Some(p) = client.device.tx_queue.pop_front() {
                flow.ingest_ipv4(&p, |r| client.device.rx_queue.push_back(r.to_vec()));
            }
            flow.drive(&mut scratch, |r| client.device.rx_queue.push_back(r.to_vec()));
        }

        let mut samples_us: Vec<u64> = Vec::with_capacity(200);
        for i in 0..200u32 {
            let msg = i.to_be_bytes();
            {
                let sock = client.sockets.get_mut::<SmolSocket>(client.handle);
                let _ = sock.send_slice(&msg);
            }
            let cnow = client.now();
            let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
            let t0 = Instant::now();
            while let Some(p) = client.device.tx_queue.pop_front() {
                flow.ingest_ipv4(&p, |r| client.device.rx_queue.push_back(r.to_vec()));
            }
            // Wait for echo reply through flow (bounded wall-clock so OS thread scheduling never flakes)
            let mut got = false;
            let reply_deadline = Instant::now() + Duration::from_millis(100);
            while Instant::now() < reply_deadline {
                flow.drive(&mut scratch, |r| client.device.rx_queue.push_back(r.to_vec()));
                let cnow = client.now();
                let _ = client.iface.poll(cnow, &mut client.device, &mut client.sockets);
                while let Some(p) = client.device.tx_queue.pop_front() {
                    flow.ingest_ipv4(&p, |r| client.device.rx_queue.push_back(r.to_vec()));
                }
                let sock = client.sockets.get_mut::<SmolSocket>(client.handle);
                if sock.can_recv() {
                    let _ = sock.recv(|d| { got = true; (d.len(), ()) });
                    break;
                }
                thread::yield_now();
            }
            if got {
                samples_us.push(t0.elapsed().as_micros() as u64);
            }
        }
        drop(flow);
        let _ = echo_srv.join();
        samples_us.sort_unstable();
        assert!(samples_us.len() >= 150, "expected >=150 echo samples");
        let avg_us = samples_us.iter().sum::<u64>() as f64 / samples_us.len() as f64;
        let p99_us = samples_us[(samples_us.len() * 99 / 100).min(samples_us.len() - 1)];
        let max_us = *samples_us.last().unwrap();
        println!(
            "[BENCH smoltcp per-pkt latency (n={})] avg={:.1}us p99={}us max={}us",
            samples_us.len(), avg_us, p99_us, max_us
        );
    }
}

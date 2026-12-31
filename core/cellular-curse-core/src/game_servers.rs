//! "سيرفرات الألعاب" (Game servers) view: tracks active UDP game flows for hotspot
//! clients and the iPhone, estimates live latency passively from request/response
//! timing, and enforces persisted per-IP / CIDR / country blocks on the UDP fast path.

use crate::geoip::GeoDb;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{OnceLock, RwLock};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GameServerBlock {
    /// "ip" | "cidr" | "country"
    pub kind: String,
    /// IPv4, CIDR (a.b.c.d/nn) or ISO country code (e.g. "US")
    pub value: String,
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GameServerLimit {
    /// "ip" | "cidr"
    pub kind: String,
    pub value: String,
    /// server -> client bytes/s (0 = unlimited)
    #[serde(default)]
    pub download_bps: u64,
    /// client -> server bytes/s (0 = unlimited)
    #[serde(default)]
    pub upload_bps: u64,
}

#[derive(Debug)]
struct Bucket {
    rate: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u64) -> Self {
        Self { rate: rate as f64, tokens: Self::burst(rate), last: Instant::now() }
    }
    fn burst(rate: u64) -> f64 {
        // Small burst (~100 ms of rate, at least 2 packets) keeps latency low while enforcing the average.
        ((rate as f64) * 0.1).max(3000.0)
    }
    fn allow(&mut self, bytes: usize, rate: u64) -> bool {
        if self.rate != rate as f64 {
            self.rate = rate as f64;
        }
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        let cap = Self::burst(rate);
        self.tokens = (self.tokens + dt * self.rate).min(cap);
        if self.tokens >= bytes as f64 {
            self.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }
}

static LIMITS: RwLock<Vec<(GameServerLimit, CompiledBlock)>> = RwLock::new(Vec::new());
static BUCKETS: std::sync::Mutex<Option<HashMap<(String, Ipv4Addr, bool), Bucket>>> = std::sync::Mutex::new(None);
static LIMITS_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn normalize_limit(l: &GameServerLimit) -> Option<GameServerLimit> {
    let nb = normalize_block(&GameServerBlock { kind: l.kind.clone(), value: l.value.clone() })?;
    if nb.kind == "country" {
        return None;
    }
    Some(GameServerLimit { kind: nb.kind, value: nb.value, download_bps: l.download_bps, upload_bps: l.upload_bps })
}

pub fn set_limits(limits: &[GameServerLimit]) {
    let compiled: Vec<(GameServerLimit, CompiledBlock)> = limits
        .iter()
        .filter_map(|l| {
            let b = GameServerBlock { kind: l.kind.clone(), value: l.value.clone() };
            compile(&b).filter(|c| !matches!(c, CompiledBlock::Country(_))).map(|c| (l.clone(), c))
        })
        .collect();
    LIMITS_ACTIVE.store(!compiled.is_empty(), std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut g) = LIMITS.write() {
        *g = compiled;
    }
    if let Ok(mut b) = BUCKETS.lock() {
        *b = None;
    }
}

pub fn current_limits() -> Vec<GameServerLimit> {
    LIMITS.read().map(|g| g.iter().map(|(l, _)| l.clone()).collect()).unwrap_or_default()
}

fn limit_for(ip: Ipv4Addr) -> Option<(u64, u64)> {
    let g = LIMITS.read().ok()?;
    let v = u32::from(ip);
    let mut best: Option<(u32, (u64, u64))> = None;
    for (l, c) in g.iter() {
        let m = match c {
            CompiledBlock::Ip(x) if *x == v => Some(32),
            CompiledBlock::Cidr(net, mask) if v & mask == *net => Some(mask.count_ones()),
            _ => None,
        };
        if let Some(bits) = m {
            if best.map(|(b, _)| bits >= b).unwrap_or(true) {
                best = Some((bits, (l.download_bps, l.upload_bps)));
            }
        }
    }
    best.map(|(_, r)| r)
}

/// Returns true if the packet may pass. `download` = server->client.
#[inline]
pub fn allow_limited(client: &str, server_ip: Ipv4Addr, bytes: usize, download: bool) -> bool {
    if !LIMITS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    let Some((dl, ul)) = limit_for(server_ip) else { return true };
    let rate = if download { dl } else { ul };
    if rate == 0 {
        return true;
    }
    let Ok(mut g) = BUCKETS.lock() else { return true };
    let map = g.get_or_insert_with(HashMap::new);
    if map.len() > 4096 {
        map.clear();
    }
    let b = map
        .entry((client.to_string(), server_ip, download))
        .or_insert_with(|| Bucket::new(rate));
    b.allow(bytes, rate)
}

#[derive(Clone, Debug)]
enum CompiledBlock {
    Ip(u32),
    Cidr(u32, u32),
    Country(String),
}

fn compile(b: &GameServerBlock) -> Option<CompiledBlock> {
    let v = b.value.trim();
    match b.kind.trim().to_ascii_lowercase().as_str() {
        "ip" => v.parse::<Ipv4Addr>().ok().map(|ip| CompiledBlock::Ip(u32::from(ip))),
        "cidr" => {
            let (net, bits) = v.split_once('/')?;
            let ip: Ipv4Addr = net.trim().parse().ok()?;
            let bits: u32 = bits.trim().parse().ok()?;
            if bits > 32 {
                return None;
            }
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            Some(CompiledBlock::Cidr(u32::from(ip) & mask, mask))
        }
        "country" => {
            if v.eq_ignore_ascii_case("LAN") {
                Some(CompiledBlock::Country("LAN".into()))
            } else if v.len() == 2 && v.chars().all(|c| c.is_ascii_alphabetic()) {
                Some(CompiledBlock::Country(v.to_ascii_uppercase()))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn normalize_block(b: &GameServerBlock) -> Option<GameServerBlock> {
    let c = compile(b)?;
    let kind = b.kind.trim().to_ascii_lowercase();
    let value = match &c {
        CompiledBlock::Ip(ip) => Ipv4Addr::from(*ip).to_string(),
        CompiledBlock::Cidr(net, mask) => format!("{}/{}", Ipv4Addr::from(*net), mask.count_ones()),
        CompiledBlock::Country(cc) => cc.clone(),
    };
    Some(GameServerBlock { kind, value })
}

#[derive(Clone, Debug)]
struct Flow {
    device: String,
    client: String,
    server_ip: Ipv4Addr,
    server_port: u16,
    packets_up: u64,
    packets_down: u64,
    bytes_up: u64,
    bytes_down: u64,
    last_send: Option<Instant>,
    rtt_ms: Option<f64>,
    last_seen: Instant,
    blocked: bool,
}

#[derive(Default)]
struct Registry {
    flows: HashMap<(String, Ipv4Addr, u16), Flow>,
    blocks: Vec<(GameServerBlock, CompiledBlock)>,
    geo: Option<GeoDb>,
    geo_cache: HashMap<Ipv4Addr, (String, String)>,
}

fn reg() -> &'static RwLock<Registry> {
    static R: OnceLock<RwLock<Registry>> = OnceLock::new();
    R.get_or_init(|| RwLock::new(Registry::default()))
}

fn geo_lookup(r: &mut Registry, ip: Ipv4Addr) -> (String, String) {
    if let Some(v) = r.geo_cache.get(&ip) {
        return v.clone();
    }
    if r.geo.is_none() {
        let mut db = GeoDb::new();
        db.add_game_region_seeds();
        r.geo = Some(db);
    }
    let info = r.geo.as_ref().unwrap().lookup(&ip.to_string());
    let v = (info.country_code, info.country_ar);
    if r.geo_cache.len() > 4096 {
        r.geo_cache.clear();
    }
    r.geo_cache.insert(ip, v.clone());
    v
}

pub fn set_blocks(blocks: &[GameServerBlock]) {
    if let Ok(mut r) = reg().write() {
        r.blocks = blocks
            .iter()
            .filter_map(|b| compile(b).map(|c| (b.clone(), c)))
            .collect();
    }
}

pub fn current_blocks() -> Vec<GameServerBlock> {
    reg().read().map(|r| r.blocks.iter().map(|(b, _)| b.clone()).collect()).unwrap_or_default()
}

fn blocked_locked(r: &mut Registry, ip: Ipv4Addr) -> bool {
    if r.blocks.is_empty() {
        return false;
    }
    let v = u32::from(ip);
    let mut need_country = false;
    for (_, c) in &r.blocks {
        match c {
            CompiledBlock::Ip(x) if *x == v => return true,
            CompiledBlock::Cidr(net, mask) if v & mask == *net => return true,
            CompiledBlock::Country(_) => need_country = true,
            _ => {}
        }
    }
    if need_country {
        let (cc, _) = geo_lookup(r, ip);
        return r.blocks.iter().any(|(_, c)| matches!(c, CompiledBlock::Country(x) if *x == cc));
    }
    false
}

/// Fast path check. Returns true if this game-server destination is blocked.
#[inline]
pub fn is_blocked(ip: Ipv4Addr) -> bool {
    let Ok(mut r) = reg().write() else { return false };
    if r.blocks.is_empty() {
        return false;
    }
    blocked_locked(&mut r, ip)
}

fn is_game_port(port: u16) -> bool {
    // Skip DNS/DHCP/NTP/QUIC-web ports; everything else UDP is treated as a potential game flow.
    !matches!(port, 53 | 67 | 68 | 123 | 443 | 853 | 5353)
}

/// Client -> server UDP packet.
pub fn note_udp_out(device: &str, client: &str, server_ip: Ipv4Addr, server_port: u16, bytes: usize, blocked: bool) {
    if !is_game_port(server_port) || server_ip.is_multicast() || server_ip.is_broadcast() {
        return;
    }
    let Ok(mut r) = reg().write() else { return };
    let key = (client.to_string(), server_ip, server_port);
    if r.flows.len() > 2048 {
        let now = Instant::now();
        r.flows.retain(|_, f| now.duration_since(f.last_seen).as_secs() < 120);
    }
    let now = Instant::now();
    let f = r.flows.entry(key).or_insert_with(|| Flow {
        device: device.to_string(),
        client: client.to_string(),
        server_ip,
        server_port,
        packets_up: 0,
        packets_down: 0,
        bytes_up: 0,
        bytes_down: 0,
        last_send: None,
        rtt_ms: None,
        last_seen: now,
        blocked,
    });
    f.packets_up += 1;
    f.bytes_up += bytes as u64;
    f.last_seen = now;
    f.blocked = blocked;
    if !blocked {
        f.last_send = Some(now);
    }
}

/// Server -> client UDP packet.
pub fn note_udp_in(client: &str, server_ip: Ipv4Addr, server_port: u16, bytes: usize) {
    let Ok(mut r) = reg().write() else { return };
    let key = (client.to_string(), server_ip, server_port);
    if let Some(f) = r.flows.get_mut(&key) {
        let now = Instant::now();
        f.packets_down += 1;
        f.bytes_down += bytes as u64;
        f.last_seen = now;
        if let Some(sent) = f.last_send.take() {
            let ms = now.duration_since(sent).as_secs_f64() * 1000.0;
            if ms < 5000.0 {
                f.rtt_ms = Some(match f.rtt_ms {
                    Some(prev) => prev * 0.7 + ms * 0.3,
                    None => ms,
                });
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameFlowView {
    pub device: String,
    pub client: String,
    pub server: String,
    pub server_ip: String,
    pub server_port: u16,
    pub country_code: String,
    pub country_ar: String,
    pub packets: u64,
    pub bytes: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub latency_ms: Option<f64>,
    pub idle_secs: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GameServersSnapshot {
    pub flows: Vec<GameFlowView>,
    pub blocks: Vec<GameServerBlock>,
    pub limits: Vec<GameServerLimit>,
    pub delays: Vec<GameServerDelay>,
}

pub fn snapshot() -> GameServersSnapshot {
    let Ok(mut r) = reg().write() else { return GameServersSnapshot::default() };
    let now = Instant::now();
    r.flows.retain(|_, f| now.duration_since(f.last_seen).as_secs() < 180);
    let items: Vec<Flow> = r.flows.values().cloned().collect();
    let mut flows = Vec::with_capacity(items.len());
    for f in items {
        let (cc, ar) = geo_lookup(&mut r, f.server_ip);
        let blocked = blocked_locked(&mut r, f.server_ip);
        flows.push(GameFlowView {
            device: f.device.clone(),
            client: f.client.clone(),
            server: format!("{}:{}", f.server_ip, f.server_port),
            server_ip: f.server_ip.to_string(),
            server_port: f.server_port,
            country_code: cc,
            country_ar: ar,
            packets: f.packets_up + f.packets_down,
            bytes: f.bytes_up + f.bytes_down,
            bytes_up: f.bytes_up,
            bytes_down: f.bytes_down,
            latency_ms: f.rtt_ms.map(|v| (v * 10.0).round() / 10.0),
            idle_secs: now.duration_since(f.last_seen).as_secs(),
            blocked,
        });
    }
    flows.sort_by(|a, b| a.device.cmp(&b.device).then(b.bytes.cmp(&a.bytes)));
    flows.truncate(200);
    GameServersSnapshot {
        flows,
        blocks: r.blocks.iter().map(|(b, _)| b.clone()).collect(),
        limits: current_limits(),
        delays: current_delays(),
    }
}

/// Forget displayed flows (all when every filter is None). Returns how many were removed.
/// Rules are not touched; a flow that keeps sending reappears with fresh counters.
pub fn forget_flows(client: Option<&str>, server_ip: Option<Ipv4Addr>, server_port: Option<u16>) -> usize {
    let Ok(mut r) = reg().write() else { return 0 };
    let before = r.flows.len();
    r.flows.retain(|(c, ip, port), _| {
        let m = client.map_or(true, |x| x == c) && server_ip.map_or(true, |x| x == *ip) && server_port.map_or(true, |x| x == *port);
        !m
    });
    before - r.flows.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forget_flows_one_and_all() {
        let a: Ipv4Addr = "203.0.113.50".parse().unwrap();
        let b: Ipv4Addr = "203.0.113.51".parse().unwrap();
        note_udp_out("iPad", "172.20.10.7", a, 3074, 100, false);
        note_udp_out("iPad", "172.20.10.7", b, 3074, 100, false);
        note_udp_out("PS5", "172.20.10.6", a, 9000, 100, false);
        assert_eq!(forget_flows(Some("172.20.10.7"), Some(a), Some(3074)), 1);
        let left: Vec<_> = snapshot().flows.into_iter().filter(|f| f.server_ip.starts_with("203.0.113.5")).collect();
        assert_eq!(left.len(), 2);
        assert!(forget_flows(None, None, None) >= 2);
        assert!(snapshot().flows.iter().all(|f| !f.server_ip.starts_with("203.0.113.5")));
        // flow that keeps sending reappears with fresh counters
        note_udp_out("iPad", "172.20.10.7", a, 3074, 40, false);
        let f = snapshot().flows.into_iter().find(|f| f.server_ip == "203.0.113.50").unwrap();
        assert_eq!(f.bytes_up, 40);
        forget_flows(None, None, None);
    }

    #[test]
    fn block_normalization_and_matching() {
        assert_eq!(normalize_block(&GameServerBlock { kind: "cidr".into(), value: "10.1.2.3/8".into() }).unwrap().value, "10.0.0.0/8");
        assert!(normalize_block(&GameServerBlock { kind: "country".into(), value: "USA".into() }).is_none());
        set_blocks(&[
            GameServerBlock { kind: "ip".into(), value: "203.0.113.9".into() },
            GameServerBlock { kind: "cidr".into(), value: "198.51.100.0/24".into() },
        ]);
        assert!(is_blocked("203.0.113.9".parse().unwrap()));
        assert!(!is_blocked("203.0.113.10".parse().unwrap()));
        assert!(is_blocked("198.51.100.77".parse().unwrap()));
        set_blocks(&[]);
        assert!(!is_blocked("203.0.113.9".parse().unwrap()));
    }
}

// ---------------------------------------------------------------------------
// Per-server added delay / jitter (delay queue, order preserved)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GameServerDelay {
    /// "ip" | "cidr"
    pub kind: String,
    pub value: String,
    /// Fixed added delay in ms (0-500).
    #[serde(default)]
    pub delay_ms: u32,
    /// Jitter amount in ms (0-500).
    #[serde(default)]
    pub jitter_ms: u32,
    /// "uniform" | "gaussian" | "burst"
    #[serde(default = "default_jitter_mode")]
    pub jitter_mode: String,
    /// "up" | "down" | "both" (legacy; used only when the independent fields are absent)
    #[serde(default = "default_direction")]
    pub direction: String,
    /// Independent per-direction values.
    #[serde(default)]
    pub up_delay_ms: u32,
    #[serde(default)]
    pub up_jitter_ms: u32,
    #[serde(default)]
    pub down_delay_ms: u32,
    #[serde(default)]
    pub down_jitter_ms: u32,
    #[serde(default = "default_jitter_mode")]
    pub up_jitter_mode: String,
    #[serde(default = "default_jitter_mode")]
    pub down_jitter_mode: String,
}

fn default_jitter_mode() -> String {
    "uniform".into()
}
fn default_direction() -> String {
    "both".into()
}

static DELAYS: RwLock<Vec<(GameServerDelay, CompiledBlock)>> = RwLock::new(Vec::new());
static DELAYS_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static JITTER_RNG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x2545_F491_4F6C_DD1D);

pub fn normalize_delay(d: &GameServerDelay) -> Option<GameServerDelay> {
    let nb = normalize_block(&GameServerBlock { kind: d.kind.clone(), value: d.value.clone() })?;
    if nb.kind == "country" {
        return None;
    }
    let mode_of = |m: &str| -> String {
        match m.trim().to_ascii_lowercase().as_str() {
            "gaussian" => "gaussian".into(),
            "burst" => "burst".into(),
            _ => "uniform".into(),
        }
    };
    let dir = match d.direction.trim().to_ascii_lowercase().as_str() {
        "up" | "upload" => "up",
        "down" | "download" => "down",
        _ => "both",
    };
    let independent = d.up_delay_ms > 0 || d.up_jitter_ms > 0 || d.down_delay_ms > 0 || d.down_jitter_ms > 0;
    let (ud, uj, dd, dj) = if independent {
        (d.up_delay_ms, d.up_jitter_ms, d.down_delay_ms, d.down_jitter_ms)
    } else {
        // Legacy single value + direction.
        (
            if dir != "down" { d.delay_ms } else { 0 },
            if dir != "down" { d.jitter_ms } else { 0 },
            if dir != "up" { d.delay_ms } else { 0 },
            if dir != "up" { d.jitter_ms } else { 0 },
        )
    };
    let legacy_mode = mode_of(&d.jitter_mode);
    Some(GameServerDelay {
        kind: nb.kind,
        value: nb.value,
        delay_ms: d.delay_ms.min(500),
        jitter_ms: d.jitter_ms.min(500),
        jitter_mode: legacy_mode.clone(),
        direction: dir.into(),
        up_delay_ms: ud.min(500),
        up_jitter_ms: uj.min(500),
        down_delay_ms: dd.min(500),
        down_jitter_ms: dj.min(500),
        up_jitter_mode: if d.up_jitter_mode.trim().is_empty() { legacy_mode.clone() } else { mode_of(&d.up_jitter_mode) },
        down_jitter_mode: if d.down_jitter_mode.trim().is_empty() { legacy_mode } else { mode_of(&d.down_jitter_mode) },
    })
}

fn sample_jitter(max_jitter_ms: u32, mode: &str) -> u64 {
    if max_jitter_ms == 0 {
        return 0;
    }
    let max_f = max_jitter_ms as f64;
    let j = match mode {
        "gaussian" => (rand_f64() + rand_f64() + rand_f64()) / 3.0 * max_f,
        "burst" => {
            if rand_f64() < 0.20 {
                (0.75 + 0.25 * rand_f64()) * max_f
            } else {
                0.15 * rand_f64() * max_f
            }
        }
        _ => rand_f64() * max_f,
    };
    j.round() as u64
}

pub fn set_delays(delays: &[GameServerDelay]) {
    let compiled: Vec<(GameServerDelay, CompiledBlock)> = delays
        .iter()
        .filter_map(|d| {
            let n = normalize_delay(d)?;
            let b = GameServerBlock { kind: n.kind.clone(), value: n.value.clone() };
            compile(&b).map(|c| (n, c))
        })
        .collect();
    DELAYS_ACTIVE.store(!compiled.is_empty(), std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut g) = DELAYS.write() {
        *g = compiled;
    }
}

pub fn current_delays() -> Vec<GameServerDelay> {
    DELAYS.read().map(|g| g.iter().map(|(d, _)| d.clone()).collect()).unwrap_or_default()
}

#[inline]
pub fn delays_active() -> bool {
    DELAYS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}

fn rand_f64() -> f64 {
    use std::sync::atomic::Ordering::Relaxed;
    let mut x = JITTER_RNG.load(Relaxed);
    loop {
        let mut n = x;
        n ^= n << 13;
        n ^= n >> 7;
        n ^= n << 17;
        match JITTER_RNG.compare_exchange_weak(x, n, Relaxed, Relaxed) {
            Ok(_) => return (n >> 11) as f64 / (1u64 << 53) as f64,
            Err(v) => x = v,
        }
    }
}

/// Added delay in ms for this server/direction, or None if no rule applies.
pub fn delay_for(server_ip: Ipv4Addr, download: bool) -> Option<u64> {
    if !delays_active() {
        return None;
    }
    let g = DELAYS.read().ok()?;
    let v = u32::from(server_ip);
    let mut best: Option<(u32, GameServerDelay)> = None;
    for (d, c) in g.iter() {
        let m = match c {
            CompiledBlock::Ip(x) if *x == v => Some(32),
            CompiledBlock::Cidr(net, mask) if v & mask == *net => Some(mask.count_ones()),
            _ => None,
        };
        if let Some(bits) = m {
            if best.as_ref().map(|(b, _)| bits >= *b).unwrap_or(true) {
                best = Some((bits, d.clone()));
            }
        }
    }
    let (_, d) = best?;
    let (base, jit, mode) = if download {
        (d.down_delay_ms, d.down_jitter_ms, d.down_jitter_mode.as_str())
    } else {
        (d.up_delay_ms, d.up_jitter_ms, d.up_jitter_mode.as_str())
    };
    if base == 0 && jit == 0 {
        return None;
    }
    Some(base as u64 + sample_jitter(jit, mode))
}


/// One queued UDP packet waiting for its scheduled delivery time.
pub struct DelayedUdp<O> {
    pub due: Instant,
    pub seq: u64,
    /// true = server->client (deliver `packet` to client); false = client->server (send payload upstream)
    pub download: bool,
    pub origin: O,
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub packet: Vec<u8>,
}

pub struct UdpDelayQueue<O> {
    items: Vec<DelayedUdp<O>>,
    last_due: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16, bool), Instant>,
    seq: u64,
}

impl<O> Default for UdpDelayQueue<O> {
    fn default() -> Self {
        Self { items: Vec::new(), last_due: HashMap::new(), seq: 0 }
    }
}

impl<O> UdpDelayQueue<O> {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn push(&mut self, delay_ms: u64, download: bool, origin: O, client_ip: Ipv4Addr, client_port: u16, server_ip: Ipv4Addr, server_port: u16, packet: Vec<u8>) {
        let mut due = Instant::now() + std::time::Duration::from_millis(delay_ms);
        let key = (client_ip, client_port, server_ip, server_port, download);
        // Preserve packet order per device+server+direction even with jitter.
        if let Some(prev) = self.last_due.get(&key) {
            if *prev > due {
                due = *prev;
            }
        }
        self.last_due.insert(key, due);
        self.seq += 1;
        if self.items.len() > 8192 {
            // Safety valve: drop oldest queued packet rather than grow unbounded.
            self.items.remove(0);
        }
        self.items.push(DelayedUdp { due, seq: self.seq, download, origin, client_ip, client_port, server_ip, server_port, packet });
    }
    pub fn drain_due(&mut self) -> Vec<DelayedUdp<O>> {
        if self.items.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let mut due = Vec::new();
        let mut keep = Vec::with_capacity(self.items.len());
        for it in self.items.drain(..) {
            if it.due <= now {
                due.push(it);
            } else {
                keep.push(it);
            }
        }
        self.items = keep;
        due.sort_by_key(|d| (d.due, d.seq));
        if self.last_due.len() > 4096 {
            self.last_due.retain(|_, t| *t > now);
        }
        due
    }
}

/// Apply all persisted game-server settings at once (startup, config save, preset, periodic sync).
pub fn apply_config(cfg: &crate::config::CellularCurseConfig) {
    set_blocks(&cfg.game_server_blocks);
    set_limits(&cfg.game_server_limits);
    set_delays(&cfg.game_server_delays);
}


/// Origin info needed to deliver a delayed server->client packet.
#[derive(Clone, Copy, Debug)]
pub struct UdpReplyOrigin {
    pub hotspot: bool,
    pub client_mac: [u8; 6],
    pub gw_mac: [u8; 6],
}

fn global_delay_queue() -> &'static std::sync::Mutex<UdpDelayQueue<UdpReplyOrigin>> {
    static Q: OnceLock<std::sync::Mutex<UdpDelayQueue<UdpReplyOrigin>>> = OnceLock::new();
    Q.get_or_init(|| std::sync::Mutex::new(UdpDelayQueue::default()))
}

static DELAY_QUEUE_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[inline]
pub fn delay_queue_pending() -> bool {
    DELAY_QUEUE_LEN.load(std::sync::atomic::Ordering::Relaxed) > 0
}

#[allow(clippy::too_many_arguments)]
pub fn enqueue_delayed(delay_ms: u64, download: bool, origin: UdpReplyOrigin, client_ip: Ipv4Addr, client_port: u16, server_ip: Ipv4Addr, server_port: u16, packet: Vec<u8>) {
    if let Ok(mut q) = global_delay_queue().lock() {
        q.push(delay_ms, download, origin, client_ip, client_port, server_ip, server_port, packet);
        DELAY_QUEUE_LEN.store(q.items.len(), std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn drain_delayed() -> Vec<DelayedUdp<UdpReplyOrigin>> {
    if !delay_queue_pending() {
        return Vec::new();
    }
    if let Ok(mut q) = global_delay_queue().lock() {
        let d = q.drain_due();
        DELAY_QUEUE_LEN.store(q.items.len(), std::sync::atomic::Ordering::Relaxed);
        d
    } else {
        Vec::new()
    }
}

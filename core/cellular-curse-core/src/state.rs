use crate::config::{
    DevicePolicy, LintWarning, CellularCurseConfig, MAX_THROTTLE_BPS, MIN_THROTTLE_BPS,
};
use crate::darwin::CapabilityReport;
use crate::geoip::GeoInfo;
use crate::speedtest::SpeedTestReport as SpeedTriggerReport;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
const MAX_LOG_ENTRIES: usize = 600;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp_unix: u64,
    pub level: String,
    pub category: String,
    pub gateway: String,
    pub title: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayStatus {
    pub id: String,
    pub name: String,
    pub bind_addr: String,
    pub protocol: String,
    pub active: bool,
    pub detail: String,
    pub connections_served: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionOverride {
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
    pub strict_keep_alive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: u64,
    pub client_ip: String,
    pub target_host: String,
    pub target_ip: String,
    pub target_port: u16,
    pub mode: String,
    #[serde(default)]
    pub gateway: String,
    pub geo: GeoInfo,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub srtt_ms: u32,
    pub active: bool,
    pub frozen: bool,
    #[serde(default)]
    pub strict_keep_alive: bool,
    #[serde(default)]
    pub download_bps: Option<u64>,
    #[serde(default)]
    pub upload_bps: Option<u64>,
    #[serde(default)]
    pub features_applied: Vec<String>,
    pub started_at: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub client_ip: String,
    pub label: String,
    pub active_connections: usize,
    pub total_connections: usize,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub last_seen: u64,
    pub frozen: bool,
    pub blocked: bool,
    pub strict_keep_alive: bool,
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadManStatus {
    pub pending: bool,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Ipv6EnforcementStatus {
    pub iphone_blocked_effective: bool,
    pub clients_blocked_effective: bool,
    pub nat64_guard_holding: bool,
    pub force_override_active: bool,
    pub pf_anchor_loaded: bool,
    pub pf_active_anchor: String,
    pub uplink_iface: String,
    pub uplink_nd6_disabled: bool,
    pub hotspot_iface: String,
    pub hotspot_nd6_disabled: bool,
    pub uplink_global_v6_addrs: Vec<String>,
    pub hotspot_global_v6_addrs: Vec<String>,
    pub summary_ar: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UtunStatus {
    pub active: bool,
    pub ifname: String,
    pub tunnel_ip: String,
    pub peer_ip: String,
    pub mtu: u16,
    pub uplink_iface: String,
    pub routes_installed: bool,
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub dns_intercepted: u64,
    pub icmp_replied: u64,
    pub ipv6_dropped: u64,
    pub udp_sessions: usize,
    #[serde(default)]
    pub tcp_sessions: usize,
    #[serde(default)]
    pub smoltcp_sessions: usize,
    #[serde(default)]
    pub hotspot_router_active: bool,
    #[serde(default)]
    pub hotspot_packets_rx: u64,
    #[serde(default)]
    pub hotspot_packets_tx: u64,
    #[serde(default)]
    pub hotspot_clients_learned: usize,
    #[serde(default)]
    pub ip_forwarding_disabled: bool,
    #[serde(default)]
    pub panics_recovered: u64,
    #[serde(default)]
    pub dns_v4_gw_armed: bool,
    #[serde(default)]
    pub dns_v6_ll_armed: bool,
    #[serde(default)]
    pub dns_v4_sink_armed: bool,
    #[serde(default)]
    pub dns_v6_sink_armed: bool,
    #[serde(default)]
    pub utun_v6_dns_routes: usize,
    #[serde(default)]
    pub rss_kb: u64,
    #[serde(default)]
    pub max_pkt_us_1m: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub version: String,
    pub uptime_secs: u64,
    pub bypass_until_unix: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub active_connections: usize,
    pub deadman: DeadManStatus,
    pub last_pf_message: String,
    pub lint_warnings: Vec<LintWarning>,
    pub config: CellularCurseConfig,
    pub capabilities: CapabilityReport,
    pub connections: Vec<ConnectionRecord>,
    pub devices: Vec<DeviceSummary>,
    pub gateways: Vec<GatewayStatus>,
    pub logs: Vec<LogEntry>,
    pub total_log_count: u64,
    pub error_log_count: u64,
    pub last_speedtest: Option<SpeedTriggerReport>,
    #[serde(default)]
    pub ipv6_status: Ipv6EnforcementStatus,
    #[serde(default)]
    pub utun_status: UtunStatus,
    #[serde(default)]
    pub adblock: crate::adblock::AdBlockSnapshot,
    #[serde(default)]
    pub local_cdn_dns: crate::local_cdn::LocalCdnStatus,
    #[serde(default)]
    pub game_servers: crate::game_servers::GameServersSnapshot,
    #[serde(default)]
    pub smoltcp_flows: crate::tcp_stack::SmolTcpFlowsSnapshot,
}

pub struct RuntimeState {
    pub started_at: u64,
    pub bypass_until_unix: u64,
    pub deadman_deadline_unix: Option<u64>,
    pub previous_safe_config: Option<CellularCurseConfig>,
    pub last_pf_message: String,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub connections: HashMap<u64, ConnectionRecord>,
    pub frozen_ids: HashSet<u64>,
    pub killed_ids: HashSet<u64>,
    pub conn_overrides: HashMap<u64, ConnectionOverride>,
    pub device_policies: HashMap<String, DevicePolicy>,
    pub gateways: HashMap<String, GatewayStatus>,
    pub logs: VecDeque<LogEntry>,
    pub next_log_seq: u64,
    pub error_log_count: u64,
    pub last_speedtest: Option<SpeedTriggerReport>,
    pub ipv6_status: Ipv6EnforcementStatus,
    pub utun_status: UtunStatus,
}

impl RuntimeState {
    pub fn new() -> Self {
        Self {
            started_at: now_unix_secs(),
            bypass_until_unix: 0,
            deadman_deadline_unix: None,
            previous_safe_config: None,
            last_pf_message: "وضع الاستعداد الآمن (Safe-Standby) مفعل.".to_string(),
            total_bytes_up: 0,
            total_bytes_down: 0,
            connections: HashMap::new(),
            frozen_ids: HashSet::new(),
            killed_ids: HashSet::new(),
            conn_overrides: HashMap::new(),
            device_policies: HashMap::new(),
            gateways: HashMap::new(),
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
            next_log_seq: 1,
            error_log_count: 0,
            last_speedtest: None,
            ipv6_status: Ipv6EnforcementStatus::default(),
            utun_status: UtunStatus::default(),
        }
    }

    pub fn is_bypass_active(&self) -> bool {
        now_unix_secs() < self.bypass_until_unix
    }

    pub fn push_log(
        &mut self,
        level: &str,
        category: &str,
        gateway: &str,
        title: impl Into<String>,
        details: impl Into<String>,
    ) {
        let seq = self.next_log_seq;
        self.next_log_seq = self.next_log_seq.saturating_add(1);
        if level == "error" {
            self.error_log_count = self.error_log_count.saturating_add(1);
        }
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry {
            seq,
            timestamp_unix: now_unix_secs(),
            level: level.to_string(),
            category: category.to_string(),
            gateway: gateway.to_string(),
            title: title.into(),
            details: details.into(),
        });
    }

    pub fn clear_logs(&mut self) {
        self.logs.clear();
        self.error_log_count = 0;
        self.push_log(
            "info",
            "system",
            "api",
            "تم مسح السجل",
            "تم تفريغ سجل الأحداث بنجاح بناءً على طلب المستخدم.",
        );
    }

    pub fn set_gateway(&mut self, gw: GatewayStatus) {
        self.gateways.insert(gw.id.clone(), gw);
    }

    pub fn inc_gateway_conns(&mut self, id: &str) {
        if let Some(gw) = self.gateways.get_mut(id) {
            gw.connections_served = gw.connections_served.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_connection(
        &mut self,
        client_ip: String,
        target_host: String,
        target_ip: String,
        target_port: u16,
        mode: String,
        gateway: String,
        geo: GeoInfo,
        strict_keep_alive: bool,
        download_bps: Option<u64>,
        upload_bps: Option<u64>,
        features_applied: Vec<String>,
    ) -> u64 {
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_secs();
        if self.connections.len() > 200 {
            let inactive_ids: Vec<u64> = self
                .connections
                .iter()
                .filter(|(_, c)| !c.active)
                .map(|(k, _)| *k)
                .take(80)
                .collect();
            for k in inactive_ids {
                self.connections.remove(&k);
                self.frozen_ids.remove(&k);
                self.killed_ids.remove(&k);
                self.conn_overrides.remove(&k);
            }
        }
        let dev_frozen = self
            .device_policies
            .get(&client_ip)
            .map(|p| p.frozen)
            .unwrap_or(false);
        self.connections.insert(
            id,
            ConnectionRecord {
                id,
                client_ip,
                target_host,
                target_ip,
                target_port,
                mode,
                gateway,
                geo,
                bytes_up: 0,
                bytes_down: 0,
                srtt_ms: 0,
                active: true,
                frozen: dev_frozen,
                strict_keep_alive,
                download_bps,
                upload_bps,
                features_applied,
                started_at: now,
                last_seen: now,
            },
        );
        id
    }

    pub fn add_traffic(&mut self, id: u64, up: u64, down: u64, srtt_ms: u32) {
        self.total_bytes_up = self.total_bytes_up.saturating_add(up);
        self.total_bytes_down = self.total_bytes_down.saturating_add(down);
        if let Some(c) = self.connections.get_mut(&id) {
            c.bytes_up = c.bytes_up.saturating_add(up);
            c.bytes_down = c.bytes_down.saturating_add(down);
            if srtt_ms > 0 {
                c.srtt_ms = srtt_ms;
            }
            c.last_seen = now_unix_secs();
        }
    }

    pub fn close_connection(&mut self, id: u64) {
        if let Some(c) = self.connections.get_mut(&id) {
            c.active = false;
            c.last_seen = now_unix_secs();
        }
        self.frozen_ids.remove(&id);
        self.killed_ids.remove(&id);
        self.conn_overrides.remove(&id);
    }

    pub fn set_connection_limit(
        &mut self,
        id: u64,
        download_bps: Option<u64>,
        upload_bps: Option<u64>,
        strict_keep_alive: Option<bool>,
    ) -> Option<String> {
        let dl = download_bps.map(|v| v.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
        let ul = upload_bps.map(|v| v.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
        let ov = self.conn_overrides.entry(id).or_default();
        ov.download_bps = dl;
        ov.upload_bps = ul;
        if let Some(s) = strict_keep_alive {
            ov.strict_keep_alive = s;
        }
        let strict_now = ov.strict_keep_alive;
        if let Some(c) = self.connections.get_mut(&id) {
            c.download_bps = dl;
            c.upload_bps = ul;
            if strict_keep_alive.is_some() {
                c.strict_keep_alive = strict_now;
            }
            let target = if c.target_host.is_empty() {
                format!("{}:{}", c.target_ip, c.target_port)
            } else {
                format!("{}:{}", c.target_host, c.target_port)
            };
            Some(target)
        } else {
            None
        }
    }

    pub fn set_connection_strict(&mut self, id: u64, explicit: Option<bool>) -> Option<(String, bool)> {
        let current = self
            .conn_overrides
            .get(&id)
            .map(|o| o.strict_keep_alive)
            .or_else(|| self.connections.get(&id).map(|c| c.strict_keep_alive))
            .unwrap_or(false);
        let next = explicit.unwrap_or(!current);
        let ov = self.conn_overrides.entry(id).or_default();
        ov.strict_keep_alive = next;
        if let Some(c) = self.connections.get_mut(&id) {
            c.strict_keep_alive = next;
            let target = if c.target_host.is_empty() {
                format!("{}:{}", c.target_ip, c.target_port)
            } else {
                format!("{}:{}", c.target_host, c.target_port)
            };
            Some((target, next))
        } else {
            None
        }
    }

    pub fn effective_conn_controls(
        &self,
        id: u64,
        client_ip: &str,
        rule_dl: Option<u64>,
        rule_ul: Option<u64>,
        rule_strict: bool,
    ) -> (bool, bool, Option<u64>, Option<u64>, bool) {
        let dev = self.device_policies.get(client_ip);
        let ov = self.conn_overrides.get(&id);

        let killed = self.killed_ids.contains(&id) || dev.map(|d| d.blocked).unwrap_or(false);
        let frozen = self.frozen_ids.contains(&id) || dev.map(|d| d.frozen).unwrap_or(false);

        let combine_cap = |ov_v: Option<u64>, dev_v: Option<u64>, rule_v: Option<u64>| -> Option<u64> {
            if let Some(v) = ov_v {
                return Some(v.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
            match (dev_v, rule_v) {
                (Some(a), Some(b)) => Some(a.min(b).clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS)),
                (Some(a), None) => Some(a.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS)),
                (None, Some(b)) => Some(b.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS)),
                (None, None) => None,
            }
        };

        let eff_dl = combine_cap(
            ov.and_then(|o| o.download_bps),
            dev.and_then(|d| d.download_bps),
            rule_dl,
        );
        let eff_ul = combine_cap(
            ov.and_then(|o| o.upload_bps),
            dev.and_then(|d| d.upload_bps),
            rule_ul,
        );
        let eff_strict = ov.map(|o| o.strict_keep_alive).unwrap_or(false)
            || dev.map(|d| d.strict_keep_alive).unwrap_or(false)
            || rule_strict;

        (killed, frozen, eff_dl, eff_ul, eff_strict)
    }

    pub fn kill_device_connections(&mut self, client_ip: &str) -> usize {
        let ids: Vec<u64> = self
            .connections
            .values()
            .filter(|c| c.active && c.client_ip == client_ip)
            .map(|c| c.id)
            .collect();
        let count = ids.len();
        for id in ids {
            self.killed_ids.insert(id);
        }
        count
    }

    pub fn sync_device_connection_views(&mut self, client_ip: &str) {
        let dev = self.device_policies.get(client_ip).cloned();
        let dev_frozen = dev.as_ref().map(|d| d.frozen).unwrap_or(false);
        let dev_strict = dev.as_ref().map(|d| d.strict_keep_alive).unwrap_or(false);
        let dev_dl = dev.as_ref().and_then(|d| d.download_bps);
        let dev_ul = dev.as_ref().and_then(|d| d.upload_bps);

        for c in self.connections.values_mut() {
            if c.active && c.client_ip == client_ip {
                c.frozen = self.frozen_ids.contains(&c.id) || dev_frozen;
                let ov = self.conn_overrides.get(&c.id);
                if ov.and_then(|o| o.download_bps).is_none() {
                    c.download_bps = dev_dl;
                }
                if ov.and_then(|o| o.upload_bps).is_none() {
                    c.upload_bps = dev_ul;
                }
                c.strict_keep_alive =
                    ov.map(|o| o.strict_keep_alive).unwrap_or(false) || dev_strict;
            }
        }
    }

    pub fn deadman_status(&self) -> DeadManStatus {
        match self.deadman_deadline_unix {
            Some(dl) => {
                let now = now_unix_secs();
                DeadManStatus {
                    pending: true,
                    remaining_secs: dl.saturating_sub(now),
                }
            }
            None => DeadManStatus {
                pending: false,
                remaining_secs: 0,
            },
        }
    }

    fn build_devices(&self) -> Vec<DeviceSummary> {
        let mut map: HashMap<String, DeviceSummary> = HashMap::new();

        for (ip, pol) in &self.device_policies {
            let label = if ip == "127.0.0.1" || ip == "::1" {
                "هذا الآيفون (محلي)".to_string()
            } else {
                "جهاز متصل (Hotspot / LAN)".to_string()
            };
            map.insert(
                ip.clone(),
                DeviceSummary {
                    client_ip: ip.clone(),
                    label,
                    active_connections: 0,
                    total_connections: 0,
                    bytes_down: 0,
                    bytes_up: 0,
                    last_seen: 0,
                    frozen: pol.frozen,
                    blocked: pol.blocked,
                    strict_keep_alive: pol.strict_keep_alive,
                    download_bps: pol.download_bps,
                    upload_bps: pol.upload_bps,
                },
            );
        }

        for c in self.connections.values() {
            let pol = self.device_policies.get(&c.client_ip);
            let entry = map.entry(c.client_ip.clone()).or_insert_with(|| {
                let label = if c.client_ip == "127.0.0.1" || c.client_ip == "::1" {
                    "هذا الآيفون (محلي)".to_string()
                } else {
                    "جهاز متصل (Hotspot / LAN)".to_string()
                };
                DeviceSummary {
                    client_ip: c.client_ip.clone(),
                    label,
                    active_connections: 0,
                    total_connections: 0,
                    bytes_down: 0,
                    bytes_up: 0,
                    last_seen: 0,
                    frozen: pol.map(|p| p.frozen).unwrap_or(false),
                    blocked: pol.map(|p| p.blocked).unwrap_or(false),
                    strict_keep_alive: pol.map(|p| p.strict_keep_alive).unwrap_or(false),
                    download_bps: pol.and_then(|p| p.download_bps),
                    upload_bps: pol.and_then(|p| p.upload_bps),
                }
            });
            entry.total_connections += 1;
            if c.active {
                entry.active_connections += 1;
            }
            entry.bytes_down = entry.bytes_down.saturating_add(c.bytes_down);
            entry.bytes_up = entry.bytes_up.saturating_add(c.bytes_up);
            if c.last_seen > entry.last_seen {
                entry.last_seen = c.last_seen;
            }
        }

        let mut list: Vec<DeviceSummary> = map.into_values().collect();
        list.sort_by(|a, b| {
            b.active_connections
                .cmp(&a.active_connections)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.client_ip.cmp(&b.client_ip))
        });
        list
    }

    pub fn snapshot(&self, cfg: &CellularCurseConfig, caps: &CapabilityReport) -> DaemonSnapshot {
        let mut conns: Vec<ConnectionRecord> = self.connections.values().cloned().collect();
        conns.sort_by(|a, b| {
            b.active
                .cmp(&a.active)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });
        conns.truncate(100);
        let active_connections = self.connections.values().filter(|c| c.active).count();
        let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;

        let gw_order = ["utun", "transparent", "http", "socks5", "dns", "api", "pf", "uplink"];
        let mut gateways: Vec<GatewayStatus> = self.gateways.values().cloned().collect();
        gateways.sort_by_key(|g| {
            gw_order
                .iter()
                .position(|&k| k == g.id.as_str())
                .unwrap_or(99)
        });

        let logs: Vec<LogEntry> = self.logs.iter().rev().take(250).cloned().collect();

        DaemonSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: now_unix_secs().saturating_sub(self.started_at),
            bypass_until_unix: self.bypass_until_unix,
            total_bytes_up: self.total_bytes_up,
            total_bytes_down: self.total_bytes_down,
            active_connections,
            deadman: self.deadman_status(),
            last_pf_message: self.last_pf_message.clone(),
            lint_warnings: cfg.lint(nat64),
            config: cfg.clone(),
            capabilities: caps.clone(),
            connections: conns,
            devices: self.build_devices(),
            gateways,
            logs,
            total_log_count: self.logs.len() as u64,
            error_log_count: self.error_log_count,
            last_speedtest: self.last_speedtest.clone(),
            ipv6_status: self.ipv6_status.clone(),
            utun_status: self.utun_status.clone(),
            adblock: crate::adblock::snapshot_global(100),
            local_cdn_dns: crate::local_cdn::status_snapshot(),
            game_servers: crate::game_servers::snapshot(),
            smoltcp_flows: crate::tcp_stack::smoltcp_flows_snapshot(),
        }
    }
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_controls_merge_device_and_connection_overrides() {
        let mut st = RuntimeState::new();
        st.device_policies.insert(
            "172.20.10.2".to_string(),
            DevicePolicy {
                client_ip: "172.20.10.2".to_string(),
                download_bps: Some(1024),
                upload_bps: None,
                frozen: false,
                blocked: false,
                strict_keep_alive: true,
            },
        );
        let id = st.register_connection(
            "172.20.10.2".to_string(),
            "example.com".to_string(),
            "93.184.216.34".to_string(),
            443,
            "http-connect".to_string(),
            "http:10808".to_string(),
            GeoInfo {
                country_code: "US".to_string(),
                country_ar: "أمريكا".to_string(),
                org: "Test".to_string(),
                asn: 1,
            },
            true,
            Some(1024),
            None,
            vec!["Strict-KeepAlive".to_string()],
        );
        let (k, f, dl, ul, strict) = st.effective_conn_controls(id, "172.20.10.2", None, None, false);
        assert!(!k && !f);
        assert_eq!(dl, Some(1024));
        assert_eq!(ul, None);
        assert!(strict);

        st.set_connection_limit(id, Some(1), Some(50 * 1024 * 1024), Some(true));
        let (_, _, dl2, ul2, strict2) = st.effective_conn_controls(id, "172.20.10.2", None, None, false);
        assert_eq!(dl2, Some(1));
        assert_eq!(ul2, Some(50 * 1024 * 1024));
        assert!(strict2);
    }

    #[test]
    fn log_ring_buffer_tracks_errors_and_clears() {
        let mut st = RuntimeState::new();
        st.push_log("info", "system", "api", "بدء", "تفاصيل");
        st.push_log("error", "pf", "pf/bridge100", "خطأ PF", "err");
        assert_eq!(st.logs.len(), 2);
        assert_eq!(st.error_log_count, 1);
        st.clear_logs();
        assert_eq!(st.logs.len(), 1);
        assert_eq!(st.error_log_count, 0);
    }
}

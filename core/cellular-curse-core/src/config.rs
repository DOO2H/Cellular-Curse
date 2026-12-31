use crate::obfuscation::{ObfuscationConfig, ObfuscationProfile};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = "/var/jb/etc/cellular-curse/config.toml";
pub const MIN_THROTTLE_BPS: u64 = 1;
pub const MAX_THROTTLE_BPS: u64 = 50 * 1024 * 1024;

/// Detects active jailbreak root prefix: supports Dopamine RootHide (.jbroot-*),
/// explicit JBROOT env var, executable prefix inference, and Rootless (/var/jb) fallback.
pub fn detect_jbroot() -> String {
    if let Ok(env_root) = std::env::var("JBROOT") {
        let trimmed = env_root.trim().trim_end_matches('/');
        if !trimmed.is_empty() && Path::new(trimmed).exists() {
            return trimmed.to_string();
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.to_string_lossy();
        for marker in ["/usr/libexec/", "/usr/bin/", "/Applications/"] {
            if let Some(idx) = s.find(marker) {
                let prefix = &s[..idx];
                if !prefix.is_empty() && prefix != "/" {
                    return prefix.to_string();
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/var/containers/Bundle/Application") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(".jbroot-") {
                    return entry.path().to_string_lossy().to_string();
                }
            }
        }
    }
    "/var/jb".to_string()
}

pub fn default_config_path() -> PathBuf {
    let root = detect_jbroot();
    PathBuf::from(format!("{root}/etc/cellular-curse/config.toml"))
}

pub fn legacy_config_path() -> PathBuf {
    let root = detect_jbroot();
    PathBuf::from(format!("{root}/etc/netpulse/config.toml"))
}

pub fn default_pf_rules_path() -> PathBuf {
    let root = detect_jbroot();
    PathBuf::from(format!("{root}/var/log/cellular-curse/pf-anchor.conf"))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AntiDpiMode {
    Off,
    TlsRecordSplit,
    TlsMultiSplit,
    TcpFragment,
    Aggressive,
}

impl Default for AntiDpiMode {
    fn default() -> Self {
        AntiDpiMode::TlsRecordSplit
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JitterMode {
    Uniform,
    Gaussian,
    Burst,
}

impl Default for JitterMode {
    fn default() -> Self {
        JitterMode::Uniform
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRule {
    pub target: String,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub download_bps: Option<u64>,
    #[serde(default)]
    pub upload_bps: Option<u64>,
    #[serde(default)]
    pub download_jitter_ms: u32,
    #[serde(default)]
    pub upload_jitter_ms: u32,
    #[serde(default)]
    pub jitter_mode: JitterMode,
    #[serde(default)]
    pub strict_keep_alive: bool,
    #[serde(default)]
    pub pinned_ip: Option<String>,
    #[serde(default)]
    pub strip_aaaa: bool,
    #[serde(default)]
    pub bypass_antidpi: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DevicePolicy {
    pub client_ip: String,
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
    pub frozen: bool,
    pub blocked: bool,
    pub strict_keep_alive: bool,
}

impl DevicePolicy {
    pub fn is_empty(&self) -> bool {
        self.download_bps.is_none()
            && self.upload_bps.is_none()
            && !self.frozen
            && !self.blocked
            && !self.strict_keep_alive
    }
}

fn default_local_cdn_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub strict_proxy_enabled: bool,
    pub system_proxy_enabled: bool,
    #[serde(default = "default_true")]
    pub hotspot_sni_proxy_enabled: bool,
    #[serde(default)]
    pub hotspot_sni_domains: Vec<String>,
    pub transparent_port: u16,
    pub http_proxy_port: u16,
    pub socks5_port: u16,
    pub hotspot_interface: String,
    pub uplink_interface: String,
    pub client_isolation: bool,
    pub block_quic_udp443: bool,
    pub block_metered_updates: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            strict_proxy_enabled: false,
            system_proxy_enabled: true,
            hotspot_sni_proxy_enabled: true,
            hotspot_sni_domains: Vec::new(),
            transparent_port: 10800,
            http_proxy_port: 10808,
            socks5_port: 10809,
            hotspot_interface: "bridge100".to_string(),
            uplink_interface: "auto".to_string(),
            client_isolation: false,
            block_quic_udp443: true,
            block_metered_updates: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiDpiConfig {
    pub enabled_iphone: bool,
    pub enabled_clients: bool,
    pub mode: AntiDpiMode,
    pub split_pos: usize,
    pub split_delay_ms: u64,
    pub http_host_split: bool,
    pub fake_ttl_enabled: bool,
    pub fake_ttl_value: u8,
}

impl Default for AntiDpiConfig {
    fn default() -> Self {
        Self {
            enabled_iphone: true,
            enabled_clients: true,
            mode: AntiDpiMode::TlsMultiSplit,
            split_pos: 2,
            split_delay_ms: 2,
            http_host_split: true,
            fake_ttl_enabled: false,
            fake_ttl_value: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TtlConfig {
    pub custom_iphone_ttl_enabled: bool,
    pub iphone_ttl: u8,
    pub custom_clients_ttl_enabled: bool,
    pub clients_ttl: u8,
    pub split_ttl_enabled: bool,
    pub split_ttl_first_packet: u8,
}

impl Default for TtlConfig {
    fn default() -> Self {
        Self {
            custom_iphone_ttl_enabled: false,
            iphone_ttl: 64,
            custom_clients_ttl_enabled: true,
            clients_ttl: 64,
            split_ttl_enabled: false,
            split_ttl_first_packet: 65,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6Config {
    pub iphone_ipv6_enabled: bool,
    pub clients_ipv6_enabled: bool,
    pub nat64_safety_guard: bool,
    /// When enabled, overrides `nat64_safety_guard` and enforces full iPhone IPv6 lockdown
    /// across PF (TCP/UDP/ICMPv6), ND6 interface flags, DNS AAAA/HTTPS stripping, and upstream dialing.
    pub force_block_ipv6_override: bool,
    pub fast_reject: bool,
    pub strip_aaaa_globally: bool,
}

impl Default for Ipv6Config {
    fn default() -> Self {
        Self {
            iphone_ipv6_enabled: true,
            clients_ipv6_enabled: false,
            nat64_safety_guard: true,
            force_block_ipv6_override: false,
            fast_reject: true,
            strip_aaaa_globally: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PerformanceConfig {
    pub anti_lockscreen_throttle: bool,
    pub priority_qos: bool,
    pub tcp_nodelay: bool,
    pub ack_priority: bool,
    pub keepalive_idle_secs: i32,
    pub keepalive_interval_secs: i32,
    pub keepalive_count: i32,
    pub rcvbuf_fast_bytes: i32,
    pub sndbuf_fast_bytes: i32,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            anti_lockscreen_throttle: true,
            priority_qos: true,
            tcp_nodelay: true,
            ack_priority: true,
            keepalive_idle_secs: 15,
            keepalive_interval_secs: 5,
            keepalive_count: 5,
            rcvbuf_fast_bytes: 2_097_152,
            sndbuf_fast_bytes: 2_097_152,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsUpstreamMode {
    Udp,
    Dot,
    Doh,
}

impl Default for DnsUpstreamMode {
    fn default() -> Self {
        DnsUpstreamMode::Dot
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen_port: u16,
    pub upstream_mode: DnsUpstreamMode,
    pub upstream_primary: String,
    pub upstream_secondary: String,
    pub dot_primary: String,
    pub dot_sni: String,
    pub dot_secondary: String,
    pub dot_secondary_sni: String,
    pub doh_url: String,
    pub doh_sni: String,
    pub fallback_to_udp: bool,
    pub serve_stale: bool,
    pub block_hardcoded_doh: bool,
    /// Resolve PlayStation/Epic download CDN hostnames via the carrier DNS (nearest edge).
    #[serde(default = "default_local_cdn_true")]
    pub local_cdn_dns_enabled: bool,
    /// Hostnames (exact, suffix, or "*.suffix") resolved via carrier DNS.
    #[serde(default = "crate::local_cdn::default_local_dns_domains")]
    pub local_dns_domains: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_port: 10553,
            upstream_mode: DnsUpstreamMode::Dot,
            upstream_primary: "1.1.1.1:53".to_string(),
            upstream_secondary: "8.8.8.8:53".to_string(),
            dot_primary: "1.1.1.1:853".to_string(),
            dot_sni: "cloudflare-dns.com".to_string(),
            dot_secondary: "8.8.8.8:853".to_string(),
            dot_secondary_sni: "dns.google".to_string(),
            doh_url: "https://1.1.1.1/dns-query".to_string(),
            doh_sni: "cloudflare-dns.com".to_string(),
            fallback_to_udp: true,
            serve_stale: true,
            block_hardcoded_doh: true,
            local_cdn_dns_enabled: true,
            local_dns_domains: crate::local_cdn::default_local_dns_domains(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UtunConfig {
    pub enabled: bool,
    pub tunnel_ip: String,
    pub peer_ip: String,
    pub mtu: u16,
    pub capture_default_route: bool,
    pub intercept_dns: bool,
    pub relay_udp: bool,
    pub drop_ipv6_in_tunnel: bool,
    /// Path-2 userspace software router on bridge100 (disables net.inet.ip.forwarding safely while active)
    pub hotspot_router_enabled: bool,
    /// RFC-compliant smoltcp userspace TCP engine for hotspot clients (window scaling, retransmit, Cubic).
    /// Set to false to fall back to the legacy stateless TCP bridge at runtime without reinstalling.
    #[serde(default = "default_true")]
    pub hotspot_smoltcp_enabled: bool,
    /// Optional smoltcp userspace TCP engine for the iPhone's own utun IPv4 TCP path (default false).
    #[serde(default)]
    pub utun_smoltcp_enabled: bool,
    /// Optional low-latency-while-downloading. Default false keeps max throughput.
    #[serde(default)]
    pub low_latency_while_downloading: bool,
}

impl Default for UtunConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tunnel_ip: "198.18.0.1".to_string(),
            peer_ip: "198.18.0.2".to_string(),
            mtu: 1420,
            capture_default_route: true,
            intercept_dns: true,
            relay_udp: true,
            drop_ipv6_in_tunnel: false,
            hotspot_router_enabled: true,
            hotspot_smoltcp_enabled: true,
            utun_smoltcp_enabled: false,
            low_latency_while_downloading: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub api_bind_addr: String,
    pub api_port: u16,
    pub allow_lan_dashboard: bool,
    pub lan_password: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            api_bind_addr: "127.0.0.1".to_string(),
            api_port: 8899,
            allow_lan_dashboard: false,
            lan_password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdBlockConfig {
    pub enabled: bool,
    pub auto_update_hours: u64,
    pub custom_blocklist: Vec<String>,
    pub custom_allowlist: Vec<String>,
}

impl Default for AdBlockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_update_hours: 24,
            custom_blocklist: Vec::new(),
            custom_allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CellularCurseConfig {
    pub safe_standby: bool,
    pub active_preset: String,
    pub deadman_switch_secs: u64,
    pub proxy: ProxyConfig,
    pub antidpi: AntiDpiConfig,
    pub obfuscation: ObfuscationConfig,
    pub ttl: TtlConfig,
    pub ipv6: Ipv6Config,
    pub performance: PerformanceConfig,
    pub dns: DnsConfig,
    pub adblock: AdBlockConfig,
    pub utun: UtunConfig,
    pub ui: UiConfig,
    pub rules: HashMap<String, HostRule>,
    pub device_policies: HashMap<String, DevicePolicy>,
    pub bypass_domains: Vec<String>,
    /// Game-server blocks (ip / cidr / country) shown in "سيرفرات الألعاب".
    #[serde(default)]
    pub game_server_blocks: Vec<crate::game_servers::GameServerBlock>,
    /// Per game-server upload/download limits.
    #[serde(default)]
    pub game_server_limits: Vec<crate::game_servers::GameServerLimit>,
    /// Per game-server added delay / jitter.
    #[serde(default)]
    pub game_server_delays: Vec<crate::game_servers::GameServerDelay>,
}

impl Default for CellularCurseConfig {
    fn default() -> Self {
        Self {
            safe_standby: false,
            active_preset: "custom".to_string(),
            deadman_switch_secs: 0,
            proxy: ProxyConfig::default(),
            antidpi: AntiDpiConfig::default(),
            obfuscation: ObfuscationConfig::default(),
            ttl: TtlConfig::default(),
            ipv6: Ipv6Config::default(),
            performance: PerformanceConfig::default(),
            dns: DnsConfig::default(),
            adblock: AdBlockConfig::default(),
            utun: UtunConfig::default(),
            ui: UiConfig::default(),
            rules: HashMap::new(),
            device_policies: HashMap::new(),
            game_server_blocks: Vec::new(),
            game_server_limits: Vec::new(),
            game_server_delays: Vec::new(),
            bypass_domains: vec![
                "push.apple.com".to_string(),
                "init.push.apple.com".to_string(),
                "captive.apple.com".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintWarning {
    pub severity: String,
    pub code: String,
    pub message: String,
}

impl CellularCurseConfig {
    pub fn load_or_default(path: &Path) -> Self {
        let candidate = if path.exists() {
            path.to_path_buf()
        } else {
            let legacy = legacy_config_path();
            if legacy.exists() {
                legacy
            } else {
                path.to_path_buf()
            }
        };
        match fs::read_to_string(&candidate) {
            Ok(text) => match toml::from_str::<CellularCurseConfig>(&text) {
                Ok(mut cfg) => {
                    cfg.sanitize();
                    cfg
                }
                Err(e) => {
                    eprintln!("[cellular-curse-config] parse error ({e}); using default config");
                    Self::default()
                }
            },
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        use std::io::{Seek, SeekFrom, Write};
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let encoded =
            toml::to_string_pretty(self).map_err(|e| format!("toml serialize failed: {e}"))?;
        let bytes = encoded.as_bytes();

        // 1. Preferred path: atomic temp file + fsync + rename
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("config.toml"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        let atomic_res: Result<(), String> = (|| {
            let mut f = fs::File::create(&tmp_path)
                .map_err(|e| format!("create temp config failed: {e}"))?;
            f.write_all(bytes)
                .map_err(|e| format!("write temp config failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync temp config failed: {e}"))?;
            fs::rename(&tmp_path, path).map_err(|e| format!("rename config failed: {e}"))
        })();
        if atomic_res.is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&tmp_path);
        let atomic_err = atomic_res.unwrap_err();

        // 2. Fallback path (e.g., Dopamine RootHide EPERM on creating new files in .jbroot/etc):
        //    Open existing file without pre-truncating, write full payload, trim with set_len, fsync.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| format!("{atomic_err}; in-place open failed: {e}"))?;
        f.seek(SeekFrom::Start(0))
            .map_err(|e| format!("{atomic_err}; in-place seek failed: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("{atomic_err}; in-place write failed: {e}"))?;
        f.set_len(bytes.len() as u64)
            .map_err(|e| format!("{atomic_err}; in-place set_len failed: {e}"))?;
        let _ = f.sync_all();
        Ok(())
    }

    /// True if iPhone IPv6 should actually be blocked right now, taking `nat64_safety_guard`
    /// and the explicit `force_block_ipv6_override` switch into account.
    pub fn effective_block_iphone_ipv6(&self, nat64_detected: bool) -> bool {
        if self.safe_standby || self.ipv6.iphone_ipv6_enabled {
            return false;
        }
        if self.ipv6.force_block_ipv6_override {
            return true;
        }
        !(self.ipv6.nat64_safety_guard && nat64_detected)
    }

    /// True if connected hotspot/LAN clients IPv6 should actually be blocked right now.
    pub fn effective_block_clients_ipv6(&self) -> bool {
        !self.safe_standby && !self.ipv6.clients_ipv6_enabled
    }

    /// True if the NAT64 guard is actively holding back the user's request to disable iPhone IPv6.
    pub fn nat64_guard_holding_iphone_ipv6(&self, nat64_detected: bool) -> bool {
        !self.safe_standby
            && !self.ipv6.iphone_ipv6_enabled
            && nat64_detected
            && self.ipv6.nat64_safety_guard
            && !self.ipv6.force_block_ipv6_override
    }

    /// Applies one of the built-in Cellular Curse operational presets.
    pub fn apply_preset(&mut self, preset: &str) -> Result<String, String> {
        match preset.trim().to_ascii_lowercase().as_str() {
            "balanced" => {
                self.safe_standby = false;
                self.antidpi.enabled_iphone = true;
                self.antidpi.enabled_clients = true;
                self.antidpi.mode = AntiDpiMode::TlsRecordSplit;
                self.antidpi.split_pos = 2;
                self.antidpi.split_delay_ms = 0;
                self.antidpi.fake_ttl_enabled = false;
                self.obfuscation.enabled = false;
                self.obfuscation.profile = ObfuscationProfile::Off;
                self.ipv6.iphone_ipv6_enabled = true;
                self.ipv6.clients_ipv6_enabled = true;
                self.ipv6.strip_aaaa_globally = false;
                self.ipv6.force_block_ipv6_override = false;
                self.proxy.block_quic_udp443 = false;
                self.performance.tcp_nodelay = true;
                self.performance.priority_qos = true;
                self.performance.ack_priority = true;
                self.utun.hotspot_router_enabled = true;
                self.active_preset = "balanced".to_string();
                self.sanitize();
                Ok("تم تطبيق الوضع المتوازن (Balanced).".to_string())
            }
            "stealth_antidpi" => {
                self.safe_standby = false;
                self.antidpi.enabled_iphone = true;
                self.antidpi.enabled_clients = true;
                self.antidpi.mode = AntiDpiMode::TlsMultiSplit;
                self.antidpi.split_pos = 2;
                self.antidpi.split_delay_ms = 1;
                self.antidpi.http_host_split = true;
                self.obfuscation.enabled = true;
                self.obfuscation.profile = ObfuscationProfile::StealthTls;
                self.obfuscation.min_chunk_bytes = 3;
                self.obfuscation.max_chunk_bytes = 24;
                self.obfuscation.tcp_mss_clamp = 1280;
                self.obfuscation.randomize_http_headers = true;
                self.obfuscation.jitter_micros = 400;
                self.proxy.block_quic_udp443 = true;
                self.dns.enabled = true;
                self.dns.upstream_mode = DnsUpstreamMode::Dot;
                self.dns.block_hardcoded_doh = true;
                self.utun.hotspot_router_enabled = true;
                self.active_preset = "stealth_antidpi".to_string();
                self.sanitize();
                Ok("تم تطبيق وضع التخفّي وكسر الفحص (Stealth Anti-DPI).".to_string())
            }
            "ipv4_lockdown" => {
                self.safe_standby = false;
                self.ipv6.iphone_ipv6_enabled = false;
                self.ipv6.clients_ipv6_enabled = false;
                self.ipv6.strip_aaaa_globally = true;
                self.ipv6.fast_reject = true;
                self.proxy.block_quic_udp443 = true;
                self.dns.enabled = true;
                self.dns.block_hardcoded_doh = true;
                self.utun.hotspot_router_enabled = true;
                self.active_preset = "ipv4_lockdown".to_string();
                self.sanitize();
                Ok("تم تطبيق وضع إغلاق IPv6 الكامل وإجبار IPv4 (IPv4 Lockdown).".to_string())
            }
            "low_latency_gaming" => {
                self.safe_standby = false;
                self.antidpi.enabled_iphone = true;
                self.antidpi.enabled_clients = true;
                self.antidpi.mode = AntiDpiMode::TlsRecordSplit;
                self.antidpi.split_delay_ms = 0;
                self.obfuscation.enabled = false;
                self.obfuscation.jitter_micros = 0;
                self.performance.anti_lockscreen_throttle = true;
                self.performance.priority_qos = true;
                self.performance.tcp_nodelay = true;
                self.performance.ack_priority = true;
                self.performance.keepalive_idle_secs = 10;
                self.performance.keepalive_interval_secs = 3;
                self.performance.keepalive_count = 4;
                self.performance.rcvbuf_fast_bytes = 4_194_304;
                self.performance.sndbuf_fast_bytes = 4_194_304;
                self.utun.hotspot_router_enabled = true;
                self.active_preset = "low_latency_gaming".to_string();
                self.sanitize();
                Ok("تم تطبيق وضع الألعاب وزمن الاستجابة المنخفض (Low Latency).".to_string())
            }
            "hotspot_shield" => {
                self.safe_standby = false;
                self.proxy.strict_proxy_enabled = true;
                self.proxy.client_isolation = true;
                self.proxy.block_metered_updates = true;
                self.proxy.block_quic_udp443 = true;
                self.ttl.custom_clients_ttl_enabled = true;
                self.ttl.clients_ttl = 64;
                self.ipv6.clients_ipv6_enabled = false;
                self.ipv6.strip_aaaa_globally = true;
                self.dns.enabled = true;
                self.dns.block_hardcoded_doh = true;
                self.utun.hotspot_router_enabled = true;
                self.active_preset = "hotspot_shield".to_string();
                self.sanitize();
                Ok("تم تطبيق درع نقطة الاتصال الصارم (Hotspot Shield).".to_string())
            }
            other => Err(format!("وضع غير معروف: {other}")),
        }
    }

    pub fn sanitize(&mut self) {
        self.deadman_switch_secs = self.deadman_switch_secs.min(120);
        self.obfuscation.sanitize();
        if self.ttl.iphone_ttl == 0 {
            self.ttl.iphone_ttl = 64;
        }
        if self.ttl.clients_ttl == 0 {
            self.ttl.clients_ttl = 64;
        }
        if self.ttl.split_ttl_first_packet == 0 {
            self.ttl.split_ttl_first_packet = 65;
        }
        if self.antidpi.split_pos == 0 {
            self.antidpi.split_pos = 1;
        }
        if self.antidpi.split_pos > 64 {
            self.antidpi.split_pos = 64;
        }
        if self.antidpi.split_delay_ms > 500 {
            self.antidpi.split_delay_ms = 500;
        }
        for rule in self.rules.values_mut() {
            if let Some(dl) = rule.download_bps {
                rule.download_bps = Some(dl.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
            if let Some(ul) = rule.upload_bps {
                rule.upload_bps = Some(ul.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
            if rule.download_jitter_ms > 2000 {
                rule.download_jitter_ms = 2000;
            }
            if rule.upload_jitter_ms > 2000 {
                rule.upload_jitter_ms = 2000;
            }
        }
        for (ip, pol) in self.device_policies.iter_mut() {
            if pol.client_ip.trim().is_empty() {
                pol.client_ip = ip.clone();
            }
            if let Some(dl) = pol.download_bps {
                pol.download_bps = Some(dl.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
            if let Some(ul) = pol.upload_bps {
                pol.upload_bps = Some(ul.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
            }
        }
        self.device_policies.retain(|_, p| !p.is_empty());
        self.utun.mtu = self.utun.mtu.clamp(576, 9000);
        if self.utun.tunnel_ip.trim().is_empty() {
            self.utun.tunnel_ip = "198.18.0.1".to_string();
        }
        if self.utun.peer_ip.trim().is_empty() {
            self.utun.peer_ip = "198.18.0.2".to_string();
        }
    }

    pub fn match_rule(&self, host: &str, ip: &str) -> Option<HostRule> {
        let host_l = host.to_ascii_lowercase();
        if !host_l.is_empty() {
            if let Some(r) = self.rules.get(&host_l) {
                return Some(r.clone());
            }
            for (k, v) in &self.rules {
                let kl = k.to_ascii_lowercase();
                if host_l == kl || host_l.ends_with(&format!(".{kl}")) {
                    return Some(v.clone());
                }
            }
        }
        if !ip.is_empty() {
            if let Some(r) = self.rules.get(ip) {
                return Some(r.clone());
            }
        }
        None
    }

    pub fn is_bypass_domain(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        self.bypass_domains.iter().any(|d| {
            let dl = d.to_ascii_lowercase();
            h == dl || h.ends_with(&format!(".{dl}"))
        })
    }

    pub fn is_metered_update_domain(host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        const PATTERNS: &[&str] = &[
            "windowsupdate.com",
            "update.microsoft.com",
            "download.windowsupdate.com",
            "delivery.mp.microsoft.com",
            "swcdn.apple.com",
            "updates.cdn-apple.com",
            "steamcontent.com",
            "epicgames.com",
            "playstation.net",
            "xboxlive.com",
        ];
        PATTERNS
            .iter()
            .any(|p| h == *p || h.ends_with(&format!(".{p}")))
    }

    pub fn lint(&self, nat64_detected: bool) -> Vec<LintWarning> {
        let mut warnings = Vec::new();
        if nat64_detected && !self.ipv6.iphone_ipv6_enabled {
            if self.ipv6.force_block_ipv6_override {
                warnings.push(LintWarning {
                    severity: "critical".to_string(),
                    code: "NAT64_FORCE_OVERRIDE".to_string(),
                    message: "تم تفعيل تجاوز حماية NAT64 مع شبكة IPv6-only: تم فرض حظر IPv6 على الآيفون وقد ينقطع الاتصال على هذه الشريحة.".to_string(),
                });
            } else if self.ipv6.nat64_safety_guard {
                warnings.push(LintWarning {
                    severity: "warning".to_string(),
                    code: "NAT64_GUARD_HOLDING".to_string(),
                    message: "حماية NAT64 تمنع حظر IPv6 للآيفون حالياً لحماية اتصال الشريحة؛ فعّل خيار «تجاوز حماية NAT64» إذا أردت فرض الحظر بالقوة.".to_string(),
                });
            } else {
                warnings.push(LintWarning {
                    severity: "critical".to_string(),
                    code: "NAT64_IPV6_CONFLICT".to_string(),
                    message: "تم رصد شبكة NAT64/IPv6-only: إيقاف IPv6 على الشريحة قد يقطع الاتصال.".to_string(),
                });
            }
        }
        for (key, rule) in &self.rules {
            let lower = key.to_ascii_lowercase();
            if (lower == "1.1.1.1" || lower == "8.8.8.8" || lower.contains("dns"))
                && (rule.blocked
                    || rule.download_bps.map(|v| v < 1024).unwrap_or(false)
                    || rule.upload_bps.map(|v| v < 1024).unwrap_or(false))
            {
                warnings.push(LintWarning {
                    severity: "warning".to_string(),
                    code: "DNS_THROTTLE_RISK".to_string(),
                    message: format!("تقييد أو حظر خادم DNS ({key}) قد يبطئ فتح جميع المواقع."),
                });
            }
            if rule.blocked && rule.strict_keep_alive {
                warnings.push(LintWarning {
                    severity: "warning".to_string(),
                    code: "BLOCK_AND_KEEPALIVE".to_string(),
                    message: format!("الهدف ({key}) يجمع بين الحظر والمحافظة الصارمة؛ سيسود الحظر."),
                });
            }
        }
        if self.antidpi.fake_ttl_enabled && self.antidpi.fake_ttl_value < 2 {
            warnings.push(LintWarning {
                severity: "warning".to_string(),
                code: "FAKE_TTL_TOO_LOW".to_string(),
                message: "قيمة Fake TTL أقل من 2 قد تسقط قبل الوصول لجهاز الفحص.".to_string(),
            });
        }
        if self.utun.enabled && self.safe_standby {
            warnings.push(LintWarning {
                severity: "warning".to_string(),
                code: "UTUN_WITH_SAFE_STANDBY".to_string(),
                message: "نفق utun مفعّل لكن وضع الاستعداد الآمن (Safe-Standby) يوقفه مؤقتاً؛ عطّل Safe-Standby لتشغيل النفق.".to_string(),
            });
        }
        if self.utun.enabled && self.utun.capture_default_route && self.proxy.strict_proxy_enabled {
            warnings.push(LintWarning {
                severity: "warning".to_string(),
                code: "UTUN_ROUTE_CONFLICT".to_string(),
                message: "تفعيل التقاط المسار الافتراضي لـ utun مع البروكسي الإجباري PF قد يزيد الكمون؛ يُنصح بالاكتفاء بأحدهما للاستخدام اليومي.".to_string(),
            });
        }
        warnings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml() {
        let mut cfg = CellularCurseConfig::default();
        cfg.device_policies.insert(
            "172.20.10.2".to_string(),
            DevicePolicy {
                client_ip: "172.20.10.2".to_string(),
                download_bps: Some(1),
                upload_bps: Some(50 * 1024 * 1024),
                frozen: false,
                blocked: false,
                strict_keep_alive: true,
            },
        );
        let s = toml::to_string_pretty(&cfg).expect("toml serialize");
        let parsed: CellularCurseConfig = toml::from_str(&s).expect("toml parse");
        assert_eq!(parsed.proxy.transparent_port, 10800);
        assert_eq!(parsed.ttl.clients_ttl, 64);
        assert!(!parsed.ipv6.force_block_ipv6_override);
        assert!(parsed.ipv6.nat64_safety_guard);
    }

    #[test]
    fn nat64_guard_and_override_behave_as_expected() {
        let mut cfg = CellularCurseConfig::default();
        cfg.ipv6.iphone_ipv6_enabled = false;
        cfg.ipv6.nat64_safety_guard = true;
        cfg.ipv6.force_block_ipv6_override = false;
        assert!(!cfg.effective_block_iphone_ipv6(true));
        assert!(cfg.nat64_guard_holding_iphone_ipv6(true));
        assert!(cfg.effective_block_iphone_ipv6(false));

        cfg.ipv6.force_block_ipv6_override = true;
        assert!(cfg.effective_block_iphone_ipv6(true));
        assert!(!cfg.nat64_guard_holding_iphone_ipv6(true));
    }

    #[test]
    fn presets_apply_cleanly_preserve_adblock_and_router_and_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("cc-preset-rt-{}.toml", std::process::id()));
        for name in ["balanced", "stealth_antidpi", "ipv4_lockdown", "low_latency_gaming", "hotspot_shield"] {
            let mut cfg = CellularCurseConfig::default();
            assert!(cfg.adblock.enabled);
            assert!(cfg.apply_preset(name).is_ok());
            assert_eq!(cfg.active_preset, name);
            assert!(cfg.adblock.enabled, "preset {name} must never silently disable adblock");
            assert!(cfg.utun.hotspot_router_enabled, "preset {name} must keep hotspot router enabled");
            match name {
                "balanced" => {
                    assert!(!cfg.obfuscation.enabled);
                    assert!(cfg.ipv6.iphone_ipv6_enabled);
                    assert!(!cfg.proxy.block_quic_udp443);
                }
                "stealth_antidpi" => {
                    assert!(cfg.obfuscation.enabled);
                    assert_eq!(cfg.antidpi.mode, AntiDpiMode::TlsMultiSplit);
                    assert!(cfg.proxy.block_quic_udp443);
                    assert!(cfg.dns.block_hardcoded_doh);
                }
                "ipv4_lockdown" => {
                    assert!(!cfg.ipv6.iphone_ipv6_enabled);
                    assert!(!cfg.ipv6.clients_ipv6_enabled);
                    assert!(cfg.ipv6.strip_aaaa_globally);
                    assert!(cfg.proxy.block_quic_udp443);
                }
                "low_latency_gaming" => {
                    assert!(!cfg.obfuscation.enabled);
                    assert_eq!(cfg.antidpi.split_delay_ms, 0);
                    assert!(cfg.performance.tcp_nodelay);
                    assert!(cfg.performance.priority_qos);
                }
                "hotspot_shield" => {
                    assert!(cfg.proxy.client_isolation);
                    assert!(cfg.proxy.block_metered_updates);
                    assert!(!cfg.ipv6.clients_ipv6_enabled);
                    assert!(cfg.ttl.custom_clients_ttl_enabled);
                }
                _ => {}
            }
            cfg.save(&tmp).expect("save preset config");
            let loaded = CellularCurseConfig::load_or_default(&tmp);
            assert_eq!(loaded.active_preset, name);
            assert_eq!(loaded.obfuscation.enabled, cfg.obfuscation.enabled);
            assert_eq!(loaded.ipv6.strip_aaaa_globally, cfg.ipv6.strip_aaaa_globally);
            assert_eq!(loaded.proxy.block_quic_udp443, cfg.proxy.block_quic_udp443);
            assert_eq!(loaded.adblock.enabled, true);
        }
        let _ = fs::remove_file(&tmp);
        let mut cfg = CellularCurseConfig::default();
        assert!(cfg.apply_preset("nonexistent").is_err());
    }

    #[test]
    fn all_dashboard_settings_roundtrip_save_and_reload_identically() {
        let mut c = CellularCurseConfig::default();
        c.proxy.client_isolation = true;
        c.obfuscation.enabled = true;
        c.obfuscation.profile = crate::obfuscation::ObfuscationProfile::StealthTls;
        c.obfuscation.randomize_http_headers = true;
        c.ttl.custom_iphone_ttl_enabled = true;
        c.ttl.iphone_ttl = 65;
        c.ttl.custom_clients_ttl_enabled = true;
        c.ttl.clients_ttl = 65;
        c.ttl.split_ttl_enabled = true;
        c.ttl.split_ttl_first_packet = 66;
        c.ipv6.strip_aaaa_globally = true;
        c.dns.block_hardcoded_doh = true;
        c.dns.dot_primary = "94.140.14.14:853".to_string();
        c.dns.dot_sni = "dns.adguard-dns.com".to_string();
        c.ui.allow_lan_dashboard = true;
        c.ui.lan_password = "secret".to_string();

        let tmp = std::env::temp_dir().join(format!("cc-roundtrip-{}.toml", std::process::id()));
        c.save(&tmp).expect("save config");
        let loaded = CellularCurseConfig::load_or_default(&tmp);
        let _ = fs::remove_file(&tmp);

        assert_eq!(loaded.proxy.client_isolation, true);
        assert_eq!(loaded.obfuscation.enabled, true);
        assert_eq!(loaded.obfuscation.profile, crate::obfuscation::ObfuscationProfile::StealthTls);
        assert_eq!(loaded.obfuscation.randomize_http_headers, true);
        assert_eq!(loaded.ttl.custom_iphone_ttl_enabled, true);
        assert_eq!(loaded.ttl.iphone_ttl, 65);
        assert_eq!(loaded.ttl.custom_clients_ttl_enabled, true);
        assert_eq!(loaded.ttl.clients_ttl, 65);
        assert_eq!(loaded.ttl.split_ttl_enabled, true);
        assert_eq!(loaded.ttl.split_ttl_first_packet, 66);
        assert_eq!(loaded.ipv6.strip_aaaa_globally, true);
        assert_eq!(loaded.dns.block_hardcoded_doh, true);
        assert_eq!(loaded.dns.dot_primary, "94.140.14.14:853");
        assert_eq!(loaded.dns.dot_sni, "dns.adguard-dns.com");
        assert_eq!(loaded.ui.allow_lan_dashboard, true);
        assert_eq!(loaded.ui.lan_password, "secret");
        assert_eq!(loaded.adblock.enabled, true);
    }

    #[test]
    fn adblock_defaults_on_when_key_missing_from_existing_config_toml() {
        let legacy_toml = r#"
safe_standby = false
[dns]
enabled = true
dot_primary = "94.140.14.14:853"
"#;
        let parsed: CellularCurseConfig = toml::from_str(legacy_toml).expect("parse legacy toml");
        assert!(parsed.adblock.enabled, "adblock must default ON when missing from config.toml");
        assert_eq!(parsed.adblock.auto_update_hours, 24);
    }


    #[test]
    fn smoltcp_toggles_default_persist_and_survive_presets() {
        // 1. Old TOML without the new keys loads defaults (hotspot=true, utun=false)
        let old_toml = r#"
[utun]
enabled = true
hotspot_router_enabled = true
"#;
        let parsed: CellularCurseConfig = toml::from_str(old_toml).expect("parse old toml");
        assert!(parsed.utun.hotspot_smoltcp_enabled);
        assert!(!parsed.utun.utun_smoltcp_enabled);

        // 2. User-set values survive save/reload AND apply_preset without being overwritten
        let tmp = std::env::temp_dir().join(format!("cc-smoltcp-persist-{}.toml", std::process::id()));
        let mut cfg = CellularCurseConfig::default();
        cfg.utun.hotspot_smoltcp_enabled = false;
        cfg.utun.utun_smoltcp_enabled = true;
        cfg.save(&tmp).expect("save custom engine toggles");

        let mut loaded = CellularCurseConfig::load_or_default(&tmp);
        assert!(!loaded.utun.hotspot_smoltcp_enabled);
        assert!(loaded.utun.utun_smoltcp_enabled);

        for preset in ["balanced", "stealth_antidpi", "ipv4_lockdown", "low_latency_gaming", "hotspot_shield"] {
            loaded.apply_preset(preset).expect("apply preset");
            assert!(!loaded.utun.hotspot_smoltcp_enabled, "preset {preset} must not clobber hotspot_smoltcp_enabled");
            assert!(loaded.utun.utun_smoltcp_enabled, "preset {preset} must not clobber utun_smoltcp_enabled");
        }
        let _ = fs::remove_file(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn save_falls_back_to_inplace_when_temp_creation_blocked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cc-save-fb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_file = dir.join("config.toml");

        let mut c1 = CellularCurseConfig::default();
        c1.utun.hotspot_smoltcp_enabled = true;
        c1.save(&cfg_file).expect("initial save");

        // Make parent dir read+exec only (0555) while config.toml remains writable (0644)
        // — blocks temp-file creation in dir, forcing in-place write+set_len+fsync fallback.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let mut c2 = CellularCurseConfig::default();
        c2.utun.hotspot_smoltcp_enabled = false;
        c2.utun.utun_smoltcp_enabled = true;
        let res = c2.save(&cfg_file);
        // Restore perms before assertions so cleanup always succeeds
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
        res.expect("in-place fallback save must succeed");

        let loaded = CellularCurseConfig::load_or_default(&cfg_file);
        assert!(!loaded.utun.hotspot_smoltcp_enabled);
        assert!(loaded.utun.utun_smoltcp_enabled);
        let _ = fs::remove_dir_all(&dir);
    }
}

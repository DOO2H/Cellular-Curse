
fn de_u64_loose<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = u64;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("number or numeric string") }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<u64, E> { Ok(v) }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u64, E> { Ok(v.max(0) as u64) }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<u64, E> { Ok(v.max(0.0) as u64) }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u64, E> { Ok(v.trim().parse::<f64>().unwrap_or(0.0).max(0.0) as u64) }
        fn visit_unit<E: serde::de::Error>(self) -> Result<u64, E> { Ok(0) }
        fn visit_none<E: serde::de::Error>(self) -> Result<u64, E> { Ok(0) }
    }
    d.deserialize_any(V)
}
fn de_u32_loose<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    Ok(de_u64_loose(d)? as u32)
}
use std::time::Instant;
mod dashboard;

use cellular_curse_core::adblock;
use cellular_curse_core::antidpi::{
    parse_http_host, parse_tls_client_hello_sni, plan_antidpi_segments, tls_record_expected_len,
};
use cellular_curse_core::config::{
    default_config_path, AntiDpiConfig, DevicePolicy, HostRule, CellularCurseConfig, TtlConfig,
    MAX_THROTTLE_BPS, MIN_THROTTLE_BPS,
};
use cellular_curse_core::darwin::{self, CapabilityReport};
use cellular_curse_core::dns;
use cellular_curse_core::geoip::GeoDb;
use cellular_curse_core::obfuscation::{self, ObfuscationConfig, ObfuscationProfile};
use cellular_curse_core::pf;
use cellular_curse_core::shaper::{sample_jitter_ms, FastRng, TokenBucket};
use cellular_curse_core::speedtest;
use cellular_curse_core::state::{
    now_unix_secs, GatewayStatus, Ipv6EnforcementStatus, RuntimeState, UtunStatus,
};
use cellular_curse_core::utun::{self, UtunFingerprint, UtunHandle};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpSocket, TcpStream};
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};

struct AppContext {
    config_path: PathBuf,
    config: RwLock<CellularCurseConfig>,
    state: RwLock<RuntimeState>,
    geo: GeoDb,
    caps: RwLock<CapabilityReport>,
    utun_handle: tokio::sync::Mutex<Option<UtunHandle>>,
}

fn is_already_logged_conn_err(e: &str) -> bool {
    e.starts_with("blocked by")
        || e.starts_with("blocked metered")
        || e.starts_with("blocked hardcoded")
        || e.starts_with("upstream connect")
        || e.starts_with("dns lookup")
        || e.starts_with("dns blocked by upstream")
        || e.starts_with("IPv6 blocked")
        || e.starts_with("no addresses resolved")
}

fn fmt_rate_ar(bps: Option<u64>) -> String {
    match bps {
        None => "بلا حد".to_string(),
        Some(v) if v >= 1_048_576 => format!("{:.2} MB/s", v as f64 / 1_048_576.0),
        Some(v) if v >= 1024 => format!("{:.1} KB/s", v as f64 / 1024.0),
        Some(v) => format!("{v} B/s"),
    }
}

fn parse_config_path() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if args[i] == "--config" {
            if let Some(p) = args.get(i + 1) {
                return PathBuf::from(p);
            }
        }
    }
    default_config_path()
}

fn build_ipv6_enforcement_status(
    cfg: &CellularCurseConfig,
    caps: &CapabilityReport,
    pf_ok: bool,
    pf_active_anchor: &str,
    uplink_nd6_disabled: bool,
    hotspot_nd6_disabled: bool,
) -> Ipv6EnforcementStatus {
    let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
    let uplink = resolve_uplink_name(cfg, caps).to_string();
    let hotspot = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100".to_string()
    } else {
        cfg.proxy.hotspot_interface.trim().to_string()
    };
    let iphone_blocked = cfg.effective_block_iphone_ipv6(nat64);
    let clients_blocked = cfg.effective_block_clients_ipv6();
    let nat64_holding = cfg.nat64_guard_holding_iphone_ipv6(nat64);
    let uplink_v6 = if uplink.is_empty() {
        Vec::new()
    } else {
        darwin::interface_global_ipv6_addrs(&uplink)
    };
    let hotspot_v6 = darwin::interface_global_ipv6_addrs(&hotspot);

    let summary_ar = if cfg.safe_standby {
        "وضع الاستعداد الآمن (Safe-Standby): حظر IPv6 غير مفعّل.".to_string()
    } else if nat64_holding {
        "تم إبقاء IPv6 للآيفون مفعّلاً تلقائياً لحماية شبكة NAT64 (فعّل خيار التجاوز الإجباري لكسره).".to_string()
    } else if iphone_blocked && clients_blocked {
        format!(
            "إغلاق IPv6 كامل نشط للآيفون والعملاء (PF: {} | ND6 uplink: {} | ND6 hotspot: {}).",
            if pf_ok { pf_active_anchor } else { "غير محمّل" },
            if uplink_nd6_disabled { "معطّل" } else { "مفعّل" },
            if hotspot_nd6_disabled { "معطّل" } else { "مفعّل" },
        )
    } else if iphone_blocked {
        "حظر IPv6 نشط على الآيفون فقط (العملاء مسموح لهم بـ IPv6).".to_string()
    } else if clients_blocked {
        "حظر IPv6 نشط على عملاء نقطة الاتصال (Hotspot) فقط.".to_string()
    } else if cfg.ipv6.strip_aaaa_globally {
        "حذف سجلات AAAA عالمياً مفعّل (تفضيل IPv4 عبر DNS).".to_string()
    } else {
        "IPv6 مسموح حالياً للآيفون والعملاء.".to_string()
    };

    Ipv6EnforcementStatus {
        iphone_blocked_effective: iphone_blocked,
        clients_blocked_effective: clients_blocked,
        nat64_guard_holding: nat64_holding,
        force_override_active: cfg.ipv6.force_block_ipv6_override,
        pf_anchor_loaded: !cfg.safe_standby && pf_ok,
        pf_active_anchor: pf_active_anchor.to_string(),
        uplink_iface: uplink,
        uplink_nd6_disabled,
        hotspot_iface: hotspot,
        hotspot_nd6_disabled,
        uplink_global_v6_addrs: uplink_v6,
        hotspot_global_v6_addrs: hotspot_v6,
        summary_ar,
    }
}

fn update_pf_and_uplink_gateways(
    st: &mut RuntimeState,
    cfg: &CellularCurseConfig,
    caps: &CapabilityReport,
    pf_ok: bool,
    pf_active_anchor: &str,
    pf_msg: &str,
    uplink_nd6_disabled: bool,
    hotspot_nd6_disabled: bool,
) {
    let uplink = resolve_uplink_name(cfg, caps).to_string();
    st.set_gateway(GatewayStatus {
        id: "uplink".to_string(),
        name: "بوابة الإنترنت (Uplink)".to_string(),
        bind_addr: uplink.clone(),
        protocol: if caps.nat64_v6_found && !caps.nat64_v4_found {
            "NAT64/IPv6".to_string()
        } else {
            "IPv4/IPv6".to_string()
        },
        active: !uplink.is_empty(),
        detail: format!(
            "واجهة {} | Hotspot: {} | SC: {}/{}",
            uplink,
            cfg.proxy.hotspot_interface,
            if caps.sc_ok { "OK" } else { "NO" },
            if caps.sc_write_ok { "W" } else { "RO" }
        ),
        connections_served: 0,
    });
    let anchor_label = if pf_active_anchor.is_empty() {
        pf::PF_APPLE_ANCHOR_NAME
    } else {
        pf_active_anchor
    };
    st.set_gateway(GatewayStatus {
        id: "pf".to_string(),
        name: "جدار PF وإعادة التوجيه".to_string(),
        bind_addr: format!("anchor:{} ({})", anchor_label, cfg.proxy.hotspot_interface),
        protocol: "PF/NAT".to_string(),
        active: !cfg.safe_standby && pf_ok,
        detail: pf_msg.to_string(),
        connections_served: 0,
    });
    st.ipv6_status = build_ipv6_enforcement_status(
        cfg,
        caps,
        pf_ok,
        pf_active_anchor,
        uplink_nd6_disabled,
        hotspot_nd6_disabled,
    );
}

#[tokio::main]
async fn main() {
    let jetsam_rc = darwin::raise_jetsam_limit();
    let start_rss_kb = darwin::process_rss_kb();
    println!("[cellular-curse] startup pid={} jetsam_rc={} rss_mb={:.2}", std::process::id(), jetsam_rc, start_rss_kb as f64 / 1024.0);
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            let rss_kb = darwin::process_rss_kb();
            println!("[cellular-curse] heartbeat pid={} rss_mb={:.2}", std::process::id(), rss_kb as f64 / 1024.0);
        }
    });
    dns::init_tls_provider();
    let config_path = parse_config_path();
    println!("[cellular-curse] config_path={}", config_path.display());
    let cfg = CellularCurseConfig::load_or_default(&config_path);
    if !config_path.exists() {
        if let Err(e) = cfg.save(&config_path) {
            eprintln!("[cellular-curse] initial config save failed ({}): {e}", config_path.display());
        }
    }
    adblock::init_global_adblock(&cfg);
    cellular_curse_core::local_cdn::update_policy(&cfg);
    cellular_curse_core::game_servers::apply_config(&cfg);
    cellular_curse_core::tcp_stack::set_low_latency_while_downloading(cfg.utun.low_latency_while_downloading);

    let caps = darwin::probe_capabilities();
    if cfg.performance.anti_lockscreen_throttle {
        let _ = darwin::keep_awake_set(true);
    }

    // Dead-man's switch recovery: if a previous crash left net.inet.ip.forwarding=0, restore =1 immediately
    let recovered_fwd = utun::recover_forwarding_if_dirty();

    let mut initial_state = RuntimeState::new();
    initial_state.device_policies = cfg.device_policies.clone();
    if recovered_fwd {
        initial_state.push_log(
            "warn",
            "utun",
            "forwarding-recovery",
            "تمت استعادة net.inet.ip.forwarding=1 تلقائياً بعد إغلاق غير متوقع",
            "تم العثور على ملف حالة راوتر الهوتسبوت من تشغيل سابق فتمت إعادة تفعيل التوجيه النواتي فوراً (fail-open).",
        );
    }
    initial_state.push_log(
        "info",
        "system",
        "daemon",
        "بدء تشغيل محرك Cellular Curse",
        format!(
            "الإصدار {} | الجهاز: {} | منفذ الإنترنت المكتشف: {} | سياسات الأجهزة المحفوظة: {}",
            env!("CARGO_PKG_VERSION"),
            caps.hw_machine,
            caps.detected_uplink,
            cfg.device_policies.len()
        ),
    );

    let ctx = Arc::new(AppContext {
        config_path,
        config: RwLock::new(cfg.clone()),
        state: RwLock::new(initial_state),
        geo: GeoDb::new(),
        caps: RwLock::new(caps.clone()),
        utun_handle: tokio::sync::Mutex::new(None),
    });
    {
        let ab_ctx = Arc::clone(&ctx);
        tokio::spawn(async {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                adblock::global_adblock().flush_stats_to_disk(false);
            }
        });
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(8)).await;
            loop {
                let cfg_snap = ab_ctx.config.read().await.clone();
                if cfg_snap.adblock.enabled {
                    match adblock::global_adblock().update_lists(&cfg_snap, false).await {
                        Ok(total) => {
                            let s = adblock::snapshot_global(0);
                            println!(
                                "[cellular-curse] adblock lists synced: {} deduped domains ({} KB)",
                                total, s.estimated_memory_kb
                            );
                        }
                        Err(e) => {
                            eprintln!("[cellular-curse] adblock sync skipped/error: {e}");
                        }
                    }
                }
                let hours = cfg_snap.adblock.auto_update_hours.clamp(1, 168);
                tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
            }
        });
    }

    {
        let rt = apply_darwin_runtime_state(&cfg, &caps);
        if !cfg.safe_standby {
            let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
            let res = pf::apply_pf_anchor(&cfg, nat64, false);
            let combined = if rt.note.is_empty() {
                res.message.clone()
            } else {
                format!("{} | {}", res.message, rt.note)
            };
            let mut st = ctx.state.write().await;
            st.last_pf_message = combined.clone();
            update_pf_and_uplink_gateways(
                &mut st,
                &cfg,
                &caps,
                res.applied,
                &res.active_anchor,
                &combined,
                rt.uplink_nd6_disabled,
                rt.hotspot_nd6_disabled,
            );
            let pf_optional = !res.applied && res.pfctl_path.is_empty() && cfg.utun.enabled;
            st.push_log(
                if res.applied || pf_optional { "info" } else { "warn" },
                "pf",
                "pf/anchor",
                if res.applied {
                    "تم تطبيق قواعد PF بنجاح"
                } else if pf_optional {
                    "يعمل المحرك بنفق utun الخالص (بدون الحاجة لـ pfctl)"
                } else {
                    "تعذر تطبيق قواعد PF بالكامل"
                },
                combined,
            );
        } else {
            let msg = if rt.note.is_empty() {
                "وضع الاستعداد الآمن (Safe-Standby) مفعل.".to_string()
            } else {
                rt.note
            };
            let mut st = ctx.state.write().await;
            st.last_pf_message = msg.clone();
            update_pf_and_uplink_gateways(
                &mut st,
                &cfg,
                &caps,
                false,
                "",
                &msg,
                rt.uplink_nd6_disabled,
                rt.hotspot_nd6_disabled,
            );
            st.push_log("info", "pf", "pf/anchor", "وضع Safe-Standby مفعل", msg);
        }
    }

    // Reconcile Pure Rust utun tunnel at startup + periodic metrics sync
    reconcile_utun(&ctx, &cfg, &caps).await;
    {
        let ctx_utun = Arc::clone(&ctx);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(2)).await;
                let maybe_status = {
                    let guard = ctx_utun.utun_handle.lock().await;
                    guard.as_ref().map(|h| h.status())
                };
                if let Some(us) = maybe_status {
                    let mut st = ctx_utun.state.write().await;
                    st.utun_status = us.clone();
                    st.set_gateway(GatewayStatus {
                        id: "utun".to_string(),
                        name: "نفق النواة utun (Pure Rust)".to_string(),
                        bind_addr: format!("{} ({})", us.ifname, us.tunnel_ip),
                        protocol: format!("L3/MTU {}", us.mtu),
                        active: us.active,
                        detail: format!(
                            "Uplink: {} | RX: {} pkt | TX: {} pkt | DNS: {} | TCP: {} | UDP: {} | Hotspot Router: {} (عملاء: {}, HS RX/TX: {}/{})",
                            us.uplink_iface, us.packets_rx, us.packets_tx, us.dns_intercepted, us.tcp_sessions, us.udp_sessions,
                            if us.hotspot_router_active { "نشط" } else { "متوقف" },
                            us.hotspot_clients_learned, us.hotspot_packets_rx, us.hotspot_packets_tx
                        ),
                        connections_served: us.packets_rx,
                    });
                }
            }
        });
    }

    // Periodic Darwin network capability, NAT64 & Hotspot (bridge100) Watchdog (8s interval)
    {
        let ctx_caps = Arc::clone(&ctx);
        tokio::spawn(async move {
            let mut prev_bridge_cidr = darwin::interface_ipv4_cidr("bridge100")
                .map(|(gw, cidr)| format!("{gw}|{cidr}"))
                .unwrap_or_default();
            loop {
                sleep(Duration::from_secs(8)).await;
                let fresh = tokio::task::spawn_blocking(darwin::probe_capabilities)
                    .await
                    .ok();
                if let Some(new_caps) = fresh {
                    let (prev_nat64, prev_uplink, prev_bridge) = {
                        let c = ctx_caps.caps.read().await;
                        (
                            c.nat64_v6_found && !c.nat64_v4_found,
                            c.detected_uplink.clone(),
                            c.has_bridge100,
                        )
                    };
                    let cfg_now = ctx_caps.config.read().await.clone();
                    let hs_if = if cfg_now.proxy.hotspot_interface.trim().is_empty() {
                        "bridge100".to_string()
                    } else {
                        cfg_now.proxy.hotspot_interface.trim().to_string()
                    };
                    let cur_bridge_cidr = darwin::interface_ipv4_cidr(&hs_if)
                        .map(|(gw, cidr)| format!("{gw}|{cidr}"))
                        .unwrap_or_default();

                    let new_nat64 = new_caps.nat64_v6_found && !new_caps.nat64_v4_found;
                    let uplink_changed = new_caps.detected_uplink != prev_uplink;
                    let bridge_changed = new_caps.has_bridge100 != prev_bridge
                        || cur_bridge_cidr != prev_bridge_cidr;
                    prev_bridge_cidr = cur_bridge_cidr.clone();
                    *ctx_caps.caps.write().await = new_caps.clone();

                    // Re-apply ND6 safety guard & utun/BPF Hotspot bridge on network or bridge100 changes
                    if (new_nat64 && !prev_nat64) || uplink_changed || bridge_changed {
                        let rt = apply_darwin_runtime_state(&cfg_now, &new_caps);
                        if bridge_changed {
                            let mut st = ctx_caps.state.write().await;
                            let detail = if new_caps.has_bridge100 {
                                format!(
                                    "واجهة {} نشطة ({}) — {}",
                                    hs_if,
                                    if cur_bridge_cidr.is_empty() { "جارٍ التهيئة" } else { &cur_bridge_cidr },
                                    rt.note
                                )
                            } else {
                                format!("توقفت نقطة الاتصال ({hs_if}) — تم تحديث حالة المسارات بأمان.")
                            };
                            st.push_log(
                                "info",
                                "hotspot",
                                &hs_if,
                                if new_caps.has_bridge100 {
                                    "اكتشاف تفعيل نقطة الاتصال (Hotspot Watchdog)"
                                } else {
                                    "تغير حالة نقطة الاتصال (Hotspot Watchdog)"
                                },
                                detail,
                            );
                        }
                        if (uplink_changed || bridge_changed) && cfg_now.utun.enabled && !cfg_now.safe_standby {
                            reconcile_utun(&ctx_caps, &cfg_now, &new_caps).await;
                        }
                    }
                }
            }
        });
    }

    // Dead-Man's Switch watchdog
    {
        let ctx_dm = Arc::clone(&ctx);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(1)).await;
                let should_revert = {
                    let st = ctx_dm.state.read().await;
                    st.deadman_deadline_unix
                        .map(|dl| now_unix_secs() >= dl)
                        .unwrap_or(false)
                };
                if should_revert {
                    let prev_cfg = {
                        let mut st = ctx_dm.state.write().await;
                        st.deadman_deadline_unix = None;
                        st.previous_safe_config.take()
                    };
                    if let Some(prev) = prev_cfg {
                        *ctx_dm.config.write().await = prev.clone();
                        let _ = prev.save(&ctx_dm.config_path);
                        let _ =
                            darwin::keep_awake_set(prev.performance.anti_lockscreen_throttle);
                        let c = ctx_dm.caps.read().await.clone();
                        let _ = dns::flush_dns_cache();
                        let rt = apply_darwin_runtime_state(&prev, &c);
                        reconcile_utun(&ctx_dm, &prev, &c).await;
                        let (pf_ok, pf_anchor, msg) = if prev.safe_standby {
                            (false, String::new(), pf::flush_pf_anchor())
                        } else {
                            let nat64 = c.nat64_v6_found && !c.nat64_v4_found;
                            let r = pf::apply_pf_anchor(&prev, nat64, false);
                            (r.applied, r.active_anchor, r.message)
                        };
                        let full = if rt.note.is_empty() {
                            format!("تم التراجع التلقائي (Dead-Man's Switch): {msg}")
                        } else {
                            format!("تم التراجع التلقائي (Dead-Man's Switch): {msg} | {}", rt.note)
                        };
                        let mut st = ctx_dm.state.write().await;
                        st.device_policies = prev.device_policies.clone();
                        st.last_pf_message = full.clone();
                        update_pf_and_uplink_gateways(
                            &mut st,
                            &prev,
                            &c,
                            pf_ok,
                            &pf_anchor,
                            &full,
                            rt.uplink_nd6_disabled,
                            rt.hotspot_nd6_disabled,
                        );
                        st.push_log(
                            "warn",
                            "system",
                            "deadman",
                            "تم التراجع التلقائي عبر Dead-Man Switch",
                            full,
                        );
                    }
                }
            }
        });
    }

    // Smart DNS server
    {
        let dns_port = cfg.dns.listen_port;
        let dns_bind = format!("0.0.0.0:{dns_port}");
        let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
        let ctx_sync = Arc::clone(&ctx);
        let cfg_sync = Arc::clone(&cfg_arc);
        {
            let mut st = ctx.state.write().await;
            st.set_gateway(GatewayStatus {
                id: "dns".to_string(),
                name: "بوابة Smart DNS".to_string(),
                bind_addr: dns_bind.clone(),
                protocol: format!("{:?}", cfg.dns.upstream_mode).to_uppercase(),
                active: cfg.dns.enabled,
                detail: format!(
                    "DoT: {} | UDP: {}",
                    cfg.dns.dot_primary, cfg.dns.upstream_primary
                ),
                connections_served: 0,
            });
            st.push_log(
                "info",
                "dns",
                &format!("dns:{dns_port}"),
                "تشغيل خادم Smart DNS",
                format!("الاستماع على {dns_bind} (الوضع: {:?})", cfg.dns.upstream_mode),
            );
        }
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(2)).await;
                let latest = ctx_sync.config.read().await.clone();
                cellular_curse_core::local_cdn::update_policy(&latest);
                cellular_curse_core::game_servers::apply_config(&latest);
                cellular_curse_core::tcp_stack::set_low_latency_while_downloading(latest.utun.low_latency_while_downloading);
                *cfg_sync.write().await = latest;
            }
        });
        cellular_curse_core::local_cdn::start_discovery_task();
        let ctx_dns_err = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(e) = dns::run_smart_dns_server(dns_bind.clone(), cfg_arc).await {
                eprintln!("[cellular-curse-dns] {e}");
                let mut st = ctx_dns_err.state.write().await;
                st.set_gateway(GatewayStatus {
                    id: "dns".to_string(),
                    name: "بوابة Smart DNS".to_string(),
                    bind_addr: dns_bind,
                    protocol: "UDP/53".to_string(),
                    active: false,
                    detail: format!("توقف بخطأ: {e}"),
                    connections_served: 0,
                });
                st.push_log("error", "dns", &format!("dns:{dns_port}"), "خطأ في بوابة Smart DNS", e);
            }
        });
    }

    // Transparent TCP proxy listener
    {
        let ctx_t = Arc::clone(&ctx);
        let port = cfg.proxy.transparent_port;
        tokio::spawn(async move {
            let bind_str = format!("0.0.0.0:{port}");
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(listener) => {
                    {
                        let mut st = ctx_t.state.write().await;
                        st.set_gateway(GatewayStatus {
                            id: "transparent".to_string(),
                            name: "البروكسي الشفاف (PF Redirect)".to_string(),
                            bind_addr: bind_str.clone(),
                            protocol: "TCP/Transparent".to_string(),
                            active: true,
                            detail: "جاهز لاستقبال التحويل الإجباري من PF".to_string(),
                            connections_served: 0,
                        });
                        st.push_log(
                            "info",
                            "gateway",
                            &format!("transparent:{port}"),
                            "فتح بوابة البروكسي الشفاف",
                            format!("الاستماع النشط على {bind_str}"),
                        );
                    }
                    loop {
                        if let Ok((stream, peer)) = listener.accept().await {
                            let c = Arc::clone(&ctx_t);
                            tokio::spawn(async move {
                                c.state.write().await.inc_gateway_conns("transparent");
                                if let Err(e) = handle_transparent_client(c.clone(), stream, peer).await {
                                    if !is_already_logged_conn_err(&e) {
                                        c.state.write().await.push_log(
                                            "warn",
                                            "connection",
                                            &format!("transparent:{port}"),
                                            format!("تعذر تمرير اتصال شفاف من {}", peer.ip()),
                                            e,
                                        );
                                    }
                                }
                            });
                        }
                    }
                }
                Err(e) => {
                    let mut st = ctx_t.state.write().await;
                    st.set_gateway(GatewayStatus {
                        id: "transparent".to_string(),
                        name: "البروكسي الشفاف (PF Redirect)".to_string(),
                        bind_addr: bind_str,
                        protocol: "TCP/Transparent".to_string(),
                        active: false,
                        detail: format!("فشل الربط: {e}"),
                        connections_served: 0,
                    });
                    st.push_log(
                        "error",
                        "gateway",
                        &format!("transparent:{port}"),
                        "فشل فتح بوابة البروكسي الشفاف",
                        e.to_string(),
                    );
                }
            }
        });
    }

    // Hotspot Transparent SNI Proxy listeners on ports 443 and 80 (no pfctl / no manual client proxy needed)
    {
        let ctx_sni_boot = Arc::clone(&ctx);
        let mut sni_443_ok = false;
        let mut sni_80_ok = false;
        for (port, ok_flag) in [(443u16, &mut sni_443_ok), (80u16, &mut sni_80_ok)] {
            let bind_str = format!("0.0.0.0:{port}");
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(listener) => {
                    *ok_flag = true;
                    let c_accept = Arc::clone(&ctx_sni_boot);
                    tokio::spawn(async move {
                        loop {
                            if let Ok((stream, peer)) = listener.accept().await {
                                let c = Arc::clone(&c_accept);
                                tokio::spawn(async move {
                                    c.state.write().await.inc_gateway_conns("transparent");
                                    if let Err(e) = handle_transparent_client(c.clone(), stream, peer).await {
                                        if !is_already_logged_conn_err(&e) {
                                            c.state.write().await.push_log(
                                                "warn",
                                                "connection",
                                                &format!("hotspot-sni:{port}"),
                                                format!("تعذر تمرير اتصال Hotspot SNI من {}", peer.ip()),
                                                e,
                                            );
                                        }
                                    }
                                });
                            }
                        }
                    });
                }
                Err(e) => {
                    ctx_sni_boot.state.write().await.push_log(
                        "warn",
                        "hotspot",
                        &format!("hotspot-sni:{port}"),
                        format!("تعذر فتح منفذ SNI الشفاف {port}"),
                        format!("السبب ({bind_str}): {e} — يستمر التصفح عبر Smart DNS بدون انقطاع"),
                    );
                }
            }
        }
        utun::HOTSPOT_SNI_PORTS_READY.store(
            sni_443_ok && sni_80_ok,
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    // Explicit HTTP / HTTPS CONNECT proxy listener
    {
        let ctx_h = Arc::clone(&ctx);
        let port = cfg.proxy.http_proxy_port;
        tokio::spawn(async move {
            let bind_str = format!("0.0.0.0:{port}");
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(listener) => {
                    {
                        let mut st = ctx_h.state.write().await;
                        st.set_gateway(GatewayStatus {
                            id: "http".to_string(),
                            name: "بوابة HTTP / HTTPS CONNECT".to_string(),
                            bind_addr: bind_str.clone(),
                            protocol: "HTTP/CONNECT".to_string(),
                            active: true,
                            detail: "بوابة البروكسي الصريح للنظام والأجهزة".to_string(),
                            connections_served: 0,
                        });
                        st.push_log(
                            "info",
                            "gateway",
                            &format!("http:{port}"),
                            "فتح بوابة HTTP/HTTPS Proxy",
                            format!("الاستماع النشط على {bind_str}"),
                        );
                    }
                    loop {
                        if let Ok((stream, peer)) = listener.accept().await {
                            let c = Arc::clone(&ctx_h);
                            tokio::spawn(async move {
                                c.state.write().await.inc_gateway_conns("http");
                                if let Err(e) = handle_http_proxy_client(c.clone(), stream, peer).await {
                                    if !is_already_logged_conn_err(&e) {
                                        c.state.write().await.push_log(
                                            "warn",
                                            "connection",
                                            &format!("http:{port}"),
                                            format!("فشل/رفض اتصال HTTP من {}", peer.ip()),
                                            e,
                                        );
                                    }
                                }
                            });
                        }
                    }
                }
                Err(e) => {
                    let mut st = ctx_h.state.write().await;
                    st.set_gateway(GatewayStatus {
                        id: "http".to_string(),
                        name: "بوابة HTTP / HTTPS CONNECT".to_string(),
                        bind_addr: bind_str,
                        protocol: "HTTP/CONNECT".to_string(),
                        active: false,
                        detail: format!("فشل الربط: {e}"),
                        connections_served: 0,
                    });
                    st.push_log(
                        "error",
                        "gateway",
                        &format!("http:{port}"),
                        "فشل فتح بوابة HTTP Proxy",
                        e.to_string(),
                    );
                }
            }
        });
    }

    // SOCKS5 proxy listener
    {
        let ctx_s = Arc::clone(&ctx);
        let port = cfg.proxy.socks5_port;
        tokio::spawn(async move {
            let bind_str = format!("0.0.0.0:{port}");
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(listener) => {
                    {
                        let mut st = ctx_s.state.write().await;
                        st.set_gateway(GatewayStatus {
                            id: "socks5".to_string(),
                            name: "بوابة SOCKS5".to_string(),
                            bind_addr: bind_str.clone(),
                            protocol: "SOCKS5".to_string(),
                            active: true,
                            detail: "جاهز للاتصالات المباشرة وتطبيقات SOCKS5".to_string(),
                            connections_served: 0,
                        });
                        st.push_log(
                            "info",
                            "gateway",
                            &format!("socks5:{port}"),
                            "فتح بوابة SOCKS5",
                            format!("الاستماع النشط على {bind_str}"),
                        );
                    }
                    loop {
                        if let Ok((stream, peer)) = listener.accept().await {
                            let c = Arc::clone(&ctx_s);
                            tokio::spawn(async move {
                                c.state.write().await.inc_gateway_conns("socks5");
                                if let Err(e) = handle_socks5_client(c.clone(), stream, peer).await {
                                    if !is_already_logged_conn_err(&e) {
                                        c.state.write().await.push_log(
                                            "warn",
                                            "connection",
                                            &format!("socks5:{port}"),
                                            format!("فشل/رفض اتصال SOCKS5 من {}", peer.ip()),
                                            e,
                                        );
                                    }
                                }
                            });
                        }
                    }
                }
                Err(e) => {
                    let mut st = ctx_s.state.write().await;
                    st.set_gateway(GatewayStatus {
                        id: "socks5".to_string(),
                        name: "بوابة SOCKS5".to_string(),
                        bind_addr: bind_str,
                        protocol: "SOCKS5".to_string(),
                        active: false,
                        detail: format!("فشل الربط: {e}"),
                        connections_served: 0,
                    });
                    st.push_log(
                        "error",
                        "gateway",
                        &format!("socks5:{port}"),
                        "فشل فتح بوابة SOCKS5",
                        e.to_string(),
                    );
                }
            }
        });
    }

    // Local API & Web Dashboard listener
    {
        let ctx_api = Arc::clone(&ctx);
        let port = cfg.ui.api_port;
        let bind_fallback = cfg.ui.api_bind_addr.clone();
        tokio::spawn(async move {
            let listener = match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(l) => Ok((l, format!("0.0.0.0:{port}"))),
                Err(_) => TcpListener::bind((bind_fallback.as_str(), port))
                    .await
                    .map(|l| (l, format!("{bind_fallback}:{port}"))),
            };
            match listener {
                Ok((listener, bound)) => {
                    {
                        let mut st = ctx_api.state.write().await;
                        st.set_gateway(GatewayStatus {
                            id: "api".to_string(),
                            name: "لوحة التحكم وواجهة API".to_string(),
                            bind_addr: bound.clone(),
                            protocol: "HTTP/REST".to_string(),
                            active: true,
                            detail: "لوحة الويب وتطبيق Cellular Curse المحلي".to_string(),
                            connections_served: 0,
                        });
                        st.push_log(
                            "info",
                            "gateway",
                            &format!("api:{port}"),
                            "تشغيل لوحة التحكم وAPI",
                            format!("جاهز على http://127.0.0.1:{port}/ (الربط: {bound})"),
                        );
                    }
                    loop {
                        if let Ok((stream, peer)) = listener.accept().await {
                            let c = Arc::clone(&ctx_api);
                            tokio::spawn(async move {
                                c.state.write().await.inc_gateway_conns("api");
                                let _ = handle_api_client(c, stream, peer).await;
                            });
                        }
                    }
                }
                Err(e) => {
                    let mut st = ctx_api.state.write().await;
                    st.set_gateway(GatewayStatus {
                        id: "api".to_string(),
                        name: "لوحة التحكم وواجهة API".to_string(),
                        bind_addr: format!("{bind_fallback}:{port}"),
                        protocol: "HTTP/REST".to_string(),
                        active: false,
                        detail: format!("فشل الربط: {e}"),
                        connections_served: 0,
                    });
                    st.push_log(
                        "error",
                        "gateway",
                        &format!("api:{port}"),
                        "فشل تشغيل واجهة API",
                        e.to_string(),
                    );
                }
            }
        });
    }

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    let mut off_cfg = CellularCurseConfig::default();
    off_cfg.safe_standby = true;
    let exit_caps = ctx.caps.read().await.clone();
    reconcile_utun(&ctx, &off_cfg, &exit_caps).await;
    let _ = apply_darwin_runtime_state(&off_cfg, &exit_caps);
    let _ = pf::flush_pf_anchor();
    let _ = darwin::keep_awake_set(false);
}

async fn reconcile_utun(ctx: &Arc<AppContext>, cfg: &CellularCurseConfig, caps: &CapabilityReport) {
    let uplink = resolve_uplink_name(cfg, caps).to_string();
    let desired = UtunFingerprint::from_cfg(cfg, &uplink);
    let mut guard = ctx.utun_handle.lock().await;

    if !desired.enabled {
        if let Some(mut handle) = guard.take() {
            let old_if = handle.ifname.clone();
            handle.stop();
            let mut st = ctx.state.write().await;
            st.utun_status = UtunStatus::default();
            st.set_gateway(GatewayStatus {
                id: "utun".to_string(),
                name: "نفق النواة utun (Pure Rust)".to_string(),
                bind_addr: "متوقف".to_string(),
                protocol: "L3/utun".to_string(),
                active: false,
                detail: "النفق متوقف (يمكن تفعيله من تبويب المحرك)".to_string(),
                connections_served: 0,
            });
            st.push_log(
                "info",
                "utun",
                &old_if,
                "تم إيقاف نفق utun بنجاح",
                "تم إغلاق الواجهة واستعادة المسارات بأمان دون أثر متبقٍ.",
            );
        } else {
            let mut st = ctx.state.write().await;
            st.utun_status = UtunStatus::default();
            st.set_gateway(GatewayStatus {
                id: "utun".to_string(),
                name: "نفق النواة utun (Pure Rust)".to_string(),
                bind_addr: "متوقف".to_string(),
                protocol: "L3/utun".to_string(),
                active: false,
                detail: "النفق غير مفعّل حالياً".to_string(),
                connections_served: 0,
            });
        }
        return;
    }

    if let Some(existing) = guard.as_ref() {
        if existing.fingerprint == desired {
            let us = existing.status();
            ctx.state.write().await.utun_status = us;
            return;
        }
    }

    if let Some(mut old) = guard.take() {
        old.stop();
    }

    match utun::start_utun_tunnel(cfg, &uplink) {
        Ok(handle) => {
            let us = handle.status();
            let detail = format!(
                "واجهة {} | {} -> {} | MTU {} | Uplink: {}",
                us.ifname, us.tunnel_ip, us.peer_ip, us.mtu, us.uplink_iface
            );
            *guard = Some(handle);
            drop(guard);
            let mut st = ctx.state.write().await;
            st.utun_status = us.clone();
            st.set_gateway(GatewayStatus {
                id: "utun".to_string(),
                name: "نفق النواة utun (Pure Rust)".to_string(),
                bind_addr: format!("{} ({})", us.ifname, us.tunnel_ip),
                protocol: format!("L3/MTU {}", us.mtu),
                active: true,
                detail: detail.clone(),
                connections_served: 0,
            });
            st.push_log("info", "utun", &us.ifname, "تم تشغيل نفق utun (Pure Rust)", detail);
        }
        Err(err) => {
            drop(guard);
            let mut st = ctx.state.write().await;
            st.utun_status = UtunStatus {
                active: false,
                tunnel_ip: cfg.utun.tunnel_ip.clone(),
                peer_ip: cfg.utun.peer_ip.clone(),
                mtu: cfg.utun.mtu,
                uplink_iface: uplink,
                last_error: err.clone(),
                ..UtunStatus::default()
            };
            st.set_gateway(GatewayStatus {
                id: "utun".to_string(),
                name: "نفق النواة utun (Pure Rust)".to_string(),
                bind_addr: "فشل التفعيل".to_string(),
                protocol: "L3/utun".to_string(),
                active: false,
                detail: err.clone(),
                connections_served: 0,
            });
            st.push_log("error", "utun", "utun", "تعذر تشغيل نفق utun", err);
        }
    }
}

fn resolve_uplink_name<'a>(cfg: &'a CellularCurseConfig, caps: &'a CapabilityReport) -> &'a str {
    if cfg.proxy.uplink_interface == "auto" {
        caps.detected_uplink.as_str()
    } else {
        cfg.proxy.uplink_interface.as_str()
    }
}

struct DarwinRuntimeApply {
    note: String,
    uplink_nd6_disabled: bool,
    hotspot_nd6_disabled: bool,
}

fn apply_darwin_runtime_state(cfg: &CellularCurseConfig, caps: &CapabilityReport) -> DarwinRuntimeApply {
    let mut notes = Vec::new();
    let uplink = resolve_uplink_name(cfg, caps);
    let hotspot = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100"
    } else {
        cfg.proxy.hotspot_interface.trim()
    };
    let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
    let mut uplink_nd6_disabled = false;
    let mut hotspot_nd6_disabled = false;

    let disable_uplink_v6 = cfg.effective_block_iphone_ipv6(nat64);
    if !uplink.is_empty() && uplink != "lo0" {
        match darwin::set_iface_ipv6_disabled(uplink, disable_uplink_v6) {
            Ok(()) if disable_uplink_v6 => {
                uplink_nd6_disabled = true;
                notes.push(format!("ND6({uplink}): IPv6 OFF"));
            }
            Ok(()) => {}
            Err(e) if disable_uplink_v6 => notes.push(format!("ND6({uplink}) err={e}")),
            Err(_) => {}
        }
        // On iOS cellular, secondary pdp_ip interfaces may also carry IPv6
        if disable_uplink_v6 && uplink.starts_with("pdp_ip") {
            for iface in darwin::list_interfaces() {
                if iface.name.starts_with("pdp_ip") && iface.name != uplink && (iface.family == "v6" || iface.family == "inet6") {
                    let _ = darwin::set_iface_ipv6_disabled(&iface.name, true);
                }
            }
        }
    }

    let disable_hotspot_v6 = cfg.effective_block_clients_ipv6();
    if !hotspot.is_empty() && hotspot != "lo0" && hotspot != uplink {
        match darwin::set_iface_ipv6_disabled(hotspot, disable_hotspot_v6) {
            Ok(()) if disable_hotspot_v6 => {
                hotspot_nd6_disabled = true;
                notes.push(format!("ND6({hotspot}): IPv6 OFF"));
            }
            Ok(()) => {}
            Err(e) if disable_hotspot_v6 => notes.push(format!("ND6({hotspot}) err={e}")),
            Err(_) => {}
        }
    }

    if cfg.nat64_guard_holding_iphone_ipv6(nat64) {
        notes.push("NAT64 Guard نشط (يُبقي IPv6 للآيفون)".to_string());
    }

    let sc_enable = !cfg.safe_standby && cfg.proxy.system_proxy_enabled;
    let pac_url = format!("http://127.0.0.1:{}/pac", cfg.ui.api_port);
    let pac_opt = if sc_enable {
        Some(pac_url.as_str())
    } else {
        None
    };
    let dns_opt: Option<&str> = None;
    match darwin::sc_apply_system_proxy(
        sc_enable,
        "127.0.0.1",
        cfg.proxy.http_proxy_port,
        0,
        pac_opt,
        dns_opt,
    ) {
        Ok(cnt) if sc_enable => notes.push(format!("SCProxy: on ({cnt})")),
        Err(e) if sc_enable => notes.push(format!("SCProxy err={e}")),
        _ => {}
    }

    DarwinRuntimeApply {
        note: notes.join(" | "),
        uplink_nd6_disabled,
        hotspot_nd6_disabled,
    }
}

fn build_pac_script(cfg: &CellularCurseConfig, proxy_host: &str) -> String {
    let mut bypass_checks = String::new();
    for d in [
        "dns.adguard-dns.com",
        "dns.adguard.com",
        "dns.google",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "nextdns.io",
    ] {
        bypass_checks.push_str(&format!(
            "  if (dnsDomainIs(host, \"{d}\") || shExpMatch(host, \"*.{d}\")) return \"DIRECT\";\n"
        ));
    }
    for d in &cfg.bypass_domains {
        let clean = d.replace('\\', "").replace('"', "");
        if !clean.is_empty() {
            bypass_checks.push_str(&format!(
                "  if (dnsDomainIs(host, \"{clean}\") || shExpMatch(host, \"*.{clean}\")) return \"DIRECT\";\n"
            ));
        }
    }
    let clean_proxy_host = if proxy_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        proxy_host.trim()
    };
    format!(
        "function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host) || host === \"localhost\" || shExpMatch(host, \"*.local\") || shExpMatch(host, \"127.*\") || shExpMatch(host, \"172.20.10.*\")) return \"DIRECT\";\n{bypass_checks}  return \"PROXY {clean_proxy_host}:{}; DIRECT\";\n}}\n",
        cfg.proxy.http_proxy_port
    )
}

/// Completes reading a fragmented TLS ClientHello (e.g. iOS 26+ X25519MLKEM768 PQC)
/// within a short timeout so SNI extraction and TLS record splitting see the full record.
async fn complete_tls_client_hello<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) {
    let Some(expected) = tls_record_expected_len(buf) else {
        return;
    };
    let target = expected.min(max_len);
    let mut tmp = [0u8; 4096];
    while buf.len() < target {
        let want = (target - buf.len()).min(tmp.len());
        match tokio::time::timeout(Duration::from_millis(250), reader.read(&mut tmp[..want])).await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(m)) => buf.extend_from_slice(&tmp[..m]),
        }
    }
}

/// Unified v5 initial-packet pipeline:
/// Chains HTTP Host obfuscation -> Anti-DPI (TLS Record Split / Multi-Split / HTTP Split)
/// -> Obfuscation randomized TCP chunking + jitter -> Split-TTL / Fake-TTL on chunk #0.
#[allow(clippy::too_many_arguments)]
async fn write_initial_pipeline<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    raw_fd: Option<i32>,
    is_v6: bool,
    normal_ttl: u8,
    payload: &[u8],
    obf: &ObfuscationConfig,
    antidpi: &AntiDpiConfig,
    ttl_cfg: &TtlConfig,
    use_obf: bool,
    use_antidpi: bool,
    use_split_ttl: bool,
) -> std::io::Result<()> {
    let owned = if use_obf
        && (obf.randomize_http_headers || obf.profile == ObfuscationProfile::HttpHeaderNorm)
    {
        obfuscation::obfuscate_http_host_header(payload)
    } else {
        None
    };
    let data: &[u8] = owned.as_deref().unwrap_or(payload);

    let is_tls = obfuscation::extract_tls_sni(data).is_some()
        || (data.len() >= 6 && data[0] == 0x16 && data[5] == 0x01);

    let base_segments: Vec<Vec<u8>> = if use_antidpi {
        plan_antidpi_segments(data, antidpi)
    } else {
        vec![data.to_vec()]
    };

    let _ = is_tls;
    let should_obf_split = use_obf
        && matches!(obf.profile, ObfuscationProfile::RandomPadding);

    let mut final_chunks: Vec<Vec<u8>> = Vec::with_capacity(base_segments.len() * 4);
    if should_obf_split {
        for (seg_idx, seg) in base_segments.into_iter().enumerate() {
            if seg_idx < 2 && seg.len() > obf.min_chunk_bytes {
                let plan = obfuscation::plan_record_splits(
                    seg.len(),
                    obf.min_chunk_bytes,
                    obf.max_chunk_bytes,
                    None,
                );
                for r in plan {
                    final_chunks.push(seg[r].to_vec());
                }
            } else {
                final_chunks.push(seg);
            }
        }
    } else {
        final_chunks = base_segments;
    }

    let first_seg_ttl: Option<u8> =
        if use_antidpi && antidpi.fake_ttl_enabled && antidpi.fake_ttl_value >= 1 {
            Some(antidpi.fake_ttl_value)
        } else if use_split_ttl && ttl_cfg.split_ttl_first_packet >= 1 {
            Some(ttl_cfg.split_ttl_first_packet)
        } else {
            None
        };

    for (idx, chunk) in final_chunks.iter().enumerate() {
        let modified_ttl = if idx == 0 {
            if let (Some(fd), Some(special_ttl)) = (raw_fd, first_seg_ttl) {
                let _ = darwin::set_socket_ttl(fd, is_v6, special_ttl);
                true
            } else {
                false
            }
        } else {
            false
        };

        let write_res = writer.write_all(chunk).await;
        let flush_res = if write_res.is_ok() {
            writer.flush().await
        } else {
            Ok(())
        };

        if modified_ttl {
            if let Some(fd) = raw_fd {
                let _ = darwin::set_socket_ttl(fd, is_v6, normal_ttl.max(1));
            }
        }

        write_res?;
        flush_res?;

        if idx + 1 < final_chunks.len() {
            if should_obf_split && obf.jitter_micros > 0 && idx < 16 {
                sleep(Duration::from_micros(obf.jitter_micros as u64)).await;
            }
            if use_antidpi && antidpi.split_delay_ms > 0 && idx < 6 {
                sleep(Duration::from_millis(antidpi.split_delay_ms)).await;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn configure_socket_fd_pre_connect(
    fd: i32,
    is_v6: bool,
    cfg: &CellularCurseConfig,
    is_client_flow: bool,
    rule: Option<&HostRule>,
    detected_uplink: &str,
) {
    let uplink = if cfg.proxy.uplink_interface == "auto" {
        detected_uplink
    } else {
        cfg.proxy.uplink_interface.as_str()
    };
    if uplink != "lo0" && !uplink.is_empty() {
        let _ = darwin::bind_socket_if(fd, is_v6, uplink);
    }

    if is_client_flow && cfg.ttl.custom_clients_ttl_enabled {
        let _ = darwin::set_socket_ttl(fd, is_v6, cfg.ttl.clients_ttl);
    } else if !is_client_flow && cfg.ttl.custom_iphone_ttl_enabled {
        let _ = darwin::set_socket_ttl(fd, is_v6, cfg.ttl.iphone_ttl);
    }

    if cfg.performance.priority_qos {
        // NET_SERVICE_TYPE_VO (4) when ACK priority is also active, else VI (3)
        let svc = if cfg.performance.ack_priority { 4 } else { 3 };
        let _ = darwin::set_net_service_type(fd, svc);
    }

    if cfg.performance.ack_priority {
        let _ = darwin::set_ack_priority(fd, is_v6, true);
    }

    let rcvbuf = rule
        .and_then(|r| r.download_bps)
        .map(TokenBucket::recommended_rcvbuf)
        .unwrap_or(cfg.performance.rcvbuf_fast_bytes);
    let _ = darwin::set_socket_buffers(fd, rcvbuf, cfg.performance.sndbuf_fast_bytes);

    let (idle, intvl, cnt) = if rule.map(|r| r.strict_keep_alive).unwrap_or(false) {
        (5, 3, 6)
    } else {
        (
            cfg.performance.keepalive_idle_secs,
            cfg.performance.keepalive_interval_secs,
            cfg.performance.keepalive_count,
        )
    };
    darwin::set_socket_keepalive(fd, idle, intvl, cnt);

    if cfg.obfuscation.enabled
        && (cfg.obfuscation.profile == ObfuscationProfile::MssClamped
            || (cfg.obfuscation.tcp_mss_clamp > 0 && darwin::cached_nat64_prefix().is_some()))
    {
        let mss = obfuscation::recommended_mss(cfg.obfuscation.tcp_mss_clamp, is_v6);
        let _ = darwin::set_tcp_maxseg(fd, mss);
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_upstream_configured(
    connect_host: &str,
    target_port: u16,
    cfg: &CellularCurseConfig,
    is_client_flow: bool,
    rule: Option<&HostRule>,
    detected_uplink: &str,
    bypass: bool,
    nat64_detected: bool,
) -> Result<TcpStream, String> {
    let clean_host = connect_host.trim().trim_end_matches('.');
    if clean_host.is_empty() {
        return Err("empty target host".to_string());
    }

    // Outbound uplink NAT64 awareness: even if hotspot clients are isolated to IPv4 on bridge100,
    // an IPv6-only/NAT64 cellular uplink MUST be allowed to dial synthesized NAT64 IPv6 addresses
    // unless the user explicitly enabled force_block_ipv6_override.
    let block_v6_outbound = if bypass {
        false
    } else if nat64_detected && !cfg.ipv6.force_block_ipv6_override {
        false
    } else {
        cfg.effective_block_iphone_ipv6(nat64_detected)
    };

    let mut addrs: Vec<SocketAddr> = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target_port)]
    } else {
        let include_v6_dns = bypass
            || (nat64_detected && !cfg.ipv6.force_block_ipv6_override)
            || !(block_v6_outbound
                || cfg.ipv6.strip_aaaa_globally
                || rule.map(|r| r.strip_aaaa).unwrap_or(false));
        // Always resolve via our encrypted Smart DNS (DoT/DoH over IPv6/NAT64 or IPv4) first
        // so carrier DNS poisoning/blocking is bypassed even on IPv6-only/NAT64 cellular networks.
        let prefer_direct = cfg.dns.enabled
            || !is_client_flow
            || target_port == 853
            || cfg.proxy.system_proxy_enabled
            || !include_v6_dns;
        let mut resolved = Vec::new();
        if prefer_direct {
            match dns::resolve_host_direct_checked(clean_host, &cfg.dns, include_v6_dns).await {
                dns::DirectDnsResult::Resolved(direct_ips) => {
                    resolved.extend(direct_ips.into_iter().map(|ip| SocketAddr::new(ip, target_port)));
                }
                dns::DirectDnsResult::BlockedByUpstream => {
                    return Err(format!("dns blocked by upstream for {clean_host}"));
                }
                dns::DirectDnsResult::Failed => {}
            }
        }
        if resolved.is_empty() {
            match tokio::time::timeout(
                Duration::from_secs(4),
                lookup_host((clean_host, target_port)),
            )
            .await
            {
                Ok(Ok(iter)) => resolved.extend(iter),
                Ok(Err(e)) => {
                    if !prefer_direct {
                        let direct_ips =
                            dns::resolve_host_direct(clean_host, &cfg.dns, include_v6_dns).await;
                        resolved.extend(
                            direct_ips.into_iter().map(|ip| SocketAddr::new(ip, target_port)),
                        );
                    }
                    if resolved.is_empty() {
                        return Err(format!("dns lookup failed for {clean_host}: {e}"));
                    }
                }
                Err(_) => {
                    if !prefer_direct {
                        let direct_ips =
                            dns::resolve_host_direct(clean_host, &cfg.dns, include_v6_dns).await;
                        resolved.extend(
                            direct_ips.into_iter().map(|ip| SocketAddr::new(ip, target_port)),
                        );
                    }
                    if resolved.is_empty() {
                        return Err(format!("dns lookup timed out for {clean_host}"));
                    }
                }
            }
        }
        resolved
    };

    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {clean_host}"));
    }

    // استبعاد عناوين الحظر الصفرية (0.0.0.0 / ::) وبوابة نقطة الاتصال ومنع الحلقات الذاتية
    let hotspot_gw_ip: Option<IpAddr> = darwin::interface_ipv4_addr(&cfg.proxy.hotspot_interface)
        .and_then(|s| s.parse::<IpAddr>().ok());
    addrs.retain(|a| {
        if a.ip().is_unspecified() {
            return false;
        }
        if Some(a.ip()) == hotspot_gw_ip
            && (a.port() == 80
                || a.port() == 443
                || a.port() == cfg.ui.api_port
                || a.port() == cfg.proxy.http_proxy_port
                || a.port() == cfg.proxy.socks5_port
                || a.port() == cfg.proxy.transparent_port)
        {
            return false;
        }
        if a.ip().is_loopback()
            && (a.port() == cfg.proxy.http_proxy_port
                || a.port() == cfg.proxy.socks5_port
                || a.port() == cfg.proxy.transparent_port
                || a.port() == 80
                || a.port() == 443)
        {
            return false;
        }
        true
    });
    if addrs.is_empty() {
        return Err(format!("blocked by DNS sinkhole or loopback guard for {clean_host}"));
    }

    // On IPv6-only/NAT64 networks, synthesize NAT64 IPv6 addresses (and native IPv6 for known DNS literals)
    // directly from IPv4 A records / IPv4 literals so outbound sockets connect cleanly without os error 51.
    if nat64_detected && !cfg.ipv6.force_block_ipv6_override {
        if let Some(prefix) = darwin::cached_nat64_prefix() {
            let mut v6_first = Vec::with_capacity(addrs.len() * 2);
            let mut v4_rest = Vec::new();
            for sa in addrs {
                match sa.ip() {
                    IpAddr::V6(_) => {
                        if !v6_first.contains(&sa) {
                            v6_first.push(sa);
                        }
                    }
                    IpAddr::V4(v4) => {
                        if let Some(native_v6) = dns::known_v6_dns_for_v4(v4) {
                            let native_sa = SocketAddr::new(IpAddr::V6(native_v6), sa.port());
                            if !v6_first.contains(&native_sa) {
                                v6_first.push(native_sa);
                            }
                        }
                        let synth = darwin::synthesize_nat64_v6(v4, prefix);
                        let synth_sa = SocketAddr::new(IpAddr::V6(synth), sa.port());
                        if !v6_first.contains(&synth_sa) {
                            v6_first.push(synth_sa);
                        }
                        if !v4_rest.contains(&sa) {
                            v4_rest.push(sa);
                        }
                    }
                }
            }
            v6_first.extend(v4_rest);
            addrs = v6_first;
        }
    }

    if !bypass {
        let prefer_v4 = !nat64_detected
            && (cfg.ipv6.strip_aaaa_globally
                || rule.map(|r| r.strip_aaaa).unwrap_or(false)
                || block_v6_outbound);

        if block_v6_outbound {
            addrs.retain(|a| a.is_ipv4());
            if addrs.is_empty() {
                return Err("IPv6 blocked by Cellular Curse policy and no IPv4 address available".to_string());
            }
        } else if prefer_v4 {
            addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        }
    }

    let mut last_err = String::from("upstream connect failed");
    let utun_routing_active = cfg.utun.enabled && cfg.utun.capture_default_route && !cfg.safe_standby;
    let bind_passes: Vec<&str> = if cfg.proxy.uplink_interface != "auto" {
        vec![detected_uplink]
    } else if detected_uplink.is_empty() || detected_uplink == "lo0" {
        vec![""]
    } else if utun_routing_active {
        // Bind outbound sockets to the physical uplink FIRST when utun captures 0.0.0.0/1 + 128.0.0.0/1
        vec![detected_uplink]
    } else {
        vec!["", detected_uplink]
    };

    let mut saw_unreachable = false;
    for uplink_try in &bind_passes {
        for &addr in &addrs {
            let is_v6 = addr.is_ipv6();
            let sock = if is_v6 {
                TcpSocket::new_v6()
            } else {
                TcpSocket::new_v4()
            }
            .map_err(|e| format!("socket create failed: {e}"))?;

            #[cfg(unix)]
            configure_socket_fd_pre_connect(
                sock.as_raw_fd(),
                is_v6,
                cfg,
                is_client_flow,
                rule,
                uplink_try,
            );

            match tokio::time::timeout(Duration::from_secs(7), sock.connect(addr)).await {
                Ok(Ok(stream)) => {
                    if cfg.performance.tcp_nodelay {
                        let _ = stream.set_nodelay(true);
                    }
                    return Ok(stream);
                }
                Ok(Err(e)) => {
                    if matches!(e.raw_os_error(), Some(51) | Some(65) | Some(49)) {
                        saw_unreachable = true;
                    }
                    last_err = format!("upstream connect to {addr} failed: {e}");
                }
                Err(_) => last_err = format!("upstream connect to {addr} timed out"),
            }
        }
    }

    // Automatic NAT64 & IPv6 recovery when IPv4 dialing hits ENETUNREACH (51) / EHOSTUNREACH (65)
    if saw_unreachable && !cfg.ipv6.force_block_ipv6_override {
        let prefix = darwin::cached_nat64_prefix().unwrap_or(darwin::WELL_KNOWN_NAT64_PREFIX);
        let mut nat64_v6_candidates: Vec<SocketAddr> = Vec::new();
        for sa in &addrs {
            if let IpAddr::V4(v4) = sa.ip() {
                if let Some(native_v6) = dns::known_v6_dns_for_v4(v4) {
                    let native_sa = SocketAddr::new(IpAddr::V6(native_v6), sa.port());
                    if !addrs.contains(&native_sa) && !nat64_v6_candidates.contains(&native_sa) {
                        nat64_v6_candidates.push(native_sa);
                    }
                }
                let synth = darwin::synthesize_nat64_v6(v4, prefix);
                let synth_sa = SocketAddr::new(IpAddr::V6(synth), sa.port());
                if !addrs.contains(&synth_sa) && !nat64_v6_candidates.contains(&synth_sa) {
                    nat64_v6_candidates.push(synth_sa);
                }
            }
        }
        // IPv6 sockets never enter IPv4 utun routes, so unbound fallback is loop-safe.
        let v6_passes: Vec<&str> = if !detected_uplink.is_empty() && detected_uplink != "lo0" {
            vec![detected_uplink, ""]
        } else {
            vec![""]
        };
        for uplink_fb in &v6_passes {
            for &addr in &nat64_v6_candidates {
                let Ok(sock) = TcpSocket::new_v6() else {
                    continue;
                };
                #[cfg(unix)]
                configure_socket_fd_pre_connect(
                    sock.as_raw_fd(),
                    true,
                    cfg,
                    is_client_flow,
                    rule,
                    uplink_fb,
                );
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_secs(5), sock.connect(addr)).await
                {
                    if cfg.performance.tcp_nodelay {
                        let _ = stream.set_nodelay(true);
                    }
                    return Ok(stream);
                }
            }
        }

        if let Ok(Ok(sys_iter)) = tokio::time::timeout(
            Duration::from_secs(4),
            lookup_host((clean_host, target_port)),
        )
        .await
        {
            for addr in sys_iter {
                if addr.ip().is_unspecified() || addr.ip().is_loopback() || addrs.contains(&addr) {
                    continue;
                }
                let is_v6 = addr.is_ipv6();
                let passes: Vec<&str> = if is_v6 {
                    v6_passes.clone()
                } else if utun_routing_active && !detected_uplink.is_empty() && detected_uplink != "lo0" {
                    vec![detected_uplink]
                } else {
                    vec![""]
                };
                for fb_uplink in passes {
                    let Ok(sock) = (if is_v6 { TcpSocket::new_v6() } else { TcpSocket::new_v4() }) else {
                        continue;
                    };
                    #[cfg(unix)]
                    configure_socket_fd_pre_connect(
                        sock.as_raw_fd(),
                        is_v6,
                        cfg,
                        is_client_flow,
                        rule,
                        fb_uplink,
                    );
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(6), sock.connect(addr)).await
                    {
                        if cfg.performance.tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        return Ok(stream);
                    }
                }
            }
        }
    }

    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn relay_bidirectional(
    ctx: Arc<AppContext>,
    client: TcpStream,
    peer: SocketAddr,
    target_host: String,
    target_addr: String,
    target_port: u16,
    initial_payload: Vec<u8>,
    mode: &str,
    gateway_label: &str,
) -> Result<(), String> {
    let target_host = target_host.trim().trim_end_matches('.').to_string();
    let cfg = ctx.config.read().await.clone();
    let client_ip = peer.ip().to_string();

    // Check device-level block first
    if ctx
        .state
        .read()
        .await
        .device_policies
        .get(&client_ip)
        .map(|d| d.blocked)
        .unwrap_or(false)
    {
        ctx.state.write().await.push_log(
            "warn",
            "device",
            gateway_label,
            format!("حظر اتصال من الجهاز {client_ip}"),
            format!("الوجهة: {target_host}:{target_port} (الجهاز محظور في سياسة الأجهزة)"),
        );
        return Err("blocked by device policy".to_string());
    }

    let bypass = ctx.state.read().await.is_bypass_active()
        || cfg.safe_standby
        || cfg.is_bypass_domain(&target_host);

    let rule = if bypass {
        None
    } else {
        cfg.match_rule(&target_host, &target_addr)
    };

    if rule.as_ref().map(|r| r.blocked).unwrap_or(false) {
        ctx.state.write().await.push_log(
            "info",
            "rule",
            gateway_label,
            format!("حظر وجهة حسب القاعدة: {target_host}"),
            format!("العميل {client_ip} -> {target_host}:{target_port}"),
        );
        return Err("blocked by rule".to_string());
    }
    if !bypass
        && cfg.proxy.block_metered_updates
        && CellularCurseConfig::is_metered_update_domain(&target_host)
    {
        ctx.state.write().await.push_log(
            "info",
            "rule",
            gateway_label,
            format!("حظر تحديث تلقائي: {target_host}"),
            format!("العميل {client_ip} (Metered Updates Block)"),
        );
        return Err("blocked metered update".to_string());
    }
    if !bypass
        && cfg.adblock.enabled
        && !target_host.is_empty()
        && target_host.parse::<IpAddr>().is_err()
    {
        let utun_ip_str_ab = cfg.utun.tunnel_ip.trim();
        let dev_label = if peer.ip().is_loopback() || client_ip == utun_ip_str_ab {
            "iPhone".to_string()
        } else {
            client_ip.clone()
        };
        if let Some(hit) = adblock::check_and_record_global(&target_host, &dev_label, None) {
            return Err(format!(
                "blocked by DNS sinkhole ({:?}/{}) for {target_host}",
                hit.category, hit.list_id
            ));
        }
    }
    if !bypass
        && cfg.dns.block_hardcoded_doh
        && dns::is_hardcoded_doh_domain_for_cfg(&target_host, &cfg.dns)
    {
        ctx.state.write().await.push_log(
            "info",
            "dns",
            gateway_label,
            format!("حظر DoH مدمج: {target_host}"),
            format!("العميل {client_ip}"),
        );
        return Err("blocked hardcoded DoH".to_string());
    }

    let connect_host = rule
        .as_ref()
        .and_then(|r| r.pinned_ip.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            // Prefer extracted domain (SNI / HTTP Host) over client's raw IP so transparent PF & utun
            // flows resolve via clean encrypted DoT/DoH instead of carrier-poisoned or IPv4-only IPs.
            if !target_host.is_empty() && target_host.parse::<IpAddr>().is_err() {
                target_host.clone()
            } else if !target_addr.is_empty() {
                target_addr.clone()
            } else {
                target_host.clone()
            }
        });

    // Local CDN DNS: for PlayStation/Epic download hosts, dial the exact edge IP the client
    // was given by the carrier DNS (do NOT re-resolve the SNI via AdGuard, which would
    // geo-steer to a distant node). If the destination is a Fake-IP (stale cached answer),
    // resolve the hostname via the carrier DNS instead. TTL, stats, per-device limits and
    // Anti-DPI settings are untouched.
    let mut local_cdn_direct_ip: Option<String> = None;
    if !target_host.is_empty()
        && target_host.parse::<IpAddr>().is_err()
        && cellular_curse_core::local_cdn::cfg_matches(&cfg, &target_host)
        && rule.as_ref().and_then(|r| r.pinned_ip.clone()).filter(|s| !s.trim().is_empty()).is_none()
    {
        if let Ok(dst) = target_addr.trim().parse::<Ipv4Addr>() {
            let o = dst.octets();
            let is_fake = o[0] == 198 && o[1] == 19;
            if !is_fake && !dst.is_unspecified() && !dst.is_loopback() {
                local_cdn_direct_ip = Some(dst.to_string());
            }
        }
        if local_cdn_direct_ip.is_none() {
            if let Some(IpAddr::V4(v4)) = cellular_curse_core::local_cdn::resolve_a_via_carrier(&target_host)
                .await
                .into_iter()
                .find(|ip| ip.is_ipv4())
            {
                local_cdn_direct_ip = Some(v4.to_string());
            }
        }
        if local_cdn_direct_ip.is_some() {
            cellular_curse_core::local_cdn::note_direct_edge_connect();
        }
    }
    let connect_host = local_cdn_direct_ip.clone().unwrap_or(connect_host);

    let utun_ip_str = cfg.utun.tunnel_ip.trim();
    let is_client_flow = !peer.ip().is_loopback() && client_ip != utun_ip_str;
    let (detected_uplink, nat64_detected) = {
        let c = ctx.caps.read().await;
        (
            c.detected_uplink.clone(),
            c.nat64_v6_found && !c.nat64_v4_found,
        )
    };

    let mut upstream = match connect_upstream_configured(
        &connect_host,
        target_port,
        &cfg,
        is_client_flow,
        rule.as_ref(),
        &detected_uplink,
        bypass,
        nat64_detected,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            if !e.starts_with("blocked by DNS sinkhole") {
                ctx.state.write().await.push_log(
                    "error",
                    "connection",
                    gateway_label,
                    format!("فشل الاتصال بالوجهة {connect_host}:{target_port}"),
                    format!("العميل {client_ip} | السبب: {e}"),
                );
            }
            return Err(e);
        }
    };

    if cfg.performance.tcp_nodelay {
        let _ = client.set_nodelay(true);
    }

    let upstream_peer = upstream.peer_addr().ok();
    let upstream_is_v6 = upstream_peer.map(|a| a.is_ipv6()).unwrap_or(false);
    let resolved_ip = upstream_peer
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| connect_host.clone());
    let geo = ctx.geo.lookup(&resolved_ip);

    let normal_ttl = if is_client_flow && cfg.ttl.custom_clients_ttl_enabled {
        cfg.ttl.clients_ttl
    } else if !is_client_flow && cfg.ttl.custom_iphone_ttl_enabled {
        cfg.ttl.iphone_ttl
    } else {
        64
    };

    let use_antidpi = !bypass
        && !rule.as_ref().map(|r| r.bypass_antidpi).unwrap_or(false)
        && ((is_client_flow && cfg.antidpi.enabled_clients)
            || (!is_client_flow && cfg.antidpi.enabled_iphone));
    let use_split_ttl = !bypass && cfg.ttl.split_ttl_enabled;
    let use_obf = !bypass
        && !rule.as_ref().map(|r| r.bypass_antidpi).unwrap_or(false)
        && cfg.obfuscation.enabled
        && matches!(
            cfg.obfuscation.profile,
            ObfuscationProfile::StealthTls
                | ObfuscationProfile::RandomPadding
                | ObfuscationProfile::HttpHeaderNorm
        );

    let rule_dl = rule.as_ref().and_then(|r| r.download_bps);
    let rule_ul = rule.as_ref().and_then(|r| r.upload_bps);
    let rule_strict = rule.as_ref().map(|r| r.strict_keep_alive).unwrap_or(false);

    let (init_dl, init_ul, init_strict) = {
        let st = ctx.state.read().await;
        let (_, _, dl, ul, strict) =
            st.effective_conn_controls(0, &client_ip, rule_dl, rule_ul, rule_strict);
        (dl, ul, strict)
    };

    #[cfg(unix)]
    if init_strict {
        darwin::set_socket_keepalive(upstream.as_raw_fd(), 5, 3, 6);
        darwin::set_socket_keepalive(client.as_raw_fd(), 5, 3, 6);
    }

    let mut features = Vec::new();
    if use_antidpi {
        features.push(format!("AntiDPI:{:?}", cfg.antidpi.mode));
    }
    if use_obf {
        features.push(format!("Obf:{:?}", cfg.obfuscation.profile));
    }
    if !bypass
        && cfg.obfuscation.enabled
        && (cfg.obfuscation.profile == ObfuscationProfile::MssClamped
            || (cfg.obfuscation.tcp_mss_clamp > 0 && nat64_detected))
    {
        features.push(format!("MSS:{}", cfg.obfuscation.tcp_mss_clamp));
    }
    if use_split_ttl {
        features.push(format!("SplitTTL:{}", cfg.ttl.split_ttl_first_packet));
    }
    if (is_client_flow && cfg.ttl.custom_clients_ttl_enabled)
        || (!is_client_flow && cfg.ttl.custom_iphone_ttl_enabled)
    {
        features.push(format!("TTL:{normal_ttl}"));
    }
    if init_strict {
        features.push("Strict-KeepAlive".to_string());
    }
    if bypass {
        features.push("Bypass".to_string());
    }

    let conn_id = ctx.state.write().await.register_connection(
        client_ip.clone(),
        target_host.clone(),
        resolved_ip.clone(),
        target_port,
        mode.to_string(),
        gateway_label.to_string(),
        geo.clone(),
        init_strict,
        init_dl,
        init_ul,
        features.clone(),
    );

    {
        let target_label = if target_host.is_empty() {
            format!("{resolved_ip}:{target_port}")
        } else {
            format!("{target_host}:{target_port}")
        };
        ctx.state.write().await.push_log(
            "info",
            "connection",
            gateway_label,
            format!("اتصال جديد #{conn_id} -> {target_label}"),
            format!(
                "العميل: {client_ip} | الدولة: {} ({}) | التحميل: {} | الرفع: {} | المزايا: {}",
                geo.country_ar,
                geo.org,
                fmt_rate_ar(init_dl),
                fmt_rate_ar(init_ul),
                if features.is_empty() {
                    "قياسي".to_string()
                } else {
                    features.join(", ")
                }
            ),
        );
    }

    #[cfg(unix)]
    let initial_fd = Some(upstream.as_raw_fd());
    #[cfg(not(unix))]
    let initial_fd: Option<i32> = None;

    if !initial_payload.is_empty() {
        let write_ok = if use_obf || use_antidpi || use_split_ttl {
            write_initial_pipeline(
                &mut upstream,
                initial_fd,
                upstream_is_v6,
                normal_ttl,
                &initial_payload,
                &cfg.obfuscation,
                &cfg.antidpi,
                &cfg.ttl,
                use_obf,
                use_antidpi,
                use_split_ttl,
            )
            .await
            .is_ok()
        } else {
            upstream.write_all(&initial_payload).await.is_ok()
        };
        if !write_ok {
            ctx.state.write().await.close_connection(conn_id);
            return Ok(());
        }
        ctx.state
            .write()
            .await
            .add_traffic(conn_id, initial_payload.len() as u64, 0, 0);
    }

    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = upstream.into_split();

    let ctx_up = Arc::clone(&ctx);
    let rule_up = rule.clone();
    let client_ip_up = client_ip.clone();
    let antidpi_cfg = cfg.antidpi.clone();
    let obf_cfg = cfg.obfuscation.clone();
    let ttl_cfg = cfg.ttl.clone();
    let up_task = tokio::spawn(async move {
        let mut tb: Option<TokenBucket> = init_ul.map(TokenBucket::new);
        let mut rng = FastRng::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut first_packet = initial_payload.is_empty();
        let mut chunks_seen: u32 = 0;
        let mut strict_applied = init_strict;
        let mut ctrl_cache = (false, false, init_dl, init_ul, init_strict);
        let mut last_ctrl_at = Instant::now() - Duration::from_secs(1);
        let mut last_flush_at = Instant::now();
        let mut pending_up: u64 = 0;
        let mut pending_srtt: u32 = 0;

        loop {
            if last_ctrl_at.elapsed() >= Duration::from_millis(200) {
                let st = ctx_up.state.read().await;
                ctrl_cache = st.effective_conn_controls(conn_id, &client_ip_up, rule_dl, rule_ul, rule_strict);
                last_ctrl_at = Instant::now();
            }
            let (killed, frozen, _eff_dl, eff_ul, eff_strict) = ctrl_cache;
            if killed {
                break;
            }
            if eff_strict && !strict_applied {
                strict_applied = true;
                #[cfg(unix)]
                {
                    darwin::set_socket_keepalive(u_write.as_ref().as_raw_fd(), 5, 3, 6);
                    darwin::set_socket_keepalive(c_read.as_ref().as_raw_fd(), 5, 3, 6);
                }
            }
            if frozen {
                if let Some(ref mut b) = tb {
                    b.reset_clock();
                }
                sleep(Duration::from_millis(120)).await;
                continue;
            }

            match eff_ul {
                Some(rate) => match tb.as_mut() {
                    Some(b) => b.update_rate(rate),
                    None => tb = Some(TokenBucket::new(rate)),
                },
                None => tb = None,
            }

            let max_read = tb
                .as_ref()
                .map(|b| b.recommended_chunk_size().min(buf.len()))
                .unwrap_or(buf.len());
            let n = match tokio::time::timeout(Duration::from_millis(500), c_read.read(&mut buf[..max_read])).await {
                Err(_) => continue,
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => n,
            };

            if let Some(ref mut bucket) = tb {
                let mut wait = bucket.take_wait_duration(n);
                while wait > Duration::ZERO {
                    let step = wait.min(Duration::from_millis(200));
                    sleep(step).await;
                    wait = wait.saturating_sub(step);
                    let st = ctx_up.state.read().await;
                    let (k_now, _, _, ul_now, _) = st.effective_conn_controls(
                        conn_id,
                        &client_ip_up,
                        rule_dl,
                        rule_ul,
                        rule_strict,
                    );
                    if k_now {
                        return;
                    }
                    if ul_now != Some(bucket.rate_bps()) {
                        break;
                    }
                }
                bucket.reset_clock();
            }
            if let Some(ref r) = rule_up {
                let j = sample_jitter_ms(&mut rng, r.upload_jitter_ms, r.jitter_mode);
                if j > 0 {
                    sleep(Duration::from_millis(j)).await;
                }
            }

            let mut sent_bytes = n;
            let write_res = if first_packet && (use_obf || use_antidpi || use_split_ttl) {
                first_packet = false;
                let mut first_buf = buf[..n].to_vec();
                complete_tls_client_hello(&mut c_read, &mut first_buf, 16389).await;
                sent_bytes = first_buf.len();
                #[cfg(unix)]
                let fd = Some(u_write.as_ref().as_raw_fd());
                #[cfg(not(unix))]
                let fd: Option<i32> = None;
                write_initial_pipeline(
                    &mut u_write,
                    fd,
                    upstream_is_v6,
                    normal_ttl,
                    &first_buf,
                    &obf_cfg,
                    &antidpi_cfg,
                    &ttl_cfg,
                    use_obf,
                    use_antidpi,
                    use_split_ttl,
                )
                .await
            } else {
                first_packet = false;
                u_write.write_all(&buf[..n]).await
            };
            if write_res.is_err() {
                break;
            }

            chunks_seen = chunks_seen.wrapping_add(1);
            let srtt = if chunks_seen == 1 || chunks_seen % 16 == 0 {
                #[cfg(unix)]
                {
                    darwin::get_tcp_metrics(u_write.as_ref().as_raw_fd()).srtt_ms
                }
                #[cfg(not(unix))]
                {
                    0u32
                }
            } else {
                0u32
            };

            pending_up = pending_up.saturating_add(sent_bytes as u64);
            if srtt > 0 {
                pending_srtt = srtt;
            }
            if last_flush_at.elapsed() >= Duration::from_millis(250) {
                ctx_up
                    .state
                    .write()
                    .await
                    .add_traffic(conn_id, pending_up, 0, pending_srtt);
                pending_up = 0;
                pending_srtt = 0;
                last_flush_at = Instant::now();
            }
        }
        if pending_up > 0 || pending_srtt > 0 {
            ctx_up
                .state
                .write()
                .await
                .add_traffic(conn_id, pending_up, 0, pending_srtt);
        }
        let _ = u_write.shutdown().await;
    });

    let ctx_dn = Arc::clone(&ctx);
    let rule_dn = rule;
    let client_ip_dn = client_ip.clone();
    let dn_task = tokio::spawn(async move {
        let mut tb: Option<TokenBucket> = init_dl.map(TokenBucket::new);
        let mut rng = FastRng::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut chunks_seen: u32 = 0;
        let mut strict_applied = init_strict;
        let mut ctrl_cache = (false, false, init_dl, init_ul, init_strict);
        let mut last_ctrl_at = Instant::now() - Duration::from_secs(1);
        let mut last_flush_at = Instant::now();
        let mut pending_dn: u64 = 0;
        let mut pending_srtt: u32 = 0;

        loop {
            if last_ctrl_at.elapsed() >= Duration::from_millis(200) {
                let st = ctx_dn.state.read().await;
                ctrl_cache = st.effective_conn_controls(conn_id, &client_ip_dn, rule_dl, rule_ul, rule_strict);
                last_ctrl_at = Instant::now();
            }
            let (killed, frozen, eff_dl, _eff_ul, eff_strict) = ctrl_cache;
            if killed {
                break;
            }
            if eff_strict && !strict_applied {
                strict_applied = true;
                #[cfg(unix)]
                {
                    darwin::set_socket_keepalive(u_read.as_ref().as_raw_fd(), 5, 3, 6);
                    darwin::set_socket_keepalive(c_write.as_ref().as_raw_fd(), 5, 3, 6);
                }
            }
            if frozen {
                if let Some(ref mut b) = tb {
                    b.reset_clock();
                }
                sleep(Duration::from_millis(120)).await;
                continue;
            }

            match eff_dl {
                Some(rate) => match tb.as_mut() {
                    Some(b) => b.update_rate(rate),
                    None => tb = Some(TokenBucket::new(rate)),
                },
                None => tb = None,
            }

            let max_read = tb
                .as_ref()
                .map(|b| b.recommended_chunk_size().min(buf.len()))
                .unwrap_or(buf.len());
            let n = match tokio::time::timeout(Duration::from_millis(500), u_read.read(&mut buf[..max_read])).await {
                Err(_) => continue,
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => n,
            };

            if let Some(ref mut bucket) = tb {
                let mut wait = bucket.take_wait_duration(n);
                while wait > Duration::ZERO {
                    let step = wait.min(Duration::from_millis(200));
                    sleep(step).await;
                    wait = wait.saturating_sub(step);
                    let st = ctx_dn.state.read().await;
                    let (k_now, _, dl_now, _, _) = st.effective_conn_controls(
                        conn_id,
                        &client_ip_dn,
                        rule_dl,
                        rule_ul,
                        rule_strict,
                    );
                    if k_now {
                        return;
                    }
                    if dl_now != Some(bucket.rate_bps()) {
                        break;
                    }
                }
                bucket.reset_clock();
            }
            if let Some(ref r) = rule_dn {
                let j = sample_jitter_ms(&mut rng, r.download_jitter_ms, r.jitter_mode);
                if j > 0 {
                    sleep(Duration::from_millis(j)).await;
                }
            }

            if c_write.write_all(&buf[..n]).await.is_err() {
                break;
            }

            chunks_seen = chunks_seen.wrapping_add(1);
            let srtt = if chunks_seen == 1 || chunks_seen % 16 == 0 {
                #[cfg(unix)]
                {
                    darwin::get_tcp_metrics(u_read.as_ref().as_raw_fd()).srtt_ms
                }
                #[cfg(not(unix))]
                {
                    0u32
                }
            } else {
                0u32
            };

            pending_dn = pending_dn.saturating_add(n as u64);
            if srtt > 0 {
                pending_srtt = srtt;
            }
            if last_flush_at.elapsed() >= Duration::from_millis(250) {
                ctx_dn
                    .state
                    .write()
                    .await
                    .add_traffic(conn_id, 0, pending_dn, pending_srtt);
                pending_dn = 0;
                pending_srtt = 0;
                last_flush_at = Instant::now();
            }
        }
        if pending_dn > 0 || pending_srtt > 0 {
            ctx_dn
                .state
                .write()
                .await
                .add_traffic(conn_id, 0, pending_dn, pending_srtt);
        }
        let _ = c_write.shutdown().await;
    });

    let _ = tokio::join!(up_task, dn_task);
    ctx.state.write().await.close_connection(conn_id);
    Ok(())
}

async fn handle_transparent_client(
    ctx: Arc<AppContext>,
    mut client: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let local_addr = client
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let gw_label = format!("transparent:{}", local_addr.port());

    let orig_dst = darwin::pf_natlook_v4(peer, local_addr);

    let mut peek_buf = vec![0u8; 16389];
    let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut peek_buf))
        .await
        .map_err(|_| "initial read timeout".to_string())?
        .map_err(|e| format!("initial read failed: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    peek_buf.truncate(n);
    complete_tls_client_hello(&mut client, &mut peek_buf, 16389).await;

    let sni = parse_tls_client_hello_sni(&peek_buf).map(|s| s.hostname);
    let http_host = parse_http_host(&peek_buf);

    let target_host = sni.or(http_host).unwrap_or_default();
    let effective_orig = orig_dst.filter(|addr| addr.ip() != local_addr.ip());
    let (target_ip, target_port) = match effective_orig {
        Some(addr) => (addr.ip().to_string(), addr.port()),
        None => {
            if target_host.is_empty() {
                return Err("unable to resolve original destination (no SNI/Host)".to_string());
            }
            let port = match local_addr.port() {
                80 | 443 => local_addr.port(),
                _ => if peek_buf[0] == 0x16 { 443 } else { 80 },
            };
            (String::new(), port)
        }
    };

    relay_bidirectional(
        ctx,
        client,
        peer,
        target_host,
        target_ip,
        target_port,
        peek_buf,
        "transparent",
        &gw_label,
    )
    .await
}

fn normalize_explicit_http_request(buf: &[u8], target: &str) -> Vec<u8> {
    let raw = String::from_utf8_lossy(buf);
    let mut lines: Vec<String> = raw.split("\r\n").map(|s| s.to_string()).collect();
    if let Some(first) = lines.first_mut() {
        let mut parts = first.split_whitespace();
        if let (Some(method), Some(uri)) = (parts.next(), parts.next()) {
            let rest = parts.collect::<Vec<_>>().join(" ");
            let origin = if let Some(after_scheme) = uri
                .strip_prefix("http://")
                .or_else(|| uri.strip_prefix("HTTP://"))
            {
                after_scheme
                    .find('/')
                    .map(|idx| &after_scheme[idx..])
                    .unwrap_or("/")
            } else {
                target
            };
            let new_first = if rest.is_empty() {
                format!("{method} {origin}")
            } else {
                format!("{method} {origin} {rest}")
            };
            *first = new_first;
        }
    }
    lines
        .into_iter()
        .filter(|l| !l.to_ascii_lowercase().starts_with("proxy-connection:"))
        .collect::<Vec<_>>()
        .join("\r\n")
        .into_bytes()
}

fn parse_http_host_and_port(req_text: &str, target_uri: &str) -> Option<(String, u16)> {
    // 1. Check absolute URI like "http://example.com:8080/path"
    if let Some(rest) = target_uri
        .strip_prefix("http://")
        .or_else(|| target_uri.strip_prefix("HTTP://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() {
            if let Some((h, p)) = authority.rsplit_once(':') {
                if let Ok(port) = p.parse::<u16>() {
                    return Some((h.trim_matches(['[', ']']).to_ascii_lowercase(), port));
                }
            }
            return Some((authority.trim_matches(['[', ']']).to_ascii_lowercase(), 80));
        }
    }
    // 2. Fallback to Host header (may include :port)
    for line in req_text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let val = v.trim();
                if let Some((h, p)) = val.rsplit_once(':') {
                    if let Ok(port) = p.parse::<u16>() {
                        return Some((h.trim_matches(['[', ']']).to_ascii_lowercase(), port));
                    }
                }
                return Some((val.trim_matches(['[', ']']).to_ascii_lowercase(), 80));
            }
        }
    }
    None
}

async fn handle_http_proxy_client(
    ctx: Arc<AppContext>,
    mut client: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let gw_label = client
        .local_addr()
        .map(|a| format!("http:{}", a.port()))
        .unwrap_or_else(|_| "http".to_string());
    let mut buf = vec![0u8; 8192];
    let n = client
        .read(&mut buf)
        .await
        .map_err(|e| format!("http proxy read failed: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    buf.truncate(n);

    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = if let Some((h, p)) = target.rsplit_once(':') {
            (
                h.trim_matches(['[', ']']).to_string(),
                p.parse::<u16>().unwrap_or(443),
            )
        } else {
            (target.to_string(), 443)
        };
        let _ = client
            .write_all(format!("HTTP/1.1 200 Connection Established\r\nProxy-Agent: CellularCurse/{}\r\n\r\n", env!("CARGO_PKG_VERSION")).as_bytes())
            .await;
        relay_bidirectional(
            ctx,
            client,
            peer,
            host,
            String::new(),
            port,
            Vec::new(),
            "http-connect",
            &gw_label,
        )
        .await
    } else {
        let (host, port) = parse_http_host_and_port(&text, target)
            .ok_or_else(|| "missing Host header".to_string())?;
        let normalized_buf = normalize_explicit_http_request(&buf, target);
        relay_bidirectional(
            ctx,
            client,
            peer,
            host,
            String::new(),
            port,
            normalized_buf,
            "http-proxy",
            &gw_label,
        )
        .await
    }
}

async fn handle_socks5_client(
    ctx: Arc<AppContext>,
    mut client: TcpStream,
    mut peer: SocketAddr,
) -> Result<(), String> {
    let gw_label = client
        .local_addr()
        .map(|a| format!("socks5:{}", a.port()))
        .unwrap_or_else(|_| "socks5".to_string());
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 {
        return Err("not socks5".to_string());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;
    if peer.ip().is_loopback() && methods.contains(&0x80) {
        client
            .write_all(&[0x05, 0x80])
            .await
            .map_err(|e| e.to_string())?;
        let mut tag = [0u8; 6];
        client.read_exact(&mut tag).await.map_err(|e| e.to_string())?;
        let real_ip = Ipv4Addr::new(tag[0], tag[1], tag[2], tag[3]);
        let real_port = u16::from_be_bytes([tag[4], tag[5]]);
        if !real_ip.is_unspecified() {
            peer = SocketAddr::new(IpAddr::V4(real_ip), real_port);
        }
        client
            .write_all(&[0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        client
            .write_all(&[0x05, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("only CONNECT supported".to_string());
    }

    let (host, ip_str) = match req[3] {
        0x01 => {
            let mut a = [0u8; 4];
            client.read_exact(&mut a).await.map_err(|e| e.to_string())?;
            let ip = IpAddr::V4(Ipv4Addr::from(a)).to_string();
            (String::new(), ip)
        }
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut d = vec![0u8; l[0] as usize];
            client.read_exact(&mut d).await.map_err(|e| e.to_string())?;
            (String::from_utf8_lossy(&d).to_string(), String::new())
        }
        0x04 => {
            let mut a = [0u8; 16];
            client.read_exact(&mut a).await.map_err(|e| e.to_string())?;
            let ip = IpAddr::V6(Ipv6Addr::from(a)).to_string();
            (String::new(), ip)
        }
        _ => return Err("unsupported atyp".to_string()),
    };

    let mut port_b = [0u8; 2];
    client
        .read_exact(&mut port_b)
        .await
        .map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_b);

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;

    // When a SOCKS5 client (such as the Pure Rust utun L3 bridge) connects by raw IPv4 on web/TLS ports,
    // peek the first TLS ClientHello / HTTP request to recover the real hostname (SNI/Host) for
    // clean DoT/DoH resolution, domain rules, and Anti-DPI unblocking.
    let mut final_host = host;
    let mut initial_payload = Vec::new();
    if final_host.is_empty() && matches!(port, 80 | 443 | 8080 | 8443) {
        let mut peek_buf = vec![0u8; 16389];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(750), client.read(&mut peek_buf)).await
        {
            if n > 0 {
                peek_buf.truncate(n);
                complete_tls_client_hello(&mut client, &mut peek_buf, 16389).await;
                if let Some(sni) = parse_tls_client_hello_sni(&peek_buf).map(|s| s.hostname) {
                    final_host = sni;
                } else if let Some(http_h) = parse_http_host(&peek_buf) {
                    final_host = http_h;
                }
                initial_payload = peek_buf;
            }
        }
    }

    relay_bidirectional(
        ctx,
        client,
        peer,
        final_host,
        ip_str,
        port,
        initial_payload,
        "socks5",
        &gw_label,
    )
    .await
}

#[derive(Deserialize)]
struct BypassReq {
    seconds: u64,
}

#[derive(Deserialize)]
struct DeleteRuleReq {
    target: String,
}

#[derive(Deserialize)]
struct ConnActReq {
    id: u64,
    action: String,
    #[serde(default)]
    download_bps: Option<u64>,
    #[serde(default)]
    upload_bps: Option<u64>,
    #[serde(default)]
    strict_keep_alive: Option<bool>,
}

#[derive(Deserialize)]
struct DeviceActReq {
    client_ip: String,
    action: String,
    #[serde(default)]
    download_bps: Option<u64>,
    #[serde(default)]
    upload_bps: Option<u64>,
    #[serde(default)]
    strict_keep_alive: Option<bool>,
}

#[derive(Deserialize)]
struct SpeedReq {
    streams: Option<usize>,
}

#[derive(Deserialize)]
struct PresetReq {
    preset: String,
}

fn base64_decode(input: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut val: u32 = 0;
    let mut bits: i32 = -8;
    for b in input.trim().bytes() {
        if b == b'=' {
            break;
        }
        let d = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        val = (val << 6) | (d as u32);
        bits += 6;
        if bits >= 0 {
            out.push(((val >> bits) & 0xFF) as u8);
            bits -= 8;
        }
    }
    String::from_utf8(out).ok()
}

fn check_lan_auth(head: &str, expected_pass: &str) -> bool {
    if expected_pass.is_empty() {
        return true;
    }
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if (k.eq_ignore_ascii_case("x-cellularcurse-password") || k.eq_ignore_ascii_case("x-netpulse-password")) && val == expected_pass {
                return true;
            }
            if k.eq_ignore_ascii_case("authorization") {
                if let Some(b64) = val
                    .strip_prefix("Basic ")
                    .or_else(|| val.strip_prefix("basic "))
                {
                    if let Some(decoded) = base64_decode(b64) {
                        if decoded == expected_pass
                            || decoded
                                .split_once(':')
                                .map(|(_, p)| p == expected_pass)
                                .unwrap_or(false)
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

async fn read_full_http_request(stream: &mut TcpStream) -> Result<(String, String), String> {
    const MAX_REQ_BYTES: usize = 512 * 1024;
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| "http read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        if data.len() > MAX_REQ_BYTES {
            return Err("request too large".to_string());
        }

        if header_end.is_none() {
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let head_str = String::from_utf8_lossy(&data[..pos]);
                for line in head_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
        }

        if let Some(end) = header_end {
            if data.len() >= end + content_len {
                let head = String::from_utf8_lossy(&data[..end - 4]).to_string();
                let body_end = (end + content_len).min(data.len());
                let body = String::from_utf8_lossy(&data[end..body_end]).to_string();
                return Ok((head, body));
            }
        }
    }

    if data.is_empty() {
        return Err("empty request".to_string());
    }
    let text = String::from_utf8_lossy(&data);
    let (h, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    Ok((h.to_string(), b.to_string()))
}

async fn handle_api_client(
    ctx: Arc<AppContext>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Result<(), String> {
    let (head, body) = match read_full_http_request(&mut stream).await {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };

    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let is_public_pac = method == "GET" && matches!(path, "/pac" | "/proxy.pac" | "/wpad.dat");

    if !peer.ip().is_loopback() && !is_public_pac {
        let ui_cfg = ctx.config.read().await.ui.clone();
        if !ui_cfg.allow_lan_dashboard {
            let msg = "{\"error\":\"LAN dashboard is disabled\"}";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }
        if !check_lan_auth(&head, &ui_cfg.lan_password) {
            let msg = "Authentication required for Cellular Curse LAN Dashboard.";
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Cellular Curse\"\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    }

    let (status, content_type, resp_body) = match (method, path) {
        ("OPTIONS", _) => ("204 No Content", "text/plain", String::new()),
        ("GET", "/") | ("GET", "/index.html") => (
            "200 OK",
            "text/html; charset=utf-8",
            dashboard::DASHBOARD_HTML.to_string(),
        ),
        ("GET", "/pac") | ("GET", "/proxy.pac") | ("GET", "/wpad.dat") => {
            let cfg = ctx.config.read().await.clone();
            let proxy_host = if peer.ip().is_loopback() {
                "127.0.0.1".to_string()
            } else {
                let hs_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
                    "bridge100"
                } else {
                    cfg.proxy.hotspot_interface.trim()
                };
                darwin::interface_ipv4_addr(hs_if).unwrap_or_else(|| "172.20.10.1".to_string())
            };
            (
                "200 OK",
                "application/x-ns-proxy-autoconfig; charset=utf-8",
                build_pac_script(&cfg, &proxy_host),
            )
        }
        ("POST", "/api/utun/probe") => match darwin::open_utun() {
            Ok((fd, name)) => {
                #[cfg(unix)]
                if fd >= 0 {
                    let _closed = unsafe { std::fs::File::from_raw_fd(fd) };
                }
                #[cfg(not(unix))]
                let _ = fd;
                (
                    "200 OK",
                    "application/json",
                    serde_json::json!({ "ok": true, "ifname": name }).to_string(),
                )
            }
            Err(e) => (
                "200 OK",
                "application/json",
                format!("{{\"ok\":false,\"errno\":{e}}}"),
            ),
        },
        ("GET", "/api/status") => {
            let cfg = ctx.config.read().await.clone();
            let caps = ctx.caps.read().await.clone();
            let snap = ctx.state.read().await.snapshot(&cfg, &caps);
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        ("POST", "/api/config") => match serde_json::from_str::<CellularCurseConfig>(&body) {
            Ok(mut new_cfg) => {
                let current_dev_pols = ctx.state.read().await.device_policies.clone();
                if new_cfg.device_policies.is_empty() && !current_dev_pols.is_empty() {
                    new_cfg.device_policies = current_dev_pols;
                }
                new_cfg.active_preset = "custom".to_string();
                new_cfg.sanitize();
                let old_cfg = ctx.config.read().await.clone();
                let save_err = match new_cfg.save(&ctx.config_path) {
                    Ok(()) => None,
                    Err(e) => {
                        eprintln!("[cellular-curse] POST /api/config save failed ({}): {e}", ctx.config_path.display());
                        ctx.state.write().await.push_log(
                            "error",
                            "system",
                            "api",
                            "فشل حفظ ملف الإعدادات",
                            format!("{}: {e}", ctx.config_path.display()),
                        );
                        Some(e)
                    }
                };

                let _ = darwin::keep_awake_set(new_cfg.performance.anti_lockscreen_throttle);
                *ctx.config.write().await = new_cfg.clone();
                adblock::sync_global_adblock_config(&new_cfg);
                cellular_curse_core::local_cdn::update_policy(&new_cfg);
                cellular_curse_core::game_servers::apply_config(&new_cfg);
                cellular_curse_core::tcp_stack::set_low_latency_while_downloading(new_cfg.utun.low_latency_while_downloading);

                let _ = dns::flush_dns_cache();
                let caps = ctx.caps.read().await.clone();
                let rt = apply_darwin_runtime_state(&new_cfg, &caps);
                reconcile_utun(&ctx, &new_cfg, &caps).await;
                let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
                let (pf_ok, pf_anchor, pf_msg) = if new_cfg.safe_standby {
                    (false, String::new(), pf::flush_pf_anchor())
                } else {
                    let r = pf::apply_pf_anchor(&new_cfg, nat64, false);
                    (r.applied, r.active_anchor, r.message)
                };

                {
                    let mut st = ctx.state.write().await;
                    st.device_policies = new_cfg.device_policies.clone();
                    let combined = if rt.note.is_empty() {
                        pf_msg.clone()
                    } else {
                        format!("{pf_msg} | {}", rt.note)
                    };
                    st.last_pf_message = combined.clone();
                    update_pf_and_uplink_gateways(
                        &mut st,
                        &new_cfg,
                        &caps,
                        pf_ok,
                        &pf_anchor,
                        &combined,
                        rt.uplink_nd6_disabled,
                        rt.hotspot_nd6_disabled,
                    );
                    st.set_gateway(GatewayStatus {
                        id: "dns".to_string(),
                        name: "بوابة Smart DNS".to_string(),
                        bind_addr: format!("0.0.0.0:{}", new_cfg.dns.listen_port),
                        protocol: format!("{:?}", new_cfg.dns.upstream_mode).to_uppercase(),
                        active: new_cfg.dns.enabled,
                        detail: format!(
                            "DoT: {} | UDP: {}",
                            new_cfg.dns.dot_primary, new_cfg.dns.upstream_primary
                        ),
                        connections_served: 0,
                    });
                    st.push_log(
                        if !new_cfg.safe_standby && !pf_ok { "error" } else { "info" },
                        "config",
                        "api/config",
                        "تم حفظ وتطبيق إعدادات المحرك",
                        combined,
                    );
                    if !new_cfg.safe_standby && new_cfg.deadman_switch_secs > 0 {
                        if st.previous_safe_config.is_none() {
                            st.previous_safe_config = Some(old_cfg);
                        }
                        st.deadman_deadline_unix =
                            Some(now_unix_secs() + new_cfg.deadman_switch_secs);
                    } else {
                        st.deadman_deadline_unix = None;
                        st.previous_safe_config = None;
                    }
                }
                if let Some(e) = save_err {
                    (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        serde_json::json!({ "ok": false, "error": format!("فشل حفظ ملف الإعدادات: {e}") }).to_string(),
                    )
                } else {
                    ("200 OK", "application/json", "{\"ok\":true}".to_string())
                }
            }
            Err(e) => {
                ctx.state.write().await.push_log(
                    "error",
                    "config",
                    "api/config",
                    "رفض إعدادات غير صالحة",
                    e.to_string(),
                );
                (
                    "400 Bad Request",
                    "application/json",
                    serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
                )
            }
        },
        ("POST", "/api/confirm") => {
            let mut st = ctx.state.write().await;
            st.deadman_deadline_unix = None;
            st.previous_safe_config = None;
            st.last_pf_message = "تم تأكيد الإعدادات وحفظها نهائياً.".to_string();
            st.push_log("info", "system", "deadman", "تأكيد الإعدادات", "تم إيقاف مؤقت التراجع التلقائي وحفظ التعديلات.");
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/bypass") => {
            let secs = serde_json::from_str::<BypassReq>(&body)
                .map(|b| b.seconds)
                .unwrap_or(60)
                .min(3600);
            let mut st = ctx.state.write().await;
            st.bypass_until_unix = now_unix_secs() + secs;
            st.push_log(
                "warn",
                "system",
                "api/bypass",
                format!("تفعيل التجاوز المؤقت ({secs} ثانية)"),
                "تم تعطيل الفلاتر وتقييد السرعة مؤقتاً لجميع الاتصالات الجديدة.",
            );
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/reset") => {
            let mut def = CellularCurseConfig::default();
            def.safe_standby = true;
            let _ = def.save(&ctx.config_path);
            let _ = darwin::keep_awake_set(def.performance.anti_lockscreen_throttle);
            let _ = dns::flush_dns_cache();
            let caps = ctx.caps.read().await.clone();
            let rt = apply_darwin_runtime_state(&def, &caps);
            reconcile_utun(&ctx, &def, &caps).await;
            *ctx.config.write().await = def.clone();
            let msg = pf::flush_pf_anchor();
            let mut st = ctx.state.write().await;
            st.deadman_deadline_unix = None;
            st.previous_safe_config = None;
            st.bypass_until_unix = 0;
            st.device_policies.clear();
            st.conn_overrides.clear();
            st.frozen_ids.clear();
            st.last_pf_message = format!("استعادة الطوارئ: {msg}");
            update_pf_and_uplink_gateways(
                &mut st,
                &def,
                &caps,
                false,
                "",
                &msg,
                rt.uplink_nd6_disabled,
                rt.hotspot_nd6_disabled,
            );
            st.push_log("warn", "system", "api/reset", "تنفيذ استعادة الطوارئ", msg);
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/rule") => match serde_json::from_str::<HostRule>(&body) {
            Ok(rule) => {
                let key = rule.target.trim().to_ascii_lowercase();
                let desc = format!(
                    "الهدف: {key} | تحميل: {} | رفع: {} | حظر: {} | اتصال صارم: {}",
                    fmt_rate_ar(rule.download_bps),
                    fmt_rate_ar(rule.upload_bps),
                    rule.blocked,
                    rule.strict_keep_alive
                );
                let mut cfg = ctx.config.write().await;
                cfg.rules.insert(key.clone(), rule);
                cfg.sanitize();
                let _ = cfg.save(&ctx.config_path);
                drop(cfg);
                ctx.state.write().await.push_log("info", "rule", "api/rule", format!("حفظ قاعدة: {key}"), desc);
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        },
        ("POST", "/api/rule/delete") => match serde_json::from_str::<DeleteRuleReq>(&body) {
            Ok(req) => {
                let key = req.target.trim().to_ascii_lowercase();
                let mut cfg = ctx.config.write().await;
                cfg.rules.remove(&key);
                let _ = cfg.save(&ctx.config_path);
                drop(cfg);
                ctx.state.write().await.push_log("info", "rule", "api/rule", format!("حذف قاعدة: {key}"), "تمت إزالة القاعدة من الإعدادات.");
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        },
        ("POST", "/api/conn") => match serde_json::from_str::<ConnActReq>(&body) {
            Ok(req) => {
                let mut st = ctx.state.write().await;
                match req.action.as_str() {
                    "kill" => {
                        st.killed_ids.insert(req.id);
                        st.push_log("warn", "connection", "api/conn", format!("قطع الاتصال #{}", req.id), "تم إنهاء الجلسة بناءً على طلب المستخدم.");
                    }
                    "freeze" => {
                        if st.frozen_ids.contains(&req.id) {
                            st.frozen_ids.remove(&req.id);
                            if let Some(c) = st.connections.get_mut(&req.id) {
                                c.frozen = false;
                            }
                            st.push_log("info", "connection", "api/conn", format!("فك تجميد الاتصال #{}", req.id), "تم استئناف تدفق البيانات.");
                        } else {
                            st.frozen_ids.insert(req.id);
                            if let Some(c) = st.connections.get_mut(&req.id) {
                                c.frozen = true;
                            }
                            st.push_log("warn", "connection", "api/conn", format!("تجميد الاتصال #{}", req.id), "تم إيقاف تدفق البيانات مؤقتاً دون قطع الجلسة.");
                        }
                    }
                    "throttle" => {
                        let target = st
                            .set_connection_limit(req.id, req.download_bps, req.upload_bps, req.strict_keep_alive)
                            .unwrap_or_else(|| format!("#{}", req.id));
                        st.push_log(
                            "info",
                            "connection",
                            "api/conn",
                            format!("تعديل سرعة الاتصال #{} ({target})", req.id),
                            format!(
                                "تحميل: {} | رفع: {} | اتصال صارم: {}",
                                fmt_rate_ar(req.download_bps),
                                fmt_rate_ar(req.upload_bps),
                                req.strict_keep_alive.unwrap_or(false)
                            ),
                        );
                    }
                    "strict" => {
                        if let Some((target, enabled)) = st.set_connection_strict(req.id, req.strict_keep_alive) {
                            st.push_log(
                                "info",
                                "connection",
                                "api/conn",
                                format!("اتصال صارم للرابط #{} ({target})", req.id),
                                if enabled { "تم تفعيل Strict Keep-Alive." } else { "تم إيقاف Strict Keep-Alive." },
                            );
                        }
                    }
                    "clear_limit" => {
                        let _ = st.set_connection_limit(req.id, None, None, Some(false));
                        st.push_log("info", "connection", "api/conn", format!("إلغاء قيود الاتصال #{}", req.id), "عادت السرعة إلى الوضع المفتوح.");
                    }
                    _ => {}
                }
                ("200 OK", "application/json", "{\"ok\":true}".to_string())
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        },
        ("POST", "/api/device") => match serde_json::from_str::<DeviceActReq>(&body) {
            Ok(req) => {
                let ip = req.client_ip.trim().to_string();
                if ip.is_empty() {
                    (
                        "400 Bad Request",
                        "application/json",
                        "{\"ok\":false,\"error\":\"client_ip is required\"}".to_string(),
                    )
                } else {
                    let mut st = ctx.state.write().await;
                    match req.action.as_str() {
                        "throttle" => {
                            let pol = st.device_policies.entry(ip.clone()).or_insert_with(|| DevicePolicy {
                                client_ip: ip.clone(),
                                ..Default::default()
                            });
                            pol.download_bps = req.download_bps.map(|v| v.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
                            pol.upload_bps = req.upload_bps.map(|v| v.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS));
                            if let Some(s) = req.strict_keep_alive {
                                pol.strict_keep_alive = s;
                            }
                            let is_empty = pol.is_empty();
                            if is_empty {
                                st.device_policies.remove(&ip);
                            }
                            st.sync_device_connection_views(&ip);
                            st.push_log(
                                "info",
                                "device",
                                "api/device",
                                format!("تحديد سرعة الجهاز {ip}"),
                                format!(
                                    "تحميل: {} | رفع: {} | اتصال صارم: {}",
                                    fmt_rate_ar(req.download_bps),
                                    fmt_rate_ar(req.upload_bps),
                                    req.strict_keep_alive.unwrap_or(false)
                                ),
                            );
                        }
                        "strict" => {
                            let pol = st.device_policies.entry(ip.clone()).or_insert_with(|| DevicePolicy {
                                client_ip: ip.clone(),
                                ..Default::default()
                            });
                            pol.strict_keep_alive = req.strict_keep_alive.unwrap_or(!pol.strict_keep_alive);
                            let enabled = pol.strict_keep_alive;
                            if pol.is_empty() {
                                st.device_policies.remove(&ip);
                            }
                            st.sync_device_connection_views(&ip);
                            st.push_log(
                                "info",
                                "device",
                                "api/device",
                                format!("اتصال صارم للجهاز {ip}"),
                                if enabled { "تم تفعيل الإبقاء الصارم لجميع اتصالات الجهاز." } else { "تم إيقاف الإبقاء الصارم للجهاز." },
                            );
                        }
                        "toggle_freeze" => {
                            let pol = st.device_policies.entry(ip.clone()).or_insert_with(|| DevicePolicy {
                                client_ip: ip.clone(),
                                ..Default::default()
                            });
                            pol.frozen = !pol.frozen;
                            let frozen = pol.frozen;
                            if pol.is_empty() {
                                st.device_policies.remove(&ip);
                            }
                            st.sync_device_connection_views(&ip);
                            st.push_log(
                                "warn",
                                "device",
                                "api/device",
                                format!("{} الجهاز {ip}", if frozen { "تجميد" } else { "فك تجميد" }),
                                if frozen { "تم إيقاف تدفق البيانات للجهاز مؤقتاً." } else { "تم استئناف تدفق البيانات للجهاز." },
                            );
                        }
                        "toggle_block" => {
                            let pol = st.device_policies.entry(ip.clone()).or_insert_with(|| DevicePolicy {
                                client_ip: ip.clone(),
                                ..Default::default()
                            });
                            pol.blocked = !pol.blocked;
                            let blocked = pol.blocked;
                            if pol.is_empty() {
                                st.device_policies.remove(&ip);
                            }
                            let killed = if blocked { st.kill_device_connections(&ip) } else { 0 };
                            st.push_log(
                                "warn",
                                "device",
                                "api/device",
                                format!("{} الجهاز {ip}", if blocked { "حظر" } else { "فك حظر" }),
                                format!("عدد الاتصالات المقطوعة فوراً: {killed}"),
                            );
                        }
                        "kill" => {
                            let killed = st.kill_device_connections(&ip);
                            st.push_log(
                                "warn",
                                "device",
                                "api/device",
                                format!("قطع اتصالات الجهاز {ip}"),
                                format!("تم إنهاء {killed} اتصال نشط."),
                            );
                        }
                        "clear" => {
                            st.device_policies.remove(&ip);
                            st.sync_device_connection_views(&ip);
                            st.push_log("info", "device", "api/device", format!("تصفير قيود الجهاز {ip}"), "أصبح الجهاز بدون قيود سرعة أو تجميد أو حظر.");
                        }
                        _ => {}
                    }
                    let latest_policies = st.device_policies.clone();
                    drop(st);
                    let mut cfg = ctx.config.write().await;
                    cfg.device_policies = latest_policies;
                    let _ = cfg.save(&ctx.config_path);
                    ("200 OK", "application/json", "{\"ok\":true}".to_string())
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        },
        ("GET", "/api/ipv6/status") => {
            let cfg = ctx.config.read().await.clone();
            let caps = ctx.caps.read().await.clone();
            let cur = ctx.state.read().await.ipv6_status.clone();
            let fresh = build_ipv6_enforcement_status(
                &cfg,
                &caps,
                cur.pf_anchor_loaded,
                &cur.pf_active_anchor,
                cur.uplink_nd6_disabled,
                cur.hotspot_nd6_disabled,
            );
            ctx.state.write().await.ipv6_status = fresh.clone();
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::to_string(&fresh).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        ("POST", "/api/dns/flush") => {
            let epoch = dns::flush_dns_cache();
            ctx.state.write().await.push_log(
                "info",
                "dns",
                "api/dns/flush",
                "تم مسح ذاكرة التخزين المؤقت لـ Smart DNS",
                format!("تمت ترقية جيل الكاش إلى #{epoch} لإزالة سجلات AAAA/IPv6 القديمة فوراً."),
            );
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::json!({ "ok": true, "epoch": epoch }).to_string(),
            )
        }
        ("POST", "/api/preset") => match serde_json::from_str::<PresetReq>(&body) {
            Ok(req) => {
                let mut new_cfg = ctx.config.read().await.clone();
                match new_cfg.apply_preset(&req.preset) {
                    Ok(preset_msg) => {
                        let _ = new_cfg.save(&ctx.config_path);
                        let _ = darwin::keep_awake_set(new_cfg.performance.anti_lockscreen_throttle);
                        let _ = dns::flush_dns_cache();
                        *ctx.config.write().await = new_cfg.clone();
                        cellular_curse_core::local_cdn::update_policy(&new_cfg);
                cellular_curse_core::game_servers::apply_config(&new_cfg);
                cellular_curse_core::tcp_stack::set_low_latency_while_downloading(new_cfg.utun.low_latency_while_downloading);

                        let caps = ctx.caps.read().await.clone();
                        let rt = apply_darwin_runtime_state(&new_cfg, &caps);
                        reconcile_utun(&ctx, &new_cfg, &caps).await;
                        let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;
                        let (pf_ok, pf_anchor, pf_msg) = if new_cfg.safe_standby {
                            (false, String::new(), pf::flush_pf_anchor())
                        } else {
                            let r = pf::apply_pf_anchor(&new_cfg, nat64, false);
                            (r.applied, r.active_anchor, r.message)
                        };
                        let combined = if rt.note.is_empty() {
                            format!("{preset_msg} | {pf_msg}")
                        } else {
                            format!("{preset_msg} | {pf_msg} | {}", rt.note)
                        };
                        let ipv6_snap = {
                            let mut st = ctx.state.write().await;
                            st.last_pf_message = combined.clone();
                            update_pf_and_uplink_gateways(
                                &mut st,
                                &new_cfg,
                                &caps,
                                pf_ok,
                                &pf_anchor,
                                &combined,
                                rt.uplink_nd6_disabled,
                                rt.hotspot_nd6_disabled,
                            );
                            st.push_log(
                                "info",
                                "config",
                                "api/preset",
                                format!("تفعيل الوضع الجاهز: {}", req.preset),
                                combined.clone(),
                            );
                            st.ipv6_status.clone()
                        };
                        (
                            "200 OK",
                            "application/json; charset=utf-8",
                            serde_json::json!({
                                "ok": true,
                                "message": preset_msg,
                                "last_pf_message": combined,
                                "ipv6_status": ipv6_snap,
                                "config": new_cfg
                            })
                            .to_string(),
                        )
                    }
                    Err(e) => (
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        serde_json::json!({ "ok": false, "error": e }).to_string(),
                    ),
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            ),
        },
        ("GET", "/api/adblock") => {
            let snap = adblock::snapshot_global(adblock::MAX_RECENT_LOGS);
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        ("POST", "/api/adblock/toggle") => {
            #[derive(Deserialize)]
            struct ToggleReq {
                enabled: bool,
            }
            match serde_json::from_str::<ToggleReq>(&body) {
                Ok(req) => {
                    let mut cfg = ctx.config.read().await.clone();
                    cfg.adblock.enabled = req.enabled;
                    if let Err(e) = cfg.save(&ctx.config_path) {
                        eprintln!(
                            "[cellular-curse] POST /api/adblock/toggle save failed ({}): {e}",
                            ctx.config_path.display()
                        );
                    }
                    *ctx.config.write().await = cfg.clone();
                    adblock::global_adblock().set_enabled(req.enabled);
                    let _ = dns::flush_dns_cache();
                    ctx.state.write().await.push_log(
                        "info",
                        "dns",
                        "api/adblock",
                        if req.enabled {
                            "تم تفعيل حجب الإعلانات والمتتبعات"
                        } else {
                            "تم إيقاف حجب الإعلانات والمتتبعات"
                        },
                        format!("enabled={} | تم مسح كاش DNS", req.enabled),
                    );
                    let snap = adblock::snapshot_global(100);
                    (
                        "200 OK",
                        "application/json; charset=utf-8",
                        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()),
                    )
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    serde_json::json!({"error": e.to_string()}).to_string(),
                ),
            }
        }
        ("POST", "/api/adblock/reset") => {
            adblock::reset_stats_global();
            ctx.state.write().await.push_log(
                "info",
                "dns",
                "api/adblock",
                "تم تصفير إحصائيات وسجل حجب الإعلانات",
                "تم مسح العدادات والسجل الحديث.",
            );
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::to_string(&adblock::snapshot_global(100))
                    .unwrap_or_else(|_| "{}".to_string()),
            )
        }
        ("POST", "/api/adblock/update") => {
            let cfg_snap = ctx.config.read().await.clone();
            tokio::spawn(async move {
                let _ = adblock::global_adblock().update_lists(&cfg_snap, true).await;
            });
            (
                "200 OK",
                "application/json; charset=utf-8",
                r#"{"ok":true,"updating":true}"#.to_string(),
            )
        }
        ("POST", "/api/game-servers") => {
            #[derive(serde::Deserialize)]
            struct GsReq {
                action: String,
                #[serde(default)]
                kind: String,
                #[serde(default)]
                value: String,
                #[serde(default, deserialize_with = "de_u64_loose")]
                download_bps: u64,
                #[serde(default, deserialize_with = "de_u64_loose")]
                upload_bps: u64,
                #[serde(default, deserialize_with = "de_u32_loose")]
                delay_ms: u32,
                #[serde(default, deserialize_with = "de_u32_loose")]
                jitter_ms: u32,
                #[serde(default)]
                jitter_mode: String,
                #[serde(default)]
                direction: String,
                #[serde(default, deserialize_with = "de_u32_loose")]
                up_delay_ms: u32,
                #[serde(default, deserialize_with = "de_u32_loose")]
                up_jitter_ms: u32,
                #[serde(default, deserialize_with = "de_u32_loose")]
                down_delay_ms: u32,
                #[serde(default, deserialize_with = "de_u32_loose")]
                down_jitter_ms: u32,
                #[serde(default)]
                up_jitter_mode: String,
                #[serde(default)]
                down_jitter_mode: String,
                #[serde(default)]
                client: String,
                #[serde(default, deserialize_with = "de_u32_loose")]
                port: u32,
            }
            match serde_json::from_str::<GsReq>(&body) {
                Ok(req) => {
                    use cellular_curse_core::game_servers as gs;
                    let mut cfg = ctx.config.read().await.clone();
                    let act = req.action.trim().to_ascii_lowercase();
                    let res: Result<String, String> = (|| {
                        match act.as_str() {
                            "block" => {
                                let b = gs::normalize_block(&gs::GameServerBlock { kind: req.kind.clone(), value: req.value.clone() }).ok_or("قيمة الحظر غير صالحة")?;
                                if !cfg.game_server_blocks.contains(&b) { cfg.game_server_blocks.push(b); }
                                Ok("تم حظر السيرفر".into())
                            }
                            "unblock" => {
                                let b = gs::normalize_block(&gs::GameServerBlock { kind: req.kind.clone(), value: req.value.clone() }).ok_or("قيمة الحظر غير صالحة")?;
                                cfg.game_server_blocks.retain(|x| *x != b);
                                Ok("تم إلغاء الحظر".into())
                            }
                            "limit" => {
                                let l = gs::normalize_limit(&gs::GameServerLimit { kind: req.kind.clone(), value: req.value.clone(), download_bps: req.download_bps, upload_bps: req.upload_bps }).ok_or("قيمة الحد غير صالحة")?;
                                cfg.game_server_limits.retain(|x| !(x.kind == l.kind && x.value == l.value));
                                if l.download_bps > 0 || l.upload_bps > 0 { cfg.game_server_limits.push(l); }
                                Ok("تم حفظ حد السرعة".into())
                            }
                            "remove_limit" => {
                                let l = gs::normalize_limit(&gs::GameServerLimit { kind: req.kind.clone(), value: req.value.clone(), download_bps: 0, upload_bps: 0 }).ok_or("قيمة الحد غير صالحة")?;
                                cfg.game_server_limits.retain(|x| !(x.kind == l.kind && x.value == l.value));
                                Ok("تمت إزالة حد السرعة".into())
                            }
                            "delay" => {
                                let d = gs::normalize_delay(&gs::GameServerDelay { kind: req.kind.clone(), value: req.value.clone(), delay_ms: req.delay_ms, jitter_ms: req.jitter_ms, jitter_mode: req.jitter_mode.clone(), direction: req.direction.clone(), up_delay_ms: req.up_delay_ms, up_jitter_ms: req.up_jitter_ms, down_delay_ms: req.down_delay_ms, down_jitter_ms: req.down_jitter_ms, up_jitter_mode: req.up_jitter_mode.clone(), down_jitter_mode: req.down_jitter_mode.clone() }).ok_or("قيمة التأخير غير صالحة")?;
                                cfg.game_server_delays.retain(|x| !(x.kind == d.kind && x.value == d.value));
                                if d.delay_ms > 0 || d.jitter_ms > 0 || d.up_delay_ms > 0 || d.up_jitter_ms > 0 || d.down_delay_ms > 0 || d.down_jitter_ms > 0 { cfg.game_server_delays.push(d); }
                                Ok("تم حفظ التأخير".into())
                            }
                            "remove_delay" => {
                                let d = gs::normalize_delay(&gs::GameServerDelay { kind: req.kind.clone(), value: req.value.clone(), delay_ms: 0, jitter_ms: 0, jitter_mode: String::new(), direction: String::new(), up_delay_ms: 0, up_jitter_ms: 0, down_delay_ms: 0, down_jitter_ms: 0, up_jitter_mode: String::new(), down_jitter_mode: String::new() }).ok_or("قيمة التأخير غير صالحة")?;
                                cfg.game_server_delays.retain(|x| !(x.kind == d.kind && x.value == d.value));
                                Ok("تمت إزالة التأخير".into())
                            }
                            "clear_flows" => {
                                // Display-only; rules untouched.
                                let n = gs::forget_flows(None, None, None);
                                Ok(format!("تم مسح {n} من السيرفرات المعروضة"))
                            }
                            "forget_flow" => {
                                let ip = req.value.trim().parse::<std::net::Ipv4Addr>().map_err(|_| "عنوان السيرفر غير صالح")?;
                                let client = if req.client.trim().is_empty() { None } else { Some(req.client.trim()) };
                                let port = if req.port > 0 && req.port <= 65535 { Some(req.port as u16) } else { None };
                                let n = gs::forget_flows(client, Some(ip), port);
                                Ok(format!("تم مسح {n} من السيرفرات المعروضة"))
                            }
                            _ => Err("إجراء غير معروف".into()),
                        }
                    })();
                    match res {
                        Ok(msg) => {
                            let save = cfg.save(&ctx.config_path);
                            *ctx.config.write().await = cfg.clone();
                            gs::apply_config(&cfg);
                            match save {
                                Ok(()) => ("200 OK", "application/json; charset=utf-8", serde_json::json!({"ok": true, "message": msg, "game_servers": gs::snapshot()}).to_string()),
                                Err(e) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"ok": false, "error": format!("فشل حفظ config.toml: {e}")}).to_string()),
                            }
                        }
                        Err(e) => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"ok": false, "error": e}).to_string()),
                    }
                }
                Err(e) => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"ok": false, "error": e.to_string()}).to_string()),
            }
        }
        ("POST", "/api/logs/clear") => {
            ctx.state.write().await.clear_logs();
            ("200 OK", "application/json", "{\"ok\":true}".to_string())
        }
        ("POST", "/api/speedtest") => {
            let streams = serde_json::from_str::<SpeedReq>(&body)
                .ok()
                .and_then(|r| r.streams)
                .unwrap_or(4);
            let report = speedtest::run_speed_trigger(streams).await;
            {
                let mut st = ctx.state.write().await;
                st.last_speedtest = Some(report.clone());
                st.push_log(
                    "info",
                    "system",
                    "speedtest",
                    "اكتمال اختبار وتنشيط السرعة",
                    format!(
                        "سقف المحرك المحلي: {:.0} Mbps | {}",
                        report.loopback_engine_mbps, report.throttle_hint_ar
                    ),
                );
            }
            (
                "200 OK",
                "application/json",
                serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_string(),
        ),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-CellularCurse-Password, X-NetPulse-Password\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_explicit_http_request_rewrites_uri_and_strips_proxy_connection() {
        let raw = b"GET http://example.com:8080/test?a=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nUser-Agent: Test\r\n\r\n";
        let out = normalize_explicit_http_request(raw, "http://example.com:8080/test?a=1");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.starts_with("GET /test?a=1 HTTP/1.1\r\n"));
        assert!(!text.to_ascii_lowercase().contains("proxy-connection:"));
        assert!(text.contains("Host: example.com:8080\r\n"));
        assert!(text.contains("User-Agent: Test\r\n"));
    }

    #[test]
    fn normalize_explicit_http_request_handles_root_path() {
        let raw = b"GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let out = normalize_explicit_http_request(raw, "http://example.com");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.starts_with("GET / HTTP/1.1\r\n"));
    }
}

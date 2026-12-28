use crate::config::{default_pf_rules_path, detect_jbroot, CellularCurseConfig};
use crate::darwin;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Sub-anchor under iOS's built-in `com.apple/*` anchor so rules are actually evaluated by XNU PF.
pub const PF_APPLE_ANCHOR_NAME: &str = "com.apple/cellularcurse";
pub const PF_ANCHOR_NAME: &str = "cellularcurse";
pub const PF_LEGACY_ANCHOR_NAME: &str = "netpulse";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PfApplyResult {
    pub applied: bool,
    pub dry_run: bool,
    pub pfctl_path: String,
    pub active_anchor: String,
    pub rules_generated: String,
    pub message: String,
}

pub fn find_pfctl() -> Option<String> {
    let jb = detect_jbroot();
    let candidates = [
        "/sbin/pfctl".to_string(),
        format!("{jb}/sbin/pfctl"),
        format!("{jb}/usr/sbin/pfctl"),
        "/var/jb/sbin/pfctl".to_string(),
        "/usr/sbin/pfctl".to_string(),
    ];
    for p in candidates {
        if Path::new(&p).exists() {
            return Some(p);
        }
    }
    None
}

/// Derives hotspot gateway IP and exact CIDR subnet dynamically from `hotspot_if` (e.g. `172.20.10.0/28` on iOS).
pub fn resolve_hotspot_gateway(hotspot_if: &str) -> (String, String) {
    if let Some((gw, cidr)) = darwin::interface_ipv4_cidr(hotspot_if) {
        if gw.split('.').count() == 4 && cidr.contains('/') {
            return (gw, cidr);
        }
    }
    let gw = darwin::interface_ipv4_addr(hotspot_if)
        .filter(|ip| ip.split('.').count() == 4)
        .unwrap_or_else(|| "172.20.10.1".to_string());
    let parts: Vec<&str> = gw.split('.').collect();
    let subnet = if parts.len() == 4 {
        format!("{}.{}.{}.0/28", parts[0], parts[1], parts[2])
    } else {
        "172.20.10.0/28".to_string()
    };
    (gw, subnet)
}

pub fn generate_anchor_rules_with_gateway(
    cfg: &CellularCurseConfig,
    nat64_detected: bool,
    hotspot_gw: &str,
    hotspot_subnet: &str,
) -> String {
    let mut lines = Vec::new();
    lines.push("# Cellular Curse Isolated PF Anchor (Safe-Rollback & Real IPv6 Lockdown)".to_string());

    if cfg.safe_standby {
        lines.push("# Safe-Standby active: pass-through only".to_string());
        return lines.join("\n") + "\n";
    }

    let hotspot_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100"
    } else {
        cfg.proxy.hotspot_interface.trim()
    };

    // 1. Translation rules (rdr) MUST precede filter rules in PF
    // Redirect to the hotspot gateway IPv4 (e.g. 172.20.10.1) instead of 127.0.0.1 so XNU PF
    // delivers bridge100 frames reliably to the daemon's 0.0.0.0 listeners without martian drops.
    if cfg.proxy.strict_proxy_enabled {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto tcp from any to ! {hotspot_gw} port {{ 80, 443, 8080, 8443 }} -> {hotspot_gw} port {}",
            cfg.proxy.transparent_port
        ));
    }

    if cfg.dns.enabled && (cfg.proxy.strict_proxy_enabled || cfg.effective_block_clients_ipv6()) {
        lines.push(format!(
            "rdr pass on {hotspot_if} inet proto udp from any to any port 53 -> {hotspot_gw} port {}",
            cfg.dns.listen_port
        ));
    }

    // 1b. Keep Pure Rust utun tunnel IP free from PF filter interference/loops
    if cfg.utun.enabled {
        let tun_ip = if cfg.utun.tunnel_ip.trim().is_empty() {
            "198.18.0.1"
        } else {
            cfg.utun.tunnel_ip.trim()
        };
        lines.push(format!("pass quick inet from {tun_ip} to any"));
        lines.push(format!("pass quick inet from any to {tun_ip}"));
    }

    // 2. Client isolation on hotspot subnet (allow gateway first)
    if cfg.proxy.client_isolation {
        lines.push(format!(
            "pass in quick on {hotspot_if} inet from {hotspot_subnet} to {hotspot_gw}"
        ));
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet from {hotspot_subnet} to {hotspot_subnet}"
        ));
    }

    // 3. Block hardcoded DoH/DoT resolvers from hotspot clients
    if cfg.dns.block_hardcoded_doh {
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet proto {{ tcp, udp }} to {{ 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112 }} port {{ 443, 853 }}"
        ));
    }

    // 4. QUIC (UDP/443) blocking so traffic falls back cleanly to inspected TCP/TLS
    // Also enforce on hotspot_if whenever strict transparent proxy is active so clients cannot bypass Anti-DPI via QUIC.
    if cfg.proxy.block_quic_udp443 || cfg.proxy.strict_proxy_enabled {
        let action = if cfg.ipv6.fast_reject {
            "block return-icmp"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{action} in quick on {hotspot_if} proto udp to any port 443"
        ));
        if cfg.proxy.block_quic_udp443 {
            lines.push(
                "block drop out quick inet proto udp from ! 127.0.0.1 to any port 443".to_string(),
            );
            lines.push(
                "block drop out quick inet6 proto udp from ! ::1 to any port 443".to_string(),
            );
        }
    }

    // 5. Real IPv6 blocking for connected hotspot/LAN clients (TCP + UDP + ICMPv6 RA/RS)
    if cfg.effective_block_clients_ipv6() {
        let tcp_action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{tcp_action} in quick on {hotspot_if} inet6 proto tcp from any to any"
        ));
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet6 proto udp from any to any"
        ));
        lines.push(format!(
            "block drop out quick on {hotspot_if} inet6 proto {{ tcp, udp }} from any to any"
        ));
        lines.push(format!(
            "block drop in quick on {hotspot_if} inet6 proto ipv6-icmp icmp6-type {{ routersol, routeradv }}"
        ));
        lines.push(format!(
            "block drop out quick on {hotspot_if} inet6 proto ipv6-icmp icmp6-type {{ routersol, routeradv }}"
        ));
    }

    // 6. Real IPv6 blocking for the iPhone itself (TCP + UDP + ICMPv6 RA/RS; loopback ::1 stays open)
    if cfg.effective_block_iphone_ipv6(nat64_detected) {
        let tcp_action = if cfg.ipv6.fast_reject {
            "block return-rst"
        } else {
            "block drop"
        };
        lines.push(format!(
            "{tcp_action} out quick inet6 proto tcp from any to ! ::1"
        ));
        lines.push(
            "block drop out quick inet6 proto udp from any to ! ::1".to_string(),
        );
        lines.push(
            "block drop in quick inet6 proto { tcp, udp } from ! ::1 to any".to_string(),
        );
        lines.push(
            "block drop out quick inet6 proto ipv6-icmp icmp6-type { routersol, routeradv }"
                .to_string(),
        );
    }

    lines.join("\n") + "\n"
}

pub fn generate_anchor_rules(cfg: &CellularCurseConfig, nat64_detected: bool) -> String {
    let hotspot_if = if cfg.proxy.hotspot_interface.trim().is_empty() {
        "bridge100"
    } else {
        cfg.proxy.hotspot_interface.trim()
    };
    let (gw, subnet) = resolve_hotspot_gateway(hotspot_if);
    generate_anchor_rules_with_gateway(cfg, nat64_detected, &gw, &subnet)
}

pub fn apply_kernel_sysctl(cfg: &CellularCurseConfig) {
    if cfg.ttl.custom_iphone_ttl_enabled && !cfg.safe_standby {
        let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", i32::from(cfg.ttl.iphone_ttl));
        let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", i32::from(cfg.ttl.iphone_ttl));
    } else if cfg.safe_standby {
        let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", 64);
        let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", 64);
    }

    if cfg.effective_block_clients_ipv6() {
        let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 0);
    } else if !cfg.safe_standby {
        let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 1);
    }
}

pub fn apply_pf_anchor(
    cfg: &CellularCurseConfig,
    nat64_detected: bool,
    dry_run: bool,
) -> PfApplyResult {
    let rules = generate_anchor_rules(cfg, nat64_detected);
    if !dry_run {
        apply_kernel_sysctl(cfg);
    }

    let Some(pfctl) = find_pfctl() else {
        return PfApplyResult {
            applied: false,
            dry_run,
            pfctl_path: String::new(),
            active_anchor: String::new(),
            rules_generated: rules,
            message: "وضع النفق الخالص (Pure Rust utun + BPF + ND6 + sysctl) نشط بدون الحاجة إلى pfctl.".to_string(),
        };
    };

    let rules_path = default_pf_rules_path();
    if let Some(parent) = rules_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(&rules_path, &rules) {
        return PfApplyResult {
            applied: false,
            dry_run,
            pfctl_path: pfctl,
            active_anchor: String::new(),
            rules_generated: rules,
            message: format!("تعذر كتابة ملف قواعد PF: {e}"),
        };
    }

    if dry_run {
        return PfApplyResult {
            applied: false,
            dry_run: true,
            pfctl_path: pfctl,
            active_anchor: PF_APPLE_ANCHOR_NAME.to_string(),
            rules_generated: rules,
            message: "وضع المحاكاة الآمنة (Dry-Run): تم توليد القواعد دون تطبيقها على النواة.".to_string(),
        };
    }

    // Ensure PF is enabled via reference-counted `pfctl -E` (safe on iOS/Darwin)
    let _ = Command::new(&pfctl).arg("-E").output();

    // Primary attempt: load into `com.apple/cellularcurse` (evaluated by default iOS /etc/pf.conf `anchor "com.apple/*"`)
    let primary = Command::new(&pfctl)
        .args(["-a", PF_APPLE_ANCHOR_NAME, "-f"])
        .arg(&rules_path)
        .output();

    if let Ok(o) = primary {
        if o.status.success() {
            // Also mirror into top-level anchor for diagnostics/compatibility
            let _ = Command::new(&pfctl)
                .args(["-a", PF_ANCHOR_NAME, "-f"])
                .arg(&rules_path)
                .output();
            return PfApplyResult {
                applied: true,
                dry_run: false,
                pfctl_path: pfctl,
                active_anchor: PF_APPLE_ANCHOR_NAME.to_string(),
                rules_generated: rules,
                message: format!(
                    "تم تفعيل PF وتحميل قواعد Cellular Curse فعلياً داخل {PF_APPLE_ANCHOR_NAME}."
                ),
            };
        }
    }

    // Fallback: standalone anchor
    let fallback = Command::new(&pfctl)
        .args(["-a", PF_ANCHOR_NAME, "-f"])
        .arg(&rules_path)
        .output();

    match fallback {
        Ok(o) if o.status.success() => PfApplyResult {
            applied: true,
            dry_run: false,
            pfctl_path: pfctl,
            active_anchor: PF_ANCHOR_NAME.to_string(),
            rules_generated: rules,
            message: format!("تم تحميل قواعد Cellular Curse داخل {PF_ANCHOR_NAME}."),
        },
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            PfApplyResult {
                applied: false,
                dry_run: false,
                pfctl_path: pfctl,
                active_anchor: String::new(),
                rules_generated: rules,
                message: format!(
                    "تعذر تحميل قواعد PF عبر pfctl (يعمل ND6 والبروكسي): {err}"
                ),
            }
        }
        Err(e) => PfApplyResult {
            applied: false,
            dry_run: false,
            pfctl_path: pfctl,
            active_anchor: String::new(),
            rules_generated: rules,
            message: format!("فشل تشغيل pfctl: {e}"),
        },
    }
}

pub fn flush_pf_anchor() -> String {
    let _ = darwin::sysctl_set_i32("net.inet.ip.ttl", 64);
    let _ = darwin::sysctl_set_i32("net.inet6.ip6.hlim", 64);
    let _ = darwin::sysctl_set_i32("net.inet6.ip6.forwarding", 1);
    if let Some(pfctl) = find_pfctl() {
        for anc in [PF_APPLE_ANCHOR_NAME, PF_ANCHOR_NAME, PF_LEGACY_ANCHOR_NAME] {
            let _ = Command::new(&pfctl).args(["-a", anc, "-F", "all"]).output();
        }
        format!(
            "Flushed PF anchors ({PF_APPLE_ANCHOR_NAME}, {PF_ANCHOR_NAME}) via {pfctl} and restored defaults."
        )
    } else {
        "Restored default state (pfctl not present on host).".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_standby_generates_empty_rules() {
        let mut cfg = CellularCurseConfig::default();
        cfg.safe_standby = true;
        cfg.proxy.strict_proxy_enabled = true;

        let rules = generate_anchor_rules_with_gateway(&cfg, false, "172.20.10.1", "172.20.10.0/24");
        assert!(rules.contains("Safe-Standby"));
        assert!(!rules.contains("rdr pass"));
        assert!(!rules.contains("block "));
    }

    #[test]
    fn ipv6_lockdown_blocks_tcp_udp_and_ra_for_both_iphone_and_clients() {
        let mut cfg = CellularCurseConfig::default();
        cfg.safe_standby = false;
        cfg.ipv6.iphone_ipv6_enabled = false;
        cfg.ipv6.clients_ipv6_enabled = false;
        cfg.ipv6.force_block_ipv6_override = true;

        let rules = generate_anchor_rules_with_gateway(&cfg, true, "172.20.10.1", "172.20.10.0/24");
        assert!(rules.contains("out quick inet6 proto tcp from any to ! ::1"));
        assert!(rules.contains("out quick inet6 proto udp from any to ! ::1"));
        assert!(rules.contains("on bridge100 inet6 proto udp"));
        assert!(rules.contains("icmp6-type { routersol, routeradv }"));
    }

    #[test]
    fn nat64_guard_blocks_override_unless_forced() {
        let mut cfg = CellularCurseConfig::default();
        cfg.ipv6.iphone_ipv6_enabled = false;
        cfg.ipv6.nat64_safety_guard = true;
        cfg.ipv6.force_block_ipv6_override = false;

        let rules = generate_anchor_rules_with_gateway(&cfg, true, "172.20.10.1", "172.20.10.0/24");
        assert!(!rules.contains("out quick inet6 proto tcp from any to ! ::1"));

        cfg.ipv6.force_block_ipv6_override = true;
        let rules2 = generate_anchor_rules_with_gateway(&cfg, true, "172.20.10.1", "172.20.10.0/24");
        assert!(rules2.contains("out quick inet6 proto tcp from any to ! ::1"));
    }

    #[test]
    fn strict_proxy_redirects_hotspot_to_gateway_ip_and_blocks_client_quic() {
        let mut cfg = CellularCurseConfig::default();
        cfg.proxy.strict_proxy_enabled = true;
        cfg.dns.enabled = true;
        let rules = generate_anchor_rules_with_gateway(&cfg, false, "172.20.10.1", "172.20.10.0/24");
        assert!(rules.contains("port { 80, 443, 8080, 8443 } -> 172.20.10.1 port 10800"));
        assert!(rules.contains("port 53 -> 172.20.10.1 port 10553"));
        assert!(rules.contains("on bridge100 proto udp to any port 443"));
    }

    #[test]
    fn quic_outbound_block_exempts_loopback_v4_and_v6() {
        let mut cfg = CellularCurseConfig::default();
        cfg.proxy.block_quic_udp443 = true;
        let rules = generate_anchor_rules_with_gateway(&cfg, false, "172.20.10.1", "172.20.10.0/24");
        assert!(rules.contains("block drop out quick inet proto udp from ! 127.0.0.1 to any port 443"));
        assert!(rules.contains("block drop out quick inet6 proto udp from ! ::1 to any port 443"));
    }
}

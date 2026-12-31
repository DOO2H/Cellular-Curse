import Foundation

struct LogEntry: Codable, Identifiable {
    var id: UInt64 { seq }
    var seq: UInt64
    var timestamp_unix: UInt64
    var level: String
    var category: String
    var gateway: String
    var title: String
    var details: String
}

struct GatewayStatus: Codable, Identifiable {
    var id: String
    var name: String
    var bind_addr: String
    var protocol_name: String
    var active: Bool
    var detail: String
    var connections_served: UInt64

    enum CodingKeys: String, CodingKey {
        case id, name, bind_addr, active, detail, connections_served
        case protocol_name = "protocol"
    }
}

struct DevicePolicy: Codable, Equatable {
    var client_ip: String
    var download_bps: UInt64?
    var upload_bps: UInt64?
    var frozen: Bool
    var blocked: Bool
    var strict_keep_alive: Bool
}

struct DeviceSummary: Codable, Identifiable {
    var id: String { client_ip }
    var client_ip: String
    var label: String
    var active_connections: Int
    var total_connections: Int
    var bytes_down: UInt64
    var bytes_up: UInt64
    var last_seen: UInt64
    var frozen: Bool
    var blocked: Bool
    var strict_keep_alive: Bool
    var download_bps: UInt64?
    var upload_bps: UInt64?
}

struct Ipv6EnforcementStatus: Codable, Equatable {
    var iphone_blocked_effective: Bool
    var clients_blocked_effective: Bool
    var nat64_guard_holding: Bool
    var force_override_active: Bool
    var pf_anchor_loaded: Bool
    var pf_active_anchor: String
    var uplink_iface: String
    var uplink_nd6_disabled: Bool
    var hotspot_iface: String
    var hotspot_nd6_disabled: Bool
    var uplink_global_v6_addrs: [String]
    var hotspot_global_v6_addrs: [String]
    var summary_ar: String

    init(
        iphone_blocked_effective: Bool = false,
        clients_blocked_effective: Bool = false,
        nat64_guard_holding: Bool = false,
        force_override_active: Bool = false,
        pf_anchor_loaded: Bool = false,
        pf_active_anchor: String = "",
        uplink_iface: String = "",
        uplink_nd6_disabled: Bool = false,
        hotspot_iface: String = "bridge100",
        hotspot_nd6_disabled: Bool = false,
        uplink_global_v6_addrs: [String] = [],
        hotspot_global_v6_addrs: [String] = [],
        summary_ar: String = ""
    ) {
        self.iphone_blocked_effective = iphone_blocked_effective
        self.clients_blocked_effective = clients_blocked_effective
        self.nat64_guard_holding = nat64_guard_holding
        self.force_override_active = force_override_active
        self.pf_anchor_loaded = pf_anchor_loaded
        self.pf_active_anchor = pf_active_anchor
        self.uplink_iface = uplink_iface
        self.uplink_nd6_disabled = uplink_nd6_disabled
        self.hotspot_iface = hotspot_iface
        self.hotspot_nd6_disabled = hotspot_nd6_disabled
        self.uplink_global_v6_addrs = uplink_global_v6_addrs
        self.hotspot_global_v6_addrs = hotspot_global_v6_addrs
        self.summary_ar = summary_ar
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        iphone_blocked_effective = try c.decodeIfPresent(Bool.self, forKey: .iphone_blocked_effective) ?? false
        clients_blocked_effective = try c.decodeIfPresent(Bool.self, forKey: .clients_blocked_effective) ?? false
        nat64_guard_holding = try c.decodeIfPresent(Bool.self, forKey: .nat64_guard_holding) ?? false
        force_override_active = try c.decodeIfPresent(Bool.self, forKey: .force_override_active) ?? false
        pf_anchor_loaded = try c.decodeIfPresent(Bool.self, forKey: .pf_anchor_loaded) ?? false
        pf_active_anchor = try c.decodeIfPresent(String.self, forKey: .pf_active_anchor) ?? ""
        uplink_iface = try c.decodeIfPresent(String.self, forKey: .uplink_iface) ?? ""
        uplink_nd6_disabled = try c.decodeIfPresent(Bool.self, forKey: .uplink_nd6_disabled) ?? false
        hotspot_iface = try c.decodeIfPresent(String.self, forKey: .hotspot_iface) ?? "bridge100"
        hotspot_nd6_disabled = try c.decodeIfPresent(Bool.self, forKey: .hotspot_nd6_disabled) ?? false
        uplink_global_v6_addrs = try c.decodeIfPresent([String].self, forKey: .uplink_global_v6_addrs) ?? []
        hotspot_global_v6_addrs = try c.decodeIfPresent([String].self, forKey: .hotspot_global_v6_addrs) ?? []
        summary_ar = try c.decodeIfPresent(String.self, forKey: .summary_ar) ?? ""
    }
}

struct UtunStatus: Codable, Equatable {
    var active: Bool
    var ifname: String
    var tunnel_ip: String
    var peer_ip: String
    var mtu: UInt16
    var uplink_iface: String
    var routes_installed: Bool
    var packets_rx: UInt64
    var packets_tx: UInt64
    var bytes_rx: UInt64
    var bytes_tx: UInt64
    var dns_intercepted: UInt64
    var icmp_replied: UInt64
    var ipv6_dropped: UInt64
    var udp_sessions: Int
    var tcp_sessions: Int
    var hotspot_router_active: Bool
    var hotspot_packets_rx: UInt64
    var hotspot_packets_tx: UInt64
    var hotspot_clients_learned: Int
    var ip_forwarding_disabled: Bool
    var panics_recovered: UInt64
    var max_pkt_us_1m: UInt64
    var last_error: String

    init(
        active: Bool = false,
        ifname: String = "",
        tunnel_ip: String = "198.18.0.1",
        peer_ip: String = "198.18.0.2",
        mtu: UInt16 = 1420,
        uplink_iface: String = "",
        routes_installed: Bool = false,
        packets_rx: UInt64 = 0,
        packets_tx: UInt64 = 0,
        bytes_rx: UInt64 = 0,
        bytes_tx: UInt64 = 0,
        dns_intercepted: UInt64 = 0,
        icmp_replied: UInt64 = 0,
        ipv6_dropped: UInt64 = 0,
        udp_sessions: Int = 0,
        tcp_sessions: Int = 0,
        hotspot_router_active: Bool = false,
        hotspot_packets_rx: UInt64 = 0,
        hotspot_packets_tx: UInt64 = 0,
        hotspot_clients_learned: Int = 0,
        ip_forwarding_disabled: Bool = false,
        panics_recovered: UInt64 = 0,
        max_pkt_us_1m: UInt64 = 0,
        last_error: String = ""
    ) {
        self.active = active
        self.ifname = ifname
        self.tunnel_ip = tunnel_ip
        self.peer_ip = peer_ip
        self.mtu = mtu
        self.uplink_iface = uplink_iface
        self.routes_installed = routes_installed
        self.packets_rx = packets_rx
        self.packets_tx = packets_tx
        self.bytes_rx = bytes_rx
        self.bytes_tx = bytes_tx
        self.dns_intercepted = dns_intercepted
        self.icmp_replied = icmp_replied
        self.ipv6_dropped = ipv6_dropped
        self.udp_sessions = udp_sessions
        self.tcp_sessions = tcp_sessions
        self.hotspot_router_active = hotspot_router_active
        self.hotspot_packets_rx = hotspot_packets_rx
        self.hotspot_packets_tx = hotspot_packets_tx
        self.hotspot_clients_learned = hotspot_clients_learned
        self.ip_forwarding_disabled = ip_forwarding_disabled
        self.panics_recovered = panics_recovered
        self.max_pkt_us_1m = max_pkt_us_1m
        self.last_error = last_error
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        active = try c.decodeIfPresent(Bool.self, forKey: .active) ?? false
        ifname = try c.decodeIfPresent(String.self, forKey: .ifname) ?? ""
        tunnel_ip = try c.decodeIfPresent(String.self, forKey: .tunnel_ip) ?? "198.18.0.1"
        peer_ip = try c.decodeIfPresent(String.self, forKey: .peer_ip) ?? "198.18.0.2"
        mtu = try c.decodeIfPresent(UInt16.self, forKey: .mtu) ?? 1420
        uplink_iface = try c.decodeIfPresent(String.self, forKey: .uplink_iface) ?? ""
        routes_installed = try c.decodeIfPresent(Bool.self, forKey: .routes_installed) ?? false
        packets_rx = try c.decodeIfPresent(UInt64.self, forKey: .packets_rx) ?? 0
        packets_tx = try c.decodeIfPresent(UInt64.self, forKey: .packets_tx) ?? 0
        bytes_rx = try c.decodeIfPresent(UInt64.self, forKey: .bytes_rx) ?? 0
        bytes_tx = try c.decodeIfPresent(UInt64.self, forKey: .bytes_tx) ?? 0
        dns_intercepted = try c.decodeIfPresent(UInt64.self, forKey: .dns_intercepted) ?? 0
        icmp_replied = try c.decodeIfPresent(UInt64.self, forKey: .icmp_replied) ?? 0
        ipv6_dropped = try c.decodeIfPresent(UInt64.self, forKey: .ipv6_dropped) ?? 0
        udp_sessions = try c.decodeIfPresent(Int.self, forKey: .udp_sessions) ?? 0
        tcp_sessions = try c.decodeIfPresent(Int.self, forKey: .tcp_sessions) ?? 0
        hotspot_router_active = try c.decodeIfPresent(Bool.self, forKey: .hotspot_router_active) ?? false
        hotspot_packets_rx = try c.decodeIfPresent(UInt64.self, forKey: .hotspot_packets_rx) ?? 0
        hotspot_packets_tx = try c.decodeIfPresent(UInt64.self, forKey: .hotspot_packets_tx) ?? 0
        hotspot_clients_learned = try c.decodeIfPresent(Int.self, forKey: .hotspot_clients_learned) ?? 0
        ip_forwarding_disabled = try c.decodeIfPresent(Bool.self, forKey: .ip_forwarding_disabled) ?? false
        panics_recovered = try c.decodeIfPresent(UInt64.self, forKey: .panics_recovered) ?? 0
        max_pkt_us_1m = try c.decodeIfPresent(UInt64.self, forKey: .max_pkt_us_1m) ?? 0
        last_error = try c.decodeIfPresent(String.self, forKey: .last_error) ?? ""
    }
}

struct UtunConfig: Codable, Equatable {
    var enabled: Bool
    var tunnel_ip: String
    var peer_ip: String
    var mtu: UInt16
    var capture_default_route: Bool
    var intercept_dns: Bool
    var relay_udp: Bool
    var drop_ipv6_in_tunnel: Bool
    var hotspot_router_enabled: Bool
    var hotspot_smoltcp_enabled: Bool
    var utun_smoltcp_enabled: Bool
    var low_latency_while_downloading: Bool

    init(
        enabled: Bool = false,
        tunnel_ip: String = "198.18.0.1",
        peer_ip: String = "198.18.0.2",
        mtu: UInt16 = 1420,
        capture_default_route: Bool = false,
        intercept_dns: Bool = true,
        relay_udp: Bool = true,
        drop_ipv6_in_tunnel: Bool = false,
        hotspot_router_enabled: Bool = true,
        hotspot_smoltcp_enabled: Bool = true,
        utun_smoltcp_enabled: Bool = false,
        low_latency_while_downloading: Bool = false
    ) {
        self.enabled = enabled
        self.tunnel_ip = tunnel_ip
        self.peer_ip = peer_ip
        self.mtu = mtu
        self.capture_default_route = capture_default_route
        self.intercept_dns = intercept_dns
        self.relay_udp = relay_udp
        self.drop_ipv6_in_tunnel = drop_ipv6_in_tunnel
        self.hotspot_router_enabled = hotspot_router_enabled
        self.hotspot_smoltcp_enabled = hotspot_smoltcp_enabled
        self.utun_smoltcp_enabled = utun_smoltcp_enabled
        self.low_latency_while_downloading = low_latency_while_downloading
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        tunnel_ip = try c.decodeIfPresent(String.self, forKey: .tunnel_ip) ?? "198.18.0.1"
        peer_ip = try c.decodeIfPresent(String.self, forKey: .peer_ip) ?? "198.18.0.2"
        mtu = try c.decodeIfPresent(UInt16.self, forKey: .mtu) ?? 1420
        capture_default_route = try c.decodeIfPresent(Bool.self, forKey: .capture_default_route) ?? false
        intercept_dns = try c.decodeIfPresent(Bool.self, forKey: .intercept_dns) ?? true
        relay_udp = try c.decodeIfPresent(Bool.self, forKey: .relay_udp) ?? true
        drop_ipv6_in_tunnel = try c.decodeIfPresent(Bool.self, forKey: .drop_ipv6_in_tunnel) ?? false
        hotspot_router_enabled = try c.decodeIfPresent(Bool.self, forKey: .hotspot_router_enabled) ?? true
        hotspot_smoltcp_enabled = try c.decodeIfPresent(Bool.self, forKey: .hotspot_smoltcp_enabled) ?? true
        utun_smoltcp_enabled = try c.decodeIfPresent(Bool.self, forKey: .utun_smoltcp_enabled) ?? false
        low_latency_while_downloading = try c.decodeIfPresent(Bool.self, forKey: .low_latency_while_downloading) ?? false
    }
}

struct AdBlockConfig: Codable, Equatable {
    var enabled: Bool
    var auto_update_hours: UInt64
    var custom_blocklist: [String]
    var custom_allowlist: [String]

    init(
        enabled: Bool = true,
        auto_update_hours: UInt64 = 24,
        custom_blocklist: [String] = [],
        custom_allowlist: [String] = []
    ) {
        self.enabled = enabled
        self.auto_update_hours = auto_update_hours
        self.custom_blocklist = custom_blocklist
        self.custom_allowlist = custom_allowlist
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        auto_update_hours = try c.decodeIfPresent(UInt64.self, forKey: .auto_update_hours) ?? 24
        custom_blocklist = try c.decodeIfPresent([String].self, forKey: .custom_blocklist) ?? []
        custom_allowlist = try c.decodeIfPresent([String].self, forKey: .custom_allowlist) ?? []
    }
}

struct AdBlockDeviceStats: Codable, Identifiable {
    var id: String { device }
    var device: String
    var mac: String
    var ads_blocked: UInt64
    var trackers_blocked: UInt64
    var popups_threats_blocked: UInt64

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        device = try c.decodeIfPresent(String.self, forKey: .device) ?? ""
        mac = try c.decodeIfPresent(String.self, forKey: .mac) ?? ""
        ads_blocked = try c.decodeIfPresent(UInt64.self, forKey: .ads_blocked) ?? 0
        trackers_blocked = try c.decodeIfPresent(UInt64.self, forKey: .trackers_blocked) ?? 0
        popups_threats_blocked = try c.decodeIfPresent(UInt64.self, forKey: .popups_threats_blocked) ?? 0
    }
}

struct AdBlockLogEntry: Codable, Identifiable {
    var id: String { "\(ts_unix)-\(device)-\(domain)-\(list)" }
    var ts_unix: UInt64
    var device: String
    var mac: String
    var domain: String
    var category: String
    var list: String

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ts_unix = try c.decodeIfPresent(UInt64.self, forKey: .ts_unix) ?? 0
        device = try c.decodeIfPresent(String.self, forKey: .device) ?? ""
        mac = try c.decodeIfPresent(String.self, forKey: .mac) ?? ""
        domain = try c.decodeIfPresent(String.self, forKey: .domain) ?? ""
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? "ads"
        list = try c.decodeIfPresent(String.self, forKey: .list) ?? ""
    }
}

struct AdBlockSnapshot: Codable {
    var enabled: Bool
    var ads_blocked: UInt64
    var trackers_blocked: UInt64
    var popups_threats_blocked: UInt64
    var total_blocked: UInt64
    var total_domains_loaded: Int
    var estimated_memory_kb: Int
    var last_updated_unix: UInt64
    var updating: Bool
    var per_device: [AdBlockDeviceStats]
    var recent: [AdBlockLogEntry]

    init(
        enabled: Bool = true,
        ads_blocked: UInt64 = 0,
        trackers_blocked: UInt64 = 0,
        popups_threats_blocked: UInt64 = 0,
        total_blocked: UInt64 = 0,
        total_domains_loaded: Int = 0,
        estimated_memory_kb: Int = 0,
        last_updated_unix: UInt64 = 0,
        updating: Bool = false,
        per_device: [AdBlockDeviceStats] = [],
        recent: [AdBlockLogEntry] = []
    ) {
        self.enabled = enabled
        self.ads_blocked = ads_blocked
        self.trackers_blocked = trackers_blocked
        self.popups_threats_blocked = popups_threats_blocked
        self.total_blocked = total_blocked
        self.total_domains_loaded = total_domains_loaded
        self.estimated_memory_kb = estimated_memory_kb
        self.last_updated_unix = last_updated_unix
        self.updating = updating
        self.per_device = per_device
        self.recent = recent
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        ads_blocked = try c.decodeIfPresent(UInt64.self, forKey: .ads_blocked) ?? 0
        trackers_blocked = try c.decodeIfPresent(UInt64.self, forKey: .trackers_blocked) ?? 0
        popups_threats_blocked = try c.decodeIfPresent(UInt64.self, forKey: .popups_threats_blocked) ?? 0
        total_blocked = try c.decodeIfPresent(UInt64.self, forKey: .total_blocked) ?? 0
        total_domains_loaded = try c.decodeIfPresent(Int.self, forKey: .total_domains_loaded) ?? 0
        estimated_memory_kb = try c.decodeIfPresent(Int.self, forKey: .estimated_memory_kb) ?? 0
        last_updated_unix = try c.decodeIfPresent(UInt64.self, forKey: .last_updated_unix) ?? 0
        updating = try c.decodeIfPresent(Bool.self, forKey: .updating) ?? false
        per_device = try c.decodeIfPresent([AdBlockDeviceStats].self, forKey: .per_device) ?? []
        recent = try c.decodeIfPresent([AdBlockLogEntry].self, forKey: .recent) ?? []
    }
}

struct DaemonSnapshot: Codable {
    var version: String
    var uptime_secs: UInt64
    var bypass_until_unix: UInt64
    var total_bytes_up: UInt64
    var total_bytes_down: UInt64
    var active_connections: Int
    var deadman: DeadManStatus
    var last_pf_message: String
    var lint_warnings: [LintWarning]
    var config: CellularCurseConfig
    var capabilities: CapabilityReport
    var connections: [ConnectionRecord]
    var devices: [DeviceSummary]
    var gateways: [GatewayStatus]
    var logs: [LogEntry]
    var total_log_count: UInt64
    var error_log_count: UInt64
    var last_speedtest: SpeedTriggerReport?
    var ipv6_status: Ipv6EnforcementStatus
    var utun_status: UtunStatus
    var adblock: AdBlockSnapshot
    var local_cdn_dns: LocalCdnStatus?
    var game_servers: GameServersSnapshot?

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(String.self, forKey: .version) ?? "2.6.2"
        uptime_secs = try c.decodeIfPresent(UInt64.self, forKey: .uptime_secs) ?? 0
        bypass_until_unix = try c.decodeIfPresent(UInt64.self, forKey: .bypass_until_unix) ?? 0
        total_bytes_up = try c.decodeIfPresent(UInt64.self, forKey: .total_bytes_up) ?? 0
        total_bytes_down = try c.decodeIfPresent(UInt64.self, forKey: .total_bytes_down) ?? 0
        active_connections = try c.decodeIfPresent(Int.self, forKey: .active_connections) ?? 0
        deadman = try c.decode(DeadManStatus.self, forKey: .deadman)
        last_pf_message = try c.decodeIfPresent(String.self, forKey: .last_pf_message) ?? ""
        lint_warnings = try c.decodeIfPresent([LintWarning].self, forKey: .lint_warnings) ?? []
        config = try c.decode(CellularCurseConfig.self, forKey: .config)
        capabilities = try c.decode(CapabilityReport.self, forKey: .capabilities)
        connections = try c.decodeIfPresent([ConnectionRecord].self, forKey: .connections) ?? []
        devices = try c.decodeIfPresent([DeviceSummary].self, forKey: .devices) ?? []
        gateways = try c.decodeIfPresent([GatewayStatus].self, forKey: .gateways) ?? []
        logs = try c.decodeIfPresent([LogEntry].self, forKey: .logs) ?? []
        total_log_count = try c.decodeIfPresent(UInt64.self, forKey: .total_log_count) ?? UInt64(logs.count)
        error_log_count = try c.decodeIfPresent(UInt64.self, forKey: .error_log_count) ?? 0
        last_speedtest = try c.decodeIfPresent(SpeedTriggerReport.self, forKey: .last_speedtest)
        ipv6_status = try c.decodeIfPresent(Ipv6EnforcementStatus.self, forKey: .ipv6_status) ?? Ipv6EnforcementStatus()
        utun_status = try c.decodeIfPresent(UtunStatus.self, forKey: .utun_status) ?? UtunStatus()
        adblock = try c.decodeIfPresent(AdBlockSnapshot.self, forKey: .adblock) ?? AdBlockSnapshot()
        local_cdn_dns = try c.decodeIfPresent(LocalCdnStatus.self, forKey: .local_cdn_dns)
        game_servers = try c.decodeIfPresent(GameServersSnapshot.self, forKey: .game_servers)
    }
}

struct DeadManStatus: Codable {
    var pending: Bool
    var remaining_secs: UInt64
}

struct LintWarning: Codable, Identifiable {
    var id: String { code + message }
    var severity: String
    var code: String
    var message: String
}

struct CapabilityReport: Codable {
    var hw_machine: String
    var os_version: String
    var target_os: String
    var has_pdp_ip0: Bool
    var has_bridge100: Bool
    var detected_uplink: String
    var utun_ok: Bool
    var pf_dev_ok: Bool
    var raw_hdrincl_ok: Bool
    var bound_if_v4_ok: Bool
    var bound_if_v6_ok: Bool
    var nat64_v4_found: Bool
    var nat64_v6_found: Bool
    var nat64_v6_sample: String
    var sc_ok: Bool?
    var sc_write_ok: Bool?
}

struct GeoInfo: Codable {
    var country_code: String
    var country_ar: String
    var org: String
    var asn: UInt32
}

struct ConnectionRecord: Codable, Identifiable {
    var id: UInt64
    var client_ip: String
    var target_host: String
    var target_ip: String
    var target_port: UInt16
    var mode: String
    var gateway: String
    var geo: GeoInfo
    var bytes_up: UInt64
    var bytes_down: UInt64
    var srtt_ms: UInt32
    var active: Bool
    var frozen: Bool
    var strict_keep_alive: Bool
    var download_bps: UInt64?
    var upload_bps: UInt64?
    var features_applied: [String]

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UInt64.self, forKey: .id)
        client_ip = try c.decode(String.self, forKey: .client_ip)
        target_host = try c.decode(String.self, forKey: .target_host)
        target_ip = try c.decode(String.self, forKey: .target_ip)
        target_port = try c.decode(UInt16.self, forKey: .target_port)
        mode = try c.decode(String.self, forKey: .mode)
        gateway = try c.decodeIfPresent(String.self, forKey: .gateway) ?? mode
        geo = try c.decode(GeoInfo.self, forKey: .geo)
        bytes_up = try c.decodeIfPresent(UInt64.self, forKey: .bytes_up) ?? 0
        bytes_down = try c.decodeIfPresent(UInt64.self, forKey: .bytes_down) ?? 0
        srtt_ms = try c.decodeIfPresent(UInt32.self, forKey: .srtt_ms) ?? 0
        active = try c.decodeIfPresent(Bool.self, forKey: .active) ?? false
        frozen = try c.decodeIfPresent(Bool.self, forKey: .frozen) ?? false
        strict_keep_alive = try c.decodeIfPresent(Bool.self, forKey: .strict_keep_alive) ?? false
        download_bps = try c.decodeIfPresent(UInt64.self, forKey: .download_bps)
        upload_bps = try c.decodeIfPresent(UInt64.self, forKey: .upload_bps)
        features_applied = try c.decodeIfPresent([String].self, forKey: .features_applied) ?? []
    }
}

struct EndpointProbe: Codable, Identifiable {
    var id: String { label + host }
    var label: String
    var host: String
    var ok: Bool
    var connect_ms: Double
    var throughput_mbps: Double
    var bytes_received: Int
    var error: String?
}

struct SpeedTriggerReport: Codable {
    var radio_warmup_streams: Int
    var radio_warmup_ms: Double
    var loopback_engine_mbps: Double
    var probes: [EndpointProbe]
    var throttle_hint_ar: String
}

struct HostRule: Codable, Identifiable, Equatable {
    var id: String { target }
    var target: String
    var blocked: Bool
    var download_bps: UInt64?
    var upload_bps: UInt64?
    var download_jitter_ms: UInt32
    var upload_jitter_ms: UInt32
    var jitter_mode: String
    var strict_keep_alive: Bool
    var pinned_ip: String?
    var strip_aaaa: Bool
    var bypass_antidpi: Bool
}

struct ProxyConfig: Codable, Equatable {
    var strict_proxy_enabled: Bool
    var system_proxy_enabled: Bool
    var hotspot_sni_proxy_enabled: Bool
    var hotspot_sni_domains: [String]
    var transparent_port: UInt16
    var http_proxy_port: UInt16
    var socks5_port: UInt16
    var hotspot_interface: String
    var uplink_interface: String
    var client_isolation: Bool
    var block_quic_udp443: Bool
    var block_metered_updates: Bool

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        strict_proxy_enabled = try c.decodeIfPresent(Bool.self, forKey: .strict_proxy_enabled) ?? false
        system_proxy_enabled = try c.decodeIfPresent(Bool.self, forKey: .system_proxy_enabled) ?? false
        hotspot_sni_proxy_enabled = try c.decodeIfPresent(Bool.self, forKey: .hotspot_sni_proxy_enabled) ?? true
        hotspot_sni_domains = try c.decodeIfPresent([String].self, forKey: .hotspot_sni_domains) ?? []
        transparent_port = try c.decodeIfPresent(UInt16.self, forKey: .transparent_port) ?? 10800
        http_proxy_port = try c.decodeIfPresent(UInt16.self, forKey: .http_proxy_port) ?? 10808
        socks5_port = try c.decodeIfPresent(UInt16.self, forKey: .socks5_port) ?? 10809
        hotspot_interface = try c.decodeIfPresent(String.self, forKey: .hotspot_interface) ?? "bridge100"
        uplink_interface = try c.decodeIfPresent(String.self, forKey: .uplink_interface) ?? "auto"
        client_isolation = try c.decodeIfPresent(Bool.self, forKey: .client_isolation) ?? false
        block_quic_udp443 = try c.decodeIfPresent(Bool.self, forKey: .block_quic_udp443) ?? false
        block_metered_updates = try c.decodeIfPresent(Bool.self, forKey: .block_metered_updates) ?? false
    }
}

struct ObfuscationConfig: Codable, Equatable {
    var enabled: Bool
    var profile: String
    var min_chunk_bytes: Int
    var max_chunk_bytes: Int
    var tcp_mss_clamp: UInt16
    var randomize_http_headers: Bool
    var jitter_micros: UInt32

    init(
        enabled: Bool = false,
        profile: String = "off",
        min_chunk_bytes: Int = 2,
        max_chunk_bytes: Int = 24,
        tcp_mss_clamp: UInt16 = 1280,
        randomize_http_headers: Bool = false,
        jitter_micros: UInt32 = 0
    ) {
        self.enabled = enabled
        self.profile = profile
        self.min_chunk_bytes = min_chunk_bytes
        self.max_chunk_bytes = max_chunk_bytes
        self.tcp_mss_clamp = tcp_mss_clamp
        self.randomize_http_headers = randomize_http_headers
        self.jitter_micros = jitter_micros
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        profile = try c.decodeIfPresent(String.self, forKey: .profile) ?? "off"
        min_chunk_bytes = try c.decodeIfPresent(Int.self, forKey: .min_chunk_bytes) ?? 2
        max_chunk_bytes = try c.decodeIfPresent(Int.self, forKey: .max_chunk_bytes) ?? 24
        tcp_mss_clamp = try c.decodeIfPresent(UInt16.self, forKey: .tcp_mss_clamp) ?? 1280
        randomize_http_headers = try c.decodeIfPresent(Bool.self, forKey: .randomize_http_headers) ?? false
        jitter_micros = try c.decodeIfPresent(UInt32.self, forKey: .jitter_micros) ?? 0
    }
}

struct AntiDpiConfig: Codable, Equatable {
    var enabled_iphone: Bool
    var enabled_clients: Bool
    var mode: String
    var split_pos: Int
    var split_delay_ms: UInt64
    var http_host_split: Bool
    var fake_ttl_enabled: Bool
    var fake_ttl_value: UInt8
}

struct TtlConfig: Codable, Equatable {
    var custom_iphone_ttl_enabled: Bool
    var iphone_ttl: UInt8
    var custom_clients_ttl_enabled: Bool
    var clients_ttl: UInt8
    var split_ttl_enabled: Bool
    var split_ttl_first_packet: UInt8
}

struct Ipv6Config: Codable, Equatable {
    var iphone_ipv6_enabled: Bool
    var clients_ipv6_enabled: Bool
    var nat64_safety_guard: Bool
    var force_block_ipv6_override: Bool
    var fast_reject: Bool
    var strip_aaaa_globally: Bool

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        iphone_ipv6_enabled = try c.decodeIfPresent(Bool.self, forKey: .iphone_ipv6_enabled) ?? true
        clients_ipv6_enabled = try c.decodeIfPresent(Bool.self, forKey: .clients_ipv6_enabled) ?? true
        nat64_safety_guard = try c.decodeIfPresent(Bool.self, forKey: .nat64_safety_guard) ?? true
        force_block_ipv6_override = try c.decodeIfPresent(Bool.self, forKey: .force_block_ipv6_override) ?? false
        fast_reject = try c.decodeIfPresent(Bool.self, forKey: .fast_reject) ?? true
        strip_aaaa_globally = try c.decodeIfPresent(Bool.self, forKey: .strip_aaaa_globally) ?? false
    }
}

struct PerformanceConfig: Codable, Equatable {
    var anti_lockscreen_throttle: Bool
    var priority_qos: Bool
    var tcp_nodelay: Bool
    var ack_priority: Bool
    var keepalive_idle_secs: Int32
    var keepalive_interval_secs: Int32
    var keepalive_count: Int32
    var rcvbuf_fast_bytes: Int32
    var sndbuf_fast_bytes: Int32
}

struct DnsConfig: Codable, Equatable {
    var enabled: Bool
    var listen_port: UInt16
    var upstream_mode: String
    var upstream_primary: String
    var upstream_secondary: String
    var dot_primary: String
    var dot_sni: String
    var dot_secondary: String
    var dot_secondary_sni: String
    var doh_url: String
    var doh_sni: String
    var fallback_to_udp: Bool
    var serve_stale: Bool
    var block_hardcoded_doh: Bool
    var local_cdn_dns_enabled: Bool
    var local_dns_domains: [String]

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        listen_port = try c.decodeIfPresent(UInt16.self, forKey: .listen_port) ?? 10553
        upstream_mode = try c.decodeIfPresent(String.self, forKey: .upstream_mode) ?? "dot"
        upstream_primary = try c.decodeIfPresent(String.self, forKey: .upstream_primary) ?? "1.1.1.1:53"
        upstream_secondary = try c.decodeIfPresent(String.self, forKey: .upstream_secondary) ?? "8.8.8.8:53"
        dot_primary = try c.decodeIfPresent(String.self, forKey: .dot_primary) ?? "1.1.1.1:853"
        dot_sni = try c.decodeIfPresent(String.self, forKey: .dot_sni) ?? "cloudflare-dns.com"
        dot_secondary = try c.decodeIfPresent(String.self, forKey: .dot_secondary) ?? "8.8.8.8:853"
        dot_secondary_sni = try c.decodeIfPresent(String.self, forKey: .dot_secondary_sni) ?? "dns.google"
        doh_url = try c.decodeIfPresent(String.self, forKey: .doh_url) ?? "https://1.1.1.1/dns-query"
        doh_sni = try c.decodeIfPresent(String.self, forKey: .doh_sni) ?? "cloudflare-dns.com"
        fallback_to_udp = try c.decodeIfPresent(Bool.self, forKey: .fallback_to_udp) ?? true
        serve_stale = try c.decodeIfPresent(Bool.self, forKey: .serve_stale) ?? true
        block_hardcoded_doh = try c.decodeIfPresent(Bool.self, forKey: .block_hardcoded_doh) ?? false
        local_cdn_dns_enabled = try c.decodeIfPresent(Bool.self, forKey: .local_cdn_dns_enabled) ?? true
        local_dns_domains = try c.decodeIfPresent([String].self, forKey: .local_dns_domains) ?? []
    }
}

struct UiConfig: Codable, Equatable {
    var api_bind_addr: String
    var api_port: UInt16
    var allow_lan_dashboard: Bool
    var lan_password: String
}

struct CellularCurseConfig: Codable, Equatable {
    var safe_standby: Bool
    var active_preset: String
    var deadman_switch_secs: UInt64
    var proxy: ProxyConfig
    var antidpi: AntiDpiConfig
    var obfuscation: ObfuscationConfig
    var ttl: TtlConfig
    var ipv6: Ipv6Config
    var performance: PerformanceConfig
    var dns: DnsConfig
    var adblock: AdBlockConfig
    var utun: UtunConfig
    var ui: UiConfig
    var rules: [String: HostRule]
    var device_policies: [String: DevicePolicy]
    var bypass_domains: [String]
    var game_server_blocks: [GameServerRule]
    var game_server_limits: [GameServerLimitRule]
    var game_server_delays: [GameServerDelayRule]

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        safe_standby = try c.decodeIfPresent(Bool.self, forKey: .safe_standby) ?? false
        active_preset = try c.decodeIfPresent(String.self, forKey: .active_preset) ?? "custom"
        deadman_switch_secs = try c.decodeIfPresent(UInt64.self, forKey: .deadman_switch_secs) ?? 0
        proxy = try c.decode(ProxyConfig.self, forKey: .proxy)
        antidpi = try c.decode(AntiDpiConfig.self, forKey: .antidpi)
        obfuscation = try c.decodeIfPresent(ObfuscationConfig.self, forKey: .obfuscation) ?? ObfuscationConfig()
        ttl = try c.decode(TtlConfig.self, forKey: .ttl)
        ipv6 = try c.decode(Ipv6Config.self, forKey: .ipv6)
        performance = try c.decode(PerformanceConfig.self, forKey: .performance)
        dns = try c.decode(DnsConfig.self, forKey: .dns)
        adblock = try c.decodeIfPresent(AdBlockConfig.self, forKey: .adblock) ?? AdBlockConfig()
        utun = try c.decodeIfPresent(UtunConfig.self, forKey: .utun) ?? UtunConfig()
        ui = try c.decode(UiConfig.self, forKey: .ui)
        rules = try c.decodeIfPresent([String: HostRule].self, forKey: .rules) ?? [:]
        device_policies = try c.decodeIfPresent([String: DevicePolicy].self, forKey: .device_policies) ?? [:]
        bypass_domains = try c.decodeIfPresent([String].self, forKey: .bypass_domains) ?? []
        game_server_blocks = try c.decodeIfPresent([GameServerRule].self, forKey: .game_server_blocks) ?? []
        game_server_limits = try c.decodeIfPresent([GameServerLimitRule].self, forKey: .game_server_limits) ?? []
        game_server_delays = try c.decodeIfPresent([GameServerDelayRule].self, forKey: .game_server_delays) ?? []
    }
}

struct ApiActionResponse: Codable {
    var ok: Bool?
    var error: String?
    var message: String?
    var last_pf_message: String?
    var config: CellularCurseConfig?
}

struct LocalCdnStatus: Codable, Equatable {
    var enabled: Bool
    var carrier_dns_servers: [String]
    var carrier_dns_source: String
    var local_resolved_queries: UInt64
    var fallback_upstream_queries: UInt64

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        carrier_dns_servers = try c.decodeIfPresent([String].self, forKey: .carrier_dns_servers) ?? []
        carrier_dns_source = try c.decodeIfPresent(String.self, forKey: .carrier_dns_source) ?? ""
        local_resolved_queries = try c.decodeIfPresent(UInt64.self, forKey: .local_resolved_queries) ?? 0
        fallback_upstream_queries = try c.decodeIfPresent(UInt64.self, forKey: .fallback_upstream_queries) ?? 0
    }
}

struct GameServerRule: Codable, Equatable, Hashable {
    var kind: String
    var value: String
}
struct GameServerLimitRule: Codable, Equatable, Hashable {
    var kind: String
    var value: String
    var download_bps: UInt64?
    var upload_bps: UInt64?
}
struct GameServerDelayRule: Codable, Equatable, Hashable {
    var kind: String
    var value: String
    var delay_ms: UInt32?
    var jitter_ms: UInt32?
    var jitter_mode: String?
    var direction: String?
    var up_delay_ms: UInt32?
    var up_jitter_ms: UInt32?
    var down_delay_ms: UInt32?
    var down_jitter_ms: UInt32?
}
struct GameFlowView: Codable, Equatable, Identifiable {
    var id: String { client + "|" + server }
    var device: String
    var client: String
    var server: String
    var server_ip: String
    var server_port: UInt16
    var country_code: String
    var country_ar: String
    var packets: UInt64
    var bytes: UInt64
    var bytes_up: UInt64?
    var bytes_down: UInt64?
    var latency_ms: Double?
    var blocked: Bool
}
struct GameServersSnapshot: Codable, Equatable {
    var flows: [GameFlowView]
    var blocks: [GameServerRule]
    var limits: [GameServerLimitRule]
    var delays: [GameServerDelayRule]
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        flows = try c.decodeIfPresent([GameFlowView].self, forKey: .flows) ?? []
        blocks = try c.decodeIfPresent([GameServerRule].self, forKey: .blocks) ?? []
        limits = try c.decodeIfPresent([GameServerLimitRule].self, forKey: .limits) ?? []
        delays = try c.decodeIfPresent([GameServerDelayRule].self, forKey: .delays) ?? []
    }
}

import SwiftUI
import UIKit

private enum SpeedUnit: UInt64, CaseIterable, Identifiable {
    case bps = 1
    case kbps = 1024
    case mbps = 1_048_576
    var id: UInt64 { rawValue }
    var title: String {
        switch self {
        case .bps: return "B/s"
        case .kbps: return "KB/s"
        case .mbps: return "MB/s"
        }
    }
}

private enum LimitTarget: Identifiable {
    case connection(ConnectionRecord)
    case device(DeviceSummary)

    var id: String {
        switch self {
        case .connection(let c): return "conn-\(c.id)"
        case .device(let d): return "dev-\(d.client_ip)"
        }
    }
}

struct ContentView: View {
    @StateObject private var client = CellularCurseClient()
    @State private var activeLimitTarget: LimitTarget?

    // Rules form
    @State private var newLocalDnsDomain = ""
    @State private var gsValue = ""
    @State private var gsKind = "ip"
    @State private var gsDl = "0"
    @State private var gsUl = "0"
    @State private var gsDelay = "0"
    @State private var gsJitter = "0"
    @State private var gsJitterMode = "uniform"
    @State private var gsDirection = "both"
    @State private var ruleTarget = ""
    @State private var ruleDlText = ""
    @State private var ruleDlUnit: SpeedUnit = .kbps
    @State private var ruleUlText = ""
    @State private var ruleUlUnit: SpeedUnit = .kbps
    @State private var ruleBlocked = false
    @State private var ruleStrict = false
    @State private var ruleStripAAAA = false
    @State private var ruleBypassDPI = false
    @State private var rulePinnedIp = ""

    // Traffic filters
    @State private var connSearch = ""
    @State private var onlyActiveConns = false

    // Logs filters
    @State private var logLevelFilter = "all"
    @State private var logCategoryFilter = "all"
    @State private var logSearch = ""

    var body: some View {
        TabView {
            overviewTab
                .tabItem { Label("الرئيسية", systemImage: "bolt.shield.fill") }

            trafficTab
                .tabItem { Label("الأجهزة والاتصالات", systemImage: "network") }

            rulesTab
                .tabItem { Label("القواعد", systemImage: "slider.horizontal.3") }

            engineTab
                .tabItem { Label("المحرك", systemImage: "gearshape.2.fill") }

            logsTab
                .tabItem { Label("السجل", systemImage: "doc.text.magnifyingglass") }
        }
        .environment(\.layoutDirection, .rightToLeft)
        .sheet(item: $activeLimitTarget) { target in
            LiveSpeedSheet(target: target, client: client)
                .environment(\.layoutDirection, .rightToLeft)
        }
    }

    // MARK: - Tab 1: Overview & Gateways
    private var overviewTab: some View {
        NavigationView {
            List {
                if let snap = client.snapshot {
                    if snap.deadman.pending {
                        Section {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("مؤقت الأمان Dead-Man نشط (\(snap.deadman.remaining_secs) ثانية)")
                                    .font(.headline)
                                    .foregroundColor(.orange)
                                Button("تأكيد الاحتفاظ بالإعدادات") {
                                    Task { await client.confirmDeadman() }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.green)
                            }
                        }
                    }

                    if !snap.lint_warnings.isEmpty {
                        Section("تنبيهات الفحص الذكي") {
                            ForEach(snap.lint_warnings) { w in
                                Label(w.message, systemImage: "exclamationmark.triangle.fill")
                                    .foregroundColor(w.severity == "critical" ? .red : .orange)
                                    .font(.footnote)
                            }
                        }
                    }

                    Section("ملخص الحالة") {
                        HStack(spacing: 12) {
                            if let iconImg = UIImage(named: "AppLogo") ?? UIImage(named: "AppIcon60x60@3x") ?? UIImage(named: "AppIcon60x60@2x") {
                                Image(uiImage: iconImg)
                                    .resizable()
                                    .scaledToFill()
                                    .frame(width: 48, height: 48)
                                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                    .shadow(color: .black.opacity(0.25), radius: 4, x: 0, y: 2)
                            } else {
                                Image(systemName: "bolt.shield.fill")
                                    .font(.title2)
                                    .foregroundColor(.cyan)
                                    .frame(width: 48, height: 48)
                            }
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Cellular Curse")
                                    .font(.headline.bold())
                                HStack(spacing: 8) {
                                    statusPill(
                                        text: snap.config.safe_standby ? "Safe-Standby" : "نشط (Active)",
                                        color: snap.config.safe_standby ? .orange : .green
                                    )
                                    Text("v\(snap.version)")
                                        .font(.caption.monospaced())
                                        .foregroundColor(.secondary)
                                }
                            }
                            Spacer()
                        }
                        .padding(.vertical, 2)
                        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                            kpiCard("الاتصالات النشطة", "\(snap.active_connections)", "\(snap.devices.count) جهاز")
                            kpiCard("منفذ الإنترنت", snap.capabilities.detected_uplink, "SC: \(snap.capabilities.sc_ok == true ? "OK" : "NO")")
                            kpiCard("التحميل الكلي", formatBytes(snap.total_bytes_down), "منفذ الصادر")
                            kpiCard("الرفع الكلي", formatBytes(snap.total_bytes_up), "أخطاء السجل: \(snap.error_log_count)")
                        }
                        .padding(.vertical, 4)

                        Text(snap.last_pf_message)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }

                    Section("حجب الإعلانات والمتتبعات والنوافذ المنبثقة") {
                        Toggle(
                            "تفعيل حجب الإعلانات والمتتبعات",
                            isOn: Binding(
                                get: { snap.adblock.enabled },
                                set: { newVal in
                                    Task { await client.toggleAdBlock(newVal) }
                                }
                            )
                        )
                        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 8) {
                            kpiCard("إعلانات محجوبة", "\(snap.adblock.ads_blocked)", "Ads")
                            kpiCard("متتبعات محجوبة", "\(snap.adblock.trackers_blocked)", "Trackers")
                            kpiCard("نوافذ منبثقة / تهديدات", "\(snap.adblock.popups_threats_blocked)", "Pop-Ups")
                            kpiCard(
                                "قوائم الحجب",
                                "\(snap.adblock.total_domains_loaded)",
                                "\(snap.adblock.estimated_memory_kb >= 1024 ? String(format: "%.1f MB", Double(snap.adblock.estimated_memory_kb) / 1024.0) : "\(snap.adblock.estimated_memory_kb) KB") • Lat \(snap.utun_status.max_pkt_us_1m)µs"
                            )
                        }
                        .padding(.vertical, 2)

                        if !snap.adblock.per_device.isEmpty {
                            ForEach(snap.adblock.per_device) { d in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(d.device).font(.caption.monospaced().bold())
                                        if !d.mac.isEmpty {
                                            Text(d.mac).font(.caption2.monospaced()).foregroundColor(.secondary)
                                        }
                                    }
                                    Spacer()
                                    Text("إعلانات \(d.ads_blocked) • متتبعات \(d.trackers_blocked) • منبثقة \(d.popups_threats_blocked)")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            }
                        }

                        if !snap.adblock.recent.isEmpty {
                            DisclosureGroup("السجل الحديث للمحجوب (\(snap.adblock.recent.count))") {
                                ForEach(snap.adblock.recent.prefix(40)) { item in
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(item.domain).font(.caption.monospaced())
                                            Text("\(item.device) • \(item.list)").font(.caption2).foregroundColor(.secondary)
                                        }
                                        Spacer()
                                        statusPill(
                                            text: item.category == "trackers" ? "متتبع" : (item.category == "popups_threats" ? "منبثقة" : "إعلان"),
                                            color: item.category == "trackers" ? .blue : (item.category == "popups_threats" ? .orange : .red)
                                        )
                                    }
                                }
                            }
                        }

                        HStack {
                            Button("تحديث القوائم") {
                                Task { await client.updateAdBlockLists() }
                            }
                            .buttonStyle(.bordered)
                            Spacer()
                            Button("تصفير الإحصائيات", role: .destructive) {
                                Task { await client.resetAdBlockStats() }
                            }
                            .buttonStyle(.bordered)
                        }
                    }

                    Section("البوابات والمنافذ الحية (Gateways)") {
                        ForEach(snap.gateways) { gw in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(gw.name).font(.subheadline.bold())
                                    Spacer()
                                    statusPill(text: gw.active ? "تعمل" : "متوقفة", color: gw.active ? .green : .red)
                                }
                                Text("\(gw.bind_addr) • \(gw.protocol_name)")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.blue)
                                Text(gw.detail)
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                                if gw.connections_served > 0 {
                                    Text("الاتصالات المخدومة: \(gw.connections_served)")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }

                    Section("نفق النواة utun (Pure Rust L3)") {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                statusPill(
                                    text: snap.utun_status.active ? "نشط: \(snap.utun_status.ifname)" : "متوقف",
                                    color: snap.utun_status.active ? .green : (snap.utun_status.last_error.isEmpty ? .gray : .red)
                                )
                                Spacer()
                                Text("MTU \(snap.utun_status.mtu > 0 ? snap.utun_status.mtu : snap.config.utun.mtu)")
                                    .font(.caption2.monospaced())
                                    .foregroundColor(.secondary)
                            }
                            if snap.utun_status.active {
                                Text("IP: \(snap.utun_status.tunnel_ip) → \(snap.utun_status.peer_ip) • Uplink: \(snap.utun_status.uplink_iface)")
                                    .font(.caption2.monospaced())
                                    .foregroundColor(.blue)
                                Text("RX: \(snap.utun_status.packets_rx) pkt • TX: \(snap.utun_status.packets_tx) pkt • DNS: \(snap.utun_status.dns_intercepted) • TCP: \(snap.utun_status.tcp_sessions) • UDP: \(snap.utun_status.udp_sessions)")
                                Text("راوتر الهوتسبوت (Path-2): \(snap.utun_status.hotspot_router_active ? "نشط" : "متوقف") • أجهزة: \(snap.utun_status.hotspot_clients_learned) • HS RX/TX: \(snap.utun_status.hotspot_packets_rx)/\(snap.utun_status.hotspot_packets_tx)")
                                    .font(.caption2)
                                    .foregroundStyle(snap.utun_status.hotspot_router_active ? .green : .secondary)
                                    .font(.caption2.monospaced())
                                    .foregroundColor(.secondary)
                            } else if !snap.utun_status.last_error.isEmpty {
                                Text(snap.utun_status.last_error)
                                    .font(.caption)
                                    .foregroundColor(.red)
                            } else {
                                Text("يمكنك تفعيل نفق utun النقي (Pure Rust) من تبويب المحرك.")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .padding(.vertical, 2)
                    }

                    Section("حالة حظر IPv6 الفعلية على النواة") {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                statusPill(
                                    text: snap.ipv6_status.iphone_blocked_effective ? "آيفون: محظور فعلياً" : "آيفون: مسموح",
                                    color: snap.ipv6_status.iphone_blocked_effective ? .green : .orange
                                )
                                statusPill(
                                    text: snap.ipv6_status.clients_blocked_effective ? "العملاء: محظور" : "العملاء: مسموح",
                                    color: snap.ipv6_status.clients_blocked_effective ? .green : .orange
                                )
                            }
                            if !snap.ipv6_status.summary_ar.isEmpty {
                                Text(snap.ipv6_status.summary_ar)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Text("PF Anchor: \(snap.ipv6_status.pf_anchor_loaded ? snap.ipv6_status.pf_active_anchor : "غير محمّل") • ND6 Uplink: \(snap.ipv6_status.uplink_nd6_disabled ? "OFF" : "ON")")
                                .font(.caption2.monospaced())
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 2)
                    }

                    Section("أوضاع التشغيل السريعة (Presets)") {
                        let activeP = snap.config.active_preset
                        HStack {
                            Text("الوضع النشط حالياً:")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Spacer()
                            statusPill(
                                text: activeP == "balanced" ? "متوازن" :
                                      activeP == "stealth_antidpi" ? "تخفّي DPI" :
                                      activeP == "ipv4_lockdown" ? "إغلاق IPv6" :
                                      activeP == "low_latency_gaming" ? "ألعاب" :
                                      activeP == "hotspot_shield" ? "درع الهوتسبوت" : "مخصص (Custom)",
                                color: activeP == "custom" ? .secondary : .green
                            )
                        }
                        ForEach([
                            ("balanced", "⚖️ الوضع المتوازن (Balanced)", "Anti-DPI قياسي، بدون تشويش، IPv6 مسموح، QUIC مفتوح، حجب الإعلانات مفعّل."),
                            ("stealth_antidpi", "🥷 تخفّي وكسر DPI (Stealth)", "تقطيع TLS متعدد + محرك التشويش + حظر QUIC وDoH المدمج + DoT مشفّر."),
                            ("ipv4_lockdown", "🛡️ إغلاق IPv6 كامل (IPv4 Only)", "إغلاق IPv6 للآيفون والعملاء + حذف AAAA عالمياً + حظر QUIC وDoH المدمج."),
                            ("low_latency_gaming", "🎮 ألعاب وبنق منخفض (Gaming)", "تعطيل التشويش والـ Jitter + أولوية QoS/ACK + منع اختناق القفل + أسرع مسار UDP."),
                            ("hotspot_shield", "📡 درع نقطة الاتصال (Hotspot Shield)", "عزل العملاء + TTL مخصص (64) + حظر التحديثات وIPv6 العملاء وQUIC وDoH.")
                        ], id: \.0) { pid, title, desc in
                            Button {
                                Task { await client.applyPreset(pid) }
                            } label: {
                                HStack(alignment: .top, spacing: 8) {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(title).font(.subheadline.bold())
                                        Text(desc).font(.caption2).foregroundColor(.secondary)
                                    }
                                    Spacer()
                                    if activeP == pid {
                                        Image(systemName: "checkmark.circle.fill")
                                            .foregroundColor(.green)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }

                    Section("إجراءات سريعة واختبار السرعة") {
                        Button {
                            Task { await client.flushDnsCache() }
                        } label: {
                            Label("مسح كاش Smart DNS فوراً", systemImage: "trash.circle")
                        }
                        Button {
                            Task { await client.runSpeedTest(streams: 4) }
                        } label: {
                            HStack {
                                Label("اختبار وتنشيط السرعة (Trigger)", systemImage: "speedometer")
                                Spacer()
                                if client.speedTestBusy { ProgressView() }
                            }
                        }
                        .disabled(client.speedTestBusy)

                        Button("تجاوز مؤقت لمدة 60 ثانية") {
                            Task { await client.bypass(seconds: 60) }
                        }
                        .foregroundColor(.orange)

                        Button("استعادة الطوارئ (Emergency Reset)", role: .destructive) {
                            Task { await client.emergencyReset() }
                        }

                        if let sp = snap.last_speedtest {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("سقف المحرك المحلي: \(String(format: "%.0f", sp.loopback_engine_mbps)) Mbps")
                                    .font(.subheadline.bold())
                                ForEach(sp.probes) { p in
                                    HStack {
                                        Text(p.label).font(.caption)
                                        Spacer()
                                        if p.ok {
                                            Text("\(String(format: "%.2f", p.throughput_mbps)) Mbps • \(Int(p.connect_ms))ms")
                                                .font(.caption.monospaced())
                                        } else {
                                            Text("فشل").font(.caption).foregroundColor(.red)
                                        }
                                    }
                                }
                                Text(sp.throttle_hint_ar)
                                    .font(.caption)
                                    .foregroundColor(.blue)
                            }
                            .padding(.top, 4)
                        }
                    }
                } else {
                    Section {
                        Text(client.statusNote)
                            .foregroundColor(.secondary)
                        Button("إعادة الاتصال") {
                            Task { await client.fetchStatus(syncForm: true) }
                        }
                    }
                }
            }
            .navigationTitle("⚡ Cellular Curse")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("تحديث") {
                        Task { await client.fetchStatus(syncForm: false) }
                    }
                }
            }
        }
    }

    // MARK: - Tab 2: Devices & Live Connections
    private var trafficTab: some View {
        NavigationView {
            List {
                if let snap = client.snapshot {
                    Section("الأجهزة المتصلة (تحكم فوري بالسرعة من 1 B/s إلى 50 MB/s)") {
                        if snap.devices.isEmpty {
                            Text("لا توجد أجهزة مسجلة حتى الآن.")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        } else {
                            ForEach(snap.devices) { dev in
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(dev.client_ip).font(.headline.monospaced())
                                            Text("\(dev.label) • نشط: \(dev.active_connections)/\(dev.total_connections)")
                                                .font(.caption)
                                                .foregroundColor(.secondary)
                                        }
                                        Spacer()
                                        VStack(alignment: .trailing, spacing: 2) {
                                            Text("⬇ \(formatBytes(dev.bytes_down))").font(.caption.monospaced())
                                            Text("⬆ \(formatBytes(dev.bytes_up))").font(.caption2.monospaced()).foregroundColor(.secondary)
                                        }
                                    }

                                    HStack(spacing: 6) {
                                        if dev.blocked { statusPill(text: "محظور", color: .red) }
                                        if dev.frozen { statusPill(text: "مجمّد", color: .orange) }
                                        if dev.strict_keep_alive { statusPill(text: "اتصال صارم", color: .blue) }
                                        if let dl = dev.download_bps { statusPill(text: "⬇ \(formatRate(dl))", color: .cyan) }
                                        if let ul = dev.upload_bps { statusPill(text: "⬆ \(formatRate(ul))", color: .indigo) }
                                    }

                                    ScrollView(.horizontal, showsIndicators: false) {
                                        HStack(spacing: 8) {
                                            Button("⚡ السرعة") {
                                                activeLimitTarget = .device(dev)
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .controlSize(.small)

                                            Button(dev.strict_keep_alive ? "إلغاء صارم" : "اتصال صارم") {
                                                Task { await client.deviceAction(clientIp: dev.client_ip, action: "strict") }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)

                                            Button(dev.frozen ? "فك التجميد" : "تجميد") {
                                                Task { await client.deviceAction(clientIp: dev.client_ip, action: "toggle_freeze") }
                                            }
                                            .buttonStyle(.bordered)
                                            .tint(.orange)
                                            .controlSize(.small)

                                            Button("قطع") {
                                                Task { await client.deviceAction(clientIp: dev.client_ip, action: "kill") }
                                            }
                                            .buttonStyle(.bordered)
                                            .tint(.red)
                                            .controlSize(.small)

                                            Button(dev.blocked ? "فك حظر" : "حظر") {
                                                Task { await client.deviceAction(clientIp: dev.client_ip, action: "toggle_block") }
                                            }
                                            .buttonStyle(.bordered)
                                            .tint(.red)
                                            .controlSize(.small)

                                            Button("تصفير") {
                                                Task { await client.deviceAction(clientIp: dev.client_ip, action: "clear") }
                                            }
                                            .buttonStyle(.bordered)
                                            .controlSize(.small)
                                        }
                                    }
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }

                    Section {
                        TextField("بحث بنطاق أو IP أو بوابة...", text: $connSearch)
                        Toggle("عرض الاتصالات النشطة فقط", isOn: $onlyActiveConns)
                    } header: {
                        Text("الاتصالات الحية (\(filteredConnections(snap.connections).count))")
                    }

                    Section {
                        ForEach(filteredConnections(snap.connections)) { c in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text("\(c.target_host.isEmpty ? c.target_ip : c.target_host):\(c.target_port)")
                                        .font(.subheadline.bold().monospaced())
                                        .lineLimit(1)
                                    Spacer()
                                    statusPill(text: c.active ? (c.frozen ? "مجمّد" : "نشط") : "مغلق", color: c.active ? (c.frozen ? .orange : .green) : .gray)
                                }

                                Text("\(c.client_ip) • \(c.gateway) • \(c.geo.country_ar) (\(c.geo.org))")
                                    .font(.caption)
                                    .foregroundColor(.secondary)

                                HStack {
                                    Text("⬇ \(formatBytes(c.bytes_down))  ⬆ \(formatBytes(c.bytes_up))")
                                        .font(.caption.monospaced())
                                    Spacer()
                                    Text("RTT: \(c.srtt_ms > 0 ? "\(c.srtt_ms)ms" : "-")")
                                        .font(.caption.monospaced())
                                        .foregroundColor(.secondary)
                                }

                                HStack(spacing: 6) {
                                    if c.strict_keep_alive { statusPill(text: "اتصال صارم", color: .blue) }
                                    if let dl = c.download_bps { statusPill(text: "⬇ \(formatRate(dl))", color: .cyan) }
                                    if let ul = c.upload_bps { statusPill(text: "⬆ \(formatRate(ul))", color: .indigo) }
                                    ForEach(c.features_applied.prefix(3), id: \.self) { f in
                                        statusPill(text: f, color: .secondary)
                                    }
                                }

                                if c.active {
                                    HStack(spacing: 8) {
                                        Button("السرعة") {
                                            activeLimitTarget = .connection(c)
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)

                                        Button(c.strict_keep_alive ? "إلغاء صارم" : "صارم") {
                                            Task { await client.connectionAction(id: c.id, action: "strict") }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)

                                        Button(c.frozen ? "فك" : "تجميد") {
                                            Task { await client.connectionAction(id: c.id, action: "freeze") }
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(.orange)
                                        .controlSize(.small)

                                        Button("قطع") {
                                            Task { await client.connectionAction(id: c.id, action: "kill") }
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(.red)
                                        .controlSize(.small)
                                    }
                                    .padding(.top, 2)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .navigationTitle("الأجهزة والاتصالات")
        }
    }

    // MARK: - Tab 3: Rules
    private var rulesTab: some View {
        NavigationView {
            List {
                Section("إضافة / تعديل قاعدة (1 B/s حتى 50 MB/s)") {
                    TextField("النطاق أو IP (مثال: youtube.com)", text: $ruleTarget)
                        .autocorrectionDisabled()
                    HStack {
                        TextField("حد التحميل", text: $ruleDlText).keyboardType(.decimalPad)
                        Picker("", selection: $ruleDlUnit) {
                            ForEach(SpeedUnit.allCases) { u in Text(u.title).tag(u) }
                        }.pickerStyle(.segmented).frame(width: 170)
                    }
                    HStack {
                        TextField("حد الرفع", text: $ruleUlText).keyboardType(.decimalPad)
                        Picker("", selection: $ruleUlUnit) {
                            ForEach(SpeedUnit.allCases) { u in Text(u.title).tag(u) }
                        }.pickerStyle(.segmented).frame(width: 170)
                    }
                    TextField("Pinned IP اختياري", text: $rulePinnedIp).autocorrectionDisabled()
                    Toggle("حظر الوجهة", isOn: $ruleBlocked)
                    Toggle("إبقاء الاتصال الصارم (Strict Keep-Alive)", isOn: $ruleStrict)
                    Toggle("حذف AAAA (IPv4 فقط)", isOn: $ruleStripAAAA)
                    Toggle("استثناء من Anti-DPI", isOn: $ruleBypassDPI)

                    Button("حفظ القاعدة") {
                        let t = ruleTarget.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        guard !t.isEmpty else { return }
                        let rule = HostRule(
                            target: t,
                            blocked: ruleBlocked,
                            download_bps: parseSpeed(text: ruleDlText, unit: ruleDlUnit),
                            upload_bps: parseSpeed(text: ruleUlText, unit: ruleUlUnit),
                            download_jitter_ms: 0,
                            upload_jitter_ms: 0,
                            jitter_mode: "uniform",
                            strict_keep_alive: ruleStrict,
                            pinned_ip: rulePinnedIp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : rulePinnedIp.trimmingCharacters(in: .whitespacesAndNewlines),
                            strip_aaaa: ruleStripAAAA,
                            bypass_antidpi: ruleBypassDPI
                        )
                        Task {
                            await client.saveRule(rule)
                            ruleTarget = ""
                            ruleDlText = ""
                            ruleUlText = ""
                            rulePinnedIp = ""
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }

                if let rules = client.editableConfig?.rules {
                    Section("القواعد المحفوظة (\(rules.count))") {
                        ForEach(rules.keys.sorted(), id: \.self) { key in
                            if let r = rules[key] {
                                HStack {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(key).font(.subheadline.bold().monospaced())
                                        Text(describeRule(r)).font(.caption).foregroundColor(.secondary)
                                    }
                                    Spacer()
                                    Button("حذف", role: .destructive) {
                                        Task { await client.deleteRule(target: key) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("القواعد والسرعة")
        }
    }

    // MARK: - Tab 4: Engine Settings
    private var engineTab: some View {
        NavigationView {
            Form {
                if let cfgBinding = Binding($client.editableConfig) {
                    Section("الوضع العام والبروكسي الإجباري") {
                        Toggle("وضع الاستعداد الآمن (Safe-Standby)", isOn: cfgBinding.safe_standby)
                        Toggle("البروكسي الإجباري للعملاء (PF Redirect)", isOn: cfgBinding.proxy.strict_proxy_enabled)
                        Toggle("حقن بروكسي النظام (SystemConfiguration)", isOn: cfgBinding.proxy.system_proxy_enabled)
                        Toggle("عزل أجهزة نقطة الاتصال", isOn: cfgBinding.proxy.client_isolation)
                        Toggle("حظر QUIC (UDP 443)", isOn: cfgBinding.proxy.block_quic_udp443)
                        Toggle("حظر التحديثات التلقائية (Metered)", isOn: cfgBinding.proxy.block_metered_updates)
                    }

                    Section("نفق النواة utun (Pure Rust)") {
                        Toggle("تفعيل نفق utun النقي (L3)", isOn: cfgBinding.utun.enabled)
                        Toggle("التقاط المسار الافتراضي (Split Routes)", isOn: cfgBinding.utun.capture_default_route)
                        Toggle("اعتراض DNS عبر النفق إلى Smart DNS", isOn: cfgBinding.utun.intercept_dns)
                        Toggle("تمرير UDP عبر واجهة Uplink", isOn: cfgBinding.utun.relay_udp)
                        Toggle("إسقاط IPv6 داخل النفق", isOn: cfgBinding.utun.drop_ipv6_in_tunnel)
                        Toggle("راوتر الهوتسبوت بمساحة المستخدم (Path-2)", isOn: cfgBinding.utun.hotspot_router_enabled)
                        Toggle("محرك TCP الذكي للهوتسبوت (smoltcp)", isOn: cfgBinding.utun.hotspot_smoltcp_enabled)
                        Toggle("محرك TCP الذكي للآيفون (اختياري)", isOn: cfgBinding.utun.utun_smoltcp_enabled)
                        Toggle("بنق منخفض أثناء التحميل", isOn: cfgBinding.utun.low_latency_while_downloading)
                        HStack {
                            Text("عنوان النفق")
                            Spacer()
                            TextField("198.18.0.1", text: cfgBinding.utun.tunnel_ip)
                                .multilineTextAlignment(.trailing)
                                .font(.caption.monospaced())
                        }
                        Picker("حجم الحزمة (MTU)", selection: cfgBinding.utun.mtu) {
                            Text("1280").tag(UInt16(1280))
                            Text("1380").tag(UInt16(1380))
                            Text("1420 (افتراضي)").tag(UInt16(1420))
                            Text("1500").tag(UInt16(1500))
                        }
                    }

                    Section("Anti-DPI ومحرك التشويش") {
                        Toggle("Anti-DPI للآيفون", isOn: cfgBinding.antidpi.enabled_iphone)
                        Toggle("Anti-DPI لأجهزة نقطة الاتصال", isOn: cfgBinding.antidpi.enabled_clients)
                        Picker("الأسلوب", selection: cfgBinding.antidpi.mode) {
                            Text("Off").tag("off")
                            Text("TLS Record Split").tag("tls_record_split")
                            Text("TLS Multi-Split").tag("tls_multi_split")
                            Text("TCP Fragment").tag("tcp_fragment")
                            Text("Aggressive").tag("aggressive")
                        }
                        Toggle("تفعيل محرك التشويش (Obfuscation)", isOn: cfgBinding.obfuscation.enabled)
                        Picker("ملف التشويش", selection: cfgBinding.obfuscation.profile) {
                            Text("Off").tag("off")
                            Text("Stealth TLS").tag("stealth_tls")
                            Text("TCP Chunk Split (Random)").tag("random_padding")
                            Text("MSS Clamped").tag("mss_clamped")
                            Text("HTTP Header Norm").tag("http_header_norm")
                        }
                    }

                    Section("TTL و IPv6 والأداء") {
                        Toggle("TTL مخصص للآيفون", isOn: cfgBinding.ttl.custom_iphone_ttl_enabled)
                        Toggle("TTL مخصص للعملاء", isOn: cfgBinding.ttl.custom_clients_ttl_enabled)
                        Toggle("Split-TTL لأول حزمة", isOn: cfgBinding.ttl.split_ttl_enabled)
                        Toggle("IPv6 للآيفون", isOn: cfgBinding.ipv6.iphone_ipv6_enabled)
                        Toggle("IPv6 للعملاء", isOn: cfgBinding.ipv6.clients_ipv6_enabled)
                        Toggle("حماية NAT64", isOn: cfgBinding.ipv6.nat64_safety_guard)
                        Toggle("تجاوز حماية NAT64 وإجبار حظر IPv6", isOn: cfgBinding.ipv6.force_block_ipv6_override)
                        Toggle("حذف AAAA عالمياً", isOn: cfgBinding.ipv6.strip_aaaa_globally)
                        Toggle("منع تباطؤ قفل الشاشة", isOn: cfgBinding.performance.anti_lockscreen_throttle)
                        Toggle("QoS وأولوية ACK", isOn: cfgBinding.performance.priority_qos)
                    }

                    Section("سيرفرات الألعاب") {
                        if let gs = client.snapshot?.game_servers {
                            if gs.flows.isEmpty {
                                Text("لا توجد اتصالات ألعاب UDP نشطة").foregroundColor(.secondary)
                            } else {
                                HStack {
                                    Text("\(gs.flows.count) سيرفر معروض").font(.caption).foregroundColor(.secondary)
                                    Spacer()
                                    Button(role: .destructive) {
                                        Task { await client.gameServerAction(["action": "clear_flows"]) }
                                    } label: {
                                        Label("مسح الكل", systemImage: "trash")
                                            .padding(.horizontal, 12).padding(.vertical, 6)
                                            .background(Color.red.opacity(0.18))
                                            .clipShape(Capsule())
                                    }
                                    .buttonStyle(.borderless)
                                    .font(.caption)
                                }
                            }
                            ForEach(gs.flows) { f in
                                GameServerCard(flow: f, snapshot: gs, client: client)
                                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                        Button(role: .destructive) {
                                            Task { await client.gameServerAction(["action": "forget_flow", "value": f.server_ip, "client": f.client, "port": String(f.server_port)]) }
                                        } label: { Label("مسح", systemImage: "trash") }
                                    }
                            }
                            ForEach(gs.blocks, id: \.self) { b in
                                HStack {
                                    Text("محظور: \(b.kind) \(b.value)").font(.caption)
                                    Spacer()
                                    Button("إلغاء") { Task { await client.gameServerAction(["action": "unblock", "kind": b.kind, "value": b.value]) } }.buttonStyle(.borderless)
                                }
                            }
                        } else {
                            Text("بانتظار البيانات…").foregroundColor(.secondary)
                        }
                    }
                    Section("Smart DNS ولوحة LAN") {
                        Toggle("تفعيل Smart DNS المحلي", isOn: cfgBinding.dns.enabled)
                        Picker("بروتوكول DNS", selection: cfgBinding.dns.upstream_mode) {
                            Text("DoT (TLS 1.3)").tag("dot")
                            Text("DoH (HTTPS)").tag("doh")
                            Text("UDP").tag("udp")
                        }
                        Toggle("الرجوع الآمن لـ UDP", isOn: cfgBinding.dns.fallback_to_udp)
                        Toggle("حظر DoH المدمج", isOn: cfgBinding.dns.block_hardcoded_doh)
                        Toggle("DNS محلي لخوادم التنزيل القريبة (PlayStation / Fortnite)", isOn: cfgBinding.dns.local_cdn_dns_enabled)
                        if let lcd = client.snapshot?.local_cdn_dns {
                            Text("DNS المشغّل: \(lcd.carrier_dns_servers.isEmpty ? "لم يُعثر عليه — يُستخدم DNS المشفّر" : lcd.carrier_dns_servers.joined(separator: ", ")) • استعلامات محلية: \(lcd.local_resolved_queries) • رجوع للمشفّر: \(lcd.fallback_upstream_queries)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        TextField("نطاق جديد (مثال: *.ea.com)", text: $newLocalDnsDomain)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                        Button("إضافة نطاق إلى قائمة DNS المحلي") {
                            let d = newLocalDnsDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if !d.isEmpty && !cfgBinding.wrappedValue.dns.local_dns_domains.contains(d) {
                                cfgBinding.wrappedValue.dns.local_dns_domains.append(d)
                            }
                            newLocalDnsDomain = ""
                        }
                        ForEach(cfgBinding.wrappedValue.dns.local_dns_domains, id: \.self) { dom in
                            HStack {
                                Text(dom).font(.caption.monospaced())
                                Spacer()
                                Button(role: .destructive) {
                                    cfgBinding.wrappedValue.dns.local_dns_domains.removeAll { $0 == dom }
                                } label: { Image(systemName: "minus.circle") }
                            }
                        }
                        Toggle("فتح اللوحة عبر LAN", isOn: cfgBinding.ui.allow_lan_dashboard)
                    }

                    Section {
                        Button("حفظ وتطبيق جميع الإعدادات") {
                            Task { await client.applyConfig() }
                        }
                        .frame(maxWidth: .infinity)
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                    }
                } else {
                    Text(client.statusNote).foregroundColor(.secondary)
                }
            }
            .navigationTitle("إعدادات المحرك")
        }
    }

    // MARK: - Tab 5: Full Logs
    private var logsTab: some View {
        NavigationView {
            List {
                Section("تصفية السجل") {
                    Picker("المستوى", selection: $logLevelFilter) {
                        Text("الكل").tag("all")
                        Text("أخطاء").tag("error")
                        Text("تحذيرات").tag("warn")
                        Text("معلومات").tag("info")
                    }
                    .pickerStyle(.segmented)

                    Picker("التصنيف", selection: $logCategoryFilter) {
                        Text("كل التصنيفات").tag("all")
                        Text("الاتصالات").tag("connection")
                        Text("الأجهزة").tag("device")
                        Text("البوابات").tag("gateway")
                        Text("PF").tag("pf")
                        Text("DNS").tag("dns")
                        Text("القواعد").tag("rule")
                        Text("الإعدادات").tag("config")
                        Text("النظام").tag("system")
                    }

                    TextField("بحث في السجل...", text: $logSearch)
                }

                if let snap = client.snapshot {
                    let entries = filteredLogs(snap.logs)
                    Section("الأحداث المسجلة (\(entries.count) / \(snap.total_log_count)) • أخطاء: \(snap.error_log_count)") {
                        if entries.isEmpty {
                            Text("لا توجد سجلات مطابقة.").foregroundColor(.secondary)
                        } else {
                            ForEach(entries) { l in
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        statusPill(
                                            text: l.level.uppercased(),
                                            color: l.level == "error" ? .red : (l.level == "warn" ? .orange : .blue)
                                        )
                                        statusPill(text: l.gateway, color: .secondary)
                                        Spacer()
                                        Text("#\(l.seq)").font(.caption2.monospaced()).foregroundColor(.secondary)
                                    }
                                    Text(l.title).font(.subheadline.bold())
                                    Text(l.details).font(.caption).foregroundColor(.secondary)
                                }
                                .padding(.vertical, 3)
                            }
                        }
                    }
                }
            }
            .navigationTitle("السجل الكامل")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("مسح السجل", role: .destructive) {
                        Task { await client.clearLogs() }
                    }
                }
            }
        }
    }

    // MARK: - Helpers
    private func filteredConnections(_ list: [ConnectionRecord]) -> [ConnectionRecord] {
        let q = connSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return list.filter { c in
            if onlyActiveConns && !c.active { return false }
            if q.isEmpty { return true }
            return c.client_ip.lowercased().contains(q)
                || c.target_host.lowercased().contains(q)
                || c.target_ip.lowercased().contains(q)
                || c.gateway.lowercased().contains(q)
                || c.geo.country_ar.lowercased().contains(q)
                || c.geo.org.lowercased().contains(q)
        }
    }

    private func filteredLogs(_ list: [LogEntry]) -> [LogEntry] {
        let q = logSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return list.filter { l in
            if logLevelFilter != "all" && l.level != logLevelFilter { return false }
            if logCategoryFilter != "all" && l.category != logCategoryFilter { return false }
            if q.isEmpty { return true }
            return l.title.lowercased().contains(q)
                || l.details.lowercased().contains(q)
                || l.gateway.lowercased().contains(q)
        }
    }

    private func kpiCard(_ title: String, _ value: String, _ sub: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption2).foregroundColor(.secondary)
            Text(value).font(.headline.monospaced()).lineLimit(1)
            Text(sub).font(.caption2).foregroundColor(.blue)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(Color(.secondarySystemBackground))
        .cornerRadius(12)
    }

    private func statusPill(text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.16))
            .foregroundColor(color)
            .cornerRadius(999)
    }

    private func parseSpeed(text: String, unit: SpeedUnit) -> UInt64? {
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, let val = Double(clean), val > 0 else { return nil }
        let raw = UInt64((val * Double(unit.rawValue)).rounded())
        return min(max(raw, 1), 50 * 1024 * 1024)
    }

    private func describeRule(_ r: HostRule) -> String {
        var parts: [String] = []
        if r.blocked { parts.append("محظور") }
        if let dl = r.download_bps { parts.append("⬇ \(formatRate(dl))") }
        if let ul = r.upload_bps { parts.append("⬆ \(formatRate(ul))") }
        if r.strict_keep_alive { parts.append("اتصال صارم") }
        if let pin = r.pinned_ip, !pin.isEmpty { parts.append("IP: \(pin)") }
        if r.strip_aaaa { parts.append("No-AAAA") }
        if r.bypass_antidpi { parts.append("No-DPI") }
        return parts.isEmpty ? "قاعدة مراقبة" : parts.joined(separator: " • ")
    }

    private func formatBytes(_ b: UInt64) -> String {
        if b < 1024 { return "\(b) B" }
        if b < 1_048_576 { return String(format: "%.1f KB", Double(b) / 1024.0) }
        if b < 1_073_741_824 { return String(format: "%.2f MB", Double(b) / 1_048_576.0) }
        return String(format: "%.2f GB", Double(b) / 1_073_741_824.0)
    }

    private func formatRate(_ bps: UInt64) -> String {
        "\(formatBytes(bps))/s"
    }
}

// MARK: - Live Speed Control Sheet (1 B/s – 50 MB/s + Strict Keep-Alive)
private struct LiveSpeedSheet: View {
    let target: LimitTarget
    @ObservedObject var client: CellularCurseClient
    @Environment(\.dismiss) private var dismiss

    @State private var dlText = ""
    @State private var dlUnit: SpeedUnit = .kbps
    @State private var ulText = ""
    @State private var ulUnit: SpeedUnit = .kbps
    @State private var strictKeepAlive = false

    private let presets: [(String, String, SpeedUnit)] = [
        ("1 B/s", "1", .bps),
        ("100 B/s", "100", .bps),
        ("1 KB/s", "1", .kbps),
        ("10 KB/s", "10", .kbps),
        ("100 KB/s", "100", .kbps),
        ("1 MB/s", "1", .mbps),
        ("10 MB/s", "10", .mbps),
        ("50 MB/s", "50", .mbps),
        ("بلا حد", "", .kbps),
    ]

    var body: some View {
        NavigationView {
            Form {
                Section("اختيار سريع (1 B/s – 50 MB/s)") {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 84))], spacing: 8) {
                        ForEach(presets, id: \.0) { label, val, unit in
                            Button(label) {
                                dlText = val
                                dlUnit = unit
                                ulText = val
                                ulUnit = unit
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section("تحديد يدوي مباشر (بدون قطع الاتصال)") {
                    HStack {
                        TextField("التحميل (فارغ = مفتوح)", text: $dlText).keyboardType(.decimalPad)
                        Picker("", selection: $dlUnit) {
                            ForEach(SpeedUnit.allCases) { u in Text(u.title).tag(u) }
                        }.pickerStyle(.segmented).frame(width: 170)
                    }
                    HStack {
                        TextField("الرفع (فارغ = مفتوح)", text: $ulText).keyboardType(.decimalPad)
                        Picker("", selection: $ulUnit) {
                            ForEach(SpeedUnit.allCases) { u in Text(u.title).tag(u) }
                        }.pickerStyle(.segmented).frame(width: 170)
                    }
                    Toggle("إبقاء الاتصال الصارم (Strict Keep-Alive)", isOn: $strictKeepAlive)
                }
            }
            .navigationTitle(sheetTitle)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("إلغاء") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("تطبيق فوراً") {
                        let dl = parseRate(dlText, dlUnit)
                        let ul = parseRate(ulText, ulUnit)
                        Task {
                            switch target {
                            case .connection(let c):
                                await client.connectionAction(
                                    id: c.id,
                                    action: "throttle",
                                    downloadBps: dl,
                                    uploadBps: ul,
                                    strictKeepAlive: strictKeepAlive
                                )
                            case .device(let d):
                                await client.deviceAction(
                                    clientIp: d.client_ip,
                                    action: "throttle",
                                    downloadBps: dl,
                                    uploadBps: ul,
                                    strictKeepAlive: strictKeepAlive
                                )
                            }
                            dismiss()
                        }
                    }
                }
            }
            .onAppear { preloadValues() }
        }
    }

    private var sheetTitle: String {
        switch target {
        case .connection(let c): return "سرعة الرابط #\(c.id)"
        case .device(let d): return "سرعة \(d.client_ip)"
        }
    }

    private func preloadValues() {
        switch target {
        case .connection(let c):
            fill(c.download_bps, text: &dlText, unit: &dlUnit)
            fill(c.upload_bps, text: &ulText, unit: &ulUnit)
            strictKeepAlive = c.strict_keep_alive
        case .device(let d):
            fill(d.download_bps, text: &dlText, unit: &dlUnit)
            fill(d.upload_bps, text: &ulText, unit: &ulUnit)
            strictKeepAlive = d.strict_keep_alive
        }
    }

    private func fill(_ bps: UInt64?, text: inout String, unit: inout SpeedUnit) {
        guard let v = bps else { text = ""; unit = .kbps; return }
        if v >= 1_048_576 && v % 1_048_576 == 0 {
            text = "\(v / 1_048_576)"; unit = .mbps
        } else if v >= 1024 && v % 1024 == 0 {
            text = "\(v / 1024)"; unit = .kbps
        } else {
            text = "\(v)"; unit = .bps
        }
    }

    private func parseRate(_ text: String, _ unit: SpeedUnit) -> UInt64? {
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, let v = Double(clean), v > 0 else { return nil }
        let raw = UInt64((v * Double(unit.rawValue)).rounded())
        return min(max(raw, 1), 50 * 1024 * 1024)
    }
}


private struct GameServerCard: View {
    let flow: GameFlowView
    let snapshot: GameServersSnapshot
    @ObservedObject var client: CellularCurseClient
    @State private var showControls = false

    private var pingColor: Color {
        guard let ms = flow.latency_ms else { return .secondary }
        if ms < 50 { return .green }
        if ms < 100 { return .yellow }
        return .red
    }
    private func flag(_ cc: String) -> String {
        let cc = cc.uppercased()
        guard cc.count == 2, cc != "IN", let a = cc.unicodeScalars.first, let b = cc.unicodeScalars.dropFirst().first, a.value >= 65, b.value >= 65 else { return "🌐" }
        return String(String.UnicodeScalarView([UnicodeScalar(0x1F1E6 + a.value - 65)!, UnicodeScalar(0x1F1E6 + b.value - 65)!]))
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(flag(flow.country_code)).font(.title)
                VStack(alignment: .leading, spacing: 2) {
                    Text(flow.server).font(.subheadline.monospaced())
                    Text("\(flow.country_ar) (\(flow.country_code)) • \(flow.device)").font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                Text(flow.latency_ms.map { String(format: "%.0f ms", $0) } ?? "—")
                    .font(.caption.bold())
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .background(pingColor.opacity(0.2))
                    .foregroundColor(pingColor)
                    .clipShape(Capsule())
            }
            HStack {
                Text("↑ \((flow.bytes_up ?? 0) / 1024) KB")
                Text("↓ \((flow.bytes_down ?? 0) / 1024) KB")
                Text("حزم \(flow.packets)")
                if flow.blocked { Text("محظور").foregroundColor(.red) }
            }.font(.caption)
            HStack(spacing: 12) {
                Button {
                    showControls = true
                } label: {
                    Label("التحكم", systemImage: "slider.horizontal.3")
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(Color.accentColor.opacity(0.2))
                        .clipShape(Capsule())
                }
                Button {
                    Task {
                        await client.gameServerAction(["action": "unblock", "kind": "ip", "value": flow.server_ip])
                        await client.gameServerAction(["action": "remove_limit", "kind": "ip", "value": flow.server_ip])
                        await client.gameServerAction(["action": "remove_delay", "kind": "ip", "value": flow.server_ip])
                    }
                } label: {
                    Label("إعادة ضبط", systemImage: "arrow.counterclockwise")
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(Color.gray.opacity(0.2))
                        .clipShape(Capsule())
                }
                Spacer()
                Button(role: .destructive) {
                    Task { await client.gameServerAction(["action": "forget_flow", "value": flow.server_ip, "client": flow.client, "port": String(flow.server_port)]) }
                } label: {
                    Label("مسح", systemImage: "trash")
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(Color.red.opacity(0.18))
                        .clipShape(Capsule())
                }
            }
            .buttonStyle(.borderless)
            .font(.caption)
        }
        .sheet(isPresented: $showControls) {
            GameServerControlsSheet(flow: flow, client: client)
        }
        .padding(10)
        .background(Color(white: 0.08))
        .cornerRadius(14)
    }
}

private struct GameServerControlsSheet: View {
    let flow: GameFlowView
    @ObservedObject var client: CellularCurseClient
    @Environment(\.dismiss) private var dismiss
    @State private var dlKb = 0.0
    @State private var ulKb = 0.0
    @State private var upDelay = 0.0
    @State private var upJitter = 0.0
    @State private var downDelay = 0.0
    @State private var downJitter = 0.0
    @State private var upMode = "uniform"
    @State private var downMode = "uniform"
    @State private var status: String?

    private func send(_ body: [String: String], _ done: String) {
        Task {
            await client.gameServerAction(body)
            await MainActor.run { status = done }
        }
    }

    var body: some View {
        NavigationView {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(flow.server).font(.subheadline.monospaced())
                        Text("\(flow.country_ar) (\(flow.country_code)) • \(flow.device)").font(.caption).foregroundColor(.secondary)
                    }
                    if let s = status {
                        Label(s, systemImage: "checkmark.circle.fill").foregroundColor(.green).font(.caption)
                    }
                }
                Section("الحظر") {
                    Button("حظر هذا السيرفر") { send(["action": "block", "kind": "ip", "value": flow.server_ip], "تم حظر السيرفر") }
                        .foregroundColor(.red)
                    Button("حظر كل سيرفرات \(flow.country_ar)") { send(["action": "block", "kind": "country", "value": flow.country_code], "تم حظر الدولة") }
                        .foregroundColor(.red)
                    Button("إلغاء حظر السيرفر") { send(["action": "unblock", "kind": "ip", "value": flow.server_ip], "تم إلغاء حظر السيرفر") }
                    Button("إلغاء حظر الدولة") { send(["action": "unblock", "kind": "country", "value": flow.country_code], "تم إلغاء حظر الدولة") }
                }
                Section("حدود السرعة (0 = بدون حد)") {
                    NumberStepperRow(title: "التحميل", unit: "KB/s", value: $dlKb, range: 0...100000, step: 16)
                    NumberStepperRow(title: "الرفع", unit: "KB/s", value: $ulKb, range: 0...100000, step: 16)
                    Button("تطبيق الحد") {
                        send(["action": "limit", "kind": "ip", "value": flow.server_ip,
                              "download_bps": String(UInt64(dlKb) * 1024), "upload_bps": String(UInt64(ulKb) * 1024)], "تم تطبيق حد السرعة")
                    }
                    Button("إزالة الحد") { send(["action": "remove_limit", "kind": "ip", "value": flow.server_ip], "تمت إزالة الحد") }
                }
                Section("الرفع: التأخير والجتر") {
                    NumberStepperRow(title: "التأخير", unit: "ms", value: $upDelay, range: 0...500, step: 5)
                    Slider(value: $upDelay, in: 0...500, step: 1)
                    NumberStepperRow(title: "الجتر", unit: "ms", value: $upJitter, range: 0...500, step: 5)
                    Picker("النمط", selection: $upMode) {
                        Text("منتظم").tag("uniform"); Text("غاوسي").tag("gaussian"); Text("دفعات").tag("burst")
                    }.pickerStyle(.segmented)
                }
                Section("التحميل: التأخير والجتر") {
                    NumberStepperRow(title: "التأخير", unit: "ms", value: $downDelay, range: 0...500, step: 5)
                    Slider(value: $downDelay, in: 0...500, step: 1)
                    NumberStepperRow(title: "الجتر", unit: "ms", value: $downJitter, range: 0...500, step: 5)
                    Picker("النمط", selection: $downMode) {
                        Text("منتظم").tag("uniform"); Text("غاوسي").tag("gaussian"); Text("دفعات").tag("burst")
                    }.pickerStyle(.segmented)
                }
                Section {
                    Button("تطبيق التأخير والجتر") {
                        send(["action": "delay", "kind": "ip", "value": flow.server_ip,
                              "up_delay_ms": String(Int(upDelay)), "up_jitter_ms": String(Int(upJitter)), "up_jitter_mode": upMode,
                              "down_delay_ms": String(Int(downDelay)), "down_jitter_ms": String(Int(downJitter)), "down_jitter_mode": downMode],
                             "تم تطبيق التأخير")
                    }
                    Button("إزالة التأخير") { send(["action": "remove_delay", "kind": "ip", "value": flow.server_ip], "تمت إزالة التأخير") }
                }
            }
            .navigationTitle("التحكم بالسيرفر")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("تم") { dismiss() } }
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("إغلاق لوحة الأرقام") {
                        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
                    }
                }
            }
        }
        .environment(\.layoutDirection, .rightToLeft)
    }
}

/// A row with a typed number field plus the +/- stepper; both edit the same value.
private struct NumberStepperRow: View {
    let title: String
    let unit: String
    @Binding var value: Double
    let range: ClosedRange<Double>
    let step: Double
    @State private var text = ""
    @FocusState private var focused: Bool

    private func commit() {
        let digits = text.filter { $0.isNumber }
        let v = min(max(Double(digits) ?? 0, range.lowerBound), range.upperBound)
        value = v
        text = String(Int(v))
    }

    var body: some View {
        HStack(spacing: 8) {
            Text(title)
            Spacer(minLength: 4)
            TextField("0", text: $text)
                .keyboardType(.numberPad)
                .multilineTextAlignment(.center)
                .font(.body.monospacedDigit())
                .frame(width: 72)
                .padding(.vertical, 4)
                .background(Color.gray.opacity(0.18))
                .cornerRadius(8)
                .focused($focused)
                .onSubmit { commit() }
                .onChange(of: focused) { f in if !f { commit() } }
                .onChange(of: text) { s in
                    let digits = s.filter { $0.isNumber }
                    if digits != s { text = digits }
                    if let d = Double(digits), focused { value = min(max(d, range.lowerBound), range.upperBound) }
                }
            Text(unit).font(.caption).foregroundColor(.secondary)
            Stepper("", value: $value, in: range, step: step)
                .labelsHidden()
                .onChange(of: value) { v in if !focused { text = String(Int(v)) } }
        }
        .onAppear { text = String(Int(value)) }
    }
}

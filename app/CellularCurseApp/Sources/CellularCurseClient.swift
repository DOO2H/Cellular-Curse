import Foundation
import Combine

@MainActor
final class CellularCurseClient: ObservableObject {
    @Published var snapshot: DaemonSnapshot?
    @Published var editableConfig: CellularCurseConfig?
    @Published var connected: Bool = false
    @Published var statusNote: String = "جارٍ الاتصال بمحرك Cellular Curse المحلي..."
    @Published var speedTestBusy: Bool = false

    private let baseURL = URL(string: "http://127.0.0.1:8899")!
    nonisolated(unsafe) private var pollTask: Task<Void, Never>?

    init() {
        startPolling()
    }

    deinit {
        pollTask?.cancel()
    }

    func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            guard let self else { return }
            await self.fetchStatus(syncForm: true)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                if Task.isCancelled { break }
                await self.fetchStatus(syncForm: false)
            }
        }
    }

    func fetchStatus(syncForm: Bool) async {
        let url = baseURL.appendingPathComponent("api/status")
        var req = URLRequest(url: url)
        req.timeoutInterval = 3.0

        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                self.connected = false
                self.statusNote = "خطأ من المحرك (HTTP \(http.statusCode))"
                return
            }
            let decoded = try JSONDecoder().decode(DaemonSnapshot.self, from: data)
            self.snapshot = decoded
            if self.editableConfig == nil || syncForm {
                self.editableConfig = decoded.config
            }
            self.connected = true
            self.statusNote = decoded.last_pf_message
        } catch {
            self.connected = false
            self.statusNote = "تعذر الاتصال بـ cellular-curse-daemon (تأكد من تشغيل الخدمة): \(error.localizedDescription)"
        }
    }

    func applyConfig() async {
        guard let cfg = editableConfig else { return }
        if await postJSON(path: "api/config", payload: cfg) {
            await fetchStatus(syncForm: true)
        }
    }

    func applyPreset(_ preset: String) async {
        let url = baseURL.appendingPathComponent("api/preset")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.timeoutInterval = 35.0
        do {
            req.httpBody = try JSONEncoder().encode(["preset": preset])
            let (data, response) = try await URLSession.shared.data(for: req)
            if let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) {
                if let resp = try? JSONDecoder().decode(ApiActionResponse.self, from: data) {
                    if let cfg = resp.config {
                        self.editableConfig = cfg
                    }
                    if let msg = resp.message {
                        self.statusNote = msg
                    }
                }
                await fetchStatus(syncForm: true)
            }
        } catch {
            self.statusNote = "فشل تطبيق الوضع: \(error.localizedDescription)"
        }
    }

    func flushDnsCache() async {
        if await postJSON(path: "api/dns/flush", payload: [String: String]()) {
            await fetchStatus(syncForm: false)
        }
    }

    func confirmDeadman() async {
        if await postJSON(path: "api/confirm", payload: [String: String]()) {
            await fetchStatus(syncForm: false)
        }
    }

    func bypass(seconds: Int) async {
        if await postJSON(path: "api/bypass", payload: ["seconds": seconds]) {
            await fetchStatus(syncForm: false)
        }
    }

    func gameServerAction(_ payload: [String: String]) async {
        if await postJSON(path: "api/game-servers", payload: payload) {
            await fetchStatus(syncForm: false)
        }
    }

    func emergencyReset() async {
        if await postJSON(path: "api/reset", payload: [String: String]()) {
            await fetchStatus(syncForm: true)
        }
    }

    func saveRule(_ rule: HostRule) async {
        if await postJSON(path: "api/rule", payload: rule) {
            await fetchStatus(syncForm: true)
        }
    }

    func deleteRule(target: String) async {
        if await postJSON(path: "api/rule/delete", payload: ["target": target]) {
            await fetchStatus(syncForm: true)
        }
    }

    func connectionAction(
        id: UInt64,
        action: String,
        downloadBps: UInt64? = nil,
        uploadBps: UInt64? = nil,
        strictKeepAlive: Bool? = nil
    ) async {
        struct Act: Encodable {
            let id: UInt64
            let action: String
            let download_bps: UInt64?
            let upload_bps: UInt64?
            let strict_keep_alive: Bool?
        }
        let payload = Act(
            id: id,
            action: action,
            download_bps: downloadBps,
            upload_bps: uploadBps,
            strict_keep_alive: strictKeepAlive
        )
        if await postJSON(path: "api/conn", payload: payload) {
            await fetchStatus(syncForm: false)
        }
    }

    func deviceAction(
        clientIp: String,
        action: String,
        downloadBps: UInt64? = nil,
        uploadBps: UInt64? = nil,
        strictKeepAlive: Bool? = nil
    ) async {
        struct DevAct: Encodable {
            let client_ip: String
            let action: String
            let download_bps: UInt64?
            let upload_bps: UInt64?
            let strict_keep_alive: Bool?
        }
        let payload = DevAct(
            client_ip: clientIp,
            action: action,
            download_bps: downloadBps,
            upload_bps: uploadBps,
            strict_keep_alive: strictKeepAlive
        )
        if await postJSON(path: "api/device", payload: payload) {
            await fetchStatus(syncForm: false)
        }
    }

    func toggleAdBlock(_ enabled: Bool) async {
        struct TogglePayload: Encodable { let enabled: Bool }
        if await postJSON(path: "api/adblock/toggle", payload: TogglePayload(enabled: enabled)) {
            await fetchStatus(syncForm: true)
        }
    }

    func resetAdBlockStats() async {
        if await postJSON(path: "api/adblock/reset", payload: [String: String]()) {
            await fetchStatus(syncForm: false)
        }
    }

    func updateAdBlockLists() async {
        if await postJSON(path: "api/adblock/update", payload: [String: String]()) {
            await fetchStatus(syncForm: false)
        }
    }

    func clearLogs() async {
        if await postJSON(path: "api/logs/clear", payload: [String: String]()) {
            await fetchStatus(syncForm: false)
        }
    }

    func runSpeedTest(streams: Int = 4) async {
        speedTestBusy = true
        defer { speedTestBusy = false }
        if await postJSON(path: "api/speedtest", payload: ["streams": streams]) {
            await fetchStatus(syncForm: false)
        }
    }

    @discardableResult
    private func postJSON<T: Encodable>(path: String, payload: T) async -> Bool {
        let url = baseURL.appendingPathComponent(path)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.timeoutInterval = 35.0
        do {
            req.httpBody = try JSONEncoder().encode(payload)
            let (data, response) = try await URLSession.shared.data(for: req)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                let bodyText = String(data: data, encoding: .utf8) ?? ""
                self.statusNote = "رفض الطلب (HTTP \(http.statusCode)): \(bodyText)"
                return false
            }
            return true
        } catch {
            self.statusNote = "فشل إرسال الأمر: \(error.localizedDescription)"
            return false
        }
    }
}

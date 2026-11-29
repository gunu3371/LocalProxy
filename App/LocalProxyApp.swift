import SwiftUI
import UIKit
import CoreLocation
import Network
import NetworkExtension

@main
struct LocalProxyApp: App {
    @StateObject private var model = ServerModel()
    var body: some Scene { WindowGroup { ContentView().environmentObject(model) } }
}
@MainActor
final class ResourceMetricsStore: ObservableObject {
    @Published var cpuText = "측정 중…"
    @Published var memoryText = "측정 불가"
    @Published var usageSource = "앱 프로세스"

    func update(usage: ProcessUsage?, source: String) {
        let nextCPU = usage?.cpuPercent.map { String(format: "%.1f%%", $0) } ?? "측정 중…"
        let nextMem = usage?.memoryBytes.map { ByteCountFormatter.string(fromByteCount: Int64(clamping: $0), countStyle: .memory) } ?? "측정 불가"
        if cpuText != nextCPU { cpuText = nextCPU }
        if memoryText != nextMem { memoryText = nextMem }
        if usageSource != source { usageSource = source }
    }
}

@MainActor
final class DNSMetricsStore: ObservableObject {
    @Published var status: ServerModel.DNSRuntimeStatus?
}

@MainActor
final class WireGuardMetricsStore: ObservableObject {
    @Published var peerStatuses: [UUID: WireGuardPeerSnapshot] = [:]
    @Published var connections: [ClientFlow] = []
}

@MainActor
final class LogsMetricsStore: ObservableObject {
    @Published var logs = "서버를 시작하면 진단 로그가 표시됩니다."
}

@MainActor
final class ServerModel: NSObject, ObservableObject, @preconcurrency CLLocationManagerDelegate {
    @Published var clients: [WireGuardClient] = []
    @Published var selectedClientID: UUID?
    var selectedClient: WireGuardClient? { clients.first { $0.id == selectedClientID } }
    var peerPublicKey: String { selectedClient?.keys.public ?? "" }
    let resourceMetrics = ResourceMetricsStore()
    let dnsMetrics = DNSMetricsStore()
    let wireGuardMetrics = WireGuardMetricsStore()
    let logsMetrics = LogsMetricsStore()
    @Published var wireGuardPort = 51820
    @Published var wireGuardMTU: Int = {
        let saved = UserDefaults.standard.integer(forKey: "wireGuardMTU")
        return [1280, 1380, 1420].contains(saved) ? saved : 1280
    }() {
        didSet { UserDefaults.standard.set(wireGuardMTU, forKey: "wireGuardMTU"); updateClientConfig() }
    }
    /// Exported PersistentKeepalive in seconds; 0 omits it. On the same LAN there
    /// is no NAT to keep open, so turning it off lets the iPhone radio sleep.
    @Published var persistentKeepalive: Int = {
        let saved = UserDefaults.standard.object(forKey: "persistentKeepalive") as? Int
        return [0, 25].contains(saved ?? -1) ? saved! : 25
    }() {
        didSet { UserDefaults.standard.set(persistentKeepalive, forKey: "persistentKeepalive"); updateClientConfig() }
    }
    @Published var running = false { didSet { updateIdleTimer(); if running != oldValue { syncLiveActivity() } } }
    private let liveActivity = LiveActivityController()
    /// Lock screen / Dynamic Island status while a server runs.
    @Published var liveActivityEnabled = UserDefaults.standard.object(forKey: "liveActivityEnabled") as? Bool ?? true {
        didSet { UserDefaults.standard.set(liveActivityEnabled, forKey: "liveActivityEnabled"); syncLiveActivity() }
    }
    var liveActivityAvailable: Bool { liveActivity.isSupported }
    @Published var dnsForwardingMode = DNSForwardingMode(rawValue: UserDefaults.standard.string(forKey: "dnsForwardingMode") ?? "") ?? .off {
        didSet {
            UserDefaults.standard.set(dnsForwardingMode.rawValue, forKey: "dnsForwardingMode")
            dnsTestResult = nil
        }
    }
    @Published private var dnsEndpoints = UserDefaults.standard.dictionary(forKey: "dnsForwardingEndpoints") as? [String: String] ?? [:] {
        didSet {
            UserDefaults.standard.set(dnsEndpoints, forKey: "dnsForwardingEndpoints")
            dnsTestResult = nil
        }
    }
    var dnsEndpoint: String {
        get { dnsEndpoints[dnsForwardingMode.rawValue] ?? dnsForwardingMode.example }
        set { dnsEndpoints[dnsForwardingMode.rawValue] = newValue }
    }
    @Published var dnsTestDomain = UserDefaults.standard.string(forKey: "dnsTestDomain") ?? "google.com" {
        didSet { UserDefaults.standard.set(dnsTestDomain, forKey: "dnsTestDomain") }
    }
    @Published var dnsTesting = false
    @Published var dnsTestResult: DNSTestResult?
    struct DNSQueryLogItem: Decodable, Identifiable, Equatable, Sendable {
        let id: UInt64
        let domain: String
        let type: String
        let rcode: String
        let cached: Bool
        let latencyMs: Int64
        let timestamp: Int64
    }
    struct DNSRuntimeStatus: Decodable, Equatable, Sendable {
        let mode: String
        let endpoint: String
        let queries: Int64
        let cacheHits: Int64
        let errors: Int64
        let cacheEntries: Int
        let hostMappings: Int
        let recentQueries: [DNSQueryLogItem]?
    }
    @Published var wireGuardRunning = false
    @Published var socksRunning = false
    @Published private(set) var debugMode = UserDefaults.standard.bool(forKey: "debugMode") {
        didSet { UserDefaults.standard.set(debugMode, forKey: "debugMode") }
    }
    private struct DebugStatus: Decodable, Equatable, Sendable { let port: Int; let token: String }
    @Published private var debugStatus: DebugStatus?
    struct DebugAccess: Identifiable {
        let id: String
        let url: URL
    }
    var debugAccessLinks: [DebugAccess] {
        guard let debugStatus else { return [] }
        let interfaces = exportInterfaces
        let addresses = interfaces.isEmpty ? [("이 기기", "127.0.0.1")] : interfaces.map { ($0.name, $0.address) }
        return addresses.compactMap { name, address in
            var parts = URLComponents()
            parts.scheme = "http"; parts.host = address; parts.port = debugStatus.port
            parts.path = "/"; parts.fragment = "token=\(debugStatus.token)"
            return parts.url.map { DebugAccess(id: "\(name) · \(address)", url: $0) }
        }
    }
    private let usageSampler = ProcessUsageSampler()
    private var extensionUsageReceived: Date?
    private var lastLogsUpdate = Date.distantPast
    @Published var trafficHistory: [TrafficHistoryRecord] = []
    private var localHistory: [TrafficHistoryRecord] = []
    private var extensionHistory: [TrafficHistoryRecord] = []
    private var lastAddressRefresh = Date.distantPast
    private var localRefreshInFlight = false
    private var lastHistorySave = Date.distantPast
    private var lastHistoryRefresh = Date.distantPast
    private var lastLocalHistoryRefresh = Date.distantPast
    private var historyRefreshPending = false
    private var extensionStatusRequest: UUID?
    private var extensionStatusRequestedAt = Date.distantPast
    private var historyCacheURL: URL { FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("extension-traffic-cache.json") }
    private var historyByClient: [String: [TrafficHistoryRecord]] = [:]
    private var totalsByClient: [String: (uploaded: Int64, downloaded: Int64)] = [:]
    func traffic(for client: WireGuardClient) -> [TrafficHistoryRecord] { historyByClient[client.keys.public] ?? [] }
    func trafficTotals(for client: WireGuardClient) -> (uploaded: Int64, downloaded: Int64) {
        totalsByClient[client.keys.public] ?? (uploaded: 0, downloaded: 0)
    }
    private var previousSample: TimeInterval?
    private var statusSession = ""
    @Published var busy = false
    @Published var mode = UserDefaults.standard.integer(forKey: "executionMode") { didSet { UserDefaults.standard.set(mode, forKey: "executionMode"); updateIdleTimer() } }
    private func updateIdleTimer() { UIApplication.shared.isIdleTimerDisabled = running && mode == 0 }
    @Published var cellularOnly = UserDefaults.standard.bool(forKey: "cellularOnly") {
        didSet { UserDefaults.standard.set(cellularOnly, forKey: "cellularOnly") }
    }
    @Published private(set) var cellularPathStatus = "확인 중…"
    private var cellularAvailable: Bool?
    private let cellularMonitor = NWPathMonitor(requiredInterfaceType: .cellular)
    @Published var endpoint = ""
    @Published var selectedExportInterface = UserDefaults.standard.string(forKey: "exportInterface") ?? "auto" {
        didSet { UserDefaults.standard.set(selectedExportInterface, forKey: "exportInterface"); updateClientConfig() }
    }
    var exportInterfaces: [ExportInterface] { ExportInterface.sorted(addresses) }
    var exportEndpoint: String {
        if selectedExportInterface == "manual" { return endpoint.trimmingCharacters(in: .whitespacesAndNewlines) }
        if selectedExportInterface == "auto" { return exportInterfaces.first?.address ?? "" }
        return exportInterfaces.first { $0.id == selectedExportInterface }?.address ?? ""
    }
    @Published var addresses: [String] = []
    @Published var message: String?
    @Published var locationStatus = "위치 접근을 요청하지 않음"
    @Published var clientConfig = ""
    private var server: KeyPair?
    private let location = CLLocationManager()
    private var manager: NETunnelProviderManager?
    private var pollTask: Task<Void, Never>?
    override init() {
        super.init(); location.delegate = self
        cellularMonitor.pathUpdateHandler = { [weak self] path in
            let status: String
            switch path.status {
            case .satisfied: status = "사용 가능"
            case .requiresConnection: status = "연결 시도 필요"
            default: status = "사용 불가"
            }
            let available = path.status == .satisfied
            Task { @MainActor in
                self?.cellularPathStatus = status
                if self?.cellularAvailable != available { self?.cellularAvailable = available; self?.syncLiveActivity() }
            }
        }
        cellularMonitor.start(queue: DispatchQueue(label: "LocalProxy.cellular-path"))
        do {
            if let data = KeyStore.load(account: "clients-v2") {
                let stored = try JSONDecoder().decode(ClientStore.self, from: data)
                server = stored.server; clients = stored.clients
            } else {
                let keys: [KeyPair]
                if let data = KeyStore.load(account: "keys") {
                    keys = try JSONDecoder().decode([KeyPair].self, from: data)
                    guard keys.count == 2 else { throw failure("기존 키를 읽을 수 없습니다.") }
                } else { keys = [try Engine.keys(), try Engine.keys()] }
                server = keys[0]
                clients = [WireGuardClient(name: "클라이언트 1", keys: keys[1], slot: 2)]
                try persistClients(clients)
            }
            selectedClientID = clients.first?.id
        } catch { message = error.localizedDescription }
        if let data = try? Data(contentsOf: historyCacheURL), let cached = try? JSONDecoder().decode([TrafficHistoryRecord].self, from: data) { extensionHistory = cached }
        // Clear a Live Activity left by a previous process (crash, force quit);
        // a running server starts a fresh one on the first status sample.
        liveActivity.reconcile(running: false)
        refresh()
        pollTask = Task.detached(priority: .utility) { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 500_000_000)
                if Task.isCancelled { break }
                await MainActor.run { self?.refresh() }
            }
        }
        #if !LP_DIRECT
        Task { await loadManager() }
        #endif
        #if LP_DIRECT
        if mode == 2 { mode = 0 }
        #endif
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--debug-web") { debugMode = true }
        if ProcessInfo.processInfo.arguments.contains("--smoke-server") {
            #if targetEnvironment(simulator)
            wireGuardPort = 51821
            #endif
            mode = 0; toggle()
        }
        #endif
    }
    func refresh() { refresh(forceHistory: false) }
    func refreshHistory() { refresh(forceHistory: true) }
    private struct LocalRefreshSnapshot: Sendable {
        var addresses: [String]?
        var usage: ProcessUsage?
        var envelope: StatusEnvelope?
        var snapshots: [String: WireGuardPeerSnapshot] = [:]
        var offlineHistory: [TrafficHistoryRecord]?
        var offlineHistoryError: String?
    }

    private func refresh(forceHistory: Bool) {
        if forceHistory { historyRefreshPending = true }
        let now = Date()
        let includeHistory = historyRefreshPending || (running && now.timeIntervalSince(lastHistoryRefresh) >= 2)
        let shouldRefreshAddresses = forceHistory || now.timeIntervalSince(lastAddressRefresh) >= 2
        let isExtensionMode = (mode == 2)
        let isRunning = running
        let shouldSampleLocalUsage = !(isExtensionMode && isRunning)
        let shouldLoadOfflineHistory = (!isRunning || isExtensionMode) && (forceHistory || lastLocalHistoryRefresh == .distantPast)

        if isExtensionMode && isRunning {
            if extensionUsageReceived == nil || now.timeIntervalSince(extensionUsageReceived!) > 10 {
                resourceMetrics.update(usage: nil, source: "Network Extension 프로세스")
            } else if resourceMetrics.usageSource != "Network Extension 프로세스" {
                resourceMetrics.usageSource = "Network Extension 프로세스"
            }
        } else if resourceMetrics.usageSource != "앱 프로세스" {
            resourceMetrics.usageSource = "앱 프로세스"
        }

        if isExtensionMode, let manager {
            let nextRunning = manager.connection.status == .connected
            let nextBusy = [.connecting, .disconnecting, .reasserting].contains(manager.connection.status)
            if running != nextRunning { running = nextRunning }
            if busy != nextBusy { busy = nextBusy }
            if running, let session = manager.connection as? NETunnelProviderSession {
                if extensionStatusRequest == nil || now.timeIntervalSince(extensionStatusRequestedAt) >= 10 {
                    let request = UUID()
                    extensionStatusRequest = request; extensionStatusRequestedAt = now
                    do {
                        try session.sendProviderMessage(Data((includeHistory ? "status-history" : "status").utf8)) { [weak self] data in
                            Task.detached(priority: .utility) {
                                let decoded: (StatusEnvelope, [String: WireGuardPeerSnapshot])? = data.flatMap { raw in
                                    guard let value = try? JSONDecoder().decode(StatusEnvelope.self, from: raw) else { return nil }
                                    return (value, WireGuardPeerSnapshot.snapshots(ipc: value.wireguard ?? ""))
                                }
                                await MainActor.run {
                                    guard let self, self.extensionStatusRequest == request else { return }
                                    self.extensionStatusRequest = nil
                                    guard let (value, snapshots) = decoded, self.mode == 2, self.running else { return }
                                    self.applyDecodedStatus(value, snapshots: snapshots)
                                    if !includeHistory && self.historyRefreshPending { self.refreshHistory() }
                                }
                            }
                        }
                    } catch {
                        extensionStatusRequest = nil
                    }
                }
            }
        } else {
            extensionStatusRequest = nil
        }

        if localRefreshInFlight && !forceHistory { return }
        localRefreshInFlight = true
        let sampler = usageSampler
        Task.detached(priority: .utility) {
            var snap = LocalRefreshSnapshot()
            if shouldRefreshAddresses {
                snap.addresses = Engine.addresses()
            }
            if shouldSampleLocalUsage {
                snap.usage = sampler.sample()
            }
            if !isExtensionMode {
                let raw = Engine.status(includeHistory: includeHistory)
                if let data = raw.data(using: .utf8),
                   let value = try? JSONDecoder().decode(StatusEnvelope.self, from: data) {
                    snap.envelope = value
                    snap.snapshots = WireGuardPeerSnapshot.snapshots(ipc: value.wireguard ?? "")
                }
            }
            if shouldLoadOfflineHistory {
                do { snap.offlineHistory = try Engine.trafficHistory() }
                catch { snap.offlineHistoryError = error.localizedDescription }
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.localRefreshInFlight = false
                if let nextAddresses = snap.addresses {
                    self.lastAddressRefresh = Date()
                    if nextAddresses != self.addresses {
                        self.addresses = nextAddresses
                        self.updateClientConfig()
                    } else if self.clientConfig.isEmpty {
                        self.updateClientConfig()
                    }
                }
                if let usage = snap.usage, !(self.mode == 2 && self.running) {
                    self.resourceMetrics.update(usage: usage, source: "앱 프로세스")
                }
                if let value = snap.envelope, self.mode != 2 {
                    self.applyDecodedStatus(value, snapshots: snap.snapshots)
                }
                if !self.running && self.debugStatus != nil { self.debugStatus = nil }
                if !self.wireGuardRunning {
                    if !self.wireGuardMetrics.peerStatuses.isEmpty { self.wireGuardMetrics.peerStatuses = [:] }
                    self.previousSample = nil
                    if !self.wireGuardMetrics.connections.isEmpty { self.wireGuardMetrics.connections = [] }
                    if self.dnsMetrics.status != nil { self.dnsMetrics.status = nil }
                }
                if let records = snap.offlineHistory {
                    self.localHistory = records
                    self.lastLocalHistoryRefresh = Date()
                    self.rebuildTrafficHistory()
                } else if let err = snap.offlineHistoryError {
                    self.message = "트래픽 기록 읽기 실패: " + err
                }
            }
        }
    }
    private func rebuildTrafficHistory() {
        let records = TrafficHistoryRecord.merged(localHistory + extensionHistory)
        historyByClient = Dictionary(grouping: records, by: \.clientKey)
        var totals: [String: (uploaded: Int64, downloaded: Int64)] = [:]
        for record in records {
            var total = totals[record.clientKey] ?? (uploaded: 0, downloaded: 0)
            total.uploaded += record.uploaded; total.downloaded += record.downloaded
            totals[record.clientKey] = total
        }
        totalsByClient = totals
        trafficHistory = records
    }
    private struct StatusEnvelope: Decodable, Sendable {
        var running: Bool?
        var cellularOnly: Bool?
        var wireguardRunning: Bool?
        var socksRunning: Bool?
        var session: String?
        var logs: [String]?
        var wireguard: String?
        var processUsage: ProcessUsage?
        var connections: [ClientFlow]?
        var traffic: [TrafficHistoryRecord]?
        var debug: DebugStatus?
        var dns: DNSRuntimeStatus?
    }
    private func applyDecodedStatus(_ value: StatusEnvelope, snapshots: [String: WireGuardPeerSnapshot]) {
        if mode != 2 {
            let nextRunning = value.running ?? false
            if running != nextRunning { running = nextRunning }
        }
        if value.running == true, let policy = value.cellularOnly, policy != cellularOnly {
            cellularOnly = policy
        }
        let lines = value.logs ?? []
        let ipc = value.wireguard ?? ""
        let wallNow = Date()
        if wallNow.timeIntervalSince(lastLogsUpdate) >= 1.0 {
            var nextLogs = lines.isEmpty ? "아직 연결 기록이 없습니다." : lines.joined(separator: "\n")
            if !ipc.isEmpty { nextLogs += "\n\n" + ipc }
            if logsMetrics.logs != nextLogs { logsMetrics.logs = nextLogs }
            lastLogsUpdate = wallNow
        }

        if mode == 2 {
            resourceMetrics.update(usage: value.processUsage, source: "Network Extension 프로세스")
            extensionUsageReceived = wallNow
        }
        let nextWG = value.wireguardRunning ?? false
        if wireGuardRunning != nextWG { wireGuardRunning = nextWG }
        let nextSocks = value.socksRunning ?? false
        if socksRunning != nextSocks { socksRunning = nextSocks }
        if debugStatus != value.debug { debugStatus = value.debug }
        if dnsMetrics.status != value.dns { dnsMetrics.status = value.dns }

        let session = value.session ?? ""
        let now = ProcessInfo.processInfo.systemUptime
        let elapsed = previousSample.map { now - $0 } ?? 0
        var next: [UUID: WireGuardPeerSnapshot] = [:]
        for client in clients {
            var sample = snapshots[client.keys.public] ?? WireGuardPeerSnapshot()
            if session == statusSession, elapsed > 0, let old = wireGuardMetrics.peerStatuses[client.id] {
                sample.receivedSpeed = Double(max(0, sample.receivedBytes - old.receivedBytes)) / elapsed
                sample.sentSpeed = Double(max(0, sample.sentBytes - old.sentBytes)) / elapsed
            }
            next[client.id] = sample
        }
        if wireGuardMetrics.peerStatuses != next { wireGuardMetrics.peerStatuses = next }
        previousSample = now; statusSession = session
        defer { syncLiveActivity() }

        let nextConnections = value.connections ?? []
        if wireGuardMetrics.connections != nextConnections { wireGuardMetrics.connections = nextConnections }

        // A live response omits history; retain the last full snapshot.
        if let records = value.traffic {
            historyRefreshPending = false
            lastHistoryRefresh = Date()
            if mode == 2 {
                if extensionHistory != records {
                    extensionHistory = records
                    rebuildTrafficHistory()
                }
                if Date().timeIntervalSince(lastHistorySave) >= 5 {
                    lastHistorySave = Date()
                    let cacheURL = historyCacheURL
                    Task.detached(priority: .utility) {
                        if let encoded = try? JSONEncoder().encode(records) {
                            try? encoded.write(to: cacheURL, options: .atomic)
                        }
                    }
                }
            } else if running, localHistory != records {
                localHistory = records
                rebuildTrafficHistory()
            }
        }
    }
    func updateClientConfig() {
        guard let server, let client = selectedClient, !exportEndpoint.isEmpty else { clientConfig = ""; return }
        clientConfig = """
        [Interface]
        PrivateKey = \(client.keys.private)
        Address = \(client.ipv4)/32, \(client.ipv6)/128
        DNS = 1.1.1.1, 2606:4700:4700::1111
        MTU = \(wireGuardMTU)

        [Peer]
        PublicKey = \(server.public)
        Endpoint = \(exportEndpoint):\(wireGuardPort)
        AllowedIPs = 0.0.0.0/0, ::/0
        """ + (persistentKeepalive > 0 ? "\nPersistentKeepalive = \(persistentKeepalive)" : "")
    }
    private func persistClients(_ values: [WireGuardClient]) throws {
        guard let server else { throw failure("서버 키가 없습니다.") }
        try KeyStore.save(JSONEncoder().encode(ClientStore(server: server, clients: values)), account: "clients-v2")
    }
    func addClient(name: String) {
        guard !running && !busy else { return }
        do {
            let used = Set(clients.map(\.slot))
            guard let slot = (2...254).first(where: { !used.contains($0) }) else { throw failure("최대 253개까지 등록할 수 있습니다.") }
            let cleaned = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
            let item = WireGuardClient(name: cleaned.isEmpty ? "클라이언트 \(slot - 1)" : cleaned, keys: try Engine.keys(), slot: slot)
            let next = clients + [item]; try persistClients(next); clients = next
            selectedClientID = item.id; updateClientConfig()
        } catch { message = error.localizedDescription }
    }
    func editClient(id: UUID, name: String? = nil, enabled: Bool? = nil, remove: Bool = false) {
        guard !running && !busy else { return }
        do {
            var next = clients
            guard let index = next.firstIndex(where: { $0.id == id }) else { return }
            if remove { next.remove(at: index) } else {
                if let name {
                    let clean = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
                    guard !clean.isEmpty else { throw failure("클라이언트 이름을 입력하세요.") }
                    next[index].name = clean
                }
                if let enabled { next[index].enabled = enabled }
            }
            try persistClients(next); clients = next
            if !clients.contains(where: { $0.id == selectedClientID }) { selectedClientID = clients.first?.id }
            updateClientConfig()
        } catch { message = error.localizedDescription }
    }
    func setProtocol(_ kind: String, enabled: Bool) {
        let wg = kind == "wireguard" ? enabled : wireGuardRunning
        let socks = kind == "socks" ? enabled : socksRunning
        changeProtocols(wireGuard: wg, socks: socks)
    }
    func toggle() { changeProtocols(wireGuard: !running, socks: false) }
    func setDebugMode(_ enabled: Bool) {
        guard !busy else { return }
        if !running { debugMode = enabled; return }
        changeProtocols(wireGuard: wireGuardRunning, socks: socksRunning, debug: enabled)
    }
    func testDNS() {
        guard !dnsTesting, dnsForwardingMode != .off else { return }
        let trimmedDomain = dnsTestDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        let request = DNSTestRequest(
            Mode: dnsForwardingMode,
            Endpoint: dnsEndpoint.trimmingCharacters(in: .whitespacesAndNewlines),
            Domain: trimmedDomain.isEmpty ? "google.com" : trimmedDomain,
            CellularOnly: cellularOnly
        )
        dnsTesting = true
        dnsTestResult = nil
        Task {
            defer { dnsTesting = false }
            do {
                dnsTestResult = try await Task.detached(priority: .userInitiated) {
                    try Engine.testDNS(request)
                }.value
            } catch {
                dnsTestResult = DNSTestResult(ok: false, domain: request.Domain, rcode: nil, addresses: nil, latencyMs: 0, error: error.localizedDescription)
            }
        }
    }
    private func changeProtocols(wireGuard: Bool, socks: Bool, debug: Bool? = nil) {
        guard !busy else { return }; busy = true
        Task {
            defer { busy = false; refreshHistory() }
            do {
                if !wireGuard && !socks {
                    if mode == 2 { manager?.connection.stopVPNTunnel() } else { LPStop() }
                    location.stopUpdatingLocation(); return
                }
                guard let server else { throw NSError(domain: "Keys", code: 1) }
                let requestedDebugMode = debug ?? debugMode
                let dns = dnsForwardingMode == .off ? nil : DNSForwardingConfiguration(
                    Mode: dnsForwardingMode,
                    Endpoint: dnsEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                )
                let config = ServerConfiguration(CellularOnly: cellularOnly, PrivateKey: server.private, Peers: clients.filter(\.enabled).map { ServerPeer(PublicKey: $0.keys.public, IPv4: $0.ipv4, IPv6: $0.ipv6) }, WireGuardPort: wireGuardPort, WireGuardMTU: wireGuardMTU, DNSForwarding: dns, EnableWireGuard: wireGuard, EnableSOCKS: socks, DebugMode: requestedDebugMode)
                if mode == 2 {
                    if running, let session = manager?.connection as? NETunnelProviderSession {
                        let data = try JSONEncoder().encode(config)
                        let response: Data? = try await withCheckedThrowingContinuation { continuation in
                            do { try session.sendProviderMessage(data) { continuation.resume(returning: $0) } }
                            catch { continuation.resume(throwing: error) }
                        }
                        let result = response.map { String(decoding: $0, as: UTF8.self) } ?? ""
                        guard result == "ok" else { throw failure(result.isEmpty ? "서버 설정 변경 실패" : result) }
                    } else { try await startExtension(config) }
                } else {
                    if mode == 1 && debug == nil {
                        guard CLLocationManager.locationServicesEnabled() else { throw failure("설정에서 위치 서비스를 켜 주세요.") }
                        guard location.authorizationStatus == .authorizedAlways else {
                            location.requestAlwaysAuthorization()
                            throw failure("위치 권한을 ‘항상’으로 허용한 뒤 다시 시작해 주세요.")
                        }
                        location.allowsBackgroundLocationUpdates = true
                        location.showsBackgroundLocationIndicator = true
                        location.pausesLocationUpdatesAutomatically = false
                        location.desiredAccuracy = kCLLocationAccuracyThreeKilometers
                        location.startUpdatingLocation()
                    }
                    do { try Engine.configure(config) } catch { if !running { location.stopUpdatingLocation() }; throw error }
                }
                debugMode = requestedDebugMode
            } catch { message = error.localizedDescription }
        }
    }
    private func syncLiveActivity() {
        let peers = wireGuardMetrics.peerStatuses.values
        let recent = Date().addingTimeInterval(-180)
        let state = LocalProxyLiveState(
            wireGuard: wireGuardRunning,
            socks: socksRunning,
            activePeers: wireGuardRunning ? peers.filter { ($0.lastHandshake ?? .distantPast) > recent }.count : 0,
            totalPeers: clients.filter(\.enabled).count,
            // Server rx is client upload; server tx is client download.
            uploadRate: wireGuardRunning ? peers.reduce(0) { $0 + $1.receivedSpeed } : 0,
            downloadRate: wireGuardRunning ? peers.reduce(0) { $0 + $1.sentSpeed } : 0,
            uploaded: wireGuardRunning ? peers.reduce(0) { $0 + $1.receivedBytes } : 0,
            downloaded: wireGuardRunning ? peers.reduce(0) { $0 + $1.sentBytes } : 0,
            connections: wireGuardMetrics.connections.count,
            cellularOnly: cellularOnly,
            cellularAvailable: cellularOnly ? cellularAvailable : nil
        )
        liveActivity.sync(enabled: liveActivityEnabled, running: running, mode: mode, state: state)
    }
    private func failure(_ text: String) -> NSError { NSError(domain: "LocalProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: text]) }
    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        switch manager.authorizationStatus {
        case .authorizedAlways: locationStatus = "항상 허용"
        case .authorizedWhenInUse: locationStatus = "앱 사용 중 허용 · 잠금 테스트에는 항상 허용 필요"
        case .denied, .restricted: locationStatus = "접근 제한 · 설정에서 변경해 주세요"
        default: locationStatus = "권한 요청 대기"
        }
    }
    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {}
    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        // Background location delivers transient failures (kCLErrorLocationUnknown)
        // while updates keep running; Apple recommends ignoring them. Only a
        // revoked permission actually stops location mode, so only that alerts.
        if let clError = error as? CLError {
            switch clError.code {
            case .locationUnknown:
                return
            case .denied:
                message = "위치 권한이 해제되어 백그라운드 유지가 중단될 수 있습니다. 설정에서 ‘항상’으로 허용해 주세요."
                return
            default:
                break
            }
        }
        NSLog("LocalProxy location error: %@", error.localizedDescription)
    }
    private func loadManager() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Bundle.main.bundleIdentifier! + ".tunnel" }
        } catch { logsMetrics.logs += "\nVPN 설정 조회: " + error.localizedDescription }
    }
    private func startExtension(_ config: ServerConfiguration) async throws {
        if manager == nil { await loadManager() }
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Bundle.main.bundleIdentifier! + ".tunnel"
        proto.serverAddress = "LocalProxy gateway"
        // The extension stores its received keys in its own Keychain after first start.
        proto.providerConfiguration = ["configurationVersion": 1]
        m.protocolConfiguration = proto; m.localizedDescription = "LocalProxy"; m.isEnabled = true
        try await m.saveToPreferences(); try await m.loadFromPreferences(); manager = m
        let data = try JSONEncoder().encode(config)
        try m.connection.startVPNTunnel(options: ["config": data as NSData])
    }
}

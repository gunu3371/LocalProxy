import SwiftUI
import UIKit
import CoreLocation
import Network
import NetworkExtension
import UserNotifications

@main
struct LocalProxyApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = ServerModel.shared

    var body: some Scene {
        WindowGroup {
            ContentView().environmentObject(model)
                .onAppear { model.setScenePhase(scenePhase) }
                .onChange(of: scenePhase) { model.setScenePhase($0) }
                .onOpenURL { url in
                    guard url.scheme == "localproxy" else { return }
                    Task {
                        do {
                            switch url.host {
                            case "start": try await model.startServer()
                            case "stop": try await model.stopServer()
                            default: break
                            }
                        } catch { model.message = error.localizedDescription }
                    }
                }
        }
    }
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
final class ServerModel: NSObject, ObservableObject, @preconcurrency CLLocationManagerDelegate, UNUserNotificationCenterDelegate {
    static let shared = ServerModel()

    @Published var clients: [WireGuardClient] = []
    @Published var selectedClientID: UUID? { didSet { updateClientConfig() } }
    var selectedClient: WireGuardClient? { clients.first { $0.id == selectedClientID } }
    var peerPublicKey: String { selectedClient?.keys.public ?? "" }
    let resourceMetrics = ResourceMetricsStore()
    let dnsMetrics = DNSMetricsStore()
    let wireGuardMetrics = WireGuardMetricsStore()
    let logsMetrics = LogsMetricsStore()
    @Published private(set) var wireGuardPort: Int = {
        let saved = UserDefaults.standard.integer(forKey: "wireGuardPort")
        return (1...65535).contains(saved) ? saved : 51820
    }()
    static let defaultClientDNS = "1.1.1.1, 2606:4700:4700::1111"
    @Published private(set) var clientDNS = UserDefaults.standard.string(forKey: "clientDNS") ?? defaultClientDNS
    @Published var excludeLANFromTunnel = UserDefaults.standard.bool(forKey: "excludeLANFromTunnel") {
        didSet {
            UserDefaults.standard.set(excludeLANFromTunnel, forKey: "excludeLANFromTunnel")
            updateClientConfig()
        }
    }
    @Published private(set) var dataCapMB = UserDefaults.standard.integer(forKey: "dataCapMB")
    @Published var batteryStopPercent = UserDefaults.standard.integer(forKey: "batteryStopPercent") {
        didSet {
            UserDefaults.standard.set(batteryStopPercent, forKey: "batteryStopPercent")
            updateBatteryMonitoring()
        }
    }
    @Published private(set) var notificationsEnabled = UserDefaults.standard.bool(forKey: "notificationsEnabled")
    private var lastCellularLossNotice = Date.distantPast
    private var hadAlwaysLocationPermission = false
    private var sessionBytes: UInt64 = 0
    private var sessionPeerBytes: [String: UInt64] = [:]
    private var protectionStopPending = false
    private var dataCapStopReported = false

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
        return saved == 0 ? 0 : 25
    }() {
        didSet { UserDefaults.standard.set(persistentKeepalive, forKey: "persistentKeepalive"); updateClientConfig() }
    }
    @Published var running = false {
        didSet {
            if running != oldValue {
                runningSince = running ? Date() : nil
                restartPolling()
                updateBatteryMonitoring()
                if !running {
                    sessionBytes = 0
                    sessionPeerBytes = [:]
                    protectionStopPending = false
                    lastHistoryRefresh = .distantPast
                    lastSeenTrafficVersion = nil
                    historyTrafficVersion = nil
                    historyRefreshPending = true
                    extensionStatusRequest = nil
                }
            }
            updateIdleTimer(); if running != oldValue { syncLiveActivity() }
        }
    }
    /// When the server came up in this process; the Live Activity timer shows
    /// uptime from here so it keeps counting across activity replacements.
    private var runningSince: Date?
    private let liveActivity = LiveActivityController()
    /// Lock screen / Dynamic Island status while a server runs.
    @Published var liveActivityEnabled = UserDefaults.standard.object(forKey: "liveActivityEnabled") as? Bool ?? true {
        didSet { UserDefaults.standard.set(liveActivityEnabled, forKey: "liveActivityEnabled"); syncLiveActivity() }
    }
    /// Bulk download pacing. Off by default because it throttles healthy links.
    @Published var ingressQoS = UserDefaults.standard.bool(forKey: "ingressQoS") {
        didSet { UserDefaults.standard.set(ingressQoS, forKey: "ingressQoS") }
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
    private var historyRefreshPending = true
    private var lastSeenTrafficVersion: UInt64?
    private var historyTrafficVersion: UInt64?
    private var historyRevision = 0
    private var historyMutationInFlight = false
    private enum HistoryChange: Codable {
        case clear(String)
        case prune([String])
    }
    private var pendingExtensionHistoryChanges: [HistoryChange] = {
        guard let data = UserDefaults.standard.data(forKey: "pendingExtensionHistoryChanges") else { return [] }
        return (try? JSONDecoder().decode([HistoryChange].self, from: data)) ?? []
    }()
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
    @Published var mode = UserDefaults.standard.integer(forKey: "executionMode") {
        didSet {
            UserDefaults.standard.set(mode, forKey: "executionMode")
            if mode != oldValue {
                historyRevision += 1
                historyRefreshPending = true
                updateIdleTimer()
            }
        }
    }
    private func updateIdleTimer() { UIApplication.shared.isIdleTimerDisabled = running && mode == 0 }
    @Published var cellularOnly = UserDefaults.standard.bool(forKey: "cellularOnly") {
        didSet { UserDefaults.standard.set(cellularOnly, forKey: "cellularOnly") }
    }
    @Published private(set) var cellularPathStatus = "확인 중…"
    private var cellularAvailable: Bool?
    private let cellularMonitor = NWPathMonitor(requiredInterfaceType: .cellular)
    @Published var endpoint = "" { didSet { updateClientConfig() } }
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
    private var managerLoadTask: Task<Void, Never>?
    private var scenePhase: ScenePhase = .active
    private var serverCommandInProgress = false
    private var vpnTransitionPendingUntil: Date?
    private var vpnStatusObserver: NSObjectProtocol?

    func setScenePhase(_ phase: ScenePhase) {
        guard scenePhase != phase else { return }
        scenePhase = phase
        restartPolling()
        if phase == .active { refresh() }
    }

    private func restartPolling() {
        pollTask?.cancel()
        let foreground = scenePhase != .background
        guard foreground || running else { return }
        let interval: UInt64 = foreground ? (running ? 1 : 3) : 5
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: interval * 1_000_000_000) }
                catch { return }
                self?.refresh()
            }
        }
    }
    override init() {
        super.init(); location.delegate = self
        hadAlwaysLocationPermission = location.authorizationStatus == .authorizedAlways
        UNUserNotificationCenter.current().delegate = self
        cellularMonitor.pathUpdateHandler = { [weak self] path in
            let status: String
            switch path.status {
            case .satisfied: status = "사용 가능"
            case .requiresConnection: status = "연결 시도 필요"
            default: status = "사용 불가"
            }
            let available = path.status == .satisfied
            Task { @MainActor in
                guard let self else { return }
                self.cellularPathStatus = status
                if self.cellularAvailable == true, !available, self.running, self.cellularOnly,
                   Date().timeIntervalSince(self.lastCellularLossNotice) >= 60 {
                    self.lastCellularLossNotice = Date()
                    self.notify(title: "셀룰러 경로 끊김", body: "셀룰러 전용 모드에서 인터넷 연결이 중단되었습니다.")
                }
                if self.cellularAvailable != available {
                    self.cellularAvailable = available
                    self.syncLiveActivity()
                }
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
        if let data = try? Data(contentsOf: historyCacheURL),
           let cached = try? JSONDecoder().decode([TrafficHistoryRecord].self, from: data) {
            extensionHistory = pendingExtensionHistoryChanges.reduce(cached) { filteredHistory($0, applying: $1) }
        }
        // Clear a Live Activity left by a previous process (crash, force quit);
        // a running server starts a fresh one on the first status sample.
        liveActivity.reconcile(running: false)
        refresh()
        restartPolling()
        #if !LP_DIRECT
        vpnStatusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        managerLoadTask = Task { await loadManager(); refresh() }
        #endif
        #if LP_DIRECT
        if mode == 2 { mode = 0 }
        #endif
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--debug-web") { debugMode = true }
        if ProcessInfo.processInfo.arguments.contains("--smoke-server") {
            #if targetEnvironment(simulator)
            wireGuardPort = 51821
            updateClientConfig()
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
        let historyChanged = lastSeenTrafficVersion != historyTrafficVersion
        let includeHistory = running && !historyMutationInFlight && (historyRefreshPending || historyChanged)
            && now.timeIntervalSince(lastHistoryRefresh) >= 5
            && (mode != 2 || pendingExtensionHistoryChanges.isEmpty)
        let revision = historyRevision
        let shouldRefreshAddresses = forceHistory || now.timeIntervalSince(lastAddressRefresh) >= 2
        let isExtensionMode = (mode == 2)
        let isRunning = running
        let shouldSampleLocalUsage = !(isExtensionMode && isRunning)
        let shouldLoadOfflineHistory = (!isRunning || isExtensionMode) && !historyMutationInFlight && (forceHistory || lastLocalHistoryRefresh == .distantPast)

        if isExtensionMode && isRunning {
            if extensionUsageReceived.map({ now.timeIntervalSince($0) > 10 }) ?? true {
                resourceMetrics.update(usage: nil, source: "Network Extension 프로세스")
            } else if resourceMetrics.usageSource != "Network Extension 프로세스" {
                resourceMetrics.usageSource = "Network Extension 프로세스"
            }
        } else if resourceMetrics.usageSource != "앱 프로세스" {
            resourceMetrics.usageSource = "앱 프로세스"
        }

        if isExtensionMode, let manager {
            let status = manager.connection.status
            let nextRunning = status == .connected || (running && [.reasserting, .disconnecting].contains(status))
            let nextBusy = [.connecting, .disconnecting, .reasserting].contains(status)
            if running != nextRunning {
                if nextRunning {
                    dataCapStopReported = false
                } else {
                    wireGuardRunning = false
                }
                running = nextRunning
            }
            if nextBusy || nextRunning || vpnTransitionPendingUntil.map({ $0 <= now }) == true {
                vpnTransitionPendingUntil = nil
            }
            let awaitingConnection = vpnTransitionPendingUntil.map { $0 > now } ?? false
            let busyState = serverCommandInProgress || nextBusy || awaitingConnection
            if busy != busyState { busy = busyState }
            if status == .connected && !pendingExtensionHistoryChanges.isEmpty {
                replayExtensionHistoryChanges()
            }
            if status == .connected, let session = manager.connection as? NETunnelProviderSession {
                if !historyMutationInFlight && (extensionStatusRequest == nil || now.timeIntervalSince(extensionStatusRequestedAt) >= 10) {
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
                                    guard let (value, snapshots) = decoded, self.mode == 2, self.running, self.historyRevision == revision else { return }
                                    self.applyDecodedStatus(value, snapshots: snapshots)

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

        if localRefreshInFlight { return }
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
            await MainActor.run { [weak self, snap] in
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
                if let value = snap.envelope, self.mode != 2, self.historyRevision == revision {
                    self.applyDecodedStatus(value, snapshots: snap.snapshots)
                }
                if !self.running && self.debugStatus != nil { self.debugStatus = nil }
                if !self.wireGuardRunning {
                    if !self.wireGuardMetrics.peerStatuses.isEmpty { self.wireGuardMetrics.peerStatuses = [:] }
                    self.previousSample = nil
                    if !self.wireGuardMetrics.connections.isEmpty { self.wireGuardMetrics.connections = [] }
                    if self.dnsMetrics.status != nil { self.dnsMetrics.status = nil }
                }
                if let records = snap.offlineHistory, self.historyRevision == revision {
                    self.localHistory = records
                    self.lastLocalHistoryRefresh = Date()
                    if !self.running && self.mode != 2 { self.historyRefreshPending = false }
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
        var dataCapReached: Bool?
        var sessionBytes: UInt64?
        var session: String?
        var logs: [String]?
        var wireguard: String?
        var processUsage: ProcessUsage?
        var connections: [ClientFlow]?
        var traffic: [TrafficHistoryRecord]?
        var trafficVersion: UInt64?
        var debug: DebugStatus?
        var dns: DNSRuntimeStatus?

        var isWireGuardRunning: Bool {
            dataCapReached != true && (wireguardRunning ?? running ?? false)
        }
    }
    private func applyDecodedStatus(_ value: StatusEnvelope, snapshots: [String: WireGuardPeerSnapshot]) {
        let nextRunning = value.isWireGuardRunning
        if wireGuardRunning != nextRunning { wireGuardRunning = nextRunning }
        if mode != 2, running != nextRunning {
            if !nextRunning {
                location.stopUpdatingLocation()
                lastLocalHistoryRefresh = .distantPast
            }
            running = nextRunning
        }
        if nextRunning, let policy = value.cellularOnly, policy != cellularOnly {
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
        if debugStatus != value.debug { debugStatus = value.debug }
        if dnsMetrics.status != value.dns { dnsMetrics.status = value.dns }

        lastSeenTrafficVersion = value.trafficVersion
        let session = value.session ?? ""
        if let bytes = value.sessionBytes {
            sessionBytes = bytes
            sessionPeerBytes = [:]
        } else if nextRunning {
            // Older engines expose only WireGuard peer counters.
            accumulateSessionBytes(snapshots: snapshots, sessionChanged: session != statusSession)
        }
        if value.dataCapReached == true {
            handleDataCapStop()
        } else if nextRunning {
            dataCapStopReported = false
            checkProtections(usePeerDataCap: value.sessionBytes == nil)
        }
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
        if let records = value.traffic, mode != 2 || pendingExtensionHistoryChanges.isEmpty {
            historyRefreshPending = false
            historyTrafficVersion = value.trafficVersion
            lastHistoryRefresh = Date()
            if mode == 2 {
                if extensionHistory != records {
                    extensionHistory = records
                    rebuildTrafficHistory()
                }
                if Date().timeIntervalSince(lastHistorySave) >= 5 {
                    lastHistorySave = Date()
                    saveExtensionHistoryCache()
                }
            } else if running, localHistory != records {
                localHistory = records
                rebuildTrafficHistory()
            }
        }
    }
    func updateClientConfig() {
        clientConfig = selectedClientID.map { clientConfig(for: $0) } ?? ""
    }
    func clientConfig(for clientID: UUID) -> String {
        guard let server, let client = clients.first(where: { $0.id == clientID }), !exportEndpoint.isEmpty else { return "" }
        let address = exportEndpoint
        guard !address.contains(where: \.isWhitespace) else { return "" }
        let host = address.contains(":") && !address.hasPrefix("[") ? "[\(address)]" : address
        let allowedIPs = excludeLANFromTunnel ? Self.splitTunnelRoutes : "0.0.0.0/0, ::/0"
        var lines = [
            "[Interface]",
            "PrivateKey = \(client.keys.private)",
            "Address = \(client.ipv4)/32, \(client.ipv6)/128",
            "DNS = \(clientDNS)",
            "MTU = \(wireGuardMTU)",
            "",
            "[Peer]",
            "PublicKey = \(server.public)"
        ]
        if let key = client.presharedKey { lines.append("PresharedKey = \(key)") }
        lines += ["Endpoint = \(host):\(wireGuardPort)", "AllowedIPs = \(allowedIPs)"]
        if persistentKeepalive > 0 { lines.append("PersistentKeepalive = \(persistentKeepalive)") }
        return lines.joined(separator: "\n") + "\n"
    }

    // IPv4 complement of RFC 1918 and 169.254.0.0/16, plus the tunnel gateways.
    private static let splitTunnelRoutes = [
        "0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6",
        "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/3",
        "160.0.0.0/5", "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10",
        "169.192.0.0/11", "169.224.0.0/12", "169.240.0.0/13", "169.248.0.0/14",
        "169.252.0.0/15", "169.255.0.0/16", "170.0.0.0/7", "172.0.0.0/12",
        "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8",
        "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11",
        "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14",
        "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7",
        "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4", "224.0.0.0/3",
        "2000::/3", "10.77.0.1/32", "fd77::1/128"
    ].joined(separator: ", ")

    func saveWireGuardPort(_ text: String) -> Bool {
        guard !running, !busy else { return false }
        guard let port = Int(text), (1...65535).contains(port) else {
            message = "WireGuard 포트를 1~65535 사이로 입력하세요."
            return false
        }
        wireGuardPort = port
        UserDefaults.standard.set(port, forKey: "wireGuardPort")
        updateClientConfig()
        return true
    }

    func saveClientDNS(_ text: String) -> Bool {
        let servers = text.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !servers.isEmpty, servers.allSatisfy({ IPv4Address($0) != nil || IPv6Address($0) != nil }) else {
            message = "DNS 서버의 IPv4 또는 IPv6 주소를 쉼표로 구분해 입력하세요."
            return false
        }
        clientDNS = servers.joined(separator: ", ")
        UserDefaults.standard.set(clientDNS, forKey: "clientDNS")
        updateClientConfig()
        return true
    }

    private func persistClients(_ values: [WireGuardClient]) throws {
        guard let server else { throw failure("서버 키가 없습니다.") }
        try KeyStore.save(JSONEncoder().encode(ClientStore(server: server, clients: values)), account: "clients-v2")
    }
    func addClient(name: String) {
        guard !busy else { return }
        do {
            let used = Set(clients.map(\.slot))
            guard let slot = (2...254).first(where: { !used.contains($0) }) else { throw failure("최대 253개까지 등록할 수 있습니다.") }
            let cleaned = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
            let item = WireGuardClient(name: cleaned.isEmpty ? "클라이언트 \(slot - 1)" : cleaned, keys: try Engine.keys(), slot: slot)
            let next = clients + [item]; try applyClients(next)
            selectedClientID = item.id; updateClientConfig()
        } catch { message = error.localizedDescription }
    }
    func editClient(id: UUID, name: String? = nil, enabled: Bool? = nil, pskEnabled: Bool? = nil, bypassQoS: Bool? = nil, remove: Bool = false) {
        guard !busy else { return }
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
                if let pskEnabled {
                    next[index].presharedKey = pskEnabled ? try Engine.presharedKey() : nil
                }
                if let bypassQoS { next[index].bypassQoS = bypassQoS }
            }
            try applyClients(next)
            if !clients.contains(where: { $0.id == selectedClientID }) { selectedClientID = clients.first?.id }
            updateClientConfig()
        } catch { message = error.localizedDescription }
    }
    private func applyClients(_ next: [WireGuardClient]) throws {
        let previous = clients
        let selection = selectedClientID
        try persistClients(next)
        clients = next
        if running && wireGuardRunning {
            reconfigureServer {
                self.clients = previous
                self.selectedClientID = selection
                self.updateClientConfig()
                try self.persistClients(previous)
            }
        }
    }

    func saveDNS(mode: DNSForwardingMode, endpoint: String? = nil) {
        guard !busy else { return }
        let previousMode = dnsForwardingMode
        let previousEndpoints = dnsEndpoints
        dnsForwardingMode = mode
        if let endpoint {
            dnsEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if running && wireGuardRunning {
            reconfigureServer {
                self.dnsForwardingMode = previousMode
                self.dnsEndpoints = previousEndpoints
            }
        }
    }

    func saveDataCap(_ text: String, megabytesPerUnit: Int) {
        guard !busy else { return }
        guard let amount = Int(text), megabytesPerUnit > 0,
              (0...1_000_000 / megabytesPerUnit).contains(amount) else {
            message = "데이터 한도를 0~1,000,000 MB 사이로 입력하세요."
            return
        }
        let limit = amount * megabytesPerUnit
        let previous = dataCapMB
        guard limit != previous else { return }
        dataCapMB = limit
        UserDefaults.standard.set(limit, forKey: "dataCapMB")
        if running {
            reconfigureServer {
                self.dataCapMB = previous
                UserDefaults.standard.set(previous, forKey: "dataCapMB")
            }
        }
    }

    func setNotificationsEnabled(_ enabled: Bool) {
        if !enabled {
            notificationsEnabled = false
            UserDefaults.standard.set(false, forKey: "notificationsEnabled")
            return
        }
        Task {
            do {
                let granted = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
                notificationsEnabled = granted
                UserDefaults.standard.set(granted, forKey: "notificationsEnabled")
                if !granted { message = "설정에서 LocalProxy 알림을 허용해 주세요." }
            } catch { message = error.localizedDescription }
        }
    }

    private func notify(title: String, body: String) {
        guard notificationsEnabled else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(
            identifier: UUID().uuidString, content: content, trigger: nil
        ))
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                             willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    private func updateBatteryMonitoring() {
        UIDevice.current.isBatteryMonitoringEnabled = running && batteryStopPercent > 0
    }

    private func accumulateSessionBytes(snapshots: [String: WireGuardPeerSnapshot], sessionChanged: Bool) {
        if sessionChanged { sessionPeerBytes = [:]; sessionBytes = 0 }
        for (key, peer) in snapshots {
            let bytes = UInt64(peer.receivedBytes) + UInt64(peer.sentBytes)
            let previous = sessionPeerBytes[key] ?? 0
            let delta = bytes >= previous ? bytes - previous : bytes
            let (total, overflow) = sessionBytes.addingReportingOverflow(delta)
            sessionBytes = overflow ? .max : total
            sessionPeerBytes[key] = bytes
        }
        sessionPeerBytes = sessionPeerBytes.filter { snapshots[$0.key] != nil }
    }

    private func handleDataCapStop() {
        if !dataCapStopReported {
            dataCapStopReported = true
            let notice = "WireGuard 세션 데이터 한도(\(dataCapMB) MB)에 도달했습니다. 서버를 중지했습니다."
            message = notice
            notify(title: "서버 자동 중지", body: notice)
        }
        if mode == 2, let connection = manager?.connection, connection.status == .connected {
            connection.stopVPNTunnel()
        }
    }

    private func checkProtections(usePeerDataCap: Bool) {
        guard !busy, !protectionStopPending else { return }
        let device = UIDevice.current
        let reachedCap = usePeerDataCap && dataCapMB > 0 && sessionBytes >= UInt64(dataCapMB) * 1_000_000
        let batteryLimit = batteryStopPercent
        let lowBattery = batteryLimit > 0 && device.batteryLevel >= 0 && device.batteryState != .charging
            && Double(device.batteryLevel) * 100 <= Double(batteryLimit) + 0.01
        guard reachedCap || lowBattery else { return }
        protectionStopPending = true
        Task {
            do {
                try await stopServer()
                if reachedCap {
                    handleDataCapStop()
                } else if !dataCapStopReported {
                    let notice = "배터리 잔량이 \(batteryLimit)% 이하입니다. 서버를 중지했습니다."
                    message = notice
                    notify(title: "서버 자동 중지", body: notice)
                }
            } catch {
                protectionStopPending = false
                message = error.localizedDescription
            }
        }
    }

    func flushDNS() {
        guard running, wireGuardRunning, !busy else { return }
        if mode != 2 {
            Engine.flushDNS()
            refresh()
            return
        }
        Task {
            do { try await sendProviderCommand(Data("flush-dns".utf8)); refresh() }
            catch { message = error.localizedDescription }
        }
    }

    func clearTraffic(clientKey: String = "") {
        changeHistory(.clear(clientKey))
    }

    func pruneTraffic() {
        changeHistory(.prune(clients.map(\.keys.public)))
    }

    private func changeHistory(_ change: HistoryChange) {
        guard !historyMutationInFlight, !busy else { return }
        do {
            switch change {
            case .clear(let key): try Engine.clearTraffic(clientKey: key)
            case .prune(let keys): try Engine.pruneTraffic(keepKeys: keys)
            }
            historyRevision += 1
            pendingExtensionHistoryChanges.append(change)
            persistPendingHistoryChanges()
            localHistory = filteredHistory(localHistory, applying: change)
            extensionHistory = filteredHistory(extensionHistory, applying: change)
            saveExtensionHistoryCache()
            rebuildTrafficHistory()
            lastLocalHistoryRefresh = .distantPast
            refreshHistory()
        } catch { message = error.localizedDescription }
    }

    private func filteredHistory(_ records: [TrafficHistoryRecord], applying change: HistoryChange) -> [TrafficHistoryRecord] {
        switch change {
        case .clear(let key): return key.isEmpty ? [] : records.filter { $0.clientKey != key }
        case .prune(let keys):
            let keep = Set(keys)
            return records.filter { keep.contains($0.clientKey) }
        }
    }

    private func saveExtensionHistoryCache() {
        if let data = try? JSONEncoder().encode(extensionHistory) {
            try? data.write(to: historyCacheURL, options: .atomic)
        }
    }

    private func persistPendingHistoryChanges() {
        UserDefaults.standard.set(try? JSONEncoder().encode(pendingExtensionHistoryChanges), forKey: "pendingExtensionHistoryChanges")
    }

    private var lastHistoryMutationAttempt = Date.distantPast

    private func replayExtensionHistoryChanges() {
        guard !historyMutationInFlight, !serverCommandInProgress,
              Date().timeIntervalSince(lastHistoryMutationAttempt) >= 5 else { return }
        lastHistoryMutationAttempt = Date()
        historyMutationInFlight = true
        historyRevision += 1
        Task {
            defer { historyMutationInFlight = false; refreshHistory() }
            do {
                while let change = pendingExtensionHistoryChanges.first {
                    let command: String
                    switch change {
                    case .clear(let key): command = "clear-traffic:" + key
                    case .prune(let keys):
                        command = "prune-traffic:" + String(decoding: try JSONEncoder().encode(keys), as: UTF8.self)
                    }
                    try await sendProviderCommand(Data(command.utf8))
                    pendingExtensionHistoryChanges.removeFirst()
                    persistPendingHistoryChanges()
                }
            } catch { message = error.localizedDescription }
        }
    }

    func toggle() {
        let start = !running
        Task {
            do {
                if start { try await startServer() }
                else { try await stopServer() }
            } catch { message = error.localizedDescription }
        }
    }

    func setDebugMode(_ enabled: Bool) {
        guard !busy else { return }
        if !running { debugMode = enabled; return }
        reconfigureServer(debug: enabled)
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
    private func reconfigureServer(debug: Bool? = nil, rollback: (() throws -> Void)? = nil) {
        guard !busy else { return }
        serverCommandInProgress = true
        busy = true
        Task {
            defer { finishServerCommand() }
            do { try await applyServerConfiguration(starting: false, debug: debug) }
            catch {
                let originalError = error.localizedDescription
                do { try rollback?(); message = originalError }
                catch { message = originalError + "\n설정 복원 실패: " + error.localizedDescription }
            }
        }
    }

    func startServer() async throws {
        await managerLoadTask?.value
        guard !running else { return }
        try await runServerCommand(start: true)
    }

    func stopServer() async throws {
        await managerLoadTask?.value
        guard running || vpnTransitionPendingUntil != nil || manager?.connection.status == .connecting else { return }
        try await runServerCommand(start: false)
    }

    private func runServerCommand(start: Bool) async throws {
        guard !serverCommandInProgress, !start || !busy else { throw failure("서버 상태를 변경하는 중입니다.") }
        serverCommandInProgress = true
        busy = true
        defer { finishServerCommand() }
        if start {
            try await applyServerConfiguration(starting: true)
            dataCapStopReported = false
        } else {
            try await stopRunningServer()
        }
    }

    func serverStatus() async -> String {
        await managerLoadTask?.value
        if mode == 2 {
            switch manager?.connection.status {
            case .connected:
                if let response = try? await providerResponse(Data("status".utf8)),
                   let envelope = try? JSONDecoder().decode(StatusEnvelope.self, from: response) {
                    return statusText(running: envelope.isWireGuardRunning)
                }
                return statusText(running: true)
            case .connecting, .disconnecting, .reasserting:
                return "LocalProxy 서버 상태 변경 중"
            default: return "LocalProxy 서버 중지됨"
            }
        }
        let value = try? JSONDecoder().decode(StatusEnvelope.self, from: Data(Engine.status().utf8))
        return statusText(running: value?.isWireGuardRunning == true)
    }

    private func statusText(running: Bool) -> String {
        running ? "LocalProxy 실행 중 · WireGuard" : "LocalProxy 서버 중지됨"
    }

    private func finishServerCommand() {
        serverCommandInProgress = false
        busy = false
        refresh()
    }

    private func providerResponse(_ data: Data) async throws -> Data {
        guard let session = manager?.connection as? NETunnelProviderSession else { throw failure("터널에 연결할 수 없습니다.") }
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(data) { reply in
                    if let reply { continuation.resume(returning: reply) }
                    else { continuation.resume(throwing: self.failure("터널에서 응답하지 않았습니다.")) }
                }
            } catch { continuation.resume(throwing: error) }
        }
    }

    private func sendProviderCommand(_ data: Data) async throws {
        let result = String(decoding: try await providerResponse(data), as: UTF8.self)
        guard result == "ok" else { throw failure(result.isEmpty ? "터널 명령을 실행하지 못했습니다." : result) }
    }

    private func stopRunningServer() async throws {
        if mode == 2 {
            vpnTransitionPendingUntil = nil
            if let connection = manager?.connection {
                connection.stopVPNTunnel()
                let deadline = ProcessInfo.processInfo.systemUptime + 10
                while connection.status != .disconnected && connection.status != .invalid {
                    guard ProcessInfo.processInfo.systemUptime < deadline else {
                        throw failure("서버 중지 상태를 확인하지 못했습니다.")
                    }
                    try await Task.sleep(nanoseconds: 100_000_000)
                }
            }
        } else {
            LPStop()
            historyRevision += 1
            wireGuardRunning = false
            running = false
        }
        location.stopUpdatingLocation()
        lastLocalHistoryRefresh = .distantPast
    }

    private func applyServerConfiguration(starting: Bool, debug: Bool? = nil) async throws {
        let peers = clients.filter(\.enabled)
        if starting && peers.isEmpty {
            throw failure("활성화된 WireGuard 클라이언트가 없습니다. WireGuard 탭에서 클라이언트를 추가하거나 활성화하세요.")
        }
        guard let server else { throw failure("서버 키가 없습니다.") }
        let requestedDebugMode = debug ?? debugMode
        let dns = dnsForwardingMode == .off ? nil : DNSForwardingConfiguration(
            Mode: dnsForwardingMode, Endpoint: dnsEndpoint
        )
        let config = ServerConfiguration(
            CellularOnly: cellularOnly, PrivateKey: server.private,
            Peers: peers.map { ServerPeer(PublicKey: $0.keys.public, IPv4: $0.ipv4, IPv6: $0.ipv6, PresharedKey: $0.presharedKey, BypassQoS: $0.bypassQoS ? true : nil) },
            WireGuardPort: wireGuardPort, WireGuardMTU: wireGuardMTU, DNSForwarding: dns,
            EnableWireGuard: true,
            DataCapBytes: dataCapMB > 0 ? UInt64(dataCapMB) * 1_000_000 : nil,
            DebugMode: requestedDebugMode,
            IngressQoS: ingressQoS ? true : nil
        )
        if mode == 2 {
            if starting {
                try await startExtension(config)
                vpnTransitionPendingUntil = Date().addingTimeInterval(10)
            } else {
                guard manager?.connection.status == .connected else { throw failure("터널에 연결할 수 없습니다.") }
                try await sendProviderCommand(JSONEncoder().encode(config))
            }
        } else {
            if mode == 1 && starting {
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
            do { try Engine.configure(config) }
            catch {
                if starting { location.stopUpdatingLocation() }
                throw error
            }
            if starting {
                wireGuardRunning = true
                running = true
            }
        }
        historyRevision += 1
        debugMode = requestedDebugMode
    }

    /// The extension outlives the app, so its uptime comes from the VPN
    /// connection rather than from when this process first saw it running.
    private var serverStartDate: Date? {
        #if !LP_DIRECT
        if mode == 2, let date = manager?.connection.connectedDate { return date }
        #endif
        return runningSince
    }
    private func syncLiveActivity() {
        let peers = wireGuardMetrics.peerStatuses.values
        let recent = Date().addingTimeInterval(-180)
        let state = LocalProxyLiveState(
            wireGuard: wireGuardRunning,
            activePeers: wireGuardRunning ? peers.filter { ($0.lastHandshake ?? .distantPast) > recent }.count : 0,
            totalPeers: clients.filter(\.enabled).count,
            // Server rx is client upload; server tx is client download.
            uploadRate: wireGuardRunning ? peers.reduce(0) { $0 + $1.receivedSpeed } : 0,
            downloadRate: wireGuardRunning ? peers.reduce(0) { $0 + $1.sentSpeed } : 0,
            uploaded: wireGuardRunning ? peers.reduce(0) { $0 + $1.receivedBytes } : 0,
            downloaded: wireGuardRunning ? peers.reduce(0) { $0 + $1.sentBytes } : 0,
            connections: wireGuardMetrics.connections.count,
            cellularOnly: cellularOnly,
            cellularAvailable: cellularOnly ? cellularAvailable : nil,
            runningSince: serverStartDate
        )
        liveActivity.sync(enabled: liveActivityEnabled, running: running, mode: mode, state: state)
    }
    private nonisolated func failure(_ text: String) -> NSError { NSError(domain: "LocalProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: text]) }
    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let always = manager.authorizationStatus == .authorizedAlways
        if hadAlwaysLocationPermission && !always && running && mode == 1 {
            let notice = "위치 권한이 해제되어 백그라운드 유지가 중단될 수 있습니다. 설정에서 ‘항상’으로 허용해 주세요."
            message = notice
            notify(title: "위치 권한 해제", body: notice)
        }
        hadAlwaysLocationPermission = always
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
                locationManagerDidChangeAuthorization(manager)
                return
            default:
                break
            }
        }
        NSLog("LocalProxy location error: %@", error.localizedDescription)
    }
    private func loadManager() async {
        guard let bundleID = Bundle.main.bundleIdentifier else {
            logsMetrics.logs += "\n앱 번들 ID를 확인할 수 없습니다."
            return
        }
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == bundleID + ".tunnel" }
        } catch { logsMetrics.logs += "\nVPN 설정 조회: " + error.localizedDescription }
    }
    private func startExtension(_ config: ServerConfiguration) async throws {
        guard let bundleID = Bundle.main.bundleIdentifier else { throw failure("앱 번들 ID를 확인할 수 없습니다.") }
        await managerLoadTask?.value
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = bundleID + ".tunnel"
        proto.serverAddress = "LocalProxy gateway"
        // The extension stores its received keys in its own Keychain after first start.
        proto.providerConfiguration = ["configurationVersion": 1]
        m.protocolConfiguration = proto; m.localizedDescription = "LocalProxy"; m.isEnabled = true
        try await m.saveToPreferences(); try await m.loadFromPreferences(); manager = m
        let data = try JSONEncoder().encode(config)
        try m.connection.startVPNTunnel(options: ["config": data as NSData])
    }
}

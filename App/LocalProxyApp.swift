import SwiftUI
import CoreLocation
import NetworkExtension

@main
struct LocalProxyApp: App {
    @StateObject private var model = ServerModel()
    var body: some Scene { WindowGroup { ContentView().environmentObject(model) } }
}
@MainActor
final class ServerModel: NSObject, ObservableObject, @preconcurrency CLLocationManagerDelegate {
    @Published var clients: [WireGuardClient] = []
    @Published var peerStatuses: [UUID: WireGuardPeerSnapshot] = [:]
    @Published var selectedClientID: UUID?
    var selectedClient: WireGuardClient? { clients.first { $0.id == selectedClientID } }
    var peer: WireGuardPeerSnapshot { selectedClientID.flatMap { peerStatuses[$0] } ?? WireGuardPeerSnapshot() }
    var peerPublicKey: String { selectedClient?.keys.public ?? "" }
    @Published var wireGuardPort = 51820
    @Published var running = false
    @Published var wireGuardRunning = false
    @Published var socksRunning = false
    @Published var connections: [ClientFlow] = []
    @Published var processUsage: ProcessUsage?
    @Published var usageSource = "앱 프로세스"
    private let usageSampler = ProcessUsageSampler()
    private var extensionUsageReceived: Date?
    @Published var trafficHistory: [TrafficHistoryRecord] = []
    private var localHistory: [TrafficHistoryRecord] = []
    private var extensionHistory: [TrafficHistoryRecord] = []
    private var lastHistorySave = Date.distantPast
    private var historyCacheURL: URL { FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("extension-traffic-cache.json") }
    func traffic(for client: WireGuardClient) -> [TrafficHistoryRecord] { trafficHistory.filter { $0.clientKey == client.keys.public } }
    func trafficTotals(for client: WireGuardClient) -> (uploaded: Int64, downloaded: Int64) {
        traffic(for: client).reduce((uploaded: Int64(0), downloaded: Int64(0))) { ($0.uploaded + $1.uploaded, $0.downloaded + $1.downloaded) }
    }
    private var previousSample: TimeInterval?
    private var statusSession = ""
    @Published var busy = false
    @Published var mode = UserDefaults.standard.integer(forKey: "executionMode") { didSet { UserDefaults.standard.set(mode, forKey: "executionMode") } }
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
    @Published var logs = "서버를 시작하면 진단 로그가 표시됩니다."
    @Published var message: String?
    @Published var locationStatus = "위치 접근을 요청하지 않음"
    @Published var clientConfig = ""
    private var server: KeyPair?
    private let location = CLLocationManager()
    private var manager: NETunnelProviderManager?
    private var timer: Timer?
    override init() {
        super.init(); location.delegate = self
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
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in Task { @MainActor in self?.refresh() } }
        #if !LP_DIRECT
        Task { await loadManager() }
        #endif
        #if LP_DIRECT
        if mode == 2 { mode = 0 }
        #endif
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--smoke-server") {
            #if targetEnvironment(simulator)
            wireGuardPort = 51821
            #endif
            mode = 0; toggle()
        }
        #endif
    }
    func refresh() {
        addresses = Engine.addresses()
        if mode == 2 && running {
            usageSource = "Network Extension 프로세스"
            if extensionUsageReceived == nil || Date().timeIntervalSince(extensionUsageReceived!) > 10 { processUsage = nil }
        } else { usageSource = "앱 프로세스"; processUsage = usageSampler.sample() }
        if mode == 2, let manager {
            running = manager.connection.status == .connected
            busy = [.connecting, .disconnecting, .reasserting].contains(manager.connection.status)
            if running, let session = manager.connection as? NETunnelProviderSession {
                try? session.sendProviderMessage(Data("status".utf8)) { [weak self] data in
                    guard let data else { return }; Task { @MainActor in
                        guard let self, self.mode == 2, self.running else { return }
                        self.applyStatus(String(decoding: data, as: UTF8.self))
                    }
                }
            }
        } else {
            applyStatus(Engine.status())
        }
        if !wireGuardRunning { peerStatuses = [:]; previousSample = nil; connections = [] }

        if !running || mode == 2 {
            do { localHistory = try Engine.trafficHistory() } catch { message = "트래픽 기록 읽기 실패: " + error.localizedDescription }
        }
        trafficHistory = TrafficHistoryRecord.merged(localHistory + extensionHistory)
        updateClientConfig()
    }
    private func applyStatus(_ raw: String) {
        guard let data = raw.data(using: .utf8), let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        if mode != 2 { running = value["running"] as? Bool ?? false }
        let lines = value["logs"] as? [String] ?? []
        logs = lines.isEmpty ? "아직 연결 기록이 없습니다." : lines.joined(separator: "\n")
        if mode == 2 {
            struct ResourceEnvelope: Decodable { var processUsage: ProcessUsage? }
            processUsage = (try? JSONDecoder().decode(ResourceEnvelope.self, from: data))?.processUsage
            usageSource = "Network Extension 프로세스"; extensionUsageReceived = Date()
        }
        let ipc = value["wireguard"] as? String ?? ""
        wireGuardRunning = value["wireguardRunning"] as? Bool ?? false
        socksRunning = value["socksRunning"] as? Bool ?? false
        let session = value["session"] as? String ?? ""
        let now = ProcessInfo.processInfo.systemUptime
        let elapsed = previousSample.map { now - $0 } ?? 0
        var next: [UUID: WireGuardPeerSnapshot] = [:]
        for client in clients {
            var sample = WireGuardPeerSnapshot(ipc: ipc, publicKey: client.keys.public)
            if session == statusSession, elapsed > 0, let old = peerStatuses[client.id] {
                sample.receivedSpeed = Double(max(0, sample.receivedBytes - old.receivedBytes)) / elapsed
                sample.sentSpeed = Double(max(0, sample.sentBytes - old.sentBytes)) / elapsed
            }
            next[client.id] = sample
        }
        peerStatuses = next; previousSample = now; statusSession = session
        connections = ClientFlow.fromStatus(data)
        let records = TrafficHistoryRecord.fromStatus(data)
        if mode == 2 {
            extensionHistory = records
            if Date().timeIntervalSince(lastHistorySave) >= 5 {
                do { try JSONEncoder().encode(records).write(to: historyCacheURL, options: .atomic); lastHistorySave = Date() }
                catch { message = "트래픽 기록 저장 실패: " + error.localizedDescription }
            }
        } else if running { localHistory = records }
        trafficHistory = TrafficHistoryRecord.merged(localHistory + extensionHistory)
        if !ipc.isEmpty { logs += "\n\n" + ipc }
    }
    func updateClientConfig() {
        guard let server, let client = selectedClient, !exportEndpoint.isEmpty else { clientConfig = ""; return }
        clientConfig = """
        [Interface]
        PrivateKey = \(client.keys.private)
        Address = \(client.ipv4)/32, \(client.ipv6)/128
        DNS = 1.1.1.1
        MTU = 1280

        [Peer]
        PublicKey = \(server.public)
        Endpoint = \(exportEndpoint):\(wireGuardPort)
        AllowedIPs = 0.0.0.0/0, ::/0
        PersistentKeepalive = 25
        """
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
    func toggle() { changeProtocols(wireGuard: !running, socks: !running) }
    private func changeProtocols(wireGuard: Bool, socks: Bool) {
        guard !busy else { return }; busy = true
        Task {
            defer { busy = false; refresh() }
            do {
                if !wireGuard && !socks {
                    if mode == 2 { manager?.connection.stopVPNTunnel() } else { LPStop() }
                    location.stopUpdatingLocation(); return
                }
                guard let server else { throw NSError(domain: "Keys", code: 1) }
                let config = ServerConfiguration(PrivateKey: server.private, Peers: clients.filter(\.enabled).map { ServerPeer(PublicKey: $0.keys.public, IPv4: $0.ipv4, IPv6: $0.ipv6) }, WireGuardPort: wireGuardPort, EnableWireGuard: wireGuard, EnableSOCKS: socks)
                #if !targetEnvironment(simulator)
                guard Engine.cellularInterface() != nil else { throw failure("셀룰러 데이터를 켜 주세요. 사용 가능한 셀룰러 인터페이스가 없습니다.") }
                #endif
                if mode == 2 {
                    if running, let session = manager?.connection as? NETunnelProviderSession {
                        let data = try JSONEncoder().encode(config)
                        let response: Data? = try await withCheckedThrowingContinuation { continuation in
                            do { try session.sendProviderMessage(data) { continuation.resume(returning: $0) } }
                            catch { continuation.resume(throwing: error) }
                        }
                        guard let response, String(decoding: response, as: UTF8.self) == "ok" else { throw failure("서버 설정 변경 실패") }
                    } else { try await startExtension(config) }
                } else {
                    if mode == 1 {
                        guard CLLocationManager.locationServicesEnabled() else { throw failure("설정에서 위치 서비스를 켜 주세요.") }
                        guard location.authorizationStatus == .authorizedAlways else {
                            location.requestAlwaysAuthorization()
                            throw failure("위치 권한을 ‘항상’으로 허용한 뒤 다시 시작해 주세요.")
                        }
                        location.allowsBackgroundLocationUpdates = true
                        location.showsBackgroundLocationIndicator = true
                        location.pausesLocationUpdatesAutomatically = false
                        location.desiredAccuracy = kCLLocationAccuracyHundredMeters
                        location.startUpdatingLocation()
                    }
                    do { try Engine.configure(config) } catch { if !running { location.stopUpdatingLocation() }; throw error }
                }
            } catch { message = error.localizedDescription }
        }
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
    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) { message = error.localizedDescription }
    private func loadManager() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Bundle.main.bundleIdentifier! + ".tunnel" }
        } catch { logs += "\nVPN 설정 조회: " + error.localizedDescription }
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

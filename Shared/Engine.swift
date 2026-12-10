import Foundation
import Security
import Darwin

struct ServerConfiguration: Codable {
    var HistoryPath: String? = nil
    var EgressInterface: String = ""
    var CellularOnly: Bool? = nil
    var PrivateKey: String
    var PeerPublicKey: String? = nil
    var Peers: [ServerPeer]? = nil
    var WireGuardPort = 51820
    var WireGuardMTU: Int? = nil
    var DNSForwarding: DNSForwardingConfiguration? = nil
    var EnableWireGuard: Bool? = nil
    var DataCapBytes: UInt64? = nil
    var DebugMode: Bool? = nil
    var DebugPort: Int? = nil
    var IngressQoS: Bool? = nil
}
struct DNSForwardingConfiguration: Codable {
    var Mode: DNSForwardingMode
    var Endpoint: String
}
struct DNSTestRequest: Codable, Sendable {
    var Mode: DNSForwardingMode
    var Endpoint: String
    var Domain: String
    var CellularOnly: Bool
}
struct DNSTestResult: Decodable, Sendable {
    var ok: Bool
    var domain: String
    var rcode: String?
    var addresses: [String]?
    var latencyMs: Int64
    var error: String?
}
enum DNSForwardingMode: String, CaseIterable, Codable {
    case off, doh, dot, plain

    var title: String {
        switch self {
        case .off: return "클라이언트 DNS 사용"
        case .doh: return "DoH (HTTPS)"
        case .dot: return "DoT (TLS)"
        case .plain: return "지정 DNS (평문)"
        }
    }

    var example: String {
        switch self {
        case .off: return ""
        case .doh: return "https://cloudflare-dns.com/dns-query"
        case .dot: return "one.one.one.one"
        case .plain: return "1.1.1.1"
        }
    }
}
struct KeyPair: Codable {
    var `private`: String
    var `public`: String
}
struct ServerPeer: Codable {
    var PublicKey: String
    var IPv4: String
    var IPv6: String
    var PresharedKey: String? = nil
    var BypassQoS: Bool? = nil
}
struct WireGuardClient: Codable, Identifiable {
    var id = UUID()
    var name: String
    var keys: KeyPair
    var slot: Int
    var enabled = true
    var presharedKey: String? = nil
    var bypassQoS = false
    var ipv4: String { "10.77.0.\(slot)" }
    var ipv6: String { "fd77::" + String(slot, radix: 16) }

    init(id: UUID = UUID(), name: String, keys: KeyPair, slot: Int, enabled: Bool = true, presharedKey: String? = nil, bypassQoS: Bool = false) {
        self.id = id
        self.name = name
        self.keys = keys
        self.slot = slot
        self.enabled = enabled
        self.presharedKey = presharedKey
        self.bypassQoS = bypassQoS
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decode(String.self, forKey: .name)
        keys = try c.decode(KeyPair.self, forKey: .keys)
        slot = try c.decode(Int.self, forKey: .slot)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        presharedKey = try c.decodeIfPresent(String.self, forKey: .presharedKey)
        bypassQoS = try c.decodeIfPresent(Bool.self, forKey: .bypassQoS) ?? false
    }
}
struct ClientStore: Codable {
    var server: KeyPair
    var clients: [WireGuardClient]
}
enum Engine {
    static let group = "group.local.localproxy"
    static func string(_ pointer: UnsafeMutablePointer<CChar>?) -> String {
        guard let pointer else { return "" }; defer { LPFree(pointer) }
        return String(cString: pointer)
    }
    static func keys() throws -> KeyPair {
        try JSONDecoder().decode(KeyPair.self, from: Data(string(LPKeys()).utf8))
    }
    static func start(_ config: ServerConfiguration) throws {
        var config = config
        config.HistoryPath = try trafficPath()
        let json = String(decoding: try JSONEncoder().encode(config), as: UTF8.self)
        let error = json.withCString { string(LPStart($0)) }
        if !error.isEmpty { throw NSError(domain: "LocalProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: error]) }
    }
    static func configure(_ config: ServerConfiguration) throws {
        var config = config
        config.HistoryPath = try trafficPath()
        let json = String(decoding: try JSONEncoder().encode(config), as: UTF8.self)
        let error = json.withCString { string(LPConfigure($0)) }
        if !error.isEmpty { throw NSError(domain: "LocalProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: error]) }
    }
    static func trafficPath() throws -> String {
        let directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Traffic", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent("wireguard-history.json").path
    }
    static func trafficHistory() throws -> [TrafficHistoryRecord] {
        let path = try trafficPath()
        let raw = path.withCString { string(LPTraffic($0)) }
        return try JSONDecoder().decode([TrafficHistoryRecord].self, from: Data(raw.utf8))
    }
    static func clearTraffic(clientKey: String = "") throws {
        let path = try trafficPath()
        try checkHistoryResult(path.withCString { path in
            clientKey.withCString { string(LPClearTraffic(path, $0)) }
        })
    }
    static func pruneTraffic(keepKeys: [String]) throws {
        let path = try trafficPath()
        let keys = String(decoding: try JSONEncoder().encode(keepKeys), as: UTF8.self)
        try checkHistoryResult(path.withCString { path in
            keys.withCString { string(LPPruneTraffic(path, $0)) }
        })
    }
    private static func checkHistoryResult(_ result: String) throws {
        if !result.isEmpty {
            throw NSError(domain: "LocalProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: result])
        }
    }
    static func flushDNS() { LPFlushDNS() }
    static func setMemoryLimit(bytes: Int64) { LPSetMemoryLimit(bytes) }
    static func presharedKey() throws -> String {
        var bytes = Data(count: 32)
        let result = bytes.withUnsafeMutableBytes { buffer in
            guard let address = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, buffer.count, address)
        }
        guard result == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(result)) }
        return bytes.base64EncodedString()
    }
    static func status(includeHistory: Bool = false) -> String {
        string(includeHistory ? LPStatus() : LPLiveStatus())
    }
    static func testDNS(_ request: DNSTestRequest) throws -> DNSTestResult {
        let json = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        let raw = json.withCString { string(LPTestDNS($0)) }
        return try JSONDecoder().decode(DNSTestResult.self, from: Data(raw.utf8))
    }
    static func addresses() -> [String] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }; defer { freeifaddrs(head) }
        var result: [String] = []; var p = head
        while let item = p {
            defer { p = item.pointee.ifa_next }
            guard let addr = item.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) else { continue }
            let name = String(cString: item.pointee.ifa_name)
            guard !name.hasPrefix("pdp_ip"), !name.hasPrefix("utun"), name != "lo0" else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                result.append("\(name) · \(String(cString: host))")
            }
        }
        return result
    }
}
enum KeyStore {
    static func save(_ value: Data, account: String) throws {
        #if targetEnvironment(simulator)
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        try value.write(to: url.appendingPathComponent(account), options: .atomic)
        return
        #else
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "LocalProxy", kSecAttrAccount as String: account]
        let updated = SecItemUpdate(query as CFDictionary, [kSecValueData as String: value] as CFDictionary)
        if updated == errSecSuccess { return }
        guard updated == errSecItemNotFound else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(updated)) }
        var item = query; item[kSecValueData as String] = value
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let code = SecItemAdd(item as CFDictionary, nil)
        guard code == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(code)) }
        #endif
    }
    static func load(account: String) -> Data? {
        #if targetEnvironment(simulator)
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return try? Data(contentsOf: url.appendingPathComponent(account))
        #else
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "LocalProxy", kSecAttrAccount as String: account, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?; guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
        #endif
    }
}

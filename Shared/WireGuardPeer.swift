import Foundation

struct WireGuardPeerSnapshot: Equatable, Sendable {
    var endpoint: String?
    var lastHandshake: Date?
    var receivedBytes: Int64 = 0
    var sentBytes: Int64 = 0
    var receivedSpeed: Double = 0
    var sentSpeed: Double = 0

    init(ipc: String = "", publicKey: String = "") {
        guard let key = Data(base64Encoded: publicKey), key.count == 32 else { return }
        self = Self.snapshots(ipc: ipc)[key.base64EncodedString()] ?? Self()
    }

    // Parse once per sample, rather than scanning every peer for every client.
    static func snapshots(ipc: String) -> [String: Self] {
        var result: [String: Self] = [:]
        var publicKey: String?
        var peer = Self()
        func save() { if let publicKey { result[publicKey] = peer } }
        for line in ipc.split(separator: "\n") {
            let pair = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2 else { continue }
            let name = pair[0], value = String(pair[1])
            if name == "public_key" {
                save()
                peer = Self()
                let hex = Array(value.utf8)
                var bytes: [UInt8] = []
                if hex.count == 64 {
                    for offset in stride(from: 0, to: 64, by: 2) {
                        guard let byte = UInt8(String(decoding: hex[offset...offset + 1], as: UTF8.self), radix: 16) else { break }
                        bytes.append(byte)
                    }
                }
                publicKey = bytes.count == 32 ? Data(bytes).base64EncodedString() : nil
                continue
            }
            guard publicKey != nil else { continue }
            switch name {
            case "endpoint": peer.endpoint = value.isEmpty ? nil : value
            case "last_handshake_time_sec":
                if let seconds = TimeInterval(value), seconds.isFinite, seconds > 0 { peer.lastHandshake = Date(timeIntervalSince1970: seconds) }
            case "rx_bytes": peer.receivedBytes = max(0, Int64(value) ?? 0)
            case "tx_bytes": peer.sentBytes = max(0, Int64(value) ?? 0)
            default: break
            }
        }
        save()
        return result
    }

}

struct ExportInterface: Identifiable {
    let name: String
    let address: String
    var id: String { "\(name) · \(address)" }
    var isBridge: Bool {
        guard name.hasPrefix("bridge") else { return false }
        let suffix = name.dropFirst(6)
        return !suffix.isEmpty && suffix.allSatisfy { $0.isASCII && $0.isNumber }
    }
    init?(label: String) {
        let parts = label.components(separatedBy: " · ")
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else { return nil }
        name = parts[0]; address = parts[1]
    }
    static func sorted(_ labels: [String]) -> [ExportInterface] {
        labels.compactMap { ExportInterface(label: $0) }.sorted {
            if $0.isBridge != $1.isBridge { return $0.isBridge }
            let order = $0.name.compare($1.name, options: .numeric)
            return order == .orderedSame ? $0.address < $1.address : order == .orderedAscending
        }
    }
}

struct ClientFlow: Decodable, Identifiable, Equatable, Sendable {
    let id: UInt64
    let clientIP: String
    let destination: String
    let `protocol`: String
    let startedAt: Int64
}

extension ClientFlow {
    private struct Envelope: Decodable { let connections: [ClientFlow]? }
    static func fromStatus(_ data: Data) -> [ClientFlow] {
        (try? JSONDecoder().decode(Envelope.self, from: data).connections) ?? []
    }
}

struct TrafficHistoryRecord: Codable, Identifiable, Equatable, Sendable {
    let clientKey: String
    let host: String
    var uploaded: Int64
    var downloaded: Int64
    var firstSeen: Int64
    var lastSeen: Int64
    var id: String { clientKey + "\u{0}" + host }
    var total: Int64 { uploaded + downloaded }
    private struct Envelope: Decodable { let traffic: [TrafficHistoryRecord]? }
    static func fromStatus(_ data: Data) -> [TrafficHistoryRecord] {
        (try? JSONDecoder().decode(Envelope.self, from: data).traffic) ?? []
    }
    static func csv(_ records: [Self]) -> String {
        func quoted(_ value: String) -> String {
            let formulaPrefixes = "+-=@\t\r\n"
            let escaped = value.first.map { formulaPrefixes.contains($0) } == true ? "'" + value : value
            return "\"" + escaped.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        let header = "client_key,host,uploaded_bytes,downloaded_bytes,first_seen_unix,last_seen_unix"
        let rows = records.map { record in
            [quoted(record.clientKey), quoted(record.host), String(record.uploaded), String(record.downloaded),
             String(record.firstSeen), String(record.lastSeen)].joined(separator: ",")
        }
        return ([header] + rows).joined(separator: "\r\n") + "\r\n"
    }

    static func merged(_ records: [TrafficHistoryRecord]) -> [TrafficHistoryRecord] {
        var grouped: [String: TrafficHistoryRecord] = [:]
        for r in records {
            if var old = grouped[r.id] {
                old.uploaded += r.uploaded; old.downloaded += r.downloaded
                old.firstSeen = min(old.firstSeen, r.firstSeen); old.lastSeen = max(old.lastSeen, r.lastSeen)
                grouped[r.id] = old
            } else { grouped[r.id] = r }
        }
        return grouped.values.sorted { $0.total == $1.total ? $0.host < $1.host : $0.total > $1.total }
    }
}

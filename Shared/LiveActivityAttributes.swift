import Foundation
#if canImport(ActivityKit)
import ActivityKit

/// Live Activity content. Declared outside the ActivityKit type so the app
/// (deployment target 16.0) can build it without availability checks. Keep
/// the payload small: ActivityKit caps content state at 4 KB.
struct LocalProxyLiveState: Codable, Hashable {
    var wireGuard: Bool
    var socks: Bool
    /// Peers with a handshake in the last 3 minutes.
    var activePeers: Int
    var totalPeers: Int
    /// Bytes per second as seen from the clients (upload = client → internet).
    var uploadRate: Double
    var downloadRate: Double
    /// Session totals across all WireGuard peers.
    var uploaded: Int64
    var downloaded: Int64
    var connections: Int
    var cellularOnly: Bool
    /// nil when the cellular state is not relevant (automatic egress).
    var cellularAvailable: Bool?
}

/// Shared between the app (which starts/updates the activity) and the widget
/// extension (which renders it).
@available(iOS 16.1, *)
struct LocalProxyActivityAttributes: ActivityAttributes {
    typealias ContentState = LocalProxyLiveState

    var startedAt: Date
    /// 0 = screen on, 1 = location, 2 = Network Extension.
    var mode: Int
}

enum LiveActivityFormat {
    static func rate(_ bytesPerSecond: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytesPerSecond.rounded()), countStyle: .binary) + "/s"
    }
    static func bytes(_ value: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: value, countStyle: .binary)
    }
    static func modeName(_ mode: Int) -> String {
        switch mode {
        case 1: return "위치 모드"
        case 2: return "VPN 확장"
        default: return "화면 유지"
        }
    }
}
#endif

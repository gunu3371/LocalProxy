import Foundation
#if canImport(ActivityKit)
import ActivityKit

/// Live Activity content. Declared outside the ActivityKit type so the app
/// (deployment target 16.0) can build it without availability checks. Keep
/// the payload small: ActivityKit caps content state at 4 KB.
struct LocalProxyLiveState: Codable, Hashable {
    var wireGuard: Bool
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
    /// Server start time. The timer counts from here, not from when the
    /// activity was created, so replacing the activity (8-hour cap) does not
    /// reset it. Optional so older payloads still decode.
    var runningSince: Date?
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
    /// Compact, locale-independent units. ByteCountFormatter spells out
    /// "바이트" below 1 KB, which overflows the Lock Screen row.
    static func rate(_ bytesPerSecond: Double) -> String {
        compact(max(0, bytesPerSecond)) + "/s"
    }
    static func bytes(_ value: Int64) -> String {
        compact(Double(max(0, value)))
    }
    static func compact(_ value: Double) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var v = value
        var i = 0
        while v >= 1000 && i < units.count - 1 { v /= 1024; i += 1 }
        if i == 0 { return "\(Int(v.rounded())) B" }
        return String(format: v < 100 ? "%.1f" : "%.0f", v) + " " + units[i]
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

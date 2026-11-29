import ActivityKit
import SwiftUI
import WidgetKit

@main
struct LocalProxyWidgetBundle: WidgetBundle {
    var body: some Widget {
        LocalProxyLiveActivity()
    }
}

struct LocalProxyLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: LocalProxyActivityAttributes.self) { context in
            LockScreenView(attributes: context.attributes, state: context.state)
                .padding(16)
                .activityBackgroundTint(Color(.systemBackground).opacity(0.85))
                .activitySystemActionForegroundColor(.primary)
        } dynamicIsland: { context in
            let state = context.state
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label {
                        Text(state.wireGuard ? "\(state.activePeers)/\(state.totalPeers)" : "꺼짐")
                    } icon: {
                        Image(systemName: "point.3.connected.trianglepath.dotted")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(state.wireGuard ? .green : .secondary)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    EgressBadge(state: state)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        RateView(symbol: "arrow.up", value: state.uploadRate)
                        Spacer()
                        RateView(symbol: "arrow.down", value: state.downloadRate)
                        Spacer()
                        Text(timerInterval: context.attributes.startedAt...Date.distantFuture, countsDown: false)
                            .monospacedDigit()
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: 64, alignment: .trailing)
                    }
                }
            } compactLeading: {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .foregroundStyle(state.activePeers > 0 ? .green : .secondary)
            } compactTrailing: {
                Text(LiveActivityFormat.rate(state.uploadRate + state.downloadRate))
                    .monospacedDigit()
                    .font(.caption2)
                    .frame(maxWidth: 64)
            } minimal: {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .foregroundStyle(state.activePeers > 0 ? .green : .secondary)
            }
        }
    }
}

private struct LockScreenView: View {
    let attributes: LocalProxyActivityAttributes
    let state: LocalProxyActivityAttributes.ContentState

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Label("LocalProxy", systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.headline)
                Spacer()
                Text(timerInterval: attributes.startedAt...Date.distantFuture, countsDown: false)
                    .monospacedDigit()
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
                    .frame(maxWidth: 90, alignment: .trailing)
            }
            HStack(spacing: 8) {
                ServerChip(title: "WireGuard", on: state.wireGuard,
                           detail: state.wireGuard ? "\(state.activePeers)/\(state.totalPeers) 연결" : nil)
                if state.socks { ServerChip(title: "SOCKS5", on: true, detail: nil) }
                Spacer(minLength: 0)
                EgressBadge(state: state)
            }
            HStack {
                RateView(symbol: "arrow.up", value: state.uploadRate)
                Spacer()
                RateView(symbol: "arrow.down", value: state.downloadRate)
                Spacer()
                Text("↑ \(LiveActivityFormat.bytes(state.uploaded)) · ↓ \(LiveActivityFormat.bytes(state.downloaded))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            Text("\(LiveActivityFormat.modeName(attributes.mode)) · 활성 연결 \(state.connections)개")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}

private struct ServerChip: View {
    let title: String
    let on: Bool
    let detail: String?

    var body: some View {
        HStack(spacing: 4) {
            Circle().fill(on ? Color.green : Color.gray).frame(width: 7, height: 7)
            Text(detail.map { "\(title) \($0)" } ?? title)
        }
        .font(.caption.weight(.medium))
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(.quaternary, in: Capsule())
    }
}

private struct EgressBadge: View {
    let state: LocalProxyActivityAttributes.ContentState

    var body: some View {
        if state.cellularOnly {
            let ok = state.cellularAvailable ?? false
            Label(ok ? "셀룰러" : "셀룰러 없음", systemImage: ok ? "antenna.radiowaves.left.and.right" : "antenna.radiowaves.left.and.right.slash")
                .font(.caption.weight(.semibold))
                .foregroundStyle(ok ? Color.primary : Color.orange)
        } else {
            Label("자동", systemImage: "arrow.triangle.branch")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
        }
    }
}

private struct RateView: View {
    let symbol: String
    let value: Double

    var body: some View {
        Label(LiveActivityFormat.rate(value), systemImage: symbol)
            .font(.subheadline.weight(.semibold))
            .monospacedDigit()
            .lineLimit(1)
    }
}

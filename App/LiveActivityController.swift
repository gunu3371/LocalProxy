import ActivityKit
import Foundation
import os

private let log = Logger(subsystem: "local.localproxy", category: "LiveActivity")

/// Owns the single LocalProxy Live Activity. The model calls `sync` on every
/// status sample (~2 s); updates are coalesced so ActivityKit's background
/// update budget is not exhausted and the radio is not woken needlessly.
@MainActor
final class LiveActivityController {
    /// Minimum spacing between content updates while only rates change.
    private let minimumInterval: TimeInterval = 5
    private var lastUpdate = Date.distantPast
    private var lastState: LocalProxyLiveState?
    private var pending: Task<Void, Never>?

    var isSupported: Bool {
        guard #available(iOS 16.2, *) else { return false }
        return ActivityAuthorizationInfo().areActivitiesEnabled
    }

    /// End activities left behind by a previous process (crash, force quit)
    /// unless the server is already known to be running.
    func reconcile(running: Bool) {
        if !running { endAll() }
    }

    private var lastGate: (Bool, Bool)?
    func sync(enabled: Bool, running: Bool, mode: Int, state: LocalProxyLiveState) {
        if lastGate.map({ $0 != (enabled, running) }) ?? true {
            lastGate = (enabled, running)
            log.notice("sync enabled=\(enabled, privacy: .public) running=\(running, privacy: .public)")
        }
        guard #available(iOS 16.2, *) else { return }
        guard enabled, running else {
            if !Activity<LocalProxyActivityAttributes>.activities.isEmpty { endAll() }
            return
        }
        guard ActivityAuthorizationInfo().areActivitiesEnabled else {
            log.notice("Live Activities disabled by the user or system")
            return
        }

        let activities = Activity<LocalProxyActivityAttributes>.activities
        if let current = activities.first(where: { $0.activityState == .active || $0.activityState == .stale }) {
            // A mode switch restarts the server; restart the activity so the
            // static attributes stay accurate.
            if current.attributes.mode != mode {
                endAll()
                start(mode: mode, state: state)
                return
            }
            update(current, state: state)
        } else {
            start(mode: mode, state: state)
        }
    }

    func endAll() {
        guard #available(iOS 16.2, *) else { return }
        pending?.cancel(); pending = nil
        lastState = nil
        lastUpdate = .distantPast
        for activity in Activity<LocalProxyActivityAttributes>.activities {
            Task { await activity.end(nil, dismissalPolicy: .immediate) }
        }
    }

    @available(iOS 16.2, *)
    private func start(mode: Int, state: LocalProxyLiveState) {
        let attributes = LocalProxyActivityAttributes(startedAt: Date(), mode: mode)
        do {
            let activity = try Activity.request(attributes: attributes, content: content(state), pushType: nil)
            log.notice("Live Activity started: \(activity.id, privacy: .public)")
            lastState = state
            lastUpdate = Date()
        } catch {
            log.error("Live Activity start failed: \(String(describing: error), privacy: .public)")
        }
    }

    @available(iOS 16.2, *)
    private func update(_ activity: Activity<LocalProxyActivityAttributes>, state: LocalProxyLiveState) {
        let now = Date()
        // Identical content still gets a periodic refresh to push staleDate out.
        guard state != lastState || now.timeIntervalSince(lastUpdate) >= 30 else { return }
        // Server/peer/egress changes go out immediately; rate-only changes are
        // throttled.
        let structural = lastState.map { !Self.sameStructure($0, state) } ?? true
        if !structural && now.timeIntervalSince(lastUpdate) < minimumInterval { return }
        lastState = state
        lastUpdate = now
        pending?.cancel()
        let content = content(state)
        pending = Task { await activity.update(content) }
    }

    @available(iOS 16.2, *)
    private func content(_ state: LocalProxyLiveState) -> ActivityContent<LocalProxyLiveState> {
        // Mark stale if the app stops refreshing (suspended, extension mode with
        // the app closed) so the lock screen does not show frozen rates as live.
        ActivityContent(state: state, staleDate: Date().addingTimeInterval(60))
    }

    private static func sameStructure(_ a: LocalProxyLiveState, _ b: LocalProxyLiveState) -> Bool {
        a.wireGuard == b.wireGuard && a.socks == b.socks && a.activePeers == b.activePeers &&
            a.totalPeers == b.totalPeers && a.cellularOnly == b.cellularOnly && a.cellularAvailable == b.cellularAvailable
    }
}

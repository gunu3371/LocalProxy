import ActivityKit
import Foundation
import os
import UIKit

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
    /// The activity this process started or adopted.
    private var currentID: String?
    private var ending = Set<String>()
    /// System-ended activities already asked to leave the Lock Screen.
    private var dismissed = Set<String>()
    /// `Activity.request` throws while the app is in the background; wait
    /// before retrying instead of failing on every 2 s sample.
    private var nextStartAttempt = Date.distantPast
    /// iOS ends a Live Activity after 8 hours but leaves its last content on
    /// the Lock Screen for up to 4 more, so a frozen copy sits next to the
    /// replacement. Rotate before the cap while the app can start a new one.
    private let rotateAfter: TimeInterval = 7.5 * 3600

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
            if currentID != nil || !Activity<LocalProxyActivityAttributes>.activities.isEmpty { endAll() }
            return
        }
        guard ActivityAuthorizationInfo().areActivitiesEnabled else {
            log.notice("Live Activities disabled by the user or system")
            return
        }

        // Ending is asynchronous, so an activity being torn down can still
        // report .active. Track the one this process owns by id and end every
        // other live activity; otherwise a restart or relaunch shows two.
        let all = Activity<LocalProxyActivityAttributes>.activities
        dismissEnded(all)
        let live = all.filter {
            ($0.activityState == .active || $0.activityState == .stale) && !ending.contains($0.id)
        }
        var current = live.first { $0.id == currentID }
        if current == nil, currentID == nil, let adopt = live.first(where: { $0.attributes.mode == mode }) {
            current = adopt
            currentID = adopt.id
        }
        for activity in live where activity.id != current?.id { end(activity) }
        let foreground = UIApplication.shared.applicationState == .active
        if let current, current.attributes.mode == mode,
           !(foreground && Date().timeIntervalSince(current.attributes.startedAt) >= rotateAfter) {
            update(current, state: state)
        } else {
            // A mode switch restarts the server; restart the activity so the
            // static attributes stay accurate. Near the 8-hour cap, replace it
            // while in the foreground (starting is refused in the background).
            guard Date() >= nextStartAttempt else { return }
            if let current { end(current) }
            start(mode: mode, state: state)
        }
    }

    func endAll() {
        guard #available(iOS 16.2, *) else { return }
        pending?.cancel(); pending = nil
        lastState = nil
        lastUpdate = .distantPast
        currentID = nil
        nextStartAttempt = .distantPast
        for activity in Activity<LocalProxyActivityAttributes>.activities { end(activity) }
    }

    /// Remove activities the system ended (8-hour limit) from the Lock Screen
    /// so they do not linger beside the live one with frozen numbers.
    @available(iOS 16.2, *)
    private func dismissEnded(_ activities: [Activity<LocalProxyActivityAttributes>]) {
        for activity in activities where activity.activityState == .ended && !dismissed.contains(activity.id) {
            dismissed.insert(activity.id)
            if activity.id == currentID { currentID = nil }
            log.notice("Dismissing ended Live Activity \(activity.id, privacy: .public)")
            Task { await activity.end(nil, dismissalPolicy: .immediate) }
        }
    }

    @available(iOS 16.2, *)
    private func end(_ activity: Activity<LocalProxyActivityAttributes>) {
        if activity.id == currentID { currentID = nil }
        guard ending.insert(activity.id).inserted else { return }
        Task { @MainActor in
            await activity.end(nil, dismissalPolicy: .immediate)
            ending.remove(activity.id)
        }
    }

    @available(iOS 16.2, *)
    private func start(mode: Int, state: LocalProxyLiveState) {
        let attributes = LocalProxyActivityAttributes(startedAt: Date(), mode: mode)
        // Set the backoff before the request: a sync that re-enters while
        // the request is in flight must not issue a second one.
        nextStartAttempt = Date().addingTimeInterval(30)
        do {
            let activity = try Activity.request(attributes: attributes, content: content(state), pushType: nil)
            log.notice("Live Activity started: \(activity.id, privacy: .public)")
            currentID = activity.id
            lastState = state
            lastUpdate = Date()
            nextStartAttempt = .distantPast
        } catch {
            nextStartAttempt = Date().addingTimeInterval(30)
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
        a.wireGuard == b.wireGuard && a.activePeers == b.activePeers &&
            a.totalPeers == b.totalPeers && a.cellularOnly == b.cellularOnly && a.cellularAvailable == b.cellularAvailable
    }
}

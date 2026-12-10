import AppIntents

@available(iOS 16.0, *)
struct StartServerIntent: AppIntent {
    static var title: LocalizedStringResource = "LocalProxy 서버 시작"
    static var openAppWhenRun: Bool = true

    @MainActor
    func perform() async throws -> some IntentResult {
        try await ServerModel.shared.startServer()
        return .result()
    }
}

@available(iOS 16.0, *)
struct StopServerIntent: AppIntent {
    static var title: LocalizedStringResource = "LocalProxy 서버 중지"
    static var openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult {
        try await ServerModel.shared.stopServer()
        return .result()
    }
}

@available(iOS 16.0, *)
struct ServerStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "LocalProxy 서버 상태"

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let status = await ServerModel.shared.serverStatus()
        return .result(value: status, dialog: "\(status)")
    }
}

@available(iOS 16.0, *)
struct LocalProxyShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: StartServerIntent(), phrases: ["\(.applicationName) 서버 시작"],
                    shortTitle: "서버 시작", systemImageName: "play")
        AppShortcut(intent: StopServerIntent(), phrases: ["\(.applicationName) 서버 중지"],
                    shortTitle: "서버 중지", systemImageName: "stop")
        AppShortcut(intent: ServerStatusIntent(), phrases: ["\(.applicationName) 서버 상태"],
                    shortTitle: "서버 상태", systemImageName: "server.rack")
    }
}

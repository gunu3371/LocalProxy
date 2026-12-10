import SwiftUI
import UniformTypeIdentifiers
import UIKit

struct ContentView: View {
    @EnvironmentObject var model: ServerModel
    @State private var selection = 0
    init() {
        #if DEBUG
        let args = ProcessInfo.processInfo.arguments
        _selection = State(initialValue: args.contains("--show-wireguard") ? 1 : 0)
        #endif
    }
    var body: some View {
        TabView(selection: $selection) {
            NavigationStack { ServerOverviewView() }
                .tabItem { Label("서버", systemImage: "server.rack") }.tag(0)
            NavigationStack { WireGuardClientsView() }
                .tabItem { Label("WireGuard", systemImage: "shield.lefthalf.filled") }.tag(1)
            NavigationStack { DNSStatusView() }
                .tabItem { Label("DNS", systemImage: "globe") }.tag(2)
        }
        .alert("확인이 필요합니다", isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } })) {
            Button("확인") { model.message = nil }
        } message: { Text(model.message ?? "") }
    }
}

struct ServerOverviewView: View {
    @EnvironmentObject var model: ServerModel
    var body: some View {
        Form {
            Section {
                Label(model.busy ? "상태 변경 중…" : model.running ? "서버 실행 중" : "서버 중지됨", systemImage: model.running ? "network" : "pause.circle")
                    .font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Button(action: model.toggle) {
                    Text(model.running ? "서버 중지" : "서버 시작").frame(maxWidth: .infinity, minHeight: 44)
                }.buttonStyle(.borderedProminent).disabled(model.busy)
            } footer: { Text("같은 공유기 Wi‑Fi, 개인용 핫스팟 또는 USB 테더링으로 기기를 연결하세요.") }
            Section {
                Picker("인터넷 출구", selection: $model.cellularOnly) {
                    Text("자동").tag(false)
                    Text("셀룰러 전용").tag(true)
                }.disabled(model.running || model.busy)
                if model.cellularOnly {
                    LabeledContent("셀룰러 경로", value: model.cellularPathStatus)
                }
                Toggle("다운로드 지연 완화 · 실험", isOn: $model.ingressQoS)
                    .disabled(model.running || model.busy)
            } footer: {
                Text((model.running || model.busy ? "출구와 지연 완화를 변경하려면 서버를 중지하세요." : model.cellularOnly ? "외부 TCP·UDP 연결과 WireGuard IPv4 ping에 셀룰러를 사용합니다. 셀룰러를 사용할 수 없으면 요청이 실패하며, 공유기 내부 목적지에 접근하지 못할 수 있습니다." : "iOS가 외부 연결에 사용할 네트워크를 선택합니다.") + " 지연 완화는 대용량 다운로드 속도를 낮춰 혼잡한 회선의 응답성을 높입니다. 속도가 느리면 끄세요.")
            }
            Section("실행 방식") {
                Picker("백그라운드", selection: $model.mode) {
                    Text("화면 유지 · 기준 테스트").tag(0)
                    Text("위치 기반 · 실험").tag(1)
                    #if !LP_DIRECT
                    Text("Network Extension · 실험").tag(2)
                    #endif
                }.disabled(model.running || model.busy)
                if model.mode == 1 { Text(model.locationStatus).foregroundStyle(.secondary) }
                Text(model.mode == 2 ? "VPN 권한과 Network Extension 서명이 필요합니다. 이 모드는 서버 실행 가능성을 검증하며 iPhone 전체 트래픽을 터널로 보내지 않습니다." : model.mode == 1 ? "위치 업데이트를 실행 유지에 사용합니다. 좌표는 저장하거나 전송하지 않습니다. 정지·잠금 상태에서 지속 실행은 실기기 검증이 필요합니다." : "앱을 화면에 연 상태에서 기본 통신을 먼저 확인하세요.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Section {
                Toggle("잠금 화면 Live Activity", isOn: $model.liveActivityEnabled)
            } footer: {
                Text(model.liveActivityAvailable
                     ? "서버 실행 중 잠금 화면과 Dynamic Island에 WireGuard 연결 수, 속도, 출구 상태를 표시합니다. 앱이 실행 중일 때만 갱신되며, 갱신이 1분 넘게 멈추면 오래된 정보로 표시됩니다. iOS 정책상 최대 8시간 후 종료됩니다."
                     : "설정 → LocalProxy에서 실시간 현황을 허용하면 사용할 수 있습니다(iOS 16.2 이상).")
            }
            ServerProtectionSection()
            TrafficHistoryActions()
            ResourceUsageSection(store: model.resourceMetrics)
            Section("네트워크 주소") {
                if model.addresses.isEmpty { Text("연결 주소 없음 · 핫스팟 또는 USB 연결을 확인하세요.").foregroundStyle(.secondary) }
                ForEach(model.exportInterfaces) { Text($0.id).font(.body.monospaced()).textSelection(.enabled) }
            }
            Section {
                Toggle("디버그 모드", isOn: Binding(get: { model.debugMode }, set: model.setDebugMode))
                    .disabled(model.busy)
                if model.debugMode {
                    if model.debugAccessLinks.isEmpty {
                        Text(model.running ? "웹 진단 주소를 확인하는 중…" : "서버를 시작하면 웹 진단 주소가 표시됩니다.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.debugAccessLinks) { access in
                        Text(access.id).font(.subheadline).foregroundStyle(.secondary)
                        Link("웹 진단 열기", destination: access.url)
                        ShareLink("접속 링크 공유", item: access.url)
                    }
                }
            } header: { Text("웹 진단") } footer: {
                Text("서버 실행 중 TCP 8080에서 피어·핸드셰이크·활성 연결·상세 로그를 확인합니다. 같은 네트워크의 Mac에서 접속 링크를 여세요. HTTP 연결이며 링크를 가진 기기가 접속할 수 있으므로 신뢰하는 네트워크에서 사용하세요. 끄면 웹서버가 종료됩니다.")
            }
            DiagnosticLogsSection(store: model.logsMetrics)
        }
        .navigationTitle("LocalProxy")
        .toolbar { Button("새로고침", systemImage: "arrow.clockwise", action: model.refresh) }
    }
}

private struct ServerProtectionSection: View {
    @EnvironmentObject var model: ServerModel
    @State private var limit = ""
    @State private var megabytesPerUnit = 1

    var body: some View {
        Section {
            LabeledContent("세션 데이터 한도", value: model.dataCapMB == 0 ? "무제한" : "\(model.dataCapMB) MB")
            TextField("데이터 한도", text: $limit).keyboardType(.numberPad)
            Picker("데이터 한도 단위", selection: $megabytesPerUnit) {
                Text("MB").tag(1)
                Text("GB").tag(1_000)
            }
            Button("데이터 한도 저장") { model.saveDataCap(limit, megabytesPerUnit: megabytesPerUnit) }
                .disabled(model.busy)
            Picker("저배터리 자동 중지", selection: $model.batteryStopPercent) {
                Text("끄기").tag(0)
                ForEach([20, 15, 10], id: \.self) { Text("\($0)%").tag($0) }
            }
            Toggle("상태 알림", isOn: Binding(get: { model.notificationsEnabled }, set: model.setNotificationsEnabled))
        } header: { Text("자동 중지 및 알림") } footer: {
            Text("데이터 한도는 현재 서버 세션의 WireGuard 송수신량에 적용됩니다. 0은 무제한입니다. 저배터리 자동 중지는 앱이 상태를 확인할 수 있을 때 동작합니다.")
        }
        .onAppear {
            megabytesPerUnit = model.dataCapMB > 0 && model.dataCapMB.isMultiple(of: 1_000) ? 1_000 : 1
            limit = String(model.dataCapMB / megabytesPerUnit)
        }
    }
}

private struct TrafficHistoryActions: View {
    @EnvironmentObject var model: ServerModel
    var clientKey: String? = nil
    @State private var confirming = false
    @State private var pruning = false
    @State private var exporting = false
    @State private var exportType: UTType = .json
    @State private var document: ConfigurationDocument?
    private var records: [TrafficHistoryRecord] {
        guard let clientKey else { return model.trafficHistory }
        return model.trafficHistory.filter { $0.clientKey == clientKey }
    }

    var body: some View {
        Section("트래픽 기록 관리") {
            Menu("트래픽 기록 내보내기", systemImage: "square.and.arrow.up") {
                Button("CSV") { export(.commaSeparatedText) }
                Button("JSON") { export(.json) }
            }
            .disabled(records.isEmpty)
            if clientKey == nil {
                Button("삭제된 클라이언트 기록 정리", role: .destructive) { pruning = true; confirming = true }
                    .disabled(model.busy)
            }
            Button(clientKey == nil ? "전체 트래픽 기록 삭제" : "클라이언트 트래픽 기록 삭제", role: .destructive) {
                pruning = false
                confirming = true
            }.disabled(model.busy)
        }
        .confirmationDialog(pruning ? "삭제된 클라이언트의 기록을 정리할까요?" : "트래픽 기록을 삭제할까요?",
                            isPresented: $confirming, titleVisibility: .visible) {
            Button("삭제", role: .destructive) {
                if pruning { model.pruneTraffic() }
                else { model.clearTraffic(clientKey: clientKey ?? "") }
            }
        } message: {
            Text("중지된 Network Extension의 기록에는 다음 연결 때 적용됩니다.")
        }
        .fileExporter(isPresented: $exporting, document: document, contentType: exportType,
                      defaultFilename: "LocalProxy-traffic") { result in
            if case .failure(let error) = result { model.message = error.localizedDescription }
        }
    }

    private func export(_ type: UTType) {
        do {
            let text: String
            if type == .json {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                text = String(decoding: try encoder.encode(records), as: UTF8.self)
            } else {
                text = TrafficHistoryRecord.csv(records)
            }
            exportType = type
            document = ConfigurationDocument(text: text)
            exporting = true
        } catch { model.message = error.localizedDescription }
    }
}

struct ConfigurationDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data, .commaSeparatedText, .json] }
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws { text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: Data(text.utf8)) }
}


struct WireGuardClientsView: View {
    @EnvironmentObject var model: ServerModel
    @State private var adding = false
    @State private var name = ""
    @State private var port = ""
    @State private var clientDNS = ""
    var body: some View {
        List {
            Section {
                Picker("MTU", selection: $model.wireGuardMTU) {
                    Text("1280 · 기본값").tag(1280)
                    Text("1380").tag(1380)
                    Text("1420").tag(1420)
                }.disabled(model.running || model.busy)
                TextField("WireGuard 포트", text: $port).keyboardType(.numberPad)
                    .disabled(model.running || model.busy)
                if port != String(model.wireGuardPort) {
                    Button("포트 저장") { if model.saveWireGuardPort(port) { port = String(model.wireGuardPort) } }
                        .disabled(model.running || model.busy)
                }
                TextField("클라이언트 DNS", text: $clientDNS)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                if clientDNS != model.clientDNS {
                    Button("클라이언트 DNS 저장") { if model.saveClientDNS(clientDNS) { clientDNS = model.clientDNS } }
                }
                Toggle("LAN 우회", isOn: $model.excludeLANFromTunnel)
                Picker("Keepalive", selection: $model.persistentKeepalive) {
                    Text("25초 · 기본값").tag(25)
                    Text("끄기 · 배터리 절약").tag(0)
                }
            } header: { Text("터널 설정") } footer: {
                Text("포트와 MTU는 서버를 중지한 뒤 변경하세요. LAN 우회를 켜면 클라이언트가 로컬 공유기와 기기에 직접 접속할 수 있습니다. 적용하려면 클라이언트 설정을 다시 가져오세요.")
            }
            Section {
                if model.clients.isEmpty { Text("등록된 클라이언트가 없습니다. + 버튼으로 추가하세요.").foregroundStyle(.secondary) }
                ForEach(model.clients) { client in
                    NavigationLink { WireGuardClientDetailView(clientID: client.id) } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Label(client.name, systemImage: client.bypassQoS ? "wifi.router" : "laptopcomputer").font(.headline)
                            let total = model.trafficTotals(for: client)
                            Text("\(client.ipv4) · \(client.enabled ? "사용" : "사용 안 함")\(client.bypassQoS ? " · 라우터(분배 끔)" : "")").font(.subheadline).foregroundStyle(.secondary)
                            Text("총 " + trafficBytes(total.uploaded + total.downloaded) + " · ↑ " + trafficBytes(total.uploaded) + " · ↓ " + trafficBytes(total.downloaded))
                                .font(.caption).foregroundStyle(.secondary)
                            PeerSpeedText(store: model.wireGuardMetrics, clientID: client.id)
                        }.padding(.vertical, 4)
                    }
                }
            } header: { Text("클라이언트 \(model.clients.count)개") } footer: {
                Text("실행 중에 클라이언트를 변경하면 즉시 적용됩니다. 다른 클라이언트의 연결은 유지됩니다.")
            }
            Section { Button("클라이언트 추가", systemImage: "plus") { name = ""; adding = true }.disabled(model.busy || model.clients.count >= 253) }
        }
        .navigationTitle("WireGuard")
        .toolbar { Button("클라이언트 추가", systemImage: "plus") { name = ""; adding = true }.disabled(model.busy || model.clients.count >= 253) }
        .sheet(isPresented: $adding) {
            NavigationStack {
                Form {
                    TextField("이름 · 예: MacBook", text: $name)
                    Text("클라이언트 키와 사용하지 않는 터널 주소를 자동 생성합니다.").foregroundStyle(.secondary)
                }.navigationTitle("클라이언트 추가").navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("취소") { adding = false } }
                        ToolbarItem(placement: .confirmationAction) { Button("추가") { let count = model.clients.count; model.addClient(name: name); if model.clients.count > count { adding = false } }.disabled(model.busy) }
                    }
            }
        }
        .onAppear {
            port = String(model.wireGuardPort)
            clientDNS = model.clientDNS
            model.refresh()
        }
    }
}

struct WireGuardClientDetailView: View {
    @EnvironmentObject var model: ServerModel
    let clientID: UUID
    @Environment(\.dismiss) private var dismiss
    @State private var exporting = false
    @State private var editedName = ""
    @State private var deleting = false
    @State private var showingQR = false
    @State private var copied = false
    private var configuration: String { model.clientConfig(for: clientID) }
    private var client: WireGuardClient? { model.clients.first { $0.id == clientID } }
    var body: some View {
        Form {
            PeerStatusDetailSection(store: model.wireGuardMetrics, client: client, clientID: clientID, wireGuardRunning: model.wireGuardRunning)
            Section("트래픽") {
                if let client {
                    let total = model.trafficTotals(for: client)
                    LabeledContent("누적 총 사용량", value: trafficBytes(total.uploaded + total.downloaded))
                    NavigationLink("트래픽 히스토리") { ClientTrafficHistoryView(clientID: clientID) }
                }
            }
            Section {
                LabeledContent("IPv4", value: "\(client?.ipv4 ?? "")/32")
                LabeledContent("IPv6", value: "\(client?.ipv6 ?? "")/128")
                Text("공개키").foregroundStyle(.secondary)
                Text(client?.keys.public ?? "키를 불러올 수 없습니다.").font(.footnote.monospaced()).textSelection(.enabled)
            } header: { Text("등록 정보") }
            if client != nil {
                Section {
                    TextField("클라이언트 이름", text: $editedName)
                    Button("이름 저장") { model.editClient(id: clientID, name: editedName) }
                    Toggle("사용", isOn: Binding(get: { client?.enabled ?? false }, set: { model.editClient(id: clientID, enabled: $0) }))
                    Toggle("사전 공유 키 (PSK)", isOn: Binding(get: { client?.presharedKey != nil }, set: {
                        model.editClient(id: clientID, pskEnabled: $0)
                    }))
                    Toggle("QoS·큐 분배 끄기 (라우터용)", isOn: Binding(get: { client?.bypassQoS ?? false }, set: {
                        model.editClient(id: clientID, bypassQoS: $0)
                    }))
                    Button("클라이언트 삭제", role: .destructive) { deleting = true }
                } header: { Text("관리") } footer: {
                    Text("이 클라이언트의 변경 사항은 즉시 적용됩니다. 라우터용 옵션을 켜면 이 피어는 큐 분배와 다운로드 페이싱을 건너뜁니다. PSK를 변경하면 클라이언트 설정을 다시 가져오세요.")
                }
                .disabled(model.busy)
                Section {
                    ExportInterfacePicker()
                    if configuration.isEmpty {
                        Text("사용 가능한 인터페이스를 선택하거나 주소를 직접 입력하세요.").foregroundStyle(.secondary)
                    } else {
                        Button("QR 코드로 클라이언트 추가", systemImage: "qrcode") { showingQR = true }
                        NavigationLink("설정 보기") {
                            ScrollView { Text(configuration).font(.body.monospaced()).textSelection(.enabled).padding() }
                                .navigationTitle("WireGuard 설정").navigationBarTitleDisplayMode(.inline)
                        }
                        Button(copied ? "복사됨" : "설정 복사", systemImage: copied ? "checkmark" : "doc.on.doc") {
                            UIPasteboard.general.string = configuration
                            copied = true
                        }
                        ShareLink("설정 공유", item: configuration)
                        Button(".conf 내보내기") { exporting = true }
                    }
                } header: { Text("클라이언트 설정") } footer: {
                    Text("설정에 개인키가 포함됩니다. 신뢰하는 기기에만 공유하세요.")
                }
            }
        }
        .sheet(isPresented: $showingQR) { WireGuardQRCodeView(clientID: clientID) }
        .navigationTitle(client?.name ?? "클라이언트")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            model.selectedClientID = clientID
            model.updateClientConfig()
            editedName = client?.name ?? ""
            model.refreshHistory()
        }
        .task(id: copied) {
            guard copied else { return }
            do { try await Task.sleep(nanoseconds: 1_500_000_000); copied = false }
            catch { }
        }
        .onChange(of: model.busy) { busy in
            if !busy && client == nil { dismiss() }
        }
        .confirmationDialog("이 클라이언트를 삭제할까요?", isPresented: $deleting, titleVisibility: .visible) {
            Button("삭제", role: .destructive) { model.editClient(id: clientID, remove: true); if !model.busy && client == nil { dismiss() } }
        } message: { Text("클라이언트의 접속 권한을 즉시 제거합니다. 누적 기록은 서버 탭에서 정리할 수 있습니다.") }
        .toolbar { Button("새로고침", systemImage: "arrow.clockwise", action: model.refreshHistory) }
        .fileExporter(isPresented: $exporting, document: client.map { _ in ConfigurationDocument(text: configuration) }, contentType: .data, defaultFilename: "LocalProxy-\(client?.slot ?? 0).conf") { result in
            if case .failure(let error) = result { model.message = error.localizedDescription }
        }
    }
}


struct ExportInterfacePicker: View {
    @EnvironmentObject var model: ServerModel
    var body: some View {
        Picker("설정의 접속 인터페이스", selection: $model.selectedExportInterface) {
            Text("자동 · bridge 우선").tag("auto")
            ForEach(model.exportInterfaces) { item in Text(item.id).tag(item.id) }
            if !["auto", "manual"].contains(model.selectedExportInterface), !model.exportInterfaces.contains(where: { $0.id == model.selectedExportInterface }) {
                Text("선택한 인터페이스 없음").tag(model.selectedExportInterface)
            }
            Text("직접 입력").tag("manual")
        }
        if model.selectedExportInterface == "manual" {
            TextField("iPhone의 접속 주소", text: $model.endpoint).textInputAutocapitalization(.never).autocorrectionDisabled()
        } else {
            LabeledContent("내보낼 Endpoint", value: model.exportEndpoint.isEmpty ? "접속 주소 없음" : "\(model.exportEndpoint):\(model.wireGuardPort)")
        }
        Text("클라이언트 설정의 Endpoint만 변경합니다. 서버의 수신·외부 연결 경로는 바뀌지 않습니다.").font(.footnote).foregroundStyle(.secondary)
            .onChange(of: model.exportEndpoint) { _ in model.updateClientConfig() }
    }
}


struct WireGuardQRCodeView: View {
    @EnvironmentObject var model: ServerModel
    @Environment(\.dismiss) private var dismiss
    let clientID: UUID
    @State private var qr: (configuration: String, image: CGImage)?
    private var configuration: String { model.clientConfig(for: clientID) }
    private var client: WireGuardClient? { model.clients.first { $0.id == clientID } }
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text(client?.name ?? "클라이언트").font(.title2.weight(.semibold))
                    Text("다른 기기의 WireGuard 앱에서 + → QR 코드로 생성을 선택하고 스캔하세요.")
                    if let qr, qr.configuration == configuration {
                        Image(decorative: qr.image, scale: 1)
                            .interpolation(.none).resizable().scaledToFit()
                            .padding(20).background(.white)
                            .frame(maxWidth: 360).frame(maxWidth: .infinity)
                            .accessibilityLabel("WireGuard 클라이언트 설정 QR 코드")
                    } else {
                        Label(model.exportEndpoint.isEmpty ? "접속 주소가 없습니다. 인터페이스를 확인하세요." : "QR을 생성할 수 없습니다. .conf 파일 내보내기를 이용하세요.", systemImage: "exclamationmark.triangle")
                    }
                    if let client, !client.enabled { Text("사용 안 함 상태입니다. 접속하려면 이 클라이언트를 활성화하세요.").foregroundStyle(.secondary) }
                    Label("QR에는 클라이언트 개인키가 포함됩니다. 신뢰하는 기기에서만 스캔하고 공개적으로 공유하지 마세요.", systemImage: "key")
                        .font(.footnote).foregroundStyle(.secondary)
                    ExportInterfacePicker()
                    Text("기기마다 별도의 클라이언트를 생성하세요. 같은 QR을 여러 기기에서 재사용하면 접속이 충돌할 수 있습니다.")
                        .font(.footnote).foregroundStyle(.secondary)
                }.padding()
            }
            .navigationTitle("QR로 클라이언트 추가")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("완료") { dismiss() } }
            .onAppear { model.selectedClientID = clientID; model.updateClientConfig() }
            .task(id: configuration) {
                if !configuration.isEmpty, let image = WireGuardQR.image(configuration: configuration) {
                    qr = (configuration, image)
                } else {
                    qr = nil
                }
            }
        }
    }
}

private func trafficBytes(_ value: Int64) -> String { ByteCountFormatter.string(fromByteCount: value, countStyle: .binary) }
private func trafficSpeed(_ value: Double) -> String {
    let safe = value.isFinite ? min(max(0, value), 9e15) : 0
    return trafficBytes(Int64(safe)) + "/s"
}

struct ClientTrafficHistoryView: View {
    @EnvironmentObject var model: ServerModel
    let clientID: UUID
    @State private var search = ""
    private var client: WireGuardClient? { model.clients.first { $0.id == clientID } }
    private var records: [TrafficHistoryRecord] {
        guard let client else { return [] }
        return model.traffic(for: client).filter { search.isEmpty || $0.host.localizedCaseInsensitiveContains(search) }
    }
    var body: some View {
        List {
            if let client {
                Section("\(client.name) · 누적 사용량") {
                    let totals = model.trafficTotals(for: client)
                    LabeledContent("총 트래픽", value: trafficBytes(totals.uploaded + totals.downloaded))
                    LabeledContent("업로드", value: trafficBytes(totals.uploaded))
                    LabeledContent("다운로드", value: trafficBytes(totals.downloaded))
                }
                TrafficHistoryActions(clientKey: client.keys.public)
                ClientRealtimeSpeedSection(store: model.wireGuardMetrics, clientID: client.id)
                Section {
                    if records.isEmpty { Text(search.isEmpty ? "아직 기록된 트래픽이 없습니다." : "검색 결과가 없습니다.").foregroundStyle(.secondary) }
                    ForEach(records) { record in
                        NavigationLink {
                            Form {
                                Section("목적지") { Text(record.host).font(.body.monospaced()).textSelection(.enabled) }
                                Section("누적 사용량") {
                                    LabeledContent("합계", value: trafficBytes(record.total))
                                    LabeledContent("업로드", value: trafficBytes(record.uploaded))
                                    LabeledContent("다운로드", value: trafficBytes(record.downloaded))
                                }
                                Section("접속 기록") {
                                    LabeledContent("최초 접속", value: Date(timeIntervalSince1970: Double(record.firstSeen)).formatted())
                                    LabeledContent("최근 통신", value: Date(timeIntervalSince1970: Double(record.lastSeen)).formatted())
                                }
                            }.navigationTitle("접속 목적지").navigationBarTitleDisplayMode(.inline)
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(record.host).font(.body.monospaced())
                                Text("합계 " + trafficBytes(record.total) + " · ↑ " + trafficBytes(record.uploaded) + " · ↓ " + trafficBytes(record.downloaded))
                                    .font(.caption).foregroundStyle(.secondary)
                            }.padding(.vertical, 4)
                        }
                    }
                } header: { Text("접속 호스트별 · 사용량순") } footer: {
                    Text("실제 중계한 TCP·UDP 데이터만 집계합니다. 누적 값은 변경이 있으면 실행 중 최대 5초에 한 번 갱신합니다. 터널 암호화 헤더·재전송량은 제외하므로 WireGuard 세션 바이트와 다를 수 있습니다. DNS 전달을 켜면 조회된 도메인으로 표시되며, 그 외 연결은 목적지 IP로 표시됩니다. 기록은 약 5초마다 저장되며 강제 종료 시 마지막 저장 이후 값은 유실될 수 있습니다.")
                }
                ClientActiveConnectionsSection(store: model.wireGuardMetrics, ipv4: client.ipv4, ipv6: client.ipv6)
            } else { Text("클라이언트를 찾을 수 없습니다.") }
        }
        .navigationTitle("트래픽 히스토리")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $search, prompt: "도메인 또는 IP 검색")
        .onAppear { model.refreshHistory() }
        .toolbar { Button("새로고침", systemImage: "arrow.clockwise", action: model.refreshHistory) }
    }
}

struct DNSStatusView: View {
    @EnvironmentObject var model: ServerModel
    @State private var endpoint = ""

    private let presets: [(name: String, httpsHost: String, tlsHost: String, address: String)] = [
        ("Cloudflare", "cloudflare-dns.com", "one.one.one.one", "1.1.1.1"),
        ("Google", "dns.google", "dns.google", "8.8.8.8"),
        ("Quad9", "dns.quad9.net", "dns.quad9.net", "9.9.9.9"),
        ("AdGuard", "dns.adguard-dns.com", "dns.adguard-dns.com", "94.140.14.14")
    ]

    private func applyPreset(_ preset: (name: String, httpsHost: String, tlsHost: String, address: String)) {
        let mode = model.dnsForwardingMode
        switch mode {
        case .doh: endpoint = "https://\(preset.httpsHost)/dns-query"
        case .dot: endpoint = preset.tlsHost
        case .plain: endpoint = preset.address
        case .off: return
        }
        model.saveDNS(mode: mode, endpoint: endpoint)
    }

    var body: some View {
        Form {
            DNSLiveStatusSection(store: model.dnsMetrics, mode: model.dnsForwardingMode)
            DNSRecentQueriesSection(store: model.dnsMetrics)
            Section {
                NavigationLink("전체 쿼리 로그 보기") { DNSQueryLogView(store: model.dnsMetrics) }
                Button("DNS 캐시 비우기", systemImage: "trash", action: model.flushDNS)
                    .disabled(!model.wireGuardRunning || model.dnsForwardingMode == .off || model.busy)
            }

            Section {
                Picker("전달 방식", selection: Binding(get: { model.dnsForwardingMode }, set: { model.saveDNS(mode: $0) })) {
                    ForEach(DNSForwardingMode.allCases, id: \.self) { mode in
                        Text(mode.title).tag(mode)
                    }
                }.disabled(model.busy)
                if model.dnsForwardingMode != .off {
                    TextField(model.dnsForwardingMode == .doh ? "DoH URL" : "DNS 서버 주소", text: $endpoint, axis: .vertical)
                        .lineLimit(1...3)
                        .textContentType(.URL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(model.busy)
                    if endpoint != model.dnsEndpoint {
                        Button("DNS 서버 저장") { model.saveDNS(mode: model.dnsForwardingMode, endpoint: endpoint) }
                            .disabled(model.busy)
                    }
                    Menu("DNS 프리셋") {
                        ForEach(presets.indices, id: \.self) { index in
                            Button(presets[index].name) { applyPreset(presets[index]) }
                        }
                    }.disabled(model.busy)
                }
            } header: { Text("DNS 전달 설정") } footer: {
                Text("전달 방식과 서버 주소를 변경하면 실행 중인 WireGuard에 즉시 적용됩니다. 터널로 들어온 평문 DNS 질의를 선택한 서버로 전달합니다.")
            }

            if model.dnsForwardingMode != .off {
                Section("DNS 연결 테스트") {
                    TextField("테스트 도메인 (기본: google.com)", text: $model.dnsTestDomain)
                        .textContentType(.URL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(model.dnsTesting)
                    Button {
                        model.testDNS()
                    } label: {
                        HStack {
                            Label("DNS 연결 테스트", systemImage: "network")
                            Spacer()
                            if model.dnsTesting {
                                ProgressView()
                            }
                        }
                    }
                    .disabled(model.dnsTesting)
                    if let result = model.dnsTestResult {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Image(systemName: result.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                                    .foregroundStyle(result.ok ? .green : .red)
                                if result.ok {
                                    Text("응답 성공 · \(result.latencyMs)ms" + (result.rcode.map { " · \($0)" } ?? ""))
                                        .font(.subheadline.weight(.medium))
                                } else {
                                    Text("연결 실패" + (result.latencyMs > 0 ? " · \(result.latencyMs)ms" : ""))
                                        .font(.subheadline.weight(.medium))
                                }
                            }
                            if result.ok {
                                let addrs = result.addresses ?? []
                                Text(addrs.isEmpty ? "\(result.domain) · 응답 레코드 없음" : "\(result.domain) → \(addrs.prefix(4).joined(separator: ", "))")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            } else if let error = result.error, !error.isEmpty {
                                Text(error)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .navigationTitle("DNS")
        .onAppear { endpoint = model.dnsEndpoint; model.refresh() }
        .onChange(of: model.dnsForwardingMode) { _ in endpoint = model.dnsEndpoint }
        .onChange(of: model.dnsEndpoint) { endpoint = $0 }
        .toolbar { Button("새로고침", systemImage: "arrow.clockwise", action: model.refresh) }
    }
}

private struct ResourceUsageSection: View {
    @ObservedObject var store: ResourceMetricsStore
    var body: some View {
        Section {
            LabeledContent("CPU", value: store.cpuText)
            LabeledContent("메모리 · RSS", value: store.memoryText)
            LabeledContent("측정 대상", value: store.usageSource)
        } header: { Text("리소스 사용량") } footer: {
            Text("앱이 화면에 있고 서버가 실행 중일 때 1초 간격으로 갱신합니다. CPU는 코어 1개를 100%로 계산해 여러 코어 사용 시 100%를 넘을 수 있습니다. 메모리는 해당 프로세스의 상주 메모리이며 iPhone 전체 사용량이 아닙니다.")
        }
    }
}

private struct DiagnosticLogsSection: View {
    @ObservedObject var store: LogsMetricsStore
    var body: some View {
        Section("진단") {
            Text(store.logs).font(.caption.monospaced()).textSelection(.enabled)
            ShareLink("진단 로그 공유", item: store.logs)
        }
    }
}

private struct PeerSpeedText: View {
    @ObservedObject var store: WireGuardMetricsStore
    let clientID: UUID
    var body: some View {
        let peer = store.peerStatuses[clientID] ?? WireGuardPeerSnapshot()
        Text("↑ " + trafficSpeed(peer.receivedSpeed) + " · ↓ " + trafficSpeed(peer.sentSpeed))
            .font(.caption.monospaced()).foregroundStyle(.secondary)
    }
}

private struct PeerStatusDetailSection: View {
    @ObservedObject var store: WireGuardMetricsStore
    let client: WireGuardClient?
    let clientID: UUID
    let wireGuardRunning: Bool
    private var peer: WireGuardPeerSnapshot { store.peerStatuses[clientID] ?? WireGuardPeerSnapshot() }
    private var status: String {
        guard client?.enabled == true else { return "사용 안 함" }
        guard wireGuardRunning else { return "서버 중지됨" }
        guard let last = peer.lastHandshake else { return "핸드셰이크 대기" }
        return Date().timeIntervalSince(last) < 180 ? "최근 핸드셰이크 있음" : "최근 핸드셰이크 없음"
    }
    var body: some View {
        Section {
            Label(client?.name ?? "클라이언트", systemImage: "laptopcomputer").font(.headline)
            LabeledContent("상태", value: status)
            if let last = peer.lastHandshake {
                LabeledContent("마지막 핸드셰이크") { Text(last, style: .relative) }
                Text(last.formatted(date: .abbreviated, time: .standard)).font(.footnote).foregroundStyle(.secondary)
            } else { LabeledContent("마지막 핸드셰이크", value: "기록 없음") }
            LabeledContent("접속 Endpoint", value: peer.endpoint ?? "아직 확인되지 않음")
        } footer: { Text("WireGuard는 연결 상태를 상시 유지하지 않습니다. 최근 3분 내 핸드셰이크 여부를 표시하며 서버 재시작 시 통계가 초기화됩니다.") }
    }
}

private struct ClientRealtimeSpeedSection: View {
    @ObservedObject var store: WireGuardMetricsStore
    let clientID: UUID
    var body: some View {
        let peer = store.peerStatuses[clientID] ?? WireGuardPeerSnapshot()
        Section("실시간 평균 속도") {
            LabeledContent("업로드", value: trafficSpeed(peer.receivedSpeed))
            LabeledContent("다운로드", value: trafficSpeed(peer.sentSpeed))
        }
    }
}

private struct ClientActiveConnectionsSection: View {
    @ObservedObject var store: WireGuardMetricsStore
    let ipv4: String
    let ipv6: String
    var body: some View {
        let active = store.connections.filter { $0.clientIP == ipv4 || $0.clientIP == ipv6 }
        Section("현재 접속 중") {
            if active.isEmpty { Text("현재 중계 중인 연결이 없습니다.").foregroundStyle(.secondary) }
            ForEach(active) { flow in LabeledContent(flow.destination, value: flow.protocol) }
        }
    }
}

private struct DNSLiveStatusSection: View {
    @ObservedObject var store: DNSMetricsStore
    let mode: DNSForwardingMode
    var body: some View {
        Section("DNS 서버 상태") {
            if let status = store.status {
                let hitRate = status.queries > 0 ? Int((Double(status.cacheHits) / Double(status.queries) * 100).rounded()) : 0
                HStack(spacing: 8) {
                    Circle().fill(.green).frame(width: 10, height: 10)
                    Text("동작 중 · \(status.mode.uppercased())")
                        .font(.headline)
                }
                LabeledContent("업스트림") {
                    Text(status.endpoint)
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                        .textSelection(.enabled)
                }
                LabeledContent("총 질의", value: "\(status.queries)회")
                LabeledContent("캐시 히트", value: "\(status.cacheHits)회 (\(hitRate)%)")
                LabeledContent("오류", value: "\(status.errors)회")
                LabeledContent("캐시 항목", value: "\(status.cacheEntries)개")
                LabeledContent("도메인 매핑", value: "\(status.hostMappings)개")
            } else if mode == .off {
                HStack(spacing: 8) {
                    Circle().fill(.secondary).frame(width: 10, height: 10)
                    Text("비활성 · 클라이언트 DNS 사용")
                        .font(.headline)
                }
                Text("아래에서 DoH, DoT 또는 평문 DNS를 선택하고 WireGuard를 시작하면 터널 DNS를 가로채고 캐시합니다.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                HStack(spacing: 8) {
                    Circle().fill(.orange).frame(width: 10, height: 10)
                    Text("대기 중 · WireGuard 중지됨")
                        .font(.headline)
                }
                Text("WireGuard를 시작하면 \(mode.title) 전달이 활성화됩니다.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

private struct DNSRecentQueriesSection: View {
    @ObservedObject var store: DNSMetricsStore

    var body: some View {
        Section("실시간 쿼리 · 최근 5개") {
            let queries = store.status?.recentQueries ?? []
            if queries.isEmpty {
                Text("아직 수신된 DNS 질의가 없습니다.").foregroundStyle(.secondary)
            }
            ForEach(queries.prefix(5)) { DNSQueryRow(item: $0) }
        }
    }
}

private struct DNSQueryLogView: View {
    @ObservedObject var store: DNSMetricsStore
    @State private var search = ""
    @State private var errorsOnly = false

    var body: some View {
        List {
            Section { Toggle("오류만 보기", isOn: $errorsOnly) }
            Section("최근 100개 쿼리") {
                let queries = (store.status?.recentQueries ?? []).prefix(100).filter {
                    (search.isEmpty || $0.domain.localizedCaseInsensitiveContains(search))
                        && (!errorsOnly || $0.rcode != "NOERROR")
                }
                if queries.isEmpty {
                    Text("조건에 맞는 DNS 질의가 없습니다.").foregroundStyle(.secondary)
                }
                ForEach(queries) { DNSQueryRow(item: $0) }
            }
        }
        .navigationTitle("DNS 쿼리 로그")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $search, prompt: "도메인 검색")
    }
}

private struct DNSQueryRow: View {
    let item: ServerModel.DNSQueryLogItem

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(item.domain).font(.body.monospaced())
            Text("\(item.type) · \(item.rcode) · \(item.cached ? "캐시" : "업스트림") · \(item.latencyMs)ms")
                .font(.caption.monospaced())
                .foregroundStyle(item.rcode == "NOERROR" ? Color.secondary : Color.red)
            Text(Date(timeIntervalSince1970: Double(item.timestamp)), style: .time)
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}

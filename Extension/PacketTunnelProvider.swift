import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let usageSampler = ProcessUsageSampler()
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        Engine.setMemoryLimit(bytes: 32 * 1024 * 1024)
        do {
            let data = (options?["config"] as? Data) ?? KeyStore.load(account: "extension-config")
            guard let data else { throw NSError(domain: "LocalProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "앱에서 서버를 시작해 주세요."]) }
            var config = try JSONDecoder().decode(ServerConfiguration.self, from: data)
            config.EnableWireGuard = true
            try KeyStore.save(JSONEncoder().encode(config), account: "extension-config")
            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
            let ipv4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.255"])
            // No default route: the userspace gateway must use the physical uplink.
            ipv4.includedRoutes = []; settings.ipv4Settings = ipv4
            settings.mtu = 1280
            setTunnelNetworkSettings(settings) { [config] error in
                if let error { completionHandler(error); return }
                do { try Engine.start(config); completionHandler(nil) } catch { completionHandler(error) }
            }
        } catch { completionHandler(error) }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) { LPStop(); completionHandler() }
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if messageData == Data("status".utf8) || messageData == Data("status-history".utf8) {
            completionHandler?(usageSampler.statusEnvelope(Engine.status(includeHistory: messageData == Data("status-history".utf8))))
            return
        }
        do {
            let command = String(decoding: messageData, as: UTF8.self)
            if command == "flush-dns" {
                Engine.flushDNS()
            } else if command.hasPrefix("clear-traffic:") {
                try Engine.clearTraffic(clientKey: String(command.dropFirst("clear-traffic:".count)))
            } else if command.hasPrefix("prune-traffic:") {
                let keys = Data(command.dropFirst("prune-traffic:".count).utf8)
                try Engine.pruneTraffic(keepKeys: JSONDecoder().decode([String].self, from: keys))
            } else {
                let config = try JSONDecoder().decode(ServerConfiguration.self, from: messageData)
                let previous = KeyStore.load(account: "extension-config")
                try KeyStore.save(messageData, account: "extension-config")
                do { try Engine.configure(config) }
                catch {
                    if let previous { try? KeyStore.save(previous, account: "extension-config") }
                    throw error
                }
            }
            completionHandler?(Data("ok".utf8))
        } catch { completionHandler?(Data(error.localizedDescription.utf8)) }
    }
}

import Foundation
import Vision
let config = """
[Interface]
PrivateKey = \(Data(repeating: 7, count: 32).base64EncodedString())
Address = 10.77.0.3/32, fd77::3/128
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = \(Data(repeating: 9, count: 32).base64EncodedString())
Endpoint = 172.20.10.1:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""
for payload in [config, config.replacingOccurrences(of: "172.20.10.1", with: "192.168.1.15")] {
    guard let image = WireGuardQR.image(configuration: payload) else { fatalError("QR generation failed") }
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    try VNImageRequestHandler(cgImage: image).perform([request])
    precondition(request.results?.first?.payloadStringValue == payload, "QR payload did not round-trip")
}
precondition(WireGuardQR.image(configuration: "") == nil)
print("WireGuard QR decode round-trip tests passed")

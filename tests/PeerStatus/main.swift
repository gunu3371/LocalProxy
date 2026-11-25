import Foundation
let key = Data(repeating: 0xab, count: 32).base64EncodedString()
let hex = String(repeating: "ab", count: 32)
let sample = "private_key=ignored\npublic_key=\(hex)\nendpoint=[2001:db8::1]:51820\nlast_handshake_time_sec=1700000000\nrx_bytes=1234\ntx_bytes=5678\npublic_key=other\nrx_bytes=9999\n"
let peer = WireGuardPeerSnapshot(ipc: sample, publicKey: key)
precondition(peer.receivedBytes == 1234 && peer.sentBytes == 5678)
precondition(peer.endpoint == "[2001:db8::1]:51820")
precondition(peer.lastHandshake == Date(timeIntervalSince1970: 1700000000))
precondition(WireGuardPeerSnapshot(ipc: sample, publicKey: "invalid").endpoint == nil)
let empty = WireGuardPeerSnapshot(ipc: "public_key=\(hex)\nlast_handshake_time_sec=0\nrx_bytes=-1\ntx_bytes=bad", publicKey: key)
precondition(empty.lastHandshake == nil && empty.receivedBytes == 0 && empty.sentBytes == 0)
precondition(WireGuardPeerSnapshot().endpoint == nil)
print("Peer status parser tests passed")
let secondKey = Data(repeating: 0xcd, count: 32).base64EncodedString()
let multiPeer = sample + "public_key=\(String(repeating: "cd", count: 32))\nrx_bytes=77\ntx_bytes=88\n"
let snapshots = WireGuardPeerSnapshot.snapshots(ipc: multiPeer)
precondition(snapshots.count == 2)
precondition(snapshots[key]?.receivedBytes == 1234)
precondition(snapshots[secondKey]?.receivedBytes == 77 && snapshots[secondKey]?.sentBytes == 88)
precondition(WireGuardPeerSnapshot.snapshots(ipc: "public_key=invalid\nrx_bytes=123").isEmpty)
print("Single-pass multi-peer status parser tests passed")
let interfaces = ExportInterface.sorted(["en0 · 192.168.1.2", "bridge100 · 172.20.10.1", "bridge2 · 10.0.0.1", "bridgefoo · 1.2.3.4", "invalid"])
precondition(interfaces.map(\.name) == ["bridge2", "bridge100", "bridgefoo", "en0"])
precondition(ExportInterface.sorted(["en0 · 192.168.1.2"]).first?.name == "en0")
precondition(ExportInterface.sorted([]).isEmpty)
print("Export interface priority tests passed")
for status in [#"{"connections":null}"#, #"{}"#, #"{"connections":[]}"#, #"{"connections":false}"#, "invalid"] {
    precondition(ClientFlow.fromStatus(Data(status.utf8)).isEmpty, "Startup connection list should be empty")
}
let populated = #"{"connections":[{"id":1,"clientIP":"10.77.0.2","destination":"1.1.1.1:443","protocol":"TCP","startedAt":123}]}"#
precondition(ClientFlow.fromStatus(Data(populated.utf8)).first?.destination == "1.1.1.1:443")
print("Null, missing, empty and active connection status regression tests passed")
let historyJSON = #"{"traffic":[{"clientKey":"a","host":"1.1.1.1","uploaded":10,"downloaded":20,"firstSeen":1,"lastSeen":2}]}"#
let historyRows = TrafficHistoryRecord.fromStatus(Data(historyJSON.utf8))
precondition(historyRows.count == 1 && historyRows[0].total == 30)
precondition(TrafficHistoryRecord.fromStatus(Data(#"{"traffic":null}"#.utf8)).isEmpty)
let combined = TrafficHistoryRecord.merged(historyRows + historyRows)
precondition(combined.count == 1 && combined[0].uploaded == 20 && combined[0].downloaded == 40)
print("Traffic history decoding and aggregate tests passed")

import Foundation
let sampler = ProcessUsageSampler()
let first = sampler.sample()
precondition(first.cpuPercent == nil)
precondition((first.memoryBytes ?? 0) > 0)
var total: UInt64 = 1
let until = ProcessInfo.processInfo.systemUptime + 0.05
while ProcessInfo.processInfo.systemUptime < until { total = total &* 1664525 &+ 1013904223 }
let second = sampler.sample()
precondition(second.cpuPercent != nil && second.cpuPercent!.isFinite && second.cpuPercent! >= 0)
let envelope = sampler.statusEnvelope(#"{"running":false,"connections":null}"#)
let object = try JSONSerialization.jsonObject(with: envelope) as! [String: Any]
precondition(object["processUsage"] is [String: Any])
print("Process CPU/memory sampling and JSON envelope tests passed", total)

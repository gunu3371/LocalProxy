import Foundation
import Darwin

struct ProcessUsage: Codable, Equatable, Sendable {
    var cpuPercent: Double?
    var memoryBytes: UInt64?
    var measuredAt: Date
}
final class ProcessUsageSampler: @unchecked Sendable {
    private let lock = NSLock()
    private var previous: (wall: Double, cpu: Double)?
    func sample() -> ProcessUsage {
        lock.lock(); defer { lock.unlock() }
        var result = ProcessUsage(cpuPercent: nil, memoryBytes: nil, measuredAt: Date())
        var task = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &task) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        if status == KERN_SUCCESS { result.memoryBytes = UInt64(task.resident_size) }
        var usage = rusage()
        if getrusage(RUSAGE_SELF, &usage) == 0 {
            let cpu = Double(usage.ru_utime.tv_sec) + Double(usage.ru_utime.tv_usec) / 1_000_000 + Double(usage.ru_stime.tv_sec) + Double(usage.ru_stime.tv_usec) / 1_000_000
            let wall = ProcessInfo.processInfo.systemUptime
            if let old = previous, wall > old.wall, cpu >= old.cpu {
                result.cpuPercent = max(0, (cpu - old.cpu) / (wall - old.wall) * 100)
            }
            previous = (wall, cpu)
        }
        return result
    }
    func statusEnvelope(_ status: String) -> Data {
        guard let data = status.data(using: .utf8), var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let sample = try? JSONEncoder().encode(sample()), let usage = try? JSONSerialization.jsonObject(with: sample) else { return Data(status.utf8) }
        object["processUsage"] = usage
        return (try? JSONSerialization.data(withJSONObject: object)) ?? data
    }
}

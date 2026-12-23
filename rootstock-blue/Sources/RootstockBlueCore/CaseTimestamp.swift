import Foundation

/// Whole-second UTC ISO 8601 text, identical to `JSONEncoder`'s `.iso8601` strategy.
///
/// Case JSONL records are encoded with that strategy, which truncates sub-second
/// precision. `ISO8601DateFormatter` rounds through milliseconds instead, so a date
/// late in a second would otherwise project one second later than its JSONL record.
public enum CaseTimestamp {
    /// Making a formatter costs far more than using one. The SDK does not declare it
    /// thread-safe, so the shared one is used under a lock.
    nonisolated(unsafe) private static let formatter = ISO8601DateFormatter()
    private static let lock = NSLock()

    public static func string(from date: Date) -> String {
        let wholeSeconds = date.timeIntervalSinceReferenceDate.rounded(.down)
        lock.lock()
        defer { lock.unlock() }
        return formatter.string(from: Date(timeIntervalSinceReferenceDate: wholeSeconds))
    }
}

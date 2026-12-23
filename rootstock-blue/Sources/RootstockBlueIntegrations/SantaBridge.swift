import Foundation
import RootstockBlueCore

/// Integrate with Santa - do not reimplement the allowlist decision engine.
/// Pure EventEnvelope production (no Case dependency); CLI/case layer writes results.
public enum SantaBridge {
    public struct Ingest: Sendable {
        public var events: [EventEnvelope] = []
        /// Santa records that are not execution decisions (file, fork, exit and so on).
        public var otherRecords = 0
        /// Line numbers that match no known Santa format.
        public var unrecognizedLines: [Int] = []
    }

    /// Ingest a Santa log: `action=EXEC|decision=...|path=...` lines (with or without a syslog
    /// prefix), protobuf-style nested JSON, and flat JSON such as
    /// `{"decision":"DENY","path":"/tmp/evil_payload","sha256":"abc","reason":"BLOCKLIST","timestamp":"2026-01-15T12:00:00Z"}`
    public static func ingest(at url: URL) throws -> Ingest {
        let dates = SantaDateParsers()
        var result = Ingest()
        var lineNumber = 0
        try JSONLRecordReader.forEachRecord(contentsOf: url) { record in
            lineNumber += 1
            let line = try JSONLRecordReader.strictUTF8(record).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty, !line.hasPrefix("#") else { return }
            switch classify(line) {
            case .decision(let object):
                result.events.append(eventFromDecisionObject(object, dates: dates, rawRef: "\(url.path)#L\(lineNumber)"))
            case .other: result.otherRecords += 1
            case .unrecognized: result.unrecognizedLines.append(lineNumber)
            }
        }
        return result
    }

    public static func eventsFromSantaLog(at url: URL) throws -> [EventEnvelope] {
        let events = try ingest(at: url).events
        guard !events.isEmpty else { throw RootstockBlueError.io("No Santa decisions parsed from \(url.path)") }
        return events
    }

    private struct SantaDateParsers {
        let fractional = ISO8601DateFormatter()
        let basic = ISO8601DateFormatter()

        init() {
            fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            basic.formatOptions = [.withInternetDateTime]
        }
    }

    // MARK: - Private

    private static func eventFromDecisionObject(
        _ obj: [String: Any],
        dates: SantaDateParsers,
        rawRef: String
    ) -> EventEnvelope {
        let decision = stringField(obj, keys: ["decision", "Decision", "action"]) ?? "UNKNOWN"
        let path = stringField(obj, keys: ["path", "file_path", "executable", "filePath"]) ?? ""
        let sha256 = stringField(obj, keys: ["sha256", "SHA256", "hash"]) ?? ""
        let reason = stringField(obj, keys: ["reason", "Reason", "rule_type"]) ?? ""
        let tsRaw = stringField(obj, keys: ["timestamp", "time", "ts", "decision_time"])

        // Never substitute ingest time: an unknown timestamp is the epoch sentinel plus an explicit marker.
        let parsedTime = tsRaw
            .flatMap { dates.fractional.date(from: $0) ?? dates.basic.date(from: $0) }
            .flatMap { CaseTimestamp.isStorable($0) ? $0 : nil }
        let eventTime = parsedTime ?? Date(timeIntervalSince1970: 0)

        var entityRefs: [EntityID] = []
        if !path.isEmpty {
            entityRefs.append(.file(path: path))
            entityRefs.append(.process(pid: 0, path: path))
        } else {
            entityRefs.append(EntityID(kind: .host, value: "santa=decision"))
        }

        var fields: [String: String] = [
            "santa.decision": decision,
            "santa.reason": reason,
            FieldTaxonomy.eventType: "santa.decision",
        ]
        if parsedTime == nil {
            fields["timestamp_missing"] = "true"
        }
        if !path.isEmpty {
            fields[FieldTaxonomy.processPath] = path
            fields[FieldTaxonomy.filePath] = path
            fields["process.path"] = path
        }
        if !sha256.isEmpty {
            fields["santa.sha256"] = sha256
            fields["file.sha256"] = sha256
        }
        if let rule = stringField(obj, keys: ["rule", "rule_name"]) {
            fields["santa.rule"] = rule
        }

        return EventEnvelope(
            identity: .init(kind: "santa.decision", label: "SANTA"),
            capture: .init(source: .santa, eventTime: eventTime),
            payload: .init(entityRefs: entityRefs, properties: fields, provenance: rawRef, confidence: 0.95)
        )
    }

    private static func stringField(_ obj: [String: Any], keys: [String]) -> String? {
        for k in keys {
            if let s = obj[k] as? String, !s.isEmpty { return s }
            if let n = obj[k] as? NSNumber { return n.stringValue }
        }
        return nil
    }
}

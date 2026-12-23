import Foundation

/// The line formats Santa writes, reduced to the flat keys the event builder reads.
extension SantaBridge {
    enum Record {
        case decision([String: Any])
        case other
        case unrecognized
    }

    static func classify(_ line: String) -> Record {
        line.hasPrefix("{") ? classifyJSON(line) : classifyText(line)
    }

    private static func classifyJSON(_ line: String) -> Record {
        guard let object = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else {
            return .unrecognized
        }
        let time = object["eventTime"] ?? object["event_time"]
        if let execution = object["execution"] as? [String: Any] {
            return classifyExecution(execution, time: time)
        }
        if ["decision", "Decision", "action"].contains(where: { object[$0] != nil }) {
            return .decision(object)
        }
        return time == nil ? .unrecognized : .other
    }

    /// Santa's protobuf log written as JSON.
    private static func classifyExecution(_ execution: [String: Any], time: Any?) -> Record {
        let target = execution["target"] as? [String: Any]
        let executable = target?["executable"] as? [String: Any]
        guard let decision = execution["decision"] as? String,
              let path = executable?["path"] as? String, !path.isEmpty else { return .unrecognized }
        var object: [String: Any] = ["decision": trimmed(decision, prefix: "DECISION_"), "path": path]
        object["sha256"] = (executable?["hash"] as? [String: Any])?["hash"]
        object["reason"] = (execution["reason"] as? String).map { trimmed($0, prefix: "REASON_") }
        object["timestamp"] = time
        return .decision(object)
    }

    private static func trimmed(_ value: String, prefix: String) -> String {
        value.hasPrefix(prefix) ? String(value.dropFirst(prefix.count)) : value
    }

    /// `action=EXEC|key=value|...`, optionally after a syslog prefix such as
    /// `[2026-01-15T12:00:00.000Z] I santad: `.
    private static func classifyText(_ line: String) -> Record {
        guard let start = line.range(of: "action=") else { return .unrecognized }
        let prefix = line[..<start.lowerBound]
        guard prefix.isEmpty || prefix.hasSuffix(": "),
              let values = pipeValues(line[start.lowerBound...]),
              let action = values["action"], !action.isEmpty,
              action.allSatisfy({ $0.isUppercase || $0 == "_" }) else { return .unrecognized }
        guard action == "EXEC" else { return .other }
        guard let decision = values["decision"], let path = values["path"], !path.isEmpty else { return .unrecognized }
        var object: [String: Any] = ["decision": decision, "path": path]
        object["sha256"] = values["sha256"]
        object["reason"] = values["reason"]
        object["timestamp"] = bracketedTime(prefix)
        return .decision(object)
    }

    /// Santa writes a pipe inside a value as `<pipe>`. The last occurrence of a key wins, because
    /// the few values it does not sanitize come before the path.
    private static func pipeValues(_ body: Substring) -> [String: String]? {
        var values: [String: String] = [:]
        for part in body.split(separator: "|", omittingEmptySubsequences: false) {
            guard let equals = part.firstIndex(of: "=") else { return nil }
            values[String(part[..<equals])] = part[part.index(after: equals)...]
                .replacingOccurrences(of: "<pipe>", with: "|")
        }
        return values
    }

    private static func bracketedTime(_ prefix: Substring) -> String? {
        guard prefix.hasPrefix("["), let end = prefix.firstIndex(of: "]") else { return nil }
        return String(prefix[prefix.index(after: prefix.startIndex)..<end])
    }
}

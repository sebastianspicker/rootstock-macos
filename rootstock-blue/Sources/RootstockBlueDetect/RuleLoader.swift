/// RuleLoader - Rootstock product source (see package README for product doctrine).
import Foundation
import RootstockBlueCore

public struct DetectionRule: Codable, Sendable {
    public var id: String
    public var title: String
    public var severity: String
    public var description: String
    public var attackTechniques: [String]
    public var match: Match
    public var fixture: String
    public var atomicMapping: String?

    public struct Match: Codable, Sendable {
        public var eventType: String?
        public var fieldEquals: [String: String]?
        public var fieldContains: [String: String]?
        /// The field equals one of the listed values.
        public var fieldIn: [String: [String]]?

        public init(
            eventType: String? = nil,
            fieldEquals: [String: String]? = nil,
            fieldContains: [String: String]? = nil,
            fieldIn: [String: [String]]? = nil
        ) {
            self.eventType = eventType
            self.fieldEquals = fieldEquals
            self.fieldContains = fieldContains
            self.fieldIn = fieldIn
        }
    }
}

private enum RuleSection {
    case root
    case attack
    case match
    case fieldEquals
    case fieldContains
    case fieldIn

    var acceptsMatchContent: Bool {
        self != .root && self != .attack
    }
}

public enum RuleLoader {
    public static func load(from url: URL) throws -> DetectionRule {
        let text = try String(contentsOf: url, encoding: .utf8)
        return try parseSimpleYAML(text, fileName: url.lastPathComponent)
    }

    public static func loadDirectory(_ dir: URL) throws -> [DetectionRule] {
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: dir.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            throw RootstockBlueError.detectionRuleInvalid("rules directory not found: \(dir.path)")
        }
        let items: [URL]
        do {
            items = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        } catch {
            throw RootstockBlueError.detectionRuleInvalid("cannot read rules directory \(dir.path): \(error.localizedDescription)")
        }
        let files = items
            .filter { $0.pathExtension == "yaml" || $0.pathExtension == "yml" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        guard !files.isEmpty else {
            throw RootstockBlueError.detectionRuleInvalid("rules directory contains no rule files: \(dir.path)")
        }
        return try files.map { try load(from: $0) }
    }

    private static func parseSimpleYAML(_ text: String, fileName: String) throws -> DetectionRule {
        var parser = SimpleRuleParser(fileName: fileName)
        // `.newlines` would count CRLF as two lines.
        for (offset, line) in text.components(separatedBy: "\n").enumerated() {
            try parser.consume(line.trimmingCharacters(in: CharacterSet(charactersIn: "\r")), lineNumber: offset + 1)
        }
        return try parser.rule()
    }
}

/// Fail-closed reader of the rule subset of YAML: a construct it does not understand would
/// silently widen or disable a rule, so it is an error.
private struct SimpleRuleParser {
    private static let rootKeys: Set<String> = [
        "id", "title", "severity", "description", "fixture", "atomic_mapping", "attack_techniques", "match",
    ]
    private static let severities: Set<String> = ["info", "low", "medium", "high", "critical"]

    let fileName: String
    private var scalars: [String: String] = [:]
    private var techniques: [String] = []
    private var fieldEquals: [String: String] = [:]
    private var fieldContains: [String: String] = [:]
    private var fieldIn: [String: [String]] = [:]
    /// The `field_in` key whose list is open.
    private var listKey: String?
    private var eventType: String?
    private var section: RuleSection = .root
    /// Every key seen, so a repeated one cannot replace the first.
    private var seen = Set<String>()
    /// Opened sections that have no content yet, with their line.
    private var empty: [String: Int] = [:]
    private var lineNumber = 0

    init(fileName: String) {
        self.fileName = fileName
    }

    private func invalid(_ problem: String, line: Int? = nil) -> RootstockBlueError {
        .detectionRuleInvalid("\(problem) at \(fileName):\(line ?? lineNumber)")
    }

    mutating func consume(_ rawLine: String, lineNumber: Int) throws {
        self.lineNumber = lineNumber
        let source = YAMLComments.strip(rawLine)
        let trimmed = source.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        let indent = source.prefix(while: { $0 == " " }).count
        try validate(source: source, trimmed: trimmed, indent: indent)
        if trimmed.hasPrefix("- ") {
            try consumeListItem(trimmed)
            return
        }
        guard let colon = trimmed.firstIndex(of: ":") else { throw invalid("expected 'key: value'") }
        let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
        let value = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        if value.hasPrefix("{") { throw invalid("flow-style map is not supported") }
        if key.contains("\"") || key.contains("'") { throw invalid("quoted keys are not supported") }
        if indent == 0 {
            try consumeRoot(key: key, value: value)
        } else {
            try consumeNested(key: key, value: value, indent: indent)
        }
    }

    /// A plain or fully quoted scalar. YAML syntax that would be read as literal text is refused.
    private func scalar(_ raw: String) throws -> String {
        guard let first = raw.first, let last = raw.last else { return "" }
        if first == "\"" || first == "'" { return try quoted(raw, by: first) }
        if "[|>&*!".contains(first) { throw invalid("unsupported value syntax '\(first)'") }
        let unopened = (last == "\"" || last == "'") && !raw.filter { $0 == last }.count.isMultiple(of: 2)
        if unopened { throw invalid("unbalanced quotes") }
        return raw
    }

    private func quoted(_ raw: String, by quote: Character) throws -> String {
        let inner = raw.dropFirst().dropLast()
        guard raw.count >= 2, raw.last == quote, !inner.contains(quote) else { throw invalid("unbalanced quotes") }
        return String(inner)
    }

    private func validate(source: String, trimmed: String, indent: Int) throws {
        let leading = source.prefix(while: { $0 == " " || $0 == "\t" })
        let isFieldInValue = section == .fieldIn && indent == 6 && trimmed.hasPrefix("- ")
        guard !leading.contains("\t"), [0, 2, 4].contains(indent) || isFieldInValue else {
            throw invalid("unexpected indentation")
        }
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("- {") { throw invalid("flow-style map is not supported") }
    }

    private mutating func consumeListItem(_ line: String) throws {
        if section == .fieldIn { return try consumeFieldValue(line) }
        guard section == .attack else { throw invalid("list is only supported under attack_techniques and field_in") }
        techniques.append(try scalar(String(line.dropFirst(2)).trimmingCharacters(in: .whitespaces)))
        empty["attack_techniques"] = nil
    }

    private mutating func consumeFieldValue(_ line: String) throws {
        guard let key = listKey else { throw invalid("list value without a field") }
        let text = try scalar(String(line.dropFirst(2)).trimmingCharacters(in: .whitespaces))
        guard !text.isEmpty else { throw invalid("empty value for '\(key)'") }
        fieldIn[key, default: []].append(text)
        empty["field_in.\(key)"] = nil
    }

    private mutating func consumeRoot(key: String, value: String) throws {
        guard Self.rootKeys.contains(key) else { throw invalid("unknown key '\(key)'") }
        guard seen.insert(key).inserted else { throw invalid("duplicate key '\(key)'") }
        switch key {
        case "match":
            guard value.isEmpty else { throw invalid("match takes no inline value") }
            section = .match
            empty[key] = lineNumber
        case "attack_techniques":
            section = .attack
            if value.isEmpty { empty[key] = lineNumber } else { techniques.append(try scalar(value)) }
        default:
            try setRootScalar(key: key, value: value)
        }
    }

    private mutating func setRootScalar(key: String, value: String) throws {
        section = .root
        let text = try scalar(value)
        if key == "severity", !Self.severities.contains(text) { throw invalid("unknown severity '\(text)'") }
        if ["id", "title", "fixture"].contains(key), text.isEmpty { throw invalid("empty \(key)") }
        scalars[key] = text
    }

    private mutating func consumeNested(key: String, value: String, indent: Int) throws {
        guard section.acceptsMatchContent else { throw invalid("unexpected nested key '\(key)'") }
        if indent == 2 {
            try setMatchSection(key: key, value: value)
        } else {
            try setMatchField(key: key, value: value)
        }
    }

    private mutating func setMatchSection(key: String, value: String) throws {
        guard ["event_type", "field_equals", "field_contains", "field_in"].contains(key) else {
            throw invalid("unknown match key '\(key)'")
        }
        guard seen.insert("match.\(key)").inserted else { throw invalid("duplicate match key '\(key)'") }
        empty["match"] = nil
        if key == "event_type" {
            let type = try scalar(value)
            guard !type.isEmpty else { throw invalid("empty event_type") }
            eventType = type
            section = .match
        } else {
            guard value.isEmpty else { throw invalid("\(key) takes no inline value") }
            let sections: [String: RuleSection] = ["field_equals": .fieldEquals, "field_contains": .fieldContains]
            section = sections[key] ?? .fieldIn
            listKey = nil
            empty[key] = lineNumber
        }
    }

    private mutating func openFieldList(key: String, value: String) throws {
        guard value.isEmpty else { throw invalid("field_in takes a list for '\(key)'") }
        guard seen.insert("field_in.\(key)").inserted else { throw invalid("duplicate field '\(key)'") }
        listKey = key
        empty["field_in"] = nil
        empty["field_in.\(key)"] = lineNumber
    }

    private mutating func setMatchField(key: String, value: String) throws {
        if section == .fieldIn { return try openFieldList(key: key, value: value) }
        guard section == .fieldEquals || section == .fieldContains else {
            throw invalid("field '\(key)' is outside field_equals, field_contains and field_in")
        }
        let name = section == .fieldEquals ? "field_equals" : "field_contains"
        guard seen.insert("\(name).\(key)").inserted else { throw invalid("duplicate field '\(key)'") }
        let text = try scalar(value)
        guard !value.isEmpty, section == .fieldEquals || !text.isEmpty else { throw invalid("empty value for '\(key)'") }
        empty[name] = nil
        if section == .fieldEquals { fieldEquals[key] = text } else { fieldContains[key] = text }
    }

    func rule() throws -> DetectionRule {
        if let first = empty.min(by: { $0.value < $1.value }) {
            throw invalid("empty section '\(first.key)'", line: first.value)
        }
        guard let id = scalars["id"], let title = scalars["title"], let fixture = scalars["fixture"] else {
            throw RootstockBlueError.detectionRuleInvalid("missing id/title/fixture in \(fileName)")
        }
        guard eventType != nil || !fieldEquals.isEmpty || !fieldContains.isEmpty || !fieldIn.isEmpty else {
            throw invalid("rule has no match criteria")
        }
        let match = DetectionRule.Match(
            eventType: eventType,
            fieldEquals: fieldEquals.isEmpty ? nil : fieldEquals,
            fieldContains: fieldContains.isEmpty ? nil : fieldContains,
            fieldIn: fieldIn.isEmpty ? nil : fieldIn
        )
        return DetectionRule(
            id: id, title: title, severity: scalars["severity"] ?? "medium",
            description: scalars["description"] ?? "", attackTechniques: techniques,
            match: match, fixture: fixture, atomicMapping: scalars["atomic_mapping"]
        )
    }
}

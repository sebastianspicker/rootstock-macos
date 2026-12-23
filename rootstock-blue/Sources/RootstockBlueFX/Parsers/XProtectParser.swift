/// Offline forensic parser: XProtectParser - fixture-backed IR events (no secret export).
import Foundation
import RootstockBlueCore

public struct XProtectParser: ArtifactParser {
    public let manifest = PluginManifest(id: "XPROTECT")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        return root.inEvidence(root.enumerate(matching: isXProtectLog).flatMap(parseLog))
    }

    private func isXProtectLog(_ url: URL) -> Bool {
        let name = url.lastPathComponent.lowercased()
        return name.contains("xprotect") && ["diag", "log", "txt"].contains(url.pathExtension)
    }

    private func parseLog(_ file: URL) -> [EventEnvelope] {
        guard let text = ArtifactIO.text(contentsOf: file) else { return [] }
        return text.split(whereSeparator: \.isNewline).compactMap { detectionEvent(from: String($0), file: file) }
    }

    private func detectionEvent(from line: String, file: URL) -> EventEnvelope? {
        guard let malware = signature(in: line) else { return nil }
        let path = extract(after: "path=", in: line) ?? ""
        return parsedEvent(identity: EventEnvelope.Identity(kind: "xprotect.detection", label: "XPROTECT"), capture: EventEnvelope.Capture(source: .parser, eventTime: lineTime(line) ?? Date(timeIntervalSince1970: 0), collectedAt: Date()), payload: EventEnvelope.Payload(entityRefs: path.isEmpty ? [] : [.file(path: path)], properties: [FieldTaxonomy.xprotectMalware: malware, FieldTaxonomy.filePath: path, "xprotect.line": line, "xprotect.log_path": file.path, FieldTaxonomy.eventType: "xprotect.detection"], provenance: file.path, confidence: 0.75))
    }

    /// The time at the start of a log line, when it states its zone.
    private func lineTime(_ line: String) -> Date? {
        let words = line.split(separator: " ", maxSplits: 3).map(String.init)
        guard let first = words.first else { return nil }
        if let time = parseDate(first) { return time }
        guard words.count > 1 else { return nil }
        let clock = words[1].replacingOccurrences(of: #"\.\d+"#, with: "", options: .regularExpression)
        // The zone may be a word of its own.
        let isZone = words.count > 2 && words[2].range(of: #"^([+-]\d{2}:?\d{2}|Z)$"#, options: .regularExpression) != nil
        return parseDate("\(first)T\(clock)\(isZone ? words[2] : "")")
    }

    /// An Apple signature name such as `OSX.Name.A`; a mention of XProtect or malware is no
    /// detection. Paths, file names (`Install OSX.app`) and versions (`MACOS.14.2`) are not names.
    private static let dottedPattern =
        #"(?<![A-Za-z0-9/._])(?:OSX|MACOS|MULTI)\.(?![0-9]+(?![A-Za-z0-9_]))(?!(?:app|pkg|dmg|plist)\b)"#
        + #"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*"#
    /// With `_` the same form is also a variable or a build setting, so the line must call it one.
    private static let underscoredPattern =
        #"(?<=(?i:detected|malware|signature)[\s:="']{1,3})(?:OSX|MACOS|MULTI)_(?![0-9_]+(?![A-Za-z]))"#
        + #"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*"#

    private func signature(in line: String) -> String? {
        for pattern in [Self.dottedPattern, Self.underscoredPattern] {
            if let range = line.range(of: pattern, options: .regularExpression) { return String(line[range]) }
        }
        let word = extract(after: "detected ", in: line)?.trimmingCharacters(in: CharacterSet(charactersIn: ".,;:()\"'"))
        return word.flatMap { isFamilyName($0) ? $0 : nil }
    }

    /// Other families have no platform prefix: dotted capitals with at least two words.
    private func isFamilyName(_ word: String) -> Bool {
        guard word.range(of: #"^[A-Z0-9]+(?:\.[A-Z0-9]+)+$"#, options: .regularExpression) != nil else { return false }
        return word.split(separator: ".").filter { $0.allSatisfy(\.isLetter) }.count >= 2
    }

    private func extract(after token: String, in line: String) -> String? {
        guard let r = line.range(of: token, options: .caseInsensitive) else { return nil }
        let rest = line[r.upperBound...]
        let end = rest.firstIndex(where: { $0 == " " || $0 == "\t" }) ?? rest.endIndex
        let value = String(rest[..<end]).trimmingCharacters(in: .whitespaces)
        return value.isEmpty ? nil : value
    }
}

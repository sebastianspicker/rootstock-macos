/// Offline forensic parser: TerminalParser - fixture-backed IR events (no secret export).
import Foundation
import RootstockBlueCore

public struct TerminalParser: ArtifactParser {
    public let manifest = PluginManifest(id: "TERMSESSIONS")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        let histories = root.enumerate { url in
            let name = url.lastPathComponent
            return name == ".zsh_history" || name == ".bash_history" || name == "fish_history"
        }
        var events: [EventEnvelope] = []
        for hist in histories {
            events.append(contentsOf: parseHistory(at: hist, root: root))
        }
        return root.inEvidence(events)
    }

    private struct HistoryEntry {
        let command: String
        let line: Int
        var time: Date?
    }

    private func parseHistory(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let text = historyText(at: url) else { return [] }
        let lines = historyLines(text, fileName: url.lastPathComponent)
        let user = root.user(of: url)
        return entries(in: lines, fileName: url.lastPathComponent).map { event(for: $0, url: url, user: user) }
    }

    private struct Line {
        let number: Int
        let text: String
    }

    /// The lines with their numbers in the file, joined as each shell writes them.
    private func historyLines(_ text: String, fileName: String) -> [Line] {
        let lines: [(number: Int, text: String)]
        switch fileName {
        case ".zsh_history": lines = zshHistoryLines(text)
        // fish writes each command on one line.
        case "fish_history": lines = shellFileLines(text).enumerated().map { ($0.offset + 1, String($0.element)) }
        default: lines = continuedShellLines(text)
        }
        return lines.map { Line(number: $0.number, text: $0.text.trimmingCharacters(in: .whitespaces)) }.filter { !$0.text.isEmpty }
    }

    private func historyText(at url: URL) -> String? {
        guard url.lastPathComponent == ".zsh_history" else { return ArtifactIO.text(contentsOf: url) }
        return ArtifactIO.data(contentsOf: url).map { String(decoding: unmetafied($0), as: UTF8.self) }
    }

    /// zsh writes some bytes, parts of non-ASCII characters among them, as 0x83 followed by
    /// the byte xor 0x20.
    private func unmetafied(_ data: Data) -> [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(data.count)
        var meta = false
        for byte in data {
            if !meta && byte == 0x83 {
                meta = true
                continue
            }
            bytes.append(meta ? byte ^ 0x20 : byte)
            meta = false
        }
        return bytes
    }

    private func entries(in lines: [Line], fileName: String) -> [HistoryEntry] {
        switch fileName {
        case ".bash_history": return bashEntries(lines)
        case "fish_history" where lines.contains { $0.text.hasPrefix("- cmd: ") }: return fishEntries(lines)
        default: return zshEntries(lines)
        }
    }

    /// Plain lines, or zsh extended history: `: <epoch>:<seconds>;command`.
    private func zshEntries(_ lines: [Line]) -> [HistoryEntry] {
        lines.map { entry in
            let line = entry.text
            // `: > file` is a command; only digits make the prefix.
            guard line.range(of: #"^: *[0-9]+:[0-9]+;"#, options: .regularExpression) != nil,
                  let semicolon = line.firstIndex(of: ";")
            else { return HistoryEntry(command: line, line: entry.number) }
            let stamp = line.dropFirst().drop { $0 == " " }.prefix { $0 != ":" }
            return HistoryEntry(command: String(line[line.index(after: semicolon)...]), line: entry.number, time: epochTime(stamp))
        }
    }

    /// With HISTTIMEFORMAT set, bash writes `#<epoch>` on the line before each command.
    private func bashEntries(_ lines: [Line]) -> [HistoryEntry] {
        var entries: [HistoryEntry] = []
        var pending: Date?
        for entry in lines {
            let line = entry.text
            if line.hasPrefix("#"), let time = epochTime(line.dropFirst()) {
                pending = time
                continue
            }
            entries.append(HistoryEntry(command: line, line: entry.number, time: pending))
            pending = nil
        }
        return entries
    }

    /// `- cmd:` starts an entry, its `when:` dates it, and the `paths:` list is not a command.
    private func fishEntries(_ lines: [Line]) -> [HistoryEntry] {
        var entries: [HistoryEntry] = []
        for entry in lines {
            let line = entry.text
            if line.hasPrefix("- cmd: ") {
                entries.append(HistoryEntry(command: String(line.dropFirst("- cmd: ".count)), line: entry.number))
            } else if line.hasPrefix("when: "), !entries.isEmpty {
                entries[entries.count - 1].time = epochTime(line.dropFirst("when: ".count))
            }
        }
        return entries
    }

    private func epochTime(_ digits: Substring) -> Date? {
        guard digits.count >= 9, digits.allSatisfy(\.isNumber), let seconds = Double(digits) else { return nil }
        return parseDate(NSNumber(value: seconds))
    }

    private func event(for entry: HistoryEntry, url: URL, user: String?) -> EventEnvelope {
        var properties = [
            "shell.command": entry.command,
            "shell.history_path": url.path,
            "shell.line": String(entry.line),
            FieldTaxonomy.userName: user ?? "",
            FieldTaxonomy.eventType: "shell.history",
        ]
        let risks = ["curl", "wget"].filter { ShellProfilesParser.feedsShell($0, in: entry.command) }
        if !risks.isEmpty { properties["shell.risk_tags"] = risks.map { "\($0)_pipe_shell" }.joined(separator: ",") }
        return parsedEvent(
            identity: EventEnvelope.Identity(kind: "shell.history", label: "TERMSESSIONS"),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: entry.time ?? Date(timeIntervalSince1970: 0),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: user.map { [.user(name: $0)] } ?? [],
                properties: properties,
                provenance: url.path,
                confidence: 0.85
            )
        )
    }
}

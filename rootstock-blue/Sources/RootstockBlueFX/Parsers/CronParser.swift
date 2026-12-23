import Foundation
import RootstockBlueCore

/// Cron tables, at(1) jobs, and periodic jobs - classic Unix persistence on macOS.
///
/// Does not own LaunchAgents/LaunchDaemons (see AutostartParser).
public struct CronParser: ArtifactParser {
    public let manifest = PluginManifest(id: "CRON")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var seen = PathDeduper()
        return root.inEvidence(systemCrontabs(root, seen: &seen)
            + discoveredTabs(root, seen: &seen)
            + atJobs(root, seen: &seen)
            + periodicScripts(root, seen: &seen))
    }

    private func systemCrontabs(_ root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        ["etc/crontab", "private/etc/crontab"].compactMap { root.firstExisting([$0]) }
            .flatMap { seen.insert($0) ? parseCrontab(at: $0, root: root, kind: "cron", defaultUser: "root") : [] }
    }

    private func discoveredTabs(_ root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        root.enumerate(matching: { Self.isCronTab($0, root: root) }).filter { seen.insert($0) }.flatMap { url in
            let user = Self.isUserCrontab(url, root: root) ? url.lastPathComponent : cronUser(from: url, root: root) ?? "root"
            return parseCrontab(at: url, root: root, kind: "cron", defaultUser: user)
        }
    }

    /// `crontab -e` stores each user's table under the user's name. macOS links
    /// `/usr/lib/cron/tabs` to `/private/var/at/tabs`.
    private static func isUserCrontab(_ url: URL, root: ArtifactRoot) -> Bool {
        let path = root.relativePath(url)
        return path.contains("/cron/tabs/") || path.contains("/at/tabs/")
    }

    // MARK: - at jobs

    private func atJobs(_ root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        ["private/var/at/jobs", "var/at/jobs", "usr/lib/cron/jobs"].flatMap { base in
            root.contentsOfDirectory(base, options: [.skipsHiddenFiles, .skipsSubdirectoryDescendants])
                .filter { !$0.hasDirectoryPath && seen.insert($0) }
                .compactMap(parseAtJob)
        }
    }

    /// A job is a shell script that is read, never run. The owner is named on its `# mail` line.
    private func parseAtJob(at url: URL) -> EventEnvelope? {
        let lines = (ArtifactIO.text(contentsOf: url) ?? "").split(whereSeparator: \.isNewline).map(String.init)
        let mail = lines.first { $0.hasPrefix("# mail ") }?.split(separator: " ")
        let owner = mail.flatMap { $0.count > 2 ? String($0[2]) : nil } ?? ""
        let command = capped(atCommands(lines).joined(separator: "\n"), utf8: 4096)
        return makePersistenceEvent(
            CronEntry(schedule: "at", user: owner, command: command, kind: "at"),
            sourceURL: url,
            lineNo: 0
        )
    }

    /// at(1) saves the submitter's environment, which can hold secrets, before a
    /// `cd … || { … }` block. Everything after that block is the job's own, so only blank and
    /// comment lines are left out there. Without the block, `umask` and `export` setup is
    /// cut from the start of each line.
    private func atCommands(_ lines: [String]) -> [String] {
        if let start = lines.firstIndex(where: { $0.hasPrefix("cd ") && $0.hasSuffix("{") }),
           let end = lines[start...].firstIndex(of: "}") {
            return codeLines(lines[(end + 1)...])
        }
        return codeLines(lines[...]).map {
            $0.replacingOccurrences(of: Self.setupPrefix, with: "", options: .regularExpression)
        }.filter { !$0.isEmpty }
    }

    private func codeLines(_ lines: ArraySlice<String>) -> [String] {
        lines.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }

    /// `umask NNN` and `NAME=value; export NAME` at the start of a line. A value that could
    /// run a command (`$`, backquote, operators) does not count as setup.
    private static let setupPrefix = #"^(?:(?:umask\s+[0-7]+|([A-Za-z_]\w*)=(?:\\.|'[^']*'|"[^"$`]*"|[^;\s\\"'$`&|<>()]++)*+;\s*export\s+\1)(?:\s*;\s*|$))+"#

    private func periodicScripts(_ root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        root.enumerate(matching: { Self.isPeriodicScript($0, root: root) }).compactMap { seen.insert($0) ? parsePeriodic(at: $0, root: root) : nil }
    }

    private static func isCronTab(_ url: URL, root: ArtifactRoot) -> Bool {
        let path = root.relativePath(url)
        let name = url.lastPathComponent
        return path.contains("/cron.d/") || path.hasSuffix("/cron.d/\(name)") || name == ".cron" || path.hasSuffix("/.cron") || isUserCrontab(url, root: root)
    }

    private static func isPeriodicScript(_ url: URL, root: ArtifactRoot) -> Bool {
        root.relativePath(url).contains("/periodic/") && !url.hasDirectoryPath && !url.lastPathComponent.hasPrefix(".")
    }

    // MARK: - crontab

    private func parseCrontab(at url: URL, root: ArtifactRoot, kind: String, defaultUser: String) -> [EventEnvelope] {
        guard let text = ArtifactIO.text(contentsOf: url) else { return [] }
        let userColumn = Self.hasUserColumn(root.relativePath(url))
        return text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated().compactMap {
            eventForLine(String($0.element), number: $0.offset + 1, kind: kind, defaultUser: defaultUser, hasUserColumn: userColumn, sourceURL: url)
        }
    }

    private func eventForLine(_ rawLine: String, number: Int, kind: String, defaultUser: String, hasUserColumn: Bool, sourceURL: URL) -> EventEnvelope? {
        let line = rawLine.trimmingCharacters(in: .whitespaces)
        guard !isIgnoredCronLine(line) else { return nil }
        let entry = parseCronLine(line, defaultUser: defaultUser, hasUserColumn: hasUserColumn)
        return entry.flatMap { makePersistenceEvent($0, sourceURL: sourceURL, lineNo: number) }
    }

    /// `NAME=value`, with or without quotes and spaces, sets a variable; it is not a job.
    private func isIgnoredCronLine(_ line: String) -> Bool {
        line.isEmpty || line.hasPrefix("#")
            || line.range(of: #"^["']?[A-Za-z_][A-Za-z0-9_]*["']?\s*="#, options: .regularExpression) != nil
    }

    /// Apple's flag stands before the program and is not part of the command.
    private func commandText(_ tokens: [String]) -> String {
        tokens.drop { $0 == "@AppleNotOnBattery" }.joined(separator: " ")
    }

    /// Only `/etc/crontab` and `/etc/cron.d/*` carry a user column; user crontabs never do.
    private static func hasUserColumn(_ path: String) -> Bool {
        return path.hasSuffix("/etc/crontab") || path.contains("/etc/cron.d/")
    }

    /// Common command names that must never be mistaken for a user column.
    private static let commandNames: Set<String> = ["curl", "bash", "sh", "zsh", "python", "python3", "osascript", "nc", "perl", "ruby", "wget"]

    /// Vixie cron special schedule strings (must be handled before 5-field path).
    private static let vixieSpecials: Set<String> = [
        "@reboot", "@yearly", "@annually", "@monthly",
        "@weekly", "@daily", "@midnight", "@hourly",
    ]

    /// Parse classic crontab line: Vixie specials (`@reboot`…), user crontab (5 fields + cmd),
    /// or system/cron.d (6: schedule + user + cmd).
    private func parseCronLine(_ line: String, defaultUser: String, hasUserColumn: Bool) -> CronEntry? {
        let tokens = Array(tokenizeCron(line).drop { $0 == "@AppleNotOnBattery" })
        guard !tokens.isEmpty else { return nil }
        return tokens[0].hasPrefix("@")
            ? parseVixieEntry(tokens, defaultUser: defaultUser, hasUserColumn: hasUserColumn)
            : parseClassicEntry(tokens, defaultUser: defaultUser, hasUserColumn: hasUserColumn)
    }

    private func parseVixieEntry(_ tokens: [String], defaultUser: String, hasUserColumn: Bool) -> CronEntry? {
        let head = tokens[0].lowercased()
        guard Self.vixieSpecials.contains(head) else { return nil }
        let rest = Array(tokens.dropFirst())
        guard !rest.isEmpty else { return nil }
        let hasExplicitUser = hasUserColumn && isUserToken(rest[0]) && rest.count >= 2
        let user = hasExplicitUser ? rest[0] : defaultUser
        let command = commandText(Array(rest.dropFirst(hasExplicitUser ? 1 : 0)))
        return CronEntry(schedule: head, user: user, command: command)
    }

    private func parseClassicEntry(_ tokens: [String], defaultUser: String, hasUserColumn: Bool) -> CronEntry? {
        guard tokens.count >= 6 else { return nil }
        let scheduleFields = Array(tokens.prefix(5))
        let rest = Array(tokens.dropFirst(5))
        guard !rest.isEmpty else { return nil }
        let schedule = scheduleFields.joined(separator: " ")
        let hasExplicitUser = hasUserColumn && isUserToken(rest[0]) && rest.count >= 2
        let user = hasExplicitUser ? rest[0] : defaultUser
        let command = commandText(Array(rest.dropFirst(hasExplicitUser ? 1 : 0)))
        return CronEntry(schedule: schedule, user: user, command: command)
    }

    private func isUserToken(_ token: String) -> Bool {
        !Self.commandNames.contains(token) && !token.contains("/") && !token.contains("$") && !token.contains("=")
            && token.rangeOfCharacter(from: .letters) != nil && token.count < 32
    }

    private func tokenizeCron(_ line: String) -> [String] {
        // Split on whitespace but keep command intact by joining after schedule fields.
        line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
    }

    // MARK: - periodic

    private func parsePeriodic(at url: URL, root: ArtifactRoot) -> EventEnvelope? {
        let path = root.relativePath(url)
        let schedule: String
        if path.contains("/daily/") {
            schedule = "daily"
        } else if path.contains("/weekly/") {
            schedule = "weekly"
        } else if path.contains("/monthly/") {
            schedule = "monthly"
        } else {
            schedule = "periodic"
        }

        // Prefer shebang / first non-comment line as command summary; fall back to path.
        var command = path
        if let text = ArtifactIO.text(contentsOf: url) {
            for raw in text.split(whereSeparator: \.isNewline) {
                let line = String(raw).trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                command = line
                break
            }
        }

        return makePersistenceEvent(
            CronEntry(schedule: schedule, user: "root", command: command, kind: "periodic"),
            sourceURL: url,
            lineNo: 0
        )
    }

    // MARK: - event

    private func makePersistenceEvent(_ entry: CronEntry, sourceURL: URL, lineNo: Int) -> EventEnvelope? {
        let trimmed = entry.command.trimmingCharacters(in: .whitespaces)
        // An at job counts even when no command can be read from it.
        guard !trimmed.isEmpty || entry.kind == "at" else { return nil }

        var fields: [String: String] = [
            "persistence.kind": entry.kind,
            "persistence.schedule": entry.schedule,
            "persistence.command": trimmed,
            "persistence.path": ArtifactRoot.pathKey(sourceURL),
            FieldTaxonomy.filePath: ArtifactRoot.pathKey(sourceURL),
            FieldTaxonomy.eventType: "persistence.item",
            FieldTaxonomy.userName: entry.user,
        ]
        if lineNo > 0 {
            fields["persistence.line"] = String(lineNo)
        }
        // First token as process path when absolute
        let first = trimmed.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        if first.hasPrefix("/") {
            fields[FieldTaxonomy.processPath] = first
            fields["persistence.program"] = first
        }

        var entities: [EntityID] = [
            EntityID(kind: .persistence, value: "\(entry.kind)|\(entry.schedule)|\(trimmed)"),
            .file(path: ArtifactRoot.pathKey(sourceURL)),
        ]
        if !entry.user.isEmpty {
            entities.append(.user(name: entry.user))
        }
        if first.hasPrefix("/") {
            entities.append(.file(path: first))
        }

        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "persistence.item",
                label: "CRON"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: fileMTime(sourceURL),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: entities,
                properties: fields,
                provenance: ArtifactRoot.pathKey(sourceURL),
                confidence: entry.kind == "periodic" ? 0.92 : 0.96
            ),
            fromFileTime: true
        )
    }

    private struct CronEntry {
        let schedule: String
        let user: String
        let command: String
        let kind: String

        init(schedule: String, user: String, command: String, kind: String = "cron") {
            self.schedule = schedule
            self.user = user
            self.command = command
            self.kind = kind
        }
    }

    private func cronUser(from url: URL, root: ArtifactRoot) -> String? {
        if let user = root.user(of: url) { return user }
        // cron.d filename sometimes is username
        let base = url.lastPathComponent
        if base != "crontab" && !base.contains(".") && base.rangeOfCharacter(from: .letters) != nil {
            return base
        }
        return nil
    }

    private func fileMTime(_ url: URL) -> Date {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
    }
}

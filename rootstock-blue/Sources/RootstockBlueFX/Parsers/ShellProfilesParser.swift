import Foundation
import RootstockBlueCore

/// Shell initialization / profile files - persistence & environment hijack surface.
///
/// Complements `TerminalParser` (command history) with init-time execution
/// (`.zshrc`, `.bash_profile`, `/etc/profile`, …). High-ROI LotL path (T1546.004):
/// PATH prepend, aliases, `DYLD_INSERT_LIBRARIES`, `curl|sh` in profiles.
///
/// Emits stable `persistence.*` fields, entity IDs, and heuristic risk tags for
/// fixture-backed detections.
public struct ShellProfilesParser: ArtifactParser {
    private struct ProfileContext {
        let url: URL
        let path: String
        let scope: String
        let user: String
    }

    private struct ProfileLine {
        let context: ProfileContext
        let text: String
        let number: Int
        let risks: [String]
    }

    public let manifest = PluginManifest(id: "SHELLPROFILES")

    public init() {}

    private static let profileNames: Set<String> = [
        ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout",
        ".bashrc", ".bash_profile", ".bash_login", ".bash_logout",
        ".profile",
        "zshrc", "zprofile", "zshenv", "bashrc", "profile",
    ]

    private static let systemRelatives = [
        "etc/profile", "private/etc/profile",
        "etc/zshrc", "private/etc/zshrc",
        "etc/zprofile", "private/etc/zprofile",
        "etc/bashrc", "private/etc/bashrc",
        "etc/zshenv", "private/etc/zshenv",
    ]

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var seen = PathDeduper()
        return root.inEvidence(systemProfileEvents(root, seen: &seen) + discoveredProfileEvents(root, seen: &seen))
    }

    private func systemProfileEvents(_ root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        var events: [EventEnvelope] = []
        for rel in Self.systemRelatives {
            if let url = root.firstExisting([rel]) {
                if seen.insert(url) {
                    events.append(contentsOf: parseProfile(at: url, scope: "system", user: "root"))
                }
            }
        }
        return events
    }

    private func discoveredProfileEvents(_ root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        var events: [EventEnvelope] = []
        for url in root.enumerate(matching: { isProfileFile($0, root: root) }) {
            if !seen.insert(url) { continue }
            let user = profileUser(url, root: root)
            let scope = profileScope(url, user: user, root: root)
            events.append(contentsOf: parseProfile(at: url, scope: scope, user: user))
        }
        return events
    }

    private func isProfileFile(_ url: URL, root: ArtifactRoot) -> Bool {
        let name = url.lastPathComponent
        return Self.profileNames.contains(name) || (root.relativePath(url).contains("/profile.d/") && (name.hasSuffix(".sh") || name.hasSuffix(".zsh")))
    }

    private func profileUser(_ url: URL, root: ArtifactRoot) -> String { root.user(of: url) ?? (root.relativePath(url).contains("/etc/") ? "root" : "unknown") }
    private func profileScope(_ url: URL, user: String, root: ArtifactRoot) -> String {
        user == "root" || root.relativePath(url).contains("/etc/") ? "system" : "user"
    }

    private func parseProfile(at url: URL, scope: String, user: String) -> [EventEnvelope] {
        guard let text = ArtifactIO.text(contentsOf: url) else { return [] }
        let pathKey = ArtifactRoot.pathKey(url)
        let context = ProfileContext(url: url, path: pathKey, scope: scope, user: user)
        let events = continuedShellLines(text).compactMap {
            lineEvent($0.text, lineNumber: $0.number, context: context)
        }
        return events.isEmpty ? [emptyProfileEvent(context)] : events
    }

    private func lineEvent(_ raw: String, lineNumber: Int, context: ProfileContext) -> EventEnvelope? {
        let line = raw.trimmingCharacters(in: .whitespaces)
        guard !line.isEmpty, !line.hasPrefix("#") else { return nil }
        let risks = riskTags(for: line)
        let profileLine = ProfileLine(context: context, text: line, number: lineNumber, risks: risks)
        let program = absoluteProgram(in: line)
        var fields = profileFields(profileLine)
        if let program { fields[FieldTaxonomy.processPath] = program; fields["persistence.program"] = program }
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "persistence.item",
                label: "SHELLPROFILES"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: fileMTime(context.url),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: profileEntities(profileLine, program: program),
                properties: fields,
                provenance: context.path,
                confidence: risks.isEmpty ? 0.9 : 0.96
            ),
            fromFileTime: true
        )
    }

    private func absoluteProgram(in line: String) -> String? { line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "|" || $0 == ";" }).map(String.init).first { $0.hasPrefix("/") } }
    private func profileFields(_ line: ProfileLine) -> [String: String] { var fields = ["persistence.kind":"shell_profile", "persistence.path":line.context.path, "persistence.command":line.text, "persistence.line":String(line.number), "shell.profile_scope":line.context.scope, FieldTaxonomy.filePath:line.context.path, FieldTaxonomy.eventType:"persistence.item", FieldTaxonomy.userName:line.context.user]; if !line.risks.isEmpty { fields["persistence.risk_tags"] = line.risks.joined(separator:","); fields["shell.risk"] = line.risks.joined(separator:",") }; return fields }
    private func profileEntities(_ line: ProfileLine, program: String?) -> [EntityID] { var entities:[EntityID] = [EntityID(kind:.persistence,value:"shell_profile|\(line.context.path)|\(line.number)"),.file(path:line.context.path),.user(name:line.context.user)]; if let program { entities.append(.file(path:program)) }; return entities }
    private func emptyProfileEvent(_ context: ProfileContext) -> EventEnvelope { parsedEvent(
        identity: EventEnvelope.Identity(
            kind: "persistence.item",
            label: "SHELLPROFILES"
        ),
        capture: EventEnvelope.Capture(
            source: .parser,
            eventTime: fileMTime(context.url),
            collectedAt: Date()
        ),
        payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind:.persistence,value:"shell_profile|\(context.path)"),.file(path:context.path),.user(name:context.user)],
            properties: ["persistence.kind":"shell_profile","persistence.path":context.path,"persistence.command":"(empty or comments only)","shell.profile_scope":context.scope,"shell.profile_name":context.url.lastPathComponent,FieldTaxonomy.filePath:context.path,FieldTaxonomy.eventType:"persistence.item",FieldTaxonomy.userName:context.user],
            provenance: context.path,
            confidence: 0.75
        ),
        fromFileTime: true
    ) }

    /// Heuristic risk tags for blue-team triage (not a full sandbox).
    private func riskTags(for line: String) -> [String] {
        let lower = line.lowercased()
        return dyldRisk(lower) + curlRisk(line) + wgetRisk(line) + temporaryRisk(lower) + base64Risk(lower) + evalRisk(lower) + pathRisk(lower) + aliasRisk(lower)
    }

    private func dyldRisk(_ line: String) -> [String] { line.contains("dyld_insert_libraries") ? ["dyld_insert"] : [] }
    private func curlRisk(_ line: String) -> [String] { Self.feedsShell("curl", in: line) ? ["curl_pipe_shell"] : [] }
    private func wgetRisk(_ line: String) -> [String] { Self.feedsShell("wget", in: line) ? ["wget_pipe_shell"] : [] }
    private func temporaryRisk(_ line: String) -> [String] { line.contains("/tmp/") || line.contains("/var/tmp/") || line.contains("/dev/shm") ? ["tmp_path"] : [] }
    private func base64Risk(_ line: String) -> [String] { line.contains("base64") && (line.contains("-d") || line.contains("decode")) ? ["base64_decode"] : [] }
    private func evalRisk(_ line: String) -> [String] { line.hasPrefix("eval ") || line.contains("$(curl") || line.contains("`curl") ? ["eval_remote"] : [] }
    private func pathRisk(_ line: String) -> [String] { line.contains("export path=") || line.hasPrefix("path=") ? ["path_override"] : [] }
    private func aliasRisk(_ line: String) -> [String] { line.contains("alias ") && (line.contains("sudo=") || line.contains("ssh=")) ? ["alias_hijack"] : [] }

    static func feedsShell(_ tool: String, in line: String) -> Bool {
        ShellDownload.runs(tool, in: line)
    }

    private func fileMTime(_ url: URL) -> Date {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
    }
}

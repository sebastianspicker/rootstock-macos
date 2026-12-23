/// Offline forensic parser: AutostartParser - fixture-backed IR events (no secret export).
import Foundation
import RootstockBlueCore
import RootstockMacFacts

public struct AutostartParser: ArtifactParser {
    public let manifest = PluginManifest(id: "AUTOSTART")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        let plists = root.enumerate { url in
            guard url.pathExtension == "plist" else { return false }
            let path = root.relativePath(url)
            return path.contains("LaunchAgents")
                || path.contains("LaunchDaemons")
                || path.contains("LaunchItems")
        }.filter { !ArtifactIO.isEmptyGuess($0) }

        var events: [EventEnvelope] = []
        for plistURL in plists {
            if let event = parsePlist(at: plistURL, root: root) {
                events.append(event)
            }
        }
        return root.inEvidence(events)
    }

    private struct PlistDetails {
        let kind: String
        let label: String
        let url: URL
        let program: String
        let arguments: [String]
        let runAtLoad: Bool
        let keepAlive: Bool
    }

    private func persistenceKind(for path: String) -> String {
        if path.contains("LaunchDaemons") { return "launch_daemon" }
        if path.contains("LaunchAgents") { return "launch_agent" }
        return "launch_item"
    }

    private func persistenceFields(_ details: PlistDetails) -> [String: String] {
        var fields: [String: String] = [
            "persistence.kind": details.kind,
            "persistence.label": details.label,
            "persistence.path": details.url.path,
            "persistence.program": details.program,
            "persistence.program_arguments": details.arguments.joined(separator: " "),
            "persistence.run_at_load": details.runAtLoad ? "true" : "false",
            "persistence.keep_alive": details.keepAlive ? "true" : "false",
            "persistence.parser": "LaunchdPlistFacts",
            FieldTaxonomy.filePath: details.url.path,
            FieldTaxonomy.btmItemPath: details.url.path,
            FieldTaxonomy.btmItemType: details.kind,
            FieldTaxonomy.eventType: "persistence.item",
        ]
        if !details.program.isEmpty { fields[FieldTaxonomy.processPath] = details.program }
        let tags = writableFolderTags([details.program] + details.arguments)
        if !tags.isEmpty { fields[FieldTaxonomy.persistenceRiskTags] = tags.joined(separator: ",") }
        return fields
    }

    /// Paths as the Mac sees them, so that `tmp` in a home folder is not the system's.
    private static let writableFolders = [
        "temporary_program": ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"],
        "shared_program": ["/Users/Shared/"],
    ]

    /// An interpreter is often the program and the file that runs its argument.
    private func writableFolderTags(_ paths: [String]) -> [String] {
        Self.writableFolders.filter { _, folders in
            paths.contains { path in folders.contains { path.hasPrefix($0) } }
        }.keys.sorted()
    }

    private func persistenceEntities(kind: String, label: String, url: URL, program: String) -> [EntityID] {
        var entities: [EntityID] = [
            EntityID(kind: .persistence, value: "\(kind)|\(label)"),
            .file(path: url.path),
        ]
        if !program.isEmpty { entities.append(.file(path: program)) }
        return entities
    }

    private func parsePlist(at url: URL, root: ArtifactRoot) -> EventEnvelope? {
        guard let dict = ArtifactIO.plistDict(contentsOf: url) else { return nil }
        let summary = LaunchdPlistFacts.summarize(path: root.relativePath(url), dict: dict)
        let details = PlistDetails(
            kind: persistenceKind(for: root.relativePath(url)),
            label: summary.label ?? url.deletingPathExtension().lastPathComponent,
            url: url,
            program: summary.program ?? summary.programArguments.first ?? "",
            arguments: summary.programArguments,
            runAtLoad: summary.runAtLoad,
            keepAlive: summary.keepAlive
        )
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        let mtime = (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "persistence.item",
                label: "AUTOSTART"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: mtime,
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: persistenceEntities(kind: details.kind, label: details.label, url: url, program: details.program),
                properties: persistenceFields(details),
                provenance: url.path,
                confidence: 0.98
            ),
            fromFileTime: true
        )
    }
}

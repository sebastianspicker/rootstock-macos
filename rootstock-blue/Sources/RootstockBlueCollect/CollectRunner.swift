import Darwin
import Foundation
import RootstockBlueCore
import RootstockBlueCase

/// Executes collection packs against a host path or fixture tree, writing into a case.
/// Preflight is reported honestly; for offline fixture trees, use `skipStrictPreflight: true`.
public struct CollectRunner: Sendable {
    public var skipStrictPreflight: Bool

    public init(skipStrictPreflight: Bool = false) {
        self.skipStrictPreflight = skipStrictPreflight
    }

    public struct Result: Sendable {
        public var packName: String
        public var filesCopied: Int
        public var eventsWritten: Int
        public var preflight: PreflightReport
        /// Everything the pack found or looked for and did not copy.
        public var skipped: Int
        /// The part of `skipped` that is missing evidence: not withheld by design, not merely absent.
        public var lost: Int
        public var notes: [String]
        /// Set when the case stopped taking data: no collection events were recorded.
        public var stopReason: String?
    }

    public func run(
        pack: CollectionPack,
        sourceRoot: URL,
        into package: CasePackage,
        actor: String = NSUserName()
    ) throws -> Result {
        try run(
            pack: pack,
            sourceRoot: sourceRoot,
            into: package,
            actor: actor,
            afterSourceFileOpen: nil
        )
    }

    /// Internal synchronization seam for regression coverage. The hook runs
    /// only after `openat` has anchored the regular source file descriptor.
    func run(
        pack: CollectionPack,
        sourceRoot: URL,
        into package: CasePackage,
        actor: String = NSUserName(),
        afterSourceFileOpen: ((String) throws -> Void)?
    ) throws -> Result {
        let preflight = Preflight.check(for: pack, offlineFixtureMode: skipStrictPreflight)
        if !skipStrictPreflight {
            try Preflight.enforce(preflight)
        }

        let root = try Self.validatedSourceRoot(sourceRoot)
        try Self.requireKnownArtifacts(pack, under: root)
        let collection = try Self.collectArtifactEvents(
            pack: pack,
            sourceRoot: root,
            package: package,
            afterSourceFileOpen: afterSourceFileOpen
        )
        let walk = collection.walk
        var eventsWritten = 0
        // After a stop the case already holds its stop record, and another write could lock it.
        if collection.stopReason == nil {
            let events = collection.events + [Self.summaryEvent(for: pack, filesCopied: collection.events.count)]
            // A repeated run would skip the copied files, so their summary cannot be written again.
            let step = collection.events.isEmpty ? package : package.continuingEarlierWrite()
            try CaseEventSink(package: step, actor: actor).append(
                events,
                custody: EventCustodyNote(
                    action: "collect",
                    detail: "pack=\(pack.name) files=\(collection.events.count) events=\(events.count) root=\(sourceRoot.path)"
                        + " skipped=\(walk.skipped)" + CustodyNotes.joined(walk.notes)
                )
            )
            eventsWritten = events.count
        }

        return Result(
            packName: pack.name,
            filesCopied: collection.events.count,
            eventsWritten: eventsWritten,
            preflight: preflight,
            skipped: walk.skipped,
            lost: walk.losses.count,
            notes: walk.notes,
            stopReason: collection.stopReason
        )
    }

    /// A name without "/" must be a known artifact or exist at the source root;
    /// a typo would otherwise collect nothing.
    private static func requireKnownArtifacts(_ pack: CollectionPack, under root: URL) throws {
        for artifact in pack.artifacts where !artifact.unicodeScalars.contains("/") && !isKnownArtifact(artifact) {
            var info = stat()
            guard lstat(root.appendingPathComponent(artifact).path, &info) != 0 else { continue }
            let known = artifactPathGroups.flatMap(\.names).sorted().joined(separator: ", ")
            throw RootstockBlueError.io("collection pack names an unknown artifact: \(artifact) (known: \(known))")
        }
    }

    private static func collectArtifactEvents(
        pack: CollectionPack,
        sourceRoot: URL,
        package: CasePackage,
        afterSourceFileOpen: ((String) throws -> Void)?
    ) throws -> (events: [EventEnvelope], walk: Walk, stopReason: String?) {
        var walk = Walk()
        let planned = try planArtifacts(pack: pack, sourceRoot: sourceRoot, into: &walk)
        noteShellHistoryLeftOut(by: pack, into: &walk)

        // Sources are opened one at a time inside the batch so a large folder cannot exhaust
        // descriptors. A source that changed or vanished since planning is skipped, never followed.
        let items = planned.map { entry in
            CasePackage.ArtifactCopy(
                relativeName: "\(pack.name)/\(entry.relativePath)",
                sourceDescription: sourceRoot.appendingPathComponent(entry.relativePath).path
            ) {
                guard let source = try openValidatedSourceFile(relativePath: entry.relativePath, under: sourceRoot) else {
                    return nil
                }
                do {
                    try afterSourceFileOpen?(entry.relativePath)
                } catch {
                    _ = close(source.descriptor)
                    throw error
                }
                return source.descriptor
            }
        }
        let batch = try package.placeArtifacts(items, stopNotes: walk.notes)

        var events: [EventEnvelope] = []
        for (entry, outcome) in zip(planned, batch.outcomes) {
            switch outcome {
            case .unavailable:
                walk.vanished(
                    "changed or vanished after planning, not copied: \(entry.relativePath)",
                    path: entry.relativePath, walked: entry.walked
                )
            case .skipped(let reason):
                walk.lose("not copied: \(entry.relativePath) (\(reason))")
            case .notAttempted:
                walk.lose("not attempted after the write failure: \(entry.relativePath)")
            case .copied:
                events.append(artifactEvent(
                    pack: pack,
                    artifact: entry.artifact,
                    sourceURL: sourceRoot.appendingPathComponent(entry.relativePath).standardizedFileURL,
                    relativePath: entry.relativePath,
                    destinationName: "\(pack.name)/\(entry.relativePath)"
                ))
            }
        }
        return (events, walk, batch.stopReason)
    }

    /// Activity and triage packs read as complete, so they say what they leave out.
    private static let packsExpectedToCoverShellHistory: Set<String> = [
        "triage-lite", "forensic-triage", "post-incident-ir", "browser", "collab",
    ]

    private static func noteShellHistoryLeftOut(by pack: CollectionPack, into walk: inout Walk) {
        guard packsExpectedToCoverShellHistory.contains(pack.name),
              !pack.artifacts.contains("shell_history")
        else { return }
        walk.remark("shell history not collected by this pack; `collect shell-history` collects it (it can hold passwords)")
    }

    private static func artifactEvent(
        pack: CollectionPack,
        artifact: String,
        sourceURL: URL,
        relativePath: String,
        destinationName: String
    ) -> EventEnvelope {
        EventEnvelope(
            identity: .init(kind: "collect.artifact", label: "collect.\(pack.name)"),
            capture: .init(source: .collect),
            payload: .init(entityRefs: [.file(path: destinationName)], properties: [
                "collect.pack": pack.name,
                "collect.artifact": artifact,
                "collect.source_path": sourceURL.path,
                "collect.relative": relativePath,
                FieldTaxonomy.filePath: destinationName,
                FieldTaxonomy.eventType: "collect.artifact",
            ], provenance: sourceURL.path,
            confidence: 1.0
            )
        )
    }

    private static func summaryEvent(for pack: CollectionPack, filesCopied: Int) -> EventEnvelope {
        EventEnvelope(
            identity: .init(kind: "collect.summary", label: "collect.\(pack.name)"),
            capture: .init(source: .collect),
            payload: .init(entityRefs: [], properties: [
                "collect.pack": pack.name,
                "collect.files_copied": String(filesCopied),
                "collect.artifact_count": String(pack.artifacts.count),
                FieldTaxonomy.eventType: "collect.summary",
            ],
            confidence: 1.0
            )
        )
    }

    /// Map logical artifact names to relative paths under a macOS-like tree.
    private static let artifactPathGroups = coreArtifactPathGroups + persistenceArtifactPathGroups + residualArtifactPathGroups

    static func isKnownArtifact(_ name: String) -> Bool {
        let normalizedName = name.lowercased()
        return artifactPathGroups.contains { $0.names.contains(normalizedName) }
    }

    public static func artifactPaths(for name: String) -> [String] {
        let normalizedName = name.lowercased()
        return artifactPathGroups.first { $0.names.contains(normalizedName) }?.paths ?? [name]
    }
}

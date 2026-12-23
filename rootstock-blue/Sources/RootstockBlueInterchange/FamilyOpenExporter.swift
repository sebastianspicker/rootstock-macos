import CryptoKit
import Foundation
import RootstockBlueCase
import RootstockBlueCore

/// Optional DD-011 family open-export (schema v1) for Neo4j import from a case.
public enum FamilyOpenExporter: Sendable {
    public static let schemaVersion = 1
    public static let source = "rootstock-blue"

    public static let nodeTypes = ["Finding", "Host", "LaunchItem", "Protection"]
    public static let edgeVocabulary = ["HAS_FINDING", "HAS_LAUNCH_ITEM", "HAS_PROTECTION"]

    /// Build export from case timeline events (subset: host + protections + persistence + findings).
    public static func build(
        events: [EventEnvelope],
        caseName: String = "case",
        scopeName: String = "rootstock-blue-case",
        scanProfile: String = "offline-dfir",
        generatedAt: Date = Date()
    ) -> [String: Any] {
        let fallback = hostName(from: events, fallback: caseName)
        var graph = FamilyOpenGraph(fallbackHost: fallback, caseName: caseName, events: events)
        for event in events {
            graph.append(event)
        }
        return graph.export(scopeName: scopeName, scanProfile: scanProfile, generatedAt: generatedAt)
    }

    /// Case-aware export path: verify before reading and publish outside the
    /// package with staged, no-clobber semantics.
    @discardableResult
    public static func writeJSON(
        from package: CasePackage,
        to url: URL,
        scopeName: String = "rootstock-blue-case"
    ) throws -> Int {
        let events = try package.loadAllEvents()
        let dict = build(events: events, caseName: package.manifest.name, scopeName: scopeName)
        let data = try JSONSerialization.data(
            withJSONObject: dict,
            options: [.prettyPrinted, .sortedKeys]
        )
        try CaseOutputWriter.write(data, from: package, to: url)
        return events.count
    }

    /// Family open-export v1 identity rule: a readable normalized prefix plus
    /// SHA-256 of the canonical raw key. The digest avoids collisions caused by
    /// replacing distinct punctuation with the same readable character.
    static func nodeID(type: String, rawKey: String) -> String {
        "\(type):\(readablePrefix(rawKey))--\(sha256(rawKey))"
    }

    private static func readablePrefix(_ value: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
        let scalars = value.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }
        let normalized = String(scalars)
        return normalized.isEmpty ? "item" : String(normalized.prefix(80))
    }

    private static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// The host of events that belong to no imported scan: parsed or live evidence first.
    private static func hostName(from events: [EventEnvelope], fallback: String) -> String {
        for type in [EventVocabulary.postureHost, EventVocabulary.collectorScanMeta] {
            for event in events where event.eventType == type {
                if let hostName = event.fields["host.hostname"] ?? event.fields["collector.hostname"], !hostName.isEmpty {
                    return hostName
                }
            }
        }
        return fallback
    }
}

import Foundation
import RootstockBlueCase
import RootstockBlueCore
import RootstockMacFacts

/// Import a core Rootstock collector `scan.json` into a blue case as timeline events.
///
/// Family bridge (DD-011): optional, fail-closed on missing required meta.
/// Provenance: `sourcePlugin` values use `collector.*` prefix.
public enum ScanJSONImporter: Sendable {
    private struct ScanContext {
        let id: String
        let host: String
        let capturedAt: Date
        let timestampMissing: Bool
    }

    public struct Summary: Sendable, Equatable {
        public var tccEvents: Int
        public var launchItemEvents: Int
        public var metaNotes: Int
        /// The scan's own errors and everything in it that could not be imported.
        public var gaps: [String] = []
        /// What the collector explains about its values; nothing is missing because of these.
        public var notes: [String] = []

        public var totalEvents: Int { tccEvents + launchItemEvents + metaNotes }
    }

    /// Parse collector scan JSON data into `EventEnvelope`s (does not write the case).
    /// Blue imports the scan's identity, `tcc_grants`, `launch_items` and `errors`; the other
    /// sections of a scan are not read and are not reported as gaps.
    public static func events(from data: Data) throws -> (events: [EventEnvelope], summary: Summary) {
        let root = try scanRoot(from: data)
        let context = scanContext(root)
        let grants = section(
            "tcc_grants", of: root, fields: .init(text: ["service", "client", "scope"], scalar: ["auth_value"], identity: ["service", "client"])
        )
        let items = section(
            "launch_items", of: root, fields: .init(text: ["label", "path", "program", "type"], identity: ["label", "path"])
        )
        let hostGap = context.host.isEmpty ? ["hostname: missing"] : []
        let reported = scanErrors(root)
        let gaps = hostGap + grants.gaps + items.gaps + reported.gaps
        var events = [metadataEvent(root: root, context: context, gaps: gaps, notes: reported.notes)]
        let tccEvents = importedTCCEvents(grants.elements, context: context)
        let launchEvents = importedLaunchEvents(items.elements, context: context)
        events.append(contentsOf: tccEvents)
        events.append(contentsOf: launchEvents)
        let summary = Summary(tccEvents: tccEvents.count, launchItemEvents: launchEvents.count, metaNotes: 1, gaps: gaps, notes: reported.notes)
        return (events, summary)
    }

    private static func scanRoot(from data: Data) throws -> [String: Any] {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw RootstockBlueError.io("scan.json root must be an object")
        }
        guard let scanID = root["scan_id"] as? String, !scanID.isEmpty else {
            throw RootstockBlueError.io("scan.json missing scan_id")
        }
        return root
    }

    private static func scanContext(_ root: [String: Any]) -> ScanContext {
        let id = root["scan_id"] as? String ?? ""
        let host = root["hostname"] as? String ?? ""
        // Never substitute ingest time: a missing or unparseable timestamp becomes the epoch sentinel plus a marker.
        let parsed = parseISO8601(root["timestamp"] as? String).flatMap { CaseTimestamp.isStorable($0) ? $0 : nil }
        return ScanContext(
            id: id,
            host: host,
            capturedAt: parsed ?? Date(timeIntervalSince1970: 0),
            timestampMissing: parsed == nil
        )
    }

    private static func marked(_ properties: [String: String], context: ScanContext) -> [String: String] {
        guard context.timestampMissing else { return properties }
        var result = properties
        result["timestamp_missing"] = "true"
        return result
    }

    private struct SectionFields {
        var text: [String]
        var scalar: [String] = []
        /// An element with none of these names nothing and is dropped.
        var identity: [String]
    }

    private static let shownGaps = 20

    /// The usable objects of one scan section, plus a note for anything that had to be left out.
    private static func section(
        _ name: String, of root: [String: Any], fields: SectionFields
    ) -> (elements: [[String: Any]], gaps: [String]) {
        guard let value = root[name] else { return ([], ["\(name): missing"]) }
        guard let list = value as? [Any] else { return ([], ["\(name): not a list, section rejected"]) }
        var elements: [[String: Any]] = []
        var notes: [String] = []
        var dropped = 0
        for (index, entry) in list.enumerated() {
            guard var element = entry as? [String: Any] else {
                dropped += 1
                continue
            }
            for key in wrongTypes(element, fields: fields) {
                notes.append("\(name)[\(index)].\(key): wrong type")
                element[key] = nil
            }
            guard fields.identity.contains(where: { !(element[$0] as? String ?? "").isEmpty }) else {
                notes.append("\(name)[\(index)]: no usable \(fields.identity.joined(separator: " or ")), dropped")
                continue
            }
            elements.append(element)
        }
        if notes.count > shownGaps { notes = notes.prefix(shownGaps) + ["\(name): \(notes.count - shownGaps) more notes"] }
        if dropped > 0 { notes.append("\(name): \(dropped) element(s) not an object, dropped") }
        return (elements, notes)
    }

    /// JSON null stands for "not set" and is accepted.
    private static func wrongTypes(_ element: [String: Any], fields: SectionFields) -> [String] {
        let present = { (key: String) -> Any? in element[key].flatMap { $0 is NSNull ? nil : $0 } }
        return fields.text.filter { present($0).map { !($0 is String) } ?? false }
            + fields.scalar.filter { present($0).map { !($0 is String || $0 is NSNumber) } ?? false }
    }

    /// The scan's `errors`. An entry marked as a note explains a value and is no gap.
    private static func scanErrors(_ root: [String: Any]) -> (gaps: [String], notes: [String]) {
        guard let value = root["errors"] else { return (["errors: missing"], []) }
        guard let list = value as? [Any] else { return (["errors: not a list"], []) }
        let isNote = { (entry: Any) in (entry as? [String: Any])?["note"] as? Bool == true }
        return (
            entryTexts(list.filter { !isNote($0) }, prefix: "scan error: "),
            entryTexts(list.filter(isNote), prefix: "")
        )
    }

    private static func entryTexts(_ entries: [Any], prefix: String) -> [String] {
        let shown = 20
        var texts = entries.prefix(shown).map { entry -> String in
            guard let entry = entry as? [String: Any], let message = entry["message"] as? String else {
                return "\(prefix)unreadable entry"
            }
            return "\(prefix)\(entry["source"] as? String ?? "unknown"): \(message.prefix(300))"
        }
        if entries.count > shown { texts.append("\(prefix)\(entries.count - shown) more") }
        return texts
    }

    private static func metadataEvent(root: [String: Any], context: ScanContext, gaps: [String], notes: [String]) -> EventEnvelope {
        var properties = [
            "collector.scan_id": context.id,
            "collector.hostname": context.host,
            "collector.macos_version": root["macos_version"] as? String ?? "",
            "collector.version": root["collector_version"] as? String ?? "",
            "family.source": "collector",
            FieldTaxonomy.eventType: EventVocabulary.collectorScanMeta,
        ]
        if !gaps.isEmpty { properties["collector.gaps"] = gaps.joined(separator: "; ") }
        if !notes.isEmpty { properties["collector.notes"] = notes.joined(separator: "; ") }
        return EventEnvelope(
            identity: .init(kind: "collector.scan_meta", label: "collector.meta"),
            capture: .init(source: .parser, eventTime: context.capturedAt),
            payload: .init(
                entityRefs: [.init(kind: .host, value: context.host.isEmpty ? context.id : context.host)],
                properties: marked(properties, context: context),
                provenance: "scan_id:\(context.id)"
            )
        )
    }

    private static func importedTCCEvents(_ grants: [[String: Any]], context: ScanContext) -> [EventEnvelope] {
        grants.map { grant in
            let service = grant["service"] as? String ?? ""
            let client = grant["client"] as? String ?? ""
            return EventEnvelope(
                identity: .init(kind: "tcc.grant", label: "collector.tcc"),
                capture: .init(source: .parser, eventTime: context.capturedAt),
                payload: .init(
                    entityRefs: [.init(kind: .tcc, value: "\(service)|\(client)")],
                    properties: marked(tccProperties(grant, scanID: context.id, service: service, client: client), context: context),
                    provenance: "scan_id:\(context.id)",
                    confidence: 0.9
                )
            )
        }
    }

    private static func tccProperties(_ grant: [String: Any], scanID: String, service: String, client: String) -> [String: String] {
        [
            FieldTaxonomy.tccService: service,
            "tcc.service_display": TCCServiceCatalog.displayName(for: service),
            FieldTaxonomy.tccIdentity: client,
            "tcc.scope": grant["scope"] as? String ?? "",
            "tcc.auth_value": grant["auth_value"].map { "\($0)" } ?? "",
            "collector.scan_id": scanID,
            "family.source": "collector",
            FieldTaxonomy.eventType: EventVocabulary.tccGrant,
        ]
    }

    private static func importedLaunchEvents(_ items: [[String: Any]], context: ScanContext) -> [EventEnvelope] {
        items.map { item in
            let label = item["label"] as? String ?? ""
            let path = item["path"] as? String ?? ""
            return EventEnvelope(
                identity: .init(kind: "persistence.launch_item", label: "collector.persistence"),
                capture: .init(source: .parser, eventTime: context.capturedAt),
                payload: .init(
                    entityRefs: [.init(kind: .process, value: label.isEmpty ? path : label)],
                    properties: marked(launchProperties(item, scanID: context.id, label: label, path: path), context: context),
                    provenance: path.isEmpty ? "scan_id:\(context.id)" : path,
                    confidence: 0.9
                )
            )
        }
    }

    private static func launchProperties(_ item: [String: Any], scanID: String, label: String, path: String) -> [String: String] {
        [
            FieldTaxonomy.persistenceLabel: label,
            FieldTaxonomy.persistencePath: path,
            FieldTaxonomy.persistenceProgram: item["program"] as? String ?? "",
            "persist.type": item["type"] as? String ?? "",
            "collector.scan_id": scanID,
            "family.source": "collector",
            FieldTaxonomy.eventType: EventVocabulary.persistenceLaunchItem,
        ]
    }

    /// Load scan.json from disk and append events into the case package.
    @discardableResult
    public static func importIntoCase(scanURL: URL, casePackage: CasePackage) throws -> Summary {
        let data = try Data(contentsOf: scanURL)
        let (events, summary) = try events(from: data)
        let timestampNote = events.first?.fields["timestamp_missing"] == "true"
            ? "; scan timestamp missing or unparseable, events use epoch sentinel (timestamp_missing=true)"
            : ""
        let gapNote = summary.gaps.isEmpty ? "" : "; gaps: \(summary.gaps.joined(separator: "; "))"
        try casePackage.appendEventBatch(
            events,
            stream: "es",
            custody: CustodyEvent(
                actor: "rootstock-blue",
                action: "import.scan_json",
                detail: "Imported \(summary.totalEvents) events from \(scanURL.lastPathComponent)\(timestampNote)\(gapNote)"
            )
        )
        return summary
    }

    private static func parseISO8601(_ value: String?) -> Date? {
        guard let value, !value.isEmpty else { return nil }
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = frac.date(from: value) { return d }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: value)
    }
}

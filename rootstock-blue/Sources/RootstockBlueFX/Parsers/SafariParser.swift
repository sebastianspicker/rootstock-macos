import Foundation
import RootstockBlueCore

/// Safari History.db + Downloads.plist → normalized timeline events (entity-linked).
public struct SafariParser: ArtifactParser {
    public let manifest = PluginManifest(id: "SAFARI")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var events: [EventEnvelope] = []

        for db in root.enumerate(matching: {
            $0.lastPathComponent == "History.db" && root.relativePath($0).contains("Safari")
        }) {
            events.append(contentsOf: ArtifactIO.attempt(db) { try parseHistoryDB(db, root: root) })
        }

        for plist in root.enumerate(matching: {
            $0.lastPathComponent == "Downloads.plist" && root.relativePath($0).contains("Safari")
        }) {
            events.append(contentsOf: parseDownloadsPlist(plist, root: root))
        }

        return events
    }

    private func parseHistoryDB(_ url: URL, root: ArtifactRoot) throws -> [EventEnvelope] {
        let reader = try SQLiteReader(url: url)
        guard try reader.tableExists("history_visits"),
              try reader.tableExists("history_items")
        else { return [] }

        let rows = try reader.query(
            """
            SELECT
              v.id AS visit_id,
              CAST(v.visit_time AS TEXT) AS visit_time,
              COALESCE(v.title, '') AS title,
              COALESCE(i.url, '') AS url,
              COALESCE(i.domain_expansion, '') AS domain,
              COALESCE(CAST(i.visit_count AS TEXT), '') AS visit_count
            FROM history_visits v
            LEFT JOIN history_items i ON v.history_item = i.id;
            """
        )

        return rows.map { row in
            let urlString = row["url"] ?? ""
            let title = row["title"] ?? ""
            let when = Epochs.dateFromMacAbsolute(row["visit_time"] ?? "")
            return parsedEvent(
                identity: EventEnvelope.Identity(
                    kind: "browser.visit",
                    label: "SAFARI"
                ),
                capture: EventEnvelope.Capture(
                    source: .parser,
                    eventTime: when,
                    collectedAt: Date()
                ),
                payload: EventEnvelope.Payload(
                    entityRefs: urlString.isEmpty ? [] : [EntityID(kind: .file, value: urlString)],
                    properties: [
                    "browser.engine": "safari",
                    "browser.url": urlString,
                    "browser.title": title,
                    "browser.domain": row["domain"] ?? "",
                    "browser.visit_count": row["visit_count"] ?? "",
                    "browser.visit_id": row["visit_id"] ?? "",
                    FieldTaxonomy.eventType: "browser.visit",
                    FieldTaxonomy.userName: root.user(of: url) ?? "",
                ],
                    provenance: ArtifactRoot.pathKey(url),
                    confidence: 0.95
                )
            )
        }
    }

    private func parseDownloadsPlist(_ url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let object = ArtifactIO.plistObject(contentsOf: url) else { return [] }
        let entries = ArtifactIO.requiredRecordList(in: object, keys: ["DownloadHistory"], of: url)
        return entries.compactMap { downloadEvent(from: $0, sourceURL: url, root: root) }
    }

    private func downloadEvent(from entry: [String: Any], sourceURL: URL, root: ArtifactRoot) -> EventEnvelope? {
        let remote = stringValue(entry["DownloadEntryURL"]) ?? stringValue(entry["URL"]) ?? ""
        let path = stringValue(entry["DownloadEntryPath"]) ?? stringValue(entry["DownloadEntryPathRaw"]) ?? ""
        guard !remote.isEmpty || !path.isEmpty else { return nil }
        return parsedEvent(identity: EventEnvelope.Identity(kind: "browser.download", label: "SAFARI"), capture: EventEnvelope.Capture(source: .parser, eventTime: downloadTime(entry), collectedAt: Date()), payload: EventEnvelope.Payload(entityRefs: downloadReferences(path: path, remote: remote), properties: downloadFields(path: path, remote: remote, sourceURL: sourceURL, root: root), provenance: ArtifactRoot.pathKey(sourceURL), confidence: 0.9))
    }

    private func downloadTime(_ entry: [String: Any]) -> Date {
        firstDate(entry["DownloadEntryDateAddedKey"], entry["DownloadEntryDateFinishedKey"])
            ?? Date(timeIntervalSince1970: 0)
    }

    private func downloadReferences(path: String, remote: String) -> [EntityID] {
        var refs: [EntityID] = []
        if !path.isEmpty { refs.append(.file(path: path)) }
        if !remote.isEmpty { refs.append(EntityID(kind: .file, value: remote)) }
        return refs
    }

    private func downloadFields(path: String, remote: String, sourceURL: URL, root: ArtifactRoot) -> [String: String] {
        ["browser.engine": "safari", "browser.download_url": remote, "browser.download_path": path, FieldTaxonomy.filePath: path, FieldTaxonomy.eventType: "browser.download", FieldTaxonomy.userName: root.user(of: sourceURL) ?? ""]
    }
}

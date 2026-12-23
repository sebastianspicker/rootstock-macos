import Foundation
import RootstockBlueCore

/// Firefox browser history and downloads - parity with Safari/Chromium case events.
///
/// Prefers fixture-friendly `firefox_history.json` exports; also reads places.sqlite
/// when present (moz_places / moz_historyvisits / moz_annos download markers).
public struct FirefoxParser: ArtifactParser {
    public let manifest = PluginManifest(id: "FIREFOX")

    public init() {}

    static let visitRowCap = 5000
    static let annoRowCap = 2000

    private struct VisitDetails {
        let url: String
        let title: String
        let visitCount: String
        let riskTags: [String]
        let eventTime: Date
    }

    private struct DownloadDetails {
        let path: String
        let url: String
        let mimeType: String
        let riskTags: [String]
        let eventTime: Date
    }

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var events: [EventEnvelope] = []
        var seen = PathDeduper()

        // JSON inventory exports (primary for fixtures / UAC-style dumps)
        for url in root.enumerate(matching: { url in
            let name = url.lastPathComponent
            return name == "firefox_history.json"
                || name == "firefox_export.json"
                || name == "places_export.json"
        }) where seen.insert(url) {
                events.append(contentsOf: parseJSONExport(at: url, root: root))
        }

        // places.sqlite when present
        for url in root.enumerate(matching: { url in
            url.lastPathComponent == "places.sqlite"
                && root.relativePath(url).lowercased().contains("firefox")
        }) where seen.insert(url) {
                events.append(contentsOf: ArtifactIO.attempt(url) { try parsePlacesSQLite(url, root: root) })
        }

        return events
    }

    private func parseJSONExport(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }
        let user = root.user(of: url)
        if let dict = obj as? [String: Any] {
            return exportEvents(from: dict, sourceURL: url, user: user)
        }
        return mixedEvents(ArtifactIO.requiredRecordList(in: obj, keys: [], of: url), sourceURL: url, user: user)
    }

    private func exportEvents(from dict: [String: Any], sourceURL: URL, user: String?) -> [EventEnvelope] {
        if !dict.isEmpty, ["visits", "downloads", "items"].allSatisfy({ absent(dict[$0]) }) {
            ArtifactIO.unexpectedShape(sourceURL)
        }
        return visitEvents(ArtifactIO.section(dict["visits"], of: sourceURL), sourceURL: sourceURL, user: user)
            + downloadEvents(ArtifactIO.section(dict["downloads"], of: sourceURL), sourceURL: sourceURL, user: user)
            + mixedEvents(ArtifactIO.section(dict["items"], of: sourceURL), sourceURL: sourceURL, user: user)
    }

    private func visitEvents(_ items: [[String: Any]], sourceURL: URL, user: String?) -> [EventEnvelope] {
        items.compactMap { makeVisit(from: $0, sourceURL: sourceURL, user: user) }
    }

    private func downloadEvents(_ items: [[String: Any]], sourceURL: URL, user: String?) -> [EventEnvelope] {
        items.compactMap { makeDownload(from: $0, sourceURL: sourceURL, user: user) }
    }

    private func mixedEvents(_ items: [[String: Any]], sourceURL: URL, user: String?) -> [EventEnvelope] {
        items.compactMap { item in
            isDownload(item) ? makeDownload(from: item, sourceURL: sourceURL, user: user)
                : makeVisit(from: item, sourceURL: sourceURL, user: user)
        }
    }

    private func isDownload(_ item: [String: Any]) -> Bool {
        !absent(item["path"]) || !absent(item["target_path"])
    }

    private func parsePlacesSQLite(_ url: URL, root: ArtifactRoot) throws -> [EventEnvelope] {
        let reader = try SQLiteReader(url: url)
        let user = root.user(of: url)
        return try historyEvents(reader: reader, sourceURL: url, user: user)
            + downloadAnnotationEvents(reader: reader, sourceURL: url, user: user)
    }

    private func historyEvents(reader: SQLiteReader, sourceURL: URL, user: String?) throws -> [EventEnvelope] {
        guard try reader.tableExists("moz_places"), try reader.tableExists("moz_historyvisits") else { return [] }
        let rows = try reader.query(
                """
                SELECT
                  COALESCE(p.url, '') AS url,
                  COALESCE(p.title, '') AS title,
                  COALESCE(CAST(p.visit_count AS TEXT), '') AS visit_count,
                  COALESCE(CAST(v.visit_date AS TEXT), '') AS visit_date
                FROM moz_historyvisits v
                LEFT JOIN moz_places p ON v.place_id = p.id
                ORDER BY v.visit_date DESC
                LIMIT \(Self.visitRowCap);
                """
        )
        ArtifactIO.noteTruncation(reader, url: sourceURL, rows: rows.count, cap: Self.visitRowCap, countSQL: "SELECT count(*) AS n FROM moz_historyvisits;")
        return rows.map { makeSQLiteVisit($0, sourceURL: sourceURL, user: user) }
    }

    private func makeSQLiteVisit(_ row: [String: String], sourceURL: URL, user: String?) -> EventEnvelope {
        let url = row["url"] ?? ""
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "browser.visit",
                label: "FIREFOX"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: firefoxDate(row["visit_date"]),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: url.isEmpty ? [] : [EntityID(kind: .file, value: url)],
                properties: visitFields(url: url, title: row["title"] ?? "", count: row["visit_count"] ?? "", user: user, riskTags: []),
                provenance: ArtifactRoot.pathKey(sourceURL),
                confidence: 0.95
            )
        )
    }

    private func downloadAnnotationEvents(reader: SQLiteReader, sourceURL: URL, user: String?) throws -> [EventEnvelope] {
        guard try reader.tableExists("moz_annos"), try reader.tableExists("moz_places") else { return [] }
        let rows = try reader.query(
                """
                SELECT
                  COALESCE(p.url, '') AS url,
                  COALESCE(a.content, '') AS content,
                  COALESCE(CAST(a.dateAdded AS TEXT), '') AS date_added
                FROM moz_annos a
                LEFT JOIN moz_places p ON a.place_id = p.id
                WHERE a.content LIKE 'file://%' OR a.content LIKE '/%'
                ORDER BY a.dateAdded DESC
                LIMIT \(Self.annoRowCap);
                """
        )
        ArtifactIO.noteTruncation(reader, url: sourceURL, rows: rows.count, cap: Self.annoRowCap, countSQL: "SELECT count(*) AS n FROM moz_annos WHERE content LIKE 'file://%' OR content LIKE '/%';")
        return rows.map { makeSQLiteDownload($0, sourceURL: sourceURL, user: user) }
    }

    private func makeSQLiteDownload(_ row: [String: String], sourceURL: URL, user: String?) -> EventEnvelope {
        let path = filePath(fromURLString: row["content"] ?? "")
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "browser.download",
                label: "FIREFOX"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: firefoxDate(row["date_added"]),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: downloadEntities(path: path, url: ""),
                properties: downloadFields(path: path, url: row["url"] ?? "", mimeType: "", user: user, riskTags: []),
                provenance: ArtifactRoot.pathKey(sourceURL),
                confidence: 0.9
            )
        )
    }

    private func firefoxDate(_ raw: String?) -> Date {
        Epochs.dateFromFirefoxMicroseconds(raw ?? "") ?? Date(timeIntervalSince1970: 0)
    }

    private func makeVisit(from item: [String: Any], sourceURL: URL, user: String?) -> EventEnvelope? {
        guard let details = visitDetails(item) else { return nil }
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "browser.visit",
                label: "FIREFOX"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: details.eventTime,
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: visitEntities(details.url),
                properties: visitFields(url: details.url, title: details.title, count: details.visitCount, user: user, riskTags: details.riskTags),
                provenance: ArtifactRoot.pathKey(sourceURL),
                confidence: 0.92
            )
        )
    }

    private func makeDownload(from item: [String: Any], sourceURL: URL, user: String?) -> EventEnvelope? {
        guard let details = downloadDetails(item) else { return nil }
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "browser.download",
                label: "FIREFOX"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: details.eventTime,
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: downloadEntities(path: details.path, url: details.url),
                properties: downloadFields(path: details.path, url: details.url, mimeType: details.mimeType, user: user, riskTags: details.riskTags),
                provenance: ArtifactRoot.pathKey(sourceURL),
                confidence: 0.92
            )
        )
    }

    private func visitDetails(_ item: [String: Any]) -> VisitDetails? {
        let url = stringish(item["url"]) ?? stringish(item["uri"]) ?? ""
        let title = stringish(item["title"]) ?? ""
        guard !url.isEmpty || !title.isEmpty else { return nil }
        return VisitDetails(
            url: url, title: title, visitCount: stringish(item["visit_count"]) ?? "",
            riskTags: visitRiskTags(item, url: url),
            eventTime: firstDate(item["visit_time"], item["timestamp"], item["time"]) ?? Date(timeIntervalSince1970: 0)
        )
    }

    private func downloadDetails(_ item: [String: Any]) -> DownloadDetails? {
        let path = firstString(item, keys: ["path", "target_path", "download_path"])
        let url = firstString(item, keys: ["url", "source_url", "referrer"])
        guard !path.isEmpty || !url.isEmpty else { return nil }
        let mimeType = stringish(item["mime_type"]) ?? ""
        return DownloadDetails(
            path: path, url: url, mimeType: mimeType, riskTags: downloadRiskTags(item, path: path, url: url, mimeType: mimeType),
            eventTime: firstDate(item["start_time"], item["timestamp"], item["time"]) ?? Date(timeIntervalSince1970: 0)
        )
    }

    private func firstString(_ item: [String: Any], keys: [String]) -> String {
        for key in keys {
            if let value = stringish(item[key]) { return value }
        }
        return ""
    }

    private func visitRiskTags(_ item: [String: Any], url: String) -> [String] {
        var tags = taggedRisks(item)
        if HardeningAssessment.namesSuspectHost(url) { appendUnique("evil_domain", to: &tags) }
        return tags
    }

    private func downloadRiskTags(_ item: [String: Any], path: String, url: String, mimeType: String) -> [String] {
        var tags = taggedRisks(item)
        if suspiciousDownload(path: path, url: url) { appendUnique("evil_domain", to: &tags) }
        if scriptDownload(path: path, mimeType: mimeType) { appendUnique("script_download", to: &tags) }
        if path.lowercased().contains("/tmp/") { appendUnique("tmp_path", to: &tags) }
        return tags
    }

    private func taggedRisks(_ item: [String: Any]) -> [String] {
        guard let tags = stringish(item["risk_tags"]), !tags.isEmpty else { return [] }
        return tags.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    }

    private func suspiciousDownload(path: String, url: String) -> Bool {
        HardeningAssessment.namesSuspectHost(url) || namesSuspectWord(path, ["evil", "payload"])
    }

    private func scriptDownload(path: String, mimeType: String) -> Bool {
        let lowerPath = path.lowercased()
        return lowerPath.hasSuffix(".sh") || lowerPath.hasSuffix(".py") || lowerPath.hasSuffix(".command") || mimeType.contains("x-sh")
    }

    private func appendUnique(_ tag: String, to tags: inout [String]) {
        if !tags.contains(tag) { tags.append(tag) }
    }

    private func visitEntities(_ url: String) -> [EntityID] {
        url.isEmpty ? [] : [EntityID(kind: .file, value: url)]
    }

    private func downloadEntities(path: String, url: String) -> [EntityID] {
        var refs: [EntityID] = []
        if !path.isEmpty { refs.append(.file(path: path)) }
        if !url.isEmpty { refs.append(EntityID(kind: .file, value: url)) }
        return refs
    }

    private func visitFields(url: String, title: String, count: String, user: String?, riskTags: [String]) -> [String: String] {
        var fields = [
            "browser.engine": "firefox", "browser.url": url, "browser.title": title,
            "browser.visit_count": count, FieldTaxonomy.eventType: "browser.visit", FieldTaxonomy.userName: user ?? "",
        ]
        if !riskTags.isEmpty { fields["browser.risk_tags"] = riskTags.joined(separator: ",") }
        return fields
    }

    private func downloadFields(path: String, url: String, mimeType: String, user: String?, riskTags: [String]) -> [String: String] {
        var fields = [
            "browser.engine": "firefox", "browser.url": url, "browser.download_path": path,
            "browser.mime_type": mimeType, FieldTaxonomy.eventType: "browser.download", FieldTaxonomy.userName: user ?? "",
        ]
        if !riskTags.isEmpty { fields["browser.risk_tags"] = riskTags.joined(separator: ",") }
        return fields
    }
}

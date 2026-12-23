import Foundation
import RootstockBlueCore

/// Apple Biome / pattern-of-life streams (fixture-friendly JSON/JSONL).
///
/// Real Biome stores are protobuf-heavy; collectors often export JSONL under
/// `Users/*/Library/Biome/streams/**`. This parser also accepts a simplified
/// `streams.json` inventory listing.
public struct BiomeParser: ArtifactParser {
    public let manifest = PluginManifest(id: "BIOME")

    public init() {}

    private struct BiomeDetails {
        let stream: String
        let value: String
        let timestamp: Date?
        let user: String?
        let sourceURL: URL
        let extra: [String: Any]
    }

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var seen = PathDeduper()
        // Segment files are named by a number.
        root.noteUnsupported("a binary Biome stream") {
            $0.lastPathComponent.allSatisfy(\.isNumber) && root.relativePath($0).contains("/Biome/streams/")
        }
        let urls = root.enumerate(matching: { isBiomeFile($0, root: root) })
            .filter { !ArtifactIO.isEmptyGuess($0) { $0 == "streams.json" } && seen.insert($0) }
        return root.inEvidence(urls.flatMap { parseBiomeFile($0, root: root) })
    }

    private func isBiomeFile(_ url: URL, root: ArtifactRoot) -> Bool {
        guard root.relativePath(url).contains("/Biome") else { return false }
        let name = url.lastPathComponent
        return name == "streams.json" || name.hasSuffix(".jsonl") || name.hasSuffix(".json")
    }

    private func parseBiomeFile(_ url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        if url.lastPathComponent == "streams.json" { return parseStreamsInventory(at: url, root: root) }
        if url.pathExtension == "jsonl" || url.lastPathComponent.hasSuffix(".jsonl") { return parseJSONL(at: url, root: root) }
        return url.pathExtension == "json" ? parseJSONArrayOrObject(at: url, root: root) : []
    }

    // MARK: - streams.json inventory

    private func parseStreamsInventory(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }

        let items = ArtifactIO.requiredRecordList(in: obj, keys: ["streams", "items"], of: url)
        let user = root.user(of: url)
        return items.compactMap { item in
            makeEvent(inventoryDetails(item, user: user, sourceURL: url))
        }
    }

    // MARK: - JSONL stream files

    private func parseJSONL(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        let user = root.user(of: url)
        let streamHint = streamNameFromPath(url)
        return ArtifactIO.jsonlDictionaries(contentsOf: url).compactMap { obj in
            makeEvent(jsonlDetails(obj, streamHint: streamHint, user: user, sourceURL: url))
        }
    }

    // MARK: - JSON array of events (non-inventory)

    private func parseJSONArrayOrObject(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }

        let entries = eventEntries(obj, of: url)
        let user = root.user(of: url)
        let streamHint = streamNameFromPath(url)
        return entries.compactMap { item in
            makeEvent(eventDetails(item, streamHint: streamHint, user: user, sourceURL: url))
        }
    }

    // MARK: - event builder

    private func makeEvent(_ details: BiomeDetails) -> EventEnvelope? {
        guard !details.stream.isEmpty || !details.value.isEmpty else { return nil }
        let eventType = biomeEventType(details.stream)
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: eventType,
                label: "BIOME"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: details.timestamp ?? fileMTime(details.sourceURL),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: biomeEntities(details),
                properties: biomeFields(details, eventType: eventType),
                provenance: ArtifactRoot.pathKey(details.sourceURL),
                confidence: 0.88
            ),
            fromFileTime: details.timestamp == nil
        )
    }

    private func biomeEventType(_ stream: String) -> String {
        let lower = stream.lowercased()
        if lower.contains("app_launch") || lower.contains("app/launch") || lower.contains("applaunch") { return "pol.biome.app_launch" }
        if lower.contains("screen_time") || lower.contains("screentime") { return "pol.biome.screen_time" }
        return (lower.contains("media") || lower.contains("playback")) ? "pol.biome.media_playback" : "pol.biome.event"
    }

    private func biomeFields(_ details: BiomeDetails, eventType: String) -> [String: String] {
        var fields: [String: String] = [
            "pol.stream": details.stream,
            "pol.value": details.value,
            "pol.source": "biome",
            FieldTaxonomy.eventType: eventType,
            FieldTaxonomy.filePath: ArtifactRoot.pathKey(details.sourceURL),
        ]
        if let user = details.user, !user.isEmpty {
            fields[FieldTaxonomy.userName] = user
        }
        if let duration = stringValue(details.extra["duration"]) ?? stringValue(details.extra["duration_seconds"]) {
            fields["pol.duration_seconds"] = duration
        }
        if let bundle = stringValue(details.extra["bundle_id"]) ?? stringValue(details.extra["bundleId"]) {
            fields["pol.bundle_id"] = bundle
        }
        return fields
    }

    private func biomeEntities(_ details: BiomeDetails) -> [EntityID] {
        var entities: [EntityID] = [
            EntityID(kind: .host, value: "biome|\(details.stream)"),
        ]
        if !details.value.isEmpty {
            entities.append(EntityID(kind: .persistence, value: "biome|\(details.value)"))
        }
        if let user = details.user, !user.isEmpty {
            entities.append(.user(name: user))
        }
        return entities
    }

    // MARK: - helpers

    private func eventEntries(_ obj: Any, of url: URL) -> [[String: Any]] {
        ArtifactIO.dictionaryEntries(from: obj, nestedKeys: ["events", "items"], identityKeys: ["stream", "value", "app"], of: url)
    }

    private func inventoryDetails(_ item: [String: Any], user: String?, sourceURL: URL) -> BiomeDetails {
        BiomeDetails(stream: firstString(item, keys: ["stream", "name", "id"], fallback: "unknown"), value: firstString(item, keys: ["value", "app", "bundle_id", "title"]), timestamp: firstDate(item["timestamp"], item["time"], item["start"]), user: user, sourceURL: sourceURL, extra: item)
    }

    private func jsonlDetails(_ item: [String: Any], streamHint: String, user: String?, sourceURL: URL) -> BiomeDetails {
        let stream = firstString(item, keys: ["stream", "stream_name"], fallback: streamHint)
        return BiomeDetails(stream: stream.isEmpty ? "biome.unknown" : stream, value: firstString(item, keys: ["value", "app", "bundle_id", "title", "media_title"]), timestamp: firstDate(item["timestamp"], item["time"], item["start"], item["event_time"]), user: user, sourceURL: sourceURL, extra: item)
    }

    private func eventDetails(_ item: [String: Any], streamHint: String, user: String?, sourceURL: URL) -> BiomeDetails {
        BiomeDetails(stream: firstString(item, keys: ["stream"], fallback: streamHint), value: firstString(item, keys: ["value", "app", "bundle_id"]), timestamp: firstDate(item["timestamp"], item["time"], item["start"]), user: user, sourceURL: sourceURL, extra: item)
    }

    private func firstString(_ item: [String: Any], keys: [String], fallback: String = "") -> String {
        keys.lazy.compactMap { stringValue(item[$0]) }.first ?? fallback
    }

    private func streamNameFromPath(_ url: URL) -> String {
        let name = url.deletingPathExtension().lastPathComponent
        if name == "streams" || name.isEmpty { return "biome.stream" }
        return name
    }

    private func fileMTime(_ url: URL) -> Date {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
    }
}

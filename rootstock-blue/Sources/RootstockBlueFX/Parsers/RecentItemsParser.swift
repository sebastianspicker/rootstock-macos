import Foundation
import RootstockBlueCore

/// Recent documents / MRU lists (plist or JSON) → timeline events with file entities.
public struct RecentItemsParser: ArtifactParser {
    public let manifest = PluginManifest(id: "RECENTITEMS")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        let candidates = root.enumerate(matching: { isRecentItemsFile($0, root: root) }).filter { url in
            !ArtifactIO.isEmptyGuess(url) {
                ["RecentDocuments.plist", "RecentDocuments.json"].contains($0) || $0.hasPrefix("com.apple.LSSharedFileList.")
            }
        }
        let plistDirectories = Set(candidates.filter { $0.pathExtension == "plist" }.map { ArtifactRoot.pathKey($0.deletingLastPathComponent()) })
        return candidates.flatMap { url in
            guard url.pathExtension != "json" || !plistDirectories.contains(ArtifactRoot.pathKey(url.deletingLastPathComponent())) else { return [EventEnvelope]() }
            return url.pathExtension == "json" ? parseJSON(url, root: root) : parsePlist(url, root: root)
        }
    }

    private func isRecentItemsFile(_ url: URL, root: ArtifactRoot) -> Bool {
        let name = url.lastPathComponent
        if ["RecentDocuments.plist", "RecentDocuments.json"].contains(name) { return true }
        if name.hasPrefix("com.apple.LSSharedFileList.RecentDocuments") { return true }
        guard root.relativePath(url).contains("sharedfilelist") else { return false }
        if ["sfl2", "sfl3"].contains(url.pathExtension) {
            return name.contains("Recent") || url.deletingLastPathComponent().lastPathComponent.contains("RecentDocuments")
        }
        return name.contains("Recent") && ["plist", "json"].contains(url.pathExtension)
    }

    private func parsePlist(_ url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.plistObject(contentsOf: url) else { return [] }
        return events(from: obj, sourceURL: url, root: root)
    }

    private func parseJSON(_ url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }
        return events(from: obj, sourceURL: url, root: root)
    }

    private func events(from obj: Any, sourceURL: URL, root: ArtifactRoot) -> [EventEnvelope] {
        let items = KeyedArchive.items(in: obj, of: sourceURL)
            ?? ArtifactIO.requiredRecordList(in: obj, keys: ["items", "RecentDocuments"], of: sourceURL)

        var out: [EventEnvelope] = []
        for (idx, item) in items.enumerated() {
            let name = stringValue(item["Name"]) ?? stringValue(item["name"]) ?? ""
            let fileURL = stringValue(item["URL"]) ?? stringValue(item["url"]) ?? ""
            guard !name.isEmpty || !fileURL.isEmpty else { continue }
            let path = filePath(fromURLString: fileURL)
            var refs: [EntityID] = []
            if !path.isEmpty { refs.append(.file(path: path)) }
            out.append(
                parsedEvent(
                    identity: EventEnvelope.Identity(
                        kind: "mru.document",
                        label: "RECENTITEMS"
                    ),
                    capture: EventEnvelope.Capture(
                        source: .parser,
                        eventTime: Date(timeIntervalSince1970: 0),
                        collectedAt: Date()
                    ),
                    payload: EventEnvelope.Payload(
                        entityRefs: refs,
                        properties: [
                        "mru.name": name,
                        "mru.url": fileURL,
                        "mru.path": path,
                        "mru.index": String(idx),
                        FieldTaxonomy.filePath: path,
                        FieldTaxonomy.eventType: "mru.document",
                        FieldTaxonomy.userName: root.user(of: sourceURL) ?? "",
                    ],
                        provenance: ArtifactRoot.pathKey(sourceURL),
                        confidence: 0.88
                    )
                )
            )
        }
        return out
    }
}

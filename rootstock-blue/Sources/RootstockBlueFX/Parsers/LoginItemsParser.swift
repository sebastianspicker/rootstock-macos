import Foundation
import RootstockBlueCore

/// Login Items from sharedfilelist JSON exports and BTM agent support paths.
///
/// Fixture-friendly: `com.apple.LSSharedFileList.LoginItems.json` as an array of
/// `{name, path, hidden}`.
public struct LoginItemsParser: ArtifactParser {
    public let manifest = PluginManifest(id: "LOGINITEMS")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var urls: [URL] = []
        var seen = PathDeduper()

        let owned = ["LoginItems.json", "backgrounditems.btm"]
        for found in root.enumerate(matching: { loginItemPathMatch($0, root: root) }) {
            if ArtifactIO.isEmptyGuess(found, owned: { owned.contains($0) || $0.hasPrefix("com.apple.LSSharedFileList.") }) { continue }
            if !seen.insert(found) { continue }
            ArtifactRoot.appendUnique(&urls, found)
        }

        var events: [EventEnvelope] = []
        for url in urls {
            events.append(contentsOf: parseLoginItemsFile(at: url, root: root))
        }
        return root.inEvidence(events)
    }

    private func loginItemPathMatch(_ url: URL, root: ArtifactRoot) -> Bool {
        let name = url.lastPathComponent
        let path = root.relativePath(url)
        if name == "com.apple.LSSharedFileList.LoginItems.json"
            || name == "com.apple.LSSharedFileList.LoginItems.sfl2.json"
            || name == "LoginItems.json" { return true }
        if path.contains("sharedfilelist") && name.lowercased().contains("loginitem") { return true }
        return isBackgroundTaskPath(path: path, name: name)
    }

    private func isBackgroundTaskPath(path: String, name: String) -> Bool {
        guard path.contains("backgroundtaskmanagementagent") else { return false }
        return name.hasSuffix(".json") || name.hasSuffix(".plist") || name.hasSuffix(".btm")
    }

    private func parseLoginItemsFile(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        let user = root.user(of: url)

        guard let object = ArtifactIO.structuredObject(contentsOf: url) else { return [] }
        let items = KeyedArchive.items(in: object, of: url)
            ?? ArtifactIO.requiredRecordList(in: object, keys: ["items", "Items", "login_items"], of: url)
        return items.enumerated().compactMap { idx, item in
            makeEvent(item: item, sourceURL: url, user: user, index: idx)
        }
    }

    private func makeEvent(item: [String: Any], sourceURL: URL, user: String?, index: Int) -> EventEnvelope? {
        let name = stringValue(item["name"]) ?? stringValue(item["Name"]) ?? stringValue(item["label"]) ?? ""
        let stated = stringValue(item["path"])
            ?? stringValue(item["Path"])
            ?? stringValue(item["URL"])
            ?? stringValue(item["url"])
            ?? ""
        let path = filePath(fromURLString: stated)
        let hidden = boolish(item["hidden"] ?? item["Hidden"])

        let bundleID = stringValue(item["bundle_id"]) ?? ""
        let identifier = stringValue(item["identifier"]) ?? ""
        guard [name, path, bundleID, identifier].contains(where: { !$0.isEmpty }) else { return nil }

        var fields: [String: String] = [
            "persistence.kind": "login_item",
            "persistence.label": name,
            "persistence.path": path.isEmpty ? ArtifactRoot.pathKey(sourceURL) : path,
            "persistence.index": String(index),
            FieldTaxonomy.filePath: path.isEmpty ? ArtifactRoot.pathKey(sourceURL) : path,
            FieldTaxonomy.btmItemPath: path.isEmpty ? ArtifactRoot.pathKey(sourceURL) : path,
            FieldTaxonomy.btmItemType: "login_item",
            FieldTaxonomy.eventType: "persistence.item",
        ]
        if let user, !user.isEmpty {
            fields[FieldTaxonomy.userName] = user
        }
        if let hidden { fields["persistence.hidden"] = hidden ? "true" : "false" }
        if !bundleID.isEmpty { fields["persistence.bundle_id"] = bundleID }
        if !identifier.isEmpty { fields["persistence.identifier"] = identifier }
        if !path.isEmpty {
            fields[FieldTaxonomy.processPath] = path
            fields["persistence.program"] = path
        }

        let entities = makeEntities(name: name, path: path, sourceURL: sourceURL, user: user)

        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "persistence.item",
                label: "LOGINITEMS"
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
                confidence: 0.94
            ),
            fromFileTime: true
        )
    }

    private func makeEntities(name: String, path: String, sourceURL: URL, user: String?) -> [EntityID] {
        var entities: [EntityID] = [.init(kind: .persistence, value: "login_item|\(name.isEmpty ? path : name)")]
        if !path.isEmpty { entities.append(.file(path: path)) }
        entities.append(.file(path: ArtifactRoot.pathKey(sourceURL)))
        if let user, !user.isEmpty { entities.append(.user(name: user)) }
        return entities
    }

    private func fileMTime(_ url: URL) -> Date {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
    }
}

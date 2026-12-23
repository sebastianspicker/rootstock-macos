import Foundation
import RootstockBlueCore

/// System Extensions inventory (Network Extension, Endpoint Security, DriverKit, etc.).
///
/// Fixture-friendly: `Library/SystemExtensions/extensions.json`.
public struct SystemExtensionsParser: ArtifactParser {
    public let manifest = PluginManifest(id: "SYSTEMEXTENSIONS")

    private struct SystemExtensionInfo {
        let bundleID: String
        let state: String
        let teamID: String
        let category: String
        let path: String
    }

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var seen = PathDeduper()
        var urls = enumeratedExtensionFiles(root: root, seen: &seen)
        appendExplicitExtensionFile(root: root, seen: &seen, to: &urls)
        return root.inEvidence(urls.flatMap { parseExtensionsFile(at: $0) })
    }

    private func enumeratedExtensionFiles(root: ArtifactRoot, seen: inout PathDeduper) -> [URL] {
        var urls: [URL] = []
        for url in root.enumerate(matching: { isExtensionArtifact($0, root: root) }) where seen.insert(url) {
            ArtifactRoot.appendUnique(&urls, url)
        }
        return urls
    }

    private func isExtensionArtifact(_ url: URL, root: ArtifactRoot) -> Bool {
        let name = url.lastPathComponent
        let path = root.relativePath(url)
        if name == "extensions.json" && (path.contains("SystemExtensions") || path.contains("SystemPolicy")) {
            return true
        }
        let isConfigurationFile = name.hasSuffix(".json") || name.hasSuffix(".plist")
        return isConfigurationFile
            && (path.contains("/SystemExtensions/") || path.contains("SystemPolicyConfiguration"))
    }

    private func appendExplicitExtensionFile(root: ArtifactRoot, seen: inout PathDeduper, to urls: inout [URL]) {
        let paths = [
            "Library/SystemExtensions/extensions.json",
            "private/var/db/SystemPolicyConfiguration/extensions.json",
        ]
        guard let url = root.firstExisting(paths), seen.insert(url) else { return }
        ArtifactRoot.appendUnique(&urls, url)
    }

    private static let inventoryNames = ["extensions.json", "db.plist"]
    private static let listKeys = ["extensions", "items", "Extensions"]

    private func parseExtensionsFile(at url: URL) -> [EventEnvelope] {
        let isInventory = Self.inventoryNames.contains(url.lastPathComponent)
        let items = isInventory ? inventoryItems(at: url) : listedItems(at: url)
        return items.compactMap { makeEvent(item: $0, sourceURL: url) }
    }

    /// Only the inventory files have a known layout, so only they are recorded as failures.
    private func inventoryItems(at url: URL) -> [[String: Any]] {
        guard let object = ArtifactIO.structuredObject(contentsOf: url) else { return [] }
        return ArtifactIO.requiredRecordList(in: object, keys: Self.listKeys, of: url)
    }

    /// The folders also hold bundle and policy plists. Records they list are read; the rest
    /// is not this parser's to judge.
    private func listedItems(at url: URL) -> [[String: Any]] {
        guard let data = ArtifactIO.data(contentsOf: url),
              let object = ArtifactIO.jsonObject(from: data) ?? ArtifactIO.plistObject(from: data)
        else { return [] }
        let dict = object as? [String: Any]
        let list = object as? [Any] ?? Self.listKeys.lazy.compactMap { dict?[$0] as? [Any] }.first
        return (list ?? []).compactMap { $0 as? [String: Any] }
    }

    private func makeEvent(item: [String: Any], sourceURL: URL) -> EventEnvelope? {
        let extensionInfo = SystemExtensionInfo(
            bundleID: stringValue(item["bundle_id"]) ?? stringValue(item["bundleId"])
                ?? stringValue(item["CFBundleIdentifier"]) ?? stringValue(item["identifier"]) ?? "",
            state: stringValue(item["state"]) ?? stringValue(item["State"]) ?? stringValue(item["status"]) ?? "",
            teamID: stringValue(item["team_id"]) ?? stringValue(item["teamId"])
                ?? stringValue(item["teamID"]) ?? stringValue(item["TeamIdentifier"]) ?? stringValue(item["team"]) ?? "",
            category: stringValue(item["category"]) ?? stringValue(item["Category"]) ?? categoryList(item)
                ?? stringValue(item["type"]) ?? "",
            path: stringValue(item["path"]) ?? stringValue(item["URL"]) ?? stringValue(item["url"]) ?? ""
        )
        guard !extensionInfo.bundleID.isEmpty || !extensionInfo.path.isEmpty else { return nil }

        let eventType = systemExtensionEventType(
            bundleID: extensionInfo.bundleID,
            category: extensionInfo.category
        )
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: eventType,
                label: "SYSTEMEXTENSIONS"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: fileMTime(sourceURL),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: systemExtensionEntities(
                bundleID: extensionInfo.bundleID,
                teamID: extensionInfo.teamID,
                path: extensionInfo.path,
                sourceURL: sourceURL
            ),
                properties: systemExtensionFields(
                item: item,
                extensionInfo: extensionInfo,
                eventType: eventType,
                sourceURL: sourceURL
            ),
                provenance: ArtifactRoot.pathKey(sourceURL),
                confidence: 0.93
            ),
            fromFileTime: true
        )
    }

    private func categoryList(_ item: [String: Any]) -> String? {
        let names = (item["categories"] as? [Any])?.compactMap { stringValue($0) } ?? []
        return names.isEmpty ? nil : names.joined(separator: ",")
    }

    private func systemExtensionEventType(bundleID: String, category: String) -> String {
        let isAppleDriver = category.lowercased().contains("driverkit")
            || bundleID.lowercased().hasPrefix("com.apple.")
        return isAppleDriver ? "host.system_extension" : "defense.system_extension"
    }

    private func systemExtensionFields(
        item: [String: Any],
        extensionInfo: SystemExtensionInfo,
        eventType: String,
        sourceURL: URL
    ) -> [String: String] {
        var fields: [String: String] = [
            "extension.bundle_id": extensionInfo.bundleID,
            "extension.state": extensionInfo.state,
            "extension.team_id": extensionInfo.teamID,
            "extension.category": extensionInfo.category,
            FieldTaxonomy.eventType: eventType,
            FieldTaxonomy.filePath: extensionInfo.path.isEmpty
                ? ArtifactRoot.pathKey(sourceURL)
                : extensionInfo.path,
        ]
        if !extensionInfo.path.isEmpty { fields["extension.path"] = extensionInfo.path }
        if let version = stringValue(item["version"]) ?? stringValue(item["CFBundleShortVersionString"]) {
            fields["extension.version"] = version
        }
        return fields
    }

    private func systemExtensionEntities(
        bundleID: String,
        teamID: String,
        path: String,
        sourceURL: URL
    ) -> [EntityID] {
        var entities: [EntityID] = [
            EntityID(kind: .host, value: "system_extension|\(bundleID.isEmpty ? path : bundleID)"),
            .file(path: ArtifactRoot.pathKey(sourceURL)),
        ]
        if !path.isEmpty { entities.append(.file(path: path)) }
        if !teamID.isEmpty { entities.append(EntityID(kind: .host, value: "team|\(teamID)")) }
        return entities
    }

    private func fileMTime(_ url: URL) -> Date {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
    }
}

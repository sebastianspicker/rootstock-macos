import Foundation
import RootstockBlueCore

/// Browser extensions for Chrome (and Chromium) and Safari.
///
/// Accepts per-extension `manifest.json` trees or fixture-friendly
/// `extensions.json` / `Extensions.json` inventories.
public struct BrowserExtensionsParser: ArtifactParser {
    public let manifest = PluginManifest(id: "BROWSER_EXTENSIONS")

    public init() {}

    private struct ExtensionDetails {
        let browser: String
        let id: String
        let name: String
        let version: String
        let permissions: String
        let user: String?
        let sourceURL: URL
        let extra: [String: Any]
    }

    private func extensionFields(_ details: ExtensionDetails) -> [String: String] {
        let broad = ["all_urls", "*://*/*", "<all_urls>", "://*/"].contains { details.permissions.lowercased().contains($0) }
        var fields: [String: String] = [
            "browser.name": details.browser,
            "extension.id": details.id,
            "extension.name": details.name,
            "extension.version": details.version,
            "extension.permissions": details.permissions,
            "extension.broad_permissions": broad ? "true" : "false",
            FieldTaxonomy.eventType: "browser.extension",
            FieldTaxonomy.filePath: ArtifactRoot.pathKey(details.sourceURL),
        ]
        if let user = details.user, !user.isEmpty { fields[FieldTaxonomy.userName] = user }
        if let description = stringValue(details.extra["description"]) { fields["extension.description"] = description }
        if let enabled = details.extra["enabled"] { fields["extension.enabled"] = boolString(enabled) }
        return fields
    }

    private func extensionInventoryItems(_ object: Any, keys: [String], of url: URL) -> [[String: Any]] {
        if let items = ArtifactIO.recordList(in: object, keys: keys, of: url) { return items }
        let keyed = (object as? [String: Any] ?? [:]).compactMap { key, value -> [String: Any]? in
            guard var item = value as? [String: Any] else { return nil }
            if absent(item["id"]) { item["id"] = key }
            return item
        }
        if keyed.isEmpty { ArtifactIO.unexpectedShape(url) }
        return keyed
    }

    private func isChromeExtensionFile(_ url: URL, root: ArtifactRoot) -> Bool {
        let path = root.relativePath(url)
        let chromiumBrowser = ["Chrome", "Chromium", "Edge", "Brave", "Google"].contains { path.contains($0) }
        if url.lastPathComponent == "extensions.json" { return chromiumBrowser }
        return url.lastPathComponent == "manifest.json" && path.contains("/Extensions/") && chromiumBrowser
    }

    private func isSafariExtensionFile(_ url: URL, root: ArtifactRoot) -> Bool {
        guard root.relativePath(url).contains("/Safari/") else { return false }
        return ["Extensions.json", "extensions.json", "manifest.json"].contains(url.lastPathComponent)
            && (url.lastPathComponent != "manifest.json" || root.relativePath(url).contains("/Extensions/"))
    }

    private func collectChromeExtensions(root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        var events: [EventEnvelope] = []
        for url in root.enumerate(matching: { isChromeExtensionFile($0, root: root) }) {
            guard seen.insert(url) else { continue }
            events.append(contentsOf: url.lastPathComponent == "extensions.json" ? parseChromeInventory(at: url, root: root) : parseChromeManifest(at: url, root: root))
        }
        return events
    }

    private func collectSafariExtensions(root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        var events: [EventEnvelope] = []
        for url in root.enumerate(matching: { isSafariExtensionFile($0, root: root) }) {
            guard seen.insert(url) else { continue }
            events.append(contentsOf: url.lastPathComponent.lowercased().contains("extensions.json") ? parseSafariInventory(at: url, root: root) : parseSafariManifest(at: url, root: root))
        }
        return events
    }

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var seen = PathDeduper()
        return root.inEvidence(collectChromeExtensions(root: root, seen: &seen)
            + collectSafariExtensions(root: root, seen: &seen))
    }

    // MARK: - Chrome

    private func parseChromeInventory(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }
        let items = extensionInventoryItems(obj, keys: ["extensions", "items"], of: url)
        return items.compactMap { item in
            makeExtensionEvent(ExtensionDetails(
                browser: "chrome",
                id: stringValue(item["id"]) ?? stringValue(item["extension_id"]) ?? "",
                name: stringValue(item["name"]) ?? stringValue(item["short_name"]) ?? "",
                version: stringValue(item["version"]) ?? "",
                permissions: declaredAccess(item),
                user: root.user(of: url),
                sourceURL: url,
                extra: item
            ))
        }
    }

    private func parseChromeManifest(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonDict(contentsOf: url) else { return [] }
        let parts = url.pathComponents
        let id = parts.indices.contains(where: { parts[$0] == "Extensions" && $0 + 1 < parts.count })
            ? parts[parts.lastIndex(of: "Extensions")! + 1] : ""
        return [makeExtensionEvent(ExtensionDetails(
            browser: "chrome",
            id: id,
            name: localizedName(obj["name"]) ?? stringValue(obj["name"]) ?? "",
            version: stringValue(obj["version"]) ?? "",
            permissions: declaredAccess(obj),
            user: root.user(of: url),
            sourceURL: url,
            extra: obj
        ))].compactMap { $0 }
    }

    // MARK: - Safari

    private func parseSafariInventory(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }
        return extensionInventoryItems(obj, keys: ["extensions", "Installed Extensions"], of: url).compactMap { item in
            makeExtensionEvent(ExtensionDetails(
                browser: "safari",
                id: stringValue(item["id"]) ?? stringValue(item["bundle_id"]) ?? stringValue(item["Bundle Identifier"]) ?? "",
                name: stringValue(item["name"]) ?? stringValue(item["Display Name"]) ?? "",
                version: stringValue(item["version"]) ?? stringValue(item["Version"]) ?? "",
                permissions: declaredAccess(item),
                user: root.user(of: url),
                sourceURL: url,
                extra: item
            ))
        }
    }

    private func parseSafariManifest(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        guard let obj = ArtifactIO.jsonDict(contentsOf: url) else { return [] }
        return [makeExtensionEvent(ExtensionDetails(
            browser: "safari",
            id: stringValue(obj["bundle_id"]) ?? stringValue(obj["id"]) ?? url.deletingLastPathComponent().lastPathComponent,
            name: localizedName(obj["name"]) ?? stringValue(obj["name"]) ?? "",
            version: stringValue(obj["version"]) ?? "",
            permissions: declaredAccess(obj),
            user: root.user(of: url),
            sourceURL: url,
            extra: obj
        ))].compactMap { $0 }
    }

    // MARK: - shared

    private func makeExtensionEvent(_ details: ExtensionDetails) -> EventEnvelope? {
        guard !details.id.isEmpty || !details.name.isEmpty else { return nil }
        var entities: [EntityID] = [
            EntityID(kind: .host, value: "browser_extension|\(details.browser)|\(details.id.isEmpty ? details.name : details.id)"),
            .file(path: ArtifactRoot.pathKey(details.sourceURL)),
        ]
        if let user = details.user, !user.isEmpty { entities.append(.user(name: user)) }
        return parsedEvent(
            identity: EventEnvelope.Identity(
                kind: "browser.extension",
                label: "BROWSER_EXTENSIONS"
            ),
            capture: EventEnvelope.Capture(
                source: .parser,
                eventTime: fileMTime(details.sourceURL),
                collectedAt: Date()
            ),
            payload: EventEnvelope.Payload(
                entityRefs: entities,
                properties: extensionFields(details),
                provenance: ArtifactRoot.pathKey(details.sourceURL),
                confidence: 0.95
            ),
            fromFileTime: true
        )
    }

    /// Manifest V3 states host access beside `permissions`, and content scripts name their own.
    private func declaredAccess(_ item: [String: Any]) -> String {
        let scripts = item["content_scripts"] as? [Any] ?? []
        let sources = [item["permissions"] ?? item["Permissions"], item["host_permissions"]]
            + scripts.map { ($0 as? [String: Any])?["matches"] }
        return sources.map(permissionsString).filter { !$0.isEmpty }.joined(separator: ",")
    }

    private func permissionsString(_ any: Any?) -> String {
        if let s = any as? String { return s }
        if let a = any as? [String] { return a.joined(separator: ",") }
        if let a = any as? [Any] {
            return a.compactMap { $0 as? String }.joined(separator: ",")
        }
        return ""
    }

    /// Chrome manifests often use `__MSG_extName__` - keep as-is unless a simple string.
    private func localizedName(_ any: Any?) -> String? {
        stringValue(any)
    }

    private func boolString(_ any: Any?) -> String {
        if let b = boolish(any) { return b ? "true" : "false" }
        return "false"
    }

    private func fileMTime(_ url: URL) -> Date {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs?[.modificationDate] as? Date) ?? Date(timeIntervalSince1970: 0)
    }
}

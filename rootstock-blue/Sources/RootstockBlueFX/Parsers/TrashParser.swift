import Foundation
import RootstockBlueCore

/// Trash recovery inventory from `.Trash` / `.Trashes` trees and JSON exports.
///
/// Recovers deleted filenames, original paths, and deletion times for IR narrative
/// (anti-forensics delete, credential discards, dropped payloads).
public struct TrashParser: ArtifactParser {
    public let manifest = PluginManifest(id: "TRASH")

    public init() {}

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        var seen = PathDeduper()
        var events = inventoryEvents(root: root, seen: &seen)
        // By place and user: a name listed for one user's Trash says nothing about another's.
        let inventoried = Set(events.flatMap(inventoryKeys))
        events.append(contentsOf: residualTrashEvents(root: root, inventoried: inventoried, seen: &seen))
        return events
    }

    private func inventoryEvents(root: ArtifactRoot, seen: inout PathDeduper) -> [EventEnvelope] {
        let paths = ["Library/Preferences/trash_inventory.json", "Library/Logs/trash_export.jsonl", "Library/Preferences/trash_export.json"]
        var events: [EventEnvelope] = []
        for path in paths {
            if let url = root.firstExisting([path]), seen.insert(url) { events.append(contentsOf: parseInventoryFile(at: url, root: root)) }
        }
        for url in root.enumerate(matching: isTrashInventoryFile) where seen.insert(url) {
            events.append(contentsOf: parseInventoryFile(at: url, root: root))
        }
        return events
    }

    private func isTrashInventoryFile(_ url: URL) -> Bool {
        ["trash_inventory.json", "trash_export.json", "trash_export.jsonl"].contains(url.lastPathComponent)
    }

    private func residualTrashEvents(root: ArtifactRoot, inventoried: Set<String>, seen: inout PathDeduper) -> [EventEnvelope] {
        var events: [EventEnvelope] = []
        for url in root.enumerate(matching: { isResidualTrashFile($0, root: root) }) {
            let inside = relativePath(of: url, under: root)
            let user = root.user(of: url)
            // A name alone speaks only for a file that lies in the Trash itself.
            let top = url.deletingLastPathComponent().lastPathComponent == ".Trash"
            let keys = [trashKey(inside, user: user), top ? nameKey(url.lastPathComponent, user: user) : nil]
            guard inventoried.isDisjoint(with: keys.compactMap { $0 }) else { continue }
            let key = "trash-file:" + inside
            if seen.insert(pathKey: key), let event = makeFromTrashFile(url: url, root: root) { events.append(event) }
        }
        return events
    }

    private func isResidualTrashFile(_ url: URL, root: ArtifactRoot) -> Bool {
        let path = root.relativePath(url).lowercased()
        guard path.contains("/.trash/") || path.contains("/.trashes/") else { return false }
        guard isRegularTrashFile(url) else { return false }
        return !isTrashInventoryFile(url)
    }

    /// A row that states no place in a Trash is known by its file name and user. One that names
    /// a volume's Trash also stands for it when the volume is the evidence root.
    private func inventoryKeys(_ event: EventEnvelope) -> [String] {
        let user = event.fields[FieldTaxonomy.userName]
        guard let key = event.fields["trash.trash_path"].flatMap({ trashKey($0, user: user) }) else {
            return [nameKey(event.fields["trash.filename"] ?? "", user: user)].compactMap { $0 }
        }
        return [key] + (key.range(of: "/.Trashes/").map { [String(key[$0.lowerBound...])] } ?? [])
    }

    /// One form for the many ways to write a place: the Trash of a user from `.Trash` on,
    /// since a home folder or `Users` folder as root leaves out what stands before it.
    private func trashKey(_ path: String, user: String?) -> String? {
        let inside = "/" + path.drop { $0 == "/" }
        if let trash = inside.range(of: "/.Trash/") { return "\(user ?? "")|\(inside[trash.lowerBound...])" }
        guard inside.contains("/.Trashes/") else { return nil }
        return inside.replacingOccurrences(of: "/System/Volumes/Data/", with: "/")
    }

    private func nameKey(_ name: String, user: String?) -> String? {
        user.flatMap { name.isEmpty ? nil : "\($0)|name|\(name)" }
    }

    private func isRegularTrashFile(_ url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && !isDirectory.boolValue
    }

    private func parseInventoryFile(at url: URL, root: ArtifactRoot) -> [EventEnvelope] {
        if url.pathExtension == "jsonl" || url.lastPathComponent.hasSuffix(".jsonl") {
            return ArtifactIO.jsonlDictionaries(contentsOf: url).compactMap { makeEvent(from: $0, sourceURL: url, root: root) }
        }
        guard let obj = ArtifactIO.jsonObject(contentsOf: url) else { return [] }

        let entries = ArtifactIO.dictionaryEntries(
            from: obj,
            nestedKeys: ["items", "trash", "entries"],
            identityKeys: ["filename", "original_path"], of: url
        )
        return entries.compactMap { makeEvent(from: $0, sourceURL: url, root: root) }
    }

    private func makeFromTrashFile(url: URL, root: ArtifactRoot) -> EventEnvelope? {
        let filename = url.lastPathComponent
        // Image-relative path under ArtifactRoot (never host-absolute /Users/<dev>/…)
        let trashPath = relativePath(of: url, under: root)
        return makeEvent(
            from: [
                "filename": filename,
                "trash_path": trashPath,
                "original_path": "",
            ],
            sourceURL: url,
            root: root
        )
    }

    private struct TrashDetails {
        let filename: String
        let original: String
        let trashPath: String
        let deletedAt: String
        let risk: [String]
    }

    private func makeEvent(
        from item: [String: Any],
        sourceURL: URL,
        root: ArtifactRoot
    ) -> EventEnvelope? {
        guard let details = trashDetails(item: item, sourceURL: sourceURL, root: root) else { return nil }
        let fields = trashFields(item: item, details: details, sourceURL: sourceURL, root: root)
        let refs = trashReferences(filename: details.filename, original: details.original, trashPath: details.trashPath)
        return trashEnvelope(item: item, sourceURL: sourceURL, details: details, fields: fields, references: refs)
    }

    private func trashDetails(item: [String: Any], sourceURL: URL, root: ArtifactRoot) -> TrashDetails? {
        let original = stringish(item["original_path"]) ?? stringish(item["originalPath"]) ?? stringish(item["where_from"]) ?? ""
        let filename = stringish(item["filename"]) ?? stringish(item["name"]) ?? stringish(item["item"])
            ?? original.split(separator: "/").last.map(String.init) ?? ""
        let trashPath = normalizedTrashPath(item: item, sourceURL: sourceURL, root: root)
        guard !filename.isEmpty || !original.isEmpty || trashPath.lowercased().contains(".trash") else { return nil }
        let deletedAt = stringish(item["deleted_at"]) ?? stringish(item["deletion_date"]) ?? stringish(item["timestamp"]) ?? ""
        return TrashDetails(filename: filename, original: original, trashPath: trashPath, deletedAt: deletedAt, risk: trashRiskTags(item: item, filename: filename, original: original))
    }

    private func normalizedTrashPath(item: [String: Any], sourceURL: URL, root: ArtifactRoot) -> String {
        let path = stringish(item["trash_path"]) ?? stringish(item["path"]) ?? ""
        if !path.isEmpty { return imageRelativePath(path) }
        return relativePath(of: sourceURL, under: root)
    }

    private func trashEnvelope(item: [String: Any], sourceURL: URL, details: TrashDetails, fields: [String: String], references: [EntityID]) -> EventEnvelope {
        parsedEvent(identity: EventEnvelope.Identity(kind: "filesystem.trash", label: "TRASH"), capture: EventEnvelope.Capture(source: .parser, eventTime: firstDate(item["deleted_at"], item["deletion_date"], item["timestamp"]) ?? Date(timeIntervalSince1970: 0), collectedAt: Date()), payload: EventEnvelope.Payload(entityRefs: references, properties: fields, provenance: ArtifactRoot.pathKey(sourceURL), confidence: 0.9))
    }

    private func trashRiskTags(item: [String: Any], filename: String, original: String) -> [String] {
        var tags = (stringish(item["risk_tags"]) ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
        let name = filename.lowercased()
        let origin = original.lowercased()
        if hasCredentialMarker(name: name, origin: origin) {
            appendRiskTags(["credential_material", "sensitive_path"], to: &tags)
        }
        if hasSuspiciousMarker(name: name, origin: origin) {
            appendRiskTags(["suspicious_name"], to: &tags)
        }
        if hasTransientOrigin(origin) {
            appendRiskTags(["tmp_origin"], to: &tags)
        }
        if isExecutable(item: item, name: name) {
            appendRiskTags(["executable"], to: &tags)
        }
        return tags
    }

    private func hasCredentialMarker(name: String, origin: String) -> Bool {
        ["id_rsa", "password", "credential", "secret"].contains(where: name.contains) || name.hasSuffix(".pem") || origin.contains(".ssh/")
    }

    private func hasSuspiciousMarker(name: String, origin: String) -> Bool {
        namesSuspectWord(name, ["evil", "payload", "implant"]) || namesSuspectWord(origin, ["evil"])
    }

    private func hasTransientOrigin(_ origin: String) -> Bool {
        ["/tmp/", "/downloads/"].contains(where: origin.contains)
    }

    private func isExecutable(item: [String: Any], name: String) -> Bool {
        boolish(item["executable"]) == true || (!name.contains(".") && namesSuspectWord(name, ["agent", "implant", "payload"]))
    }

    private func appendRiskTags(_ additions: [String], to tags: inout [String]) {
        for tag in additions where !tags.contains(tag) {
            tags.append(tag)
        }
    }

    private func trashFields(item: [String: Any], details: TrashDetails, sourceURL: URL, root: ArtifactRoot) -> [String: String] {
        var fields = [
            "trash.filename": details.filename, "trash.original_path": details.original,
            "trash.trash_path": details.trashPath, "trash.deleted_at": details.deletedAt,
            FieldTaxonomy.eventType: "filesystem.trash",
        ]
        if !details.risk.isEmpty { fields["trash.risk_tags"] = details.risk.joined(separator: ",") }
        if let size = stringish(item["size_bytes"]) ?? stringish(item["size"]) { fields["trash.size_bytes"] = size }
        // The Trash it lies in, then whose export lists it; the original may be another's file.
        if let user = inferUser(from: details.trashPath) ?? root.user(of: sourceURL) ?? inferUser(from: details.original) {
            fields[FieldTaxonomy.userName] = user
        }
        return fields
    }

    private func trashReferences(filename: String, original: String, trashPath: String) -> [EntityID] {
        var references = [EntityID(kind: .host, value: "trash|\(filename)")]
        if !original.isEmpty { references.insert(.file(path: original), at: 0) }
        if !trashPath.isEmpty { references.insert(.file(path: trashPath), at: original.isEmpty ? 0 : 1) }
        return references
    }

    /// Path relative to the artifact image root (POSIX separators).
    private func relativePath(of url: URL, under root: ArtifactRoot) -> String {
        let abs = ArtifactRoot.pathKey(url)
        let rootPath = ArtifactRoot.pathKey(root.root)
        if abs == rootPath { return "" }
        if abs.hasPrefix(rootPath + "/") {
            return String(abs.dropFirst(rootPath.count + 1))
        }
        return imageRelativePath(abs)
    }

    /// Strip host prefix before the image's own `Users/` segment when present.
    private func imageRelativePath(_ path: String) -> String {
        let parts = path.split(separator: "/").map(String.init)
        if let idx = parts.lastIndex(of: "Users"), idx + 1 < parts.count {
            return parts[idx...].joined(separator: "/")
        }
        // Prefer paths that already look image-relative
        if path.hasPrefix("Users/") || path.hasPrefix("Library/") || path.hasPrefix("var/") {
            return path
        }
        return path
    }
}

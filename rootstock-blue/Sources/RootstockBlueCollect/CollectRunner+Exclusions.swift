import Darwin
import Foundation
import RootstockBlueCase

/// Folders that are left out on purpose, and entries that are not files or folders.
extension CollectRunner {
    /// Web storage and sync folders of a Chrome profile, which hold session tokens.
    private static let chromeProfileStores: Set<String> = [
        "local storage", "session storage", "indexeddb", "service worker", "sync data",
    ]
    /// Links a running browser uses as locks: they hold no data.
    private static let browserLockLinks: Set<String> = ["SingletonLock", "SingletonCookie", "SingletonSocket"]

    static func isBrowserPath(_ path: String) -> Bool {
        let text = "/" + path.lowercased()
        return ["/google/chrome/", "/firefox/", "/library/safari/"].contains { text.contains($0) }
    }

    /// Browser folders that hold sessions, cookies, form data or sign-in tokens.
    static func isSessionFolder(_ name: String, parents: [String]) -> Bool {
        let folder = name.lowercased()
        let above = parents.map { $0.lowercased() }
        if folder == "sessionstore-backups" { return true }
        if folder == "sessions" { return above.joined(separator: "/").contains("google/chrome") }
        // The rest are direct children of a profile folder.
        let profile = Array(above.suffix(3).dropLast())
        if chromeProfileStores.contains(folder) { return profile == ["google", "chrome"] }
        return folder == "storage" && profile == ["firefox", "profiles"]
    }

    /// True when the folder is left out on purpose; records why.
    static func withholdFolder(_ components: [String], under root: URL, into walk: inout Walk) throws -> Bool {
        let name = components[components.count - 1]
        let path = components.joined(separator: "/")
        if name.lowercased().hasSuffix(".rsbcase") {
            walk.withhold("case folder not collected: \(path)")
        } else if isSessionFolder(name, parents: components.dropLast()) {
            walk.withhold("session folder withheld: \(path)")
        } else if components.suffix(3).map({ $0.lowercased() }) == ["var", "at", "jobs"] {
            // A job file saves the environment of whoever queued it, tokens included.
            let count = try jobCount(components, under: root)
            walk.withhold("at jobs withheld by design (saved environment): \(path), jobs=\(count)")
        } else {
            return false
        }
        return true
    }

    private static func jobCount(_ components: [String], under root: URL) throws -> String {
        guard case .opened(let descriptor, _) = try openArtifactParent(components: components + [""], under: root) else {
            return "unknown"
        }
        defer { _ = close(descriptor) }
        let listing = try directoryEntryNames(descriptor)
        return listing.failure == 0 ? String(listing.names.filter { !$0.hasPrefix(".") }.count) : "unknown"
    }

    static func linkTarget(_ name: String, of descriptor: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        let count = readlinkat(descriptor, name, &buffer, buffer.count)
        guard count >= 0 else { return nil }
        return String(decoding: buffer.prefix(count).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    static func noteOddEntry(_ name: String, mode: mode_t, of descriptor: Int32, path: String, into walk: inout Walk) {
        let note = "not a regular file or folder, not collected: \(path)"
        switch mode & S_IFMT {
        case S_IFIFO, S_IFSOCK:
            walk.withhold("\(note) (socket or pipe)")
        case S_IFLNK:
            let target = linkTarget(name, of: descriptor).map { " (link to \($0))" } ?? ""
            if browserLockLinks.contains(name) && isBrowserPath(path) {
                walk.withhold(note + target)
            } else {
                walk.lose(note + target)
            }
        default:
            walk.lose(note)
        }
    }
}

import Foundation
import RootstockBlueCore

/// Locates forensic artifacts under a rooted macOS-like tree (live mount or image extract).
public struct ArtifactRoot: Sendable {
    public let root: URL

    public init(source: ImageSource) {
        self.init(root: source.url)
    }

    /// Links in the root itself are resolved here, so that a root that is a link is enumerated.
    public init(root: URL) {
        self.root = root.standardizedFileURL.resolvingSymlinksInPath().standardizedFileURL
    }

    public func file(_ relative: String) -> URL {
        root.appendingPathComponent(relative).standardizedFileURL
    }

    public func exists(_ relative: String) -> Bool {
        eligibleNode(relative) != nil
    }

    /// Search common absolute-style paths relative to the artifact root.
    public func firstExisting(_ relatives: [String]) -> URL? {
        for rel in relatives {
            if let url = eligibleNode(rel) {
                return url
            }
        }
        return nil
    }

    /// Path below the evidence root with a leading `/`, so name matching never sees the
    /// analyst's own folder names above the root.
    public func relativePath(_ url: URL) -> String {
        let prefix = root.path.hasSuffix("/") ? String(root.path.dropLast()) : root.path
        var path = url.path
        // Standardising asks the file system, and every name matcher comes through here.
        if !path.hasPrefix(prefix + "/") || path.contains("/.") { path = url.standardizedFileURL.path }
        return path.hasPrefix(prefix + "/") ? String(path.dropFirst(prefix.count)) : path
    }

    /// Names each event's own artifact by its path inside the evidence in fields and entities.
    /// The path on the analyst's disk stays in the provenance (`rawRef`).
    public func inEvidence(_ events: [EventEnvelope]) -> [EventEnvelope] {
        events.map { event in
            guard let source = event.rawRef, Self.contains(source, under: root.path), source != root.path
            else { return event }
            let inside = relativePath(URL(fileURLWithPath: source))
            var named = event
            named.fields = event.fields.mapValues { $0.replacingOccurrences(of: source, with: inside) }
            named.entityRefs = event.entityRefs.map {
                EntityID(kind: $0.kind, value: $0.value.replacingOccurrences(of: source, with: inside))
            }
            return named
        }
    }

    /// The user whose home folder holds `url`; nil outside a home folder or outside the root,
    /// so folders above the evidence name nobody. A root that is a `Users` folder or a home
    /// folder inside one is read as such.
    public func user(of url: URL) -> String? {
        guard Self.contains(url.standardizedFileURL.path, under: root.path) else { return nil }
        var path = relativePath(url)
        if root.lastPathComponent == "Users" {
            path = "/Users" + path
        } else if root.deletingLastPathComponent().lastPathComponent == "Users" {
            path = "/Users/\(root.lastPathComponent)" + path
        }
        return inferUser(from: path)
    }

    /// Stable path key for de-duplicating URLs that may differ only by relative vs absolute form.
    public static func pathKey(_ url: URL) -> String {
        url.standardizedFileURL.resolvingSymlinksInPath().path
    }

    /// A parser's export files: the known paths that exist, then any file elsewhere that
    /// carries one of the names, each once.
    public func artifacts(at paths: [String], named names: Set<String>) -> [URL] {
        var seen = PathDeduper()
        let known = paths.compactMap { firstExisting([$0]) }
        return (known + enumerate(matching: { names.contains($0.lastPathComponent) })).filter { seen.insert($0) }
    }

    /// Parsers called inside `body` share one walk of each root, so the tree is listed once
    /// per parse. The list holds paths, not file handles.
    public static func sharingWalk<T>(_ body: () throws -> T) rethrows -> T {
        try $walks.withValue(WalkCache(), operation: body)
    }

    @TaskLocal private static var walks: WalkCache?

    /// A listing and what could not be read while making it.
    private struct Walk {
        var urls: [URL] = []
        var unreadable: [String] = []
    }

    private final class WalkCache: @unchecked Sendable {
        private let lock = NSLock()
        private var listings: [String: Walk] = [:]

        func listing(of root: String, make: () -> Walk) -> Walk {
            lock.lock()
            defer { lock.unlock() }
            if let known = listings[root] { return known }
            let made = make()
            listings[root] = made
            return made
        }
    }

    /// Enumerate files under root. Hidden entries (e.g. `.zsh_history`, `.fseventsd`) are included,
    /// forensic trees rely on them.
    public func enumerate(matching predicate: (URL) -> Bool) -> [URL] {
        let listing = Self.walks?.listing(of: root.path, make: walk) ?? walk()
        // Each use tells its own log: a run that shares the walk has not seen the errors itself.
        listing.unreadable.forEach(ArtifactIO.failures.record)
        // Cheap predicate first; the boundary check still gates every returned URL.
        // One pool per entry: the matchers' bridged strings would otherwise pile up over the whole tree.
        return listing.urls.filter { url in autoreleasepool { predicate(url) && eligibleURL(url) } }
    }

    /// Everything below the root, in the order the file system lists it.
    private func walk() -> Walk {
        var walk = Walk()
        // Do NOT skip hidden files: .fseventsd, .zsh_history, .bash_history, etc.
        guard let enumerator = FileManager.default.enumerator(
            at: root,
            includingPropertiesForKeys: [],
            options: [],
            errorHandler: { url, error in
                if let note = Self.unreadableNote(url, error) { walk.unreadable.append(note) }
                return true
            }
        ) else { return walk }
        while let url = autoreleasepool(invoking: { (enumerator.nextObject() as? URL)?.standardizedFileURL }) {
            walk.urls.append(url)
        }
        return walk
    }

    /// A folder that cannot be listed is not an empty one. The note is the same from the walk
    /// and from a listing, so one folder is counted once.
    private static func unreadableNote(_ url: URL, _ error: Error) -> String? {
        guard (error as NSError).code != NSFileReadNoSuchFileError else { return nil }
        return "\(url.standardizedFileURL.path): read failed: folder cannot be listed"
    }

    /// One note for a store whose format no parser reads, however many files it has.
    public func noteUnsupported(_ store: String, matching predicate: (URL) -> Bool) {
        guard let first = enumerate(matching: { !$0.hasDirectoryPath && predicate($0) }).first else { return }
        ArtifactIO.failures.note("\(first.path): not supported: \(store) is present and was not read")
    }

    /// List immediate children without following a directory or child outside the evidence root.
    public func contentsOfDirectory(
        _ relative: String,
        options: FileManager.DirectoryEnumerationOptions = []
    ) -> [URL] {
        guard let directory = eligibleNode(relative, requireDirectory: true),
              let items = directoryContents(directory, options: options) else { return [] }
        return items
    }

    public func contentsOfDirectory(
        at directory: URL,
        options: FileManager.DirectoryEnumerationOptions = []
    ) -> [URL] {
        guard eligibleURL(directory),
              let values = try? directory.resourceValues(forKeys: [.isDirectoryKey]),
              values.isDirectory == true,
              let items = directoryContents(directory, options: options)
        else { return [] }
        return items
    }

    private func directoryContents(
        _ directory: URL,
        options: FileManager.DirectoryEnumerationOptions
    ) -> [URL]? {
        do {
            let items = try FileManager.default.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey],
                options: options
            )
            return items.map(\.standardizedFileURL).filter(eligibleURL)
        } catch {
            if let note = Self.unreadableNote(directory, error) { ArtifactIO.failures.record(note) }
            return nil
        }
    }

    private func eligibleNode(_ relative: String, requireDirectory: Bool = false) -> URL? {
        let candidate = file(relative)
        guard eligibleURL(candidate) else { return nil }
        if requireDirectory {
            let values = try? candidate.resourceValues(forKeys: [.isDirectoryKey])
            guard values?.isDirectory == true else { return nil }
        }
        return candidate
    }

    private func eligibleURL(_ candidate: URL) -> Bool {
        let lexicalRoot = root.standardizedFileURL.path
        let lexicalCandidate = candidate.standardizedFileURL.path
        guard Self.contains(lexicalCandidate, under: lexicalRoot),
              FileManager.default.fileExists(atPath: lexicalCandidate)
        else { return false }

        let canonicalRoot = root.resolvingSymlinksInPath().standardizedFileURL.path
        let canonicalCandidate = candidate.resolvingSymlinksInPath().standardizedFileURL.path
        let resolvedCandidate = candidate.resolvingSymlinksInPath().standardizedFileURL
        guard Self.contains(canonicalCandidate, under: canonicalRoot),
              let values = try? resolvedCandidate.resourceValues(
                  forKeys: [.isRegularFileKey, .isDirectoryKey]
              )
        else { return false }
        return values.isRegularFile == true || values.isDirectory == true
    }

    private static func contains(_ candidate: String, under root: String) -> Bool {
        candidate == root || candidate.hasPrefix(root.hasSuffix("/") ? root : root + "/")
    }

    /// Append unique URLs using standardized path keys.
    public static func appendUnique(_ urls: inout [URL], _ candidate: URL) {
        let key = pathKey(candidate)
        if !urls.contains(where: { pathKey($0) == key }) {
            urls.append(candidate.standardizedFileURL)
        }
    }
}

import Darwin
import Foundation
import RootstockBlueCore
import RootstockBlueCase

/// Planning walks the source without following links and records what will not be copied.
extension CollectRunner {
    private static let maxWalkDepth = 8
    private static let maxWalkFiles = 10_000
    private static let maxFileBytes: off_t = 4 << 30

    struct Walk {
        var files: [String] = []
        /// Missing evidence.
        private(set) var losses: [String] = []
        /// Left out without losing evidence.
        private(set) var withheld: [String] = []
        /// Information that is not a skipped item.
        private(set) var remarks: [String] = []
        private var seen = Set<String>()
        /// `files.count` when the current requested path started: the file cap is per path.
        var capBase = 0

        var skipped: Int { losses.count + withheld.count }
        var notes: [String] { losses + withheld + remarks }

        mutating func lose(_ note: String) { add(note, to: \.losses) }
        mutating func withhold(_ note: String) { add(note, to: \.withheld) }
        mutating func remark(_ note: String) { add(note, to: \.remarks) }

        /// A browser replaces its files while it runs: one that goes during a folder walk is not a loss.
        mutating func vanished(_ note: String, path: String, walked: Bool) {
            if walked && CollectRunner.isBrowserPath(path) {
                withhold(note)
            } else {
                lose(note)
            }
        }

        private mutating func add(_ note: String, to list: WritableKeyPath<Walk, [String]>) {
            let line = CustodyNotes.escaped(note)
            if seen.insert(line).inserted { self[keyPath: list].append(line) }
        }

        /// Plans a regular file unless it is a credential store or too large to copy.
        mutating func plan(_ path: String, name: String, size: off_t) {
            if CollectRunner.isCredentialStore(name) {
                withhold("credential file withheld: \(path)")
            } else if size > CollectRunner.maxFileBytes {
                lose("file larger than \(CollectRunner.maxFileBytes) bytes skipped: \(path)")
            } else {
                files.append(path)
            }
        }
    }

    struct PlannedFile {
        let artifact: String
        let relativePath: String
        /// Found by walking a requested folder rather than named by the pack.
        let walked: Bool
    }

    private struct Request {
        let artifact: String
        let paths: [String]
    }

    private struct Queued {
        let folder: [String]
        let depth: Int
    }

    static func errorText(_ code: Int32) -> String {
        String(cString: strerror(code))
    }

    /// Every file the pack asks for, each once. A case-insensitive case volume cannot hold
    /// two names that differ only in case, so the second one is recorded and skipped.
    static func planArtifacts(
        pack: CollectionPack,
        sourceRoot: URL,
        into walk: inout Walk
    ) throws -> [PlannedFile] {
        var planned: [PlannedFile] = []
        // Keyed by bytes: `String` equality would silently merge two Unicode forms of one name.
        var plannedPaths = Set<Data>()
        var foldedPaths = Set<String>()
        /// Whether a path already searched held anything.
        var searched: [String: Bool] = [:]
        let requests = try requests(pack: pack, sourceRoot: sourceRoot, into: &walk)
        for request in requests {
            for path in request.paths where searched[path] == nil {
                let before = walk.files.count + walk.skipped
                walk.capBase = walk.files.count
                try planFiles(relativePath: path, under: sourceRoot, into: &walk)
                searched[path] = walk.files.count + walk.skipped > before
                for file in walk.files[walk.capBase...] where plannedPaths.insert(Data(file.utf8)).inserted {
                    guard foldedPaths.insert(file.lowercased()).inserted else {
                        walk.lose("name differs from another only by case or Unicode form, not copied: \(file)")
                        continue
                    }
                    planned.append(PlannedFile(artifact: request.artifact, relativePath: file, walked: file != path))
                }
            }
            if !request.paths.contains(where: { searched[$0] == true }) {
                walk.remark("nothing found for: \(request.artifact)")
            }
        }
        // An empty result for the whole pack is far more often a wrong --source than an empty Mac.
        if !requests.isEmpty, walk.files.isEmpty, walk.skipped == 0 {
            throw RootstockBlueError.io(
                "nothing found for any entry of pack \(pack.name) under \(sourceRoot.path); check --source"
            )
        }
        return planned
    }

    /// The paths of each pack entry, with `Users/*/` expanded over the user folders of the source tree
    /// and the linked `etc` and `var` replaced by where macOS keeps them.
    private static func requests(
        pack: CollectionPack, sourceRoot: URL, into walk: inout Walk
    ) throws -> [Request] {
        let wildcard = "Users/*/"
        let groups = pack.artifacts.map { Request(artifact: $0, paths: artifactPaths(for: $0)) }
        for group in groups where group.paths.isEmpty {
            walk.remark("withheld by design, nothing collected: \(group.artifact)")
        }
        let needsUsers = groups.contains { $0.paths.contains { $0.hasPrefix(wildcard) } }
        let users = needsUsers ? try userFolderNames(under: sourceRoot, into: &walk) : []
        return groups.filter { !$0.paths.isEmpty }.map { group in
            let expanded = group.paths.flatMap { path in
                path.hasPrefix(wildcard) ? users.map { "Users/\($0)/" + path.dropFirst(wildcard.count) } : [path]
            }
            return Request(artifact: group.artifact, paths: expanded.map { underPrivate($0, root: sourceRoot) })
        }
    }

    /// macOS keeps `etc` and `var` as links into `private/`. The link is not followed:
    /// the folder it stands for is requested instead.
    private static func underPrivate(_ path: String, root: URL) -> String {
        let name = CasePath.components(path)[0]
        guard name == "etc" || name == "var" else { return path }
        let target = linkDestination(root.appendingPathComponent(name).path)
        return target == "private/\(name)" || target == "/private/\(name)" ? "private/\(path)" : path
    }

    static func linkDestination(_ path: String) -> String? {
        try? FileManager.default.destinationOfSymbolicLink(atPath: path)
    }

    /// Real user folders, hidden ones included (a hidden account is a persistence technique).
    /// `Shared` is not a user; links and other node types are recorded, never followed.
    private static func userFolderNames(under root: URL, into walk: inout Walk) throws -> [String] {
        let rootDescriptor = try openCollectionRoot(root)
        defer { _ = close(rootDescriptor) }
        let usersDescriptor = openat(rootDescriptor, "Users", O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard usersDescriptor >= 0 else {
            noteUnopenedUsers(errno, root: root, into: &walk)
            return []
        }
        defer { _ = close(usersDescriptor) }
        let listing = try directoryEntryNames(usersDescriptor)
        if listing.failure != 0 { walk.lose("folder not fully read: Users (\(errorText(listing.failure)))") }
        return listing.names.filter { isUserFolder($0, of: usersDescriptor, into: &walk) }
    }

    private static func noteUnopenedUsers(_ failure: Int32, root: URL, into walk: inout Walk) {
        guard failure != ENOENT else { return }
        if let target = linkDestination(root.appendingPathComponent("Users").path) {
            walk.lose("link not followed: Users (link to \(target))")
        } else {
            walk.lose("folder not readable, not collected: Users (\(errorText(failure)))")
        }
    }

    private static func isUserFolder(_ name: String, of users: Int32, into walk: inout Walk) -> Bool {
        guard name != "Shared" else { return false }
        var info = stat()
        if fstatat(users, name, &info, AT_SYMLINK_NOFOLLOW) == 0, (info.st_mode & S_IFMT) == S_IFDIR {
            return true
        }
        // Dot files such as `.localized` are not accounts; hidden folders still are.
        if name.hasPrefix(".") { return false }
        let target = linkTarget(name, of: users).map { " (link to \($0))" } ?? ""
        walk.lose("user entry is not a real folder, not collected: Users/\(name)\(target)")
        return false
    }

    /// `failure` is the errno of a listing that ended early, otherwise 0.
    static func directoryEntryNames(_ descriptor: Int32) throws -> (names: [String], failure: Int32) {
        let duplicate = dup(descriptor)
        guard duplicate >= 0, let stream = fdopendir(duplicate) else {
            if duplicate >= 0 { _ = close(duplicate) }
            throw RootstockBlueError.io("cannot read collection source directory")
        }
        defer { closedir(stream) }
        var names: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(stream) else { break }
            let name = withUnsafeBytes(of: entry.pointee.d_name) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            if name != "." && name != ".." { names.append(name) }
        }
        let failure = errno
        return (names.sorted(), failure)
    }

    /// Lists the files to copy for one artifact path. A missing path plans nothing, a
    /// directory is walked, a regular file is planned, and everything else is recorded
    /// as skipped (links are never followed).
    private static func planFiles(relativePath: String, under root: URL, into walk: inout Walk) throws {
        let components = try validatedArtifactComponents(relativePath)
        guard let parent = try planningParent(components: components, under: root, into: &walk) else { return }
        defer { _ = close(parent) }
        let name = components[components.count - 1]
        var info = stat()
        guard fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno != ENOENT { walk.lose("not readable, not collected: \(relativePath) (\(errorText(errno)))") }
            return
        }
        // A pack may name something inside a folder that is left out.
        for length in 1..<components.count where try withholdFolder(Array(components[..<length]), under: root, into: &walk) {
            return
        }
        switch info.st_mode & S_IFMT {
        case S_IFREG:
            walk.plan(relativePath, name: name, size: info.st_size)
        case S_IFDIR:
            guard try !withholdFolder(components, under: root, into: &walk) else { return }
            try walkTree(components, under: root, into: &walk)
        default:
            noteOddEntry(name, mode: info.st_mode, of: parent, path: relativePath, into: &walk)
        }
    }

    /// The opened parent folder, or nil when it is missing or cannot be entered (recorded, not fatal).
    private static func planningParent(
        components: [String], under root: URL, into walk: inout Walk
    ) throws -> Int32? {
        switch try openArtifactParent(components: components, under: root) {
        case .missing:
            return nil
        case .unreadable(let path, let reason):
            walk.lose("folder not readable, not collected: \(path) (\(reason))")
            return nil
        case .notFollowed(let path):
            let target = linkDestination(path).map { " (link to \($0))" } ?? ""
            walk.lose("link not followed: \(path)\(target)")
            return nil
        case .opened(let descriptor, _):
            return descriptor
        }
    }

    /// Level by level, so that a large subtree cannot use up the file cap before the folders
    /// beside it have had their turn.
    private static func walkTree(_ top: [String], under root: URL, into walk: inout Walk) throws {
        var queue = [Queued(folder: top, depth: 0)]
        var next = 0
        while next < queue.count {
            let current = queue[next]
            next += 1
            guard try listFolder(current, under: root, queue: &queue, into: &walk) else { return }
        }
    }

    /// False once the file cap is reached.
    private static func listFolder(
        _ current: Queued, under root: URL, queue: inout [Queued], into walk: inout Walk
    ) throws -> Bool {
        let prefix = current.folder.joined(separator: "/")
        // Every component is opened again from the root, each without following links.
        let descriptor: Int32
        switch try openArtifactParent(components: current.folder + [""], under: root) {
        case .opened(let opened, _):
            descriptor = opened
        case .missing:
            walk.vanished("folder vanished, not collected: \(prefix)", path: prefix, walked: true)
            return true
        case .unreadable(_, let reason):
            walk.lose("folder not readable, not collected: \(prefix) (\(reason))")
            return true
        case .notFollowed:
            walk.lose("folder became a link, not collected: \(prefix)")
            return true
        }
        defer { _ = close(descriptor) }
        let listing = try directoryEntryNames(descriptor)
        if listing.failure != 0 { walk.lose("folder not fully read: \(prefix) (\(errorText(listing.failure)))") }
        for name in listing.names {
            guard walk.files.count - walk.capBase < maxWalkFiles else {
                walk.lose("file limit \(maxWalkFiles) reached under \(prefix); everything after it was not listed")
                return false
            }
            try planEntry(name, of: descriptor, in: current, under: root, queue: &queue, into: &walk)
        }
        return true
    }

    /// Children are classified with `fstatat(AT_SYMLINK_NOFOLLOW)`.
    private static func planEntry(
        _ name: String, of descriptor: Int32, in current: Queued, under root: URL,
        queue: inout [Queued], into walk: inout Walk
    ) throws {
        let folder = current.folder + [name]
        let path = folder.joined(separator: "/")
        var info = stat()
        guard fstatat(descriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            let failure = errno
            let note = "not readable, not collected: \(path) (\(errorText(failure)))"
            if failure == ENOENT { walk.vanished(note, path: path, walked: true) } else { walk.lose(note) }
            return
        }
        switch info.st_mode & S_IFMT {
        case S_IFREG:
            walk.plan(path, name: name, size: info.st_size)
        case S_IFDIR:
            guard try !withholdFolder(folder, under: root, into: &walk) else { return }
            if current.depth >= maxWalkDepth {
                walk.lose("depth limit \(maxWalkDepth) reached at \(path)")
            } else {
                queue.append(Queued(folder: folder, depth: current.depth + 1))
            }
        default:
            noteOddEntry(name, mode: info.st_mode, of: descriptor, path: path, into: &walk)
        }
    }

    /// Normalizes a collection root once, then refuses roots reached through a
    /// link. The equality check includes ancestor links, not only a link at the
    /// final root component.
    static func validatedSourceRoot(_ sourceRoot: URL) throws -> URL {
        let supplied = sourceRoot.standardizedFileURL
        let canonical = supplied.resolvingSymlinksInPath().standardizedFileURL
        guard supplied.path == canonical.path else {
            throw RootstockBlueError.io("collection source root must be canonical and not use symbolic links")
        }
        var info = stat()
        guard lstat(supplied.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else {
            throw RootstockBlueError.io("collection source root must be a real directory")
        }
        return canonical
    }

    /// Opens each component relative to a root directory descriptor. `openat`
    /// plus `O_NOFOLLOW` prevents a post-validation parent swap from changing
    /// the source read by CasePackage. Nil means the file is gone.
    static func openValidatedSourceFile(relativePath: String, under root: URL) throws -> (descriptor: Int32, url: URL)? {
        let components = try validatedArtifactComponents(relativePath)
        switch try openArtifactParent(components: components, under: root) {
        case .missing:
            return nil
        case .unreadable(let path, let reason):
            throw RootstockBlueError.io("source folder not readable: \(path) (\(reason))")
        case .notFollowed(let path):
            throw RootstockBlueError.io("source folder became a link: \(path)")
        case .opened(let descriptor, let url):
            defer { _ = close(descriptor) }
            return try openRegularArtifact(name: components[components.count - 1], parent: (descriptor, url), root: root)
        }
    }

    private static func validatedArtifactComponents(_ relativePath: String) throws -> [String] {
        guard CasePath.isSafeRelative(relativePath) else {
            throw RootstockBlueError.io("collection artifact path must be a safe relative path")
        }
        return CasePath.components(relativePath)
    }

    enum ParentLookup {
        case opened(descriptor: Int32, url: URL)
        case missing
        /// Another user's private folder (EACCES/EPERM) or a path the system cannot open.
        case unreadable(String, reason: String)
        /// A link or non-folder in the path (ELOOP/ENOTDIR): never followed.
        case notFollowed(String)
    }

    /// A link in any parent component is never followed.
    static func openArtifactParent(components: [String], under root: URL) throws -> ParentLookup {
        var descriptor = try openCollectionRoot(root)
        var candidate = root
        for name in components.dropLast() {
            let next = openat(descriptor, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            guard next >= 0 else {
                let failure = errno
                _ = close(descriptor)
                let path = candidate.appendingPathComponent(name).path
                switch failure {
                case ENOENT: return .missing
                case ELOOP, ENOTDIR: return .notFollowed(path)
                default: return .unreadable(path, reason: errorText(failure))
                }
            }
            _ = close(descriptor)
            descriptor = next
            candidate.appendPathComponent(name, isDirectory: true)
        }
        return .opened(descriptor: descriptor, url: candidate)
    }

    private static func openCollectionRoot(_ root: URL) throws -> Int32 {
        let descriptor = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard descriptor >= 0 else {
            throw RootstockBlueError.io("cannot open collection source root without following links")
        }
        return descriptor
    }

    private static func openRegularArtifact(
        name: String, parent: (descriptor: Int32, url: URL), root: URL
    ) throws -> (descriptor: Int32, url: URL)? {
        let fileDescriptor = openat(parent.descriptor, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
        guard fileDescriptor >= 0 else {
            if errno == ENOENT { return nil }
            throw RootstockBlueError.io("cannot open source without following links: \(errorText(errno))")
        }
        let url = parent.url.appendingPathComponent(name).standardizedFileURL
        var info = stat()
        guard fstat(fileDescriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              CasePath.isInside(url.path, root: root.path)
        else {
            _ = close(fileDescriptor)
            throw RootstockBlueError.io("collection source path is not a regular file inside the source root: \(url.path)")
        }
        return (fileDescriptor, url)
    }
}

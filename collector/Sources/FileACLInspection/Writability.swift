import Darwin
import Foundation

/// Answers "can a non-root account change this file?" for one scan, reading each ACL and
/// judging each folder once.
///
/// A symbolic link is judged by its target, because that is what launchd, cron and the
/// shells open. A path that only an ACL, a link on the way or a parent directory opens up
/// counts as well.
public final class WritabilityInspector {
    public typealias ACLReader = (String) -> (entries: [String], error: String?)
    typealias AttributeReader = (String) -> [FileAttributeKey: Any]?

    public struct Assessment {
        /// Owner and group of the resolved target, nil when the account has no name.
        public let owner: String?
        public let group: String?
        public let mode: Int
        public let aclEntries: [String]
        public let writableByNonRoot: Bool
    }

    private struct FolderQuestion: Hashable {
        let directory: String
        let entryExists: Bool
        let expectedOwner: String
    }

    /// Group `admin` may write these on every Mac, and App Management protects the bundles
    /// inside, so that group bit alone does not make a program replaceable.
    private static let standardAdminFolders: Set<String> = [
        "/Applications", "/System/Volumes/Data/Applications", "/System/Volumes/Data",
    ]

    private let readACL: ACLReader
    private let readAttributes: AttributeReader
    private var aclCache: [String: [String]] = [:]
    private var folderCache: [FolderQuestion: Bool] = [:]
    private var linkOwners: [String: String] = [:]

    /// One message per path that could not be inspected.
    public private(set) var errors: [String] = []

    public convenience init(readACL: @escaping ACLReader = FileACLInspector.readACLEntriesWithDiagnostic) {
        self.init(readACL: readACL) { try? FileManager.default.attributesOfItem(atPath: $0) }
    }

    init(readACL: @escaping ACLReader, readAttributes: @escaping AttributeReader) {
        self.readACL = readACL
        self.readAttributes = readAttributes
    }

    /// The file itself, without its parent directories. Nil when it cannot be inspected.
    public func assess(_ path: String, expectedOwner: String) -> Assessment? {
        guard let walk = walk(path), let target = walk.target,
              let attributes = readAttributes(target) else { return nil }
        let owner = attributes[.ownerAccountName] as? String
        let group = attributes[.groupOwnerAccountName] as? String
        let mode = attributes[.posixPermissions] as? Int ?? 0
        let aclEntries = entries(of: target)
        let writable = FileACLInspector.checkWritableByNonRoot(
            posixPerms: mode,
            owner: Self.accountName(owner),
            group: Self.accountName(group),
            aclEntries: aclEntries,
            expectedOwner: expectedOwner
        ) || hasForeignLink(walk, expectedOwner: expectedOwner)
        return Assessment(
            owner: owner, group: group, mode: mode, aclEntries: aclEntries, writableByNonRoot: writable
        )
    }

    /// True when a directory above the file, above a link on the way to it or above its
    /// target, or one of those links, lets a non-root account swap it for another file.
    public func canBeReplaced(_ path: String, expectedOwner: String) -> Bool {
        guard let walk = walk(path) else { return false }
        return hasForeignLink(walk, expectedOwner: expectedOwner) || walk.steps.contains { step in
            allowsSwap(FolderQuestion(
                directory: step.directory, entryExists: step.entryExists, expectedOwner: expectedOwner
            ))
        }
    }

    /// An account without a name is not one of the trusted ones.
    static func accountName(_ value: Any?) -> String {
        value as? String ?? "unknown"
    }

    /// The rule for one directory on the way to a program. `path` is free of links.
    static func folderAllowsSwap(
        path: String, owner: String, group: String, mode: Int, aclEntries: [String],
        expectedOwner: String, entryExists: Bool
    ) -> Bool {
        var mode = mode
        // In a sticky directory only the owner of an entry may rename or delete it; a missing
        // entry can still be created by anyone who may write there.
        if entryExists, mode & 0o1000 != 0 { mode &= ~0o022 }
        if group == "admin", mode & 0o002 == 0, standardAdminFolders.contains(path) { mode &= ~0o020 }
        return FileACLInspector.checkWritableByNonRoot(
            posixPerms: mode, owner: owner, group: group, aclEntries: aclEntries, expectedOwner: expectedOwner
        )
    }

    /// Relative paths are not looked up: they would resolve against the working directory.
    private func walk(_ path: String) -> PathWalk? {
        guard path.hasPrefix("/") else { return nil }
        let walk = PathWalk(path)
        if walk.isForbidden {
            report("Cannot inspect \(path) without elevation")
        }
        return walk
    }

    private func hasForeignLink(_ walk: PathWalk, expectedOwner: String) -> Bool {
        walk.links.contains { link in
            let owner = linkOwners[link] ?? Self.accountName(readAttributes(link)?[.ownerAccountName])
            linkOwners[link] = owner
            return owner != "root" && owner != expectedOwner
        }
    }

    private func allowsSwap(_ question: FolderQuestion) -> Bool {
        if let answer = folderCache[question] { return answer }
        let answer = readAttributes(question.directory).map { attributes in
            Self.folderAllowsSwap(
                path: question.directory,
                owner: Self.accountName(attributes[.ownerAccountName]),
                group: Self.accountName(attributes[.groupOwnerAccountName]),
                mode: attributes[.posixPermissions] as? Int ?? 0,
                aclEntries: entries(of: question.directory),
                expectedOwner: question.expectedOwner,
                entryExists: question.entryExists
            )
        } ?? false
        folderCache[question] = answer
        return answer
    }

    private func entries(of path: String) -> [String] {
        if let cached = aclCache[path] { return cached }
        let result = readACL(path)
        if let error = result.error { report(error) }
        aclCache[path] = result.entries
        return result.entries
    }

    private func report(_ message: String) {
        if !errors.contains(message) { errors.append(message) }
    }
}

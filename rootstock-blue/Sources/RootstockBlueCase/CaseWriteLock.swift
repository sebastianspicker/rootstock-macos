import Darwin
import Foundation
import RootstockBlueCore

/// The journal inside the write lock folder.
struct CaseWriteJournal: Codable {
    static let currentFormat = 2
    static let verifying = "verifying"
    static let mutating = "mutating"

    let formatVersion: Int
    let operation: String
    let target: String
    let eventID: String?
    /// Absent in format 1, which did not say whether anything had changed.
    var phase: String?

    init(operation: String, target: String, eventID: String?) {
        formatVersion = Self.currentFormat
        self.operation = operation
        self.target = target
        self.eventID = eventID
        phase = Self.verifying
    }

    var saysNothingWasWritten: Bool { formatVersion == Self.currentFormat && phase == Self.verifying }
}

/// Points of a case write at which a test can look at what a kill would leave behind.
enum CaseWriteStep: CaseIterable {
    case lockCreated, lockHeld, journalWritten, mutationNext, mutationMarked, clearNext, journalRemoved
}

/// The write lock folder of one case. Whoever writes keeps an exclusive `flock` on a file
/// inside it, which the kernel drops with the process, so a stale lock can be told from a
/// busy one. Every entry is reached through the opened folder without following links.
final class CaseWriteLock {
    private static let journalName = "journal.json"
    private static let stagedJournalName = "journal.json.tmp"
    private static let ownerName = "owner.lock"
    /// Removal order; nothing else is ever deleted.
    private static let knownNames = [stagedJournalName, journalName, ownerName]
    private static let maximumJournalBytes = 64 * 1024
    private static let noFullSyncCodes: Set<Int32> = [ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY]

    /// `F_FULLFSYNC`. Replaced only to simulate a volume without it.
    typealias FullSync = @Sendable (Int32) -> Int32
    static let fullSyncOfVolume: FullSync = { fcntl($0, F_FULLFSYNC) }

    private let url: URL
    private let folder: Int32
    private var fullSync = CaseWriteLock.fullSyncOfVolume
    private var owner: Int32 = -1
    private(set) var journal: CaseWriteJournal?

    private init(url: URL, folder: Int32) {
        self.url = url
        self.folder = folder
    }

    deinit {
        releaseOwnerFile()
        _ = close(folder)
    }

    private func releaseOwnerFile() {
        if owner >= 0 { _ = close(owner) }
        owner = -1
    }

    /// Nil when the lock folder is already there.
    static func create(at url: URL, fullSync: @escaping FullSync = fullSyncOfVolume) throws -> CaseWriteLock? {
        guard mkdir(url.path, 0o777) == 0 else {
            if errno == EEXIST { return nil }
            throw failure("cannot create the case write lock")
        }
        do {
            let lock = CaseWriteLock(url: url, folder: try openFolder(url))
            lock.fullSync = fullSync
            return lock
        } catch {
            // Only the empty folder made just above; nothing has been written.
            _ = Darwin.remove(url.path)
            throw error
        }
    }

    /// Takes the writer's lock. A volume without `flock` can still be written; its locks
    /// are never cleared, because `adopt` cannot take the lock there either.
    func hold() throws {
        owner = openat(folder, Self.ownerName, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o666)
        guard owner >= 0 else { throw Self.failure("cannot create the case write lock file") }
        while flock(owner, LOCK_EX) != 0 {
            if errno == ENOTSUP || errno == EOPNOTSUPP { return }
            guard errno == EINTR else { throw Self.failure("cannot lock the case write lock file") }
        }
    }

    /// Takes over a lock that nobody holds. Nil when it has no lock file, so that nothing
    /// tells whether its writer is gone.
    static func adopt(at url: URL) throws -> CaseWriteLock? {
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            if errno == ENOENT { throw RootstockBlueError.invalidCasePackage("case is not locked") }
            throw failure("cannot inspect the case write lock")
        }
        let lock = CaseWriteLock(url: url, folder: try openFolder(url))
        try lock.requireOnlyKnownFiles()
        lock.owner = openat(lock.folder, ownerName, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard lock.owner >= 0 else {
            if errno == ENOENT { return nil }
            throw failure("cannot open the case write lock file")
        }
        try lock.takeWithoutWaiting()
        // The lock may have been cleared, and another one made, before the `flock`.
        try lock.requireSameFolder()
        try lock.requireSameOwnerFile()
        return lock
    }

    private func takeWithoutWaiting() throws {
        guard flock(owner, LOCK_EX | LOCK_NB) != 0 else { return }
        if errno == EWOULDBLOCK {
            throw RootstockBlueError.invalidCasePackage("another process is writing to this case; nothing was cleared")
        }
        throw Self.failure("cannot tell whether another process is writing to this case; nothing was cleared")
    }

    /// False, also on a symlinked or unreadable lock, unless the journal says nothing was written.
    static func saysNothingWasWritten(at url: URL) -> Bool {
        guard let folder = try? openFolder(url) else { return false }
        return CaseWriteLock(url: url, folder: folder).readJournal()?.saysNothingWasWritten == true
    }

    @discardableResult
    func readJournal() -> CaseWriteJournal? {
        journal = nil
        let descriptor = openat(folder, Self.journalName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size <= Self.maximumJournalBytes,
              let data = try? handle.read(upToCount: Self.maximumJournalBytes)
        else { return nil }
        journal = try? JSONDecoder().decode(CaseWriteJournal.self, from: data)
        return journal
    }

    func markMutating() throws {
        guard var next = journal else {
            throw RootstockBlueError.invalidCasePackage("case write journal is missing")
        }
        next.phase = CaseWriteJournal.mutating
        try write(next)
    }

    /// Replaces the journal atomically and syncs file and folder. Where the volume cannot
    /// sync them to the medium, no published journal says that nothing was written.
    func write(_ wanted: CaseWriteJournal) throws {
        var next = wanted
        // A leftover of an interrupted replacement.
        _ = unlinkat(folder, Self.stagedJournalName, 0)
        let descriptor = openat(folder, Self.stagedJournalName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o666)
        guard descriptor >= 0 else { throw Self.failure("cannot write the case write journal") }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        // Asked before the journal is published.
        let fileReachesMedium = try sync(descriptor)
        let folderReachesMedium = try sync(folder)
        if !fileReachesMedium || !folderReachesMedium { next.phase = CaseWriteJournal.mutating }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try handle.write(contentsOf: try encoder.encode(next))
        _ = try sync(descriptor)
        try handle.close()
        guard renameat(folder, Self.stagedJournalName, folder, Self.journalName) == 0 else {
            throw Self.failure("cannot replace the case write journal")
        }
        _ = try sync(folder)
        journal = next
    }

    private func sync(_ descriptor: Int32) throws -> Bool {
        if fullSync(descriptor) == 0 { return true }
        guard Self.noFullSyncCodes.contains(errno), fsync(descriptor) == 0 else {
            throw Self.failure("cannot sync the case write journal")
        }
        return false
    }

    /// Removes the known files and the then empty folder.
    func clear(afterJournalRemoved: () throws -> Void) throws {
        try requireSameFolder()
        try requireRegularKnownFiles()
        for name in Self.knownNames {
            guard unlinkat(folder, name, 0) == 0 || errno == ENOENT else {
                throw Self.failure("cannot remove \(name) from the case write lock")
            }
            guard name == Self.journalName else { continue }
            // NFS only renames a file that is still open, which would leave the folder full.
            releaseOwnerFile()
            try afterJournalRemoved()
        }
        guard rmdir(url.path) == 0 else {
            let failure = Self.failure("cannot remove the case write lock")
            throw Self.leftByCompletedWrite(at: url) ?? failure
        }
    }

    /// Set when the lock folder holds none of the writer's files, only entries of others.
    /// It says nothing about the outcome: a refused write leaves the same folder.
    static func leftByCompletedWrite(at url: URL) -> RootstockBlueError? {
        var info = stat()
        guard lstat(url.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              let names = try? FileManager.default.contentsOfDirectory(atPath: url.path),
              !names.contains(where: knownNames.contains)
        else { return nil }
        let foreign = names.filter { !$0.hasPrefix("._") }.sorted()
        guard !foreign.isEmpty else { return nil }
        let shown = foreign.prefix(5).map(CustodyNotes.escaped).joined(separator: ", ")
        return RootstockBlueError.invalidCasePackage(
            "no write is open, but \(url.lastPathComponent) could not be removed "
                + "because it holds \(shown), which rootstock-blue did not put there and does not delete. "
                + "Remove that and the then empty folder yourself, then run `rootstock-blue case verify`. "
                + "`collect`, `report markdown` and `ir triage` write in several steps: if one of them stopped "
                + "with this error, its result is incomplete and belongs in a new case"
        )
    }

    /// Before anything is removed: none of the known names may be a link or a folder.
    private func requireRegularKnownFiles() throws {
        for name in Self.knownNames {
            var info = stat()
            if fstatat(folder, name, &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT { continue }
            guard (info.st_mode & S_IFMT) == S_IFREG else { throw Self.unexpectedEntry(name) }
        }
    }

    private static func unexpectedEntry(_ name: String) -> RootstockBlueError {
        RootstockBlueError.invalidCasePackage(
            "unexpected entry in the case write lock: \(CustodyNotes.escaped(name)). Nothing was cleared; "
                + "remove it yourself if it is not from rootstock-blue, then try again"
        )
    }

    private func requireOnlyKnownFiles() throws {
        for name in try FileManager.default.contentsOfDirectory(atPath: url.path) {
            // AppleDouble companions go with their file on volumes without extended attributes.
            if name.hasPrefix("._"), Self.knownNames.contains(String(name.dropFirst(2))) { continue }
            var info = stat()
            guard Self.knownNames.contains(name),
                  fstatat(folder, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
                  (info.st_mode & S_IFMT) == S_IFREG
            else { throw Self.unexpectedEntry(name) }
        }
    }

    private func requireSameFolder() throws {
        var atPath = stat()
        var opened = stat()
        guard lstat(url.path, &atPath) == 0, fstat(folder, &opened) == 0,
              (atPath.st_mode & S_IFMT) == S_IFDIR, Self.sameNode(atPath, opened)
        else {
            throw RootstockBlueError.invalidCasePackage("the case write lock was replaced; nothing was removed")
        }
    }

    private func requireSameOwnerFile() throws {
        var atPath = stat()
        var opened = stat()
        guard fstatat(folder, Self.ownerName, &atPath, AT_SYMLINK_NOFOLLOW) == 0, fstat(owner, &opened) == 0,
              (atPath.st_mode & S_IFMT) == S_IFREG, Self.sameNode(atPath, opened)
        else {
            throw RootstockBlueError.invalidCasePackage("the case write lock file was replaced; nothing was cleared")
        }
    }

    private static func sameNode(_ first: stat, _ second: stat) -> Bool {
        first.st_dev == second.st_dev && first.st_ino == second.st_ino
    }

    private static func openFolder(_ url: URL) throws -> Int32 {
        let descriptor = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else {
            throw RootstockBlueError.invalidCasePackage("write journal must be a real directory")
        }
        return descriptor
    }

    private static func failure(_ lead: String) -> RootstockBlueError {
        RootstockBlueError.io("\(lead): \(String(cString: strerror(errno)))")
    }
}

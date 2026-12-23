import Darwin
import Foundation
import RootstockBlueCore

/// What happened to one item of an artifact batch.
public enum ArtifactOutcome: Sendable {
    case copied(URL)
    /// The source was gone before it could be opened.
    case unavailable
    /// This file could not be copied; the case does not hold it.
    case skipped(reason: String)
    /// The batch stopped before reaching this item.
    case notAttempted
}

/// One outcome per item, and why the case stopped taking data if it did.
public struct ArtifactBatchResult: Sendable {
    public let outcomes: [ArtifactOutcome]
    public let stopReason: String?
}

/// The case itself cannot take more data, so the batch stops instead of skipping the file.
struct ArtifactWriteFailure: Error {
    let reason: String

    init(code: Int32) {
        reason = String(cString: strerror(code))
    }

    static let stoppingCodes: Set<Int32> = [ENOSPC, EFBIG, EIO, EDQUOT, EROFS]
}

private struct ArtifactReadFailure: Error, LocalizedError {
    let code: Int32
    var errorDescription: String? { "cannot read source: \(String(cString: strerror(code)))" }
}

extension CasePackage {
    /// One artifact in a batch. `openSource` runs just before that file is copied and must
    /// return a descriptor opened with non-following traversal (the batch closes it), or nil
    /// to skip a source that changed or vanished; a skip happens before the file reaches the case.
    public struct ArtifactCopy {
        public let relativeName: String
        public let sourceDescription: String
        public let openSource: () throws -> Int32?

        public init(relativeName: String, sourceDescription: String, openSource: @escaping () throws -> Int32?) {
            self.relativeName = relativeName
            self.sourceDescription = sourceDescription
            self.openSource = openSource
        }
    }

    public func copyArtifact(from source: URL, relativeName: String) throws -> URL {
        try copyArtifact(from: source, relativeName: relativeName, afterStagedCopy: nil)
    }

    func copyArtifact(
        from source: URL,
        relativeName: String,
        afterStagedCopy: (() throws -> Void)?
    ) throws -> URL {
        // A single copy reports a bad or taken name before the journal opens.
        try requireFreeArtifactName(relativeName)
        let item = ArtifactCopy(relativeName: relativeName, sourceDescription: source.path) {
            try CaseFilesystem.openRegularFileNoFollow(at: source, label: "artifact source")
        }
        let result = try placeArtifacts([item], hooks: .init(afterStagedCopy: afterStagedCopy))
        try requireCompleted(result)
        switch result.outcomes.first {
        case .copied(let url):
            return url
        case .skipped(let reason):
            throw RootstockBlueError.invalidCasePackage(reason)
        default:
            throw RootstockBlueError.invalidCasePackage("artifact source is not available: \(source.path)")
        }
    }

    /// Like `placeArtifacts`, keeping only the destinations; nil where nothing was copied.
    public func copyArtifacts(_ items: [ArtifactCopy]) throws -> [URL?] {
        try copyArtifacts(items, afterStagedCopy: nil)
    }

    func copyArtifacts(
        _ items: [ArtifactCopy],
        afterStagedCopy: (() throws -> Void)?,
        afterIntegrityCheck: (() throws -> Void)? = nil,
        afterHashManifestWrite: (() throws -> Void)? = nil
    ) throws -> [URL?] {
        let hooks = ArtifactHooks(
            afterStagedCopy: afterStagedCopy,
            afterIntegrityCheck: afterIntegrityCheck,
            afterHashManifestWrite: afterHashManifestWrite
        )
        let result = try placeArtifacts(items, hooks: hooks)
        try requireCompleted(result)
        return result.outcomes.map { outcome in
            guard case .copied(let url) = outcome else { return nil }
            return url
        }
    }

    private func requireCompleted(_ result: ArtifactBatchResult) throws {
        if let reason = result.stopReason {
            throw RootstockBlueError.io("cannot write into the case, stopped: \(reason)")
        }
    }

    /// Copies many artifacts under one write journal: one integrity check before and one
    /// hash manifest after, with one custody event per file. A file that cannot be copied is
    /// reported in its outcome. When the case cannot take more data, the files already in
    /// place are sealed, `stopNotes` go into the stop record and the result says why.
    public func placeArtifacts(_ items: [ArtifactCopy], stopNotes: [String] = []) throws -> ArtifactBatchResult {
        try placeArtifacts(items, hooks: .init(stopNotes: stopNotes))
    }

    struct ArtifactHooks {
        var afterStagedCopy: (() throws -> Void)?
        var afterIntegrityCheck: (() throws -> Void)?
        var afterHashManifestWrite: (() throws -> Void)?
        var stopNotes: [String] = []
    }

    private struct ArtifactBatch {
        var outcomes: [ArtifactOutcome] = []
        var mutationStarted = false
        var stopReason: String?
    }

    private func placeArtifacts(_ items: [ArtifactCopy], hooks: ArtifactHooks) throws -> ArtifactBatchResult {
        guard !items.isEmpty else { return ArtifactBatchResult(outcomes: [], stopReason: nil) }
        let target = items.count == 1 ? "artifacts/\(items[0].relativeName)" : "artifacts (\(items.count) files)"
        let lock = try beginWriteJournal(operation: "artifact", target: target, eventID: nil)
        var batch = ArtifactBatch()
        do {
            try verifyIntegrity(allowWriteJournal: true)
            try hooks.afterIntegrityCheck?()
            // Staging files and parent folders are changes too.
            try startMutation(lock)
            try fill(&batch, with: items, hooks: hooks)
            if batch.mutationStarted { try writeHashManifest(allowWriteJournal: true) }
            try hooks.afterHashManifestWrite?()
            try clearWriteJournal(lock)
        } catch {
            if !batch.mutationStarted {
                try? clearWriteJournal(lock)
            }
            throw error
        }
        return ArtifactBatchResult(outcomes: batch.outcomes, stopReason: batch.stopReason)
    }

    private func fill(_ batch: inout ArtifactBatch, with items: [ArtifactCopy], hooks: ArtifactHooks) throws {
        let database = try CaseDatabase(url: databaseURL)
        for item in items {
            do {
                let outcome = try placeArtifact(item, mutationStarted: &batch.mutationStarted, hooks: hooks)
                batch.outcomes.append(outcome)
                guard case .copied(let destination) = outcome else { continue }
                let hash = try Hashing.sha256File(at: destination)
                try recordCustody(
                    action: "artifact.copy",
                    detail: "source=\(item.sourceDescription) destination=artifacts/\(item.relativeName) sha256=\(hash)",
                    in: database
                )
            } catch let failure as ArtifactWriteFailure {
                try stop(&batch, after: failure, items: items, notes: hooks.stopNotes, in: database)
                return
            }
        }
    }

    /// Accounts for every item that is not in the case, then records the stop if the case has changed.
    private func stop(
        _ batch: inout ArtifactBatch,
        after failure: ArtifactWriteFailure,
        items: [ArtifactCopy],
        notes: [String],
        in database: CaseDatabase
    ) throws {
        batch.stopReason = failure.reason
        batch.outcomes.append(.skipped(reason: "write failed: \(failure.reason)"))
        let skips = zip(items, batch.outcomes).compactMap { item, outcome -> String? in
            switch outcome {
            case .skipped(let reason): return CustodyNotes.escaped("not copied: \(item.relativeName) (\(reason))")
            case .unavailable: return CustodyNotes.escaped("not copied: \(item.relativeName) (source is gone)")
            case .copied, .notAttempted: return nil
            }
        }
        batch.outcomes += Array(repeating: .notAttempted, count: items.count - batch.outcomes.count)
        let copied = batch.outcomes.filter { if case .copied = $0 { return true } else { return false } }.count
        // Nothing is in the case yet: one more write to a full disk could only lock it.
        guard batch.mutationStarted else { return }
        try recordCustody(
            action: "artifact.stopped",
            detail: "write failed: \(failure.reason); files_not_copied=\(items.count - copied)"
                + CustodyNotes.joined(skips + notes),
            in: database
        )
    }

    private func recordCustody(action: String, detail: String, in database: CaseDatabase) throws {
        let custody = CustodyEvent(actor: NSUserName(), action: action, detail: detail)
        try CustodyLog.append(url: custodyURL, event: custody)
        try database.insertCustody(custody)
    }

    /// Everything up to the move into place may fail for this one file alone. A failure
    /// that leaves a staging file behind keeps the journal (fail closed).
    private func placeArtifact(
        _ item: ArtifactCopy,
        mutationStarted: inout Bool,
        hooks: ArtifactHooks
    ) throws -> ArtifactOutcome {
        let staging = rootURL.appendingPathComponent(".rsbcase-artifact-stage-\(UUID().uuidString)")
        let destination: URL
        do {
            guard let prepared = try stageArtifact(item, at: staging) else { return .unavailable }
            destination = prepared
        } catch {
            try discardStaging(staging, mutationStarted: &mutationStarted)
            return try skip(after: error)
        }
        do {
            try hooks.afterStagedCopy?()
        } catch {
            mutationStarted = true
            throw error
        }
        do {
            try FileManager.default.moveItem(at: staging, to: destination)
        } catch {
            // Without the staging file the move may have happened after all.
            guard FileManager.default.fileExists(atPath: staging.path) else {
                mutationStarted = true
                throw error
            }
            try discardStaging(staging, mutationStarted: &mutationStarted)
            return try skip(after: error)
        }
        mutationStarted = true
        return .copied(destination)
    }

    /// Streams the source into `staging` and prepares the destination; nil when the source is gone.
    private func stageArtifact(_ item: ArtifactCopy, at staging: URL) throws -> URL? {
        let destination = try freeArtifactDestination(item.relativeName)
        guard let descriptor = try item.openSource() else { return nil }
        defer { _ = close(descriptor) }
        try CaseFilesystem.requireRegularFile(descriptor: descriptor, label: "artifact source")
        try prepareArtifactParent(for: item.relativeName)
        try streamArtifact(fromFileDescriptor: descriptor, to: staging)
        return destination
    }

    private func skip(after error: Error) throws -> ArtifactOutcome {
        if let failure = error as? ArtifactWriteFailure { throw failure }
        let underlying = (error as NSError).userInfo[NSUnderlyingErrorKey] as? NSError
        if let underlying, underlying.domain == NSPOSIXErrorDomain,
           ArtifactWriteFailure.stoppingCodes.contains(Int32(underlying.code)) {
            throw ArtifactWriteFailure(code: Int32(underlying.code))
        }
        return .skipped(reason: error.localizedDescription)
    }

    /// Removes this batch's own staging file, which may not exist yet.
    private func discardStaging(_ staging: URL, mutationStarted: inout Bool) throws {
        do {
            try FileManager.default.removeItem(at: staging)
        } catch CocoaError.fileNoSuchFile {
            return
        } catch {
            mutationStarted = true
            throw error
        }
    }

    private func streamArtifact(fromFileDescriptor source: Int32, to staging: URL) throws {
        let destination = Darwin.open(staging.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        guard destination >= 0 else { throw ArtifactWriteFailure(code: errno) }
        var isOpen = true
        defer { if isOpen { _ = close(destination) } }
        guard lseek(source, 0, SEEK_SET) == 0 else { throw ArtifactReadFailure(code: errno) }
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { read(source, $0.baseAddress, $0.count) }
            guard count >= 0 else { throw ArtifactReadFailure(code: errno) }
            if count == 0 { break }
            try buffer.withUnsafeBytes { try writeAll(UnsafeRawBufferPointer(rebasing: $0[..<count]), to: destination) }
        }
        guard fsync(destination) == 0 else { throw ArtifactWriteFailure(code: errno) }
        isOpen = false
        guard close(destination) == 0 else { throw ArtifactWriteFailure(code: errno) }
    }

    private func writeAll(_ bytes: UnsafeRawBufferPointer, to descriptor: Int32) throws {
        var offset = 0
        while offset < bytes.count {
            let written = artifactWrite(descriptor, bytes.baseAddress! + offset, bytes.count - offset)
            guard written > 0 else { throw ArtifactWriteFailure(code: written < 0 ? errno : EIO) }
            offset += written
        }
    }

    /// Throws the copy's own error when `artifacts/<relativeName>` is invalid or already taken.
    public func requireFreeArtifactName(_ relativeName: String) throws {
        _ = try freeArtifactDestination(relativeName)
    }

    /// The destination must stay inside `artifacts/` after resolving links and must not exist.
    /// The file system decides what counts as the same name.
    private func freeArtifactDestination(_ relativeName: String) throws -> URL {
        let resolvedRoot = artifactsURL.standardizedFileURL.resolvingSymlinksInPath().path
        let destination = try artifactDestination(relativeName: relativeName)
            .standardizedFileURL.resolvingSymlinksInPath()
        guard CasePath.isInside(destination.path, root: resolvedRoot) else {
            throw RootstockBlueError.invalidCasePackage("artifact path escapes case package")
        }
        guard !FileManager.default.fileExists(atPath: destination.path) else {
            throw RootstockBlueError.invalidCasePackage("artifact already exists: \(relativeName)")
        }
        return destination
    }

    /// Sealing reaches a file through the case path, which can be longer than the resolved
    /// path it was copied to, so names stop well short of PATH_MAX.
    private static let maximumNameBytes = 700

    private func artifactDestination(relativeName: String) throws -> URL {
        guard isSafeRelativePath(relativeName) else {
            throw RootstockBlueError.invalidCasePackage("invalid artifact relative path")
        }
        // Foundation hands the decomposed form to the file system.
        guard relativeName.decomposedStringWithCanonicalMapping.utf8.count <= Self.maximumNameBytes else {
            throw RootstockBlueError.invalidCasePackage("artifact path is longer than \(Self.maximumNameBytes) bytes")
        }
        let root = artifactsURL.standardizedFileURL
        let destination = root.appendingPathComponent(relativeName).standardizedFileURL
        guard CasePath.isInside(destination.path, root: root.path) else {
            throw RootstockBlueError.invalidCasePackage("artifact path escapes case package")
        }
        return destination
    }

    /// Creates only validated real-directory parents, after the sealed package has
    /// passed verification under the exclusive write lock.
    private func prepareArtifactParent(for relativeName: String) throws {
        var parent = artifactsURL.standardizedFileURL
        let rootValues = try parent.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard rootValues.isDirectory == true, rootValues.isSymbolicLink != true else {
            throw RootstockBlueError.invalidCasePackage("artifact root is not a real directory")
        }
        for component in CasePath.components(relativeName).dropLast() {
            parent.appendPathComponent(component, isDirectory: true)
            if FileManager.default.fileExists(atPath: parent.path) {
                let values = try parent.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                guard values.isDirectory == true, values.isSymbolicLink != true else {
                    throw RootstockBlueError.invalidCasePackage("artifact parent is not a real directory")
                }
            } else {
                try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false)
            }
        }
    }
}

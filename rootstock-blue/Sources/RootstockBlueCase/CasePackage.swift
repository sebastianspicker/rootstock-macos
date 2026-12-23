import Darwin
import Foundation
import RootstockBlueCore

/// Open case directory package (`.rsbcase`).
public struct CasePackage: Sendable {
    public let rootURL: URL
    public let manifest: CaseManifest

    /// How artifact bytes reach the case. Replaced only to simulate a failing destination.
    var artifactWrite: @Sendable (Int32, UnsafeRawPointer, Int) -> Int = { Darwin.write($0, $1, $2) }

    /// Called between the steps of a write. Replaced only to look at or stop one there.
    var writeStep: @Sendable (CaseWriteStep) throws -> Void = { _ in }

    /// Set on the handle for the later steps of one result.
    var continuesEarlierWrite = false

    /// How the write journal reaches the medium. Replaced only to simulate another volume.
    var fullSync = CaseWriteLock.fullSyncOfVolume

    public var manifestURL: URL { rootURL.appendingPathComponent("manifest.json") }
    public var custodyURL: URL { rootURL.appendingPathComponent("custody.jsonl") }
    public var databaseURL: URL { rootURL.appendingPathComponent("case.sqlite") }
    public var eventsESURL: URL { rootURL.appendingPathComponent("events/es", isDirectory: true) }
    public var eventsNetURL: URL { rootURL.appendingPathComponent("events/net", isDirectory: true) }
    public var artifactsURL: URL { rootURL.appendingPathComponent("artifacts", isDirectory: true) }
    public var sha256sumsURL: URL { rootURL.appendingPathComponent("sha256sums.txt") }
    var writeLockURL: URL { rootURL.appendingPathComponent(".rsbcase-write-lock", isDirectory: true) }
    var writeJournalURL: URL { writeLockURL.appendingPathComponent("journal.json") }

    /// For the later steps of a result written in several locked steps: the case already holds
    /// part of it, so a lock such a step leaves says `mutating` from the start and stays.
    public func continuingEarlierWrite() -> CasePackage {
        var package = self
        package.continuesEarlierWrite = true
        return package
    }

    public static func create(
        at url: URL,
        name: String? = nil,
        mode: ProductMode? = nil,
        actor: String = NSUserName()
    ) throws -> CasePackage {
        let fm = FileManager.default
        if fm.fileExists(atPath: url.path) {
            throw RootstockBlueError.caseAlreadyExists(url)
        }

        let dirs = [
            url,
            url.appendingPathComponent("events/es", isDirectory: true),
            url.appendingPathComponent("events/net", isDirectory: true),
            url.appendingPathComponent("artifacts", isDirectory: true),
            url.appendingPathComponent("logarchives", isDirectory: true),
            url.appendingPathComponent("plugins", isDirectory: true),
        ]
        for dir in dirs {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        let caseName = name ?? url.deletingPathExtension().lastPathComponent
        let manifest = CaseManifest(name: caseName, mode: mode)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let manifestData = try encoder.encode(manifest)
        try manifestData.write(to: url.appendingPathComponent("manifest.json"))

        let dbURL = url.appendingPathComponent("case.sqlite")
        _ = try CaseDatabase(url: dbURL)

        try "".write(to: url.appendingPathComponent("custody.jsonl"), atomically: true, encoding: .utf8)
        try "".write(to: url.appendingPathComponent("sha256sums.txt"), atomically: true, encoding: .utf8)

        let pkg = CasePackage(rootURL: url, manifest: manifest)
        try pkg.writeHashManifest()
        // The files above are the first part of this result.
        try pkg.continuingEarlierWrite().appendCustody(
            CustodyEvent(actor: actor, action: "create", detail: "Case package created")
        )
        return pkg
    }

    public static func open(at url: URL) throws -> CasePackage {
        let manifestURL = url.appendingPathComponent("manifest.json")
        do {
            try CaseFilesystem.requireDirectory(at: url, label: "case root")
            try CaseFilesystem.requireRegularFile(at: manifestURL, label: "manifest.json")
        } catch RootstockBlueError.invalidCasePackage {
            throw RootstockBlueError.caseNotFound(url)
        }
        let data = try Data(contentsOf: manifestURL)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let manifest = try decoder.decode(CaseManifest.self, from: data)
        try validateSupportedFormat(manifest)
        try CaseFilesystem.requireRegularFile(
            at: url.appendingPathComponent("case.sqlite"),
            label: "case.sqlite"
        )
        return CasePackage(rootURL: url, manifest: manifest)
    }

    public func appendCustody(_ event: CustodyEvent) throws {
        let lock = try beginWriteJournal(operation: "custody", target: relativePath(for: custodyURL), eventID: nil)
        var mutationStarted = false
        do {
            try verifyIntegrity(allowWriteJournal: true)
            try startMutation(lock)
            mutationStarted = true
            try writeCustodyRecord(event)
            try clearWriteJournal(lock)
        } catch {
            if !mutationStarted {
                try? clearWriteJournal(lock)
            }
            throw error
        }
    }

    /// The custody line, its database row and the new hash manifest; the caller holds the write lock.
    func writeCustodyRecord(_ event: CustodyEvent) throws {
        try CustodyLog.append(url: custodyURL, event: event)
        let db = try CaseDatabase(url: databaseURL)
        try db.transaction {
            try db.insertCustody(event)
        }
        try writeHashManifest(allowWriteJournal: true)
    }

    /// Records an event in its JSONL stream and SQLite projection.
    /// The write journal is fail-closed interruption detection, not a power-loss
    /// durability or atomic-recording guarantee.
    public func appendEvent(_ envelope: EventEnvelope, stream: String = "es") throws {
        try appendEventBatch([envelope], stream: stream, custody: nil)
    }

    /// Records a validated event batch and optional import custody record.
    public func appendEventBatch(
        _ events: [EventEnvelope],
        stream: String,
        custody: CustodyEvent?
    ) throws {
        try appendEventBatch(events, stream: stream, custody: custody, afterEventWrite: nil)
    }

    func appendEventBatch(
        _ events: [EventEnvelope],
        stream: String,
        custody: CustodyEvent?,
        afterEventWrite: ((Int) throws -> Void)?,
        beforeWriteLock: (() throws -> Void)? = nil,
        afterIntegrityCheck: (() throws -> Void)? = nil,
        afterHashManifestWrite: (() throws -> Void)? = nil
    ) throws {
        guard !events.isEmpty || custody != nil else { return }
        let eventIDs = events.map { $0.id.uuidString }
        guard Set(eventIDs).count == eventIDs.count else {
            throw RootstockBlueError.invalidCasePackage("duplicate event IDs in write batch")
        }
        // Encoded before the journal opens: an event that cannot be read back would
        // leave a case that never verifies again.
        let lines = try events.map(Self.readableLine)
        try beforeWriteLock?()
        let lock = try beginWriteJournal(
            operation: "event_batch",
            target: "events/\(stream)",
            eventID: eventIDs.first
        )
        var mutationStarted = false
        do {
            try verifyIntegrity(allowWriteJournal: true)
            try afterIntegrityCheck?()
            // This is authoritative: a competing writer may have completed after
            // this caller formed its batch but before it acquired the journal.
            let readOnlyDatabase = try CaseDatabase(url: databaseURL, readOnly: true)
            try readOnlyDatabase.requireTimelineEventIDsAbsent(eventIDs)
            // Before the writable open, which may already change the database.
            try startMutation(lock)
            mutationStarted = true
            let database = try CaseDatabase(url: databaseURL)
            try database.transaction {
                try appendEventLines(lines, for: events, stream: stream, afterEventWrite: afterEventWrite)
                for event in events {
                    try database.insertTimeline(event)
                }
                if let custody {
                    try CustodyLog.append(url: custodyURL, event: custody)
                    try database.insertCustody(custody)
                }
            }
            try writeHashManifest(allowWriteJournal: true)
            try afterHashManifestWrite?()
            try clearWriteJournal(lock)
        } catch {
            if !mutationStarted {
                try? clearWriteJournal(lock)
            }
            throw error
        }
    }

    private static func readableLine(_ event: EventEnvelope) throws -> Data {
        let line = try EventJSONL.encodeLine(event)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try? decoder.decode(EventEnvelope.self, from: line)
        guard decoded.map(verifiedIdentity) == verifiedIdentity(event) else {
            throw RootstockBlueError.invalidCasePackage(
                "event \(event.id.uuidString) cannot be read back after encoding (date out of range?); nothing was written"
            )
        }
        return line
    }

    /// The values verification compares that encoding could change.
    private static func verifiedIdentity(_ event: EventEnvelope) -> [String] {
        [event.id.uuidString, CaseTimestamp.string(from: event.eventTime), CaseTimestamp.string(from: event.collectedAt)]
    }

    /// Appends day by day with one open file at a time: a batch can span more days
    /// than a process may hold descriptors.
    private func appendEventLines(
        _ lines: [Data],
        for events: [EventEnvelope],
        stream: String,
        afterEventWrite: ((Int) throws -> Void)?
    ) throws {
        let directory = stream == "net" ? eventsNetURL : eventsESURL
        let days = Dictionary(grouping: events.indices) {
            String(CaseTimestamp.string(from: events[$0].eventTime).prefix(10))
        }
        for (day, indices) in days.sorted(by: { $0.key < $1.key }) {
            let handle = try eventHandle(at: directory.appendingPathComponent("\(day).jsonl"))
            defer { try? handle.close() }
            for index in indices {
                try handle.write(contentsOf: lines[index])
                try afterEventWrite?(index)
            }
        }
    }

    private func eventHandle(at file: URL) throws -> FileHandle {
        let fm = FileManager.default
        try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        if !fm.fileExists(atPath: file.path) {
            try Data().write(to: file)
        }
        let handle = try FileHandle(forWritingTo: file)
        try handle.seekToEnd()
        return handle
    }
}

import Foundation
import RootstockCore

/// LaunchAgents/Daemons (system) + BTM store presence + legacy login-item plist paths.
public struct LoginItemsBTMCollector: Collector {
    public static let id = "collect.loginitems_btm"
    public static let cost: CollectorCost = .medium

    public init() {}

    /// Where macOS 13 and later keep the store. Every current Mac has it.
    static let systemStore = "/private/var/db/com.apple.backgroundtaskmanagement"

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let snapshot = discoverySnapshot()
        let loginItems = loginItems(from: snapshot)
        var state = CollectedState()
        state.systemLaunchAgents = snapshot.systemAgents
        state.launchDaemons = snapshot.daemons
        state.btmStorePresent = loginItems.btmStorePresent
        state.loginItemPaths = snapshot.loginPaths
        state.loginItems = loginItems
        state.collectorNotes[Self.id] = "systemAgents=\(snapshot.systemAgents.count) daemons=\(snapshot.daemons.count) btm=\(loginItems.btmStorePresent) loginPaths=\(snapshot.loginPaths.count)"
        state.recordDenied(snapshot.denied, collector: Self.id)
        return state
    }

    /// The store folder that exists: the system one, else the per-user one of macOS 12 and earlier.
    struct Store {
        let present: Bool
        let directory: String?
        let note: String
    }

    static func store(
        legacyDirectory: String,
        systemDirectory: String = systemStore,
        fileManager: FileManager = .default
    ) -> Store {
        let system = DirectoryListing.read(systemDirectory, fileManager: fileManager)
        let legacy = DirectoryListing.read(legacyDirectory, fileManager: fileManager)
        let note: String
        switch system {
        case .absent: note = "system BTM path not present"
        case .denied: note = "system BTM dir present but listing denied"
        case .listed(let names): note = "system BTM dir readable (\(names.count) entries, names only)"
        }
        let directory = system != .absent ? systemDirectory : (legacy != .absent ? legacyDirectory : nil)
        return Store(present: directory != nil, directory: directory, note: note)
    }

    private struct DiscoverySnapshot {
        let systemAgents: [LaunchAgentEntry]
        let daemons: [LaunchAgentEntry]
        let store: Store
        let storeSize: Int64?
        let backgroundItemsPath: String
        let backgroundItemsMeta: LaunchPlistSupport.FileMeta
        let loginPaths: [String]
        let notes: [String]
        let denied: [String]
    }

    private func discoverySnapshot() -> DiscoverySnapshot {
        let fm = FileManager.default, home = AssessedHome.url
        var denied: [String] = []
        let systemAgents = PersistAuditCollector.enumerateSystemLaunchAgents(denied: &denied)
        let daemons = PersistAuditCollector.enumerateLaunchDaemons(denied: &denied)
        let userAgents = PersistAuditCollector.enumerateUserLaunchAgents(denied: &denied)
        let legacy = home.appendingPathComponent("Library/Application Support/com.apple.backgroundtaskmanagementagent", isDirectory: true)
        let store = Self.store(legacyDirectory: legacy.path)
        let backgroundItems = legacy.appendingPathComponent("backgrounditems.btm").path
        let meta = LaunchPlistSupport.fileMeta(at: backgroundItems)
        let paths = [home.appendingPathComponent("Library/Preferences/com.apple.loginitems.plist").path, home.appendingPathComponent("Library/Preferences/loginwindow.plist").path, backgroundItems].filter { fm.fileExists(atPath: $0) }
        var notes = ["user LaunchAgents: \(userAgents.count) (also via PersistAudit)", "system LaunchAgents: \(systemAgents.count)", "LaunchDaemons: \(daemons.count)", store.note, "BTM binary format not parsed (opaque evidence only)"]
        if meta.exists, let size = meta.size { notes.append("backgrounditems.btm size=\(size)") }
        return DiscoverySnapshot(systemAgents: systemAgents, daemons: daemons, store: store, storeSize: Self.size(of: store), backgroundItemsPath: backgroundItems, backgroundItemsMeta: meta, loginPaths: paths, notes: notes, denied: denied)
    }

    /// Nil when the folder cannot be listed: its size is then unknown, not zero.
    private static func size(of store: Store) -> Int64? {
        guard let directory = store.directory, case .listed = DirectoryListing.read(directory) else { return nil }
        return LaunchPlistSupport.directorySizeBytes(at: URL(fileURLWithPath: directory, isDirectory: true))
    }

    private func loginItems(from snapshot: DiscoverySnapshot) -> LoginItemsState {
        LoginItemsState(btmStorePresent: snapshot.store.present || snapshot.backgroundItemsMeta.exists, btmDirectoryPath: snapshot.store.directory, btmDirectorySizeBytes: snapshot.storeSize, backgroundItemsBtmPath: snapshot.backgroundItemsMeta.exists ? snapshot.backgroundItemsPath : nil, backgroundItemsBtmSizeBytes: snapshot.backgroundItemsMeta.size, loginItemPaths: snapshot.loginPaths, notes: snapshot.notes)
    }
}

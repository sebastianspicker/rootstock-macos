import Foundation
import RootstockCore

/// Info-stealer multi-app collection path plane.
///
/// Research basis: AMOS/Atomic/Odyssey/PXA 2025–2026 infostealer collection themes (Microsoft/Red Canary).
/// Safety and behavior: typed multi-app path inventory beyond browser session alone; never dumps secrets.
public struct InfoStealerPathPlaneCollector: Collector {
    public static let id = "collect.infostealer_path_plane"
    public static let cost: CollectorCost = .low

    private static let browserAdjacent: [String] = [
        AssessedHome.path + "/Library/Application Support/Google/Chrome",
        AssessedHome.path + "/Library/Application Support/Google/Chrome/Default",
        AssessedHome.path + "/Library/Application Support/Firefox",
        AssessedHome.path + "/Library/Application Support/Firefox/Profiles",
        AssessedHome.path + "/Library/Application Support/Microsoft Edge",
        AssessedHome.path + "/Library/Safari",
        AssessedHome.path + "/Library/Cookies",
        AssessedHome.path + "/Library/Application Support/BraveSoftware/Brave-Browser",
    ]

    private static let messagingVault: [String] = [
        AssessedHome.path + "/Library/Messages",
        AssessedHome.path + "/Library/Mail",
        AssessedHome.path + "/Library/Group Containers/group.com.apple.notes",
        AssessedHome.path + "/Library/Containers/com.apple.Notes",
        AssessedHome.path + "/Library/Application Support/AddressBook",
        AssessedHome.path + "/Library/Keychains",
        AssessedHome.path + "/Library/Application Support/1Password",
        AssessedHome.path + "/Library/Application Support/com.1password.1password",
        AssessedHome.path + "/Library/Application Support/Bitwarden",
        AssessedHome.path + "/Library/Application Support/com.bitwarden.desktop",
        AssessedHome.path + "/Library/Application Support/KeePassXC",
        AssessedHome.path + "/Library/Application Support/Slack",
        AssessedHome.path + "/Library/Application Support/Telegram Desktop",
        AssessedHome.path + "/Library/Application Support/discord",
    ]

    private static let walletSync: [String] = [
        AssessedHome.path + "/Library/Application Support/Exodus",
        AssessedHome.path + "/Library/Application Support/Electrum",
        AssessedHome.path + "/Library/Application Support/Coinomi",
        AssessedHome.path + "/Library/Application Support/Ledger Live",
        AssessedHome.path + "/Library/CloudStorage",
        AssessedHome.path + "/Library/Mobile Documents",
        AssessedHome.path + "/Library/Application Support/Dropbox",
        AssessedHome.path + "/Dropbox",
        AssessedHome.path + "/Desktop",
        AssessedHome.path + "/Documents",
        AssessedHome.path + "/Downloads",
    ]

    /// Apps and folders every Mac has. They stay as evidence but count towards no threshold.
    private static let stockSuffixes = [
        "/Library/Safari", "/Library/Cookies", "/Library/Messages", "/Library/Mail",
        "/Library/Group Containers/group.com.apple.notes", "/Library/Containers/com.apple.Notes",
        "/Library/Application Support/AddressBook", "/Library/Keychains", "/Library/CloudStorage",
        "/Library/Mobile Documents", "/Desktop", "/Documents", "/Downloads",
    ]

    static func isStockApplePath(_ path: String) -> Bool {
        stockSuffixes.contains(where: path.hasSuffix)
    }

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let fm = FileManager.default
        var notes: [String] = [
            "Info-stealer path plane: multi-app path presence only - never dumps cookies, passwords, keychains, or wallet material",
        ]

        var browser: [String] = []
        for path in Self.browserAdjacent where fm.fileExists(atPath: path) {
            browser.append(path)
            notes.append("browser_adjacent: \(path)")
        }

        var messaging: [String] = []
        for path in Self.messagingVault where fm.fileExists(atPath: path) {
            messaging.append(path)
            notes.append("messaging_or_vault: \(path)")
        }

        var wallet: [String] = []
        for path in Self.walletSync where fm.fileExists(atPath: path) {
            wallet.append(path)
            notes.append("wallet_or_sync: \(path)")
        }

        browser = Array(Set(browser)).sorted()
        messaging = Array(Set(messaging)).sorted()
        wallet = Array(Set(wallet)).sorted()

        var plane = InfoStealerPathPlaneState(
            browserAdjacentPaths: browser,
            messagingAndVaultPaths: messaging,
            walletAndSyncPaths: wallet,
            notes: notes
        )
        let paths = plane.thresholdPaths
        let surface =
            paths.total >= 4
            || (paths.browser >= 1 && paths.messaging >= 1)
            || paths.messaging >= 2
        plane.collectionSurfacePresent = surface

        var state = CollectedState()
        state.infoStealerPathPlane = plane
        state.collectorNotes[Self.id] =
            "browser=\(browser.count) messagingVault=\(messaging.count) "
            + "walletSync=\(wallet.count) surface=\(surface)"
        return state
    }
}

extension InfoStealerPathPlaneState {
    /// All paths found.
    public var presentPaths: StealerPathCounts {
        StealerPathCounts(
            browser: browserAdjacentPaths.count, messaging: messagingAndVaultPaths.count, wallet: walletAndSyncPaths.count)
    }

    /// What thresholds count: every path, once one of them is not a stock Apple one.
    public var thresholdPaths: StealerPathCounts { countedPaths.total > 0 ? presentPaths : .zero }

    /// Path counts without the stock Apple ones.
    public var countedPaths: StealerPathCounts {
        func count(_ paths: [String]) -> Int {
            paths.filter { !InfoStealerPathPlaneCollector.isStockApplePath($0) }.count
        }
        return StealerPathCounts(
            browser: count(browserAdjacentPaths), messaging: count(messagingAndVaultPaths), wallet: count(walletAndSyncPaths))
    }
}

public struct StealerPathCounts: Sendable, Equatable {
    public let browser: Int
    public let messaging: Int
    public let wallet: Int
    public static let zero = StealerPathCounts(browser: 0, messaging: 0, wallet: 0)
    public var total: Int { browser + messaging + wallet }
}

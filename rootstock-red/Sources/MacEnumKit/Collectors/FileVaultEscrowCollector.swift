import Foundation
import RootstockCore

/// FileVault / recovery escrow posture.
///
/// Research basis: PEASS FV status; MDM recovery escrow research.
/// Safety and behavior: typed `FileVaultEscrowState`; escrow paths only - never recovery keys or unlock recipes.
public struct FileVaultEscrowCollector: Collector {
    public static let id = "collect.filevault_escrow"
    public static let cost: CollectorCost = .low

    /// Files that exist only when escrow or institutional recovery was set up. Stock folders do not count.
    static let institutionalEscrowHints: [String] = [
        "/Library/Preferences/com.apple.security.FDERecoveryKeyEscrow.plist",
        "/Library/Managed Preferences/com.apple.security.FDERecoveryKeyEscrow.plist",
        "/Library/Keychains/FileVaultMaster.keychain",
    ]

    static let escrowPathHints: [String] = institutionalEscrowHints + [
        "/Library/Preferences/com.apple.MCX.FileVaultSettings.plist",
        "/Library/Managed Preferences/com.apple.MCX.FileVaultSettings.plist",
        "/Library/Preferences/com.apple.security.FDE.plist",
    ]

    private let exists: @Sendable (String) -> Bool

    public init() {
        self.init(exists: { FileManager.default.fileExists(atPath: $0) })
    }

    init(exists: @escaping @Sendable (String) -> Bool) {
        self.exists = exists
    }

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        var notes: [String] = [
            "FileVault/escrow surface: status class + path presence - NEVER recovery-key material",
        ]

        let fdesetupPath = "/usr/bin/fdesetup"
        let fdesetupPresent = exists(fdesetupPath)
        if fdesetupPresent {
            notes.append("fdesetup_present: \(fdesetupPath) (not invoked for keys)")
        } else {
            notes.append("fdesetup not observed at \(fdesetupPath)")
        }

        // Read-only: check for APFS encryption-related support paths as weak signal only.
        let cryptoSupport = [
            "/System/Library/LaunchDaemons/com.apple.securekeybackupd.plist",
            "/usr/libexec/securekeybackupd",
        ]
        for path in cryptoSupport where exists(path) {
                notes.append("crypto_support: \(path)")
        }

        var escrow: [String] = []
        for path in Self.escrowPathHints where exists(path) {
                escrow.append(path)
                notes.append("escrow_path_hint: \(path)")
        }

        var institutional: [String] = []
        for path in Self.institutionalEscrowHints where exists(path) {
                institutional.append(path)
                notes.append("institutional_escrow_hint: \(path)")
        }

        escrow = Array(Set(escrow)).sorted()
        institutional = Array(Set(institutional)).sorted()

        // If FileVaultMaster keychain exists, FV institutional escrow class is more likely,
        // still never opens keychain.
        if escrow.contains(where: { $0.contains("FileVaultMaster") }) {
            notes.append("FileVaultMaster.keychain path observed (not opened; no key dump)")
        }

        var state = CollectedState()
        state.fileVaultEscrow = FileVaultEscrowState(
            escrowPathHints: escrow,
            institutionalEscrowHints: institutional,
            fdesetupPresent: fdesetupPresent,
            notes: notes
        )
        state.collectorNotes[Self.id] =
            "escrowPaths=\(escrow.count) institutional=\(institutional.count) "
            + "fdesetup=\(fdesetupPresent)"
        return state
    }
}

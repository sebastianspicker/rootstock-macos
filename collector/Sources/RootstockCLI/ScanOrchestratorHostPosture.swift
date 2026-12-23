import Foundation
import Models
import HostCommand
import RootstockMacFacts

extension ScanOrchestrator {
    static func collectHostPostureProbeResults() async -> HostPostureProbeResults {
        async let gatekeeperTask = detectGatekeeper()
        async let sipTask = detectSIP()
        async let filevaultTask = detectFileVault()
        async let icloudTask = detectICloudStatus()
        async let hostSettingsTask = detectHostSecuritySettings()
        async let networkConfigurationTask = detectNetworkConfiguration()
        return await HostPostureProbeResults(
            gatekeeper: gatekeeperTask,
            sip: sipTask,
            filevault: filevaultTask,
            icloud: icloudTask,
            hostSettings: hostSettingsTask,
            networkConfiguration: networkConfigurationTask
        )
    }

    /// Returns unknown with a diagnostic if spctl is unavailable or unparseable.
    /// Parsing is shared via `HostPostureProbes` (RootstockMacFacts).
    static func detectGatekeeper(
        runCommand: (String, [String]) -> String? = ScanOrchestrator.runSpctlStatus
    ) -> HostProbeResult {
        guard let output = runCommand(HostPostureProbes.spctlPath, ["--status"]), !output.isEmpty else {
            return HostProbeResult(
                value: nil,
                error: postureError("Gatekeeper probe failed: spctl --status returned no usable output")
            )
        }
        if let value = HostPostureProbes.parseGatekeeperOutput(output) {
            return HostProbeResult(value: value, error: nil)
        }
        return HostProbeResult(
            value: nil,
            error: postureError("Gatekeeper probe returned unrecognized output: \(output)")
        )
    }

    /// `spctl --status` exits non-zero when assessments are disabled, so keep the
    /// output of a non-zero exit when it reports that state.
    static func runSpctlStatus(_ path: String, _ arguments: [String]) -> String? {
        switch Shell.execute(path, arguments) {
        case .success(let result):
            return result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        case .nonZeroExit(let result):
            let output = (result.stdout + result.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
            return output.lowercased().contains("assessments disabled") ? output : nil
        case .admissionTimedOut, .launchFailed, .executionTimedOut:
            return nil
        }
    }

    /// Returns unknown with a diagnostic if csrutil is unavailable or unparseable.
    static func detectSIP(
        runCommand: (String, [String]) -> String? = Shell.run
    ) -> HostProbeResult {
        guard let output = runCommand(HostPostureProbes.csrutilPath, ["status"]), !output.isEmpty else {
            return HostProbeResult(
                value: nil,
                error: postureError("SIP probe failed: csrutil status returned no usable output")
            )
        }
        if let value = HostPostureProbes.parseSIPOutput(output) {
            return HostProbeResult(value: value, error: nil)
        }
        return HostProbeResult(
            value: nil,
            error: postureError("SIP probe returned unrecognized output: \(output)")
        )
    }

    /// Returns unknown with a diagnostic if fdesetup is unavailable or unparseable.
    static func detectFileVault(
        runCommand: (String, [String]) -> String? = Shell.run
    ) -> HostProbeResult {
        guard let output = runCommand(HostPostureProbes.fdesetupPath, ["status"]), !output.isEmpty else {
            return HostProbeResult(
                value: nil,
                error: postureError("FileVault probe failed: fdesetup status returned no usable output")
            )
        }
        if let value = HostPostureProbes.parseFileVaultOutput(output) {
            return HostProbeResult(value: value, error: nil)
        }
        return HostProbeResult(
            value: nil,
            error: postureError("FileVault probe returned unrecognized output: \(output)")
        )
    }

    /// Detect iCloud sign-in, Drive, and Keychain sync status from MobileMeAccounts.plist.
    static func detectICloudStatus(
        readFile: (String) -> Data? = { try? BoundedFileReader.read(path: $0) }
    ) -> ICloudProbeResult {
        let home = AssessedUser.homePath
        let plistPath = "\(home)/Library/Preferences/MobileMeAccounts.plist"
        guard let data = readFile(plistPath) else {
            return ICloudProbeResult(
                signedIn: nil,
                driveEnabled: nil,
                keychainEnabled: nil,
                error: postureError("iCloud probe failed: MobileMeAccounts.plist was unavailable or unreadable")
            )
        }
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let accounts = plist["Accounts"] as? [[String: Any]] else {
            return ICloudProbeResult(
                signedIn: nil,
                driveEnabled: nil,
                keychainEnabled: nil,
                error: postureError("iCloud probe failed: MobileMeAccounts.plist could not be parsed")
            )
        }
        let signedIn = !accounts.isEmpty
        if !signedIn {
            return ICloudProbeResult(
                signedIn: false,
                driveEnabled: false,
                keychainEnabled: false,
                error: nil
            )
        }
        return iCloudServiceStatus(from: accounts)
    }

    private static func iCloudServiceStatus(
        from accounts: [[String: Any]]
    ) -> ICloudProbeResult {
        let services = accounts.compactMap { account in
            account["Services"].flatMap(iCloudServices)
        }
        let complete = services.count == accounts.count
        guard !services.isEmpty else {
            return ICloudProbeResult(
                signedIn: true,
                driveEnabled: nil,
                keychainEnabled: nil,
                error: postureError("iCloud probe could not read service sync status; Drive and Keychain posture unknown")
            )
        }
        let drive = iCloudServiceEnabled("MOBILE_DOCUMENTS", in: services, complete: complete)
        let keychain = iCloudServiceEnabled("KEYCHAIN_SYNC", in: services, complete: complete)
        return ICloudProbeResult(
            signedIn: true,
            driveEnabled: drive,
            keychainEnabled: keychain,
            error: drive != nil && keychain != nil
                ? nil
                : postureError("iCloud probe could not tell whether a service is enabled; its posture is unknown")
        )
    }

    /// One account's services by name, each with its `Enabled` flag. `Services` is a list of
    /// dictionaries with `Name` and `Enabled`, or a dictionary keyed by name; nil otherwise.
    private static func iCloudServices(_ value: Any) -> [String: Bool?]? {
        if let list = value as? [[String: Any]] {
            let named = list.compactMap { entry in
                (entry["Name"] as? String).map { ($0, entry["Enabled"] as? Bool) }
            }
            return Dictionary(named) { first, _ in first }
        }
        guard let keyed = value as? [String: Any] else { return nil }
        return keyed.mapValues { ($0 as? [String: Any])?["Enabled"] as? Bool }
    }

    /// True when any account enables the service; false only when every account could be read
    /// and none leaves it enabled or unstated.
    private static func iCloudServiceEnabled(
        _ name: String,
        in services: [[String: Bool?]],
        complete: Bool
    ) -> Bool? {
        let states = services.compactMap { $0[name] }
        if states.contains(true) { return true }
        return complete && !states.contains(nil) ? false : nil
    }

    /// Under root (sudo), names the home the per-user sources were read from and the launchctl caveat.
    static func elevatedHomeNote(
        effectiveUID: uid_t = geteuid(),
        home: String = AssessedUser.homePath
    ) -> CollectionError? {
        guard effectiveUID == 0 else { return nil }
        return CollectionError(
            source: "Host Posture",
            message: "Running as root: per-user files were read from \(home). Session state is reported as unknown "
                + "where root cannot ask for that user (launchctl list, keychain, trust settings, preferences)",
            recoverable: true,
            note: true
        )
    }

    private static func postureError(_ message: String) -> CollectionError {
        CollectionError(source: "Host Posture", message: message, recoverable: true)
    }
}

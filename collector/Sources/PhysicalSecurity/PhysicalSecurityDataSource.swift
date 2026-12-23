import Foundation
import Models
import HostCommand

/// Result of the physical security collection pass. Custom struct because a single
/// `system_profiler` call yields both Bluetooth device nodes and host posture properties.
public struct PhysicalSecurityResult: Sendable {
    public let bluetoothDevices: [BluetoothDevice]
    public let bluetoothEnabled: Bool?
    public let bluetoothDiscoverable: Bool?
    public let lockdownModeEnabled: Bool?
    public let screenLockEnabled: Bool?
    public let screenLockDelay: Int?
    public let displaySleepTimeout: Int?
    public let thunderboltSecurityLevel: String?
    public let secureBootLevel: String?
    public let externalBootAllowed: Bool?
    public let errors: [CollectionError]
}

struct BluetoothCollectionResult {
    let devices: [BluetoothDevice]
    let enabled: Bool?
    let discoverable: Bool?
    let errors: [CollectionError]
}

/// Collects physical security posture: Bluetooth devices & discoverability,
/// Lockdown Mode, screen lock settings, Thunderbolt security, and secure boot status.
public struct PhysicalSecurityDataSource {
    public let name = "Physical Security"
    private let runCommand: ShellCommand
    private let invokingUser: String?
    private let effectiveUID: uid_t

    public init() {
        self.init(invokingUser: SudoSession.invokingUser(), runCommand: ShellCommandRunner.run)
    }

    init(invokingUser: String?, effectiveUID: uid_t = geteuid(), runCommand: @escaping ShellCommand) {
        self.invokingUser = invokingUser
        self.effectiveUID = effectiveUID
        self.runCommand = runCommand
    }

    /// Collect all physical security data in a single pass.
    public func collectAll() async -> PhysicalSecurityResult {
        var errors: [CollectionError] = []

        // Bluetooth - single system_profiler call for devices + posture
        let bluetooth = collectBluetooth()
        errors.append(contentsOf: bluetooth.errors)

        // Lockdown Mode
        let lockdown = detectLockdownMode(errors: &errors)

        // Screen lock
        let (screenLock, screenDelay) = collectScreenLock(errors: &errors)

        // Display sleep
        let displaySleep = collectDisplaySleep(errors: &errors)

        // Thunderbolt security
        let thunderbolt = collectThunderboltSecurity(errors: &errors)

        // Secure boot (requires root)
        let (secureBoot, externalBoot) = collectSecureBoot(errors: &errors)

        return PhysicalSecurityResult(
            bluetoothDevices: bluetooth.devices,
            bluetoothEnabled: bluetooth.enabled,
            bluetoothDiscoverable: bluetooth.discoverable,
            lockdownModeEnabled: lockdown,
            screenLockEnabled: screenLock,
            screenLockDelay: screenDelay,
            displaySleepTimeout: displaySleep,
            thunderboltSecurityLevel: thunderbolt,
            secureBootLevel: secureBoot,
            externalBootAllowed: externalBoot,
            errors: errors
        )
    }

    // MARK: - Bluetooth

    func collectBluetooth() -> BluetoothCollectionResult {
        guard let output = output(of: "/usr/sbin/system_profiler", ["SPBluetoothDataType", "-json"]) else {
            return BluetoothCollectionResult(devices: [], enabled: nil, discoverable: nil, errors: [
                CollectionError(source: name, message: "system_profiler SPBluetoothDataType failed", recoverable: true)
            ])
        }

        guard let data = output.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return BluetoothCollectionResult(devices: [], enabled: nil, discoverable: nil, errors: [
                CollectionError(source: name, message: "Failed to parse Bluetooth JSON", recoverable: true)
            ])
        }

        return parseBluetoothJSON(json)
    }

    /// Parse system_profiler SPBluetoothDataType JSON output.
    /// Exposed as internal for testability via `@testable import`.
    func parseBluetoothJSON(_ json: [String: Any]) -> BluetoothCollectionResult {
        guard let items = json["SPBluetoothDataType"] as? [[String: Any]],
              let entry = items.first else {
            return BluetoothCollectionResult(devices: [], enabled: nil, discoverable: nil, errors: [
                failure("Bluetooth JSON holds no controller entry")
            ])
        }

        // Controller state
        var btEnabled: Bool? = nil
        var btDiscoverable: Bool? = nil
        if let controller = entry["controller_properties"] as? [String: Any] {
            if let state = controller["controller_state"] as? String {
                btEnabled = (state == "attrib_on")
            }
            if let disc = controller["controller_discoverable"] as? String {
                btDiscoverable = (disc == "attrib_on")
            }
        }

        // Parse devices from both connected and not-connected arrays
        var devices: [BluetoothDevice] = []
        devices.append(contentsOf: parseDeviceArray(entry["device_connected"], connected: true))
        devices.append(contentsOf: parseDeviceArray(entry["device_not_connected"], connected: false))

        return BluetoothCollectionResult(
            devices: devices,
            enabled: btEnabled,
            discoverable: btDiscoverable,
            errors: []
        )
    }

    private func parseDeviceArray(_ value: Any?, connected: Bool) -> [BluetoothDevice] {
        guard let items = value as? [[String: Any]] else { return [] }
        var devices: [BluetoothDevice] = []
        for item in items {
            // Each item is {deviceName: {device_address: ..., device_minorType: ...}}
            for (deviceName, props) in item {
                guard let propDict = props as? [String: Any],
                      let address = (propDict["device_address"] as? String)?.nonBlank else {
                    continue
                }
                let deviceType = (propDict["device_minorType"] as? String)?.nonBlank ?? "Unknown"
                devices.append(BluetoothDevice(
                    name: deviceName.nonBlank ?? address,
                    address: address,
                    deviceType: deviceType,
                    connected: connected
                ))
            }
        }
        return devices
    }

    // MARK: - Command helpers

    private func output(of path: String, _ arguments: [String]) -> String? {
        guard case .success(let result) = runCommand(path, arguments, Shell.defaultTimeoutSeconds) else {
            return nil
        }
        return result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func failure(_ message: String, note: Bool = false) -> CollectionError {
        CollectionError(source: name, message: message, recoverable: true, note: note)
    }

    /// A preference that is not set is not the same as a `defaults` run that failed.
    private enum Preference {
        case value(String)
        case absent
        case failed(String)
    }

    private func readPreference(_ domain: String, _ key: String) -> Preference {
        let outcome = runCommand("/usr/bin/defaults", ["read", domain, key], Shell.defaultTimeoutSeconds)
        switch outcome {
        case .success(let result):
            return .value(result.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
        case .nonZeroExit(let result) where Self.saysNotSet(result.stderr):
            return .absent
        default:
            return .failed("defaults read \(domain) \(key) failed: \(outcome.failureDescription ?? "command failure")")
        }
    }

    /// The replies of `defaults` for a key or domain that is not set, old and new.
    private static func saysNotSet(_ message: String) -> Bool {
        message.contains("does not exist")
            || message.contains("Error: Could not find key '")
            || (message.contains("Error: Domain '") && message.contains("' not found"))
    }

    // MARK: - Lockdown Mode

    /// A managed value wins; an unset key in both domains means Lockdown Mode was never on.
    func detectLockdownMode(errors: inout [CollectionError]) -> Bool? {
        let managed = readPreference("/Library/Managed Preferences/.GlobalPreferences", "LDMGlobalEnabled")
        if case .value(let value) = managed { return value == "1" }
        if let invokingUser {
            errors.append(failure(SudoSession.notCollected("Lockdown Mode state", for: invokingUser)))
            return nil
        }
        switch (managed, readPreference(".GlobalPreferences", "LDMGlobalEnabled")) {
        case (_, .value(let value)): return value == "1"
        case (.failed(let message), _), (_, .failed(let message)):
            errors.append(failure(message))
            return nil
        default: return false
        }
    }

    // MARK: - Screen Lock

    func collectScreenLock(errors: inout [CollectionError]) -> (Bool?, Int?) {
        if let invokingUser {
            errors.append(failure(SudoSession.notCollected("Screen lock settings", for: invokingUser)))
            return (nil, nil)
        }
        let askForPassword = readPreference("com.apple.screensaver", "askForPassword")
        let delay = readPreference("com.apple.screensaver", "askForPasswordDelay")
        var enabled: Bool?
        var seconds: Int?
        if case .value(let value) = askForPassword { enabled = value == "1" }
        if case .value(let value) = delay { seconds = Int(value) }
        switch (askForPassword, delay) {
        case (.failed(let message), _), (_, .failed(let message)):
            errors.append(failure(message))
        case (.absent, _):
            errors.append(failure(
                "Screen lock state is unknown: com.apple.screensaver askForPassword is not set", note: true
            ))
        default:
            break
        }
        return (enabled, seconds)
    }

    // MARK: - Display Sleep

    func collectDisplaySleep(errors: inout [CollectionError]) -> Int? {
        let timeout = output(of: "/usr/bin/pmset", ["-g", "custom"]).flatMap(parseDisplaySleep)
        if timeout == nil {
            errors.append(failure("pmset -g custom gave no displaysleep value"))
        }
        return timeout
    }

    /// Parse `pmset -g custom` output for the displaysleep value.
    /// Exposed as internal for testability.
    func parseDisplaySleep(_ output: String) -> Int? {
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("displaysleep") {
                let parts = trimmed.split(separator: " ")
                if parts.count >= 2, let value = Int(parts.last ?? "") {
                    return value
                }
            }
        }
        return nil
    }

    // MARK: - Thunderbolt Security

    func collectThunderboltSecurity(errors: inout [CollectionError]) -> String? {
        guard let output = output(of: "/usr/sbin/system_profiler", ["SPThunderboltDataType", "-json"]),
              let json = try? JSONSerialization.jsonObject(with: Data(output.utf8)) as? [String: Any],
              let items = json["SPThunderboltDataType"] as? [[String: Any]] else {
            errors.append(failure("system_profiler SPThunderboltDataType failed or could not be parsed"))
            return nil
        }
        // No entry means no Thunderbolt hardware.
        guard let entry = items.first else { return nil }
        let level = entry["device_security_level"] as? String
            ?? entry["security_level"] as? String
        if level == nil {
            errors.append(failure("system_profiler reported no Thunderbolt security level", note: true))
        }
        return level
    }

    // MARK: - Secure Boot

    /// `system_profiler` names the policy without root; `bputil` is the second source.
    /// Only Macs with a T2 chip have a setting for external boot.
    func collectSecureBoot(errors: inout [CollectionError]) -> (String?, Bool?) {
        let policies = bootPolicies()
        let level = policies["ibridge_secure_boot"].flatMap(Self.secureBootLevel)
        let externalBoot = policies["ibridge_external_boot"].flatMap(Self.externalBootAllowed)
        if let level { return (level, externalBoot) }
        let outcome = runCommand("/usr/bin/bputil", ["-d"], Shell.defaultTimeoutSeconds)
        if case .success(let result) = outcome, let level = Self.securityMode(inBputil: result.stdout) {
            return (level, externalBoot)
        }
        let hint = effectiveUID == 0 ? "" : " (bputil needs root)"
        errors.append(failure(
            "The Secure Boot policy is unknown: system_profiler SPiBridgeDataType names none and bputil -d gave no answer: "
                + (outcome.failureDescription ?? "output not recognized") + hint
        ))
        return (nil, externalBoot)
    }

    /// The text values of the controller entry, wherever they are nested in it.
    private func bootPolicies() -> [String: String] {
        guard let output = output(of: "/usr/sbin/system_profiler", ["SPiBridgeDataType", "-json"]),
              let json = try? JSONSerialization.jsonObject(with: Data(output.utf8)) else { return [:] }
        var found: [String: String] = [:]
        var open = [json]
        while let value = open.popLast() {
            if let list = value as? [Any] { open.append(contentsOf: list) }
            for (key, value) in value as? [String: Any] ?? [:] {
                if let text = value as? String { found[key] = text } else { open.append(value) }
            }
        }
        return found
    }

    private static func secureBootLevel(_ value: String) -> String? {
        let levels = ["full": "full", "reduced": "reduced", "permissive": "permissive", "medium": "medium", "no": "no_security"]
        let words = value.lowercased().split(separator: " ")
        return words.count == 2 && words[1] == "security" ? levels[String(words[0])] : nil
    }

    private static func externalBootAllowed(_ value: String) -> Bool? {
        ["allowed": true, "enabled": true, "disallowed": false, "disabled": false][value.lowercased()]
    }

    /// The line `Security Mode:   Full   (smb0): absent`.
    private static func securityMode(inBputil output: String) -> String? {
        for line in output.lowercased().split(whereSeparator: \.isNewline) {
            guard let mode = line.range(of: "security mode:") else { continue }
            return line[mode.upperBound...].split(separator: " ").first.flatMap { secureBootLevel("\($0) security") }
        }
        return nil
    }
}

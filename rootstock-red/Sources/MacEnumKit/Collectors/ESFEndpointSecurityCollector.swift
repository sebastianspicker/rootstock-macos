import Foundation
import RootstockCore

/// Endpoint Security / EDR sensor posture via path heuristics (assess-safe).
///
/// Research basis: ESF research talks, commercial EDR path catalogs, sysext inventory ideas.
/// Safety and behavior: typed `ESFPostureState` + sensor-gap inputs for vectors; no client unload;
/// **Apple ES infrastructure is never counted as a third-party EDR client** (stock macOS
/// always has endpointsecurityd).
public struct ESFEndpointSecurityCollector: Collector {
    public static let id = "collect.esf_endpoint_security"
    public static let cost: CollectorCost = .medium

    /// Endpoint Security ships as a library in the dyld cache and this daemon; there is no framework.
    static let endpointSecurityDaemon = "/usr/libexec/endpointsecurityd"

    /// Always-present (or near-always) Apple ES infrastructure - not third-party clients.
    private static let appleInfrastructureProbes: [(name: String, path: String)] = [
        ("endpointsecurityd", endpointSecurityDaemon),
    ]

    /// Third-party ES client / EDR support path probes (presence only).
    /// Do not include bare `/Library/SystemExtensions` - that directory exists on stock macOS.
    private static let thirdPartyClientProbes: [(name: String, path: String)] = [
        ("CrowdStrike Falcon", "/Library/CS/falconctl"),
        ("CrowdStrike app", "/Applications/Falcon.app"),
        ("SentinelOne", "/Applications/SentinelOne"),
        ("SentinelOne agent", "/Library/Sentinel"),
        ("CarbonBlack", "/Applications/VMware Carbon Black Cloud"),
        ("CarbonBlack sensor", "/Library/Application Support/com.vmware.carbonblack"),
        ("Microsoft Defender", "/Applications/Microsoft Defender.app"),
        ("Microsoft Defender data", "/Library/Application Support/Microsoft/Defender"),
        ("Jamf Protect", "/Library/Application Support/JamfProtect"),
        ("Jamf Protect app", "/Applications/JamfProtect.app"),
        ("Cortex XDR", "/Library/Application Support/PaloAltoNetworks/Traps"),
        ("Osquery", "/usr/local/bin/osqueryd"),
        ("Osquery app", "/opt/osquery/bin/osqueryd"),
        ("Santa", "/Applications/Santa.app"),
        ("BlockBlock", "/Applications/BlockBlock.app"),
        ("LuLu", "/Applications/LuLu.app"),
    ]

    /// Path substrings that indicate Apple-owned system extensions (not third-party EDR).
    private static let appleSysextMarkers: [String] = [
        "com.apple.",
        "/System/Library/",
    ]

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let fm = FileManager.default
        var notes: [String] = [
            "ESF/EDR posture: Apple infrastructure vs third-party clients separated - no client unload",
        ]
        let apple = Self.appleInfrastructure(fileManager: fm, notes: &notes)
        let directClients = Self.directClients(fileManager: fm, notes: &notes)
        var denied: [String] = []
        let systemExtensions = Self.systemExtensionClients(fileManager: fm, notes: &notes, denied: &denied)
        let thirdPartyClients = Self.uniquePathsInDiscoveryOrder(directClients.paths + systemExtensions.paths)
        let edrHints = Array(Set(directClients.hints)).sorted()
        let appleInfra = Self.uniquePaths(apple.paths)

        let frameworkPresent = apple.frameworkPresent
        let thirdPartySysextCount = systemExtensions.paths.count

        var state = CollectedState()
        state.esf = ESFPostureState(
            frameworkPresent: frameworkPresent,
            clientPaths: thirdPartyClients,
            systemExtensionCount: thirdPartySysextCount,
            edrHints: edrHints,
            notes: notes
        )
        let clientCount = Self.clientCountText(thirdPartyClients.count, listingDenied: !denied.isEmpty)
        // Record apple infra in notes only (also mirror in collector note for gap detection).
        state.collectorNotes[Self.id] =
            "framework=\(frameworkPresent.map(String.init(describing:)) ?? "nil") "
            + "thirdPartyClients=\(clientCount) "
            + "thirdPartySysext≈\(thirdPartySysextCount) "
            + "edrHints=\(edrHints.count) "
            + "appleInfra=\(appleInfra.count)"
        // Explicit gap-friendly token when no third-party clients (stock OS still has appleInfra).
        if thirdPartyClients.isEmpty && edrHints.isEmpty {
            state.collectorNotes["esf.sensor_gap"] =
                "third_party_clients=\(clientCount) apple_infra_only=\(appleInfra.isEmpty ? "false" : "true")"
        }
        state.recordDenied(denied, collector: Self.id)
        return state
    }

    /// No client seen is not none when the system extensions could not be listed.
    static func clientCountText(_ count: Int, listingDenied: Bool) -> String {
        count == 0 && listingDenied ? "unknown" : String(count)
    }

    static func appleInfrastructure(
        fileManager: FileManager,
        notes: inout [String]
    ) -> (paths: [String], frameworkPresent: Bool?) {
        let paths = appleInfrastructureProbes.compactMap { probe -> String? in
            guard fileManager.fileExists(atPath: probe.path) else { return nil }
            notes.append("apple_infra: \(probe.name) path=\(probe.path)")
            return probe.path
        }
        let present = paths.contains(endpointSecurityDaemon) ? true : nil
        if present == nil {
            notes.append("endpointsecurityd not observed (unexpected on modern macOS)")
        }
        return (paths, present)
    }

    private static func directClients(
        fileManager: FileManager,
        notes: inout [String]
    ) -> (paths: [String], hints: [String]) {
        let probes = thirdPartyClientProbes.filter { fileManager.fileExists(atPath: $0.path) }
        for probe in probes {
            notes.append("third_party_client: \(probe.name) path=\(probe.path)")
        }
        return (probes.map(\.path), probes.map(\.name))
    }

    private static func systemExtensionClients(
        fileManager: FileManager,
        notes: inout [String],
        denied: inout [String]
    ) -> (paths: [String], count: Int) {
        let root = URL(fileURLWithPath: "/Library/SystemExtensions", isDirectory: true)
        let names: [String]
        switch DirectoryListing.read(root.path, fileManager: fileManager) {
        case .absent:
            notes.append("systemExtension root absent")
            return ([], 0)
        case .denied:
            notes.append("systemExtension root present but listing denied")
            denied.append(root.path)
            return ([], 0)
        case .listed(let entries):
            names = entries.filter { !$0.hasPrefix(".") }
        }
        notes.append("systemExtension root present (directory existence ≠ EDR client)")

        let allExtensions = names.flatMap {
            systemExtensions(in: root.appendingPathComponent($0), fileManager: fileManager, denied: &denied)
        }
        let thirdPartyPaths = allExtensions.filter { !isAppleOwnedSysext($0) }
        for path in allExtensions where isAppleOwnedSysext(path) {
            notes.append("apple_sysext (ignored for client count): \(path)")
        }
        for path in thirdPartyPaths {
            notes.append("third_party_sysext: \(path)")
        }
        notes.append("sysext thirdParty=\(thirdPartyPaths.count) totalListed=\(allExtensions.count)")
        return (thirdPartyPaths, thirdPartyPaths.count)
    }

    /// `item` when it is a system extension, else the ones directly inside it. A file holds none.
    static func systemExtensions(
        in item: URL, fileManager: FileManager = .default, denied: inout [String]
    ) -> [String] {
        if item.pathExtension == "systemextension" {
            return [item.path]
        }
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: item.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            return []
        }
        return DirectoryListing.names(in: item.path, fileManager: fileManager, denied: &denied)
            .filter { ($0 as NSString).pathExtension == "systemextension" }
            .map { item.appendingPathComponent($0).path }
    }

    private static func uniquePaths(_ paths: [String]) -> [String] {
        Array(Set(paths)).sorted()
    }

    private static func uniquePathsInDiscoveryOrder(_ paths: [String]) -> [String] {
        var seen = Set<String>()
        return paths.filter { seen.insert($0).inserted }
    }

    /// Whether a systemextension path looks Apple-owned (not a third-party EDR client).
    public static func isAppleOwnedSysext(_ path: String) -> Bool {
        let lower = path.lowercased()
        return appleSysextMarkers.contains { lower.contains($0.lowercased()) }
    }
}

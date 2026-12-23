import Foundation
import RootstockCore
import RootstockMacFacts

#if canImport(Darwin)
import Darwin
#endif

/// Host identity via Foundation / ProcessInfo (no shell).
public struct HostCollector: Collector {
    public static let id = "collect.host"
    public static let cost: CollectorCost = .low

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let info = ProcessInfo.processInfo
        let os = info.operatingSystemVersion
        let osVersion = "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"
        let effectiveUID = geteuid()
        let username = Self.assessedUsername(
            effectiveUID: effectiveUID, environment: info.environment, processUser: NSUserName())
        let hostname = Host.current().localizedName ?? ProcessInfo.processInfo.hostName

        let processArch: String
        #if arch(arm64)
        processArch = "arm64"
        #elseif arch(x86_64)
        processArch = "x86_64"
        #else
        processArch = "unknown"
        #endif

        var state = CollectedState()
        state.host = HostState(
            hostname: hostname,
            username: username,
            osVersion: osVersion,
            osBuild: nil,
            arch: Self.machineArch(processArch: processArch, appleSilicon: Self.isAppleSilicon()),
            processArch: processArch,
            uptimeSeconds: info.systemUptime,
            isRoot: effectiveUID == 0
        )
        state.collectorNotes[Self.id] = "ProcessInfo host snapshot"
        return state
    }

    /// The user whose files are assessed, by the same rule as `AssessedHome`.
    static func assessedUsername(
        effectiveUID: uid_t,
        environment: [String: String],
        processUser: String,
        home: (String) -> String? = AssessedUser.passwdHome
    ) -> String {
        guard effectiveUID == 0,
              let user = environment["SUDO_USER"], !user.isEmpty, user != "root",
              home(user)?.isEmpty == false
        else { return processUser }
        return user
    }

    /// An x86_64 build also runs on Apple silicon, under Rosetta.
    static func machineArch(processArch: String, appleSilicon: Bool) -> String {
        appleSilicon ? "arm64" : processArch
    }

    private static func isAppleSilicon() -> Bool {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("hw.optional.arm64", &value, &size, nil, 0) == 0 && value == 1
    }
}

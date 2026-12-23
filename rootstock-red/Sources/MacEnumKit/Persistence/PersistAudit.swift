import Foundation
import RootstockCore
import RootstockMacFacts

/// Persistence audit (list only). Install/remove lives in RootstockLab (not default).
/// Launchd enumeration uses `LaunchdPlistFacts` (RootstockMacFacts).
public struct PersistAuditCollector: Collector {
    public static let id = "collect.persist_audit"
    public static let cost: CollectorCost = .medium

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        var state = CollectedState()
        var denied: [String] = []
        state.launchAgents = Self.enumerateUserLaunchAgents(denied: &denied)
        state.systemLaunchAgents = Self.enumerateSystemLaunchAgents(denied: &denied)
        state.launchDaemons = Self.enumerateLaunchDaemons(denied: &denied)
        state.collectorNotes[Self.id] =
            "user LA=\(state.launchAgents.count); /Library LA=\(state.systemLaunchAgents.count); LD=\(state.launchDaemons.count)"
        state.recordDenied(denied, collector: Self.id)
        return state
    }

    static func enumerateUserLaunchAgents(denied: inout [String]) -> [LaunchAgentEntry] {
        LaunchPlistSupport.enumeratePlists(
            in: MacSecurityPaths.userLaunchAgents(home: AssessedHome.url), denied: &denied
        )
    }

    static func enumerateSystemLaunchAgents(denied: inout [String]) -> [LaunchAgentEntry] {
        LaunchPlistSupport.enumeratePlists(
            in: URL(fileURLWithPath: MacSecurityPaths.systemLaunchAgents, isDirectory: true), denied: &denied
        )
    }

    static func enumerateLaunchDaemons(denied: inout [String]) -> [LaunchAgentEntry] {
        LaunchPlistSupport.enumeratePlists(
            in: URL(fileURLWithPath: MacSecurityPaths.systemLaunchDaemons, isDirectory: true), denied: &denied
        )
    }

    public static func enumerateUserLaunchAgents() -> [LaunchAgentEntry] {
        var denied: [String] = []
        return enumerateUserLaunchAgents(denied: &denied)
    }

    public static func enumerateSystemLaunchAgents() -> [LaunchAgentEntry] {
        var denied: [String] = []
        return enumerateSystemLaunchAgents(denied: &denied)
    }

    public static func enumerateLaunchDaemons() -> [LaunchAgentEntry] {
        var denied: [String] = []
        return enumerateLaunchDaemons(denied: &denied)
    }
}

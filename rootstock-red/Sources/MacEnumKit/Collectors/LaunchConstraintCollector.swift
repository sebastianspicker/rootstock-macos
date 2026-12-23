import Foundation
import RootstockCore

/// Launch-constraint / library-validation injectability truth (codesign heuristics).
///
/// Research basis: InjectCheck-style HR/LV flags; Apple launch-constraint documentation themes.
/// Safety and behavior: launch constraints live in the code signature and are not read, so no app
/// is claimed to be constrained; never claims process injection success; feeds
/// `LaunchConstraintInjectTruthVector`.
public struct LaunchConstraintCollector: Collector {
    public static let id = "collect.launch_constraints"
    public static let cost: CollectorCost = .medium

    private static let appLimit = 12

    /// Lightweight sample set: common high-value app locations (metadata only).
    private static let sampleRoots: [String] = [
        "/Applications",
        "/usr/local/bin",
        "/opt/homebrew/bin",
    ]

    var applications = "/Applications"

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let apps = AppSampleSupport.sampleApps(in: applications, limit: Self.appLimit)
        var notes = [
            "Launch-constraint honesty: codesign heuristics only - no runtime inject",
            "Launch constraints are part of the code signature and are not determined",
        ]
        var unconstrainedRisk: [String] = []
        for app in apps.paths {
            guard let risk = Self.riskyExecutable(of: app) else { continue }
            unconstrainedRisk.append(risk.path)
            notes.append("risk flags: \(risk.path) flags=\(risk.flags.joined(separator: ","))")
        }
        for root in Self.sampleRoots {
            notes.append("sample_root_exists=\(FileManager.default.fileExists(atPath: root)): \(root)")
        }

        var state = CollectedState()
        state.launchConstraints = LaunchConstraintState(unconstrainedRiskPaths: unconstrainedRisk.sorted(), notes: notes)
        state.collectorNotes[Self.id] =
            "\(apps.coverage); constraints=not_determined unconstrainedRisk=\(unconstrainedRisk.count)"
        state.recordDenied(apps.denied, collector: Self.id)
        return state
    }

    /// The app's main executable and its risk flags, when it has any.
    private static func riskyExecutable(of app: String) -> (path: String, flags: [String])? {
        guard !AppSampleSupport.isWrappedIOSApp(app),
              let path = AppSampleSupport.mainExecutablePath(for: app) else { return nil }
        let flags = AppSampleSupport.injectabilityHit(from: AppSampleSupport.inspectCodesign(path: path)).riskFlags
        return flags.isEmpty ? nil : (path, flags)
    }
}

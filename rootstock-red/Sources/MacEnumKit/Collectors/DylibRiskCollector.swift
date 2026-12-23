import Foundation
import RootstockCore

/// Lightweight weak-dylib load-command scan on sampled app main executables.
/// Cost `.high` so deep/paranoid (and not quick/standard) profiles run it - still real data.
public struct DylibRiskCollector: Collector {
    public static let id = "collect.dylib_risk"
    public static let cost: CollectorCost = .high

    var applications = "/Applications"

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let apps = AppSampleSupport.sampleApps(in: applications)
        let report = Self.scan(apps.paths)

        var state = CollectedState()
        state.dylibRiskHits = report.hits
        state.collectorNotes[Self.id] =
            "\(apps.coverage); weakDylib hits=\(report.hits.count) "
            + "notScanned=\(report.notScanned) (load-command only)"
        state.recordDenied(apps.denied, collector: Self.id)
        return state
    }

    /// Only an app with a weak load command is a hit; one that could not be scanned is counted apart.
    static func scan(
        _ apps: [String],
        executable: (String) -> String? = AppSampleSupport.mainExecutablePath(for:),
        weakDylibs: (String) -> (paths: [String], notes: [String]) = { MachOWeakDylibScanner.weakDylibs(at: $0) }
    ) -> (hits: [DylibRiskHit], notScanned: Int) {
        var hits: [DylibRiskHit] = []
        var notScanned = 0
        for app in apps {
            guard let exe = executable(app) else {
                notScanned += 1
                continue
            }
            let (weak, notes) = weakDylibs(exe)
            if !weak.isEmpty {
                hits.append(DylibRiskHit(path: app, executablePath: exe, weakDylibs: weak, notes: notes))
            } else if !notes.isEmpty {
                notScanned += 1
            }
        }
        return (hits, notScanned)
    }
}

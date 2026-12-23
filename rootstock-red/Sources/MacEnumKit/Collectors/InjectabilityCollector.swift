import Foundation
import RootstockCore

/// HR / dangerous entitlement inject surface sample (InjectCheck-class, read-only).
/// Cost `.medium` so standard profile includes it.
public struct InjectabilityCollector: Collector {
    public static let id = "collect.injectability"
    public static let cost: CollectorCost = .medium

    var applications = "/Applications"

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let apps = AppSampleSupport.sampleApps(in: applications)
        let samples = apps.paths.map { AppSampleSupport.inspectCodesign(path: $0) }
        let hits = samples.map(AppSampleSupport.injectabilityHit(from:))

        // Prefer reporting apps that actually have risk flags; still keep a short clean sample.
        let flagged = hits.filter { !$0.riskFlags.isEmpty }
        let clean = hits.filter { $0.riskFlags.isEmpty }.prefix(5)
        let report = Array(flagged) + Array(clean)

        var state = CollectedState()
        state.injectabilityHits = report
        state.collectorNotes[Self.id] =
            "\(apps.coverage); flagged=\(flagged.count) "
            + "notDetermined=\(samples.filter { $0.signed == nil }.count) (HR/entitlement surface)"
        state.recordDenied(apps.denied, collector: Self.id)
        return state
    }
}

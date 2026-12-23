import Foundation
import RootstockCore

/// Sample codesign / entitlements for apps under /Applications (Security.framework).
public struct CodesignCollector: Collector {
    public static let id = "collect.codesign"
    public static let cost: CollectorCost = .high

    var applications = "/Applications"

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let apps = AppSampleSupport.sampleApps(in: applications)
        let samples = apps.paths.map { AppSampleSupport.inspectCodesign(path: $0) }

        var state = CollectedState()
        state.codesignSamples = samples
        let signed = samples.filter { $0.signed == true }.count
        let unsigned = samples.filter { $0.signed == false }.count
        let hr = samples.filter { $0.hardenedRuntime == true }.count
        state.collectorNotes[Self.id] =
            "\(apps.coverage); signed=\(signed) unsigned=\(unsigned) "
            + "notDetermined=\(samples.count - signed - unsigned) hardenedRuntime=\(hr)"
        state.recordDenied(apps.denied, collector: Self.id)
        return state
    }
}

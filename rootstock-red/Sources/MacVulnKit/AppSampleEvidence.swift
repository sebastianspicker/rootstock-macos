import MacEnumKit
import RootstockCore

/// How much of the installed apps the sampling collectors looked at.
enum AppSampleEvidence {
    static func coverage(_ state: CollectedState) -> [Evidence] {
        [
            CodesignCollector.id, InjectabilityCollector.id,
            DylibRiskCollector.id, LaunchConstraintCollector.id,
        ].compactMap { id in
            state.collectorNotes[id].map { Evidence(type: "sample_coverage", detail: "\(id): \($0)") }
        }
    }
}

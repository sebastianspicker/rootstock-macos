import Foundation
import RootstockCore

/// Path-to-impact: Siri / Suggestions data-access residual.
public struct SiriSuggestionsPlaneVector: Check {
    public static let id = "rootstock.vector.data.siri_suggestions_plane"
    public static let cost: CollectorCost = .low
    public init() {}
    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.siriSuggestionsPlane
        let a = s?.siriFrameworkPaths.count ?? 0
        let b = s?.suggestionsStorePaths.count ?? 0
        let c = s?.siriPrefPaths.count ?? 0
        let surface = s?.siriSurfacePresent == true || a + b + c >= 2
        guard surface else { return [] }
        guard a >= 1 || b >= 1 else { return [] }
        let compound = RemoteCompoundSignals(state: state)
        var evidence: [Evidence] = [
            Evidence(type: "siri_suggestions_plane_summary", detail: "a=\(a) b=\(b) c=\(c) remote=\(compound.remote) fda=\(compound.fullDiskAccess)"),
        ]
        if let s {
            evidence += VectorEvidence.paths(s.siriFrameworkPaths + s.suggestionsStorePaths + s.siriPrefPaths, type: "siri_suggestions_plane_path", detail: "Siri Suggestions residual path", limit: 10)
            evidence += VectorEvidence.notes(s.notes, type: "siri_suggestions_plane_note", limit: 4)
        }
        evidence.append(Evidence(type: "honesty", detail: "Assess never dumps Siri transcripts or Suggestions databases contents."))
        return [Finding(id: Self.id, title: compound.remote ? "Siri Suggestions residual with remote amplifier" : "Siri / Suggestions data-access residual", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1005", "T1083", "T1213"], remediation: [
                "Inventory and baseline Siri Suggestions residual paths via MDM/EDR",
                "Correlate unexpected co-presence with delivery timelines",
                "Prioritize hosts with remote access enabled",
                "OPSEC: Rootstock Red never dumps Siri transcripts or Suggestions databases contents",
            ], falsePositiveNotes: "Stock paths often exist. Only remote access raises them."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 25, esfExpected: ["OPEN", "READ", "EXEC"]))]
    }
}

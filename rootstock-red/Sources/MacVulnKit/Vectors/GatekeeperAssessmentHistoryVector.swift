import Foundation
import RootstockCore

/// Path-to-impact: Gatekeeper assessment / syspolicyd history depth.
public struct GatekeeperAssessmentHistoryVector: Check {
    public static let id = "rootstock.vector.codesign.gk_assessment_history"
    public static let cost: CollectorCost = .low
    public init() {}
    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.gatekeeperAssessmentHistory
        let a = s?.syspolicydPaths.count ?? 0
        let b = s?.assessmentDbPaths.count ?? 0
        let c = s?.spctlToolPaths.count ?? 0
        let surface = s?.assessmentSurfacePresent == true || a + b + c >= 2
        guard surface else { return [] }
        guard a >= 1 || b >= 1 else { return [] }
        let compound = RemoteCompoundSignals(state: state)
        var evidence: [Evidence] = [
            Evidence(type: "gk_assessment_summary", detail: "a=\(a) b=\(b) c=\(c) remote=\(compound.remote) fda=\(compound.fullDiskAccess)"),
        ]
        if let s {
            evidence += VectorEvidence.paths(s.syspolicydPaths + s.assessmentDbPaths + s.spctlToolPaths, type: "gk_assessment_path", detail: "Gatekeeper assessment history path", limit: 12)
            evidence += VectorEvidence.notes(s.notes, type: "gk_assessment_note", limit: 6)
        }
        evidence.append(Evidence(type: "honesty", detail: "Assess never clears Gatekeeper assessments or disables syspolicyd."))
        return [Finding(id: Self.id, title: compound.remote ? "Gatekeeper assessment history with remote access amplifier" : "Gatekeeper assessment / syspolicyd history depth", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1553.001", "T1204", "T1562"], remediation: [
                "Inventory and baseline Gatekeeper assessment history paths via MDM/EDR",
                "Correlate unexpected co-presence with delivery timelines",
                "Prioritize hosts with remote access enabled",
                "OPSEC: Rootstock Red never clears Gatekeeper assessments or disables syspolicyd",
            ], falsePositiveNotes: "Stock macOS paths often exist. Only remote access raises them."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 25, esfExpected: ["OPEN", "READ", "EXEC"]))]
    }
}

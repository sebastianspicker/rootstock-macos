import Foundation
import RootstockCore

/// Path-to-impact: Time Machine local snapshot residual depth.
public struct TmLocalSnapshotDepthVector: Check {
    public static let id = "rootstock.vector.data.tm_local_snapshot_depth"
    public static let cost: CollectorCost = .low
    public init() {}
    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.tmLocalSnapshotDepth
        let a = s?.tmUtilPaths.count ?? 0
        let b = s?.snapshotStorePaths.count ?? 0
        let c = s?.tmPrefPaths.count ?? 0
        let surface = s?.tmSnapshotSurfacePresent == true || a + b + c >= 2
        guard surface else { return [] }
        guard a >= 1 || b >= 1 else { return [] }
        let compound = RemoteCompoundSignals(state: state)
        var evidence: [Evidence] = [
            Evidence(type: "tm_local_snapshot_depth_summary", detail: "a=\(a) b=\(b) c=\(c) remote=\(compound.remote) fda=\(compound.fullDiskAccess)"),
        ]
        if let s {
            evidence += VectorEvidence.paths(s.tmUtilPaths + s.snapshotStorePaths + s.tmPrefPaths, type: "tm_local_snapshot_depth_path", detail: "TM local snapshot depth path", limit: 12)
            evidence += VectorEvidence.notes(s.notes, type: "tm_local_snapshot_depth_note", limit: 5)
        }
        evidence.append(Evidence(type: "honesty", detail: "Assess never mounts snapshots for data theft or deletes backup catalogs."))
        return [Finding(id: Self.id, title: compound.remote ? "TM local snapshot depth with remote amplifier" : "Time Machine local snapshot residual depth", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1005", "T1530", "T1083"], remediation: [
                "Inventory and baseline TM local snapshot depth paths via MDM/EDR",
                "Correlate unexpected co-presence with delivery timelines",
                "Prioritize hosts with remote access enabled",
                "OPSEC: Rootstock Red never mounts snapshots for data theft or deletes backup catalogs",
            ], falsePositiveNotes: "Stock paths often exist. Only remote access raises them."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 25, esfExpected: ["OPEN", "READ", "EXEC"]))]
    }
}

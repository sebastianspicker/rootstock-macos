import Foundation
import RootstockCore

/// Compound: Dock persistence dual-use × remote/FDA path-to-impact.
public struct DockRemoteCompoundVector: Check {
    public static let id = "rootstock.vector.persist.dock_remote_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.dockPersistenceSurface
        let a = s?.dockPlistPaths.count ?? 0
        let b = s?.recentItemsPaths.count ?? 0
        guard a >= 1, b >= 1 || a >= 2 else { return [] }

        let compound = RemoteCompoundSignals(state: state)
        guard compound.remote else { return [] }

        var evidence: [Evidence] = [
            Evidence(
                type: "dock_persist_compound",
                detail: "a=\(a) b=\(b) remote=\(compound.remote) fda=\(compound.fullDiskAccess) sensorThin=\(compound.sensorThin)"
            ),
        ]
        if let s {
            for path in (s.dockPlistPaths + s.recentItemsPaths).prefix(8) {
                evidence.append(Evidence(type: "compound_path", path: path, detail: "Dock persistence dual-use compound"))
            }
        }
        evidence.append(Evidence(type: "honesty", detail: "never modifies Dock.plist or plants malicious Dock entries."))


        return [
            Finding(id: Self.id, title: "Dock persistence dual-use × remote compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1547", "T1012", "T1083"], remediation: [
                    "Prioritize hosts co-locating Dock persistence dual-use with remote access",
                    "Use corresponding lab plans under ROE for purple validation",
                    "OPSEC: path-to-impact ranking only - not an auto-exploit chain",
                ], falsePositiveNotes: "Developer hosts may co-locate many dual-use paths; rank production remote hosts first."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 27, esfExpected: ["OPEN", "EXEC", "READ"])),
        ]
    }
}

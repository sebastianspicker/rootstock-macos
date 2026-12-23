import Foundation
import RootstockCore

/// Compound: Network share mount × remote/FDA path-to-impact.
public struct NetworkShareRemoteCompoundVector: Check {
    public static let id = "rootstock.vector.network.share_remote_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.networkShareMount
        let a = s?.smbClientPaths.count ?? 0
        let b = s?.netAuthPaths.count ?? 0
        guard a >= 1, b >= 1 || a >= 2 else { return [] }

        let compound = RemoteCompoundSignals(state: state)
        guard compound.remote else { return [] }

        var evidence: [Evidence] = [
            Evidence(
                type: "network_share_compound",
                detail: "a=\(a) b=\(b) remote=\(compound.remote) fda=\(compound.fullDiskAccess) sensorThin=\(compound.sensorThin)"
            ),
        ]
        if let s {
            for path in (s.smbClientPaths + s.netAuthPaths).prefix(8) {
                evidence.append(Evidence(type: "compound_path", path: path, detail: "Network share mount compound"))
            }
        }
        evidence.append(Evidence(type: "honesty", detail: "never mounts attacker shares or writes credentials to NetAuth."))


        return [
            Finding(id: Self.id, title: "Network share mount × remote compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1021.002", "T1135", "T1080"], remediation: [
                    "Prioritize hosts co-locating Network share mount with remote access",
                    "Use corresponding lab plans under ROE for purple validation",
                    "OPSEC: path-to-impact ranking only - not an auto-exploit chain",
                ], falsePositiveNotes: "Developer hosts may co-locate many dual-use paths; rank production remote hosts first."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 27, esfExpected: ["OPEN", "EXEC", "READ"])),
        ]
    }
}

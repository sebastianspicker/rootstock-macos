import Foundation
import RootstockCore

/// Compound: Webloc/inetloc delivery × remote/FDA path-to-impact.
public struct WeblocRemoteCompoundVector: Check {
    public static let id = "rootstock.vector.delivery.webloc_remote_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.weblocInetlocDelivery
        let a = s?.weblocSamplePaths.count ?? 0
        let b = s?.inetlocSamplePaths.count ?? 0
        guard a >= 1, b >= 1 || a >= 2 else { return [] }

        let compound = RemoteCompoundSignals(state: state)
        guard compound.remote else { return [] }

        var evidence: [Evidence] = [
            Evidence(
                type: "webloc_inetloc_compound",
                detail: "a=\(a) b=\(b) remote=\(compound.remote) fda=\(compound.fullDiskAccess) sensorThin=\(compound.sensorThin)"
            ),
        ]
        if let s {
            for path in (s.weblocSamplePaths + s.inetlocSamplePaths).prefix(8) {
                evidence.append(Evidence(type: "compound_path", path: path, detail: "Webloc/inetloc delivery compound"))
            }
        }
        evidence.append(Evidence(type: "honesty", detail: "never crafts phishing webloc/inetloc payloads or rewrites Internet Location files."))


        return [
            Finding(id: Self.id, title: "Webloc/inetloc delivery × remote compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1204", "T1566", "T1105"], remediation: [
                    "Prioritize hosts co-locating Webloc/inetloc delivery with remote access",
                    "Use corresponding lab plans under ROE for purple validation",
                    "OPSEC: path-to-impact ranking only - not an auto-exploit chain",
                ], falsePositiveNotes: "Developer hosts may co-locate many dual-use paths; rank production remote hosts first."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 27, esfExpected: ["OPEN", "EXEC", "READ"])),
        ]
    }
}

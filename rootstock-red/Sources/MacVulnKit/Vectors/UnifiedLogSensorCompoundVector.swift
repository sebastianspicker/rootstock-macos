import Foundation
import RootstockCore

/// Compound: Unified log observation × remote/FDA path-to-impact.
public struct UnifiedLogSensorCompoundVector: Check {
    public static let id = "rootstock.vector.esf.unified_log_sensor_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.unifiedLogObservation
        let a = s?.logToolPaths.count ?? 0
        let b = s?.logarchiveHints.count ?? 0
        guard a >= 1, b >= 1 || a >= 2 else { return [] }

        let compound = RemoteCompoundSignals(state: state)
        guard compound.remote else { return [] }

        var evidence: [Evidence] = [
            Evidence(
                type: "unified_log_compound",
                detail: "a=\(a) b=\(b) remote=\(compound.remote) fda=\(compound.fullDiskAccess) sensorThin=\(compound.sensorThin)"
            ),
        ]
        if let s {
            for path in (s.logToolPaths + s.logarchiveHints).prefix(8) {
                evidence.append(Evidence(type: "compound_path", path: path, detail: "Unified log observation compound"))
            }
        }
        evidence.append(Evidence(type: "honesty", detail: "never dumps private unified-log message bodies or force-collects other users' logarchives."))


        return [
            Finding(id: Self.id, title: "Unified log observation × remote compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1083", "T1005", "T1562"], remediation: [
                    "Prioritize hosts co-locating Unified log observation with remote access",
                    "Use corresponding lab plans under ROE for purple validation",
                    "OPSEC: path-to-impact ranking only - not an auto-exploit chain",
                ], falsePositiveNotes: "Developer hosts may co-locate many dual-use paths; rank production remote hosts first."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 27, esfExpected: ["OPEN", "EXEC", "READ"])),
        ]
    }
}

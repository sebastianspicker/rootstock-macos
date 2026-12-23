import Foundation
import RootstockCore

/// Compound: OSA/scpt delivery × remote/FDA path-to-impact.
public struct OsascriptRemoteCompoundVector: Check {
    public static let id = "rootstock.vector.delivery.osascript_remote_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.osascriptScptDelivery
        let a = s?.osaToolPaths.count ?? 0
        let b = s?.scriptEditorPaths.count ?? 0
        guard a >= 1, b >= 1 || a >= 2 else { return [] }

        let compound = RemoteCompoundSignals(state: state)
        guard compound.remote else { return [] }

        var evidence: [Evidence] = [
            Evidence(
                type: "osascript_scpt_compound",
                detail: "a=\(a) b=\(b) remote=\(compound.remote) fda=\(compound.fullDiskAccess) sensorThin=\(compound.sensorThin)"
            ),
        ]
        if let s {
            for path in (s.osaToolPaths + s.scriptEditorPaths).prefix(8) {
                evidence.append(Evidence(type: "compound_path", path: path, detail: "OSA/scpt delivery compound"))
            }
        }
        evidence.append(Evidence(type: "honesty", detail: "never compiles malicious .scpt payloads or executes third-party AppleScripts."))


        return [
            Finding(id: Self.id, title: "OSA/scpt delivery × remote compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1059.002", "T1204", "T1027"], remediation: [
                    "Prioritize hosts co-locating OSA/scpt delivery with remote access",
                    "Use corresponding lab plans under ROE for purple validation",
                    "OPSEC: path-to-impact ranking only - not an auto-exploit chain",
                ], falsePositiveNotes: "Developer hosts may co-locate many dual-use paths; rank production remote hosts first."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 27, esfExpected: ["OPEN", "EXEC", "READ"])),
        ]
    }
}

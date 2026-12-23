import Foundation
import RootstockCore

/// Compound: Mail rules automation × remote/FDA path-to-impact.
public struct MailRulesScriptCompoundVector: Check {
    public static let id = "rootstock.vector.persist.mail_rules_script_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.mailRulesAutomation
        let a = s?.mailAppPaths.count ?? 0
        let b = s?.rulesPlistPaths.count ?? 0
        guard a >= 1, b >= 1 || a >= 2 else { return [] }

        let compound = RemoteCompoundSignals(state: state)
        guard compound.remote else { return [] }

        var evidence: [Evidence] = [
            Evidence(
                type: "mail_rules_compound",
                detail: "a=\(a) b=\(b) remote=\(compound.remote) fda=\(compound.fullDiskAccess) sensorThin=\(compound.sensorThin)"
            ),
        ]
        if let s {
            for path in (s.mailAppPaths + s.rulesPlistPaths).prefix(8) {
                evidence.append(Evidence(type: "compound_path", path: path, detail: "Mail rules automation compound"))
            }
        }
        evidence.append(Evidence(type: "honesty", detail: "never reads Mail contents or modifies user Mail rules."))


        return [
            Finding(id: Self.id, title: "Mail rules automation × remote compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1114", "T1059", "T1546"], remediation: [
                    "Prioritize hosts co-locating Mail rules automation with remote access",
                    "Use corresponding lab plans under ROE for purple validation",
                    "OPSEC: path-to-impact ranking only - not an auto-exploit chain",
                ], falsePositiveNotes: "Developer hosts may co-locate many dual-use paths; rank production remote hosts first."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 27, esfExpected: ["OPEN", "EXEC", "READ"])),
        ]
    }
}

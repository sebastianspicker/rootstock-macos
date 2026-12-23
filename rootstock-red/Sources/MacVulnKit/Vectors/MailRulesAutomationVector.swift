import Foundation
import RootstockCore

/// Path-to-impact: Mail rules / Apple Mail automation persistence.
///
/// Research basis: Mail rules automation 2025–26 themes.
/// Safety and behavior: path compounds with remote/FDA amplifiers; never reads Mail contents or modifies user Mail rules.
public struct MailRulesAutomationVector: Check {
    public static let id = "rootstock.vector.persist.mail_rules_automation"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let s = state.mailRulesAutomation
        let a = s?.mailAppPaths.count ?? 0
        let b = s?.rulesPlistPaths.count ?? 0
        let c = s?.scriptingAdjacentPaths.count ?? 0
        let surface = s?.rulesSurfacePresent == true || a + b + c >= 2
        guard surface else { return [] }
        guard a >= 1 || b >= 1 else { return [] }

        let remote = remoteAccessEnabled(state)
        let fda = state.tcc?.fullDiskAccessLikely == true

        var evidence: [Evidence] = [
            Evidence(
                type: "mail_rules_summary",
                detail: "a=\(a) b=\(b) c=\(c) remote=\(remote) fda=\(fda)"
            ),
        ]
        if let s {
            for path in (s.mailAppPaths + s.rulesPlistPaths + s.scriptingAdjacentPaths).prefix(12) {
                evidence.append(Evidence(type: "mail_rules_path", path: path, detail: "Mail rules automation path"))
            }
            for n in s.notes.prefix(6) {
                evidence.append(Evidence(type: "mail_rules_note", detail: n))
            }
        }
        evidence.append(
            Evidence(
                type: "honesty",
                detail: "Assess never reads Mail contents or modifies user Mail rules."
            )
        )


        return [
            Finding(id: Self.id, title: remote
                    ? "Mail rules automation with remote access amplifier"
                    : "Mail rules / Apple Mail automation persistence", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1114", "T1059", "T1546"], remediation: [
                    "Inventory and baseline Mail rules automation paths via MDM/EDR",
                    "Correlate unexpected path co-presence with delivery timelines",
                    "Prioritize hosts with remote access enabled",
                    "OPSEC: Rootstock Red never reads Mail contents or modifies user Mail rules",
                ], falsePositiveNotes: "Stock macOS paths often exist. Only remote access raises them."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 25, esfExpected: ["OPEN", "READ", "EXEC"])),
        ]
    }
}

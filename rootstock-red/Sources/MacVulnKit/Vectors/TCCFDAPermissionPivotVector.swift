import Foundation
import RootstockCore

/// Path-to-impact: Full Disk Access / TCC posture as a data-access and lateral pivot.
///
/// Emits one ranked vector with ATT&CK mappings, non-prompting probes, and
/// remediation. It does not dump TCC databases.
public struct TCCFDAPermissionPivotVector: Check {
    public static let id = "rootstock.vector.tcc.fda_permission_pivot"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        // The assessor's own Full Disk Access is evidence; only private data on disk admits the finding.
        let hasCredOrBrowser = state.credPaths.contains(where: \.exists) || state.browserMeta.contains(where: \.exists)
        guard let tcc = state.tcc, hasCredOrBrowser else { return [] }
        return [Self.finding(tcc: tcc, state: state)]
    }

    private static func finding(tcc: TCCState, state: CollectedState) -> Finding {
        var evidence = [Evidence(type: "probe", detail: "method=\(tcc.probeMethod)"), Evidence(type: "fda", detail: "fullDiskAccessLikely=\(tcc.fullDiskAccessLikely.rootstockDescribe)")]
        evidence += tcc.notes.prefix(12).map { Evidence(type: "tcc_note", detail: $0) }
        if !state.deniedCollectors.isEmpty { evidence.append(Evidence(type: "denied_collectors", detail: state.deniedCollectors.sorted().joined(separator: ","))) }
        evidence.append(Evidence(type: "pivot_targets", detail: "credPathsPresent=\(state.credPaths.filter(\.exists).count) browserMetaPresent=\(state.browserMeta.filter(\.exists).count) (path metadata only - no secret/cookie material)"))
        return Finding(id: Self.id, title: title(for: tcc.fullDiskAccessLikely), severity: .info, category: .tcc, resolution: .init(evidence: evidence, attackTechniques: ["T1069", "T1005", "T1530", "T1083"], remediation: ["Revoke unexpected Full Disk Access grants in System Settings → Privacy & Security", "Prefer PPPC configuration profiles for enterprise allowlists over ad-hoc FDA", "Treat FDA-capable tools as high-value; monitor OPEN of TCC-protected roots", "OPSEC: Rootstock Red uses non-prompting probes only - never force TCC dialogs in assess"], falsePositiveNotes: "FDA heuristics (path listability) are incomplete; enterprise PPPC/MDM may grant or deny outside user TCC.db visibility. Presence of deniedCollectors is expected without FDA."), runtime: .init(confidence: tcc.fullDiskAccessLikely == nil ? .low : .medium, dryRunSafe: true, opsecScore: 22, tccDomains: ["FullDiskAccess"], esfExpected: ["OPEN"]))
    }

    private static func title(for fda: Bool?) -> String {
        if fda == true { return "TCC pivot: sensitive paths readable with the assessor's Full Disk Access" }
        if fda == false { return "TCC pivot: sensitive paths present, assessor without Full Disk Access" }
        return "TCC pivot: sensitive paths present, assessor Full Disk Access unknown"
    }

}

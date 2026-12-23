import Foundation
import RootstockCore

/// Path-to-impact: user-writable mobileconfig / configuration profile sideload risk.
///
/// Research basis: MDM profile delivery tradecraft; user-download profile install research.
/// Safety and behavior: typed ConfigProfileSideloadState × unmanaged MDM compound; never installs profiles.
public struct MobileconfigSideloadRiskVector: Check {
    public static let id = "rootstock.vector.profile.mobileconfig_sideload"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        guard shouldReport(state) else { return [] }
        return [Self.finding(for: state, evidence: evidence(for: state))]
    }

    private func shouldReport(_ state: CollectedState) -> Bool {
        (state.configProfileSideload?.profileFileHints ?? 0) > 0
    }

    private func evidence(for state: CollectedState) -> [Evidence] {
        let cfg = state.configProfileSideload
        let userProfiles = cfg?.userMobileconfigPaths.count ?? 0
        let downloads = cfg?.downloadsProfileHints.count ?? 0
        let installDb = cfg?.profileInstallDbPresent
        let unmanaged = state.mdm?.looksUnmanaged == true
        var evidence: [Evidence] = [
            Evidence(
                type: "profile_summary",
                detail:
                    "userMobileconfigs=\(userProfiles) downloadsHints=\(downloads) "
                    + "profileInstallDb=\(installDb.rootstockDescribe) "
                    + "mdmEnrolled=\((state.mdm?.enrolled).rootstockDescribe)"
            ),
        ]
        if let cfg {
            for path in (cfg.userMobileconfigPaths + cfg.downloadsProfileHints).prefix(10) {
                evidence.append(
                    Evidence(type: "mobileconfig_path", path: path, detail: "user-space profile path")
                )
            }
            for n in cfg.notes.prefix(8) {
                evidence.append(Evidence(type: "profile_note", detail: n))
            }
        }
        if unmanaged {
            evidence.append(Evidence(type: "compound_mdm", detail: "host appears unmanaged or enrollment unknown"))
        }
        evidence.append(
            Evidence(
                type: "honesty",
                detail:
                    "Assess lists paths only - never parses payload secrets or installs profiles. "
                    + "User-owned .mobileconfig files are not proof of malicious install."
            )
        )

        return evidence
    }

    private static func finding(for state: CollectedState, evidence: [Evidence]) -> Finding {
        let hasUserProfiles = (state.configProfileSideload?.profileFileHints ?? 0) > 0
        let unmanaged = state.mdm?.looksUnmanaged == true
        // Enrollment is never known to be absent, so a profile file stays low.
        let severity: Severity = hasUserProfiles ? .low : .info

        return Finding(id: Self.id, title: hasUserProfiles && unmanaged
                    ? "User-space mobileconfig present with no management seen"
                    : "Configuration profile / mobileconfig sideload surface", severity: severity, category: .mdm, resolution: .init(evidence: evidence, attackTechniques: ["T1566.001", "T1556", "T1195"], remediation: [
                    "Block unsolicited configuration profile installs via MDM / user education",
                    "Remove leftover .mobileconfig files from Downloads/Desktop on managed fleets",
                    "Require supervised enrollment before accepting high-privilege PPPC payloads",
                    "OPSEC: Rootstock Red never installs system configuration profiles",
                ], falsePositiveNotes: "IT may leave legitimate profiles in Downloads; confirm before incident response."), runtime: .init(confidence: .low, dryRunSafe: true, opsecScore: 16, esfExpected: ["OPEN", "WRITE"]))
    }

}

extension ConfigProfileSideloadState {
    /// Profile files found. A preference that only names a profile is evidence, not a file to install.
    var profileFileHints: Int {
        userMobileconfigPaths.count + downloadsProfileHints.filter { !$0.hasPrefix("prefs:") }.count
    }
}

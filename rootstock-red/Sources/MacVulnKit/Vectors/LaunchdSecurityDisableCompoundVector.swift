import Foundation
import RootstockCore

/// Compound: launchd override × security-product disable depth.
public struct LaunchdSecurityDisableCompoundVector: Check {
    public static let id = "rootstock.vector.defense.launchd_security_disable_compound"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        let lo = state.launchdOverrideDepth
        let overrides = lo?.overridePlistPaths.count ?? 0
        let security = lo?.securityDisabledHints.count ?? 0
        guard overrides >= 1 else { return [] }
        // LaunchdOverrideDepthVector rates the disabled labels; this adds the sensor picture.
        guard security >= 1 else { return [] }
        let sensorThin = sensorPresence(state) == .none

        let sipOff = state.protections?.sipEnabled == false
        let remote =
            state.network?.remoteLoginSSH == true
            || state.network?.screenSharingARD == true

        var evidence: [Evidence] = [
            Evidence(
                type: "launchd_security_disable_compound",
                detail:
                    "overrides=\(overrides) securityHints=\(security) "
                    + "sensorThin=\(sensorThin) sipOff=\(sipOff) remote=\(remote)"
            ),
        ]
        if let lo {
            for h in lo.securityDisabledHints.prefix(6) {
                evidence.append(Evidence(type: "security_hint", detail: h))
            }
            for path in lo.overridePlistPaths.prefix(6) {
                evidence.append(Evidence(type: "override_path", path: path, detail: "override depth"))
            }
        }
        evidence.append(
            Evidence(type: "honesty", detail: "Never disables launchd jobs or unloads EDR agents.")
        )

        return [
            Finding(id: Self.id, title: "Launchd override × security-product disable compound", severity: .info, category: .misconfig, resolution: .init(evidence: evidence, attackTechniques: ["T1562.001", "T1489"], remediation: [
                    "IR: verify EDR/Santa/osquery labels not present in disabled.plist",
                    "Correlate launchctl disable events with attacker timeline",
                    "OPSEC: assessment narrative only - not a disable toolkit",
                ], falsePositiveNotes: "Managed Macs may legitimately disable lab agents; verify change control."), runtime: .init(confidence: .medium, dryRunSafe: true, opsecScore: 30, esfExpected: ["OPEN", "WRITE"])),
        ]
    }
}

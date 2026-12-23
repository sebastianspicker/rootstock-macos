import Foundation
import RootstockCore

/// ESF × EDR × remote posture cluster.
///
/// Research basis: security product discovery + ESF sensor research.
/// Safety and behavior: multi-rule ranked Findings; never unloads sensors.
public struct ESFEDRPostureClusterCheck: Check {
    public static let id = "rootstock.check.vuln.esf_edr_cluster"
    public static let cost: CollectorCost = .low

    public init() {}

    public func evaluate(state: CollectedState, context: EvaluationContext) async throws -> [Finding] {
        var findings: [Finding] = []
        if let f = Self.thinSensorRemote(state: state) { findings.append(f) }
        if let f = Self.sysextWithoutProductCatalog(state: state) { findings.append(f) }
        return findings
    }

    private static func thinSensorRemote(state: CollectedState) -> Finding? {
        let remote = remoteAccessEnabled(state)
        guard sensorPresence(state) == .none && remote else { return nil }

        return Finding(id: "\(id).thin_sensor_remote", title: "ESF/EDR cluster: no third-party sensor path hits with remote access enabled", severity: .info, category: .securityProduct, resolution: .init(evidence: [
                Evidence(
                    type: "edr",
                    detail:
                        "productsPresent=0 thirdPartyClients=0 edrHints=0 "
                        + "(Apple ES infrastructure excluded)"
                ),
                Evidence(
                    type: "remote",
                    detail:
                        "ssh=\((state.network?.remoteLoginSSH).rootstockDescribe) "
                        + "ard=\((state.network?.screenSharingARD).rootstockDescribe)"
                ),
                Evidence(
                    type: "honesty",
                    detail: "Path probes miss many agents - confirm via MDM"
                ),
            ], attackTechniques: ["T1518.001", "T1021", "T1562.001"], remediation: [
                "Deploy ES/EDR clients via MDM on remotely accessible hosts",
                "Disable unused Remote Login / Screen Sharing",
            ], falsePositiveNotes: "Agents may exist as system extensions without catalog hits"), runtime: .init(confidence: .low, dryRunSafe: true, opsecScore: 14, esfExpected: ["OPEN"]))
    }

    private static func sysextWithoutProductCatalog(state: CollectedState) -> Finding? {
        let sysext =
            state.esf?.systemExtensionCount
            ?? state.systemExtensionPaths.count
        let present = state.securityProducts.filter(\.present)
        guard sysext >= 1 && present.isEmpty else { return nil }

        return Finding(id: "\(id).sysext_without_catalog", title: "ESF/EDR cluster: system extensions present but security product catalog empty", severity: .info, category: .securityProduct, resolution: .init(evidence: [
                Evidence(type: "sysext", detail: "systemExtensionCount≈\(sysext)"),
                Evidence(
                    type: "paths",
                    detail: state.systemExtensionPaths.prefix(8).joined(separator: ",")
                ),
                Evidence(
                    type: "note",
                    detail: "Sygexts may be network filters, drivers, or EDR - inventory by vendor"
                ),
            ], attackTechniques: ["T1518.001", "T1547"], remediation: [
                "Map system extensions to approved vendor inventory",
                "Remove unexpected third-party system extensions",
            ]), runtime: .init(confidence: .low, dryRunSafe: true, opsecScore: 12, esfExpected: ["OPEN"]))
    }

}

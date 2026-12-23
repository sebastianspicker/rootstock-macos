import Foundation
import RootstockBlueCore
extension HardeningAssessment {
    static func assessProtections(_ events: [EventEnvelope]) -> [Finding] {
        let protections = events.filter {
            $0.eventType == "ir.posture.protection" || $0.fields["protection.name"] != nil
        }
        return [
            sipProtectionFinding(protections),
            firewallProtectionFinding(protections),
            gatekeeperProtectionFinding(protections),
            fileVaultProtectionFinding(protections),
        ]
    }

    static func assessPreparedInputConflicts(_ events: [EventEnvelope]) -> [Finding] {
        let conflicts = Set(events.compactMap { $0.fields[FieldTaxonomy.protectionConflict] }).sorted()
        guard !conflicts.isEmpty else { return [] }
        return [Finding(
            control: "posture_input_conflict", status: "warn", severity: "medium",
            title: "Prepared posture input contradicts macOS files",
            detail: "security_posture.json is a prepared input, not a macOS file. The values of the macOS files are reported.",
            remediation: "Find out who wrote security_posture.json into the evidence before relying on any of its values.",
            evidence: conflicts.joined(separator: " | ")
        )]
    }

    /// The first event that states the control, else the first that names it.
    private static func protectionStatus(_ name: String, in events: [EventEnvelope]) -> (enabled: String, evidence: String) {
        let named = events.filter { ($0.fields["protection.name"] ?? "").lowercased().contains(name.lowercased()) }
        let chosen = named.first { ["true", "false"].contains($0.fields["protection.enabled"]) } ?? named.first
        let stated = chosen.flatMap { $0.fields["protection.raw"] ?? $0.fields["protection.note"] }
        let evidence = [stated, chosen.flatMap(source(of:))].compactMap { $0 }.joined(separator: " - ")
        return (chosen?.fields["protection.enabled"] ?? "unknown", evidence)
    }

    private static func sipProtectionFinding(_ events: [EventEnvelope]) -> Finding {
        let status = protectionStatus("SIP", in: events)
        switch status.enabled {
        case "false":
            return Finding(control: "sip", status: "fail", severity: "critical", title: "System Integrity Protection disabled", detail: "SIP is reported disabled. Kernel and critical paths are less protected.", remediation: "Re-enable SIP from Recovery: csrutil enable; reboot. Investigate who disabled it.", evidence: status.evidence)
        case "true":
            return Finding(control: "sip", status: "pass", severity: "info", title: "SIP enabled", detail: "System Integrity Protection appears enabled.", remediation: "No action. Keep SIP enabled except during short, controlled maintenance.", evidence: status.evidence)
        default:
            return Finding(control: "sip", status: "unknown", severity: "low", title: "SIP status unknown", detail: "Could not determine SIP state from available posture signals.", remediation: "Run live: csrutil status. An offline image holds no macOS file that states it.", evidence: status.evidence)
        }
    }

    private static func firewallProtectionFinding(_ events: [EventEnvelope]) -> Finding {
        let status = protectionStatus("Firewall", in: events)
        switch status.enabled {
        case "false":
            return Finding(control: "firewall", status: "fail", severity: "high", title: "Application firewall disabled", detail: "ALF / application firewall is reported off.", remediation: "Enable Application Firewall (Security settings or /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on). Enforce via MDM where possible.", evidence: status.evidence)
        case "true":
            return Finding(control: "firewall", status: "pass", severity: "info", title: "Firewall enabled", detail: "Application firewall appears enabled.", remediation: "Confirm stealth mode and block-all-incoming policy match org baseline.", evidence: status.evidence)
        default:
            return unknownFinding("firewall", "Firewall status unknown", evidence: status.evidence)
        }
    }

    private static func gatekeeperProtectionFinding(_ events: [EventEnvelope]) -> Finding {
        let status = protectionStatus("Gatekeeper", in: events)
        switch status.enabled {
        case "false":
            return Finding(control: "gatekeeper", status: "fail", severity: "high", title: "Gatekeeper disabled", detail: "Gatekeeper assessments appear disabled - unsigned/unknown code easier to run.", remediation: "Re-enable: spctl --master-enable. Investigate recent Gatekeeper overrides and quarantine events.", evidence: status.evidence)
        case "true":
            return Finding(control: "gatekeeper", status: "pass", severity: "info", title: "Gatekeeper enabled", detail: "Gatekeeper appears enabled.", remediation: "Monitor GATEKEEPER_USER_OVERRIDE and assessment history.", evidence: status.evidence)
        default:
            return unknownFinding("gatekeeper", "Gatekeeper status unknown", evidence: status.evidence)
        }
    }

    private static func fileVaultProtectionFinding(_ events: [EventEnvelope]) -> Finding {
        let status = protectionStatus("FileVault", in: events)
        switch status.enabled {
        case "false":
            return Finding(control: "filevault", status: "fail", severity: "high", title: "FileVault disk encryption disabled", detail: "Volume encryption is reported off - data-at-rest risk if device is stolen.", remediation: "Enable FileVault via System Settings or MDM escrow. Never attempt offline cryptanalysis (non-goal).", evidence: status.evidence)
        case "true":
            return Finding(control: "filevault", status: "pass", severity: "info", title: "FileVault enabled", detail: "Disk encryption appears enabled.", remediation: "Verify institutional recovery key escrow with MDM.", evidence: status.evidence)
        default:
            return unknownFinding("filevault", "FileVault status unknown", evidence: status.evidence)
        }
    }

    static func assessRemoteAccess(_ events: [EventEnvelope]) -> [Finding] {
        remoteServiceRules.map { remoteServiceFinding($0, events) }
    }

    private struct RemoteServiceRule: @unchecked Sendable {
        let control: String
        let service: String
        let status: String
        let severity: String
        let title: String
        let detail: String
        let remediation: String
        let matches: (String, String) -> Bool
        let evidence: (EventEnvelope, String, String) -> String
    }

    private static let remoteServiceRules: [RemoteServiceRule] = [
        RemoteServiceRule(control: "screen_sharing", service: "Screen Sharing", status: "fail", severity: "high", title: "Screen Sharing enabled", detail: "Remote screen sharing appears enabled - increase remote-access attack surface.", remediation: "Disable Screen Sharing unless required. Prefer MDM-managed ARD with MFA/VPN. Review /Library/Preferences/com.apple.RemoteManagement.plist and sharing prefs.", matches: { name, service in containsAny(name, terms: ["screen"]) || containsAny(service, terms: ["screen"]) }, evidence: { event, name, _ in event.rawRef ?? event.fields["remote.name"] ?? name }),
        RemoteServiceRule(control: "remote_management", service: "Remote Management", status: "warn", severity: "medium", title: "Remote Management (ARD) enabled", detail: "Apple Remote Desktop / remote management appears enabled.", remediation: "Restrict to admin group; require VPN; audit who has ARD rights.", matches: { name, service in containsAny(name, terms: ["remote management", "remotemanagement", "ard"]) || containsAny(service, terms: ["ard"]) }, evidence: { event, _, _ in event.rawRef ?? "" }),
        RemoteServiceRule(control: "remote_login", service: "Remote Login", status: "fail", severity: "high", title: "Remote Login (sshd) enabled", detail: "Remote Login / SSH service appears enabled on this host/image.", remediation: "Disable Remote Login in System Settings → General → Sharing unless required. Prefer VPN + key-only SSH; enforce via MDM. Audit authorized_keys (SSH parser).", matches: { name, service in containsAny(name, terms: ["remotelogin", "remote login", "sshd"]) || service == "ssh" || containsAny(service, terms: ["sshd"]) }, evidence: { event, _, service in event.rawRef ?? service }),
        RemoteServiceRule(control: "file_sharing", service: "File Sharing", status: "fail", severity: "medium", title: "File Sharing enabled", detail: "SMB/AFP File Sharing appears enabled - lateral movement surface on laptops.", remediation: "Disable File Sharing unless business-required; restrict users/shares; prefer managed file services over ad-hoc SMB.", matches: { name, service in containsAny(name, terms: ["filesharing", "file sharing"]) || containsAny(service, terms: ["file_sharing", "smb"]) }, evidence: { event, _, service in event.rawRef ?? service }),
    ]

    private struct RemoteState {
        let event: EventEnvelope
        let name: String
        let service: String
        let enabled: String
    }

    private static func remoteState(_ event: EventEnvelope) -> RemoteState {
        let fields = event.fields
        let name = (fields["remote.name"] ?? fields["protection.name"] ?? "").lowercased()
        let service = (fields["remote.service"] ?? fields[FieldTaxonomy.remoteService] ?? name).lowercased()
        var enabled = fields["remote.enabled"] ?? fields[FieldTaxonomy.remoteEnabled] ?? fields["protection.enabled"] ?? ""
        if fields["screen_sharing_enabled"] == "true" { enabled = "true" }
        return RemoteState(event: event, name: name, service: service, enabled: enabled)
    }

    /// Enabled only where it is stated; disabled only where every statement says so.
    private static func remoteServiceFinding(_ rule: RemoteServiceRule, _ events: [EventEnvelope]) -> Finding {
        let states = events.map(remoteState).filter { !$0.enabled.isEmpty && rule.matches($0.name, $0.service) }
        if let on = states.first(where: { $0.enabled == "true" }) {
            return Finding(control: rule.control, status: rule.status, severity: rule.severity, title: rule.title, detail: rule.detail, remediation: rule.remediation, evidence: rule.evidence(on.event, on.name, on.service))
        }
        if let open = states.first(where: { $0.enabled != "false" }) {
            return unknownFinding(rule.control, "\(rule.service) state unknown", evidence: rule.evidence(open.event, open.name, open.service))
        }
        return states.isEmpty
            ? unknownFinding(rule.control, "\(rule.service) state unknown")
            : passFinding(rule.control, "\(rule.service) disabled", from: states.map(\.event))
    }

    static func assessLaunchdOverrides(_ events: [EventEnvelope]) -> [Finding] {
        let disabledSecurity = events.filter {
            $0.eventType == "defense.launchd_override"
                && $0.fields["defense.disabled"] == "true"
                && $0.fields["defense.security_product_hint"] == "true"
        }
        guard !disabledSecurity.isEmpty else { return [] }
        let labels = disabledSecurity.compactMap { $0.fields["defense.label"] }.joined(separator: ", ")
        return [
            Finding(
                control: "launchd_security_disabled",
                status: "fail",
                severity: "critical",
                title: "Security-related launchd jobs disabled",
                detail: "One or more security/IR agents appear in launchd disabled overrides: \(labels)",
                remediation: "Re-enable legitimate agents (launchctl enable). Investigate who wrote disabled.plist. Preserve overrides for forensics before remediation.",
                evidence: labels
            ),
        ]
    }

    static func assessSudoers(_ events: [EventEnvelope]) -> [Finding] {
        let risky = events.filter {
            $0.eventType == "privilege.sudoers"
                && ($0.fields["privilege.risk_tags"]?.contains("nopasswd") == true
                    || $0.fields["sudoers.risk"]?.contains("nopasswd") == true
                    || $0.fields["privilege.risk_tags"]?.contains("broad_grant") == true)
        }
        guard !risky.isEmpty else { return [] }
        let sample = risky.prefix(3).compactMap { $0.fields["privilege.line"] ?? $0.fields["sudoers.entry"] }.joined(separator: " | ")
        return [
            Finding(
                control: "sudoers_nopasswd",
                status: "fail",
                severity: "high",
                title: "Dangerous sudoers grant (NOPASSWD / broad ALL)",
                detail: "sudoers entries allow passwordless or overly broad privilege elevation (\(risky.count) matching lines).",
                remediation: "Remove NOPASSWD and ALL=(ALL) ALL grants not justified by break-glass policy. Prefer group-scoped, command-limited sudo. Audit /etc/sudoers.d regularly.",
                evidence: sample
            ),
        ]
    }

    static func assessShellProfiles(_ events: [EventEnvelope]) -> [Finding] {
        let risky = events.filter {
            $0.sourcePlugin == "SHELLPROFILES"
                && $0.fields["persistence.risk_tags"] != nil
                && !($0.fields["persistence.risk_tags"] ?? "").isEmpty
        }
        guard !risky.isEmpty else { return [] }
        let tags = Set(risky.flatMap { ($0.fields["persistence.risk_tags"] ?? "").split(separator: ",").map(String.init) })
        return [
            Finding(
                control: "shell_profile_risk",
                status: "fail",
                severity: tags.contains("curl_pipe_shell") || tags.contains("dyld_insert") ? "high" : "medium",
                title: "Suspicious shell profile content",
                detail: "Shell init files contain high-risk patterns: \(tags.sorted().joined(separator: ", "))",
                remediation: "Inspect user/system profiles for unauthorized PATH, DYLD_INSERT_LIBRARIES, curl|sh, or /tmp payloads. Diff against golden images / MDM baselines.",
                evidence: risky.prefix(3).compactMap { $0.fields["persistence.command"] }.joined(separator: " | ")
            ),
        ]
    }

    static func assessEmond(_ events: [EventEnvelope]) -> [Finding] {
        let emond = events.filter {
            $0.sourcePlugin == "EMOND" || $0.fields["persistence.kind"] == "emond"
        }
        guard !emond.isEmpty else { return [] }
        // Non-Apple / tmp commands are higher risk
        let suspicious = emond.filter {
            let cmd = ($0.fields["persistence.command"] ?? "").lowercased()
            return cmd.contains("/tmp/") || cmd.contains("curl") || !cmd.contains("com.apple")
        }
        if !suspicious.isEmpty {
            return [
                Finding(
                    control: "emond_rules",
                    status: "fail",
                    severity: "high",
                    title: "Emond rules present (potential persistence)",
                    detail: "Event Monitor Daemon rules found (\(emond.count)); \(suspicious.count) look non-default/suspicious.",
                    remediation: "Inventory /etc/emond.d/rules. Remove unauthorized rules. Emond is rare on modern fleets - treat unexpected rules as high priority.",
                    evidence: suspicious.prefix(3).compactMap { $0.fields["persistence.command"] ?? $0.fields["emond.rule_name"] }.joined(separator: " | ")
                ),
            ]
        }
        return [
            Finding(
                control: "emond_rules",
                status: "warn",
                severity: "low",
                title: "Emond rules inventory non-empty",
                detail: "\(emond.count) emond rule(s) present - review for legitimacy.",
                remediation: "Confirm rules are organization-approved; otherwise remove.",
                evidence: ""
            ),
        ]
    }

    static func assessSystemExtensions(_ events: [EventEnvelope]) -> [Finding] {
        let sysext = events.filter {
            $0.eventType.contains("sysext")
                || $0.fields["extension.bundle_id"] != nil
                || $0.sourcePlugin == "SYSTEMEXTENSIONS"
        }
        let suspects = sysext.filter { extensionTrust($0) == .untrusted }
        guard !suspects.isEmpty else { return [systemExtensionVerdict(events, assessed: sysext)] }
        return [
            Finding(
                control: "system_extensions",
                status: "warn",
                severity: "medium",
                title: "Unknown or suspicious system extensions",
                detail: "\(suspects.count) system extension(s) lack trusted team/bundle signals.",
                remediation: "systemextensionsctl list; remove unauthorized sysexts; require notarization + MDM allowlist for ES/NE peers.",
                evidence: suspects.prefix(3).compactMap { $0.fields["extension.bundle_id"] ?? $0.fields[FieldTaxonomy.extensionBundleID] }.joined(separator: ", ")
            ),
        ]
    }

    private enum ExtensionTrust {
        case trusted, untrusted, unjudged
    }

    /// An Apple name alone proves nothing: without a team ID only the live listing's platform mark does.
    private static func extensionTrust(_ event: EventEnvelope) -> ExtensionTrust {
        if event.fields[FieldTaxonomy.extensionPlatformBinary] == "true" { return .trusted }
        let team = (event.fields[FieldTaxonomy.extensionTeamID] ?? "").lowercased()
        if team == "unknown" { return .untrusted }
        guard ["", "-", "plat"].contains(team) else { return .trusted }
        let bundle = (event.fields[FieldTaxonomy.extensionBundleID] ?? "").lowercased()
        return bundle.hasPrefix("com.apple.") ? .unjudged : .untrusted
    }

    /// Nothing questionable among what was read: a pass only if every known extension was judged.
    private static func systemExtensionVerdict(_ events: [EventEnvelope], assessed: [EventEnvelope]) -> Finding {
        let listed = events.filter { $0.fields["protection.name"] == "SystemExtension" }
        let unread = listed.contains { $0.fields["sysext.state"] == "unknown" || $0.fields[FieldTaxonomy.protectionSourceNote] != nil }
        let none = listed.filter { $0.fields["sysext.state"] == "none" }
        guard !unread, !(assessed + none).isEmpty, !assessed.contains(where: { extensionTrust($0) == .unjudged }) else {
            return unknownFinding("system_extensions", "System extensions not assessed")
        }
        return passFinding("system_extensions", "No questionable system extension", from: assessed + none)
    }

    static func assessSecurityCoverage(_ events: [EventEnvelope]) -> [Finding] {
        let products = events.filter { $0.eventType == "ir.posture.security_product" || $0.fields["security.product"] != nil }
        if products.isEmpty {
            // Only warn if we have some host posture so we know we scanned
            let hasHost = events.contains { $0.eventType == "ir.posture.host" }
            if hasHost {
                return [
                    Finding(
                        control: "edr_coverage",
                        status: "warn",
                        severity: "medium",
                        title: "No known security product detected on host/image",
                        detail: "Catalog paths for Falcon/Santa/MDE/osquery/etc. were not present.",
                        remediation: "Confirm fleet EDR/osquery/Santa deployment. RootstockBlue is Mac depth beside EDR - not a replacement.",
                        evidence: "security product catalog empty"
                    ),
                ]
            }
        }
        return []
    }

    // MARK: - assessments
}

import Foundation
import RootstockBlueCore
extension HardeningAssessment {

    static func assessPrivHelpers(_ events: [EventEnvelope]) -> [Finding] {
        let helpers = events.filter {
            $0.sourcePlugin == "PRIVHELPERS" || $0.fields["persistence.kind"] == "privileged_helper"
        }
        guard !helpers.isEmpty else { return [] }
        let risky = helpers.filter(isRiskyPrivilegedHelper)
        if !risky.isEmpty {
            let labels = risky.prefix(5).compactMap {
                $0.fields["privhelper.label"] ?? $0.fields["persistence.label"]
            }.joined(separator: ", ")
            return [
                Finding(
                    control: "privileged_helper_unknown",
                    status: "fail",
                    severity: "high",
                    title: "Unknown or risky privileged helper tools",
                    detail: "\(risky.count) privileged helper(s) with orphan/unknown-team/tmp risk tags (of \(helpers.count) total).",
                    remediation: "Inventory /Library/PrivilegedHelperTools and paired LaunchDaemons. Remove orphaned helpers after validating no required app depends on them. Prefer vendors that uninstall helpers cleanly.",
                    evidence: labels
                ),
            ]
        }
        return [
            Finding(
                control: "privileged_helper_unknown",
                status: "warn",
                severity: "low",
                title: "Privileged helper tools present",
                detail: "\(helpers.count) privileged helper(s) inventoried - review for legitimacy.",
                remediation: "Baseline known SMJobBless helpers; alert on new labels/TeamIDs.",
                evidence: helpers.prefix(3).compactMap { $0.fields["persistence.label"] }.joined(separator: ", ")
            ),
        ]
    }

    static func assessFolderActions(_ events: [EventEnvelope]) -> [Finding] {
        let actions = events.filter {
            $0.sourcePlugin == "FOLDERACTIONS" || $0.fields["persistence.kind"] == "folder_action"
        }
        guard !actions.isEmpty else { return [] }
        let risky = actions.filter {
            let tags = ($0.fields["persistence.risk_tags"] ?? $0.fields["folder_action.risk_tags"] ?? "").lowercased()
            return tags.contains("do_shell_script") || tags.contains("downloads_watch")
                || tags.contains("tmp_payload") || tags.contains("network_fetch")
                || tags.contains("desktop_watch")
        }
        if !risky.isEmpty {
            return [
                Finding(
                    control: "folder_action_risky",
                    status: "fail",
                    severity: "high",
                    title: "Risky Folder Action / Automator workflow",
                    detail: "\(risky.count) folder action(s) with LotL or high-risk watch paths.",
                    remediation: "Review Folder Actions Setup; remove unknown scripts under ~/Library/Scripts/Folder Action Scripts and workflows under ~/Library/Workflows/Applications/Folder Actions. Investigate Automation TCC grants.",
                    evidence: risky.prefix(3).compactMap {
                        $0.fields["folder_action.script_path"] ?? $0.fields["persistence.command"]
                    }.joined(separator: " | ")
                ),
            ]
        }
        return [
            Finding(
                control: "folder_action_risky",
                status: "warn",
                severity: "low",
                title: "Folder Actions inventory non-empty",
                detail: "\(actions.count) folder action(s) present - review for legitimacy.",
                remediation: "Confirm actions are organization-approved; otherwise remove.",
                evidence: ""
            ),
        ]
    }

    static func assessLoginHooks(_ events: [EventEnvelope]) -> [Finding] {
        let hooks = events.filter {
            $0.sourcePlugin == "LOGINHOOKS"
                || $0.fields["persistence.kind"] == "login_hook"
                || $0.fields["persistence.kind"] == "logout_hook"
        }
        guard !hooks.isEmpty else { return [] }
        let paths = hooks.compactMap { $0.fields["loginwindow.script_path"] ?? $0.fields["persistence.command"] }
        return [
            Finding(
                control: "login_hook_present",
                status: "fail",
                severity: "high",
                title: "Login/Logout hook configured",
                detail: "loginwindow LoginHook/LogoutHook is set (\(hooks.count) hook(s)) - root-context script at interactive boundary (T1037.002).",
                remediation: "Remove with sudo defaults delete com.apple.loginwindow LoginHook (and LogoutHook). Replace legitimate needs with LaunchDaemon/Agent or MDM. Preserve script path and hash for IR before deletion.",
                evidence: paths.prefix(3).joined(separator: " | ")
            ),
        ]
    }

    static func assessAccountPosture(_ events: [EventEnvelope]) -> [Finding] {
        let accounts = events.filter(isAccountPostureEvent)
        let guest = Finding(
            control: "guest_account",
            status: "fail",
            severity: "medium",
            title: "Guest account enabled",
            detail: "Guest User login appears enabled.",
            remediation: "Disable Guest User in Users & Groups / via MDM. Guest sessions leave residual risk on shared or stolen devices.",
            evidence: "guest_account_enabled"
        )
        let user = accounts.compactMap { $0.fields["account.auto_login_user"] ?? $0.fields[FieldTaxonomy.accountAutoLogin] }.first ?? ""
        let autoLogin = Finding(
            control: "auto_login",
            status: "fail",
            severity: "high",
            title: "Automatic login enabled",
            detail: "Auto-login appears configured\(user.isEmpty ? "" : " for user \(user)"). kcpassword presence implies credential material at rest (bytes not exported).",
            remediation: "Disable automatic login via System Settings or sysadminctl -autologin off. Treat /etc/kcpassword presence as credential material - collect under custody, do not export password bytes.",
            evidence: user.isEmpty ? "auto_login_enabled" : "autoLoginUser=\(user)"
        )
        return [
            switchFinding(guest, off: "Guest account disabled", unknown: "Guest account state unknown", isOn: accounts.contains(where: isGuestAccountEnabled), offBy: accounts.filter { isStatedOff($0, kind: "guest") }),
            switchFinding(autoLogin, off: "Automatic login disabled", unknown: "Automatic login state unknown", isOn: accounts.contains(where: isAutoLoginEnabled), offBy: accounts.filter { isStatedOff($0, kind: "auto_login") }),
        ]
    }

    /// The failure when the risky state is stated, a pass when the safe one is, else unknown.
    private static func switchFinding(_ failure: Finding, off: String, unknown: String, isOn: Bool, offBy: [EventEnvelope]) -> Finding {
        if isOn { return failure }
        return offBy.isEmpty ? unknownFinding(failure.control, unknown) : passFinding(failure.control, off, from: offBy)
    }

    private static func isStatedOff(_ event: EventEnvelope, kind: String) -> Bool {
        event.fields["account.kind"] == kind && event.fields["account.enabled"] == "false"
    }

    static func assessSoftwareUpdate(_ events: [EventEnvelope]) -> [Finding] {
        [softwareUpdateCatalogFinding(events), softwareUpdateAutoFinding(events)]
    }

    private static func softwareUpdateCatalogFinding(_ events: [EventEnvelope]) -> Finding {
        let catalogs = events.filter { !($0.fields["su.catalog_url"] ?? "").isEmpty || $0.fields["su.catalog_non_apple"] == "true" }
        let custom = catalogs.first {
            $0.fields["su.catalog_non_apple"] == "true" || !isAppleUpdateURL($0.fields["su.catalog_url"] ?? "")
        }
        guard let custom else {
            return catalogs.isEmpty
                ? unknownFinding("software_update_catalog", "Software update catalog unknown")
                : passFinding("software_update_catalog", "Apple software update catalog", from: catalogs)
        }
        return Finding(
            control: "software_update_catalog",
            status: "fail",
            severity: "high",
            title: "Non-Apple software update catalog",
            detail: "Software Update CatalogURL points away from Apple defaults - supply-chain / misconfig risk.",
            remediation: "Reset software update catalog to Apple default (softwareupdate --clear-catalog / remove CatalogURL). Investigate who set the custom catalog (malware, rouge MDM, misconfig).",
            evidence: custom.fields["su.catalog_url"] ?? custom.rawRef ?? ""
        )
    }

    private static func softwareUpdateAutoFinding(_ events: [EventEnvelope]) -> Finding {
        let auto = events.filter { ($0.fields["protection.name"] ?? "").lowercased().contains("softwareupdateauto") }
        let off = auto.first { $0.fields["protection.enabled"] == "false" }
        let failure = Finding(
            control: "software_update_auto",
            status: "fail",
            severity: "medium",
            title: "Automatic software update check disabled",
            detail: "AutomaticCheckEnabled appears off - hosts may miss XProtect/security updates.",
            remediation: "Re-enable automatic security updates and XProtect/config data updates. If deferrals are intentional, document MDM deferral window and enforcement plan.",
            evidence: off?.rawRef ?? "AutomaticCheckEnabled=false"
        )
        return switchFinding(failure, off: "Automatic software update check enabled", unknown: "Automatic software update check unknown", isOn: off != nil, offBy: auto.filter { $0.fields["protection.enabled"] == "true" })
    }

    static func assessLockdownMode(_ events: [EventEnvelope]) -> [Finding] {
        let lockdown = events.filter {
            ($0.fields["protection.name"] ?? "").lowercased().contains("lockdown")
                || $0.fields["lockdown.enabled"] != nil
        }
        guard !lockdown.isEmpty else { return [unknownFinding("lockdown_mode", "Lockdown Mode state unknown")] }
        let findings = lockdown.map(lockdownFinding)
        // One pass only when all state it: a pass for one user would clear another's finding in the family export.
        guard findings.contains(where: { $0.status != "pass" }) else {
            return [passFinding("lockdown_mode", "Lockdown Mode enabled", from: lockdown)]
        }
        return ["unknown", "warn"].flatMap { status in findings.filter { $0.status == status } }
    }

    private static func lockdownFinding(_ event: EventEnvelope) -> Finding {
        let owner = event.fields[FieldTaxonomy.userName].map { "user \($0)" } ?? "the host"
        switch event.fields["lockdown.enabled"] ?? event.fields["protection.enabled"] ?? "unknown" {
        case "true":
            return Finding(
                control: "lockdown_mode",
                status: "pass",
                severity: "info",
                title: "Lockdown Mode enabled",
                detail: "Lockdown Mode appears enabled for \(owner).",
                remediation: "No action for high-risk personas. Expect app/web feature breakage.",
                evidence: event.rawRef ?? ""
            )
        case "false":
            return Finding(
                control: "lockdown_mode",
                status: "warn",
                severity: "low",
                title: "Lockdown Mode not enabled",
                detail: "LDMGlobalEnabled indicates Lockdown Mode is off for \(owner) (persona-dependent; not a fleet-wide fail).",
                remediation: "Consider Lockdown Mode (Privacy & Security) for high-risk users; expect app/web breakage. Not a fleet-wide mandate.",
                evidence: event.rawRef ?? "lockdown_mode=disabled"
            )
        default:
            return unknownFinding("lockdown_mode", "Lockdown Mode state unknown for \(owner)", evidence: event.rawRef ?? "")
        }
    }

    // MARK: - assessments

    private static func isRiskyPrivilegedHelper(_ event: EventEnvelope) -> Bool {
        let fields = event.fields
        let team = (fields["privhelper.team_id"] ?? fields["helper.team_id"] ?? "").lowercased()
        return containsAny((fields["persistence.risk_tags"] ?? "").lowercased(), terms: ["unknown_team", "orphan", "tmp_path"])
            || team == "unknown"
    }

    private static func isAccountPostureEvent(_ event: EventEnvelope) -> Bool {
        let fields = event.fields
        return [event.eventType == "ir.posture.account", fields["account.kind"] != nil, fields["account.guest_enabled"] != nil, fields["account.auto_login_enabled"] != nil, fields["account.kcpassword_present"] == "true"].contains(true)
    }

    private static func isGuestAccountEnabled(_ event: EventEnvelope) -> Bool {
        let fields = event.fields
        return [(fields["account.kind"] == "guest" && fields["account.enabled"] == "true"), fields["account.guest_enabled"] == "true", fields[FieldTaxonomy.accountGuestEnabled] == "true"].contains(true)
    }

    private static func isAutoLoginEnabled(_ event: EventEnvelope) -> Bool {
        let fields = event.fields
        return [(fields["account.kind"] == "auto_login" && fields["account.enabled"] == "true"), fields["account.auto_login_enabled"] == "true", fields["account.kcpassword_present"] == "true", !(fields["account.auto_login_user"] ?? "").isEmpty].contains(true)
    }
}

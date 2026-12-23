import Foundation
import RootstockBlueCore
import RootstockMacFacts

#if canImport(Darwin)
import Darwin
#endif
extension HostIRPosture {
    static func offlineGatekeeperAssessments(root: ArtifactRoot) -> [EventEnvelope] {
        gatekeeperJSONEvents(root: root) + gatekeeperJSONLEvents(root: root)
    }

    private static func gatekeeperJSONEvents(root: ArtifactRoot) -> [EventEnvelope] {
        guard let url = root.firstExisting(["Library/Preferences/gatekeeper_assessments.json", "Library/Preferences/com.apple.security.assessment.json", "Library/Preferences/com.apple.security.gk.json", "Library/Logs/Gatekeeper/assessments.json"]),
              let object = ArtifactIO.jsonObject(contentsOf: url) else { return [] }
        return ArtifactIO.requiredRecordList(in: object, keys: ["assessments"], of: url).enumerated().map { index, item in
            gatekeeperAssessmentEvent(item, index: index, source: url.lastPathComponent, rawRef: ArtifactRoot.pathKey(url))
        }
    }

    private static func gatekeeperJSONLEvents(root: ArtifactRoot) -> [EventEnvelope] {
        guard let url = root.firstExisting(["Library/Logs/Gatekeeper/assessments.jsonl"]) else { return [] }
        return ArtifactIO.jsonlDictionaries(contentsOf: url).enumerated().map { index, item in
            gatekeeperAssessmentEvent(item, index: index, source: "assessments.jsonl", rawRef: ArtifactRoot.pathKey(url))
        }
    }

    static func gatekeeperAssessmentEvent(_ dictionary: [String: Any], index: Int, source: String, rawRef: String) -> EventEnvelope {
        let path = stringish(dictionary["path"]) ?? ""
        let result = stringish(dictionary["result"]) ?? "unknown"
        let override = boolish(dictionary["override"]) ?? result.lowercased().contains("override")
        let time = firstDate(dictionary["timestamp"], dictionary["time"], dictionary["date"])
        return postureEvent("ir.posture.gatekeeper_assessment", at: time, payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "gatekeeper=assessment"), path.isEmpty ? EntityID(kind: .host, value: "gk=\(index)") : .file(path: path)],
            properties: ["ir.mode": "offline", "protection.name": "Gatekeeper", "gatekeeper.path": path, "gatekeeper.result": result, "gatekeeper.override": override ? "true" : "false", "protection.source": source, FieldTaxonomy.filePath: path, FieldTaxonomy.eventType: "ir.posture.gatekeeper_assessment"],
            provenance: rawRef,
            confidence: 0.8
        ))
    }

    /// Guest / auto-login / kcpassword markers from loginwindow + etc/kcpassword.
    static func offlineAccountAndLoginwindow(root: ArtifactRoot) -> [EventEnvelope] {
        var events = kcpasswordAutoLoginEvents(root: root)
        events.append(contentsOf: loginwindowAccountEvents(root: root))
        return events
    }

    private static func kcpasswordAutoLoginEvents(root: ArtifactRoot) -> [EventEnvelope] {
        guard let marker = root.firstExisting(["etc/kcpassword", "private/etc/kcpassword"]) else { return [] }
        let path = ArtifactRoot.pathKey(marker)
        return [accountPostureEvent(kind: "auto_login", enabled: "true", extra: ["account.kcpassword_present": "true", "account.auto_login_enabled": "true", "protection.marker_path": path, "protection.note": "kcpassword present - auto-login credential material at rest (bytes not exported)"], rawRef: path)]
    }

    private static func loginwindowAccountEvents(root: ArtifactRoot) -> [EventEnvelope] {
        guard let url = root.firstExisting(["Library/Preferences/com.apple.loginwindow.plist", "var/root/Library/Preferences/com.apple.loginwindow.plist"]),
              let dictionary = ArtifactIO.jsonOrPlistDict(contentsOf: url) else { return [] }
        let rawRef = ArtifactRoot.pathKey(url)
        return guestAccountEvent(dictionary, rawRef: rawRef) + autoLoginAccountEvent(dictionary, rawRef: rawRef)
    }

    private static func guestAccountEvent(_ dictionary: [String: Any], rawRef: String) -> [EventEnvelope] {
        guard let guest = boolish(dictionary["GuestEnabled"]) else { return [] }
        return [accountPostureEvent(kind: "guest", enabled: guest ? "true" : "false", extra: ["account.guest_enabled": guest ? "true" : "false", "protection.source": "com.apple.loginwindow.plist"], rawRef: rawRef)]
    }

    private static func autoLoginAccountEvent(_ dictionary: [String: Any], rawRef: String) -> [EventEnvelope] {
        guard let user = stringish(dictionary["autoLoginUser"]), !user.isEmpty else { return [] }
        return [accountPostureEvent(kind: "auto_login", enabled: "true", extra: ["account.auto_login_enabled": "true", "account.auto_login_user": user, "user.name": user, "protection.source": "com.apple.loginwindow.plist"], rawRef: rawRef)]
    }

    /// SMB / File Sharing prefs markers.
    static func offlineFileSharingMarkers(root: ArtifactRoot) -> [EventEnvelope] {
        let paths = [
            "Library/Preferences/SystemConfiguration/com.apple.smb.server.plist",
            "Library/Preferences/com.apple.AppleFileServer.plist",
        ]
        guard let hit = root.firstExisting(paths) else { return [] }
        var enabled = "present"
        if let dict = ArtifactIO.plistDict(contentsOf: hit) {
            if let b = boolish(dict["Enabled"]) ?? boolish(dict["serverEnabled"]) {
                enabled = b ? "true" : "false"
            }
        }
        return [
            remoteAccessEvent(
                name: "FileSharing",
                enabled: enabled,
                mode: "offline",
                extra: [
                    "remote.service": "file_sharing",
                    "protection.marker_path": ArtifactRoot.pathKey(hit),
                    "protection.source": hit.lastPathComponent,
                    "protection.note": "Offline File Sharing prefs marker",
                ],
                rawRef: ArtifactRoot.pathKey(hit),
                confidence: enabled == "present" ? 0.6 : 0.85
            ),
        ]
    }

    /// Software Update catalog / auto-check honesty.
    static func offlineSoftwareUpdateMarkers(root: ArtifactRoot) -> [EventEnvelope] {
        guard let url = root.firstExisting(["Library/Preferences/com.apple.SoftwareUpdate.plist"]),
              let dictionary = ArtifactIO.plistDict(contentsOf: url) else { return [] }
        let rawRef = ArtifactRoot.pathKey(url)
        return automaticUpdateEvents(dictionary, rawRef: rawRef) + softwareUpdateCatalogEvents(dictionary, rawRef: rawRef)
    }

    private static func automaticUpdateEvents(_ dictionary: [String: Any], rawRef: String) -> [EventEnvelope] {
        guard let automatic = boolish(dictionary["AutomaticCheckEnabled"]) else { return [] }
        return [protectionEvent(name: "SoftwareUpdateAuto", enabled: automatic ? "true" : "false", mode: "offline", extra: ["su.automatic_check": automatic ? "true" : "false", "protection.source": "com.apple.SoftwareUpdate.plist"], rawRef: rawRef, confidence: 0.9)]
    }

    private static func softwareUpdateCatalogEvents(_ dictionary: [String: Any], rawRef: String) -> [EventEnvelope] {
        guard let catalog = stringish(dictionary["CatalogURL"]), !catalog.isEmpty else { return [] }
        return [softwareUpdateCatalogEvent(catalog, source: "com.apple.SoftwareUpdate.plist", rawRef: rawRef, confidence: 0.92)]
    }

    static func softwareUpdateCatalogEvent(_ catalog: String, source: String, rawRef: String, confidence: Double) -> EventEnvelope {
        let apple = HardeningAssessment.isAppleUpdateURL(catalog)
        return postureEvent("ir.posture.software_update", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "su=catalog")],
            properties: ["ir.mode": "offline", "protection.name": "SoftwareUpdateCatalog", "protection.enabled": apple ? "apple_default" : "custom", "su.catalog_url": catalog, "su.catalog_non_apple": apple ? "false" : "true", "protection.source": source, FieldTaxonomy.eventType: "ir.posture.software_update"],
            provenance: rawRef,
            confidence: confidence
        ))
    }

    /// Lockdown Mode LDMGlobalEnabled from user GlobalPreferences, one event per user.
    static func offlineLockdownModeMarkers(root: ArtifactRoot) -> [EventEnvelope] {
        let run = Date()
        return root.enumerate(matching: isGlobalPreferencesFile)
            .sorted { $0.path < $1.path }
            .compactMap { lockdownModeEvent($0, user: root.user(of: $0)) }
            .map { event in
                var event = event
                event.collectedAt = run
                return event
            }
    }

    private static func isGlobalPreferencesFile(_ url: URL) -> Bool {
        [".GlobalPreferences.plist", "GlobalPreferences.plist"].contains(url.lastPathComponent)
    }

    /// A user's own preferences that do not state the key leave that user's state unknown.
    private static func lockdownModeEvent(_ url: URL, user: String?) -> EventEnvelope? {
        let value = ArtifactIO.plistDict(contentsOf: url)?["LDMGlobalEnabled"]
        let home = url.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard value != nil || user == home.lastPathComponent else { return nil }
        let enabled = value.map(lockdownModeState) ?? "unknown"
        let path = ArtifactRoot.pathKey(url)
        var extra = ["lockdown.enabled": enabled, "protection.source": path, "protection.note": "LDMGlobalEnabled from GlobalPreferences (1=on, 0=was on/now off)"]
        if let user { extra[FieldTaxonomy.userName] = user }
        return protectionEvent(name: "LockdownMode", enabled: enabled, mode: "offline", extra: extra, rawRef: path, confidence: enabled == "unknown" ? 0.5 : 0.88)
    }

    private static func lockdownModeState(_ value: Any) -> String {
        if let number = value as? NSNumber { return number.intValue == 1 ? "true" : "false" }
        if let enabled = boolish(value) { return enabled ? "true" : "false" }
        return "unknown"
    }

    static func accountPostureEvent(
        kind: String,
        enabled: String,
        extra: [String: String] = [:],
        rawRef: String? = nil
    ) -> EventEnvelope {
        var fields: [String: String] = [
            "ir.mode": "offline",
            "account.kind": kind,
            "account.enabled": enabled,
            "protection.name": kind == "guest" ? "GuestAccount" : "AutoLogin",
            "protection.enabled": enabled,
            FieldTaxonomy.eventType: "ir.posture.account",
        ]
        for (k, v) in extra { fields[k] = v }
        return postureEvent("ir.posture.account", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "account=\(kind)")],
            properties: fields,
            provenance: rawRef,
            confidence: 0.88
        ))
    }

    static func remoteAccessEvent(
        name: String,
        enabled: String,
        mode: String,
        extra: [String: String] = [:],
        rawRef: String? = nil,
        confidence: Double
    ) -> EventEnvelope {
        var fields: [String: String] = [
            "ir.mode": mode,
            "protection.name": name,
            "protection.enabled": enabled,
            "remote.service": name,
            FieldTaxonomy.eventType: "ir.posture.remote_access",
        ]
        for (k, v) in extra { fields[k] = v }
        return postureEvent("ir.posture.remote_access", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "remote=\(name.lowercased())")],
            properties: fields,
            provenance: rawRef,
            confidence: confidence
        ))
    }

}

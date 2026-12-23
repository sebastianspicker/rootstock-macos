import Foundation
import RootstockBlueCore
import RootstockMacFacts

#if canImport(Darwin)
import Darwin
#endif
extension HostIRPosture {
    static func offlineSystemExtensions(root: ArtifactRoot) -> [EventEnvelope] {
        guard let marker = root.firstExisting(["Library/SystemExtensions", "Library/SystemExtensions/db.plist"]) else { return [] }
        let childEvents = systemExtensionChildEvents(marker: marker, root: root)
        return childEvents.isEmpty ? [systemExtensionMarkerEvent(marker)] : childEvents
    }

    private static func systemExtensionChildEvents(marker: URL, root: ArtifactRoot) -> [EventEnvelope] {
        let children = root.contentsOfDirectory(at: marker)
        return children.filter { !$0.lastPathComponent.hasPrefix(".") }.map(systemExtensionEvent)
    }

    private static func systemExtensionEvent(_ child: URL) -> EventEnvelope {
        let name = child.lastPathComponent
        let path = ArtifactRoot.pathKey(child)
        return postureEvent("ir.posture.system_extension", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "sysext=\(name)"), .file(path: path)],
            properties: ["ir.mode": "offline", "protection.name": "SystemExtension", "protection.enabled": "present", "sysext.name": name, "sysext.state": "present", "protection.marker_path": path, "protection.note": "Offline SystemExtensions path presence; team ID / activation unknown", FieldTaxonomy.filePath: path, FieldTaxonomy.eventType: "ir.posture.system_extension"],
            provenance: path,
            confidence: 0.65
        ))
    }

    private static func systemExtensionMarkerEvent(_ marker: URL) -> EventEnvelope {
        let path = ArtifactRoot.pathKey(marker)
        return postureEvent("ir.posture.system_extension", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "sysext=marker"), .file(path: path)],
            properties: ["ir.mode": "offline", "protection.name": "SystemExtension", "protection.enabled": "present", "sysext.name": "unknown", "sysext.state": "marker", "protection.marker_path": path, "protection.note": "SystemExtensions tree present offline", FieldTaxonomy.filePath: path, FieldTaxonomy.eventType: "ir.posture.system_extension"],
            provenance: path,
            confidence: 0.6
        ))
    }

    /// emit explicit `ard.all_local_users` when RemoteManagement plist sets ARD_AllLocalUsers.
    static func offlineARDMarkers(root: ArtifactRoot) -> [EventEnvelope] {
        guard let marker = root.firstExisting(["Library/Preferences/com.apple.RemoteManagement.plist", "Library/Preferences/com.apple.RemoteDesktop.plist", "Library/Preferences/ard_inventory.json"]),
              let values = ardMarkerValues(marker),
              values.allLocalUsers else { return [] }
        return [ardMarkerEvent(marker: marker, enabled: values.enabled)]
    }

    private static func ardMarkerValues(_ marker: URL) -> (allLocalUsers: Bool, enabled: Bool?)? {
        if marker.pathExtension == "json" {
            // A JSON marker is never re-read as a property list, so a bad file counts once.
            guard let json = ArtifactIO.jsonDict(contentsOf: marker) else { return nil }
            let allUsers = boolish(json["ARD_AllLocalUsers"]) ?? boolish(json["ard_all_local_users"]) ?? boolish(json["all_local_users"])
            return allUsers.map { ($0, boolish(json["enabled"]) ?? boolish(json["ard_enabled"])) }
        }
        guard let dictionary = ArtifactIO.plistDict(contentsOf: marker),
              let allUsers = boolish(dictionary["ARD_AllLocalUsers"]) else { return nil }
        return (allUsers, statedRemoteManagement(dictionary))
    }

    private static func ardMarkerEvent(marker: URL, enabled: Bool?) -> EventEnvelope {
        let state = enabled.map { $0 ? "true" : "false" } ?? "unknown"
        let path = ArtifactRoot.pathKey(marker)
        var fields: [String: String] = [
            "ir.mode": "offline",
            "protection.name": "RemoteManagement",
            "protection.enabled": state,
            "remote.service": "ard",
            "remote.enabled": state,
            "ard.enabled": state,
            "ard.all_local_users": "true",
            "protection.marker_path": path,
            "protection.source": marker.lastPathComponent,
            "protection.note": "Offline ARD_AllLocalUsers=true from Remote Management prefs",
            FieldTaxonomy.eventType: "ir.posture.remote_access",
        ]
        fields[FieldTaxonomy.remoteService] = "ard"
        fields[FieldTaxonomy.remoteEnabled] = state
        return postureEvent("ir.posture.remote_access", payload: EventEnvelope.Payload(entityRefs: [EntityID(kind: .host, value: "remote=ard|all_local_users")], properties: fields, provenance: path, confidence: 0.9))
    }

    static func offlineRemoteAccessSignals(root: ArtifactRoot) -> [EventEnvelope] {
        [
            remoteManagementMarkerEvent(root: root),
            remoteManagementFlagEvent(root: root),
            screenSharingMarkerEvent(root: root),
        ].compactMap { $0 }
    }

    private static func remoteManagementMarkerEvent(root: ArtifactRoot) -> EventEnvelope? {
        guard let marker = root.firstExisting(["Library/Preferences/com.apple.RemoteManagement.plist", "Library/Preferences/com.apple.RemoteDesktop.plist"]) else { return nil }
        let enabled = remoteManagementEnabled(marker)
        let path = ArtifactRoot.pathKey(marker)
        return remoteAccessEvent(name: "RemoteManagement", enabled: enabled, mode: "offline", extra: ["protection.marker_path": path, "protection.source": "com.apple.RemoteManagement.plist", "protection.note": "Offline Remote Management prefs present"], rawRef: path, confidence: enabled == "unknown" ? 0.55 : 0.8)
    }

    /// launchd keeps the Remote Management agent alive while this file exists, whatever it holds.
    private static func remoteManagementFlagEvent(root: ArtifactRoot) -> EventEnvelope? {
        guard let flag = root.firstExisting(["Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"]) else { return nil }
        let path = ArtifactRoot.pathKey(flag)
        return remoteAccessEvent(name: "RemoteManagement", enabled: "true", mode: "offline", extra: ["protection.marker_path": path, "protection.source": flag.lastPathComponent, "protection.note": "Remote Management flag file present"], rawRef: path, confidence: 0.9)
    }

    private static func remoteManagementEnabled(_ marker: URL) -> String {
        guard let dictionary = ArtifactIO.plistDict(contentsOf: marker),
              let enabled = statedRemoteManagement(dictionary) else { return "unknown" }
        return enabled ? "true" : "false"
    }

    private static func statedRemoteManagement(_ dictionary: [String: Any]) -> Bool? {
        ARDParser.enabledKeys.lazy.compactMap { boolish(dictionary[$0]) }.first
    }

    private static func screenSharingMarkerEvent(root: ArtifactRoot) -> EventEnvelope? {
        guard let marker = root.firstExisting(["Library/Preferences/com.apple.screensharing.plist", "Library/Preferences/com.apple.screensharing.allowlist.plist", "Library/Preferences/com.apple.screensharing.agent.launchd.plist"]) else { return nil }
        let path = ArtifactRoot.pathKey(marker)
        return remoteAccessEvent(name: "ScreenSharing", enabled: "present", mode: "offline", extra: ["protection.marker_path": path, "protection.source": marker.lastPathComponent, "protection.note": "Offline Screen Sharing prefs marker; live status unknown"], rawRef: path, confidence: 0.55)
    }

}

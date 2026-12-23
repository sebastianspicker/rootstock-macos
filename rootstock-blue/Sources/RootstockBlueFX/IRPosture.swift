import Foundation
import RootstockBlueCore
import RootstockMacFacts

#if canImport(Darwin)
import Darwin
#endif

/// Defensive host IR posture enumeration - sibling DNA from MacEnumKit
/// protections/host collectors, inverted to **defensive event emission**.
///
/// Live SIP/Gatekeeper/FileVault parsing uses `HostPostureProbes` (RootstockMacFacts).
/// Offline evidence-tree mode never requires live probes.
public enum HostIRPosture {
    /// Catalog of security products (path presence only - no process storm).
    public static let securityProductCatalog: [(name: String, path: String)] = [
        ("CrowdStrike Falcon", "/Library/CS/falconctl"),
        ("CrowdStrike Falcon", "/Applications/Falcon.app"),
        ("Santa", "/Applications/Santa.app"),
        ("Santa", "/usr/local/bin/santactl"),
        ("osquery", "/usr/local/bin/osqueryd"),
        ("osquery", "/opt/osquery/bin/osqueryd"),
        ("Microsoft Defender", "/Applications/Microsoft Defender.app"),
        ("Jamf Protect", "/Library/Application Support/JamfProtect"),
        ("Jamf", "/usr/local/bin/jamf"),
        ("Elastic Endpoint", "/Library/Elastic/Endpoint"),
        ("LuLu", "/Applications/LuLu.app"),
        ("Little Snitch", "/Applications/Little Snitch.app"),
        ("Carbon Black", "/Applications/VMware Carbon Black Cloud.app"),
        ("SentinelOne", "/Library/Sentinel/sentinel-agent.bundle"),
    ]

    /// Enumerate posture from an offline artifact tree (fixture / image root).
    public static func enumerateOffline(source: ImageSource) throws -> [EventEnvelope] {
        try source.validate()
        let root = ArtifactRoot(source: source)
        var events = offlineHostIdentityEvents(root: root)
        events.append(contentsOf: offlineSecurityProductEvents(root: root))
        events.append(contentsOf: offlineArtifactPostureEvents(root: root))
        events.append(contentsOf: offlinePreferencePostureEvents(root: root))
        if events.isEmpty {
            events.append(offlineEmptyScanEvent())
        }
        return root.inEvidence(events)
    }

    private static func offlineHostIdentityEvents(root: ArtifactRoot) -> [EventEnvelope] {
        guard let systemVersionURL = root.firstExisting(["System/Library/CoreServices/SystemVersion.plist"]),
              let dictionary = ArtifactIO.plistDict(contentsOf: systemVersionURL) else { return [] }
        let version = (dictionary["ProductVersion"] as? String) ?? ""
        let build = (dictionary["ProductBuildVersion"] as? String) ?? ""
        let product = (dictionary["ProductName"] as? String) ?? "macOS"
        return [postureEvent("ir.posture.host", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "os=\(product)|\(version)|\(build)")],
            properties: [
                "ir.mode": "offline",
                "host.product_name": product,
                "host.os_version": version,
                "host.os_build": build,
                FieldTaxonomy.eventType: "ir.posture.host",
            ],
            provenance: ArtifactRoot.pathKey(systemVersionURL),
            confidence: 0.98
        ))]
    }

    private static func offlineSecurityProductEvents(root: ArtifactRoot) -> [EventEnvelope] {
        var seenProducts = Set<String>()
        return securityProductCatalog.compactMap { name, absolutePath in
            let relativePath = absolutePath.hasPrefix("/") ? String(absolutePath.dropFirst()) : absolutePath
            guard let candidate = root.firstExisting([relativePath]),
                  seenProducts.insert(name).inserted else { return nil }
            return securityProductEvent(name: name, path: candidate.path, mode: "offline")
        }
    }

    private static func offlineArtifactPostureEvents(root: ArtifactRoot) -> [EventEnvelope] {
        let files = [
            offlineFileVaultMarkers(root: root),
            offlineFirewallALF(root: root),
            offlineXProtectMRT(root: root),
            offlineFDAHint(root: root),
            offlineSystemExtensions(root: root),
            offlineRemoteAccessSignals(root: root),
            offlineGatekeeperAssessments(root: root),
            offlineAccountAndLoginwindow(root: root),
            offlineFileSharingMarkers(root: root),
            offlineSoftwareUpdateMarkers(root: root),
            offlineLockdownModeMarkers(root: root),
            offlineARDMarkers(root: root),
        ].flatMap { $0 }
        return reconciled(prepared: offlineSecurityPostureJSON(root: root), files: files)
    }

    /// security_posture.json is a prepared input, not a macOS file: where a macOS file states
    /// the same control, the file wins and a different prepared value is kept as a conflict.
    private static func reconciled(prepared: [EventEnvelope], files: [EventEnvelope]) -> [EventEnvelope] {
        var superseded = Set<Int>()
        let checked = files.map { event -> EventEnvelope in
            guard let value = statedValue(event), let name = event.fields["protection.name"], isMacOSFile(event) else { return event }
            let same = prepared.indices.filter { prepared[$0].fields["protection.name"] == name && statedValue(prepared[$0]) != nil }
            superseded.formUnion(same)
            let stated = Set(files.filter { $0.fields["protection.name"] == name }.flatMap(\.fields.keys))
            return checkedAgainst(same.map { prepared[$0] }, event: event, name: name, value: value, statedByFiles: stated)
        }
        return prepared.enumerated().filter { !superseded.contains($0.offset) }.map(\.element) + checked
    }

    /// A prepared value that agrees adds what no file states; one that differs is a conflict.
    private static func checkedAgainst(_ prepared: [EventEnvelope], event: EventEnvelope, name: String, value: String, statedByFiles: Set<String>) -> EventEnvelope {
        var event = event
        let ownOnly: Set<String> = ["protection.source", "protection.note", FieldTaxonomy.protectionSourceNote]
        for other in prepared {
            if statedValue(other) == value {
                let added = other.fields.filter { !statedByFiles.contains($0.key) && !ownOnly.contains($0.key) }
                event.fields.merge(added) { own, _ in own }
            } else {
                event.fields[FieldTaxonomy.protectionConflict] = "\(name): macOS file says \(value), security_posture.json says \(statedValue(other) ?? "")"
            }
            if let note = userConflict(file: event, prepared: other) { event.fields[FieldTaxonomy.protectionConflict] = note }
        }
        return event
    }

    private static func userConflict(file: EventEnvelope, prepared: EventEnvelope) -> String? {
        let key = FieldTaxonomy.accountAutoLogin
        guard let user = file.fields[key], let other = prepared.fields[key], user != other else { return nil }
        return "AutoLogin user: macOS file says \(user), security_posture.json says \(other)"
    }

    /// `ard_inventory.json` is an inventory export, not a file of macOS.
    private static func isMacOSFile(_ event: EventEnvelope) -> Bool {
        event.fields["protection.source"] != "ard_inventory.json"
    }

    /// The value an event states for its control; a marker or an unknown state states none.
    private static func statedValue(_ event: EventEnvelope) -> String? {
        if let catalog = event.fields["su.catalog_url"] { return catalog }
        return event.fields["protection.enabled"].flatMap { ["true", "false"].contains($0) ? $0 : nil }
    }

    private static func offlinePreferencePostureEvents(root: ArtifactRoot) -> [EventEnvelope] {
        guard root.exists("Library/Preferences/com.apple.security.plist") || root.exists("Library/Preferences/com.apple.systempolicy.plist") else { return [] }
        return [postureEvent("ir.posture.protection", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "protections=prefs_present")],
            properties: [
                "ir.mode": "offline",
                "protection.name": "Gatekeeper",
                "protection.enabled": "unknown",
                "protection.gatekeeper_prefs": "present",
                "protection.note": "Offline prefs marker only; live csrutil/spctl not run",
                FieldTaxonomy.eventType: "ir.posture.protection",
            ],
            confidence: 0.6
        ))]
    }

    private static func offlineEmptyScanEvent() -> EventEnvelope {
        postureEvent("ir.posture.scan", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "scan=offline")],
            properties: [
                "ir.mode": "offline",
                "ir.products_found": "0",
                "ir.note": "No SystemVersion or known security products under artifact root",
                FieldTaxonomy.eventType: "ir.posture.scan",
            ],
            confidence: 0.7
        ))
    }

    /// A live probe happens now; a record in evidence carries its own time or none.
    static func postureEvent(_ kind: String, at recordTime: Any? = nil, payload: EventEnvelope.Payload) -> EventEnvelope {
        let time = payload.properties["ir.mode"] == "live" ? Date() : (parseDate(recordTime) ?? Date(timeIntervalSince1970: 0))
        return parsedEvent(
            identity: EventEnvelope.Identity(kind: kind, label: "IRPOSTURE"),
            capture: EventEnvelope.Capture(source: .collect, eventTime: time, collectedAt: Date()),
            payload: payload
        )
    }

    /// Live host posture (ProcessInfo + path catalog). Optional allowlisted status probes.
    /// Does not enable AUTH/block. Honest about probe failures.
    public static func enumerateLive(runStatusProbes: Bool = true) -> [EventEnvelope] {
        var events = [liveHostEvent()]
        events.append(contentsOf: liveSecurityProductEvents())
        if runStatusProbes {
            events.append(contentsOf: protectionProbeEvents())
        }
        return events
    }

    private static func liveHostEvent() -> EventEnvelope {
        let info = ProcessInfo.processInfo
        let os = info.operatingSystemVersion
        let osVersion = "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"
        let hostname = info.hostName
        let username = NSUserName()
        let architecture = liveArchitecture()
        return postureEvent("ir.posture.host", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "name=\(hostname)"), .user(name: username)],
            properties: [
                "ir.mode": "live",
                "host.hostname": hostname,
                "host.os_version": osVersion,
                "host.arch": architecture,
                "host.username": username,
                "host.uptime_seconds": String(Int(info.systemUptime)),
                FieldTaxonomy.userName: username,
                FieldTaxonomy.eventType: "ir.posture.host",
            ],
            confidence: 0.99
        ))
    }

    private static func liveArchitecture() -> String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "unknown"
        #endif
    }

    private static func liveSecurityProductEvents() -> [EventEnvelope] {
        var seenProducts = Set<String>()
        return securityProductCatalog.compactMap { name, path in
            guard FileManager.default.fileExists(atPath: path), seenProducts.insert(name).inserted else { return nil }
            return securityProductEvent(name: name, path: path, mode: "live")
        }
    }

    /// Emit posture events through an application-provided sink.
    @discardableResult
    public static func write(
        _ events: [EventEnvelope],
        into sink: any EventSink,
        mode: String
    ) throws -> Int {
        try sink.append(
            events,
            custody: EventCustodyNote(
                action: "ir_posture",
                detail: "IR posture (\(mode)) wrote \(events.count) events plugins=IRPOSTURE"
            )
        )
        return events.count
    }

    // MARK: - Offline protection helpers

}

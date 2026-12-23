import Foundation
import RootstockBlueCore
import RootstockMacFacts

#if canImport(Darwin)
import Darwin
#endif
extension HostIRPosture {
    static func offlineFileVaultMarkers(root: ArtifactRoot) -> [EventEnvelope] {
        let markers = [
            "var/db/volinfo.database",
            "Library/Preferences/com.apple.FileVault.plist",
            "var/db/FileVault",
        ]
        guard let hit = root.firstExisting(markers) else { return [] }
        return [
            protectionEvent(
                name: "FileVault",
                enabled: "unknown",
                mode: "offline",
                extra: [
                    "protection.marker_path": ArtifactRoot.pathKey(hit),
                    "protection.note": "FileVault marker present offline; status unknown without fdesetup",
                ],
                rawRef: ArtifactRoot.pathKey(hit),
                confidence: 0.55
            ),
        ]
    }

    static func offlineFirewallALF(root: ArtifactRoot) -> [EventEnvelope] {
        guard let url = root.firstExisting(["Library/Preferences/com.apple.alf.plist"]),
              let dict = ArtifactIO.plistDict(contentsOf: url)
        else { return [] }

        let globalState: Int
        if let i = dict["globalstate"] as? Int {
            globalState = i
        } else if let n = dict["globalstate"] as? NSNumber {
            globalState = n.intValue
        } else {
            globalState = -1
        }
        // ALF: 0 = off, 1 = on for specific, 2 = on for essential
        let enabled: String
        if globalState == 0 { enabled = "false" }
        else if globalState > 0 { enabled = "true" }
        else { enabled = "unknown" }

        return [
            protectionEvent(
                name: "Firewall",
                enabled: enabled,
                mode: "offline",
                extra: [
                    "protection.alf_globalstate": String(globalState),
                    "protection.source": "com.apple.alf.plist",
                    "protection.note": "Application Layer Firewall globalstate from offline plist",
                ],
                rawRef: ArtifactRoot.pathKey(url),
                confidence: enabled == "unknown" ? 0.5 : 0.9
            ),
        ]
    }

    static func offlineXProtectMRT(root: ArtifactRoot) -> [EventEnvelope] {
        return [
            offlineSecurityToolEvent(root: root, name: "XProtect", entity: "xprotect", paths: ["Library/Apple/System/Library/CoreServices/XProtect.bundle", "System/Library/CoreServices/XProtect.bundle"]),
            offlineSecurityToolEvent(root: root, name: "MRT", entity: "mrt", paths: ["Library/Apple/System/Library/CoreServices/MRT.app", "System/Library/CoreServices/MRT.app"]),
        ].compactMap { $0 }
    }

    private static func offlineSecurityToolEvent(root: ArtifactRoot, name: String, entity: String, paths: [String]) -> EventEnvelope? {
        guard let marker = root.firstExisting(paths) else { return nil }
        let path = ArtifactRoot.pathKey(marker)
        return postureEvent("ir.posture.protection", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "protection=\(entity)"), .file(path: path)],
            properties: ["ir.mode": "offline", "protection.name": name, "protection.enabled": "present", "protection.marker_path": path, FieldTaxonomy.filePath: path, FieldTaxonomy.eventType: "ir.posture.protection"],
            provenance: path,
            confidence: 0.7
        ))
    }

    /// TCC.db of the system and of every user.
    static func offlineFDAHint(root: ArtifactRoot) -> [EventEnvelope] {
        let database = "Library/Application Support/com.apple.TCC/TCC.db"
        let homes = root.contentsOfDirectory("Users").map { "Users/\($0.lastPathComponent)/\(database)" }.sorted()
        return ([database] + homes).compactMap { root.firstExisting([$0]) }.map { fdaHintEvent($0, user: root.user(of: $0)) }
    }

    private static func fdaHintEvent(_ database: URL, user: String?) -> EventEnvelope {
        let path = ArtifactRoot.pathKey(database)
        var fields = [
            "ir.mode": "offline",
            "protection.name": "FDA",
            "protection.fda_offline_note": "Offline TCC.db present under artifact tree; FDA grants require live TCC/Full Disk Access check",
            "protection.tcc_path": path,
            FieldTaxonomy.filePath: path,
            FieldTaxonomy.eventType: "ir.posture.fda_hint",
        ]
        if let user { fields[FieldTaxonomy.userName] = user }
        return postureEvent("ir.posture.fda_hint", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "protection=fda"), .file(path: path)],
            properties: fields,
            provenance: path,
            confidence: 0.7
        ))
    }

    // MARK: - Private

    static func securityProductEvent(name: String, path: String, mode: String) -> EventEnvelope {
        postureEvent("ir.posture.security_product", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "security=\(name)"), .file(path: path)],
            properties: [
                "ir.mode": mode,
                "security.product": name,
                "security.path": path,
                FieldTaxonomy.filePath: path,
                FieldTaxonomy.eventType: "ir.posture.security_product",
            ],
            provenance: path,
            confidence: 0.95
        ))
    }

    static func protectionEvent(
        name: String,
        enabled: String,
        mode: String,
        extra: [String: String] = [:],
        rawRef: String? = nil,
        confidence: Double = 0.9
    ) -> EventEnvelope {
        var fields: [String: String] = [
            "ir.mode": mode,
            "protection.name": name,
            "protection.enabled": enabled,
            FieldTaxonomy.eventType: "ir.posture.protection",
        ]
        for (k, v) in extra { fields[k] = v }
        return postureEvent("ir.posture.protection", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: "protection=\(name.lowercased())")],
            properties: fields,
            provenance: rawRef,
            confidence: confidence
        ))
    }

    static func protectionProbeEvents() -> [EventEnvelope] {
        [
            fileVaultProbeEvent(),
            firewallProbeEvent(),
            sipProbeEvent(),
            gatekeeperProbeEvent(),
        ].compactMap { $0 } + systemExtensionProbeEvents()
    }

    private static func fileVaultProbeEvent() -> EventEnvelope? {
        guard let raw = runProbe(path: HostPostureProbes.fdesetupPath, args: ["status"]) else { return nil }
        let enabled = HostPostureProbes.enabledLabel(HostPostureProbes.parseFileVaultOutput(raw))
        return parsedProbeEvent(name: "FileVault", enabled: enabled, raw: raw)
    }

    private static func sipProbeEvent() -> EventEnvelope? {
        guard let raw = runProbe(path: HostPostureProbes.csrutilPath, args: ["status"]) else { return nil }
        let enabled = HostPostureProbes.enabledLabel(HostPostureProbes.parseSIPOutput(raw))
        return parsedProbeEvent(name: "SIP", enabled: enabled, raw: raw)
    }

    private static func gatekeeperProbeEvent() -> EventEnvelope? {
        guard let raw = runProbe(path: HostPostureProbes.spctlPath, args: ["--status"]) else { return nil }
        let enabled = HostPostureProbes.enabledLabel(HostPostureProbes.parseGatekeeperOutput(raw))
        return parsedProbeEvent(name: "Gatekeeper", enabled: enabled, raw: raw)
    }

    private static func parsedProbeEvent(name: String, enabled: String, raw: String) -> EventEnvelope {
        protectionEvent(name: name, enabled: enabled, mode: "live", extra: ["protection.raw": String(raw.prefix(200)), "protection.parser": "HostPostureProbes"], confidence: enabled == "unknown" ? 0.5 : 0.9)
    }

    private static func firewallProbeEvent() -> EventEnvelope? {
        guard let raw = runProbe(path: "/usr/libexec/ApplicationFirewall/socketfilterfw", args: ["--getglobalstate"]) else { return nil }
        let enabled = firewallProbeState(raw)
        return protectionEvent(name: "Firewall", enabled: enabled, mode: "live", extra: ["protection.raw": String(raw.prefix(200))], confidence: enabled == "unknown" ? 0.5 : 0.9)
    }

    private static func firewallProbeState(_ raw: String) -> String {
        let value = raw.lowercased()
        if value.contains("enabled") && !value.contains("disabled") { return "true" }
        if value.contains("disabled") { return "false" }
        return "unknown"
    }

    private static func systemExtensionProbeEvents() -> [EventEnvelope] {
        guard let raw = runProbe(path: "/usr/bin/systemextensionsctl", args: ["list"]) else { return [] }
        return systemExtensionEvents(listing: raw)
    }

    private static let listedExtensionCap = 20

    /// The output of `systemextensionsctl list`. A listing that does not add up also yields
    /// an `unknown` event, so that unread rows are never taken for no extensions.
    static func systemExtensionEvents(listing raw: String) -> [EventEnvelope] {
        let lines = raw.split(whereSeparator: \.isNewline).map(String.init)
        let rows = lines.compactMap(SystemExtensionRow.init(line:))
        let stated = lines.compactMap(statedExtensionCount).first
        if stated == 0, rows.isEmpty { return [systemExtensionListingEvent(state: "none", enabled: "none", raw: raw)] }
        let kept = rows.prefix(listedExtensionCap).enumerated().map { systemExtensionRowEvent($0.element, index: $0.offset) }
        // An extension listed under two categories may be counted once.
        let different = Set(rows.map(\.identity)).count
        guard ![rows.count, different].contains(stated) || rows.count > listedExtensionCap else { return kept }
        let note = rows.count > listedExtensionCap
            ? "first \(listedExtensionCap) of \(rows.count) extensions kept"
            : "listing not understood: \(rows.count) row(s) read, \(stated.map(String.init) ?? "unknown") stated"
        ArtifactIO.failures.record("systemextensionsctl list: \(note)")
        return kept + [systemExtensionListingEvent(state: "unknown", enabled: "unknown", raw: raw)]
    }

    private static func statedExtensionCount(_ line: String) -> Int? {
        let words = line.split(separator: " ")
        return words.count == 2 && words[1] == "extension(s)" ? Int(words[0]) : nil
    }

    /// Tab-separated columns: enabled, active, team ID, "bundle (version)", name, [state].
    private struct SystemExtensionRow {
        let teamID: String
        let bundleID: String
        let name: String
        let state: String
        let identity: String
        /// `systemextensionsctl` prints `plat` as the team of Apple's platform binaries.
        let isPlatformBinary: Bool
        let line: String

        init?(line: String) {
            let columns = line.split(separator: "\t", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            guard columns.count == 6, columns.prefix(2).allSatisfy({ $0 == "*" || $0.isEmpty }),
                  columns[5].hasPrefix("["), columns[5].hasSuffix("]"),
                  let bundle = columns[3].split(separator: " ").first else { return nil }
            // "-" stands for no team ID.
            teamID = ["-", "plat"].contains(columns[2]) ? "" : columns[2]
            isPlatformBinary = columns[2] == "plat"
            identity = [columns[2], columns[3]].joined(separator: " ")
            bundleID = String(bundle)
            name = columns[4]
            state = String(columns[5].dropFirst().dropLast())
            self.line = line
        }
    }

    private static func systemExtensionRowEvent(_ row: SystemExtensionRow, index: Int) -> EventEnvelope {
        var properties = [
            "protection.enabled": "present", "sysext.name": row.name, "sysext.state": row.state, "sysext.team_id": row.teamID,
            FieldTaxonomy.extensionBundleID: row.bundleID, FieldTaxonomy.extensionTeamID: row.teamID, FieldTaxonomy.extensionState: row.state,
            "protection.raw": String(row.line.prefix(200)),
        ]
        if row.isPlatformBinary { properties[FieldTaxonomy.extensionPlatformBinary] = "true" }
        return systemExtensionLiveEvent("sysext=\(index)", properties: properties, confidence: 0.85)
    }

    private static func systemExtensionListingEvent(state: String, enabled: String, raw: String) -> EventEnvelope {
        systemExtensionLiveEvent("sysext=\(state)", properties: [
            "protection.enabled": enabled, "sysext.name": state, "sysext.state": state, "protection.raw": String(raw.prefix(200)),
        ], confidence: enabled == "unknown" ? 0.5 : 0.7)
    }

    private static func systemExtensionLiveEvent(_ entity: String, properties: [String: String], confidence: Double) -> EventEnvelope {
        let common = ["ir.mode": "live", "protection.name": "SystemExtension", FieldTaxonomy.eventType: "ir.posture.system_extension"]
        return postureEvent("ir.posture.system_extension", payload: EventEnvelope.Payload(
            entityRefs: [EntityID(kind: .host, value: entity)],
            properties: properties.merging(common) { own, _ in own },
            confidence: confidence
        ))
    }

    private final class ProbeOutput: @unchecked Sendable {
        var data = Data()
    }

    static func runProbe(path: String, args: [String]) -> String? {
        guard FileManager.default.isExecutableFile(atPath: path) else { return nil }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
        } catch {
            ArtifactIO.failures.record("\(path): probe failed to start: \(error.localizedDescription)")
            return nil
        }
        // Drain while waiting: a child writing more than the pipe buffer would otherwise block forever.
        // On its own thread, because a busy shared queue can start the reader too late.
        let output = ProbeOutput()
        let drained = DispatchGroup()
        drained.enter()
        Thread.detachNewThread {
            output.data = pipe.fileHandleForReading.readDataToEndOfFile()
            drained.leave()
        }
        // Bound wait - do not hang IR path
        let deadline = Date().addingTimeInterval(3)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            proc.terminate()
            ArtifactIO.failures.record("\(path): probe timed out after 3s; posture not reported")
            return nil
        }
        // A grandchild can keep the pipe open past exit; do not wait on it indefinitely.
        guard drained.wait(timeout: .now() + 1) == .success else {
            ArtifactIO.failures.record("\(path): probe output still open after exit; posture not reported")
            return nil
        }
        let data = output.data
        return String(data: data, encoding: .utf8)
    }

}

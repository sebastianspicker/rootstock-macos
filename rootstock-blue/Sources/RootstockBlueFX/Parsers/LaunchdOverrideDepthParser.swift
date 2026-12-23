import Foundation
import RootstockBlueCore

/// Launchd override depth markers (red↔blue pair).
///
/// Distinct from LAUNCHDOVERRIDES stock parser: focuses on **security-product disable depth**.
/// Honesty: never disables jobs or writes overrides.
public struct LaunchdOverrideDepthParser: ArtifactParser {
    public let manifest = PluginManifest(id: "LAUNCHDOVERRIDEDEPTH")

    public init() {}

    private static let exportPaths = [
        "Library/Preferences/launchd_override_depth.json",
        "Library/Logs/launchd_override_depth.jsonl",
        "private/var/db/com.apple.xpc.launchd/disabled_inventory.json"
    ]

    private static let exportNames: Set<String> = [
        "launchd_override_depth.json",
        "launchd_override_depth.jsonl",
        "disabled_inventory.json"
    ]

    public func parse(source: ImageSource) throws -> [EventEnvelope] {
        let root = ArtifactRoot(source: source)
        return root.artifacts(at: Self.exportPaths, named: Self.exportNames).flatMap { url in
            ArtifactIO.exportEntries(contentsOf: url, nestedKeys: ["items", "overrides", "entries", "disabled"], identityKeys: ["label", "override_path", "path", "security_product"])
                .compactMap { makeEvent(from: $0, sourceURL: url, root: root) }
        }
    }

    private func makeEvent(from item: [String: Any], sourceURL: URL, root: ArtifactRoot) -> EventEnvelope? {
        guard let details = overrideDetails(from: item) else { return nil }
        let fields = overrideFields(item: item, details: details, sourceURL: sourceURL, root: root)
        return overrideEnvelope(item: item, sourceURL: sourceURL, details: details, fields: fields)
    }

    private struct OverrideDetails {
        let label: String
        let path: String
        let securityHint: Bool
        let risk: [String]
    }

    private func overrideDetails(from item: [String: Any]) -> OverrideDetails? {
        let label = stringish(item["label"]) ?? stringish(item["job_label"]) ?? stringish(item["security_product"]) ?? ""
        let path = stringish(item["override_path"]) ?? stringish(item["path"]) ?? ""
        guard !label.isEmpty || !path.isEmpty else { return nil }
        let securityHint = isSecurityProduct(item: item, label: label)
        return OverrideDetails(label: label, path: path, securityHint: securityHint, risk: overrideRisk(item: item, path: path, securityHint: securityHint))
    }

    private func isSecurityProduct(item: [String: Any], label: String) -> Bool {
        boolish(item["security_product_hint"]) == true || ["santa", "falcon", "osquery", "wdav", "jamf"].contains { label.localizedCaseInsensitiveContains($0) }
    }

    private func overrideRisk(item: [String: Any], path: String, securityHint: Bool) -> [String] {
        var risk = (stringish(item["risk_tags"]) ?? "").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        if securityHint { appendRisk("security_product_disabled", to: &risk) }
        if boolish(item["override_surface"]) == true || !path.isEmpty { appendRisk("override_depth", to: &risk) }
        return risk
    }

    private func appendRisk(_ tag: String, to risk: inout [String]) {
        if !risk.contains(tag) { risk.append(tag) }
    }

    private func overrideFields(item: [String: Any], details: OverrideDetails, sourceURL: URL, root: ArtifactRoot) -> [String: String] {
        let user = stringish(item["user"]) ?? inferUser(from: details.path) ?? root.user(of: sourceURL) ?? ""
        var fields = ["launchd_depth.label": details.label, "launchd_depth.override_path": details.path, "launchd_depth.security_product_hint": details.securityHint ? "true" : "false", "launchd_depth.notes": stringish(item["notes"]) ?? "Launchd override depth marker - never disables jobs", FieldTaxonomy.eventType: "launchd.override_depth", FieldTaxonomy.userName: user]
        if !details.risk.isEmpty { fields["launchd_depth.risk_tags"] = details.risk.joined(separator: ",") }
        return fields
    }

    private func overrideEnvelope(item: [String: Any], sourceURL: URL, details: OverrideDetails, fields: [String: String]) -> EventEnvelope {
        recordEvent(at: firstDate(item["timestamp"], item["seen_at"])) { time in parsedEvent(identity: EventEnvelope.Identity(kind: "launchd.override_depth", label: "LAUNCHDOVERRIDEDEPTH"), capture: EventEnvelope.Capture(source: .parser, eventTime: time, collectedAt: Date()), payload: EventEnvelope.Payload(entityRefs: [EntityID(kind: .persistence, value: "launchd_depth|\(details.label.isEmpty ? details.path : details.label)")], properties: fields, provenance: ArtifactRoot.pathKey(sourceURL), confidence: 0.9)) }
    }
}

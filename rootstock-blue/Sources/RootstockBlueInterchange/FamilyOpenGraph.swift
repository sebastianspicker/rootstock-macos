import Foundation
import RootstockBlueCore

/// Collects the latest state of every (host, node) pair, then emits each node once and one
/// relationship per host.
struct FamilyOpenGraph {
    private struct Link: Hashable {
        let host: String
        let node: String
    }

    private struct State {
        let time: Date
        /// A known state replaces an unknown one whatever its time.
        let rank: Int
        let edgeType: String
        /// Nil when the newest state is not exported, for example a hardening check that passed.
        let node: [String: String]?
    }

    private static let severityRank = ["info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5]

    private let fallbackHost: String
    private let caseName: String
    private var hostsByScan: [String: String] = [:]
    /// The values each run states per user, by scan, protection and collection time.
    private var userValues: [String: Set<String>] = [:]
    private var hosts: [String]
    private var links: [Link] = []
    private var states: [Link: State] = [:]

    init(fallbackHost: String, caseName: String, events: [EventEnvelope]) {
        self.fallbackHost = Self.hostKey(fallbackHost)
        self.caseName = caseName
        hosts = [self.fallbackHost]
        for event in events where event.eventType == EventVocabulary.collectorScanMeta {
            guard let scan = event.fields["collector.scan_id"] else { continue }
            // A scan without a host name is still its own machine, never another scan's.
            let name = event.fields["collector.hostname"] ?? ""
            let host = Self.hostKey(name.isEmpty ? scan : name)
            hostsByScan[scan] = host
            if !hosts.contains(host) { hosts.append(host) }
        }
        for event in events where event.eventType == EventVocabulary.postureProtection {
            guard event.fields[FieldTaxonomy.userName] != nil else { continue }
            userValues[Self.runKey(event), default: []].insert(event.fields["protection.enabled"] ?? "unknown")
        }
    }

    /// The events of one run share their collection time.
    private static func runKey(_ event: EventEnvelope) -> String {
        [event.fields["collector.scan_id"] ?? "", event.fields["protection.name"] ?? "", String(event.collectedAt.timeIntervalSince1970)].joined(separator: "\u{1F}")
    }

    /// Two Unicode spellings compare equal in Swift but hash to different IDs, so one form is used.
    private static func hostKey(_ name: String) -> String {
        name.precomposedStringWithCanonicalMapping
    }

    mutating func append(_ event: EventEnvelope) {
        if event.eventType == EventVocabulary.postureProtection {
            appendProtection(event)
        } else if EventVocabulary.isPersistence(event.eventType) || event.sourcePlugin == "AUTOSTART" {
            appendLaunchItem(event)
        } else if event.eventType.hasPrefix("harden.") {
            appendHardening(event)
        } else if event.eventType == EventVocabulary.importedFinding || event.fields["finding.id"] != nil {
            appendFinding(event)
        }
    }

    private mutating func appendProtection(_ event: EventEnvelope) {
        let name = event.fields["protection.name"] ?? "Protection"
        // Users of one run who differ make the host's value "mixed", whatever their order.
        let users = event.fields[FieldTaxonomy.userName] == nil ? [] : userValues[Self.runKey(event)] ?? []
        let enabled = users.count > 1 ? "mixed" : event.fields["protection.enabled"] ?? "unknown"
        // An event without a time of its own is as new as its collection.
        let time = event.fields["timestamp_missing"] == "true" ? event.collectedAt : event.eventTime
        // "present" only says that a marker exists, which is less than a state.
        let rank = enabled == "unknown" ? 0 : (enabled == "present" ? 1 : 2)
        let id = FamilyOpenExporter.nodeID(type: "Protection", rawKey: name.lowercased())
        let node = ["id": id, "type": "Protection", "name": name, "enabled": enabled]
        record(event, id: id, state: State(time: time, rank: rank, edgeType: "HAS_PROTECTION", node: node))
    }

    private mutating func appendLaunchItem(_ event: EventEnvelope) {
        // `rawRef` is a path on the analyst's disk and stays in the case.
        let label = event.fields[FieldTaxonomy.persistenceLabel] ?? ""
        let path = event.fields[FieldTaxonomy.persistencePath] ?? ""
        let program = event.fields[FieldTaxonomy.persistenceProgram] ?? event.fields[FieldTaxonomy.processPath] ?? ""
        let identity = [label, path, program]
        let key = identity.allSatisfy(\.isEmpty) ? event.id.uuidString : identity.joined(separator: "\u{1F}")
        let id = FamilyOpenExporter.nodeID(type: "LaunchItem", rawKey: key)
        let name = nonEmpty(label) ?? nonEmpty((path as NSString).lastPathComponent)
            ?? nonEmpty((program as NSString).lastPathComponent) ?? "Launch item"
        let node = ["id": id, "type": "LaunchItem", "name": name, "label": name, "path": path, "program": program]
        record(event, id: id, state: State(time: event.eventTime, rank: 0, edgeType: "HAS_LAUNCH_ITEM", node: node))
    }

    private mutating func appendHardening(_ event: EventEnvelope) {
        let status = event.fields[FieldTaxonomy.hardenStatus] ?? "unknown"
        let control = nonEmpty(event.fields[FieldTaxonomy.hardenControl]) ?? event.id.uuidString
        let exported = status == "fail" || status == "warn"
        appendFinding(
            event,
            findingID: control,
            values: (
                event.fields["harden.title"] ?? control,
                event.fields[FieldTaxonomy.hardenSeverity] ?? "info",
                "misconfig"
            ),
            rank: status == "unknown" ? 0 : 1,
            exported: exported
        )
    }

    private mutating func appendFinding(_ event: EventEnvelope) {
        let findingID = nonEmpty(event.fields["finding.id"]) ?? event.id.uuidString
        appendFinding(
            event,
            findingID: findingID,
            values: (
                event.fields["finding.title"] ?? findingID,
                event.fields["finding.severity"] ?? "info",
                event.fields["finding.category"] ?? "other"
            ),
            rank: 0,
            exported: true
        )
    }

    private mutating func appendFinding(
        _ event: EventEnvelope,
        findingID: String,
        values: (name: String, severity: String, category: String),
        rank: Int,
        exported: Bool
    ) {
        let id = FamilyOpenExporter.nodeID(type: "Finding", rawKey: findingID)
        let node = [
            "id": id, "type": "Finding", "name": values.name, "finding_id": findingID,
            "severity": values.severity, "category": values.category,
        ]
        let state = State(time: event.eventTime, rank: rank, edgeType: "HAS_FINDING", node: exported ? node : nil)
        record(event, id: id, state: state)
    }

    private mutating func record(_ event: EventEnvelope, id: String, state: State) {
        let host = event.fields["collector.scan_id"].flatMap { hostsByScan[$0] } ?? fallbackHost
        let link = Link(host: host, node: id)
        guard let current = states[link] else {
            links.append(link)
            states[link] = state
            return
        }
        if (state.rank, state.time) >= (current.rank, current.time) { states[link] = state }
    }

    private func nonEmpty(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value
    }

    func export(scopeName: String, scanProfile: String, generatedAt: Date) -> [String: Any] {
        var nodes: [[String: String]] = []
        var indices: [String: Int] = [:]
        var edges: [[String: String]] = []
        for link in links {
            guard let state = states[link], let node = state.node else { continue }
            if let index = indices[link.node] {
                Self.merge(node, into: &nodes[index])
            } else {
                indices[link.node] = nodes.count
                nodes.append(node)
            }
            edges.append(Self.edge(from: link.host, to: node, type: state.edgeType))
        }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return ["schema_version": FamilyOpenExporter.schemaVersion, "source": FamilyOpenExporter.source, "generated_at": formatter.string(from: generatedAt), "scope_name": scopeName, "scan_profile": scanProfile, "node_types": FamilyOpenExporter.nodeTypes, "edge_types": Array(Set(edges.compactMap { $0["type"] })).sorted(), "edge_vocabulary": FamilyOpenExporter.edgeVocabulary, "nodes": hostNodes() + nodes, "edges": edges]
    }

    private func hostNodes() -> [[String: String]] {
        // The case name only stands in for a host; drop it when nothing belongs to it.
        let unused = hosts.count > 1 && fallbackHost == Self.hostKey(caseName) && !links.contains { $0.host == fallbackHost }
        return hosts.dropFirst(unused ? 1 : 0).map { host in
            ["id": FamilyOpenExporter.nodeID(type: "Host", rawKey: host), "type": "Host", "name": host, "hostname": host, "case_name": caseName]
        }
    }

    /// The relationship keeps what this host reported; a shared node cannot.
    private static func edge(from host: String, to node: [String: String], type: String) -> [String: String] {
        var edge = ["from": FamilyOpenExporter.nodeID(type: "Host", rawKey: host), "to": node["id"] ?? "", "type": type]
        edge["enabled"] = node["enabled"]
        edge["severity"] = node["severity"]
        return edge
    }

    private static func merge(_ other: [String: String], into node: inout [String: String]) {
        if let enabled = other["enabled"], enabled != node["enabled"] {
            node["enabled"] = "mixed"
        }
        if let severity = other["severity"],
           severityRank[severity, default: 0] > severityRank[node["severity"] ?? "", default: 0] {
            node["severity"] = severity
        }
    }
}

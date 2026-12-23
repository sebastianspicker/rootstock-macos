import Foundation
import RootstockCore

/// Offline project directory writer.
public struct ProjectBundle: Sendable {
    public var directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    public func prepare() throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    public func findings() throws -> [Finding] {
        let url = directory.appendingPathComponent("findings.jsonl")
        guard let text = String(data: try Data(contentsOf: url), encoding: .utf8) else {
            throw RootstockError.io("\(url.path) is not UTF-8 text")
        }
        return try text.split(separator: "\n").map { try Self.decoder.decode(Finding.self, from: Data($0.utf8)) }
    }

    /// The collected state, or nil when the project has no state.json.
    public func state() throws -> CollectedState? {
        let url = directory.appendingPathComponent("state.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try Self.decoder.decode(CollectedState.self, from: Data(contentsOf: url))
    }

    /// The state of a known host; without a hostname, findings from different hosts would merge.
    public func hostState() throws -> CollectedState {
        guard let state = try state(), state.host?.hostname.isEmpty == false else {
            throw RootstockError.invalidArgument(
                "\(directory.path) has no state.json with a host; create the project with audit --project"
            )
        }
        return state
    }

    /// The scan profile recorded in meta.json, if any.
    public func recordedProfile() -> String? {
        let url = directory.appendingPathComponent("meta.json")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return (try? JSONDecoder().decode([String: String].self, from: data))?["profile"]
    }

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    public func write(
        findings: [Finding],
        state: CollectedState,
        meta: [String: String] = [:]
    ) throws {
        try prepare()
        let findingsURL = directory.appendingPathComponent("findings.jsonl")
        try JSONLReporter.render(findings).write(to: findingsURL, options: .atomic)

        let stateURL = directory.appendingPathComponent("state.json")
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(state).write(to: stateURL, options: .atomic)

        var fullMeta = meta
        fullMeta["schemaVersion"] = RootstockCore.schemaVersion
        fullMeta["rootstockRedVersion"] = RootstockCore.version
        fullMeta["findingCount"] = String(findings.count)
        let metaURL = directory.appendingPathComponent("meta.json")
        try JSONSerialization.data(
            withJSONObject: fullMeta,
            options: [.prettyPrinted, .sortedKeys]
        ).write(to: metaURL, options: .atomic)

        let mdURL = directory.appendingPathComponent("report.md")
        try MarkdownReporter.render(findings, state: state)
            .data(using: .utf8)?
            .write(to: mdURL, options: .atomic)
    }
}

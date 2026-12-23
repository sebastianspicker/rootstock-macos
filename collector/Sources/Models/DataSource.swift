import Foundation

/// A data source that collects security-relevant metadata from the local system.
public protocol DataSource {
    /// Human-readable name for logging (e.g., "TCC Database")
    var name: String { get }

    /// Collect data from this source.
    /// Returns partial results on failure - never throws to abort the entire scan.
    func collect() async -> DataSourceResult
}

/// The result of a single data source collection pass.
public struct DataSourceResult: Sendable {
    public let nodes: [any GraphNode]
    public let errors: [CollectionError]

    public init(nodes: [any GraphNode], errors: [CollectionError]) {
        self.nodes = nodes
        self.errors = errors
    }
}

/// A non-fatal error encountered during data collection.
public struct CollectionError: Codable, Sendable {
    public let source: String
    public let message: String
    public let recoverable: Bool

    /// True when the entry explains how a value was found or a limit of the method, and
    /// nothing failed in this run. Nil, and not written, for errors.
    public let note: Bool?

    public init(source: String, message: String, recoverable: Bool, note: Bool = false) {
        self.source = source
        self.message = message
        self.recoverable = recoverable
        self.note = note ? true : nil
    }
}

import Foundation
import RootstockCore

/// Inventory of `/Library/SystemExtensions` when readable.
public struct SystemExtensionsCollector: Collector {
    public static let id = "collect.system_extensions"
    public static let cost: CollectorCost = .medium

    private let root: URL

    public init() {
        self.init(root: URL(fileURLWithPath: "/Library/SystemExtensions", isDirectory: true))
    }

    init(root: URL) {
        self.root = root
    }

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        var denied: [String] = []
        let listing = DirectoryListing.entries(of: root.path, denied: &denied)
        let paths = listing.names.flatMap {
            ESFEndpointSecurityCollector.systemExtensions(in: root.appendingPathComponent($0), denied: &denied)
        }.sorted()

        var state = CollectedState()
        state.systemExtensionPaths = paths
        state.collectorNotes[Self.id] = listing.problem ?? "system extensions=\(paths.count)"
        state.recordDenied(denied, collector: Self.id)
        return state
    }
}

import Foundation
import RootstockCore

/// Absolute paths of the entries under `/Library/PrivilegedHelperTools` (no binary analysis).
public struct XPCHelpersCollector: Collector {
    public static let id = "collect.xpc_helpers"
    public static let cost: CollectorCost = .medium

    private let root: URL

    public init() {
        self.init(root: URL(fileURLWithPath: "/Library/PrivilegedHelperTools", isDirectory: true))
    }

    init(root: URL) {
        self.root = root
    }

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        var denied: [String] = []
        let listing = DirectoryListing.entries(of: root.path, denied: &denied)
        let paths = listing.names.map { root.appendingPathComponent($0).path }.sorted()

        var state = CollectedState()
        state.privilegedHelperTools = paths
        state.collectorNotes[Self.id] = listing.problem ?? "paths only (\(paths.count))"
        state.recordDenied(denied, collector: Self.id)
        return state
    }
}

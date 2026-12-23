import Foundation
import RootstockCore

/// Notarization / stapling trust-depth surface.
///
/// Research basis: Gatekeeper/notarization research; spctl/stapler operator checklists.
/// Safety and behavior: typed `NotarizationStaplingState`; never forges tickets or bypasses GK.
public struct NotarizationStaplingCollector: Collector {
    public static let id = "collect.notarization_stapling"
    public static let cost: CollectorCost = .low

    private static let toolingPaths: [String] = [
        "/usr/bin/stapler",
        "/usr/sbin/spctl",
        "/usr/bin/codesign",
        "/usr/bin/xcrun",
        "/usr/bin/altool",
        "/usr/bin/notarytool",
    ]

    private static let ticketCacheHints: [String] = [
        "/Library/Caches/com.apple.cloudtelemetryd",
        "/var/db/gkopaque.bundle",
        "/Library/Preferences/com.apple.security.plist",
        "/var/db/SystemPolicyConfiguration",
        "/Library/Security/PolicyBanner.rtf",
    ]

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let fileManager = FileManager.default
        var notes: [String] = [
            "Notarization/stapling surface: tooling + path presence - no ticket forge, no GK bypass",
        ]
        let tooling = Self.toolingPaths.filter(fileManager.fileExists(atPath:))
        let caches = Self.ticketCacheHints.filter(fileManager.fileExists(atPath:))
        for path in tooling {
            notes.append("tooling: \(path)")
        }
        for path in caches {
            notes.append("ticket_or_policy_hint: \(path)")
        }

        var denied: [String] = []
        let deliveryHints = Self.deliveryArtifactHints(
            roots: [AssessedHome.path + "/Downloads", AssessedHome.path + "/Desktop"], notes: &notes, denied: &denied)
        let assessmentToolsPresent = tooling.contains { $0.hasSuffix("spctl") || $0.hasSuffix("stapler") }

        var state = CollectedState()
        state.notarizationStapling = NotarizationStaplingState(
            toolingPaths: tooling.sorted(),
            ticketCacheHints: caches.sorted(),
            unstapledOrAdHocHints: deliveryHints,
            assessmentToolsPresent: assessmentToolsPresent,
            notes: notes
        )
        state.collectorNotes[Self.id] =
            "tools=\(tooling.count) caches=\(caches.count) "
            + "deliveryHints=\(deliveryHints.count) assessment=\(assessmentToolsPresent)"
        state.recordDenied(denied, collector: Self.id)
        return state
    }

    static func deliveryArtifactHints(
        roots: [String],
        notes: inout [String],
        denied: inout [String]
    ) -> [String] {
        let extensions = [".dmg", ".pkg", ".app", ".zip"]
        var hints: [String] = []

        for root in roots {
            let matches = DirectoryListing.names(in: root, denied: &denied).filter { name in
                extensions.contains(where: name.lowercased().hasSuffix)
            }
            for name in DirectoryListing.capped(matches, limit: 20, label: "delivery artifacts in \(root)", notes: &notes) {
                let path = (root as NSString).appendingPathComponent(name)
                hints.append(path)
                notes.append("delivery_artifact_hint: \(path)")
            }
        }
        return Array(Set(hints)).sorted()
    }
}

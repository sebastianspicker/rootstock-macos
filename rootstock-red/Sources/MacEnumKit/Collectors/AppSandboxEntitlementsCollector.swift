import Foundation
import RootstockCore

/// App sandbox / entitlement thick-client surface.
///
/// Research basis: MacPEAS / inject-check entitlement inventories; thick-client risk lists.
/// Safety and behavior: typed `AppSandboxEntitlementState`; reuses inject/codesign signals; never
/// mutates entitlements or strips sandbox.
public struct AppSandboxEntitlementsCollector: Collector {
    public static let id = "collect.app_sandbox_entitlements"
    public static let cost: CollectorCost = .low

    /// High-value thick-client samples under /Applications (path presence only).
    private static let thickClientCandidates: [String] = [
        "/Applications/Google Chrome.app",
        "/Applications/Firefox.app",
        "/Applications/Microsoft Edge.app",
        "/Applications/Slack.app",
        "/Applications/Zoom.app",
        "/Applications/Microsoft Teams.app",
        "/Applications/Discord.app",
        "/Applications/Visual Studio Code.app",
        "/Applications/Cursor.app",
        "/Applications/Spotify.app",
        "/Applications/1Password.app",
        "/Applications/Docker.app",
        "/Applications/Notion.app",
        "/Applications/Figma.app",
        "/Applications/Postman.app",
        "/Applications/iTerm.app",
        "/Applications/Warp.app",
        "/Applications/Obsidian.app",
        "/Applications/Telegram.app",
        "/Applications/WhatsApp.app",
    ]

    private let candidates: [String]
    private let userApplications: String
    private let inspect: @Sendable (String) -> AppSampleSupport.CodeInspection

    public init() {
        self.init(
            candidates: Self.thickClientCandidates,
            userApplications: AssessedHome.path + "/Applications",
            inspect: { AppSampleSupport.inspect(path: $0) })
    }

    init(
        candidates: [String],
        userApplications: String,
        inspect: @escaping @Sendable (String) -> AppSampleSupport.CodeInspection
    ) {
        self.candidates = candidates
        self.userApplications = userApplications
        self.inspect = inspect
    }

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let fm = FileManager.default
        var notes: [String] = [
            "App sandbox/entitlement surface: path + risk-class inventory - no entitlement mutation",
        ]
        var denied: [String] = []
        let appSamples = sampleApps(fileManager: fm, notes: &notes, denied: &denied)
        let supportPaths = Self.supportPaths(fileManager: fm, notes: &notes)
        let signatures = entitlementFacts(for: appSamples, notes: &notes)

        var state = CollectedState()
        state.appSandboxEntitlements = AppSandboxEntitlementState(
            appSamples: appSamples,
            sandboxedHints: supportPaths,
            dangerousEntitlementHints: signatures.dangerous,
            unsandboxedRiskPaths: signatures.unsandboxed,
            notes: notes
        )
        state.collectorNotes[Self.id] =
            "apps=\(appSamples.count) sandboxedHints=\(supportPaths.count) "
            + "dangerous=\(signatures.dangerous.count) riskPaths=\(signatures.unsandboxed.count)"
        state.recordDenied(denied, collector: Self.id)
        return state
    }

    private func sampleApps(fileManager: FileManager, notes: inout [String], denied: inout [String]) -> [String] {
        var paths = candidates.filter(fileManager.fileExists(atPath:))
        for path in paths {
            notes.append("thick_client_present: \(path)")
        }

        let userApps = DirectoryListing.names(in: userApplications, fileManager: fileManager, denied: &denied)
            .filter { $0.hasSuffix(".app") }
        for name in DirectoryListing.capped(userApps, limit: 12, label: "user apps", notes: &notes) {
            let path = (userApplications as NSString).appendingPathComponent(name)
            paths.append(path)
            notes.append("user_app_sample: \(path)")
        }
        return Array(Set(paths)).sorted()
    }

    /// Read from each signature; an app whose signature cannot be read is in neither list.
    private func entitlementFacts(
        for appSamples: [String],
        notes: inout [String]
    ) -> (dangerous: [String], unsandboxed: [String]) {
        var dangerous: [String] = []
        var unsandboxed: [String] = []
        for path in appSamples {
            let inspection = inspect(path)
            let flags = AppSampleSupport.injectabilityHit(from: inspection.sample).riskFlags
            dangerous += flags.filter { $0.hasPrefix("get-") || $0.hasPrefix("allow-") || $0.hasPrefix("disable-") }
                .map { "\($0):\(path)" }
            if inspection.iOSApp { notes.append("iOS app, runs in the iOS sandbox: \(path)") }
            switch inspection.sandboxed {
            case false?:
                unsandboxed.append(path)
                notes.append("unsandboxed: \(path)")
            case nil:
                notes.append("sandbox state not determined: \(path)")
            default:
                break
            }
        }
        return (dangerous, unsandboxed)
    }

    private static func supportPaths(
        fileManager: FileManager,
        notes: inout [String]
    ) -> [String] {
        let sandboxSupport = [
            "/System/Library/Sandbox",
            "/usr/lib/libsandbox.1.dylib",
            "/System/Library/Frameworks/Security.framework",
        ].filter(fileManager.fileExists(atPath:))
        for path in sandboxSupport {
            notes.append("sandbox_support: \(path)")
        }

        let containersRoot = AssessedHome.path + "/Library/Containers"
        let sandboxed = sandboxSupport + [containersRoot].filter(fileManager.fileExists(atPath:))
        notes.append(
            fileManager.fileExists(atPath: containersRoot)
                ? "containers_root_present: \(containersRoot)"
                : "containers_root_absent (many unsandboxed apps expected)"
        )
        return Array(Set(sandboxed)).sorted()
    }
}

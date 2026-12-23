import Foundation
import RootstockCore

/// Browser extension dual-use persistence / collection plane.
///
/// Research basis: Chromium/Safari extension persistence and broad-permission collection research.
/// Safety and behavior: multi-browser path plane + compound with FDA/remote; never dumps extension storage secrets.
public struct BrowserExtensionDualUseCollector: Collector {
    public static let id = "collect.browser_extension_dualuse"
    public static let cost: CollectorCost = .low

    public init() {}

    public func collect(context: EvaluationContext) async throws -> CollectedState {
        let home = AssessedHome.path
        var notes = ["Browser extension dual-use plane: path presence only - never dumps extension secrets or cookies"]
        let chromium = existingPaths(Self.chromiumRoots(home), notePrefix: "chromium_extensions", notes: &notes)
        let safari = existingPaths(Self.safariRoots(home), notePrefix: "safari_extensions", notes: &notes)
        let prefs = existingPaths(Self.preferencePaths(home), notePrefix: "extension_pref", notes: &notes)
        var extensions = BrowserExtensionDualUseState(chromiumExtensionPaths: chromium, safariExtensionPaths: safari, preferencePaths: prefs, notes: notes)
        let surface = chromium.count + extensions.countedSafariPaths.count >= 1 || extensions.countedPreferences >= 2
        extensions.extensionSurfacePresent = surface
        var state = CollectedState()
        state.browserExtensionDualUse = extensions
        state.collectorNotes[Self.id] = "chromium=\(chromium.count) safari=\(safari.count) prefs=\(prefs.count) surface=\(surface)"
        return state
    }


    private static func chromiumRoots(_ home: String) -> [String] {
        [
            home + "/Library/Application Support/Google/Chrome/Default/Extensions",
            home + "/Library/Application Support/Google/Chrome/Profile 1/Extensions",
            home + "/Library/Application Support/Chromium/Default/Extensions",
            home + "/Library/Application Support/Microsoft Edge/Default/Extensions",
            home + "/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions",
            home + "/Library/Application Support/Arc/User Data/Default/Extensions",
        ]
    }

    private static func safariRoots(_ home: String) -> [String] {
        [
            home + "/Library/Safari/Extensions",
            home + "/Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions",
            home + "/Library/Containers/com.apple.Safari/Data/Library/Safari/WebExtensions",
        ]
    }

    private static func preferencePaths(_ home: String) -> [String] {
        [
            home + "/Library/Application Support/Google/Chrome/Default/Preferences",
            home + "/Library/Application Support/Google/Chrome/Default/Secure Preferences",
            home + "/Library/Preferences/com.apple.Safari.plist",
            home + "/Library/Preferences/com.apple.Safari.Extensions.plist",
        ]
    }

    private func existingPaths(_ paths: [String], notePrefix: String, notes: inout [String]) -> [String] {
        let existing = paths.filter { FileManager.default.fileExists(atPath: $0) }
        notes.append(contentsOf: existing.map { "\(notePrefix): \($0)" })
        return Array(Set(existing)).sorted()
    }
}

extension BrowserExtensionDualUseState {
    /// Safari folders for thresholds. The two in its container exist without any extension.
    public var countedSafariPaths: [String] {
        safariExtensionPaths.filter { !["AppExtensions", "WebExtensions"].contains(($0 as NSString).lastPathComponent) }
    }

    /// Preference files for thresholds. Safari's own are on every Mac and are evidence only.
    public var countedPreferences: Int {
        preferencePaths.filter { !($0 as NSString).lastPathComponent.hasPrefix("com.apple.") }.count
    }
}

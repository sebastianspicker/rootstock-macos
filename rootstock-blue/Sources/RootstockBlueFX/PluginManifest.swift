/// PluginManifest - Rootstock product source (see package README for product doctrine).
import Foundation

public struct PluginManifest: Codable, Sendable {
    public var id: String

    public init(id: String) {
        self.id = id
    }
}

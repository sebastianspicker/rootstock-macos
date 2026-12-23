import Foundation

/// A local macOS group relevant to security analysis.
public struct LocalGroup: Codable, Sendable, GraphNode {
    public let name: String
    public let gid: Int
    public let members: [String]

    public init(name: String, gid: Int, members: [String]) {
        self.name = name
        self.gid = gid
        self.members = members
    }

    public static func members(inDirectoryServiceOutput output: String) -> [String] {
        values(of: "GroupMembership", inDirectoryServiceOutput: output)
    }

    /// The values of one attribute in `dscl -read` output: on the key's line, or one per
    /// indented line below it when a value holds spaces.
    public static func values(of key: String, inDirectoryServiceOutput output: String) -> [String] {
        let prefixes = ["\(key):", "dsAttrTypeStandard:\(key):"]
        let lines = output.components(separatedBy: .newlines)
        for (index, line) in lines.map({ $0.trimmingCharacters(in: .whitespaces) }).enumerated() {
            guard let prefix = prefixes.first(where: { line.hasPrefix($0) }) else { continue }
            let inline = line.dropFirst(prefix.count).split(whereSeparator: \.isWhitespace).map(String.init)
            if !inline.isEmpty { return inline }
            return lines[(index + 1)...].prefix { $0.hasPrefix(" ") }
                .map { $0.trimmingCharacters(in: .whitespaces) }
        }
        return []
    }
}

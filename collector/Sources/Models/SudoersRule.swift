import Foundation

/// A sudoers configuration rule parsed from /etc/sudoers or /etc/sudoers.d/.
public struct SudoersRule: GraphNode {
    /// Username or group (prefixed with %) this rule applies to.
    public let user: String

    /// Host specification (usually "ALL").
    public let host: String

    /// Command specification.
    public let command: String

    /// Whether the NOPASSWD tag is set (no password required).
    public let nopasswd: Bool

    /// Users the command may run as, those without a password when `nopasswd` is set.
    public let runAs: [String]?

    public init(user: String, host: String, command: String, nopasswd: Bool, runAs: [String]? = nil) {
        self.user = user
        self.host = host
        self.command = command
        self.nopasswd = nopasswd
        self.runAs = runAs
    }

    enum CodingKeys: String, CodingKey {
        case user
        case host
        case command
        case nopasswd
        case runAs = "run_as"
    }
}

import Foundation
import Models
import HostCommand

/// Collects local group memberships for security-relevant macOS groups.
///
/// Uses `dscl` (Directory Service command line) to enumerate groups and their members.
/// Filters to groups that affect privilege escalation or remote access.
public struct GroupDataSource: DataSource {
    public let name = "Local Groups"
    private let runCommand: ShellCommand

    /// Groups with security-relevant membership. Other groups are noise.
    static let securityRelevantGroups = Set([
        "admin", "wheel", "staff", "_developer",
        "com.apple.access_ssh", "com.apple.access_screensharing",
        "_lpadmin", "com.apple.access_ftp",
    ])

    static let sshAccessGroup = "com.apple.access_ssh"

    public init() {
        self.runCommand = ShellCommandRunner.run
    }

    init(runCommand: @escaping ShellCommand) {
        self.runCommand = runCommand
    }

    public func collect() async -> DataSourceResult {
        var directory = DirectoryReader(run: runCommand)
        let gids = directory.groupIDs()
        var groups: [String: LocalGroup] = [:]
        var notes: [String] = []
        for (groupName, gid) in gids where Self.securityRelevantGroups.contains(groupName) {
            let members = directory.members(of: groupName)
            groups[groupName] = LocalGroup(name: groupName, gid: gid, members: members)
        }
        if let open = sshOpenToAll(gids: gids, directory: &directory) {
            groups[open.name] = open
            notes.append(
                "If Remote Login is on, all users may log in: every local human account is listed as a member of "
                    + Self.sshAccessGroup
            )
        }

        if groups.isEmpty, directory.problems.isEmpty {
            directory.problems.append("No security-relevant groups found (unexpected on macOS)")
        }

        // Collect extended details for all discovered users
        let allMembers = Set(groups.values.flatMap(\.members))
        let userDetails = allMembers.sorted().compactMap { directory.userDetail($0) }

        var nodes: [any GraphNode] = groups.values.sorted { $0.name < $1.name }
        nodes.append(contentsOf: userDetails)
        let errors = directory.problems.map {
            CollectionError(source: "Groups", message: $0, recoverable: true)
        } + notes.map {
            CollectionError(source: "Groups", message: $0, recoverable: true, note: true)
        }
        return DataSourceResult(nodes: nodes, errors: errors)
    }

    /// With "All users" there is no SSH access group (System Settings renames it to
    /// `-disabled`), and macOS looks up no other one. Every local human account may then log in.
    private func sshOpenToAll(gids: [String: Int], directory: inout DirectoryReader) -> LocalGroup? {
        // `admin` shows that the group list was read and understood.
        guard gids["admin"] != nil, gids[Self.sshAccessGroup] == nil else { return nil }
        let users = directory.humanUsers()
        guard !users.isEmpty else { return nil }
        // GID 0 is a placeholder that the import does not write over a real one.
        let gid = gids[Self.sshAccessGroup + "-disabled"] ?? 0
        return LocalGroup(name: Self.sshAccessGroup, gid: gid, members: users)
    }
}

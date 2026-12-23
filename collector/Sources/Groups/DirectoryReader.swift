import Foundation
import HostCommand
import Models

/// `dscl .` queries for one collection pass. Every failed read adds one problem.
struct DirectoryReader {
    let run: ShellCommand
    var problems: [String] = []

    /// Groups that hold every local human account without listing them as members.
    private static let groupsOfEveryone: Set<String> = ["everyone", "staff", "localaccounts"]

    init(run: @escaping ShellCommand) {
        self.run = run
    }

    /// Group names and GIDs from `dscl . -list /Groups PrimaryGroupID`.
    mutating func groupIDs() -> [String: Int] {
        Dictionary(pairs(list("/Groups", "PrimaryGroupID")).compactMap { name, value in
            Int(value).map { (name, $0) }
        }) { first, _ in first }
    }

    /// Accounts of people: UID 500 and up, without the `_` service prefix.
    mutating func humanUsers() -> [String] {
        pairs(list("/Users", "UniqueID"))
            .filter { name, value in (Int(value) ?? 0) >= 500 && !name.hasPrefix("_") }
            .map(\.0)
            .sorted()
    }

    /// Direct members of a group and of the groups nested in it, sorted.
    mutating func members(of group: String) -> [String] {
        var visited = Set<String>()
        var guidNames: [String: String]?
        return collectMembers(of: group, visited: &visited, guidNames: &guidNames).sorted()
    }

    private mutating func collectMembers(
        of group: String,
        visited: inout Set<String>,
        guidNames: inout [String: String]?
    ) -> Set<String> {
        guard visited.insert(group).inserted,
              let output = read("/Groups/\(group)", ["GroupMembership", "NestedGroups"]) else { return [] }
        var members = Set(LocalGroup.values(of: "GroupMembership", inDirectoryServiceOutput: output))
        for guid in LocalGroup.values(of: "NestedGroups", inDirectoryServiceOutput: output) {
            if guidNames == nil { guidNames = groupNamesByGUID() }
            guard let nested = guidNames?[guid.uppercased()] else {
                problems.append("Members of the group \(guid) nested in \(group) are unknown")
                continue
            }
            if Self.groupsOfEveryone.contains(nested) {
                members.formUnion(humanUsers())
            } else {
                members.formUnion(collectMembers(of: nested, visited: &visited, guidNames: &guidNames))
            }
        }
        return members
    }

    private mutating func groupNamesByGUID() -> [String: String] {
        Dictionary(pairs(list("/Groups", "GeneratedUID")).map { name, guid in (guid.uppercased(), name) }) {
            first, _ in first
        }
    }

    /// Extended user details via a single `dscl . -read /Users/<name>` call. An account
    /// without a local record (a directory user) is not a failed read.
    mutating func userDetail(_ username: String) -> UserDetail? {
        guard let output = read("/Users/\(username)", ["UserShell", "NFSHomeDirectory", "IsHidden"],
                                missingIsExpected: true) else { return nil }
        let value = { (key: String) in
            LocalGroup.values(of: key, inDirectoryServiceOutput: output).joined(separator: " ")
        }
        let shell = value("UserShell")
        let home = value("NFSHomeDirectory")
        return UserDetail(
            name: username,
            shell: shell.isEmpty ? nil : shell,
            homeDir: home.isEmpty ? nil : home,
            isHidden: value("IsHidden") == "1"
        )
    }

    // MARK: - dscl

    /// Name and value of each line of a `dscl . -list` output. The value is the last
    /// column; the name is everything before it, spaces included.
    private func pairs(_ output: String) -> [(String, String)] {
        output.split(whereSeparator: \.isNewline).compactMap { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard let gap = trimmed.lastIndex(where: \.isWhitespace) else { return nil }
            let name = trimmed[..<gap].trimmingCharacters(in: .whitespaces)
            return (name, String(trimmed[trimmed.index(after: gap)...]))
        }
    }

    private mutating func list(_ path: String, _ key: String) -> String {
        let outcome = run("/usr/bin/dscl", [".", "-list", path, key], Shell.defaultTimeoutSeconds)
        guard case .success(let result) = outcome else {
            problems.append("dscl . -list \(path) \(key) failed: \(outcome.failureDescription ?? "command failure")")
            return ""
        }
        return result.stdout
    }

    private mutating func read(
        _ record: String,
        _ keys: [String],
        missingIsExpected: Bool = false
    ) -> String? {
        let outcome = run("/usr/bin/dscl", [".", "-read", record] + keys, Shell.defaultTimeoutSeconds)
        guard case .success(let result) = outcome else {
            let missing = outcome.result?.stderr.contains("eDSRecordNotFound") ?? false
            if !(missing && missingIsExpected) {
                problems.append("dscl . -read \(record) failed: \(outcome.failureDescription ?? "command failure")")
            }
            return nil
        }
        let output = result.stdout
        let recognized = output.isEmpty || output.contains("No such key")
            || keys.contains { output.contains("\($0):") }
        guard recognized else {
            problems.append("dscl . -read \(record) returned unrecognized output")
            return nil
        }
        return output
    }
}

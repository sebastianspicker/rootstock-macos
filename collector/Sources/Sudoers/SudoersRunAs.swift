import Foundation

/// The run-as lists of one user, host and command, in the order they are written.
///
/// sudo asks for one target user and takes the last list that allows it. A list that denies
/// a target (`!root`) does not match it, so an earlier list still can. Every target is
/// therefore judged on its own instead of reading the lists as one.
struct SudoersRunAs {
    private struct List {
        let nopasswd: Bool
        /// Whether targets the list does not name are allowed (`ALL`).
        var others = false
        var named: [String: Bool] = [:]
    }

    /// The target of a list that names only groups, such as `(:admin)`: the invoking user.
    private static let invokingUser = ""

    private var lists: [List] = []
    /// Every named target as first written, by the name it is compared with.
    private var targets: [(key: String, text: String)] = []
    private var known: Set<String> = []

    mutating func add(_ members: [String], nopasswd: Bool) {
        var list = List(nopasswd: nopasswd)
        if members.isEmpty { list.named[Self.invokingUser] = true }
        for member in members {
            let name = String(member.drop { $0 == "!" })
            let allowed = (member.count - name.count).isMultiple(of: 2)
            if name == "ALL" {
                // The last match in a list counts, so names before it no longer do.
                list.others = allowed
                list.named.removeAll()
            } else {
                let key = name == "#0" ? "root" : name
                list.named[key] = allowed
                if known.insert(key).inserted { targets.append((key, name)) }
            }
        }
        lists.append(list)
    }

    /// Whether any target needs no password.
    var nopasswd: Bool {
        ([nil, Self.invokingUser] + targets.map(\.key)).contains { needsNoPassword($0) == true }
    }

    /// The users the command may run as: for a passwordless rule, those it needs no password
    /// for. `ALL` stands first, followed by the exceptions.
    var users: [String] {
        let passwordless = nopasswd
        func counts(_ target: String?) -> Bool {
            needsNoPassword(target).map { $0 || !passwordless } ?? false
        }
        guard counts(nil) else { return targets.filter { counts($0.key) }.map(\.text) }
        return ["ALL"] + targets.filter { !counts($0.key) }.map { "!" + $0.text }
    }

    /// Nil when no list allows the target. A nil target is any user no list names.
    private func needsNoPassword(_ target: String?) -> Bool? {
        lists.last { list in target.flatMap { list.named[$0] } ?? list.others }?.nopasswd
    }
}

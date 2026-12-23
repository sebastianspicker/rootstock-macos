import Foundation

/// Which `ls -le` entries let someone other than the trusted accounts change a file.
/// Entries are read as the graph reads them (`ingestion/acl_entries.py`).
extension FileACLInspector {
    private static let writePermissions: Set<String> = [
        "write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writesecurity", "chown",
    ]
    private static let trustedHolders: Set<String> = ["user:root", "user:daemon", "group:wheel", "group:daemon"]
    private static let entryPattern = #"^(user|group):(.+?)(?: inherited)? (allow|deny) (\S+)$"#

    /// Entries apply in order, so a permission denied earlier stays denied. Entries marked
    /// `only_inherit` apply to children, not to this file.
    static func grantsWrite(_ entries: [String], expectedOwner: String) -> Bool {
        // The pattern is a literal, so a failure is a programming error.
        let pattern = try! NSRegularExpression(pattern: entryPattern)
        var denied: [String: Set<String>] = [:]
        for entry in entries {
            let text = entry.trimmingCharacters(in: .whitespaces)
            guard let match = pattern.firstMatch(in: text, range: NSRange(text.startIndex..., in: text))
            else { continue }
            let parts = (1...4).map { Range(match.range(at: $0), in: text).map { String(text[$0]) } ?? "" }
            let holder = "\(parts[0]):\(parts[1])"
            let permissions = Set(parts[3].split(separator: ",").map(String.init))
            if permissions.contains("only_inherit") { continue }
            let changes = permissions.intersection(writePermissions)
            if parts[2] == "deny" {
                denied[holder, default: []].formUnion(changes)
                continue
            }
            if trustedHolders.contains(holder) || holder == "user:\(expectedOwner)" { continue }
            let blocked = denied[holder, default: []].union(denied["group:everyone", default: []])
            if !changes.subtracting(blocked).isEmpty { return true }
        }
        return false
    }
}

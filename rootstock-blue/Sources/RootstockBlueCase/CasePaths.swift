import Foundation

/// Path text handled by Unicode scalar. `Character` splitting fuses a "/" with a following
/// combining mark, so a name that starts with one would lose its separator.
public enum CasePath {
    public static func components(_ path: String) -> [String] {
        path.unicodeScalars.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    }

    /// Relative, without empty, "." or ".." components.
    public static func isSafeRelative(_ path: String) -> Bool {
        !path.isEmpty && components(path).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    /// True when `path` lies below `root`; the root folder "/" already ends in the separator.
    public static func isInside(_ path: String, root: String) -> Bool {
        let prefix = root.utf8.last == UInt8(ascii: "/") ? root : root + "/"
        return path.utf8.count > prefix.utf8.count && path.utf8.starts(with: prefix.utf8)
    }
}

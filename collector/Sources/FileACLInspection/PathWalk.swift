import Darwin
import Foundation

/// The directories and symbolic links a path goes through, followed one component at a
/// time so that a link in the middle of a path is seen too.
struct PathWalk {
    struct Step {
        let directory: String
        /// False when the entry looked up in this directory is not there.
        let entryExists: Bool
    }

    private static let maximumLinks = 32

    private(set) var steps: [Step] = []
    private(set) var links: [String] = []
    /// The file at the end of the walk, nil when it was not reached.
    private(set) var target: String?
    /// True when a component could not be looked at without elevation.
    private(set) var isForbidden = false

    /// `path` must be absolute.
    init(_ path: String) {
        var pending = Array(Self.components(path).reversed())
        var current = "/"
        var followed = 0
        while let name = pending.popLast() {
            if name == ".." {
                current = (current as NSString).deletingLastPathComponent
                continue
            }
            let next = (current as NSString).appendingPathComponent(name)
            var info = stat()
            let exists = lstat(next, &info) == 0
            let code = errno
            steps.append(Step(directory: current, entryExists: exists))
            guard exists else {
                isForbidden = code == EACCES || code == EPERM
                return
            }
            guard (info.st_mode & S_IFMT) == S_IFLNK else {
                current = next
                continue
            }
            links.append(next)
            followed += 1
            guard followed <= Self.maximumLinks,
                  let destination = try? FileManager.default.destinationOfSymbolicLink(atPath: next)
            else { return }
            if destination.hasPrefix("/") { current = "/" }
            pending.append(contentsOf: Self.components(destination).reversed())
        }
        target = current
    }

    private static func components(_ path: String) -> [String] {
        path.split(separator: "/").map(String.init).filter { $0 != "." }
    }

    static func isForbidden(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) != 0 && (errno == EACCES || errno == EPERM)
    }
}

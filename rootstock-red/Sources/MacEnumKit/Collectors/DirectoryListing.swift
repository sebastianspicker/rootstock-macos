import Foundation
import RootstockCore

/// What listing a directory found. A directory that could not be listed is not an empty one.
enum DirectoryListing: Equatable {
    case absent
    case denied(String)
    case listed([String])

    /// Entry names, hidden ones included, sorted.
    static func read(_ path: String, fileManager: FileManager = .default) -> DirectoryListing {
        do {
            return .listed(try fileManager.contentsOfDirectory(atPath: path).sorted())
        } catch {
            // `fileExists` is also false when a parent cannot be searched.
            var info = stat()
            if stat(path, &info) != 0, errno == ENOENT || errno == ENOTDIR { return .absent }
            return .denied(error.localizedDescription)
        }
    }

    /// The visible entry names, empty when absent; a denied listing is added to `denied`.
    static func names(
        in path: String,
        fileManager: FileManager = .default,
        denied: inout [String]
    ) -> [String] {
        switch read(path, fileManager: fileManager) {
        case .absent:
            return []
        case .denied:
            denied.append(path)
            return []
        case .listed(let names):
            return names.filter { !$0.hasPrefix(".") }
        }
    }

    /// The visible names of a folder, with the text for a collector note when it has none to give.
    static func entries(of path: String, denied: inout [String]) -> (names: [String], problem: String?) {
        switch read(path) {
        case .absent:
            return ([], "path absent")
        case .denied:
            denied.append(path)
            return ([], "directory present but listing denied")
        case .listed(let names):
            return (names.filter { !$0.hasPrefix(".") }, nil)
        }
    }

    /// The first `limit` of `matches`, with a note when some were left out.
    static func capped(_ matches: [String], limit: Int, label: String, notes: inout [String]) -> [String] {
        if matches.count > limit { notes.append("\(label) truncated \(matches.count)→\(limit)") }
        return Array(matches.prefix(limit))
    }
}

extension CollectedState {
    /// Records that `collector` could not list `paths`, so that its counts are not read as "none there".
    mutating func recordDenied(_ paths: [String], collector: String) {
        guard !paths.isEmpty else { return }
        if !deniedCollectors.contains(collector) { deniedCollectors.append(collector) }
        let text = "listing denied: \(paths.joined(separator: ", "))"
        collectorNotes[collector] = [collectorNotes[collector], text].compactMap { $0 }.joined(separator: "; ")
    }
}

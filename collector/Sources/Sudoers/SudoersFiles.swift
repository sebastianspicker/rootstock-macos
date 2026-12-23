import Foundation
import HostCommand

/// The logical lines of sudoers and every file it includes, in the order sudo reads them.
struct SudoersFiles {
    static let maximumDepth = 8
    static let maximumFiles = 128

    private(set) var lines: [String] = []
    private(set) var problems: [String] = []
    private var visited: Set<String> = []

    mutating func read(_ path: String, depth: Int) {
        let resolved = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        guard !visited.contains(resolved) else { return }
        guard depth <= Self.maximumDepth, visited.count < Self.maximumFiles else {
            problems.append("Skipped sudoers include beyond the depth or file limit: \(path)")
            return
        }
        visited.insert(resolved)
        do {
            // Lossy decode: one stray non-UTF-8 byte (e.g. a Latin-1 comment) must not drop every rule.
            let content = String(decoding: try BoundedFileReader.read(path: path), as: UTF8.self)
            for line in SudoersParser.logicalLines(content) {
                if let include = SudoersParser.includeDirective(line) {
                    follow(include, from: path, depth: depth + 1)
                } else {
                    lines.append(line)
                }
            }
        } catch {
            problems.append("Cannot read sudoers file (may require elevation): \(path) (\(error))")
        }
    }

    /// sudo skips entries containing '.' or ending in '~' and reads the rest in lexical order.
    mutating func readDirectory(_ directory: String, depth: Int) {
        guard FileManager.default.fileExists(atPath: directory) else { return }
        guard let files = try? FileManager.default.contentsOfDirectory(atPath: directory) else {
            problems.append("Cannot list sudoers include directory: \(directory)")
            return
        }
        for file in files.sorted() where !file.contains(".") && !file.hasSuffix("~") {
            read((directory as NSString).appendingPathComponent(file), depth: depth)
        }
    }

    private mutating func follow(_ include: SudoersParser.Include, from file: String, depth: Int) {
        // `%h` stands for the host name, which sudoers may spell differently from this Mac.
        guard !include.path.contains("%h") else {
            problems.append("Skipped host-specific sudoers include: \(include.path)")
            return
        }
        let path = include.path.hasPrefix("/")
            ? include.path
            : ((file as NSString).deletingLastPathComponent as NSString).appendingPathComponent(include.path)
        if include.isDirectory {
            if !FileManager.default.fileExists(atPath: path) {
                problems.append("Cannot find sudoers include directory: \(path)")
            }
            readDirectory(path, depth: depth)
        } else {
            read(path, depth: depth)
        }
    }
}

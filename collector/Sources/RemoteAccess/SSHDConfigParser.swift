import Darwin
import Foundation
import HostCommand

/// Reads the security directives sshd actually applies by default.
///
/// sshd keeps the first value it sees for a directive, so later lines never override earlier
/// ones. `Include` pulls other files in at the point it appears (relative patterns resolve
/// against `/etc/ssh`; macOS ships `Include /etc/ssh/sshd_config.d/*`). Lines after a `Match`
/// only apply to some connections: recording stops there for the rest of that file and
/// `match_blocks = yes` tells consumers that values may be overridden for some clients.
struct SSHDConfigParser {
    static let canonicalKeys: [String: String] = [
        "port": "Port",
        "permitrootlogin": "PermitRootLogin",
        "passwordauthentication": "PasswordAuthentication",
        "pubkeyauthentication": "PubkeyAuthentication",
    ]
    static let maximumIncludedFiles = 32
    static let includeBaseDirectory = "/etc/ssh"

    /// Paths matching an `Include` pattern, in the order sshd reads them; nil when
    /// the pattern's directory cannot be listed.
    let expandInclude: (String) -> [String]?
    /// Contents of an included file; nil when it cannot be read.
    let readInclude: (String) -> String?

    private(set) var directives: [String: String] = [:]
    /// Includes that were not read. A value first set after one of them is not recorded,
    /// because the unread file may have set it earlier.
    private(set) var problems: [String] = []
    private var includedFiles = 0
    private var reportedCap = false

    init(
        expandInclude: @escaping (String) -> [String]? = Self.globPaths,
        readInclude: @escaping (String) -> String? = Self.readBounded
    ) {
        self.expandInclude = expandInclude
        self.readInclude = readInclude
    }

    /// Directives of `contents` plus its includes, with `match_blocks` when any `Match` exists.
    mutating func parse(_ contents: String) -> [String: String] {
        process(contents)
        return directives
    }

    private mutating func process(_ contents: String) {
        for line in contents.components(separatedBy: "\n") {
            let trimmed = Self.withoutComment(line).trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let (key, value) = Self.splitDirective(trimmed)
            if key == "match" {
                directives["match_blocks"] = "yes"
                return
            }
            let arguments = Self.arguments(value)
            guard !arguments.isEmpty else { continue }
            if key == "include" {
                processInclude(arguments)
            } else if problems.isEmpty, let canonical = Self.canonicalKeys[key], directives[canonical] == nil {
                directives[canonical] = arguments.joined(separator: " ")
            }
        }
    }

    /// As in OpenSSH, an unquoted `#` at the start of a word ends the line.
    static func withoutComment(_ line: String) -> String {
        var quote: Character?
        var previous: Character = " "
        for index in line.indices {
            let character = line[index]
            if let open = quote {
                if character == open { quote = nil }
            } else if character == "\"" || character == "'" {
                quote = character
            } else if character == "#", previous.isWhitespace {
                return String(line[..<index])
            }
            previous = character
        }
        return line
    }

    /// Lowercased keyword and the rest of the line; sshd_config(5) separates them with
    /// whitespace and/or one `=`.
    private static func splitDirective(_ line: String) -> (key: String, value: String) {
        let keyEnd = line.firstIndex { $0.isWhitespace || $0 == "=" } ?? line.endIndex
        var value = line[keyEnd...].trimmingCharacters(in: .whitespaces)
        if value.hasPrefix("=") {
            value = String(value.dropFirst()).trimmingCharacters(in: .whitespaces)
        }
        return (line[..<keyEnd].lowercased(), value)
    }

    /// Words of a value as OpenSSH splits them: single or double quotes keep spaces, and a
    /// backslash escapes a quote, a space or another backslash.
    static func arguments(_ value: String) -> [String] {
        var words: [String] = []
        var word = ""
        var quote: Character?
        var escaped = false
        for character in value {
            if escaped {
                if !"\"' \\".contains(character) { word.append("\\") }
                word.append(character)
                escaped = false
            } else if character == "\\" {
                escaped = true
            } else if character == quote {
                quote = nil
            } else if quote == nil, character == "\"" || character == "'" {
                quote = character
            } else if quote == nil, character.isWhitespace {
                words.append(word)
                word = ""
            } else {
                word.append(character)
            }
        }
        words.append(word)
        return words.filter { !$0.isEmpty }
    }

    private mutating func processInclude(_ patterns: [String]) {
        for pattern in patterns {
            let absolute = pattern.hasPrefix("/") ? pattern : "\(Self.includeBaseDirectory)/\(pattern)"
            guard let paths = expandInclude(absolute) else {
                problems.append("Cannot list sshd_config include: \(absolute)")
                continue
            }
            for path in paths {
                include(path)
            }
        }
    }

    private mutating func include(_ path: String) {
        guard includedFiles < Self.maximumIncludedFiles else {
            if !reportedCap {
                problems.append("sshd_config include limit of \(Self.maximumIncludedFiles) files reached at \(path)")
                reportedCap = true
            }
            return
        }
        includedFiles += 1
        if let contents = readInclude(path) {
            process(contents)
        } else {
            problems.append("Cannot read sshd_config include: \(path)")
        }
    }

    /// `glob(3)` expansion; glob sorts matches, which is the order sshd uses.
    static func globPaths(_ pattern: String) -> [String]? {
        var matches = glob_t()
        defer { globfree(&matches) }
        let status = glob(pattern, GLOB_ERR, nil, &matches)
        guard status == 0 else {
            // glob reports a path below an unsearchable folder as simply not matching.
            let folder = (pattern as NSString).deletingLastPathComponent
            if isForbidden(pattern) || isForbidden(folder) { return nil }
            // A folder that does not exist matches nothing.
            let listingFailed = status == GLOB_ABORTED
                && (folder.contains { "*?[".contains($0) } || FileManager.default.fileExists(atPath: folder))
            return listingFailed ? nil : []
        }
        return (0..<Int(matches.gl_pathc)).compactMap { index in
            matches.gl_pathv[index].map { String(cString: $0) }
        }
    }

    private static func isForbidden(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) != 0 && (errno == EACCES || errno == EPERM)
    }

    static func readBounded(_ path: String) -> String? {
        (try? BoundedFileReader.read(path: path)).map { String(decoding: $0, as: UTF8.self) }
    }
}

import Foundation

/// One command of a user specification, with what is written in front of it.
struct SudoersCommandSpec {
    let command: String
    /// Nil when no `NOPASSWD:`/`PASSWD:` tag applies, so `Defaults` decide.
    let nopasswd: Bool?
    /// The run-as list without spaces; without one, sudo's `runas_default`.
    let runAs: String
}

extension SudoersCommandSpec {
    private static let tags: Set<String> = [
        "NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV", "LOG_INPUT", "NOLOG_INPUT",
        "LOG_OUTPUT", "NOLOG_OUTPUT", "MAIL", "NOMAIL", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT",
    ]

    /// `hosts = commands : hosts = commands`. A bare colon starts a new group only when a
    /// host list and `=` follow it, and it does not end a tag or a digest name.
    static func hostGroups(_ line: Substring) -> [Substring] {
        var groups: [Substring] = []
        var start = line.startIndex
        for index in SudoersText.bareIndices(line) where line[index] == ":" {
            let before = SudoersText.words(line[start..<index]).last.map(String.init) ?? ""
            let word = before.split { "=(),!".contains($0) }.last.map(String.init) ?? ""
            let rest = line[line.index(after: index)...]
            guard !tags.contains(word), !word.hasPrefix("sha"),
                  rest.range(of: #"^[ \t]*[^ \t=:(),/]+([ \t]*,[ \t]*[^ \t=:(),/]+)*[ \t]*="#,
                             options: .regularExpression) != nil
            else { continue }
            groups.append(line[start..<index])
            start = line.index(after: index)
        }
        groups.append(line[start...])
        return groups
    }

    /// The comma-separated commands of one group. As in sudoers, a run-as list and a tag
    /// apply to the commands that follow until another one changes them.
    static func list(_ text: Substring, defaultRunAs: String) -> [SudoersCommandSpec] {
        var specs: [SudoersCommandSpec] = []
        var nopasswd: Bool?
        var runAs = defaultRunAs
        var rest = text.drop(while: SudoersText.isBlank)
        while !rest.isEmpty {
            // Parentheses are a run-as list only here; later ones belong to the command.
            if rest.first == "(",
               let close = SudoersText.bareIndices(rest).first(where: { rest[$0] == ")" }) {
                runAs = rest[rest.index(after: rest.startIndex)..<close].filter { !SudoersText.isBlank($0) }
                rest = rest[rest.index(after: close)...].drop(while: SudoersText.isBlank)
            }
            rest = droppingPrefixes(rest, nopasswd: &nopasswd)
            let comma = SudoersText.bareIndices(rest).first { rest[$0] == "," }
            let command = rest[..<(comma ?? rest.endIndex)].trimmingCharacters(in: .whitespaces)
            if !command.isEmpty {
                specs.append(SudoersCommandSpec(command: command, nopasswd: nopasswd, runAs: runAs))
            }
            guard let comma else { break }
            rest = rest[rest.index(after: comma)...].drop(while: SudoersText.isBlank)
        }
        return specs
    }

    /// Removes leading options (`CWD=x`, `TIMEOUT=5m`) and tags (`NOPASSWD:`), updating `nopasswd`.
    private static func droppingPrefixes(_ text: Substring, nopasswd: inout Bool?) -> Substring {
        var rest = text
        while true {
            if let option = rest.range(of: #"^[A-Z_]+[ \t]*=[ \t]*"#, options: .regularExpression) {
                let value = rest[option.upperBound...]
                let end = SudoersText.bareIndices(value).first { SudoersText.isBlank(value[$0]) }
                rest = value[(end ?? value.endIndex)...].drop(while: SudoersText.isBlank)
            } else if let tag = rest.range(of: #"^[A-Z_]+[ \t]*:"#, options: .regularExpression) {
                let name = rest[tag].dropLast().trimmingCharacters(in: .whitespaces)
                if name == "NOPASSWD" {
                    nopasswd = true
                } else if name == "PASSWD" {
                    nopasswd = false
                }
                rest = rest[tag.upperBound...].drop(while: SudoersText.isBlank)
            } else {
                return rest
            }
        }
    }
}

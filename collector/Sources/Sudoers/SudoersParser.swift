import Foundation
import Models

/// Turns logical sudoers lines into one rule per user and command, following sudoers(5):
/// aliases are expanded and `Defaults` with `!authenticate` count as passwordless.
struct SudoersParser {
    struct Include: Equatable {
        let path: String
        let isDirectory: Bool
    }

    /// An `authenticate` setting and the users it applies to (nil: everyone).
    private struct AuthenticateDefault {
        let users: [String]?
        let nopasswd: Bool
        let line: String
    }

    /// One user, host and command, with the run-as lists that may use it.
    private struct Grant {
        let user: String
        let host: String
        let command: String
        var runAs = SudoersRunAs()
    }

    private static let maximumAliasDepth = 16

    private var userAliases: [String: [String]] = [:]
    private var commandAliases: [String: [String]] = [:]
    private var runAsAliases: [String: [String]] = [:]
    private var defaultRunAs = "root"
    private var defaults: [AuthenticateDefault] = []
    private var problems: [String] = []
    private var grants: [Grant] = []
    private var grantIndex: [[String]: Int] = [:]

    /// Aliases and `Defaults` count wherever they are written, so they are read first.
    static func parse(_ lines: [String]) -> (rules: [SudoersRule], problems: [String]) {
        var parser = SudoersParser()
        let rest = lines.filter { !parser.readAlias($0) }
        for line in rest.filter({ !parser.readDefaults($0) }) {
            parser.readRule(line)
        }
        let rules = parser.grants.map { grant in
            SudoersRule(
                user: grant.user,
                host: grant.host,
                command: grant.command,
                nopasswd: grant.runAs.nopasswd,
                runAs: grant.runAs.users
            )
        }
        return (rules, parser.problems + parser.unreachedDefaults(rules))
    }

    /// Lines with backslash continuations joined and comments removed. As in sudo, a comment
    /// ends at its newline even when it ends in a backslash, so it cannot swallow the next rule.
    static func logicalLines(_ content: String) -> [String] {
        var lines: [String] = []
        var pending = ""
        for raw in content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let line = (pending + raw).trimmingCharacters(in: .whitespaces)
            pending = ""
            if includeDirective(line) != nil {
                lines.append(line)
                continue
            }
            let code = withoutComment(line)
            if code == line, line.hasSuffix("\\") {
                pending = String(line.dropLast()) + " "
            } else {
                lines.append(code.trimmingCharacters(in: .whitespaces))
            }
        }
        if !pending.isEmpty { lines.append(pending.trimmingCharacters(in: .whitespaces)) }
        return lines.filter { !$0.isEmpty }
    }

    /// `@include`, `#include`, `@includedir` or `#includedir` with its path unquoted.
    static func includeDirective(_ line: String) -> Include? {
        let words = SudoersText.words(Substring(line))
        guard words.count > 1, ["@include", "#include", "@includedir", "#includedir"].contains(words[0])
        else { return nil }
        // Anything after the path is a comment.
        return Include(path: SudoersText.unquoted(String(words[1])), isDirectory: words[0].hasSuffix("dir"))
    }

    /// Cuts an unquoted, unescaped `#`. Followed by a digit it is a numeric ID instead, but
    /// only where a user or group can stand: in the user list, a run-as list or an alias.
    static func withoutComment(_ line: String) -> String {
        var scanner = CommentScanner(idsAllowedEverywhere: line.hasPrefix("User_Alias")
            || line.hasPrefix("Runas_Alias") || line.hasPrefix("Defaults"))
        for index in line.indices where scanner.startsComment(line[index], rest: line[line.index(after: index)...]) {
            return String(line[..<index])
        }
        return line
    }

    // MARK: - Aliases

    private mutating func readAlias(_ line: String) -> Bool {
        let parts = line.split(maxSplits: 1, whereSeparator: SudoersText.isBlank)
        guard parts.count == 2, ["User_Alias", "Cmnd_Alias", "Cmd_Alias", "Host_Alias", "Runas_Alias"]
            .contains(parts[0]) else { return false }
        // `NAME = list : NAME2 = list`; a colon elsewhere belongs to a command or digest.
        let text = parts[1]
        var definitions: [Substring] = []
        var start = text.startIndex
        for index in SudoersText.bareIndices(text) where text[index] == ":" {
            guard text[text.index(after: index)...]
                .range(of: #"^[ \t]*[A-Z][A-Z0-9_]*[ \t]*="#, options: .regularExpression) != nil else { continue }
            definitions.append(text[start..<index])
            start = text.index(after: index)
        }
        definitions.append(text[start...])
        for definition in definitions {
            guard let equals = definition.firstIndex(of: "=") else { continue }
            let name = definition[..<equals].trimmingCharacters(in: .whitespaces)
            let members = SudoersText.list(definition[definition.index(after: equals)...])
            if parts[0] == "User_Alias" {
                userAliases[name] = members
            } else if parts[0].hasPrefix("Cm") {
                commandAliases[name] = members
            } else if parts[0] == "Runas_Alias" {
                runAsAliases[name] = members
            }
        }
        return true
    }

    /// Members of an alias, recursively; `!` in front of an alias negates each member.
    private static func expand(
        _ item: String,
        in aliases: [String: [String]],
        seen: Set<String> = []
    ) -> [String] {
        let (negated, name) = SudoersText.negation(item)
        guard let members = aliases[name] else {
            return name.isEmpty ? [] : [negated ? "!" + name : name]
        }
        guard !seen.contains(name), seen.count < maximumAliasDepth else { return [] }
        return members.flatMap { expand($0, in: aliases, seen: seen.union([name])) }.map { member in
            let inner = SudoersText.negation(member)
            return inner.negated != negated ? "!" + inner.name : inner.name
        }
    }

    /// The users of a comma-separated list, with aliases expanded and `!user` removed.
    private mutating func users(in list: Substring, line: String) -> [String] {
        let items = SudoersText.list(list).flatMap { Self.expand($0, in: userAliases) }
            .map(SudoersText.negation)
            .map { (negated: $0.negated, name: SudoersText.unquoted($0.name)) }
            .filter { !$0.name.isEmpty }
        var included = items.filter { !$0.negated }.map(\.name)
        for excluded in items.filter(\.negated).map(\.name) {
            if included.contains(excluded) {
                included.removeAll { $0 == excluded }
            } else {
                problems.append("Excluded sudo user \(excluded) is not left out of: \(line)")
            }
        }
        return included
    }

    /// The users of a `users:groups` run-as list; empty for a list that names only groups.
    private func runAsMembers(_ list: String) -> [String] {
        let users = list.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        return SudoersText.list(users).flatMap { Self.expand($0, in: runAsAliases) }.map(SudoersText.unquoted)
    }

    // MARK: - Defaults

    /// `Defaults`, `Defaults:users`, `Defaults@host`, `Defaults>runas` and `Defaults!command`.
    private mutating func readDefaults(_ line: String) -> Bool {
        guard line.hasPrefix("Defaults") else { return false }
        var rest = line.dropFirst("Defaults".count)
        let marker = rest.first.flatMap { ":@>!".contains($0) ? $0 : nil }
        var scope: Substring = ""
        if marker != nil {
            let words = SudoersText.listWords(rest.dropFirst())
            scope = words.first ?? ""
            rest = Substring(words.dropFirst().joined(separator: " "))
        }
        readDefaultRunAs(rest, marker: marker, line: line)
        var understood = false
        for setting in SudoersText.split(rest, where: { $0 == "," }).map({ $0.filter { !SudoersText.isBlank($0) } }) {
            guard setting == "authenticate" || setting == "!authenticate" else { continue }
            understood = apply(setting.hasPrefix("!"), marker: marker, scope: scope, line: line)
        }
        if !understood, line.filter({ !SudoersText.isBlank($0) }).contains("!authenticate") {
            problems.append("Passwordless sudo setting not applied to any rule: \(line)")
        }
        return true
    }

    /// Only the unscoped setting is applied; a scoped one is reported.
    private mutating func readDefaultRunAs(_ settings: Substring, marker: Character?, line: String) {
        for setting in SudoersText.split(settings, where: { $0 == "," }) {
            let text = setting.filter { !SudoersText.isBlank($0) }
            guard text.hasPrefix("runas_default=") else { continue }
            if marker == nil {
                defaultRunAs = String(text.dropFirst("runas_default=".count))
            } else {
                problems.append("Run-as default not applied to any rule: \(line)")
            }
        }
    }

    /// False for a host, run-as or command scope, and for a user list that names nobody.
    private mutating func apply(_ nopasswd: Bool, marker: Character?, scope: Substring, line: String) -> Bool {
        var users: [String]?
        if marker == ":" {
            let named = self.users(in: scope, line: line)
            guard !named.isEmpty else { return false }
            users = named.contains("ALL") ? nil : named
        } else if marker != nil {
            return false
        }
        defaults.append(AuthenticateDefault(users: users, nopasswd: nopasswd, line: line))
        return true
    }

    /// The last setting that applies to the user, whether global or naming them.
    private func nopasswdByDefault(_ user: String) -> Bool {
        defaults.last { $0.users?.contains(user) != false }?.nopasswd ?? false
    }

    /// A named scope may mean rules it cannot be matched to: a user without a rule of
    /// their own, or one whom a group or `ALL` rule covers (for a group, any user rule).
    private func unreachedDefaults(_ rules: [SudoersRule]) -> [String] {
        defaults.filter(\.nopasswd).flatMap { setting in
            (setting.users ?? []).compactMap { name -> String? in
                let isGroup = Self.isGroup(name)
                let unreached = !rules.contains { $0.user == name } || rules.contains { rule in
                    !rule.nopasswd && rule.user != name
                        && (isGroup || rule.user == "ALL" || Self.isGroup(rule.user))
                }
                return unreached ? "Passwordless sudo setting may not be applied for user \(name): \(setting.line)" : nil
            }
        }
    }

    private static func isGroup(_ name: String) -> Bool {
        name.hasPrefix("%") || name.hasPrefix("+")
    }

    // MARK: - Rules

    /// Format: `users  hosts = (runas) [NOPASSWD:] commands [: hosts = commands]`
    private mutating func readRule(_ line: String) {
        let text = Substring(line)
        let groups = SudoersCommandSpec.hostGroups(text)
        var users: [String] = []
        for (number, group) in groups.enumerated() {
            guard !line.hasPrefix("@"),
                  let equals = SudoersText.bareIndices(group).first(where: { group[$0] == "=" }) else { return }
            var hosts = SudoersText.listWords(group[..<equals])
            if number == 0 {
                guard !hosts.isEmpty else { return }
                users = self.users(in: hosts.removeFirst(), line: line)
            }
            let host = hosts.isEmpty ? "ALL" : SudoersText.unquoted(hosts.joined(separator: " "))
            let specs = SudoersCommandSpec.list(group[group.index(after: equals)...], defaultRunAs: defaultRunAs)
            let commands = specs.flatMap { spec in
                Self.expand(spec.command, in: commandAliases).map { (command: $0, spec: spec) }
            }
            for user in users {
                for entry in commands {
                    grant(user: user, host: host, command: entry.command, spec: entry.spec)
                }
            }
        }
    }

    /// Collects the run-as lists of a command; `SudoersRunAs` decides which one counts.
    private mutating func grant(user: String, host: String, command: String, spec: SudoersCommandSpec) {
        // A denied command is never one the user may run without a password.
        let nopasswd = !command.hasPrefix("!") && (spec.nopasswd ?? nopasswdByDefault(user))
        let key = [user, host, command]
        let index = grantIndex[key] ?? grants.count
        if index == grants.count {
            grantIndex[key] = index
            grants.append(Grant(user: user, host: host, command: command))
        }
        grants[index].runAs.add(runAsMembers(spec.runAs), nopasswd: nopasswd)
    }
}

/// Quote, escape and position state while looking for the start of a comment.
private struct CommentScanner {
    let idsAllowedEverywhere: Bool
    private var quoted = false
    private var escaped = false
    private var afterEquals = false
    private var parentheses = 0

    init(idsAllowedEverywhere: Bool) {
        self.idsAllowedEverywhere = idsAllowedEverywhere
    }

    mutating func startsComment(_ character: Character, rest: Substring) -> Bool {
        if escaped {
            escaped = false
            return false
        }
        switch character {
        case "\\": escaped = true
        case "\"": quoted.toggle()
        case "=" where !quoted: afterEquals = true
        case "(" where !quoted: parentheses += 1
        case ")" where !quoted: parentheses -= 1
        case "#" where !quoted:
            let digits = rest.first == "-" ? rest.dropFirst() : rest
            let isID = digits.first.map { $0.isASCII && $0.isNumber } ?? false
            return !isID || (afterEquals && parentheses <= 0 && !idsAllowedEverywhere)
        default: break
        }
        return false
    }
}

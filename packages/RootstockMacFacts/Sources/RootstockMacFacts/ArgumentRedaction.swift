import Foundation

/// Redacts secret-looking values from command lines before they are recorded.
///
/// `argv[0]` is kept. In every later argument, including words inside a shell string, the
/// following are replaced with `<redacted>`: the value after a flag named like a secret
/// (`--password`, `-token`, `--api-key`, `sshpass -p`, ...), the value of `key=value` or a
/// JSON member when the name is one of a secret, credential headers, the password of
/// `-u user:password`, the userinfo, query and fragment of URLs with a scheme, and runs of
/// 20 or more hex or mixed-case base64 characters. The rest of each argument is kept.
/// Only the first `maximumInputLength` characters of an argument are looked at.
public enum ArgumentRedaction {
    static let placeholder = "<redacted>"
    /// Keeps the patterns fast on a huge argument.
    static let maximumInputLength = 4_096
    private static let urlPattern = try! NSRegularExpression(
        pattern: "(?<![A-Za-z0-9+.-])[0-9+.-]*+[A-Za-z][A-Za-z0-9+.-]*+://[^\\s\"'<>]++"
    )
    private static let tokenPattern = try! NSRegularExpression(pattern: "[A-Za-z0-9+_-]{20,}+={0,2}+")
    private static let userFlags: Set<String> = ["-u", "-U", "--user", "--proxy-user"]
    /// MySQL and MariaDB programs that take the password attached to `-p`.
    static let databaseClients = [
        "mysql", "mysqladmin", "mysqldump", "mysqlimport", "mysqlcheck", "mysqlshow", "mysqlslap", "mysqlpump",
        "mariadb", "mariadb-admin", "mariadb-dump", "mariadb-import", "mariadb-check",
    ]

    public static func redact(_ arguments: [String]) -> [String] {
        let bounded = arguments.enumerated().map { $0.offset == 0 ? $0.element : Self.bounded($0.element) }
        return bounded.indices.map { index in
            index > 0 ? redact(at: index, of: bounded) : bounded[index]
        }
    }

    private static func redact(at index: Int, of arguments: [String]) -> String {
        var argument = arguments[index]
        // `argv[0]` is a program name, never a flag that takes the next argument.
        let previous = index > 1 ? arguments[index - 1] : ""
        if isSecretFlag(previous) { return placeholder }
        if previous == "-p", followsSshpass(arguments, flagAt: index - 1) { return placeholder }
        if argument.hasPrefix("-p"), argument.count > 2,
           followsSshpass(arguments, flagAt: index) || isDatabasePassword(arguments, flagAt: index) {
            return "-p\(placeholder)"
        }
        if userFlags.contains(previous) {
            argument = redactUserPair(argument)
        } else if let flag = ["--user=", "--proxy-user="].first(where: argument.hasPrefix) {
            argument = flag + redactUserPair(String(argument.dropFirst(flag.count)))
        }
        // The string after `-c` is a command line: redacting from its first `=` would drop the command.
        let isCommandString = previous.range(of: "^-[A-Za-z]*c$", options: .regularExpression) != nil
            && argument.contains(where: \.isWhitespace)
        argument = redactURLs(argument)
        if !isCommandString { argument = redactKeyValue(argument) }
        return redactTokens(redactShellWords(argument))
    }

    /// A cron program name. Paths keep their long components so the file can still be found.
    public static func redactProgram(_ program: String) -> String {
        let redacted = redactKeyValue(redactURLs(bounded(program)))
        return program.hasPrefix("/") ? redacted : redactTokens(redacted)
    }

    /// A whole command line, as a login hook stores it.
    public static func redactCommandLine(_ command: String) -> String {
        redactTokens(redactShellWords(redactURLs(bounded(command))))
    }

    /// The head of a long argument. The word the cut would split is dropped, because half a
    /// secret is not recognised and could move into the recorded part.
    static func bounded(_ argument: String) -> String {
        guard argument.unicodeScalars.count > maximumInputLength else { return argument }
        let head = String(String.UnicodeScalarView(argument.unicodeScalars.prefix(maximumInputLength)))
        let whole = head.lastIndex(where: \.isWhitespace).map { String(head[...$0]) } ?? ""
        return whole + placeholder
    }

    /// Whether only options separate the flag at `flagAt` from an `sshpass` in front of it.
    private static func followsSshpass(_ arguments: [String], flagAt: Int) -> Bool {
        for argument in arguments[..<flagAt].reversed() {
            if (argument as NSString).lastPathComponent == "sshpass" { return true }
            if !argument.hasPrefix("-") { return false }
        }
        return false
    }

    /// A client name after `-u` is a user. A value like `3306:3306` is a port mapping
    /// (`docker run --name mysql -p3306:3306`), not a password.
    private static func isDatabasePassword(_ arguments: [String], flagAt: Int) -> Bool {
        let value = arguments[flagAt].dropFirst(2)
        let isPortMapping = value.contains(":") && value.allSatisfy { "0123456789.:".contains($0) }
        return !isPortMapping && arguments[..<flagAt].indices.contains { index in
            databaseClients.contains((arguments[index] as NSString).lastPathComponent)
                && (index == 0 || !userFlags.contains(arguments[index - 1]))
        }
    }

    /// True for `-x`/`--x` flags without an inline value whose name looks like a secret.
    static func isSecretFlag(_ argument: String) -> Bool {
        guard argument.hasPrefix("-"), !argument.contains("=") else { return false }
        return isSecretName(String(argument.drop { $0 == "-" }))
    }

    static func isSecretName(_ name: String) -> Bool {
        !name.isEmpty && secretName.firstMatch(in: name, range: NSRange(name.startIndex..., in: name)) != nil
    }

    /// `key=<redacted>` when the key (leading dashes ignored) looks like a secret.
    static func redactKeyValue(_ argument: String) -> String {
        guard let equals = argument.firstIndex(of: "=") else { return argument }
        let key = argument[..<equals]
        // A key with spaces is a command line; only its secret words are redacted.
        guard !key.contains(where: \.isWhitespace), isSecretName(String(key.drop { $0 == "-" })) else { return argument }
        return "\(key)=\(placeholder)"
    }

    /// Userinfo, query and fragment of every `scheme://` URL inside `argument`.
    static func redactURLs(_ argument: String) -> String {
        replacingMatches(of: urlPattern, in: argument) { redactURL($0) }
    }

    static func redactURL(_ url: String) -> String {
        guard let separator = url.range(of: "://") else { return url }
        let scheme = url[..<separator.upperBound]
        var rest = Substring(url[separator.upperBound...])
        var fragment = ""
        if let hash = rest.firstIndex(of: "#") {
            fragment = "#\(placeholder)"
            rest = rest[..<hash]
        }
        var query = ""
        if let question = rest.firstIndex(of: "?") {
            query = "?\(placeholder)"
            rest = rest[..<question]
        }
        let authorityEnd = rest.firstIndex(of: "/") ?? rest.endIndex
        if let at = rest[..<authorityEnd].lastIndex(of: "@") {
            rest = Substring("\(placeholder)@\(rest[rest.index(after: at)...])")
        }
        return "\(scheme)\(rest)\(query)\(fragment)"
    }

    /// Runs of 20+ characters that are all hex, or mix upper case, lower case and digits.
    static func redactTokens(_ argument: String) -> String {
        replacingMatches(of: tokenPattern, in: argument) { run in
            isTokenLike(run) ? placeholder : run
        }
    }

    static func isTokenLike(_ run: String) -> Bool {
        let body = String(run.drop { $0 == "-" }).trimmingCharacters(in: CharacterSet(charactersIn: "="))
        guard body.count >= 20 else { return false }
        if body.allSatisfy(\.isHexDigit) { return true }
        return body.contains(where: \.isUppercase) && body.contains(where: \.isLowercase)
            && body.contains(where: \.isNumber)
    }

    private static func replacingMatches(
        of expression: NSRegularExpression,
        in text: String,
        transform: (String) -> String
    ) -> String {
        var result = ""
        var cursor = text.startIndex
        for match in expression.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
            guard let range = Range(match.range, in: text) else { continue }
            result += text[cursor..<range.lowerBound]
            result += transform(String(text[range]))
            cursor = range.upperBound
        }
        return result + text[cursor...]
    }
}

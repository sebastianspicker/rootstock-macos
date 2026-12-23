import Foundation

/// The patterns. Each one either starts only at the head of a run or uses possessive
/// quantifiers, so that a long run of one character cannot make it slow.
extension ArgumentRedaction {
    private static let secretWords = #"(?:pass(?:w(?:or)?d)?|passphrase|pwd|secret|token|api[-_]?key"#
        + #"|auth|bearer|credentials?|private|key)"#

    static let secretName = expression("\(secretWords)$")

    /// A shell value: quoted stretches, `$(...)`, backticks, escapes and unquoted characters
    /// up to a space or operator.
    private static let shellValue = #"(?:"(?:\\.|[^"\\]++)*+"?|'[^']*+'?"#
        + #"|\$\((?:[^()]++|\([^()]*+\))*+\)?|`[^`]*+`?|\\.|[^\s;&|"'`\\$]++|\$(?!\())++"#

    private static let userFlag = #"(?<![A-Za-z0-9_-])(?:-u|-U|--user|--proxy-user)(?:=|[ \t]*+)"#
    /// A pair of numbers (`docker -u 501:20`) or a `date` format is not a user and password.
    private static let notAPair = #"(?![0-9]++:[0-9]++(?![^\s"';])|[+]?%)"#

    /// A database client, then at most 24 words up to its `-p`. The cap keeps long input fast.
    private static let beforeDatabaseFlag = #"(?<![A-Za-z0-9_.-])(?:"# + databaseClients.joined(separator: "|")
        + #")(?![A-Za-z0-9_-])["']?+(?:[ \t]++(?!["']?+(?-i:-p))"# + shellValue + #"){0,24}+[ \t]++"#
    /// `3306:3306` or `127.0.0.1:1:2` after `-p` publishes a port.
    private static let notAPortMapping = #"(?![0-9.]*+:[0-9.:]*+(?![^\s;&|"']))"#

    private static let rules: [(NSRegularExpression, String)] = [
        (expression(#"(?<![A-Za-z0-9-])((?:[A-Za-z0-9-]*token|authorization|proxy-authorization|cookie"#
            + #"|set-cookie|x-api-key)[ \t]*+:[ \t]*+)[^"'\r\n]++"#), "$1<redacted>"),
        (expression(#"("[A-Za-z0-9_.-]*"# + secretWords + #""[ \t]*+:[ \t]*+)"#
            + #"(?:"(?:\\.|[^"\\]++)*+"?|[0-9]++)"#), "$1\"<redacted>\""),
        (expression(#"(\\"[A-Za-z0-9_.-]*"# + secretWords + #"\\"[ \t]*+:[ \t]*+\\")"#
            + #"(?:[^\\]++|\\(?!").)*+"#), "$1<redacted>"),
        (expression("(\(userFlag)\"\(notAPair)[^\":/=]++:)(?!//)(?:\\\\.|[^\"\\\\]++)++"), "$1<redacted>"),
        (expression("(\(userFlag)'\(notAPair)[^':/=]++:)(?!//)[^']++"), "$1<redacted>"),
        (expression("(\(userFlag)\(notAPair)[^\\s:\"'/=]++:)(?!//)\(shellValue)"), "$1<redacted>"),
        (expression(#"((?<![A-Za-z0-9_-])sshpass(?:[ \t]++-(?!p)[a-z]++)*+[ \t]++-p[ \t]*+)"#
            + shellValue), "$1<redacted>"),
        // Only a lower-case `-p` with the value attached; `-P` is the port.
        (expression("(\(beforeDatabaseFlag)\"(?-i:-p))\(notAPortMapping)" + #"(?:\\.|[^"\\])++"#), "$1<redacted>"),
        (expression("(\(beforeDatabaseFlag)'(?-i:-p))\(notAPortMapping)[^']++"), "$1<redacted>"),
        (expression("(\(beforeDatabaseFlag)(?-i:-p))\(notAPortMapping)\(shellValue)"), "$1<redacted>"),
        (expression(#"(?<![A-Za-z0-9_-])(--?[A-Za-z0-9_-]*"# + secretWords + #")([ \t]++)(?!-)"#
            + shellValue), "$1$2<redacted>"),
        (expression(#"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]*"# + secretWords + ")=" + shellValue), "$1=<redacted>"),
    ]

    private static let userPair = expression(#"^(?![-+%]|[0-9]++:[0-9]++$)([^:/=]++:)(?!//).++$"#)

    /// Secrets that sit inside a longer argument, such as the string after `sh -c`.
    static func redactShellWords(_ argument: String) -> String {
        rules.reduce(argument) { replacing($1.0, in: $0, with: $1.1) }
    }

    /// `user:<redacted>` for the argument after `-u`; the password may contain spaces.
    static func redactUserPair(_ argument: String) -> String {
        replacing(userPair, in: argument, with: "$1<redacted>")
    }

    private static func expression(_ pattern: String) -> NSRegularExpression {
        // The patterns are literals, so a failure is a programming error.
        try! NSRegularExpression(pattern: pattern, options: [.caseInsensitive, .dotMatchesLineSeparators])
    }

    private static func replacing(
        _ expression: NSRegularExpression,
        in text: String,
        with template: String
    ) -> String {
        expression.stringByReplacingMatches(
            in: text, range: NSRange(text.startIndex..., in: text), withTemplate: template
        )
    }
}

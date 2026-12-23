import Foundation

/// Parses sandbox profile text (SBPL - Sandbox Profile Language) into
/// structured rules grouped by category.
///
/// SBPL profiles use a Scheme-like syntax with `(allow ...)` and `(deny ...)`
/// directives. This parser extracts the top-level directives and groups them
/// into: file-read, file-write, mach-lookup, network, and iokit categories.
///
/// Example SBPL:
///   (allow file-read* (subpath "/usr/share"))
///   (allow mach-lookup (global-name "com.apple.SecurityServer"))
///   (deny network-outbound)
public struct SandboxProfileParser {

    /// A parsed sandbox rule.
    public struct Rule {
        public let action: String    // "allow" or "deny"
        public let operation: String // e.g. "file-read*", "mach-lookup"
        public let filter: String    // the rest of the directive, or ""
    }

    /// Parse raw SBPL text into categorized string arrays.
    public func parse(_ profileText: String) -> CategorizedRules {
        let rules = extractRules(from: profileText)
        return categorize(rules)
    }

    /// Result of categorizing sandbox rules.
    public struct CategorizedRules {
        public var fileReadRules: [String] = []
        public var fileWriteRules: [String] = []
        public var machLookupRules: [String] = []
        public var networkRules: [String] = []
        public var iokitRules: [String] = []
    }

    // MARK: - Extraction

    /// Extract `(allow ...)` and `(deny ...)` directives from SBPL text, one rule per
    /// operation that a directive names.
    func extractRules(from text: String) -> [Rule] {
        let (scalars, closing) = scan(text)
        var rules: [Rule] = []
        var index = 0
        while index < scalars.count {
            guard let close = closing[index],
                  let parsed = parseRules(scalars, open: index, close: close, closing: closing) else {
                index += 1
                continue
            }
            rules += parsed
            index = close + 1
        }
        return rules
    }

    /// The text without comments, and where each parenthesis outside a string is closed.
    /// One pass, so that unbalanced or deeply nested input cannot make it slow.
    private func scan(_ text: String) -> (scalars: [Unicode.Scalar], closing: [Int: Int]) {
        var scalars: [Unicode.Scalar] = []
        var open: [Int] = []
        var closing: [Int: Int] = [:]
        var lexer = Lexer()
        for scalar in text.unicodeScalars where lexer.isCode(scalar) {
            if lexer.isStructural {
                if scalar == "(" {
                    open.append(scalars.count)
                } else if scalar == ")", let start = open.popLast() {
                    closing[start] = scalars.count
                }
            }
            scalars.append(scalar)
        }
        return (scalars, closing)
    }

    /// String, escape and comment state while reading SBPL.
    private struct Lexer {
        private var quoted = false
        private var escaped = false
        private var commented = false
        private var structural = false

        /// False for the characters of a `;` comment.
        mutating func isCode(_ scalar: Unicode.Scalar) -> Bool {
            structural = false
            if commented {
                commented = scalar != "\n"
                return !commented
            }
            if escaped {
                escaped = false
            } else if scalar == "\\" {
                escaped = true
            } else if scalar == "\"" {
                quoted.toggle()
            } else if !quoted {
                commented = scalar == ";"
                structural = !commented
            }
            return !commented
        }

        /// Whether the character just read can open or close a list.
        var isStructural: Bool { structural }
    }

    private func parseRules(
        _ scalars: [Unicode.Scalar],
        open: Int,
        close: Int,
        closing: [Int: Int]
    ) -> [Rule]? {
        guard let (action, actionEnd) = ruleAction(in: scalars, at: open + 1) else { return nil }
        var position = skip(scalars, from: actionEnd, while: isSpace)
        guard position > actionEnd else { return nil }
        position = skipModifiers(scalars, from: position, closing: closing)

        var operations: [String] = []
        while position < close {
            let end = skip(scalars, from: position, while: isOperationScalar)
            let word = String(String.UnicodeScalarView(scalars[position..<end]))
            // A word that is no known operation filters all operations before it.
            guard end > position, operations.isEmpty || Self.isOperation(word) else { break }
            operations.append(word)
            position = skip(scalars, from: end, while: isSpace)
            guard Self.isOperation(word) else { break }
        }
        guard !operations.isEmpty else { return nil }

        let filter = String(String.UnicodeScalarView(scalars[position..<close]))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return operations.map { Rule(action: action, operation: $0, filter: filter) }
    }

    /// Past leading `(with ...)` groups, which say how a rule acts, not what it covers.
    private func skipModifiers(_ scalars: [Unicode.Scalar], from start: Int, closing: [Int: Int]) -> Int {
        var position = start
        while let close = closing[position], scalars[position...].starts(with: "(with ".unicodeScalars) {
            position = skip(scalars, from: close + 1, while: isSpace)
        }
        return position
    }

    /// Beginnings of the operation names in SBPL.
    private static let operationFamilies = [
        "file-", "mach-", "network", "iokit", "process", "sysctl", "signal", "system-", "ipc-",
        "appleevent-", "user-preference", "file*", "hid-", "device-", "distributed-notification-",
        "job-creation", "lsopen", "authorization-", "generic-issue-extension", "darwin-notification-",
        "pseudo-tty", "nvram", "socket-", "syscall", "dynamic-code-generation", "boot-arg-", "fs-",
        "storage-", "opendirectory-", "load-unsigned-code", "qtn-",
    ]

    private static func isOperation(_ word: String) -> Bool {
        // Profiles name filter variables like operations (`mach-filter`).
        word == "default" || !word.hasSuffix("-filter") && operationFamilies.contains(where: word.hasPrefix)
    }

    private func skip(
        _ scalars: [Unicode.Scalar],
        from start: Int,
        while matches: (Unicode.Scalar) -> Bool
    ) -> Int {
        var position = start
        while position < scalars.count, matches(scalars[position]) { position += 1 }
        return position
    }

    private func isSpace(_ scalar: Unicode.Scalar) -> Bool { scalar.properties.isWhitespace }

    private func isOperationScalar(_ scalar: Unicode.Scalar) -> Bool {
        scalar == "_" || scalar == "-" || scalar == "*"
            || scalar.properties.isAlphabetic
            || scalar.properties.numericType != nil
    }

    private func ruleAction(in scalars: [Unicode.Scalar], at start: Int) -> (String, Int)? {
        for candidate in ["allow", "deny"] {
            let end = start + candidate.unicodeScalars.count
            if end <= scalars.count, String(String.UnicodeScalarView(scalars[start..<end])) == candidate {
                return (candidate, end)
            }
        }
        return nil
    }

    /// Categorize parsed rules by operation prefix.
    func categorize(_ rules: [Rule]) -> CategorizedRules {
        var result = CategorizedRules()

        for rule in rules {
            let display = formatRule(rule)
            let op = rule.operation.lowercased()

            if op.hasPrefix("file-read") {
                result.fileReadRules.append(display)
            } else if op.hasPrefix("file-write") {
                result.fileWriteRules.append(display)
            } else if op == "mach-lookup" || op == "mach-register" {
                result.machLookupRules.append(display)
            } else if op.hasPrefix("network") {
                result.networkRules.append(display)
            } else if op.hasPrefix("iokit") {
                result.iokitRules.append(display)
            }
            // Other operations (process-exec, signal, sysctl, etc.) are not
            // categorized in this version.
        }

        return result
    }

    /// Format a rule into a human-readable string.
    private func formatRule(_ rule: Rule) -> String {
        if rule.filter.isEmpty {
            return "(\(rule.action) \(rule.operation))"
        }
        return "(\(rule.action) \(rule.operation) \(rule.filter))"
    }
}

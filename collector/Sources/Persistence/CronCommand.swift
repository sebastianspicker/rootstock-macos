import Foundation

/// Finds the program a command line starts, with just enough shell syntax for the usual
/// forms. Where it is not clear which word that is, the first one is kept.
enum CronCommand {
    /// Any account can write its own crontab, so a chain of wrappers must not exhaust the stack.
    private static let maximumWrappers = 32

    /// The command as cron hands it to the shell: `\%` becomes `%`, and the first other
    /// `%` ends it, the rest being standard input.
    static func shellText(_ command: String) -> String {
        var text = ""
        var backslash = false
        for character in command {
            if character == "%" {
                guard backslash else { break }
                text.removeLast()
            }
            text.append(character)
            backslash = character == "\\" && !backslash
        }
        return text
    }

    static func program(of command: String) -> String? {
        var tokenizer = ShellTokenizer()
        command.forEach { tokenizer.consume($0) }
        return program(in: tokenizer.finish()[...], depth: 0)
    }

    private static func program(in tokens: ArraySlice<ShellToken>, depth: Int) -> String? {
        var index = tokens.startIndex
        while index < tokens.endIndex {
            switch tokens[index] {
            case .operation(let operation):
                index += isRedirection(operation) ? 2 : 1
            case .word(let word):
                if isAssignment(word) || isDescriptor(word, before: tokens[(index + 1)...].first) {
                    index += 1
                } else {
                    return resolve(word, rest: tokens[(index + 1)...], depth: depth)
                }
            }
        }
        return nil
    }

    /// The program behind `word` when it only prepares or runs another one.
    private static func resolve(_ word: String, rest: ArraySlice<ShellToken>, depth: Int) -> String {
        let name = (word as NSString).lastPathComponent
        switch name {
        case "cd", "pushd": return afterAnd(rest, depth: depth) ?? word
        case "[", "[[": return afterAnd(rest.drop { $0 != .word(name == "[" ? "]" : "]]") }, depth: depth) ?? word
        case "test": return afterAnd(rest, depth: depth) ?? word
        case "sudo": return afterSudoOptions(rest, depth: depth) ?? word
        case "sh", "bash", "zsh", "dash", "ksh":
            return script(in: rest, harmless: "^-[abefhiklmnptuvx]+$") ?? word
        case "perl", "ruby", "node", "osascript":
            return script(in: rest, harmless: "^-[w]$") ?? word
        default:
            guard name.hasPrefix("python") else { return word }
            return script(in: rest, harmless: "^-[uBEIOsS]+$") ?? word
        }
    }

    /// The next command when the first operator that is no redirection is `&&`.
    private static func afterAnd(_ tokens: ArraySlice<ShellToken>, depth: Int) -> String? {
        guard depth < maximumWrappers else { return nil }
        for (index, token) in zip(tokens.indices, tokens) {
            guard case .operation(let operation) = token, !isRedirection(operation) else { continue }
            return operation == "&&" ? program(in: tokens[(index + 1)...], depth: depth + 1) : nil
        }
        return nil
    }

    private static func afterSudoOptions(_ tokens: ArraySlice<ShellToken>, depth: Int) -> String? {
        guard depth < maximumWrappers else { return nil }
        var index = tokens.startIndex
        while index < tokens.endIndex, case .word(let word) = tokens[index] {
            if word.range(of: "^-[nEHkSbisAP]+$", options: .regularExpression) != nil || isAssignment(word) {
                index += 1
            } else if word.range(of: "^-[ughpCrtTRDU]", options: .regularExpression) != nil {
                index += word.count == 2 ? 2 : 1
            } else {
                return word.hasPrefix("-") ? nil : resolve(word, rest: tokens[(index + 1)...], depth: depth + 1)
            }
        }
        return nil
    }

    /// The script an interpreter runs: the first word after harmless flags, if it looks like a file.
    private static func script(in tokens: ArraySlice<ShellToken>, harmless: String) -> String? {
        for case .word(let word) in tokens.prefix(while: \.isWord) {
            if word.range(of: harmless, options: .regularExpression) != nil { continue }
            let isFile = !word.hasPrefix("-") && (word.contains("/") || word.contains("."))
            return isFile ? word : nil
        }
        return nil
    }

    private static func isRedirection(_ operation: String) -> Bool {
        operation.contains("<") || operation.contains(">")
    }

    /// The `2` of `2>file`.
    private static func isDescriptor(_ word: String, before next: ShellToken?) -> Bool {
        guard case .operation(let operation)? = next else { return false }
        return isRedirection(operation) && word.allSatisfy(\.isNumber)
    }

    private static func isAssignment(_ word: String) -> Bool {
        word.range(of: #"^[A-Za-z_][A-Za-z0-9_]*\+?="#, options: .regularExpression) != nil
    }
}

enum ShellToken: Equatable {
    case word(String)
    case operation(String)

    var isWord: Bool {
        if case .word = self { return true }
        return false
    }
}

/// Splits a command into words, without their quotes, and operators. Command substitutions
/// stay part of their word, so their text is never taken for a program.
private struct ShellTokenizer {
    private var tokens: [ShellToken] = []
    private var word = ""
    private var operation = ""
    private var quote: Character?
    private var escaped = false
    private var substitutionDepth = 0
    private var inBackticks = false

    mutating func consume(_ character: Character) {
        if escaped {
            append(character)
            escaped = false
        } else if character == "\\", quote != "'" {
            escaped = true
        } else if let open = quote {
            if character == open { quote = nil } else { append(character) }
        } else if character == "\"" || character == "'" {
            endOperation()
            quote = character
        } else {
            consumeUnquoted(character)
        }
    }

    mutating func finish() -> [ShellToken] {
        endWord()
        endOperation()
        return tokens
    }

    private mutating func consumeUnquoted(_ character: Character) {
        let nested = substitutionDepth > 0 || inBackticks
        if character == "`" { inBackticks.toggle() }
        if character == "(", word.hasSuffix("$") || substitutionDepth > 0 { substitutionDepth += 1 }
        if character == ")", substitutionDepth > 0 { substitutionDepth -= 1 }
        if nested || substitutionDepth > 0 {
            append(character)
        } else if ";&|()<>".contains(character) {
            endWord()
            // Parentheses never join a neighbouring operator.
            if "()".contains(character) || operation == "(" || operation == ")" { endOperation() }
            operation.append(character)
        } else if " \t\n".contains(character) {
            endWord()
            endOperation()
        } else {
            append(character)
        }
    }

    private mutating func append(_ character: Character) {
        endOperation()
        word.append(character)
    }

    private mutating func endWord() {
        if !word.isEmpty { tokens.append(.word(word)) }
        word = ""
    }

    private mutating func endOperation() {
        if !operation.isEmpty { tokens.append(.operation(operation)) }
        operation = ""
    }
}

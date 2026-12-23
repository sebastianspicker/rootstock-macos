import Foundation

/// The lines of a shell file. Only LF and CRLF end one; a form feed or U+2028 is content.
func shellFileLines(_ text: String) -> [Substring] {
    text.split(omittingEmptySubsequences: false) { $0 == "\n" || $0 == "\r\n" }
}

private let joinedLineCap = 65_536

/// Whether the text read so far ends inside a comment, read once, character by character.
private struct ShellLineState {
    var quote: UInt8?
    var ansi = false
    var escaped = false
    var wordStart = true
    var comment = false
    var previous: UInt8 = 0

    mutating func read(_ byte: UInt8) {
        defer { previous = byte }
        if comment { return }
        if escaped {
            (escaped, wordStart) = (false, false)
        } else if byte == UInt8(ascii: "\\") && (quote != UInt8(ascii: "'") || ansi) {
            escaped = true
        } else if let open = quote {
            if byte == open { (quote, ansi) = (nil, false) }
        } else {
            readUnquoted(byte)
        }
    }

    private mutating func readUnquoted(_ byte: UInt8) {
        if byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "'") {
            (quote, ansi, wordStart) = (byte, previous == UInt8(ascii: "$"), false)
        } else if byte == UInt8(ascii: "#") && wordStart {
            comment = true
        } else {
            wordStart = " \t;|&(".utf8.contains(byte)
        }
    }
}

/// The lines as bash reads them: one ending in an unescaped backslash continues on the next,
/// unless that backslash stands in a comment. `number` is that of the first line; the joined
/// length is capped.
func continuedShellLines(_ text: String) -> [(number: Int, text: String)] {
    var lines: [(number: Int, text: String)] = []
    var open = false
    var state = ShellLineState()
    for (index, raw) in shellFileLines(text).enumerated() {
        let continues = !raw.reversed().prefix { $0 == "\\" }.count.isMultiple(of: 2)
        let content = continues ? raw.dropLast() : raw
        if !open {
            lines.append((index + 1, ""))
            state = ShellLineState()
        }
        content.utf8.forEach { state.read($0) }
        // A comment ends with its line, or it could hide the command below it.
        open = continues && !state.comment && lines[lines.count - 1].text.utf8.count < joinedLineCap
        lines[lines.count - 1].text += open ? content : raw
    }
    return lines
}

/// The entries of `.zsh_history`. zsh writes a newline inside a command as a backslash before
/// it, so one backslash goes and the newline stays.
func zshHistoryLines(_ text: String) -> [(number: Int, text: String)] {
    var lines: [(number: Int, text: String)] = []
    var open = false
    for (index, raw) in shellFileLines(text).enumerated() {
        if open {
            lines[lines.count - 1].text += "\n"
        } else {
            lines.append((index + 1, ""))
        }
        open = raw.last == "\\" && lines[lines.count - 1].text.utf8.count < joinedLineCap
        lines[lines.count - 1].text += open ? raw.dropLast() : raw
    }
    return lines
}

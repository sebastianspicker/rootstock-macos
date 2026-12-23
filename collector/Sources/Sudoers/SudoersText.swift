import Foundation

/// The one reading of backslash escapes and double quotes for every part of a sudoers line.
enum SudoersText {
    /// Positions of the characters that act as syntax: neither escaped nor inside quotes.
    static func bareIndices(_ text: Substring) -> [String.Index] {
        var indices: [String.Index] = []
        var quoted = false
        var escaped = false
        for index in text.indices {
            if escaped {
                escaped = false
            } else if text[index] == "\\" {
                escaped = true
            } else if text[index] == "\"" {
                quoted.toggle()
            } else if !quoted {
                indices.append(index)
            }
        }
        return indices
    }

    /// The pieces between bare separators, empty ones included.
    static func split(_ text: Substring, where isSeparator: (Character) -> Bool) -> [Substring] {
        var pieces: [Substring] = []
        var start = text.startIndex
        for index in bareIndices(text) where isSeparator(text[index]) {
            pieces.append(text[start..<index])
            start = text.index(after: index)
        }
        pieces.append(text[start...])
        return pieces
    }

    static func words(_ text: Substring) -> [Substring] {
        split(text, where: isBlank).filter { !$0.isEmpty }
    }

    /// The members of a comma-separated list, blank ones dropped.
    static func list(_ text: Substring) -> [String] {
        split(text) { $0 == "," }
            .map { words($0).joined(separator: " ") }
            .filter { !$0.isEmpty }
    }

    /// `a, b c, d` as `["a,b", "c,d"]`: words that commas do not hold together stay apart.
    static func listWords(_ text: Substring) -> [Substring] {
        let compact = split(text) { $0 == "," }
            .map { words($0).joined(separator: " ") }
            .joined(separator: ",")
        return words(Substring(compact))
    }

    /// The name as sudo sees it, without quotes and escaping backslashes.
    static func unquoted(_ text: String) -> String {
        var result = ""
        var escaped = false
        for character in text {
            if escaped {
                result.append(character)
                escaped = false
            } else if character == "\\" {
                escaped = true
            } else if character != "\"" {
                result.append(character)
            }
        }
        return result
    }

    /// A leading run of `!`: whether it negates, and what it applies to.
    static func negation(_ item: String) -> (negated: Bool, name: String) {
        let prefix = item.prefix { $0 == "!" || isBlank($0) }
        return (prefix.filter { $0 == "!" }.count % 2 == 1, String(item.dropFirst(prefix.count)))
    }

    static func isBlank(_ character: Character) -> Bool {
        character == " " || character == "\t"
    }
}

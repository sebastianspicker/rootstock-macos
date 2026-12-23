import Foundation

/// Evidence is untrusted: these escapers apply where it is shown. Stored values stay unchanged.
public enum OutputEscaping {
    /// One readable line, for the terminal and for custody notes: control, invisible and leading
    /// combining characters are written as `\u{...}`.
    public static func terminal(_ text: String) -> String {
        var result = ""
        var previous: Unicode.Scalar = "/"
        for scalar in text.unicodeScalars {
            if needsEscape(scalar, after: previous) {
                result += "\\u{\(String(scalar.value, radix: 16))}"
            } else {
                result.unicodeScalars.append(scalar)
            }
            previous = scalar
        }
        return result
    }

    /// Text placed into a Markdown heading, table cell or list item. Works on scalars, so a
    /// combining mark cannot hide the character in front of it.
    public static func markdown(_ text: String) -> String {
        var result = ""
        for scalar in terminal(text).unicodeScalars {
            switch scalar {
            case "&": result += "&amp;"
            case "<": result += "&lt;"
            case ">": result += "&gt;"
            case "\\", "|", "`", "[", "]", "*", "_", "~":
                result += "\\"
                result.unicodeScalars.append(scalar)
            default: result.unicodeScalars.append(scalar)
            }
        }
        return result
    }

    private static func needsEscape(_ scalar: Unicode.Scalar, after previous: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator: return true
        case .nonspacingMark, .spacingMark, .enclosingMark: return previous == "/" || previous == " "
        default: return false
        }
    }
}

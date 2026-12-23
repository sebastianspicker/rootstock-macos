import Foundation

/// Where the command of one segment stands, and what it does with the download.
extension ShellDownload {
    /// A command that runs another one: its options that take a value, and how many
    /// operands of its own stand before the command.
    private struct Wrapper {
        let valued: Set<String>
        var operands = 0

        /// The words an option takes up, itself included. A value may close a cluster: `-Eu root`.
        func length(of option: String) -> Int {
            if valued.contains(option) { return 2 }
            let letters = option.dropFirst()
            guard !option.hasPrefix("--"), letters.allSatisfy(\.isLetter) else { return 1 }
            let first = letters.firstIndex { valued.contains("-\($0)") }
            return first.map { letters.index(after: $0) == letters.endIndex } == true ? 2 : 1
        }
    }

    private static let wrappers: [String: Wrapper] = [
        "sudo": Wrapper(valued: ["-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-D", "-R", "-T"]),
        "env": Wrapper(valued: ["-u", "-S", "-C", "-P"]), "command": Wrapper(valued: []),
        "exec": Wrapper(valued: ["-a"]), "nohup": Wrapper(valued: []), "time": Wrapper(valued: ["-o", "-f"]),
        "nice": Wrapper(valued: ["-n"]), "arch": Wrapper(valued: ["-e", "-d"]),
        "timeout": Wrapper(valued: ["-s", "-k", "--signal", "--kill-after"], operands: 1),
        "xargs": Wrapper(valued: ["-I", "-n", "-P", "-L", "-s", "-E", "-R", "-J", "-S", "-a", "-d"]),
    ]

    static let keywords: Set<String> = ["then", "do", "else", "elif", "if", "while", "until", "!", "{"]

    static func name(_ text: String) -> String {
        guard let slash = text.utf8.lastIndex(of: UInt8(ascii: "/")) else { return text.lowercased() }
        return text[text.utf8.index(after: slash)...].lowercased()
    }

    static func path(_ text: String) -> String {
        text.hasPrefix("./") ? String(text.dropFirst(2)) : text
    }

    private static func isAssignment(_ text: String) -> Bool {
        guard let equals = text.firstIndex(of: "="), equals != text.startIndex else { return false }
        return text[..<equals].allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
    }

    static func commandIndex(_ words: [Word]) -> Int? {
        var index = 0
        var wrapper: Wrapper?
        var operands = 0
        while index < words.count {
            let text = words[index].text
            if let next = wrappers[name(text)] {
                (wrapper, operands) = (next, next.operands)
                index += 1
            } else if let current = wrapper, text.hasPrefix("-") {
                index += current.length(of: text)
            } else if operands > 0 || keywords.contains(text) || isAssignment(text) {
                operands -= 1
                index += 1
            } else {
                return index
            }
        }
        return nil
    }

    mutating func judge(_ segment: Segment, command: Int?, fed: Bool) {
        if let command {
            let word = segment.words[command].text
            let arguments = segment.words[(command + 1)...]
            run(word, arguments, piped: fed || segment.inputFetches)
            if Self.name(word) == tool { save(downloads: arguments) }
            if fed && Self.name(word) == "tee" { save(arguments.map(\.text).filter { !$0.hasPrefix("-") }) }
        }
        if segment.fetches || fed { save(segment.outputs) }
    }

    private mutating func save(_ paths: [String]) {
        if !paths.isEmpty { saved.formUnion(paths.map(Self.path)) }
    }

    private mutating func run(_ command: String, _ arguments: ArraySlice<Word>, piped: Bool) {
        let name = Self.name(command)
        if !saved.isEmpty && saved.contains(Self.path(command)) { found = true }
        if name == "eval" {
            found = found || arguments.contains { $0.fetches } || reruns(arguments.map(\.text).joined(separator: " "))
        } else if name == "alias" {
            found = found || arguments.contains { alias in
                alias.text.firstIndex(of: "=").map { reruns(String(alias.text[alias.text.index(after: $0)...])) } == true
            }
        } else if let syntax = Self.syntax(of: name) {
            found = found || runsDownload(Self.invocation(syntax, arguments), piped: piped)
        }
    }

    /// Whether a command line given as text does the same, at most three levels deep.
    private func reruns(_ text: String) -> Bool {
        depth < 3 && Self.runs(tool, in: text, depth: depth + 1)
    }

    private func runsDownload(_ call: Invocation, piped: Bool) -> Bool {
        if piped && call.readsItsInput { return true }
        if call.program?.fetches == true || call.script?.fetches == true { return true }
        if let file = call.script ?? call.program, !saved.isEmpty, saved.contains(Self.path(file.text)) { return true }
        guard call.isShell, let line = call.program else { return false }
        return reruns(line.text)
    }
}

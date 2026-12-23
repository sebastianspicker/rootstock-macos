import Foundation

/// How a shell or interpreter is told what to run.
extension ShellDownload {
    struct Syntax {
        /// Letters whose value is the program text.
        var program: Set<Character> = []
        var valued: Set<Character> = []
        var module: Set<Character> = []
        var longProgram: Set<String> = []
        var longValued: Set<String> = []
        /// A shell: `-c` makes the operand the command line, `-s` reads the input.
        var isShell = false
        /// Without a program of its own it reads one from its input.
        var readsInput = true
    }

    struct Invocation {
        var program: Word?
        var script: Word?
        var stdin = false
        var module = false
        var command = false
        var isShell = false
        var readsInput = true

        var readsItsInput: Bool {
            stdin || readsInput && program == nil && script == nil && !module && !command
        }
    }

    private static let shell = Syntax(valued: ["o", "O"], longValued: ["--rcfile", "--init-file"], isShell: true)
    private static let syntaxes: [String: Syntax] = [
        "sh": shell, "bash": shell, "zsh": shell, "dash": shell, "ksh": shell, "csh": shell, "tcsh": shell, "fish": shell,
        "source": Syntax(readsInput: false), ".": Syntax(readsInput: false),
        "perl": Syntax(program: ["e", "E"], valued: ["I"]), "ruby": Syntax(program: ["e"], valued: ["I", "r"]),
        "node": Syntax(program: ["e", "p"], valued: ["r"], longProgram: ["--eval", "--print"], longValued: ["--require"]),
        "php": Syntax(program: ["r"], valued: ["d"]), "osascript": Syntax(program: ["e"], valued: ["l", "s"]),
    ]

    static func syntax(of name: String) -> Syntax? {
        name.hasPrefix("python") ? Syntax(program: ["c"], valued: ["W", "X"], module: ["m"]) : syntaxes[name]
    }

    static func invocation(_ syntax: Syntax, _ arguments: ArraySlice<Word>) -> Invocation {
        var call = Invocation(isShell: syntax.isShell, readsInput: syntax.readsInput)
        var index = arguments.startIndex
        var options = true
        while index < arguments.endIndex && call.program == nil && !call.module {
            let word = arguments[index]
            index += 1
            if options && word.text == "--" {
                options = false
            } else if options && isOption(word.text, syntax) {
                index += read(word, syntax, arguments[index...].first, into: &call)
            } else {
                call.script = word
                break
            }
        }
        return settled(call)
    }

    private static func isOption(_ text: String, _ syntax: Syntax) -> Bool {
        text.count > 1 && (text.hasPrefix("-") || syntax.isShell && text.hasPrefix("+"))
    }

    private static func settled(_ call: Invocation) -> Invocation {
        var call = call
        if call.command { (call.program, call.script) = (call.script, nil) }
        if call.script?.text == "-" || call.script?.text == "/dev/stdin" { call.stdin = true }
        // After `-s` the operands are arguments, not a script.
        if call.stdin { call.script = nil }
        return call
    }

    /// Reads one option; returns how many of the following words it took.
    private static func read(_ word: Word, _ syntax: Syntax, _ next: Word?, into call: inout Invocation) -> Int {
        if word.text.hasPrefix("--") {
            if syntax.longProgram.contains(word.text) { call.program = next }
            return syntax.longProgram.contains(word.text) || syntax.longValued.contains(word.text) ? 1 : 0
        }
        let letters = Array(word.text.dropFirst())
        for (offset, letter) in letters.enumerated() {
            let last = offset == letters.count - 1
            if syntax.program.contains(letter) {
                call.program = last ? next : word
                return last ? 1 : 0
            }
            if syntax.module.contains(letter) || syntax.valued.contains(letter) {
                call.module = call.module || syntax.module.contains(letter)
                return last ? 1 : 0
            }
            if syntax.isShell { readShell(letter, into: &call) }
        }
        return 0
    }

    private static func readShell(_ letter: Character, into call: inout Invocation) {
        if letter == "c" { call.command = true }
        if letter == "s" { call.stdin = true }
    }
}

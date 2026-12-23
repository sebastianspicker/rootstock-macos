import Foundation

/// Whether what `tool` fetches is handed to a shell or interpreter: piped, substituted, or
/// saved and then run. A suspect writes these lines, so each is read in one pass.
struct ShellDownload {
    struct Word {
        var bytes: [UInt8] = []
        var text = ""
        /// A substitution inside this word runs the tool.
        var fetches = false
        var started = false
    }

    enum Redirect { case input, output }

    struct Segment {
        var words: [Word] = []
        var word = Word()
        var outputs: [String] = []
        var redirect: Redirect?
        var fetches = false
        var inputFetches = false
        /// Only `then`, `do`, `!` and the like so far, so a command may still start.
        var keywordsOnly = true
    }

    enum Closer { case line, parenthesis, brace, substitution, backtick }

    struct Frame {
        var closer = Closer.line
        var quoted = false
        var segment = Segment()
        /// The tool stands earlier in the pipeline of the current segment.
        var fed = false
        /// What a new pipeline of this group starts with.
        var inherited = false
        var sawTool = false
    }

    let tool: String
    let depth: Int
    var current = Frame()
    var parents: [Frame] = []
    var saved: Set<String> = []
    var found = false

    static func runs(_ tool: String, in line: String, depth: Int = 0) -> Bool {
        var scanner = ShellDownload(tool: tool, depth: depth)
        scanner.scan(Array(line.utf8))
        return scanner.found
    }

    private mutating func scan(_ bytes: [UInt8]) {
        var index = 0
        while index < bytes.count && !found {
            index += current.quoted ? quotedStep(bytes, index) : unquotedStep(bytes, index)
        }
        while !parents.isEmpty { close() }
        endWord()
        endSegment(pipe: false)
    }

    private mutating func append(_ byte: UInt8) {
        current.segment.word.bytes.append(byte)
        current.segment.word.started = true
    }

    private mutating func quotedStep(_ bytes: [UInt8], _ index: Int) -> Int {
        let next = index + 1 < bytes.count ? bytes[index + 1] : 0
        switch bytes[index] {
        case UInt8(ascii: "\""): current.quoted = false
        case UInt8(ascii: "\\"):
            if next != UInt8(ascii: "\n") { append(next) }
            return 2
        default: return substitutionStep(bytes[index], next) ?? literal(bytes[index])
        }
        return 1
    }

    private mutating func literal(_ byte: UInt8) -> Int {
        append(byte)
        return 1
    }

    /// `$(` and backticks, which run inside double quotes as well.
    private mutating func substitutionStep(_ byte: UInt8, _ next: UInt8) -> Int? {
        if byte == UInt8(ascii: "$") && next == UInt8(ascii: "(") {
            open(.substitution)
            return 2
        }
        guard byte == UInt8(ascii: "`") else { return nil }
        if current.closer == .backtick { close() } else { open(.backtick) }
        return 1
    }

    private mutating func unquotedStep(_ bytes: [UInt8], _ index: Int) -> Int {
        let next = index + 1 < bytes.count ? bytes[index + 1] : 0
        switch bytes[index] {
        case UInt8(ascii: " "), UInt8(ascii: "\t"): endWord()
        case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "'"): return quoteStep(bytes, index)
        case UInt8(ascii: "#") where !current.segment.word.started: return commentLength(bytes, index)
        case UInt8(ascii: "("), UInt8(ascii: ")"): return parenthesisStep(bytes[index], next)
        case UInt8(ascii: "|"), UInt8(ascii: ";"), UInt8(ascii: "\n"): return operatorStep(bytes[index], next)
        case UInt8(ascii: "$") where next == UInt8(ascii: "'"): return ansiStep(bytes, index)
        case UInt8(ascii: "&"), UInt8(ascii: "<"), UInt8(ascii: ">"): return redirectOrOperator(bytes, index)
        default: return substitutionStep(bytes[index], next) ?? literal(bytes[index])
        }
        return 1
    }

    /// Nothing to end at a newline: the one after `|` continues the pipeline.
    private var isBlankSegment: Bool {
        current.segment.words.isEmpty && !current.segment.word.started && !current.segment.fetches
    }

    private func commentLength(_ bytes: [UInt8], _ index: Int) -> Int {
        (bytes[index...].firstIndex(of: UInt8(ascii: "\n")) ?? bytes.count) - index
    }

    /// `$'…'`, where a backslash keeps a quote from ending the word.
    private mutating func ansiStep(_ bytes: [UInt8], _ index: Int) -> Int {
        current.segment.word.started = true
        var end = index + 2
        while end < bytes.count && bytes[end] != UInt8(ascii: "'") {
            if bytes[end] == UInt8(ascii: "\\") && end + 1 < bytes.count { end += 1 }
            append(bytes[end])
            end += 1
        }
        return end - index + 1
    }

    private mutating func quoteStep(_ bytes: [UInt8], _ index: Int) -> Int {
        if bytes[index] == UInt8(ascii: "\\") && index + 1 < bytes.count && bytes[index + 1] == UInt8(ascii: "\n") { return 2 }
        current.segment.word.started = true
        switch bytes[index] {
        case UInt8(ascii: "\""):
            current.quoted = true
            return 1
        case UInt8(ascii: "\\"):
            if index + 1 < bytes.count { append(bytes[index + 1]) }
            return 2
        default:
            let end = bytes[(index + 1)...].firstIndex(of: UInt8(ascii: "'")) ?? bytes.count
            current.segment.word.bytes.append(contentsOf: bytes[(index + 1)..<end])
            return end - index + 1
        }
    }

    private mutating func parenthesisStep(_ byte: UInt8, _ next: UInt8) -> Int {
        if byte == UInt8(ascii: "(") {
            endWord()
            // `name()` defines a function; its body follows.
            if next == UInt8(ascii: ")") && current.segment.words.count == 1 {
                current.segment = Segment()
                return 2
            }
            open(.parenthesis)
        } else if current.closer == .parenthesis || current.closer == .substitution {
            close()
        } else {
            endSegment(pipe: false)
        }
        return 1
    }

    private mutating func operatorStep(_ byte: UInt8, _ next: UInt8) -> Int {
        if byte == UInt8(ascii: "\n") && isBlankSegment { return 1 }
        endWord()
        let alternative = byte == UInt8(ascii: "|") && next == UInt8(ascii: "|")
        let pipe = byte == UInt8(ascii: "|") && !alternative
        endSegment(pipe: pipe)
        return alternative || pipe && next == UInt8(ascii: "&") ? 2 : 1
    }

    private mutating func redirectOrOperator(_ bytes: [UInt8], _ index: Int) -> Int {
        let byte = bytes[index]
        let next = index + 1 < bytes.count ? bytes[index + 1] : 0
        if next == UInt8(ascii: "(") && byte != UInt8(ascii: "&") {
            open(.substitution)
            return 2
        }
        if byte == UInt8(ascii: "&") && next != UInt8(ascii: ">") {
            let length = operatorStep(byte, next)
            return next == UInt8(ascii: "&") ? 2 : length
        }
        return redirectStep(bytes, index)
    }

    private mutating func redirectStep(_ bytes: [UInt8], _ index: Int) -> Int {
        // Digits before a redirection name a file descriptor, not a word.
        let word = current.segment.word
        if !word.bytes.isEmpty && !word.fetches && word.bytes.allSatisfy({ (48...57).contains($0) }) {
            current.segment.word = Word()
        }
        endWord()
        var length = 1
        let marks: Set<UInt8> = [UInt8(ascii: "<"), UInt8(ascii: ">"), UInt8(ascii: "&")]
        while length < 3 && index + length < bytes.count && marks.contains(bytes[index + length]) { length += 1 }
        current.segment.redirect = bytes[index] == UInt8(ascii: "<") ? .input : .output
        return length
    }

    private mutating func endWord() {
        var word = current.segment.word
        current.segment.word = Word()
        guard word.started else { return }
        word.text = String(decoding: word.bytes, as: UTF8.self)
        word.bytes = []
        if let redirect = current.segment.redirect { return redirected(word, redirect) }
        if braceStep(word.text) { return }
        current.segment.fetches = current.segment.fetches || word.fetches
        current.segment.keywordsOnly = current.segment.keywordsOnly && Self.keywords.contains(word.text)
        current.segment.words.append(word)
    }

    private mutating func redirected(_ word: Word, _ redirect: Redirect) {
        current.segment.redirect = nil
        if redirect == .output {
            current.segment.outputs.append(word.text)
        } else if word.fetches {
            current.segment.inputFetches = true
        }
    }

    private mutating func braceStep(_ text: String) -> Bool {
        guard current.segment.keywordsOnly else { return false }
        if text == "{" {
            open(.brace)
        } else if text == "}" && current.closer == .brace {
            close()
        } else {
            return false
        }
        return true
    }

    private mutating func open(_ closer: Closer) {
        let group = closer == .parenthesis || closer == .brace
        if !group { current.segment.word.started = true }
        let fed = group && current.fed
        parents.append(current)
        current = Frame(closer: closer, fed: fed, inherited: fed)
    }

    private mutating func close() {
        endWord()
        endSegment(pipe: false)
        guard let parent = parents.popLast() else { return }
        let child = current
        current = parent
        guard child.sawTool else { return }
        current.segment.fetches = true
        if child.closer == .substitution || child.closer == .backtick { current.segment.word.fetches = true }
    }

    private mutating func endSegment(pipe: Bool) {
        var segment = current.segment
        let command = Self.commandIndex(segment.words)
        // The tool counts where it is run, not where its name is an argument.
        segment.fetches = segment.fetches || command.map { Self.name(segment.words[$0].text) == tool } == true
        judge(segment, command: command, fed: current.fed)
        current.sawTool = current.sawTool || segment.fetches
        current.fed = pipe ? current.fed || segment.fetches : current.inherited
        current.segment = Segment()
    }
}

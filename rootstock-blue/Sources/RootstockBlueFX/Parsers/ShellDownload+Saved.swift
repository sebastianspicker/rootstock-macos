import Foundation

/// The files `curl` and `wget` are told to write.
extension ShellDownload {
    /// The letters of each tool's options that take a value.
    private static let curlValued = Set("oHdXAeuFTbcDKmwxYyzrECPQUht")
    private static let wgetValued = Set("OoaiPtTUeBARDIXQwl")

    private struct Outputs {
        var files: [String] = []
        /// The name comes from the address.
        var remote: Bool
    }

    mutating func save(downloads arguments: ArraySlice<Word>) {
        let words = arguments.map(\.text)
        var outputs = Outputs(remote: tool == "wget")
        for (index, word) in words.enumerated() {
            read(word, index + 1 < words.count ? words[index + 1] : nil, into: &outputs)
        }
        saved.formUnion(outputs.files.map(Self.path))
        if outputs.remote { saved.formUnion(words.compactMap(Self.remoteName)) }
    }

    private func read(_ word: String, _ next: String?, into outputs: inout Outputs) {
        guard word.hasPrefix("-") else { return }
        if word.hasPrefix("--") { return readLong(word, next, into: &outputs) }
        let (letter, valued): (Character, Set<Character>) = tool == "curl" ? ("o", Self.curlValued) : ("O", Self.wgetValued)
        let letters = word.dropFirst()
        let first = letters.firstIndex { valued.contains($0) }
        if tool == "curl" && letters[..<(first ?? letters.endIndex)].contains("O") { outputs.remote = true }
        guard let first, letters[first] == letter else { return }
        let attached = String(letters[letters.index(after: first)...])
        add(attached.isEmpty ? next : attached, to: &outputs)
    }

    private func readLong(_ word: String, _ next: String?, into outputs: inout Outputs) {
        let long = tool == "curl" ? "--output" : "--output-document"
        if tool == "curl" && word.hasPrefix("--remote-name") { outputs.remote = true }
        if word == long { add(next, to: &outputs) }
        if word.hasPrefix(long + "=") { add(String(word.dropFirst(long.count + 1)), to: &outputs) }
    }

    /// For `wget` a stated document replaces the name from the address.
    private func add(_ file: String?, to outputs: inout Outputs) {
        guard let file else { return }
        outputs.files.append(file)
        if tool == "wget" { outputs.remote = false }
    }

    /// The last path part of an address, without query and fragment.
    private static func remoteName(_ word: String) -> String? {
        let address = word.prefix { $0 != "?" && $0 != "#" }
        let location = address.range(of: "://").map { address[$0.upperBound...] } ?? address
        let parts = location.split(separator: "/")
        let isAddress = location.startIndex != address.startIndex || parts.first?.contains(".") == true
        guard !word.hasPrefix("-"), isAddress, parts.count > 1 else { return nil }
        return parts.last.map(String.init)
    }
}

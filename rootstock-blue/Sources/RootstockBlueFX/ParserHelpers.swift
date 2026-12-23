import Foundation
import RootstockBlueCore

// MARK: - Scalar coercion (shared by FX parsers / IR posture)

/// Coerce JSON/plist scalar to `String`.
func stringish(_ value: Any?) -> String? {
    if let s = value as? String { return s }
    if let n = value as? NSNumber { return n.stringValue }
    return nil
}

/// Alias used by some inventory parsers.
func stringValue(_ any: Any?) -> String? {
    stringish(any)
}

/// Coerce JSON/plist scalar to `Bool`.
func boolish(_ value: Any?) -> Bool? {
    if let b = value as? Bool { return b }
    if let n = value as? NSNumber { return n.boolValue }
    if let s = value as? String {
        switch s.lowercased() {
        case "true", "yes", "1", "on", "enabled": return true
        case "false", "no", "0", "off", "disabled": return false
        default: return nil
        }
    }
    return nil
}

/// Parse ISO-8601 timestamps (with or without fractional seconds). A date outside the range
/// of `Epochs.unixDate` becomes the epoch value, since a case refuses such an event.
func parseDate(_ any: Any?) -> Date? {
    if let d = any as? Date { return Epochs.unixDate(d.timeIntervalSince1970) }
    if let s = any as? String {
        return isoDate(s).map { Epochs.unixDate($0.timeIntervalSince1970) }
    }
    if let n = any as? NSNumber {
        let v = n.doubleValue
        // Heuristic: ms vs seconds
        if v > 1e12 { return Epochs.unixDate(v / 1000.0) }
        if v > 1e9 { return Epochs.unixDate(v) }
    }
    return nil
}

private func isoDate(_ text: String) -> Date? {
    if let date = ISO8601DateFormatter().date(from: text) { return date }
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return fractional.date(from: text)
}

/// The first of `values` that is a usable time, so that a bad key does not hide a later one.
func firstDate(_ values: Any?...) -> Date? {
    values.lazy.compactMap { parseDate($0) }.first { $0 != Date(timeIntervalSince1970: 0) }
}

/// The one rule for where an event's time comes from: an event without one keeps the epoch
/// value and says so, and one dated by its file's modification time says that.
/// Every parser builds its events here.
func parsedEvent(
    identity: EventEnvelope.Identity,
    capture: EventEnvelope.Capture,
    payload: EventEnvelope.Payload,
    fromFileTime: Bool = false
) -> EventEnvelope {
    var event = EventEnvelope(identity: identity, capture: capture, payload: payload)
    if capture.eventTime == Date(timeIntervalSince1970: 0) {
        event.fields["timestamp_missing"] = "true"
    } else if fromFileTime {
        event.fields["timestamp_source"] = "file_mtime"
    }
    return event
}

/// Builds a parsed record's event at the record's own time. A record without a parseable
/// timestamp gets the epoch value, never the parse time; `make` must use `parsedEvent`.
func recordEvent(at rawTime: Any?, _ make: (Date) -> EventEnvelope) -> EventEnvelope {
    make(parseDate(rawTime) ?? Date(timeIntervalSince1970: 0))
}

/// True for a key that is missing or JSON `null`.
func absent(_ value: Any?) -> Bool {
    value == nil || value is NSNull
}

/// `text` cut to at most `limit` UTF-8 bytes, between scalars. A character count would not
/// bound it, because one character can hold any number of combining marks.
func capped(_ text: String, utf8 limit: Int) -> String {
    guard text.utf8.count > limit else { return text }
    var end = text.utf8.index(text.utf8.startIndex, offsetBy: limit)
    while end.samePosition(in: text.unicodeScalars) == nil { text.utf8.formIndex(before: &end) }
    return String(text.unicodeScalars[..<end])
}

/// The path of a `file://` URL string; any other value is returned as it is.
func filePath(fromURLString value: String) -> String {
    guard value.hasPrefix("file://"), let url = URL(string: value) else { return value }
    return url.path
}

/// Infer macOS username from a path containing `/Users/<name>/…`.
/// The path is one a record states; for a file in the evidence use `ArtifactRoot.user(of:)`.
func inferUser(from path: String) -> String? {
    let parts = path.split(separator: "/").map(String.init)
    if let idx = parts.lastIndex(of: "Users"), idx + 1 < parts.count {
        let candidate = parts[idx + 1]
        if candidate != "Shared" && !candidate.hasPrefix(".") {
            return candidate
        }
    }
    return nil
}

/// Coerce JSON/plist array-ish values to `[String]`.
func stringArray(_ value: Any?) -> [String] {
    if let a = value as? [String] { return a }
    if let a = value as? [Any] {
        return a.compactMap { stringish($0) }
    }
    if let s = value as? String {
        return s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
    return []
}

// MARK: - JSON / plist I/O

/// Thread-safe collector for artifact read/parse failures; surfaced by `ForensicsEngine`.
public final class ArtifactFailureLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String] = []
    private var recorded: Set<String> = []
    private var remarks: [String] = []

    public init() {}

    /// Records a note once; parsers that read the same artifact do not inflate the count.
    public func record(_ note: String) {
        lock.lock()
        defer { lock.unlock() }
        guard recorded.insert(note).inserted else { return }
        entries.append(note)
    }

    /// Records, once, something the analyst should know that is no failure.
    public func note(_ text: String) {
        lock.lock()
        defer { lock.unlock() }
        if !remarks.contains(text) { remarks.append(text) }
    }

    public func notes() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return remarks
    }

    /// Passes failures and notes on to the log of a caller.
    public func forward(to log: ArtifactFailureLog) {
        snapshot().forEach(log.record)
        notes().forEach(log.note)
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        entries.removeAll()
        recorded.removeAll()
        remarks.removeAll()
    }

    public func snapshot() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }
}

/// Whether one of `words` stands alone in a name, path or identifier, between separators.
/// A substring would make `implant` of "implantation" and `evil` of "medevil".
func namesSuspectWord(_ text: String, _ words: Set<String>) -> Bool {
    text.lowercased().split { !$0.isLetter && !$0.isNumber }.contains { words.contains(String($0)) }
}

/// Paste and tunnel services; the names below them count too.
private let pasteAndTunnelHosts = [
    "pastebin.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok.dev", "trycloudflare.com", "raw.githubusercontent.com",
]

func namesPasteOrTunnelHost(_ value: String) -> Bool {
    // Without "//" a host with a port would read as a scheme.
    let url = URL(string: value.contains("://") ? value : "//" + value)
    let host = "." + (url?.host ?? value).lowercased().drop { $0 == "." }
    return pasteAndTunnelHosts.contains { host.hasSuffix("." + $0) }
}

/// Shared loaders for forensic fixture JSON and property lists.
public enum ArtifactIO {
    /// Failures from artifacts that exist but cannot be read or parsed (missing files are not failures).
    /// A run binds its own log, so that runs at the same time cannot touch each other's notes.
    @TaskLocal public static var failures = ArtifactFailureLog()

    public static func data(contentsOf url: URL) -> Data? {
        do {
            return try Data(contentsOf: url)
        } catch {
            if (error as NSError).code != NSFileReadNoSuchFileError {
                failures.record("\(url.path): read failed: \(error.localizedDescription)")
            }
            return nil
        }
    }

    /// The bytes of a structured document. A file of zero bytes holds none and is recorded.
    private static func document(contentsOf url: URL) -> Data? {
        guard let data = data(contentsOf: url) else { return nil }
        guard !data.isEmpty else {
            failures.record("\(url.path): parse failed: empty file")
            return nil
        }
        return data
    }

    /// True for a file of zero bytes that only a name pattern matched. Such a file may belong
    /// to anything, so its parser leaves it out without a note.
    public static func isEmptyGuess(_ url: URL, owned: (String) -> Bool = { _ in false }) -> Bool {
        let values = try? url.resolvingSymlinksInPath().resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        return values?.isRegularFile == true && values?.fileSize == 0 && !owned(url.lastPathComponent)
    }

    /// Reads a property list or JSON document; a file that is neither is recorded.
    public static func structuredObject(contentsOf url: URL) -> Any? {
        guard let data = document(contentsOf: url) else { return nil }
        guard let object = jsonObject(from: data) ?? plistObject(from: data) else {
            failures.record("\(url.path): parse failed: not a property list or JSON")
            return nil
        }
        return object
    }

    /// Reads a text file; invalid UTF-8 becomes U+FFFD instead of dropping the file.
    /// A read error is recorded in `failures` and yields nil; a missing file is not a failure.
    public static func text(contentsOf url: URL) -> String? {
        data(contentsOf: url).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Runs a per-artifact parse; a thrown error is recorded in `failures` and yields no events
    /// instead of aborting the whole run.
    public static func attempt(_ url: URL, _ body: () throws -> [EventEnvelope]) -> [EventEnvelope] {
        do {
            return try body()
        } catch {
            failures.record("\(url.path): parse failed: \(error.localizedDescription)")
            return []
        }
    }

    /// Notes when a row cap was hit; `countSQL` must return one `n` column with the full row count.
    public static func noteTruncation(_ reader: SQLiteReader, url: URL, rows: Int, cap: Int, countSQL: String) {
        guard rows >= cap else { return }
        let total = (try? reader.query(countSQL).first?["n"]) ?? nil
        failures.record("\(url.path): newest \(rows) of \(total ?? "unknown") rows kept")
    }

    /// Records that a recognised artifact decoded into a layout its parser does not understand.
    public static func unexpectedShape(_ url: URL) {
        failures.record("\(url.path): parse failed: unexpected structure")
    }

    /// Keeps the dictionary elements of `array`; the others are counted in a failure note.
    public static func dictionaries(in array: [Any], of url: URL) -> [[String: Any]] {
        let kept = array.compactMap { $0 as? [String: Any] }
        if kept.count < array.count {
            failures.record("\(url.path): parse failed: \(array.count - kept.count) element(s) skipped, not records")
        }
        return kept
    }

    /// The first list under `keys` that is empty or holds a record; a list of plain values
    /// under one key must not hide the record next to it.
    private static func usableList(in dict: [String: Any], keys: [String]) -> [Any]? {
        keys.lazy.compactMap { dict[$0] as? [Any] }.first { list in
            list.isEmpty || list.contains { $0 is [String: Any] }
        }
    }

    static func hasRecordList(_ dict: [String: Any], keys: [String]) -> Bool {
        usableList(in: dict, keys: keys) != nil
    }

    /// The record list of a decoded artifact: a top-level array, or an array under one of `keys`.
    /// An empty dictionary holds no records. nil means there is no such list.
    public static func recordList(in object: Any, keys: [String], of url: URL) -> [[String: Any]]? {
        if let array = object as? [Any] { return dictionaries(in: array, of: url) }
        guard let dict = object as? [String: Any] else { return nil }
        let plain = keys.lazy.compactMap { dict[$0] as? [Any] }.first
        if let array = usableList(in: dict, keys: keys) ?? plain {
            return dictionaries(in: array, of: url)
        }
        return dict.isEmpty ? [] : nil
    }

    /// `recordList`, recording a failure when the artifact has none.
    public static func requiredRecordList(in object: Any, keys: [String], of url: URL) -> [[String: Any]] {
        if let list = recordList(in: object, keys: keys, of: url) { return list }
        unexpectedShape(url)
        return []
    }

    /// `recordList`, reading a dictionary without one as a single record.
    public static func recordsOrSingle(in object: Any, keys: [String], of url: URL) -> [[String: Any]] {
        let dict = object as? [String: Any]
        if let dict, !hasRecordList(dict, keys: keys), dict.keys.contains(where: { !keys.contains($0) }) {
            return [dict]
        }
        if let list = recordList(in: object, keys: keys, of: url) { return list }
        if let dict { return [dict] }
        unexpectedShape(url)
        return []
    }

    /// An optional list inside a recognised artifact: absent is empty, anything but a list is not.
    public static func section(_ value: Any?, of url: URL) -> [[String: Any]] {
        guard let value, !absent(value) else { return [] }
        if let array = value as? [Any] { return dictionaries(in: array, of: url) }
        unexpectedShape(url)
        return []
    }

    public static func jsonObject(from data: Data) -> Any? {
        try? JSONSerialization.jsonObject(with: data)
    }

    /// Present but malformed JSON is recorded in `failures`; a missing file is not.
    public static func jsonObject(contentsOf url: URL) -> Any? {
        guard let data = document(contentsOf: url) else { return nil }
        guard let object = jsonObject(from: data) else {
            failures.record("\(url.path): parse failed: not valid JSON")
            return nil
        }
        return object
    }

    public static func jsonDict(from data: Data) -> [String: Any]? {
        jsonObject(from: data) as? [String: Any]
    }

    /// A readable file whose root is not a dictionary is recorded in `failures`.
    public static func jsonDict(contentsOf url: URL) -> [String: Any]? {
        jsonObject(contentsOf: url).flatMap { dictionaryRoot($0, of: url) }
    }

    private static func dictionaryRoot(_ object: Any, of url: URL) -> [String: Any]? {
        if let dict = object as? [String: Any] { return dict }
        unexpectedShape(url)
        return nil
    }

    /// Deserialize any property-list root (dict, array, scalar).
    public static func plistObject(from data: Data) -> Any? {
        var format = PropertyListSerialization.PropertyListFormat.xml
        return try? PropertyListSerialization.propertyList(from: data, options: [], format: &format)
    }

    /// Present but malformed property lists are recorded in `failures`; a missing file is not.
    public static func plistObject(contentsOf url: URL) -> Any? {
        guard let data = document(contentsOf: url) else { return nil }
        guard let object = plistObject(from: data) else {
            failures.record("\(url.path): parse failed: not a valid property list")
            return nil
        }
        return object
    }

    public static func plistDict(from data: Data) -> [String: Any]? {
        plistObject(from: data) as? [String: Any]
    }

    /// A readable file whose root is not a dictionary is recorded in `failures`.
    public static func plistDict(contentsOf url: URL) -> [String: Any]? {
        plistObject(contentsOf: url).flatMap { dictionaryRoot($0, of: url) }
    }

    /// Top-level array of dictionaries (InstallHistory, Safari downloads, Wi‑Fi, etc.).
    public static func plistArray(from data: Data) -> [[String: Any]]? {
        plistObject(from: data) as? [[String: Any]]
    }

    public static func plistArray(contentsOf url: URL) -> [[String: Any]]? {
        plistObject(contentsOf: url) as? [[String: Any]]
    }

    /// Prefer binary/XML plist; fall back to JSON object-as-dict.
    public static func jsonOrPlistDict(contentsOf url: URL) -> [String: Any]? {
        structuredObject(contentsOf: url).flatMap { dictionaryRoot($0, of: url) }
    }

    /// Load a JSON file that is either a top-level array of dicts or a dict
    /// wrapping arrays under `nestedKeys`, or a single item when any of
    /// `identityKeys` is present.
    public static func jsonDictionaryEntries(
        contentsOf url: URL,
        nestedKeys: [String],
        identityKeys: [String] = []
    ) -> [[String: Any]] {
        guard let obj = jsonObject(contentsOf: url) else { return [] }
        return dictionaryEntries(from: obj, nestedKeys: nestedKeys, identityKeys: identityKeys, of: url)
    }

    /// The records of an export file: one per line of a `.jsonl` file, otherwise the
    /// entries of its JSON document.
    public static func exportEntries(
        contentsOf url: URL,
        nestedKeys: [String],
        identityKeys: [String] = []
    ) -> [[String: Any]] {
        if url.pathExtension == "jsonl" { return jsonlDictionaries(contentsOf: url) }
        return jsonDictionaryEntries(contentsOf: url, nestedKeys: nestedKeys, identityKeys: identityKeys)
    }

    public static func dictionaryEntries(
        from obj: Any,
        nestedKeys: [String],
        identityKeys: [String] = [],
        of url: URL
    ) -> [[String: Any]] {
        if let dict = obj as? [String: Any], !hasRecordList(dict, keys: nestedKeys),
           isSingleEntry(dict, nestedKeys: nestedKeys, identityKeys: identityKeys) {
            return [dict]
        }
        if let list = recordList(in: obj, keys: nestedKeys, of: url) { return list }
        unexpectedShape(url)
        return []
    }

    private static func isSingleEntry(_ dict: [String: Any], nestedKeys: [String], identityKeys: [String]) -> Bool {
        identityKeys.isEmpty ? nestedKeys.isEmpty : identityKeys.contains { !absent(dict[$0]) }
    }

    /// Parse JSONL (skip empty and `#` comment lines).
    ///
    /// Records end at LF or CRLF only: U+2028/U+2029 inside a JSON string are not record
    /// separators. Malformed records are skipped and counted in `failures`.
    public static func jsonlDictionaries(contentsOf url: URL) -> [[String: Any]] {
        guard let data = data(contentsOf: url) else { return [] }
        guard let text = String(data: data, encoding: .utf8) else {
            failures.record("\(url.path): parse failed: not UTF-8 text")
            return []
        }
        var rows: [[String: Any]] = []
        var malformed = 0
        for rawLine in text.split(whereSeparator: { $0 == "\n" || $0 == "\r\n" }) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard let obj = jsonDict(from: Data(line.utf8)) else {
                malformed += 1
                continue
            }
            rows.append(obj)
        }
        if malformed > 0 {
            failures.record("\(url.path): parse failed: \(malformed) malformed JSONL record(s) skipped")
        }
        return rows
    }
}

// MARK: - Path de-dupe

/// Track standardized path keys so multi-source discovery does not re-parse files.
public struct PathDeduper: Sendable {
    private var seen: Set<String> = []

    public init() {}

    /// Returns `true` the first time this path key is observed.
    @discardableResult
    public mutating func insert(_ url: URL) -> Bool {
        seen.insert(ArtifactRoot.pathKey(url)).inserted
    }

    public mutating func insert(pathKey key: String) -> Bool {
        seen.insert(key).inserted
    }

    public func contains(_ url: URL) -> Bool {
        seen.contains(ArtifactRoot.pathKey(url))
    }
}

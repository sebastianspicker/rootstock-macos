import Foundation

/// Lists what an NSKeyedArchiver property list names, following only the `$top` and
/// `$objects` references of the parsed plist. No class is loaded and nothing is decoded
/// into objects, since the archive is evidence and may be hostile.
struct KeyedArchive {
    static let depthLimit = 32
    static let visitLimit = 50_000
    private static let stringLimit = 4096

    /// Archive keys read as text, and the item key each one is reported under.
    private static let textKeys = [
        "name": "name", "url": "url", "identifier": "identifier",
        "bundleidentifier": "bundle_id", "cfbundleidentifier": "bundle_id",
        "executablepath": "executable_path", "developername": "developer", "container": "container",
    ]
    private static let numberKeys: Set<String> = ["type", "disposition"]
    /// A dictionary is a record only when one of these names it.
    private static let namingKeys = ["name", "url", "identifier", "bundle_id", "executable_path"]
    private static let listKeys: Set<String> = ["items", "itemsbyuseridentifier"]

    private let objects: [Any]
    private var visited: Set<Int> = []
    private var visits = 0
    private var skipped = 0
    private(set) var items: [[String: Any]] = []
    private(set) var declaresEmptyList = false
    private(set) var truncated = false

    /// nil when `object` is not a keyed archive.
    init?(_ object: Any) {
        guard let archive = object as? NSDictionary, archive["$archiver"] as? String == "NSKeyedArchiver",
              let objects = archive["$objects"] as? [Any], let top = archive["$top"] as? NSDictionary
        else { return nil }
        self.objects = objects
        for key in top.allKeys.compactMap({ $0 as? String }).sorted() {
            if let value = top[key] { visit(value, depth: 0) }
        }
    }

    /// The named items of a keyed archive, or nil when `object` is not one. What was left
    /// out is recorded, and so is an archive that names nothing without declaring that.
    static func items(in object: Any, of url: URL) -> [[String: Any]]? {
        guard let archive = KeyedArchive(object) else { return nil }
        if let problem = archive.problem {
            ArtifactIO.failures.record("\(url.path): parse failed: \(problem)")
        }
        return archive.items
    }

    private var problem: String? {
        if truncated { return "keyed archive exceeds the depth or object limit" }
        if skipped > 0 { return "\(skipped) record(s) or reference(s) skipped in keyed archive" }
        return items.isEmpty && !declaresEmptyList ? "keyed archive holds no named items" : nil
    }

    /// Archived references are an opaque CF type. Writing one as XML is the public way to read its index.
    private static func referenceIndex(_ value: Any) -> Int? {
        if value is NSString || value is NSNumber || value is NSData || value is NSDate { return nil }
        if value is NSArray || value is NSDictionary { return nil }
        guard let data = try? PropertyListSerialization.data(fromPropertyList: [value], format: .xml, options: 0)
        else { return nil }
        let xml = String(decoding: data, as: UTF8.self)
        guard let start = xml.range(of: "<integer>") else { return nil }
        return Int(xml[start.upperBound...].prefix { $0.isNumber })
    }

    private mutating func withinLimits(depth: Int) -> Bool {
        visits += 1
        if depth <= Self.depthLimit && visits <= Self.visitLimit { return true }
        truncated = true
        return false
    }

    private func target(_ value: Any) -> (index: Int?, value: Any?) {
        guard let index = Self.referenceIndex(value) else { return (nil, value) }
        return (index, objects.indices.contains(index) ? objects[index] : nil)
    }

    /// Each archived object is read once, so reference cycles end.
    private mutating func visit(_ value: Any, depth: Int) {
        guard withinLimits(depth: depth) else { return }
        let resolved = target(value)
        if let index = resolved.index, !visited.insert(index).inserted { return }
        if let array = resolved.value as? NSArray {
            for element in array { visitElement(element, depth: depth + 1) }
        } else if let dictionary = resolved.value as? NSDictionary {
            visitDictionary(dictionary, depth: depth)
        } else if resolved.value == nil {
            skipped += 1
        }
    }

    /// An element of a list that is a dictionary is a record; one that names nothing is counted.
    private mutating func visitElement(_ element: Any, depth: Int) {
        let resolved = target(element)
        let isNew = resolved.index.map { !visited.contains($0) } ?? true
        let isRecord = (resolved.value as? NSDictionary).map { !isArrayWrapper($0) } ?? false
        let before = items.count
        visit(element, depth: depth)
        if isNew && isRecord && items.count == before { skipped += 1 }
    }

    private func isArrayWrapper(_ dictionary: NSDictionary) -> Bool {
        dictionary["NS.objects"] != nil && dictionary["NS.keys"] == nil
    }

    private mutating func visitDictionary(_ dictionary: NSDictionary, depth: Int) {
        var item: [String: Any] = [:]
        for (key, value) in members(of: dictionary) {
            if depth == 0 { noteEmptyList(key: key, value: value) }
            if !read(value, as: key.lowercased(), into: &item) {
                visit(value, depth: depth + 1)
            }
        }
        if Self.namingKeys.contains(where: { item[$0] != nil }) { items.append(item) }
    }

    /// Takes a field of a record; false when `value` is none and has to be followed.
    private mutating func read(_ value: Any, as key: String, into item: inout [String: Any]) -> Bool {
        if let field = Self.textKeys[key], let text = text(value) {
            item[field] = capped(text, utf8: Self.stringLimit)
            return true
        }
        if Self.numberKeys.contains(key), let number = target(value).value as? NSNumber {
            item[key] = number
            return true
        }
        return false
    }

    /// Key and value pairs of an archived dictionary or custom object. Keys stored directly
    /// count too, so that an added empty `NS.keys` hides nothing.
    private mutating func members(of dictionary: NSDictionary) -> [(String, Any)] {
        var pairs: [(String, Any)] = []
        var hidden: Set<String> = ["$class"]
        if let keys = dictionary["NS.keys"] as? [Any], let values = dictionary["NS.objects"] as? [Any] {
            pairs = zip(keys.prefix(Self.visitLimit), values).map { (text($0) ?? "", $1) }
            hidden.formUnion(["NS.keys", "NS.objects"])
        }
        let direct = dictionary.allKeys.compactMap { $0 as? String }.filter { !hidden.contains($0) }.sorted()
        return pairs + direct.compactMap { key in dictionary[key].map { (key, $0) } }
    }

    /// A string, URL or string wrapper; nil for anything else.
    private mutating func text(_ value: Any) -> String? {
        guard withinLimits(depth: 0) else { return nil }
        let resolved = target(value).value
        if let string = resolved as? String { return string == "$null" ? nil : string }
        guard let wrapper = resolved as? NSDictionary,
              let string = string(at: wrapper["NS.string"] ?? wrapper["NS.relative"])
        else { return nil }
        return absolute(string, base: wrapper["NS.base"])
    }

    private func string(at value: Any?) -> String? {
        value.flatMap { target($0).value as? String }
    }

    /// A relative NSURL keeps its base as a second URL object; one level is followed.
    private func absolute(_ string: String, base: Any?) -> String {
        guard let base, let wrapper = target(base).value as? NSDictionary,
              let baseString = self.string(at: wrapper["NS.relative"]),
              let joined = URL(string: string, relativeTo: URL(string: baseString))
        else { return string }
        return joined.absoluteString
    }

    private mutating func noteEmptyList(key: String, value: Any) {
        guard Self.listKeys.contains(key.lowercased()), let list = target(value).value else { return }
        let elements = (list as? NSDictionary)?["NS.objects"] ?? list
        if (elements as? NSArray)?.count == 0 { declaresEmptyList = true }
    }
}

import Foundation

/// Flattens the nested bookmark trees of Chromium `Bookmarks` and Safari `Bookmarks.plist`
/// into the records `BookmarksParser` reads.
///
/// Nodes stay `NSDictionary`: one key is looked up without converting all of them, which a
/// prepared file could make the parser do over and over.
struct BookmarkTrees {
    private static let depthLimit = 32
    private static let nodeLimit = 100_000

    private let url: URL
    private var visits = 0
    private var skipped = 0
    private(set) var records: [[String: Any]] = []

    private init(url: URL) {
        self.url = url
    }

    static func chromium(_ roots: NSDictionary, of url: URL) -> [[String: Any]] {
        var trees = BookmarkTrees(url: url)
        // `roots` also holds scalar sync state next to the folders.
        for key in roots.allKeys.compactMap({ $0 as? String }).sorted() {
            if let node = roots[key] as? NSDictionary { trees.addChromium(node, folder: "", depth: 0) }
        }
        return trees.finish()
    }

    static func safari(_ node: NSDictionary, of url: URL) -> [[String: Any]] {
        var trees = BookmarkTrees(url: url)
        trees.addSafari(node, folder: "", depth: 0)
        return trees.finish()
    }

    private func finish() -> [[String: Any]] {
        if skipped > 0 {
            ArtifactIO.failures.record("\(url.path): parse failed: \(skipped) element(s) skipped, not records")
        }
        return records
    }

    /// Every element counts, whether or not it is a node.
    private mutating func withinLimits(depth: Int) -> Bool {
        visits += 1
        if depth <= Self.depthLimit && visits <= Self.nodeLimit { return true }
        ArtifactIO.failures.record("\(url.path): parse failed: bookmark tree exceeds the depth or node limit")
        return false
    }

    private func path(_ folder: String, adding name: String?) -> String {
        let parts = [folder, name ?? ""].filter { !$0.isEmpty }
        return capped(parts.joined(separator: "/"), utf8: 200)
    }

    /// The child nodes under `value`, stopping at the limit.
    private mutating func forEachChild(of value: Any?, depth: Int, _ add: (inout Self, NSDictionary) -> Void) {
        guard let value, !absent(value) else { return }
        guard let children = value as? NSArray else {
            ArtifactIO.unexpectedShape(url)
            return
        }
        for child in children {
            guard withinLimits(depth: depth) else { return }
            if let node = child as? NSDictionary {
                add(&self, node)
            } else {
                skipped += 1
            }
        }
    }

    /// A folder keeps its children even when an added `url` key makes it look like a bookmark.
    private mutating func addChromium(_ node: NSDictionary, folder: String, depth: Int) {
        if let link = node["url"] as? String {
            let added = Epochs.dateFromChromeMicroseconds(stringish(node["date_added"]) ?? "")
            records.append([
                "url": link, "title": node["name"] as? String ?? "", "folder": folder,
                "engine": "chromium", "added": added,
            ])
        }
        let inner = path(folder, adding: node["name"] as? String)
        forEachChild(of: node["children"], depth: depth + 1) { trees, child in
            trees.addChromium(child, folder: inner, depth: depth + 1)
        }
    }

    private mutating func addSafari(_ node: NSDictionary, folder: String, depth: Int) {
        if let link = node["URLString"] as? String {
            let title = (node["URIDictionary"] as? NSDictionary)?["title"] as? String
            records.append(["url": link, "title": title ?? "", "folder": folder, "engine": "safari"])
        }
        let inner = path(folder, adding: node["Title"] as? String)
        forEachChild(of: node["Children"], depth: depth + 1) { trees, child in
            trees.addSafari(child, folder: inner, depth: depth + 1)
        }
    }
}

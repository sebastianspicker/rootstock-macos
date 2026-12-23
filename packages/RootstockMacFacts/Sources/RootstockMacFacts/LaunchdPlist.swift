import Foundation

/// Lightweight launchd plist discovery and field extraction (product-neutral).
public enum LaunchdPlistFacts: Sendable {
    public struct Summary: Sendable, Equatable {
        public var path: String
        public var label: String?
        public var program: String?
        public var programArguments: [String]
        public var userName: String?
        public var runAtLoad: Bool
        public var keepAlive: Bool

        public init(
            path: String,
            label: String? = nil,
            program: String? = nil,
            programArguments: [String] = [],
            userName: String? = nil,
            runAtLoad: Bool = false,
            keepAlive: Bool = false
        ) {
            self.path = path
            self.label = label
            self.program = program
            self.programArguments = programArguments
            self.userName = userName
            self.runAtLoad = runAtLoad
            self.keepAlive = keepAlive
        }

        /// Arguments with Program prepended when ProgramArguments was empty.
        public var effectiveArguments: [String] {
            if !programArguments.isEmpty { return programArguments }
            if let program { return [program] }
            return []
        }
    }

    /// What listing a launchd directory found. An unreadable directory is not an empty one.
    public enum Listing: Sendable, Equatable {
        case absent
        case unreadable(String)
        case listed([String])
    }

    /// Enumerate `*.plist` files directly under `directory` (non-recursive).
    public static func plistListing(
        in directory: String,
        fileManager: FileManager = .default
    ) -> Listing {
        do {
            let names = try fileManager.contentsOfDirectory(atPath: directory)
            return .listed(names
                .filter { $0.hasSuffix(".plist") }
                .map { (directory as NSString).appendingPathComponent($0) }
                .sorted())
        } catch {
            // `fileExists` is also false when a parent cannot be searched.
            var info = stat()
            if stat(directory, &info) != 0, errno == ENOENT || errno == ENOTDIR { return .absent }
            return .unreadable(error.localizedDescription)
        }
    }

    /// The paths of `plistListing`, empty when the directory is absent or unreadable.
    public static func listPlistPaths(
        in directory: String,
        fileManager: FileManager = .default
    ) -> [String] {
        guard case .listed(let paths) = plistListing(in: directory, fileManager: fileManager) else {
            return []
        }
        return paths
    }

    /// Read Label / Program / ProgramArguments / RunAtLoad / KeepAlive when parseable.
    public static func summarize(plistPath: String) -> Summary {
        var summary = Summary(path: plistPath)
        guard let dict = loadDict(at: plistPath) else {
            return summary
        }
        apply(dict: dict, to: &summary)
        return summary
    }

    /// Summarize from an already-loaded property list dictionary (offline trees).
    public static func summarize(path: String, dict: [String: Any]) -> Summary {
        var summary = Summary(path: path)
        apply(dict: dict, to: &summary)
        return summary
    }

    /// Extract program path from Program or first ProgramArguments element.
    public static func program(from dict: [String: Any]) -> String? {
        if let prog = dict["Program"] as? String, !prog.isEmpty {
            return prog
        }
        if let args = dict["ProgramArguments"] as? [String], let first = args.first, !first.isEmpty {
            return first
        }
        return nil
    }

    public static func programArguments(from dict: [String: Any]) -> [String] {
        if let args = dict["ProgramArguments"] as? [String] {
            return args
        }
        return []
    }

    public static func resolveKeepAlive(_ value: Any?) -> Bool {
        if let b = value as? Bool { return b }
        if let dict = value as? [String: Any] {
            // KeepAlive can be a dict of conditions; treat non-empty as true-ish intent.
            return !dict.isEmpty
        }
        return false
    }

    // MARK: - Private

    private static let maxPlistBytes = 1024 * 1024

    private static func loadDict(at path: String) -> [String: Any]? {
        // Launch agent folders are user-writable, so the read is bounded and cannot block.
        guard let data = BoundedFile.read(path: path, limit: maxPlistBytes) else { return nil }
        return try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
    }

    private static func apply(dict: [String: Any], to summary: inout Summary) {
        if let label = dict["Label"] as? String {
            summary.label = label
        }
        summary.program = program(from: dict)
        summary.programArguments = programArguments(from: dict)
        if summary.program == nil {
            summary.program = summary.programArguments.first
        }
        summary.userName = dict["UserName"] as? String
        summary.runAtLoad = dict["RunAtLoad"] as? Bool ?? false
        summary.keepAlive = resolveKeepAlive(dict["KeepAlive"])
    }
}

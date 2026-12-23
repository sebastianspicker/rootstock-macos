import Foundation
import HostCommand
import Models
import RootstockMacFacts

extension PersistenceDataSource {
    /// The BackgroundItems store grows with every registered item; a few MiB is normal.
    static let maximumBTMBytes = 16 * 1024 * 1024

    /// Login items from `sfltool dumpbtm`. The pre-macOS 13 store is read only when that
    /// fails, because an upgraded Mac can still hold a stale copy of it.
    func collectLoginItems(
        btmPath: String = AssessedUser.homePath + "/" + MacSecurityPaths.backgroundItemsBTMRelative,
        run: ShellCommand = ShellCommandRunner.run,
        note: (String) -> Void = { _ in }
    ) -> ([LaunchItem], [String]) {
        let (items, errors) = collectLoginItemsViaSfltool(run: run, note: note)
        guard !errors.isEmpty, FileManager.default.fileExists(atPath: btmPath) else { return (items, errors) }
        let (legacyItems, legacyErrors) = legacyLoginItems(at: btmPath)
        return (legacyItems, errors + legacyErrors)
    }

    private func legacyLoginItems(at path: String) -> ([LaunchItem], [String]) {
        guard let data = try? BoundedFileReader.read(path: path, limit: Self.maximumBTMBytes) else {
            return ([], ["Cannot read BTM file: \(path)"])
        }
        guard let plist = Shell.parsePlistDict(from: data),
              ["Items", "LoginItems", "SMLoginItems"].contains(where: { plist[$0] is [[String: Any]] }) else {
            return ([], ["BTM file format not recognized: \(path)"])
        }
        var items: [LaunchItem] = []
        extractLoginItemsFromPlist(plist, path: path, into: &items)
        return (items, [])
    }

    private func collectLoginItemsViaSfltool(
        run: ShellCommand,
        note: (String) -> Void
    ) -> ([LaunchItem], [String]) {
        let outcome = run("/usr/bin/sfltool", ["dumpbtm"], 5)
        guard case .success(let result) = outcome else {
            return (
                [],
                ["sfltool dumpbtm failed: \(outcome.failureDescription ?? "command failure")"]
            )
        }
        var unknownTypes: [String] = []
        let items = Self.parseSfltoolOutput(result.stdout) { unknownTypes.append($0) }
        if !unknownTypes.isEmpty {
            note("\(unknownTypes.count) login item record(s) of unknown types were left out: "
                + Set(unknownTypes).sorted().joined(separator: ", "))
        }
        // sfltool exits 0 without a dump when it cannot read the database.
        guard items.isEmpty, !result.stdout.contains("Records for UID") else {
            return (items, [])
        }
        let reason = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200)
        return ([], ["sfltool dumpbtm printed no login item database\(reason.isEmpty ? "" : ": \(reason)")"])
    }

    /// Parse `sfltool dumpbtm` output. Records start with `#<n>:` and hold lines such as:
    ///   Type: login item (0x4)
    ///   Disposition: [enabled, allowed, notified] (0xb)
    ///   Identifier: 4.com.example.app
    ///   URL: file:///Applications/App.app
    ///   Executable Path: /Applications/App.app/Contents/MacOS/App
    /// `unknownType` is called for each record of a type that is not known.
    internal static func parseSfltoolOutput(
        _ output: String,
        unknownType: (String) -> Void = { _ in }
    ) -> [LaunchItem] {
        var items: [LaunchItem] = []
        var record = SfltoolRecord()

        for line in output.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            if isSfltoolRecordSeparator(trimmed) {
                appendSfltoolItem(from: record, into: &items, unknownType: unknownType)
                record = SfltoolRecord()
                continue
            }

            record.apply(trimmed)
        }

        appendSfltoolItem(from: record, into: &items, unknownType: unknownType)
        return items
    }

    private static func isSfltoolRecordSeparator(_ line: String) -> Bool {
        line.isEmpty || line.hasPrefix("===") || line.hasPrefix("---")
            || line.range(of: "^#[0-9]+:$", options: .regularExpression) != nil
    }

    private static func appendSfltoolItem(
        from record: SfltoolRecord,
        into items: inout [LaunchItem],
        unknownType: (String) -> Void
    ) {
        if let name = record.unknownTypeName { unknownType(name) }
        guard let item = record.launchItem() else { return }
        items.append(item)
    }

    private struct SfltoolRecord {
        private static let keys = ["Identifier", "URL", "Type", "Disposition", "Executable Path"]
        private var values: [String: String] = [:]

        /// Keys count only at the start of a line: `Team Identifier` is not `Identifier`.
        mutating func apply(_ line: String) {
            guard let key = Self.keys.first(where: { line.hasPrefix($0 + ":") }) else { return }
            let value = line.dropFirst(key.count + 1).trimmingCharacters(in: .whitespaces)
            values[key] = value == "(null)" ? nil : value
        }

        /// Record types that start something at login or boot.
        private static let persistenceTypes: [String: LaunchItem.ItemType] = [
            "login item": .loginItem, "app": .loginItem, "agent": .agent, "daemon": .daemon,
        ]
        /// Record types that do not.
        private static let otherTypes: Set<String> = [
            "developer", "spotlight", "dock tile", "quicklook", "color picker", "input method",
            "smart card", "background tasks", "background app refresh", "xpcservice",
        ]

        func launchItem() -> LaunchItem? {
            guard let identifier = values["Identifier"]?.nonBlank,
                  let type = Self.persistenceTypes[typeName] else { return nil }
            let url = resolvedURL()
            let executable = values["Executable Path"]?.nonBlank
            // An agent or daemon URL names the property list, which is not the program.
            let program = executable ?? (type == .loginItem ? url : nil)
            guard let path = url ?? executable else { return nil }
            return LaunchItem(
                label: identifier,
                path: path,
                type: type,
                program: program,
                runAtLoad: true,
                user: nil,
                details: LaunchItem.Details(disabled: isDisabled)
            )
        }

        var unknownTypeName: String? {
            guard values["Identifier"]?.nonBlank != nil,
                  Self.persistenceTypes[typeName] == nil, !Self.otherTypes.contains(typeName) else { return nil }
            return typeName.isEmpty ? "(none)" : typeName
        }

        /// The type by its words, without the hex suffix and the `legacy` and `managed` marks.
        private var typeName: String {
            let words = (values["Type"] ?? "").lowercased().split(whereSeparator: \.isWhitespace)
            return words.filter { !$0.hasPrefix("(") && $0 != "legacy" && $0 != "managed" }.joined(separator: " ")
        }

        /// `disallowed` is the switch in System Settings.
        private var isDisabled: Bool {
            let disposition = values["Disposition"]?.lowercased() ?? ""
            return disposition.contains("disabled") || disposition.contains("disallowed")
        }

        private func resolvedURL() -> String? {
            guard let url = values["URL"]?.nonBlank else { return nil }
            guard url.hasPrefix("file://") else { return url }
            return URL(string: url)?.path
        }
    }

    func extractLoginItemsFromPlist(
        _ plist: [String: Any],
        path: String,
        into items: inout [LaunchItem]
    ) {
        // Common keys found in BTM / legacy login item plists
        for key in ["Items", "LoginItems", "SMLoginItems"] {
            if let array = plist[key] as? [[String: Any]] {
                for (i, item) in array.enumerated() {
                    let label = (item["BundleIdentifier"] as? String)?.nonBlank
                        ?? (item["Name"] as? String)?.nonBlank
                        ?? "login_item.\(i)"
                    let program = item["Path"] as? String
                        ?? item["ExecutablePath"] as? String
                    items.append(LaunchItem(
                        label: label,
                        path: path,
                        type: .loginItem,
                        program: program,
                        runAtLoad: true,
                        user: nil
                    ))
                }
            }
        }
    }
}

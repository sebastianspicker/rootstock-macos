import Foundation
import Models
import HostCommand

/// Enumerates system extensions via `systemextensionsctl list` and third-party
/// kernel extensions via `kmutil showloaded`.
public struct SystemExtensionDataSource: DataSource {
    public let name = "System Extensions"

    public init() {}

    public func collect() async -> DataSourceResult {
        var extensions: [SystemExtension] = []
        var errors: [CollectionError] = []
        if let output = Shell.run("/usr/bin/systemextensionsctl", ["list"]) {
            extensions = Self.parseSystemExtensionsOutput(output) { problem in
                errors.append(CollectionError(source: name, message: problem, recoverable: true))
            }
        } else {
            errors.append(CollectionError(source: name, message: "Failed to run systemextensionsctl", recoverable: true))
        }

        let kmutil = Shell.execute("/usr/bin/kmutil", ["showloaded", "--list-only", "--no-kernel-components"])
        if case .success(let result) = kmutil {
            extensions.append(contentsOf: Self.parseLoadedKernelExtensions(result.stdout))
        } else {
            errors.append(CollectionError(
                source: name,
                message: "Failed to run kmutil showloaded: \(kmutil.failureDescription ?? "unknown failure")",
                recoverable: true
            ))
        }
        return DataSourceResult(nodes: extensions, errors: errors)
    }

    /// Parse `kmutil showloaded --list-only` output into third-party kernel extensions.
    /// A row's bundle id is the token followed by its `(version)`; a bare bundle-id line
    /// is accepted too. Apple kexts (`com.apple.`) are skipped and ids are deduplicated.
    internal static func parseLoadedKernelExtensions(_ output: String) -> [SystemExtension] {
        var seen = Set<String>()
        var extensions: [SystemExtension] = []
        for line in output.split(whereSeparator: \.isNewline) {
            guard let identifier = kernelExtensionIdentifier(String(line)),
                  !identifier.hasPrefix("com.apple."),
                  seen.insert(identifier).inserted else { continue }
            extensions.append(SystemExtension(
                identifier: identifier,
                teamId: nil,
                extensionType: .kernelExtension,
                enabled: true,
                subscribedEvents: []
            ))
        }
        return extensions
    }

    private static func kernelExtensionIdentifier(_ line: String) -> String? {
        let tokens = line.split(whereSeparator: \.isWhitespace).map(String.init)
        if tokens.count == 1, isBundleIdentifier(tokens[0]) {
            return tokens[0]
        }
        for index in tokens.indices.dropLast() where tokens[index + 1].hasPrefix("(") {
            if isBundleIdentifier(tokens[index]) { return tokens[index] }
        }
        return nil
    }

    /// Parse `systemextensionsctl list` output: a `--- <category>` line per section, a tab
    /// separated header `enabled active teamID bundleID (version) name [state]`, then one
    /// row per extension. Rows that cannot be read are reported once.
    internal static func parseSystemExtensionsOutput(
        _ output: String,
        report: (String) -> Void = { _ in }
    ) -> [SystemExtension] {
        var category = ""
        var extensions: [SystemExtension] = []
        var unread = 0
        for line in output.split(whereSeparator: \.isNewline).map(String.init) {
            if line.hasPrefix("---") {
                // The hint in brackets after the category holds words that look like identifiers.
                category = line.split(whereSeparator: \.isWhitespace).dropFirst().first.map(String.init) ?? ""
            } else if let row = parseSystemExtensionRow(line, category: category) {
                extensions.append(row)
            } else if !isPreamble(line) {
                unread += 1
            }
        }
        if unread > 0 {
            report("systemextensionsctl list: \(unread) line(s) were not recognized")
        }
        return extensions
    }

    private static func isPreamble(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        return trimmed.isEmpty || trimmed.hasPrefix("enabled")
            || trimmed.range(of: #"^[0-9]+ extension\(s\)$"#, options: .regularExpression) != nil
    }

    private static func parseSystemExtensionRow(_ line: String, category: String) -> SystemExtension? {
        let columns = line.split(separator: "\t", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        // The team column precedes it: `-` without a team, `plat` for Apple's platform binaries.
        guard let column = columns.indices.dropFirst().first(where: {
            bundleIdentifier(inColumn: columns[$0]) != nil
        }), let identifier = bundleIdentifier(inColumn: columns[column]) else { return nil }
        let team = columns[column - 1]

        return SystemExtension(
            identifier: identifier,
            teamId: isTeamIdentifier(team) ? team : nil,
            extensionType: extensionType(category: category, identifier: identifier),
            enabled: columns[0] == "*" || hasEnabledState(line),
            subscribedEvents: parseSubscribedEvents(line)
        )
    }

    /// The bundle identifier of a `bundleID (version)` column.
    private static func bundleIdentifier(inColumn column: String) -> String? {
        let parts = column.split(separator: " ", maxSplits: 1).map(String.init)
        guard parts.count == 2, parts[1].hasPrefix("("), isBundleIdentifier(parts[0]) else { return nil }
        return parts[0]
    }

    private static func isBundleIdentifier(_ token: String) -> Bool {
        guard token.contains("."),
              !token.hasPrefix("("),
              !token.hasPrefix("["),
              !token.hasSuffix(":")
        else { return false }

        let segments = token.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count >= 2, segments.allSatisfy({ !$0.isEmpty }) else {
            return false
        }
        return token.allSatisfy { character in
            character.isLetter || character.isNumber || character == "." || character == "-" || character == "_"
        }
    }

    private static func isTeamIdentifier(_ token: String) -> Bool {
        token.count == 10 && token.allSatisfy { $0.isLetter || $0.isNumber }
    }

    private static func hasEnabledState(_ line: String) -> Bool {
        bracketedSegments(in: line).contains { segment in
            segment.lowercased().split(whereSeparator: { !$0.isLetter }).contains("enabled")
        }
    }

    private static func bracketedSegments(in line: String) -> [String] {
        var segments: [String] = []
        var searchStart = line.startIndex

        while let open = line[searchStart...].firstIndex(of: "[") {
            let afterOpen = line.index(after: open)
            guard let close = line[afterOpen...].firstIndex(of: "]") else {
                break
            }
            segments.append(String(line[afterOpen..<close]))
            searchStart = line.index(after: close)
        }
        return segments
    }

    /// The section's category decides; identifier keywords are only a fallback.
    private static func extensionType(category: String, identifier: String) -> SystemExtension.ExtensionType {
        if category.hasSuffix(".endpoint_security") { return .endpointSecurity }
        if category.hasSuffix(".network_extension") { return .network }
        if category.hasSuffix(".driver_extension") { return .driver }
        return classifyExtensionType(identifier)
    }

    /// Determine extension type from identifier patterns.
    private static func classifyExtensionType(_ identifier: String) -> SystemExtension.ExtensionType {
        let identifier = identifier.lowercased()
        if containsAny(["network", "dns", "vpn", "firewall"], in: identifier) {
            return .network
        }
        if containsAny(["endpoint", "security", "falcon", "sentinel"], in: identifier) {
            return .endpointSecurity
        }
        return .driver
    }

    private static func containsAny(_ keywords: [String], in value: String) -> Bool {
        keywords.contains { value.contains($0) }
    }

    /// Parse ESF event subscriptions from systemextensionsctl output.
    /// Looks for patterns like "events=[AUTH_EXEC,NOTIFY_FORK]" or "events: AUTH_EXEC, NOTIFY_FORK".
    internal static func parseSubscribedEvents(_ line: String) -> [String] {
        if let marker = line.range(of: "events=[", options: .caseInsensitive),
           let close = line[marker.upperBound...].firstIndex(of: "]") {
            return splitEvents(String(line[marker.upperBound..<close]))
        }

        if let marker = line.range(of: "events:", options: .caseInsensitive) {
            let suffix = line[marker.upperBound...]
            let eventText: String
            if let stateStart = suffix.firstIndex(of: "[") {
                eventText = String(suffix[..<stateStart])
            } else {
                eventText = String(suffix)
            }
            return splitEvents(eventText)
        }
        return []
    }

    private static func splitEvents(_ value: String) -> [String] {
        value.split(separator: ",").map { event in
            event.trimmingCharacters(in: .whitespaces)
        }.filter { !$0.isEmpty }
    }
}

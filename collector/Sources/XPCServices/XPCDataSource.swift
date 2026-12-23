import Foundation
import Models
import HostCommand
import LaunchdPlists
import RootstockMacFacts

/// Discovers XPC services by parsing launchd plist files from all standard directories.
///
/// Scans:
///   /System/Library/LaunchDaemons  (system daemons)
///   /Library/LaunchDaemons         (third-party daemons)
///   /Library/LaunchAgents          (third-party agents)
///   ~/Library/LaunchAgents         (per-user agents)
///
/// For each service binary, entitlements are extracted via `codesign -d --entitlements`.
/// Unreadable directories produce CollectionErrors rather than crashes.
public struct XPCDataSource: DataSource {
    public let name = "XPC Services"

    private let parser = LaunchdPlistParser()
    private let runCommand: ShellCommand

    private static let directories: [(path: String, type: XPCService.ServiceType)] = [
        (MacSecurityPaths.appleLaunchDaemons, .daemon),
        (MacSecurityPaths.systemLaunchDaemons, .daemon),
        (MacSecurityPaths.systemLaunchAgents, .agent),
        (AssessedUser.homePath + "/" + MacSecurityPaths.userLaunchAgentsRelative, .agent),
    ]

    public init() {
        runCommand = { path, arguments, timeout in
            ShellCommandRunner.run(path, arguments, timeout)
        }
    }

    init(
        runCommand: @escaping ShellCommand
    ) {
        self.runCommand = runCommand
    }

    public func collect() async -> DataSourceResult {
        var services: [XPCService] = []
        var errors: [CollectionError] = []

        for (dirPath, serviceType) in Self.directories {
            let (entries, dirErrors) = parser.parseDirectory(at: dirPath)
            for msg in dirErrors {
                errors.append(CollectionError(source: name, message: msg, recoverable: true))
            }
            for entry in entries {
                let built = buildService(from: entry, type: serviceType)
                services.append(built.service)
                if let error = built.error {
                    errors.append(error)
                }
            }
        }

        return DataSourceResult(nodes: services, errors: errors)
    }

    // MARK: - Private

    private func buildService(
        from entry: LaunchdPlistParser.ParsedEntry,
        type: XPCService.ServiceType
    ) -> (service: XPCService, error: CollectionError?) {
        // Only absolute programs reach codesign: a relative or "-"-prefixed value is not a file we own.
        let entitlementResult = entry.program.flatMap { $0.hasPrefix("/") ? $0 : nil }.map(extractEntitlementKeys)
            ?? (keys: [], error: nil)

        return (XPCService(
            label: entry.label,
            path: entry.plistPath,
            program: entry.program,
            type: type,
            launch: XPCService.LaunchBehavior(
                user: entry.user,
                runAtLoad: entry.runAtLoad,
                keepAlive: entry.keepAlive
            ),
            exposure: XPCService.Exposure(
                machServices: entry.machServices,
                entitlements: entitlementResult.keys,
                hasClientVerification: entry.hasAuthorizedClients
            )
        ), entitlementResult.error)
    }

    /// Extract entitlement keys from a signed binary via `codesign -d --entitlements`.
    /// A codesign "not signed at all" exit means no entitlements; any other
    /// failure preserves unknown evidence with a recoverable diagnostic.
    func extractEntitlementKeys(
        from path: String
    ) -> (keys: [String], error: CollectionError?) {
        let outcome = runCommand(
            "/usr/bin/codesign",
            ["-d", "--entitlements", "-", "--xml", path],
            10
        )
        let result: ShellResult
        switch outcome {
        case .success(let successfulResult):
            result = successfulResult
        case .nonZeroExit(let failedResult):
            // A genuinely unsigned binary has no entitlements; any other
            // failure leaves them unknown.
            if failedResult.stderr.contains("not signed at all") {
                return ([], nil)
            }
            return ([], CollectionError(
                source: name,
                message: "Entitlements unknown for \(path): \(outcome.failureDescription ?? "command failure")",
                recoverable: true
            ))
        case .admissionTimedOut, .launchFailed, .executionTimedOut:
            return ([], CollectionError(
                source: name,
                message: "Entitlements unknown for \(path): \(outcome.failureDescription ?? "command failure")",
                recoverable: true
            ))
        }

        let data = Data(result.stdout.utf8)
        guard !data.isEmpty else { return ([], nil) }

        var format = PropertyListSerialization.PropertyListFormat.xml
        guard let plist = try? PropertyListSerialization.propertyList(
            from: data, options: [], format: &format
        ) as? [String: Any] else {
            return ([], CollectionError(
                source: name,
                message: "Entitlements unknown for \(path): codesign returned an unreadable plist",
                recoverable: true
            ))
        }

        // An explicit `false` value means the entitlement is not granted.
        return (plist.keys.filter { (plist[$0] as? Bool) != false }.sorted(), nil)
    }
}

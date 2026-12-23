import Foundation
import Models
import HostCommand
import RootstockMacFacts
import LaunchdPlists
import FileACLInspection

/// Enumerates all persistence mechanisms on the system.
///
/// Sources scanned:
///   • LaunchDaemons: /System/Library/LaunchDaemons/, /Library/LaunchDaemons/
///   • LaunchAgents:  /Library/LaunchAgents/, ~/Library/LaunchAgents/
///   • App-embedded:  <App>.app/Contents/Library/{LaunchAgents,LaunchDaemons,LoginItems}
///   • Login Items:   `sfltool dumpbtm`, with the legacy backgrounditems.btm as a fallback
///   • Login hooks:   LoginHook / LogoutHook in com.apple.loginwindow preferences
///   • Cron jobs:     /etc/crontab, /var/at/tabs/<user>
///
/// Launchd directory inventory uses `LaunchdPlistParser` backed by
/// `LaunchdPlistFacts` (RootstockMacFacts). Loaded state comes from one
/// `launchctl list` and one `launchctl print system` run.
public struct PersistenceDataSource: DataSource {
    public let name = "Persistence"

    private let cronParser = CronParser()
    let plistParser = LaunchdPlistParser()
    private let signingIdentity = ProgramSigningIdentity()

    /// Applications from the scan whose bundles may embed launchd jobs or login items.
    let knownApps: [Application]

    private static let daemonDirs = [
        MacSecurityPaths.appleLaunchDaemons,
        MacSecurityPaths.systemLaunchDaemons,
    ]

    private static let agentDirs = [
        MacSecurityPaths.systemLaunchAgents,
        MacSecurityPaths.userLaunchAgents(
            home: AssessedUser.homeDirectory()
        ).path,
    ]

    public init(knownApps: [Application] = []) {
        self.knownApps = knownApps
    }

    public func collect() async -> DataSourceResult {
        var items: [LaunchItem] = []
        var errors: [CollectionError] = []
        let writability = WritabilityInspector()

        let (loadedState, launchctlErrors) = LaunchctlLoadedState.collect()
        appendRecoverableErrors(launchctlErrors, to: &errors)
        var notes = [loadedState.note].compactMap { $0 }

        // 1. LaunchDaemons
        for dir in Self.daemonDirs {
            let (entries, errs) = parseLaunchdDirectory(at: dir)
            items += entries.map {
                launchItemFrom($0, type: .daemon, loadedState: loadedState, writability: writability)
            }
            appendRecoverableErrors(errs, to: &errors)
        }

        // 2. LaunchAgents
        for dir in Self.agentDirs {
            let (entries, errs) = parseLaunchdDirectory(at: dir)
            items += entries.map {
                launchItemFrom($0, type: .agent, loadedState: loadedState, writability: writability)
            }
            appendRecoverableErrors(errs, to: &errors)
        }

        // 3. Launchd jobs and login items embedded in application bundles
        let (embeddedItems, embeddedErrors) = collectEmbeddedItems(
            loadedState: loadedState, writability: writability
        )
        items += embeddedItems
        appendRecoverableErrors(embeddedErrors, to: &errors)

        // 4. Login Items (BTM database)
        let (loginItems, loginErrors) = collectLoginItems(note: { notes.append($0) })
        items += loginItems.map { withProgramFacts($0, plistModified: nil, writability: writability) }
        appendRecoverableErrors(loginErrors, to: &errors)

        // 5. Login hooks
        items += collectLoginHooks(writability: writability)

        // 6. Cron jobs
        let (cronItems, cronErrors) = collectCronJobs()
        items += cronItems.map {
            withProgramFacts($0, plistModified: FileTimestamp.modified(path: $0.path), writability: writability)
        }
        appendRecoverableErrors(cronErrors, to: &errors)
        appendRecoverableErrors(writability.errors, to: &errors)

        errors += notes.map {
            CollectionError(source: name, message: $0, recoverable: true, note: true)
        }

        return DataSourceResult(nodes: items, errors: errors)
    }

    private func appendRecoverableErrors(
        _ messages: [String],
        to errors: inout [CollectionError]
    ) {
        errors += messages.map {
            CollectionError(source: name, message: $0, recoverable: true)
        }
    }

    // MARK: - Launchd plist parsing (delegates to shared LaunchdPlistParser)

    private func parseLaunchdDirectory(at dirPath: String) -> ([LaunchdPlistParser.ParsedEntry], [String]) {
        plistParser.parseDirectory(at: dirPath)
    }

    func launchItemFrom(
        _ entry: LaunchdPlistParser.ParsedEntry,
        type: LaunchItem.ItemType,
        loadedState: LaunchctlLoadedState,
        bundlePath: String? = nil,
        writability: WritabilityInspector = WritabilityInspector()
    ) -> LaunchItem {
        let facts = ProgramFacts(program: entry.program)
        return LaunchItem(
            label: entry.label,
            path: entry.plistPath,
            type: type,
            program: entry.program,
            runAtLoad: entry.runAtLoad,
            user: entry.user,
            ownership: ownership(
                plistPath: entry.plistPath, program: entry.program,
                type: type, user: entry.user, writability: writability
            ),
            details: LaunchItem.Details(
                programArguments: entry.programArguments,
                environmentVariableNames: entry.environmentVariableNames,
                dyldEnvironment: entry.dyldEnvironment,
                triggers: entry.triggers,
                intervalSeconds: entry.intervalSeconds,
                sessionType: entry.sessionType,
                disabled: entry.disabled,
                loaded: loadedState.loaded(label: entry.label, type: type),
                programExists: facts.exists,
                programSha256: facts.sha256,
                plistModified: entry.plistModified,
                bundlePath: bundlePath
            )
        )
    }

    /// Ownership and signing identity of a configuration file and the program it starts.
    func ownership(
        plistPath: String,
        program: String?,
        type: LaunchItem.ItemType,
        user: String?,
        writability: WritabilityInspector
    ) -> LaunchItem.Ownership {
        let plist = writability.assess(plistPath, expectedOwner: Self.expectedConfigurationOwner(plistPath, type: type, assessedUser: Self.assessedUser))
        // A relative program would be probed against the collector's working directory.
        let program = program.flatMap { $0.hasPrefix("/") ? $0 : nil }
        var programOwner: String?
        var programWritable = false
        if let program {
            let expected = Self.expectedProgramOwner(
                program, plistPath: plistPath, type: type, user: user, assessedUser: Self.assessedUser
            )
            let assessment = writability.assess(program, expectedOwner: expected)
            programOwner = assessment?.owner
            programWritable = assessment?.writableByNonRoot == true
                || writability.canBeReplaced(program, expectedOwner: expected)
        }
        // Apple's own launchd jobs under /System carry no team identifier and never
        // belong to a third-party app, so only other plists are worth a signature read.
        let identity: ProgramSigningIdentity.Identity? = plistPath.hasPrefix("/System/")
            ? nil
            : program.flatMap { signingIdentity.identity(forProgramAt: $0) }
        return LaunchItem.Ownership(
            plistOwner: plist?.owner,
            programOwner: programOwner,
            plistWritableByNonRoot: plist?.writableByNonRoot ?? false,
            programWritableByNonRoot: programWritable,
            programTeamId: identity?.teamId,
            programSigningId: identity?.signingId
        )
    }

    /// Existence and digest of a launch item's program.
    struct ProgramFacts {
        let exists: Bool?
        let sha256: String?

        /// Relative programs (e.g. bare names resolved through launchd's PATH) are not probed:
        /// they would resolve against the collector's working directory instead.
        init(program: String?) {
            guard let program, program.hasPrefix("/") else {
                exists = nil
                sha256 = nil
                return
            }
            exists = FileManager.default.fileExists(atPath: program)
            sha256 = program.hasPrefix("/System/") ? nil : FileDigest.sha256(ofFileAt: program)
        }
    }

    /// Copy of `item` with ownership, program existence, digest and source modification time.
    func withProgramFacts(
        _ item: LaunchItem,
        plistModified: String?,
        writability: WritabilityInspector
    ) -> LaunchItem {
        let facts = ProgramFacts(program: item.program)
        return LaunchItem(
            label: item.label,
            path: item.path,
            type: item.type,
            program: item.program,
            runAtLoad: item.runAtLoad,
            user: item.user,
            ownership: ownership(
                plistPath: item.path, program: item.program,
                type: item.type, user: item.user, writability: writability
            ),
            details: LaunchItem.Details(
                programArguments: item.programArguments,
                disabled: item.disabled,
                programExists: facts.exists,
                programSha256: facts.sha256,
                plistModified: plistModified
            )
        )
    }

    // MARK: - Expected owners

    /// Whether launchd, loginwindow or cron starts the program as root.
    static func runsAsRoot(type: LaunchItem.ItemType, user: String?) -> Bool {
        switch type {
        case .loginHook: true
        case .daemon: user == nil || user == "root"
        case .cron: user == "root"
        case .agent, .loginItem: false
        }
    }

    /// The user whose login items and per-user jobs are collected.
    static let assessedUser: String = {
        let attributes = try? FileManager.default.attributesOfItem(atPath: AssessedUser.homePath)
        return attributes?[.ownerAccountName] as? String ?? NSUserName()
    }()

    /// Login items, and agents shipped inside an app, run for the user who registered them.
    private static func runsForAssessedUser(_ plistPath: String, type: LaunchItem.ItemType) -> Bool {
        type == .loginItem || (type == .agent && plistPath.contains(".app/Contents/"))
    }

    /// A user's crontab belongs to that user, a login item to the assessed user; everything
    /// else is judged by where it lies.
    static func expectedConfigurationOwner(
        _ path: String, type: LaunchItem.ItemType, assessedUser: String
    ) -> String {
        if path.hasPrefix("/var/at/tabs/") { return (path as NSString).lastPathComponent }
        if runsForAssessedUser(path, type: type) { return assessedUser }
        return FileACLInspector.expectedOwner(of: path)
    }

    /// The account that may own a program without this being a weakness: the one the job
    /// runs as.
    static func expectedProgramOwner(
        _ path: String, plistPath: String, type: LaunchItem.ItemType, user: String?, assessedUser: String
    ) -> String {
        if runsAsRoot(type: type, user: user) { return "root" }
        if let user { return user }
        if type == .agent || type == .loginItem {
            let homeOwner = FileACLInspector.expectedOwner(of: plistPath)
            if homeOwner != "root" { return homeOwner }
            if runsForAssessedUser(plistPath, type: type) { return assessedUser }
        }
        return FileACLInspector.expectedOwner(of: path)
    }

    // MARK: - Cron jobs

    private func collectCronJobs() -> ([LaunchItem], [String]) {
        var items: [LaunchItem] = []
        var errors: [String] = []

        // System crontab
        let systemEntries = cronParser.parseSystemCrontab(errors: &errors)
        items += systemEntries.map {
            LaunchItem(
                label: $0.label,
                path: $0.path,
                type: .cron,
                program: $0.program,
                runAtLoad: $0.runAtLoad,
                user: $0.user
            )
        }

        // Per-user crontabs (requires read access to /var/at/tabs)
        let (userEntries, userErrors) = cronParser.parseAllUserCrontabs()
        items += userEntries.map {
            LaunchItem(
                label: $0.label,
                path: $0.path,
                type: .cron,
                program: $0.program,
                runAtLoad: $0.runAtLoad,
                user: $0.user
            )
        }
        errors += userErrors

        return (items, errors)
    }

}

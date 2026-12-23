import FileACLInspection
import Foundation
import HostCommand
import LaunchdPlists
import Models
import RootstockMacFacts

/// Legacy loginwindow `LoginHook` / `LogoutHook` scripts, which run as root at login or logout.
extension PersistenceDataSource {
    /// A hook script configured in a loginwindow preferences plist.
    struct LoginHook: Equatable {
        let label: String
        let preferencesPath: String
        let program: String
    }

    static var loginWindowPreferencePaths: [String] {
        [
            "/Library/Preferences/com.apple.loginwindow.plist",
            AssessedUser.homePath + "/Library/Preferences/com.apple.loginwindow.plist",
        ]
    }

    func collectLoginHooks(writability: WritabilityInspector) -> [LaunchItem] {
        Self.loginWindowPreferencePaths.flatMap { path -> [LaunchItem] in
            guard let data = try? BoundedFileReader.read(path: path),
                  let dict = Shell.parsePlistDict(from: data) else { return [] }
            let modified = FileTimestamp.modified(path: path)
            return Self.loginHooks(from: dict, preferencesPath: path).map { hook in
                let probed = Self.probedHookProgram(hook.program)
                let facts = ProgramFacts(program: probed)
                return LaunchItem(
                    label: hook.label,
                    path: hook.preferencesPath,
                    type: .loginHook,
                    program: Self.recordedHookProgram(hook.program),
                    runAtLoad: true,
                    user: nil,
                    ownership: ownership(
                        plistPath: hook.preferencesPath, program: probed,
                        type: .loginHook, user: nil, writability: writability
                    ),
                    details: LaunchItem.Details(
                        programExists: facts.exists,
                        programSha256: facts.sha256,
                        plistModified: modified
                    )
                )
            }
        }
    }

    /// A hook that names a file is recorded as it is; anything else is a command line.
    static func recordedHookProgram(_ command: String) -> String {
        FileManager.default.fileExists(atPath: command) ? command : ArgumentRedaction.redactCommandLine(command)
    }

    /// The file whose owner, digest and permissions describe the hook.
    static func probedHookProgram(_ command: String) -> String {
        FileManager.default.fileExists(atPath: command) ? command : CronCommand.program(of: command) ?? command
    }

    /// Extract `LoginHook` and `LogoutHook` from a loginwindow preferences dictionary.
    static func loginHooks(from dict: [String: Any], preferencesPath: String) -> [LoginHook] {
        ["LoginHook", "LogoutHook"].compactMap { key in
            guard let program = (dict[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !program.isEmpty else { return nil }
            return LoginHook(label: "loginwindow.\(key)", preferencesPath: preferencesPath, program: program)
        }
    }
}

import Foundation
import Models
import FileACLInspection

/// Collects shell hook file metadata for persistence and credential theft analysis.
///
/// Checks existence and writability of shell RC files (~/.zshrc, ~/.bashrc, etc.)
/// and system-wide shell configuration. These are modeled as CriticalFile nodes
/// with category "shell_hook" - writable shell hooks enable code injection on
/// every interactive shell session.
public struct ShellHookDataSource: DataSource {
    public let name = "Shell Hooks"

    /// Shell hook paths to check. Tilde-prefixed paths are per-user.
    static let hookPaths: [String] = [
        "~/.zshrc",
        "~/.bashrc",
        "~/.profile",
        "~/.zshenv",
        "~/.zprofile",
        "~/.bash_profile",
        "~/.bash_login",
        "~/.zlogin",
        "~/.ssh/rc",
        "/etc/zshrc",
        "/etc/profile",
        "/etc/zshenv",
        "/etc/zprofile",
        "/etc/zlogin",
        "/etc/bashrc",
    ]

    private let inspector: FileACLInspector
    private let paths: [String]

    public init() {
        self.init(inspector: FileACLInspector(), hookPaths: Self.hookPaths)
    }

    init(inspector: FileACLInspector, hookPaths: [String]) {
        self.inspector = inspector
        paths = hookPaths
    }

    public func collect() async -> DataSourceResult {
        var results: [FileACL] = []
        var errors: [CollectionError] = []
        let fm = FileManager.default

        for rawPath in paths {
            let path = FileACLInspector.expandTilde(rawPath)
            let (fileACL, error) = inspector.collectPath(path, category: "shell_hook", fm: fm)
            if let fileACL {
                results.append(fileACL)
            }
            if let error {
                errors.append(CollectionError(source: name, message: error, recoverable: true))
            }
        }

        return DataSourceResult(nodes: results, errors: errors)
    }
}

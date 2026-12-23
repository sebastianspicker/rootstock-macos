import Foundation
import Models
import RootstockMacFacts

/// Parses /etc/sudoers and /etc/sudoers.d/* for NOPASSWD rules.
public struct SudoersDataSource: DataSource {
    public let name = "Sudoers"

    private let sudoersPath: String
    private let includeDirectoryPath: String

    public init() {
        self.init(sudoersPath: MacSecurityPaths.sudoers, includeDirectoryPath: MacSecurityPaths.sudoersD)
    }

    internal init(sudoersPath: String, includeDirectoryPath: String) {
        self.sudoersPath = sudoersPath
        self.includeDirectoryPath = includeDirectoryPath
    }

    public func collect() async -> DataSourceResult {
        var files = SudoersFiles()
        files.read(sudoersPath, depth: 0)
        // Read the include directory even when the main file cannot be read.
        files.readDirectory(includeDirectoryPath, depth: 0)

        let parsed = SudoersParser.parse(files.lines)
        let errors = (files.problems + parsed.problems).map {
            CollectionError(source: name, message: $0, recoverable: true)
        }
        return DataSourceResult(nodes: parsed.rules, errors: errors)
    }

    /// Rules of one file's content. Includes are not followed.
    internal static func parseSudoersContent(_ content: String) -> [SudoersRule] {
        SudoersParser.parse(SudoersParser.logicalLines(content)).rules
    }
}

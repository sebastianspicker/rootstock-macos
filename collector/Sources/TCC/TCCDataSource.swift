import Foundation
import Models
import SQLiteSupport
import RootstockMacFacts

/// Reads TCC (Transparency, Consent, and Control) grants from macOS TCC databases.
///
/// Always attempts the user-level database. The system-level database requires
/// Full Disk Access - failure there is caught and logged, not fatal.
///
/// Schema compatibility is determined at runtime via PRAGMA-based column
/// introspection. The reader validates the stable columns it needs and ignores
/// any newer columns Apple adds to the `access` table.
public struct TCCDataSource: DataSource {
    public let name = "TCC Database"

    private static let requiredColumns: Set<String> = [
        "service", "client", "client_type",
        "auth_value", "auth_reason", "last_modified",
    ]

    private static let grantQuery =
        "SELECT service, client, client_type, auth_value, auth_reason, last_modified " +
        "FROM access WHERE auth_value != 1"

    let userDBPath: String
    let systemDBPath: String?

    /// Default initializer - uses the standard macOS TCC database paths.
    public init() {
        let home = AssessedUser.homePath
        userDBPath = home + "/" + MacSecurityPaths.userTCCDatabaseRelative
        systemDBPath = MacSecurityPaths.systemTCCDatabase
    }

    public func collect() async -> DataSourceResult {
        var grants: [TCCGrant] = []
        var errors: [CollectionError] = []

        let userResult = readDB(at: userDBPath, scope: "user")
        grants.append(contentsOf: userResult.grants)
        errors.append(contentsOf: userResult.errors)

        if let systemPath = systemDBPath {
            let systemResult = readDB(at: systemPath, scope: "system")
            grants.append(contentsOf: systemResult.grants)
            errors.append(contentsOf: systemResult.errors)
        }

        return DataSourceResult(nodes: grants, errors: errors)
    }

    private func readDB(at path: String, scope: String) -> (grants: [TCCGrant], errors: [CollectionError]) {
        let db: SQLiteDatabase
        do {
            db = try SQLiteDatabase(path: path)
        } catch {
            return ([], [CollectionError(
                source: name,
                message: Self.accessErrorMessage(for: error),
                recoverable: true
            )])
        }

        guard Self.hasRequiredColumns(in: db) else {
            return ([], [CollectionError(
                source: name,
                message: "TCC database at \(path) has an incompatible schema " +
                         "(missing required columns). The database may be malformed.",
                recoverable: true
            )])
        }

        let rows: [[String: Any]]
        do {
            rows = try db.query(Self.grantQuery)
        } catch {
            return ([], [CollectionError(
                source: name,
                message: "TCC query failed for \(path): \(error.localizedDescription)",
                recoverable: true
            )])
        }
        var grants: [TCCGrant] = []
        var errors: [CollectionError] = []
        for (index, row) in rows.enumerated() {
            if let grant = Self.parseGrant(row, scope: scope) {
                grants.append(grant)
            } else {
                errors.append(CollectionError(
                    source: name,
                    message: "Skipped malformed TCC row \(index + 1) in \(path) " +
                             "(\(scope) scope): missing or invalid required fields.",
                    recoverable: true
                ))
            }
        }
        return (grants, errors)
    }

    private static func hasRequiredColumns(in db: SQLiteDatabase) -> Bool {
        let available = db.columnNames(table: "access")
        return !available.isEmpty && requiredColumns.isSubset(of: available)
    }

    private static func parseGrant(_ row: [String: Any], scope: String) -> TCCGrant? {
        guard
            let service = row["service"] as? String,
            let client = row["client"] as? String,
            let clientType = row["client_type"] as? Int,
            let authValue = row["auth_value"] as? Int,
            let authReason = row["auth_reason"] as? Int,
            let lastModified = row["last_modified"] as? Int
        else { return nil }

        return TCCGrant(
            service: service,
            displayName: TCCServiceCatalog.displayName(for: service),
            client: client,
            clientType: clientType,
            authValue: authValue,
            authReason: authReason,
            scope: scope,
            lastModified: lastModified
        )
    }

    /// Root does not grant TCC access, so the message names Full Disk Access only.
    static func accessErrorMessage(for error: Error) -> String {
        "\(error.localizedDescription). Reading TCC.db requires Full Disk Access for the terminal app "
            + "that runs the collector."
    }
}

/// Probes whether the current process can open and query a TCC database.
public enum TCCAccessProbe {
    public static let systemDatabasePath = MacSecurityPaths.systemTCCDatabase

    public static func canQueryDatabase(at path: String) -> Bool {
        do {
            let db = try SQLiteDatabase(path: path)
            _ = try db.query("SELECT 1 FROM access LIMIT 1")
            return true
        } catch {
            return false
        }
    }

}

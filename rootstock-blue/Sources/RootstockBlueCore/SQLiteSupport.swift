import Foundation
import SQLite3

/// Bound parameter values for prepared SQLite statements.
/// Prefer these over string interpolation of dynamic values into SQL text.
public enum SQLiteBindValue: Sendable, Equatable {
    case null
    case int(Int64)
    case double(Double)
    case text(String)
    case blob(Data)
}

/// Shared low-level SQLite helpers used by Case and FX offline readers.
/// Dynamic values must be bound; SQL text carries only placeholders and static DDL/DML structure.
public enum SQLiteSupport {
    public static func open(path: String, flags: Int32) throws -> OpaquePointer {
        var db: OpaquePointer?
        let rc = sqlite3_open_v2(path, &db, flags, nil)
        guard rc == SQLITE_OK, let handle = db else {
            if let db { sqlite3_close(db) }
            throw RootstockBlueError.io("sqlite open failed: \(rc)")
        }
        return handle
    }

    public static func close(_ db: OpaquePointer?) {
        if let db {
            sqlite3_close(db)
        }
    }

    public static func errmsg(_ db: OpaquePointer?) -> String {
        guard let db else { return "no database handle" }
        if let c = sqlite3_errmsg(db) {
            return String(cString: c)
        }
        return "unknown sqlite error"
    }

    /// Execute SQL that contains no dynamic values (DDL / static DML only).
    public static func exec(_ db: OpaquePointer?, sql: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &err)
        if rc != SQLITE_OK {
            let message = err.map { String(cString: $0) } ?? errmsg(db)
            sqlite3_free(err)
            throw RootstockBlueError.schemaMigrationFailed(message)
        }
    }

    /// Prepare, bind, and run a statement that does not return rows.
    public static func execute(
        _ db: OpaquePointer?,
        sql: String,
        bindings: [SQLiteBindValue] = []
    ) throws {
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try bind(stmt, bindings)
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE || rc == SQLITE_ROW else {
            throw RootstockBlueError.io("sqlite step failed: \(errmsg(db))")
        }
    }

    public static func queryScalar(
        _ db: OpaquePointer?,
        sql: String,
        bindings: [SQLiteBindValue] = []
    ) throws -> String? {
        let stmt = try prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try bind(stmt, bindings)
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW {
            return columnText(stmt, 0)
        }
        guard rc == SQLITE_DONE else {
            throw RootstockBlueError.io("sqlite step failed: \(errmsg(db))")
        }
        return nil
    }

    public static func queryRows(
        _ db: OpaquePointer?,
        sql: String,
        bindings: [SQLiteBindValue] = []
    ) throws -> [[String: String]] {
        let table = try queryTable(db, sql: sql, bindings: bindings)
        return table.rows.map { row in
            Dictionary(zip(table.columns, row), uniquingKeysWith: { _, last in last })
        }
    }

    /// Rows with their columns in statement order, so two columns of the same name both survive.
    /// Only the first `limit` rows are kept; `total` counts them all. A second statement is refused.
    public static func queryTable(
        _ db: OpaquePointer?,
        sql: String,
        bindings: [SQLiteBindValue] = [],
        limit: Int = .max
    ) throws -> (columns: [String], rows: [[String]], total: Int) {
        let stmt = try prepareOnly(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        try bind(stmt, bindings)
        let indices = 0..<sqlite3_column_count(stmt)
        let columns = indices.map { String(cString: sqlite3_column_name(stmt, $0)) }
        var rows: [[String]] = []
        var total = 0
        var rc = sqlite3_step(stmt)
        while rc == SQLITE_ROW {
            if total < limit { rows.append(indices.map { columnText(stmt, $0) ?? "" }) }
            total += 1
            rc = sqlite3_step(stmt)
        }
        guard rc == SQLITE_DONE else {
            throw RootstockBlueError.io("sqlite step failed: \(errmsg(db))")
        }
        return (columns, rows, total)
    }

    // MARK: - Internals

    private static func prepare(_ db: OpaquePointer?, sql: String) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw RootstockBlueError.io("prepare failed: \(errmsg(db))")
        }
        return stmt
    }

    /// Like `prepare`, but text after the first statement may only be blank or a comment.
    private static func prepareOnly(_ db: OpaquePointer?, sql: String) throws -> OpaquePointer {
        try sql.withCString { text in
            var stmt: OpaquePointer?
            var tail: UnsafePointer<CChar>?
            guard sqlite3_prepare_v2(db, text, -1, &stmt, &tail) == SQLITE_OK, let stmt else {
                throw RootstockBlueError.io("prepare failed: \(errmsg(db))")
            }
            var rest: OpaquePointer?
            let rc = sqlite3_prepare_v2(db, tail, -1, &rest, nil)
            let isSecondStatement = rc != SQLITE_OK || rest != nil
            sqlite3_finalize(rest)
            guard !isSecondStatement else {
                sqlite3_finalize(stmt)
                throw RootstockBlueError.io("only one statement is allowed")
            }
            return stmt
        }
    }

    private static func bind(_ stmt: OpaquePointer, _ bindings: [SQLiteBindValue]) throws {
        for (index, value) in bindings.enumerated() {
            let i = Int32(index + 1)
            let rc: Int32
            switch value {
            case .null:
                rc = sqlite3_bind_null(stmt, i)
            case .int(let v):
                rc = sqlite3_bind_int64(stmt, i, v)
            case .double(let v):
                rc = sqlite3_bind_double(stmt, i, v)
            case .text(let v):
                // Explicit byte length: -1 would stop at an embedded NUL.
                rc = v.withCString { sqlite3_bind_text(stmt, i, $0, Int32(v.utf8.count), SQLITE_TRANSIENT) }
            case .blob(let data):
                rc = data.withUnsafeBytes { raw in
                    sqlite3_bind_blob(stmt, i, raw.baseAddress, Int32(data.count), SQLITE_TRANSIENT)
                }
            }
            guard rc == SQLITE_OK else {
                throw RootstockBlueError.io("bind failed at index \(i)")
            }
        }
    }

    private static func columnText(_ stmt: OpaquePointer, _ index: Int32) -> String? {
        guard let c = sqlite3_column_text(stmt, index) else { return nil }
        return String(decoding: UnsafeRawBufferPointer(start: c, count: Int(sqlite3_column_bytes(stmt, index))), as: UTF8.self)
    }
}

/// SQLITE_TRANSIENT destructor: SQLite copies the bound buffer.
private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

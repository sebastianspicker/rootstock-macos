import Foundation
import RootstockBlueCore
import SQLite3

/// SQLite schema v0 for `.rsbcase/case.sqlite`.
public enum CaseSchema {
    public static let version = 0

    /// Created for later versions; nothing fills them yet.
    public static let reservedTables = [
        "sources", "processes", "file_events", "findings", "persistence_items", "tcc_entries",
    ]

    /// The reserved tables that the first statement of `sql` reads, with the names resolved by
    /// SQLite: without such a table the statement no longer prepares. It is only prepared,
    /// against empty databases in memory.
    public static func reservedTables(readBy sql: String) throws -> [String] {
        guard try prepares(sql, without: nil) else { return [] }
        return try reservedTables.filter { try !prepares(sql, without: $0) }
    }

    private static func prepares(_ sql: String, without table: String?) throws -> Bool {
        let db = try SQLiteSupport.open(path: ":memory:", flags: SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE)
        defer { SQLiteSupport.close(db) }
        for create in createStatements { try SQLiteSupport.exec(db, sql: create) }
        if let table { try SQLiteSupport.exec(db, sql: "DROP TABLE \(table);") }
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        return sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK
    }

    public static let createStatements: [String] = [
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS sources (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            path TEXT,
            collected_at TEXT,
            notes TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS processes (
            entity_id TEXT PRIMARY KEY,
            pid INTEGER,
            path TEXT,
            signing_id TEXT,
            team_id TEXT,
            first_seen TEXT,
            last_seen TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS file_events (
            id TEXT PRIMARY KEY,
            event_time TEXT,
            path TEXT,
            process_entity_id TEXT,
            action TEXT,
            source_plugin TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS timeline_events (
            id TEXT PRIMARY KEY,
            event_time TEXT NOT NULL,
            collected_at TEXT,
            source TEXT,
            source_plugin TEXT,
            event_type TEXT,
            summary TEXT,
            entity_refs TEXT,
            fields_json TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL,
            title TEXT,
            severity TEXT,
            event_ids TEXT,
            attack_techniques TEXT,
            evidence_summary TEXT,
            created_at TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS persistence_items (
            id TEXT PRIMARY KEY,
            kind TEXT,
            path TEXT,
            label TEXT,
            user_context TEXT,
            source_plugin TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS tcc_entries (
            id TEXT PRIMARY KEY,
            service TEXT,
            client TEXT,
            auth_value TEXT,
            source_plugin TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS custody_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            actor TEXT,
            action TEXT,
            detail TEXT
        );
        """,
    ]
}

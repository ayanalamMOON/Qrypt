import type { Database } from "sql.js";

export const CURRENT_SCHEMA_VERSION = 1;

export function migrateDatabase(database: Database): void {
  database.run("PRAGMA foreign_keys = ON;");
  database.run("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);");
  const versionResult = database.exec("SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations;");
  const version = Number(versionResult[0]?.values[0]?.[0] ?? 0);
  if (version > CURRENT_SCHEMA_VERSION) throw new Error("Database schema is newer than this Qrypt build");
  if (version < 1) {
    database.run(`
      CREATE TABLE IF NOT EXISTS repositories (
        repository_id TEXT PRIMARY KEY,
        root_path TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_scan_at TEXT
      );
      CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        repository_id TEXT NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        result_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS scans_repository_completed ON scans(repository_id, completed_at DESC);
      CREATE TABLE IF NOT EXISTS findings (
        finding_id TEXT PRIMARY KEY,
        repository_id TEXT NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
        algorithm_id TEXT NOT NULL,
        role TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        file_path TEXT,
        line_start INTEGER,
        quantum_readiness TEXT NOT NULL,
        finding_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS findings_repository ON findings(repository_id);
      CREATE INDEX IF NOT EXISTS findings_algorithm ON findings(algorithm_id);
      CREATE TABLE IF NOT EXISTS audit_entries (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id TEXT NOT NULL UNIQUE,
        occurred_at TEXT NOT NULL,
        action TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL UNIQUE
      );
      CREATE TABLE IF NOT EXISTS standards_documents (
        document_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        imported_at TEXT NOT NULL,
        trust_level TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS standards_chunks (
        chunk_id TEXT PRIMARY KEY,
        document_id TEXT NOT NULL REFERENCES standards_documents(document_id) ON DELETE CASCADE,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        content_hash TEXT NOT NULL,
        content TEXT NOT NULL,
        metadata_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS standards_chunks_document ON standards_chunks(document_id, start_line);
    `);
    database.run("INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?);", [new Date().toISOString()]);
  }
}

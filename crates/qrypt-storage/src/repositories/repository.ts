import type { Database } from "sql.js";
import { ScanResultSchema, type Finding, type ScanResult } from "@qrypt/core";
import { appendAuditEntry } from "../audit/chain.js";

export class RepositoryStore {
  constructor(private readonly database: Database) {}

  saveScan(result: ScanResult): void {
    const scan = ScanResultSchema.parse(result);
    this.database.run("BEGIN IMMEDIATE;");
    try {
      this.writeScan(scan);
      this.database.run("COMMIT;");
    } catch (error) {
      try { this.database.run("ROLLBACK;"); } catch { /* Preserve the original transaction error. */ }
      throw error;
    }
  }

  writeScan(result: ScanResult): void {
    const scan = ScanResultSchema.parse(result);
      this.database.run("INSERT INTO repositories(repository_id,root_path,created_at,last_scan_at) VALUES(?,?,?,?) ON CONFLICT(repository_id) DO UPDATE SET root_path=excluded.root_path,last_scan_at=excluded.last_scan_at;", [
        scan.repositoryId, scan.rootPath, scan.completedAt, scan.completedAt,
      ]);
      this.database.run("INSERT INTO scans(scan_id,repository_id,started_at,completed_at,result_json) VALUES(?,?,?,?,?);", [
        scan.scanId, scan.repositoryId, scan.startedAt, scan.completedAt, JSON.stringify(scan),
      ]);
      this.database.run("DELETE FROM findings WHERE repository_id = ?;", [scan.repositoryId]);
      for (const finding of scan.findings) this.database.run(
        "INSERT OR REPLACE INTO findings(finding_id,repository_id,scan_id,algorithm_id,role,severity,confidence,file_path,line_start,quantum_readiness,finding_json) VALUES(?,?,?,?,?,?,?,?,?,?,?);",
        [finding.findingId, scan.repositoryId, scan.scanId, finding.algorithmId, finding.cryptographicRole, finding.severity, finding.confidence, finding.filePath ?? null, finding.evidence[0]?.lineStart ?? null, finding.quantumReadiness, JSON.stringify(finding)],
      );
      appendAuditEntry(this.database, "scan.completed", { repositoryId: scan.repositoryId, scanId: scan.scanId, findings: scan.findings.length });
  }

  getScan(scanId: string): ScanResult | undefined {
    const row = this.database.exec("SELECT result_json FROM scans WHERE scan_id = ?;", [scanId])[0]?.values[0]?.[0];
    if (typeof row !== "string") return undefined;
    return ScanResultSchema.parse(JSON.parse(row));
  }

  listScans(repositoryId: string, limit = 50): ScanResult[] {
    const rows = this.database.exec("SELECT result_json FROM scans WHERE repository_id = ? ORDER BY completed_at DESC LIMIT ?;", [repositoryId, Math.max(1, Math.min(500, Math.floor(limit)))])[0]?.values ?? [];
    return rows.flatMap((row) => typeof row[0] === "string" ? [ScanResultSchema.parse(JSON.parse(row[0]))] : []);
  }

  listFindings(repositoryId: string, options: { algorithmId?: string; severity?: string; limit?: number } = {}): Finding[] {
    const clauses = ["repository_id = ?"];
    const params: Array<string | number> = [repositoryId];
    if (options.algorithmId) { clauses.push("algorithm_id = ?"); params.push(options.algorithmId); }
    if (options.severity) { clauses.push("severity = ?"); params.push(options.severity); }
    params.push(Math.max(1, Math.min(10_000, Math.floor(options.limit ?? 500))));
    const sql = "SELECT finding_json FROM findings WHERE " + clauses.join(" AND ") + " ORDER BY confidence DESC, finding_id LIMIT ?;";
    return (this.database.exec(sql, params)[0]?.values ?? []).flatMap((row) => typeof row[0] === "string" ? [JSON.parse(row[0]) as Finding] : []);
  }

  searchFindings(repositoryId: string, query: string, limit = 100): Finding[] {
    const needle = "%" + query.replace(/[\\%_]/gu, "\\$&") + "%";
    const rows = this.database.exec("SELECT finding_json FROM findings WHERE repository_id = ? AND (algorithm_id LIKE ? ESCAPE '\\' OR file_path LIKE ? ESCAPE '\\' OR finding_json LIKE ? ESCAPE '\\') ORDER BY confidence DESC LIMIT ?;", [
      repositoryId, needle, needle, needle, Math.max(1, Math.min(1_000, Math.floor(limit))),
    ])[0]?.values ?? [];
    return rows.flatMap((row) => typeof row[0] === "string" ? [JSON.parse(row[0]) as Finding] : []);
  }
}

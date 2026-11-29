import { createId, sha256 } from "@qrypt/core";
import type { Database } from "sql.js";

export interface AuditEntry {
  readonly entryId: string;
  readonly occurredAt: string;
  readonly action: string;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly previousHash: string;
  readonly entryHash: string;
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  const record = value as Record<string, unknown>;
  return "{" + Object.keys(record).sort().map((key) => JSON.stringify(key) + ":" + canonical(record[key])).join(",") + "}";
}

export function appendAuditEntry(database: Database, action: string, metadata: Readonly<Record<string, unknown>> = {}): AuditEntry {
  if (!/^[a-z][a-z0-9._-]{1,127}$/u.test(action)) throw new Error("Invalid audit action");
  const previous = database.exec("SELECT entry_hash FROM audit_entries ORDER BY sequence DESC LIMIT 1;")[0]?.values[0]?.[0];
  const previousHash = typeof previous === "string" ? previous : "0".repeat(64);
  const entryId = createId("aud");
  const occurredAt = new Date().toISOString();
  const safeMetadata = JSON.parse(canonical(metadata)) as Record<string, unknown>;
  const entryHash = sha256(canonical({ entryId, occurredAt, action, metadata: safeMetadata, previousHash }));
  database.run("INSERT INTO audit_entries(entry_id,occurred_at,action,metadata_json,previous_hash,entry_hash) VALUES(?,?,?,?,?,?);", [
    entryId, occurredAt, action, JSON.stringify(safeMetadata), previousHash, entryHash,
  ]);
  return { entryId, occurredAt, action, metadata: safeMetadata, previousHash, entryHash };
}

export function verifyAuditChain(database: Database): { valid: boolean; entriesChecked: number; failingSequence?: number } {
  const rows = database.exec("SELECT sequence,entry_id,occurred_at,action,metadata_json,previous_hash,entry_hash FROM audit_entries ORDER BY sequence ASC;")[0]?.values ?? [];
  let previousHash = "0".repeat(64);
  for (const row of rows) {
    const [sequence, entryId, occurredAt, action, metadataJson, storedPrevious, storedHash] = row;
    if (storedPrevious !== previousHash) return { valid: false, entriesChecked: Number(sequence) - 1, failingSequence: Number(sequence) };
    const metadata = JSON.parse(String(metadataJson)) as Record<string, unknown>;
    const expected = sha256(canonical({ entryId, occurredAt, action, metadata, previousHash }));
    if (expected !== storedHash) return { valid: false, entriesChecked: Number(sequence) - 1, failingSequence: Number(sequence) };
    previousHash = String(storedHash);
  }
  return { valid: true, entriesChecked: rows.length };
}

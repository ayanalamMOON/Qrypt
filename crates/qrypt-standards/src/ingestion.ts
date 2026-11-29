import { createHash } from "node:crypto";
import { readFile, realpath } from "node:fs/promises";
import path from "node:path";
import { QryptError } from "@qrypt/core";
import type { StandardRecord } from "./registry.js";

export interface StandardDocument {
  readonly documentId: string;
  readonly title: string;
  readonly sourcePath: string;
  readonly sha256: string;
  readonly importedAt: string;
  readonly text: string;
  readonly trustLevel: "authoritative" | "unverified";
}

/** Imports user-supplied local documents only; this package never fetches or redistributes standards text. */
export async function ingestLocalStandard(record: StandardRecord, filePath: string, maxBytes = 20_000_000): Promise<StandardDocument> {
  const resolved = await realpath(filePath);
  const bytes = await readFile(resolved);
  if (bytes.byteLength > maxBytes) throw new QryptError("LIMIT_EXCEEDED", "Standards document exceeds configured size limit", { maxBytes });
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch (error) { throw new QryptError("INVALID_INPUT", "Standards document is not valid UTF-8 text", {}, { cause: error }); }
  if (text.includes("\u0000")) throw new QryptError("INVALID_INPUT", "Standards document is not valid UTF-8 text");
  return {
    documentId: record.id,
    title: record.title,
    sourcePath: path.basename(resolved),
    sha256: createHash("sha256").update(bytes).digest("hex"),
    importedAt: new Date().toISOString(),
    text,
    trustLevel: "unverified",
  };
}

export function standardSectionId(documentId: string, heading: string): string {
  const slug = heading.normalize("NFKD").toLowerCase().replace(/[^a-z0-9]+/gu, "-").replace(/^-|-$/gu, "").slice(0, 80);
  return documentId + "#" + (slug || "section");
}

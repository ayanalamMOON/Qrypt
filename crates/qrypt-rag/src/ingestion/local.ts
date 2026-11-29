import { readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { QryptError, sha256, stableId } from "@qrypt/core";
import type { DocumentInput } from "../chunking/chunk.js";

export interface LocalDocument extends DocumentInput {
  readonly sourcePath: string;
  readonly contentHash: string;
  readonly importedAt: string;
  readonly trustLevel: "authoritative" | "repository-observed" | "unverified";
}

export async function ingestLocalText(filePath: string, options: {
  readonly rootPath?: string;
  readonly maximumBytes?: number;
  readonly trustLevel?: LocalDocument["trustLevel"];
} = {}): Promise<LocalDocument> {
  const resolved = await realpath(filePath);
  if (options.rootPath) {
    const root = await realpath(options.rootPath);
    const relative = path.relative(root, resolved);
    if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new QryptError("UNSAFE_PATH", "Document must be inside the approved root");
  }
  const metadata = await stat(resolved);
  const maximumBytes = options.maximumBytes ?? 10_000_000;
  if (!metadata.isFile() || metadata.size > maximumBytes) throw new QryptError("LIMIT_EXCEEDED", "Document is not a regular file or exceeds the import size limit", { maximumBytes });
  const bytes = await readFile(resolved);
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch (error) { throw new QryptError("INVALID_INPUT", "Document is not valid UTF-8 text", {}, { cause: error }); }
  if (text.includes("\u0000")) throw new QryptError("INVALID_INPUT", "Binary document content cannot be ingested");
  const contentHash = sha256(bytes);
  return {
    documentId: stableId("doc", resolved + ":" + contentHash),
    title: path.basename(resolved),
    text,
    sourcePath: resolved,
    contentHash,
    importedAt: new Date().toISOString(),
    trustLevel: options.trustLevel ?? "unverified",
    metadata: { sourcePath: resolved },
  };
}

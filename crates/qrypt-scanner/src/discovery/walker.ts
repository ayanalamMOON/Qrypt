import { lstat, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { QryptError, throwIfAborted, toPosixPath } from "@qrypt/core";
import { ExclusionMatcher } from "../exclusion/matcher.js";

export interface DiscoveryOptions {
  readonly maxFiles?: number;
  readonly maxDepth?: number;
  readonly excludePatterns?: readonly string[];
  readonly signal?: AbortSignal;
}

export interface DiscoveredFile {
  readonly absolutePath: string;
  readonly relativePath: string;
  readonly size: number;
}

export interface DiscoveryResult {
  readonly rootPath: string;
  readonly files: readonly DiscoveredFile[];
  readonly diagnostics: readonly { code: string; message: string; severity: "warning" | "error"; filePath?: string }[];
}

export async function discoverFiles(rootPath: string, options: DiscoveryOptions = {}): Promise<DiscoveryResult> {
  const root = await realRoot(rootPath);
  const matcher = await ExclusionMatcher.create(root, options.excludePatterns ?? []);
  const maxFiles = options.maxFiles ?? 50_000;
  const maxDepth = options.maxDepth ?? 64;
  const files: DiscoveredFile[] = [];
  const diagnostics: Array<{ code: string; message: string; severity: "warning" | "error"; filePath?: string }> = [];
  const pending: Array<{ directory: string; depth: number }> = [{ directory: root, depth: 0 }];
  let exceeded = false;

  while (pending.length && !exceeded) {
    throwIfAborted(options.signal);
    const current = pending.shift()!;
    let entries;
    try { entries = await readdir(current.directory, { withFileTypes: true }); }
    catch (error) {
      diagnostics.push({ code: "DIRECTORY_UNREADABLE", message: "Directory could not be read: " + (error instanceof Error ? error.message : String(error)), severity: "warning", filePath: toPosixPath(path.relative(root, current.directory)) });
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      throwIfAborted(options.signal);
      const absolutePath = path.join(current.directory, entry.name);
      const relativePath = toPosixPath(path.relative(root, absolutePath));
      let metadata;
      try { metadata = await lstat(absolutePath); }
      catch { diagnostics.push({ code: "ENTRY_UNAVAILABLE", message: "Filesystem entry disappeared during scanning", severity: "warning", filePath: relativePath }); continue; }
      if (metadata.isSymbolicLink()) continue;
      if (metadata.isDirectory()) {
        if (matcher.ignores(absolutePath, true)) continue;
        if (current.depth >= maxDepth) { diagnostics.push({ code: "MAX_DEPTH_REACHED", message: "Directory depth limit reached", severity: "warning", filePath: relativePath }); continue; }
        await matcher.descend(absolutePath);
        pending.push({ directory: absolutePath, depth: current.depth + 1 });
      } else if (metadata.isFile() && !matcher.ignores(absolutePath, false)) {
        if (files.length >= maxFiles) { exceeded = true; break; }
        const confirmed = await stat(absolutePath);
        files.push({ absolutePath, relativePath, size: confirmed.size });
      }
    }
  }
  if (exceeded) diagnostics.push({ code: "MAX_FILES_REACHED", message: "Scan stopped at configured maxFiles limit " + maxFiles, severity: "warning" });
  files.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  return { rootPath: root, files, diagnostics };
}

async function realRoot(rootPath: string): Promise<string> {
  try {
    const resolved = await import("node:fs/promises").then(({ realpath }) => realpath(path.resolve(rootPath)));
    const metadata = await stat(resolved);
    if (!metadata.isDirectory()) throw new QryptError("INVALID_INPUT", "Repository path must be a directory", { rootPath });
    return resolved;
  } catch (error) {
    if (error instanceof QryptError) throw error;
    throw new QryptError("IO_ERROR", "Repository directory is unavailable", { rootPath }, { cause: error });
  }
}

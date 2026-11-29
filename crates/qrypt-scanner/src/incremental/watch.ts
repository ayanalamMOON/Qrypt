import { watch, type FSWatcher } from "chokidar";
import type { ScanDiagnostic } from "@qrypt/core";
import { scanRepository, type RepositoryScan, type RepositoryScanOptions } from "../scan.js";

export interface RepositoryWatchOptions extends RepositoryScanOptions {
  readonly debounceMs?: number;
  readonly onDiagnostic?: (diagnostic: ScanDiagnostic) => void;
}

export interface RepositoryWatch {
  readonly watcher: FSWatcher;
  close(): Promise<void>;
}

export function watchRepository(rootPath: string, options: RepositoryWatchOptions, onScan: (scan: RepositoryScan) => void | Promise<void>): RepositoryWatch {
  const debounceMs = Math.max(100, Math.min(options.debounceMs ?? 500, 10_000));
  let timer: NodeJS.Timeout | undefined;
  let scanning = false;
  let pending = false;
  let closed = false;
  const watcher = watch(rootPath, {
    ignoreInitial: true,
    followSymlinks: false,
    persistent: true,
    awaitWriteFinish: { stabilityThreshold: 300, pollInterval: 100 },
    ignored: (candidate) => /(?:^|[\\/])(?:\.git|node_modules|dist|build|target|\.next)(?:[\\/]|$)/u.test(candidate),
  });
  const run = async (): Promise<void> => {
    if (closed) return;
    if (scanning) { pending = true; return; }
    scanning = true;
    pending = false;
    try { await onScan(await scanRepository(rootPath, options)); }
    catch (error) {
      options.onDiagnostic?.({ code: "WATCH_SCAN_FAILED", message: error instanceof Error ? error.message : String(error), severity: "error" });
    } finally {
      scanning = false;
      if (pending && !closed) queue();
    }
  };
  const queue = (): void => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => { timer = undefined; void run(); }, debounceMs);
  };
  watcher.on("add", queue);
  watcher.on("change", queue);
  watcher.on("unlink", queue);
  watcher.on("error", (error) => options.onDiagnostic?.({ code: "WATCH_ERROR", message: error instanceof Error ? error.message : String(error), severity: "warning" }));
  options.signal?.addEventListener("abort", () => { void close(); }, { once: true });
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    if (timer) clearTimeout(timer);
    await watcher.close();
  };
  return { watcher, close };
}

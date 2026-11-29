import type { Finding } from "@qrypt/core";
import type { DependencyReference } from "@qrypt/semantic";

export interface FileCacheEntry {
  readonly sourceHash: string;
  readonly analyzerProfile: string;
  readonly findings: readonly Finding[];
  readonly dependencies: readonly DependencyReference[];
}

export interface ScanCache {
  get(key: string): FileCacheEntry | undefined;
  set(key: string, entry: FileCacheEntry): void;
  prune(repositoryPrefix: string, activeKeys: ReadonlySet<string>): void;
}

export class MemoryScanCache implements ScanCache {
  private readonly entries = new Map<string, FileCacheEntry>();
  constructor(private readonly maximumEntries = 100_000) {}

  get(key: string): FileCacheEntry | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry;
  }

  set(key: string, entry: FileCacheEntry): void {
    this.entries.delete(key);
    this.entries.set(key, structuredClone(entry));
    while (this.entries.size > this.maximumEntries) this.entries.delete(this.entries.keys().next().value!);
  }

  prune(repositoryPrefix: string, activeKeys: ReadonlySet<string>): void {
    for (const key of this.entries.keys()) if (key.startsWith(repositoryPrefix) && !activeKeys.has(key)) this.entries.delete(key);
  }

  clear(): void { this.entries.clear(); }
  get size(): number { return this.entries.size; }
}

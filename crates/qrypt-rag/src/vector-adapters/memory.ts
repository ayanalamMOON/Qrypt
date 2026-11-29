import { cosineSimilarity } from "../embedding/provider.js";

export interface VectorRecord {
  readonly id: string;
  readonly vector: readonly number[];
  readonly metadata: Readonly<Record<string, unknown>>;
}

export interface VectorMatch { readonly record: VectorRecord; readonly score: number; }

/** Process-local adapter for small datasets; vectors are not persisted and are cleared at shutdown. */
export class InMemoryVectorIndex {
  private readonly records = new Map<string, VectorRecord>();
  private dimensions: number | undefined;
  private disposed = false;

  upsert(records: readonly VectorRecord[]): void {
    this.ensureOpen();
    for (const record of records) {
      if (!record.id || record.vector.length === 0 || record.vector.some((value) => !Number.isFinite(value))) throw new Error("Invalid vector record");
      if (this.dimensions !== undefined && this.dimensions !== record.vector.length) throw new Error("Vector dimension mismatch");
      this.dimensions = record.vector.length;
      this.records.set(record.id, { ...record, vector: [...record.vector], metadata: structuredClone(record.metadata) });
    }
  }

  search(vector: readonly number[], limit = 10, filter?: (metadata: Readonly<Record<string, unknown>>) => boolean): VectorMatch[] {
    this.ensureOpen();
    if (this.dimensions === undefined || vector.length !== this.dimensions) return [];
    const maximum = Math.max(1, Math.min(100, Math.floor(limit)));
    return [...this.records.values()]
      .filter((record) => !filter || filter(record.metadata))
      .map((record) => ({ record, score: cosineSimilarity(vector, record.vector) }))
      .sort((a, b) => b.score - a.score || a.record.id.localeCompare(b.record.id))
      .slice(0, maximum);
  }

  delete(ids: readonly string[]): void { this.ensureOpen(); for (const id of ids) this.records.delete(id); }
  get size(): number { return this.records.size; }
  dispose(): void { this.records.clear(); this.disposed = true; }
  private ensureOpen(): void { if (this.disposed) throw new Error("Vector index is disposed"); }
}

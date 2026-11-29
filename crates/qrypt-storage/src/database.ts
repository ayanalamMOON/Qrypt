import initSqlJs from "sql.js";
import type { Database, SqlJsStatic } from "sql.js";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import { QryptError } from "@qrypt/core";
import { migrateDatabase } from "./migrations/schema.js";
import { RepositoryStore } from "./repositories/repository.js";
import { StandardDocumentStore } from "./document-store/documents.js";
import type { StandardDocument } from "@qrypt/standards";
import type { TextChunk } from "@qrypt/rag";

export interface SqliteStoreOptions { readonly databasePath: string; }

export class QryptSqliteStore {
  readonly repositories: RepositoryStore;
  readonly standards: StandardDocumentStore;
  private writeQueue: Promise<void> = Promise.resolve();
  private closed = false;
  private closing = false;
  private closePromise: Promise<void> | undefined;

  private constructor(private readonly database: Database, private readonly databasePath: string) {
    migrateDatabase(database);
    this.repositories = new RepositoryStore(database);
    this.standards = new StandardDocumentStore(database);
  }

  static async open(options: SqliteStoreOptions): Promise<QryptSqliteStore> {
    if (!options.databasePath.trim()) throw new QryptError("INVALID_INPUT", "databasePath is required");
    const databasePath = path.resolve(options.databasePath);
    const require = createRequire(import.meta.url);
    const sqlEntry = require.resolve("sql.js");
    const sql: SqlJsStatic = await initSqlJs({ locateFile: (file) => path.join(path.dirname(sqlEntry), file) });
    let existing: Uint8Array | undefined;
    try { existing = new Uint8Array(await readFile(databasePath)); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw new QryptError("IO_ERROR", "Unable to read local Qrypt database", { databasePath }, { cause: error });
    }
    return new QryptSqliteStore(new sql.Database(existing), databasePath);
  }

  async transaction<T>(operation: (database: Database) => T): Promise<T> {
    if (this.closed || this.closing) throw new QryptError("IO_ERROR", "Database is closed or shutting down");
    const run = this.writeQueue.then(async () => {
      if (this.closed || this.closing) throw new QryptError("IO_ERROR", "Database is closed or shutting down");
      this.database.run("BEGIN IMMEDIATE;");
      let result: T;
      try {
        result = operation(this.database);
        if (result && typeof (result as { then?: unknown }).then === "function") throw new QryptError("INVALID_INPUT", "Database transaction callbacks must be synchronous");
        this.database.run("COMMIT;");
      }
      catch (error) { try { this.database.run("ROLLBACK;"); } catch { /* Preserve the original error. */ } throw error; }
      await this.persist();
      return result;
    });
    this.writeQueue = run.then(() => undefined, () => undefined);
    return run;
  }

  async saveScan(result: Parameters<RepositoryStore["saveScan"]>[0]): Promise<void> {
    await this.transaction((database) => new RepositoryStore(database).writeScan(result));
  }

  async saveStandardDocument(document: StandardDocument, chunks: readonly TextChunk[]): Promise<void> {
    await this.transaction(() => this.standards.save(document, chunks));
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    if (this.closed) return Promise.resolve();
    this.closing = true;
    const closing = (async (): Promise<void> => {
      await this.writeQueue;
      await this.persist();
      this.database.close();
      this.closed = true;
      this.closing = false;
    })();
    this.closePromise = closing.catch((error: unknown) => {
      this.closePromise = undefined;
      this.closing = false;
      throw error;
    });
    return this.closePromise;
  }

  private async persist(): Promise<void> {
    const directory = path.dirname(this.databasePath);
    await mkdir(directory, { recursive: true });
    const bytes = this.database.export();
    const temporaryPath = this.databasePath + "." + process.pid + "." + Date.now() + ".tmp";
    let file;
    try {
      file = await open(temporaryPath, "wx", 0o600);
      await file.writeFile(bytes);
      await file.sync();
      await file.close();
      file = undefined;
      await rename(temporaryPath, this.databasePath);
    } catch (error) {
      if (file) await file.close().catch(() => undefined);
      await rm(temporaryPath, { force: true }).catch(() => undefined);
      throw new QryptError("IO_ERROR", "Unable to atomically persist local Qrypt database", { databasePath: this.databasePath }, { cause: error });
    }
  }
}

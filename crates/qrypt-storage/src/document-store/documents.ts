import type { Database } from "sql.js";
import type { TextChunk } from "@qrypt/rag";
import type { StandardDocument } from "@qrypt/standards";

export class StandardDocumentStore {
  private ftsAvailable: boolean;

  constructor(private readonly database: Database) {
    this.ftsAvailable = false;
    try {
      this.database.run("CREATE VIRTUAL TABLE IF NOT EXISTS standards_chunks_fts USING fts5(chunk_id UNINDEXED, title, heading, content, tokenize='unicode61');");
      this.ftsAvailable = true;
    } catch { /* This sql.js build may not include FTS5. Search falls back to parameterized LIKE. */ }
  }

  get supportsFullTextSearch(): boolean { return this.ftsAvailable; }

  save(document: StandardDocument, chunks: readonly TextChunk[]): void {
    this.database.run("INSERT INTO standards_documents(document_id,title,content_hash,imported_at,trust_level) VALUES(?,?,?,?,?) ON CONFLICT(document_id) DO UPDATE SET title=excluded.title,content_hash=excluded.content_hash,imported_at=excluded.imported_at,trust_level=excluded.trust_level;", [
      document.documentId, document.title, document.sha256, document.importedAt, document.trustLevel,
    ]);
    const oldChunkIds = this.database.exec("SELECT chunk_id FROM standards_chunks WHERE document_id = ?;", [document.documentId])[0]?.values.map((row) => String(row[0])) ?? [];
    if (this.ftsAvailable) for (const chunkId of oldChunkIds) this.database.run("DELETE FROM standards_chunks_fts WHERE chunk_id = ?;", [chunkId]);
    this.database.run("DELETE FROM standards_chunks WHERE document_id = ?;", [document.documentId]);
    for (const chunk of chunks) {
      this.database.run("INSERT INTO standards_chunks(chunk_id,document_id,start_line,end_line,content_hash,content,metadata_json) VALUES(?,?,?,?,?,?,?);", [
        chunk.chunkId, chunk.documentId, chunk.startLine, chunk.endLine, chunk.contentHash, chunk.content, JSON.stringify(chunk.metadata),
      ]);
      if (this.ftsAvailable) {
        const title = typeof chunk.metadata.title === "string" ? chunk.metadata.title : "";
        this.database.run("INSERT INTO standards_chunks_fts(chunk_id,title,heading,content) VALUES(?,?,?,?);", [chunk.chunkId, title, chunk.heading ?? "", chunk.content]);
      }
    }
  }

  search(query: string, limit = 10): Array<{ chunk: TextChunk; score: number }> {
    const boundedLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const terms = query.toLowerCase().match(/[a-z0-9][a-z0-9_-]{1,}/gu)?.slice(0, 16) ?? [];
    if (!terms.length) return [];
    let rows: Array<{ chunk_id: string; score: number }>;
    if (this.ftsAvailable) {
      const match = terms.map((term) => '"' + term.replace(/"/gu, '""') + '"').join(" OR ");
      rows = this.database.exec("SELECT chunk_id, -bm25(standards_chunks_fts) AS score FROM standards_chunks_fts WHERE standards_chunks_fts MATCH ? ORDER BY bm25(standards_chunks_fts) LIMIT ?;", [match, boundedLimit])[0]?.values.map((row) => ({ chunk_id: String(row[0]), score: Number(row[1]) })) ?? [];
    } else {
      const predicates = terms.map(() => "content LIKE ? ESCAPE '\\'").join(" OR ");
      const params = terms.map((term) => "%" + term.replace(/[\\%_]/gu, "\\$&") + "%");
      rows = this.database.exec("SELECT chunk_id, 1.0 AS score FROM standards_chunks WHERE " + predicates + " LIMIT ?;", [...params, boundedLimit])[0]?.values.map((row) => ({ chunk_id: String(row[0]), score: 1 })) ?? [];
    }
    return rows.flatMap((row) => {
      const result = this.database.exec("SELECT c.chunk_id,c.document_id,c.start_line,c.end_line,c.content_hash,c.content,c.metadata_json,d.title FROM standards_chunks c JOIN standards_documents d USING(document_id) WHERE c.chunk_id = ?;", [row.chunk_id])[0]?.values[0];
      if (!result) return [];
      return [{
        chunk: {
          chunkId: String(result[0]), documentId: String(result[1]), index: 0,
          startLine: Number(result[2]), endLine: Number(result[3]), contentHash: String(result[4]), content: String(result[5]),
          metadata: { ...(JSON.parse(String(result[6])) as Record<string, unknown>), title: String(result[7]) },
        },
        score: row.score,
      }];
    });
  }
}

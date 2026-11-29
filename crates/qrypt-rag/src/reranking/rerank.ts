import type { RetrievedChunk } from "../retrieval/bm25.js";

export interface Reranker {
  readonly rerankerId: string;
  rerank(query: string, candidates: readonly RetrievedChunk[], signal?: AbortSignal): Promise<readonly { chunkId: string; score: number }[]>;
}

export function mergeRanking(lexical: readonly RetrievedChunk[], semantic: readonly { chunkId: string; score: number }[], lexicalWeight = 0.55): RetrievedChunk[] {
  const byId = new Map(semantic.map((item) => [item.chunkId, item.score]));
  return lexical.map((item) => {
    const semanticScore = byId.get(item.chunk.chunkId);
    const normalizedLexical = item.score / (item.score + 1);
    const score = semanticScore === undefined ? normalizedLexical : lexicalWeight * normalizedLexical + (1 - lexicalWeight) * Math.max(0, Math.min(1, semanticScore));
    return { ...item, score };
  }).sort((a, b) => b.score - a.score || a.chunk.chunkId.localeCompare(b.chunk.chunkId));
}

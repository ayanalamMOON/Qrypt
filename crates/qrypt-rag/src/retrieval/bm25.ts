import type { TextChunk } from "../chunking/chunk.js";

export interface RetrievedChunk {
  readonly chunk: TextChunk;
  readonly score: number;
  readonly matchedTerms: readonly string[];
}

const STOP_WORDS = new Set("a an and are as at be by for from in is it of on or that the to was were with".split(" "));
const tokenize = (text: string): string[] => text.toLowerCase().match(/[a-z0-9][a-z0-9_-]{1,}/gu)?.filter((word) => !STOP_WORDS.has(word)) ?? [];

export function retrieveBM25(query: string, chunks: readonly TextChunk[], limit = 8, k1 = 1.2, b = 0.75): RetrievedChunk[] {
  const terms = [...new Set(tokenize(query))];
  if (!terms.length || !chunks.length || limit <= 0) return [];
  const documents = chunks.map((chunk) => tokenize((chunk.heading ?? "") + " " + chunk.content));
  const averageLength = documents.reduce((sum, tokens) => sum + tokens.length, 0) / documents.length || 1;
  const documentFrequency = new Map<string, number>();
  for (const term of terms) documentFrequency.set(term, documents.filter((tokens) => tokens.includes(term)).length);
  const results: RetrievedChunk[] = [];
  for (let index = 0; index < chunks.length; index += 1) {
    const tokens = documents[index]!;
    const frequencies = new Map<string, number>();
    for (const token of tokens) frequencies.set(token, (frequencies.get(token) ?? 0) + 1);
    let score = 0;
    const matchedTerms: string[] = [];
    for (const term of terms) {
      const frequency = frequencies.get(term) ?? 0;
      if (!frequency) continue;
      matchedTerms.push(term);
      const df = documentFrequency.get(term) ?? 0;
      const idf = Math.log(1 + (chunks.length - df + 0.5) / (df + 0.5));
      score += idf * (frequency * (k1 + 1)) / (frequency + k1 * (1 - b + b * tokens.length / averageLength));
    }
    if (score > 0) results.push({ chunk: chunks[index]!, score, matchedTerms });
  }
  return results.sort((a, bResult) => bResult.score - a.score || a.chunk.chunkId.localeCompare(bResult.chunk.chunkId)).slice(0, limit);
}

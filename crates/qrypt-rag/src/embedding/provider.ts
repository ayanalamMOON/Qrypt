export interface EmbeddingProvider {
  readonly providerId: string;
  embed(texts: readonly string[], signal?: AbortSignal): Promise<readonly (readonly number[])[]>;
}

export function validateEmbeddings(vectors: readonly (readonly number[])[], expectedCount: number): readonly (readonly number[])[] {
  if (vectors.length !== expectedCount) throw new Error("Embedding provider returned an unexpected vector count");
  const dimensions = vectors[0]?.length ?? 0;
  if (dimensions === 0 || dimensions > 65_536) throw new Error("Embedding dimension is outside supported bounds");
  for (const vector of vectors) {
    if (vector.length !== dimensions || vector.some((value) => !Number.isFinite(value))) throw new Error("Embedding provider returned a malformed vector");
  }
  return vectors;
}

export function cosineSimilarity(left: readonly number[], right: readonly number[]): number {
  if (left.length !== right.length || left.length === 0) return 0;
  let dot = 0; let leftNorm = 0; let rightNorm = 0;
  for (let i = 0; i < left.length; i += 1) {
    const a = left[i]!; const b = right[i]!;
    dot += a * b; leftNorm += a * a; rightNorm += b * b;
  }
  if (leftNorm === 0 || rightNorm === 0) return 0;
  return dot / Math.sqrt(leftNorm * rightNorm);
}

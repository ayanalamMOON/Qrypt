import { sha256, throwIfAborted } from "@qrypt/core";

export interface InteroperabilityVector {
  readonly vectorId: string;
  readonly algorithmId: string;
  readonly input: string;
}

export interface InteroperabilityAdapter {
  readonly implementationId: string;
  produce(vector: InteroperabilityVector, signal?: AbortSignal): Promise<{ readonly kind: string; readonly data: Uint8Array }>;
  consume(vector: InteroperabilityVector, artifact: { readonly kind: string; readonly data: Uint8Array }, signal?: AbortSignal): Promise<boolean>;
}

export interface InteroperabilityResult {
  readonly vectorId: string;
  readonly firstImplementation: string;
  readonly secondImplementation: string;
  readonly firstToSecondAccepted: boolean;
  readonly secondToFirstAccepted: boolean;
  readonly interoperable: boolean;
  readonly firstArtifactHash: string;
  readonly secondArtifactHash: string;
}

export async function compareImplementations(
  first: InteroperabilityAdapter,
  second: InteroperabilityAdapter,
  vectors: readonly InteroperabilityVector[],
  signal?: AbortSignal,
): Promise<InteroperabilityResult[]> {
  if (first.implementationId === second.implementationId) throw new Error("Interoperability requires two independently identified implementations");
  const results: InteroperabilityResult[] = [];
  for (const vector of vectors) {
    throwIfAborted(signal);
    const [firstArtifact, secondArtifact] = await Promise.all([first.produce(vector, signal), second.produce(vector, signal)]);
    if (firstArtifact.kind !== secondArtifact.kind) {
      results.push({
        vectorId: vector.vectorId, firstImplementation: first.implementationId, secondImplementation: second.implementationId,
        firstToSecondAccepted: false, secondToFirstAccepted: false, interoperable: false,
        firstArtifactHash: sha256(firstArtifact.data), secondArtifactHash: sha256(secondArtifact.data),
      });
      continue;
    }
    const [firstToSecondAccepted, secondToFirstAccepted] = await Promise.all([
      second.consume(vector, firstArtifact, signal),
      first.consume(vector, secondArtifact, signal),
    ]);
    results.push({
      vectorId: vector.vectorId,
      firstImplementation: first.implementationId,
      secondImplementation: second.implementationId,
      firstToSecondAccepted,
      secondToFirstAccepted,
      interoperable: firstToSecondAccepted && secondToFirstAccepted,
      firstArtifactHash: sha256(firstArtifact.data),
      secondArtifactHash: sha256(secondArtifact.data),
    });
  }
  return results;
}

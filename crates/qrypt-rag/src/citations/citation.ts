import { stableId, type EvidenceReference } from "@qrypt/core";
import type { TextChunk } from "../chunking/chunk.js";

export interface Citation {
  readonly citationId: string;
  readonly documentId: string;
  readonly chunkId: string;
  readonly sourceRef: string;
  readonly contentHash: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly trustLevel: "authoritative" | "repository-observed" | "generated" | "unverified";
}

export function citationFromChunk(chunk: TextChunk, trustLevel: Citation["trustLevel"] = "unverified"): Citation {
  return {
    citationId: stableId("cit", chunk.chunkId),
    documentId: chunk.documentId,
    chunkId: chunk.chunkId,
    sourceRef: chunk.documentId + "#" + chunk.startLine + "-" + chunk.endLine,
    contentHash: chunk.contentHash,
    startLine: chunk.startLine,
    endLine: chunk.endLine,
    trustLevel,
  };
}

export function citationEvidence(citation: Citation): EvidenceReference {
  return {
    evidenceId: citation.citationId,
    sourceType: "standard-section",
    sourceRef: citation.sourceRef,
    contentHash: citation.contentHash,
    capturedAt: new Date().toISOString(),
    trustLevel: citation.trustLevel,
  };
}

export function validateCitations(citations: readonly Citation[], allowedChunkIds: ReadonlySet<string>): Citation[] {
  const unique = new Map<string, Citation>();
  for (const citation of citations) {
    if (!allowedChunkIds.has(citation.chunkId)) continue;
    if (!/^[a-f0-9]{64}$/iu.test(citation.contentHash) || citation.endLine < citation.startLine) continue;
    unique.set(citation.citationId, citation);
  }
  return [...unique.values()];
}

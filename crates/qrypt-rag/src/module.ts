import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { citationFromChunk, validateCitations } from "./citations/citation.js";
import { retrieveBM25 } from "./retrieval/bm25.js";

export function createRagModule() {
  return createCapabilityModule(manifest, {
    "qrypt.rag.search": retrieveBM25,
    "qrypt.rag.citations": { citationFromChunk, validateCitations },
  });
}

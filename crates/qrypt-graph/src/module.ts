import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { buildCryptoGraph } from "./nodes/builder.js";
import { summarizeImpact } from "./impact/summary.js";

export function createGraphModule() {
  return createCapabilityModule(manifest, {
    "qrypt.crypto.graph": buildCryptoGraph,
    "qrypt.security.graph": buildCryptoGraph,
    "qrypt.graph.impact-analysis": summarizeImpact,
  });
}

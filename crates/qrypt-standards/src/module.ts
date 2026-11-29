import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { splitMarkdownStandard } from "./references/references.js";
import { getAlgorithm, getStandard, STANDARDS } from "./registry.js";

export function createStandardsModule() {
  return createCapabilityModule(manifest, {
    "qrypt.standards.registry-read": { getAlgorithm, getStandard, standards: STANDARDS },
    "qrypt.standards.document-search": splitMarkdownStandard,
  });
}

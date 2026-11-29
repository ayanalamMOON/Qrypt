import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { summarizeScanIndex } from "./indexing/index.js";
import { scanRepository } from "./scan.js";

export function createScannerModule() {
  return createCapabilityModule(manifest, {
    "qrypt.repository.scan": scanRepository,
    "qrypt.repository.index": summarizeScanIndex,
  });
}

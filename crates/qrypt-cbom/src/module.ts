import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { buildCycloneDxBom } from "./cyclonedx/generate.js";
import { buildSarif } from "./sarif/generate.js";

export function createCbomModule() {
  return createCapabilityModule(manifest, {
    "qrypt.cbom.export": buildCycloneDxBom,
    "qrypt.sarif.export": buildSarif,
  });
}

import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { buildCallGraph, buildSymbolIndex } from "./call-graph.js";
import { extractImports, parseDependencyManifest } from "./imports.js";

export function createSemanticModule() {
  return createCapabilityModule(manifest, {
    "qrypt.semantic.symbols": buildSymbolIndex,
    "qrypt.semantic.call-graph": { buildCallGraph, extractImports, parseDependencyManifest },
  });
}

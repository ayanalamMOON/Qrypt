import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { languageForPath, SourceParser } from "./treesitter.js";

export function createParserModule(grammars: ConstructorParameters<typeof SourceParser>[0] = {}) {
  return createCapabilityModule(manifest, {
    "qrypt.parser.syntax-tree": { SourceParser, languageForPath, grammars },
  });
}

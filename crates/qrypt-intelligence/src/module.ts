import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { OllamaProvider } from "./providers/ollama.js";
import { investigateFinding } from "./validation/investigation.js";
import { reviewProjectSecurity } from "./validation/project-review.js";

export function createIntelligenceModule(options: ConstructorParameters<typeof OllamaProvider>[0] = {}) {
  const provider = new OllamaProvider(options);
  return createCapabilityModule(manifest, {
    "qrypt.llm.inference": provider,
    "qrypt.llm.structured-output": investigateFinding,
    "qrypt.security.project-review": reviewProjectSecurity,
  });
}

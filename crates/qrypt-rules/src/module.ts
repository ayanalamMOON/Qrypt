import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { CryptoRuleEngine } from "./engine.js";
import { SecurityRuleEngine } from "./security.js";
import { defaultRuleCatalog, selectRules } from "./catalog/selection.js";

export function createRulesModule() {
  const catalog = defaultRuleCatalog();
  return createCapabilityModule(manifest, {
    "qrypt.crypto.detection": new CryptoRuleEngine(selectRules(catalog)),
    "qrypt.security.detection": new SecurityRuleEngine(),
  });
}

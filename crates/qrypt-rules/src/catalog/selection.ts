import { z } from "zod";
import { BUILTIN_RULES, validateRuleSet, type CryptoRule } from "../rules.js";

export const RULE_SET_IDS = ["public-key", "symmetric", "hashing", "pqc", "protocols"] as const;
export const RuleCatalogSchema = z.object({
  version: z.literal(1),
  rule_sets: z.array(z.object({ id: z.enum(RULE_SET_IDS), enabled: z.boolean() }).strict()).min(1),
}).strict().superRefine((catalog, ctx) => {
  const ids = catalog.rule_sets.map((item) => item.id);
  if (new Set(ids).size !== ids.length) ctx.addIssue({ code: "custom", path: ["rule_sets"], message: "Rule-set ids must be unique" });
});
export type RuleCatalog = z.infer<typeof RuleCatalogSchema>;

export function ruleSetFor(rule: CryptoRule): typeof RULE_SET_IDS[number] {
  if (rule.id.startsWith("pqc.ml-") || rule.id.startsWith("pqc.slh-") || rule.id === "pqc.pqc-config") return "pqc";
  if (rule.id.startsWith("crypto.aes")) return "symmetric";
  if (rule.id.startsWith("crypto.sha")) return "hashing";
  if (rule.id.startsWith("protocol.")) return "protocols";
  return "public-key";
}

export function selectRules(catalogInput: unknown, available: readonly CryptoRule[] = BUILTIN_RULES): CryptoRule[] {
  const catalog = RuleCatalogSchema.parse(catalogInput);
  const enabled = new Set(catalog.rule_sets.filter((item) => item.enabled).map((item) => item.id));
  return validateRuleSet(available.filter((rule) => enabled.has(ruleSetFor(rule))));
}

export function defaultRuleCatalog(): RuleCatalog {
  return {
    version: 1,
    rule_sets: RULE_SET_IDS.map((id) => ({ id, enabled: true })),
  };
}

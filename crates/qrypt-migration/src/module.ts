import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { createMigrationPlan } from "./planning/plan.js";
import { createPatchDraft } from "./patches/draft.js";

export function createMigrationModule() {
  return createCapabilityModule(manifest, {
    "qrypt.migration.plan": createMigrationPlan,
    "qrypt.migration.patch-proposal": createPatchDraft,
  });
}

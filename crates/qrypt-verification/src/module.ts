import manifest from "../qmk.module.json" with { type: "json" };
import { createCapabilityModule } from "@qrypt/core";
import { inferVerificationProfiles } from "./compiler/profiles.js";
import { createVerificationReport } from "./reports/report.js";

export function createVerificationModule() {
  return createCapabilityModule(manifest, {
    "qrypt.verification.run": inferVerificationProfiles,
    "qrypt.verification.results": createVerificationReport,
  });
}

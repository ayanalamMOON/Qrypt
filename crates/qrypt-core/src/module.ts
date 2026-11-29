import manifest from "../qmk.module.json" with { type: "json" };
import { ModuleManifestSchema } from "./contracts.js";
import * as contracts from "./contracts.js";
import { createCapabilityModule } from "./modules.js";
import { QryptKernel } from "./kernel.js";

export function createCoreModule(kernel = new QryptKernel()) {
  return createCapabilityModule(ModuleManifestSchema.parse(manifest), {
    "qrypt.kernel": kernel,
    "qrypt.contracts": contracts,
    "qrypt.events": kernel.events,
  });
}

import { ModuleManifestSchema, type ModuleManifest } from "./contracts.js";
import { QryptError } from "./errors.js";
import type { ModuleContext, QmkModule } from "./kernel.js";

export interface ModuleHooks {
  readonly configure?: (context: ModuleContext) => void | Promise<void>;
  readonly start?: (context: ModuleContext) => void | Promise<void>;
  readonly stop?: (context: ModuleContext) => void | Promise<void>;
  readonly dispose?: (context: ModuleContext) => void | Promise<void>;
}

export function createCapabilityModule(input: unknown, implementations: Readonly<Record<string, unknown>>, hooks: ModuleHooks = {}): QmkModule {
  const manifest: ModuleManifest = ModuleManifestSchema.parse(input);
  const provided = new Set(manifest.provides);
  for (const capability of provided) {
    if (!Object.prototype.hasOwnProperty.call(implementations, capability) || implementations[capability] === undefined) {
      throw new QryptError("MODULE_INVALID", "Missing implementation for declared capability " + capability, { moduleId: manifest.id });
    }
  }
  for (const capability of Object.keys(implementations)) {
    if (!provided.has(capability)) throw new QryptError("MODULE_INVALID", "Implementation is not declared by the module: " + capability, { moduleId: manifest.id });
  }
  return Object.freeze({
    manifest,
    ...(hooks.configure ? { configure: hooks.configure } : {}),
    register(context: ModuleContext) {
      for (const capability of manifest.provides) context.provide(capability, implementations[capability]);
    },
    ...(hooks.start ? { start: hooks.start } : {}),
    ...(hooks.stop ? { stop: hooks.stop } : {}),
    ...(hooks.dispose ? { dispose: hooks.dispose } : {}),
  });
}

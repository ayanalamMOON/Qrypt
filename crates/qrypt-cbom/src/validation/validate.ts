import type { CycloneDxBom } from "../cyclonedx/generate.js";

export interface CbomValidation {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

/** Performs internal consistency checks; use the official CycloneDX schema validator for full specification validation. */
export function validateCbom(bom: CycloneDxBom): CbomValidation {
  const errors: string[] = [];
  if (bom.bomFormat !== "CycloneDX" || bom.specVersion !== "1.7") errors.push("Unsupported CycloneDX format or version");
  if (!/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(bom.serialNumber)) errors.push("Invalid BOM serial number");
  const refs = new Set<string>([bom.metadata.component["bom-ref"]]);
  for (const component of bom.components) {
    if (!component["bom-ref"] || refs.has(component["bom-ref"])) errors.push("Missing or duplicate bom-ref: " + component["bom-ref"]);
    refs.add(component["bom-ref"]);
    if (component.type === "cryptographic-asset" && component.cryptoProperties?.assetType !== "algorithm") errors.push("Cryptographic asset is missing algorithm properties: " + component["bom-ref"]);
  }
  for (const dependency of bom.dependencies) {
    if (!refs.has(dependency.ref)) errors.push("Dependency refers to missing component: " + dependency.ref);
    for (const target of dependency.dependsOn ?? []) if (!refs.has(target)) errors.push("Dependency target is missing: " + target);
  }
  return { valid: errors.length === 0, errors };
}

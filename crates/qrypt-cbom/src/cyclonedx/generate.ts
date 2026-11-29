import { randomUUID } from "node:crypto";
import path from "node:path";
import type { Finding, ScanResult } from "@qrypt/core";

export interface CycloneDxComponent {
  readonly type: string;
  readonly "bom-ref": string;
  readonly name: string;
  readonly version?: string;
  readonly cryptoProperties?: {
    readonly assetType: "algorithm";
    readonly algorithmProperties: {
      readonly primitive: "signature" | "key-agree" | "kem" | "pke" | "hash" | "block-cipher" | "other" | "unknown";
      readonly parameterSetIdentifier?: string;
    };
  };
  readonly properties?: readonly { readonly name: string; readonly value: string }[];
}

export interface CycloneDxBom {
  readonly bomFormat: "CycloneDX";
  readonly specVersion: "1.7";
  readonly serialNumber: string;
  readonly version: 1;
  readonly metadata: {
    readonly timestamp: string;
    readonly component: { readonly type: "application"; readonly "bom-ref": string; readonly name: string };
    readonly tools?: { readonly components: readonly { readonly type: "application"; readonly name: string; readonly version: string }[] };
  };
  readonly components: readonly CycloneDxComponent[];
  readonly dependencies: readonly { readonly ref: string; readonly dependsOn?: readonly string[] }[];
}

export interface CbomInput {
  readonly scan: ScanResult;
  readonly dependencies?: readonly { readonly name: string; readonly version?: string; readonly manifestPath: string }[];
  readonly toolVersion?: string;
}

type CycloneDxPrimitive = NonNullable<NonNullable<CycloneDxComponent["cryptoProperties"]>["algorithmProperties"]["primitive"]>;
function primitiveFor(finding: Finding): CycloneDxPrimitive {
  if (finding.algorithmId === "ML-KEM") return "kem";
  switch (finding.cryptographicRole) {
    case "digital-signature": return "signature";
    case "key-establishment": return finding.algorithmId === "RSA" ? "pke" : "key-agree";
    case "encryption": return "pke";
    case "hashing": return "hash";
    case "integrity": return "other";
    default: return "unknown";
  }
}

function assetRef(algorithmId: string, role: string): string {
  return "qrypt:crypto:" + encodeURIComponent(algorithmId.toLowerCase()) + ":" + encodeURIComponent(role);
}

export function buildCycloneDxBom(input: CbomInput): CycloneDxBom {
  const appRef = "qrypt:repository:" + input.scan.repositoryId;
  const components: CycloneDxComponent[] = [];
  const assets = new Map<string, CycloneDxComponent>();
  for (const finding of input.scan.findings) {
    const ref = assetRef(finding.algorithmId, finding.cryptographicRole);
    const component: CycloneDxComponent = {
      type: "cryptographic-asset",
      "bom-ref": ref,
      name: finding.algorithmId,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: primitiveFor(finding),
        },
      },
      properties: [
        { name: "qrypt:role", value: finding.cryptographicRole },
        { name: "qrypt:quantum-readiness", value: finding.quantumReadiness },
        { name: "qrypt:severity", value: finding.severity },
        { name: "qrypt:confidence", value: String(finding.confidence) },
        ...finding.evidence.map((evidence) => ({ name: "qrypt:evidence", value: evidence.filePath + ":" + evidence.lineStart + "-" + evidence.lineEnd })),
        ...finding.standardsReferences.map((reference) => ({ name: "qrypt:standard", value: reference })),
      ],
    };
    assets.set(ref, component);
  }
  components.push(...assets.values());

  const dependencyRefs = new Set<string>();
  for (const dependency of input.dependencies ?? []) {
    const ref = "qrypt:dependency:" + encodeURIComponent(dependency.name + "@" + (dependency.version ?? "unknown"));
    if (dependencyRefs.has(ref)) continue;
    dependencyRefs.add(ref);
    components.push({
      type: "library",
      "bom-ref": ref,
      name: dependency.name,
      ...(dependency.version ? { version: dependency.version } : {}),
      properties: [{ name: "qrypt:manifest", value: dependency.manifestPath }],
    });
  }
  const rootName = path.basename(input.scan.rootPath) || input.scan.repositoryId;
  const dependencyItems = [...dependencyRefs].sort();
  const refs = new Set([appRef, ...components.map((component) => component["bom-ref"])]);
  const bom: CycloneDxBom = {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    serialNumber: "urn:uuid:" + randomUUID(),
    version: 1,
    metadata: {
      timestamp: input.scan.completedAt,
      component: { type: "application", "bom-ref": appRef, name: rootName },
      tools: { components: [{ type: "application", name: "Qrypt", version: input.toolVersion ?? "0.1.0" }] },
    },
    components: components.sort((a, b) => a["bom-ref"].localeCompare(b["bom-ref"])),
    dependencies: [
      { ref: appRef, dependsOn: dependencyItems.filter((ref) => refs.has(ref)) },
      ...components.map((component) => ({ ref: component["bom-ref"] })),
    ],
  };
  return bom;
}

import path from "node:path";
import { pathToFileURL } from "node:url";
import type { Finding, ScanResult } from "@qrypt/core";

export interface SarifLog {
  readonly version: "2.1.0";
  readonly $schema: "https://json.schemastore.org/sarif-2.1.0.json";
  readonly runs: readonly [{
    readonly tool: { readonly driver: { readonly name: "Qrypt"; readonly rules: readonly unknown[] } };
    readonly results: readonly unknown[];
    readonly automationDetails: { readonly id: string };
    readonly originalUriBaseIds: Readonly<Record<string, { readonly uri: string }>>;
  }];
}

function severityLevel(severity: Finding["severity"]): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function buildSarif(scan: ScanResult): SarifLog {
  const rules = new Map<string, unknown>();
  for (const finding of scan.findings) rules.set(finding.algorithmId, {
    id: finding.algorithmId,
    name: finding.algorithmId,
    shortDescription: { text: finding.title ?? finding.algorithmId + " cryptographic use detected" },
    fullDescription: { text: finding.rationale ?? "Qrypt matched a deterministic cryptographic rule." },
    defaultConfiguration: { level: severityLevel(finding.severity) },
    properties: { tags: ["security", "cryptography", finding.quantumReadiness], precision: finding.confidence >= 0.9 ? "high" : "medium" },
  });
  const results: unknown[] = scan.findings.flatMap((finding) => finding.evidence.map((evidence) => ({
    ruleId: finding.algorithmId,
    level: severityLevel(finding.severity),
    message: { text: finding.title ?? finding.algorithmId + " cryptographic use detected" },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: encodeURI(evidence.filePath.replace(/\\/gu, "/")), uriBaseId: "%SRCROOT%" },
        region: { startLine: evidence.lineStart, endLine: evidence.lineEnd },
      },
    }],
    partialFingerprints: { qryptFindingId: finding.findingId },
    properties: { confidence: finding.confidence, quantumReadiness: finding.quantumReadiness, role: finding.cryptographicRole },
  })));
  for (const finding of scan.securityFindings) {
    rules.set(finding.ruleId, {
      id: finding.ruleId,
      name: finding.title,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.rationale + " " + finding.impact },
      help: { text: finding.mitigation.join(" "), ...(finding.references[0] ? { markdown: finding.references.map((reference) => `[Reference](${reference})`).join(" · ") } : {}) },
      ...(finding.references[0] ? { helpUri: finding.references[0] } : {}),
      defaultConfiguration: { level: severityLevel(finding.severity) },
      properties: { tags: ["security", ...finding.cwe, ...finding.owasp], precision: finding.confidence >= 0.85 ? "high" : "medium" },
    });
    for (const evidence of finding.evidence) results.push({
      ruleId: finding.ruleId,
      level: severityLevel(finding.severity),
      message: { text: finding.title + ". " + finding.attackPath },
      locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(evidence.filePath.replace(/\\/gu, "/")), uriBaseId: "%SRCROOT%" }, region: { startLine: evidence.lineStart, endLine: evidence.lineEnd } } }],
      partialFingerprints: { qryptFindingId: finding.findingId },
      properties: { confidence: finding.confidence, category: finding.category, cwe: finding.cwe, exploitability: finding.exploitability },
    });
  }
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: { driver: { name: "Qrypt", rules: [...rules.values()] } },
      results,
      automationDetails: { id: "qrypt/scan/" + scan.scanId },
      originalUriBaseIds: { "%SRCROOT%": { uri: pathToFileURL(path.resolve(scan.rootPath) + path.sep).href } },
    }],
  };
}

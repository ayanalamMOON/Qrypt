import kleur from "kleur";
import type { Finding, SecurityFinding } from "@qrypt/core";
import type { RepositoryScan } from "@qrypt/scanner";

const severityStyle: Record<Finding["severity"], (value: string) => string> = {
  critical: (value) => kleur.red(kleur.bold(value)),
  high: kleur.red,
  medium: kleur.yellow,
  low: kleur.cyan,
  informational: kleur.gray,
};

export function formatFinding(finding: Finding): string {
  const location = finding.evidence[0];
  const target = location ? `${location.filePath}:${location.lineStart}` : finding.filePath ?? "unknown location";
  return `${severityStyle[finding.severity](finding.severity.toUpperCase().padEnd(13))} ${kleur.bold(finding.algorithmId)} ${kleur.gray(finding.cryptographicRole)}  ${target}`;
}

export function formatSecurityFinding(finding: SecurityFinding): string {
  const location = finding.evidence[0];
  const target = location ? `${location.filePath}:${location.lineStart}` : "unknown location";
  return `${severityStyle[finding.severity](finding.severity.toUpperCase().padEnd(13))} ${kleur.bold(finding.title)} ${kleur.gray(finding.cwe.join(", "))}  ${target}`;
}

export function formatScanSummary(scan: RepositoryScan): string {
  const allFindings = [...scan.findings, ...scan.securityFindings];
  const critical = allFindings.filter((finding) => finding.severity === "critical").length;
  const high = allFindings.filter((finding) => finding.severity === "high").length;
  const vulnerable = scan.findings.filter((finding) => finding.quantumReadiness === "quantum-vulnerable").length;
  return [
    `${kleur.bold("Files analyzed")}      ${scan.filesAnalyzed.toLocaleString()} / ${scan.filesDiscovered.toLocaleString()}`,
    `${kleur.bold("Findings")}           ${allFindings.length.toLocaleString()} (${critical} critical, ${high} high)`,
    `${kleur.bold("Code security")}     ${scan.securityFindings.length.toLocaleString()} deterministic vulnerability signals`,
    `${kleur.bold("Crypto inventory")}  ${scan.findings.length.toLocaleString()} cryptographic signals`,
    `${kleur.bold("Quantum-vulnerable")} ${vulnerable.toLocaleString()} registry classifications`,
    `${kleur.bold("Dependencies")}       ${scan.dependencies.length.toLocaleString()}`,
    `${kleur.bold("Tree-sitter")}        ${scan.parserModes.treeSitter} parsed · ${scan.parserModes.lexicalFallback} lexical fallback`,
    `${kleur.bold("Diagnostics")}        ${scan.diagnostics.length.toLocaleString()}`,
  ].join("\n");
}

export function formatError(error: unknown): string {
  if (error && typeof error === "object" && "message" in error && typeof error.message === "string") return error.message;
  return String(error);
}

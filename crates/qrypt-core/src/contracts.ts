import { z } from "zod";

export const CryptographicRoleSchema = z.enum([
  "digital-signature",
  "key-establishment",
  "encryption",
  "hashing",
  "integrity",
  "key-derivation",
  "authentication",
  "protocol",
  "unknown",
]);
export type CryptographicRole = z.infer<typeof CryptographicRoleSchema>;

export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "informational"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const DetectionMethodSchema = z.enum([
  "exact-api",
  "ast-pattern",
  "semantic-resolution",
  "dependency-metadata",
  "configuration",
  "manual",
]);
export type DetectionMethod = z.infer<typeof DetectionMethodSchema>;

export const EvidenceSchema = z.object({
  filePath: z.string().min(1),
  lineStart: z.number().int().min(1),
  lineEnd: z.number().int().min(1),
  snippetHash: z.string().regex(/^[a-f0-9]{64}$/i).optional(),
  symbol: z.string().optional(),
  description: z.string().max(500).optional(),
}).strict().refine((evidence) => evidence.lineEnd >= evidence.lineStart, {
  message: "lineEnd must not precede lineStart",
});
export type Evidence = z.infer<typeof EvidenceSchema>;

export const FindingSchema = z.object({
  findingId: z.string().min(1),
  repositoryId: z.string().min(1),
  algorithmId: z.string().min(1),
  cryptographicRole: CryptographicRoleSchema,
  filePath: z.string().min(1).optional(),
  symbol: z.string().optional(),
  evidence: z.array(EvidenceSchema).min(1),
  detectionMethod: DetectionMethodSchema,
  confidence: z.number().min(0).max(1),
  ruleVersion: z.string().min(1),
  standardsReferences: z.array(z.string()).default([]),
  severity: SeveritySchema.default("informational"),
  quantumReadiness: z.enum(["quantum-vulnerable", "post-quantum", "hybrid", "unknown"]).default("unknown"),
  title: z.string().max(240).optional(),
  rationale: z.string().max(2_000).optional(),
}).strict();
export type Finding = z.infer<typeof FindingSchema>;

export const SecurityFindingSchema = z.object({
  findingId: z.string().min(1),
  repositoryId: z.string().min(1),
  ruleId: z.string().min(1),
  title: z.string().min(1).max(240),
  category: z.enum(["injection", "cross-site-scripting", "secrets", "tls", "cryptography", "deserialization", "path-traversal", "ssrf", "other"]),
  severity: SeveritySchema,
  cwe: z.array(z.string().regex(/^CWE-\d{1,5}$/u)).min(1).max(8),
  owasp: z.array(z.string().max(120)).max(8).default([]),
  evidence: z.array(EvidenceSchema).min(1),
  detectionMethod: DetectionMethodSchema,
  confidence: z.number().min(0).max(1),
  ruleVersion: z.string().min(1),
  exploitability: z.literal("context-dependent"),
  attackPath: z.string().min(1).max(2_000),
  impact: z.string().min(1).max(1_500),
  mitigation: z.array(z.string().min(1).max(1_000)).min(1).max(12),
  references: z.array(z.string().url()).max(12).default([]),
  rationale: z.string().max(2_000),
}).strict();
export type SecurityFinding = z.infer<typeof SecurityFindingSchema>;

export const EvidenceReferenceSchema = z.object({
  evidenceId: z.string().min(1),
  sourceType: z.enum(["source-location", "dependency-manifest", "standard-section", "library-documentation", "test-result", "graph-edge"]),
  sourceRef: z.string().min(1),
  contentHash: z.string().regex(/^[a-f0-9]{64}$/i),
  capturedAt: z.string().datetime({ offset: true }),
  trustLevel: z.enum(["authoritative", "repository-observed", "generated", "unverified"]),
}).strict();
export type EvidenceReference = z.infer<typeof EvidenceReferenceSchema>;

export const ModuleManifestSchema = z.object({
  id: z.string().regex(/^@[a-z0-9-]+\/[a-z0-9-]+$/),
  version: z.string().regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/),
  apiVersion: z.string().min(1),
  runtime: z.literal("node"),
  moduleFormat: z.literal("esm"),
  provides: z.array(z.string().min(1)),
  requires: z.array(z.string().min(1)),
  optionalRequires: z.array(z.string().min(1)),
  permissions: z.array(z.string().min(1)),
  lifecycle: z.array(z.enum(["configure", "register", "start", "stop", "dispose"])),
  healthChecks: z.array(z.string()).default([]),
  status: z.enum(["scaffold-only", "experimental", "stable", "deprecated"]),
}).strict().superRefine((manifest, ctx) => {
  for (const [label, values] of [["provides", manifest.provides], ["requires", manifest.requires], ["optionalRequires", manifest.optionalRequires], ["permissions", manifest.permissions]] as const) {
    if (new Set(values).size !== values.length) ctx.addIssue({ code: "custom", path: [label], message: `${label} must not contain duplicates` });
  }
  for (const capability of manifest.requires) {
    if (manifest.provides.includes(capability)) ctx.addIssue({ code: "custom", path: ["requires"], message: `Module cannot require its own capability ${capability}` });
  }
});
export type ModuleManifest = z.infer<typeof ModuleManifestSchema>;

export const QryptConfigSchema = z.object({
  workspaceRoots: z.array(z.string()).default([]),
  inferenceProvider: z.enum(["ollama", "llama.cpp", "disabled"]).default("ollama"),
  inferenceBaseUrl: z.string().url().default("http://127.0.0.1:11434"),
  inferenceModel: z.string().regex(/^[A-Za-z0-9._:/-]{1,128}$/u).default("qwen3.5:4b"),
  allowNetwork: z.boolean().default(false),
  telemetryEnabled: z.literal(false).default(false),
  maxFileSizeBytes: z.number().int().min(1).max(100_000_000).default(2_000_000),
  maxTotalScanBytes: z.number().int().min(1).max(2_000_000_000).default(256_000_000),
  maxFiles: z.number().int().min(1).max(500_000).default(50_000),
  maxDepth: z.number().int().min(1).max(128).default(64),
  excludePatterns: z.array(z.string()).default(["node_modules/**", ".git/**", "dist/**", "build/**", ".qrypt/**"]),
  grammars: z.object({
    go: z.string().optional(),
    rust: z.string().optional(),
    typescript: z.string().optional(),
    tsx: z.string().optional(),
    javascript: z.string().optional(),
    python: z.string().optional(),
  }).strict().default({}),
}).strict().superRefine((config, ctx) => {
  if (!URL.canParse(config.inferenceBaseUrl)) return;
  const url = new URL(config.inferenceBaseUrl);
  const host = url.hostname.toLowerCase();
  const loopback = ["127.0.0.1", "::1", "[::1]", "localhost"].includes(host);
  if (!loopback && !config.allowNetwork) ctx.addIssue({ code: "custom", path: ["inferenceBaseUrl"], message: "Non-loopback inference URLs require allowNetwork=true" });
});
export type QryptConfig = z.infer<typeof QryptConfigSchema>;

export const ScanDiagnosticSchema = z.object({
  code: z.string().min(1),
  message: z.string().max(1_000),
  severity: z.enum(["error", "warning", "info"]),
  filePath: z.string().optional(),
}).strict();
export type ScanDiagnostic = z.infer<typeof ScanDiagnosticSchema>;

export const ScanResultSchema = z.object({
  scanId: z.string().min(1),
  repositoryId: z.string().min(1),
  rootPath: z.string().min(1),
  startedAt: z.string().datetime({ offset: true }),
  completedAt: z.string().datetime({ offset: true }),
  filesDiscovered: z.number().int().nonnegative(),
  filesAnalyzed: z.number().int().nonnegative(),
  findings: z.array(FindingSchema),
  securityFindings: z.array(SecurityFindingSchema).default([]),
  diagnostics: z.array(ScanDiagnosticSchema),
  languages: z.record(z.string(), z.number().int().nonnegative()),
}).strict();
export type ScanResult = z.infer<typeof ScanResultSchema>;

export interface CancellationOptions {
  readonly signal?: AbortSignal;
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw signal.reason instanceof Error ? signal.reason : new DOMException("Operation aborted", "AbortError");
}

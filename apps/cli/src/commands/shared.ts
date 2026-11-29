import { mkdir, open, readFile, realpath, stat, unlink } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { QryptError, QryptConfigSchema, ScanResultSchema, stableId, type QryptConfig } from "@qrypt/core";
import { buildCryptoGraph, serializeCryptoGraph, summarizeImpact, toGraphSnapshot, type GraphSnapshot } from "@qrypt/graph";
import { investigateFinding, OllamaProvider, reviewProjectSecurity, type InvestigationEvidence, type InvestigationResult, type ProjectReviewResult } from "@qrypt/intelligence";
import { createMigrationPlan, type MigrationPlan } from "@qrypt/migration";
import type { DependencyReference } from "@qrypt/semantic";
import { buildCycloneDxBom, buildSarif, validateCbom } from "@qrypt/cbom";
import type { RepositoryScan } from "@qrypt/scanner";
import { renderHtmlReport, type ReportPayload } from "../output/html-report.js";
import { readProjectDescription } from "../output/project-profile.js";

const RepositorySourceSchema = z.object({ kind: z.enum(["local", "github"]), location: z.string().min(1).max(4_000), revision: z.string().max(128).optional(), ref: z.string().max(200).optional() }).strict().superRefine((source, ctx) => {
  if (source.kind !== "github") return;
  try {
    const url = new URL(source.location);
    if (url.protocol !== "https:" || url.hostname !== "github.com" || url.username || url.password || url.search || url.hash) ctx.addIssue({ code: "custom", path: ["location"], message: "GitHub source URL must be a credential-free https://github.com URL" });
  } catch { ctx.addIssue({ code: "custom", path: ["location"], message: "GitHub source URL is invalid" }); }
});
const DependencySchema = z.object({ name: z.string().min(1), version: z.string().optional(), manifestPath: z.string().min(1), kind: z.enum(["direct", "indirect", "unknown"]) }).strict();
const SymbolSchema = z.object({ name: z.string(), kind: z.enum(["function", "method"]), filePath: z.string(), lineStart: z.number().int().positive(), lineEnd: z.number().int().positive(), startIndex: z.number().int().nonnegative(), endIndex: z.number().int().nonnegative() }).strict();
const CallEdgeSchema = z.object({ caller: SymbolSchema, callee: SymbolSchema, line: z.number().int().positive(), resolution: z.literal("same-repository-name-match"), confidence: z.number().min(0).max(1) }).strict();
export const ScanArtifactSchema = ScanResultSchema.extend({
  source: RepositorySourceSchema.optional(),
  dependencies: z.array(DependencySchema),
  parserModes: z.record(z.string(), z.number().int().nonnegative()),
  symbols: z.array(SymbolSchema),
  callEdges: z.array(CallEdgeSchema),
}).strict();

export interface AiAnalysis {
  readonly insights: readonly InvestigationResult[];
  readonly projectReview?: ProjectReviewResult;
  readonly status: ReportPayload["aiStatus"];
}

export interface BundleOptions {
  readonly outputDirectory: string;
  readonly ai: AiAnalysis;
  readonly openAfterWrite?: boolean;
}

export interface BundleResult {
  readonly outputDirectory: string;
  readonly reportPath: string;
  readonly files: readonly string[];
  readonly graph: GraphSnapshot;
  readonly migrationPlan?: MigrationPlan;
}

export async function analyzeWithOllama(scan: RepositoryScan, config: QryptConfig, options: { readonly disabled?: boolean; readonly maximumFindings?: number; readonly signal?: AbortSignal } = {}): Promise<AiAnalysis> {
  const model = config.inferenceModel;
  if (options.disabled || config.inferenceProvider === "disabled") return { insights: [], status: { enabled: false, model, message: "Local model analysis is disabled; the deterministic scan is complete." } };
  if (config.inferenceProvider !== "ollama") return { insights: [], status: { enabled: false, model, message: `Provider ${config.inferenceProvider} is not configured in this CLI build; no cloud fallback was attempted.` } };
  const provider = new OllamaProvider({ baseUrl: config.inferenceBaseUrl, allowNetwork: config.allowNetwork, timeoutMs: 180_000, maxResponseBytes: 2_000_000 });
  let models: string[];
  try { models = await provider.listModels(options.signal); }
  catch (error) { return { insights: [], status: { enabled: false, model, message: "Ollama is unavailable at the configured local endpoint: " + (error instanceof Error ? error.message : String(error)) } }; }
  if (!models.includes(model)) return { insights: [], status: { enabled: false, model, message: `Model ${model} is not installed in Ollama. Qrypt did not download or substitute another model.` } };
  const root = await realpath(scan.rootPath);
  const cache = new Map<string, string>();
  const allFindings = [
    ...scan.findings.map((finding) => ({ finding, kind: "cryptographic-inventory" as const })),
    ...scan.securityFindings.map((finding) => ({ finding, kind: "code-security" as const })),
  ];
  const selected = [...allFindings].sort((left, right) => {
    const rank = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 } as const;
    return rank[left.finding.severity] - rank[right.finding.severity] || right.finding.confidence - left.finding.confidence;
  }).slice(0, Math.max(0, Math.min(options.maximumFindings ?? 8, 40)));
  const insights: InvestigationResult[] = [];
  const reviewEvidence: InvestigationEvidence[] = [];
  let failed = 0;
  for (const { finding } of selected) {
    if (options.signal?.aborted) throw new QryptError("OPERATION_ABORTED", "Analysis was cancelled", {}, { cause: options.signal.reason });
    const evidence: InvestigationEvidence[] = [];
    for (const [index, reference] of finding.evidence.slice(0, 6).entries()) {
      const evidenceId = stableId("evd", [finding.findingId, reference.filePath, reference.lineStart, reference.lineEnd, reference.snippetHash ?? String(index)].join("|"));
      const excerpt = await safeExcerpt(root, reference.filePath, reference.lineStart, cache, config.maxFileSizeBytes);
      evidence.push({ evidenceId, filePath: reference.filePath, lineStart: reference.lineStart, lineEnd: reference.lineEnd, excerpt });
    }
    reviewEvidence.push(...evidence);
    try {
      insights.push(await investigateFinding(provider, finding, { model, evidence, maxEvidenceCharacters: 10_000, ...(options.signal ? { signal: options.signal } : {}) }));
    } catch (error) {
      if (options.signal?.aborted) throw error;
      failed += 1;
    }
  }
  const architectureSymbols = [...scan.symbols]
    .map((symbol) => ({ symbol, priority: /auth|login|route|handler|upload|download|query|database|exec|request|token|session|password|parse|deserialize|file|crypto|fetch|http|middleware/iu.test(symbol.name) ? 0 : 1 }))
    .sort((left, right) => left.priority - right.priority || left.symbol.filePath.localeCompare(right.symbol.filePath) || left.symbol.lineStart - right.symbol.lineStart)
    .slice(0, 12);
  for (const { symbol } of architectureSymbols) {
    const evidenceId = stableId("evd", [scan.repositoryId, "project-review", symbol.filePath, symbol.lineStart, symbol.name].join("|"));
    if (reviewEvidence.some((item) => item.evidenceId === evidenceId)) continue;
    const excerpt = await safeExcerpt(root, symbol.filePath, symbol.lineStart, cache, config.maxFileSizeBytes);
    if (!excerpt.startsWith("[Evidence")) reviewEvidence.push({ evidenceId, filePath: symbol.filePath, lineStart: symbol.lineStart, lineEnd: symbol.lineStart, excerpt });
  }
  for (const dependency of scan.dependencies.slice(0, 6)) {
    const evidenceId = stableId("evd", [scan.repositoryId, "manifest-review", dependency.manifestPath, dependency.name].join("|"));
    if (reviewEvidence.some((item) => item.evidenceId === evidenceId)) continue;
    const excerpt = await safeExcerpt(root, dependency.manifestPath, 1, cache, config.maxFileSizeBytes);
    if (!excerpt.startsWith("[Evidence")) reviewEvidence.push({ evidenceId, filePath: dependency.manifestPath, lineStart: 1, lineEnd: 1, excerpt });
  }
  let projectReview: ProjectReviewResult | undefined;
  let projectReviewUnavailable = false;
  if (reviewEvidence.length) {
    try {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 } as const;
      const projectFindings = allFindings.sort((left, right) => severityOrder[left.finding.severity] - severityOrder[right.finding.severity] || right.finding.confidence - left.finding.confidence).slice(0, 40).map(({ finding, kind }) => ({
        findingId: finding.findingId,
        title: finding.title ?? ("algorithmId" in finding ? finding.algorithmId + " use detected" : finding.ruleId),
        severity: finding.severity,
        evidencePaths: finding.evidence.map((item) => item.filePath),
        category: kind,
        details: "ruleId" in finding
          ? { cwe: finding.cwe, category: finding.category, attackPath: finding.attackPath, impact: finding.impact, mitigation: finding.mitigation }
          : { algorithmId: finding.algorithmId, role: finding.cryptographicRole, quantumReadiness: finding.quantumReadiness, rationale: finding.rationale },
      }));
      projectReview = await reviewProjectSecurity(provider, {
        model,
        findings: projectFindings,
        evidence: reviewEvidence,
        dependencies: scan.dependencies,
        symbols: scan.symbols,
        callEdges: scan.callEdges,
        ...(options.signal ? { signal: options.signal } : {}),
      });
    } catch (error) {
      if (options.signal?.aborted) throw error;
      projectReviewUnavailable = true;
    }
  }
  const message = `Connected to local Ollama model ${model}; ${insights.length} evidence-grounded finding note${insights.length === 1 ? "" : "s"} generated${failed ? `, ${failed} request${failed === 1 ? "" : "s"} unavailable` : ""}${projectReview ? "; project-wide security review generated" : projectReviewUnavailable ? "; project-wide review response was unavailable or failed validation" : "; no source anchors were available for a project-wide review"}.`;
  return { insights, ...(projectReview ? { projectReview } : {}), status: { enabled: true, model, message } };
}

export async function safeExcerpt(root: string, relativePath: string, lineStart: number, cache: Map<string, string>, maximumFileSize: number): Promise<string> {
  const absolute = path.resolve(root, relativePath);
  const lexicalRelative = path.relative(root, absolute);
  if (!lexicalRelative || lexicalRelative === ".." || lexicalRelative.startsWith(".." + path.sep) || path.isAbsolute(lexicalRelative)) return "[Evidence path is outside the repository root.]";
  try {
    let source = cache.get(absolute);
    if (source === undefined) {
      const actual = await realpath(absolute);
      const actualRelative = path.relative(root, actual);
      if (!actualRelative || actualRelative === ".." || actualRelative.startsWith(".." + path.sep) || path.isAbsolute(actualRelative)) return "[Evidence path resolves outside the repository root.]";
      const metadata = await stat(actual);
      if (!metadata.isFile() || metadata.size > maximumFileSize) return "[Evidence file exceeded the configured size limit.]";
      source = await readFile(actual, "utf8");
      cache.set(absolute, source);
    }
    const lines = source.split(/\r?\n/u);
    const start = Math.max(0, lineStart - 3);
    const end = Math.min(lines.length, lineStart + 3);
    return lines.slice(start, end).map((line, index) => `${start + index + 1}: ${redact(line).slice(0, 500)}`).join("\n").slice(0, 3_000);
  } catch { return "[Evidence excerpt could not be read.]"; }
}

function redact(value: string): string {
  return value
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gu, "[REDACTED PRIVATE KEY]")
    .replace(/\b(?:Bearer\s+)[A-Za-z0-9._~+/-]+=*/giu, "Bearer [REDACTED]")
    .replace(/\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/)[^:\s/@]+:[^@\s/]+@/giu, "$1[REDACTED]@")
    .replace(/\b([A-Z0-9_]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|SECRET|PASS(?:WORD|WD)?|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET)[A-Z0-9_]*|api[_-]?key|access[_-]?token|secret|password|passwd|pass|client[_-]?secret|private[_-]?key)\b(\s*[:=]\s*)(["']?)[^\s"',;]+/giu, "$1$2$3[REDACTED]")
    .replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/gu, "[REDACTED AWS KEY]")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z_-]{35})\b/gu, "[REDACTED API KEY]");
}

export async function writeReportBundle(scan: RepositoryScan, config: QryptConfig, options: BundleOptions): Promise<BundleResult> {
  await mkdir(options.outputDirectory, { recursive: true });
  const outputDirectory = await realpath(options.outputDirectory);
  const entries = await import("node:fs/promises").then(({ readdir }) => readdir(outputDirectory));
  if (entries.length > 0) throw new QryptError("IO_ERROR", "Report output directory must be empty to avoid overwriting prior artifacts", { outputDirectory });

  const graphObject = buildCryptoGraph({ repositoryId: scan.repositoryId, rootPath: scan.rootPath, findings: scan.findings, securityFindings: scan.securityFindings, dependencies: scan.dependencies, symbols: scan.symbols, callEdges: scan.callEdges });
  const graph = toGraphSnapshot(graphObject);
  const graphData = limitGraphForHtml(graph, 260);
  const impact = summarizeImpact(graphObject);
  const bom = buildCycloneDxBom({ scan, dependencies: scan.dependencies, toolVersion: "0.1.0" });
  const cbomValidation = validateCbom(bom);
  if (!cbomValidation.valid) throw new QryptError("INVALID_INPUT", "Generated CBOM failed internal consistency checks", { errors: cbomValidation.errors });
  const migrationPlan = scan.findings.length ? createMigrationPlan(scan.findings) : undefined;
  const projectDescription = await readProjectDescription(scan.rootPath);
  const html = renderHtmlReport({
    scan,
    graph: graphData.graph,
    impact,
    graphInfo: { fullNodeCount: graph.nodes.length, fullEdgeCount: graph.edges.length, truncated: graphData.truncated },
    insights: options.ai.insights,
    ...(projectDescription ? { projectDescription } : {}),
    ...(options.ai.projectReview ? { projectReview: options.ai.projectReview } : {}),
    aiStatus: options.ai.status,
  });
  const outputs: Array<{ name: string; contents: string }> = [
    { name: "index.html", contents: html },
    { name: "scan.json", contents: JSON.stringify(scan, null, 2) + "\n" },
    { name: "qrypt-graph.json", contents: serializeCryptoGraph(graphObject) },
    { name: "bom.cdx.json", contents: JSON.stringify(bom, null, 2) + "\n" },
    { name: "results.sarif", contents: JSON.stringify(buildSarif(scan), null, 2) + "\n" },
    { name: "ollama-insights.json", contents: JSON.stringify({ model: options.ai.status.model, status: options.ai.status.message, insights: options.ai.insights }, null, 2) + "\n" },
    { name: "security-review.json", contents: JSON.stringify({ scanId: scan.scanId, findingCount: scan.securityFindings.length, findings: scan.securityFindings, projectReview: options.ai.projectReview ?? null, model: options.ai.status.model, status: options.ai.status.message, limitations: ["Static pattern matches require human confirmation of source reachability and runtime exposure.", "No code was executed and no dependency advisory database, live endpoint, or external vulnerability feed was queried."] }, null, 2) + "\n" },
  ];
  if (migrationPlan) outputs.push({ name: "migration-plan.json", contents: JSON.stringify(migrationPlan, null, 2) + "\n" });
  const written: string[] = [];
  try {
    for (const output of outputs) {
      const outputPath = path.join(outputDirectory, output.name);
      await writeTextFile(outputPath, output.contents);
      written.push(outputPath);
    }
  } catch (error) {
    await Promise.all(written.map((outputPath) => unlink(outputPath).catch(() => undefined)));
    throw error;
  }
  return { outputDirectory, reportPath: path.join(outputDirectory, "index.html"), files: outputs.map((output) => path.join(outputDirectory, output.name)), graph, ...(migrationPlan ? { migrationPlan } : {}) };
}

export function limitGraphForHtml(graph: GraphSnapshot, maximumNodes: number): { readonly graph: GraphSnapshot; readonly truncated: boolean } {
  const kindRank: Record<string, number> = { repository: 0, finding: 1, "crypto-asset": 2, dependency: 3, standard: 4, symbol: 5, file: 6, service: 7 };
  const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
  const capacity = Math.max(1, Math.floor(maximumNodes));
  const nodesById = new Map(graph.nodes.map((node) => [node.id, node]));
  const adjacency = new Map<string, Set<string>>(graph.nodes.map(({ id }) => [id, new Set<string>()]));
  for (const edge of graph.edges) {
    adjacency.get(edge.source)?.add(edge.target);
    adjacency.get(edge.target)?.add(edge.source);
  }
  const degree = (id: string): number => adjacency.get(id)?.size ?? 0;
  const compareFindings = (left: GraphSnapshot["nodes"][number], right: GraphSnapshot["nodes"][number]): number => {
    const severity = (severityRank[left.attributes.severity ?? "informational"] ?? 4) - (severityRank[right.attributes.severity ?? "informational"] ?? 4);
    return severity || Number(right.attributes.confidence ?? 0) - Number(left.attributes.confidence ?? 0) || left.id.localeCompare(right.id);
  };
  const supportRank: Record<string, number> = { file: 0, "crypto-asset": 1, standard: 2, dependency: 3, symbol: 4, service: 5, repository: 6, finding: 7 };
  const selected = new Set<string>();
  const add = (id: string): boolean => {
    if (selected.has(id) || selected.size >= capacity || !nodesById.has(id)) return false;
    selected.add(id);
    return true;
  };
  const repositories = graph.nodes.filter(({ attributes }) => attributes.kind === "repository").sort((left, right) => left.id.localeCompare(right.id));
  for (const node of repositories) add(node.id);

  const findings = graph.nodes.filter(({ attributes }) => attributes.kind === "finding").sort(compareFindings);
  const securityFindings = findings.filter(({ attributes }) => attributes.attributes?.findingType === "security");
  const cryptoFindings = findings.filter(({ attributes }) => attributes.attributes?.findingType !== "security");
  const availableFindingSlots = Math.max(0, capacity - selected.size);
  const findingTarget = Math.min(findings.length, Math.floor(availableFindingSlots / 3));
  const securityTarget = Math.min(securityFindings.length, Math.ceil(findingTarget * 0.55));
  const cryptoTarget = Math.min(cryptoFindings.length, findingTarget - securityTarget);
  const candidates = [
    ...securityFindings.slice(0, securityTarget),
    ...cryptoFindings.slice(0, cryptoTarget),
  ];
  if (candidates.length < findingTarget) {
    const includedFindings = new Set(candidates.map(({ id }) => id));
    candidates.push(...findings.filter(({ id }) => !includedFindings.has(id)).slice(0, findingTarget - candidates.length));
  }

  for (const finding of candidates) {
    const neighbors = [...(adjacency.get(finding.id) ?? [])]
      .map((id) => nodesById.get(id))
      .filter((node): node is GraphSnapshot["nodes"][number] => Boolean(node) && node!.attributes.kind !== "finding")
      .sort((left, right) => (supportRank[left.attributes.kind] ?? 9) - (supportRank[right.attributes.kind] ?? 9) || degree(right.id) - degree(left.id) || left.id.localeCompare(right.id));
    const alreadyConnected = neighbors.some(({ id }) => selected.has(id));
    if (selected.size >= capacity || (capacity - selected.size < 2 && !alreadyConnected)) continue;
    add(finding.id);
    let addedSupport = 0;
    for (const neighbor of neighbors) {
      if (selected.size >= capacity || addedSupport >= 2) break;
      if (add(neighbor.id)) addedSupport++;
    }
  }

  // Grow only through edges from the current selection, keeping the visual subset connected.
  const remaining = graph.nodes.filter(({ id, attributes }) => !selected.has(id) && attributes.kind !== "finding");
  const orderedSupport = remaining.sort((left, right) => (supportRank[left.attributes.kind] ?? 9) - (supportRank[right.attributes.kind] ?? 9) || degree(right.id) - degree(left.id) || left.id.localeCompare(right.id));
  let changed = true;
  while (changed && selected.size < capacity) {
    changed = false;
    for (const node of orderedSupport) {
      if (selected.size >= capacity) break;
      if (selected.has(node.id) || ![...(adjacency.get(node.id) ?? [])].some((neighbor) => selected.has(neighbor))) continue;
      changed = add(node.id) || changed;
    }
  }

  const ordered = graph.nodes.filter(({ id }) => selected.has(id)).sort((left, right) =>
    (kindRank[left.attributes.kind] ?? 9) - (kindRank[right.attributes.kind] ?? 9) || compareFindings(left, right) || left.id.localeCompare(right.id));
  const ids = new Set(ordered.map(({ id }) => id));
  const edges = graph.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target)).slice(0, capacity * 8);
  return { graph: { schemaVersion: 1, repositoryId: graph.repositoryId, nodes: ordered, edges }, truncated: ids.size < graph.nodes.length || edges.length < graph.edges.length };
}

export async function readScanArtifact(filePath: string): Promise<RepositoryScan> {
  const metadata = await stat(filePath);
  if (!metadata.isFile() || metadata.size > 100_000_000) throw new QryptError("LIMIT_EXCEEDED", "Scan JSON must be a file no larger than 100 MB", { filePath });
  const value: unknown = JSON.parse(await readFile(filePath, "utf8"));
  return ScanArtifactSchema.parse(value) as RepositoryScan;
}

export async function createOutputDirectory(rootPath: string, configuredPath: string | undefined, scanId: string, reportsRoot?: string): Promise<string> {
  const folder = new Date().toISOString().replace(/[:.]/gu, "-");
  const base = reportsRoot ?? path.join(rootPath, ".qrypt", "reports");
  const target = configuredPath ? path.resolve(configuredPath) : path.join(base, `${folder}-${scanId.slice(0, 8)}`);
  await mkdir(target, { recursive: true });
  const metadata = await stat(target);
  if (!metadata.isDirectory()) throw new QryptError("IO_ERROR", "Report output path must be a directory", { target });
  return target;
}

export async function writeJsonFile(filePath: string, value: unknown): Promise<void> {
  await writeTextFile(filePath, JSON.stringify(value, null, 2) + "\n");
}

export async function writeTextFile(filePath: string, contents: string): Promise<void> {
  const target = path.resolve(filePath);
  await mkdir(path.dirname(target), { recursive: true });
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(target, "wx", 0o600);
    await handle.writeFile(contents, { encoding: "utf8" });
    await handle.sync();
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => undefined);
      await unlink(target).catch(() => undefined);
    }
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => undefined);
  }
}

export function parseConfigFile(value: unknown): QryptConfig {
  return QryptConfigSchema.parse(value);
}

export type { DependencyReference };

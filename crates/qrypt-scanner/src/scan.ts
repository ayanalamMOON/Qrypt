import { createReadStream } from "node:fs";
import path from "node:path";
import { QryptError, ScanResultSchema, createId, stableRepositoryId, throwIfAborted, type Finding, type ScanDiagnostic, type ScanResult, type SecurityFinding } from "@qrypt/core";
import { grammarPathFromEnvironment, languageForPath, SourceParser, type SourceLanguage } from "@qrypt/parsers";
import { CryptoRuleEngine, SecurityRuleEngine, selectRules, type CryptoRule, type RuleCatalog, type SecurityRule } from "@qrypt/rules";
import { buildCallGraph, buildSymbolIndex, parseDependencyManifest, type CallEdge, type DependencyReference, type SymbolDefinition } from "@qrypt/semantic";
import { discoverFiles, type DiscoveryOptions } from "./discovery/walker.js";

const CONFIG_EXTENSIONS = new Set([".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".properties"]);
const MANIFEST_NAMES = new Set(["go.mod", "cargo.toml", "package.json", "requirements.txt"]);

export interface RepositoryScanOptions extends DiscoveryOptions {
  readonly maxFileSizeBytes?: number;
  readonly maxTotalScanBytes?: number;
  readonly grammars?: Partial<Record<SourceLanguage, string>>;
  readonly includeConfigFiles?: boolean;
  readonly ruleCatalog?: RuleCatalog;
  readonly rules?: readonly CryptoRule[];
  readonly securityRules?: readonly SecurityRule[];
  readonly signal?: AbortSignal;
  readonly onProgress?: (progress: { completed: number; total: number; filePath: string }) => void;
}

export interface RepositoryScan extends ScanResult {
  readonly source?: {
    readonly kind: "local" | "github";
    readonly location: string;
    readonly revision?: string;
    readonly ref?: string;
  };
  readonly dependencies: readonly DependencyReference[];
  readonly parserModes: Readonly<Record<string, number>>;
  readonly symbols: readonly SymbolDefinition[];
  readonly callEdges: readonly CallEdge[];
}

function isConfiguration(filePath: string): boolean {
  const basename = path.basename(filePath).toLowerCase();
  return MANIFEST_NAMES.has(basename) || /^\.env(?:\..+)?$/u.test(basename) || CONFIG_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

function configLanguage(filePath: string): SourceLanguage {
  if (/^\.env(?:\..+)?$/u.test(path.basename(filePath).toLowerCase())) return "python";
  const extension = path.extname(filePath).toLowerCase();
  return [".yaml", ".yml", ".toml", ".ini", ".conf", ".properties"].includes(extension) ? "python" : "typescript";
}

function safeReadDiagnostic(filePath: string, error: unknown): ScanDiagnostic {
  return { code: "FILE_UNREADABLE", message: "File could not be analyzed: " + (error instanceof Error ? error.message : String(error)), severity: "warning", filePath };
}

async function readBoundedSource(filePath: string, maximumBytes: number): Promise<{ source: string; byteLength: number }> {
  const chunks: Buffer[] = [];
  let byteLength = 0;
  for await (const chunk of createReadStream(filePath)) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    byteLength += buffer.byteLength;
    if (byteLength > maximumBytes) throw new QryptError("LIMIT_EXCEEDED", "File exceeded its byte budget while it was being read", { maximumBytes });
    chunks.push(buffer);
  }
  return { source: Buffer.concat(chunks, byteLength).toString("utf8"), byteLength };
}

export async function scanRepository(rootPath: string, options: RepositoryScanOptions = {}): Promise<RepositoryScan> {
  const startedAt = new Date().toISOString();
  const maximumFileSize = options.maxFileSizeBytes ?? 2_000_000;
  const maximumTotalScanBytes = options.maxTotalScanBytes ?? 256_000_000;
  const discovery = await discoverFiles(rootPath, options);
  const repositoryId = await stableRepositoryId(discovery.rootPath);
  const grammars: Partial<Record<SourceLanguage, string>> = { ...options.grammars };
  for (const language of ["go", "rust", "typescript", "tsx", "javascript", "python"] as const) {
    if (!grammars[language]) {
      const fromEnvironment = grammarPathFromEnvironment(language);
      if (fromEnvironment) grammars[language] = fromEnvironment;
    }
  }
  const parser = new SourceParser(grammars);
  const diagnostics: ScanDiagnostic[] = [...discovery.diagnostics];
  try { await parser.initialize(); }
  catch (error) { diagnostics.push({ code: "TREE_SITTER_INITIALIZATION_FAILED", message: "Configured Tree-sitter grammar could not be loaded; scan will use lexical parsing (" + (error instanceof Error ? error.message : String(error)) + ")", severity: "warning" }); }
  const activeRules = options.ruleCatalog ? selectRules(options.ruleCatalog, options.rules) : options.rules;
  const rules = new CryptoRuleEngine(activeRules);
  const securityRules = new SecurityRuleEngine(options.securityRules);
  const findings: Finding[] = [];
  const securityFindings: SecurityFinding[] = [];
  const dependencies: DependencyReference[] = [];
  const languages: Record<string, number> = {};
  const parserModes: Record<string, number> = { treeSitter: 0, lexicalFallback: 0 };
  const parsedSources: Array<{ filePath: string; parsed: ReturnType<SourceParser["parse"]> }> = [];
  let filesAnalyzed = 0;
  let bytesAnalyzed = 0;
  const eligible = discovery.files.filter((file) => languageForPath(file.relativePath) || (options.includeConfigFiles !== false && isConfiguration(file.relativePath)));

  try {
    for (let index = 0; index < eligible.length; index += 1) {
      throwIfAborted(options.signal);
      const file = eligible[index]!;
      if (file.size > maximumFileSize) {
        diagnostics.push({ code: "MAX_FILE_SIZE_EXCEEDED", message: "File exceeds configured analysis limit of " + maximumFileSize + " bytes", severity: "warning", filePath: file.relativePath });
        options.onProgress?.({ completed: index + 1, total: eligible.length, filePath: file.relativePath });
        continue;
      }
      const remainingBytes = maximumTotalScanBytes - bytesAnalyzed;
      if (file.size > remainingBytes) {
        diagnostics.push({ code: "MAX_TOTAL_SCAN_BYTES_REACHED", message: `Scan stopped before exceeding the configured total source byte budget of ${maximumTotalScanBytes} bytes`, severity: "warning", filePath: file.relativePath });
        break;
      }
      let source: string;
      let sourceByteLength: number;
      try {
        const read = await readBoundedSource(file.absolutePath, Math.min(maximumFileSize, remainingBytes));
        source = read.source;
        sourceByteLength = read.byteLength;
      }
      catch (error) { diagnostics.push(safeReadDiagnostic(file.relativePath, error)); continue; }
      bytesAnalyzed += sourceByteLength;
      if (source.includes("\u0000")) {
        diagnostics.push({ code: "BINARY_FILE_SKIPPED", message: "Binary or non-text file skipped", severity: "info", filePath: file.relativePath });
        continue;
      }
      const sourceLanguage = languageForPath(file.relativePath);
      const language = sourceLanguage ?? configLanguage(file.relativePath);
      if (sourceLanguage) languages[language] = (languages[language] ?? 0) + 1;
      const parsed = parser.parse(source, language, { useTreeSitter: Boolean(sourceLanguage) });
      const parserMode = parsed.treeSitterUsed ? "treeSitter" : "lexicalFallback";
      parserModes[parserMode] = (parserModes[parserMode] ?? 0) + 1;
      for (const diagnostic of parsed.diagnostics) diagnostics.push({ ...diagnostic, severity: "warning", filePath: file.relativePath });
      findings.push(...rules.match({
        repositoryId,
        filePath: file.relativePath,
        source,
        parsed,
        includeConfiguration: isConfiguration(file.relativePath),
      }));
      securityFindings.push(...securityRules.match({ repositoryId, filePath: file.relativePath, source, parsed }));
      dependencies.push(...parseDependencyManifest(file.relativePath, source));
      if (sourceLanguage) parsedSources.push({ filePath: file.relativePath, parsed: parsed.treeSitterUsed ? { ...parsed, tokens: [] } : parsed });
      filesAnalyzed += 1;
      options.onProgress?.({ completed: index + 1, total: eligible.length, filePath: file.relativePath });
    }
  } finally { parser.dispose(); }

  const completedAt = new Date().toISOString();
  const base = {
    scanId: createId("scan"),
    repositoryId,
    rootPath: discovery.rootPath,
    startedAt,
    completedAt,
    filesDiscovered: discovery.files.length,
    filesAnalyzed,
    findings: deduplicateFindings(findings),
    securityFindings: deduplicateSecurityFindings(securityFindings),
    diagnostics,
    languages,
  };
  return {
    ...ScanResultSchema.parse(base),
    dependencies: deduplicateDependencies(dependencies),
    parserModes,
    symbols: buildSymbolIndex(parsedSources),
    callEdges: buildCallGraph(parsedSources),
  };
}

function deduplicateFindings(findings: readonly Finding[]): Finding[] {
  const unique = new Map<string, Finding>();
  for (const finding of findings) {
    const evidence = finding.evidence[0];
    const key = [finding.filePath, evidence?.lineStart, finding.algorithmId, finding.cryptographicRole].join(":");
    if (!unique.has(key)) unique.set(key, finding);
  }
  return [...unique.values()].sort((a, b) => (a.filePath ?? "").localeCompare(b.filePath ?? "") || (a.evidence[0]?.lineStart ?? 0) - (b.evidence[0]?.lineStart ?? 0));
}

function deduplicateSecurityFindings(findings: readonly SecurityFinding[]): SecurityFinding[] {
  const unique = new Map<string, SecurityFinding>();
  for (const finding of findings) {
    const key = [finding.ruleId, finding.evidence[0]?.filePath, finding.evidence[0]?.lineStart].join(":");
    if (!unique.has(key)) unique.set(key, finding);
  }
  const severityRank = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 } as const;
  return [...unique.values()].sort((left, right) => severityRank[left.severity] - severityRank[right.severity] || (left.evidence[0]?.filePath ?? "").localeCompare(right.evidence[0]?.filePath ?? "") || (left.evidence[0]?.lineStart ?? 0) - (right.evidence[0]?.lineStart ?? 0));
}

function deduplicateDependencies(items: readonly DependencyReference[]): DependencyReference[] {
  const unique = new Map<string, DependencyReference>();
  for (const item of items) unique.set([item.manifestPath, item.name, item.version ?? ""].join(":"), item);
  return [...unique.values()].sort((a, b) => a.manifestPath.localeCompare(b.manifestPath) || a.name.localeCompare(b.name));
}

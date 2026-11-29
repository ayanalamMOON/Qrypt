import path from "node:path";
import { qryptHome, resolveRepositoryInput } from "../repositories/source.js";
import { Command, InvalidArgumentError } from "commander";
import ora from "ora";
import { QryptConfigSchema } from "@qrypt/core";
import { scanRepository } from "@qrypt/scanner";
import { definedGrammarPaths, loadConfig } from "../configuration/config.js";
import { openLocalFile } from "../output/open-file.js";
import { formatError, formatFinding, formatScanSummary, formatSecurityFinding } from "../output/formatters.js";
import { analyzeWithOllama, createOutputDirectory, writeReportBundle } from "./shared.js";

function positiveInteger(value: string): number {
  if (!/^\d+$/u.test(value)) throw new InvalidArgumentError("must be a positive integer");
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) throw new InvalidArgumentError("must be a positive integer");
  return parsed;
}

export function registerScanCommand(program: Command): void {
  program.command("scan")
    .description("Scan a repository, generate its graph and security report, then open the report")
    .argument("[root]", "repository path", process.cwd())
    .option("-c, --config <file>", "configuration YAML or JSON file")
    .option("-o, --output <directory>", "new or empty report directory")
    .option("--ref <branch>", "GitHub branch or ref to scan")
    .option("--model <tag>", "local Ollama model tag (defaults to qwen3.5:4b)")
    .option("--max-ai-findings <count>", "maximum findings to explain locally", positiveInteger, 8)
    .option("--max-files <count>", "maximum repository files to discover", positiveInteger)
    .option("--max-total-bytes <count>", "maximum total source bytes to analyze", positiveInteger)
    .option("--no-ai", "skip Ollama explanations")
    .option("--no-open", "do not launch the HTML report after generation")
    .action(async (rootArgument: string, options: { config?: string; output?: string; ref?: string; model?: string; maxAiFindings: number; maxFiles?: number; maxTotalBytes?: number; ai: boolean; open: boolean }) => {
      const spinner = ora({ text: "Discovering repository files", color: "cyan" }).start();
      try {
        const resolved = await resolveRepositoryInput(rootArgument, { ...(options.ref ? { ref: options.ref } : {}), onProgress: (message) => { spinner.text = message; } });
        const root = resolved.rootPath || path.resolve(rootArgument);
        const loaded = await loadConfig(root, options.config, { includeProjectConfig: resolved.source.kind !== "github" });
        const config = QryptConfigSchema.parse({ ...loaded.config, ...(options.model ? { inferenceModel: options.model } : {}) });
        let lastUpdate = 0;
        const scanResult = await scanRepository(root, {
          maxFiles: options.maxFiles ?? config.maxFiles,
          maxDepth: config.maxDepth,
          maxFileSizeBytes: config.maxFileSizeBytes,
          maxTotalScanBytes: options.maxTotalBytes ?? config.maxTotalScanBytes,
          excludePatterns: config.excludePatterns,
          grammars: definedGrammarPaths(config.grammars),
          onProgress: (progress) => {
            const now = Date.now();
            if (now - lastUpdate < 120 && progress.completed < progress.total) return;
            lastUpdate = now;
            spinner.text = `Analyzing ${progress.completed.toLocaleString()} / ${progress.total.toLocaleString()} · ${progress.filePath}`;
          },
        });
        const scan = { ...scanResult, source: resolved.source };
        spinner.text = "Requesting local Qwen explanations";
        const ai = await analyzeWithOllama(scan, config, { disabled: !options.ai, maximumFindings: options.maxAiFindings });
        spinner.text = "Building the knowledge graph and report bundle";
        const reportsRoot = resolved.source.kind === "github" ? path.join(qryptHome(), "reports") : undefined;
        const outputDirectory = await createOutputDirectory(scan.rootPath, options.output, scan.scanId, reportsRoot);
        const bundle = await writeReportBundle(scan, config, { outputDirectory, ai });
        spinner.succeed("Qrypt analysis complete");
        console.log("\n" + formatScanSummary(scan));
        console.log(`\n${ai.status.message}`);
        console.log(`Report: ${bundle.reportPath}`);
        console.log(`Artifacts: ${bundle.files.length} files in ${bundle.outputDirectory}`);
        const terminalFindings = [...scan.securityFindings.map((finding) => ({ sortSeverity: finding.severity, format: () => formatSecurityFinding(finding) })), ...scan.findings.map((finding) => ({ sortSeverity: finding.severity, format: () => formatFinding(finding) }))]
          .sort((left, right) => ({ critical: 0, high: 1, medium: 2, low: 3, informational: 4 }[left.sortSeverity] - { critical: 0, high: 1, medium: 2, low: 3, informational: 4 }[right.sortSeverity]));
        for (const finding of terminalFindings.slice(0, 12)) console.log(finding.format());
        if (terminalFindings.length > 12) console.log(kleurHint(`… ${terminalFindings.length - 12} more findings are shown in the report.`));
        if (options.open) {
          try { await openLocalFile(bundle.reportPath); console.log("Opened the interactive HTML report in your default browser."); }
          catch (error) { console.error(`Could not launch a browser: ${formatError(error)}`); console.log(`Open this local file manually: ${bundle.reportPath}`); }
        }
      } catch (error) {
        spinner.fail("Qrypt scan failed");
        throw error;
      }
    });
}

function kleurHint(value: string): string { return `  ${value}`; }

import path from "node:path";
import { Command } from "commander";
import ora from "ora";
import { scanRepository } from "@qrypt/scanner";
import { definedGrammarPaths, loadConfig } from "../configuration/config.js";
import { formatFinding, formatScanSummary, formatSecurityFinding } from "../output/formatters.js";

export function registerInventoryCommand(program: Command): void {
  program.command("inventory")
    .description("Print the deterministic code-security, cryptographic, and dependency inventory")
    .argument("[root]", "repository path", process.cwd())
    .option("-c, --config <file>", "configuration YAML or JSON file")
    .option("--json", "print machine-readable JSON instead of a summary")
    .option("--max-findings <count>", "maximum findings printed in text mode", (value) => Math.max(1, Number(value) || 1), 40)
    .action(async (rootArgument: string, options: { config?: string; json?: boolean; maxFindings: number }) => {
      const root = path.resolve(rootArgument);
      const loaded = await loadConfig(root, options.config);
      const spinner = ora("Scanning repository inventory").start();
      try {
        const scan = await scanRepository(root, {
          maxFiles: loaded.config.maxFiles,
          maxDepth: loaded.config.maxDepth,
          maxFileSizeBytes: loaded.config.maxFileSizeBytes,
          maxTotalScanBytes: loaded.config.maxTotalScanBytes,
          excludePatterns: loaded.config.excludePatterns,
          grammars: definedGrammarPaths(loaded.config.grammars),
        });
        spinner.succeed("Inventory ready");
        if (options.json) {
          console.log(JSON.stringify({ repositoryId: scan.repositoryId, filesAnalyzed: scan.filesAnalyzed, findings: scan.findings, securityFindings: scan.securityFindings, dependencies: scan.dependencies, diagnostics: scan.diagnostics }, null, 2));
          return;
        }
        console.log("\n" + formatScanSummary(scan));
        const findings = [...scan.securityFindings.map((finding) => ({ severity: finding.severity, format: () => formatSecurityFinding(finding) })), ...scan.findings.map((finding) => ({ severity: finding.severity, format: () => formatFinding(finding) }))]
          .sort((left, right) => ({ critical: 0, high: 1, medium: 2, low: 3, informational: 4 }[left.severity] - { critical: 0, high: 1, medium: 2, low: 3, informational: 4 }[right.severity]));
        for (const finding of findings.slice(0, options.maxFindings)) console.log(finding.format());
        if (findings.length > options.maxFindings) console.log(`… ${findings.length - options.maxFindings} more findings omitted. Use --json or qrypt scan for the complete report.`);
      } catch (error) { spinner.fail("Inventory scan failed"); throw error; }
    });
}

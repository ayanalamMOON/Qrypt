import path from "node:path";
import { Command } from "commander";
import { QryptConfigSchema } from "@qrypt/core";
import { loadConfig } from "../configuration/config.js";
import { analyzeWithOllama, readScanArtifact } from "./shared.js";

export function registerExplainCommand(program: Command): void {
  program.command("explain")
    .description("Ask the configured local Ollama model to explain one deterministic finding")
    .argument("<scan-json>", "path to scan.json")
    .argument("<finding-id>", "finding identifier to explain")
    .option("-c, --config <file>", "configuration YAML or JSON file")
    .option("--model <tag>", "local Ollama model tag")
    .option("-o, --output <file>", "write the advisory note to JSON")
    .action(async (scanFile: string, findingId: string, options: { config?: string; model?: string; output?: string }) => {
      const scan = await readScanArtifact(path.resolve(scanFile));
      const finding = scan.findings.find((candidate) => candidate.findingId === findingId);
      const securityFinding = scan.securityFindings.find((candidate) => candidate.findingId === findingId);
      if (!finding && !securityFinding) throw new Error(`Finding ${findingId} was not found in ${scanFile}`);
      const loaded = await loadConfig(scan.rootPath, options.config, { includeProjectConfig: scan.source?.kind !== "github" });
      const config = QryptConfigSchema.parse({ ...loaded.config, ...(options.model ? { inferenceModel: options.model } : {}) });
      const result = await analyzeWithOllama({ ...scan, findings: finding ? [finding] : [], securityFindings: securityFinding ? [securityFinding] : [] }, config, { maximumFindings: 1 });
      const insight = result.insights[0];
      if (!insight) throw new Error(result.status.message);
      if (options.output) {
        const { writeJsonFile } = await import("./shared.js");
        await writeJsonFile(path.resolve(options.output), insight);
        console.log(`Wrote advisory note to ${path.resolve(options.output)}`);
      } else {
        console.log(`${insight.summary}\n`);
        if (insight.attackScenario) console.log(`Conditional attack scenario: ${insight.attackScenario}`);
        if (insight.impact) console.log(`Potential impact: ${insight.impact}`);
        for (const item of insight.remediation ?? []) console.log(`• ${item}`);
        for (const item of insight.migrationConsiderations) console.log(`• ${item}`);
        if (insight.uncertainties.length) console.log(`\nNeeds review: ${insight.uncertainties.join(" · ")}`);
        console.log(`\nAdvisory only · ${insight.model} · ${insight.citedEvidenceIds.length} cited evidence items`);
      }
    });
}

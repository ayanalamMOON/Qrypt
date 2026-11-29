import path from "node:path";
import { Command } from "commander";
import ora from "ora";
import { QryptConfigSchema } from "@qrypt/core";
import { loadConfig } from "../configuration/config.js";
import { openLocalFile } from "../output/open-file.js";
import { formatError } from "../output/formatters.js";
import { analyzeWithOllama, createOutputDirectory, readScanArtifact, writeReportBundle } from "./shared.js";

export function registerReportCommand(program: Command): void {
  program.command("report")
    .description("Generate and open the complete interactive HTML report from scan.json")
    .argument("<scan-json>", "path to scan.json")
    .option("-c, --config <file>", "configuration YAML or JSON file")
    .option("-o, --output <directory>", "new or empty report directory")
    .option("--model <tag>", "local Ollama model tag")
    .option("--no-ai", "skip Ollama explanations")
    .option("--no-open", "do not launch the HTML report")
    .action(async (scanFile: string, options: { config?: string; output?: string; model?: string; ai: boolean; open: boolean }) => {
      const spinner = ora("Loading scan artifact").start();
      try {
        const scan = await readScanArtifact(path.resolve(scanFile));
        const loaded = await loadConfig(scan.rootPath, options.config, { includeProjectConfig: scan.source?.kind !== "github" });
        const config = QryptConfigSchema.parse({ ...loaded.config, ...(options.model ? { inferenceModel: options.model } : {}) });
        spinner.text = "Generating local model notes";
        const ai = await analyzeWithOllama(scan, config, { disabled: !options.ai });
        const outputDirectory = await createOutputDirectory(scan.rootPath, options.output, scan.scanId);
        const bundle = await writeReportBundle(scan, config, { outputDirectory, ai });
        spinner.succeed("Report bundle ready");
        console.log(bundle.reportPath);
        if (options.open) {
          try { await openLocalFile(bundle.reportPath); console.log("Opened the interactive report in your default browser."); }
          catch (error) { console.error(`Could not launch a browser: ${formatError(error)}`); }
        }
      } catch (error) { spinner.fail("Report generation failed"); throw error; }
    });
}

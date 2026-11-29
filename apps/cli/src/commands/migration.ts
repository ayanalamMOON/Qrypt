import path from "node:path";
import { Command } from "commander";
import { createMigrationPlan } from "@qrypt/migration";
import { readScanArtifact, writeJsonFile } from "./shared.js";

export function registerMigrationCommand(program: Command): void {
  program.command("migration")
    .description("Create an advisory, human-reviewed post-quantum migration plan")
    .argument("<scan-json>", "path to scan.json")
    .argument("[finding-id...]", "optional finding identifiers; defaults to all findings")
    .option("--target <algorithm>", "explicit target algorithm; compatibility still requires review")
    .option("-o, --output <file>", "output migration plan JSON")
    .action(async (scanFile: string, findingIds: string[], options: { target?: string; output?: string }) => {
      const input = path.resolve(scanFile);
      const scan = await readScanArtifact(input);
      const findings = findingIds.length
        ? findingIds.map((id) => {
          const finding = scan.findings.find((candidate) => candidate.findingId === id);
          if (!finding) throw new Error(`Finding ${id} was not found in ${scanFile}`);
          return finding;
        })
        : scan.findings;
      const plan = createMigrationPlan(findings, options.target ? { targetAlgorithmId: options.target } : {});
      const output = path.resolve(options.output ?? path.join(path.dirname(input), "migration-plan.json"));
      await writeJsonFile(output, plan);
      console.log(`Draft plan ${plan.planId} covers ${plan.findingIds.length} finding(s): ${output}`);
      console.log("Status is draft. Qrypt does not modify source code or approve migration decisions.");
    });
}

import path from "node:path";
import { Command } from "commander";
import { buildCycloneDxBom, validateCbom } from "@qrypt/cbom";
import { writeJsonFile, readScanArtifact } from "./shared.js";

export function registerCbomCommand(program: Command): void {
  program.command("cbom")
    .description("Generate a CycloneDX 1.7 cryptographic bill of materials")
    .argument("<scan-json>", "path to scan.json")
    .option("-o, --output <file>", "output CBOM path")
    .action(async (scanFile: string, options: { output?: string }) => {
      const input = path.resolve(scanFile);
      const scan = await readScanArtifact(input);
      const bom = buildCycloneDxBom({ scan, dependencies: scan.dependencies, toolVersion: "0.1.0" });
      const validation = validateCbom(bom);
      if (!validation.valid) throw new Error(`Generated CBOM failed consistency checks: ${validation.errors.join("; ")}`);
      const output = path.resolve(options.output ?? path.join(path.dirname(input), "bom.cdx.json"));
      await writeJsonFile(output, bom);
      console.log(`Wrote ${bom.components.length} components to ${output}`);
    });
}

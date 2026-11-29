import path from "node:path";
import { Command } from "commander";
import { buildCryptoGraph, serializeCryptoGraph } from "@qrypt/graph";
import { readScanArtifact, writeTextFile } from "./shared.js";

export function registerGraphCommand(program: Command): void {
  program.command("graph")
    .description("Build and export the full Qrypt knowledge graph from a scan artifact")
    .argument("<scan-json>", "path to scan.json")
    .option("-o, --output <file>", "output graph JSON path")
    .action(async (scanFile: string, options: { output?: string }) => {
      const input = path.resolve(scanFile);
      const scan = await readScanArtifact(input);
      const graph = buildCryptoGraph({ repositoryId: scan.repositoryId, rootPath: scan.rootPath, findings: scan.findings, securityFindings: scan.securityFindings, dependencies: scan.dependencies, symbols: scan.symbols, callEdges: scan.callEdges });
      const output = path.resolve(options.output ?? path.join(path.dirname(input), "qrypt-graph.json"));
      await writeTextFile(output, serializeCryptoGraph(graph));
      console.log(`Wrote ${graph.order} nodes and ${graph.size} edges to ${output}`);
    });
}

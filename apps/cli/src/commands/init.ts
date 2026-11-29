import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { Command } from "commander";
import { defaultConfigTemplate } from "../configuration/config.js";

export function registerInitCommand(program: Command): void {
  program.command("init")
    .description("Create a local Qrypt configuration using Ollama and qwen3.5:4b")
    .argument("[directory]", "workspace directory", process.cwd())
    .option("--force", "replace an existing Qrypt configuration")
    .action(async (directory: string, options: { force?: boolean }) => {
      const root = path.resolve(directory);
      const filePath = path.join(root, "qrypt.config.yaml");
      await mkdir(root, { recursive: true });
      await writeFile(filePath, defaultConfigTemplate(), { encoding: "utf8", flag: options.force ? "w" : "wx" });
      console.log(`Created ${filePath}`);
      console.log("Local inference is set to Ollama / qwen3.5:4b. No cloud fallback is configured.");
    });
}

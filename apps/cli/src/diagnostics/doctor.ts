import { createHash } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Command } from "commander";
import kleur from "kleur";
import { OllamaProvider } from "@qrypt/intelligence";
import { defaultGrammarPaths, type SourceLanguage } from "@qrypt/parsers";
import { loadConfig } from "../configuration/config.js";

export function registerDoctorCommand(program: Command): void {
  program.command("doctor")
    .description("Check local Ollama, configured model, grammar binaries, and Qrypt configuration")
    .argument("[root]", "workspace path used for config discovery", process.cwd())
    .option("-c, --config <file>", "configuration YAML or JSON file")
    .action(async (rootArgument: string, options: { config?: string }) => {
      let failures = 0;
      const report = (name: string, ok: boolean, message: string): void => {
        console.log(`${ok ? kleur.green("✓") : kleur.red("✗")} ${kleur.bold(name.padEnd(18))} ${message}`);
        if (!ok) failures += 1;
      };
      const root = path.resolve(rootArgument);
      const loaded = await loadConfig(root, options.config);
      report("Configuration", true, loaded.filePath ?? "defaults active");
      report("Inference", loaded.config.inferenceProvider === "ollama" || loaded.config.inferenceProvider === "disabled", `${loaded.config.inferenceProvider} · ${loaded.config.inferenceModel}`);
      const entry = fileURLToPath(import.meta.resolve("@qrypt/parsers"));
      const packageRoot = path.resolve(path.dirname(entry), "..");
      const lockPath = path.join(packageRoot, "grammars", "grammar.lock.json");
      let grammarLock: { grammars?: Array<{ name?: string; file?: string; sha256?: string }> } = {};
      try { grammarLock = JSON.parse(await readFile(lockPath, "utf8")) as typeof grammarLock; }
      catch { report("Grammar manifest", false, "cannot read parser grammar.lock.json"); }
      const actual = defaultGrammarPaths();
      const grammars = grammarLock.grammars ?? [];
      for (const language of ["go", "rust", "typescript", "tsx", "javascript", "python"] as const satisfies readonly SourceLanguage[]) {
        const filePath = actual[language];
        const expected = grammars.find((item) => item.name === language);
        if (!filePath || !expected?.sha256) { report(`Grammar ${language}`, false, "binary or checksum metadata is missing"); continue; }
        try {
          const bytes = await readFile(filePath);
          const digest = createHash("sha256").update(bytes).digest("hex");
          report(`Grammar ${language}`, digest === expected.sha256, digest === expected.sha256 ? `${bytes.byteLength.toLocaleString()} bytes · verified` : "SHA-256 does not match the pinned grammar manifest");
        } catch { report(`Grammar ${language}`, false, "binary is not readable"); }
      }
      if (loaded.config.inferenceProvider === "ollama") {
        try {
          const provider = new OllamaProvider({ baseUrl: loaded.config.inferenceBaseUrl, allowNetwork: loaded.config.allowNetwork });
          const models = await provider.listModels();
          const ready = models.includes(loaded.config.inferenceModel);
          report("Ollama endpoint", true, loaded.config.inferenceBaseUrl);
          report("Configured model", ready, ready ? `${loaded.config.inferenceModel} is installed` : `${loaded.config.inferenceModel} is missing; installed: ${models.join(", ") || "none"}`);
        } catch (error) {
          report("Ollama endpoint", false, error instanceof Error ? error.message : String(error));
        }
      } else report("Ollama endpoint", true, "not required by current configuration");
      console.log(failures ? kleur.yellow(`\n${failures} check(s) need attention.`) : kleur.green("\nAll local dependencies are ready."));
      if (failures) process.exitCode = 1;
    });
}

import { mkdir, realpath, unlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { Command } from "commander";
import ora from "ora";
import { QryptError } from "@qrypt/core";
import { OllamaProvider } from "@qrypt/intelligence";
import { createMigrationPlan, MigrationWorktreeManager, proposeMigrationPatch, transitionMigrationPlan } from "@qrypt/migration";
import { loadConfig } from "../configuration/config.js";
import { qryptHome, runGitCommand } from "../repositories/source.js";
import { readScanArtifact, safeExcerpt, writeJsonFile, writeTextFile } from "./shared.js";

function absolutePath(value: string): string { return path.resolve(value); }

async function assertCleanGitSource(root: string, scanRevision?: string, evidenceFiles: readonly string[] = []): Promise<void> {
  let head: string;
  try { head = await runGitCommand(["-C", root, "rev-parse", "--verify", "HEAD"]); }
  catch { throw new QryptError("INVALID_INPUT", "Applying a migration draft requires a Git working tree"); }
  if (scanRevision && head !== scanRevision) throw new QryptError("INVALID_INPUT", "Repository HEAD changed since the scan; create a fresh scan before applying a migration draft", { scannedRevision: scanRevision, currentRevision: head });
  const status = await runGitCommand(["-C", root, "status", "--porcelain=v1", "--untracked-files=no"]);
  if (status.trim()) throw new QryptError("PERMISSION_DENIED", "Tracked source changes are present. Commit or preserve them, then scan again before applying a draft.");
  if (evidenceFiles.length) {
    try { await runGitCommand(["-C", root, "ls-files", "--error-unmatch", "--", ...evidenceFiles]); }
    catch { throw new QryptError("PERMISSION_DENIED", "Every source file in an applied patch must be tracked by Git and present in the scan evidence"); }
  }
}

async function applyInManagedWorktree(root: string, patchPath: string, plan: ReturnType<typeof createMigrationPlan>, scanRevision?: string): Promise<string> {
  const repositoryName = path.basename(root).replace(/[^A-Za-z0-9._-]/gu, "-").slice(0, 48) || "repository";
  const managedRoot = path.join(qryptHome(), "worktrees", `${repositoryName}-${plan.planId.slice(0, 8)}`);
  const manager = new MigrationWorktreeManager({ managedRoot, approval: { authorize: async () => true }, timeoutMs: 120_000 });
  const actor = os.userInfo().username || "local-user";
  const reviewed = transitionMigrationPlan(plan, "reviewed", { actor, reason: "User typed APPLY in the Qrypt migration CLI." });
  const approved = transitionMigrationPlan(reviewed, "approved", { actor, reason: "User explicitly approved applying this local-model patch to an isolated worktree." });
  const worktree = await manager.create(root, approved);
  try {
    await runGitCommand(["-C", worktree.worktreePath, "apply", "--check", "--", patchPath], { timeoutMs: 60_000 });
  } catch (error) {
    throw new QryptError("INVALID_INPUT", "The patch draft does not match the clean isolated worktree; it was not applied", { worktreePath: worktree.worktreePath }, { cause: error });
  }
  await runGitCommand(["-C", worktree.worktreePath, "apply", "--", patchPath], { timeoutMs: 60_000 });
  const resultPath = `${patchPath}.result.json`;
  await writeJsonFile(resultPath, {
    status: "applied-unverified",
    planId: approved.planId,
    worktreePath: worktree.worktreePath,
    sourcePath: root,
    baseRevision: scanRevision ?? "HEAD at worktree creation",
    testsRun: false,
    message: "Patch was applied to a detached Qrypt-managed worktree. No tests or validation commands were run.",
  });
  return worktree.worktreePath;
}

export function registerMigrateCommand(program: Command): void {
  program.command("migrate")
    .description("Draft a local Ollama migration patch for one finding; optionally apply it to a new isolated worktree")
    .argument("<scan-json>", "path to scan.json from a Qrypt report")
    .argument("<finding-id>", "finding identifier shown in the report")
    .option("-c, --config <file>", "configuration YAML or JSON file")
    .option("--model <tag>", "local Ollama model tag")
    .option("--target <algorithm>", "human-selected migration target")
    .option("-o, --output <file>", "write the unified diff to this path")
    .option("--apply", "after explicit terminal approval, apply the draft in a detached worktree")
    .action(async (scanFile: string, findingId: string, options: { config?: string; model?: string; target?: string; output?: string; apply?: boolean }) => {
      if (options.apply && (!stdin.isTTY || !stdout.isTTY)) throw new QryptError("PERMISSION_DENIED", "--apply requires an interactive terminal; no migration changes were made");
      const scanPath = path.resolve(scanFile);
      const scan = await readScanArtifact(scanPath);
      const finding = scan.findings.find((candidate) => candidate.findingId === findingId);
      if (!finding) throw new QryptError("INVALID_INPUT", `Finding ${findingId} was not found in ${scanPath}`);
      const root = await realpath(scan.rootPath);
      const loaded = await loadConfig(root, options.config, { includeProjectConfig: scan.source?.kind !== "github" });
      if (loaded.config.inferenceProvider !== "ollama") throw new QryptError("INVALID_INPUT", "LLM migration drafts require the configured Ollama provider; no cloud fallback is available");
      const model = options.model ?? loaded.config.inferenceModel;
      const provider = new OllamaProvider({ baseUrl: loaded.config.inferenceBaseUrl, allowNetwork: loaded.config.allowNetwork, timeoutMs: 180_000, maxResponseBytes: 2_000_000 });
      const installedModels = await provider.listModels();
      if (!installedModels.includes(model)) throw new QryptError("PROVIDER_UNAVAILABLE", `Model ${model} is not installed in Ollama. Qrypt will not download or substitute another model.`);
      const plan = createMigrationPlan([finding], options.target ? { targetAlgorithmId: options.target } : {});
      const cache = new Map<string, string>();
      const evidence = (await Promise.all(finding.evidence.slice(0, 8).map(async (reference) => ({
        filePath: reference.filePath,
        lineStart: reference.lineStart,
        lineEnd: reference.lineEnd,
        excerpt: await safeExcerpt(root, reference.filePath, reference.lineStart, cache, loaded.config.maxFileSizeBytes),
      })))).filter((item) => item.excerpt && !item.excerpt.startsWith("[Evidence"));
      if (!evidence.length) throw new QryptError("INVALID_INPUT", "No safe, readable source excerpt is available for this finding; no patch was requested");
      const spinner = ora(`Asking local ${model} for a constrained patch draft`).start();
      let proposal: Awaited<ReturnType<typeof proposeMigrationPatch>>;
      try { proposal = await proposeMigrationPatch(provider, { model, plan, finding, evidence }); }
      catch (error) { spinner.fail("Migration draft was not generated"); throw error; }
      spinner.succeed("Review-only migration patch drafted");
      const patchPath = path.resolve(options.output ?? path.join(path.dirname(scanPath), "migration-draft.patch"));
      await mkdir(path.dirname(patchPath), { recursive: true });
      await writeTextFile(patchPath, proposal.unifiedDiff);
      try { await writeJsonFile(`${patchPath}.json`, proposal); }
      catch (error) { await unlink(patchPath).catch(() => undefined); throw error; }
      console.log(`Patch draft: ${patchPath}`);
      console.log(`Finding: ${finding.findingId} · ${finding.algorithmId} · ${proposal.model}`);
      console.log(proposal.summary);
      console.log(`Files: ${proposal.affectedFiles.join(", ")}`);
      if (proposal.risks.length) console.log(`Review risks: ${proposal.risks.join(" · ")}`);
      console.log("No source files were changed and no tests were run.");

      if (!options.apply) {
        console.log(`Review the diff, then apply it yourself or rerun with --apply to use a detached worktree. Metadata: ${patchPath}.json`);
        return;
      }

      const trackedFiles = proposal.affectedFiles.map((filePath) => filePath.replaceAll("/", path.sep));
      await assertCleanGitSource(root, scan.source?.revision, trackedFiles);
      const prompt = createInterface({ input: stdin, output: stdout });
      let answer: string;
      try { answer = (await prompt.question("Create an isolated worktree and apply this model draft? Type APPLY to continue: ")).trim(); }
      finally { prompt.close(); }
      if (answer !== "APPLY") { console.log("Approval not given. No repository files were changed."); return; }
      const worktreePath = await applyInManagedWorktree(root, patchPath, plan, scan.source?.revision);
      console.log(`Applied to isolated worktree: ${worktreePath}`);
      console.log(`Source repository unchanged. No tests were run. Result: ${patchPath}.result.json`);
    });
}

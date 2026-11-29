import { realpath, mkdir } from "node:fs/promises";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { Command } from "commander";
import kleur from "kleur";
import { ApprovedCommandRunner, createStepReport, createVerificationReport, inferVerificationProfiles, verificationProfile, type VerificationProfileId } from "@qrypt/verification";
import { writeJsonFile } from "./shared.js";

const supportedProfiles = ["cargo-test", "go-test", "pnpm-test", "npm-test", "pytest"] as const satisfies readonly VerificationProfileId[];

export function registerVerifyCommand(program: Command): void {
  program.command("verify")
    .description("List repository verification profiles or run selected commands in an approved isolated worktree")
    .argument("[root]", "source repository path", process.cwd())
    .option("--worktree <directory>", "managed isolated worktree path")
    .option("--managed-root <directory>", "approved root containing Qrypt-created worktrees")
    .option("--execute", "interactively authorize and run verification commands")
    .option("--profile <id>", "run one profile instead of all detected profiles")
    .option("-o, --output <file>", "write the verification report as JSON")
    .action(async (rootArgument: string, options: { worktree?: string; managedRoot?: string; execute?: boolean; profile?: string; output?: string }) => {
      const root = await realpath(path.resolve(rootArgument));
      if (!options.execute) {
        const profiles = await inferVerificationProfiles(root);
        console.log(profiles.length ? "Detected verification profiles:" : "No known verification manifests found.");
        for (const profile of profiles) console.log(`  ${kleur.cyan(profile.id.padEnd(14))} ${profile.executable} ${profile.args.join(" ")} · ${profile.description}`);
        console.log("\nNo commands were run. Use --execute with a Qrypt-managed worktree to request approval per command.");
        return;
      }
      if (!options.worktree) throw new Error("--execute requires --worktree; verification never runs in the source checkout");
      if (!stdin.isTTY || !stdout.isTTY) throw new Error("Interactive approval requires a terminal. No verification command was run.");
      if (options.profile && !supportedProfiles.includes(options.profile as VerificationProfileId)) throw new Error(`Unsupported verification profile ${options.profile}. Choose one of: ${supportedProfiles.join(", ")}`);
      const defaultManagedRoot = path.join(path.dirname(root), ".qrypt-worktrees", path.basename(root));
      const managedRoot = await mkdir(path.resolve(options.managedRoot ?? defaultManagedRoot), { recursive: true }).then(() => realpath(path.resolve(options.managedRoot ?? defaultManagedRoot)));
      const worktreePath = await realpath(path.resolve(options.worktree));
      const relative = path.relative(managedRoot, worktreePath);
      if (!relative || relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) throw new Error("Worktree must be inside the configured Qrypt managed worktree directory");
      const inferred = await inferVerificationProfiles(worktreePath);
      const profiles = options.profile ? [verificationProfile(options.profile as VerificationProfileId)] : inferred;
      if (!profiles.length) throw new Error("No verification profiles were detected in the isolated worktree");
      const prompt = createInterface({ input: stdin, output: stdout });
      const steps = [];
      try {
        for (const profile of profiles) {
          console.log(`\n${kleur.bold(profile.id)}: ${profile.executable} ${profile.args.join(" ")}`);
          const answer = (await prompt.question(`Run this repository command in ${worktreePath}? Type RUN to approve: `)).trim();
          if (answer !== "RUN") {
            steps.push({ stepId: profile.id, profileId: profile.id, description: profile.description, status: "not-run" as const, exitCode: null, durationMs: 0 });
            continue;
          }
          const runner = new ApprovedCommandRunner({
            approvedWorktreeRoot: managedRoot,
            approval: { authorize: async () => true },
            timeoutMs: 600_000,
            maximumOutputBytes: 1_000_000,
          });
          const result = await runner.run(worktreePath, profile);
          steps.push(createStepReport(profile, result));
          console.log(`Status: ${steps.at(-1)?.status}; exit: ${result.exitCode ?? "none"}; duration: ${result.durationMs} ms`);
        }
      } finally { prompt.close(); }
      const report = createVerificationReport("manual-verification", worktreePath, steps);
      if (options.output) {
        await writeJsonFile(path.resolve(options.output), report);
        console.log(`\nVerification report: ${path.resolve(options.output)}`);
      } else console.log(`\nVerification summary: ${report.status} · ${report.steps.length} step(s) · ${report.reportId}`);
      console.log("A passing build or test suite is not cryptographic certification.");
    });
}

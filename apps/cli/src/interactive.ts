import { readFile, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import kleur from "kleur";
import { input as promptInput, select as promptSelect } from "@inquirer/prompts";

interface MenuChoice {
  readonly label: string;
  readonly description?: string;
}

interface FindingOption {
  readonly findingId: string;
  readonly title: string;
  readonly severity: string;
  readonly category: string;
  readonly kind: "security" | "crypto";
}

type CommandRunner = (arguments_: readonly string[]) => Promise<void>;

const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };

function renderHeader(): void {
  const wordmark = [kleur.cyan("Q"), kleur.blue("R"), kleur.magenta("Y"), kleur.yellow("P"), kleur.green("T")].join("");
  console.log(`\n  ${kleur.bold(wordmark)} ${kleur.gray("·")} ${kleur.bold("Repository Security Workbench")}`);
  console.log(`  ${kleur.gray("Local analysis  ·  Ollama  ·  Qwen 3.5:4b")}`);
  console.log(`  ${kleur.dim("Use ↑/↓ and Enter to choose. Press Ctrl+C to go back or exit.")}\n`);
}

async function choose(title: string, choices: readonly MenuChoice[]): Promise<number> {
  if (!choices.length) return -1;
  if (!process.stdin.isTTY || !process.stdout.isTTY || typeof process.stdin.setRawMode !== "function") {
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    try {
      const list = choices.map((choice, index) => `  ${index + 1}. ${choice.label}${choice.description ? ` — ${choice.description}` : ""}`).join("\n");
      const response = (await prompt.question(`${title}\n${list}\nChoose a number (blank to cancel): `)).trim();
      const selected = Number(response) - 1;
      return Number.isInteger(selected) && selected >= 0 && selected < choices.length ? selected : -1;
    } finally {
      prompt.close();
    }
  }

  try {
    return await promptSelect({
      message: title,
      choices: choices.map((choice, value) => ({
        name: choice.label,
        value,
        ...(choice.description ? { description: choice.description } : {}),
      })),
      pageSize: 8,
      loop: true,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "ExitPromptError") return -1;
    throw error;
  }
}

async function ask(message: string, defaultValue?: string): Promise<string> {
  if (process.stdin.isTTY && process.stdout.isTTY) {
    try {
      return (await promptInput({
        message,
        ...(defaultValue === undefined ? {} : { default: defaultValue }),
      })).trim();
    } catch (error) {
      if (error instanceof Error && error.name === "ExitPromptError") return "";
      throw error;
    }
  }

  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  const suffix = defaultValue === undefined ? "" : kleur.gray(` [${defaultValue}]`);
  try {
    return (await prompt.question(`\n  ${kleur.cyan("?")} ${message}${suffix}: `)).trim();
  } finally {
    prompt.close();
  }
}

async function pause(message = "Press Enter to return to the menu"): Promise<void> {
  await ask(message);
}

async function askPositiveInteger(message: string, defaultValue?: string, optional = false): Promise<string> {
  while (true) {
    const response = await ask(message, defaultValue);
    if (!response && optional) return "";
    const value = response || defaultValue || "";
    if (/^\d+$/u.test(value) && Number.isSafeInteger(Number(value)) && Number(value) > 0) return value;
    console.log(kleur.yellow("  Enter a positive whole number, or leave blank when the field is optional."));
  }
}

function enteredPath(value: string): string {
  const unquoted = value.trim().replace(/^(?:"([\s\S]*)"|'([\s\S]*)')$/u, (_match, doubleQuoted: string | undefined, singleQuoted: string | undefined) => doubleQuoted ?? singleQuoted ?? "");
  if (unquoted === "~") return os.homedir();
  if (unquoted.startsWith(`~${path.sep}`)) return path.join(os.homedir(), unquoted.slice(2));
  return path.resolve(unquoted);
}

async function isDirectory(value: string): Promise<boolean> {
  try {
    return (await stat(value)).isDirectory();
  } catch {
    return false;
  }
}

async function isFile(value: string): Promise<boolean> {
  try {
    return (await stat(value)).isFile();
  } catch {
    return false;
  }
}

function validGitHubUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && ["github.com", "www.github.com"].includes(url.hostname.toLowerCase()) && !url.username && !url.password && !url.search && !url.hash && /^\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+(?:\.git)?\/?$/u.test(url.pathname);
  } catch {
    return false;
  }
}

async function scanSettings(source: string, isGitHub: boolean): Promise<string[] | undefined> {
  const choice = await choose("Scan settings", [
    { label: "Recommended settings", description: "Use project config, local Qwen, and open the report when it finishes" },
    { label: "Customize this scan", description: "Choose model, limits, report folder, and output behavior" },
    { label: "Back", description: "Choose another repository source" },
  ]);
  if (choice < 0 || choice === 2) return undefined;
  const args = ["scan", source];
  if (choice === 0) return args;

  const ref = isGitHub ? await ask("GitHub branch or tag (optional)") : "";
  if (ref) args.push("--ref", ref);
  const model = await ask("Ollama model", "qwen3.5:4b");
  if (model) args.push("--model", model);

  const aiChoice = await choose("Local AI explanations", [
    { label: "Enabled", description: "Use the installed local model for finding notes and project review" },
    { label: "Disabled", description: "Generate a deterministic report without model calls" },
  ]);
  if (aiChoice === 1) args.push("--no-ai");
  else {
    const findingLimit = await askPositiveInteger("Maximum findings for local AI notes", "8");
    args.push("--max-ai-findings", findingLimit);
  }

  const maxFiles = await askPositiveInteger("Maximum files to discover (optional)", undefined, true);
  if (maxFiles) args.push("--max-files", maxFiles);
  const maxMegabytes = await askPositiveInteger("Total source size limit in MB (optional; project default if blank)", undefined, true);
  if (maxMegabytes) {
    const bytes = Number(maxMegabytes) * 1_048_576;
    if (Number.isSafeInteger(bytes) && bytes > 0) args.push("--max-total-bytes", String(bytes));
    else console.log(kleur.yellow("  Size limit exceeds the safe numeric range; using the project default."));
  }
  const config = await ask("Configuration file (optional)");
  if (config) args.push("--config", enteredPath(config));
  const output = await ask("Report output folder (optional)");
  if (output) args.push("--output", enteredPath(output));

  const openChoice = await choose("After the report is ready", [
    { label: "Open the HTML report", description: "Recommended" },
    { label: "Leave it closed", description: "Print the report path in the terminal" },
  ]);
  if (openChoice === 1) args.push("--no-open");
  return args;
}

async function inspectRepository(run: CommandRunner): Promise<void> {
  while (true) {
    const sourceChoice = await choose("Inspect a repository · choose the source type", [
      { label: "Local folder path", description: "Paste a folder path from this computer" },
      { label: "GitHub repository URL", description: "Paste an HTTPS URL such as https://github.com/owner/repository" },
      { label: "Back", description: "Return to the main menu" },
    ]);
    if (sourceChoice < 0 || sourceChoice === 2) return;

    const isGitHub = sourceChoice === 1;
    const label = isGitHub ? "GitHub repository URL" : "Local repository folder path";
    const raw = await ask(`${label} (blank to go back)`);
    if (!raw) continue;
    const source = isGitHub ? raw.trim().replace(/^(?:"([\s\S]*)"|'([\s\S]*)')$/u, (_match, doubleQuoted: string | undefined, singleQuoted: string | undefined) => doubleQuoted ?? singleQuoted ?? "") : enteredPath(raw);
    if (isGitHub && !validGitHubUrl(source)) {
      console.log(kleur.red("\n  Enter a public or credential-helper-accessible HTTPS GitHub URL in owner/repository form. Do not embed credentials."));
      await pause();
      continue;
    }
    if (!isGitHub && !(await isDirectory(source))) {
      console.log(kleur.red(`\n  Folder not found or not a directory: ${source}`));
      await pause();
      continue;
    }

    const args = await scanSettings(source, isGitHub);
    if (!args) continue;
    await runAndPause(run, args);
  }
}

async function scanJsonPath(): Promise<string | undefined> {
  while (true) {
    const raw = await ask("Path to scan.json (blank to go back)");
    if (!raw) return undefined;
    const file = enteredPath(raw);
    if (await isFile(file)) return file;
    console.log(kleur.red(`  File not found: ${file}`));
  }
}

async function loadFindingOptions(scanFile: string): Promise<FindingOption[]> {
  const parsed: unknown = JSON.parse(await readFile(scanFile, "utf8"));
  if (!parsed || typeof parsed !== "object") return [];
  const scan = parsed as { findings?: unknown; securityFindings?: unknown };
  const options: FindingOption[] = [];
  const readGroup = (items: unknown, kind: FindingOption["kind"]): void => {
    if (!Array.isArray(items)) return;
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      const finding = item as Record<string, unknown>;
      if (typeof finding.findingId !== "string") continue;
      options.push({
        findingId: finding.findingId,
        title: String(finding.title ?? finding.algorithmId ?? finding.ruleId ?? "Finding"),
        severity: String(finding.severity ?? "informational"),
        category: String(finding.algorithmId ?? finding.ruleId ?? (kind === "security" ? "code security" : "cryptography")),
        kind,
      });
    }
  };
  readGroup(scan.securityFindings, "security");
  readGroup(scan.findings, "crypto");
  return options.sort((left, right) => (severityOrder[left.severity] ?? 4) - (severityOrder[right.severity] ?? 4) || left.title.localeCompare(right.title));
}

async function selectFinding(scanFile: string, run: CommandRunner, allowedKinds: readonly FindingOption["kind"][]): Promise<string | undefined> {
  let findings: FindingOption[];
  try {
    findings = (await loadFindingOptions(scanFile)).filter((finding) => allowedKinds.includes(finding.kind));
  } catch (error) {
    console.log(kleur.red(`Could not read scan findings: ${error instanceof Error ? error.message : String(error)}`));
    await pause();
    return undefined;
  }
  const visible = findings.slice(0, 24);
  const choices: MenuChoice[] = visible.map((finding) => ({
    label: `${finding.severity.toUpperCase()} · ${finding.title.slice(0, 58)}`,
    description: `${finding.category} · ${finding.findingId}`,
  }));
  choices.push({ label: "Enter an ID manually", description: findings.length > visible.length ? `Showing the ${visible.length} highest-priority entries; use an ID to select another` : "Use a finding ID from the HTML report or JSON" });
  choices.push({ label: "Back" });
  const selection = await choose("Select a finding", choices);
  if (selection < 0 || selection === choices.length - 1) return undefined;
  if (selection < visible.length) return visible[selection]!.findingId;
  return (await ask("Finding ID (blank to go back)")) || undefined;
}

async function runAndPause(run: CommandRunner, args: readonly string[]): Promise<void> {
  try {
    await run(args);
  } catch (error) {
    console.log(kleur.red(`\n  ${error instanceof Error ? error.message : String(error)}`));
  }
  await pause();
}

async function existingScanTools(run: CommandRunner): Promise<void> {
  while (true) {
    const choice = await choose("Existing scan tools", [
      { label: "Generate and open HTML report", description: "Start with scan.json; Qwen review is enabled by default" },
      { label: "Export full knowledge graph", description: "Write graph JSON from scan.json" },
      { label: "Export CBOM", description: "Write a CycloneDX cryptographic bill of materials" },
      { label: "Explain a finding", description: "Ask the configured local model for a cited advisory" },
      { label: "Create a migration plan", description: "Generate a review-only post-quantum migration plan" },
      { label: "Draft a migration patch", description: "Generate a review-only local-model patch for one crypto finding" },
      { label: "Inspect verification profiles", description: "List commands detected for a repository; runs nothing" },
      { label: "Run checks in an isolated worktree", description: "Requires a worktree and per-command RUN approval" },
      { label: "Back" },
    ]);
    if (choice < 0 || choice === 8) return;
    if (choice === 6 || choice === 7) {
      const root = await ask("Source repository folder path (blank to go back)");
      if (!root) continue;
      const args = ["verify", enteredPath(root)];
      if (choice === 7) {
        const worktree = await ask("Qrypt-managed worktree path");
        if (!worktree) continue;
        args.push("--execute", "--worktree", enteredPath(worktree));
        const managedRoot = await ask("Managed worktree root (optional)");
        if (managedRoot) args.push("--managed-root", enteredPath(managedRoot));
      }
      await runAndPause(run, args);
      continue;
    }
    const scanFile = await scanJsonPath();
    if (!scanFile) continue;
    if (choice === 0) await runAndPause(run, ["report", scanFile]);
    else if (choice === 1) {
      const output = await ask("Graph JSON output path (optional)");
      await runAndPause(run, ["graph", scanFile, ...(output ? ["--output", enteredPath(output)] : [])]);
    } else if (choice === 2) {
      const output = await ask("CBOM output path (optional)");
      await runAndPause(run, ["cbom", scanFile, ...(output ? ["--output", enteredPath(output)] : [])]);
    } else if (choice === 3) {
      const findingId = await selectFinding(scanFile, run, ["security", "crypto"]);
      if (findingId) await runAndPause(run, ["explain", scanFile, findingId]);
    } else if (choice === 4) {
      const planChoice = await choose("Migration plan scope", [
        { label: "Plan all detected crypto findings" },
        { label: "Plan one selected finding" },
        { label: "Back" },
      ]);
      if (planChoice === 0) await runAndPause(run, ["migration", scanFile]);
      else if (planChoice === 1) {
        const findingId = await selectFinding(scanFile, run, ["crypto"]);
        if (findingId) await runAndPause(run, ["migration", scanFile, findingId]);
      }
    } else if (choice === 5) {
      const findingId = await selectFinding(scanFile, run, ["crypto"]);
      if (!findingId) continue;
      const target = await ask("Target algorithm (optional; leave blank for the suggested target)");
      const applyChoice = await choose("Patch behavior", [
        { label: "Draft only", description: "Write a reviewable patch; do not modify a repository" },
        { label: "Draft and apply in an isolated worktree", description: "The CLI will still ask you to type APPLY before changing that worktree" },
      ]);
      const args = ["migrate", scanFile, findingId];
      if (target) args.push("--target", target);
      if (applyChoice === 1) args.push("--apply");
      await runAndPause(run, args);
    }
  }
}

async function repositoryTools(run: CommandRunner, help: () => string): Promise<void> {
  while (true) {
    const choice = await choose("Repository utilities", [
      { label: "Security and crypto inventory", description: "Scan a local folder and print the deterministic inventory" },
      { label: "Check local dependencies", description: "Verify Ollama, model configuration, and parser grammar binaries" },
      { label: "Create a project configuration", description: "Write qrypt.config.yaml to a folder" },
      { label: "Show all commands and options", description: "Open the complete command reference" },
      { label: "Back" },
    ]);
    if (choice < 0 || choice === 4) return;
    if (choice === 0) {
      const root = await ask("Local repository folder path (blank to go back)");
      if (root) await runAndPause(run, ["inventory", enteredPath(root)]);
    } else if (choice === 1) {
      const root = await ask("Workspace folder for configuration discovery (blank uses current folder)");
      await runAndPause(run, ["doctor", ...(root ? [enteredPath(root)] : [])]);
    } else if (choice === 2) {
      const root = await ask("Folder for qrypt.config.yaml (blank uses current folder)");
      if (!root) {
        await runAndPause(run, ["init"]);
        continue;
      }
      const directory = enteredPath(root);
      const exists = await isFile(path.join(directory, "qrypt.config.yaml"));
      const force = exists ? await choose("Configuration already exists", [{ label: "Leave it unchanged" }, { label: "Replace it with defaults" }]) : 0;
      if (exists && force !== 1) continue;
      await runAndPause(run, ["init", directory, ...(exists ? ["--force"] : [])]);
    } else {
      console.log(`\n${kleur.bold("Qrypt command reference")}\n\n${help()}`);
      await pause();
    }
  }
}

export async function runInteractiveCli(run: CommandRunner, help: () => string): Promise<void> {
  renderHeader();
  while (true) {
    const choice = await choose("Main menu", [
      { label: "Inspect a repository", description: "Choose a local folder path or GitHub repository URL" },
      { label: "Work with an existing scan", description: "Reports, graph, CBOM, explanations, migration, and verification" },
      { label: "Repository utilities", description: "Inventory, dependency checks, and project setup" },
      { label: "Exit" },
    ]);
    if (choice < 0 || choice === 3) {
      console.log(`\n  ${kleur.green("Qrypt session closed.")}\n`);
      return;
    }
    if (choice === 0) await inspectRepository(run);
    else if (choice === 1) await existingScanTools(run);
    else await repositoryTools(run, help);
  }
}

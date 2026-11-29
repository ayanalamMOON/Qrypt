#!/usr/bin/env node
import { Command } from "commander";
import kleur from "kleur";
import { registerCbomCommand } from "./commands/cbom.js";
import { registerExplainCommand } from "./commands/explain.js";
import { registerGraphCommand } from "./commands/graph.js";
import { registerInitCommand } from "./commands/init.js";
import { registerInventoryCommand } from "./commands/inventory.js";
import { registerMigrationCommand } from "./commands/migration.js";
import { registerMigrateCommand } from "./commands/migrate.js";
import { registerReportCommand } from "./commands/report.js";
import { registerScanCommand } from "./commands/scan.js";
import { registerVerifyCommand } from "./commands/verify.js";
import { registerDoctorCommand } from "./diagnostics/doctor.js";
import { runInteractiveCli } from "./interactive.js";

export const VERSION = "0.1.0";

export function createProgram(): Command {
  const program = new Command();
  program
    .name("qrypt")
    .description("Local-first cryptographic discovery and post-quantum migration workbench")
    .version(VERSION, "-V, --version")
    .showHelpAfterError("Run qrypt --help for available commands.")
    .showSuggestionAfterError();
  registerInitCommand(program);
  registerDoctorCommand(program);
  registerScanCommand(program);
  registerReportCommand(program);
  registerInventoryCommand(program);
  registerGraphCommand(program);
  registerCbomCommand(program);
  registerExplainCommand(program);
  registerMigrationCommand(program);
  registerMigrateCommand(program);
  registerVerifyCommand(program);
  return program;
}

try {
  const arguments_ = process.argv.slice(2);
  if (arguments_.length === 0 && process.stdin.isTTY && process.stdout.isTTY) {
    const runCommand = async (commandArguments: readonly string[]): Promise<void> => {
      await createProgram().parseAsync([process.execPath, "qrypt", ...commandArguments]);
    };
    await runInteractiveCli(runCommand, () => createProgram().helpInformation());
  } else {
    await createProgram().parseAsync(process.argv);
  }
}
catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(kleur.red(`qrypt: ${message}`));
  process.exitCode = 1;
}

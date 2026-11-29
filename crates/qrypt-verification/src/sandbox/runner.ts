import { execa } from "execa";
import { realpath } from "node:fs/promises";
import path from "node:path";
import { QryptError } from "@qrypt/core";
import type { VerificationProfile } from "../compiler/profiles.js";

export interface VerificationApproval {
  readonly authorize: (request: { readonly worktreePath: string; readonly command: string; readonly args: readonly string[] }) => Promise<boolean>;
}

export interface CommandResult {
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly cancelled: boolean;
  readonly durationMs: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface CommandRunnerOptions {
  readonly approvedWorktreeRoot: string;
  readonly approval: VerificationApproval;
  readonly timeoutMs?: number;
  readonly maximumOutputBytes?: number;
}

function redactOutput(output: string, maximumBytes: number): string {
  return output
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gu, "[REDACTED PRIVATE KEY]")
    .replace(/\b(?:Bearer\s+)[A-Za-z0-9._~+/-]+=*/giu, "Bearer [REDACTED]")
    .slice(0, maximumBytes);
}

export class ApprovedCommandRunner {
  private readonly timeoutMs: number;
  private readonly maximumOutputBytes: number;
  constructor(private readonly options: CommandRunnerOptions) {
    this.timeoutMs = options.timeoutMs ?? 600_000;
    this.maximumOutputBytes = options.maximumOutputBytes ?? 1_000_000;
  }

  async run(worktreePath: string, profile: VerificationProfile, signal?: AbortSignal): Promise<CommandResult> {
    const root = await realpath(this.options.approvedWorktreeRoot);
    const cwd = await realpath(worktreePath);
    const relative = path.relative(root, cwd);
    if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new QryptError("UNSAFE_PATH", "Verification must run inside a managed isolated worktree");
    const command = profile.executable;
    if (!await this.options.approval.authorize({ worktreePath: cwd, command, args: profile.args })) {
      throw new QryptError("PERMISSION_DENIED", "Human approval is required before executing repository code", { command });
    }
    const started = Date.now();
    try {
      const result = await execa(command, profile.args, {
        cwd,
        timeout: this.timeoutMs,
        reject: false,
        shell: false,
        maxBuffer: this.maximumOutputBytes,
        signal,
        env: { CI: "1", NO_COLOR: "1", FORCE_COLOR: "0", PATH: process.env.PATH ?? "" },
        windowsHide: true,
      });
      return {
        exitCode: result.exitCode ?? null,
        timedOut: result.timedOut,
        cancelled: result.isCanceled,
        durationMs: Date.now() - started,
        stdout: redactOutput(result.stdout, this.maximumOutputBytes),
        stderr: redactOutput(result.stderr, this.maximumOutputBytes),
      };
    } catch (error) {
      const cause = error as { timedOut?: boolean; isCanceled?: boolean; exitCode?: number | null; stdout?: string; stderr?: string };
      return {
        exitCode: cause.exitCode ?? null,
        timedOut: cause.timedOut ?? false,
        cancelled: cause.isCanceled ?? signal?.aborted ?? false,
        durationMs: Date.now() - started,
        stdout: redactOutput(cause.stdout ?? "", this.maximumOutputBytes),
        stderr: redactOutput(cause.stderr ?? (error instanceof Error ? error.message : String(error)), this.maximumOutputBytes),
      };
    }
  }
}

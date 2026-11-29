import { stableId } from "@qrypt/core";
import type { CommandResult } from "../sandbox/runner.js";

export interface VerificationStepReport {
  readonly stepId: string;
  readonly profileId: string;
  readonly description: string;
  readonly status: "passed" | "failed" | "timed-out" | "cancelled" | "not-run";
  readonly exitCode: number | null;
  readonly durationMs: number;
  readonly outputSummary?: string;
}

export interface VerificationReport {
  readonly reportId: string;
  readonly planId: string;
  readonly worktreePath: string;
  readonly createdAt: string;
  readonly status: "passed" | "failed" | "inconclusive";
  readonly steps: readonly VerificationStepReport[];
  readonly limitations: readonly string[];
}

export function createStepReport(profile: { id: string; description: string }, result: CommandResult): VerificationStepReport {
  const status = result.timedOut ? "timed-out" : result.cancelled ? "cancelled" : result.exitCode === 0 ? "passed" : "failed";
  const combined = [result.stdout, result.stderr].filter(Boolean).join("\n").slice(0, 4_000);
  return {
    stepId: stableId("vstep", profile.id + ":" + result.durationMs + ":" + (result.exitCode ?? "none")),
    profileId: profile.id,
    description: profile.description,
    status,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    ...(combined ? { outputSummary: combined } : {}),
  };
}

export function createVerificationReport(planId: string, worktreePath: string, steps: readonly VerificationStepReport[]): VerificationReport {
  const status = steps.some((step) => step.status === "failed") ? "failed"
    : steps.length > 0 && steps.every((step) => step.status === "passed") ? "passed"
      : "inconclusive";
  return {
    reportId: stableId("vrpt", planId + ":" + steps.map((step) => step.stepId).join("|")),
    planId,
    worktreePath,
    createdAt: new Date().toISOString(),
    status,
    steps: [...steps],
    limitations: [
      "A passing build or test suite does not certify cryptographic security.",
      "The report covers only commands that were approved and executed in this isolated worktree.",
    ],
  };
}

import { execa } from "execa";
import { mkdir, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { QryptError, sha256 } from "@qrypt/core";
import type { MigrationPlan } from "../planning/plan.js";

export interface WorktreeApproval {
  readonly authorize: (request: { operation: "create-worktree" | "remove-worktree"; planId: string; planHash: string; repositoryPath: string; worktreePath: string }) => Promise<boolean>;
}

export interface WorktreeManagerOptions {
  readonly managedRoot: string;
  readonly approval: WorktreeApproval;
  readonly timeoutMs?: number;
}

export interface ManagedWorktree {
  readonly worktreePath: string;
  readonly repositoryPath: string;
  readonly planId: string;
  readonly createdAt: string;
  readonly baseRef: string;
}

function planHash(plan: MigrationPlan): string { return sha256(JSON.stringify(plan)); }

export class MigrationWorktreeManager {
  private readonly managedRoot: string;
  private readonly timeoutMs: number;
  constructor(private readonly options: WorktreeManagerOptions) {
    this.managedRoot = path.resolve(options.managedRoot);
    this.timeoutMs = options.timeoutMs ?? 60_000;
  }

  async create(repositoryPath: string, plan: MigrationPlan, baseRef = "HEAD"): Promise<ManagedWorktree> {
    if (plan.status !== "approved") throw new QryptError("PERMISSION_DENIED", "Migration plan must be explicitly approved before creating a worktree");
    if (!/^[A-Za-z0-9._/-]{1,200}$/u.test(baseRef) || baseRef.startsWith("-")) throw new QryptError("INVALID_INPUT", "Invalid Git base reference");
    const repository = await realpath(repositoryPath);
    const repositoryMetadata = await stat(path.join(repository, ".git")).catch(() => undefined);
    if (!repositoryMetadata) throw new QryptError("INVALID_INPUT", "Path is not a Git working tree");
    await mkdir(this.managedRoot, { recursive: true });
    const managedRoot = await realpath(this.managedRoot);
    const worktreePath = path.join(managedRoot, plan.planId.replace(/[^A-Za-z0-9_-]/gu, "_"));
    const hash = planHash(plan);
    if (!await this.options.approval.authorize({ operation: "create-worktree", planId: plan.planId, planHash: hash, repositoryPath: repository, worktreePath })) {
      throw new QryptError("PERMISSION_DENIED", "Human approval was not granted for the migration worktree");
    }
    if (worktreePath === repository || worktreePath.startsWith(repository + path.sep)) throw new QryptError("UNSAFE_PATH", "Managed worktree must be outside the source checkout");
    try { await stat(worktreePath); throw new QryptError("INVALID_INPUT", "Worktree destination already exists", { worktreePath }); }
    catch (error) { if (error instanceof QryptError) throw error; if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    const result = await execa("git", ["-C", repository, "worktree", "add", "--detach", worktreePath, baseRef], {
      timeout: this.timeoutMs, reject: false, shell: false, maxBuffer: 1_000_000,
    });
    if (result.exitCode !== 0) throw new QryptError("IO_ERROR", "Git could not create the isolated worktree", { exitCode: result.exitCode, stderr: result.stderr.slice(0, 4_000) });
    return { worktreePath, repositoryPath: repository, planId: plan.planId, createdAt: new Date().toISOString(), baseRef };
  }

  async status(worktree: ManagedWorktree): Promise<{ clean: boolean; changedPaths: readonly string[] }> {
    const checked = await this.checkedWorktree(worktree);
    const result = await execa("git", ["-C", checked, "status", "--porcelain=v1", "--untracked-files=all"], { timeout: this.timeoutMs, reject: false, shell: false, maxBuffer: 1_000_000 });
    if (result.exitCode !== 0) throw new QryptError("IO_ERROR", "Unable to inspect isolated worktree status", { exitCode: result.exitCode });
    const changedPaths = result.stdout.split(/\r?\n/u).filter(Boolean).map((line) => line.slice(3).trim()).filter(Boolean);
    return { clean: changedPaths.length === 0, changedPaths };
  }

  async remove(worktree: ManagedWorktree, plan: MigrationPlan): Promise<void> {
    if (plan.planId !== worktree.planId) throw new QryptError("INVALID_INPUT", "Worktree plan does not match approved plan");
    const checked = await this.checkedWorktree(worktree);
    if (!await this.options.approval.authorize({
      operation: "remove-worktree", planId: plan.planId, planHash: planHash(plan),
      repositoryPath: worktree.repositoryPath, worktreePath: checked,
    })) throw new QryptError("PERMISSION_DENIED", "Human approval was not granted to remove this worktree");
    const result = await execa("git", ["-C", worktree.repositoryPath, "worktree", "remove", checked], {
      timeout: this.timeoutMs, reject: false, shell: false, maxBuffer: 1_000_000,
    });
    if (result.exitCode !== 0) throw new QryptError("IO_ERROR", "Git could not remove the isolated worktree", { exitCode: result.exitCode, stderr: result.stderr.slice(0, 4_000) });
  }

  private async checkedWorktree(worktree: ManagedWorktree): Promise<string> {
    const managedRoot = await realpath(this.managedRoot);
    const checked = await realpath(worktree.worktreePath);
    const relative = path.relative(managedRoot, checked);
    if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new QryptError("UNSAFE_PATH", "Worktree is outside Qrypt's managed worktree directory");
    return checked;
  }
}

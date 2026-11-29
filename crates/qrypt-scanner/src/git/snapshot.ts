import { spawn } from "node:child_process";
import { realpath } from "node:fs/promises";
import { QryptError } from "@qrypt/core";

export interface GitSnapshot {
  readonly commit?: string;
  readonly changedPaths: readonly { path: string; status: string }[];
  readonly branch?: string;
  readonly diagnostic?: string;
}

async function runGit(cwd: string, args: readonly string[], timeoutMs: number, maximumOutputBytes: number): Promise<string> {
  return await new Promise((resolve, reject) => {
    const child = spawn("git", ["-C", cwd, ...args], { shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const chunks: Buffer[] = [];
    let length = 0;
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      length += chunk.byteLength;
      if (length > maximumOutputBytes) { child.kill("SIGTERM"); return; }
      chunks.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => { stderr = (stderr + chunk.toString("utf8")).slice(-2_000); });
    child.once("error", (error) => { clearTimeout(timer); reject(error); });
    child.once("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) reject(new Error(stderr || "git exited with code " + code));
      else if (length > maximumOutputBytes) reject(new QryptError("LIMIT_EXCEEDED", "Git output exceeded configured size limit"));
      else resolve(Buffer.concat(chunks).toString("utf8"));
    });
  });
}

export async function readGitSnapshot(rootPath: string, options: { readonly timeoutMs?: number; readonly maximumOutputBytes?: number } = {}): Promise<GitSnapshot> {
  const root = await realpath(rootPath);
  try {
    const [commit, branch, status] = await Promise.all([
      runGit(root, ["rev-parse", "--verify", "HEAD"], options.timeoutMs ?? 5_000, 100_000),
      runGit(root, ["branch", "--show-current"], options.timeoutMs ?? 5_000, 100_000),
      runGit(root, ["status", "--porcelain=v1", "-z", "--untracked-files=all"], options.timeoutMs ?? 5_000, options.maximumOutputBytes ?? 2_000_000),
    ]);
    const entries = status.split("\0");
    const changedPaths: Array<{ path: string; status: string }> = [];
    for (let index = 0; index < entries.length; index += 1) {
      const entry = entries[index]!;
      if (!entry) continue;
      const statusCode = entry.slice(0, 2).trim() || "??";
      const filePath = entry.slice(3);
      changedPaths.push({ path: filePath, status: statusCode });
      if (statusCode.includes("R") || statusCode.includes("C")) index += 1;
    }
    const branchName = branch.trim();
    return { commit: commit.trim(), ...(branchName ? { branch: branchName } : {}), changedPaths };
  } catch (error) {
    return { changedPaths: [], diagnostic: "Git metadata is unavailable: " + (error instanceof Error ? error.message : String(error)) };
  }
}

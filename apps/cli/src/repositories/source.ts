import { createHash, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdir, realpath, rm, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { QryptError } from "@qrypt/core";

export interface RepositorySourceMetadata {
  readonly kind: "local" | "github";
  readonly location: string;
  readonly revision?: string;
  readonly ref?: string;
}

export interface ResolvedRepository {
  readonly rootPath: string;
  readonly source: RepositorySourceMetadata;
}

export function qryptHome(): string {
  return path.resolve(process.env.QRYPT_HOME || path.join(os.homedir(), ".qrypt"));
}

function safeSlug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9-]+/gu, "-").replace(/^-+|-+$/gu, "").slice(0, 40) || "repository";
}

function parseGitHubRemote(value: string): { owner: string; repository: string; remote: string; canonicalUrl: string } | undefined {
  const ssh = /^git@github\.com:([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?$/u.exec(value);
  if (ssh) {
    const [, owner, repository] = ssh;
    return { owner: owner!, repository: repository!, remote: value, canonicalUrl: `https://github.com/${owner}/${repository}` };
  }
  if (!/^https?:\/\//iu.test(value)) return undefined;
  let url: URL;
  try { url = new URL(value); } catch (error) { throw new QryptError("INVALID_INPUT", "Repository URL is malformed", {}, { cause: error }); }
  if (url.protocol !== "https:" || !["github.com", "www.github.com"].includes(url.hostname.toLowerCase()) || url.port || url.username || url.password || url.search || url.hash) {
    throw new QryptError("INVALID_INPUT", "Remote scanning accepts HTTPS GitHub repository URLs without embedded credentials, query strings, or fragments");
  }
  const match = /^\/([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/u.exec(url.pathname);
  if (!match) throw new QryptError("INVALID_INPUT", "Use a GitHub repository URL such as https://github.com/owner/repository");
  const [, owner, repository] = match;
  return { owner: owner!, repository: repository!, remote: `https://github.com/${owner}/${repository}.git`, canonicalUrl: `https://github.com/${owner}/${repository}` };
}

export function runGitCommand(args: readonly string[], options: { readonly timeoutMs?: number; readonly interactive?: boolean } = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    const interactive = options.interactive === true && Boolean(process.stdin.isTTY);
    const child = spawn("git", [...args], {
      shell: false,
      windowsHide: true,
      stdio: [interactive ? "inherit" : "ignore", "pipe", interactive ? "inherit" : "pipe"],
      env: { ...process.env, GIT_TERMINAL_PROMPT: interactive ? process.env.GIT_TERMINAL_PROMPT ?? "1" : "0" },
    });
    let stdout = "";
    let stderr = "";
    let outputBytes = 0;
    let finished = false;
    const timer = setTimeout(() => {
      child.kill();
      finish(new QryptError("PROVIDER_UNAVAILABLE", "Git operation timed out"));
    }, options.timeoutMs ?? 60_000);
    const finish = (error?: Error, result?: string): void => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(result ?? "");
    };
    child.stdout?.on("data", (chunk: Buffer) => {
      outputBytes += chunk.byteLength;
      if (outputBytes > 64_000) { child.kill(); finish(new QryptError("LIMIT_EXCEEDED", "Git returned too much output")); return; }
      stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (interactive) return;
      outputBytes += chunk.byteLength;
      if (outputBytes > 64_000) { child.kill(); finish(new QryptError("LIMIT_EXCEEDED", "Git returned too much output")); return; }
      stderr += chunk.toString("utf8");
    });
    child.once("error", (error) => finish(new QryptError("IO_ERROR", "Git is required to scan GitHub repositories", {}, { cause: error })));
    child.once("close", (code) => {
      if (finished) return;
      if (code !== 0) finish(new QryptError("IO_ERROR", `Git exited with code ${code ?? "unknown"}${stderr.trim() ? `: ${stderr.trim().slice(-4_000)}` : ". Check your GitHub permissions and Git credentials."}`, { exitCode: code }));
      else finish(undefined, stdout.trim());
    });
  });
}

function validateBranchName(value: string): string {
  if (!/^[A-Za-z0-9._/-]{1,200}$/u.test(value) || value.startsWith("-") || value.includes("..") || value.includes("//") || value.endsWith("/") || value.endsWith(".") || value.includes("@{")) {
    throw new QryptError("INVALID_INPUT", "Git ref contains unsupported characters");
  }
  return value;
}

export async function resolveRepositoryInput(input: string, options: { readonly ref?: string; readonly onProgress?: (message: string) => void } = {}): Promise<ResolvedRepository> {
  const remote = parseGitHubRemote(input);
  if (!remote) {
    if (options.ref) throw new QryptError("INVALID_INPUT", "--ref can only be used with a GitHub URL");
    const rootPath = await realpath(path.resolve(input));
    if (!(await stat(rootPath)).isDirectory()) throw new QryptError("INVALID_INPUT", "Repository path must be a directory", { input });
    let revision: string | undefined;
    try { revision = await runGitCommand(["-C", rootPath, "rev-parse", "--verify", "HEAD"], { timeoutMs: 10_000 }); } catch { /* A local folder need not be a Git checkout. */ }
    return { rootPath, source: { kind: "local", location: rootPath, ...(revision ? { revision } : {}) } };
  }

  const branch = options.ref ? validateBranchName(options.ref) : undefined;
  const checkoutRoot = path.join(qryptHome(), "checkouts");
  await mkdir(checkoutRoot, { recursive: true, mode: 0o700 });
  const repositorySlug = `${safeSlug(remote.owner)}-${safeSlug(remote.repository)}`;
  const key = createHash("sha256").update(`${remote.canonicalUrl}:${randomUUID()}`).digest("hex").slice(0, 12);
  const checkoutPath = path.join(checkoutRoot, `${repositorySlug}-${key}`);
  const relative = path.relative(checkoutRoot, checkoutPath);
  if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new QryptError("UNSAFE_PATH", "Generated checkout path escaped Qrypt's repository cache");
  const args = ["clone", "--depth", "1", "--no-tags", "--single-branch", "--quiet", ...(branch ? ["--branch", branch] : []), "--", remote.remote, checkoutPath];
  options.onProgress?.(`Cloning ${remote.canonicalUrl}${branch ? ` (${branch})` : " default branch"} into ${checkoutPath}`);
  try {
    await runGitCommand(args, { timeoutMs: 900_000, interactive: true });
    const rootPath = await realpath(checkoutPath);
    const revision = await runGitCommand(["-C", rootPath, "rev-parse", "--verify", "HEAD"], { timeoutMs: 10_000 });
    return { rootPath, source: { kind: "github", location: remote.canonicalUrl, revision, ...(branch ? { ref: branch } : {}) } };
  } catch (error) {
    await rm(checkoutPath, { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }
}

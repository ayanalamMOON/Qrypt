import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import ignore, { type Ignore } from "ignore";
import { toPosixPath } from "@qrypt/core";

interface IgnoreRule {
  readonly base: string;
  readonly matcher: Ignore;
}

const DEFAULT_EXCLUDES = [
  "node_modules/**", ".git/**", ".hg/**", ".svn/**", "dist/**", "build/**", "target/**",
  ".next/**", "coverage/**", ".venv/**", "venv/**", "vendor/**", ".qrypt/**",
  ".env", ".env.*", "**/*.pem", "**/*.p12", "**/*.pfx", "**/*.key", "**/id_rsa*",
];

export class ExclusionMatcher {
  private readonly rules: IgnoreRule[] = [];
  private constructor(private readonly root: string) {}

  static async create(root: string, patterns: readonly string[]): Promise<ExclusionMatcher> {
    const instance = new ExclusionMatcher(root);
    instance.rules.push({ base: root, matcher: ignore().add([...DEFAULT_EXCLUDES, ...patterns]) });
    await instance.loadGitIgnore(root);
    return instance;
  }

  private async loadGitIgnore(directory: string): Promise<void> {
    const filePath = path.join(directory, ".gitignore");
    try {
      const metadata = await stat(filePath);
      if (!metadata.isFile() || metadata.size > 1_000_000) return;
      const rules = (await readFile(filePath, "utf8")).split(/\r?\n/u).filter((line) => line.trim().length > 0);
      this.rules.push({ base: directory, matcher: ignore().add(rules) });
    } catch { /* A missing or unreadable ignore file does not make the scan fail. */ }
  }

  async descend(directory: string): Promise<void> { await this.loadGitIgnore(directory); }

  ignores(candidate: string, isDirectory: boolean): boolean {
    for (const rule of this.rules) {
      const relative = toPosixPath(path.relative(rule.base, candidate));
      if (!relative || relative === ".." || relative.startsWith("../")) continue;
      if (rule.matcher.ignores(isDirectory ? relative + "/" : relative)) return true;
    }
    return false;
  }
}

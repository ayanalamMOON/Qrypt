import { access, readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { parseDocument } from "yaml";
import { QryptConfigSchema, type QryptConfig } from "@qrypt/core";
import type { SourceLanguage } from "@qrypt/parsers";

const CONFIG_LIMIT_BYTES = 256_000;
const CANDIDATE_NAMES = ["qrypt.config.yaml", "qrypt.config.yml", ".qrypt/config.yaml"] as const;

export interface LoadedConfig {
  readonly config: QryptConfig;
  readonly filePath?: string;
}

export function definedGrammarPaths(grammars: QryptConfig["grammars"]): Partial<Record<SourceLanguage, string>> {
  return Object.fromEntries(Object.entries(grammars).filter((entry): entry is [SourceLanguage, string] => typeof entry[1] === "string"));
}

async function fileExists(filePath: string): Promise<boolean> {
  try { await access(filePath); return true; } catch { return false; }
}

export async function findConfigPath(rootPath: string, explicitPath?: string, options: { readonly includeProjectConfig?: boolean } = {}): Promise<string | undefined> {
  const configured = explicitPath ?? process.env.QRYPT_CONFIG;
  if (configured) return path.resolve(configured);
  if (options.includeProjectConfig !== false) {
    for (const name of CANDIDATE_NAMES) {
      const candidate = path.join(rootPath, name);
      if (await fileExists(candidate)) return candidate;
    }
  }
  const userConfig = path.join(os.homedir(), ".config", "qrypt", "config.yaml");
  if (await fileExists(userConfig)) return userConfig;
  return undefined;
}

export async function loadConfig(rootPath: string, explicitPath?: string, options: { readonly includeProjectConfig?: boolean } = {}): Promise<LoadedConfig> {
  const filePath = await findConfigPath(rootPath, explicitPath, options);
  if (!filePath) return { config: QryptConfigSchema.parse({}) };
  const file = await readFile(filePath);
  if (file.byteLength > CONFIG_LIMIT_BYTES) throw new Error(`Configuration file exceeds ${CONFIG_LIMIT_BYTES} bytes: ${filePath}`);
  const source = new TextDecoder("utf-8", { fatal: true }).decode(file);
  const document = parseDocument(source, { version: "1.2", schema: "core", uniqueKeys: true, prettyErrors: false });
  if (document.errors.length > 0) throw new Error(`Invalid Qrypt configuration at ${filePath}: ${document.errors.map((error) => error.message).join("; ")}`);
  const value: unknown = document.toJS({ maxAliasCount: 0 });
  const parsed = QryptConfigSchema.parse(value);
  const config = QryptConfigSchema.parse({
    ...parsed,
    grammars: Object.fromEntries(Object.entries(definedGrammarPaths(parsed.grammars)).map(([language, grammarPath]) => [language, path.resolve(path.dirname(filePath), grammarPath)])),
  });
  return { config, filePath };
}

export function defaultConfigTemplate(): string {
  return [
    "workspaceRoots: []",
    "inferenceProvider: ollama",
    "inferenceBaseUrl: http://127.0.0.1:11434",
    "inferenceModel: qwen3.5:4b",
    "allowNetwork: false",
    "telemetryEnabled: false",
    "maxFileSizeBytes: 2000000",
    "maxTotalScanBytes: 256000000",
    "maxFiles: 50000",
    "maxDepth: 64",
    "excludePatterns:",
    "  - node_modules/**",
    "  - .git/**",
    "  - dist/**",
    "  - build/**",
    "  - .qrypt/**",
    "grammars: {}",
    "",
  ].join("\n");
}

import { createHash, randomUUID } from "node:crypto";
import { realpath } from "node:fs/promises";
import path from "node:path";
import { QryptError } from "./errors.js";

export function createId(prefix: string): string {
  if (!/^[a-z][a-z0-9-]{0,31}$/i.test(prefix)) throw new QryptError("INVALID_INPUT", "Invalid identifier prefix");
  return `${prefix}_${randomUUID()}`;
}

export function stableId(prefix: string, value: string | Uint8Array): string {
  if (!/^[a-z][a-z0-9-]{0,31}$/i.test(prefix)) throw new QryptError("INVALID_INPUT", "Invalid identifier prefix");
  return prefix + "_" + sha256(value).slice(0, 32);
}

export function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export async function stableRepositoryId(rootPath: string): Promise<string> {
  const resolved = await realpath(path.resolve(rootPath));
  return `repo_${sha256(process.platform === "win32" ? resolved.toLowerCase() : resolved).slice(0, 24)}`;
}

export function toPosixPath(value: string): string {
  return value.split(path.sep).join("/");
}

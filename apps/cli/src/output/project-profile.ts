import { lstat, readFile } from "node:fs/promises";
import path from "node:path";

const MAX_METADATA_BYTES = 256_000;
const README_FILES = ["README.md", "README", "README.rst", "README.txt"] as const;

async function readProjectText(rootPath: string, fileName: string): Promise<string | undefined> {
  const filePath = path.join(rootPath, fileName);
  try {
    const metadata = await lstat(filePath);
    if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size > MAX_METADATA_BYTES) return undefined;
    return new TextDecoder("utf-8", { fatal: false }).decode(await readFile(filePath));
  } catch {
    return undefined;
  }
}

function normalizeDescription(value: string): string | undefined {
  const description = value
    .replace(/<!--([\s\S]*?)-->/gu, " ")
    .replace(/!\[[^\]]*\]\([^)]*\)/gu, " ")
    .replace(/\[([^\]]+)\]\([^)]*\)/gu, "$1")
    .replace(/`([^`]+)`/gu, "$1")
    .replace(/<[^>]+>/gu, " ")
    .replace(/[*_~>#]/gu, "")
    .replace(/\s+/gu, " ")
    .trim();
  if (description.length < 8) return undefined;
  return description.slice(0, 900);
}

function packageDescription(source: string | undefined): string | undefined {
  if (!source) return undefined;
  try {
    const parsed: unknown = JSON.parse(source);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
    const description = (parsed as Record<string, unknown>).description;
    return typeof description === "string" ? normalizeDescription(description) : undefined;
  } catch {
    return undefined;
  }
}

function tomlDescription(source: string | undefined, acceptedSections: readonly string[]): string | undefined {
  if (!source) return undefined;
  let section = "";
  for (const line of source.split(/\r?\n/u)) {
    const header = line.match(/^\s*\[([^\]]+)\]\s*(?:#.*)?$/u);
    if (header) {
      section = header[1]!.trim();
      continue;
    }
    if (!acceptedSections.includes(section)) continue;
    const match = line.match(/^\s*description\s*=\s*(["'])(.*?)\1\s*(?:#.*)?$/u);
    if (match) return normalizeDescription(match[2]!);
  }
  return undefined;
}

function readmeDescription(source: string | undefined): string | undefined {
  if (!source) return undefined;
  const lines = source.replace(/^\uFEFF/u, "").split(/\r?\n/u);
  let insideCodeFence = false;
  const paragraph: string[] = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (/^(?:```|~~~)/u.test(line)) {
      insideCodeFence = !insideCodeFence;
      continue;
    }
    if (insideCodeFence) continue;
    if (!line) {
      if (paragraph.length) break;
      continue;
    }
    if (/^<!--/u.test(line) || /^!\[[^\]]*\]\(/u.test(line) || /shields\.io|badge/iu.test(line) || /^\s{4}\S/u.test(rawLine)) continue;
    if (/^#{1,6}\s/u.test(line)) {
      if (paragraph.length) break;
      continue;
    }
    if (/^(?:[-*+]\s|\d+[.)]\s|<picture\b|<img\b|<div\b)/iu.test(line)) continue;
    paragraph.push(line);
    if (paragraph.join(" ").length >= 1_200) break;
  }
  return normalizeDescription(paragraph.join(" "));
}

/** Reads only bounded, root-level project metadata files; never follows metadata symlinks. */
export async function readProjectDescription(rootPath: string): Promise<string | undefined> {
  const packageJson = packageDescription(await readProjectText(rootPath, "package.json"));
  if (packageJson) return packageJson;

  const pyproject = tomlDescription(await readProjectText(rootPath, "pyproject.toml"), ["project", "tool.poetry"]);
  if (pyproject) return pyproject;

  const cargo = tomlDescription(await readProjectText(rootPath, "Cargo.toml"), ["package"]);
  if (cargo) return cargo;

  for (const fileName of README_FILES) {
    const readme = readmeDescription(await readProjectText(rootPath, fileName));
    if (readme) return readme;
  }
  return undefined;
}

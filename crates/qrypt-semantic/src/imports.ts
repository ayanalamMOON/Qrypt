import type { SourceLanguage } from "@qrypt/parsers";

export interface ImportReference {
  readonly sourcePath: string;
  readonly modulePath: string;
  readonly line: number;
}

export function extractImports(source: string, filePath: string, language: SourceLanguage): ImportReference[] {
  const imports: ImportReference[] = [];
  const patterns: readonly RegExp[] = language === "go"
    ? [/^\s*import\s+(?:\w+\s+)?"([^"]+)"/gmu, /^\s*"([^"]+)"\s*$/gmu]
    : language === "rust"
      ? [/^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([a-zA-Z_][\w:]*)/gmu, /^\s*extern\s+crate\s+([a-zA-Z_][\w]*)/gmu]
      : language === "typescript" || language === "tsx" || language === "javascript"
        ? [/^\s*import\s+(?:[^;]*?\s+from\s+)?["']([^"']+)["']/gmu, /^\s*(?:const|let)\s+\w+\s*=\s*require\(["']([^"']+)["']\)/gmu]
        : [/^\s*from\s+([a-zA-Z_][\w.]*)\s+import\s+/gmu, /^\s*import\s+([a-zA-Z_][\w.]*)/gmu];
  for (const pattern of patterns) {
    for (const match of source.matchAll(new RegExp(pattern.source, pattern.flags))) {
      const modulePath = match[1];
      if (modulePath) imports.push({ sourcePath: filePath, modulePath, line: source.slice(0, match.index ?? 0).split("\n").length });
    }
  }
  const seen = new Set<string>();
  return imports.filter((item) => {
    const key = item.modulePath + ":" + item.line;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).sort((a, b) => a.line - b.line || a.modulePath.localeCompare(b.modulePath));
}

export interface DependencyReference {
  readonly name: string;
  readonly version?: string;
  readonly manifestPath: string;
  readonly kind: "direct" | "indirect" | "unknown";
}

export function parseDependencyManifest(filePath: string, source: string): DependencyReference[] {
  const basename = filePath.split(/[\\/]/u).pop()?.toLowerCase() ?? "";
  const dependencies: DependencyReference[] = [];
  if (basename === "go.mod") {
    const lines = source.split(/\r?\n/u);
    let indirect = false;
    for (const line of lines) {
      if (/^\s*require\s*\(/u.test(line)) { indirect = false; continue; }
      if (/^\s*\)/u.test(line)) { indirect = false; continue; }
      const match = line.match(/^\s*([^\s]+)\s+(v\S+)(?:\s+\/\/\s*indirect)?/u);
      if (match?.[1] && match[2]) dependencies.push({ name: match[1], version: match[2], manifestPath: filePath, kind: /\/\/\s*indirect\b/u.test(line) ? "indirect" : "direct" });
      if (/^\s*require\s+[^\s]+\s+v\S+/u.test(line)) {
        const inline = line.match(/^\s*require\s+([^\s]+)\s+(v\S+)/u);
        if (inline?.[1] && inline[2]) dependencies.push({ name: inline[1], version: inline[2], manifestPath: filePath, kind: "direct" });
      }
      if (indirect) continue;
    }
  } else if (basename === "cargo.toml") {
    let section = "";
    for (const line of source.split(/\r?\n/u)) {
      const header = line.match(/^\s*\[([^\]]+)\]\s*$/u);
      if (header?.[1]) { section = header[1]; continue; }
      if (!/^(?:dependencies|dev-dependencies|build-dependencies)(?:\.|$)/u.test(section)) continue;
      const entry = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*(.+?)\s*(?:#.*)?$/u);
      if (!entry?.[1] || !entry[2]) continue;
      const version = entry[2].match(/^"([^"]+)"/u)?.[1] ?? entry[2].match(/version\s*=\s*"([^"]+)"/u)?.[1];
      dependencies.push({ name: entry[1], ...(version ? { version } : {}), manifestPath: filePath, kind: "direct" });
    }
  } else if (basename === "package.json") {
    try {
      const manifest = JSON.parse(source) as Record<string, unknown>;
      for (const key of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        const values = manifest[key];
        if (!values || typeof values !== "object" || Array.isArray(values)) continue;
        for (const [name, version] of Object.entries(values)) if (typeof version === "string") dependencies.push({ name, version, manifestPath: filePath, kind: "direct" });
      }
    } catch { return []; }
  } else if (basename === "requirements.txt") {
    for (const line of source.split(/\r?\n/u)) {
      const match = line.match(/^\s*([A-Za-z0-9_.-]+)(?:\s*==\s*([^;\s]+))?/u);
      if (match?.[1]) dependencies.push({ name: match[1], ...(match[2] ? { version: match[2] } : {}), manifestPath: filePath, kind: match[2] ? "direct" : "unknown" });
    }
  }
  return dependencies.sort((a, b) => a.name.localeCompare(b.name));
}

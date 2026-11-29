import type { DependencyReference, ImportReference } from "./imports.js";

export interface ResolvedImport {
  readonly importedModule: string;
  readonly dependencyName?: string;
  readonly version?: string;
  readonly resolution: "manifest-prefix-match" | "unresolved";
  readonly confidence: number;
}

function normalizeDependency(value: string): string {
  return value.replace(/\\/gu, "/").replace(/\.git$/u, "").replace(/\/$/u, "").toLowerCase();
}

export function resolveImports(imports: readonly ImportReference[], dependencies: readonly DependencyReference[]): ResolvedImport[] {
  return imports.map((item) => {
    const imported = normalizeDependency(item.modulePath);
    const matches = dependencies.filter((dependency) => {
      const name = normalizeDependency(dependency.name);
      return imported === name || imported.startsWith(name + "/") || name.endsWith("/" + imported.split("/")[0]);
    }).sort((a, b) => b.name.length - a.name.length);
    const match = matches[0];
    return match
      ? { importedModule: item.modulePath, dependencyName: match.name, ...(match.version ? { version: match.version } : {}), resolution: "manifest-prefix-match", confidence: 0.7 }
      : { importedModule: item.modulePath, resolution: "unresolved", confidence: 0.25 };
  });
}

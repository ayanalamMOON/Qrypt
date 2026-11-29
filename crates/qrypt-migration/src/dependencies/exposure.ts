import type { Finding } from "@qrypt/core";

export interface DependencyExposure {
  readonly dependencyName: string;
  readonly dependencyVersion?: string;
  readonly manifestPath: string;
  readonly candidateFindingIds: readonly string[];
  readonly importedModules: readonly string[];
  readonly resolution: "same-file-import-candidate" | "manifest-only";
  readonly confidence: number;
}

export function mapDependencyExposure(input: {
  readonly dependencies: readonly { name: string; version?: string; manifestPath: string }[];
  readonly imports: readonly { modulePath: string; sourcePath?: string; dependencyName?: string; resolution: string; confidence: number }[];
  readonly findings: readonly Finding[];
}): DependencyExposure[] {
  return input.dependencies.map((dependency) => {
    const matches = input.imports.filter((item) => item.dependencyName === dependency.name);
    const importPaths = new Set(matches.flatMap((item) => item.sourcePath ? [item.sourcePath] : []));
    const candidates = input.findings.filter((finding) => finding.evidence.some((evidence) => importPaths.has(evidence.filePath)));
    return {
      dependencyName: dependency.name,
      ...(dependency.version ? { dependencyVersion: dependency.version } : {}),
      manifestPath: dependency.manifestPath,
      candidateFindingIds: candidates.map((finding) => finding.findingId),
      importedModules: [...new Set(matches.map((item) => item.modulePath))].sort(),
      resolution: matches.length ? "same-file-import-candidate" as const : "manifest-only" as const,
      confidence: matches.length ? Math.min(0.5, ...matches.map((item) => item.confidence * 0.5)) : 0.25,
    };
  }).sort((a, b) => a.dependencyName.localeCompare(b.dependencyName));
}

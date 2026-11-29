import type { ScanResult } from "@qrypt/core";

export interface RepositoryIndexSummary {
  readonly repositoryId: string;
  readonly fileCount: number;
  readonly languageCounts: Readonly<Record<string, number>>;
  readonly findingCountsByFile: Readonly<Record<string, number>>;
}

export function summarizeScanIndex(scan: ScanResult): RepositoryIndexSummary {
  const findingCountsByFile: Record<string, number> = {};
  for (const finding of [...scan.findings, ...scan.securityFindings]) {
    const filePath = ("filePath" in finding ? finding.filePath : undefined) ?? finding.evidence[0]?.filePath;
    if (filePath) findingCountsByFile[filePath] = (findingCountsByFile[filePath] ?? 0) + 1;
  }
  return {
    repositoryId: scan.repositoryId,
    fileCount: scan.filesAnalyzed,
    languageCounts: Object.freeze({ ...scan.languages }),
    findingCountsByFile: Object.freeze(findingCountsByFile),
  };
}

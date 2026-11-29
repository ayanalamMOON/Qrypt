import type { Finding } from "@qrypt/core";
import type { MigrationMapping } from "@qrypt/standards";
import { mappingsFor } from "@qrypt/standards";

export interface MigrationImpact {
  readonly findingId: string;
  readonly algorithmId: string;
  readonly role: string;
  readonly targetOptions: readonly MigrationMapping[];
  readonly evidenceCount: number;
  readonly requiresUseCaseReview: boolean;
}

export function assessMigrationImpact(findings: readonly Finding[]): MigrationImpact[] {
  return findings.map((finding) => ({
    findingId: finding.findingId,
    algorithmId: finding.algorithmId,
    role: finding.cryptographicRole,
    targetOptions: mappingsFor(finding.algorithmId, finding.cryptographicRole),
    evidenceCount: finding.evidence.length,
    requiresUseCaseReview: finding.cryptographicRole === "unknown" || finding.evidence.length === 0,
  })).sort((a, b) => a.algorithmId.localeCompare(b.algorithmId) || a.findingId.localeCompare(b.findingId));
}

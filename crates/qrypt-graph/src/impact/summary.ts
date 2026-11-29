import type { CryptoGraph } from "../nodes/model.js";
import { prioritizeFindings, type ImpactPath } from "../traversal/impact.js";

export interface ImpactSummary {
  readonly findingCount: number;
  readonly highOrCriticalCount: number;
  readonly quantumVulnerableCount: number;
  readonly unlinkedFindingCount: number;
  readonly prioritized: readonly ImpactPath[];
  readonly scoreMeaning: "triage-priority-only";
}

export function summarizeImpact(graph: CryptoGraph): ImpactSummary {
  const prioritized = prioritizeFindings(graph);
  return {
    findingCount: prioritized.length,
    highOrCriticalCount: prioritized.filter((item) => item.severity === "high" || item.severity === "critical").length,
    quantumVulnerableCount: graph.filterNodes((_, attributes) => attributes.kind === "crypto-asset" && attributes.attributes?.quantumReadiness === "quantum-vulnerable").length,
    unlinkedFindingCount: prioritized.filter((item) => !Number.isFinite(item.distance) || item.distance > 4).length,
    prioritized,
    scoreMeaning: "triage-priority-only",
  };
}

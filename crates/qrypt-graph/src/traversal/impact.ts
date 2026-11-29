import type { CryptoGraph } from "../nodes/model.js";

export interface ImpactPath {
  readonly findingId: string;
  readonly algorithmId: string;
  readonly severity: string;
  readonly confidence: number;
  readonly filePath?: string;
  readonly line?: number;
  readonly distance: number;
  readonly score: number;
}

const severityWeight: Record<string, number> = { critical: 1, high: 0.8, medium: 0.55, low: 0.3, informational: 0.1 };

/** Produces a triage priority only; the score is not a cryptographic security rating. */
export function prioritizeFindings(graph: CryptoGraph, maxDistance = 4): ImpactPath[] {
  const results: ImpactPath[] = [];
  for (const findingNode of graph.filterNodes((id, attrs) => attrs.kind === "finding" && !!attrs.findingId)) {
    const finding = graph.getNodeAttributes(findingNode);
    const evidenceEdge = graph.inEdges(findingNode).map((edge) => ({ edge, source: graph.source(edge), attrs: graph.getEdgeAttributes(edge) }))
      .find((item) => graph.getNodeAttribute(item.source, "kind") === "file");
    let distance = Number.POSITIVE_INFINITY;
    if (evidenceEdge) {
      const queue: Array<{ node: string; depth: number }> = [{ node: evidenceEdge.source, depth: 0 }];
      const visited = new Set<string>([evidenceEdge.source]);
      while (queue.length) {
        const current = queue.shift()!;
        if (current.node === findingNode) { distance = current.depth; break; }
        if (current.depth >= maxDistance) continue;
        for (const next of graph.outNeighbors(current.node)) if (!visited.has(next)) { visited.add(next); queue.push({ node: next, depth: current.depth + 1 }); }
      }
    }
    const confidence = finding.confidence ?? 0.5;
    const severity = finding.severity ?? "informational";
    const reachabilityFactor = Number.isFinite(distance) ? 1 / (1 + Math.max(0, distance - 1) * 0.15) : 0.5;
    results.push({
      findingId: finding.findingId!,
      algorithmId: finding.algorithmId ?? "unknown",
      severity,
      confidence,
      ...(finding.filePath ? { filePath: finding.filePath } : evidenceEdge?.attrs.evidencePath ? { filePath: evidenceEdge.attrs.evidencePath } : {}),
      ...(evidenceEdge?.attrs.line !== undefined ? { line: evidenceEdge.attrs.line } : {}),
      distance: Number.isFinite(distance) ? distance : maxDistance + 1,
      score: Number((severityWeight[severity] ?? 0.1) * confidence * reachabilityFactor),
    });
  }
  return results.sort((a, b) => b.score - a.score || a.findingId.localeCompare(b.findingId));
}

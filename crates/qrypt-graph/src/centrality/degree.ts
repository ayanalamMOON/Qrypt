import type { CryptoGraph } from "../nodes/model.js";

export interface NodeCentrality {
  readonly nodeId: string;
  readonly kind: string;
  readonly inDegree: number;
  readonly outDegree: number;
  readonly degreeCentrality: number;
}

export function degreeCentrality(graph: CryptoGraph): NodeCentrality[] {
  const denominator = Math.max(1, graph.order - 1);
  return graph.nodes().map((nodeId) => {
    const inDegree = graph.inDegree(nodeId);
    const outDegree = graph.outDegree(nodeId);
    return {
      nodeId,
      kind: graph.getNodeAttribute(nodeId, "kind"),
      inDegree,
      outDegree,
      degreeCentrality: Math.min(1, (inDegree + outDegree) / (2 * denominator)),
    };
  }).sort((a, b) => b.degreeCentrality - a.degreeCentrality || a.nodeId.localeCompare(b.nodeId));
}

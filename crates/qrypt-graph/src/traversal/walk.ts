import type { CryptoGraph, GraphRelation } from "../nodes/model.js";

export interface WalkItem { readonly nodeId: string; readonly depth: number; readonly viaRelation?: GraphRelation; }

export function walkGraph(graph: CryptoGraph, startNode: string, options: {
  readonly direction?: "out" | "in" | "both";
  readonly maxDepth?: number;
  readonly relations?: readonly GraphRelation[];
  readonly maxNodes?: number;
} = {}): WalkItem[] {
  if (!graph.hasNode(startNode)) return [];
  const direction = options.direction ?? "out";
  const maxDepth = Math.max(0, Math.min(options.maxDepth ?? 8, 32));
  const maxNodes = Math.max(1, Math.min(options.maxNodes ?? 10_000, 100_000));
  const allowed = options.relations ? new Set(options.relations) : undefined;
  const visited = new Set([startNode]);
  const queue: Array<{ nodeId: string; depth: number; viaRelation?: GraphRelation }> = [{ nodeId: startNode, depth: 0 }];
  const result: WalkItem[] = [];
  while (queue.length && result.length < maxNodes) {
    const current = queue.shift()!;
    result.push(current);
    if (current.depth >= maxDepth) continue;
    const edges = [
      ...(direction === "out" || direction === "both" ? graph.outEdges(current.nodeId) : []),
      ...(direction === "in" || direction === "both" ? graph.inEdges(current.nodeId) : []),
    ].sort();
    for (const edge of edges) {
      const attributes = graph.getEdgeAttributes(edge);
      if (allowed && !allowed.has(attributes.relation)) continue;
      const next = graph.source(edge) === current.nodeId ? graph.target(edge) : graph.source(edge);
      if (visited.has(next)) continue;
      visited.add(next);
      queue.push({ nodeId: next, depth: current.depth + 1, viaRelation: attributes.relation });
    }
  }
  return result;
}

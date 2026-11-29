import { MultiDirectedGraph } from "graphology";
import type { CryptoGraph, GraphSnapshot, QryptGraphEdge, QryptGraphNode } from "../nodes/model.js";

export function serializeCryptoGraph(graph: CryptoGraph, pretty = true): string {
  const snapshot: GraphSnapshot = {
    schemaVersion: 1,
    repositoryId: graph.getAttribute("repositoryId"),
    nodes: graph.nodes().sort().map((id) => ({ id, attributes: structuredClone(graph.getNodeAttributes(id)) })),
    edges: graph.edges().sort().map((id) => ({ id, source: graph.source(id), target: graph.target(id), attributes: structuredClone(graph.getEdgeAttributes(id)) })),
  };
  return JSON.stringify(snapshot, null, pretty ? 2 : undefined) + "\n";
}

export function deserializeCryptoGraph(serialized: string, maximumBytes = 50_000_000): CryptoGraph {
  if (Buffer.byteLength(serialized, "utf8") > maximumBytes) throw new Error("Serialized graph exceeds configured size limit");
  const value = JSON.parse(serialized) as Partial<GraphSnapshot>;
  if (value.schemaVersion !== 1 || typeof value.repositoryId !== "string" || !Array.isArray(value.nodes) || !Array.isArray(value.edges)) throw new Error("Unsupported or malformed Qrypt graph snapshot");
  if (value.nodes.length > 2_000_000 || value.edges.length > 10_000_000) throw new Error("Graph exceeds supported node or edge count");
  const graph: CryptoGraph = new MultiDirectedGraph({ allowSelfLoops: true });
  graph.setAttribute("schemaVersion", 1);
  graph.setAttribute("repositoryId", value.repositoryId);
  const nodeIds = new Set<string>();
  for (const item of value.nodes) {
    if (!item || typeof item.id !== "string" || !item.attributes || typeof item.attributes.kind !== "string" || typeof item.attributes.label !== "string") throw new Error("Malformed graph node");
    if (nodeIds.has(item.id)) throw new Error("Duplicate graph node id");
    nodeIds.add(item.id);
    graph.addNode(item.id, structuredClone(item.attributes) as QryptGraphNode);
  }
  const edgeIds = new Set<string>();
  for (const item of value.edges) {
    if (!item || typeof item.id !== "string" || !nodeIds.has(item.source) || !nodeIds.has(item.target) || !item.attributes || typeof item.attributes.relation !== "string") throw new Error("Malformed graph edge");
    if (edgeIds.has(item.id)) throw new Error("Duplicate graph edge id");
    edgeIds.add(item.id);
    graph.addDirectedEdgeWithKey(item.id, item.source, item.target, structuredClone(item.attributes) as QryptGraphEdge);
  }
  return graph;
}

import { MultiDirectedGraph } from "graphology";
import { stableId } from "@qrypt/core";
import type { Finding, SecurityFinding } from "@qrypt/core";
import type { DependencyReference } from "@qrypt/semantic";
import type { CallEdge } from "@qrypt/semantic";
import type { CryptoGraph, GraphSnapshot, QryptGraphEdge, QryptGraphNode } from "./model.js";

export interface GraphInput {
  readonly repositoryId: string;
  readonly rootPath: string;
  readonly findings: readonly Finding[];
  readonly securityFindings?: readonly SecurityFinding[];
  readonly dependencies?: readonly DependencyReference[];
  readonly symbols?: readonly { name: string; filePath: string; lineStart: number; lineEnd: number }[];
  readonly callEdges?: readonly CallEdge[];
}

export function nodeId(kind: string, value: string): string { return stableId(kind, value); }

function addEdge(graph: CryptoGraph, source: string, target: string, relation: QryptGraphEdge["relation"], attrs: Partial<QryptGraphEdge> = {}): void {
  if (!graph.hasNode(source) || !graph.hasNode(target)) return;
  const id = nodeId("edge", [source, target, relation, attrs.evidencePath ?? "", attrs.line ?? ""].join("|"));
  if (!graph.hasEdge(id)) graph.addDirectedEdgeWithKey(id, source, target, { relation, ...attrs });
}

export function buildCryptoGraph(input: GraphInput): CryptoGraph {
  const graph: CryptoGraph = new MultiDirectedGraph({ allowSelfLoops: true });
  graph.setAttribute("schemaVersion", 1);
  graph.setAttribute("repositoryId", input.repositoryId);
  const repositoryNode = nodeId("repo", input.repositoryId);
  graph.addNode(repositoryNode, { kind: "repository", label: input.rootPath });
  const fileNodes = new Map<string, string>();
  const ensureFile = (filePath: string): string => {
    let id = fileNodes.get(filePath);
    if (id) return id;
    id = nodeId("file", input.repositoryId + ":" + filePath);
    graph.addNode(id, { kind: "file", label: filePath, filePath });
    fileNodes.set(filePath, id);
    addEdge(graph, repositoryNode, id, "contains");
    return id;
  };

  for (const dependency of input.dependencies ?? []) {
    const dependencyId = nodeId("dependency", input.repositoryId + ":" + dependency.name + ":" + (dependency.version ?? ""));
    if (!graph.hasNode(dependencyId)) graph.addNode(dependencyId, { kind: "dependency", label: dependency.name, attributes: { version: dependency.version ?? null, kind: dependency.kind } });
    const manifestNode = ensureFile(dependency.manifestPath);
    addEdge(graph, manifestNode, dependencyId, "depends-on");
  }

  const assetNodes = new Map<string, string>();
  const standardNodes = new Map<string, string>();
  for (const finding of input.findings) {
    const assetKey = finding.algorithmId + ":" + finding.cryptographicRole;
    let assetId = assetNodes.get(assetKey);
    if (!assetId) {
      assetId = nodeId("asset", input.repositoryId + ":" + assetKey);
      graph.addNode(assetId, { kind: "crypto-asset", label: finding.algorithmId, algorithmId: finding.algorithmId, attributes: { role: finding.cryptographicRole, quantumReadiness: finding.quantumReadiness } });
      assetNodes.set(assetKey, assetId);
    }
    const findingNode = nodeId("finding", finding.findingId);
    graph.addNode(findingNode, { kind: "finding", label: finding.title ?? finding.algorithmId + " finding", findingId: finding.findingId, algorithmId: finding.algorithmId, confidence: finding.confidence, severity: finding.severity });
    addEdge(graph, findingNode, assetId, "implements");
    for (const evidence of finding.evidence) {
      const fileId = ensureFile(evidence.filePath);
      addEdge(graph, fileId, findingNode, "evidence-for", { evidencePath: evidence.filePath, line: evidence.lineStart, confidence: finding.confidence });
    }
    for (const reference of finding.standardsReferences) {
      let standardId = standardNodes.get(reference);
      if (!standardId) {
        standardId = nodeId("standard", reference);
        graph.addNode(standardId, { kind: "standard", label: reference });
        standardNodes.set(reference, standardId);
      }
      addEdge(graph, findingNode, standardId, "references");
    }
  }

  for (const finding of input.securityFindings ?? []) {
    const findingNode = nodeId("security-finding", finding.findingId);
    graph.addNode(findingNode, {
      kind: "finding",
      label: finding.title,
      findingId: finding.findingId,
      ruleId: finding.ruleId,
      category: finding.category,
      cwe: [...finding.cwe],
      confidence: finding.confidence,
      severity: finding.severity,
      attributes: { findingType: "security", category: finding.category, cwe: [...finding.cwe], exploitability: finding.exploitability },
    });
    for (const evidence of finding.evidence) {
      const fileId = ensureFile(evidence.filePath);
      addEdge(graph, fileId, findingNode, "evidence-for", { evidencePath: evidence.filePath, line: evidence.lineStart, confidence: finding.confidence });
    }
    for (const reference of finding.references) {
      const cweId = finding.cwe.find((id) => reference.includes(`/definitions/${id.slice(4)}.`));
      const label = cweId ?? "Security reference";
      let referenceId = standardNodes.get(reference);
      if (!referenceId) {
        referenceId = nodeId("standard", reference);
        graph.addNode(referenceId, { kind: "standard", label, attributes: { referenceType: cweId ? "CWE" : "security", url: reference } });
        standardNodes.set(reference, referenceId);
      }
      addEdge(graph, findingNode, referenceId, "references");
    }
  }

  for (const symbol of input.symbols ?? []) {
    const id = nodeId("symbol", input.repositoryId + ":" + symbol.filePath + ":" + symbol.name + ":" + symbol.lineStart);
    graph.addNode(id, { kind: "symbol", label: symbol.name, filePath: symbol.filePath, lineStart: symbol.lineStart, attributes: { lineEnd: symbol.lineEnd } });
    addEdge(graph, ensureFile(symbol.filePath), id, "contains");
  }
  for (const call of input.callEdges ?? []) {
    const callerId = nodeId("symbol", input.repositoryId + ":" + call.caller.filePath + ":" + call.caller.name + ":" + call.caller.lineStart);
    const calleeId = nodeId("symbol", input.repositoryId + ":" + call.callee.filePath + ":" + call.callee.name + ":" + call.callee.lineStart);
    if (!graph.hasNode(callerId)) graph.addNode(callerId, { kind: "symbol", label: call.caller.name, filePath: call.caller.filePath, lineStart: call.caller.lineStart });
    if (!graph.hasNode(calleeId)) graph.addNode(calleeId, { kind: "symbol", label: call.callee.name, filePath: call.callee.filePath, lineStart: call.callee.lineStart });
    addEdge(graph, callerId, calleeId, "calls", { confidence: call.confidence, evidencePath: call.caller.filePath, line: call.line });
  }
  return graph;
}

export function toGraphSnapshot(graph: CryptoGraph): GraphSnapshot {
  return {
    schemaVersion: 1,
    repositoryId: graph.getAttribute("repositoryId"),
    nodes: graph.nodes().sort().map((id) => ({ id, attributes: structuredClone(graph.getNodeAttributes(id)) })),
    edges: graph.edges().sort().map((id) => ({
      id,
      source: graph.source(id),
      target: graph.target(id),
      attributes: structuredClone(graph.getEdgeAttributes(id)),
    })),
  };
}

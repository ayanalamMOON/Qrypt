import type { MultiDirectedGraph } from "graphology";

export type GraphNodeKind = "repository" | "file" | "symbol" | "dependency" | "crypto-asset" | "finding" | "standard" | "service";
export type GraphRelation = "contains" | "imports" | "implements" | "evidence-for" | "references" | "calls" | "depends-on" | "uses";

export interface QryptGraphNode {
  readonly kind: GraphNodeKind;
  readonly label: string;
  readonly filePath?: string;
  readonly lineStart?: number;
  readonly algorithmId?: string;
  readonly ruleId?: string;
  readonly category?: string;
  readonly cwe?: readonly string[];
  readonly findingId?: string;
  readonly confidence?: number;
  readonly severity?: string;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

export interface QryptGraphEdge {
  readonly relation: GraphRelation;
  readonly label?: string;
  readonly confidence?: number;
  readonly evidencePath?: string;
  readonly line?: number;
}

export interface QryptGraphAttributes { readonly schemaVersion: 1; readonly repositoryId: string; }
export type CryptoGraph = MultiDirectedGraph<QryptGraphNode, QryptGraphEdge, QryptGraphAttributes>;

export interface GraphSnapshot {
  readonly schemaVersion: 1;
  readonly repositoryId: string;
  readonly nodes: readonly { id: string; attributes: QryptGraphNode }[];
  readonly edges: readonly { id: string; source: string; target: string; attributes: QryptGraphEdge }[];
}

import { z } from "zod";
import { stableId, type Finding } from "@qrypt/core";
import { mappingsFor } from "@qrypt/standards";

export const MigrationPlanSchema = z.object({
  planId: z.string().min(1),
  createdAt: z.string().datetime({ offset: true }),
  findingIds: z.array(z.string()).min(1),
  targetAlgorithmId: z.string().optional(),
  steps: z.array(z.object({
    stepId: z.string().min(1),
    title: z.string().min(1),
    description: z.string().min(1),
    evidenceIds: z.array(z.string()),
    acceptanceCriteria: z.array(z.string()).min(1),
    unknowns: z.array(z.string()),
    requiresHumanDecision: z.boolean(),
  }).strict()).min(1),
  requiresHumanApproval: z.literal(true),
  status: z.enum(["draft", "reviewed", "approved", "implemented", "verified", "rejected"]),
  assumptions: z.array(z.string()),
}).strict();
export type MigrationPlan = z.infer<typeof MigrationPlanSchema>;

export interface CreatePlanOptions {
  readonly targetAlgorithmId?: string;
  readonly projectConstraints?: readonly string[];
}

const PLAN_TRANSITIONS: Readonly<Record<MigrationPlan["status"], readonly MigrationPlan["status"][]>> = {
  draft: ["reviewed", "rejected"],
  reviewed: ["approved", "rejected"],
  approved: ["implemented", "rejected"],
  implemented: ["verified", "rejected"],
  verified: [],
  rejected: [],
};

export function transitionMigrationPlan(plan: MigrationPlan, next: MigrationPlan["status"], decision: { readonly actor: string; readonly reason: string }): MigrationPlan {
  if (!decision.actor.trim() || !decision.reason.trim()) throw new Error("A plan transition requires a named reviewer and reason");
  if (PLAN_TRANSITIONS[plan.status]?.includes(next) !== true) throw new Error("Invalid migration plan transition: " + plan.status + " -> " + next);
  if (next === "approved" && plan.requiresHumanApproval !== true) throw new Error("Approval flag is missing");
  const assumptions = [...plan.assumptions, "Status " + next + " recorded by " + decision.actor.trim() + ": " + decision.reason.trim().slice(0, 1_000)];
  return MigrationPlanSchema.parse({ ...plan, status: next, assumptions });
}

function evidenceIds(finding: Finding): string[] {
  return finding.evidence.map((evidence, index) => stableId("evd", [
    finding.findingId,
    evidence.filePath,
    evidence.lineStart,
    evidence.lineEnd,
    evidence.snippetHash ?? String(index),
  ].join("|")));
}

function stepsFor(finding: Finding, target: string | undefined, mappingCaveats: readonly string[]): MigrationPlan["steps"] {
  const ids = evidenceIds(finding);
  const useCaseKnown = finding.cryptographicRole !== "unknown";
  const targetKnown = target !== undefined;
  const common = [
    {
      stepId: stableId("step", finding.findingId + ":inventory"),
      title: "Confirm the cryptographic use",
      description: "Trace the deterministic finding through its callers, configuration and dependency implementation; record whether it is used for signatures, key establishment, encryption, or another purpose.",
      evidenceIds: ids,
      acceptanceCriteria: ["The cryptographic role and reachable call path are reviewed by an engineer.", "Key, protocol, certificate and data-format constraints are recorded."],
      unknowns: useCaseKnown ? [] : ["The scanner could not determine the cryptographic role."],
      requiresHumanDecision: true,
    },
  ];
  if (!targetKnown || !useCaseKnown) return [
    ...common,
    {
      stepId: stableId("step", finding.findingId + ":target"),
      title: "Select a compatible migration target",
      description: "Choose a target only after the operation and protocol are confirmed. Qrypt does not infer a drop-in replacement from an algorithm name.",
      evidenceIds: ids,
      acceptanceCriteria: ["A cryptography reviewer records an approved target and parameter set.", "The target has a maintained provider for each deployment platform."],
      unknowns: [!useCaseKnown ? "The algorithm use case is not known." : "No target algorithm was selected.", ...mappingCaveats],
      requiresHumanDecision: true,
    },
  ];
  return [
    ...common,
    {
      stepId: stableId("step", finding.findingId + ":design"),
      title: "Design compatibility and protocol changes",
      description: "Review peer support, wire formats, key storage, certificate or token formats, maximum message sizes, hardware providers and rollback compatibility before changing implementation code.",
      evidenceIds: ids,
      acceptanceCriteria: ["All affected consumers and protocol boundaries are enumerated.", "Compatibility behavior and rollout strategy are reviewed."],
      unknowns: [...mappingCaveats],
      requiresHumanDecision: true,
    },
    {
      stepId: stableId("step", finding.findingId + ":implementation"),
      title: "Implement the selected provider-backed migration",
      description: "Use a maintained implementation of " + target + " through the project's existing cryptographic abstraction. Do not implement cryptographic primitives from scratch.",
      evidenceIds: ids,
      acceptanceCriteria: ["Provider, version, parameter set and cryptographic configuration are recorded.", "No custom cryptographic primitive is introduced."],
      unknowns: ["The supported provider and exact parameter set must be selected for this repository."],
      requiresHumanDecision: true,
    },
    {
      stepId: stableId("step", finding.findingId + ":verify"),
      title: "Verify interoperability and operational impact",
      description: "Run known-answer tests where available, independent implementation interoperability tests, negative tests, performance checks and a staged rollout in an isolated worktree.",
      evidenceIds: ids,
      acceptanceCriteria: ["Test vectors and protocol interoperability pass.", "Performance, key and message size budgets pass.", "Rollback procedure is rehearsed."],
      unknowns: ["Specific peer implementations and deployment environments are not yet verified."],
      requiresHumanDecision: true,
    },
  ];
}

export function createMigrationPlan(findings: readonly Finding[], options: CreatePlanOptions = {}): MigrationPlan {
  if (findings.length === 0) throw new Error("A migration plan requires at least one finding");
  const unique = [...new Map(findings.map((finding) => [finding.findingId, finding])).values()];
  const steps: MigrationPlan["steps"][number][] = [];
  const inferredTargets = new Set<string>();
  const assumptions: string[] = ["Cryptographic findings are deterministic observations, not proof of runtime reachability.", "Generated plans are advisory and require review by an engineer with cryptographic expertise."];
  if (options.projectConstraints?.length) assumptions.push(...options.projectConstraints.map((constraint) => "Project constraint: " + constraint.slice(0, 500)));
  for (const finding of unique) {
    const mappings = mappingsFor(finding.algorithmId, finding.cryptographicRole);
    let target = options.targetAlgorithmId;
    let caveats: readonly string[] = [];
    if (target) {
      const mapping = mappings.find((candidate) => candidate.targetAlgorithm.toLowerCase() === target!.toLowerCase());
      caveats = mapping?.caveats ?? ["The selected target has no maintained use-case mapping in Qrypt's current local registry; obtain standards and implementation review."];
    } else if (mappings.length === 1) {
      target = mappings[0]!.targetAlgorithm;
      inferredTargets.add(target);
      caveats = mappings[0]!.caveats;
    } else {
      caveats = mappings.flatMap((mapping) => mapping.caveats);
    }
    steps.push(...stepsFor(finding, target, [...new Set(caveats)]));
  }
  const createdAt = new Date().toISOString();
  const findingIds = unique.map((finding) => finding.findingId).sort();
  const targetAlgorithmId = options.targetAlgorithmId ?? (inferredTargets.size === 1 ? [...inferredTargets][0] : undefined);
  return MigrationPlanSchema.parse({
    planId: stableId("plan", findingIds.join("|") + "|" + (targetAlgorithmId ?? "unspecified")),
    createdAt,
    findingIds,
    ...(targetAlgorithmId ? { targetAlgorithmId } : {}),
    steps,
    requiresHumanApproval: true,
    status: "draft",
    assumptions,
  });
}

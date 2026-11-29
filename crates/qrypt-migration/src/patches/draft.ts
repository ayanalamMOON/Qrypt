import { stableId } from "@qrypt/core";
import path from "node:path";
import type { MigrationPlan } from "../planning/plan.js";

export interface ProposedEdit {
  readonly filePath: string;
  readonly rationale: string;
  readonly beforeHash?: string;
  readonly afterText?: string;
  readonly evidenceIds: readonly string[];
}

export interface PatchDraft {
  readonly draftId: string;
  readonly planId: string;
  readonly createdAt: string;
  readonly edits: readonly ProposedEdit[];
  readonly state: "draft";
  readonly requiresHumanApproval: true;
}

export function createPatchDraft(plan: MigrationPlan, edits: readonly ProposedEdit[]): PatchDraft {
  for (const edit of edits) {
    if (!edit.filePath.trim() || path.posix.isAbsolute(edit.filePath) || path.win32.isAbsolute(edit.filePath) || edit.filePath.split(/[\\/]/u).includes("..")) {
      throw new Error("Patch paths must be repository-relative and cannot traverse parent directories");
    }
    if (edit.afterText && edit.afterText.length > 200_000) throw new Error("Proposed edit exceeds the size limit");
  }
  const canonicalEdits = [...edits].sort((a, b) => a.filePath.localeCompare(b.filePath));
  return {
    draftId: stableId("patch", plan.planId + ":" + JSON.stringify(canonicalEdits)),
    planId: plan.planId,
    createdAt: new Date().toISOString(),
    edits: canonicalEdits,
    state: "draft",
    requiresHumanApproval: true,
  };
}

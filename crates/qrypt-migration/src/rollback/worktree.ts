export interface RollbackAssessment {
  readonly allowed: boolean;
  readonly changedPaths: readonly string[];
  readonly blockingReasons: readonly string[];
  readonly message: string;
}

export function assessWorktreeRollback(input: { readonly clean: boolean; readonly changedPaths: readonly string[] }): RollbackAssessment {
  const blockingReasons = input.clean ? [] : ["The isolated worktree contains uncommitted or untracked files."];
  return {
    allowed: input.clean,
    changedPaths: [...input.changedPaths],
    blockingReasons,
    message: input.clean
      ? "The clean isolated worktree can be removed after explicit human approval."
      : "Review or preserve the worktree changes before any removal; Qrypt will not discard them automatically.",
  };
}

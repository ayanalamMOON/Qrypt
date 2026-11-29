export type StandardLifecycleState = "discovered" | "downloaded" | "verified" | "indexed" | "stale" | "rejected";

const ALLOWED: Readonly<Record<StandardLifecycleState, readonly StandardLifecycleState[]>> = {
  discovered: ["downloaded", "rejected"],
  downloaded: ["verified", "rejected"],
  verified: ["indexed", "stale", "rejected"],
  indexed: ["stale", "rejected"],
  stale: ["downloaded", "rejected"],
  rejected: [],
};

export function canTransitionStandard(current: StandardLifecycleState, next: StandardLifecycleState): boolean {
  return ALLOWED[current].includes(next);
}

export function transitionStandard(current: StandardLifecycleState, next: StandardLifecycleState): StandardLifecycleState {
  if (!canTransitionStandard(current, next)) throw new Error("Invalid standards document lifecycle transition: " + current + " -> " + next);
  return next;
}

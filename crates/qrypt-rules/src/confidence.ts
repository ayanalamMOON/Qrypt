import type { DetectionMethod } from "@qrypt/core";

const BASE: Record<DetectionMethod, number> = {
  "exact-api": 0.92,
  "ast-pattern": 0.9,
  "semantic-resolution": 0.96,
  "dependency-metadata": 0.78,
  configuration: 0.82,
  manual: 1,
};

export function confidenceFor(method: DetectionMethod, options: { syntaxValid?: boolean; dependencyResolved?: boolean } = {}): number {
  let confidence = BASE[method];
  if (options.syntaxValid === false) confidence -= 0.12;
  if (options.dependencyResolved === true && method !== "manual") confidence = Math.min(0.99, confidence + 0.04);
  return Math.max(0.05, Math.min(1, Number(confidence.toFixed(2))));
}

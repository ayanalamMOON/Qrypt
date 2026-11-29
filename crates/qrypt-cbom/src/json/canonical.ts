import { createHash } from "node:crypto";

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => [key, sortValue(item)]));
}

export function canonicalJson(value: unknown, pretty = true): string {
  return JSON.stringify(sortValue(value), null, pretty ? 2 : undefined) + "\n";
}

export function sha256Json(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value, false)).digest("hex");
}

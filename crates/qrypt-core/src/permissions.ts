import { QryptError } from "./errors.js";

export const QMK_PERMISSIONS = [
  "filesystem.workspace-read",
  "filesystem.workspace-write",
  "filesystem.app-data-read",
  "filesystem.app-data-write",
  "process.compiler-execution",
  "network.loopback",
] as const;
export type QmkPermission = typeof QMK_PERMISSIONS[number];

export class PermissionPolicy {
  private readonly granted: ReadonlySet<string>;
  constructor(granted: Iterable<string> = []) {
    const values = [...granted];
    for (const value of values) if (!QMK_PERMISSIONS.includes(value as QmkPermission)) throw new QryptError("INVALID_INPUT", `Unknown QMK permission: ${value}`);
    this.granted = new Set(values);
  }
  has(permission: string): boolean { return this.granted.has(permission); }
  require(permission: string, moduleId: string): void {
    if (!this.granted.has(permission)) throw new QryptError("PERMISSION_DENIED", `Module ${moduleId} lacks permission ${permission}`, { moduleId, permission });
  }
}

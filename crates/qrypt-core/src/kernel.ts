import { ModuleManifestSchema, type ModuleManifest } from "./contracts.js";
import { QryptError } from "./errors.js";
import { LocalEventBus } from "./events.js";
import { NullLogger, type Logger } from "./logging.js";
import { PermissionPolicy } from "./permissions.js";

export interface ModuleContext {
  readonly moduleId: string;
  readonly logger: Logger;
  readonly events: LocalEventBus;
  provide<T>(capabilityId: string, implementation: T): void;
  require<T>(capabilityId: string): T;
  optional<T>(capabilityId: string): T | undefined;
  requirePermission(permission: string): void;
}
export interface QmkModule {
  readonly manifest: ModuleManifest;
  configure?(context: ModuleContext): void | Promise<void>;
  register?(context: ModuleContext): void | Promise<void>;
  start?(context: ModuleContext): void | Promise<void>;
  stop?(context: ModuleContext): void | Promise<void>;
  dispose?(context: ModuleContext): void | Promise<void>;
}
export type ModuleState = "registered" | "configured" | "started" | "stopped" | "disposed" | "failed";

export class CapabilityRegistry {
  private readonly entries = new Map<string, { owner: string; value: unknown }>();
  provide<T>(id: string, owner: string, value: T): void {
    if (this.entries.has(id)) throw new QryptError("MODULE_INVALID", `Capability ${id} already has a provider`, { id, owner });
    this.entries.set(id, { owner, value });
  }
  require<T>(id: string): T {
    const value = this.entries.get(id)?.value;
    if (value === undefined) throw new QryptError("CAPABILITY_MISSING", `Required capability is unavailable: ${id}`, { id });
    return value as T;
  }
  optional<T>(id: string): T | undefined { return this.entries.get(id)?.value as T | undefined; }
  owner(id: string): string | undefined { return this.entries.get(id)?.owner; }
  deleteOwner(owner: string): void {
    for (const [id, entry] of this.entries) if (entry.owner === owner) this.entries.delete(id);
  }
}

export interface KernelOptions {
  readonly grantedPermissions?: Iterable<string>;
  readonly logger?: Logger;
  readonly apiVersion?: string;
}

export class QryptKernel {
  readonly events = new LocalEventBus();
  readonly capabilities = new CapabilityRegistry();
  private readonly modules = new Map<string, QmkModule>();
  private readonly states = new Map<string, ModuleState>();
  private readonly policy: PermissionPolicy;
  private readonly logger: Logger;
  private readonly apiVersion: string;
  private order: QmkModule[] = [];

  constructor(options: KernelOptions = {}) {
    this.policy = new PermissionPolicy(options.grantedPermissions);
    this.logger = options.logger ?? new NullLogger();
    this.apiVersion = options.apiVersion ?? "1";
  }

  register(module: QmkModule): void {
    const manifest = ModuleManifestSchema.parse(module.manifest);
    if (manifest.apiVersion !== this.apiVersion) throw new QryptError("MODULE_INVALID", `Unsupported QMK API version ${manifest.apiVersion}`, { moduleId: manifest.id });
    if (this.modules.has(manifest.id)) throw new QryptError("MODULE_INVALID", `Duplicate module id: ${manifest.id}`);
    for (const permission of manifest.permissions) this.policy.require(permission, manifest.id);
    this.modules.set(manifest.id, module);
    this.states.set(manifest.id, "registered");
    this.order = [];
  }

  state(moduleId: string): ModuleState | undefined { return this.states.get(moduleId); }

  async start(): Promise<void> {
    if ([...this.states.values()].some((state) => state === "started")) return;
    this.order = this.resolveOrder();
    const configured: QmkModule[] = [];
    const started: QmkModule[] = [];
    try {
      for (const module of this.order) {
        await module.configure?.(this.context(module));
        this.states.set(module.manifest.id, "configured");
        configured.push(module);
      }
      for (const module of this.order) await module.register?.(this.context(module));
      for (const module of this.order) {
        await module.start?.(this.context(module));
        this.states.set(module.manifest.id, "started");
        started.push(module);
      }
    } catch (error) {
      for (const module of started.reverse()) {
        try { await module.stop?.(this.context(module)); } catch (stopError) { this.logger.log("error", "Module rollback failed", { moduleId: module.manifest.id, error: String(stopError) }); }
        this.capabilities.deleteOwner(module.manifest.id);
        this.states.set(module.manifest.id, "failed");
      }
      for (const module of configured.reverse()) {
        try { await module.dispose?.(this.context(module)); } catch (disposeError) { this.logger.log("error", "Module disposal after startup failure failed", { moduleId: module.manifest.id, error: String(disposeError) }); }
        this.capabilities.deleteOwner(module.manifest.id);
      }
      throw new QryptError("MODULE_LIFECYCLE", "QMK module startup failed", {}, { cause: error });
    }
  }

  async stop(): Promise<void> {
    for (const module of [...this.order].reverse()) {
      if (this.states.get(module.manifest.id) !== "started") continue;
      try {
        await module.stop?.(this.context(module));
        this.states.set(module.manifest.id, "stopped");
        await module.dispose?.(this.context(module));
        this.capabilities.deleteOwner(module.manifest.id);
        this.states.set(module.manifest.id, "disposed");
      } catch (error) {
        this.states.set(module.manifest.id, "failed");
        this.logger.log("error", "Module shutdown failed", { moduleId: module.manifest.id, error: String(error) });
      }
    }
    this.events.close();
  }

  private context(module: QmkModule): ModuleContext {
    const manifest = module.manifest;
    return Object.freeze({
      moduleId: manifest.id,
      logger: this.logger.child({ moduleId: manifest.id }),
      events: this.events,
      provide: <T>(id: string, value: T) => {
        if (!manifest.provides.includes(id)) throw new QryptError("MODULE_INVALID", `Undeclared capability provided by ${manifest.id}: ${id}`);
        this.capabilities.provide(id, manifest.id, value);
      },
      require: <T>(id: string) => {
        if (!manifest.requires.includes(id) && !manifest.optionalRequires.includes(id)) throw new QryptError("MODULE_INVALID", `Undeclared capability requested by ${manifest.id}: ${id}`);
        return this.capabilities.require<T>(id);
      },
      optional: <T>(id: string) => {
        if (!manifest.optionalRequires.includes(id)) throw new QryptError("MODULE_INVALID", `Capability is not optional for ${manifest.id}: ${id}`);
        return this.capabilities.optional<T>(id);
      },
      requirePermission: (permission: string) => {
        if (!manifest.permissions.includes(permission)) throw new QryptError("PERMISSION_DENIED", `Module ${manifest.id} did not declare ${permission}`);
        this.policy.require(permission, manifest.id);
      },
    });
  }

  private resolveOrder(): QmkModule[] {
    const providers = new Map<string, string>();
    for (const module of this.modules.values()) for (const capability of module.manifest.provides) {
      if (providers.has(capability)) throw new QryptError("MODULE_INVALID", `Multiple providers for capability ${capability}`);
      providers.set(capability, module.manifest.id);
    }
    const outgoing = new Map<string, Set<string>>();
    const indegree = new Map<string, number>();
    for (const id of this.modules.keys()) { outgoing.set(id, new Set()); indegree.set(id, 0); }
    for (const module of this.modules.values()) for (const capability of [...module.manifest.requires, ...module.manifest.optionalRequires]) {
      const providerId = providers.get(capability);
      if (!providerId && module.manifest.optionalRequires.includes(capability)) continue;
      if (!providerId) throw new QryptError("CAPABILITY_MISSING", `No module provides required capability ${capability}`, { moduleId: module.manifest.id });
      if (providerId === module.manifest.id) continue;
      const dependents = outgoing.get(providerId)!;
      if (!dependents.has(module.manifest.id)) { dependents.add(module.manifest.id); indegree.set(module.manifest.id, indegree.get(module.manifest.id)! + 1); }
    }
    const ready = [...indegree].filter(([, degree]) => degree === 0).map(([id]) => id).sort();
    const ordered: QmkModule[] = [];
    while (ready.length) {
      const id = ready.shift()!;
      ordered.push(this.modules.get(id)!);
      for (const dependent of [...outgoing.get(id)!].sort()) {
        const degree = indegree.get(dependent)! - 1;
        indegree.set(dependent, degree);
        if (degree === 0) { ready.push(dependent); ready.sort(); }
      }
    }
    if (ordered.length !== this.modules.size) throw new QryptError("MODULE_INVALID", "QMK dependency cycle detected");
    return ordered;
  }
}

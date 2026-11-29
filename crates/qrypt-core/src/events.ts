import { z } from "zod";
import { createId } from "./identifiers.js";

export const QryptEventSchema = z.object({
  eventId: z.string().min(1),
  type: z.string().regex(/^qrypt\.[a-z0-9.-]+\.v\d+$/),
  schemaVersion: z.number().int().positive(),
  occurredAt: z.string().datetime({ offset: true }),
  correlationId: z.string().min(1),
  causationId: z.string().optional(),
  payload: z.unknown(),
}).strict();
export type QryptEvent<T = unknown> = Omit<z.infer<typeof QryptEventSchema>, "payload"> & { readonly payload: T };
type Handler<T> = (event: QryptEvent<T>) => void | Promise<void>;

function freezeDeep<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value as Record<string, unknown>)) freezeDeep(child);
  }
  return value;
}

export class LocalEventBus {
  private readonly handlers = new Map<string, Set<Handler<unknown>>>();
  private closed = false;

  on<T>(type: string, handler: Handler<T>): () => void {
    if (this.closed) throw new Error("Event bus is closed");
    const handlers = this.handlers.get(type) ?? new Set<Handler<unknown>>();
    handlers.add(handler as Handler<unknown>);
    this.handlers.set(type, handlers);
    return () => { handlers.delete(handler as Handler<unknown>); if (handlers.size === 0) this.handlers.delete(type); };
  }

  async emit<T>(type: string, payload: T, metadata: { correlationId?: string; causationId?: string } = {}): Promise<QryptEvent<T>> {
    if (this.closed) throw new Error("Event bus is closed");
    const event = QryptEventSchema.parse({
      eventId: createId("evt"), type, schemaVersion: Number(type.match(/\.v(\d+)$/)?.[1] ?? 1),
      occurredAt: new Date().toISOString(), correlationId: metadata.correlationId ?? createId("cor"),
      ...(metadata.causationId ? { causationId: metadata.causationId } : {}), payload: structuredClone(payload),
    }) as QryptEvent<T>;
    freezeDeep(event);
    for (const handler of [...(this.handlers.get(type) ?? [])]) await handler(event);
    return event;
  }

  close(): void { this.closed = true; this.handlers.clear(); }
}

export type LogLevel = "debug" | "info" | "warn" | "error";
export interface Logger {
  log(level: LogLevel, message: string, fields?: Readonly<Record<string, unknown>>): void;
  child(fields: Readonly<Record<string, unknown>>): Logger;
}

const redact = (fields: Readonly<Record<string, unknown>> = {}): Record<string, unknown> => {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields)) {
    result[key] = /token|secret|password|private.?key|authorization/i.test(key) ? "[REDACTED]" : value;
  }
  return result;
};

export class ConsoleLogger implements Logger {
  constructor(private readonly bindings: Readonly<Record<string, unknown>> = {}, private readonly minimum: LogLevel = "info") {}
  log(level: LogLevel, message: string, fields: Readonly<Record<string, unknown>> = {}): void {
    const ranks: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };
    if (ranks[level] < ranks[this.minimum]) return;
    const record = { time: new Date().toISOString(), level, message, ...redact(this.bindings), ...redact(fields) };
    const output = JSON.stringify(record);
    if (level === "error") console.error(output);
    else if (level === "warn") console.warn(output);
    else console.log(output);
  }
  child(fields: Readonly<Record<string, unknown>>): Logger { return new ConsoleLogger({ ...this.bindings, ...fields }, this.minimum); }
}

export class NullLogger implements Logger {
  log(_level: LogLevel, _message: string, _fields?: Readonly<Record<string, unknown>>): void {}
  child(_fields: Readonly<Record<string, unknown>>): Logger { return this; }
}

export type QryptErrorCode =
  | "INVALID_INPUT" | "PERMISSION_DENIED" | "CAPABILITY_MISSING" | "MODULE_INVALID"
  | "MODULE_LIFECYCLE" | "IO_ERROR" | "LIMIT_EXCEEDED" | "PROVIDER_UNAVAILABLE"
  | "UNSAFE_PATH" | "INTEGRITY_ERROR" | "OPERATION_ABORTED";

export class QryptError extends Error {
  readonly code: QryptErrorCode;
  readonly details: Readonly<Record<string, unknown>>;

  constructor(code: QryptErrorCode, message: string, details: Record<string, unknown> = {}, options?: ErrorOptions) {
    super(message, options);
    this.name = "QryptError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

export function toQryptError(error: unknown, code: QryptErrorCode, message: string): QryptError {
  if (error instanceof QryptError) return error;
  return new QryptError(code, message, {}, { cause: error });
}

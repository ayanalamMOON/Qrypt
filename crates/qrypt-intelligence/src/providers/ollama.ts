import { QryptError } from "@qrypt/core";
import type { ChatRequest, ChatResponse, InferenceProvider } from "./types.js";

export interface OllamaProviderOptions {
  readonly baseUrl?: string;
  readonly allowNetwork?: boolean;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
}

function validateBaseUrl(value: string, allowNetwork: boolean): string {
  let url: URL;
  try { url = new URL(value); } catch (error) { throw new QryptError("INVALID_INPUT", "Inference base URL must be an absolute URL", {}, { cause: error }); }
  const localHost = ["127.0.0.1", "::1", "[::1]", "localhost"].includes(url.hostname.toLowerCase());
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new QryptError("INVALID_INPUT", "Inference URL must use HTTP or HTTPS");
  if (!localHost && !allowNetwork) throw new QryptError("PERMISSION_DENIED", "Non-loopback inference endpoints require explicit allowNetwork=true");
  if (url.username || url.password) throw new QryptError("INVALID_INPUT", "Credentials must not be embedded in the inference URL");
  return url.toString().replace(/\/$/u, "");
}

function isLoopback(value: string): boolean {
  return ["127.0.0.1", "::1", "[::1]", "localhost"].includes(new URL(value).hostname.toLowerCase());
}

async function readBounded(response: Response, maximumBytes: number): Promise<string> {
  const declaredLength = Number(response.headers.get("content-length") ?? 0);
  if (declaredLength > maximumBytes) throw new QryptError("LIMIT_EXCEEDED", "Inference response exceeds configured size limit", { maximumBytes });
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (true) {
      const result = await reader.read();
      if (result.done) break;
      length += result.value.byteLength;
      if (length > maximumBytes) { await reader.cancel(); throw new QryptError("LIMIT_EXCEEDED", "Inference response exceeds configured size limit", { maximumBytes }); }
      chunks.push(result.value);
    }
  } finally { reader.releaseLock(); }
  const joined = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { joined.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(joined);
}

export class OllamaProvider implements InferenceProvider {
  readonly providerId = "ollama";
  readonly local: boolean;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;

  constructor(options: OllamaProviderOptions = {}) {
    const allowNetwork = options.allowNetwork ?? false;
    this.baseUrl = validateBaseUrl(options.baseUrl ?? "http://127.0.0.1:11434", allowNetwork);
    this.local = isLoopback(this.baseUrl);
    this.timeoutMs = options.timeoutMs ?? 60_000;
    this.maxResponseBytes = options.maxResponseBytes ?? 2_000_000;
    if (this.timeoutMs < 1 || this.timeoutMs > 600_000) throw new QryptError("INVALID_INPUT", "timeoutMs must be between 1 and 600000");
  }

  async chat(request: ChatRequest): Promise<ChatResponse> {
    if (!/^[A-Za-z0-9._:/-]{1,128}$/u.test(request.model)) throw new QryptError("INVALID_INPUT", "Invalid local model name");
    if (request.messages.length === 0 || request.messages.length > 64) throw new QryptError("INVALID_INPUT", "Chat request must contain 1 to 64 messages");
    const messages = request.messages.map((message) => {
      if (message.content.length > 200_000) throw new QryptError("LIMIT_EXCEEDED", "Individual prompt message exceeds 200000 characters");
      return { role: message.role, content: message.content };
    });
    const { response, text } = await this.request("/api/chat", {
      model: request.model,
      messages,
      stream: false,
      ...(request.format ? { format: request.format } : {}),
      options: { temperature: request.temperature ?? 0, num_predict: request.maxTokens ?? 2_048 },
    }, request.signal);
    if (!response.ok) throw new QryptError("PROVIDER_UNAVAILABLE", "Ollama request failed with status " + response.status, { status: response.status });
    let data: unknown;
    try { data = JSON.parse(text); } catch (error) { throw new QryptError("PROVIDER_UNAVAILABLE", "Ollama returned malformed JSON", {}, { cause: error }); }
    if (!data || typeof data !== "object") throw new QryptError("PROVIDER_UNAVAILABLE", "Ollama returned an invalid response");
    const body = data as Record<string, unknown>;
    const message = body.message && typeof body.message === "object" ? body.message as Record<string, unknown> : {};
    if (typeof message.content !== "string") throw new QryptError("PROVIDER_UNAVAILABLE", "Ollama response did not contain message content");
    return {
      model: typeof body.model === "string" ? body.model : request.model,
      content: message.content,
      ...(typeof body.created_at === "string" ? { createdAt: body.created_at } : {}),
      done: body.done === true,
      ...(typeof body.total_duration === "number" ? { totalDurationNanos: body.total_duration } : {}),
    };
  }

  async listModels(signal?: AbortSignal): Promise<string[]> {
    const { response, text } = await this.request("/api/tags", undefined, signal);
    if (!response.ok) throw new QryptError("PROVIDER_UNAVAILABLE", "Ollama model listing failed with status " + response.status, { status: response.status });
    let data: unknown;
    try { data = JSON.parse(text); } catch (error) { throw new QryptError("PROVIDER_UNAVAILABLE", "Ollama returned malformed model metadata", {}, { cause: error }); }
    const models = data && typeof data === "object" ? (data as { models?: unknown }).models : undefined;
    if (!Array.isArray(models)) return [];
    return models.flatMap((model) => model && typeof model === "object" && typeof (model as { name?: unknown }).name === "string" ? [(model as { name: string }).name] : []);
  }

  private async request(endpoint: string, body?: unknown, signal?: AbortSignal): Promise<{ response: Response; text: string }> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(new DOMException("Inference request timed out", "TimeoutError")), this.timeoutMs);
    const abort = (): void => controller.abort(signal?.reason);
    signal?.addEventListener("abort", abort, { once: true });
    try {
      const response = await fetch(this.baseUrl + endpoint, {
        method: body === undefined ? "GET" : "POST",
        ...(body === undefined ? {} : { headers: { "content-type": "application/json" } }),
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal: controller.signal,
        redirect: "error",
      });
      const text = await readBounded(response, this.maxResponseBytes);
      return { response, text };
    } catch (error) {
      if (error instanceof QryptError) throw error;
      if (signal?.aborted) throw new QryptError("OPERATION_ABORTED", "Inference request was cancelled", {}, { cause: error });
      throw new QryptError("PROVIDER_UNAVAILABLE", "Cannot reach the configured Ollama endpoint", {}, { cause: error });
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
    }
  }
}

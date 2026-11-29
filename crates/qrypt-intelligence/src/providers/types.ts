export interface ChatMessage {
  readonly role: "system" | "user" | "assistant";
  readonly content: string;
}

export interface ChatRequest {
  readonly model: string;
  readonly messages: readonly ChatMessage[];
  readonly temperature?: number;
  readonly maxTokens?: number;
  readonly format?: "json";
  readonly signal?: AbortSignal;
}

export interface ChatResponse {
  readonly model: string;
  readonly content: string;
  readonly createdAt?: string;
  readonly done: boolean;
  readonly totalDurationNanos?: number;
}

export interface InferenceProvider {
  readonly providerId: string;
  readonly local: boolean;
  chat(request: ChatRequest): Promise<ChatResponse>;
  listModels(signal?: AbortSignal): Promise<readonly string[]>;
}

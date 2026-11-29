export type SourceLanguage = "go" | "rust" | "typescript" | "tsx" | "javascript" | "python";
export type LexicalKind = "identifier" | "string" | "number" | "punctuation";

export interface SourceToken {
  readonly kind: LexicalKind;
  readonly value: string;
  readonly startIndex: number;
  readonly endIndex: number;
  readonly line: number;
  readonly column: number;
}

export interface ParseDiagnostic {
  readonly code: string;
  readonly message: string;
  readonly severity: "warning" | "error";
}

export interface SyntaxFact {
  readonly kind: "call" | "function" | "method" | "type" | "import";
  readonly nodeType: string;
  readonly name?: string;
  readonly startIndex: number;
  readonly endIndex: number;
  readonly lineStart: number;
  readonly lineEnd: number;
}

export interface ParsedSource {
  readonly language: SourceLanguage;
  readonly tokens: readonly SourceToken[];
  readonly syntaxFacts: readonly SyntaxFact[];
  readonly treeSitterUsed: boolean;
  readonly diagnostics: readonly ParseDiagnostic[];
}

export interface GrammarMap {
  readonly go?: string;
  readonly rust?: string;
  readonly typescript?: string;
  readonly tsx?: string;
  readonly javascript?: string;
  readonly python?: string;
}

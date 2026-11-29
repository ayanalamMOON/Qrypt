import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { GrammarMap, ParsedSource, SourceLanguage, SyntaxFact } from "./types.js";
import { lexSource } from "./lexer.js";

interface TreeSitterPoint { readonly row: number; }
interface TreeSitterNode {
  readonly type: string;
  readonly hasError: boolean;
  readonly startIndex: number;
  readonly endIndex: number;
  readonly startPosition: TreeSitterPoint;
  readonly endPosition: TreeSitterPoint;
  readonly namedChildren: readonly TreeSitterNode[];
  readonly text: string;
  childForFieldName(name: string): TreeSitterNode | null;
}
interface TreeSitterTree { readonly rootNode: TreeSitterNode; delete(): void; }
interface TreeSitterLanguage { delete?(): void; }
interface TreeSitterParserInstance {
  setLanguage(language: TreeSitterLanguage): void;
  parse(source: string): TreeSitterTree | null;
  delete(): void;
}
interface TreeSitterModule {
  Parser: {
    init(options?: { locateFile?: (fileName: string) => string }): Promise<void>;
    new(): TreeSitterParserInstance;
  };
  Language: { load(filePath: string): Promise<TreeSitterLanguage> };
}

const LANGUAGES: readonly SourceLanguage[] = ["go", "rust", "typescript", "tsx", "javascript", "python"];
const WASM_NAMES: Readonly<Record<SourceLanguage, string>> = {
  go: "go",
  rust: "rust",
  typescript: "typescript",
  tsx: "tsx",
  javascript: "javascript",
  python: "python",
};
const DEFINITION_TYPES: Readonly<Record<SourceLanguage, Readonly<Record<string, SyntaxFact["kind"]>>>> = {
  go: { function_declaration: "function", method_declaration: "method", call_expression: "call", import_declaration: "import", type_declaration: "type" },
  rust: { function_item: "function", call_expression: "call", use_declaration: "import", struct_item: "type", enum_item: "type", trait_item: "type", impl_item: "type" },
  typescript: { function_declaration: "function", method_definition: "method", call_expression: "call", import_statement: "import", class_declaration: "type", interface_declaration: "type", type_alias_declaration: "type" },
  tsx: { function_declaration: "function", method_definition: "method", call_expression: "call", import_statement: "import", class_declaration: "type", interface_declaration: "type", type_alias_declaration: "type" },
  javascript: { function_declaration: "function", method_definition: "method", call_expression: "call", import_statement: "import", class_declaration: "type" },
  python: { function_definition: "function", call: "call", import_statement: "import", import_from_statement: "import", class_definition: "type" },
};
const MAX_SYNTAX_FACTS_PER_FILE = 10_000;

let treeSitterModulePromise: Promise<TreeSitterModule> | undefined;

function treeSitterModule(): Promise<TreeSitterModule> {
  treeSitterModulePromise ??= (async () => {
    const module = await import("web-tree-sitter") as unknown as TreeSitterModule;
    const runtimeWasmPath = fileURLToPath(import.meta.resolve("web-tree-sitter/web-tree-sitter.wasm"));
    await module.Parser.init({ locateFile: (fileName) => fileName.endsWith(".wasm") ? runtimeWasmPath : fileName });
    return module;
  })();
  return treeSitterModulePromise;
}

export function defaultGrammarPaths(): GrammarMap {
  const paths: Partial<Record<SourceLanguage, string>> = {};
  for (const language of LANGUAGES) {
    const fileName = `tree-sitter-${WASM_NAMES[language]}.wasm`;
    const filePath = fileURLToPath(new URL(`../grammars/wasm/${fileName}`, import.meta.url));
    if (existsSync(filePath)) paths[language] = filePath;
  }
  return paths;
}

function factsFromTree(root: TreeSitterNode, language: SourceLanguage, maximumFacts = MAX_SYNTAX_FACTS_PER_FILE): { readonly facts: SyntaxFact[]; readonly truncated: boolean } {
  const facts: SyntaxFact[] = [];
  const categories = DEFINITION_TYPES[language];
  const pending: TreeSitterNode[] = [root];
  while (pending.length > 0 && facts.length < maximumFacts) {
    const node = pending.pop()!;
    const kind = categories[node.type];
    if (kind) {
      const field = kind === "call" ? "function" : kind === "import" ? "source" : "name";
      const nameNode = node.childForFieldName(field) ?? (kind === "import" ? node.childForFieldName("module") : null);
      const name = nameNode?.text.trim().slice(0, 240);
      facts.push({
        kind,
        nodeType: node.type,
        ...(name ? { name } : {}),
        startIndex: node.startIndex,
        endIndex: node.endIndex,
        lineStart: node.startPosition.row + 1,
        lineEnd: node.endPosition.row + 1,
      });
    }
    const children = node.namedChildren;
    for (let index = children.length - 1; index >= 0; index -= 1) pending.push(children[index]!);
  }
  return { facts, truncated: pending.length > 0 };
}

function lexicalOnly(source: string, language: SourceLanguage, code: string, message: string): ParsedSource {
  return {
    language,
    tokens: lexSource(source, language),
    syntaxFacts: [],
    treeSitterUsed: false,
    diagnostics: [{ code, message, severity: "warning" }],
  };
}

export class SourceParser {
  private readonly parsers = new Map<SourceLanguage, TreeSitterParserInstance>();
  private readonly languages = new Map<SourceLanguage, TreeSitterLanguage>();
  private readonly grammarErrors = new Map<SourceLanguage, string>();
  private treeSitter: TreeSitterModule | undefined;
  private initializationFailure: string | undefined;
  private initializationPromise: Promise<void> | undefined;
  private readonly grammars: GrammarMap;

  constructor(grammars: GrammarMap = {}) {
    const defaults = defaultGrammarPaths();
    const resolved: Partial<Record<SourceLanguage, string>> = {};
    for (const language of LANGUAGES) {
      const value = grammars[language] ?? defaults[language];
      if (value) resolved[language] = path.resolve(value);
    }
    this.grammars = resolved;
  }

  initialize(): Promise<void> {
    this.initializationPromise ??= this.initializeOnce();
    return this.initializationPromise;
  }

  private async initializeOnce(): Promise<void> {
    const configured = Object.entries(this.grammars).filter((entry): entry is [SourceLanguage, string] => Boolean(entry[1]));
    if (!configured.length) return;
    try { this.treeSitter = await treeSitterModule(); }
    catch (error) {
      this.initializationFailure = error instanceof Error ? error.message : String(error);
      return;
    }
    for (const [languageName, file] of configured) {
      try {
        const language = await this.treeSitter.Language.load(file);
        const parser = new this.treeSitter.Parser();
        parser.setLanguage(language);
        this.languages.set(languageName, language);
        this.parsers.set(languageName, parser);
      } catch (error) {
        this.grammarErrors.set(languageName, error instanceof Error ? error.message : String(error));
      }
    }
  }

  parse(source: string, language: SourceLanguage, options: { readonly useTreeSitter?: boolean } = {}): ParsedSource {
    if (options.useTreeSitter === false) return lexicalOnly(source, language, "PARSER_LEXICAL_CONFIGURATION", "Configuration files use bounded lexical analysis; the code grammar is not applied");
    if (this.initializationFailure) return lexicalOnly(source, language, "TREE_SITTER_INITIALIZATION_FAILED", "Tree-sitter could not initialize; lexical analysis only (" + this.initializationFailure + ")");
    const parser = this.parsers.get(language);
    if (!parser) {
      const reason = this.grammarErrors.get(language);
      return lexicalOnly(source, language, "PARSER_LEXICAL_FALLBACK", reason ? `Tree-sitter grammar failed to load for ${language}; lexical analysis only (${reason})` : `No Tree-sitter grammar configured for ${language}; lexical analysis only`);
    }
    try {
      const tree = parser.parse(source);
      if (!tree) return lexicalOnly(source, language, "TREE_SITTER_PARSE_FAILED", "Tree-sitter stopped parsing early; lexical analysis only");
      try {
        const root = tree.rootNode;
        const extracted = factsFromTree(root, language);
        const diagnostics = [
          ...(root.hasError ? [{ code: "SYNTAX_ERRORS", message: "Tree-sitter reported syntax errors; findings include only visible lexical evidence", severity: "warning" as const }] : []),
          ...(extracted.truncated ? [{ code: "SYNTAX_FACTS_LIMIT", message: `Syntax fact extraction stopped at ${MAX_SYNTAX_FACTS_PER_FILE} facts for this file`, severity: "warning" as const }] : []),
        ];
        return { language, tokens: lexSource(source, language), syntaxFacts: extracted.facts, treeSitterUsed: true, diagnostics };
      } finally { tree.delete(); }
    } catch (error) {
      return lexicalOnly(source, language, "TREE_SITTER_PARSE_FAILED", "Tree-sitter parsing failed; lexical analysis only (" + (error instanceof Error ? error.message : String(error)) + ")");
    }
  }

  dispose(): void {
    for (const parser of this.parsers.values()) parser.delete();
    for (const language of this.languages.values()) language.delete?.();
    this.parsers.clear();
    this.languages.clear();
  }
}

export function languageForPath(filePath: string): SourceLanguage | undefined {
  const extension = path.extname(filePath).toLowerCase();
  if (extension === ".go") return "go";
  if (extension === ".rs") return "rust";
  if ([".ts", ".mts", ".cts"].includes(extension)) return "typescript";
  if (extension === ".tsx") return "tsx";
  if ([".js", ".jsx", ".mjs", ".cjs"].includes(extension)) return "javascript";
  if (extension === ".py") return "python";
  return undefined;
}

export function grammarPathFromEnvironment(language: SourceLanguage): string | undefined {
  const key = "QRYPT_GRAMMAR_" + language.toUpperCase();
  const value = process.env[key];
  return value ? path.resolve(value) : undefined;
}

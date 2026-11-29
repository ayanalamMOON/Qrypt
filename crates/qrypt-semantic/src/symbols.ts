import type { ParsedSource, SourceToken } from "@qrypt/parsers";

export interface SymbolDefinition {
  readonly name: string;
  readonly kind: "function" | "method";
  readonly filePath: string;
  readonly lineStart: number;
  readonly lineEnd: number;
  readonly startIndex: number;
  readonly endIndex: number;
}

function findBlockEnd(tokens: readonly SourceToken[], openIndex: number): number {
  let depth = 0;
  for (let index = openIndex; index < tokens.length; index += 1) {
    const value = tokens[index]!.value;
    if (value === "{") depth += 1;
    else if (value === "}") {
      depth -= 1;
      if (depth === 0) return index;
    }
  }
  return tokens.length - 1;
}

export function extractSymbols(parsed: ParsedSource, filePath: string): SymbolDefinition[] {
  if (parsed.treeSitterUsed) {
    const syntaxSymbols = parsed.syntaxFacts.flatMap((fact) => {
      if ((fact.kind !== "function" && fact.kind !== "method") || !fact.name) return [];
      return [{
        name: fact.name,
        kind: fact.kind,
        filePath,
        lineStart: fact.lineStart,
        lineEnd: fact.lineEnd,
        startIndex: fact.startIndex,
        endIndex: fact.endIndex,
      }];
    });
    if (syntaxSymbols.length > 0) return syntaxSymbols;
  }
  const tokens = parsed.tokens;
  const definitions: SymbolDefinition[] = [];
  for (let index = 0; index < tokens.length; index += 1) {
    const keyword = tokens[index]!;
    const isGo = parsed.language === "go" && keyword.value === "func";
    const isRust = parsed.language === "rust" && keyword.value === "fn";
    if (!isGo && !isRust) continue;
    let nameIndex = index + 1;
    if (isGo && tokens[nameIndex]?.value === "(") {
      let depth = 1;
      nameIndex += 1;
      while (nameIndex < tokens.length && depth > 0) {
        if (tokens[nameIndex]?.value === "(") depth += 1;
        if (tokens[nameIndex]?.value === ")") depth -= 1;
        nameIndex += 1;
      }
    }
    const nameToken = tokens[nameIndex];
    if (nameToken?.kind !== "identifier") continue;
    let bodyIndex = nameIndex;
    while (bodyIndex < tokens.length && tokens[bodyIndex]?.value !== "{" && tokens[bodyIndex]?.value !== ";") bodyIndex += 1;
    if (tokens[bodyIndex]?.value !== "{") continue;
    const endIndex = findBlockEnd(tokens, bodyIndex);
    definitions.push({
      name: nameToken.value,
      kind: isGo && nameIndex !== index + 1 ? "method" : "function",
      filePath,
      lineStart: keyword.line,
      lineEnd: tokens[endIndex]?.line ?? keyword.line,
      startIndex: keyword.startIndex,
      endIndex: tokens[endIndex]?.endIndex ?? nameToken.endIndex,
    });
    index = Math.max(index, bodyIndex);
  }
  return definitions;
}

export function callsWithinSymbol(tokens: readonly SourceToken[], symbol: SymbolDefinition, symbolNames: ReadonlySet<string>): Array<{ callee: string; line: number }> {
  const calls: Array<{ callee: string; line: number }> = [];
  let low = 0;
  let high = tokens.length;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    if (tokens[middle]!.startIndex < symbol.startIndex) low = middle + 1;
    else high = middle;
  }
  for (let index = low; index < tokens.length && tokens[index]!.startIndex <= symbol.endIndex; index += 1) {
    const token = tokens[index]!;
    if (token.endIndex > symbol.endIndex || token.kind !== "identifier") continue;
    if (tokens[index + 1]?.value !== "(" || !symbolNames.has(token.value)) continue;
    calls.push({ callee: token.value, line: token.line });
  }
  return calls;
}

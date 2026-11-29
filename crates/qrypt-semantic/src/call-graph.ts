import type { ParsedSource } from "@qrypt/parsers";
import { callsWithinSymbol, extractSymbols, type SymbolDefinition } from "./symbols.js";

export interface CallEdge {
  readonly caller: SymbolDefinition;
  readonly callee: SymbolDefinition;
  readonly line: number;
  readonly resolution: "same-repository-name-match";
  readonly confidence: number;
}

export function buildCallGraph(sources: readonly { filePath: string; parsed: ParsedSource }[]): CallEdge[] {
  const sourceEntries = sources.map(({ filePath, parsed }) => ({ filePath, parsed, symbols: extractSymbols(parsed, filePath) }));
  const symbols = sourceEntries.flatMap(({ parsed, symbols }) => symbols.map((symbol) => ({ symbol, parsed })));
  const byName = new Map<string, typeof symbols>();
  for (const item of symbols) byName.set(item.symbol.name, [...(byName.get(item.symbol.name) ?? []), item]);
  const symbolNames = new Set(byName.keys());
  const result: CallEdge[] = [];
  const addResolvedCalls = (caller: SymbolDefinition, calls: readonly { callee: string; line: number }[]): void => {
    for (const call of calls) {
      const targets = byName.get(call.callee) ?? [];
      if (targets.length !== 1) continue;
      result.push({ caller, callee: targets[0]!.symbol, line: call.line, resolution: "same-repository-name-match", confidence: 0.55 });
    }
  };
  for (const { parsed, symbols: fileSymbols } of sourceEntries) {
    if (!parsed.treeSitterUsed) {
      for (const caller of fileSymbols) addResolvedCalls(caller, callsWithinSymbol(parsed.tokens, caller, symbolNames));
      continue;
    }
    const definitions = [...fileSymbols].sort((left, right) => left.startIndex - right.startIndex || right.endIndex - left.endIndex);
    const calls = parsed.syntaxFacts.filter((fact) => fact.kind === "call" && fact.name).sort((left, right) => left.startIndex - right.startIndex);
    const active: SymbolDefinition[] = [];
    let definitionIndex = 0;
    for (const fact of calls) {
      while (definitionIndex < definitions.length && definitions[definitionIndex]!.startIndex <= fact.startIndex) {
        const next = definitions[definitionIndex++]!;
        while (active.length && active.at(-1)!.endIndex < next.startIndex) active.pop();
        active.push(next);
      }
      while (active.length && active.at(-1)!.endIndex < fact.endIndex) active.pop();
      const caller = active.at(-1);
      if (!caller || fact.startIndex < caller.startIndex || fact.endIndex > caller.endIndex) continue;
      const callee = fact.name!.split(/(?:\.|::|->)/u).at(-1) ?? fact.name!;
      if (symbolNames.has(callee)) addResolvedCalls(caller, [{ callee, line: fact.lineStart }]);
    }
  }
  return result.sort((a, b) => a.caller.filePath.localeCompare(b.caller.filePath) || a.line - b.line || a.callee.name.localeCompare(b.callee.name));
}

export function buildSymbolIndex(sources: readonly { filePath: string; parsed: ParsedSource }[]): SymbolDefinition[] {
  return sources.flatMap(({ filePath, parsed }) => extractSymbols(parsed, filePath))
    .sort((a, b) => a.filePath.localeCompare(b.filePath) || a.lineStart - b.lineStart || a.name.localeCompare(b.name));
}

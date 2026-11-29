import type { SourceLanguage, SourceToken } from "./types.js";

const isIdentifierStart = (value: string): boolean => /[A-Za-z_$\p{L}]/u.test(value);
const isIdentifierPart = (value: string): boolean => /[A-Za-z0-9_$\p{L}\p{N}]/u.test(value);

function isEscaped(source: string, index: number): boolean {
  let slashes = 0;
  for (let cursor = index - 1; cursor >= 0 && source[cursor] === "\\"; cursor -= 1) slashes += 1;
  return slashes % 2 === 1;
}

function skipBlockComment(source: string, start: number): number {
  let depth = 1;
  let cursor = start + 2;
  while (cursor < source.length && depth > 0) {
    if (source.startsWith("/*", cursor)) { depth += 1; cursor += 2; }
    else if (source.startsWith("*/", cursor)) { depth -= 1; cursor += 2; }
    else cursor += 1;
  }
  return cursor;
}

/** Tokenizes source while dropping comments; this lexical fallback is not a substitute for a language AST. */
export function lexSource(source: string, language: SourceLanguage): SourceToken[] {
  const tokens: SourceToken[] = [];
  const lineStarts = [0];
  for (let i = 0; i < source.length; i += 1) if (source[i] === "\n") lineStarts.push(i + 1);
  const location = (index: number): { line: number; column: number } => {
    let low = 0; let high = lineStarts.length;
    while (low < high) { const middle = (low + high) >>> 1; if (lineStarts[middle]! <= index) low = middle + 1; else high = middle; }
    const lineIndex = Math.max(0, low - 1);
    return { line: lineIndex + 1, column: index - lineStarts[lineIndex]! + 1 };
  };

  for (let i = 0; i < source.length;) {
    const char = source[i]!;
    if (/\s/u.test(char)) { i += 1; continue; }
    if (language === "python" && char === "#") { while (i < source.length && source[i] !== "\n") i += 1; continue; }
    if (char === "/" && source[i + 1] === "/") { while (i < source.length && source[i] !== "\n") i += 1; continue; }
    if (char === "/" && source[i + 1] === "*") { i = skipBlockComment(source, i); continue; }

    const rawStart = i;
    let kind: SourceToken["kind"];
    let value: string;
    if (char === "'" || char === "\"" || (char.charCodeAt(0) === 96 && language !== "rust")) {
      const quote = char;
      i += 1;
      while (i < source.length) {
        if (source[i] === quote && !isEscaped(source, i)) { i += 1; break; }
        if (quote !== "`" && source[i] === "\n" && !isEscaped(source, i)) break;
        i += 1;
      }
      kind = "string";
      value = source.slice(rawStart, i);
    } else if (isIdentifierStart(char)) {
      i += 1;
      while (i < source.length && isIdentifierPart(source[i]!)) i += 1;
      kind = "identifier";
      value = source.slice(rawStart, i);
    } else if (/[0-9]/u.test(char)) {
      i += 1;
      while (i < source.length && /[A-Za-z0-9_.]/u.test(source[i]!)) i += 1;
      kind = "number";
      value = source.slice(rawStart, i);
    } else {
      const operator = ["::", "->", "=>", "...", "==", "!=", "<=", ">=", "&&", "||", "??", "?."].find((item) => source.startsWith(item, i));
      i += operator?.length ?? 1;
      kind = "punctuation";
      value = source.slice(rawStart, i);
    }
    const { line, column } = location(rawStart);
    tokens.push({ kind, value, startIndex: rawStart, endIndex: i, line, column });
  }
  return tokens;
}

export function maskCommentsPreserveStrings(source: string, language: SourceLanguage): string {
  const chars = source.split("");
  const tokens = lexSource(source, language);
  let cursor = 0;
  for (const token of tokens) {
    while (cursor < token.startIndex) {
      if (chars[cursor] !== "\n" && chars[cursor] !== "\r") chars[cursor] = " ";
      cursor += 1;
    }
    cursor = token.endIndex;
  }
  while (cursor < chars.length) {
    if (chars[cursor] !== "\n" && chars[cursor] !== "\r") chars[cursor] = " ";
    cursor += 1;
  }
  return chars.join("");
}

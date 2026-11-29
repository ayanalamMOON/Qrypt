import { sha256, stableId, type Finding } from "@qrypt/core";
import { maskCommentsPreserveStrings, type ParsedSource } from "@qrypt/parsers";
import { confidenceFor } from "./confidence.js";
import { BUILTIN_RULES, validateRuleSet, type CryptoRule } from "./rules.js";
import { getAlgorithm } from "@qrypt/standards";

export interface RuleMatchContext {
  readonly repositoryId: string;
  readonly filePath: string;
  readonly source: string;
  readonly parsed: ParsedSource;
  readonly includeConfiguration?: boolean;
}

function maskStrings(source: string, parsed: ParsedSource): string {
  const chars = source.split("");
  for (const token of parsed.tokens) if (token.kind === "string") {
    for (let i = token.startIndex; i < token.endIndex; i += 1) if (chars[i] !== "\n" && chars[i] !== "\r") chars[i] = " ";
  }
  return chars.join("");
}

function configurationText(source: string, parsed: ParsedSource): string {
  if (parsed.language !== "typescript" && parsed.language !== "javascript" && parsed.language !== "python") {
    return maskCommentsPreserveStrings(source, parsed.language);
  }
  return maskCommentsPreserveStrings(source, parsed.language);
}

function lineAt(lineStarts: readonly number[], index: number): number {
  let low = 0;
  let high = lineStarts.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (lineStarts[middle]! <= index) low = middle + 1;
    else high = middle;
  }
  return Math.max(1, low);
}

function findingFor(rule: CryptoRule, context: RuleMatchContext, index: number, matched: string, lineStarts: readonly number[]): Finding {
  const line = lineAt(lineStarts, index);
  const syntaxValid = !context.parsed.diagnostics.some((diagnostic) => diagnostic.code === "SYNTAX_ERRORS");
  const registryStatus = getAlgorithm(rule.algorithmId)?.quantumStatus;
  const quantumReadiness = registryStatus === "quantum-vulnerable" ? "quantum-vulnerable"
    : registryStatus === "post-quantum" ? "post-quantum"
      : "unknown";
  return {
    findingId: stableId("fnd", [context.repositoryId, context.filePath, rule.id, line, matched].join("\0")),
    repositoryId: context.repositoryId,
    algorithmId: rule.algorithmId,
    cryptographicRole: rule.role,
    filePath: context.filePath,
    evidence: [{
      filePath: context.filePath,
      lineStart: line,
      lineEnd: lineAt(lineStarts, index + Math.max(0, matched.length - 1)),
      snippetHash: sha256(matched),
      description: "Matched deterministic rule " + rule.id,
    }],
    detectionMethod: rule.detectionMethod,
    confidence: confidenceFor(rule.detectionMethod, { syntaxValid }),
    ruleVersion: rule.version,
    standardsReferences: [...rule.standardsReferences],
    severity: rule.severity,
    quantumReadiness,
    title: rule.algorithmName + " cryptographic use detected",
    rationale: rule.rationale,
  };
}

export class CryptoRuleEngine {
  private readonly rules: readonly CryptoRule[];
  constructor(rules: readonly CryptoRule[] = BUILTIN_RULES) { this.rules = validateRuleSet(rules); }

  match(context: RuleMatchContext): Finding[] {
    const code = maskStrings(configurationText(context.source, context.parsed), context.parsed);
    const config = configurationText(context.source, context.parsed);
    const lineStarts = [0];
    for (let index = 0; index < context.source.length; index += 1) if (context.source[index] === "\n") lineStarts.push(index + 1);
    const findings: Finding[] = [];
    const seen = new Set<string>();
    for (const rule of this.rules) {
      if (rule.detectionMethod === "configuration" && !context.includeConfiguration) continue;
      const subject = rule.detectionMethod === "configuration" ? config : code;
      for (const pattern of rule.patterns) {
        const matcher = new RegExp(pattern.source, pattern.flags.replace(/[gy]/gu, "" ) + "g");
        for (const match of subject.matchAll(matcher)) {
          const index = match.index;
          if (index === undefined || !match[0]) continue;
          const line = lineAt(lineStarts, index);
          const key = [context.filePath, line, rule.algorithmId, rule.role].join(":");
          if (seen.has(key)) continue;
          seen.add(key);
          findings.push(findingFor(rule, context, index, match[0], lineStarts));
        }
      }
    }
    return findings.sort((a, b) => (a.evidence[0]?.lineStart ?? 0) - (b.evidence[0]?.lineStart ?? 0) || a.algorithmId.localeCompare(b.algorithmId));
  }
}

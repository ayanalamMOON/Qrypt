import type { SourceToken } from "@qrypt/parsers";

export interface HeuristicFlow {
  readonly sourceSymbol: string;
  readonly sinkSymbol: string;
  readonly line: number;
  readonly confidence: number;
  readonly method: "same-function-token-proximity";
}

const sourceNames = /^(?:generate|new|from|load|read|decode|parse|derive)[A-Z_]/u;
const sinkNames = /^(?:sign|verify|encrypt|decrypt|seal|open|exchange|derive|write|send)[A-Z_]/u;

/** Reports only a weak same-function name proximity hint; this is not taint analysis. */
export function heuristicCryptoFlows(tokens: readonly SourceToken[]): HeuristicFlow[] {
  const calls = tokens.filter((token, index) => token.kind === "identifier" && tokens[index + 1]?.value === "(");
  const sources = calls.filter((token) => sourceNames.test(token.value));
  const sinks = calls.filter((token) => sinkNames.test(token.value));
  const flows: HeuristicFlow[] = [];
  for (const source of sources) for (const sink of sinks) {
    if (sink.startIndex <= source.startIndex || sink.line - source.line > 40) continue;
    flows.push({ sourceSymbol: source.value, sinkSymbol: sink.value, line: sink.line, confidence: 0.2, method: "same-function-token-proximity" });
  }
  return flows;
}

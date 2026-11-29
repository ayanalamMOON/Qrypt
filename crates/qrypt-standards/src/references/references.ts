import { sha256, stableId } from "@qrypt/core";
import type { StandardRecord } from "../registry.js";

export interface StandardSection {
  readonly sectionId: string;
  readonly standardId: string;
  readonly heading: string;
  readonly level: number;
  readonly startLine: number;
  readonly endLine: number;
  readonly text: string;
  readonly contentHash: string;
}

function hashText(text: string): string {
  return sha256(text);
}

function lineOffset(value: string, position: number): number { return value.slice(0, position).split("\n").length - 1; }

export function splitMarkdownStandard(record: StandardRecord, text: string, maximumCharacters = 8_000): StandardSection[] {
  const lines = text.replace(/\r\n?/gu, "\n").split("\n");
  const sections: StandardSection[] = [];
  let heading = record.title;
  let level = 0;
  let startLine = 1;
  let content: string[] = [];
  const flush = (endLine: number): void => {
    const body = content.join("\n").trim();
    if (body) {
      const value = heading + "\n" + body;
      const bodyOffset = Math.max(0, endLine - content.length + 1);
      const prefixLength = heading.length + 1;
      for (let offset = 0; offset < value.length; offset += maximumCharacters) {
        const chunk = value.slice(offset, offset + maximumCharacters);
        const sectionId = stableId("sec", record.id + ":" + startLine + ":" + offset + ":" + chunk);
        const from = Math.max(0, offset - prefixLength);
        const to = Math.max(0, Math.min(body.length, offset + chunk.length - prefixLength));
        const chunkStart = bodyOffset + lineOffset(body, from) + 1;
        const chunkEnd = bodyOffset + lineOffset(body, to) + 1;
        sections.push({ sectionId, standardId: record.id, heading, level, startLine: chunkStart, endLine: Math.max(chunkStart, chunkEnd), text: chunk, contentHash: hashText(chunk) });
      }
    }
    content = [];
  };
  for (let index = 0; index < lines.length; index += 1) {
    const match = lines[index]!.match(/^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/u);
    if (!match) { content.push(lines[index]!); continue; }
    flush(index);
    heading = match[2]!.trim();
    level = match[1]!.length;
    startLine = index + 1;
  }
  flush(lines.length);
  return sections;
}

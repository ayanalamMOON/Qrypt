import { sha256, stableId } from "@qrypt/core";

export interface DocumentInput {
  readonly documentId: string;
  readonly text: string;
  readonly title?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface TextChunk {
  readonly chunkId: string;
  readonly documentId: string;
  readonly index: number;
  readonly heading?: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly content: string;
  readonly contentHash: string;
  readonly metadata: Readonly<Record<string, unknown>>;
}

export interface ChunkOptions {
  readonly maxCharacters?: number;
  readonly overlapCharacters?: number;
  readonly maxChunks?: number;
}

function splitLongBlock(block: string, limit: number): string[] {
  const parts: string[] = [];
  let remaining = block.trim();
  while (remaining.length > limit) {
    let boundary = remaining.lastIndexOf(" ", limit);
    if (boundary < limit * 0.55) boundary = limit;
    parts.push(remaining.slice(0, boundary).trim());
    remaining = remaining.slice(Math.max(1, boundary)).trim();
  }
  if (remaining) parts.push(remaining);
  return parts;
}

export function chunkDocument(document: DocumentInput, options: ChunkOptions = {}): TextChunk[] {
  const maxCharacters = Math.max(256, Math.min(options.maxCharacters ?? 1_600, 8_000));
  const overlap = Math.max(0, Math.min(options.overlapCharacters ?? 160, Math.floor(maxCharacters / 3)));
  const maxChunks = options.maxChunks ?? 50_000;
  const lines = document.text.replace(/\r\n?/gu, "\n").split("\n");
  const blocks: Array<{ heading?: string; startLine: number; endLine: number; text: string }> = [];
  let heading: string | undefined;
  let startLine = 1;
  let buffer: string[] = [];
  const flush = (endLine: number): void => {
    const text = buffer.join("\n").trim();
    if (text) blocks.push({ ...(heading ? { heading } : {}), startLine, endLine, text });
    buffer = [];
  };
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]!;
    const headingMatch = line.match(/^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/u);
    if (headingMatch) {
      flush(index);
      heading = headingMatch[2]!.trim();
      startLine = index + 1;
      continue;
    }
    if (!line.trim()) { flush(index + 1); startLine = index + 2; continue; }
    if (!buffer.length) startLine = index + 1;
    buffer.push(line);
  }
  flush(lines.length);

  const chunks: TextChunk[] = [];
  for (const block of blocks) {
    const parts = block.text.length <= maxCharacters ? [block.text] : splitLongBlock(block.text, maxCharacters);
    let prior = "";
    for (let index = 0; index < parts.length; index += 1) {
      let content = parts[index]!;
      if (index > 0 && overlap > 0 && prior) content = prior.slice(-overlap) + "\n" + content;
      const contentHash = sha256(content);
      const chunkIndex = chunks.length;
      chunks.push({
        chunkId: stableId("chk", document.documentId + ":" + chunkIndex + ":" + contentHash),
        documentId: document.documentId,
        index: chunkIndex,
        ...(block.heading ? { heading: block.heading } : {}),
        startLine: block.startLine,
        endLine: block.endLine,
        content,
        contentHash,
        metadata: Object.freeze({ ...(document.metadata ?? {}), ...(document.title ? { title: document.title } : {}) }),
      });
      prior = parts[index]!;
      if (chunks.length >= maxChunks) return chunks;
    }
  }
  return chunks;
}

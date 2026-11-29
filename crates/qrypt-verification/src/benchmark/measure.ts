import { performance } from "node:perf_hooks";
import { createHash } from "node:crypto";
import { throwIfAborted } from "@qrypt/core";

export interface BenchmarkResult {
  readonly operationId: string;
  readonly warmups: number;
  readonly samples: number;
  readonly minimumMs: number;
  readonly medianMs: number;
  readonly p95Ms: number;
  readonly maximumMs: number;
  readonly throughputPerSecond: number;
  readonly outputDigest: string;
}

export async function benchmarkOperation(operationId: string, operation: () => Promise<string>, options: {
  readonly warmups?: number;
  readonly samples?: number;
  readonly signal?: AbortSignal;
} = {}): Promise<BenchmarkResult> {
  const warmups = Math.max(0, Math.min(options.warmups ?? 3, 100));
  const sampleCount = Math.max(1, Math.min(options.samples ?? 30, 10_000));
  for (let index = 0; index < warmups; index += 1) {
    throwIfAborted(options.signal);
    await operation();
  }
  const timings: number[] = [];
  const outputs = createHash("sha256");
  for (let index = 0; index < sampleCount; index += 1) {
    throwIfAborted(options.signal);
    const start = performance.now();
    const output = await operation();
    timings.push(performance.now() - start);
    outputs.update(output).update("\n");
  }
  timings.sort((a, b) => a - b);
  const total = timings.reduce((sum, time) => sum + time, 0);
  const percentile = (fraction: number): number => timings[Math.min(timings.length - 1, Math.ceil(timings.length * fraction) - 1)] ?? 0;
  return {
    operationId,
    warmups,
    samples: sampleCount,
    minimumMs: timings[0] ?? 0,
    medianMs: percentile(0.5),
    p95Ms: percentile(0.95),
    maximumMs: timings[timings.length - 1] ?? 0,
    throughputPerSecond: total === 0 ? 0 : sampleCount / (total / 1_000),
    outputDigest: outputs.digest("hex"),
  };
}

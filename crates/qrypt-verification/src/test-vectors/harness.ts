import { z } from "zod";
import { sha256 } from "@qrypt/core";

export const KnownAnswerVectorSchema = z.object({
  vectorId: z.string().min(1),
  algorithmId: z.string().min(1),
  standardId: z.string().optional(),
  input: z.string(),
  expectedOutput: z.string(),
  provenance: z.string().url(),
}).strict();
export type KnownAnswerVector = z.infer<typeof KnownAnswerVectorSchema>;

export interface VectorResult {
  readonly vectorId: string;
  readonly passed: boolean;
  readonly actualOutputHash: string;
  readonly expectedOutputHash: string;
}

export async function runKnownAnswerVector(
  vector: KnownAnswerVector,
  implementation: (algorithmId: string, input: string) => Promise<string>,
): Promise<VectorResult> {
  const validated = KnownAnswerVectorSchema.parse(vector);
  const actual = await implementation(validated.algorithmId, validated.input);
  return {
    vectorId: validated.vectorId,
    passed: actual === validated.expectedOutput,
    actualOutputHash: sha256(actual),
    expectedOutputHash: sha256(validated.expectedOutput),
  };
}

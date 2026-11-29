import { access } from "node:fs/promises";
import path from "node:path";

export type VerificationProfileId = "cargo-test" | "go-test" | "pnpm-test" | "npm-test" | "pytest";

export interface VerificationProfile {
  readonly id: VerificationProfileId;
  readonly executable: string;
  readonly args: readonly string[];
  readonly cwd: ".";
  readonly description: string;
}

const PROFILES: Readonly<Record<VerificationProfileId, VerificationProfile>> = {
  "cargo-test": { id: "cargo-test", executable: "cargo", args: ["test", "--locked"], cwd: ".", description: "Compile and run Rust tests using the lockfile." },
  "go-test": { id: "go-test", executable: "go", args: ["test", "./..."], cwd: ".", description: "Compile and run Go tests for all modules." },
  "pnpm-test": { id: "pnpm-test", executable: "pnpm", args: ["test"], cwd: ".", description: "Run the repository's declared pnpm test script." },
  "npm-test": { id: "npm-test", executable: "npm", args: ["test", "--", "--run"], cwd: ".", description: "Run the repository's declared npm test script." },
  pytest: { id: "pytest", executable: "python", args: ["-m", "pytest", "-q"], cwd: ".", description: "Run pytest without installing dependencies." },
};

export async function inferVerificationProfiles(rootPath: string): Promise<VerificationProfile[]> {
  const exists = async (file: string): Promise<boolean> => access(path.join(rootPath, file)).then(() => true, () => false);
  const profiles: VerificationProfile[] = [];
  if (await exists("Cargo.toml")) profiles.push(PROFILES["cargo-test"]);
  if (await exists("go.mod")) profiles.push(PROFILES["go-test"]);
  if (await exists("pnpm-workspace.yaml")) profiles.push(PROFILES["pnpm-test"]);
  else if (await exists("package.json")) profiles.push(PROFILES["npm-test"]);
  if (await exists("pyproject.toml") || await exists("pytest.ini")) profiles.push(PROFILES.pytest);
  return profiles;
}

export function verificationProfile(id: VerificationProfileId): VerificationProfile { return PROFILES[id]; }

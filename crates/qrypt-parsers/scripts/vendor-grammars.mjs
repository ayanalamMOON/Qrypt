import { createHash } from "node:crypto";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const grammarNames = ["go", "rust", "typescript", "tsx", "javascript", "python"];
const packageManifestUrl = import.meta.resolve("@2h2d/tree-sitter-wasms/manifest.json");
const packageManifestPath = fileURLToPath(packageManifestUrl);
const packageRoot = path.dirname(packageManifestPath);
const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const runtimePackagePath = path.join(path.dirname(fileURLToPath(import.meta.resolve("web-tree-sitter"))), "package.json");
const wasmDirectory = path.join(projectRoot, "grammars", "wasm");
const licenseDirectory = path.join(projectRoot, "grammars", "licenses");
const sourceManifest = JSON.parse(await readFile(packageManifestPath, "utf8"));
const runtimePackage = JSON.parse(await readFile(runtimePackagePath, "utf8"));
const selected = sourceManifest.grammars.filter((grammar) => grammarNames.includes(grammar.name));

if (selected.length !== grammarNames.length) throw new Error("The pinned Tree-sitter WASM package is missing one or more required grammars");
await mkdir(wasmDirectory, { recursive: true });
await mkdir(licenseDirectory, { recursive: true });

for (const grammar of selected) {
  const binaryName = grammar.file;
  const sourcePath = path.join(packageRoot, "wasm", binaryName);
  const binary = await readFile(sourcePath);
  const digest = createHash("sha256").update(binary).digest("hex");
  if (digest !== grammar.sha256 || binary.byteLength !== grammar.bytes) throw new Error(`Pinned grammar integrity check failed for ${grammar.name}`);
  await copyFile(sourcePath, path.join(wasmDirectory, binaryName));
  const licenseName = grammar.name === "tsx" ? "typescript" : grammar.name;
  await copyFile(path.join(packageRoot, "LICENSES", `${licenseName}.txt`), path.join(licenseDirectory, `${grammar.name}.txt`));
}
await copyFile(path.join(packageRoot, "LICENSE"), path.join(licenseDirectory, "wasm-collection-MIT.txt"));

const lock = {
  schemaVersion: 1,
  package: sourceManifest.package,
  toolchain: sourceManifest.toolchain,
  runtime: { package: "web-tree-sitter", version: runtimePackage.version },
  grammars: selected,
};
await writeFile(path.join(projectRoot, "grammars", "grammar.lock.json"), `${JSON.stringify(lock, null, 2)}\n`, "utf8");
console.log(`Vendored ${selected.length} pinned Tree-sitter WASM grammars.`);

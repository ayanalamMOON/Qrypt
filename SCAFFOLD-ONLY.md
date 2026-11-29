# Implementation status

The repository has moved beyond its original scaffold-only state. The 13 packages under `crates/` contain an experimental TypeScript implementation of the Qrypt library layer, including the Qrypt Modular Kernel, repository scanner, deterministic rules, graph, standards registry, local inference adapter, retrieval, storage, migration planning, export, and verification orchestration.

The CLI at `apps/cli` now provides a complete local scanning and report-generation flow. The following product surfaces remain scaffold placeholders: `apps/daemon`, `apps/web`, and `apps/vscode-extension`.

## Validation status

- The crate packages compile and emit ESM bundles and TypeScript declarations.
- No test suite, end-to-end application run, independent security review, or cryptographic assurance review has been completed.
- Go, Rust, TypeScript, TSX, JavaScript, and Python Tree-sitter WASM grammars are bundled, checksum-pinned, and licensed under `crates/qrypt-parsers/grammars/`. The parser reports a diagnostic when it falls back to lexical parsing or reaches its per-file syntax-fact limit.
- Repository scans have configurable per-file and total byte limits; the HTML report embeds a responsive subset of the full graph while the JSON artifact retains the complete graph.
- The built-in standards registry is metadata only. Locally imported reference documents are marked unverified until their source and redistribution rights are reviewed.
- Qrypt does not implement cryptographic primitives. Findings and migration plans are advisory and require engineering review.

Do not treat a successful build, scanner finding, migration proposal, or verification command as proof of cryptographic security or production readiness.

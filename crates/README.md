# Qrypt library packages

The directory name `crates/` is retained for path compatibility. These are TypeScript ESM workspace packages, not Rust crates. Each package exports its public API from `src/index.ts` and its QMK module factory from `src/module.ts`.

| Package | Responsibility |
| --- | --- |
| `qrypt-core` | Shared Zod contracts, stable identifiers, events, logging, permissions, and QMK lifecycle/kernel. |
| `qrypt-parsers` | Source language selection, tokenization, bundled checksum-pinned Tree-sitter WASM grammars, and diagnostic lexical fallback. |
| `qrypt-semantic` | Symbol/call graph heuristics and dependency manifest parsing. |
| `qrypt-standards` | Curated algorithm and standard metadata, migration mappings, local document ingestion, and reference sectioning. |
| `qrypt-rules` | Deterministic cryptographic API and configuration rules with evidence-backed findings. |
| `qrypt-scanner` | Read-only repository traversal, source/config analysis, Git metadata, indexing summary, and watch mode. |
| `qrypt-graph` | Repository relationship graph, traversal, impact summaries, and deterministic serialization. |
| `qrypt-rag` | Text chunking, local BM25 retrieval, embedding helpers, and citation validation. |
| `qrypt-intelligence` | Loopback-first Ollama adapter and evidence-constrained investigation output. |
| `qrypt-storage` | Local SQLite/WASM metadata, standards document search, repositories/findings, and audit chain. |
| `qrypt-migration` | Advisory migration plans, human-reviewed transitions, patch drafts, and isolated worktree helpers. |
| `qrypt-cbom` | CycloneDX CBOM and SARIF export. |
| `qrypt-verification` | Approved command runner, verification profiles/reports, benchmark, vector, and interoperability harnesses. |

Build the implemented packages with:

```sh
pnpm -r --filter "./crates/**" build
```

All packages currently declare `experimental` QMK status. The CLI is implemented as a local-first application; the daemon, web dashboard, and editor extension remain scaffold placeholders. The grammar bundle is described in [the parser package](qrypt-parsers/grammars/README.md). See [the root implementation status](../SCAFFOLD-ONLY.md) for validation limits.

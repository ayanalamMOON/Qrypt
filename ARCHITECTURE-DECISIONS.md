# Architecture decisions

## AD-001: TypeScript and Node.js replace Rust

The product runtime is Node.js 26 LTS with TypeScript ESM. The original `crates/` path is retained for continuity but contains ordinary pnpm workspace packages. No Cargo manifests or Rust source files are present.

## AD-002: Qrypt Modular Kernel (QMK)

QMK is a lightweight project-specific architecture convention. It defines explicit module manifests, capability contracts, lifecycle hooks, typed events, dependency direction, and adapters. It is not a general-purpose framework dependency and does not rely on decorator magic or runtime reflection.

## AD-003: Local-first inference

Ollama is the initial local inference adapter. Model access is abstracted behind a provider contract. No hosted inference fallback is allowed by default.

## AD-004: Deterministic analysis before LLM reasoning

AST parsing, rule matching, dependency inspection, graph traversal and schema validation provide the evidence base. LLM components explain and plan; they do not decide cryptographic security status.

## AD-005: SQLite-first persistence

SQLite and FTS5 are the default local persistence/search layer. Vector indexes and external databases remain optional adapters.

## AD-006: Human-controlled migration

Generated patches are written to isolated worktrees. The original repository is never modified automatically. Applying changes requires explicit developer approval.

## AD-007: Research isolation

Python is retained only for reproducible ML and evaluation experiments. Production runtime services remain in TypeScript unless a future decision record justifies otherwise.

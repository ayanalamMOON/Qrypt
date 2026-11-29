# qrypt-scanner

Bounded, read-only repository discovery and cryptographic plus application-security source/configuration analysis. The scanner applies deterministic rules, uses bundled Tree-sitter grammars where available, inventories supported dependency manifests, and builds symbol/call relationships for the knowledge graph. Static code-security patterns are conditional risk signals; they do not confirm taint, runtime reachability, exploitability, or dependency CVEs.

This is a TypeScript ESM workspace package in the retained `crates/` directory. It is **not** a Rust crate. The walker skips symbolic links and honors exclusions, depth/file limits, a per-file size limit, and a configurable total source-byte budget. Scan diagnostics make skipped files and lexical fallbacks visible. The scanner does not execute repository code.

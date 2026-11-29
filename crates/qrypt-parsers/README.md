# qrypt-parsers

Tree-sitter-backed parsing adapters for Go, Rust, TypeScript, TSX, JavaScript/JSX, and Python. The package vendors the generated WASM grammar binaries under `grammars/wasm/`, records their upstream repository, exact tag/commit and SHA-256 in `grammars/grammar.lock.json`, and preserves each upstream license under `grammars/licenses/`.

The runtime is pinned to `web-tree-sitter` 0.26.11, matching the grammar build toolchain. `SourceParser` loads bundled grammars by default and honors `QRYPT_GRAMMAR_<LANGUAGE>` or explicit config paths as overrides. It returns bounded syntax facts for declarations, calls, types and imports; scanner rule matches remain deterministic and lexical evidence remains visible even when source syntax has errors.

Regenerate the vendored WASM assets from the locked package with:

```sh
pnpm --filter @qrypt/parsers vendor:grammars
```

The parser does not execute repository code. Configuration formats are analyzed lexically with the code grammars disabled. Unsupported languages and grammar load failures are reported as lexical fallback diagnostics.

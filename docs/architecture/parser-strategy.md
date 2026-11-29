# Parser strategy

The initial parser layer uses `web-tree-sitter` and WebAssembly grammar artifacts to avoid requiring native Node addons for every language parser. TypeScript additionally uses the TypeScript compiler API for semantic information. Grammar binaries must be version-pinned, license-reviewed and checksum-verified. Do not silently download grammar binaries during a repository scan.

The package manifest intentionally does not include per-language native `tree-sitter-*` bindings. If a native adapter is added later, document platform support, build requirements, binary provenance and fallback behavior.

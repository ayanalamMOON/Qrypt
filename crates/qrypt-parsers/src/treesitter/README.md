# Tree-sitter adapter

`../treesitter.ts` initializes the matching web runtime, loads each package-bundled WASM grammar, returns bounded syntax facts, and disposes parser and language handles. Parsing failures fall back to lexical evidence with a diagnostic. See the package-level parser README for grammar provenance and regeneration.

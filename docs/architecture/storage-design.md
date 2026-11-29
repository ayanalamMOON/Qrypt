# Storage design

The default local persistence target is SQLite through a WebAssembly-backed adapter (`sql.js`) to keep the initial runtime free of an additional native database addon. The implementation must persist database snapshots atomically, protect against partial writes, and bound database size. Evaluate FTS5 availability in the selected WASM build before relying on it. If full-text search is unavailable, provide a tested lexical-index adapter.

The storage abstraction must permit a future native SQLite adapter if benchmarks justify the trade-off. Do not claim that the WASM approach is faster than native SQLite without measuring it.

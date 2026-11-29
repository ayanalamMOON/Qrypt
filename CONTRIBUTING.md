# Contributing

This is a scaffold-first repository. Before implementation, read `QMK-OVERVIEW.md`, `ARCHITECTURE-DECISIONS.md` and `docs/architecture/`.

## Conventions

- TypeScript ESM for product runtime packages.
- Python only for research/evaluation tooling.
- Keep package boundaries explicit and avoid circular dependencies.
- Add or update contract schemas before changing cross-package interfaces.
- Every detection rule needs positive and negative fixtures.
- Every LLM recommendation must be evidence-grounded and uncertainty-aware.
- Never add automatic source modification without explicit approval and isolated verification.
- Do not commit real private keys, credentials, proprietary repositories or restricted standards copies.

# CLI commands

Command registration is split by user task. `scan` accepts local folders or GitHub clone URLs and creates the HTML report bundle; `report`, `inventory`, `graph`, and `cbom` expose artifact workflows; `explain` is local Ollama-only; `migration` creates a deterministic plan; `migrate` drafts a constrained local-LLM patch and only applies it to a detached worktree after typed approval; and `verify` asks for separate approval before it runs repository commands. Neither migration command runs tests.

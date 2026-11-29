# Qrypt CLI

The CLI runs locally and uses deterministic cryptographic and application-security rules as the source of findings. On `scan`, it uses the configured local Ollama model (`qwen3.5:4b` by default) for evidence-grounded finding notes and a bounded project-level review of source excerpts, dependencies, symbols, and same-repository call edges. It writes a self-contained HTML report, `security-review.json`, graph JSON, CBOM, and GitHub-compatible SARIF, then opens the report in the system browser. The report overview uses the inspected repository's root manifest or README description, then falls back to the local model's project review or scan-specific inventory context. Model output is advisory. Qrypt never downloads or substitutes a model and does not fall back to a hosted service.

## Commands

```sh
qrypt init [directory]
qrypt doctor [root]
qrypt scan [local-path-or-github-url] [--ref branch] [--config file] [--output directory] [--max-total-bytes count] [--no-ai] [--no-open]
qrypt report <scan.json> [--no-ai] [--no-open]
qrypt inventory [root] [--json]
qrypt graph <scan.json> [--output file]
qrypt cbom <scan.json> [--output file]
qrypt explain <scan.json> <finding-id>
qrypt migration <scan.json> [finding-id ...] [--target algorithm]
qrypt migrate <scan.json> <finding-id> [--target algorithm] [--apply]
qrypt verify [root] [--worktree directory] [--execute]
```

Run `qrypt` with no arguments in a terminal to open the interactive workbench. Use the arrow keys and Enter to navigate; press Ctrl+C to go back or exit. Prompts update in place and keep completed selections in the terminal scrollback. Under **Inspect a repository**, choose one of two explicit input methods: paste a local folder path or paste a GitHub repository URL. The scan wizard uses project defaults or lets you customize the model, local AI notes, file and byte limits, output folder, and whether the report opens after the scan.

The interactive launcher also includes report generation, full graph and CBOM export, finding explanations, migration plans and patch drafts, verification-profile discovery, isolated-worktree verification, inventory, setup, and dependency diagnostics. Existing command-line subcommands and flags remain available for automation and scripts; use `qrypt --help` to list them.

From the workspace:

```sh
pnpm --filter @qrypt/cli dev
```

To run a direct scan without the menu:

```sh
pnpm --filter @qrypt/cli exec tsx src/index.ts scan "C:\path\to\repository" --max-ai-findings 3
```

`scan` accepts a local folder or a GitHub repository URL such as `https://github.com/owner/repository`. GitHub checkouts are saved under `~/.qrypt/checkouts/`; HTTPS private repository access uses the Git credential helper configured on the machine, and SSH clone URLs use the local SSH agent. Qrypt never accepts credentials embedded in a URL. Reports for GitHub sources are saved under `~/.qrypt/reports/`; local scans default to `.qrypt/reports/` in the repository. A supplied report directory must be empty. Remote repository configuration is not loaded unless an explicit `--config` is passed.

`scan` defaults to a 256 MB total source-byte budget and a 2 MB per-file limit; `--max-total-bytes` or `maxTotalScanBytes` in config changes the total budget. `results.sarif` can be uploaded to GitHub Code Scanning from a repository workflow. The HTML is self-contained, uses no remote assets, and includes a bounded graph of files, dependencies, crypto assets, and findings; `qrypt-graph.json` retains the complete graph. Security findings include CWE/OWASP tags, conditional attack-path overviews, impacts, and mitigation steps. Static matches do not prove exploitability, and Qrypt does not query dependency advisories or execute repository code.

`migrate` asks only the configured local Ollama model for a constrained diff against evidence files, saves a reviewable `.patch` and metadata JSON, and never runs project tests. With `--apply`, it requires typing `APPLY`, creates a detached Qrypt-managed worktree, and applies the diff there. The source checkout stays unchanged; the generated worktree is marked unverified until you review and test it yourself.

`verify` is read-only unless `--execute` is supplied. Execution requires a terminal, a worktree inside the Qrypt-managed worktree root, and typing `RUN` for each command. Build/test success is not cryptographic certification.

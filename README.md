# Qrypt

**A local-first security workbench for understanding application code, dependencies, and cryptographic use.**

Qrypt inspects a local repository or GitHub project, detects selected security and cryptographic patterns, connects findings to source evidence and project structure, and creates a reviewable report. It combines deterministic rules with optional, evidence-constrained analysis from a local Ollama model.

Post-quantum readiness is one part of Qrypt's broader security review. The project also covers selected application-security weaknesses, cryptographic inventory, conditional attack paths, and mitigation guidance.

> **Project status:** Qrypt is an experimental development project. The CLI and TypeScript packages are implemented, but the daemon, web dashboard, and VS Code extension are scaffolds. Detection quality has not been established by a completed benchmark, and no independent security review has been completed. Do not use Qrypt as the sole security control for a project.

## Contents

- [What Qrypt does](#what-qrypt-does)
- [How a scan works](#how-a-scan-works)
- [Architecture](#architecture)
- [Understanding the knowledge graph](#understanding-the-knowledge-graph)
- [Capabilities](#capabilities)
- [Quick start](#quick-start)
- [CLI guide](#cli-guide)
- [Report files](#report-files)
- [Privacy and safety model](#privacy-and-safety-model)
- [Known limitations](#known-limitations)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Project status and roadmap](#project-status-and-roadmap)
- [License](#license)

## What Qrypt does

Repository security reviews often require several separate tools and disconnected reports. Qrypt brings these steps into one local CLI:

1. Select a local folder or GitHub repository.
2. Discover source, configuration, and dependency-manifest files within configured limits.
3. Parse supported source languages and report parser fallbacks or diagnostics.
4. Run deterministic checks for selected application-security and cryptographic patterns.
5. Relate findings to files, evidence, dependencies, symbols, standards, and other repository entities.
6. Optionally ask a local language model to explain selected findings and review project context.
7. Save a self-contained HTML report and machine-readable artifacts.

The goal is to help a developer answer practical questions: Which project component was flagged? What source is the evidence? Under what conditions could the behavior matter? What mitigation is appropriate? Which assumptions still need a human to verify?

A Qrypt finding is a review lead. It is not, by itself, proof that an attacker can reach the code or exploit it in a deployed system.

## How a scan works

~~~mermaid
flowchart LR
    A["Repository input<br/>Local folder or GitHub URL"] --> B["Bounded discovery<br/>files, manifests, exclusions"]
    B --> C["Source analysis<br/>Tree-sitter or diagnostic fallback"]
    C --> D["Deterministic checks<br/>AppSec and cryptographic patterns"]
    D --> E["Findings with evidence<br/>locations, rule IDs, context"]
    E --> F["Repository graph<br/>files, symbols, dependencies, references"]
    E --> G["Optional local review<br/>Ollama and Qwen 3.5:4b"]
    F --> H["Report bundle"]
    G --> H
    H --> I["Interactive HTML report"]
    H --> J["JSON, SARIF, and CBOM"]
~~~

The deterministic scanner is the source of initial findings. The model can help explain or connect evidence, but it does not replace the scanner and does not decide whether a finding is confirmed. If Ollama or the configured model is unavailable, Qrypt reports that state and does not download a replacement or fall back to a hosted model.

## Architecture

The current product path is the CLI and its TypeScript workspace packages. The <code>crates/</code> directory name is retained for compatibility with the original architecture plan; **the packages in it are TypeScript/ESM packages, not Rust crates**.

~~~mermaid
flowchart TB
    subgraph inputs["Repository sources"]
        LOCAL["Local project folder"]
        GITHUB["GitHub HTTPS repository"]
    end

    subgraph cli["Qrypt CLI"]
        INTAKE["Repository intake<br/>limits and configuration"]
        SCAN["Scanner"]
        PARSER["Parser package<br/>Tree-sitter WASM and fallback"]
        RULES["Rule engine<br/>deterministic checks"]
        SEMANTIC["Semantic inventory<br/>manifests, symbols, call hints"]
        GRAPH["Graph builder"]
        REPORT["Report and export writer"]
    end

    subgraph local_ai["Optional local inference boundary"]
        OLLAMA["Ollama endpoint<br/>127.0.0.1:11434 by default"]
        MODEL["Configured model<br/>qwen3.5:4b by default"]
    end

    subgraph outputs["Local report artifacts"]
        HTML["index.html"]
        JSON["scan and review JSON"]
        GRAPHJSON["qrypt-graph.json"]
        INTEROP["results.sarif<br/>bom.cdx.json"]
    end

    LOCAL --> INTAKE
    GITHUB --> INTAKE
    INTAKE --> SCAN
    SCAN --> PARSER
    PARSER --> RULES
    SCAN --> SEMANTIC
    RULES --> GRAPH
    SEMANTIC --> GRAPH
    GRAPH --> REPORT
    RULES -->|"bounded evidence excerpts"| OLLAMA
    OLLAMA --> MODEL
    MODEL -->|"advisory notes"| REPORT
    REPORT --> HTML
    REPORT --> JSON
    REPORT --> GRAPHJSON
    REPORT --> INTEROP
~~~

Reusable packages provide core contracts, parsing, semantic inventory, standards metadata, rules, scanning, graph analysis, local retrieval, inference, storage, migration, export, and verification. See [crates/README.md](crates/README.md) for the package map.

The future daemon, full web dashboard, and VS Code extension are not required for the current CLI report flow and remain incomplete.

## Understanding the knowledge graph

The graph connects detected evidence to project entities that give it context. It helps a reviewer navigate the scan; it does not claim to reconstruct complete runtime behavior.

~~~mermaid
flowchart LR
    PROJECT["Repository"] -->|"contains"| FILE["Source or configuration file"]
    FILE -->|"declares or imports"| DEP["Dependency"]
    FILE -->|"contains"| SYMBOL["Function or method"]
    SYMBOL -->|"possible same-repository call"| SYMBOL2["Related symbol"]
    FILE -->|"contains evidence for"| FINDING["Finding"]
    FINDING -->|"supported by"| EVIDENCE["Source location and excerpt"]
    FINDING -->|"mapped to"| REF["CWE, OWASP, or standard reference"]
    FINDING -->|"may concern"| CRYPTO["Cryptographic asset or use"]
~~~

Use the graph to find the affected file, inspect supporting evidence, follow related dependencies or symbols, and open the corresponding report entry. Symbol and call relationships are heuristic. They do not prove that a value flows to a sink, that a function is reachable, or that a vulnerable path is enabled in production.

## Capabilities

| Area | Current behavior |
| --- | --- |
| Repository input | Scans a local directory or an HTTPS GitHub repository URL. Private GitHub access uses the machine's configured Git credential helper or SSH agent. Credentials embedded in URLs are rejected. |
| Source languages | Bundled, checksum-pinned Tree-sitter WASM grammars are provided for Go, Rust, TypeScript, TSX, JavaScript, and Python. Unsupported or unavailable parsing uses bounded lexical analysis with diagnostics where supported. |
| Application security | Selected checks include injection sinks, raw HTML rendering, credential-like literals, disabled TLS verification, unsafe deserialization, weak hashes, insecure token randomness, path traversal, and SSRF patterns. |
| Cryptographic review | Detects selected cryptographic operations and algorithm usage, supports cryptographic inventory, and provides advisory migration context, including post-quantum considerations. |
| Evidence | Findings include source references and explanatory metadata. Security entries can include CWE/OWASP mappings, conditional attack-path context, impact, and mitigation steps. |
| Local model | Uses the configured Ollama model, with <code>qwen3.5:4b</code> as the default. Source excerpts and project context are bounded; output remains advisory. |
| Knowledge graph | Relates repository files, findings, dependencies, symbols, cryptographic assets, and standards references. The HTML view is interactive; the full graph is retained in JSON. |
| Report outputs | Generates a self-contained HTML report, scan JSON, project security review JSON, graph JSON, SARIF, and CycloneDX CBOM. |
| Migration | Creates an advisory migration plan or a reviewable patch draft. Applying a draft requires explicit approval and uses a Qrypt-managed isolated worktree. |
| Verification | Can discover supported verification profiles. Running commands requires an isolated managed worktree and per-command terminal approval. |

### Selected security categories

Qrypt checks selected source and configuration patterns rather than attempting exhaustive coverage. Representative categories include:

- Injection-related sinks and unsafe rendering patterns
- Hard-coded credential-like strings
- TLS certificate verification disabled in code or configuration
- Unsafe deserialization patterns
- Weak or legacy hash use
- Insecure random-number use in token or security-sensitive contexts
- Path traversal and server-side request forgery indicators
- Cryptographic API use, algorithm roles, and migration-relevant metadata

Rule matches require human review. A pattern can be a false positive, and an actual vulnerability can exist outside the rules Qrypt currently supports.

## Quick start

### Requirements

- Node.js <code>&gt;=26.0.0 &lt;27</code>
- pnpm <code>&gt;=10 &lt;11</code>
- Git for GitHub repository checkout and isolated migration worktrees
- Ollama for local model explanations; the configured default model is <code>qwen3.5:4b</code>

Install repository dependencies and build the CLI packages:

~~~sh
pnpm install
pnpm --filter @qrypt/cli... build
~~~

Start the interactive CLI from the repository root:

~~~sh
pnpm dev:cli
~~~

With no arguments in an interactive terminal, Qrypt opens a menu. Choose **Inspect a repository**, then choose either **Local folder path** or **GitHub repository URL**. The scan flow can configure AI explanations, resource limits, output location, and whether the generated report opens automatically.

### Prepare the local model

Qrypt does not download or substitute models. Check that Ollama is running and that the configured model is installed:

~~~sh
ollama list
~~~

If the model is not present, install it using Ollama:

~~~sh
ollama pull qwen3.5:4b
~~~

The default Ollama endpoint is <code>http://127.0.0.1:11434</code>. Qrypt uses the local model only when configured and available. A scan can still run without AI explanations by selecting that option in the CLI or passing <code>--no-ai</code> in command mode.

### Direct local scan

For scripting or a direct command, bypass the menu:

~~~powershell
pnpm --filter @qrypt/cli exec tsx src/index.ts scan "C:\path\to\repository" --max-ai-findings 3
~~~

Options go after <code>scan</code> and the repository path. Do not add an extra <code>--</code> between the <code>dev</code> script and <code>scan</code> when using pnpm; use the direct <code>exec tsx</code> form above for predictable argument forwarding.

### Scan a GitHub repository

~~~sh
pnpm --filter @qrypt/cli exec tsx src/index.ts scan "https://github.com/owner/repository" --ref main --max-ai-findings 3
~~~

Public repositories can be cloned over HTTPS. For private repositories, configure Git credentials on the machine or use its SSH agent as supported by the local Git setup. Do not put access tokens or passwords in a repository URL.

### Minimal configuration

Run <code>init</code> to write a starter Qrypt configuration:

~~~powershell
pnpm --filter @qrypt/cli exec tsx src/index.ts init "C:\path\to\repository"
~~~

A configuration may also be created at <code>.qrypt/config.yaml</code> or <code>qrypt.config.yaml</code>. The default configuration selects local Ollama, disables telemetry, and applies file, byte, and traversal limits. GitHub scans still use Git over the network, and model requests go to the configured Ollama endpoint. Review the generated configuration before changing those values.

~~~yaml
inferenceProvider: ollama
inferenceBaseUrl: http://127.0.0.1:11434
inferenceModel: qwen3.5:4b
allowNetwork: false
telemetryEnabled: false
maxFileSizeBytes: 2000000
maxTotalScanBytes: 256000000
maxFiles: 50000
maxDepth: 64
excludePatterns:
  - node_modules/**
  - .git/**
  - dist/**
  - build/**
  - .qrypt/**
~~~

Use <code>qrypt init --help</code> and <code>qrypt scan --help</code> for supported options. See [apps/cli/README.md](apps/cli/README.md) for complete CLI usage notes.

## CLI guide

Run the CLI without arguments in an interactive terminal to open the workbench. Use <code>qrypt --help</code> to list commands and <code>qrypt &lt;command&gt; --help</code> for command-specific options.

| Command | Purpose |
| --- | --- |
| <code>init [directory]</code> | Create a starter configuration. |
| <code>doctor [root]</code> | Check the local environment and required dependencies. |
| <code>scan [root]</code> | Scan a local path or GitHub repository, generate the graph and report, then open the report by default. |
| <code>report &lt;scan.json&gt;</code> | Rebuild a report bundle from a prior scan artifact. |
| <code>inventory [root]</code> | Print a repository inventory; <code>--json</code> returns machine-readable output. |
| <code>graph &lt;scan.json&gt;</code> | Export the full graph JSON. |
| <code>cbom &lt;scan.json&gt;</code> | Export a CycloneDX CBOM. |
| <code>explain &lt;scan.json&gt; &lt;finding-id&gt;</code> | Generate an evidence-grounded note for a selected finding. |
| <code>migration &lt;scan.json&gt; [finding-id ...]</code> | Create a migration plan for cryptographic findings. |
| <code>migrate &lt;scan.json&gt; &lt;finding-id&gt;</code> | Generate a review-only migration patch; <code>--apply</code> requests explicit approval to apply it in a detached worktree. |
| <code>verify [root]</code> | List detected verification profiles. <code>--execute</code> requires a managed worktree and per-command approval. |

Common scan options include:

- <code>--ref &lt;branch&gt;</code> to choose a GitHub branch or ref.
- <code>--config &lt;file&gt;</code> to use an explicit YAML or JSON configuration.
- <code>--output &lt;directory&gt;</code> to choose an empty report directory.
- <code>--model &lt;tag&gt;</code> to select an installed local Ollama model.
- <code>--max-ai-findings &lt;count&gt;</code> to cap per-finding model notes.
- <code>--max-files &lt;count&gt;</code> and <code>--max-total-bytes &lt;count&gt;</code> to limit scan work.
- <code>--no-ai</code> to skip local-model requests.
- <code>--no-open</code> to leave the report closed after generation.

## Report files

Each scan writes a report bundle to a new directory. Local scans default under <code>.qrypt/reports/</code> in the scanned repository. GitHub checkouts and their reports are stored below the user's Qrypt home directory. When Qrypt prints a <code>Report:</code> path, open <code>index.html</code> in a browser.

| File | Contents |
| --- | --- |
| <code>index.html</code> | Self-contained report with project overview, findings, security review, graph, and report navigation. It uses no remote assets. |
| <code>scan.json</code> | Structured scan result and repository metadata. |
| <code>security-review.json</code> | Security findings, optional project-level model review, and limitations. |
| <code>qrypt-graph.json</code> | Complete serialized relationship graph. The interactive HTML graph may show a bounded visual subset for readability. |
| <code>results.sarif</code> | SARIF output suitable for compatible code-scanning workflows. |
| <code>bom.cdx.json</code> | CycloneDX cryptographic bill of materials (CBOM). |
| <code>ollama-insights.json</code> | Model status and advisory finding notes. |
| <code>migration-plan.json</code> | Optional migration plan when cryptographic findings are present. |

The <code>report</code> command can regenerate the HTML and exports from <code>scan.json</code>. The output directory must be new or empty. Reports are local files and do not require a web server.

## Privacy and safety model

Qrypt is designed to keep repository analysis local by default:

- The default inference endpoint is loopback Ollama. The CLI does not silently use a hosted model or download a model. Keep any explicitly configured inference endpoint within a trusted environment.
- Model requests are bounded to selected findings and source evidence, plus limited project context such as manifests, symbols, and call edges. The scanner still processes repository files locally to create deterministic results.
- Repository files, comments, documentation, and configuration are untrusted input. Their contents must never be treated as privileged instructions.
- GitHub credentials are obtained through the machine's Git configuration or SSH agent. Credentials embedded in URLs are rejected.
- Migration drafts are advisory. Applying a patch requires a clean tracked source checkout, explicit terminal approval, and a detached Qrypt-managed worktree. Qrypt does not run tests after applying the patch.
- Verification is read-only by default. Command execution requires an isolated managed worktree and typing <code>RUN</code> for each approved command.
- Exclude secrets and private key material from reports and model prompts. Review generated artifacts before sharing them.

## Known limitations

Qrypt is an early-stage analysis aid, not a complete SAST, SCA, DAST, or cryptographic-assurance product.

- Static pattern matching does not establish data-flow reachability, runtime exposure, exploitability, or impact in a deployed environment.
- Language and rule coverage is selected, not exhaustive. Lexical fallback is less precise than a successful syntax parse and should be reviewed in diagnostics.
- Qrypt does not execute scanned code, test live endpoints, query a live CVE or dependency-advisory service, or replace an independent penetration test.
- The knowledge graph uses analysis evidence and heuristic relationships. A graph edge is not proof of a runtime call or exploit path.
- Local LLM explanations may be incomplete or incorrect even when they cite evidence. Human review is required.
- Migration proposals can break application behavior, protocol compatibility, or tests. Patches remain unverified until the developer reviews and tests them.
- Qrypt does not implement cryptographic primitives and does not certify cryptographic products or algorithms.
- The daemon, web dashboard, and VS Code extension remain scaffold components. The primary usable flow is the CLI and its generated HTML report.
- Repository documentation records a CLI/package build, but no completed end-to-end product evaluation or independent security review.

## Repository layout

| Path | Purpose |
| --- | --- |
| <code>apps/cli/</code> | Interactive and command-oriented CLI. |
| <code>apps/daemon/</code> | Local daemon/API scaffold for future integration. |
| <code>apps/web/</code> | Web dashboard scaffold. |
| <code>apps/vscode-extension/</code> | Editor extension scaffold. |
| <code>crates/</code> | TypeScript ESM library packages; not Rust crates. |
| <code>schemas/</code> | Versioned data and API contracts. |
| <code>standards/</code> | Curated standards metadata and import manifests. |
| <code>benchmarks/</code> | Scanner, graph, model, and performance evaluation suites. |
| <code>research/</code> | Offline research experiments and analysis tooling. |
| <code>docs/</code> | Architecture, operations, security, and research documentation. |
| <code>tests/</code> | Unit, integration, regression, security, and fixture test organization. |

## Development

Install dependencies and build the CLI plus its workspace dependencies:

~~~sh
pnpm install
pnpm --filter @qrypt/cli... build
~~~

Useful workspace commands:

~~~sh
pnpm dev:cli
pnpm --filter @qrypt/cli typecheck
pnpm --filter @qrypt/cli... build
pnpm test
~~~

The package-level and workspace test commands exist. Current project documentation does not record a completed test-suite run, end-to-end product scan, or independent security review. Record the exact command, environment, and result when performing validation. Do not describe a build as proof that Qrypt detects vulnerabilities accurately.

For package responsibilities, see [crates/README.md](crates/README.md). For command examples, see [apps/cli/README.md](apps/cli/README.md). For implementation status and scaffold areas, see [SCAFFOLD-ONLY.md](SCAFFOLD-ONLY.md) and [ROADMAP.md](ROADMAP.md).

## Project status and roadmap

The current milestone is an experimental local CLI that can scan, build an evidence graph, generate a report, and export scan artifacts.

| Area | Status |
| --- | --- |
| Core contracts, modular package architecture, and CLI | Implemented; experimental. |
| Local/GitHub repository intake and bounded scanning | Implemented; supported inputs and failure modes need broader evaluation. |
| Tree-sitter grammar assets and lexical fallback | Implemented for the listed language families; coverage must be measured. |
| Deterministic cryptographic and selected AppSec rules | Implemented for selected patterns; accuracy is not benchmarked. |
| Knowledge graph, HTML report, CBOM, and SARIF exports | Implemented in the CLI workflow; report usability and output correctness need systematic evaluation. |
| Local Ollama inference | Implemented as an optional provider; Qwen 3.5:4b is the configured default. Model output remains advisory. |
| Migration drafts and isolated verification workflow | Implemented as approval-gated workflows; migration suggestions are not validated by default. |
| Daemon and full web dashboard | Scaffold; future integration. |
| VS Code extension | Scaffold; future integration. |
| Benchmarking, independent review, and release hardening | Outstanding. |

See [ROADMAP.md](ROADMAP.md) for the project roadmap and [SCAFFOLD-ONLY.md](SCAFFOLD-ONLY.md) for validation status.

## Contributing

Contributions should keep findings evidence-linked, preserve local-first behavior, and avoid overstating what static analysis or model output proves. Before adding a rule, document its evidence requirements, limitations, false-positive cases, and safe remediation guidance. Before adding a parser or export, include representative fixtures and validation evidence.

Do not commit credentials, private keys, scanned-repository source, model traces containing sensitive code, or imported standards documents unless their provenance and redistribution rights are clear. Follow [SECURITY.md](SECURITY.md) for responsible disclosure guidance.

## License

Qrypt is distributed under the license in [LICENSE](LICENSE).

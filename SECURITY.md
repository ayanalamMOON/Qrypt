# Security policy

## Scope

Qrypt analyzes source repositories and cryptographic configurations. It must treat all scanned repository content as untrusted data.

## Reporting

Do not publish exploitable vulnerabilities in Qrypt or bundled dependencies before coordinating a responsible disclosure. Add project contact details before public release.

## Security invariants

- No remote model fallback by default.
- Local daemon binds to loopback or protected local IPC only.
- Repository text is never elevated to system instructions.
- LLM tools use explicit allowlists and capability permissions.
- No arbitrary shell or network tool is exposed to the model.
- Patch generation uses an isolated worktree and requires approval.
- Secret values and private key material must not be stored in findings or prompts.
- Scan reports and model traces must disclose provenance and versions.
- Cryptographic classification comes from a reviewed, versioned registry.

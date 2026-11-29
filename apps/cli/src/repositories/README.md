# Repository sources

`scan` accepts a local folder path or a GitHub HTTPS/SSH clone URL. Remote checkouts live under `QRYPT_HOME/checkouts` (default `~/.qrypt/checkouts`) so reports and later migration drafts can refer to a stable local tree. HTTPS authentication uses the user's configured Git credential helper; SSH uses the user's existing key/agent. Qrypt rejects credentials embedded in URLs and does not load a cloned project's Qrypt configuration unless the user explicitly supplies `--config`.

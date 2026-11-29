# CLI diagnostics

`qrypt doctor` validates local configuration, checks the SHA-256 digest of every bundled grammar against `grammar.lock.json`, and checks the configured Ollama endpoint/model inventory. It does not pull missing models or contact a hosted fallback.

# CLI configuration

The CLI accepts YAML 1.2 or JSON, rejects duplicate YAML keys and aliases, caps config files at 256 KB, and validates values against the shared Qrypt Zod contract. Grammar paths are resolved relative to the config file. Defaults use the loopback Ollama endpoint and `qwen3.5:4b`, with a 2 MB per-file and 256 MB total source-byte scan budget. Cloud fallback is never automatic.

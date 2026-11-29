# QMK permission catalogue

Permissions are declarative capability grants. A module receives only the capabilities approved by the kernel and host policy.

- `filesystem.workspace-read`: read files under explicitly registered workspace roots.
- `filesystem.app-data-read`: read Qrypt's private application-data directory.
- `filesystem.app-data-write`: write Qrypt-managed metadata and indexes.
- `filesystem.worktree-read-write`: access an explicitly created isolated worktree.
- `process.spawn.allowlisted`: execute only a host-approved executable with validated arguments, timeouts and resource limits.
- `network.loopback-only`: connect only to configured local inference endpoints.

No manifest may request unrestricted filesystem access, arbitrary shell access or unrestricted network access. The LLM itself never receives raw permission grants; the host controller mediates all operations.

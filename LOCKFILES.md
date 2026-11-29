# Lockfile policy

`pnpm-lock.yaml` is checked in for the workspace. Keep it synchronized with every package manifest change by running `pnpm install --lockfile-only`, review the dependency diff, and use `pnpm install --frozen-lockfile` in CI and release builds. Do not publish a release from a dependency tree that differs from the lockfile.

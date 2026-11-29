# Dependency policy

Prefer maintained packages with clear licensing, security policy and Node 26 compatibility. Review transitive dependencies, native bindings, postinstall scripts and network behavior. Pin production dependency resolution through the generated pnpm lockfile after installation. Native modules must be tested on every supported OS/architecture. Do not use an unreviewed cryptographic implementation as a production provider.

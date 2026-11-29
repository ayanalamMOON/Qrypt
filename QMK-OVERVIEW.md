# Qrypt Modular Kernel (QMK)

QMK is the custom architecture convention for composing Qrypt's TypeScript packages without introducing a heavyweight application framework.

## Core concepts

1. **Module manifest:** stable module ID, version, capabilities provided, capabilities required, lifecycle hooks, configuration schema and permission declarations.
2. **Capability registry:** maps typed capability IDs to registered implementations. Modules depend on capabilities, not another module's private implementation.
3. **Lifecycle manager:** validates dependency order and controls `configure`, `register`, `start`, `stop` and `dispose` phases.
4. **Typed event bus:** publishes versioned domain events. Events are immutable facts; request/response operations use explicit capability interfaces.
5. **Adapter boundary:** filesystem, Git, parser, database, inference provider and process execution are replaceable adapters.
6. **Policy boundary:** filesystem roots, process execution, network access and patch application require explicit capabilities and permissions.

## Architectural rules

- No circular package dependencies.
- Domain packages must not import UI packages.
- UI applications call the daemon API, not internal package stores.
- LLM modules cannot access arbitrary filesystem or shell capabilities.
- The kernel validates module manifests before registration.
- Module registration is explicit and deterministic.
- All externally visible contracts are versioned.
- Optional capabilities must be declared as optional; startup fails clearly when a required capability is missing.

## Suggested lifecycle

`discover -> validate manifest -> resolve capabilities -> configure -> register -> start -> stop -> dispose`

## Suggested module manifest fields

`id`, `version`, `apiVersion`, `provides`, `requires`, `optionalRequires`, `permissions`, `configurationSchema`, `lifecycle`, `healthChecks`.

## Initial QMK modules

`core`, `scanner`, `parsers`, `semantic`, `rules`, `graph`, `standards`, `rag`, `intelligence`, `migration`, `verification`, `cbom`, `storage`.

This document is a design contract, not an implemented framework. Source placeholders under `crates/qrypt-core/` and `crates/qrypt-*` are intentionally empty.

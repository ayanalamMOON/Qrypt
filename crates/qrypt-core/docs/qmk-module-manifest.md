# QMK module manifest contract

Each module declares a stable ID, semantic version, QMK API version, provided capability IDs, required and optional capability IDs, permissions, configuration schema reference and lifecycle support.

Manifest validation must reject duplicate IDs, missing required capabilities, unsupported API versions, undeclared permissions and dependency cycles. Registration order is deterministic.

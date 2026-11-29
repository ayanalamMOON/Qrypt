# QMK capability contracts

Capabilities are typed interfaces with stable, versioned identifiers. Consumers receive capabilities through the kernel registry rather than importing another module's implementation internals. Capability definitions must include input/output schemas, error semantics, cancellation behavior and resource limits.

# QMK event model

Events are immutable, versioned domain facts. They carry event ID, event type, schema version, timestamp, correlation ID, causation ID and a validated payload. The event bus is local and in-process in the first release. Do not use events as an implicit RPC mechanism.

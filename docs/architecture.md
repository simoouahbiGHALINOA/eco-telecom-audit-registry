# Architecture

## Record model

An `AuditRecord` carries a 1-based sequence, caller-supplied monotonic timestamp, actor, event, previous digest, and its own SHA-256 digest. The first record links to a fixed all-zero genesis digest. The registry owns a private vector and exposes only an immutable slice; the only mutation operation appends a record.

## Canonical digest

The hash input is domain-separated with `eco-telecom-audit-registry:v1`, then encodes sequence and timestamp as big-endian `u64` values. Actor, event, and previous digest are each encoded as an eight-byte length followed by UTF-8 bytes. The encoding prevents ambiguous field concatenations. The digest is stored as lowercase hexadecimal.

## Verification

`verify_records` walks records in order and checks expected sequence, predecessor digest, nondecreasing timestamps, non-empty actor/event fields, and recomputed digest. It reports the first integrity error. Equal timestamps are allowed to support events recorded at the same clock tick.

## Boundaries

The crate is an in-memory data structure and does not provide durable storage, access control, authenticated time, signatures, or external anchoring. SHA-256 links detect accidental or partial tampering; a privileged editor who can replace the entire chain can recompute it. Production deployments should persist records durably and anchor signed checkpoints in an independently controlled system.

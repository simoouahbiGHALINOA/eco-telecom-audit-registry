# eco-telecom-audit-registry

A Rust append-only telecommunications operations log. Each event is sequenced and linked to its predecessor by a SHA-256 digest, allowing the full exported chain to be verified for record edits, reordering, missing links, and timestamp regressions.

## Run

```powershell
cargo run
```

The library API is `AuditRegistry::append(timestamp, actor, event)`, `records()`, and `verify()`. Timestamps use one caller-selected integer unit. `verify_records` can validate a separately exported record slice.

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

See [Architecture](docs/architecture.md) and the [project site](docs/index.html).

## Integrity boundary

The hash chain is tamper-evident, not a digital signature or external anchoring system. Anyone able to rewrite the complete history and its hashes can construct a new valid chain; persist checkpoints or signed roots outside this process when stronger audit guarantees are required.

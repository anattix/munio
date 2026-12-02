# Munio

Munio is an open-source, post-quantum-native, 100% Rust (`1.100.1`, Edition `2024`) unified
endpoint, server, patching, provisioning, policy, and security platform initiated by Anattix
under the `Apache-2.0` license.

## Current Repository Status

This repository is at **Commit 1 (Executable Governance Seed)**.

- **Active Rust workspace member:** `xtask` only (`policy-check`, `hygiene`, `evidence-check`,
  `ci`, `ruleset-drift`, `deps-update`).
- **Product binaries and libraries:** none are shipped in this bootstrap commit. Product crates
  (`munio-contracts`, `munio-kernel`, `munio-crypto`, `munio-cli`, `munio`, and subsequent
  waves) land incrementally along the `0.1.x` compatibility train with full vertical slices,
  tests, and supply-chain audits.

## Quick Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked --profile ci
cargo test --workspace --doc --locked
cargo xtask policy-check
cargo xtask hygiene
cargo deny --all-features check
cargo vet
```

## Documentation

- [Stage 0 Governance Charter](docs/stage0-charter.md)
- [Architecture Decision Records](docs/decisions/0001-topology.md)
- [Governance Model](GOVERNANCE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

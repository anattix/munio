# Munio

Munio is an open-source, post-quantum-native, 100% Rust (`1.100.1`, Edition `2024`) unified
endpoint, server, patching, provisioning, policy, and security platform initiated by Anattix
under the `Apache-2.0` license.

## Current Repository Status

This repository is on the continuous `0.1.x` compatibility train (`ADR-0003`):

- **Governance & Verification (`xtask`):** `policy-check`, `hygiene`, `evidence-check`,
  `ci`, `ruleset-drift`, `deps-update`, `deps-age` (CI workflow and `ci/gates.toml` enforcement
  pending issue `#242`), `verify-coverage`, `verify-mutants`, `verify-kani`.
- **Core Foundation Crates:** `munio-contracts`, `munio-crypto`, `munio-kernel`, `munio-cli`,
  and the `munio` binary facade. Additional bounded-context crates land incrementally along
  the `0.1.x` compatibility train with full vertical slices, tests, and supply-chain audits.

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

- [Governance Charter](docs/governance-charter.md)
- [Architecture Decision Records](docs/decisions/0001-topology.md)
- [Governance Model](GOVERNANCE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

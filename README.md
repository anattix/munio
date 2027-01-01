# Munio

<!-- BEGIN GENERATED: badges (source: rust-toolchain.toml; check: cargo xtask docs-status --check) -->
[![CI](https://github.com/anattix/munio/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/anattix/munio/actions/workflows/ci.yml?query=branch%3Amain)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.100.1](https://img.shields.io/badge/rust-1.100.1-orange.svg)](rust-toolchain.toml)
<!-- END GENERATED: badges -->

A Rust platform for policy-driven endpoint operations (inventory, patching,
provisioning and human approval) with verifiable authorization, tenant
isolation and auditable evidence.

<!-- BEGIN GENERATED: release-status (source: CHANGELOG.md release headings) -->
**Status: pre-release.** No version has been published yet.
<!-- END GENERATED: release-status -->

## Architecture intent

The workspace is structured around three core pillars (all crates are currently
pre-release and `unassessed`; see the generated crate table and assurance
evidence below for current status):

- **Policy and authorization**: designed for policy evaluation with explicit
  support profiles, authorization, and tenancy models exercised by PostgreSQL
  row-level-security conformance tests.
- **Controlled execution**: designed around a kernel that orchestrates host
  adapters for inventory and patching, gated by human approval where policy
  requires it.
- **Evidence**: designed so decisions and actions emit verifiable evidence
  bundles.

Each workspace crate's area, role, maturity level, release baseline, summary,
and any declared limitations are listed in the generated table below. Bounded
proofs and tests cover named properties; they are not a proof that the whole
system is correct.

## Workspace

<!-- BEGIN GENERATED: crate-table (source: governance/crates.toml; check: cargo xtask docs-status --check) -->
| Crate | Area | Role | Maturity | Since | Summary |
|---|---|---|---|---|---|
| `munio` | cli | binary | unassessed | unreleased | Command-line interface binary |
| `munio-agent-proto` | contracts | library | unassessed | unreleased | Agent and CAS wire protocol framing, carriers, and session bounds |
| `munio-app` | kernel | library | unassessed | unreleased | Mode-neutral application orchestration for plans, bundles, and trust |
| `munio-approver` | approver | library | unassessed | unreleased | Tenant hardware quorum approval ceremony and verification |
| `munio-approver-app` | approver | binary | unassessed | unreleased | Isolated approver and freshness-anchor host binary |
| `munio-approver-verify` | approver | library | unassessed | unreleased | Signing-free executor quorum and plan integrity verifier |
| `munio-authz` | authz | library | unassessed | unreleased | Embedded fail-closed authorization policy decision point |
| `munio-authz-ref` | authz | test-support | unassessed | unreleased | Zero-dependency reference authorization oracle for differential tests |
| `munio-bundle` | contracts | library | unassessed | unreleased | Deterministic POSIX ustar bundles and verified import transactions |
| `munio-cli` | cli | library | unassessed | unreleased | Operator command dispatch and output formatting library |
| `munio-connector-ssh` | host | library | unassessed | unreleased | SSH-2.0 agentless connector policy, wire codecs, and transport seam |
| `munio-contracts` | contracts | library | unassessed | unreleased | Canonical domain models, JSON canonicalizer, digests, and port traits |
| `munio-crypto` | crypto | library | unassessed | unreleased | Pure-Rust cryptographic digest primitives and role registry |
| `munio-custody` | crypto | library | unassessed | unreleased | Cryptographic custody boundary, envelope sealing, and co-signatures |
| `munio-evidence` | evidence | library | unassessed | unreleased | Five-profile evidence verifier and OCSF 1.10.0 projections |
| `munio-execution` | kernel | library | unassessed | unreleased | Work-item verification, leases, runtime state, and host IPC boundary |
| `munio-host` | host | library | unassessed | unreleased | OS-neutral plan-step contract and privileged local IPC server |
| `munio-host-linux` | host | library | unassessed | unreleased | Linux privileged host adapter backend and SO_PEERCRED local IPC |
| `munio-inventory` | host | library | unassessed | unreleased | Tenant asset inventory, correlation, safety profiles, and OCSF 5001 |
| `munio-kernel` | kernel | library | unassessed | unreleased | Pure IO-free planning, trust-floor, window, and quorum kernel |
| `munio-patch` | host | library | unassessed | unreleased | Patch catalogs, release-age gates, rings, and execution evidence |
| `munio-policy` | policy | library | unassessed | unreleased | Cross-OS policy compiler, scope inheritance, and compliance packs |
| `munio-secrets` | crypto | library | unassessed | unreleased | Secrets custody, secretref identifiers, and short-lived transport PKI |
| `munio-selfservice` | cli | library | unassessed | unreleased | Self-service entitlements, multi-session targeting, and requests |
| `munio-store-local` | store | library | unassessed | unreleased | Local filesystem repository, trust-floor store, and receipt journal |
| `munio-support-profiles` | policy | library | unassessed | unreleased | Named support-profile register and capability resolver |
| `munio-telemetry` | evidence | library | unassessed | unreleased | OTLP 1.12.0, Splunk HEC, cardinality-guarded metrics, and OCSF bridges |
| `munio-tenancy` | authz | library | unassessed | unreleased | Tenant lifecycle, hierarchy, sites, delegations, and break-glass |
| `munio-test-support` | governance | test-support | unassessed | unreleased | Shared deterministic property-test helpers for workspace tests |
| `munio-trust-anchor` | crypto | library | unassessed | unreleased | Freshness-anchor log, signed checkpoints, and floor coordination |
| `xtask` | governance | tooling | unassessed | unreleased | Executable governance, hygiene, and quality gate runner |
<!-- END GENERATED: crate-table -->

Maturity levels: **unassessed** (not yet reviewed) · **experimental** (may change
without notice) · **preview** (API settling, covered by all gates) · **stable**
(compatibility guaranteed per the [compatibility decision record](docs/decisions/0003-compatibility.md)).

## Architecture

```mermaid
flowchart LR
  CLI["CLI and applications"] --> POL["Policy and authorization"]
  POL --> KER["Execution kernel"]
  KER --> HOST["Host adapters"]
  HOST --> EP[("Endpoints")]
  KER --> EVI["Evidence and verification"]
  KER --> STORE[("Local store")]
  TRUST["Crypto, custody and trust anchors"] -.-> POL
  TRUST -.-> EVI
```

Text alternative: the CLI calls policy and authorization, which gate the execution
kernel; the kernel drives host adapters, writes evidence and persists state;
cryptography and trust anchors back authorization and evidence.
Architecture decisions: [docs/decisions](docs/decisions/).

## Build from source

```sh
git clone https://github.com/anattix/munio.git
cd munio
cargo build --locked --workspace
cargo run --locked --package munio -- --help
cargo run --locked --package munio -- version --output=json
```

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on first use.

## Verify it yourself

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --locked --profile ci
cargo test --workspace --doc --locked --all-features
cargo xtask policy-check
cargo xtask hygiene --rules-file ci/hygiene-rules.toml
cargo deny fetch && cargo deny --locked --offline --all-features check
cargo vet --locked
```

Coverage, mutation and bounded-proof gates need extra tools; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Assurance

<!-- BEGIN GENERATED: assurance (sources: ci/gates.toml, .github/workflows/ci.yml, deny.toml, supply-chain/config.toml; check: cargo xtask docs-status --check) -->
- 191 bounded Kani harnesses, checked in CI on every pull request and on `main`.
- Per-file line coverage of at least 95 % for declared decision files.
- Per-file line coverage of at least 90 % for the CLI surface.
- Zero surviving viable mutants on declared decision files; full-workspace mutation sweeps run on `main` and nightly.
- PostgreSQL row-level-security conformance on majors 15, 16, 17, 18 and 19.
- Dependency licenses must be satisfiable under Apache-2.0 (cargo-deny); dependencies are audited with cargo-vet, with 5 time-limited exemptions listed in `supply-chain/config.toml`.
<!-- END GENERATED: assurance -->

## Releases

<!-- BEGIN GENERATED: releases (source: CHANGELOG.md release headings) -->
No releases yet.
<!-- END GENERATED: releases -->

## Security

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/anattix/munio/security/advisories/new).
Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## Community

[Contributing](CONTRIBUTING.md) · [Governance](GOVERNANCE.md) ·
[Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) ·
[Issue forms](https://github.com/anattix/munio/issues/new/choose)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE)
for attributions.

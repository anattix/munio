# ADR-0001: Monorepo Topology and Bounded Contexts

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0001`

## Decision

Munio uses a single Cargo workspace monorepo (`resolver = "3"`, single `Cargo.lock`) organized
in strict downward hexagonal layers (`L0` contracts, `L1` pure kernel/evidence/support-profiles,
`L2` crypto/custody/authz boundaries, `L3` isolated bounded contexts with zero inter-context
edges, `L4` bundle/application, `L5` adapters, `L6` thin composition roots).

No empty placeholder directories or stub crates are committed ahead of their first executable
vertical slice. The initial bootstrap contained only `xtask` as a workspace member; product crates
enter incrementally along the `0.1.x` compatibility train.

## Alternatives Considered

- Multi-repo split per binary/context: rejected due to lockfile drift and cross-repo breaking
  changes.
- Flat single crate: rejected because dependency firewalls (`no_std` kernel, FTO isolation,
  WASM boundary, custody split) cannot be mechanically enforced by `cargo metadata`.

## Migration & Rollback

Adding new bounded-context crates (such as `munio-inventory` or `munio-execution`) requires an
explicit ADR-0001 amendment. Every crate addition updates `governance/ownership.toml` and
passes `cargo xtask hygiene`.

## Amendments

### Independent Tenant Hardware Quorum Approver (`munio-approver`)

`munio-approver` is an `L2` `#![no_std]` (with `alloc`) security-boundary library implementing
tenant-controlled hardware quorum authorization ceremonies, split-custody signing coordination,
and independent executor-side quorum verification.

To preserve strict custody separation between the management plane and tenant human approvers:
- `munio-approver` is designated to be linked exclusively into the separately installed tenant
  approver artifact (`munio-approve`, an `L6` binary crate not yet implemented in this workspace)
  and never into management-plane, server, CLI, or endpoint agent binaries.
- `cargo xtask policy-check` mechanically enforces this dependency boundary across both default
  and `--all-features` Cargo metadata graphs via `[gates.approver_boundary]` in `ci/gates.toml`,
  failing closed if any non-allowlisted workspace crate depends on `munio-approver` directly or
  transitively.

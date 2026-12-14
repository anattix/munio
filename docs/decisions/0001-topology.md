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

### Independent Tenant Hardware Quorum Approver (`munio-approver-verify` and `munio-approver`)

Tenant hardware quorum authorization is split into two `L2` `#![no_std]` (with `alloc`) library
crates to separate executor-side verification from human approver ceremony signing:

- `munio-approver-verify` is a pure, signing-free verification library carrying zero `munio-custody`
  or signing-key dependencies. It implements canonical `AuthorizationSubject` (binding concrete
  `SignatureDomain`), typed `ExecutionWindow`, `ApproverAttestation` (committing to both the
  enrolled custody binding and the per-approval `DeviceActivationAssertion` evidence digest plus
  `signed_at_unix_secs`), governance-authenticated and device-attested `VerifiedApproverEnrollment`
  / `ApproverSetSnapshot`, pinned `ApprovalPolicy` (including bounded `max_activation_age_secs` and
  device-enforced PIN/per-signature-presence policy), independent `CompiledPlan` verification,
  device-signed `DeviceActivationAssertion` verification (`activation`), and executor-side
  `verify_quorum` / `SignedApproval` / `VerifiedQuorum` / `ReplayStore`. Workspace executors and
  control-plane verification services may depend on `munio-approver-verify` directly without
  linking any signing ceremony or custody logic.
- `munio-approver` builds on `munio-approver-verify` and `munio-custody` to implement human
  approval ceremonies (`CeremonySession`), challenge-response hardware activation over opaque
  `HardwareKeyHandle` handles (`HardwareDeviceBackend`), crate-scoped session-mediated
  `HardwareActivationChallenge` and single-use `ActivatedCeremonyPermit` capabilities (enforcing at
  compile time that external callers cannot invoke `sign_attestation` or `sign_with_handle` outside
  `CeremonySession`), and split-custody `HardwareSplitApproverSigner` co-signing.

To preserve strict custody separation between the management plane and tenant human approvers:
- `munio-approver` is designated to be linked exclusively into the separately installed tenant
  approver artifact (`munio-approve`, an `L6` binary crate not yet implemented in this workspace)
  and never into management-plane, server, CLI, or endpoint agent binaries.
- `cargo xtask policy-check` mechanically enforces both sides of this dependency boundary across
  default and `--all-features` Cargo metadata graphs via `[gates.approver_boundary]` in
  `ci/gates.toml`:
  - failing closed if any non-allowlisted workspace crate depends on `munio-approver` directly or
    transitively; and
  - failing closed if `munio-approver-verify` depends directly or transitively (across normal,
    dev, or build dependencies) on `verifier_forbidden_crates` (`munio-approver`, `munio-custody`).

#### Trust Assumptions for Hardware-Enforced Activation

Executor-side verification cryptographically verifies (a) the manufacturer/HSM device attestation
certificate chain at enrollment time (`DeviceAttestationVerifier`) confirming non-exportable key
generation and device-enforced PIN (`HardwarePinPolicy::Always`) and per-signature physical
presence (`HardwarePresencePolicy::AlwaysPerSignature`) policies, and (b) the per-approval
hardware-signed `DeviceActivationAssertion` bound into `ApproverAttestation` within
`max_activation_age_secs` and unique across the quorum. Enforcement that private key material
cannot be extracted and that PIN/touch cannot be bypassed without physical human presence rests on
the attested hardware token/HSM firmware and manufacturer/HSM attestation PKI; software-only host
compromise outside the hardware boundary cannot forge hardware activation assertions or
co-signatures without violating the hardware device boundary.

### Asset Inventory, Identity Correlation, and Device Safety Bounded Context (`munio-inventory`)

`munio-inventory` is added as an `L3` bounded-context library crate (`std`, `#![forbid(unsafe_code)]`)
owning tenant-scoped asset identity correlation, quarantine and merge/split adjudication,
device safety profiles and assertion reconciliation, bounded asset relationship graphs, saved
read-only queries, deterministic inventory snapshots, and OCSF 5001 evidence projection:

- **Layer & Dependency Discipline:** `munio-inventory` sits strictly at `L3` and depends only
  downward on `L0` (`munio-contracts`), `L1` (`munio-evidence`, `munio-kernel`), and `L2`
  (`munio-crypto`). It carries zero inter-context `L3` edges, zero storage/network/runtime
  adapter dependencies (`L4`/`L5`/`L6`), and zero custody or signing-ceremony dependencies
  (`munio-custody`, `munio-approver`).
- **Standard Library Boundary:** `munio-inventory` uses `std` (for `std::net::IpAddr` canonical
  normalization and host-side collection utilities) while delegating pure, `#![no_std]` safety
  decision predicates to `munio-kernel`.
- **Trusted Verifier-Port Composition Contract:** Cryptographic admission traits
  (`AliasAttestationVerifier`, `SnapshotAuthenticator`, `SafetyAttestationVerifier`,
  `SafetyGateAttestationVerifier`, `SafetyProfileAdjudicationVerifier`,
  `TenantSafetyAuthorityAdjudicationVerifier`, `QuarantineClearanceAdjudicationVerifier`,
  `SafetyAssertionClearanceAdjudicationVerifier`, `MergeAdjudicationVerifier`, and
  `SafetyRequesterAuthenticator`) and `TrustedInventoryClock` are trusted composition-root ports
  bound once at `L6` startup to real cryptographic trust roots and trusted clocks; they MUST NEVER
  be caller-selectable across untrusted API or network boundaries.
- **Persistence & Composition Ownership:** `munio-inventory` defines the `InventoryRepository` port
  and provides an in-memory reference store (`InMemoryInventoryStore`) for deterministic
  verification and offline workflows; durable multi-tenant PostgreSQL RLS persistence adapters live
  in `L5` storage adapter crates.

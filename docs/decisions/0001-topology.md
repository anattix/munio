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

### Execution Bounded Context (`munio-execution`) and Kernel Lease / Lifecycle Modules

Execution orchestration enters the workspace as an isolated `L3` bounded-context crate
(`munio-execution`, `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, zero direct
OS/network/filesystem/thread/clock IO — enforced both by the Rust compiler via `#![no_std]` and
mechanically by `xtask policy-check` via `[io_free_domain_crates]` in `governance/ownership.toml`
using a fail-closed pure-`std` module allow-list and forbidden IO type/macro scanner) paired with
two pure `#![no_std]` modules in `munio-kernel`:

- `munio-kernel::lease`: authoritative half-open lease window validity, conservative symmetric
  clock-uncertainty and offline-budget horizon validation, canonical decimal-string `u64` epoch
  parsing, and monotonic campaign-epoch / recovery-generation renewal verified with Kani proofs.
- `munio-kernel::exec_state`: closed 16-state execution lifecycle machine with private state
  fields and validated rehydration (`ExecutionMachineState::rehydrate`) enforcing that `Succeeded`
  is reachable exclusively via `Verifying -> PostconditionsVerified`, connection loss transitions
  active states to `Unknown`, and started, uncertain, or completed destructive steps cannot
  re-enter `Running` across retries until explicit durable reconciliation proves the effect was
  not applied (`ExecutionEvent::ReconcileToNotApplied`), verified with Kani proofs.
- `munio-execution`: depends strictly on lower-layer contracts, kernel, crypto verification,
  independent tenant quorum verification (`munio-approver-verify`), and support profiles — carrying
  zero dependencies on sibling `L3` bounded contexts, `munio-approver`, or `munio-custody`. It owns
  tenant-scoped execution aggregates (`AgentRegistration`, `ConnectorProfile`, `ExecutionLease`,
  `AgentlessTransportException`, `LegacyMechanismException`, and their quorum-verified witnesses
  `VerifiedAgentlessTransportException` / `VerifiedLegacyMechanismException`), work-item
  verification (clear vs sealed `oneOf` mutex, independent plan impact derivation, canonical
  delivery co-signature binding lease and capabilities, local executor matching, lease/horizon
  checks, safety gates, and independent tenant hardware quorum verification), snapshot/rehydration
  runtime tracking (`ExecutionRuntimeSnapshot`), single-use execution permits
  (`ConsumedExecutionPermit`), centralized agentless transport floor and host-key pinning
  enforcement (`LIM-WINRM-PQ`, `LIM-SSH-PQ`, `LIM-WINRM-LEGACY-MECH`, `LIM-AUTH-AGENTLESS`),
  support-profile-aware connector resolution (`ConnectorRegistry`), and the length-prefixed
  canonical MCJ-1 privileged host-adapter IPC codec, server-authenticated client, and adapter-side
  peer-ACL request gate (`host_ipc`). Dedicated `munio-crypto::registry::SignatureDomain` entries
  separate time-bounded execution exceptions (`ExecutionException` -> `munio/01/execution-exception`,
  classified alongside governance/evidence domains so `cnsa-2.0` permits hash-hedged
  `cnsa2-mldsa87-slh256s-01` and emits the `reduced-family-diversity` warning when an exception
  waives the default transport/mechanism floor), ephemeral local privileged host-adapter
  execution authorizations (`HostIpcAuthorization` -> `munio/01/host-ipc-authorization`,
  non-long-lived-governance and non-CNSA-hash-hedged), and out-of-band independent verifier
  authorizations (`IndependentVerifierAuthorization` ->
  `munio/01/independent-verifier-authorization`, classified as long-lived governance so `cnsa-2.0`
  permits hash-hedged `cnsa2-mldsa87-slh256s-01` and emits the `reduced-family-diversity` warning)
  from delivery and trust-root governance domains (`SignatureDomain::ALL` expands from 8 to 11).

### Policy, Three-Way Prune, and Compliance Governance Bounded Context (`munio-policy`) and Kernel Merge Module

Cross-OS GPO-class desired-state policy compilation, fail-closed three-way prune, and compliance
pack governance enter the workspace as an isolated `L3` bounded-context library crate
(`munio-policy`, `std`, `#![forbid(unsafe_code)]`) paired with a pure `#![no_std]` merge algebra
module in `munio-kernel`:

- `munio-kernel::merge`: pure `#![no_std]` scope inheritance and deterministic merge algebra over
  the six declared per-setting merge operators (`ordered-last-writer`, `deny-overrides`,
  `intersection`, `union`, `first-root-exclusive`, and validated partial-order `most-restrictive`),
  implementing `block_inheritance` and `enforced` precedence, fail-closed conflict rejection,
  bounded sorted-set caps, and device-over-user security restriction dominance, backed by fourteen
  bounded Kani proof harnesses in `ci/gates.toml`.
- **Dedicated Policy Signature Domains (`munio-crypto::registry::SignatureDomain`):** Seven
  dedicated domains (`PolicyAutoCorrectAuthorization` -> `munio/01/policy-autocorrect-authorization`,
  `PolicyOwnershipLedger` -> `munio/01/policy-ownership-ledger`, `PolicyDesiredScope` ->
  `munio/01/policy-desired-scope`, `PolicyDeletionConfirmation` ->
  `munio/01/policy-deletion-confirmation`, `PolicyDistributionRights` ->
  `munio/01/policy-distribution-rights`, `PolicyLegalHoldSnapshot` ->
  `munio/01/policy-legal-hold-snapshot`, and `PolicyRetentionProvenance` ->
  `munio/01/policy-retention-provenance`; all classified as long-lived governance domains admitting
  hash-hedged `cnsa2-mldsa87-slh256s-01` under `cnsa-2.0`) isolate the seven policy verifier ports
  from broad `Delivery`, `TenantAuthorization`, `Evidence`, and `TrustRootUpdate` domains
  (`SignatureDomain::ALL` expands from 11 to 18).
- **Layer & Dependency Discipline:** `munio-policy` sits strictly at `L3` and depends only downward
  on `L0` (`munio-contracts`), `L1` (`munio-evidence`, `munio-kernel`), and `L2` (`munio-crypto`).
  It carries zero inter-context `L3` edges, zero storage/network/runtime adapter dependencies
  (`L4`/`L5`/`L6`), zero external registry dependencies, and zero custody or signing-ceremony
  dependencies (`munio-custody`, `munio-approver`).
- **Standard Library Boundary:** `munio-policy` uses `std` for host-side collections, compiler
  diagnostics, and deterministic OSCAL `1.2.0` / Evidence `0.2` export while delegating pure,
  `#![no_std]` scope merge and `CompiledPlan` normalization directly to `munio-kernel::merge` and
  `munio-kernel::planner`.
- **Trusted Verifier-Port Composition Contract:** Cryptographic verification ports for
  `VerifiedAutoCorrectAuthorization`, `AutoCorrectAuthorizationRevocationChecker`,
  `VerifiedOwnershipLedger`, `VerifiedCompleteScopeDeclaration`, `VerifiedDeletionReceipt`,
  `DistributionRightsVerifier`, `DistributionRightsRevocationChecker`,
  `LegalHoldSnapshotVerifier`, `LegalHoldCurrentnessAuthority`, and `RetentionProvenanceVerifier`
  (plus trusted-topology sourcing of `PolicyCompileRequest::scope_tree` and pinned
  `DurableFreshnessAuthority` handles on anchor stores) enforce explicit domain-separated
  verification over caller-supplied authorities (`munio-crypto` / `munio-policy`) bound at `L6`
  startup; they MUST NEVER be caller-selectable across untrusted API or network boundaries.
- **Compliance Distribution-Rights & Retention Boundary:** `munio-policy::compliance` catalogs
  fourteen compliance packs enforcing ID-only third-party reference rules (zero embedded
  proprietary benchmark prose), distribution-rights admission, allowlisted claim qualifiers,
  cryptographically authenticated retention provenance (`RetentionProvenanceSnapshot`), and
  currentness-checked longest-wins retention and legal-hold arbitration with an
  `ErasureExecutionFence` against concurrent hold publication.

### Patch Management Bounded Context (`munio-patch`) and Kernel Window / Gate Modules

Patch catalog governance, release-age gating, recovery-class enforcement, ring/wave campaign
orchestration, endpoint execution deduplication, and patch compliance evidence enter the workspace
as an isolated `L3` bounded-context library crate (`munio-patch`, `std`, `#![forbid(unsafe_code)]`)
paired with two pure `#![no_std]` modules in `munio-kernel`:

- `munio-kernel::window`: pure `#![no_std]` DST-safe maintenance-window evaluation over pinned
  timezone rules, fit checking (`fit_checked` against update duration and safe-stop margin), and
  multi-scope overlap algebra (`ScopedWindow` union for identical `(scope, gate_policy_digest)`
  and intersection across differing scopes or policy digests; clinical/OT vetoes and emergency
  overrides are evaluated separately by `munio-kernel::device_safety` and `munio-patch::campaign`),
  backed by bounded Kani proofs in `ci/gates.toml`.
- `munio-kernel::gate`: pure `#![no_std]` rational promotion-gate evaluator (`u128` cross-multiplied
  failure-rate and success-rate thresholds with zero floating-point arithmetic), cohort accounting,
  monotonic soak clocks, and fail-closed health-signal halts, backed by bounded Kani proofs in
  `ci/gates.toml`.
- **Dedicated Patch Signature Domains (`munio-crypto::registry::SignatureDomain`):** Six dedicated
  domains (`PatchCatalogSnapshot` -> `munio/01/patch-catalog-snapshot`, `PatchOfflineBundle` ->
  `munio/01/patch-offline-bundle`, `PatchDecisionNotToPatch` ->
  `munio/01/patch-decision-not-to-patch`, `PatchEmergencyAgeWaiver` ->
  `munio/01/patch-emergency-age-waiver`, `PatchPauseReceipt` -> `munio/01/patch-pause-receipt`,
  and `PatchReversalFixture` -> `munio/01/patch-reversal-fixture`; all classified as long-lived
  governance domains admitting hash-hedged `cnsa2-mldsa87-slh256s-01` under `cnsa-2.0`) isolate
  signed patch catalogs, air-gapped offline bundles, risk-acceptance decisions, dual-approver
  release-age waivers, disconnected pause receipts, and reversal-fixture witnesses from broad
  `ContentManifest`, `TenantAuthorization`, and `Evidence` domains (`SignatureDomain::ALL` expands
  from 18 to 24).
- **Layer & Dependency Discipline:** `munio-patch` sits strictly at `L3` and depends only downward
  on `L0` (`munio-contracts`), `L1` (`munio-evidence`, `munio-kernel`), and `L2` (`munio-crypto`).
  It carries zero inter-context `L3` edges, zero storage/network/runtime adapter dependencies
  (`L4`/`L5`/`L6`), zero external registry dependencies, and zero custody or signing-ceremony
  dependencies (`munio-custody`, `munio-approver`).
- **Standard Library Boundary:** `munio-patch` uses `std` for host-side collections, campaign
  registries, bounded execution ledgers, and Evidence `0.2` / OCSF `1.10.0` projection while
  delegating pure `#![no_std]` maintenance-window, promotion-gate, and device-safety predicates
  directly to `munio-kernel::{window, gate, device_safety}`.
- **Trusted Verifier-Port Composition Contract:** Cryptographic verification across
  `VerifiedCatalogSnapshot`, `import_offline_catalog_bundle`, `VerifiedEmergencyAgeWaiver`,
  `VerifiedDecisionNotToPatch`, `VerifiedReversalFixture`, `VerifiedPauseReceipt`, and
  `emit_patch_compliance_evidence` requires explicit `(TenantId, PrincipalId, SignerPurpose)`
  authorization tables (`AuthorizedSigner`) and `PatchCryptoContext` policy bindings wired once at
  `L6` startup; signers and verifiers MUST NEVER be caller-selectable across untrusted API or
  network boundaries.

### Self-Service Entitlements, Multi-Session Routing, and Portal Lifecycle (`munio-selfservice`)

`munio-selfservice` enters the workspace as an `L3` bounded-context crate (`#![no_std]` with
`alloc`, `#![forbid(unsafe_code)]`, zero external third-party crates) implementing user-targeted
deployment entitlements, multi-session safety routing, cryptographically authenticated read-only
offline catalog caching, and the 13-state Self-Service Portal request lifecycle:

- **Layer & Dependency Discipline:** `munio-selfservice` sits strictly at `L3` and depends only
  downward on `L0` (`munio-contracts`), `L1` (`munio-kernel`), and `L2` (`munio-crypto`). It
  carries zero inter-context `L3` edges, zero storage/network/runtime adapter dependencies
  (`L4`/`L5`/`L6`), zero external third-party crates, and zero custody or signing-ceremony
  dependencies (`munio-custody`, `munio-approver`).
- **Deterministic Entitlement & Multi-Session Safety (`entitlement`):** Resolves `user`, `device`,
  `group`, and `dynamic` assignments (categorized via `TargetScope`) with strict intent precedence
  (`prohibited` overrides all permissive intents; equal-precedence semantic conflicts fail closed),
  enforces `CatalogItem::requires_directory_auth` against authenticated session directory state,
  enforces no-local-admin execution routing (`user`-context unprivileged runner vs constrained
  authenticated local IPC for `system`-context installs), and rejects user-targeted
  `system`-context mutations on multi-session hosts and non-persistent VDI pools.
- **Purpose-Scoped Cryptographic Verification & Caller Authentication Boundary (`crypto`):**
  Enforces composite post-quantum signature verification via `munio-crypto` with explicit
  `SelfServiceSignerPurpose` key separation (`IndependentTenantApprover`,
  `ExecutionDispatchAuthority`, `CatalogCachePublisher`, `CacheCheckpointAuthority`,
  `ExecutionCompletionReporter`) so keys enrolled for one purpose cannot verify envelopes for
  another even within the same `SignatureDomain` (for example, `CatalogCachePublisher` cannot sign
  anti-rollback floor checkpoints and `CacheCheckpointAuthority` cannot sign offline catalog
  snapshots). Cryptographically verified signed artifacts (approvals, denials, completion evidence,
  offline caches, floor checkpoints, and transport dispatch permits) are explicitly distinguished
  from transport-authenticated operational identities established at the trusted `L5`/`L6` service
  composition boundary: authenticated requester sessions (`SessionContext`) and roster-authorized
  operational callers (`AuthenticatedCaller::authenticate` via a trusted adapter's
  `TransportAuthenticator`) both rely on trusted `L5`/`L6` wiring to assert verified transport
  identity rather than claiming type-level isolation against arbitrary untrusted in-process code.
  Hardware-backed interactive approver activation ceremonies remain in `munio-approver` /
  `munio-approver-verify` and are wired at `L4`/`L6` composition.
- **Authenticated Read-Only Offline Cache (`session_cache`):** Admits only cryptographically
  authenticated publisher snapshots (`SignedOfflineCatalogCacheEnvelope` ->
  `VerifiedOfflineCatalogCache::from_authenticated_snapshot`) per session with bounded TTL, zero
  future capture-time skew (`captured_at_secs <= now_secs`), monotonic per-`(tenant, user, device)`
  running-maximum generation floors maintained eagerly on every successful admission so cross-session
  admission never changes across compaction, purges, or checkpoint hydration
  (`CacheRollbackDetected`), fail-closed two-phase durable checkpoint admission with single
  in-flight per-tenant reservation (`prepare_put` / `persist_and_commit_put` / `commit_put` /
  `abandon_pending_put` / `recover_pending_put`) and atomic compare-and-swap successor persistence
  (`CheckpointAnchorStore::compare_and_swap_checkpoint` conditioned on the exact prior
  `CheckpointAnchorCoordinate`) so losing sibling admissions can never overwrite a winning higher
  device floor before a restart, fail-closed restart durability hydration
  (`SessionCacheStore::new()` / `Default` require hydration via `hydrate_floor_checkpoint` against
  a `TrustedCheckpointAnchor` currentness policy and bounded checkpoint age
  `MAX_CHECKPOINT_AGE_SECS` before admitting snapshots; ephemeral unhydrated construction
  `new_ephemeral_unhydrated()` is gated behind the dev-only `test-support` feature registered in
  `DEV_ONLY_CRATE_FEATURES`), bounded store-lifetime hydrated-tenant capacity
  (`MAX_HYDRATED_TENANTS`, retained across device-floor expiry to preserve checkpoint replay
  protection; deployments exceeding this ceiling shard stores by tenant or rotate instances with
  fresh trusted anchors), bounded replay-horizon reclamation, domain-separated digests, and strict
  tenant/user isolation that never permits offline installation starts.
- **Quorum-Backed 13-State Portal Request Lifecycle (`request`, `repository`):** Enforces
  transport-authenticated + roster-authorized callers (`AuthenticatedCaller`, `SessionContext`,
  `RequestActionAuthority`, `ExecutionActionAuthority`) alongside cryptographically verified signed
  artifacts (`VerifiedApprovalAttestation`, `VerifiedDenialAttestation`,
  `VerifiedCompletionEvidence` with actor attribution derived from
  `VerifiedCompletionEvidence::reporter()`); reserves the final transition slot exclusively for
  terminal transitions, bounds `Unknown -> RestartRequired` reconciliation cycles
  (`MAX_RESTART_UNKNOWN_CYCLES`) while requiring a consumed permit generation before
  `Unknown -> RestartRequired`, and tracks in-place revoked-approval pruning via
  `ApprovalPruningEvent` folded into `canonical_digest` without exhausting transition history;
  enforces independent tenant approver quorum via `munio_kernel::quorum` over
  `VerifiedApprovalAttestation` tokens bound to `PortalRequest::immutable_binding_digest()` with
  strict self-approval prevention, management-UI-click rejection, revoked-approval pruning
  (`prune_revoked_approvals`), and post-pruning replay protection (retaining consumed approval
  digests up to `MAX_CONSUMED_APPROVAL_DIGESTS` and requiring fresh approvals after pruning);
  performs live entitlement re-verification at submission, approval, and execution start; mints
  opaque, short-lived (`<= 900s`), generation-bound, digest-pinned (`active_permit_digest`),
  revocable `ExecutionDispatchPermit` tokens whose issuer is re-checked live in `begin_install`;
  requires cryptographically verified `VerifiedCompletionEvidence` observed at or after the
  relevant `Installing` (and `RestartRequired`, when applicable) transitions (including
  `post_restart_verified` when a restart is required); and bounds per-user, per-tenant, and global
  retained request storage with transactional ownership-preserving updates (`update_request` via
  `PortalRequestTxn`), approver-gated minimal pending queue summaries (`PendingApprovalSummary`),
  per-request failure-isolated batch recovery (`BatchRecoveryReport` from `expire_overdue` and
  `reconcile_abandoned_execution`, validating staged commit invariants per request), and
  `ExecutionDispatchAuthority`-authorized terminal record pruning (`prune_terminal_before`).

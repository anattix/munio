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
  approver artifact (`crates/munio-approver-app`, binary `munio-approve`)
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
  diagnostics, and deterministic OSCAL `1.2.3` / Evidence `0.2` export while delegating pure,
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
### Isolated Freshness Anchor (`munio-trust-anchor`) and Firewalled Approver Host (`munio-approver-app`)

Independent freshness anchoring and the separately installed approver host binary enter the
workspace with mechanically enforced Cargo dependency firewalls:

- `munio-trust-anchor` (`std`, `#![forbid(unsafe_code)]`) implements the domain-separated
  freshness-anchor protocol (`SignatureDomain::FreshnessAnchor` -> `munio/01/freshness-anchor`,
  classified as a long-lived governance/anchor domain admitting hash-hedged
  `cnsa2-mldsa87-slh256s-01` under `cnsa-2.0`, expanding `SignatureDomain::ALL` from 24 to 25),
  append-only co-signed anchor log framing, strict pipe-delimited canonical ASCII signing
  subjects, explicit client `CheckpointTrustPolicy` / `KeySetEpochPolicy` /
  `AnchorCryptoPolicy::min_signing_key_set_epoch` verification, thirteen bounded Kani harnesses in
  `ci/gates.toml`, confined owner-only Unix filesystem custody (`fs_guard` via typed `rustix`
  syscalls without `unsafe`, including parent-directory rename/unlink verification), pluggable
  out-of-domain `TenantHighWaterStore` rollback resistance with 256-bit `HighWaterStoreId`
  pairing (where per-record integrity of plaintext `FileTenantHighWaterStore` files relies on
  isolated `0o700`/`0o600` directory custody under a dedicated authority OS principal), and mutual
  directory-marker exclusion with `munio-store-local`:
  - **Canonical signing subjects (exact field order):**
    - Checkpoint signing subject: `munio-anchor-checkpoint-v1|<anchor_id_hex>|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<key_set_epoch>|<state_digest_hex>|<prev_checkpoint_digest_hex>`
    - Checkpoint record preimage (hashed into `checkpoint_digest`): `munio-anchor-checkpoint-record-v1|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<key_set_epoch>|<state_digest_hex>|<prev_checkpoint_digest_hex>`
    - Acknowledgement subject: `munio-anchor-ack-v1|<anchor_id_hex>|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<key_set_epoch>|<signing_key_set_epoch>|<checkpoint_digest_hex>`
    - Empty fresh-head subject: `munio-anchor-head-empty-v1|<anchor_id_hex>|<tenant_id>|<nonce_hex>|<signing_key_set_epoch>`
    - Anchored fresh-head subject: `munio-anchor-head-anchored-v1|<anchor_id_hex>|<tenant_id>|<nonce_hex>|<signing_key_set_epoch>|<trust_root_id>|<role_id>|<latest_sequence>|<latest_checkpoint_digest_hex>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<latest_key_set_epoch>|<latest_state_digest_hex>|<earliest_retained_sequence>|<earliest_retained_checkpoint_digest_hex>|<retired_head_digest_hex>`
    - Compaction rollover subject: `munio-anchor-rollover-v1|<anchor_id_hex>|<tenant_id>|<signing_key_set_epoch>|<retired_head_trust_root_id>|<retired_head_role_id>|<first_retained_sequence>|<retired_head_digest_hex>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<retired_head_key_set_epoch>`
  - **Key-selection rules, epoch monotonicity, and freshness-signing retirement:** Historical
    checkpoint entries verify against the anchor key set bound to `key_set_epoch` (governed by
    `KeySetEpochPolicy`), whereas fresh acknowledgements, empty and anchored fresh heads, and
    compaction rollover markers verify against the anchor key set bound to
    `signing_key_set_epoch`. Verification enforces `signing_key_set_epoch >= key_set_epoch` on
    acknowledgements, `signing_key_set_epoch >= latest_key_set_epoch` on anchored fresh heads,
    and `signing_key_set_epoch >= retired_head_key_set_epoch` on compaction rollover markers.
    `AnchorCryptoPolicy::min_signing_key_set_epoch` (configured via
    `with_min_signing_key_set_epoch` and provisioned outside local-store rollback domains)
    independently retires compromised or rotated anchor key epochs for fresh signing while
    retaining historical epochs in `KeySetEpochPolicy` so retained checkpoint chains remain
    verifiable. `AnchorFirstCoordinator` also persists and ratchets the highest accepted
    `signing_key_set_epoch` per tenant through `LocalFloorIntentStore` across live advances,
    restarts, protocol-rejection head reads, conflict verification, and compaction rollovers, and
    requires every retained conflict, rejection, recovery, or finalization checkpoint record to
    hash-chain to a freshly authenticated head (`AnchorVerifier::with_max_replay_entries` bounded
    by `MAX_REPLAY_ENTRIES_CEILING`).
  - **Read-only high-water verification visibility:** `TenantLogSummary` surfaces both
    `high_water_sequence: Option<u64>` and `latest_beyond_high_water: bool` so read-only
    authenticated log verification distinguishes verified checkpoints at or below the persisted
    high-water mark from uncommitted-mark suffixes ahead of the mark without ever mutating the
    external `TenantHighWaterStore`.
- `munio-approver-app` (binary `munio-approve`, `#![forbid(unsafe_code)]`) provides the isolated
  approver and freshness-anchor host CLI firewalled to approved foundation, approver, and anchor
  crates only: the standalone binary exposes only fully backed commands (`help`, `version`,
  `anchor init`, `anchor status`, and `anchor inspect-log`, with both `anchor status` and
  `anchor inspect-log` explicitly labeling output `authenticated=false` and
  `verification_mode=structural_only`), while cryptographically authenticated `anchor verify-log`
  and `anchor reconcile-pending-highwater` are exposed exclusively through the library verifier
  entry points (`run_os_with_verifier` and `run_os_with_context` with an attached
  `AnchorVerificationContext`, surfacing `high_water_sequence` and `latest_beyond_high_water`
  whenever `--high-water` is supplied).
- `cargo xtask policy-check` enforces `xtask::policy::dependency_firewalls` across default and
  `--all-features` resolved Cargo metadata graphs: mutual isolation between `munio-trust-anchor`
  and every `munio-store-*` crate, strict workspace and external dependency allowlisting for
  `munio-approver-app`, and complete isolation between management-plane surfaces and approver
  crates.

#### Manual Recovery from Committed Anchor-Log Corruption

`FileAnchorAuthority::recover_torn_tail` intentionally distinguishes two strictly separate failure
classes on a tenant's persisted anchor log (`tenants/<tenant>.log`):

- **Unterminated torn tail (eligible for automatic truncation):** A crash mid-append can leave
  trailing bytes after the final LF (`0x0A`) delimiter. `FileAnchorAuthority::recover_torn_tail`
  verifies that every LF-terminated line preceding that trailing fragment parses cleanly, forms a
  valid hash chain, passes full cryptographic authentication (`AnchorVerifier`), and satisfies the
  out-of-domain `TenantHighWaterStore` check; only then does it truncate the trailing non-LF
  fragment, flush the file (`sync_all`), and sync `tenants/`.
- **Committed-content damage (unconditionally refused):** Any byte corruption, truncation,
  deletion, line reordering, hash-chain break, signature verification failure, or high-water
  regression inside an LF-terminated committed line is **never** repaired, truncated, rewritten,
  or reconstructed automatically. Both `FileAnchorAuthority::recover_torn_tail` and live authority
  reads (`FileAnchorAuthority::read_fresh_head`, `replay_from`, `replay_range`, `verify_chain`)
  fail closed with `TrustAnchorError::CorruptLog`, `ChainBroken`, `VerificationFailed`,
  `Conflict`, or `SequenceRegression`. Missing or damaged committed records **cannot** be
  reconstructed from downstream local stores or management-plane state.

When an operator encounters committed-content damage on a tenant anchor log, recovery MUST follow
this fail-closed manual procedure:

1. **Quiesce authority processes and preserve forensic evidence:** Stop every process writing to
   the affected anchor directory and its paired out-of-domain high-water store (`FileAnchorAuthority`
   and `FileTenantHighWaterStore` holders). Before modifying any file, capture a read-only forensic
   copy (preserving directory ownership, modes, `.munio-anchor-id`, `.munio-anchor-hwm-id`,
   `tenants/<tenant>.log`, `.munio-highwater-manifest`, `.munio-highwater-pending`,
   `.munio-highwater-reset-audit`, and `tenants/<tenant>.highwater`) for retention and incident
   investigation. Never delete or overwrite the live high-water store or reset-audit log to silence
   a verification failure.
2. **Diagnose structural vs cryptographic failure read-only:** Inspect the live anchor directory
   without mutation:
   - Run `munio-approve anchor status --anchor-dir <dir> --tenant <uuid>` and
     `munio-approve anchor inspect-log --anchor-dir <dir> --tenant <uuid>` (backing APIs:
     `inspect_tenant_log` / `inspect_tenant_log_with_timeout`) to establish whether framing or
     hash-chain continuity is broken.
   - Run authenticated verification through a verifier-wired `munio-approve` integration
     (`run_os_with_verifier` / `run_os_with_context` invoking
     `munio-approve anchor verify-log --anchor-dir <dir> --tenant <uuid> --trust-config <path> --high-water <hwm-dir>`,
     backing API: `verify_tenant_log_authenticated_with_high_water`) to verify signatures,
     `AnchorId`/`HighWaterStoreId` pairing, and high-water continuity.
   - Verify the high-water store's local reset-audit history against its external witness sink via
     `FileTenantHighWaterStore::open_readonly_with_reset_audit_sink` and
     `FileTenantHighWaterStore::verify_reset_audit_history`.
3. **Locate and cryptographically authenticate an offline backup and external witnesses:** Obtain
   an offline backup of the affected anchor directory (and, if also damaged, its paired high-water
   store) and cross-check it against independent external witnesses (the live out-of-domain
   `FileTenantHighWaterStore` record via `TenantHighWaterStore::load`, external reset-audit witness
   head via `HighWaterResetAuditSink::latest_head`, and any externally attested checkpoint
   sequence/digest receipts from clients or peer coordinators). Authenticate the candidate backup
   read-only in an isolated owner-only (`0o700`) staging directory before touching production:
   - Run `verify_tenant_log_authenticated_with_high_water` (or `munio-approve anchor verify-log
     --anchor-dir <staged-backup> --tenant <uuid> --trust-config <path> --high-water <live-hwm-dir>`)
     to prove that every retained checkpoint entry and optional rollover marker verifies under the
     governed `AnchorCryptoPolicy` and `EpochTrustedKeys`, that `AnchorId` and `HighWaterStoreId`
     pairing match, and that the backup's head sequence and `checkpoint_digest` are **at or ahead
     of** the live out-of-domain high-water mark (zero sequence regression and zero equivocation).
   - If the live high-water store is itself damaged or unreachable, you may inspect the backup's
     internal cryptographic chain with `verify_tenant_log_snapshot_without_rollback_check`
     (`munio-approve anchor verify-log ... --no-rollback-check`), which explicitly marks output
     `verified=false` and `rollback_checked=false`, strictly as a diagnostic input; rollback
     continuity MUST still be proved against an externally attested `(sequence, checkpoint_digest)`
     before any restore is admitted.
4. **Fail closed whenever authoritative recovery evidence is unavailable:** If no intact,
   cryptographically authenticated backup exists that reaches at least the highest externally
   observed or high-water `(sequence, checkpoint_digest)` — or if the backup diverges from the
   persisted high-water digest or external witness at any sequence — **refuse in-place restore**.
   Do not fabricate replacement checkpoint entries, do not truncate committed lines, and do not
   re-initialize or reset the existing anchor directory or `FileTenantHighWaterStore` to continue
   under the compromised `AnchorId` / `HighWaterStoreId`. The only supported path when committed
   history is irrecoverably lost is a governed incident response and explicit tenant trust-root /
   freshness-anchor cutover to a newly provisioned anchor directory (`munio-approve anchor init`),
   newly provisioned high-water store (`FileTenantHighWaterStore::create` +
   `pin_anchor_high_water_pairing`), and a strictly higher governance `recovery_generation` /
   freshness-anchor identity coordinated out of band with independent tenant approver quorum.
5. **Obtain independent change approval before any restore mutation:** Restoring a verified backup
   or executing a governed cutover requires explicit, independently approved authorization outside
   the affected management plane (recording the incident/change reference, verified backup digest,
   exact authenticated `(sequence, checkpoint_digest)` ceiling, and independent approver
   sign-off). Do **not** repurpose
   `munio-approve anchor reconcile-pending-highwater --abandon-uncommitted-manual-reset` for
   committed-log corruption: `reconcile_pending_high_water_registration` strictly rejects
   `--abandon-uncommitted-manual-reset` whenever a tenant anchor log file exists on disk or the
   tenant already has a committed high-water mark.
6. **Execute supported restore and post-restore reconciliation checks:**
   - **Restore from authenticated backup:** While authority processes remain quiesced, atomically
     replace the damaged anchor directory with the verified, owner-only (`0o700`/`0o600`) restored
     directory preserving `.munio-anchor-id` and `.munio-anchor-hwm-id` pairing (or restore the
     paired backup set if both directories were lost together, provided the restored high-water
     head matches or exceeds every external witness).
   - **Pending high-water reconciliation (only when `.munio-highwater-pending` exists):** If the
     incident also left an incomplete first-tenant registration, complete it explicitly with
     `munio-approve anchor reconcile-pending-highwater --anchor-dir <dir> --tenant <uuid> --high-water <hwm-dir> --trust-config <path> --trusted-sequence <n> --trusted-digest <hex>`
     (backing API: `reconcile_pending_high_water_registration` with
     `PendingHighWaterEvidence::TrustedFloor`).
   - **Mandatory post-restore verification before resuming traffic:** Re-run
     `munio-approve anchor verify-log --anchor-dir <dir> --tenant <uuid> --trust-config <path> --high-water <hwm-dir>`
     (requiring `verified=true` and `verification_mode=authenticated_governed_rollback_checked`),
     confirm `FileTenantHighWaterStore::verify_reset_audit_history` succeeds against the external
     witness sink, reopen `FileAnchorAuthority::open`, and verify `FileAnchorAuthority::verify_chain`
     and `FileAnchorAuthority::read_fresh_head` succeed for every affected tenant before resuming
     normal checkpoint appends.
7. **Retention and anchor-continuity obligations:** Retain the captured forensic artifacts,
   verification outputs, external witness comparisons, and independent approval records under the
   applicable compliance retention schedule and any active legal hold (`munio-policy::compliance`).
   An in-place restore MUST preserve the original `AnchorId`, `HighWaterStoreId` pairing,
   monotonically non-decreasing `sequence`, `FloorVector` (`trust_floor`, `revocation_epoch`,
   `profile_epoch`, `recovery_generation`), `key_set_epoch`, `signing_key_set_epoch`, and
   `checkpoint_digest` continuity; any discontinuity requires governed cutover rather than silent
   rewrite.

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

### Privileged Local Host-Adapter Contract and IPC Server (`munio-host`)

`munio-host` enters the workspace as an OS-neutral `L5` adapter library crate (`std`,
`#![forbid(unsafe_code)]`, zero external third-party dependencies) defining the typed host-adapter
contract and privilege-separation server boundary for the planned future `muniod host-adapter`
daemon entry point (not yet shipped in this workspace; currently only the `munio` and
`munio-approve` CLI binaries and `xtask` development tool are shipped):

- **Layer & Dependency Discipline:** `munio-host` sits at `L5` and depends exclusively downward on
  `L0` (`munio-contracts`) and `L3` (`munio-execution`). This crate ships the OS-neutral host
  contract only and carries zero OS FFI (`unsafe` forbidden), zero external third-party crate
  dependencies, and zero `munio-custody` or `munio-approver` dependencies. Concrete OS-specific
  execution bindings (`munio-host-linux`, `munio-host-ffi-windows`, and `munio-host-ffi-macos`)
  are planned future crates not yet present in the workspace; their FFI isolation, audit, and
  admission requirements are governed by `docs/decisions/0004-rust.md`.
- **Closed Shell-Free Command Surface & File-Target Policy (`command`):** Strictly parses every
  `TypedHostAction` parameter map into strongly typed commands (`InspectFacts`, `ManagePackage`,
  `ManageService`, `ManageFile`, `ApplyPolicySetting`, `ScheduleReboot`, `VerifyPostcondition`),
  enforcing syntactically validated absolute POSIX/Windows local paths (`HostFilePath`, rejecting
  traversal, UNC paths, mixed separators, control bytes, Windows 8.3 short-name `~` aliases, and
  Windows reserved device names including space-padded stems and superscript variants),
  server-configured `FileTargetPolicy` managed-root allowlists (`HostManagedRoot`, fail-closed when
  empty for mutating `ManageFile` operations, acting as a static configuration backstop rejecting
  broad OS system directories such as `/etc`, `/usr`, `/var`, `/private/{etc,var,tmp}`,
  `/var/{lib,log,tmp,run,cache,spool}`, `/private/var/{lib,log,tmp,run,cache,spool}`,
  `/usr/local/{etc,var,share}`, `/Library/Application Support`, `<Drive>:\ProgramData`, and
  `<Drive>:\Users`) and protected OS executable, persistence, credential, trust-store, and
  system-configuration subtrees and platform aliases (`/proc`, `/sys`, `/dev`, `/boot`, `/System`,
  `/Applications`, `/root`, `/bin`, `/sbin`, `/lib*`, `/usr/{bin,sbin,lib*,libexec,include}`,
  `/usr/local/{bin,sbin,lib*,libexec,include}`, `/usr/share/{polkit-1,dbus-1}`,
  `/usr/local/share/{polkit-1,dbus-1}`, sensitive `/etc/*` and `/private/etc/*` subtrees
  including `shadow*`, `gshadow*`, `passwd*`, `group*`, `master.passwd`, `sudoers*`, `pam.*`,
  `ssh`, `ssl`, `pki`, `ca-certificates*`, `cron.*`, `crontab`, `systemd`, `init.d`, `rc*`,
  `ld.so.*`, `profile*`, `bash_completion.d`, `modprobe.d`, `sysctl*`, `udev`, `dbus-1`,
  `docker`, `containers`, `containerd`, `kubernetes`, `cni`, `crio`, `audit`, `selinux`,
  `apparmor*`, and OS package manager dirs, `/var/spool/{cron,at,anacron,cups}`, `/var/{db,root}`,
  `/var/lib/<os-subsystem>` (including `docker`, `containerd`, `kubelet`), `/private/var/...`
  aliases, `/run/{systemd,dbus,docker.sock,containerd}` and
  `/var/run/{systemd,dbus,docker.sock,containerd}`, macOS
  `/Library/{LaunchDaemons,LaunchAgents,StartupItems,PrivilegedHelperTools,Extensions,Security,Keychains,...}`
  and `/Library/Application Support/com.apple.TCC`, Windows `<Drive>:\Windows`,
  `<Drive>:\Program Files`, `<Drive>:\Program Files (x86)`, `<Drive>:\Documents and Settings`,
  `<Drive>:\System Volume Information`, `<Drive>:\$Recycle.Bin`, `<Drive>:\Recovery`,
  `<Drive>:\Boot`, `<Drive>:\EFI`,
  `<Drive>:\ProgramData\{Microsoft,ssh,Package Cache,chocolatey}`,
  `<Drive>:\Users\{Administrator,Default,Default User,All Users,Public}`,
  `<Drive>:\Users\*\AppData`, and any `.ssh` or `.gnupg` segment), non-SUID/SGID/sticky
  octal modes (`FileModeOctal`) that reject world-writable modes (`bits & 0o002 != 0`) by default
  unless explicitly authorized under `FileTargetPolicy::world_writable_exception_roots`, pinned
  SHA-512 artifact/content/value digests, bounded policy JSON values, CLI flag-injection
  resistance, backend-specific `setting_key` grammars (`sysctl`: `>= 2` dot-separated segments;
  `registry`: canonical Windows hive + `>= 2` backslash-separated non-traversal segments;
  `defaults`: `<reverse-dns-domain>:<key>`; `pam`: `<service>:<setting>`; `systemd-unit`:
  `<unit>:<setting>`; `firewall-rule` and `audit-rule`: `<rule>` or `<scope>:<rule>`), and
  check-kind-specific `subject_id` grammars (`file-digest`: `HostFilePath`; `package-version`:
  safe package token; `service-state`: safe service name; `policy-setting`:
  `<backend_kind>:<setting_key>` validated under the target backend grammar; `boot-generation` and
  `fact-assertion`: dot-separated identifier segments). Syntactic path validation and
  `FileTargetPolicy` are OS-neutral pre-dispatch defense-in-depth boundaries (not an exhaustive OS
  path catalog); operators MUST configure least-privilege application-owned roots whose permissions
  and ancestor directories prevent unprivileged modification, and concrete OS backends MUST
  additionally enforce symlink, junction, hard-link, and TOCTOU confinement at open time
  (`openat2`/`O_NOFOLLOW`, `fstat` regular-file and `st_nlink == 1` checks, and atomic temporary
  file + directory-relative `renameat`/`renameat2` replacement on POSIX;
  `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandleW`, `GetFileInformationByHandle` /
  `FileStandardInfo` `NumberOfLinks == 1` checks, and handle-based `SetFileInformationByHandle` /
  `FileRenameInfoEx` atomic replacement on Windows).
- **Independent Work-Item Re-Verification & Commitment Producer Boundary (`reverify`):** Before any
  OS backend step executes, `WorkItemStepReverifier` independently obtains an unforgeable
  `munio_execution::VerifiedWorkItem`, enforces exact tenant/operation/step/target/plan-digest/
  lease/executor binding, verifies the strict `ActionKind`-to-`TypedHostAction` partition
  (`Observe -> InspectFacts`, `Verify -> VerifyPostcondition`, `Converge -> mutating actions`),
  authenticates the exact `(action, params)` pair against the plan-bound `host_step_commitment`
  SHA-512 digest (`munio:host:step-commitment:mcj1:sha512:v1`) carried inside the signed `WorkItem`
  plan action, checks fresh authoritative clock bounds under symmetric uncertainty, and mints a
  non-`Clone` sealed `VerifiedHostStep` capability token required by
  `HostStepBackend::execute_step` (with server-side defense-in-depth re-validation of the tightened
  validity window and step commitment prior to dispatch). Because `munio-kernel` is strictly
  `#![no_std]`, IO-free, and hash-free — and `munio-app` intentionally carries no
  `munio-execution` dependency — computing, attaching, and pre-signing-validating
  `host_step_commitment` inside `PlanAction.extra_fields` (via
  `munio_execution::host_ipc::attach_host_step_commitment_metadata`,
  `require_host_step_commitment_metadata`, `compute_host_step_commitment`,
  `format_host_step_commitment_metadata`, and `munio_execution::work_item::HOST_STEP_COMMITMENT_KEY`)
  before plan hashing and approver signing is explicitly deferred to the planned `munio-server`
  control-plane plan-dispatch composition crate; `munio-host` refuses any host action missing a
  matching signed commitment fail-closed.
- **Peer-ACL-First Privileged Local IPC Server (`server`):** `HostAdapterServer` enforces OS
  peer-identity ACL checks strictly before acquiring concurrency permits, reading any bytes, or
  writing any response; holds bounded full-lifecycle concurrency permits (with startup-constructed
  accept and lifecycle limiters and post-ACL saturation rejection writes bounded to at most
  `MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS`); closes every single-request connection
  unconditionally upon completion or error; runs
  `munio_execution::host_ipc::accept_and_authorize_request` with uniform non-oracle wire error
  sanitization (`WIRE_ERROR_MALFORMED_FRAME` / `WIRE_ERROR_REQUEST_DENIED`) while logging detailed
  diagnostics exclusively to `HostAuditSink`; verifies domain-separated SHA-512 policy
  `value_digest` commitments (`munio:host:policy-value:mcj1:sha512:v1`) and computes
  domain-separated SHA-512 refusal-evidence digests
  (`munio:host:refusal-evidence:mcj1:sha512:v1`); enforces monotonic per-request deadlines prior to
  OS dispatch and response writes — preserving correlated `StepRefused` audit records (and bounded
  refusal delivery strictly within the existing request deadline, without extending expired
  deadlines) if the monotonic deadline or tightened wall-clock authorization/lease window expires
  after independent re-verification — while passing a cooperative `HostStepExecutionContext`
  deadline (clamped to the earlier of the per-request monotonic deadline and the tightened
  wall-clock authorization/lease validity remainder) and a caller-owned runtime cancellation signal
  (`HostAdapterServer::handle_connection_with_cancel`) into `HostStepBackend::execute_step`
  (refusing dispatch with `HostStepOutcome::Refused` / `DETAIL_CODE_DISPATCH_CANCELLED` if
  cancelled before backend execution while classifying in-flight backend cancellation as
  `HostStepOutcome::Failed` / `DETAIL_CODE_BACKEND_EXECUTION_FAILED`, preserving `StepExecuted`
  audit records before `ResponseDeliveryFailed` if a slow side effect completes after deadline
  expiry, and recording `StepBackendOutputRejected` with backend-reported outcome and evidence
  digest strictly before `StepRefused` when backend output validation rejects a result, and failing
  closed via `HostError::AuditFailure` / `DETAIL_CODE_AUDIT_RECORD_FAILED` when pre-dispatch audit
  persistence fails); and validates backend outcome invariants (forbidding `RebootRequired` on
  read-only actions). Backed by twelve Kani proof harnesses in `ci/gates.toml`.

### Mode-Neutral Application Orchestration (`munio-app`)

`munio-app` enters the workspace as an `L4` mode-neutral application orchestration library crate
(`std`, `#![forbid(unsafe_code)]`, zero non-dev external third-party dependencies, owned under the
existing `/crates/` rule in `governance/ownership.toml`):

- **Layer & Permitted Downward Dependencies:** `munio-app` sits at `L4` and depends exclusively
  downward on workspace crates `L0` (`munio-contracts`), `L1` (`munio-evidence`, `munio-kernel`,
  `munio-support-profiles`), `L2` (`munio-authz`, `munio-crypto`, `munio-custody`), and sibling
  `L4` (`munio-bundle`). It deliberately carries zero dependencies on `munio-execution`, management
  stores (`munio-store-local`, `munio-store-pg`), `munio-trust-anchor`, approver crates
  (`munio-approver`, `munio-approver-app`), delivery surfaces (`munio`, `munio-cli`, `munio-api`),
  or non-dev external third-party crates. `xtask/src/policy/dependency_firewalls/mod.rs`
  mechanically enforces these boundaries across both default and `--all-features` resolved Cargo
  metadata graphs (`firewall-app-depends-on-store`, `firewall-app-depends-on-trust-anchor`,
  `firewall-app-depends-on-surface`, `firewall-app-disallowed-external-dep`, plus management-plane
  approver isolation).
- **Repository-Policy-Enforced `anchor-witness-gate` Boundary:** `munio-trust-anchor` enables
  `munio-contracts/anchor-witness-gate` as a normal dependency, and `crates/munio-app/Cargo.toml`
  enables it solely under `[dev-dependencies]` for test fixtures. Because Cargo feature unification
  is additive across a unified dependency graph (for example `munio-approver-app`, which links both
  `munio-contracts` and `munio-trust-anchor`), other crates in that unified graph can see
  `asserted_verified` at compile time; feature-disabled `compile_fail` doctests do not establish
  exclusive construction rights once the feature is enabled. Production confinement of
  `asserted_verified` strictly to `munio-trust-anchor` is therefore enforced as a repository policy
  boundary by `xtask/src/policy/dependency_firewalls/mod.rs`
  (`validate_restricted_anchor_features`) and
  `xtask/src/policy/dependency_firewalls/source_scan.rs`
  (`validate_anchor_witness_gate_source_usage`), which fail closed if any non-exempt workspace
  package enables/forwards `anchor-witness-gate` on a non-dev dependency or feature edge or invokes
  `asserted_verified` outside `#[cfg(test)]`/`#[cfg(kani)]` or Cargo test/bench targets.
- **Orchestration Scope & Plan-Commitment Ownership:** `munio-app` orchestrates mode-neutral
  application use cases strictly through `munio-contracts` ports: deterministic plan authorization
  gating, origin-feature-classified `MNB-1` bundle export/verify/verify-before-commit import and
  lossless round-trip checks, non-protected `mne2` recipient envelopes, anchor-first two-phase
  trust-floor advancement with read-back verification, Evidence `0.2` verification and OCSF
  `1.10.0` projection, support-profile capability inspection, and fail-closed `MNE-3`
  protected-origin interception. Computing, attaching, and pre-signing-validating
  `host_step_commitment` for privileged host-adapter execution remains explicitly deferred to the
  planned `munio-server` composition crate rather than `munio-app`.

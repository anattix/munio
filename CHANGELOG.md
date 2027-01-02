# Changelog

All notable changes to Munio are documented in this file.
Munio follows a single continuous `0.1.x` compatibility train (`ADR-0003`).

## [Unreleased]

### Documentation
- **Manual recovery from committed freshness-anchor log corruption (`docs/decisions/0001-topology.md`):**
  Documented the fail-closed manual recovery procedure distinguishing unterminated torn-tail
  truncation (`FileAnchorAuthority::recover_torn_tail`) from committed-content damage, covering
  forensic evidence preservation, read-only structural and authenticated verification commands,
  offline backup and external witness comparison, mandatory refusal when authoritative recovery
  evidence is missing, independent approval prerequisites, post-restore verification, and
  retention/anchor-continuity obligations.

### Added
- **Dependency minimum publish-age gate (`xtask deps-age`) and shared strict TOML v1.0 parser
  (`xtask/src/toml_doc.rs`, `xtask/src/deps_age.rs`, `xtask/src/policy/mod.rs`):**
  - Added a strict pure-Rust TOML v1.0 document parser (`xtask/src/toml_doc.rs`) supporting
    basic/literal/multiline strings, decimal and radix integers (`0x`, `0o`, `0b`), IEEE-754 floats
    (including `inf`/`nan`), booleans, offset/local date-times/dates/times with Gregorian calendar
    validation, static arrays, inline tables, nested and dotted keys, tables, and arrays of tables
    with per-node provenance tracking and a unified container/table nesting depth cap, alongside
    consolidated UTC civil-date and RFC 3339 timestamp helpers.
  - Added the decoupled `cargo xtask deps-age` subcommand supporting
    `--provision --diff-base <rev> --pubtimes-out <path> [--pubtimes-sha256-out <path>]` and
    `--check --offline --diff-base <rev> --pubtimes-file <path> --pubtimes-sha256 <64-hex>
    [--advisory-db <path>]` so CI strictly separates online authoritative `crates.io` publish-time
    provisioning (with contact-URL User-Agent, `>= 1s` inter-request pacing, and bounded HTTP
    `429`/`5xx` backoff) from offline (`network = "none"`) gate evaluation with atomic snapshot
    writes and mandatory SHA-256 digest binding. Both phases pin `--diff-base` and `HEAD` once to
    immutable 40-hex Git commit OIDs, read blobs via `git cat-file blob -- <oid>:<path>`, diff
    `<base_oid>:Cargo.lock` against `<head_oid>:Cargo.lock` first, reject git and
    alternate-registry sources fail-closed, evaluate publish times strictly from the verified
    snapshot, and verify RustSec `[versions].patched` SemVer version ranges against `--advisory-db`
    or an unambiguous single `CARGO_HOME` advisory database before admitting a `dependency-age`
    exemption. CI workflow and `ci/gates.toml` gate-table enforcement (trusted-base online
    provisioning followed by `deps-age --check --offline` with digest-bound snapshot input and
    `network = "none"`) is tracked in issue `#242` once `xtask deps-age` lands on the trusted base
    branch.
  - Migrated `governance/exceptions.toml`, `governance/identities.toml` (registered roles and
    identity registry), `governance/ownership.toml` (with strict CODEOWNERS pattern/owner syntax
    validation preventing newline/control/comment injection), and `ci/gates.toml` consumers for
    `[coverage.xtask_glue].paths`, `[dependency_updates].minimum_publish_age_days` cooldown
    projection, registered `owner` role checks, and `[gates.*]` network policy validation onto the
    shared `toml_doc` parser (remaining legacy line-oriented TOML scanners in `xtask` are tracked
    for migration in issue `#254`). Enforced `[dependency_updates].minimum_publish_age_days` inside
    `cargo xtask policy-check`, and extended exception validation to enforce inclusive 14-day
    (`1..=14` UTC calendar days) RustSec-backed `kind = "dependency-age"` exceptions with full
    cross-entry renewal-chain validation (existing predecessor, identical `(package, version,
    advisory)`, at most one renewal and 28 cumulative UTC days, no cycles or forked renewals, and
    independent two-person approval distinct from both the renewal and predecessor approvers).
- **Non-initializing read-only floor store open (`munio-store-local`):**
  - Added `LocalFloorStore::open_existing`, `LocalFloorStore::open_existing_with_limits`,
    `LocalFloorStore::open_existing_with_tenant_limits`, and `LocalFloorStore::is_read_only` so
    read-only inspection flows validate existing floor stores under a shared read-only lock
    without creating directories, lock files, or store-kind markers, without reclaiming orphan
    files, and without replaying `commit.wal`, while failing closed on any mutating call or
    unrecovered WAL.
- **Pure-Rust `HMAC-SHA-256`, `PBKDF2-HMAC-SHA-256`, streaming `SHA-256` parts/drop-scrubbing,
  and centralized secret scrubbing (`munio-crypto`, `munio-custody`, `munio-secrets`):**
  - Added `munio_crypto::scrub::{scrub_bytes, ct_eq_slices}` with bounded Kani verification,
    delegated `munio_custody::secret::scrub_bytes` to the centralized `munio-crypto`
    implementation while preserving `munio-custody`'s opt-in `scrub-observer` instrumentation,
    and removed `munio_custody::secret::ct_eq_slices` in favor of importing
    `munio_crypto::scrub::ct_eq_slices` directly across callers.
  - Added best-effort drop scrubbing to `Sha256Hasher` (matching `Sha512Hasher`), cleared
    compression message-schedule words, and exposed `try_sha256_parts` and
    `try_sha256_parts_into` for caller-owned drop-scrubbed output buffers.
  - Added `munio_crypto::kdf` providing `#![no_std]` zero-allocation-per-iteration
    `HmacSha256Key`, `hmac_sha256_into`, `hmac_sha256_parts_into`, and
    `pbkdf2_hmac_sha256_into` with bounded Kani block-count/output-limit verification, verified
    against RFC 4231 Test Cases 1–7, OpenSSL PBKDF2-HMAC-SHA-256 vectors (RFC 6070 inputs,
    HMAC-SHA-256 PRF), the RFC 7677 §3 SCRAM-SHA-256 worked example, and edge-case extension
    vectors.
- **Out-of-checkout mutation-plan diagnostics, shard phase timings, and `RUNNER_TEMP` scratch
  confinement (`xtask`, `.github/workflows/ci.yml`):**
  - Added `--diagnostics-file <path>` to `cargo xtask verify-mutants --plan`, writing structured
    diagnostics (mode, reason, changed-path classification, affected packages, reverse-dependency
    closure, closure/selected/declared target counts, shard count, and preparation failure class)
    strictly outside the repository
    checkout and outside canonical plan stdout while keeping the canonical plan schema, digest,
    modes, and reasons byte-identical.
  - Wired the CI `mutation-plan` job to write diagnostics under `${RUNNER_TEMP}` and append a
    summary to `${GITHUB_STEP_SUMMARY}`, bound the `mutation-plan` job contract in `xtask` matrix
    policy validation, routed `xtask` temporary scratch directories under `RUNNER_TEMP` when set,
    and logged per-shard `cargo-mutants` baseline and build/test phase timings from `outcomes.json`
    before scratch cleanup.
- **Structured issue forms and pull request template (`.github/ISSUE_TEMPLATE/`,
  `.github/PULL_REQUEST_TEMPLATE.md`):**
  - Replaced legacy issue templates with structured GitHub Issue Forms (`bug.yml`,
    `feature-rfc.yml`, `security-hardening.yml`, `compliance-policy-pack.yml`, `question.yml`)
    aligned with the declared `.github/labels.json` catalog, removed legacy `feature.yml`, and
    kept `config.yml` scoped strictly to private vulnerability reporting with blank issues
    disabled.
  - Updated `.github/PULL_REQUEST_TEMPLATE.md` with structured classification, scope and risk,
    CI-aligned verification evidence, and provenance/compliance checklists.
- **Repository label catalog, contract validation, and idempotent sync tooling
  (`.github/labels.json`, `ci/scripts/sync-labels.py`, `CONTRIBUTING.md`, `xtask`):**
  - Added the canonical repository label catalog in `.github/labels.json` covering `kind/*`,
    `area/*`, `priority/*`, `release/*`, `status/*`, and community labels with unique colors
    disjoint from surviving default labels, and documented the label taxonomy and triage flow in
    `CONTRIBUTING.md`.
  - Added `labels-contract` validation in `xtask/src/policy/labels.rs` (wired into
    `cargo xtask policy-check`) verifying strict JSON structure, ASCII case-folded name
    uniqueness, taxonomy grammar, prefix-group consistency, color uniqueness and surviving
    default-color exclusion, description length and neutrality hygiene, a pinned LF-normalized
    SHA-256 digest for `ci/scripts/sync-labels.py`, and fail-closed cross-file label declarations
    across `.github/ISSUE_TEMPLATE/*.{yml,yaml,md}` (including Markdown YAML front-matter
    validation with unterminated-fence rejection and rejection of standalone CR and Unicode line
    separators across YAML and Markdown templates), optional `.github/dependabot.{yml,yaml}`, and
    optional `.github/release.{yml,yaml}` (admitting GitHub's `"*"` catch-all release-notes
    wildcard), rejecting symlinks and non-regular config paths with file-scoped diagnostics.
  - Added `ci/scripts/sync-labels.py`, an idempotent dry-run-by-default label synchronization
    script using the `gh` CLI that validates strict GitHub `owner/repo` syntax, rejects symlinks
    and non-regular catalog paths before opening, matches live labels case-insensitively, refuses
    ambiguous rename conflicts before applying mutations, renames standard default labels in
    place, upserts catalog colors and descriptions, re-fetches live labels after apply to report
    undeclared labels with all-state usage counts (even after partial apply failure), and never
    deletes labels.
- **Pull-request mutation shard parallelism cap (`ci/gates.toml`, `.github/workflows/ci.yml`,
  `xtask`):**
  - Added `[ci_capacity].pr_mutation_max_parallel` (`36`) in `ci/gates.toml` and pinned
    `max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}` on the
    `mutation-shards` strategy in `.github/workflows/ci.yml` so full-fallback pull requests leave
    runner capacity available for `main` while `push` and `schedule` runs stay uncapped at `64`.
  - Extended `cargo xtask policy-check` so `strategy.max-parallel` is admitted solely on
    `mutation-shards` as the exact pinned expression bound to `[ci_capacity].pr_mutation_max_parallel`
    (`1..=64`), rejecting bare literals, arbitrary expressions, duplicate keys, or `max-parallel`
    declarations on any other job.
- **Canonical Apache-2.0 `LICENSE` text and deterministic `NOTICE` generation (`LICENSE`,
  `NOTICE`, `.gitattributes`, `governance/legal-register.toml`, `xtask`):**
  - Replaced `LICENSE` with the verbatim 11,357-byte Apache License, Version 2.0 text (LF-only,
    pinned via `.gitattributes` `LICENSE text eol=lf` and `NOTICE text eol=lf`) so license
    detectors unambiguously recognize `Apache-2.0`.
  - Added `cargo xtask notice --check|--write` and `policy-check` enforcement validating the
    canonical `LICENSE` SHA-256 digest, `[workspace.package] license = "Apache-2.0"`, member
    `license.workspace = true` inheritance, structured `[[bundled_notices]]` records in
    `governance/legal-register.toml`, and byte-exact `NOTICE` parity against `Cargo.lock` and
    `cargo metadata --all-features`.
- **Linux privileged host adapter backend and local IPC transport (`munio-host-linux`, `xtask`, `ci/gates.toml`, `governance/exceptions.toml`, `supply-chain/config.toml`):**
  - Added the `#![forbid(unsafe_code)]` `munio-host-linux` crate implementing `munio_host::HostStepBackend` for all seven typed host actions (`InspectFacts`, `ManageFile`, `ApplyPolicySetting`, `ManageService`, `ManagePackage`, `ScheduleReboot`, and `VerifyPostcondition`), fail-closed Linux path/mode/identifier/sysctl confinement (supporting dot- and slash-separated `sysctl(8)` encodings), deterministic Linux `os-release` (`/etc/os-release` with `/usr/lib/os-release` fallback), `/proc/meminfo`, `/proc/cpuinfo`, `/proc/uptime`, `/proc/sys/kernel/random/boot_id`, `/sys/class/net`, and security-posture evidence parsers, monotonic deadline-bounded Unix domain socket IPC and `SO_PEERCRED` peer-identity validation, and target-gated Linux OS adapters using safe `rustix` (`O_PATH | O_NOFOLLOW` leaf verification, `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` and `ENOSYS`/`EPERM` fallback to dirfd-anchored `O_NOFOLLOW` `openat`, trusted ancestor-walk directory authority checks, sysroot-confined fact and sysfs symlink traversal, owner-only `0600` staged creation with POSIX access ACL clearing and `fchown`-before-`fchmod` ordering, live atomic `EnsurePresent` via a `LinuxContentSource` seam with `linux-managed-file-too-large` bounded replacement, confined `EnsureAbsent` removal with post-mutation durability failure evidence preservation, live `InspectFacts` / `FileDigest` / `BootGeneration`, and explicit fail-closed errors for unattached service, package, policy, and reboot runners).
  - Added four bounded Kani proofs covering Linux managed-root confinement, `/proc/sys` sysctl path mapping, file mode bit restrictions, and IPC timeout/`SO_PEERCRED` bounds, and extended `xtask` dependency firewalls to isolate `munio-host-linux` from management-plane surfaces, trust-anchor, and management stores while enforcing per-crate `rustix` feature ceilings.
- **Agent and CAS wire protocol crate and protobuf schemas (`munio-agent-proto`, `munio-contracts`, `api/proto/munio/{agent,cas}/v1/*.proto`, `xtask`, `ci/gates.toml`, `.github/workflows/ci.yml`, `governance/ownership.toml`):**
  - Added `no_std + alloc` crate `munio-agent-proto` (`#![forbid(unsafe_code)]`) implementing
    transport-independent gRPC 5-byte length-prefixed framing with strict identity-only compression,
    linear partition-invariant bounded streaming decode, and transport binding selection
    (`H3MunioGrpcV1` / `H2GrpcV1`), canonical Proto3 varint and wire encoding with strict-schema
    unknown-tag rejection and canonical ascending tag order enforcement on Munio carriers
    (`CanonicalCarrier` / `ErrorCarrier` / `ResponseCarrier` / `CasChunkCarrier` /
    `CasChunkResponseCarrier`) and bounded accept-and-strip interoperability handling on standard
    `ProtobufAny` / `GoogleRpcStatus` trailers, domain-separated metadata-bound carrier digests
    with negotiated `CryptoProfile`-bound digest admission (`HybridDefenseInDepth` admits
    SHA-256/SHA-512; `Cnsa2_0` admits SHA-512 only) through a shared preimage hasher, strict
    `WireCounter` and authenticated `AgentHello` / `AgentNegotiation` structural crypto assurance
    derivation with canonical `negotiated_critical_extensions` acknowledgment and caller-verified
    exception/profile-selection digest references, bounded work-stream and monotonic receipt-window
    trackers, relay hop-envelope verification, centralized domain-separated SHA-256/SHA-512 CAS
    chunk/file/Merkle digests (`CasDigest`, `VerifiedCasManifest`, `VerifiedCasMerkleNode`
    level-checked tree composition, unbound-versus-manifest-bound CAS chunk verification,
    trust-boundary tenant-scoped holder- and audience-bound, issuer-checked capability scopes, and
    overflow-preserving fail-closed peer-quarantine saturation), workspace dependency firewall and
    `no_std` cross-target CI enforcement in `xtask`, structural protobuf schema drift tests,
    deterministic generative decoder invariant tests, and nine bounded Kani harnesses.
- **Telemetry export pipeline, cardinality-guarded metrics, and OCSF bridges (`munio-telemetry`):**
  - Added `crates/munio-telemetry` providing pinned OTLP `1.12.0` (`OtlpGrpc` binary Protobuf
    with gRPC framing, `OtlpHttp`, `GrafanaLokiOtlp` relying on native OTLP log attributes for
    structured metadata, `GrafanaMimirOtlp`, `GrafanaTempoOtlp` accepting both `/v1/traces` and
    `/otlp/v1/traces`) and strictly separated Splunk HEC (`/services/collector/event`,
    `application/json`, fractional epoch seconds, configurable request byte ceiling) encoders
    with opaque `TokenSecretRef` handles outside plans, configuration-bound tenant routing
    (`munio.tenant_id` / Grafana `X-Scope-OrgID`, requiring caller-authenticated `TenantId`
    inputs and binding authenticated evidence records to their verified tenant), Unicode
    control/bidi/invisible-format input validation, rejection of normalized tenant-alias and
    reserved system attributes, and explicit non-retention markers
    (`munio.retention_proof = "not_durable_compliance_retention"`).
  - Enforced zero sampling, fail-closed unroutable rejection (`NoRoutableDestination`), and typed
    total-admission-failure reporting (`ProtectedRecordNotAdmitted`) for protected classes
    (`Audit`, `Authorization`, `ClinicalSafety`, `SignedEvidence`), unbiased 64-bit deterministic
    permille sampling for `OperationalTrace`, post-OTLP-wrapping record body budgets, bounded
    per-destination item-count and full inline+heap+`VecDeque`-spare byte queues with atomic
    in-flight capacity reservations across timeout/refill/late-recovery transitions and
    queue-order operational eviction (preserving order within each returned ready batch when
    backoff-delayed items are skipped), non-blocking borrowed-slice batch
    packing with MCJ-1, protobuf, and Splunk HEC byte ceilings plus per-item encoding isolation,
    isolated concurrent per-destination transport dispatch with bounded send timeouts and
    cooperative cancellation, spec-conformant OTLP `1.12.0` empty, non-ASCII/unprintable
    warning-preserving, and count-only partial-success handling distinct from bounded indexed
    partial rejections, a fail-closed `LocalEvidenceStorageQuota` work gate, a closed 19-metric
    low-cardinality dashboard catalog (including `munio.telemetry.export_protected_drops_total`)
    with aligned 64-byte destination IDs, label allowlist/denylist, and rollback-safe exclusive
    per-metric series admission, OCSF `1.10.0` bridges for `AuthenticatedEvidence`
    (`munio-evidence`) and host process observations (`1007` with required initiating `actor`),
    and native-only public API activity audit (`class_uid = None`, proposed `6003` pending
    ratification), backed by eight bounded Kani proof harnesses.
- **Mode-neutral application orchestration crate and canonical anchor/store port contracts
  (`munio-app`, `munio-contracts`, `munio-kernel`, `munio-trust-anchor`, `munio-store-local`,
  `xtask`, `ci/gates.toml`):**
  - Added the pure-Rust, zero-external-dependency `munio-app` crate providing mode-neutral
    application use cases wired strictly through `munio-contracts` ports: deterministic plan
    orchestration and authorization gating, portable `MNB-1` bundle export/verify/verify-before-commit
    import and round-trip checking, anchor-first two-phase trust-floor advancement with read-back
    verification, canonical Evidence `0.2` verification and OCSF `1.10.0` projection,
    support-profile capability inspection, and fail-closed `MNE-3` protected-origin enforcement
    gates.
  - Moved `PendingAdvance`, `AnchorAckRecord`, and `AnchorAckState` from `munio-kernel::trust`
    into `munio-contracts::ports` (preserving public fields on `PendingAdvance`, encapsulating
    `AnchorAckRecord` fields, and making `AnchorAckState` opaque), replaced
    `munio-kernel::trust::MAX_RECONCILABLE_FLOOR` with
    `munio-contracts::ports::MAX_ADMITTED_FLOOR_EPOCH`, added opaque witness-gated restore and
    reconciliation anchor observations (`AssertedRestoreAnchorRead`,
    `AssertedReconcileAnchorRead`), and gated asserted-verified witness constructors
    (`AssertedAnchorCheckpoint::asserted_verified`, `AnchorAckRecord::asserted_verified`,
    `AnchorAckState::asserted_verified`, `AssertedRestoreAnchorRead::asserted_verified`,
    `AssertedReconcileAnchorRead::asserted_verified`) behind the
    `munio-contracts/anchor-witness-gate` feature.
  - Updated `munio-contracts::ports` and adapters: `FreshnessAnchor::latest_anchor` now returns
    `Result<Option<AssertedAnchorCheckpoint>, Self::Error>`, `FreshnessAnchor::acknowledge` is
    replaced by `FreshnessAnchor::acknowledge_pending` returning `AnchorAckState` with
    `FreshnessAnchor::Error: FreshnessAnchorError`, `DurableReceiptStore::Error` now requires
    `ReceiptStoreError`, `AnchoredFloorStore` adds the anchor-first persistence port implemented by
    `munio-store-local`, `munio-app::trust::{check_restore_admission, reconcile_restored_floors}`
    now require witness-gated `AssertedRestoreAnchorRead` / `AssertedReconcileAnchorRead` inputs,
    and `munio-trust-anchor` adapters now emit asserted-verified checkpoints, acknowledgements,
    restore anchor reads, and reconciliation anchor reads through `anchor-witness-gate`.
  - Registered all seven `munio-app` decision modules in `ci/gates.toml` (`>= 95%` per-file line
    coverage and `0` surviving mutants) and enforced workspace dependency and Cargo-target-derived
    source firewalls in `xtask` isolating `munio-app` from management stores (`munio-store-*`),
    `munio-trust-anchor`, delivery surfaces (`munio`, `munio-cli`, `munio-api`), approver crates,
    and third-party non-dev crates, while confining `anchor-witness-gate` and `asserted_verified`
    production usage exclusively to `munio-contracts` and `munio-trust-anchor`.
- **Workflow hygiene and repository ruleset policy enforcement (`xtask`, `.github/workflows/ci.yml`, `.github/rulesets/branches.json`, `.github/rulesets/tags.json`):**
  - Enforced a closed admitted-workflow table (`ci.yml`, `pr-metadata.yml`, `scheduled.yml`) with
    per-workflow trigger allowlists, unconditional trigger denylists (`pull_request_target`,
    `workflow_run`, `issue_comment`, `issues`, `discussion`, `discussion_comment`,
    `pull_request_review`, `pull_request_review_comment`, `repository_dispatch`, `fork`, `watch`,
    `release`, `workflow_call`), required-context trigger bans (`workflow_dispatch`), a single
    pinned `ci.yml` concurrency contract (`ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.event.pull_request.number || github.sha }}`
    with pull-request-only `cancel-in-progress` so superseded PR runs cancel while every `main`
    push runs in its own per-SHA group), top-level read-only `permissions`, read-only job
    `permissions` (explicit mappings restricted to `read`/`none`, `read-all`, or `{}`; omitted job
    `permissions` inherit the validated read-only top-level `permissions`), strict fail-closed
    YAML/TOML string-list escape decoding across `xtask`, and global uniqueness of statically
    literal required status-check context names across `.github/workflows/`.
  - Added `.github/rulesets/tags.json` release-tag protection validation (`refs/tags/v*` and
    `refs/tags/sdk-*`, active enforcement, zero bypass actors, deletion/non-fast-forward/update/
    required-signatures rules), extended `xtask ruleset-drift` with mandatory
    `--target <branch|tag>` for operator-run live branch/tag ruleset drift verification, enforced
    `required_linear_history` and `required_review_thread_resolution: true` as mandatory
    branch-ruleset invariants, and enabled both in `.github/rulesets/branches.json`.
- **SSH-2.0 agentless connector policy, wire contract, and pluggable transport seam (`munio-connector-ssh`, `munio-execution`):**
  - Added the pure-Rust (`#![forbid(unsafe_code)]`, zero native C `-sys` dependencies) SSH-2.0
    `AgentlessConnector` policy and seam crate (`SshTransport`, `SshAuthProvider`,
    `SshHostCaVerifier`, `SshUserCaVerifier`, `SshHostSignatureVerifier`, `SshClock` /
    `SystemSshClock`) implementing bounded RFC 4251 / RFC 4253 binary wire codecs, `SSH-2.0`
    identification banner validation (including the Windows OpenSSH `>= 7.9` floor with explicit
    non-JEA posture), RFC 4253 §7.1 `SSH_MSG_KEXINIT` negotiation enforcing the RFC 10042
    `mlkem768x25519-sha256` hybrid post-quantum KEX floor (unconditionally refusing
    `sntrup761x25519-sha512` on live handshakes while probes and low-level `negotiate_kexinit`
    identify and tag it as `lattice_only_pq`), zero-TOFU host identity verification (pre-enrolled
    host public-key SHA-512 pins scoped to their declared plain wire key type and pinned OpenSSH
    Host CA roots with clean-room OpenSSH certificate v01 parsing, strict plain public-key and
    CA/exchange-hash signature-blob structural verification supporting both RFC 4253/8332
    2-string framing and OpenSSH `PROTOCOL.u2f` SK `flags || counter` trailers, exact KEX
    exchange-hash digest length checks, dedicated `ExecutionError::HostCertificateInvalid` /
    `host_certificate_invalid` refusal mapping, and conservative clock-uncertainty validity
    windows), session-bound public-key and short-lived user-certificate authentication with
    delegated cryptographic User CA signature verification (`SshUserCaVerifier`), raw live
    exchange-hash `SshSessionId` propagation and exact RFC 4252 §7 public-key signing payload
    construction (`build_rfc4252_publickey_signing_payload`), isolated `client-auth:` legacy
    allowlist scoping, session-lifetime `BoundCredential` expiry enforcement, zeroized
    `SecretVec` custody dropped immediately after authentication, and unconditional refusal of
    password, keyboard-interactive, and `none` methods, fixed signed adapter path validation
    (including Windows reserved device-name and trailing-dot checks) and exact canonical MCJ-1
    structured stdin/stdout verification with strict per-operation unknown-key rejection (zero
    shell interpolation), fail-closed session poisoning on any post-exec failure, bounded RFC
    4254 exec channel accounting preserving distinct exit status, exit signal (printable ASCII
    only), and stdout/stderr truncation flags, non-secret `SSH_MSG_KEXINIT` capability probing,
    reboot-spanning boot-identity probing, and seven bounded Kani verification harnesses (concrete
    live TCP/SSH transport backends — including wire transcript reconstruction of `H` — plug into
    `SshTransport` separately).
- **Pinned NIST OSCAL 1.2.3 released-schema conformance harness (`munio-policy`):**
  - Vendored the verbatim released NIST OSCAL `v1.2.3` Draft-07 JSON Schemas (`assessment-results`
    and `assessment-plan`) with pinned SHA-256 provenance metadata under
    `crates/munio-policy/tests/fixtures/`, and added `crates/munio-policy/tests/oscal_conformance.rs`
    with a zero-dependency fail-closed Draft-07 schema validator validating multi-status,
    single-check, and calendar-boundary OSCAL exports plus negative schema-rejection tests.
- **Separate metadata publisher identity and separation policy (`governance/identities.toml`,
  `xtask`):** Declared the dedicated `[apps.metadata_publisher]` identity with least-privilege
  scopes (`metadata:read`, `issues:write`, `pull_requests:read`, `contents:read`) and enforced
  identity separation in `cargo xtask policy-check` so the publisher cannot declare check/status
  permissions, set `required_check_context`, omit an `app_id` once provisioned, or share an
  integration ID with the gatekeeper or GitHub Actions.
- **Frozen wire-format known-answer test vectors (`munio-approver-verify`):**
  - Added independently derived canonical MCJ-1 JSON, big-endian `u32` length-prefixed binary
    preimage, and SHA-256 / SHA-512 known-answer test vectors in
    `crates/munio-approver-verify/tests/signed_format_vectors.rs` covering device attestation
    evidence, enrollment binding and governance authentication subjects, sorted approver-set
    snapshots, approval policies, authorization subjects, hardware activation preimages,
    signature contexts, approver attestations, target-scope digests, and execution-window digests.
- **Canonical tenant UUID byte codec (`munio-contracts`):** Added `TenantId::parse_bytes` and
  `TenantId::canonical_bytes` in `crates/munio-contracts/src/ids.rs` for direct 36-byte lowercase
  ASCII UUID (`8-4-4-4-12`) parsing and allocation-free formatting.
- **Trust-anchor codec subject separation and production-entry formal verification
  (`munio-trust-anchor`, `ci/gates.toml`):** Added cross-subject and cross-line rejection coverage
  across checkpoint, acknowledgement, empty/anchored fresh-head, and rollover codecs, added
  thirteen bounded Kani harnesses exercising production `split_strict_lf_lines`,
  `decode_components_for_suite`, `encode_rollover_subject` / `decode_rollover_subject`,
  `decode_log_entry_line`, `decode_rollover_line`, and their exact pre-/post-digest production
  frame stages without `#[cfg(kani)]` cryptographic bypasses (1 symbolic input-byte harness, 4
  symbolic parameter/case-selection harnesses over concrete payloads, and 8 fixed-input bounded
  safety/rejection fixtures), and documented the exact bounds and auxiliary-versus-production
  boundary in `docs/decisions/0006-quality-proofs.md`.
- **Composition-root verifier context (`munio-inventory`):** Added `InventoryVerifierContext`
  and `InventoryVerifierContextBuilder` so all ten cryptographic authentication and attestation
  verifier ports are wired once at trusted store construction with fail-closed defaults, stamping
  every minted witness with a process-unique context identity.
- **Support-profile release floor refresh (`munio-support-profiles`):** Registered current GA
  releases `ubuntu-26.04` (`SP-LNX-PKG-X64`/`SP-LNX-PKG-ARM64`), `windows-server-2025-vdi`
  (`SP-VDI-MS`), and `k8s-1.34` / `k8s-1.35` / `k8s-1.36` (`SP-K8S`) in
  `crates/munio-support-profiles/src/register.rs` and documented the registered release floors in
  `docs/decisions/0008-support-profiles.md`.
- **Descriptor-pinned Unix directory custody (`munio-store-local`, `munio-contracts`):**
  - Added canonical cross-domain directory marker constants in `munio-contracts::ids`
    (`MANAGEMENT_STORE_KIND_FILE`, `TRUST_ANCHOR_KIND_FILE`, `HIGH_WATER_KIND_FILE`).
  - Hardened `munio-store-local` on Unix targets with `rustix` (`fs`, `process`, `std`,
    `use-libc`; `default-features = false`) descriptor-relative child operations (`openat`,
    `mkdirat`, `statat`, `renameat`, `symlinkat`, `unlinkat`, `fstat`, `fsync`), owner/mode
    verification, parent-`dirfd` ancestor-chain marker isolation, and modularized
    `crates/munio-store-local/src/staging/` submodules (`mod.rs`, `custody.rs`, `lock.rs`,
    `tests.rs`) plus explicit portable Windows modules (`staging_portable.rs`,
    `receipt_journal/portable_state.rs`, `windows_probe.rs`).
- **Supply-chain & exception scope governance (`xtask`, `supply-chain/`, `governance/`):**
  - Added `cargo-vet` exact-version audits (`bitflags 2.13.2`, `errno 0.3.15`,
    `windows-link 0.2.1`) and governed time-bounded exemptions (`libc 0.2.191`,
    `linux-raw-sys 0.12.1`, `rustix 1.1.6`, `windows-sys 0.61.2`, tracked under
    `unix-dirfd-os-ffi-exemptions` with `review_by = 2027-03-07`).
  - Enforced `supply-chain/config.toml` / `supply-chain/audits.toml` / `supply-chain/imports.lock`
    reconciliation against `governance/exceptions.toml` and complete Windows local-store
    exception scope coverage in `cargo xtask policy-check`.

### Changed
- **Main-only CI caching, locked Cargo registry caching, and pinned Kani bundle provisioning
  (`.github/workflows/`, `ci/tools.lock.toml`, `ci/scripts/provision-cargo-tool.py`, `xtask`):**
  - Restricted all `actions/cache/save` steps in `.github/workflows/ci.yml` to `push` on
    `refs/heads/main`, bypassed cache restore on `schedule` runs (`if: github.event_name !=
    'schedule'` and `GITHUB_EVENT_NAME=schedule` cold enforcement), and added explicit
    `cache-mode: none` declarations on non-caching workflows (`pr-metadata.yml`, `scheduled.yml`)
    and non-caching jobs in `ci.yml` enforced by `cargo xtask policy-check`.
  - Added locked Cargo registry-index caching (`~/.cargo/registry/index`, keyed on runner OS,
    architecture, and `Cargo.lock` hash; crate archives are fetched rather than restored by this
    cache and verified against lockfile checksums) across primary Linux CI jobs and replaced
    `cargo install kani-verifier` with direct SHA-256-pinned Kani release archive extraction
    (`archive_sha256` and canonical `bundle_tree_sha256`), deterministic repo-reviewed `cargo-kani`
    and `kani` launcher proxies (`cargo_kani_sha256`, `kani_sha256`), lockfile-anchored cache
    verification with `cache-integrity-mismatch` step-summary reporting, and explicit
    post-authentication `rustup` installation of the pinned Kani setup toolchain
    (`nightly-2026-08-21-x86_64-unknown-linux-gnu`) with its pinned component set (`rustc-dev`,
    `rust-src`, `llvm-tools`, `rustfmt`) when absent or incomplete on the runner.
- **NIST OSCAL 1.2.3 export upgrade and calendar-boundary enforcement (`munio-policy`, `docs/decisions/0001-topology.md`):**
  - Upgraded `OSCAL_VERSION` from `"1.2.0"` to `"1.2.3"`, switched finding-to-observation linkage
    to the standard NIST OSCAL `1.2.3` `finding.related-observations` array
    (`[{"observation-uuid": ...}]`), and enforced the released NIST OSCAL `1.2.3`
    `DateTimeWithTimezoneDatatype` UTC calendar domain (`1970..=2999`, rejecting `19xx-02-29` and
    years `>= 3000` after RFC 3339 offset normalization) on `generated_at_rfc3339` and
    `collected_at_rfc3339` in `export_oscal_1_2_assessment_results`.
- **Bounded orphan reclamation, Apple `O_EXEC` ABI verification, and shared verified-dir quarantine core (`munio-store-local`):**
  - Enforced cumulative pass (`RECLAIM_MAX_PASSES = 64`) and visited-entry (`RECLAIM_MAX_VISITED_ENTRIES = 262_144`) budgets in `reclaim_orphan_entries_batched`, returning a non-fatal bounded `ReclaimOutcome { reclaimed, completed }` (with confirmed `(batch_size + 1)`-th orphan lookahead and durable directory sync whenever `reclaimed > 0`) so valid stores with large persistent directories open cleanly while deferring any remaining cleanup to subsequent opens.
  - Added an Apple-gated test independently cross-checking `APPLE_O_EXEC_FLAG` and ancestor-walk flags against `libc::O_EXEC` and `libc::O_SEARCH` (`libc 0.2.191`).
  - Consolidated torn-tail quarantine onto a single pinned-identity core (`quarantine_torn_tail_bytes_in_verified_dir_with_seq`) shared between production and collision tests and removed the test-only re-composition helpers.
- **OpenBao baseline refresh (`munio-secrets`):** Refreshed `OpenBaoProvider` and PKI module
  documentation (`crates/munio-secrets/src/provider.rs`, `crates/munio-secrets/src/pki.rs`) and
  qualification test fixtures (`crates/munio-secrets/src/lib.rs`) from OpenBao `2.2.0` to the
  current `2.7.x` (`2.7.4`) baseline while preserving caller-controlled fail-closed version
  pinning.
- **Custody-seal scanner external macro trust boundary (`xtask`, `ci/gates.toml`, `CONTRIBUTING.md`, `docs/decisions/0006-quality-proofs.md`):**
  Added explicit `[gates.custody_seal_gate].allowed_external_macro_providers` governance so
  `cargo xtask policy-check` traverses every direct and transitive external dependency reachable
  from workspace members under `--all-features`, distinguishes reviewed external macro providers
  from ordinary non-macro dependencies, fails closed on unreviewed external `proc-macro` targets,
  `#[macro_export]`, Macros 2.0 `macro`, `include!`, `${...}`, `$m!`, unsupported editions, or
  uninspected target kinds, and documented the exact inspected workspace boundary, reviewed
  external macro trust boundary, and uninspected channels in `CONTRIBUTING.md` and
  `docs/decisions/0006-quality-proofs.md`.
- **Trust-anchor subject and log-line codec refactoring (`munio-trust-anchor`):** Refactored
  production subject and line codecs in `crates/munio-trust-anchor/src/codec.rs` to route
  checkpoint/rollover encoding through exact-sized `SliceByteSink` and stack-buffered
  `AnchoredFloorRecord::checkpoint_digest`, use `TenantId::{parse_bytes, canonical_bytes}` for
  tenant UUID codecs, tighten `is_rollover_line` to header-plus-pipe matching, check framing and
  domain/suite validation before digest recomputation, and unify malformed hex rejection under the
  `invalid canonical hex` diagnostic from `decode_hex_vec_bytes`.
- **Breaking trait refinement (`munio-execution`):** Added `PermitReservationToken` (a
  representation-opaque monotonic fencing identity) and updated `ExecutionPermitLedger` so
  `reserve_step_permit_owned` and `reserve_destructive_effect` return a unique monotonic
  reservation token, `reserve_destructive_effect` takes explicit TTL bounds (`reserved_at_unix`,
  `expires_at_unix`), `commit_step_permit`, `commit_destructive_effect`, and
  `commit_step_permit_and_destructive_effect` verify reservation token equality and
  `expires_at_unix > now_unix`, and `release_step_permit_reservation` /
  `release_destructive_effect_reservation` conditionally release only matching reservations.
  Updated `ConsumedExecutionPermit::consume_for_step` to accept a live `DispatchContextProvider`,
  sampling fresh trusted time and re-validating horizon/safety bounds after authorization and
  quorum operations before committing reservations. `sweep_expired_reservations` now sweeps
  expired step-permit and destructive-effect reservations uniformly (`expires_at_unix <= now_unix`,
  without a `u64::MAX` permanent-reservation special case) and returns the total number of
  removed reservations. Also aligned `ExecutionRuntime::record_uncertain_destructive_start` with
  `start_destructive` entry guards (`!effect_guarded` and `finalized_receipt.is_some()`).
- **Composition-root verifier binding & authenticated mutation actors (`munio-inventory`):**
  - Updated `InMemoryInventoryStore` to verify witness context bindings fail-closed at every
    witness-bearing admission boundary (rejecting foreign-context witnesses with
    `InventoryError::UnauthenticatedIngest`) and removed `InMemoryInventoryStore::default()`.
  - Replaced unverified `PrincipalId` actor fields on `AssetObservationRequest` with
    `AuthenticatedRequester`, enforcing tenant-binding (`InventoryError::TenantMismatch`) and
    bound verifier-context checks across asset correlation, registration, lifecycle
    reconciliation, merge/split/quarantine adjudication, authority management, safety profiles,
    and assertion clearance.
  - Removed `evaluate_profile_safety` so callers must evaluate clinical/critical safety gates
    through `InventoryRepository::evaluate_asset_safety` (which enforces one-shot override
    consumption, retained veto precedence, and trusted clock checks), and extended
    override-approver separation to additional required `ActiveUse` and `PatientInCare` sources
    so an override approver cannot self-satisfy clinical safety sources for the override they
    approve.
- **Sharded bounded Kani CI verification & fail-closed harness discovery (`.github/workflows/ci.yml`,
  `ci/gates.toml`, `xtask`):**
  - Added `--shard <index>/<total>` to `cargo xtask verify-kani` with strict canonical grammar
    validation, non-empty shard enforcement, and deterministic modulo partitioning (`i % total ==
    index`) across all declared Kani harnesses.
  - Split CI Kani execution into an 8-shard parallel `kani-proofs-matrix` (`timeout-minutes: 120`)
    and a fail-closed `kani-proofs` (`Bounded Kani Formal Verification`) aggregate gate, declaring
    `setup_teardown_headroom_seconds = 1200` in `ci/gates.toml` and enforcing per-shard worst-case
    time budgets (`shard_harnesses * harness_timeout_seconds + setup_teardown_headroom_seconds <=
    timeout_minutes * 60`) plus complete `0..N` shard coverage in `cargo xtask policy-check`.
  - Hardened `xtask` Kani harness inventory discovery to track inline `mod` nesting and delimiter
    depth, reject duplicate harness identities or proofs inside non-module blocks, normalize
    leading `::` and `r#` identifiers across outer/inner attributes and `cfg_attr` (failing closed
    on `kani::proof_for_contract`, unknown/inner `kani::*`, bare `#[proof]`/`#[proof_for_contract]`,
    macro-metavariable attributes `#[$...]`, macro-forwarded `kani::proof` /
    `kani::proof_for_contract` tokens, and `use kani` / `extern crate kani` imports), enforce
    `crates/*/src/` as the sole governed harness root (rejecting Kani proofs or attributes under
    non-`src` crate paths such as `tests/`, `benches/`, `examples/`, or crate-root `.rs` files),
    strip comments and byte/char/string literals accurately, and fail closed on non-UTF-8 paths,
    symlinks, non-file/non-directory entries, non-`NotFound` metadata errors, `src/bin/` layouts,
    and `#[path]` / `#![path]` / `#[cfg_attr(..., path = ...)]` directives.
- **Reverse-dependency-scoped pull-request mutation planning (`xtask`):**
  - Updated `xtask/src/mutants.rs` and `xtask/src/quality.rs` to resolve offline workspace-only
    (`cargo metadata --format-version 1 --no-deps --offline --locked`) reverse-dependency closures
    for pull requests modifying non-`xtask` workspace Rust files (`src/**/*.rs`, `tests/**/*.rs`)
    and optional allowlisted inert files, executing `Scoped` (`8`-shard) mutation sweeps across
    every declared target in the transitive reverse-dependency closure while failing closed to the
    full 64-shard workspace sweep on manifest/build/fixture/CI/governance edits, metadata errors,
    `xtask` closure inclusion, zero-target packages, or closures exceeding 50% of workspace targets.
  - Enforced independent reverse-dependency closure, `xtask` exclusion, and threshold verification
    in `parse_and_verify_worker_plan` before shard workers execute any `Scoped` plan.
- **PostgreSQL RLS session-default posture enforcement (`munio-contracts`, `munio-tenancy`):**
  - Documented the connection-start and transaction-local reset contract for all `munio.*`
    application and resolver GUCs in `crates/munio-contracts/src/tenancy.rs`.
  - Extended `TenantRlsDdl::rls_posture_check_sql`, `ResolverRlsDdl::role_disjointness_check_sql`,
    and `ResolverRlsDdl::rls_posture_check_sql` to fail closed on any `munio.*` default in
    `pg_catalog.pg_db_role_setting` (role-specific, database-wide, all-roles, and
    `MEMBER`-reachable roles), executing-session `pg_catalog.current_setting('<guc>', true)`
    across all fifteen canonical `munio.*` GUCs (`ALTER SYSTEM`, `postgresql.conf`, startup
    options, and leaked session-scoped `SET munio.*` values when visible in the executing session
    despite `GUC_NO_SHOW_ALL`; cross-connection protection also relies on pool reset and
    transaction-local binding), or `pg_catalog.pg_settings`.
  - Extended `crates/munio-tenancy/tests/pg_rls_conformance.rs` with live `server_version_num`
    major-version verification, default-free fresh runtime session controls, transaction-local
    reset checks, and fail-closed configured-default negative cases across PostgreSQL 15–19.
- **Verified pinned CI Cargo tool binary caching (`.github/workflows/ci.yml`, `ci/tools.lock.toml`,
  `ci/scripts/provision-cargo-tool.py`, `xtask`, `CONTRIBUTING.md`):**
  - Added fail-closed, cross-OS verified caching for pinned CI Cargo tools (`cargo-nextest`,
    `cargo-deny`, `cargo-vet`, `cargo-llvm-cov`, and `cargo-mutants`) backed by Git-tracked
    release archive provenance (`url`, `archive_sha256`, `archive_member`, and `binary_sha256`) in
    `ci/tools.lock.toml`.
  - Split cache lifecycle into explicit commit-SHA-pinned `actions/cache/restore` and pre-build
    `actions/cache/save` steps bound to `install_format`, tool, version, Rust toolchain, runner,
    target, and `hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py')` (zero
    `restore-keys`), executing cache save strictly before any repository build, fetch, or test
    step.
  - Added `ci/scripts/provision-cargo-tool.py` enforcing Python `>= 3.11`, POSIX owner/mode and
    ancestor custody checks without `chmod(2)`, pre-execution `binary_sha256` verification against
    `ci/tools.lock.toml`, private `0o700` staged `--version` checks, HTTPS-only pinned archive
    fallback, and atomic `--bin-dir` installation.
  - Expanded commit-SHA pinning enforcement to all workflow files under `.github/workflows/`,
    added lockfile artifact provenance validation, LF-normalized SHA-256 verification of
    `ci/scripts/provision-cargo-tool.py`, and full `supply-chain` job contract validation in
    `cargo xtask policy-check`.
  - Documented `cargo fetch --locked` and `MUNIO_TEST_TMPDIR` safe-ancestry prerequisites in
    `CONTRIBUTING.md`.
- **PostgreSQL 15–19 RLS conformance matrix & policy binding (`.github/workflows/ci.yml`,
  `xtask`):** Extended `postgres-rls-conformance-matrix` to all five supported PostgreSQL major
  versions (`15.20`, `16.16`, `17.12`, `18.7`, and `19.0`) with refreshed immutable
  `mirror.gcr.io/library/postgres:<major>-alpine@sha256:...` digests and added fail-closed
  policy enforcement for both `postgres-rls-conformance-matrix` and `postgres-rls-conformance` in
  `xtask/src/policy/matrix.rs`.
- **Committed initiation policy required for break-glass rehydration (`munio-tenancy`):**
  Restricted `BreakGlassSession::restore` to module-private visibility and removed the weaker
  lower-bound-only `BreakGlassSession::restore_with_minimum_policy` entry point so
  `BreakGlassSession::restore_with_committed_policy` is the sole public persistence-rehydration
  constructor. Updated `BreakGlassRepository` documentation and in-memory test repositories to
  persist immutable initiation policies on insert and fail closed on missing or mismatched
  committed policies across both load and save paths.
- **Breaking trait addition (`munio-approver-verify`):** Added required method
  `ReplayStore::is_exact_pair_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError>` so
  execution permit reconciliation can distinguish an exact consumed
  `(tenant_id, ceremony_id, subject_digest)` triple from coincidental separate collisions on
  `ceremony_id` and `subject_digest`. Custom `ReplayStore` implementations must persist the
  consumed `(tenant_id, ceremony_id, subject_digest)` tuple alongside their independent ceremony
  and subject uniqueness indexes and return `Ok(true)` only when the exact triple was consumed.
- **Tenant offboarding evidence boundary (`munio-tenancy`):** Replaced the public-field
  `OffboardingGuards` struct with the hexagonal `OffboardingEvidenceVerifier` port,
  `OffboardingEvidenceStatus`, composition-root `OffboardingVerifierContext` and opaque
  `OffboardingVerifierContextId`, private-field single-use `VerifiedOffboardingWitness` (minted
  only through `OffboardingVerifierContext::verify_offboarding_evidence` and stamped with the
  context identity plus `(tenant_id, expected_revision, signed_evidence_digest)`), and
  `OffboardingCompletionAudit`. `Tenant::complete_offboarding` now consumes the witness by value
  and stamps the emitted `OffboardingCompletionAudit` with the same verifier-context identity.
  `Tenant::validate_persisted_transition` and `TenantRepository::update_tenant` require a matching
  offboarding audit receipt from the repository's configured `OffboardingVerifierContextId` for
  transitions into `TenantLifecycleState::Purged`, rejecting missing receipts, foreign verifier
  contexts, placeholder digests, and digest mismatches with distinct `OffboardingBlockReason`
  variants (`MissingCompletionAudit`, `UntrustedVerifierContext`, `PlaceholderEvidenceDigest`,
  `EvidenceDigestMismatch`, alongside `MissingSignedEvidenceBundle`, `ActiveLegalHold`, and
  `ActiveRetentionObligation`). Authenticity of clearance depends on the composition root wiring
  a trusted `OffboardingEvidenceVerifier` into the shared `OffboardingVerifierContext` bound to
  the repository.

### Removed
- Removed the obsolete OSCAL `1.2.0` `finding.links` / `related-observation-uuid` linkage
  workaround from `munio-policy` now that NIST OSCAL `1.2.3` fixes `finding.related-observations`.
- Removed the unused pre-release `TenantContextBinding` enum from `munio-contracts::ids`
  (`ContextGucStatement` in `munio-contracts::tenancy` is the sole transaction-local context
  binding contract).
- Removed the unowned, non-expiring `ExecutionPermitLedger::reserve_step_permit` method from
  `munio-execution` in favor of `reserve_step_permit_owned` with explicit executor ownership,
  TTL bounds, and `PermitReservationToken` fencing.
- **Pre-release infallible digest compatibility wrappers (`munio-crypto::digest`):** Removed the
  seven infallible compatibility wrappers (`sha256`, `sha384`, `sha512`, `sha256_domain`,
  `sha512_domain`, `digest_cas_object`, and `digest_plan_canonical`) that discarded update errors
  with an all-zero sentinel digest fallback on length-bound overflow, and migrated all workspace
  crates, `xtask`, doctests, and test suites to the explicit fallible `try_*` digest APIs
  (`try_sha256`, `try_sha384`, `try_sha512`, `try_sha256_domain`, `try_sha512_domain`,
  `try_digest_cas_object`, and `try_digest_plan_canonical`). Genuinely infallible FIPS 202
  SHA3-512 helpers (`sha3_512`, `sha3_512_into`, `Sha3_512Hasher`) remain unchanged.
- Removed the pre-release `WorkItemOrigin` enum and `WorkItem::origin` field from
  `munio-execution` (along with the `LegacyPlanAuthorizationEnvelope` verification branch), keeping
  `WorkItem` scoped strictly to the current execution delivery envelope.

### Fixed
- **Deterministic UTC date conversion mutation coverage (`xtask`):**
  Extracted `utc_date_from_unix_secs` from `current_utc_date` in `xtask/src/policy/mod.rs` and
  added fixed-timestamp boundary and intraday offset tests so mutating `/` to `%` is caught
  deterministically at every hour of the day instead of depending on runner wall-clock time.
- **Subprocess LLVM coverage isolation and byte-gate test determinism (`xtask`, `munio-store-local`, `munio-trust-anchor`):**
  Redirected `LLVM_PROFILE_FILE` into a test-scoped temporary directory for abruptly-killed
  self-re-exec test helpers in `xtask/src/hygiene/tests/git.rs` and
  `crates/munio-store-local/src/floor_store/tests.rs` so `SIGKILL` cannot leave truncated
  `.profraw` files inside `CARGO_LLVM_COV_TARGET_DIR`, and widened scheduling margins in
  `crates/munio-trust-anchor/src/authority/tests.rs`
  (`cold_load_byte_gate_bounds_concurrent_loads_and_standalone_apis`) to eliminate spurious
  queue-enqueue timeout flakes on loaded macOS runners.
- **Primary Linux governance job step enforcement & custody precondition contract (`xtask`):**
  Hardened `validate_primary_linux_executor_job` in `xtask/src/policy/matrix.rs` to require every
  declared primary Linux governance step (pinned toolchain verification, cached `cargo-nextest`
  provisioning, locked dependency fetch, formatting, clippy, Windows and Unix cross-target checks,
  `cargo nextest` under default and `umask 0002`, doc tests, rustdoc `-D warnings`, approver
  release feature provenance, and neutral-directory policy/hygiene enforcement) exactly once in
  exact order rather than merely allow-listing auxiliary steps, and enforced
  `[gates.custody_seal_gate].precondition = "locked-toolchain-and-offline-metadata-cache"` in
  `parse_custody_seal_gate_contract` (`xtask/src/policy/workflow.rs`).
- **Saturating secondary denial-frame write failure counters (`munio-host`):** Added saturating
  `secondary_denial_write_failures` tracking to `HostSecondaryFailureStats` for best-effort
  denial-frame transport write failures on concurrency-saturation and post-ACL refusal paths, and
  switched all `HostAdapterServer` secondary failure counters to saturating increments at
  `u64::MAX`.
- **Live lease renewal scope narrowing, read-only caller lease views, & constant-time channel-binding quota matching (`munio-secrets`):**
  Propagated `IssuedLease::renew(&self, ...)` / `IssuedLease::renew_with_policy(&self, ...)` scope
  narrowing across shared live lease authorization state so cloned `IssuedLease` handles and
  previously constructed `WorkloadCallerContext` instances immediately reject removed SPIFFE
  identities, secret purposes, or secret path prefixes; exposed a read-only `IssuedLeaseView<'_>`
  from `WorkloadCallerContext::lease()` (removing renewal/revocation capability from caller-context
  inspectors); made live lease getters (`current_auth_class`, `reauth_generation`,
  `trust_policy_generation`, `expires_at_secs`, `renewal_threshold_secs`) fail-closed `Result`
  accessors while preserving `Eq` reflexivity on poisoned state; and switched `munio-secrets`
  per-channel consumed-nonce quota counting to `ct_eq_slices`.
- **Bundle trust-boundary separation & structural re-export validation (`munio-bundle`):**
  - Separated unverified pre-pin archival TUF roots (`version < pinned.root.version`) from verified
    `trust_roots` into `unverified_pre_pin_roots` and preserved out-of-band authenticated
    `pinned_root` / `pinned_root_sha512` context on `StagedBundlePayload` and
    `CommittedBundleRecord`.
  - Hardened `reexport_committed_bundle` with explicit structural-integrity validation (pinned-root
    anchor digest and split-boundary checks, omitted-pin prior-root authorization and rotation
    thresholds, import-parity root signature ownership at or below the pin, root continuity,
    artifact class, content-addressed object digests, TUF commitment graph, detached signature
    bindings, and explicit missing-role threshold errors) with clear trust-boundary rustdoc
    distinguishing structural re-serialization from cryptographic authentication.
  - Enforced explicit envelope domain/suite/component-count/identity checks in
    `verify_exported_envelope_against_spec` and added pairwise non-root decoder-rejection and
    key-separation tests.
- **Deterministic temp-file collision retry tests (`munio-trust-anchor`, `munio-approver-app`):**
  Parameterized atomic staging sequence counters in `TrustedDirHandle::atomic_write_child` and
  `install_principal_file_no_replace`, and isolated test `TempDir` sequence generation from
  `STAGE_SEQ`, so parallel test execution cannot race past pre-created colliding temp files during
  `AlreadyExists` retry and mutation testing.
- **Atomic signing-epoch floor enforcement (`munio-trust-anchor`):** Updated
  `AnchorFirstCoordinator`, `VerifiedFreshnessAnchorClient`, and `AnchorVerifier` to always
  perform an atomic compare-and-ratchet call against the durable signing-epoch floor store on
  every admission—including equal-to-previously-read candidates—so concurrent floor advances
  between read and admission fail closed instead of admitting stale signatures, and documented the
  atomic compare-and-ratchet contract on `LocalFloorIntentStore::ratchet_min_signing_key_set_epoch`
  and `SigningEpochFloorStore::ratchet_min_signing_epoch`.
- **Early nil-tenant flag rejection (`munio-approver-app`):** Rejected the all-zero nil UUID in
  `--tenant` before accessing anchor directories across `anchor status`, `anchor inspect-log`,
  `anchor verify-log`, and `anchor reconcile-pending-highwater` via a shared flag parser,
  returning `UsageError` (`invalid_tenant`) consistently on both existing and missing anchor paths.
- Bound each host-IPC `executor_id` to its explicitly admitted OS peer identities in
  `munio-execution::HostIpcAclPolicy` (and each `adapter_host_id` to its admitted local server
  peers in `HostIpcServerAclPolicy`), removed the single-executor `expected_executor_id` field from
  `HostIpcAuthContext`, made `HostIpcLeaseBinding` fields private with accessors, and validated
  lease windows and trusted duration ceilings in `HostIpcLeaseBinding::new` and
  `HostIpcLeaseBinding::with_trusted_max_duration`.
- Added thirteen bounded Kani formal verification harnesses for `munio-trust-anchor::codec`
  canonical wire framing, extended the `--all-features` Unix cross-target checks for
  `aarch64-unknown-linux-gnu` and `x86_64-unknown-freebsd` to cover `munio-trust-anchor` and
  `munio-approver-app`, and added the release-feature provenance check for `munio-approver-app`
  in `.github/workflows/ci.yml`.
- Raised `DEFAULT_FULL_MUTANT_SHARDS` from `48` to `64` and `MAX_MUTANT_SHARDS` from `64` to
  `128` in `xtask/src/cli.rs`, increased `mutation-shards` `timeout-minutes` from `60` to `120`
  (bound by `MAX_PRIMARY_MUTATION_SHARD_TIMEOUT_MINUTES = 120` in `xtask/src/policy/matrix.rs`)
  and `kani-proofs` `timeout-minutes` from `45` to `60` in `.github/workflows/ci.yml`, raised
  `[gates.kani_proofs].harness_timeout_seconds` from `120` to `180` in `ci/gates.toml`, and
  switched `postgres-rls-conformance-matrix` image pulls to
  `mirror.gcr.io/library/postgres:{15,16,17}-alpine@sha256:...` (preserving the exact immutable
  OCI manifest digests) with a bounded 3-attempt `docker pull` retry so CI runners avoid
  full-workspace shard timeouts, noisy-runner Kani jitter, and anonymous Docker Hub pull rate
  limits without weakening any verification gate.
- Separated `xtask/src/hygiene/git.rs` added patch-line hygiene budgets into distinct per-file
  (`MAX_HYGIENE_FILE_BYTES`, 4 MiB) and cumulative (`MAX_HYGIENE_PATCH_ADDED_BYTES`, 32 MiB,
  beneath the 64 MiB `MAX_HYGIENE_AGGREGATE_BYTES` output cap) limits so multi-file pull requests
  do not trigger false `oversized-hygiene-input` failures while preserving bounded memory.
- Added current-tree Git merge-conflict marker rejection in `xtask/src/hygiene/git.rs` returning
  `git-conflict-marker: <repo-relative-path>:<1-based-line>` for column-zero `<<<<<<<`, `|||||||`,
  and `>>>>>>>` lines followed by end-of-line or a space across LF, CRLF (counted as a single line
  break), lone CR, and optional line-1 UTF-8 BOM, while allowing bare `=======` Markdown setext H1
  and RST section underlines. Explicit line-1 fixture opt-out comments
  (`# munio-hygiene: allow-conflict-markers-fixture` or
  `// munio-hygiene: allow-conflict-markers-fixture`, permitting optional line-1 BOM and
  surrounding whitespace) are restricted strictly to repository-root `xtask/tests/fixtures/**`.
  Historical commit blobs scanned via `git cat-file --batch` retain neutrality, binary, UTF-8, and
  control-character checks while skipping conflict-marker rejection to allow fix-forward cleanup.
- Added repository-root containment checks (`path-outside-repository-root`) in
  `xtask/src/hygiene/git.rs` rejecting root, prefix, or parent-directory traversal components in
  enumerated paths and regular files whose canonical paths escape the repository root.
- Raised `DEFAULT_MUTANTS_TIMEOUT_SECONDS` in `xtask/src/mutants.rs` from `120` to `300` seconds
  and `DEFAULT_FULL_MUTANT_SHARDS` in `xtask/src/cli.rs` from `24` to `48` so cold unmutated
  full-workspace mutation baselines and full-workspace mutation shards across expanding workspace
  crates complete reliably on standard 4-vCPU CI runners without relaxing any mutation target or
  zero-timeout gate.
- Contained `xtask/src/hygiene/git.rs` Git subprocess trees on Unix in dedicated process groups
  (`setpgid(0, 0)`, excluding descendants that call `setsid()`/`setpgid()`) with fallible
  `std::thread::Builder::spawn` detached bounded pipe I/O threads, exponential-backoff process
  polling (`15ms` to `250ms`), single-snapshot unreaped group-member probing that skips redundant
  post-exit group kills when no live members remain, an armed-until-reaped RAII child-teardown
  guard that preserves teardown diagnostics across every error path, and batched
  `git cat-file --batch` historical blob scanning (up to 512 unique OIDs per invocation).
- Disabled lazy object fetching and remote transports (`GIT_NO_LAZY_FETCH=1`,
  `GIT_ALLOW_PROTOCOL=""`) and enforced fallible platform-aware `GIT_CEILING_DIRECTORIES`
  validation before spawning Git (rejecting unrepresentable `:` on Unix or `;` on Windows instead
  of omitting the ceiling).
- Surfaced explicit `missing-git-object` (object-kind/OID-anchored diagnostics only),
  `git-repository-not-found`, and `unrepresentable-git-ceiling` errors across commit-range
  validation, merge-base resolution, historical blob reads, and commit-identity collection.
- Documented the quality-gate runner's per-process address-space (`ulimit -v`), Unix
  `setsid()`/`setpgid()`, and Windows direct-child containment boundaries (no Job Object on
  Windows/non-Unix targets; teardown kills and waits for only the direct child) in
  `docs/decisions/0006-quality-proofs.md`.
- **Patch admission ticket custody and window-registry bounds (`munio-patch`):**
  - Changed `CampaignRevision::admit_endpoint_execution` and
    `CampaignRevision::admit_endpoint_execution_in_ledger` to return an opaque, non-`Clone`
    `EndpointAdmissionTicket` bound to `(tenant_id, campaign_id, campaign_revision, content_digest,
    endpoint_id, campaign_epoch, idempotency_key, window_revision_id, window_registry_digest,
    window, issued_at_secs, not_before_secs, not_after_secs)` with explicit non-empty bounded
    `idempotency_key` validation and checked recovery-aware temporal validity bounds
    (`issued_at_secs <= not_before_secs <= not_after_secs < window.end_utc`).
  - Required `EndpointExecutionLedger::record_delivery` to take the verification timestamp
    `now_secs` and consume a matching, temporally valid ticket on every forward dispatch transition
    (`Queued`, `Dispatched`, `Applying`), while permitting exact same-state, same-epoch forward
    replays without a ticket to deduplicate after window closure and persisting
    `(admitted_window_revision_id, admitted_window_registry_digest)` on live execution records and
    terminal tombstones so optional tickets on post-dispatch, replay, or terminal records are
    verified fail-closed even after wave/ring promotion or ledger compaction.
  - Added explicit fail-closed capacity bounds on `MaintenanceWindowRegistry` (`windows`,
    `endpoint_scope_memberships` including per-ring endpoint scope cap in `CampaignRevision::new`,
    `scopes_per_endpoint`, `total_scope_memberships`, `pinned_timezone_digests`, and
    `window_revision_id_bytes`) enforced across digest computation, timezone resolution, campaign
    construction, and endpoint admission.
  - Removed the test-only `validate_health_signal_observations` helper and targeted health-signal
    validation tests directly at production `evaluate_active_ring_gate_from_ledger` kernel gate
    evaluation.

### Added
- Isolated freshness-anchor protocol crate (`munio-trust-anchor`, `#![forbid(unsafe_code)]`),
  firewalled approver host CLI (`munio-approver-app`, binary `munio-approve`), dedicated
  `munio-crypto::registry::SignatureDomain::FreshnessAnchor` (`munio/01/freshness-anchor`,
  expanding `SignatureDomain::ALL` from 24 to 25 elements), and workspace Cargo dependency firewall
  enforcement (`xtask/src/policy/dependency_firewalls.rs`):
  - Domain-separated freshness-anchor models (`AnchoredFloorRecord`, `SignedCheckpointEntry`,
    `SignedAnchorAck`, `SignedFreshHead`, `SignedRolloverMarker`, `HighWaterStoreId`,
    `CheckpointTrustBinding`, `CheckpointTrustPolicy`, and `KeySetEpochPolicy` in
    `munio-trust-anchor::model`, `munio-trust-anchor::codec`, `munio-trust-anchor::client`, and
    `munio-trust-anchor::error`) with fail-closed strict pipe-delimited canonical ASCII
    signing-subject and append-only log-frame codecs (exact signed field order binding
    `signing_key_set_epoch` into `munio-anchor-ack-v1`, `munio-anchor-head-empty-v1`,
    `munio-anchor-head-anchored-v1`, and `munio-anchor-rollover-v1` alongside `trust_root_id`,
    `role_id`, `key_set_epoch`/`latest_key_set_epoch`/`retired_head_key_set_epoch`, enforcing
    `signing_key_set_epoch >= key_set_epoch`, `latest_key_set_epoch`, and
    `retired_head_key_set_epoch`, with bounded line count and hex-length caps) and 13 bounded
    Kani harnesses verifying hex, canonical `u64`, `AnchorNonce`, strict LF log framing, ack
    round-trip, and decode-then-encode canonicality across checkpoint, ack, fresh-head, and
    rollover subjects.
  - Independent anchor authority (`munio-trust-anchor::authority`, `munio-trust-anchor::fs_guard`)
    requiring an explicit pluggable `TenantHighWaterStore` — shipping durable out-of-domain
    `FileTenantHighWaterStore` (`TrustedDirHandle`-confined with parent-directory rename/unlink
    revalidation, owner-only `0o700`/`0o600`, fsync'd atomic writes, isolated `.munio-highwater-kind`
    marker refusing overlap with anchor and management store directories, and 256-bit CSPRNG
    `HighWaterStoreId` pairing via `.munio-highwater-id` / `.munio-anchor-hwm-id` with explicit
    `create` vs `open_existing` and `reclaim_abandoned_high_water_reservations`) — authenticating
    co-signed logs before chain/replay verification, enforcing governance-key separation by both
    `key_id` and raw public-key bytes, surfacing rollback failures via
    `TrustAnchorError::RollbackFailed`, enforcing confined owner-only Unix filesystem custody
    (failing closed on non-Unix platforms), and mutual directory-marker exclusion with
    `munio-store-local` via shared marker constants in `munio-contracts` (with Apple `O_EXEC`
    search-only ancestor traversal, descriptor-relative `LocalStagingStore::read`, and pinned
    directory-descriptor enumeration across `munio-store-local::staging`, `floor_store`, and
    `receipt_journal`, plus `TenantLogSummary::{high_water_sequence, latest_beyond_high_water}`
    exposing read-only high-water verification boundaries).
  - Isolated anchor client (`munio-trust-anchor::client`) enforcing independent signed receipt and
    head-linked signed conflict, rejection, recovery, and finalization evidence against fresh
    authenticated heads (`MAX_REPLAY_ENTRIES_CEILING` bounding `with_max_replay_entries`),
    explicit `CheckpointTrustPolicy` and `KeySetEpochPolicy` configuration, independent
    fresh-signing key-set retirement via `AnchorCryptoPolicy::min_signing_key_set_epoch`
    (`with_min_signing_key_set_epoch`, verifying fresh acknowledgements, empty and anchored fresh
    heads, and compaction rollovers against `signing_key_set_epoch` while retaining historical
    `KeySetEpochPolicy` epochs for checkpoint chain replay), per-tenant persisted signing-epoch
    ratcheting in `AnchorFirstCoordinator` via `LocalFloorIntentStore`, live nonce generation
    (`OsRngNonceProvider`) with bounded nonce tracking and protocol-rejection
    `NonceQuotaExhausted` propagation, explicit floor-checkpoint monotonicity, pinned `AnchorId`
    enforcement across live restore admission, and distinguished missing vs. compacted restore
    replay evidence.
  - Firewalled approver binary (`munio-approver-app`, `munio-approve`) exposing only fully backed
    standalone commands (`help`, `version` — reporting security-relevant compiled-in features in
    both text `features=` and JSON `compiled_features` outputs, `anchor init`, `anchor status`, and
    `anchor inspect-log`, with `anchor status` and `anchor inspect-log` explicitly emitting
    `authenticated=false`, `governance_separation_enforced=<bool>`, and
    `verification_mode=structural_only` in text and JSON outputs), while
    exposing cryptographically authenticated `anchor verify-log` exclusively through the library
    verifier integration entry points (`run_os_with_verifier` and `run_os_with_context` with an
    attached `AnchorVerificationContext`, requiring exactly one mutually exclusive
    `--high-water <path>` durable rollback check via `FileTenantHighWaterStore` — emitting
    `high_water_sequence` and `latest_beyond_high_water` — or `--no-rollback-check`, reporting
    `governance_separation_enforced=<bool>` and prefix-free `verification_mode` values
    `authenticated_governed_rollback_checked`, `authenticated_governed_without_rollback_check`,
    `authenticated_bootstrap_rollback_checked`, or `authenticated_bootstrap_without_rollback_check`,
    reporting `rollback_unchecked` when `--no-rollback-check` is passed, with distinct
    `ApproverError::InvalidTrustConfig` / `invalid_trust_config` diagnostics and OS-native inline
    `--flag=value` support on Unix and Windows for leading-dash and non-UTF-8 path values), with strict principal separation,
    fail-closed non-empty excluded principals (unless explicitly opted in), interrupted
    principal-staging recovery distinguishing owned temp aliases from external hard links,
    domain-tagged bound anchor key and cryptographic policy pinning (`munio-approver-principal-v1`,
    pinning non-empty `bound_epoch_anchor_keys`, `governance_keys`, `governance_trust_root`,
    `checkpoint_policy`, `profile`, `suite`, `profile_epoch`, and `observed_assurance_label`,
    verified in
    `ApproverAnchorHost::open` before any directory creation/mutation), documented CLI exit codes,
    and structured MCJ-1 JSON error reporting.
  - Workspace Cargo metadata dependency firewalls (`xtask::policy::dependency_firewalls`) failing
    closed on incomplete resolve graphs, enforcing mutual isolation between `munio-trust-anchor`
    and all `munio-store-*` management stores, strict runtime external dependency allowlisting for
    `munio-approver-app`, and complete isolation between management surfaces and approver crates.
- Pure-Rust `#![no_std]` (with `alloc`) self-service entitlements, multi-session safety routing,
  authenticated read-only offline catalog caching, and 13-state portal request lifecycle crate
  (`munio-selfservice`, `#![forbid(unsafe_code)]`, zero external third-party crates):
  - Deterministic assignment targeting (`user`, `device`, `group`, `dynamic`, with `TargetScope`
    grouping) and intent precedence (`prohibited` dominance with fail-closed equal-precedence
    semantic conflict rejection), `requires_directory_auth` gating for AD/directory-scoped items,
    and portal catalog projection (`evaluate_item_entitlement`,
    `evaluate_self_service_entitlement`, `project_portal_catalog`).
  - No-local-admin execution routing (`validate_host_execution_combination`) routing `user`-context
    installs through an unprivileged user-context runner and `system`-context installs through
    constrained authenticated local IPC while forbidding user-targeted `system`-context mutations
    on multi-session hosts and non-persistent VDI pools.
  - Session-isolated, cryptographically authenticated read-only offline catalog cache
    (`SessionCacheStore`, `PendingCacheAdmission`, `VerifiedOfflineCatalogCache::from_authenticated_snapshot`,
    `SignedOfflineCatalogCacheEnvelope`) with bounded TTL, zero future capture-time skew
    (`captured_at_secs <= now_secs`), eager per-`(tenant, user, device)` running-maximum publisher
    generation anti-rollback floors (`CacheRollbackDetected`) consistent across purges and
    restarts, fail-closed default restart hydration (`SessionCacheStore::new()` / `Default`
    require `hydrate_floor_checkpoint` anchored to a `TrustedCheckpointAnchor` policy and signed by
    purpose-separated `CacheCheckpointAuthority` within `MAX_CHECKPOINT_AGE_SECS`), two-phase
    durable floor-commit admission (`prepare_put` -> control-plane checkpoint signing & atomic CAS
    persistence via `CheckpointAnchorStore` -> `persist_and_commit_put`, with explicit
    `abandon_pending_put` and `recover_pending_put` crash-recovery paths preventing unpersisted
    floor advances from replaying across restarts; ephemeral helpers `new_ephemeral_unhydrated` and
    `put_ephemeral` gated behind dev-only `test-support`, with `put_ephemeral` failing closed on
    restart-safe stores), bounded store-lifetime hydrated-tenant capacity (`MAX_HYDRATED_TENANTS`),
    bounded replay-horizon reclamation, domain-separated entry/cache digests, and session/tenant
    isolation that never permits offline installation starts.
  - 13-state `PortalRequest` lifecycle and bounded `PortalRequestRepository` (fresh-submission
    admission gating on `insert`, per-user/per-tenant/global retained-request caps, failure-isolated
    batch recovery `BatchRecoveryReport` for `expire_overdue` and `reconcile_abandoned_execution`
    with staged commit-invariant validation, and `ExecutionDispatchAuthority`-authorized terminal
    request pruning via `prune_terminal_before` retaining bounded per-tenant retired-ID tombstones
    to prevent post-prune replay) backed by `munio_kernel::quorum` and composite post-quantum
    signature verification (`munio-crypto`) across purpose-scoped `AuthorizedSelfServiceSigner`
    roles:
    - explicit distinction between cryptographically verified signed artifacts
      (`VerifiedApprovalAttestation`, `VerifiedDenialAttestation`, `VerifiedCompletionEvidence`,
      `ExecutionDispatchPermit`) and trusted-adapter-authenticated + roster-authorized callers
      (`TransportAuthenticator`, `AuthenticatedCaller::authenticate`, `RequestActionAuthority`,
      `ExecutionActionAuthority`);
    - reserved terminal transition slot preventing non-terminal churn from blocking terminal
      closure, bounded `Unknown -> RestartRequired` cycles (`MAX_RESTART_UNKNOWN_CYCLES`) requiring
      a consumed permit generation before `Unknown -> RestartRequired`, and in-place
      revoked-approval pruning audited via `ApprovalPruningEvent` in `canonical_digest`;
    - cryptographically verified independent tenant approver attestations
      (`VerifiedApprovalAttestation`) bound to `PortalRequest::immutable_binding_digest()` with
      self-approval and management-UI-click rejection, revoked-approval recovery
      (`prune_revoked_approvals`), and post-pruning replay protection (bounded
      `MAX_CONSUMED_APPROVAL_DIGESTS` tracking keyed on each attestation's canonical signed
      preimage digest `canonical_attestation_digest()` plus pruning-timestamp floor requiring fresh
      consent after re-enrollment without cross-approver `evidence_digest` collisions);
    - live entitlement re-verification at submission, approval, and execution start, plus live
      dispatch-permit issuer authorization re-check in `begin_install`;
    - opaque, short-lived (`<= 900s`), generation-bound, digest-pinned (`active_permit_digest`),
      revocable `ExecutionDispatchPermit` minted at `begin_download`, envelope/digest/TTL-verified
      over transport via `SignedDispatchPermitEnvelope` (`verify_from_transport`), and
      revocation/digest/single-use enforced against authoritative `PortalRequest` state in
      `verify_active_permit` and `begin_install`;
    - cryptographically verified `VerifiedCompletionEvidence` enforcing live
      `ExecutionCompletionReporter` enrolment re-verification against `authorized_signers` in
      `PortalRequest::complete` / `PortalRequestTxn::complete`, observation timestamps at or after
      the relevant `Installing` (and `RestartRequired`, when applicable) transitions, and
      post-restart verification when `requires_restart` is true or transitioning from
      `RestartRequired`;
    - transactional `PortalRequestRepository::update_request` (`PortalRequestTxn`) enforcing
      immutable `(tenant_id, request_id, user_id)` and monotonic commit invariants, plus
      approver-authenticated `list_pending_approvals` returning minimal `PendingApprovalSummary`
      projections;
    - diagnostic-checked compile-fail verification (`tests/privacy_compile_fail.rs`) proving
      private-field construction (`E0451`), field access (`E0616`), and whole-value replacement
      (`E0308`) are rejected across all opaque verified, boundary, and transaction types, with
      `("munio-selfservice", "compile-fail-fingerprint")` and `("munio-selfservice", "test-support")`
      registered in `DEV_ONLY_CRATE_FEATURES`.
- OS-neutral privileged local host-adapter contract, independent work-item re-verification
  boundary, and IPC server crate (`munio-host`, `#![forbid(unsafe_code)]`, zero external
  third-party dependencies) implementing closed-schema shell-free typed host command parsing and
  validation (`TypedHostCommand`, `HostCommandPolicy` with backend-scoped allowlist case
  sensitivity — byte-exact by default and for POSIX/Linux/macOS service, package, and policy
  backends, restricting ASCII case folding to explicitly configured Windows backends
  `ServiceManagerKind::WindowsScm`, `PackageManagerKind::{Winget, Msi}`, and
  `PolicyBackendKind::Registry` while keeping fail-closed ASCII case-insensitive protected
  denylists — plus fail-closed local `RebootPolicy` enforcing `allow_schedule_reboot` and
  `max_delay_secs` on `ScheduleReboot`, `HostFilePath` strict ASCII-only paths,
  `FileModeOctal` with `is_group_writable` / `is_world_writable` enforcement, `FileTargetPolicy`
  with managed roots, group-/world-writable exception roots, and fail-closed `allowed_owners` /
  `allowed_groups` allowlists, `ServiceTargetPolicy` and `PackageTargetPolicy` fail-closed target
  allowlists and protected-target exclusions, `PolicySettingPolicy`, `PolicySettingPrefix`, and
  `is_protected_policy_setting_key` covering Windows ControlSets/`WOW6432Node`/`HKU` subtrees,
  systemd unit-type suffixes and directive allowlists with scalar values, PAM service names, and
  dotted firewall/audit/PAM policy keys) across all seven `TypedHostAction` variants; independent
  `WorkItem` re-verification (`WorkItemStepReverifier`, `bind_verified_work_item`,
  `action_matches_plan_kind`) minting sealed `VerifiedHostStep` capability tokens before any
  `HostStepBackend::execute_step` dispatch; peer-ACL-first `HostAdapterServer` with bounded
  full-lifecycle concurrency, bounded saturation rejection writes
  (`MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS`), deterministic single-request connection
  closure, monotonic per-request deadlines, post-`StepDispatchIntended` cancellation and deadline
  re-checking before backend invocation, domain-separated SHA-512 policy `value_digest`
  (`munio:host:policy-value:mcj1:sha512:v1`) and refusal-evidence
  (`munio:host:refusal-evidence:mcj1:sha512:v1`) commitments, uniform non-oracle wire-error
  sanitization (`encode_wire_error_frame`, `decode_wire_error_frame`, `sanitize_wire_error`),
  protected local audit emission (`HostAuditSink`, bounded `InMemoryHostAuditSink` with
  `DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY` / `MAX_IN_MEMORY_AUDIT_SINK_CAPACITY`, fixed-window
  `PeerRejectionAuditPolicy` rate limiting with `PeerRejectionsCoalesced` summary emission,
  fail-closed pre-dispatch audit persistence via `HostError::AuditFailure` /
  `DETAIL_CODE_AUDIT_RECORD_FAILED`, preserving backend-reported evidence in
  `StepBackendOutputRejected` before `StepRefused` when output validation rejects a backend result,
  and recording correlated `StepRefused` audit events before bounded delivery on
  post-reverification dispatch deadline expiry without extending expired deadlines, and
  monotonic secondary-failure observability counters via `HostAdapterServer::secondary_failure_stats`
  / `HostSecondaryFailureStats` for secondary audit-sink and best-effort refusal response-write
  failures), caller-owned
  runtime cancellation (`HostAdapterServer::handle_connection_with_cancel`), wall-clock
  lease/authorization deadline clamping on cooperative backend execution contexts, explicit
  control-plane `host_step_commitment` producer-boundary documentation (populated outside the
  IO-free, hash-free `munio-kernel` before plan hashing and approver signing), expanded protected
  system/executable/persistence/credential/trust-store/user-home path exclusions and protected
  policy-setting key exclusions across Linux, macOS (`/private/*`, `/Library/*`, user home
  `Library/{Preferences,Scripts,Application Support/com.apple.TCC}`), and Windows (`Program Files*`,
  `ProgramData\{Microsoft,ssh}`, `Users\*\AppData`, `NTUSER.DAT*`, `UsrClass.dat*`, Startup,
  PowerShell profiles, `.ssh`/`.gnupg`/`.aws`/`.kube`) plus broad OS root exclusions, and backend
  outcome invariant enforcement; backed by twelve bounded Kani proof harnesses in `ci/gates.toml`
  (`kani_file_mode_octal_forbids_special_bits_and_roundtrips`,
  `kani_host_file_path_rejects_traversal_unc_and_control_bytes`,
  `kani_policy_prefix_boundary_and_protected_key_invariants`,
  `kani_windows_short_name_tilde_rejected`,
  `kani_windows_reserved_device_names_rejected`,
  `kani_windows_reserved_space_padded_stem_rejected`,
  `kani_policy_setting_key_rejects_traversal_and_bad_separators`,
  `kani_registry_policy_key_rejects_traversal_and_bad_separators`,
  `kani_postcondition_subject_rejects_traversal_and_bad_separators`,
  `kani_policy_setting_postcondition_subject_rejects_bad_separators`,
  `kani_wire_error_sanitization_collapses_auth_oracles`, and
  `kani_action_matches_plan_kind_partition`).
- Maintenance-window and promotion-gate formal kernel engines in `munio-kernel` plus the
  patch-management and staged-rollout domain crate (`munio-patch`, `#![forbid(unsafe_code)]`):
  - `munio-kernel::window`: pinned IANA timezone transition rules, DST spring-forward gap skipping
    and fall-back fold earlier-offset selection, overflow-checked execution-fit bounds
    (`start + max_duration + safe_stop_margin <= window_end`), and same-scope/same-policy union
    versus distinct-scope/distinct-policy intersection overlap evaluation with Kani proofs.
  - `munio-kernel::gate`: exact integer cross-multiplied rational threshold comparisons with
    vacuous zero-success/100%-failure threshold rejection, denominator preservation for
    offline/pending/reboot-pending/recovered/unknown endpoints, named required health-signal
    completeness with bounded uniqueness validation (`MAX_HEALTH_SIGNALS`), fail-closed `Fail`
    preservation across stale observations, strict post-soak-start health-signal freshness gating
    at soak completion, early-sample failure-rate circuit breaking, cohort/content-bound soak timers
    with bounded soak duration, positive-duration / non-empty-predicate `advance_soak` guards,
    reversed soak-clock rejection (`GateError::InvalidSoakClock`), and maximum evaluation-gap
    staleness guards, backed by bounded Kani proofs covering `evaluate_promotion_gate` directly.
  - `munio-patch::catalog` (`snapshot`, `waiver`, `channel`, `decision`, `eligibility`, `bundle`):
    - Signature-first immutable catalog snapshots (`VerifiedCatalogSnapshot`) with per-record
      `SignerPurpose` allowlisting, bounded snapshot TTL (`<= 30` days), domain-separated streaming
      digests over up to `MAX_CATALOG_ARTIFACTS` artifacts, and pre-encoding field validation.
    - Encapsulated `ReleaseChannel` pointers with monotonic catalog sequence anchoring,
      equal-sequence digest equivocation detection across channel ancestry, proactive revocation
      capacity warnings (`check_revocation_capacity_warnings`), fail-closed emergency channel
      quarantine on revocation overflow (`emergency_cascade_artifact_revocation`,
      `emergency_cascade_content_digest_revocation`), and monotonic revocation-epoch rotation
      (`rotate_channel_revocation_epoch`) that clears only the rotated channel while preserving
      descendant-channel revocations and quarantines.
    - Minimum release-age gating with per-artifact isolated invalid-waiver handling and
      cryptographically verified dual-approver emergency waivers (`VerifiedEmergencyAgeWaiver`),
      tenant-scoped version exclusions/blocklists/pins (`VersionControlRule`), and owner-signed
      expiring decisions-not-to-patch (`VerifiedDecisionNotToPatch`).
    - Separated applicability versus installability evaluation (`evaluate_patch_eligibility`) with
      canonical OS-family validation, bounded iterative `O(V + E)` dependency closure and flat
      `DependencyBlockKind` root-cause reporting, tenant/scope-bound SLA tracking
      (`evaluate_sla_status_for_snapshot`), and target-channel-bound air-gapped offline bundle
      import (`import_offline_catalog_bundle`, `promote_imported_offline_catalog`,
      `evaluate_imported_offline_catalog_eligibility`).
  - `munio-patch::recovery` (`crates/munio-patch/src/recovery.rs`): four-class explicit recovery
    taxonomy (`RecoveryClass::{TestedReversal, Compensation, Restore, Irreversible}`) paired with
    orthogonal mechanism guarantees (`MechanismGuarantee::{AtomicImage, PackageBestEffort,
    UninstallWindowed, AvailabilityOnly, None}`), cryptographically verified TTL-bounded
    reversal-fixture witnesses (`VerifiedReversalFixture`), bounded witness metadata validation,
    mandatory plan-level `uninstall_window_expires_at_secs` with exclusive expiry enforcement
    (`now_secs >= uninstall_window_expires_at_secs`) for `MechanismGuarantee::UninstallWindowed`
    across all recovery classes, and refusal of silent reclassification.
  - `munio-patch::campaign` (`admission`, `pause`, `revision`, `archive`, `ledger`, `evidence`):
    - Multi-ring and sequential multi-wave campaigns (`CampaignRevision`) with canonical ASCII
      campaign IDs, disjoint pinned endpoint cohorts, value-copied ring templates, digest-pinned
      window registries with half-open `[start, end)` admission, bounded clock-skew backdating
      (`<= 300s`), workload/power/reboot-deadline guards, and mandatory intrusive clinical/OT
      device-safety evaluation.
    - Structurally validated, bounded-history anti-reuse pause/halt challenge nonces paired with
      monotonic epoch advancement, endpoint-bound exact-epoch disconnected pause-receipt
      verification (`VerifiedPauseReceipt`), and fail-closed circuit-breaker halt on epoch
      exhaustion.
    - Bounded campaign-authoritative endpoint execution deduplication (`EndpointExecutionLedger`)
      with O(1) capacity/reservation accounting, fair-share global and per-tenant authority,
      retired-campaign, and reclaimed-watermark quotas, active cross-revision retirement guards,
      and durable completion tracking across terminal eviction.
    - Monotonic durable retired-floor anchor offloading (`DurableRetiredFloorAnchor`) with
      explicit anchor identity binding, hash-chained checkpoint continuity
      (`compute_floor_anchor_state_digest`, `compute_floor_anchor_history_digest`), verified
      cross-anchor migration (`migrate_durable_floor_anchor`), restart-persistent
      `RetiredMarkersSnapshot` export/restore continuity checks, and an opt-in
      `test-support`-gated `InMemoryDurableRetiredFloorAnchor` test fixture.
    - Cryptographically verified Evidence `0.2` compliance plus OCSF `1.10.0` class `2003`
      projection (`emit_patch_compliance_evidence`, `emit_patch_compliance_evidence_from_ledger`),
      paired with six dedicated `munio-crypto::registry::SignatureDomain` variants
      (`PatchCatalogSnapshot`, `PatchOfflineBundle`, `PatchDecisionNotToPatch`,
      `PatchEmergencyAgeWaiver`, `PatchPauseReceipt`, and `PatchReversalFixture`, expanding
      `SignatureDomain::ALL` from 18 to 24).
  - `xtask/src/policy/mod.rs`: registered `("munio-tenancy", "compile-fail-fingerprint")` (used by
    `munio-tenancy` compile-fail `[dev-dependencies]`) and `("munio-patch", "test-support")` (used
    by `munio-patch` integration-test `[dev-dependencies]`) in `DEV_ONLY_CRATE_FEATURES` so
    dev-only test helpers stay locked out of production feature builds.
- Pure `#![no_std]` GPO-class policy scope inheritance and merge algebra (`munio-kernel::merge`)
  backed by fourteen bounded Kani proof harnesses in `ci/gates.toml`
  (`kani_merge_deny_overrides`,
  `kani_merge_deny_overrides_same_depth_and_non_enforced_monotonicity`,
  `kani_merge_device_restriction_dominance`,
  `kani_merge_first_root_exclusive`, `kani_merge_intersection`,
  `kani_merge_intersection_core`, `kani_merge_most_restrictive`,
  `kani_merge_most_restrictive_three_active`, `kani_merge_ordered_last_writer`,
  `kani_merge_ordered_last_writer_three_contributions`, `kani_merge_union`,
  `kani_merge_union_cap`, `kani_merge_union_core`, and
  `kani_partial_order_constructor_biconditional_three_elements`)
  verifying bounded permutation invariance, `block_inheritance` bypass for `enforced`
  contributions across every operator, and operator-specific enforced override filtering
  (shallowest-enforced-depth authority for `ordered-last-writer`, `union`, and
  `first-root-exclusive`, vs allowing deeper `enforced` tightening for restrictive operators
  `deny-overrides`, `intersection`, and validated 3-element partial-order `most-restrictive`),
  same-depth enforced-vs-non-enforced peer dominance and fixed-enforced-set added non-enforced
  `Deny` monotonicity, fail-closed enforced and incomparable conflict rejection, bounded
  sorted-set intersection/union two-slice helpers and cap enforcement, and device-over-user
  security restriction dominance (supplemented by exhaustive randomized differential tests).
- Cross-OS GPO-class desired-state policy compiler, three-way prune, and compliance governance
  crate (`munio-policy`, `#![forbid(unsafe_code)]`) implementing typed `munio.policy/0.1` revision
  documents with MCJ-1 canonicalization, domain-separated SHA-256 digests, full
  `ResourceSchemaPin` binding verification (including `extract_action_resource_schema_pin` across
  apply and revert actions), executable-expression rejection, Unicode non-canonical text rejection
  (including Kirat Rai combining signs), and bounded Kleene three-valued target predicate
  evaluation; single-tenant acyclic scope hierarchy resolution (`ScopeTree::canonical_digest`,
  `canonical_assignment_set_digest`) enforcing monotonic container-kind rank ordering (`Tenant ->
  Organization -> Site -> Department -> Unit` with `Device`/`User` leaves) and tracking
  unknown-predicate assignments; deterministic compiler front-end enforcing OS mechanism ownership
  and coexistence, per-revision `PolicyLifecycleMode` risk-rank ceiling clamping
  (`PolicyLifecycleMode::within_ceiling`), cryptographically verified, topology- and
  assignment-bound (`scope_tree_digest`, `approved_assignments_digest`), lifetime-bounded
  (`<= 7` days from `issued_at_unix`), and use-time revocation-checked
  (`AutoCorrectAuthorizationRevocationChecker`) `VerifiedAutoCorrectAuthorization` (requiring
  explicit signed consent to skip unknown restrictive predicates under `AutoCorrect` and recording
  `scope_tree_digest`, `approved_assignments_digest`, and `compile_time_unix` in plan metadata),
  default fail-closed unknown predicate gating (`UnknownPredicatePolicy::FailClosedRestrictive`,
  rejecting unknown-predicate enforced assignments regardless of merge operator), bounded
  distinct-revision validation and O(log N) assignment lookup, authenticated ledger-backed
  unassignment (`VerifiedOwnershipLedger`, binding `unassign_behavior`) and inheritance-blocked
  setting provenance, and `CompiledPlan` emission; fail-closed three-way prune over signer-bound
  complete desired scope `D` (carrying signed `retained_persist_objects`), cryptographically
  verified ownership ledger `L` (`VerifiedOwnershipLedger`, carrying signed `unassign_behavior`)
  with non-clonable, pinned `DurableFreshnessAuthority`-backed anchor stores
  (`InMemoryDesiredScopeAnchorStore`, `InMemoryLedgerAnchorStore`), sealed verified CAS
  advancement tokens (`VerifiedDesiredAnchorAdvance`, `VerifiedLedgerAnchorAdvance`) enforcing
  consecutive `+1` epoch CAS and predecessor-ancestor attestation (forbidding raw unverified anchor
  writes, same-revision content mutation, and epoch skipping), cross-policy lineage conflict
  detection (`PruneAction::PolicyLineageConflict`), persistent residue retention
  (`PruneAction::RetainPersistentResidue`), observed state `O` with unmanaged preexisting conflict
  classification (`PruneAction::UnmanagedPreexistingConflict`), leading-hyphen object-ID rejection,
  bounded-sample O(N * depth) `ProtectedDescendantConflict` propagation, CAS apply validation
  minting single-use `PruneApplyToken` capabilities executed through `FencedPruneExecutor` with
  pre-delete live desired/ledger re-fencing (`PruneApplyToken::execute_fenced_delete`), and atomic
  batch `record_verified_deletions` re-verifying live desired-scope anchors over cryptographically
  verified, plan- and token-bound `VerifiedDeletionReceipt` tombstones; the fourteen-pack
  compliance catalog with bounded-lifetime distribution-rights admission,
  `DistributionRightsRevocationChecker` withdrawal enforcement on admission and across every
  downstream claim/projection/export (including crosswalk target packs), ID-only third-party prose
  enforcement, strict ASCII/Latin-1 allowlisted claim-qualifier sanitization, cryptographically
  authenticated retention provenance (`RetentionProvenanceSnapshot`,
  `RetentionProvenanceVerifier`, `VerifiedRetentionProvenance`) with signed monotonic `generation`
  and live `RetentionProvenanceCurrentnessAuthority` / `InMemoryRetentionProvenanceAuthority`
  supersession fencing, cryptographically verified complete legal-hold snapshot arbitration
  (`LegalHoldSnapshotVerifier`, `VerifiedLegalHoldSnapshot`) with signed monotonic `generation`,
  live `LegalHoldCurrentnessAuthority` verification, 900-second erasure hold-age cap, and sealed
  `ErasureExecutionFence` capping validity to the minimum of legal-hold freshness, legal-hold
  expiry, and retention-provenance expiry while re-verifying live legal-hold and retention
  authorities against concurrent publication, Evidence `0.2` projections with
  distinct domain-separated SHA-256 tags across check content, export content, and OSCAL documents
  plus nanosecond-normalized canonical UTC RFC 3339 timestamps, and deterministic NIST OSCAL
  `1.2.3` `assessment-results` export using content-bound deterministic v5-shaped SHA-256-derived
  UUIDs (distinct from RFC 9562/4122 SHA-1 UUIDv5); plus the reference `munio-crypto` verifier
  adapter (`munio_policy::crypto_adapter::PolicyCryptoVerifier`) wiring all seven caller-supplied
  verifier ports onto canonical digest recomputation and policy-bound co-signature verification
  with dedicated per-role `SignatureDomain` separation (`PolicyAutoCorrectAuthorization`,
  `PolicyOwnershipLedger`, `PolicyDesiredScope`, `PolicyDeletionConfirmation`,
  `PolicyDistributionRights`, `PolicyLegalHoldSnapshot`, and `PolicyRetentionProvenance`,
  expanding `SignatureDomain::ALL` from 11 to 18), full standard-size detached envelope framing
  (including `cnsa2-mldsa87-slh256s-01`), and explicit per-authority grants.
- `munio-crypto::registry::SignatureDomain::ExecutionException`,
  `SignatureDomain::HostIpcAuthorization`, and
  `SignatureDomain::IndependentVerifierAuthorization` (workspace-internal breaking update):
  dedicated `execution-exception` (`munio/01/execution-exception`; governance/evidence class),
  `host-ipc-authorization` (`munio/01/host-ipc-authorization`; non-long-lived-governance,
  non-CNSA-hash-hedged), and `independent-verifier-authorization`
  (`munio/01/independent-verifier-authorization`; long-lived governance class) signing domains
  separating time-bounded execution transport/legacy-mechanism exceptions, ephemeral local
  privileged host-adapter execution authorizations, and out-of-band independent verifier
  authorizations from delivery and trust-root governance domains, expanding `SignatureDomain::ALL`
  from 8 to 11 elements.
- Pure `#![no_std]` (`#![forbid(unsafe_code)]`) execution lease and lifecycle kernel modules in
  `munio-kernel` plus the `#![no_std]` (`alloc`, `#![forbid(unsafe_code)]`) execution bounded
  context crate (`munio-execution`):
  - `munio-kernel::lease`: half-open lease window validity, conservative symmetric
    clock-uncertainty and offline-budget horizon checks, canonical decimal-string `u64` epoch
    parsing without wraparound, and monotonic campaign-epoch / recovery-generation renewal backed
    by Kani proofs.
  - `munio-kernel::exec_state`: closed 16-state execution lifecycle machine (`draft` through
    `succeeded`, `failed`, `canceled`, `expired`, `blocked`, `unknown`, `safety-unknown`) with
    private state fields, prerequisite authorization/lease/start progress tracking, and validated
    rehydration (`ExecutionMachineState::rehydrate`), guaranteeing authorization and active-lease
    prerequisites before execution start, fresh lease issuance after expiry, explicit safety-gate
    recovery (`ExecutionEvent::SafetyCleared`), pre-start vs. post-start connection-loss
    semantics, postcondition verification before `succeeded`, and non-reexecution of started,
    uncertain, or completed destructive or high-impact steps across retries until explicit durable
    reconciliation (`ExecutionEvent::ReconcileToNotApplied`), backed by Kani proofs.
  - `munio-execution`: tenant-scoped `AgentRegistration` (requiring authenticated
    `SignatureDomain::HandshakeAuthentication` hello proofs bound to enrolled public key-set
    digests and freshness nonces before counter/epoch checks or quarantine), `ConnectorProfile`
    (enforcing strict transport/crypto-floor pairing and rejecting free-string `exception_ref`),
    `<= 30`-day `AgentlessTransportException` (with canonical authorized target-set membership
    checks for observe-only scopes) and `LegacyMechanismException` (`LIM-WINRM-LEGACY-MECH`
    fail-closed for NTLM/CredSSP) authenticated via opaque hardware-quorum witnesses
    (`VerifiedAgentlessTransportException`, `VerifiedLegacyMechanismException` in
    `SignatureDomain::ExecutionException`), `ExecutionLease`, `ExecutionRuntime` (reboot
    checkpoints, immutable receipts, separated `RecoveryRecord`, rejection of uncheckpointed
    reboot events in `apply`, and ledger-bound history-verified `ExecutionRuntimeSnapshot` /
    `ExecutionRuntime::rehydrate` cross-checking durable operation authorizations and
    reconciliation witness records), `verify_work_item` (rejecting archival
    `plan_authorization_envelope`, enforcing clear/sealed `oneOf` mutex with mandatory decrypted
    plan inspection and verified sealed-envelope reference binding, projecting and verifying exact
    approved plan actions and target bindings, retaining signed authorization and execution-window
    bounds, independently deriving minimum impact class via `ActionImpactClassifier`, binding
    an explicit delivery-binding subject type tag and tenant/operation/step/target/plan/lease/
    capabilities/sealed-refs into the canonical `SignatureDomain::Delivery` co-signature subject,
    enforcing local executor identity, lease/horizon, safety gates, capabilities, and independent
    tenant hardware quorum), single-use `ConsumedExecutionPermit` bound to verified plan actions,
    targets, derived step kinds, and signed bounds with durable lease-independent destructive-effect
    guards and reconciliation tracking (`ExecutionPermitLedger`, reference implementation
    `InMemoryExecutionPermitLedger`), centralized pre-acquire and live post-acquire / pre-execution agentless transport floor, credential, safety, and horizon
    revalidation via `DispatchContextProvider` (`LIM-WINRM-PQ`, `LIM-SSH-PQ`,
    `LIM-AUTH-AGENTLESS`) with unconditional session release, `ConnectorRegistry` backed by
    `munio-support-profiles`, and the 1 MiB length-prefixed canonical MCJ-1 `host_ipc` codec,
    adapter-side peer-ACL + single-use cryptographic execution authorization and replay gate
    (`authorize_and_decode_request`), and server-authenticated client with full response
    correlation (`request_id`, `tenant_id`, `operation_id`, `step_id`, `plan_digest`, `action`).
- Provider-agnostic secrets custody, storage key wrapping, and short-lived transport PKI crate
  (`munio-secrets`, `#![forbid(unsafe_code)]`):
  - `munio-secrets::reference`: metadata-only canonical `SecretRef` identifiers
    (`secretref://<provider>/<tenant>/<purpose>/<path>[?v=<n>]`), four-domain custody isolation
    (`SealAdministration`, `WorkloadAuthentication`, `TransportPkiAndStorage`, `TenantApproval`),
    redacted best-effort safe-Rust scrub-on-drop `SecretMaterial`, and defense-in-depth non-secret
    surface leak rejection.
  - `munio-secrets::health`: explicit six-state custody health reporting (`Sealed`, `Unsealed`,
    `Degraded`, `RenewalAtRisk`, `Expired`, `RecoveryRequired`), acyclic auto-unseal graph
    validation, and backup-restore verification gates.
  - `munio-secrets::auth`: `Send + Sync` authoritative wrap store and workload verifier with
    tenant-bound response-wrapped token verification and single-use redemption, reserved per-tenant
    capacity headroom across wrap-store, SecretID, PoP-nonce, and OIDC `jti` replay tables under
    aggregate pressure, constrained non-wildcard CIDR-bound AppRole bootstrap, strict runtime
    SPIFFE/OIDC workload auth with stateless HMAC-authenticated SPIFFE PoP challenges,
    TLS-transport `observed_channel_binding` enforcement, pre-signature leaf-window and pinned-root
    CA checks, strict non-critical X.509 constraint-extension rejection, per-issuer OIDC `jti`
    partitioning, explicit key-algorithm pinning, verifier-bound live monotonic trust-policy
    generation tracking, time-bounded non-`Clone` bootstrap issuer capabilities, and
    `VerifiedWorkloadAuth` witness-gated bounded leases.
  - `munio-secrets::storage`: entropy-driven per-object DEK wrapping over `AeadCipher` with
    per-wrap `HKDF-SHA-512` KEK subkeys and nonce derivation, heap-resident `Box<SecretBytes<32>>`
    KEK ring storage, clock-enforced `auto_rotate_period_secs` activation timestamps and
    rotation-due gating, KEK rotation, revision-checked ciphertext-preserving DEK rewrap and
    monotonic revision-advancing wrapping/re-encryption (`reencrypt_object` for unprotected
    payloads and policy-revalidated `reencrypt_protected_envelope` for protected envelopes),
    anchored anti-rollback restore (`RestoredKekAnchor`) binding active activation timestamps,
    version floors, destroyed-version monotonicity, tighten-only `ClockJumpPolicy`, and KEK
    fingerprints, cryptographically signed tenant-authorized `set_min_decryption_version`
    (`MinDecryptionFloorApproval`) and irreversible key destruction with domain-separated
    governance authority registration (`SignatureDomain::CustodyAuthorityRegistration`),
    convergent-encryption/export bans, and governance-registered `munio-custody`
    `VerifiedProtectedEnvelope` defense-in-depth wrapping.
  - `munio-secrets::pki`: strict pure-Rust ASN.1 DER PKCS#10 CSR proof-of-possession verification
    with pre-signature EKU, required `digitalSignature` KeyUsage, X.509 Name control-character
    rejection, and single-URI SAN policy enforcement, strict 64-character PEM wrapping, RFC 5280
    pre-1970 `UTCTime` parsing, issued X.509 v3 SPIFFE X.509-SVID leaf and full CA-chain
    cryptographic verification (enforcing single-CA chain confinement under
    `PinnedCaTrustAnchor::IssuingCaCertSha256` and full root-anchored chains under
    `PinnedCaTrustAnchor::RootCaCertSha256`), and bounded session revalidation.
  - `munio-secrets::provider`: transport-agnostic native OpenBao 2.2.0 `OpenBaoProvider` (enforcing
    configured `PinnedTransportEndpoint` consistency against the injected `OpenBaoTransport` on
    every call alongside advisory `/v1/sys/health` misconfiguration checks while delegating live
    TLS 1.3 handshake termination and peer SPKI verification to separately qualified concrete
    `OpenBaoTransport` implementations, bounded 4 MiB raw-byte streaming KV v2 secret extraction
    without unscrubbed JSON trees or skipped-string allocations, and native PKI `sign/<role>`
    issuance), separately qualified `VaultCompatProvider`, and strictly offline
    `OfflineLocalProvider` adapters.
- Custody, framing, and workspace compatibility updates supporting `munio-secrets`:
  - `munio-contracts::envelope_frame`: added length-prefixed framing reader `read_lp_at` alongside
    `write_lp` / `MAX_LP_LEN`.
  - `munio-crypto::registry` (workspace-internal breaking update): expanded `SignatureDomain`
    (exhaustive enum) with `CustodyAttestation` and `CustodyAuthorityRegistration`, expanding
    `SignatureDomain::ALL` from 6 to 8 elements; downstream exhaustive matches must handle the new
    custody-attestation and authority-registration domains.
  - `munio-custody::mne` (workspace-internal breaking update): added required
    `AeadCipher::suite_id(&self) -> &str` so every AEAD adapter explicitly declares its wire suite;
    added `EncryptedEnvelope::encode_canonical_bytes`, `decode_canonical_bytes`, and
    `validate_chunk_structure`, and enforced bounded KEM/chunk counts plus chunk-structure
    validation consistently across `canonical_digest`, `encode_canonical_bytes`, and
    `decode_canonical_bytes`.
  - `munio-custody::protection`: added governance-registered custody-authority attestation APIs
    (`CustodyAuthorityRole`, `CustodyAttestationAuthority`, `VerifiedProtectedEnvelope`,
    `verify_custody_attested_protected_envelope`, `encode_protected_envelope_header`,
    `encode_protected_envelope_attestation_subject`,
    `encode_custody_authority_registration_subject`,
    `MAX_PROTECTED_ENVELOPE_ATTESTATION_TTL_SECS`, and
    `MAX_CUSTODY_AUTHORITY_REGISTRATION_TTL_SECS`) binding tenant-scoped protected envelopes to a
    pinned governance trust root and monotonic revocation epoch floor.
  - `munio-custody::secret`: added `SecretBytes::try_from_filled`,
    `SecretBytes::try_boxed_from_filled`, `SecretCapacityExceeded`,
    `SecretVec::with_exact_capacity`, `SecretVec::capacity`, `SecretVec::try_extend_from_slice`,
    and `SecretVec::try_append_with`; added opt-in test-only `scrub-observer` feature
    (`reset_scrub_observer`, `scrub_observer_stats`) guarded by a release `compile_error!` and
    `cargo xtask policy-check` confinement to `[dev-dependencies]`.
- Multi-tenant domain contracts (`munio-contracts::tenancy`) and IO-free tenancy bounded context
  crate (`munio-tenancy`, `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, depending on
  `munio-contracts` and `munio-kernel`) providing canonical lowercase hyphenated tenant UUID text
  validation (version and variant bits not enforced; `TenantId`, `TenantIdError`), fixed
  parameterized transaction-local PostgreSQL context GUC statements (`ContextGucStatement::ALL`
  across all eight `munio.*` session settings `munio.tenant_id`, `munio.principal_id`,
  `munio.principal_issuer`, `munio.principal_subject`, `munio.delegation_id`,
  `munio.policy_revision`, `munio.request_id`, and `munio.recovery_generation`) and restrictive RLS
  predicate (`RLS_RESTRICTIVE_TENANT_PREDICATE`), schema-qualified double-quoted tenant RLS DDL
  (`TenantRlsDdl`), and self-contained pre-resolution read-only resolver RLS DDL with mode-scoped
  tenant discovery, cross-bundle policy-name uniqueness validation, and runtime role-disjointness
  posture SQL (`ResolverRlsDdl`, `ResolverContextGucStatement`, `ResolverLookupScope`,
  `RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE`, `RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE`,
  `RLS_RESOLVER_DELEGATION_PREDICATE`, `validate_table_policy_uniqueness`, and complete RLS
  deployment posture queries `TenantRlsDdl::rls_posture_check_sql` /
  `ResolverRlsDdl::rls_posture_check_sql`)
  validated end-to-end against live PostgreSQL 15, 16, and 17 instances
  (`crates/munio-tenancy/tests/pg_rls_conformance.rs` and the `postgres-rls-conformance` CI
  matrix job) and backed by nine bounded Kani proof harnesses in `ci/gates.toml`
  (`kani_pg_identifier_and_reserved_role_boundaries`, `kani_pg_identifier_length_boundaries`,
  `kani_rls_statement_fixed`,
  `kani_rls_uuid_canonical`, `kani_tenant_id_parse_display_roundtrip`,
  `kani_alias_collapse_order_independent`, `kani_component_decision_fold_order_independent`,
  `kani_review_decision_merge_semilattice`, and
  `kani_ip_prefix_mapped_v4_equivalence`), tenant aggregate lifecycle with
  validated persistence rehydration and persisted-transition validation (`TenantRecord`,
  `Tenant::restore`, `Tenant::is_unmodified_rehydration`, `Tenant::validate_persisted_transition`),
  data-residency lock
  ratcheting, per-tenant fairness quotas, legal-hold/retention offboarding guards, and privacy
  erasure precedence (`Tenant`, `TenantLifecycleState`, `DataResidencyPolicy`, `TenantQuotas`,
  `ProcessingRecord`, `ErasurePrecedenceDecision`, `evaluate_erasure_precedence`), loop-free
  bounded organisational hierarchies with GPO-class inheritance and validated longest-prefix CIDR
  site location hints including IPv4-mapped IPv6 CIDR prefix rejection, symmetric IPv4-mapped
  client address canonicalization, and strict lowercase `https://`/`tls://` relay URI validation
  (`OrgHierarchy`, `OrgUnit`, `OrgUnitId`, `InheritanceMode`, `Site`, `SiteId`, `IpPrefix`),
  hexagonal identity verification boundary, issuer/subject-bound principal bindings, and
  cross-tenant MSP delegation resolution enforcing active grantee tenant and technician membership
  (`IdentityVerifier`, `VerifiedClaims`, `VerifiedIdentity`, `verify_identity`, `OrgScope`,
  `BreakGlassPermissions`, `BreakGlassPermissionChange`, `PrincipalBinding`, `Delegation`,
  `DelegationContext`, `TenantResolutionRequest`, `ResolvedTenantContext`,
  `ResolvedTenantContext::ensure_authorized_scope`, `resolve_tenant_context`), tenant-scoped
  repository port traits enforcing persisted-transition and audited policy-change validation
  (`TenantRepository`, `PrincipalBindingRepository`,
  `DelegationRepository`, `OrgHierarchyRepository`, `SiteRepository`, `BreakGlassRepository`),
  and human-only, strongly authenticated, tenant-entitled, organisational-scope-enforced,
  time-bounded break-glass emergency access sessions with ongoing live re-authorization
  (`BreakGlassSession::reauthorize_at`), validated persistence rehydration and externally pinned
  committed/minimum review-policy verification (`BreakGlassSessionRecord`,
  `BreakGlassReviewerRecord`, `BreakGlassSession::restore`,
  `BreakGlassSession::restore_with_committed_policy`,
  `BreakGlassSession::restore_with_minimum_policy`,
  `BreakGlassSession::validate_persisted_transition`),
  authenticated revocation, structured unsigned domain evidence emission committing both the
  session's required review policy (`BreakGlassEvidenceRecord::required_review_policy`) and applied
  review policy (`BreakGlassEvidenceKind::PostHocReviewed::applied_policy`), preserved
  termination history, non-waivable device safety exclusions, and mandatory order-independent
  post-hoc M-of-N (`>= 2`) tenant-authorized distinct-reviewer quorum governance with
  connected-component alias collapse across shared `PrincipalId` or `(issuer, subject)`
  (`BreakGlassSession`,
  `BreakGlassSessionId`, `BreakGlassEntitlement`, `BreakGlassReviewPolicy`,
  `AuthenticatedRevoker`, `AuthenticatedReviewer`, `BreakGlassEvidenceKind`,
  `BreakGlassActorRecord`, `BreakGlassEvidenceRecord`, `BreakGlassTermination`,
  `BreakGlassMandatoryControls`).
- Pure `#![no_std]` positive-allow device safety predicate (`munio-kernel::device_safety`) with
  bounded Kani verification harnesses enforcing clinical and OT passive-only defaults, non-overridable
  `active-use`/`patient-in-care` vetoes, vendor path exclusions, redundancy/last-healthy-member
  protection, and fail-closed unknown safety states.
- Tenant-scoped asset inventory and safety-gating crate (`munio-inventory`, `#![forbid(unsafe_code)]`)
  implementing issuer-qualified aliases with canonical case-insensitive namespace lookup,
  weak-identifier non-displacement, monotonic observation identity updates, ambiguous collision
  quarantine, explicit merge/split and quarantine-clearance adjudication
  (`VerifiedMergeAdjudication`, `VerifiedQuarantineClearanceAdjudication`), non-TOFU platform-root
  authority bootstrap, read-only `StoredAssetView` inspection, clone/reimage lifecycle
  reconciliation with `AuthorityInheritancePolicy::NeverInherit`, verifier-authenticated and
  issuer-authorized safety assertions with per-issuer and per-asset quotas, persisted
  veto-preserving safety assertion retention and per-`(property, issuer, source_id)` supersession
  and clearance watermarks (blocking merges across unexpired vetoes and rejecting replayed
  superseded or cleared witnesses on both ingestion and evaluation), and
  single-use separation-enforced emergency overrides (consumed only when an override actually
  permits an otherwise-blocked action) with authenticated requester, execution-gate, and
  redundancy-reservation witnesses (`SafetyAttestationVerifier`, `VerifiedSafetyAssertion`,
  `VerifiedSafetyOverride`, `AuthenticatedRequester`, `VerifiedExecutionGates`,
  `VerifiedRedundancyReservation`) plus TTL-pruned adjudication and override replay tracking,
  authenticated bounded inventory snapshots with live-lifecycle-validated content-addressed
  Evidence 0.2 record identifiers (`build_live_inventory_evidence_record`) and OCSF 1.10.0 class
  `5001` projection (`project_live_snapshot_to_ocsf`) via `munio-evidence`, deterministic
  byte-bounded OpenGraph JSON import/export (`MAX_OPENGRAPH_JSON_BYTES`), safety-governor-bounded
  read-only saved queries (rejecting empty compound predicates and enforcing wall-clock deadlines
  across scans and diffs), incremental dynamic groups with passive-only campaign exclusion, and
  safety-preserving bounded outbox domain events.
- Split `#![no_std]` (`alloc`, `#![forbid(unsafe_code)]`) tenant hardware quorum verification and
  approval ceremony crates:
  - Pure signing-free verification library (`munio-approver-verify`, zero `munio-custody`
    dependency, safe for workspace executors) implementing signer-independent MCJ-1
    `AuthorizationSubject` (binding concrete `SignatureDomain`) and SHA-512 subject digests, typed
    `ExecutionWindow` (`start_unix_secs < end_unix_secs`, optional `window_id`), domain-separated
    `ApproverAttestation` envelopes (`munio/auth01/approver/01`), fail-closed `ComponentCustody`
    enforcement rejecting management-plane software keys and classical-software hybrids,
    governance-authenticated and device-attested enrollments (`SignedApproverEnrollment`,
    `HardwareDeviceAttestationEvidence`, `DeviceAttestationVerifier`,
    `FailClosedDeviceAttestationVerifier`, opaque `VerifiedApproverEnrollment::verify`),
    governance-signed tenant-bound canonical `ApproverSetSnapshot` (constructible solely via
    `ApproverSetSnapshot::verify_signed` and committing `governance_root_binding()`),
    `ApprovalPolicy` digests and `policy_revision` pins requiring mandatory PIN/user verification
    under every accepted policy and monotonic epoch floors, independent `CompiledPlan` digest
    re-verification with an unconditional `DisruptiveChange` floor for `ActionKind::Converge`, and
    distinct-human quorum verification (`verify_quorum`) with executor-pinned roster, policy,
    trust-root, domain, and authority checks, hard-pinned
    `AttestationSubjectType::AuthorizationSubject`, independent epoch floors, subject-expiry and
    scheduled `ExecutionWindow` enforcement across `verify_quorum`, `VerifiedQuorum::consume`, and
    `VerifiedQuorum::consume_expected`, and durable `ReplayStore` / in-memory `ReplayGuard` replay
    tracking.
  - Isolated human approval ceremony and split-custody signing crate (`munio-approver`,
    firewalled exclusively to `munio-approve` via `[gates.approver_boundary]` in `ci/gates.toml`)
    implementing explicit `CeremonySession` state transitions
    (`Prepared -> Reviewed -> Activated -> Signed -> Verified -> Consumed`) with fail-closed
    pre-activation policy/snapshot/trust-root/domain/authority/governance/epoch checks,
    internally generated CSPRNG challenge nonces (`ChallengeNonceGenerator`), timestamp-bound
    `HardwareActivationChallenge` / `DeviceActivationAssertion` / `ActivatedCeremonyPermit`
    (`issued_at_unix_secs`), durable `ActivationNonceStore` / in-memory `ActivationNonceGuard`
    replay tracking, dedicated length-prefixed hardware activation preimages and disjoint
    `"munio/01/hw-activation/"` signing contexts inside `CeremonySession::activate` (not carried
    in `CoSignatureEnvelope`), and split-custody hardware composite co-signing
    (`HardwareSplitApproverSigner` over opaque `HardwareKeyHandle` / `HardwareDeviceBackend` and
    optional `LocalSealedPqSlot`).
- Deterministic `MNB-1` portable bundle crate (`munio-bundle`, `#![forbid(unsafe_code)]`)
  implementing canonical uncompressed POSIX ustar writing and reading (`munio-bundle::ustar`),
  bounded admission limits (`munio-bundle::limits`), closed `MNB-1` manifest, TUF metadata, and
  detached signature models (`munio-bundle::manifest`), fail-closed TUF verify-before-plan import
  transactions with contiguous `N -> N+1` cross-signed root rotation, monotonic trust-floor
  verification, signed cross-tenant provenance-preserving adoption ceremonies, production
  protected-class stop-gate enforcement, embedded `munio-evidence` validation, and storage-neutral
  atomic staging (`munio-bundle::import`), plus deterministic custody-signed export and lossless
  MCJ-1 round-trip comparison (`munio-bundle::roundtrip`).
- Closed cryptographic profile, suite, domain, assurance-label, signed governance witness, and
  stop-gate registry (`munio-crypto::registry`: `CryptoProfile`, `SuiteCategory`,
  `StopGateLimitation`, `SuiteAvailability`, `SuiteId`, `EnvelopeSuite`, `SignatureSuite`,
  `SignatureDomain`, `AssuranceLabel`, `ExceptionScope`, `VerifiedProfileSelection`,
  `VerifiedProfileException`, `PolicyDecision`, `CryptoPolicyError`, `validate_envelope_policy`,
  `validate_signature_policy`, `preferred_suites`, `negotiate_suite`), nineteen-role crate-boundary
  register and public verifier trait (`munio-crypto::roles`: `CryptoRole`, `RoleOwner`,
  `ArtifactCryptoProfile`, `SignatureVerifier`), policy-bound domain-separated AND-semantics
  co-signature and governance witness verifier (`munio-crypto::verify`: `CoSignatureEnvelope`,
  `ComponentSignature`, `TrustedComponentKey`, `PolicyVerifyError`, `GovernanceVerifyError`,
  `encode_signature_preimage`, `encode_profile_selection_record`,
  `encode_profile_exception_record`, `verify_profile_selection_envelope`,
  `verify_profile_exception_envelope`, `verify_cosignature_envelope_with_policy`), and FIPS 180-4
  `SHA-384` support (`munio-contracts::digest::Sha384Digest`,
  `munio-crypto::digest::{sha384, try_sha384, try_sha384_parts, try_sha512_parts}`).
- Dedicated secret-bearing custody crate (`munio-custody`, `#![no_std]`, `#![forbid(unsafe_code)]`,
  sole workspace crate allowlisted for `munio-contracts/custody-seal-gate` and sole call site of
  `AssertedCustodySeal::ASSERTED_SEAL` / `Sealed::seal_with_assertion`) providing redacted
  best-effort safe-Rust scrub-on-drop secret buffers (including heap-allocated
  `SecretBytes::try_boxed_from_filled`) and constant-time equality (`munio-custody::secret`), pure-Rust
  RFC 2104 `HMAC-SHA-512`/`HMAC-SHA-384` and RFC 5869 `HKDF-SHA-512`/`HKDF-SHA-384`
  (`munio-custody::kdf`), full `MNE-01` hybrid KEM combiner, key schedule, monotonic latching sender
  nonce sequencer, confirmation MAC, chunk AAD, and atomic `seal_envelope`/`open_envelope`
  (`munio-custody::mne`), tenant- and suite-bound recipient custody key-sets with monotonic epoch
  rotation (`munio-custody::keyset`), composite co-signature signing (`munio-custody::sign`), and
  the fail-closed protected-payload sealing boundary with `ProductionHqcStopGate`
  (`LIM-PROTECTED-CLASS-HQC`, exit code `8`, `munio-custody::protection`), backed by six new
  bounded Kani proof harnesses in `ci/gates.toml`.
- Operator CLI cryptographic inspection, policy validation, and suite negotiation commands
  (`munio self crypto {profiles, inspect, validate, negotiate}` in `munio-cli`).
- Embedded fail-closed authorization policy decision point (`munio-authz`) depending exclusively on
  `munio-contracts` with a caller-supplied SHA-256 hasher, ordered pre-evaluation admissibility
  gates (schema/hierarchy/cycle/nil-tenant/cross-tenant-parent-and-reference/caller-invented-context
  validation, entity closure and required-context completeness, policy/schema/entity-store snapshot
  freshness via streaming bounded MCJ-1 canonicalization, unsupported language feature rejection,
  and resource/nesting-depth ceilings), fail-closed post-evaluation strengthening with
  tenant-confined attribute reads and `Option<TenantId>` audit fields (`munio-contracts::authz`),
  kernel record gate (`munio-kernel::authz_gate::decide_record` with `input_admissible` and
  non-nil tenant enforcement), independent zero-dependency differential reference oracle
  (`munio-authz-ref`, with standalone FIPS 180-4 SHA-256 and streaming MCJ-1 canonicalizer) with
  golden and seeded differential suites, `cargo xtask policy-check` dev-dependency-only isolation
  for `munio-authz-ref`, and optional `--authz-input <path|->` caller-attested preflight
  consistency gate (`--expected-policy-sha256`, `--expected-schema-sha256`,
  `--expected-entities-sha256`, bounded `MAX_AUTHZ_INPUT_BYTES`, assuming trusted pins and
  environment-authenticated principal) in `munio self plan validate`.
- Active matcher consumption of the pinned `technical_compound_exemption` rules from
  `ci/hygiene-rules.toml` in `xtask/src/hygiene/` for cross-token single-line code contexts
  (single-colon type annotations `:`, closed `<...>`/`[...]` delimiters, `->`, and horizontal
  whitespace, assignment `=`, immediate argument/tuple `,`, or balanced outer `<...>`/`[...]`
  paired with an immediate `::`, bounded balanced single-line `<...>`/`[...]` suffix, or preserved
  generic suffix) without exempting glued intra-token identifiers, `::` path forms, prose,
  multiline breaks, space-before-delimiter, unclosed or mismatched nested delimiters, stray
  closing brackets, parentheticals, or longer non-exact continuations.
- `technical_compound_exemption` hygiene policy directive schema and pinned baseline entries in
  `ci/hygiene-rules.toml` and `xtask/src/hygiene/policy.rs` (`b+tree+set`, `b+tree+map`, `c+str`,
  `c+string`, `v+table`): parsed and validated under the strict exact `+`-delimited lowercase
  ASCII grammar (leading letter, length `>= 2` on every subsequent segment, no internal
  whitespace), baseline-pinned, narrowing-only subset-checked (`enforces_baseline`), and
  non-widening under `merge()`.
- Native multi-platform CI runtime verification matrix (`ci/matrix.toml`,
  `.github/workflows/ci.yml`, `xtask/src/policy/matrix.rs`) executing workspace `cargo nextest`
  and doctests (default and `--all-features`) on `aarch64-unknown-linux-gnu` (`ubuntu-24.04-arm`),
  `x86_64-pc-windows-msvc` (`windows-2022`, with `MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE=1` live
  file-symlink and NTFS directory-junction rejection tests in `munio-store-local`), and
  `aarch64-apple-darwin` (`macos-15`), gated under the required `Governance & Rust Checks`
  aggregate check with fail-closed `cargo xtask policy-check` matrix and `ci/tools.lock.toml`
  binding verification and cross-platform Python >= 3.11 discovery in
  `.github/actions/verify-cargo-config/action.yml`.
- Executable governance baseline (`xtask` workspace member, Rust `1.100.1` Edition `2024`
  toolchain pin, workspace lints with `unsafe_code = "forbid"`, `deny.toml`, `supply-chain/`
  cargo-vet configuration, `ci/` and `governance/` registries, `docs/governance-charter.md`,
  `ADR-0001` through `ADR-0006`, and offline positive/negative governance fixtures).
- Core foundation crates (`munio-contracts`, `munio-crypto`, `munio-kernel`, `munio-cli`, and
  the `munio` binary facade) with bounded Kani proofs and zero-mutant verification gates.
- Pure envelope framing (`munio-contracts::envelope_frame`), bounded `MNB-1` ustar archive header
  parsing (`munio-contracts::mnb1_header`), sealed payload protection carriers and feature-gated
  caller-asserted `Sealed<C>` construction (`AssertedCustodySeal` in `munio-contracts::protection`,
  with crate allowlist enforcement via `[gates.custody_seal_gate]` in `cargo xtask policy-check`),
  total authorization gate (`munio-kernel::authz_gate`), payload protection policy
  (`munio-kernel::protection`), and anchor-first floor commit, reconciliation, and epoch-fenced
  restore admission (`munio-kernel::trust`) backed by bounded Kani proofs.
- Evidence contract crate (`munio-evidence`) implementing the five-profile canonical `0.2` schema
  validator (failing closed on unversioned payloads and non-`0.2` schema versions), closed-schema
  signature validation with inline `sha256:` digest consistency enforcement, cryptographic
  signature verification hook (`verify_evidence_authenticated`) separating authenticated content
  from unbound outer signature envelope metadata under `SignatureContext::OuterRecord`, pinned
  OCSF `1.10.0` event projections validated against the vendored Apache-2.0 OCSF `1.10.0` schema
  subset and provenance manifest, and the fail-closed `munio self evidence verify [--schema-only]
  [--ocsf]` CLI command (`ADR-0009`).
- Executable reference signature policy in `munio-evidence::verifier`: `PinnedSignaturePolicy`,
  `PinnedSignerKey`, `SignaturePolicyError`, and `SignatureVerificationBackend` (with required
  `validate_public_key` and `verify` contract), enforcing zero-allocation signer lookups,
  duplicate-binding rejection, and algorithm pinning.
- Support-profile register and total capability resolver (`munio-support-profiles`) covering all
  257 catalog capabilities, 13 named support profiles, fail-closed MDM prerequisite evaluation, and
  the `munio self capability resolve` CLI command (`ADR-0008`).
- Durable tenant-scoped receipt port (`munio-contracts::ports::DurableReceiptStore`,
  `ReceiptRecord`, `ReceiptId`, `ReceiptIdError`, `MAX_RECEIPT_ID_LEN`, `is_valid_receipt_id`),
  release-validated domain separation tags (`munio-contracts::digest::{DomainTag, DomainTagError}`)
  and centralized rotation-WAL SHA-256 domain separation constants, and streaming domain-separated
  SHA-256 / SHA-512 hashing (`munio-crypto::digest::{sha256_domain, sha512_domain}`).
- Local floor persistence adapter (`munio-store-local`: `LocalFloorStore`,
  `MAX_ANCHORED_EPOCH_ADVANCE`, `FloorJournalCompaction`,
  `FloorJournalRepair`, `FloorJournalStatus`, `FloorDirQuarantine`, `PendingIntentWithdrawal`) with
  write-ahead commit recovery (`commit.wal` with dedicated `MAX_COMMIT_WAL_RECORD_BYTES` /
  `MAX_COMMIT_WAL_BYTES` bounds decoupled from journal capacity), verified external-anchor witness
  typing and reconcilable epoch-ceiling/step bounds enforced across intake, commit, and WAL replay,
  durable pre-WAL pending-journal verification, monotonic persisted generation metadata
  (`floors.generations.meta`, `pending.generations.meta`) preventing archive generation reuse across
  cap-one rotation and full pruning, and corrupt-WAL quarantine repair with superseded
  pending-intent compaction (`LocalFloorStore::repair_corrupt_wal`,
  `LocalFloorStore::repair_corrupt_wal_with_limits`), fail-closed `floors/` subdirectory confinement
  with pinned directory identity across open, read, write, repair, and orphan-temp reclamation
  paths, shared-lock verified reads with bounded rolling chunk verification and fail-closed cache
  invalidation on mismatch, floor-vs-journal consistency cross-checking, proactive compaction
  status with archive headroom reporting, threshold compaction, idempotent no-op compaction when
  already canonical, configurable generation archive retention with explicit pruning and automatic
  oldest-archive rotation at cap during automatic compaction and pending withdrawal
  (`DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES`, `DEFAULT_MAX_PENDING_GENERATION_ARCHIVES`,
  `LocalFloorStore::with_archive_limits`, `LocalFloorStore::max_floor_generation_archives`,
  `LocalFloorStore::max_pending_generation_archives`,
  `LocalFloorStore::prune_floor_generation_archives`,
  `LocalFloorStore::prune_pending_generation_archives`), and automatic compaction fallback when
  `floors.journal` reaches capacity with reclaimable history (`LocalFloorStore::journal_status`,
  `LocalFloorStore::compact_if_needed`, `LocalFloorStore::compact_floor_journal`,
  `DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`), explicit capacity-aware torn-tail and unrelated
  dot-prefixed file quarantine recovery (`LocalFloorStore::repair_torn_journal_tail`,
  `LocalFloorStore::repair_torn_journal_tail_with_limits`,
  `LocalFloorStore::quarantine_unrelated_floor_entries`,
  `LocalFloorStore::quarantine_unrelated_floor_entries_with_limits`), anchor-first fail-closed advance
  enforcement with explicit post-commit cache-refresh error propagation, and non-oversubscribed
  fail-closed per-tenant pending-intent quotas and generation-archiving withdrawal
  (`LocalFloorStore::open_with_limits`, `LocalFloorStore::open_with_tenant_limits`,
  `LocalFloorStore::max_tenants`, `DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`,
  `MAX_FLOOR_RECORD_BYTES`, `MAX_PENDING_RECORD_BYTES`,
  `LocalFloorStore::withdraw_pending_intent`) reserving both pending capacity and
  `(max_tenants + 1) * MAX_FLOOR_RECORD_BYTES` floor-journal headroom, strict per-`.floor` file
  read bounds (`MAX_FLOOR_RECORD_BYTES`), fail-closed reopen and peer-handle per-tenant quota
  checks, Unix hard-link (`nlink != 1`) rejection across regular-file and lock opens, and
  `O_NOFOLLOW | O_NONBLOCK` directory-sync verification.
- Durable receipt journal adapter (`munio-store-local`: `DurableReceiptJournal`,
  `ReceiptJournalRotation`, `SealedIndexRebuildPolicy`) with bounded-I/O rolling chunk
  prefix-verified tail synchronization and fail-closed cache invalidation on mismatch across both
  `receipts.journal` and `receipts.sealed.index`, in-process handle-scoped
  content-bound durability witnesses keyed by directory identity with automatic drop eviction to
  prevent inode churn and unbounded registry growth across peer handles, unconditional durability
  establishment on post-restart exclusive fallback reads (`contains` / `list_receipts`) so
  subsequent lookup misses run on the shared-lock fast path, monotonic live-handle
  retention verifying acknowledged active-journal records are preserved across reloads, durable
  highest-generation metadata (`receipts.generations.meta`) paired with exact contiguous
  archive-union completeness enforcement against `receipts.journal.gen.*` and fail-closed
  policy-controlled explicit rebuild recovery
  (`DurableReceiptJournal::rebuild_sealed_index_from_archives`,
  `DurableReceiptJournal::rebuild_sealed_index_from_archives_with_bounds`,
  `DurableReceiptJournal::rebuild_sealed_index_from_archives_with_policy`), shared-lock verified
  reads, cross-platform content-fingerprint durability retention across unchanged files,
  transactional write-ahead (`rotation.wal`, `rot-v2`) generation-archiving receipt rotation
  committed with centralized domain-separated SHA-256 digests and automatic crash recovery across
  open, read, append, rotate,
  and torn-tail repair entry points (`DurableReceiptJournal::rotate_journal`), explicit corrupt or
  unreplayable rotation-WAL quarantine recovery
  (`DurableReceiptJournal::repair_corrupt_rotation_wal`,
  `DurableReceiptJournal::repair_corrupt_rotation_wal_with_bounds`) and combined corrupt-WAL plus
  sealed-index rebuild recovery
  (`DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index`,
  `DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_bounds`,
  `DurableReceiptJournal::repair_corrupt_rotation_wal_and_rebuild_sealed_index_with_policy`),
  configurable fail-closed active, sealed-index, tenant-count, and per-tenant non-oversubscribed
  receipt capacity bounds verified on open and peer writes (`DurableReceiptJournal::open_with_bounds`,
  `DurableReceiptJournal::open_with_limits`, `DurableReceiptJournal::open_with_tenant_limits`,
  `DurableReceiptJournal::max_tenants`, `DEFAULT_MAX_SEALED_INDEX_BYTES`,
  `DEFAULT_MAX_RECEIPTS_PER_TENANT`, `MAX_RECEIPT_RECORD_BYTES`,
  `LocalStoreError::CapacityExceeded`), fresh-inode durability recovery preserving raw evidence
  bytes verbatim across process restarts and external mutations, composite-diagnostic
  partial-append rollback to prior length on short write, and explicit torn-tail quarantine repair.
- Local staging and platform durability foundation (`munio-store-local`: `LocalStagingStore`,
  `ExclusiveDirLock`, `SharedDirLock`, `LocalStoreError::StoreNotFound`,
  `LocalStoreError::PoisonedState`) with OS-backed shared
  (`File::try_lock_shared`) and exclusive (`File::try_lock`) advisory locking, pre-lock foreign
  directory / store-kind preflight preventing stray `.munio.lock` residue on rejected opens,
  store-kind and empty-directory initialization guards with escaped untrusted marker display,
  early-pinned open-handle directory identity (`(dev, ino)` with an open directory descriptor on
  Unix to prevent inode-reuse aliasing) re-verified across locking and store-kind initialization,
  fail-closed existing-store verification on explicit repair entry points, strict Munio orphan
  temp-file and pre-initialization probe/store-kind residue reclamation, atomic staged
  generation-archive publication with canonical suffix validation and checked sequence progression,
  once-per-process runtime no-follow/reparse capability checks, Unix `O_NOFOLLOW | O_NONBLOCK` /
  `(dev, ino)` regular-file identity and directory-`fsync` durability guarantees, cross-target
  compile-verified Windows `FILE_FLAG_OPEN_REPARSE_POINT` and reparse-point rejection (native
  Windows runtime execution remains tracked in `ci/matrix.toml`, and Windows directory-handle
  `fsync` / Unix `(dev, ino)` identity checks are unavailable in safe stdlib and documented as
  platform limitations), cross-platform reserved-name confinement, bounded Kani proofs across
  `munio-store-local` and `munio-kernel` with enforced mandatory `kani::cover!` reachability,
  unreachable user-assertion rejection, a zero cover-exemption ceiling (`ci/gates.toml`), and zero
  third-party dependencies.
- Dependency-free deterministic generative parser property targets backed by a shared unpublished
  test-support crate (`munio-test-support` with strict fail-closed `MUNIO_FUZZ_SEED` /
  `MUNIO_FUZZ_ITERATIONS` validation, `0x`/`0X` hex seed parsing, documented iteration ceilings,
  and per-target seed/budget logging) across `munio-contracts` (`MCJ-1` canonicalization
  idempotence and `MNB-1` header/full-range path admission), `munio-evidence` (`0.2` schema
  admission and signing-payload verification), and `munio-store-local` (persisted floor,
  receipt-journal, and staging record decoders with structured malformed-input rejection), exercised
  on a bounded varying-seed schedule in `.github/workflows/scheduled.yml`.

### Changed
- Public-neutrality word-boundary detection, module split, and work-budget enforcement
  (`xtask/src/hygiene/`):
  - Expanded detection of configured terms, lettered prefixes, and numbered prefixes across
    explicit camelCase, PascalCase, digit-to-uppercase, acronym-to-TitleCase, and Unicode uppercase
    transitions backed by positive case provenance (including confusable/diacritic, leetspeak, and
    multiword boundary-segment forms), while preserving ordinary fully lowercase compound words.
  - Hardened cross-token lettered- and numbered-prefix scanning to treat `<`, `>`, and `&` as
    separators and look through transparent lifetime annotations (`'ident`, `&'ident`,
    `<'ident[, 'ident]*>`, `::<'ident>`) with fail-closed traversal exhaustion bounds (8 underscore
    continuations / 9 identifier segments, 16 lifetimes per angle list, and 4 chained lifetime
    groups) so angle-delimited and lifetime-interposed markers
    (`<prefix> <B>`, `<prefix><B>`, `<prefix><'a>B`, `<prefix><'1>B`, `<prefix><'ab>B`,
    `<prefix><'a>2`, `<prefix>: &'a 2`, `<prefix> <BTreeSet>`, `<prefix><BTreeSet`,
    `<prefix><BTreeSetHelper>`, `<prefix> -> B`, `<prefix>: &B`) fail closed while preserving
    balanced single-line type/path/generic/assignment/argument technical compounds (including
    valid letter-starting borrowed lifetimes `&'a BTreeSet<String>`), paired lowercase ASCII
    single-letter inline HTML tags (`<a>`, `<b>`, `<i>`, `<p>`, `<q>`, `<s>`, `<u>`) with
    non-whitespace bodies, and genuine lowercase Rust lifetime syntax (`&'a [u8]`, `<'a>`).
  - Restricted reduced interior probing to explicitly delimited, ASCII-origin canonical RFC 4648
    base64 runs and forward-only linear-time PEM blocks while keeping full edge-segment and
    long-interior-segment scanning intact.
  - Enforced cumulative per-scan work budgets across raw, HTML-stripped, and Markdown-stripped
    views for uncached SHA-256 hashing (`hygiene-work-budget-exceeded: hash-ops`, capped at
    `16,777,216` ops for files up to `4 MiB`), total cached-plus-uncached lookup probes
    (`hygiene-work-budget-exceeded: probes`, capped at `67,108,864` probes, backed by bounded
    cross-view shape-interned clean-token/clean-tuple memoization and bounded single-character
    window and run memoization), cumulative candidate bytes
    (`hygiene-work-budget-exceeded: candidate-bytes`, capped at `256 MiB`), bounded suffix and HTML
    tag lookahead (`hygiene-work-budget-exceeded: lookahead`), and bounded-window ratio/percentage
    context and clause scanning (`hygiene-work-budget-exceeded: ratio-ops`).
  - Unified plaintext `term` and `numbered_prefix` rule evaluation onto the shared hash-table
    matcher pipeline (with length-bucketed multi-segment hashed matching for 3+-segment plaintext
    terms and probe-budgeted `forbidden_domain` matching), ensuring full parity with hashed rules
    for lifetime-interposed traversal and exhaustion bounds, plurals, leetspeak, single-character
    runs, strictest duplicate `min_digits` retention, and `HashMemo` work accounting.
- Retired all remaining Kani `kani::cover!` reachability exemptions across `munio-contracts`
  (20 harnesses) and `munio-evidence` (6 harnesses), removed the dormant per-harness cover-check
  exemption toggle from `xtask`, tightened `[gates.kani_proofs]` schema validation to reject
  child tables, array-of-tables, non-canonical headers, parent dotted/inline definitions, and
  execution-metadata drift (`command`, `expected_exit`, `required_at`, `network`,
  `provisioning_network`, `precondition`, `missing_input_result`), and lowered the
  `cover_exempt_max_count` ceiling in `ci/gates.toml` and `xtask` to `0` so every declared Kani
  proof harness unconditionally enforces explicit reachability witnesses.
- Consolidated repository gatekeeper evidence validation around a single global gatekeeper
  authority (`munio-gatekeeper`) with machine-readable quorum and `EMERGENCY-SEC` policy
  enforcement (`minimum_independent_reviews = 2`, `emergency_pre_merge_reviews = 1`,
  `emergency_sec_deadline_hours = 72`, and distinct opaque commit-bound `reviews` attestations,
  `ADR-0002-A1`), and added automated hygiene, commit-identity, and DCO checks for tracked files,
  commits, and pull request metadata.
- Hardened `cargo xtask verify-coverage` (`xtask/src/quality.rs`, `xtask/src/evidence.rs`,
  `ADR-0006`) to evaluate every per-file coverage floor in `ci/gates.toml` strictly over
  production (non-test) lines by reconstructing deduplicated physical-line coverage from full
  `cargo llvm-cov --workspace --locked --json` segments under exact LLVM 23.1.5
  `LineCoverageStats` semantics (including wrapped counted gap segments and separate region-entry
  mapping), enforcing structural consistency against `summary.lines`, loading target files through
  repository-root-confined source reading (rejecting path traversal, absolute paths, symlinks,
  non-regular files, concurrent inode swaps on Unix through device/inode parity, and
  oversized/non-UTF-8 files), excluding `#[test]`
  and test-only `#[cfg(...)]` / `#![cfg(...)]` regions via a linear-time, depth-bounded Rust
  lexical and attribute classifier (covering labeled blocks/loops and balanced generic angle lists
  in turbofish, qualified paths, item headers, and type fields) while retaining production-compiled
  `#[cfg(any(..., test))]`, `#[cfg(not(test))]`, and mixed production/test lines, and failing
  closed on malformed or ambiguous Rust attributes, unsupported labeled targets or block
  continuations, unclosed generic angles, and nesting-depth overflow.
- Expanded `xtask verify-mutants --plan` scoped pull-request selection (`xtask/src/mutants.rs`,
  `xtask/src/quality.rs`, `ADR-0006`) from changed files to package-complete target selection using
  root `Cargo.toml` `[workspace].members`, including all declared `ci/gates.toml` mutation targets
  in every touched non-`xtask` workspace package and rejecting incomplete scoped plans in shard
  workers.
- **Breaking (`munio-contracts::plan`):** Encapsulated `CompiledPlan`'s `snapshot` and
  `canonical_bytes` fields behind borrowed and consuming accessors (`snapshot`, `canonical_bytes`,
  `canonical_json`, `into_parts`, `into_canonical_json`) and the sole validating constructor
  `CompiledPlan::from_snapshot` backed by `PlanSnapshot::normalize`, enforcing
  `PLAN_SCHEMA_VERSION` (`PlanCodecError::UnsupportedSchemaVersion`) across `PlanSnapshot::normalize`,
  `CompiledPlan::from_snapshot`, `PlanSnapshot::to_json_value`, and `PlanSnapshot::from_json_str`,
  alongside canonical identifiers, non-empty actions (`PlanCodecError::EmptyActionList`), unique
  `action_id` (`PlanCodecError::DuplicateActionId`), non-conflicting `converge` targets
  (`PlanCodecError::ConflictingConvergeTarget`), deterministic `(priority, action_id)` ordering,
  and invariant binding to canonical MCJ-1 UTF-8 bytes across `munio-contracts`, `munio-kernel`,
  and `munio-cli`.
- **Changed (`munio-kernel::planner`):** Aligned `validate_plan_bytes` MCJ-1 decoding errors with
  `compile_plan` so MCJ-1 parse failures return `KernelError::Mcj1(e)` directly instead of
  `KernelError::PlanCodec(PlanCodecError::Mcj1(e))` (preserving identical `Display` output).
- Removed machine-speed-dependent wall-clock duration assertions from `xtask`'s hygiene work-budget
  unit test (`bounded_reads_hash_memoization_and_standards_citations_enforce_budgets`), retaining
  deterministic repeated-token acceptance and adversarial work-budget fail-closed assertions.
- Added a checked streaming domain-separated SHA-256 hasher (`munio_crypto::digest::Sha256DomainHasher`,
  with opaque `Debug` formatting and internal block-buffer clearing after compression) and replaced
  cached `munio-store-local` receipt-journal and floor-store prefix and rolling `4 KiB` chunk
  fingerprints with domain-separated SHA-256 using dedicated registered tags
  (`DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256`, `DOMAIN_JOURNAL_CHUNK_FINGERPRINT_SHA256`), enforcing
  `MAX_JOURNAL_FILE_BYTES` across configurable receipt-journal byte bounds and state-preserving
  updates on `ChunkedPrefixDigest` errors while preserving bounded streaming prefix verification,
  the `4096`-byte unchanged-read rolling check, persisted `rotation.wal` commitments, and non-Unix
  invalidation.
- Hardened `munio-contracts::digest` registry validation tests to enforce exhaustive `DOMAIN_` /
  `*_PROFILE` naming, registration, and initializer-value parity (including fixed-size byte-array
  references and fail-closed rejection of unrecognized constant types or swapped entries).
- **Breaking (`munio-evidence::verifier`):** Hardened `reject_execution_authority_from_evidence` to
  execute full `validate_evidence_schema_bytes` validation before accepting native `0.2` records as
  negative exclusion results.
- Hardened custody-seal feature-graph validation (`xtask/src/policy/`, `ci/gates.toml`,
  `munio_contracts::protection::AssertedCustodySeal`) to evaluate full-resolution
  `cargo metadata --format-version 1 --offline --locked` (default and `--all-features`), failing
  closed on non-member, excluded, or out-of-workspace local path dependencies, external dependents
  of `munio-contracts`, non-allowlisted resolved `custody-seal-gate` activation, unsupported
  editions (`< 2021`), and non-library/non-test or out-of-`src` `"lib"` targets on
  `munio-contracts` (while scanning `munio-contracts` integration `"test"` targets, non-`src`
  `.rs` files, and `crates/munio-contracts/src` token-construction integrity).
- Hardened repository-tracked Cargo configuration policy checks (`ci/cargo-baseline.toml`,
  `.github/actions/verify-cargo-config`, `.github/workflows/ci.yml`,
  `.github/workflows/pr-metadata.yml`, `.github/workflows/scheduled.yml`, `xtask/src/policy/`,
  `ci/gates.toml`, `CONTRIBUTING.md`) with a single shared `ci/cargo-baseline.toml` baseline
  cross-checked by both `.github/actions/verify-cargo-config` and `xtask policy-check`,
  candidate-checkout fast-feedback pre-Cargo `.cargo/config*` allowlist verification from `/tmp`
  before CI and scheduled workflow jobs invoke Cargo, neutral-directory `xtask policy-check --root`
  execution in `rust-governance` and `scheduled-governance` (bound in `ci/gates.toml`,
  `validate_ci_workflow_bindings`, and `validate_scheduled_workflow_bindings`; because both
  controls run from the candidate checkout they cannot independently enforce policy against PR
  changes to their own implementation, whereas authoritative enforcement requires an independently
  controlled verifier pinned to a trusted revision and required by repository rulesets, with
  `governance/gatekeeper.toml` currently declaring `activation_enabled = false`), fail-closed
  ambient Cargo environment/home checks for `cargo metadata` (handling non-UTF-8 `OsStr` process
  variables, resolving relative `CARGO`/`CARGO_HOME` against caller CWD, ignoring
  `MUNIO_TEST_TMPDIR` in production temp-dir creation, and permitting reviewed local developer
  tooling in `$CARGO_HOME/config.toml` such as `[net]`, `[target.<cfg>].{linker,ar,runner}`,
  `[term]`, and `build.{rustc-wrapper,target-dir}`), strict reviewed allowlists for
  `.cargo/config.toml` sections (`alias`, `build`, `host`, `target`, `env`, `registry`, `resolver`,
  `net`, `term`) and reviewed subkeys across every allowlisted section (blocking arbitrary `[env]`
  keys such as dynamic-loader, `PATH`, toolchain, and `rustdoc` overrides, and explicitly rejecting
  `[registry]` `credential-provider`, `global-credential-providers`, `token`, and `secret-key`),
  strict TOML line-termination, `\b`/`\f`/`\UXXXXXXXX` escapes, and multiline basic/literal string
  value parsing (while rejecting multiline keys), and `RUSTFLAGS` compiler options in
  `.cargo/config.toml` (permitting only reviewed lint, `--cfg`/`--check-cfg`, non-linker
  `-C`/`--codegen`, `-g`/`-O`, and diagnostic flags while failing closed on linker/codegen
  overrides, `-l`/`-L`, `--extern`, `--sysroot`, `-Z`, `@argfile`, `--cap-lints`/`unsafe_code`
  downgrades, `--cfg feature="custody-seal-gate"` and `--cfg test` injection, nested/symlinked
  `.cargo` configs, and repository-configured compiler/linker/runner/nightly overrides).
- Hardened custody-seal source scanning (`xtask/src/policy/`, `xtask/tests/governance.rs`,
  `crates/munio-contracts/src/protection.rs`) with `rustc`-aligned BOM/shebang preprocessing,
  Rust 2024 lifetime/loop-label (`'a`, `'_`, `'r#<ident>`), character-literal escape, and
  numeric/string/character literal-suffix tokenization (preventing both `0r#"..."#`-class and
  `'r"a\""` / `'br"a\""` / `'r#r"a\""` lifetime-adjacent string-prefix desynchronization, backed
  by generated `rustc --edition=2024` token-boundary parity checks), pure-ASCII Rust token
  enforcement outside comments and string/character literals (failing closed on non-ASCII source
  tokens and non-ASCII lifetimes without third-party Unicode tables), raw-identifier vs. keyword
  separation, strict `UseTree` and Rust 2024 `use<..>` parsing, shared source/attribute
  tokenization, bounded read limits, `crates/munio-contracts/src` `AssertedCustodySeal` canonical
  private unit-field (`_private: ()`) and exact `ASSERTED_SEAL` initializer enforcement (rejecting
  `#[cfg(...)]` and non-doc field attributes, type/`use` aliases to `AssertedCustodySeal`, and any
  `_private` token or struct/tuple construction outside the single gated `ASSERTED_SEAL`
  initializer while permitting `-> AssertedCustodySeal` return types), derive and non-public
  `#[cfg(test)]` item/body enforcement (plus production `compile_fail`
  doctests and `rustc` diagnostic regression tests for `E0451`, private-field struct literal
  rejection, and `E0599`), and fail-closed rejection of non-lowercase `.rs` extensions, standalone
  `include` identifiers, glob imports other than private `use super::*;`, declarative-macro
  metavariable invocations, `${...}` expressions, and fragment specifiers outside non-raw
  `literal`/`lifetime`/`expr`/`expr_2021`, `#[path = ...]` redirections outside the package's
  scanned `.rs` set or into `target_directory`, and in-package `build.rs` / `proc-macro` targets.
- Enforced workspace unsafe-boundary policy (`xtask/src/policy/unsafe_boundary.rs`, consuming the
  existing `governance/ownership.toml` `[unsafe_boundary].admitted_crates` register) across root
  `[workspace.lints.rust] unsafe_code = "forbid"`, per-member `[lints] workspace = true`
  inheritance without local overrides, and all non-admitted member `.rs` sources (rejecting
  unquoted, uncommented `unsafe` keywords including Rust 2024 `#[unsafe(...)]` attributes and
  non-lowercase `.rs` extensions).
- Hardened `munio-store-local` Unix directory and file creation to apply owner-only permissions
  (`0o700` on newly created directories—including missing parent directories created recursively
  during store initialization or `ExclusiveDirLock::acquire`/`SharedDirLock::acquire`—via
  `DirBuilderExt::mode`, and `0o600` on newly created files via `OpenOptionsExt::mode`) directly at
  creation time without invoking `chmod` or mutating pre-existing operator-provisioned directories
  or files (existing permissions are preserved under the documented operator-provisioning contract;
  operators who require shared parent directories should pre-create them), and routed all
  post-pinning directory fsyncs (`ensure_confined_subdir_durable`, `atomic_write_raw_in_dir`,
  `append_line_and_sync_in_dir`, `write_unique_tagged_file_in_dir_with_seq`,
  `reclaim_orphan_init_artifacts_verified`, `prepare_locked_store_root`, `ensure_store_kind`,
  `open_or_create_lock_file`, and `ExclusiveDirLock`/`SharedDirLock` acquisition) through pinned
  directory handles (`sync_dir_identity`).
- Hardened `xtask` process-group supervision (`quality.rs`) to normalize supervisor status
  paths to absolute paths under `std::env::temp_dir()`, open completion metadata with Unix
  nonblocking and no-follow flags (`O_NONBLOCK | O_NOFOLLOW`), verify regular-file handles, cap
  metadata reads to 64 bytes, require the reaped OS exit status to confirm zero exit alongside
  completion metadata, detect premature supervisor termination without reaping so process-group
  teardown always precedes `wait`, redirect bounded workload stdin from `/dev/null`, and compile
  cleanly on non-Unix targets; tightened concatenated letter-prefix neutrality matching
  (`hygiene.rs`) to track positive source-casing provenance so the ordinary lowercase
  `-d`/`-r`/`-s`/`-y` inflection exemption applies only to proven ASCII, fullwidth, or
  mathematical lowercase suffixes, all-caps bare `-S` plurals remain allowed, and mixed-case
  uppercase, non-plural all-caps (`-D`/`-R`/`-Y`), and confusable/small-capital/modifier folded
  suffixes fail closed.
- Added bounded `Kani` proofs in `munio_contracts::mcj1::kani_proofs` for RFC 8785 §3.2.3 UTF-16
  code-unit ordering across symbolic Unicode scalar pairs (`mcj1_utf16_code_unit_order_char_pairs`),
  canonical string escape round-trips across all Unicode scalars
  (`mcj1_canonical_string_escape_roundtrip_arbitrary_scalar`), and valid/invalid `\uXXXX` surrogate
  pair decoding (`mcj1_surrogate_pair_unicode_escape_decoding`), registered in `[gates.kani_proofs]`
  and documented in `ADR-0006`; replaced `format!` control-character escaping in
  `write_canonical_string` with a direct lowercase hex nibble emitter.
- Tightened
  `munio_kernel::quorum::kani_proofs::quorum_rejects_zero_threshold_and_bounds_distinct_count`
  to compare the full `Result` of `evaluate_quorum_keys` against an independently computed expected
  value over bounded symbolic `u8` slices (`len <= 3`, `required <= 4`) so unexpected error
  variants fail the proof, and added the bounded typed wrapper proof
  `munio_kernel::trust::kani_proofs::kani_evaluate_trust_floor_typed_mapping` verifying
  `evaluate_trust_floor` against `evaluate_trust_floor_core` over a fixed two-tenant `TenantId`
  pair (differing in their final character) and a symbolic 64-byte anchor `Sha512Digest` (with the
  candidate either equal or flipping the LSB at one symbolic byte index `< 64`), with accepted and
  rejected `kani::cover!` witnesses.
- Hardened pull request neutrality workflows (`.github/workflows/ci.yml`,
  `.github/workflows/pr-metadata.yml`, `ci/gates.toml`, `governance/exceptions.toml`,
  `xtask/src/policy/`, `docs/decisions/0002-gatekeeper.md`, `CONTRIBUTING.md`) so both
  `Pull Request Neutrality` and `Pull Request Metadata Neutrality` check out
  `github.event.pull_request.base.sha` first (`persist-credentials: false`, `fetch-depth: 0`),
  execute base `./.github/actions/verify-cargo-config`, compile `xtask` and copy/load base
  `ci/hygiene-rules.toml` by regular non-symlink absolute path before any candidate data is
  fetched, and inspect the candidate pull request tree, commit range, and metadata strictly as
  data from neutral `/tmp`, with deduplicated fail-closed `xtask policy-check` workflow/contract
  bindings, strict allowlist validation of `neutral_working_directory`, and end-to-end
  coordinated-tamper regression tests.
- Scaled mutation-testing execution headroom without relaxing zero-missed or zero-timeout
  enforcement: raised default round-robin shard counts in `xtask/src/cli.rs` (`4 -> 8` scoped PR,
  `12 -> 24` full workspace), increased `cargo mutants --timeout` from `60` to `120` seconds
  (`DEFAULT_MUTANTS_TIMEOUT_SECONDS` in `xtask/src/mutants.rs`), and raised the `mutation-shards`
  CI job ceiling from `35` to `60` minutes in `.github/workflows/ci.yml` (`ADR-0006`).
- Replaced description-prefix matching in `xtask` Kani log verification (`xtask/src/evidence.rs`)
  with structured CBMC/Kani property-class classification: unreachable harness-owned assertions
  (`<harness>.assertion.<N>`, including harness closures) now fail closed regardless of description
  text, unreachable harness checks without a recognized structured compiler-instrumentation property
  class (including user-callable `safety_check` and unclassified classes) fail closed, and only
  structured compiler-instrumentation classes (`arithmetic_overflow`, `array_bounds`, `bit_count`,
  `bounds_check`, `division-by-zero`, `exact_div`, `finite_check`, `overflow`, `pointer`,
  `pointer_arithmetic`, `pointer_dereference`, `pointer_primitives`, `undefined_shift`, `unwind`)
  and non-harness callee checks are admitted when `UNREACHABLE` alongside satisfied `kani::cover!`
  witnesses.
- Restructured `munio-store-local` `floor_store` and `receipt_journal` into private,
  responsibility-aligned internal submodules (`floor_store/{mod,wal,pending,compaction,repair,tests}.rs`
  and `receipt_journal/{mod,witness,wal,state,repair,tests}.rs`) with invariant documentation,
  unchanged public API and persisted formats, preserved test and Kani harness paths, and updated
  `[coverage.core_decisions]` targets in `ci/gates.toml`.

### Removed
- Removed reviewer-specific identifiers and numeric score fields from the public gatekeeper
  evidence schema (`ADR-0002-A1`).
- Removed `PayloadClass`, `ClearZeroize`, `Clear`, `PayloadClassification`, `Sealed`,
  `PublicMetadataMarker`, `BundleAtRestMarker`, `SecretMaterialMarker`, and `EvidenceWithPiiMarker`
  from `munio_contracts::ids`. Callers must migrate to `munio_contracts::protection`: the removed
  `ids::Clear<T>` zeroized its payload in `Drop`, whereas `protection::Clear<T>` has no zeroizing
  `Drop` and accepts only non-secret types implementing the sealed `Unprotected` trait (protected
  payloads require `Sealed<C>`).

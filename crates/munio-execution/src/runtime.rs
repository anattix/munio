//! Execution runtime state tracker, reboot checkpoints, receipts, and recovery records.
//!
//! Drives the pure `#![no_std]` state machine in [`munio_kernel::exec_state`] while binding
//! tenant/operation/step identity, attempt history, post-reboot resume checkpoints, immutable
//! execution receipts, and explicitly separated recovery records (compensating actions are always
//! tracked as separate operations rather than mutating prior receipts).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::write_lp;
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, PolicyDecision, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, TrustedComponentKey, verify_cosignature_envelope_with_policy,
};
use munio_kernel::exec_state::{
    DestructiveEffectStatus, ExecutionEvent, ExecutionMachineState, ExecutionState,
    OperationStepKind, PrerequisiteStage, step,
};

use crate::connector::{
    ActionEffectKey, ConsumedExecutionPermit, DurableDestructiveUpdate, ExecutionPermitLedger,
    OperationAuthorizationKey, OperationAuthorizationStatus, RebootCheckpointUpdate,
    RuntimeProgressWatermark, RuntimeTransitionCommit, StepPermitReplayKey,
    VerifiedPostconditionWitness, requires_action_effect_guard,
};
use crate::error::ExecutionError;

/// Maximum number of state-transition records permitted in an [`ExecutionRuntime`] history.
///
/// Caps unbounded in-memory and serialized snapshot growth across repeated non-destructive
/// retries.
pub const MAX_TRANSITION_HISTORY_LEN: usize = 256;

/// Domain-separation prefix for [`compute_runtime_history_digest`].
pub const RUNTIME_HISTORY_DIGEST_PREFIX: &[u8] = b"munio/runtime-history/01";

/// Compute the deterministic domain-separated SHA-512 digest binding an [`ExecutionRuntime`]'s
/// initial state, initial attempt, and ordered transition history.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if `history.len()` exceeds
/// [`MAX_TRANSITION_HISTORY_LEN`] or canonical framing fails.
pub fn compute_runtime_history_digest(
    initial_state: ExecutionState,
    initial_attempt: u32,
    history: &[TransitionRecord],
) -> Result<Sha512Digest, ExecutionError> {
    compute_runtime_history_digest_with_extra(initial_state, initial_attempt, history, &[])
}

fn compute_runtime_history_digest_with_extra(
    initial_state: ExecutionState,
    initial_attempt: u32,
    history: &[TransitionRecord],
    extra: &[TransitionRecord],
) -> Result<Sha512Digest, ExecutionError> {
    let total_len = history.len().saturating_add(extra.len());
    if total_len > MAX_TRANSITION_HISTORY_LEN {
        return Err(ExecutionError::Validation(
            "execution transition history exceeds maximum length",
        ));
    }
    let count_u64 = u64::try_from(total_len)
        .map_err(|_| ExecutionError::Validation("execution transition history length overflow"))?;
    let mut buf = Vec::with_capacity(64 + total_len.saturating_mul(84));
    write_lp(&mut buf, RUNTIME_HISTORY_DIGEST_PREFIX)
        .map_err(|_| ExecutionError::Validation("failed to encode runtime history prefix"))?;
    buf.push(initial_state as u8);
    buf.extend_from_slice(&initial_attempt.to_be_bytes());
    buf.extend_from_slice(&count_u64.to_be_bytes());
    for rec in history.iter().chain(extra.iter()) {
        buf.push(rec.from as u8);
        buf.push(rec.event as u8);
        buf.push(rec.to as u8);
        buf.extend_from_slice(&rec.attempt.to_be_bytes());
        buf.extend_from_slice(&rec.recorded_at_unix.to_be_bytes());
        match rec.evidence_digest {
            Some(digest) => {
                buf.push(1);
                buf.extend_from_slice(digest.as_bytes());
            }
            None => {
                buf.push(0);
            }
        }
    }
    try_sha512(&buf)
        .map_err(|_| ExecutionError::Validation("failed to compute runtime history digest"))
}

/// Canonical MCJ-1 subject type for cryptographically signed reconciliation witnesses proving a
/// step in [`ExecutionState::Unknown`] or [`ExecutionState::Expired`] was NOT applied on the
/// target.
pub const RECONCILIATION_WITNESS_SUBJECT_TYPE: &str =
    "munio.execution.reconciliation-not-applied.v1";

/// Schema version bound into every canonical reconciliation witness MCJ-1 subject.
pub const RECONCILIATION_WITNESS_SCHEMA_VERSION: &str = "01";

/// Build the canonical MCJ-1 byte subject signed in [`SignatureDomain::Evidence`] by an
/// independent reconciliation witness proving that a step in [`ExecutionState::Unknown`] or
/// [`ExecutionState::Expired`] did not apply any target mutation.
///
/// # Errors
///
/// Returns [`ExecutionError::Validation`] if identifiers are invalid or `attempt == 0`.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical reconciliation witness subject explicitly binds tenant, operation, step, target, lease, plan digest, attempt, and evidence digest"
)]
pub fn encode_reconciliation_witness_subject(
    tenant_id: &TenantId,
    operation_id: &str,
    step_id: &str,
    target_id: &str,
    lease_id: &str,
    plan_digest: Sha512Digest,
    attempt: u32,
    evidence_digest: Sha512Digest,
) -> Result<Vec<u8>, ExecutionError> {
    if tenant_id.is_nil() {
        return Err(ExecutionError::Validation(
            "tenant_id must not be the nil UUID",
        ));
    }
    if !is_canonical_identifier(operation_id) {
        return Err(ExecutionError::Validation(
            "operation_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(step_id) {
        return Err(ExecutionError::Validation(
            "step_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(target_id) {
        return Err(ExecutionError::Validation(
            "target_id must be a canonical identifier",
        ));
    }
    if !is_canonical_identifier(lease_id) {
        return Err(ExecutionError::Validation(
            "lease_id must be a canonical identifier",
        ));
    }
    if attempt == 0 {
        return Err(ExecutionError::Validation(
            "reconciliation witness attempt must be positive",
        ));
    }
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("type"),
        JsonValue::String(String::from(RECONCILIATION_WITNESS_SUBJECT_TYPE)),
    );
    obj.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(RECONCILIATION_WITNESS_SCHEMA_VERSION)),
    );
    obj.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.to_string()),
    );
    obj.insert(
        String::from("operation_id"),
        JsonValue::String(String::from(operation_id)),
    );
    obj.insert(
        String::from("step_id"),
        JsonValue::String(String::from(step_id)),
    );
    obj.insert(
        String::from("target_id"),
        JsonValue::String(String::from(target_id)),
    );
    obj.insert(
        String::from("lease_id"),
        JsonValue::String(String::from(lease_id)),
    );
    obj.insert(
        String::from("plan_digest"),
        JsonValue::String(plan_digest.to_hex()),
    );
    obj.insert(String::from("attempt"), JsonValue::Int(i64::from(attempt)));
    obj.insert(
        String::from("evidence_digest"),
        JsonValue::String(evidence_digest.to_hex()),
    );
    let canonical = JsonValue::Object(obj).to_canonical_string().map_err(|_| {
        ExecutionError::Validation("failed to encode reconciliation witness subject")
    })?;
    Ok(canonical.into_bytes())
}

/// Cryptographic verification context for [`VerifiedReconciliationWitness::verify`].
#[derive(Clone, Copy)]
pub struct ReconciliationWitnessContext<'a> {
    /// Active cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Expected co-signature suite for the reconciliation evidence witness.
    pub expected_suite: SignatureSuite,
    /// Active cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Optional verified cryptographic profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified reduced-diversity profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional observed assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Ordered trusted reconciliation-witness component public keys.
    pub trusted_keys: &'a [TrustedComponentKey],
    /// Executor/agent component keys prohibited from acting as independent reconciliation
    /// witnesses (`trusted_keys` must be strictly disjoint by both `key_id` and `public_key`).
    pub disallowed_executor_keys: &'a [TrustedComponentKey],
    /// Pure-Rust signature verifier.
    pub signature_verifier: &'a dyn SignatureVerifier,
}

/// Opaque witness proving that a signed [`SignatureDomain::Evidence`] attestation verified that
/// an [`ExecutionState::Unknown`] or [`ExecutionState::Expired`] attempt did NOT apply any
/// destructive effect on the target.
///
/// Constructible exclusively via [`VerifiedReconciliationWitness::verify`]:
///
/// ```compile_fail
/// use munio_execution::runtime::VerifiedReconciliationWitness;
///
/// fn cannot_forge(w: VerifiedReconciliationWitness) {
///     let _ = VerifiedReconciliationWitness { ..w };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReconciliationWitness {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    lease_id: String,
    plan_digest: Sha512Digest,
    attempt: u32,
    evidence_digest: Sha512Digest,
    policy_decision: PolicyDecision,
}

impl VerifiedReconciliationWitness {
    /// Verify a co-signed [`SignatureDomain::Evidence`] reconciliation witness binding
    /// `(tenant_id, operation_id, step_id, target_id, lease_id, plan_digest, attempt,
    /// evidence_digest)` under witness keys disjoint from `ctx.disallowed_executor_keys`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers or attempt are invalid,
    /// [`ExecutionError::AuthDenied`] if `ctx.trusted_keys` overlaps
    /// `ctx.disallowed_executor_keys`, [`ExecutionError::IntegrityMismatch`] if
    /// `envelope.canonical_subject` mismatches the expected canonical subject, or
    /// [`ExecutionError::DeliverySignature`] if co-signature verification fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Reconciliation witness verification binds tenant, operation, step, target, lease, plan digest, attempt, and evidence digest"
    )]
    pub fn verify(
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        target_id: String,
        lease_id: String,
        plan_digest: Sha512Digest,
        attempt: u32,
        evidence_digest: Sha512Digest,
        envelope: &CoSignatureEnvelope,
        ctx: &ReconciliationWitnessContext<'_>,
    ) -> Result<Self, ExecutionError> {
        if ctx.trusted_keys.is_empty() {
            return Err(ExecutionError::AuthDenied(
                "reconciliation witness verification requires at least one trusted witness key",
            ));
        }
        if ctx.disallowed_executor_keys.is_empty() {
            return Err(ExecutionError::AuthDenied(
                "reconciliation witness verification requires a non-empty disallowed executor key set",
            ));
        }
        for wk in ctx.trusted_keys {
            for ek in ctx.disallowed_executor_keys {
                if wk.key_id == ek.key_id || wk.public_key == ek.public_key {
                    return Err(ExecutionError::AuthDenied(
                        "reconciliation witness key set must be disjoint from executor/agent keys",
                    ));
                }
            }
        }
        let expected_subject = encode_reconciliation_witness_subject(
            &tenant_id,
            &operation_id,
            &step_id,
            &target_id,
            &lease_id,
            plan_digest,
            attempt,
            evidence_digest,
        )?;
        if envelope.canonical_subject != expected_subject {
            return Err(ExecutionError::IntegrityMismatch(
                "reconciliation witness canonical subject does not match bound step parameters",
            ));
        }
        let policy_decision = verify_cosignature_envelope_with_policy(
            envelope,
            ctx.crypto_profile,
            SignatureDomain::Evidence,
            ctx.expected_suite,
            ctx.profile_epoch,
            ctx.profile_selection,
            ctx.profile_exception,
            ctx.expected_trust_root,
            ctx.observed_assurance_label,
            ctx.trusted_keys,
            ctx.signature_verifier,
        )?;
        Ok(Self {
            tenant_id,
            operation_id,
            step_id,
            target_id,
            lease_id,
            plan_digest,
            attempt,
            evidence_digest,
            policy_decision,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Bound logical operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Bound step identifier.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Bound target identifier.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Bound execution lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Bound canonical plan SHA-512 digest.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Attempt number proved not applied.
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// SHA-512 digest of the signed reconciliation evidence payload.
    #[must_use]
    pub const fn evidence_digest(&self) -> Sha512Digest {
        self.evidence_digest
    }

    /// Retained cryptographic policy decision from co-signature verification.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Immutable record of a single state transition executed by [`ExecutionRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionRecord {
    /// Previous lifecycle state.
    pub from: ExecutionState,
    /// Event applied.
    pub event: ExecutionEvent,
    /// Resulting lifecycle state.
    pub to: ExecutionState,
    /// Attempt counter after the transition.
    pub attempt: u32,
    /// Timestamp (Unix seconds) recorded by the caller.
    pub recorded_at_unix: u64,
    /// Verified evidence digest attached exclusively to
    /// [`ExecutionEvent::ReconcileToNotApplied`] and [`ExecutionEvent::PostconditionsVerified`].
    pub evidence_digest: Option<Sha512Digest>,
}

/// Durable checkpoint recorded when a running step initiates a planned host reboot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebootCheckpoint {
    /// Unique checkpoint identifier bound to the attempt.
    pub checkpoint_id: String,
    /// Attempt number that requested the reboot.
    pub attempt: u32,
    /// Boot counter or boot-epoch digest observed prior to reboot.
    pub pre_reboot_boot_digest: Sha512Digest,
    /// Timestamp (Unix seconds) when the reboot checkpoint was persisted.
    pub created_at_unix: u64,
    /// Optional domain-separated SHA-512 binding digest anchored when the checkpoint is recorded
    /// by the verified execution connector, cryptographically binding the consumed execution
    /// lease, cryptographic profile, and verified sealed-envelope references across crash
    /// recovery so post-reboot resumption cannot be forged.
    pub resume_binding_digest: Option<Sha512Digest>,
}

/// Immutable receipt produced once an execution attempt reaches a terminal outcome
/// (`succeeded`, `failed`, `canceled`, or `expired`).
///
/// Constructible exclusively via [`ExecutionRuntime::finalize_receipt`]:
///
/// ```compile_fail
/// use munio_execution::runtime::ExecutionReceipt;
///
/// fn cannot_forge(r: ExecutionReceipt) {
///     let _ = ExecutionReceipt { ..r };
/// }
/// ```
///
/// ```compile_fail
/// use munio_execution::runtime::ExecutionReceipt;
///
/// fn cannot_mutate(mut r: ExecutionReceipt) {
///     r.postconditions_verified = true;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    plan_digest: Sha512Digest,
    attempt: u32,
    terminal_state: ExecutionState,
    postconditions_verified: bool,
    evidence_digest: Sha512Digest,
    finalized_at_unix: u64,
}

impl ExecutionReceipt {
    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical operation identifier shared across retries.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Step identifier within the plan.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Plan digest bound to the executed step.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Attempt number that produced this receipt.
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Terminal lifecycle state.
    #[must_use]
    pub const fn terminal_state(&self) -> ExecutionState {
        self.terminal_state
    }

    /// Whether postconditions were independently verified (`true` only when `Succeeded`).
    #[must_use]
    pub const fn postconditions_verified(&self) -> bool {
        self.postconditions_verified
    }

    /// SHA-512 digest of the canonical evidence/output payload.
    #[must_use]
    pub const fn evidence_digest(&self) -> Sha512Digest {
        self.evidence_digest
    }

    /// Timestamp (Unix seconds) when the receipt was finalized.
    #[must_use]
    pub const fn finalized_at_unix(&self) -> u64 {
        self.finalized_at_unix
    }
}

/// Separate recovery/compensation record linking a failed or uncertain original operation to a
/// newly authorized compensating operation without rewriting prior history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRecord {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Original operation identifier being compensated.
    pub original_operation_id: String,
    /// Distinct new logical operation identifier for the compensating action.
    pub recovery_operation_id: String,
    /// Canonical reason identifier for recovery.
    pub reason_code: String,
    /// SHA-512 digest of the compensating plan.
    pub recovery_plan_digest: Sha512Digest,
    /// Timestamp (Unix seconds) when the recovery record was created.
    pub recorded_at_unix: u64,
}

impl RecoveryRecord {
    /// Construct a validated [`RecoveryRecord`] enforcing distinct original vs recovery operation
    /// identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers are invalid or equal.
    pub fn new(
        tenant_id: TenantId,
        original_operation_id: String,
        recovery_operation_id: String,
        reason_code: String,
        recovery_plan_digest: Sha512Digest,
        recorded_at_unix: u64,
    ) -> Result<Self, ExecutionError> {
        if tenant_id.is_nil() {
            return Err(ExecutionError::Validation(
                "tenant_id must not be the nil UUID",
            ));
        }
        if !is_canonical_identifier(&original_operation_id) {
            return Err(ExecutionError::Validation(
                "original_operation_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&recovery_operation_id) {
            return Err(ExecutionError::Validation(
                "recovery_operation_id must be a canonical identifier",
            ));
        }
        if original_operation_id == recovery_operation_id {
            return Err(ExecutionError::Validation(
                "recovery_operation_id must be distinct from original_operation_id",
            ));
        }
        if !is_canonical_identifier(&reason_code) {
            return Err(ExecutionError::Validation(
                "reason_code must be a canonical identifier",
            ));
        }
        Ok(Self {
            tenant_id,
            original_operation_id,
            recovery_operation_id,
            reason_code,
            recovery_plan_digest,
            recorded_at_unix,
        })
    }
}

/// Serializable durable snapshot of [`ExecutionRuntime`] enabling executor restart and
/// post-reboot rehydration with ledger-bound operation authorization, destructive-effect guard,
/// reconciliation witness, transition-history, and kernel-invariant verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRuntimeSnapshot {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical operation identifier shared across attempts.
    pub operation_id: String,
    /// Step identifier within the plan.
    pub step_id: String,
    /// Approved target identifier bound to this step.
    pub target_id: String,
    /// Bound execution lease identifier (`Some` for permit-backed runtimes).
    pub lease_id: Option<String>,
    /// Bound canonical plan SHA-512 digest.
    pub plan_digest: Sha512Digest,
    /// Initial lifecycle state at the beginning of `history` (`Draft` for attempt 1, or
    /// `Authorized` when starting a reconciled recovery attempt under a fresh lease).
    pub initial_state: ExecutionState,
    /// Initial attempt counter at the beginning of `history` (`0` for `Draft`, or the committed
    /// destructive attempt number `>= 2` for `Authorized`).
    pub initial_attempt: u32,
    /// Persisted lifecycle state.
    pub state: ExecutionState,
    /// Step retry/destructiveness classification.
    pub step_kind: OperationStepKind,
    /// Persisted attempt counter.
    pub attempt: u32,
    /// Whether postconditions were independently verified.
    pub postconditions_verified: bool,
    /// Destructive-effect application latch state.
    pub destructive_effect: DestructiveEffectStatus,
    /// Highest prerequisite checkpoint satisfied for this lifecycle state.
    pub prerequisite: PrerequisiteStage,
    /// Whether `Start` has executed for the current attempt.
    pub execution_started: bool,
    /// Active reboot checkpoint (mandatory and valid exclusively when
    /// `state == ExecutionState::AwaitingReboot`).
    pub active_reboot_checkpoint: Option<RebootCheckpoint>,
    /// Finalized immutable execution receipt, once emitted.
    pub finalized_receipt: Option<ExecutionReceipt>,
    /// Complete deterministic transition history from `initial_state` to `state`.
    pub history: Vec<TransitionRecord>,
}

/// Stateful per-step execution runtime coordinator backed by [`munio_kernel::exec_state::step`].
///
/// Constructible via [`ExecutionRuntime::from_permit`] (which derives `step_kind`, `target_id`,
/// `lease_id`, and durable destructive-effect binding exclusively from a verified, consumed
/// execution permit and its [`ExecutionPermitLedger`]) or
/// [`ExecutionRuntime::new_non_destructive`] for read-only/idempotent draft flows. Callers outside
/// this crate cannot construct an arbitrary-kind runtime:
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_execution::runtime::ExecutionRuntime;
/// use munio_kernel::exec_state::OperationStepKind;
///
/// fn cannot_call_unchecked_new(t: TenantId, d: Sha512Digest) {
///     let _ = ExecutionRuntime::new(
///         t,
///         String::from("op-alpha"),
///         String::from("action-alpha"),
///         String::from("target-alpha"),
///         None,
///         d,
///         OperationStepKind::NonDestructive,
///     );
/// }
/// ```
///
/// External callers likewise cannot invoke internal destructive-start or verification-completion
/// transitions directly; those must execute through [`crate::connector::execute_agentless_step`]:
///
/// ```compile_fail
/// use munio_execution::connector::ExecutionPermitLedger;
/// use munio_execution::runtime::ExecutionRuntime;
///
/// fn cannot_call_start_destructive(
///     rt: &mut ExecutionRuntime,
///     ledger: &mut dyn ExecutionPermitLedger,
/// ) {
///     let _ = rt.start_destructive(ledger, 1_700_000_000);
/// }
/// ```
///
/// ```compile_fail
/// use munio_execution::connector::ExecutionPermitLedger;
/// use munio_execution::runtime::ExecutionRuntime;
///
/// fn cannot_call_begin_verify_durable(
///     rt: &mut ExecutionRuntime,
///     ledger: &mut dyn ExecutionPermitLedger,
/// ) {
///     let _ = rt.begin_verify_durable(ledger, 1_700_000_000);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRuntime {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    lease_id: Option<String>,
    plan_digest: Sha512Digest,
    initial_state: ExecutionState,
    initial_attempt: u32,
    effect_guarded: bool,
    machine: ExecutionMachineState,
    active_reboot_checkpoint: Option<RebootCheckpoint>,
    finalized_receipt: Option<ExecutionReceipt>,
    history: Vec<TransitionRecord>,
    last_committed_history_digest: Option<Sha512Digest>,
    verified_postcondition_digest: Option<Sha512Digest>,
}

impl ExecutionRuntime {
    pub(crate) fn new(
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        target_id: String,
        lease_id: Option<String>,
        plan_digest: Sha512Digest,
        step_kind: OperationStepKind,
    ) -> Result<Self, ExecutionError> {
        if tenant_id.is_nil() {
            return Err(ExecutionError::Validation(
                "tenant_id must not be the nil UUID",
            ));
        }
        if !is_canonical_identifier(&operation_id) {
            return Err(ExecutionError::Validation(
                "operation_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&step_id) {
            return Err(ExecutionError::Validation(
                "step_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&target_id) {
            return Err(ExecutionError::Validation(
                "target_id must be a canonical identifier",
            ));
        }
        if let Some(ref lid) = lease_id
            && !is_canonical_identifier(lid)
        {
            return Err(ExecutionError::Validation(
                "lease_id must be a canonical identifier",
            ));
        }
        Ok(Self {
            tenant_id,
            operation_id,
            step_id,
            target_id,
            lease_id,
            plan_digest,
            initial_state: ExecutionState::Draft,
            initial_attempt: 0,
            effect_guarded: matches!(step_kind, OperationStepKind::Destructive),
            machine: ExecutionMachineState::new(step_kind),
            active_reboot_checkpoint: None,
            finalized_receipt: None,
            history: Vec::new(),
            last_committed_history_digest: None,
            verified_postcondition_digest: None,
        })
    }

    /// Construct a new [`ExecutionRuntime`] bound to a [`ConsumedExecutionPermit`] and its durable
    /// [`ExecutionPermitLedger`].
    ///
    /// Consults `permit_ledger` fail-closed before constructing the runtime:
    /// - verifies the durable [`crate::connector::OperationAuthorizationRecord`] and committed
    ///   [`StepPermitReplayKey`];
    /// - for [`OperationStepKind::Destructive`] permits, consults and binds the lease-independent
    ///   durable [`crate::connector::DestructiveEffectRecord`] via
    ///   [`ExecutionPermitLedger::bind_destructive_runtime`], rejecting already-bound permits,
    ///   stale leases, irreversible (`Applied`/`Completed`) effects, or missing prior
    ///   reconciliation decisions. On reconciled recovery attempts (`committed_attempts >= 2`),
    ///   initializes the runtime in [`ExecutionState::Authorized`] at `attempt = committed_attempts`
    ///   ready for [`ExecutionEvent::IssueLease`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers are non-canonical,
    /// [`ExecutionError::AuthDenied`] if the durable operation authorization mismatches, or
    /// [`ExecutionError::Conflict`] if the step permit is uncommitted or the durable
    /// destructive-effect guard blocks runtime construction.
    pub fn from_permit(
        permit: &ConsumedExecutionPermit,
        permit_ledger: &mut dyn ExecutionPermitLedger,
    ) -> Result<Self, ExecutionError> {
        let op_key = OperationAuthorizationKey {
            tenant_id: permit.tenant_id().clone(),
            operation_id: String::from(permit.operation_id()),
            plan_digest: permit.plan_digest(),
        };
        let Some(op_auth) = permit_ledger.get_operation_authorization(&op_key)? else {
            return Err(ExecutionError::AuthDenied(
                "consumed permit lacks a durable operation authorization record",
            ));
        };
        if op_auth.status != OperationAuthorizationStatus::Committed {
            return Err(ExecutionError::AuthDenied(
                "durable operation authorization is still pending quorum commit",
            ));
        }
        if op_auth.impact_class != permit.impact_class()
            || op_auth.auth_bounds != permit.auth_bounds()
            || op_auth.approved_actions.get(permit.step_id()) != Some(permit.verified_action())
        {
            return Err(ExecutionError::AuthDenied(
                "consumed permit does not match durable operation authorization record",
            ));
        }
        let step_replay_key = StepPermitReplayKey {
            tenant_id: permit.tenant_id().clone(),
            operation_id: String::from(permit.operation_id()),
            step_id: String::from(permit.step_id()),
            target_id: String::from(permit.target_id()),
            plan_digest: permit.plan_digest(),
            lease_id: String::from(permit.lease().lease_id()),
        };
        if !permit_ledger.is_step_permit_committed(&step_replay_key)? {
            return Err(ExecutionError::Conflict(
                "consumed execution permit is not committed in permit ledger",
            ));
        }

        let mut rt = Self::new(
            permit.tenant_id().clone(),
            String::from(permit.operation_id()),
            String::from(permit.step_id()),
            String::from(permit.target_id()),
            Some(String::from(permit.lease().lease_id())),
            permit.plan_digest(),
            permit.step_kind(),
        )?;

        rt.effect_guarded = permit.requires_effect_guard();

        if rt.effect_guarded {
            let effect_key = ActionEffectKey {
                tenant_id: permit.tenant_id().clone(),
                operation_id: String::from(permit.operation_id()),
                action_id: String::from(permit.step_id()),
                target_id: String::from(permit.target_id()),
                plan_digest: permit.plan_digest(),
            };
            let effect_rec =
                permit_ledger.bind_destructive_runtime(&effect_key, permit.lease().lease_id())?;
            if effect_rec.active_lease_id != permit.lease().lease_id()
                || effect_rec.status != DestructiveEffectStatus::PotentiallyApplied
                || effect_rec.committed_attempts == 0
                || effect_rec.execution_started
            {
                return Err(ExecutionError::Conflict(
                    "durable destructive-effect guard rejected runtime construction",
                ));
            }
            for prior_attempt in 1..effect_rec.committed_attempts {
                let prior_cleared = effect_rec
                    .prestart_aborted_attempts
                    .contains(&prior_attempt)
                    || permit_ledger
                        .get_reconciliation_decision(&effect_key, prior_attempt)?
                        .is_some();
                if !prior_cleared {
                    return Err(ExecutionError::Conflict(
                        "prior destructive attempt lacks a verified durable reconciliation decision or pre-start abort record",
                    ));
                }
            }
            if effect_rec.committed_attempts >= 2 {
                let machine = ExecutionMachineState::rehydrate(
                    ExecutionState::Authorized,
                    permit.step_kind(),
                    effect_rec.committed_attempts,
                    false,
                    DestructiveEffectStatus::NotStarted,
                    PrerequisiteStage::Authorized,
                    false,
                )?;
                rt.initial_state = ExecutionState::Authorized;
                rt.initial_attempt = effect_rec.committed_attempts;
                rt.machine = machine;
            }
        }

        Ok(rt)
    }

    /// Construct a new [`ExecutionRuntime`] strictly for read-only / non-destructive idempotent
    /// draft flows ([`OperationStepKind::NonDestructive`]).
    ///
    /// Destructive step runtimes must be constructed via [`Self::from_permit`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if `tenant_id` is nil or `operation_id`/`step_id`/
    /// `target_id` are not canonical identifiers.
    pub fn new_non_destructive(
        tenant_id: TenantId,
        operation_id: String,
        step_id: String,
        target_id: String,
        plan_digest: Sha512Digest,
    ) -> Result<Self, ExecutionError> {
        Self::new(
            tenant_id,
            operation_id,
            step_id,
            target_id,
            None,
            plan_digest,
            OperationStepKind::NonDestructive,
        )
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Step identifier.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Bound target identifier.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Bound execution lease identifier (`Some` for permit-backed runtimes).
    #[must_use]
    pub fn lease_id(&self) -> Option<&str> {
        self.lease_id.as_deref()
    }

    /// Bound plan digest.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Current pure state-machine snapshot.
    #[must_use]
    pub const fn machine(&self) -> ExecutionMachineState {
        self.machine
    }

    /// Export a durable [`ExecutionRuntimeSnapshot`] capturing the full execution state,
    /// target/lease bindings, destructive-effect latch, active reboot checkpoint, and transition
    /// history.
    #[must_use]
    pub fn snapshot(&self) -> ExecutionRuntimeSnapshot {
        ExecutionRuntimeSnapshot {
            tenant_id: self.tenant_id.clone(),
            operation_id: self.operation_id.clone(),
            step_id: self.step_id.clone(),
            target_id: self.target_id.clone(),
            lease_id: self.lease_id.clone(),
            plan_digest: self.plan_digest,
            initial_state: self.initial_state,
            initial_attempt: self.initial_attempt,
            state: self.machine.state(),
            step_kind: self.machine.step_kind(),
            attempt: self.machine.attempt(),
            postconditions_verified: self.machine.postconditions_verified(),
            destructive_effect: self.machine.destructive_effect(),
            prerequisite: self.machine.prerequisite(),
            execution_started: self.machine.execution_started(),
            active_reboot_checkpoint: self.active_reboot_checkpoint.clone(),
            finalized_receipt: self.finalized_receipt.clone(),
            history: self.history.clone(),
        }
    }

    /// Rehydrate an [`ExecutionRuntime`] from a persisted [`ExecutionRuntimeSnapshot`], binding
    /// every persisted classification, target, lease, destructive-effect status, and
    /// reconciliation transition against trusted durable records in `permit_ledger`, and replaying
    /// the recorded transition history through [`munio_kernel::exec_state::step`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Validation`] if identifiers, reboot checkpoint bindings, or
    /// replayed history diverge from the persisted state; [`ExecutionError::AuthDenied`] if the
    /// snapshot's operation authorization, target, action classification, or reconciliation
    /// witness records fail verification against `permit_ledger`; [`ExecutionError::Conflict`] if
    /// the bound lease or durable destructive-effect guard rejects the snapshot; or
    /// [`ExecutionError::ExecState`] if kernel rehydration or any recorded transition is illegal.
    pub fn rehydrate(
        snapshot: ExecutionRuntimeSnapshot,
        permit_ledger: &dyn ExecutionPermitLedger,
    ) -> Result<Self, ExecutionError> {
        if snapshot.tenant_id.is_nil() {
            return Err(ExecutionError::Validation(
                "tenant_id must not be the nil UUID",
            ));
        }
        if !is_canonical_identifier(&snapshot.operation_id) {
            return Err(ExecutionError::Validation(
                "operation_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&snapshot.step_id) {
            return Err(ExecutionError::Validation(
                "step_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&snapshot.target_id) {
            return Err(ExecutionError::Validation(
                "target_id must be a canonical identifier",
            ));
        }
        if let Some(ref lid) = snapshot.lease_id
            && !is_canonical_identifier(lid)
        {
            return Err(ExecutionError::Validation(
                "lease_id must be a canonical identifier",
            ));
        }
        if snapshot.history.len() > MAX_TRANSITION_HISTORY_LEN {
            return Err(ExecutionError::Validation(
                "execution transition history exceeds maximum length",
            ));
        }

        let op_key = OperationAuthorizationKey {
            tenant_id: snapshot.tenant_id.clone(),
            operation_id: snapshot.operation_id.clone(),
            plan_digest: snapshot.plan_digest,
        };
        let Some(op_auth) = permit_ledger.get_operation_authorization(&op_key)? else {
            return Err(ExecutionError::AuthDenied(
                "snapshot lacks a trusted durable operation authorization record",
            ));
        };
        if op_auth.status != OperationAuthorizationStatus::Committed {
            return Err(ExecutionError::AuthDenied(
                "snapshot references an uncommitted pending operation authorization record",
            ));
        }
        let Some(approved_action) = op_auth.approved_actions.get(&snapshot.step_id) else {
            return Err(ExecutionError::AuthDenied(
                "snapshot step_id is not authorized in durable operation record",
            ));
        };
        if approved_action.target() != snapshot.target_id {
            return Err(ExecutionError::AuthDenied(
                "snapshot target_id does not match durable operation authorization",
            ));
        }
        if approved_action.step_kind() != snapshot.step_kind {
            return Err(ExecutionError::AuthDenied(
                "snapshot step_kind does not match durable operation authorization",
            ));
        }
        let effect_guarded = requires_action_effect_guard(snapshot.step_kind, op_auth.impact_class);

        let (step_replay_key, durable_watermark) = if let Some(ref lid) = snapshot.lease_id {
            let replay_key = StepPermitReplayKey {
                tenant_id: snapshot.tenant_id.clone(),
                operation_id: snapshot.operation_id.clone(),
                step_id: snapshot.step_id.clone(),
                target_id: snapshot.target_id.clone(),
                plan_digest: snapshot.plan_digest,
                lease_id: lid.clone(),
            };
            if !permit_ledger.is_step_permit_committed(&replay_key)? {
                return Err(ExecutionError::Conflict(
                    "snapshot lease_id does not match a committed step permit",
                ));
            }
            let wm = permit_ledger.get_runtime_progress(&replay_key)?;
            if let Some(ref wm) = wm
                && (snapshot.attempt < wm.attempt
                    || (snapshot.attempt == wm.attempt && snapshot.history.len() < wm.history_len)
                    || (snapshot.attempt == wm.attempt
                        && snapshot.history.len() == wm.history_len
                        && snapshot.state != wm.last_state))
            {
                return Err(ExecutionError::Conflict(
                    "runtime snapshot is stale or rolled back relative to durable progress watermark",
                ));
            }
            (Some(replay_key), wm)
        } else if effect_guarded || snapshot.initial_attempt > 0 {
            return Err(ExecutionError::AuthDenied(
                "destructive or recovery snapshot requires a committed lease_id",
            ));
        } else {
            (None, None)
        };

        let effect_key = ActionEffectKey {
            tenant_id: snapshot.tenant_id.clone(),
            operation_id: snapshot.operation_id.clone(),
            action_id: snapshot.step_id.clone(),
            target_id: snapshot.target_id.clone(),
            plan_digest: snapshot.plan_digest,
        };

        let mut replayed = match (
            effect_guarded,
            snapshot.initial_state,
            snapshot.initial_attempt,
        ) {
            (_, ExecutionState::Draft, 0) => ExecutionMachineState::new(snapshot.step_kind),
            (true, ExecutionState::Authorized, initial_attempt) if initial_attempt >= 2 => {
                ExecutionMachineState::rehydrate(
                    ExecutionState::Authorized,
                    snapshot.step_kind,
                    initial_attempt,
                    false,
                    DestructiveEffectStatus::NotStarted,
                    PrerequisiteStage::Authorized,
                    false,
                )?
            }
            _ => {
                return Err(ExecutionError::Validation(
                    "invalid initial_state/initial_attempt for runtime snapshot",
                ));
            }
        };

        let destructive_guard = if effect_guarded {
            let Some(rec) = permit_ledger.get_destructive_effect(&effect_key)? else {
                return Err(ExecutionError::AuthDenied(
                    "destructive snapshot lacks a durable destructive-effect guard record",
                ));
            };
            if snapshot.lease_id.as_deref() != Some(rec.active_lease_id.as_str()) {
                return Err(ExecutionError::Conflict(
                    "destructive snapshot lease_id does not match active durable effect guard",
                ));
            }
            if !rec.runtime_bound {
                return Err(ExecutionError::Conflict(
                    "destructive snapshot references an unbound destructive-effect guard",
                ));
            }
            if snapshot.initial_attempt == 0 {
                if rec.committed_attempts != 1 {
                    return Err(ExecutionError::Conflict(
                        "initial draft destructive snapshot does not match durable attempt count",
                    ));
                }
            } else if snapshot.initial_attempt != rec.committed_attempts {
                return Err(ExecutionError::Conflict(
                    "recovery destructive snapshot initial_attempt does not match durable attempt count",
                ));
            } else {
                for prior_attempt in 1..snapshot.initial_attempt {
                    let prior_cleared = rec.prestart_aborted_attempts.contains(&prior_attempt)
                        || permit_ledger
                            .get_reconciliation_decision(&effect_key, prior_attempt)?
                            .is_some();
                    if !prior_cleared {
                        return Err(ExecutionError::AuthDenied(
                            "recovery destructive snapshot lacks durable reconciliation or pre-start abort for prior attempt",
                        ));
                    }
                }
            }
            let is_destructive = snapshot.step_kind == OperationStepKind::Destructive;
            match rec.status {
                DestructiveEffectStatus::Completed => {
                    let status_ok = if is_destructive {
                        snapshot.destructive_effect == DestructiveEffectStatus::Completed
                            && snapshot.execution_started
                    } else {
                        snapshot.state == ExecutionState::Succeeded
                    };
                    if !status_ok {
                        return Err(ExecutionError::Conflict(
                            "destructive snapshot downgrades completed durable effect guard",
                        ));
                    }
                }
                DestructiveEffectStatus::Applied => {
                    if is_destructive {
                        if !snapshot.destructive_effect.is_irreversible()
                            || !snapshot.execution_started
                        {
                            return Err(ExecutionError::Conflict(
                                "destructive snapshot downgrades applied durable effect guard",
                            ));
                        }
                        if snapshot.destructive_effect != DestructiveEffectStatus::Applied {
                            return Err(ExecutionError::Conflict(
                                "destructive snapshot exceeds applied durable effect guard",
                            ));
                        }
                    } else if !snapshot.execution_started
                        || !matches!(
                            snapshot.state,
                            ExecutionState::Verifying
                                | ExecutionState::Unknown
                                | ExecutionState::Failed
                                | ExecutionState::Expired
                                | ExecutionState::Canceled
                        )
                    {
                        return Err(ExecutionError::Conflict(
                            "effect-guarded snapshot conflicts with applied durable effect guard",
                        ));
                    }
                }
                DestructiveEffectStatus::PotentiallyApplied => {
                    if is_destructive {
                        let expected_snapshot_effect = if rec.execution_started {
                            DestructiveEffectStatus::PotentiallyApplied
                        } else {
                            DestructiveEffectStatus::NotStarted
                        };
                        if snapshot.execution_started != rec.execution_started
                            || snapshot.destructive_effect != expected_snapshot_effect
                        {
                            return Err(ExecutionError::Conflict(
                                "destructive snapshot conflicts with durable potentially-applied effect guard",
                            ));
                        }
                    } else if snapshot.execution_started != rec.execution_started
                        || matches!(
                            snapshot.state,
                            ExecutionState::Verifying | ExecutionState::Succeeded
                        )
                    {
                        return Err(ExecutionError::Conflict(
                            "effect-guarded snapshot conflicts with durable potentially-applied effect guard",
                        ));
                    }
                }
                DestructiveEffectStatus::NotStarted => {
                    if snapshot.destructive_effect != DestructiveEffectStatus::NotStarted {
                        return Err(ExecutionError::Conflict(
                            "destructive snapshot conflicts with cleared durable effect guard",
                        ));
                    }
                    if rec
                        .prestart_aborted_attempts
                        .contains(&rec.committed_attempts)
                    {
                        if rec.execution_started
                            || snapshot.execution_started
                            || !matches!(
                                snapshot.state,
                                ExecutionState::Failed
                                    | ExecutionState::Expired
                                    | ExecutionState::Blocked
                                    | ExecutionState::SafetyUnknown
                            )
                        {
                            return Err(ExecutionError::Conflict(
                                "pre-start aborted destructive snapshot must remain in a non-started rejection state",
                            ));
                        }
                    } else {
                        let ended_with_reconciliation =
                            snapshot.history.last().is_some_and(|last| {
                                last.event == ExecutionEvent::ReconcileToNotApplied
                                    && last.attempt == rec.committed_attempts
                            });
                        if snapshot.state != ExecutionState::Failed || !ended_with_reconciliation {
                            return Err(ExecutionError::Conflict(
                                "reconciled destructive snapshot must be in Failed state ending with ReconcileToNotApplied for committed_attempts",
                            ));
                        }
                    }
                }
            }
            Some(rec)
        } else {
            None
        };

        let machine = ExecutionMachineState::rehydrate(
            snapshot.state,
            snapshot.step_kind,
            snapshot.attempt,
            snapshot.postconditions_verified,
            snapshot.destructive_effect,
            snapshot.prerequisite,
            snapshot.execution_started,
        )?;
        match (&snapshot.active_reboot_checkpoint, snapshot.state) {
            (Some(cp), ExecutionState::AwaitingReboot) => {
                if !is_canonical_identifier(&cp.checkpoint_id) {
                    return Err(ExecutionError::Validation(
                        "reboot checkpoint_id must be a canonical identifier",
                    ));
                }
                if cp.attempt != snapshot.attempt {
                    return Err(ExecutionError::Validation(
                        "reboot checkpoint attempt does not match snapshot attempt",
                    ));
                }
                let Some(last_rec) = snapshot.history.last() else {
                    return Err(ExecutionError::Validation(
                        "awaiting-reboot snapshot requires a RequestReboot transition record",
                    ));
                };
                if last_rec.event != ExecutionEvent::RequestReboot
                    || last_rec.recorded_at_unix != cp.created_at_unix
                {
                    return Err(ExecutionError::Validation(
                        "reboot checkpoint created_at_unix must match final RequestReboot transition timestamp",
                    ));
                }
                if effect_guarded && cp.resume_binding_digest.is_none() {
                    return Err(ExecutionError::Validation(
                        "destructive awaiting-reboot checkpoint requires a connector resume_binding_digest",
                    ));
                }
                if let Some(ref step_key) = step_replay_key {
                    let durable_cp = permit_ledger.get_reboot_checkpoint(step_key)?;
                    if durable_cp.as_ref() != Some(cp) {
                        return Err(ExecutionError::Conflict(
                            "awaiting-reboot snapshot does not match durable reboot checkpoint",
                        ));
                    }
                }
            }
            (Some(_), _) => {
                return Err(ExecutionError::Validation(
                    "active reboot checkpoint is only valid in awaiting-reboot state",
                ));
            }
            (None, ExecutionState::AwaitingReboot) => {
                return Err(ExecutionError::Validation(
                    "awaiting-reboot state requires an active reboot checkpoint",
                ));
            }
            (None, _) => {
                if let Some(ref step_key) = step_replay_key
                    && permit_ledger.get_reboot_checkpoint(step_key)?.is_some()
                {
                    return Err(ExecutionError::Conflict(
                        "non-reboot snapshot conflicts with active durable reboot checkpoint",
                    ));
                }
            }
        }

        let mut last_recorded_at: Option<u64> = None;
        let mut verified_postcondition_digest: Option<Sha512Digest> = None;
        for rec in &snapshot.history {
            if let Some(prev_ts) = last_recorded_at
                && rec.recorded_at_unix < prev_ts
            {
                return Err(ExecutionError::Validation(
                    "transition history recorded_at_unix must be monotonically non-decreasing",
                ));
            }
            last_recorded_at = Some(rec.recorded_at_unix);
            if rec.from != replayed.state() {
                return Err(ExecutionError::Validation(
                    "transition history from-state is discontinuous",
                ));
            }
            if rec.event == ExecutionEvent::ReconcileToNotApplied {
                let Some(ev_digest) = rec.evidence_digest else {
                    return Err(ExecutionError::Validation(
                        "reconcile-to-not-applied transition history requires an evidence digest",
                    ));
                };
                if effect_guarded {
                    let Some(durable_rec) =
                        permit_ledger.get_reconciliation_decision(&effect_key, rec.attempt)?
                    else {
                        return Err(ExecutionError::AuthDenied(
                            "reconcile-to-not-applied transition lacks a trusted durable reconciliation witness record",
                        ));
                    };
                    if durable_rec.evidence_digest != ev_digest {
                        return Err(ExecutionError::AuthDenied(
                            "reconcile-to-not-applied evidence digest does not match durable reconciliation witness record",
                        ));
                    }
                    if let Some(ref guard) = destructive_guard
                        && rec.attempt == guard.committed_attempts
                        && durable_rec.lease_id != guard.active_lease_id
                    {
                        return Err(ExecutionError::AuthDenied(
                            "reconcile-to-not-applied durable witness lease does not match active effect guard",
                        ));
                    }
                } else {
                    let Some(ref step_key) = step_replay_key else {
                        return Err(ExecutionError::AuthDenied(
                            "non-destructive reconcile-to-not-applied transition requires a committed lease_id",
                        ));
                    };
                    let Some(durable_rec) =
                        permit_ledger.get_step_reconciliation_decision(step_key, rec.attempt)?
                    else {
                        return Err(ExecutionError::AuthDenied(
                            "reconcile-to-not-applied transition lacks a trusted durable reconciliation witness record",
                        ));
                    };
                    if durable_rec.evidence_digest != ev_digest {
                        return Err(ExecutionError::AuthDenied(
                            "reconcile-to-not-applied evidence digest does not match durable reconciliation witness record",
                        ));
                    }
                    if durable_rec.lease_id != step_key.lease_id {
                        return Err(ExecutionError::AuthDenied(
                            "reconcile-to-not-applied durable witness lease does not match committed step lease",
                        ));
                    }
                }
            } else if rec.event == ExecutionEvent::PostconditionsVerified {
                let Some(ev_digest) = rec.evidence_digest else {
                    return Err(ExecutionError::Validation(
                        "postconditions-verified transition history requires an evidence digest",
                    ));
                };
                if step_replay_key.is_none() {
                    return Err(ExecutionError::AuthDenied(
                        "postconditions-verified transition requires a committed lease_id",
                    ));
                }
                verified_postcondition_digest = Some(ev_digest);
            } else if rec.evidence_digest.is_some() {
                return Err(ExecutionError::Validation(
                    "only reconcile-to-not-applied and postconditions-verified transitions may carry evidence digests",
                ));
            }
            if effect_guarded
                && matches!(
                    rec.event,
                    ExecutionEvent::Retry | ExecutionEvent::SafetyCleared
                )
            {
                return Err(ExecutionError::Conflict(
                    "destructive retries require a fresh consumed permit via ExecutionRuntime::from_permit",
                ));
            }
            let next = step(replayed, rec.event)?;
            if rec.to != next.state() || rec.attempt != next.attempt() {
                return Err(ExecutionError::Validation(
                    "transition history does not match deterministic kernel output",
                ));
            }
            replayed = next;
        }
        if replayed != machine {
            return Err(ExecutionError::Validation(
                "snapshot machine state does not match replayed transition history",
            ));
        }
        if machine.postconditions_verified() && verified_postcondition_digest.is_none() {
            return Err(ExecutionError::Validation(
                "postconditions-verified runtime snapshot lacks postcondition evidence digest",
            ));
        }
        if let Some(receipt) = &snapshot.finalized_receipt {
            if !snapshot.state.is_terminal() {
                return Err(ExecutionError::Validation(
                    "finalized receipt is only valid when runtime is in a terminal state",
                ));
            }
            if let Some(last_ts) = last_recorded_at
                && receipt.finalized_at_unix < last_ts
            {
                return Err(ExecutionError::Validation(
                    "finalized receipt timestamp must not precede last transition recorded_at_unix",
                ));
            }
            if receipt.tenant_id != snapshot.tenant_id
                || receipt.operation_id != snapshot.operation_id
                || receipt.step_id != snapshot.step_id
                || receipt.plan_digest != snapshot.plan_digest
                || receipt.attempt != snapshot.attempt
                || receipt.terminal_state != snapshot.state
                || receipt.postconditions_verified != snapshot.postconditions_verified
            {
                return Err(ExecutionError::Validation(
                    "finalized receipt does not match snapshot execution state",
                ));
            }
            if receipt.postconditions_verified
                && verified_postcondition_digest != Some(receipt.evidence_digest)
            {
                return Err(ExecutionError::AuthDenied(
                    "finalized receipt evidence_digest does not match verified postcondition witness",
                ));
            }
        }
        if step_replay_key.is_some() {
            match durable_watermark {
                Some(wm) => {
                    if snapshot.attempt > wm.attempt
                        || (snapshot.attempt == wm.attempt
                            && snapshot.history.len() > wm.history_len)
                    {
                        return Err(ExecutionError::Conflict(
                            "runtime snapshot exceeds durable progress watermark",
                        ));
                    }
                    let snapshot_history_digest = compute_runtime_history_digest(
                        snapshot.initial_state,
                        snapshot.initial_attempt,
                        &snapshot.history,
                    )?;
                    if snapshot_history_digest != wm.history_digest {
                        return Err(ExecutionError::Conflict(
                            "runtime snapshot transition history digest does not match durable watermark",
                        ));
                    }
                }
                None => {
                    if !snapshot.history.is_empty() {
                        return Err(ExecutionError::Conflict(
                            "runtime snapshot has uncommitted transitions without durable progress watermark",
                        ));
                    }
                }
            }
        }
        // Destructive attempt-count parity with `destructive_guard` is already established by the
        // `initial_attempt == 0 => committed_attempts == 1` / `initial_attempt == committed_attempts`
        // gate above, the prohibition of in-place `ExecutionEvent::Retry` for destructive steps,
        // and the `exec_state::step` transition rules (attempt only advances `0 -> 1` on initial
        // `Start` and never changes otherwise without `Retry`).
        if let Some(ref step_key) = step_replay_key {
            match (
                permit_ledger.get_finalized_receipt(step_key)?,
                &snapshot.finalized_receipt,
            ) {
                (Some(durable), Some(snap_receipt)) => {
                    if snap_receipt != &durable {
                        return Err(ExecutionError::Conflict(
                            "runtime snapshot finalized receipt conflicts with durable ledger record",
                        ));
                    }
                }
                (Some(_), None) => {
                    return Err(ExecutionError::Conflict(
                        "runtime snapshot omits durable finalized execution receipt",
                    ));
                }
                (None, Some(_)) => {
                    return Err(ExecutionError::Conflict(
                        "permit-backed runtime snapshot carries a finalized receipt absent from durable ledger",
                    ));
                }
                (None, None) => {}
            }
        }

        Ok(Self {
            tenant_id: snapshot.tenant_id,
            operation_id: snapshot.operation_id,
            step_id: snapshot.step_id,
            target_id: snapshot.target_id,
            lease_id: snapshot.lease_id,
            plan_digest: snapshot.plan_digest,
            initial_state: snapshot.initial_state,
            initial_attempt: snapshot.initial_attempt,
            effect_guarded,
            machine,
            active_reboot_checkpoint: snapshot.active_reboot_checkpoint,
            finalized_receipt: snapshot.finalized_receipt,
            history: snapshot.history,
            last_committed_history_digest: durable_watermark.map(|wm| wm.history_digest),
            verified_postcondition_digest,
        })
    }

    /// Returns `true` when this runtime is protected by a lease-independent durable action-effect
    /// guard (true for all destructive steps and all quorum-requiring impact classes).
    #[must_use]
    pub(crate) const fn is_effect_guarded(&self) -> bool {
        self.effect_guarded
    }

    /// Current execution lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ExecutionState {
        self.machine.state()
    }

    /// Current attempt counter.
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.machine.attempt()
    }

    /// Active reboot checkpoint, if currently awaiting reboot.
    #[must_use]
    pub const fn active_reboot_checkpoint(&self) -> Option<&RebootCheckpoint> {
        self.active_reboot_checkpoint.as_ref()
    }

    /// Finalized immutable execution receipt, if already emitted.
    #[must_use]
    pub const fn finalized_receipt(&self) -> Option<&ExecutionReceipt> {
        self.finalized_receipt.as_ref()
    }

    /// Immutable transition history recorded for this step.
    #[must_use]
    pub fn history(&self) -> &[TransitionRecord] {
        &self.history
    }

    /// SHA-512 evidence digest recorded when postconditions were verified via the connector, if
    /// any.
    #[must_use]
    pub const fn verified_postcondition_digest(&self) -> Option<Sha512Digest> {
        self.verified_postcondition_digest
    }

    /// Apply one deterministic [`ExecutionEvent`] via [`munio_kernel::exec_state::step`] on a
    /// lease-less non-destructive runtime.
    ///
    /// Permit-backed runtimes (`self.lease_id().is_some()`) MUST use [`Self::apply_durable`] so
    /// irreversible destructive-effect advancements, reboot-checkpoint clears, and progress
    /// watermarks are atomically committed to [`ExecutionPermitLedger`].
    ///
    /// Reboot lifecycle events (`RequestReboot`, `ResumeAfterRebootToRunning`, and
    /// `ResumeAfterRebootToVerifying`) are forbidden on this method and must be invoked through
    /// [`Self::checkpoint_reboot`] and [`Self::resume_from_reboot`]. Clearing a destructive latch
    /// via [`ExecutionEvent::ReconcileToNotApplied`] is likewise forbidden here and must go
    /// through [`Self::reconcile_to_not_applied`] with a [`VerifiedReconciliationWitness`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if the runtime is permit-backed, a gated lifecycle
    /// event is passed directly, or the runtime already finalized its receipt, or
    /// [`ExecutionError::ExecState`] if the kernel state machine rejects the transition.
    pub fn apply(
        &mut self,
        event: ExecutionEvent,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if self.lease_id.is_some() {
            return Err(ExecutionError::Conflict(
                "permit-backed execution runtimes must use apply_durable with an ExecutionPermitLedger",
            ));
        }
        self.validate_public_apply_event(event)?;
        self.apply_internal(event, now_unix)
    }

    /// Apply one deterministic [`ExecutionEvent`] via [`munio_kernel::exec_state::step`] while
    /// atomically committing any irreversible destructive-effect advancement (`Applied` /
    /// `Completed`), active reboot-checkpoint cleanup (for every ordinary exit from
    /// [`ExecutionState::AwaitingReboot`]), and monotonic [`RuntimeProgressWatermark`] into
    /// `permit_ledger` **before** mutating the in-memory runtime.
    ///
    /// Reboot lifecycle events (`RequestReboot`, `ResumeAfterRebootToRunning`, and
    /// `ResumeAfterRebootToVerifying`) must still use [`Self::checkpoint_reboot`] and
    /// [`Self::resume_from_reboot`]; [`ExecutionEvent::ReconcileToNotApplied`] must use
    /// [`Self::reconcile_to_not_applied`]; verification transitions
    /// ([`ExecutionEvent::BeginVerify`] / [`ExecutionEvent::PostconditionsVerified`]) and
    /// destructive [`ExecutionEvent::Start`] must be driven exclusively by the verified execution
    /// connector ([`crate::connector::execute_agentless_step`]); and destructive
    /// [`ExecutionEvent::Retry`] requires a fresh consumed permit via [`Self::from_permit`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if a gated lifecycle event is passed directly, if
    /// the runtime already finalized its receipt, or if atomic ledger persistence fails;
    /// [`ExecutionError::Validation`] if `now_unix` regresses or history reaches
    /// [`MAX_TRANSITION_HISTORY_LEN`]; or [`ExecutionError::ExecState`] if the kernel state
    /// machine rejects the transition.
    pub fn apply_durable(
        &mut self,
        event: ExecutionEvent,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        self.validate_public_apply_event(event)?;
        self.apply_with_durable_progress(event, permit_ledger, now_unix)
    }

    fn validate_public_apply_event(&self, event: ExecutionEvent) -> Result<(), ExecutionError> {
        if matches!(
            event,
            ExecutionEvent::RequestReboot
                | ExecutionEvent::ResumeAfterRebootToRunning
                | ExecutionEvent::ResumeAfterRebootToVerifying
        ) {
            return Err(ExecutionError::Conflict(
                "reboot transitions must use checkpoint_reboot and resume_from_reboot",
            ));
        }
        if event == ExecutionEvent::ReconcileToNotApplied {
            return Err(ExecutionError::Conflict(
                "reconcile-to-not-applied transitions require a VerifiedReconciliationWitness via reconcile_to_not_applied",
            ));
        }
        if matches!(
            event,
            ExecutionEvent::BeginVerify | ExecutionEvent::PostconditionsVerified
        ) {
            return Err(ExecutionError::Conflict(
                "verification transitions must be driven by the verified execution connector",
            ));
        }
        if self.effect_guarded {
            if matches!(event, ExecutionEvent::Retry | ExecutionEvent::SafetyCleared) {
                return Err(ExecutionError::Conflict(
                    "destructive retries require a fresh consumed permit via ExecutionRuntime::from_permit",
                ));
            }
            if event == ExecutionEvent::Start {
                return Err(ExecutionError::Conflict(
                    "destructive start must be driven by the verified execution connector",
                ));
            }
        }
        Ok(())
    }

    fn ensure_monotonic_timestamp(&self, now_unix: u64) -> Result<(), ExecutionError> {
        if let Some(last) = self.history.last()
            && now_unix < last.recorded_at_unix
        {
            return Err(ExecutionError::Validation(
                "transition recorded_at_unix must be monotonically non-decreasing",
            ));
        }
        Ok(())
    }

    fn ensure_history_capacity(&self, additional: usize) -> Result<(), ExecutionError> {
        if self.history.len().saturating_add(additional) > MAX_TRANSITION_HISTORY_LEN {
            return Err(ExecutionError::Validation(
                "execution transition history exceeds maximum length",
            ));
        }
        Ok(())
    }

    fn step_replay_key(&self) -> Option<StepPermitReplayKey> {
        self.lease_id.as_ref().map(|lid| StepPermitReplayKey {
            tenant_id: self.tenant_id.clone(),
            operation_id: self.operation_id.clone(),
            step_id: self.step_id.clone(),
            target_id: self.target_id.clone(),
            plan_digest: self.plan_digest,
            lease_id: lid.clone(),
        })
    }

    fn action_effect_key(&self) -> ActionEffectKey {
        ActionEffectKey {
            tenant_id: self.tenant_id.clone(),
            operation_id: self.operation_id.clone(),
            action_id: self.step_id.clone(),
            target_id: self.target_id.clone(),
            plan_digest: self.plan_digest,
        }
    }

    /// Apply a state transition in-crate while atomically persisting any irreversible
    /// destructive-effect advancement (`Applied` / `Completed`), active reboot-checkpoint cleanup
    /// on ordinary exit from [`ExecutionState::AwaitingReboot`], and the monotonic
    /// [`RuntimeProgressWatermark`] into `permit_ledger` **before** mutating the in-memory
    /// runtime.
    pub(crate) fn apply_with_durable_progress(
        &mut self,
        event: ExecutionEvent,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let from = self.machine.state();
        let next = step(self.machine, event)?;
        let advance_status = if self.machine.step_kind() == OperationStepKind::Destructive {
            next.destructive_effect()
                .is_irreversible()
                .then_some(next.destructive_effect())
        } else if self.effect_guarded {
            if next.state() == ExecutionState::Succeeded {
                Some(DestructiveEffectStatus::Completed)
            } else if next.state() == ExecutionState::Verifying {
                Some(DestructiveEffectStatus::Applied)
            } else {
                None
            }
        } else {
            None
        };
        let destructive_update = if let Some(status) = advance_status {
            let Some(ref lid) = self.lease_id else {
                return Err(ExecutionError::Conflict(
                    "destructive runtime lacks a bound lease_id",
                ));
            };
            Some(DurableDestructiveUpdate::Advance {
                effect_key: self.action_effect_key(),
                lease_id: lid.as_str(),
                status,
            })
        } else {
            None
        };
        let reboot_checkpoint = if from == ExecutionState::AwaitingReboot
            && next.state() != ExecutionState::AwaitingReboot
        {
            let Some(ref cp) = self.active_reboot_checkpoint else {
                return Err(ExecutionError::Conflict(
                    "awaiting-reboot runtime lacks an active reboot checkpoint",
                ));
            };
            RebootCheckpointUpdate::Clear {
                checkpoint_id: cp.checkpoint_id.as_str(),
            }
        } else {
            RebootCheckpointUpdate::None
        };
        let record = TransitionRecord {
            from,
            event,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest: None,
        };
        let mut committed_digest = self.last_committed_history_digest;
        if let Some(step_key) = self.step_replay_key() {
            let history_digest = compute_runtime_history_digest_with_extra(
                self.initial_state,
                self.initial_attempt,
                &self.history,
                core::slice::from_ref(&record),
            )?;
            let wm = RuntimeProgressWatermark {
                attempt: next.attempt(),
                history_len: self.history.len().saturating_add(1),
                last_state: next.state(),
                history_digest,
            };
            let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
                step_key,
                destructive_update,
                reboot_checkpoint,
                previous_history_digest: self.last_committed_history_digest,
                watermark: wm,
            })?;
            committed_digest = Some(history_digest);
        }
        self.machine = next;
        if next.state() != ExecutionState::AwaitingReboot {
            self.active_reboot_checkpoint = None;
        }
        self.last_committed_history_digest = committed_digest;
        self.history.push(record);
        Ok(next.state())
    }

    /// Enter [`ExecutionState::Verifying`] from inside the verified execution connector,
    /// atomically persisting any destructive `Applied` latch and durable history-digest watermark.
    pub(crate) fn begin_verify_durable(
        &mut self,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        self.apply_with_durable_progress(ExecutionEvent::BeginVerify, permit_ledger, now_unix)
    }

    /// Transition from [`ExecutionState::Verifying`] to [`ExecutionState::Succeeded`] ONLY after
    /// verifying a crate-internal [`VerifiedPostconditionWitness`] minted by
    /// [`crate::connector::execute_agentless_step`] and atomically persisting the `Completed`
    /// latch (for destructive steps) and history-digest progress watermark.
    pub(crate) fn complete_postconditions_verified(
        &mut self,
        witness: &VerifiedPostconditionWitness,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if witness.tenant_id() != &self.tenant_id
            || witness.operation_id() != self.operation_id
            || witness.step_id() != self.step_id
            || witness.target_id() != self.target_id
            || self.lease_id.as_deref() != Some(witness.lease_id())
            || witness.plan_digest() != self.plan_digest
            || witness.attempt() != self.machine.attempt()
        {
            return Err(ExecutionError::AuthDenied(
                "postcondition witness does not match runtime identity, target, lease, or attempt",
            ));
        }
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let Some(step_key) = self.step_replay_key() else {
            return Err(ExecutionError::AuthDenied(
                "postcondition completion requires a permit-backed execution runtime with a bound lease_id",
            ));
        };
        let from = self.machine.state();
        let next = step(self.machine, ExecutionEvent::PostconditionsVerified)?;
        let lease_id_owned = step_key.lease_id.clone();
        let destructive_update = if self.effect_guarded {
            Some(DurableDestructiveUpdate::Advance {
                effect_key: self.action_effect_key(),
                lease_id: lease_id_owned.as_str(),
                status: DestructiveEffectStatus::Completed,
            })
        } else {
            None
        };
        let record = TransitionRecord {
            from,
            event: ExecutionEvent::PostconditionsVerified,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest: Some(witness.evidence_digest()),
        };
        let history_digest = compute_runtime_history_digest_with_extra(
            self.initial_state,
            self.initial_attempt,
            &self.history,
            core::slice::from_ref(&record),
        )?;
        let wm = RuntimeProgressWatermark {
            attempt: next.attempt(),
            history_len: self.history.len().saturating_add(1),
            last_state: next.state(),
            history_digest,
        };
        let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
            step_key,
            destructive_update,
            reboot_checkpoint: RebootCheckpointUpdate::None,
            previous_history_digest: self.last_committed_history_digest,
            watermark: wm,
        })?;
        self.machine = next;
        self.active_reboot_checkpoint = None;
        self.verified_postcondition_digest = Some(witness.evidence_digest());
        self.last_committed_history_digest = Some(history_digest);
        self.history.push(record);
        Ok(next.state())
    }

    /// Start a [`OperationStepKind::Destructive`] execution attempt ONLY after atomically
    /// verifying and durably persisting the started marker and progress watermark in
    /// `permit_ledger` (requiring guard status [`DestructiveEffectStatus::PotentiallyApplied`],
    /// `runtime_bound`, matching `active_lease_id`, matching `committed_attempts == attempt`, and
    /// no prior start for this attempt).
    ///
    /// Crate-private so callers outside `munio-execution` cannot bypass the full pre-start
    /// appraisal, live horizon, and connector session checks in
    /// [`crate::connector::execute_agentless_step`].
    pub(crate) fn start_destructive(
        &mut self,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if !self.effect_guarded {
            return Err(ExecutionError::Conflict(
                "start_destructive is only valid for destructive execution runtimes",
            ));
        }
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let Some(step_key) = self.step_replay_key() else {
            return Err(ExecutionError::Conflict(
                "destructive runtime lacks a bound lease_id",
            ));
        };
        let from = self.machine.state();
        let next = step(self.machine, ExecutionEvent::Start)?;
        let effect_key = self.action_effect_key();
        let lease_id = step_key.lease_id.clone();
        let record = TransitionRecord {
            from,
            event: ExecutionEvent::Start,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest: None,
        };
        let history_digest = compute_runtime_history_digest_with_extra(
            self.initial_state,
            self.initial_attempt,
            &self.history,
            core::slice::from_ref(&record),
        )?;
        let wm = RuntimeProgressWatermark {
            attempt: next.attempt(),
            history_len: self.history.len().saturating_add(1),
            last_state: next.state(),
            history_digest,
        };
        let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
            step_key,
            destructive_update: Some(DurableDestructiveUpdate::MarkStarted {
                effect_key,
                lease_id: lease_id.as_str(),
                attempt: next.attempt(),
            }),
            reboot_checkpoint: RebootCheckpointUpdate::None,
            previous_history_digest: self.last_committed_history_digest,
            watermark: wm,
        })?;
        self.machine = next;
        self.active_reboot_checkpoint = None;
        self.last_committed_history_digest = Some(history_digest);
        self.history.push(record);
        Ok(next.state())
    }

    /// Record post-start uncertainty (`Start` followed by `ConnectionLost` -> [`ExecutionState::Unknown`])
    /// when a destructive start marker was durably persisted despite an error returned by
    /// `commit_runtime_transition`, keeping the in-memory runtime aligned with the durable guard
    /// while preserving strict runtime-history compare-and-swap semantics.
    pub(crate) fn record_uncertain_destructive_start(
        &mut self,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        start_ts: u64,
        failure_ts: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if !self.effect_guarded {
            return Err(ExecutionError::Conflict(
                "record_uncertain_destructive_start is only valid for destructive execution runtimes",
            ));
        }
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        if failure_ts < start_ts {
            return Err(ExecutionError::Validation(
                "uncertain destructive start failure timestamp must not precede start timestamp",
            ));
        }
        self.ensure_monotonic_timestamp(start_ts)?;
        self.ensure_history_capacity(2)?;
        let from_start = self.machine.state();
        let started = step(self.machine, ExecutionEvent::Start)?;
        let unknown = step(started, ExecutionEvent::ConnectionLost)?;
        let start_record = TransitionRecord {
            from: from_start,
            event: ExecutionEvent::Start,
            to: started.state(),
            attempt: started.attempt(),
            recorded_at_unix: start_ts,
            evidence_digest: None,
        };
        let lost_record = TransitionRecord {
            from: started.state(),
            event: ExecutionEvent::ConnectionLost,
            to: unknown.state(),
            attempt: unknown.attempt(),
            recorded_at_unix: failure_ts,
            evidence_digest: None,
        };
        let extra = [start_record, lost_record];
        let mut committed_digest = self.last_committed_history_digest;
        if let Some(step_key) = self.step_replay_key() {
            let expected_post_start_digest = compute_runtime_history_digest_with_extra(
                self.initial_state,
                self.initial_attempt,
                &self.history,
                core::slice::from_ref(&extra[0]),
            )?;
            let durable_wm = permit_ledger.get_runtime_progress(&step_key)?;
            let previous_history_digest = match (durable_wm, self.last_committed_history_digest) {
                (None, None) => None,
                (Some(wm), Some(local)) if wm.history_digest == local => Some(local),
                (Some(wm), _)
                    if wm.history_digest == expected_post_start_digest
                        && wm.history_len == self.history.len().saturating_add(1)
                        && wm.last_state == started.state()
                        && wm.attempt == started.attempt() =>
                {
                    Some(expected_post_start_digest)
                }
                _ => {
                    return Err(ExecutionError::Conflict(
                        "durable runtime history diverged from local history before uncertain destructive start reconciliation",
                    ));
                }
            };
            let history_digest = compute_runtime_history_digest_with_extra(
                self.initial_state,
                self.initial_attempt,
                &self.history,
                &extra,
            )?;
            let wm = RuntimeProgressWatermark {
                attempt: unknown.attempt(),
                history_len: self.history.len().saturating_add(2),
                last_state: unknown.state(),
                history_digest,
            };
            let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
                step_key,
                destructive_update: None,
                reboot_checkpoint: RebootCheckpointUpdate::None,
                previous_history_digest,
                watermark: wm,
            })?;
            committed_digest = Some(history_digest);
        }
        self.machine = unknown;
        self.active_reboot_checkpoint = None;
        self.last_committed_history_digest = committed_digest;
        self.history.extend(extra);
        Ok(unknown.state())
    }

    /// Transition from [`ExecutionState::Unknown`] or started [`ExecutionState::Failed`],
    /// [`ExecutionState::Expired`], [`ExecutionState::Blocked`], or
    /// [`ExecutionState::SafetyUnknown`] to [`ExecutionState::Failed`] while clearing the
    /// destructive-effect latch ONLY after presenting a cryptographically verified
    /// [`VerifiedReconciliationWitness`] bound to this exact `(tenant_id, operation_id, step_id,
    /// target_id, lease_id, plan_digest, attempt)` and atomically persisting the reconciliation
    /// decision and progress watermark in `permit_ledger`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::AuthDenied`] if the witness identity, target, lease, or attempt
    /// does not match this runtime or the durable ledger authorization,
    /// [`ExecutionError::Conflict`] if a receipt is already finalized or the durable effect guard
    /// is irreversible, [`ExecutionError::Validation`] if `now_unix` regresses or history reaches
    /// [`MAX_TRANSITION_HISTORY_LEN`], or [`ExecutionError::ExecState`] if not currently in a
    /// reconcilable state.
    pub fn reconcile_to_not_applied(
        &mut self,
        witness: &VerifiedReconciliationWitness,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if witness.tenant_id != self.tenant_id
            || witness.operation_id != self.operation_id
            || witness.step_id != self.step_id
            || witness.target_id != self.target_id
            || self.lease_id.as_deref() != Some(witness.lease_id.as_str())
            || witness.plan_digest != self.plan_digest
            || witness.attempt != self.machine.attempt()
        {
            return Err(ExecutionError::AuthDenied(
                "reconciliation witness does not match runtime identity, target, lease, or attempt",
            ));
        }
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let Some(step_key) = self.step_replay_key() else {
            return Err(ExecutionError::AuthDenied(
                "reconciliation requires a permit-backed execution runtime with a bound lease_id",
            ));
        };
        let from = self.machine.state();
        let next = step(self.machine, ExecutionEvent::ReconcileToNotApplied)?;
        let effect_key = self.action_effect_key();
        let record = TransitionRecord {
            from,
            event: ExecutionEvent::ReconcileToNotApplied,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest: Some(witness.evidence_digest),
        };
        let history_digest = compute_runtime_history_digest_with_extra(
            self.initial_state,
            self.initial_attempt,
            &self.history,
            core::slice::from_ref(&record),
        )?;
        let wm = RuntimeProgressWatermark {
            attempt: next.attempt(),
            history_len: self.history.len().saturating_add(1),
            last_state: next.state(),
            history_digest,
        };
        let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
            step_key,
            destructive_update: Some(DurableDestructiveUpdate::RecordReconciliation {
                effect_key,
                witness,
                recorded_at_unix: now_unix,
            }),
            reboot_checkpoint: RebootCheckpointUpdate::None,
            previous_history_digest: self.last_committed_history_digest,
            watermark: wm,
        })?;
        self.machine = next;
        self.active_reboot_checkpoint = None;
        self.last_committed_history_digest = Some(history_digest);
        self.history.push(record);
        Ok(next.state())
    }

    /// Persist any irreversible destructive-effect advancement (`Applied` or `Completed`) from
    /// this runtime into `permit_ledger`.
    ///
    /// No-op for [`OperationStepKind::NonDestructive`] runtimes or destructive runtimes that
    /// have not yet reached an irreversible effect status.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if a destructive runtime lacks a bound lease or the
    /// durable guard rejects the update.
    pub fn sync_destructive_effect(
        &self,
        permit_ledger: &mut dyn ExecutionPermitLedger,
    ) -> Result<(), ExecutionError> {
        if !self.effect_guarded {
            return Ok(());
        }
        let status = if self.machine.step_kind() == OperationStepKind::Destructive {
            self.machine.destructive_effect()
        } else if self.machine.state() == ExecutionState::Succeeded {
            DestructiveEffectStatus::Completed
        } else if self.machine.state() == ExecutionState::Verifying {
            DestructiveEffectStatus::Applied
        } else {
            DestructiveEffectStatus::NotStarted
        };
        if !status.is_irreversible() {
            return Ok(());
        }
        let Some(ref lid) = self.lease_id else {
            return Err(ExecutionError::Conflict(
                "destructive runtime lacks a bound lease_id",
            ));
        };
        let effect_key = self.action_effect_key();
        permit_ledger.advance_destructive_effect(&effect_key, lid, status)
    }

    fn apply_internal(
        &mut self,
        event: ExecutionEvent,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        self.apply_internal_with_evidence(event, None, now_unix)
    }

    fn apply_internal_with_evidence(
        &mut self,
        event: ExecutionEvent,
        evidence_digest: Option<Sha512Digest>,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let from = self.machine.state();
        let next = step(self.machine, event)?;
        self.machine = next;
        self.active_reboot_checkpoint = None;
        self.history.push(TransitionRecord {
            from,
            event,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest,
        });
        Ok(next.state())
    }

    /// Transition a **non-destructive** runtime from `Running` to `AwaitingReboot`, durably
    /// anchoring the [`RebootCheckpoint`] (including `pre_reboot_boot_digest` and
    /// `created_at_unix`) and advancing the durable progress watermark in `permit_ledger` before
    /// mutating in-memory state.
    ///
    /// For [`OperationStepKind::Destructive`] runtimes, this method fails closed: destructive
    /// reboot checkpointing and post-reboot resumption MUST be driven by the verified execution
    /// connector ([`crate::connector::execute_agentless_step`] /
    /// [`crate::connector::resume_agentless_reboot`]) so boot identity and applied-effect state
    /// come from an authenticated connector session rather than unverified caller booleans.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `self.step_kind()` is
    /// [`OperationStepKind::Destructive`], a receipt is finalized, or durable checkpoint
    /// persistence fails; [`ExecutionError::Validation`] if `checkpoint_id` is non-canonical,
    /// `now_unix` regresses, or transition history exceeds [`MAX_TRANSITION_HISTORY_LEN`]; or
    /// [`ExecutionError::ExecState`] if not currently in [`ExecutionState::Running`].
    pub fn checkpoint_reboot(
        &mut self,
        checkpoint_id: String,
        pre_reboot_boot_digest: Sha512Digest,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<&RebootCheckpoint, ExecutionError> {
        if self.effect_guarded {
            return Err(ExecutionError::Conflict(
                "destructive reboot transitions must be driven by the verified execution connector",
            ));
        }
        self.checkpoint_reboot_durable(
            checkpoint_id,
            pre_reboot_boot_digest,
            None,
            permit_ledger,
            now_unix,
        )
    }

    pub(crate) fn checkpoint_reboot_durable(
        &mut self,
        checkpoint_id: String,
        pre_reboot_boot_digest: Sha512Digest,
        resume_binding_digest: Option<Sha512Digest>,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<&RebootCheckpoint, ExecutionError> {
        if !is_canonical_identifier(&checkpoint_id) {
            return Err(ExecutionError::Validation(
                "checkpoint_id must be a canonical identifier",
            ));
        }
        if self.effect_guarded && resume_binding_digest.is_none() {
            return Err(ExecutionError::Validation(
                "destructive reboot checkpoint requires a connector resume_binding_digest",
            ));
        }
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let from = self.machine.state();
        let next = step(self.machine, ExecutionEvent::RequestReboot)?;
        let checkpoint = RebootCheckpoint {
            checkpoint_id,
            attempt: next.attempt(),
            pre_reboot_boot_digest,
            created_at_unix: now_unix,
            resume_binding_digest,
        };
        let record = TransitionRecord {
            from,
            event: ExecutionEvent::RequestReboot,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest: None,
        };
        let mut committed_digest = self.last_committed_history_digest;
        if let Some(step_key) = self.step_replay_key() {
            let history_digest = compute_runtime_history_digest_with_extra(
                self.initial_state,
                self.initial_attempt,
                &self.history,
                core::slice::from_ref(&record),
            )?;
            let wm = RuntimeProgressWatermark {
                attempt: next.attempt(),
                history_len: self.history.len().saturating_add(1),
                last_state: next.state(),
                history_digest,
            };
            let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
                step_key,
                destructive_update: None,
                reboot_checkpoint: RebootCheckpointUpdate::Record(checkpoint.clone()),
                previous_history_digest: self.last_committed_history_digest,
                watermark: wm,
            })?;
            committed_digest = Some(history_digest);
        }
        self.machine = next;
        self.last_committed_history_digest = committed_digest;
        self.history.push(record);
        Ok(self.active_reboot_checkpoint.insert(checkpoint))
    }

    /// Resume a **non-destructive** runtime after a reboot checkpoint, verifying that
    /// `checkpoint_id` matches the active and durable checkpoint and that
    /// `post_reboot_boot_digest` changed relative to pre-reboot.
    ///
    /// For [`OperationStepKind::Destructive`] runtimes, this method fails closed: destructive
    /// post-reboot resumption MUST be driven by [`crate::connector::resume_agentless_reboot`]
    /// using an authenticated [`crate::connector::RebootBootObservation`] so callers cannot forge
    /// `effect_already_applied` or skip durable `Applied` latching.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if `self.step_kind()` is
    /// [`OperationStepKind::Destructive`], no matching checkpoint is active/durable, the host has
    /// not actually rebooted (identical boot digest), or durable ledger advancement fails;
    /// [`ExecutionError::Validation`] if `now_unix` regresses or history reaches
    /// [`MAX_TRANSITION_HISTORY_LEN`]; or [`ExecutionError::ExecState`] if the state transition
    /// fails.
    pub fn resume_from_reboot(
        &mut self,
        checkpoint_id: &str,
        post_reboot_boot_digest: Sha512Digest,
        effect_already_applied: bool,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if self.effect_guarded {
            return Err(ExecutionError::Conflict(
                "destructive reboot transitions must be driven by the verified execution connector",
            ));
        }
        self.resume_from_reboot_durable(
            checkpoint_id,
            post_reboot_boot_digest,
            effect_already_applied,
            permit_ledger,
            now_unix,
        )
    }

    pub(crate) fn resume_from_reboot_durable(
        &mut self,
        checkpoint_id: &str,
        post_reboot_boot_digest: Sha512Digest,
        effect_already_applied: bool,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        now_unix: u64,
    ) -> Result<ExecutionState, ExecutionError> {
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized",
            ));
        }
        self.ensure_monotonic_timestamp(now_unix)?;
        self.ensure_history_capacity(1)?;
        let Some(cp) = self.active_reboot_checkpoint.as_ref() else {
            return Err(ExecutionError::Conflict("no active reboot checkpoint"));
        };
        if cp.checkpoint_id != checkpoint_id {
            return Err(ExecutionError::Conflict("reboot checkpoint_id mismatch"));
        }
        if cp.pre_reboot_boot_digest == post_reboot_boot_digest {
            return Err(ExecutionError::Conflict(
                "host boot digest unchanged; reboot not confirmed",
            ));
        }
        let event = if effect_already_applied {
            ExecutionEvent::ResumeAfterRebootToVerifying
        } else {
            ExecutionEvent::ResumeAfterRebootToRunning
        };
        let from = self.machine.state();
        let next = step(self.machine, event)?;
        let record = TransitionRecord {
            from,
            event,
            to: next.state(),
            attempt: next.attempt(),
            recorded_at_unix: now_unix,
            evidence_digest: None,
        };
        let mut committed_digest = self.last_committed_history_digest;
        if let Some(step_key) = self.step_replay_key() {
            let durable_cp = permit_ledger.get_reboot_checkpoint(&step_key)?;
            if durable_cp.as_ref() != Some(cp) {
                return Err(ExecutionError::Conflict(
                    "active reboot checkpoint does not match durable ledger record",
                ));
            }
            let lease_id = step_key.lease_id.clone();
            let destructive_update = if self.effect_guarded && effect_already_applied {
                Some(DurableDestructiveUpdate::Advance {
                    effect_key: self.action_effect_key(),
                    lease_id: lease_id.as_str(),
                    status: DestructiveEffectStatus::Applied,
                })
            } else {
                None
            };
            let history_digest = compute_runtime_history_digest_with_extra(
                self.initial_state,
                self.initial_attempt,
                &self.history,
                core::slice::from_ref(&record),
            )?;
            let wm = RuntimeProgressWatermark {
                attempt: next.attempt(),
                history_len: self.history.len().saturating_add(1),
                last_state: next.state(),
                history_digest,
            };
            let _ = permit_ledger.commit_runtime_transition(RuntimeTransitionCommit {
                step_key,
                destructive_update,
                reboot_checkpoint: RebootCheckpointUpdate::Clear { checkpoint_id },
                previous_history_digest: self.last_committed_history_digest,
                watermark: wm,
            })?;
            committed_digest = Some(history_digest);
        }
        self.machine = next;
        self.active_reboot_checkpoint = None;
        self.last_committed_history_digest = committed_digest;
        self.history.push(record);
        Ok(next.state())
    }

    /// Emit and latch an immutable [`ExecutionReceipt`] once a lease-less non-destructive runtime
    /// is in a terminal state.
    ///
    /// Permit-backed runtimes (`self.lease_id().is_some()`) MUST use
    /// [`Self::finalize_receipt_durable`] so receipt finalization is durably recorded in
    /// [`ExecutionPermitLedger`] prior to latching in memory.
    ///
    /// Once finalized, the receipt cannot be overwritten or re-emitted and no further transitions
    /// may be applied to this runtime instance.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if the runtime is permit-backed, the step has not
    /// reached a terminal state, or a receipt has already been finalized, or
    /// [`ExecutionError::Validation`] if `finalized_at_unix` precedes the last transition.
    pub fn finalize_receipt(
        &mut self,
        evidence_digest: Sha512Digest,
        finalized_at_unix: u64,
    ) -> Result<&ExecutionReceipt, ExecutionError> {
        if self.lease_id.is_some() {
            return Err(ExecutionError::Conflict(
                "permit-backed execution runtimes must use finalize_receipt_durable with an ExecutionPermitLedger",
            ));
        }
        self.finalize_receipt_inner(evidence_digest, None, finalized_at_unix)
    }

    /// Durably record and latch an immutable [`ExecutionReceipt`] in `permit_ledger` once the
    /// runtime is in a terminal state.
    ///
    /// Persisting the receipt under the committed step permit key **before** latching it in
    /// memory prevents receipt omission, alteration, duplicate finalization, or post-finalization
    /// retry across process restarts.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError::Conflict`] if the step has not reached a terminal state, a
    /// receipt has already been finalized in memory or in `permit_ledger`, or ledger persistence
    /// fails; or [`ExecutionError::Validation`] if `finalized_at_unix` precedes the last
    /// transition timestamp.
    pub fn finalize_receipt_durable(
        &mut self,
        evidence_digest: Sha512Digest,
        permit_ledger: &mut dyn ExecutionPermitLedger,
        finalized_at_unix: u64,
    ) -> Result<&ExecutionReceipt, ExecutionError> {
        self.finalize_receipt_inner(evidence_digest, Some(permit_ledger), finalized_at_unix)
    }

    fn finalize_receipt_inner(
        &mut self,
        evidence_digest: Sha512Digest,
        permit_ledger: Option<&mut dyn ExecutionPermitLedger>,
        finalized_at_unix: u64,
    ) -> Result<&ExecutionReceipt, ExecutionError> {
        if !self.machine.state().is_terminal() {
            return Err(ExecutionError::Conflict(
                "cannot finalize execution receipt before reaching a terminal state",
            ));
        }
        if self.finalized_receipt.is_some() {
            return Err(ExecutionError::Conflict(
                "execution receipt has already been finalized",
            ));
        }
        if let Some(last) = self.history.last()
            && finalized_at_unix < last.recorded_at_unix
        {
            return Err(ExecutionError::Validation(
                "finalized receipt timestamp must not precede last transition recorded_at_unix",
            ));
        }
        if self.machine.postconditions_verified()
            && self.verified_postcondition_digest != Some(evidence_digest)
        {
            return Err(ExecutionError::AuthDenied(
                "finalized receipt evidence_digest does not match verified postcondition witness",
            ));
        }
        let receipt = ExecutionReceipt {
            tenant_id: self.tenant_id.clone(),
            operation_id: self.operation_id.clone(),
            step_id: self.step_id.clone(),
            plan_digest: self.plan_digest,
            attempt: self.machine.attempt(),
            terminal_state: self.machine.state(),
            postconditions_verified: self.machine.postconditions_verified(),
            evidence_digest,
            finalized_at_unix,
        };
        if let Some(step_key) = self.step_replay_key() {
            let Some(ledger) = permit_ledger else {
                return Err(ExecutionError::Conflict(
                    "permit-backed execution runtimes require a durable permit ledger to finalize receipts",
                ));
            };
            let Some(wm) = ledger.get_runtime_progress(&step_key)? else {
                return Err(ExecutionError::Conflict(
                    "cannot finalize execution receipt without durable runtime progress watermark",
                ));
            };
            let expected_history_digest = compute_runtime_history_digest(
                self.initial_state,
                self.initial_attempt,
                &self.history,
            )?;
            if wm.attempt != self.machine.attempt()
                || wm.history_len != self.history.len()
                || wm.last_state != self.machine.state()
                || wm.history_digest != expected_history_digest
            {
                return Err(ExecutionError::Conflict(
                    "execution runtime state does not match durable progress watermark",
                ));
            }
            ledger.record_finalized_receipt(&step_key, receipt.clone())?;
        }
        Ok(self.finalized_receipt.insert(receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InMemoryExecutionPermitLedger;
    use crate::connector::StepPermitReservation;

    fn test_reservation(now_unix: u64) -> StepPermitReservation {
        StepPermitReservation {
            owner_executor_id: String::from("exec-unit-test"),
            reserved_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(300),
        }
    }

    fn commit_test_step_permit(
        ledger: &mut InMemoryExecutionPermitLedger,
        key: &StepPermitReplayKey,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        let token = ledger.reserve_step_permit_owned(key, test_reservation(now_unix))?;
        ledger.commit_step_permit(key, token, now_unix)
    }

    fn commit_test_destructive_permit(
        ledger: &mut InMemoryExecutionPermitLedger,
        step_key: &StepPermitReplayKey,
        effect_key: &ActionEffectKey,
        lease_id: &str,
        now_unix: u64,
    ) -> Result<(), ExecutionError> {
        let permit_token =
            ledger.reserve_step_permit_owned(step_key, test_reservation(now_unix))?;
        let effect_token = ledger.reserve_destructive_effect(
            effect_key,
            lease_id,
            now_unix,
            now_unix.saturating_add(300),
        )?;
        let _ = ledger.commit_step_permit_and_destructive_effect(
            step_key,
            permit_token,
            effect_key,
            lease_id,
            effect_token,
            now_unix,
        )?;
        Ok(())
    }

    #[test]
    fn apply_with_durable_progress_clears_active_reboot_checkpoint_on_exit()
    -> Result<(), ExecutionError> {
        let tenant = TenantId::from_bytes([0x44; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x55; 64]);
        let boot_digest = Sha512Digest::from_bytes([0x66; 64]);
        let mut ledger = InMemoryExecutionPermitLedger::new();
        let mut rt = ExecutionRuntime::new_non_destructive(
            tenant,
            String::from("op-durable-clear"),
            String::from("s-1"),
            String::from("host-01"),
            plan_digest,
        )?;
        let _ = rt.apply(ExecutionEvent::Evaluate, 10)?;
        let _ = rt.apply(ExecutionEvent::AuthorizeDirectly, 11)?;
        let _ = rt.apply(ExecutionEvent::IssueLease, 12)?;
        let _ = rt.apply(ExecutionEvent::StageInputs, 13)?;
        let _ = rt.apply(ExecutionEvent::Start, 14)?;
        let _ = rt.checkpoint_reboot(String::from("cp-clear"), boot_digest, &mut ledger, 15)?;
        assert!(rt.active_reboot_checkpoint().is_some());

        let next = rt.apply_with_durable_progress(ExecutionEvent::Cancel, &mut ledger, 16)?;
        assert_eq!(next, ExecutionState::Canceled);
        assert!(rt.active_reboot_checkpoint().is_none());
        Ok(())
    }

    #[test]
    fn leaseless_apply_clears_active_reboot_checkpoint_on_cancel() -> Result<(), ExecutionError> {
        let tenant = TenantId::from_bytes([0x45; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x56; 64]);
        let boot_digest = Sha512Digest::from_bytes([0x67; 64]);
        let mut ledger = InMemoryExecutionPermitLedger::new();
        let mut rt = ExecutionRuntime::new_non_destructive(
            tenant,
            String::from("op-leaseless-clear"),
            String::from("s-1"),
            String::from("host-01"),
            plan_digest,
        )?;
        let _ = rt.apply(ExecutionEvent::Evaluate, 10)?;
        let _ = rt.apply(ExecutionEvent::AuthorizeDirectly, 11)?;
        let _ = rt.apply(ExecutionEvent::IssueLease, 12)?;
        let _ = rt.apply(ExecutionEvent::StageInputs, 13)?;
        let _ = rt.apply(ExecutionEvent::Start, 14)?;
        let _ = rt.checkpoint_reboot(String::from("cp-clear-2"), boot_digest, &mut ledger, 15)?;
        assert!(rt.active_reboot_checkpoint().is_some());

        let next = rt.apply(ExecutionEvent::Cancel, 16)?;
        assert_eq!(next, ExecutionState::Canceled);
        assert!(rt.active_reboot_checkpoint().is_none());
        Ok(())
    }

    #[test]
    fn sync_destructive_effect_advances_durable_ledger_for_destructive_runtime()
    -> Result<(), ExecutionError> {
        use crate::connector::ActionEffectKey;

        let tenant = TenantId::from_bytes([0x46; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x57; 64]);
        let mut ledger = InMemoryExecutionPermitLedger::new();
        let step_key = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-sync-dest"),
            step_id: String::from("s-dest"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-sync-dest"),
        };
        let effect_key = ActionEffectKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-sync-dest"),
            action_id: String::from("s-dest"),
            target_id: String::from("host-01"),
            plan_digest,
        };
        commit_test_destructive_permit(&mut ledger, &step_key, &effect_key, "lease-sync-dest", 10)?;
        let _ = ledger.bind_destructive_runtime(&effect_key, "lease-sync-dest")?;

        let mut rt = ExecutionRuntime::new(
            tenant,
            String::from("op-sync-dest"),
            String::from("s-dest"),
            String::from("host-01"),
            Some(String::from("lease-sync-dest")),
            plan_digest,
            OperationStepKind::Destructive,
        )?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::Evaluate, &mut ledger, 10)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::RequireApproval, &mut ledger, 11)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::Approve, &mut ledger, 12)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::IssueLease, &mut ledger, 13)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::StageInputs, &mut ledger, 14)?;
        let _ = rt.start_destructive(&mut ledger, 15)?;
        // Advance in-memory machine to Applied without durable progress helper, then explicitly
        // call `sync_destructive_effect` and verify the durable ledger advances from
        // `PotentiallyApplied` to `Applied` (and later `Completed`).
        let _ = rt.apply_internal(ExecutionEvent::BeginVerify, 16)?;
        let before =
            ledger
                .get_destructive_effect(&effect_key)?
                .ok_or(ExecutionError::NotFound(
                    "missing destructive effect record",
                ))?;
        assert_eq!(before.status, DestructiveEffectStatus::PotentiallyApplied);

        rt.sync_destructive_effect(&mut ledger)?;
        let after_applied =
            ledger
                .get_destructive_effect(&effect_key)?
                .ok_or(ExecutionError::NotFound(
                    "missing destructive effect record",
                ))?;
        assert_eq!(after_applied.status, DestructiveEffectStatus::Applied);

        let _ = rt.apply_internal(ExecutionEvent::PostconditionsVerified, 17)?;
        rt.sync_destructive_effect(&mut ledger)?;
        let after_completed =
            ledger
                .get_destructive_effect(&effect_key)?
                .ok_or(ExecutionError::NotFound(
                    "missing destructive effect record",
                ))?;
        assert_eq!(after_completed.status, DestructiveEffectStatus::Completed);
        Ok(())
    }

    #[test]
    fn finalize_receipt_rejects_each_single_field_watermark_mismatch() -> Result<(), ExecutionError>
    {
        let tenant = TenantId::from_bytes([0x61; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x62; 64]);
        let evidence_digest = Sha512Digest::from_bytes([0x63; 64]);
        let step_key = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-fin-wm"),
            step_id: String::from("s-fin"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-fin-wm"),
        };

        let build_completed_runtime = || -> Result<ExecutionRuntime, ExecutionError> {
            let mut rt = ExecutionRuntime::new(
                tenant.clone(),
                String::from("op-fin-wm"),
                String::from("s-fin"),
                String::from("host-01"),
                Some(String::from("lease-fin-wm")),
                plan_digest,
                OperationStepKind::NonDestructive,
            )?;
            let _ = rt.apply_internal(ExecutionEvent::Evaluate, 10)?;
            let _ = rt.apply_internal(ExecutionEvent::RequireApproval, 11)?;
            let _ = rt.apply_internal(ExecutionEvent::Approve, 12)?;
            let _ = rt.apply_internal(ExecutionEvent::IssueLease, 13)?;
            let _ = rt.apply_internal(ExecutionEvent::StageInputs, 14)?;
            let _ = rt.apply_internal(ExecutionEvent::Start, 15)?;
            let _ = rt.apply_internal(ExecutionEvent::BeginVerify, 16)?;
            let _ = rt.apply_internal_with_evidence(
                ExecutionEvent::PostconditionsVerified,
                Some(evidence_digest),
                17,
            )?;
            rt.verified_postcondition_digest = Some(evidence_digest);
            Ok(rt)
        };

        let make_ledger = |wm: RuntimeProgressWatermark| -> Result<InMemoryExecutionPermitLedger, ExecutionError> {
            let mut ledger = InMemoryExecutionPermitLedger::new();
            commit_test_step_permit(&mut ledger, &step_key, 10)?;
            ledger.record_runtime_progress(&step_key, wm)?;
            Ok(ledger)
        };

        let base = build_completed_runtime()?;
        let base_attempt = base.attempt();
        let base_history_len = base.history().len();
        let base_state = base.state();
        let base_digest = compute_runtime_history_digest(ExecutionState::Draft, 0, base.history())?;

        // 1. Only `attempt` differs.
        let mut rt1 = build_completed_runtime()?;
        let mut ledger1 = make_ledger(RuntimeProgressWatermark {
            attempt: base_attempt + 1,
            history_len: base_history_len,
            last_state: base_state,
            history_digest: base_digest,
        })?;
        assert!(matches!(
            rt1.finalize_receipt_durable(evidence_digest, &mut ledger1, 20),
            Err(ExecutionError::Conflict(
                "execution runtime state does not match durable progress watermark"
            ))
        ));

        // 2. Only `history_len` differs.
        let mut rt2 = build_completed_runtime()?;
        let mut ledger2 = make_ledger(RuntimeProgressWatermark {
            attempt: base_attempt,
            history_len: base_history_len + 1,
            last_state: base_state,
            history_digest: base_digest,
        })?;
        assert!(matches!(
            rt2.finalize_receipt_durable(evidence_digest, &mut ledger2, 20),
            Err(ExecutionError::Conflict(
                "execution runtime state does not match durable progress watermark"
            ))
        ));

        // 3. Only `last_state` differs.
        let mut rt3 = build_completed_runtime()?;
        let mut ledger3 = make_ledger(RuntimeProgressWatermark {
            attempt: base_attempt,
            history_len: base_history_len,
            last_state: ExecutionState::Verifying,
            history_digest: base_digest,
        })?;
        assert!(matches!(
            rt3.finalize_receipt_durable(evidence_digest, &mut ledger3, 20),
            Err(ExecutionError::Conflict(
                "execution runtime state does not match durable progress watermark"
            ))
        ));

        // 4. Only `history_digest` differs.
        let mut rt3b = build_completed_runtime()?;
        let mut ledger3b = make_ledger(RuntimeProgressWatermark {
            attempt: base_attempt,
            history_len: base_history_len,
            last_state: base_state,
            history_digest: Sha512Digest::from_bytes([0xee; 64]),
        })?;
        assert!(matches!(
            rt3b.finalize_receipt_durable(evidence_digest, &mut ledger3b, 20),
            Err(ExecutionError::Conflict(
                "execution runtime state does not match durable progress watermark"
            ))
        ));

        // 5. Wrong evidence digest rejected before receipt recording.
        let mut rt3c = build_completed_runtime()?;
        let mut ledger3c = make_ledger(RuntimeProgressWatermark {
            attempt: base_attempt,
            history_len: base_history_len,
            last_state: base_state,
            history_digest: base_digest,
        })?;
        assert!(matches!(
            rt3c.finalize_receipt_durable(Sha512Digest::from_bytes([0x99; 64]), &mut ledger3c, 20),
            Err(ExecutionError::AuthDenied(
                "finalized receipt evidence_digest does not match verified postcondition witness"
            ))
        ));

        // 6. Matching watermark and verified evidence digest succeed.
        let mut rt4 = build_completed_runtime()?;
        let mut ledger4 = make_ledger(RuntimeProgressWatermark {
            attempt: base_attempt,
            history_len: base_history_len,
            last_state: base_state,
            history_digest: base_digest,
        })?;
        let receipt = rt4.finalize_receipt_durable(evidence_digest, &mut ledger4, 20)?;
        assert_eq!(receipt.terminal_state(), ExecutionState::Succeeded);

        // Direct ledger `record_finalized_receipt` also rejects each single-field watermark
        // mismatch independently (`attempt` only vs `terminal_state` only).
        let key_direct = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-rcpt-wm"),
            step_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-rcpt-wm"),
        };
        let mut direct_ledger = InMemoryExecutionPermitLedger::new();
        commit_test_step_permit(&mut direct_ledger, &key_direct, 10)?;
        direct_ledger.record_runtime_progress(
            &key_direct,
            RuntimeProgressWatermark {
                attempt: 2,
                history_len: 5,
                last_state: ExecutionState::Succeeded,
                history_digest: Sha512Digest::from_bytes([0x77; 64]),
            },
        )?;
        let wrong_attempt = ExecutionReceipt {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-rcpt-wm"),
            step_id: String::from("s-1"),
            plan_digest,
            attempt: 1,
            terminal_state: ExecutionState::Succeeded,
            postconditions_verified: true,
            evidence_digest,
            finalized_at_unix: 100,
        };
        assert!(matches!(
            direct_ledger.record_finalized_receipt(&key_direct, wrong_attempt),
            Err(ExecutionError::Conflict(
                "finalized receipt attempt or terminal state does not match durable runtime progress watermark"
            ))
        ));
        let wrong_state = ExecutionReceipt {
            tenant_id: tenant,
            operation_id: String::from("op-rcpt-wm"),
            step_id: String::from("s-1"),
            plan_digest,
            attempt: 2,
            terminal_state: ExecutionState::Failed,
            postconditions_verified: false,
            evidence_digest,
            finalized_at_unix: 100,
        };
        assert!(matches!(
            direct_ledger.record_finalized_receipt(&key_direct, wrong_state),
            Err(ExecutionError::Conflict(
                "finalized receipt attempt or terminal state does not match durable runtime progress watermark"
            ))
        ));

        Ok(())
    }

    #[test]
    fn start_destructive_internal_guards_reboot_resume_and_finalized_rejection()
    -> Result<(), ExecutionError> {
        use crate::connector::ActionEffectKey;

        let tenant = TenantId::from_bytes([0x66; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x67; 64]);
        let boot_pre = Sha512Digest::from_bytes([0x68; 64]);
        let boot_post = Sha512Digest::from_bytes([0x69; 64]);
        let ev_d = Sha512Digest::from_bytes([0x6a; 64]);
        let now = 1_700_000_500_u64;

        let mut ledger = InMemoryExecutionPermitLedger::new();

        // 1. start_destructive on NonDestructive runtime fails closed with Conflict.
        let mut rt_nd = ExecutionRuntime::new_non_destructive(
            tenant.clone(),
            String::from("op-int-nd"),
            String::from("s-1"),
            String::from("host-01"),
            plan_digest,
        )?;
        assert!(matches!(
            rt_nd.start_destructive(&mut ledger, now),
            Err(ExecutionError::Conflict(_))
        ));

        // Helper to prepare a destructive runtime in Staged state.
        let prep_destructive = |op_id: &str,
                                lease_id: &str,
                                ledger: &mut InMemoryExecutionPermitLedger|
         -> Result<
            (ExecutionRuntime, ActionEffectKey, StepPermitReplayKey),
            ExecutionError,
        > {
            let step_key = StepPermitReplayKey {
                tenant_id: tenant.clone(),
                operation_id: String::from(op_id),
                step_id: String::from("s-1"),
                target_id: String::from("host-01"),
                plan_digest,
                lease_id: String::from(lease_id),
            };
            let effect_key = ActionEffectKey {
                tenant_id: tenant.clone(),
                operation_id: String::from(op_id),
                action_id: String::from("s-1"),
                target_id: String::from("host-01"),
                plan_digest,
            };
            commit_test_destructive_permit(ledger, &step_key, &effect_key, lease_id, now)?;
            let _ = ledger.bind_destructive_runtime(&effect_key, lease_id)?;
            let mut rt = ExecutionRuntime::new(
                tenant.clone(),
                String::from(op_id),
                String::from("s-1"),
                String::from("host-01"),
                Some(String::from(lease_id)),
                plan_digest,
                OperationStepKind::Destructive,
            )?;
            let _ = rt.apply_with_durable_progress(ExecutionEvent::Evaluate, ledger, now)?;
            let _ = rt.apply_with_durable_progress(ExecutionEvent::RequireApproval, ledger, now)?;
            let _ = rt.apply_with_durable_progress(ExecutionEvent::Approve, ledger, now)?;
            let _ = rt.apply_with_durable_progress(ExecutionEvent::IssueLease, ledger, now + 1)?;
            let _ = rt.apply_with_durable_progress(ExecutionEvent::StageInputs, ledger, now + 2)?;
            Ok((rt, effect_key, step_key))
        };

        // 2. Timestamp regression in start_destructive fails without marking ledger started;
        //    succeeding start latches execution_started, and destructive resume_from_reboot(true)
        //    latches Applied durably while finalized guards reject start/checkpoint/resume.
        let (mut rt1, eff1, permit_key_a) =
            prep_destructive("op-int-d1", "lease-int-d1", &mut ledger)?;
        assert!(matches!(
            rt1.start_destructive(&mut ledger, now + 1),
            Err(ExecutionError::Validation(
                "transition recorded_at_unix must be monotonically non-decreasing"
            ))
        ));
        let before = ledger
            .get_destructive_effect(&eff1)?
            .ok_or(ExecutionError::NotFound("missing effect guard"))?;
        assert!(!before.execution_started);

        assert_eq!(
            rt1.start_destructive(&mut ledger, now + 2)?,
            ExecutionState::Running
        );
        // Public `checkpoint_reboot` fails closed on destructive runtimes.
        assert!(matches!(
            rt1.checkpoint_reboot(String::from("cp-pub-deny"), boot_pre, &mut ledger, now + 3),
            Err(ExecutionError::Conflict(
                "destructive reboot transitions must be driven by the verified execution connector"
            ))
        ));
        // Destructive internal checkpoint without a connector resume_binding_digest fails closed.
        assert!(matches!(
            rt1.checkpoint_reboot_durable(
                String::from("cp-no-bind"),
                boot_pre,
                None,
                &mut ledger,
                now + 3,
            ),
            Err(ExecutionError::Validation(
                "destructive reboot checkpoint requires a connector resume_binding_digest"
            ))
        ));
        let bind_d1 = Sha512Digest::from_bytes([0x51; 64]);
        let cp = rt1
            .checkpoint_reboot_durable(
                String::from("cp-int-1"),
                boot_pre,
                Some(bind_d1),
                &mut ledger,
                now + 3,
            )?
            .clone();
        assert_eq!(cp.resume_binding_digest, Some(bind_d1));
        assert_eq!(rt1.state(), ExecutionState::AwaitingReboot);
        // Public `resume_from_reboot` fails closed on destructive runtimes (both true and false).
        assert!(matches!(
            rt1.resume_from_reboot(&cp.checkpoint_id, boot_post, false, &mut ledger, now + 4),
            Err(ExecutionError::Conflict(
                "destructive reboot transitions must be driven by the verified execution connector"
            ))
        ));
        assert!(matches!(
            rt1.resume_from_reboot(&cp.checkpoint_id, boot_post, true, &mut ledger, now + 4),
            Err(ExecutionError::Conflict(
                "destructive reboot transitions must be driven by the verified execution connector"
            ))
        ));
        assert_eq!(
            rt1.resume_from_reboot_durable(
                &cp.checkpoint_id,
                boot_post,
                true,
                &mut ledger,
                now + 4
            )?,
            ExecutionState::Verifying
        );
        assert!(ledger.get_reboot_checkpoint(&permit_key_a)?.is_none());
        let after_resume = ledger
            .get_destructive_effect(&eff1)?
            .ok_or(ExecutionError::NotFound("missing effect guard"))?;
        assert_eq!(after_resume.status, DestructiveEffectStatus::Applied);

        let witness = VerifiedPostconditionWitness::new(
            tenant.clone(),
            String::from("op-int-d1"),
            String::from("s-1"),
            String::from("host-01"),
            String::from("lease-int-d1"),
            plan_digest,
            1,
            ev_d,
        );
        assert_eq!(
            rt1.complete_postconditions_verified(&witness, &mut ledger, now + 5)?,
            ExecutionState::Succeeded
        );
        let after_complete = ledger
            .get_destructive_effect(&eff1)?
            .ok_or(ExecutionError::NotFound("missing effect guard"))?;
        assert_eq!(after_complete.status, DestructiveEffectStatus::Completed);
        let _ = rt1.finalize_receipt_durable(ev_d, &mut ledger, now + 6)?;
        assert!(matches!(
            rt1.start_destructive(&mut ledger, now + 7),
            Err(ExecutionError::Conflict(_))
        ));
        assert!(matches!(
            rt1.checkpoint_reboot_durable(
                String::from("cp-fin"),
                boot_post,
                Some(bind_d1),
                &mut ledger,
                now + 7,
            ),
            Err(ExecutionError::Conflict(_))
        ));
        assert!(matches!(
            rt1.resume_from_reboot_durable("cp-fin", boot_pre, false, &mut ledger, now + 7),
            Err(ExecutionError::Conflict(_))
        ));

        // 3. start_destructive -> ExpireLease from Running enters Expired.
        let (mut rt2, _eff2, _permit_key_b) =
            prep_destructive("op-int-d2", "lease-int-d2", &mut ledger)?;
        assert_eq!(
            rt2.start_destructive(&mut ledger, now + 2)?,
            ExecutionState::Running
        );
        assert_eq!(
            rt2.apply_durable(ExecutionEvent::ExpireLease, &mut ledger, now + 700)?,
            ExecutionState::Expired
        );

        // 4. Destructive resume with effect_already_applied = false transitions to Running
        //    WITHOUT advancing the durable destructive effect from PotentiallyApplied to Applied.
        let (mut rt3, eff3, permit_key_c) =
            prep_destructive("op-int-d3", "lease-int-d3", &mut ledger)?;
        assert_eq!(
            rt3.start_destructive(&mut ledger, now + 2)?,
            ExecutionState::Running
        );
        let bind_d3 = Sha512Digest::from_bytes([0x53; 64]);
        let cp3 = rt3
            .checkpoint_reboot_durable(
                String::from("cp-int-3"),
                boot_pre,
                Some(bind_d3),
                &mut ledger,
                now + 3,
            )?
            .clone();
        assert_eq!(
            rt3.resume_from_reboot_durable(
                &cp3.checkpoint_id,
                boot_post,
                false,
                &mut ledger,
                now + 4
            )?,
            ExecutionState::Running
        );
        assert!(ledger.get_reboot_checkpoint(&permit_key_c)?.is_none());
        let after_resume_false = ledger
            .get_destructive_effect(&eff3)?
            .ok_or(ExecutionError::NotFound("missing effect guard"))?;
        assert_eq!(
            after_resume_false.status,
            DestructiveEffectStatus::PotentiallyApplied
        );

        // 5. History digest length boundary: exact MAX_TRANSITION_HISTORY_LEN succeeds;
        //    MAX_TRANSITION_HISTORY_LEN + 2 fails closed.
        let dummy_rec = TransitionRecord {
            from: ExecutionState::Draft,
            event: ExecutionEvent::Evaluate,
            to: ExecutionState::Evaluated,
            attempt: 1,
            recorded_at_unix: 100,
            evidence_digest: None,
        };
        let exact_max_hist = alloc::vec![dummy_rec.clone(); MAX_TRANSITION_HISTORY_LEN];
        assert!(
            compute_runtime_history_digest_with_extra(
                ExecutionState::Draft,
                1,
                &exact_max_hist,
                &[],
            )
            .is_ok()
        );
        let over_by_two = alloc::vec![dummy_rec; MAX_TRANSITION_HISTORY_LEN + 2];
        assert!(matches!(
            compute_runtime_history_digest_with_extra(ExecutionState::Draft, 1, &over_by_two, &[]),
            Err(ExecutionError::Validation(
                "execution transition history exceeds maximum length"
            ))
        ));

        // 6. Single-field mismatches on VerifiedPostconditionWitness each fail closed.
        let (mut rt_w, _eff_w, _pk_w) = prep_destructive("op-int-dw", "lease-int-dw", &mut ledger)?;
        assert_eq!(
            rt_w.start_destructive(&mut ledger, now + 2)?,
            ExecutionState::Running
        );
        assert_eq!(
            rt_w.apply_with_durable_progress(ExecutionEvent::BeginVerify, &mut ledger, now + 3,)?,
            ExecutionState::Verifying
        );
        let other_tenant = TenantId::parse("99999999-9999-4999-8999-999999999999")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let other_plan =
            try_sha512(b"other-plan").map_err(|_| ExecutionError::Validation("digest failed"))?;
        let bad_witnesses = [
            VerifiedPostconditionWitness::new(
                other_tenant,
                String::from("op-int-dw"),
                String::from("s-1"),
                String::from("host-01"),
                String::from("lease-int-dw"),
                plan_digest,
                1,
                ev_d,
            ),
            VerifiedPostconditionWitness::new(
                tenant.clone(),
                String::from("op-other"),
                String::from("s-1"),
                String::from("host-01"),
                String::from("lease-int-dw"),
                plan_digest,
                1,
                ev_d,
            ),
            VerifiedPostconditionWitness::new(
                tenant.clone(),
                String::from("op-int-dw"),
                String::from("s-other"),
                String::from("host-01"),
                String::from("lease-int-dw"),
                plan_digest,
                1,
                ev_d,
            ),
            VerifiedPostconditionWitness::new(
                tenant.clone(),
                String::from("op-int-dw"),
                String::from("s-1"),
                String::from("host-other"),
                String::from("lease-int-dw"),
                plan_digest,
                1,
                ev_d,
            ),
            VerifiedPostconditionWitness::new(
                tenant.clone(),
                String::from("op-int-dw"),
                String::from("s-1"),
                String::from("host-01"),
                String::from("lease-other"),
                plan_digest,
                1,
                ev_d,
            ),
            VerifiedPostconditionWitness::new(
                tenant.clone(),
                String::from("op-int-dw"),
                String::from("s-1"),
                String::from("host-01"),
                String::from("lease-int-dw"),
                other_plan,
                1,
                ev_d,
            ),
            VerifiedPostconditionWitness::new(
                tenant,
                String::from("op-int-dw"),
                String::from("s-1"),
                String::from("host-01"),
                String::from("lease-int-dw"),
                plan_digest,
                2,
                ev_d,
            ),
        ];
        for bad_w in &bad_witnesses {
            assert!(matches!(
                rt_w.complete_postconditions_verified(bad_w, &mut ledger, now + 4),
                Err(ExecutionError::AuthDenied(
                    "postcondition witness does not match runtime identity, target, lease, or attempt"
                ))
            ));
        }

        Ok(())
    }

    #[test]
    fn uncertain_start_sync_effect_and_finalize_guard_branches() -> Result<(), ExecutionError> {
        use crate::connector::ActionEffectKey;

        let tenant = TenantId::from_bytes([0x71; 16]);
        let plan_digest = Sha512Digest::from_bytes([0x72; 64]);
        let ev_d = Sha512Digest::from_bytes([0x73; 64]);
        let now = 1_700_001_000_u64;

        // 1. `record_uncertain_destructive_start`:
        //    (a) failure_ts < start_ts rejected.
        //    (b) (None, None) fresh ledger watermark path succeeds -> Unknown.
        //    (c) (Some(wm), _) matching expected post-start watermark reconciles -> Unknown.
        //    (d) diverged durable watermark fails closed with Conflict.
        let make_staged_destructive =
            |op_id: &str,
             lease_id: &str|
             -> Result<(ExecutionRuntime, StepPermitReplayKey), ExecutionError> {
                let step_key = StepPermitReplayKey {
                    tenant_id: tenant.clone(),
                    operation_id: String::from(op_id),
                    step_id: String::from("s-1"),
                    target_id: String::from("host-01"),
                    plan_digest,
                    lease_id: String::from(lease_id),
                };
                let mut rt = ExecutionRuntime::new(
                    tenant.clone(),
                    String::from(op_id),
                    String::from("s-1"),
                    String::from("host-01"),
                    Some(String::from(lease_id)),
                    plan_digest,
                    OperationStepKind::Destructive,
                )?;
                let _ = rt.apply_internal(ExecutionEvent::Evaluate, now)?;
                let _ = rt.apply_internal(ExecutionEvent::RequireApproval, now)?;
                let _ = rt.apply_internal(ExecutionEvent::Approve, now)?;
                let _ = rt.apply_internal(ExecutionEvent::IssueLease, now + 1)?;
                let _ = rt.apply_internal(ExecutionEvent::StageInputs, now + 2)?;
                Ok((rt, step_key))
            };

        // (a) failure_ts < start_ts
        let (mut rt_ts, sk_ts) = make_staged_destructive("op-unc-ts", "lease-unc-ts")?;
        let mut ledger = InMemoryExecutionPermitLedger::new();
        commit_test_step_permit(&mut ledger, &sk_ts, now)?;
        assert!(matches!(
            rt_ts.record_uncertain_destructive_start(&mut ledger, now + 5, now + 4),
            Err(ExecutionError::Validation(
                "uncertain destructive start failure timestamp must not precede start timestamp"
            ))
        ));

        // (a2) non-destructive runtime without effect guard is rejected fail-closed.
        let mut rt_non_dest = ExecutionRuntime::new_non_destructive(
            tenant.clone(),
            String::from("op-unc-nd"),
            String::from("s-1"),
            String::from("host-01"),
            plan_digest,
        )?;
        let _ = rt_non_dest.apply(ExecutionEvent::Evaluate, now)?;
        let _ = rt_non_dest.apply(ExecutionEvent::AuthorizeDirectly, now)?;
        let _ = rt_non_dest.apply(ExecutionEvent::IssueLease, now + 1)?;
        let _ = rt_non_dest.apply(ExecutionEvent::StageInputs, now + 2)?;
        assert!(matches!(
            rt_non_dest.record_uncertain_destructive_start(&mut ledger, now + 5, now + 6),
            Err(ExecutionError::Conflict(
                "record_uncertain_destructive_start is only valid for destructive execution runtimes"
            ))
        ));

        // (b) (None, None) watermark branch
        assert_eq!(
            rt_ts.record_uncertain_destructive_start(&mut ledger, now + 5, now + 6)?,
            ExecutionState::Unknown
        );
        assert_eq!(rt_ts.state(), ExecutionState::Unknown);

        // (b2) finalized receipt rejects record_uncertain_destructive_start fail-closed.
        let (mut rt_fin, sk_fin) = make_staged_destructive("op-unc-fin", "lease-unc-fin")?;
        commit_test_step_permit(&mut ledger, &sk_fin, now)?;
        let _ = rt_fin.apply_internal(ExecutionEvent::Start, now + 3)?;
        let _ = rt_fin.apply_internal(ExecutionEvent::ExecutionFailed, now + 4)?;
        let fin_digest =
            compute_runtime_history_digest(ExecutionState::Draft, 0, rt_fin.history())?;
        ledger.record_runtime_progress(
            &sk_fin,
            RuntimeProgressWatermark {
                attempt: rt_fin.attempt(),
                history_len: rt_fin.history().len(),
                last_state: rt_fin.state(),
                history_digest: fin_digest,
            },
        )?;
        let _ = rt_fin.finalize_receipt_durable(ev_d, &mut ledger, now + 7)?;
        assert!(matches!(
            rt_fin.record_uncertain_destructive_start(&mut ledger, now + 8, now + 9),
            Err(ExecutionError::Conflict(
                "cannot apply transitions after execution receipt has been finalized"
            ))
        ));

        // (c) (Some(wm), _) matching expected_post_start_digest reconciles cleanly
        let (mut rt_post, sk_post) = make_staged_destructive("op-unc-post", "lease-unc-post")?;
        commit_test_step_permit(&mut ledger, &sk_post, now)?;
        let start_rec = TransitionRecord {
            from: ExecutionState::Staged,
            event: ExecutionEvent::Start,
            to: ExecutionState::Running,
            attempt: 1,
            recorded_at_unix: now + 5,
            evidence_digest: None,
        };
        let post_start_digest = compute_runtime_history_digest_with_extra(
            rt_post.initial_state,
            rt_post.initial_attempt,
            &rt_post.history,
            core::slice::from_ref(&start_rec),
        )?;
        ledger.record_runtime_progress(
            &sk_post,
            RuntimeProgressWatermark {
                attempt: 1,
                history_len: rt_post.history.len() + 1,
                last_state: ExecutionState::Running,
                history_digest: post_start_digest,
            },
        )?;
        assert_eq!(
            rt_post.record_uncertain_destructive_start(&mut ledger, now + 5, now + 6)?,
            ExecutionState::Unknown
        );

        // (d) Diverged durable watermark fails closed
        let (mut rt_div, sk_div) = make_staged_destructive("op-unc-div", "lease-unc-div")?;
        commit_test_step_permit(&mut ledger, &sk_div, now)?;
        ledger.record_runtime_progress(
            &sk_div,
            RuntimeProgressWatermark {
                attempt: 1,
                history_len: rt_div.history.len() + 1,
                last_state: ExecutionState::Running,
                history_digest: Sha512Digest::from_bytes([0xee; 64]),
            },
        )?;
        assert!(matches!(
            rt_div.record_uncertain_destructive_start(&mut ledger, now + 5, now + 6),
            Err(ExecutionError::Conflict(
                "durable runtime history diverged from local history before uncertain destructive start reconciliation"
            ))
        ));

        // 2. `sync_destructive_effect` on non-destructive effect-guarded runtimes:
        //    - non-verifying/non-succeeded state -> no-op Ok(())
        //    - Verifying -> advances effect guard to Applied
        //    - Succeeded -> advances effect guard to Completed
        //    - missing lease_id while irreversible -> Conflict
        let eff_nd = ActionEffectKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-sync-nd"),
            action_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
        };
        let sk_nd = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-sync-nd"),
            step_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-sync-nd"),
        };
        commit_test_destructive_permit(&mut ledger, &sk_nd, &eff_nd, "lease-sync-nd", now)?;
        let _ = ledger.bind_destructive_runtime(&eff_nd, "lease-sync-nd")?;

        let mut rt_eg = ExecutionRuntime::new(
            tenant.clone(),
            String::from("op-sync-nd"),
            String::from("s-1"),
            String::from("host-01"),
            Some(String::from("lease-sync-nd")),
            plan_digest,
            OperationStepKind::NonDestructive,
        )?;
        rt_eg.effect_guarded = true;
        let _ = rt_eg.apply_internal(ExecutionEvent::Evaluate, now)?;
        let _ = rt_eg.apply_internal(ExecutionEvent::RequireApproval, now)?;
        let _ = rt_eg.apply_internal(ExecutionEvent::Approve, now)?;
        let _ = rt_eg.apply_internal(ExecutionEvent::IssueLease, now + 1)?;
        let _ = rt_eg.apply_internal(ExecutionEvent::StageInputs, now + 2)?;
        let _ = rt_eg.apply_internal(ExecutionEvent::Start, now + 3)?;
        // Running -> NotStarted -> Ok(()) without advancing durable guard.
        rt_eg.sync_destructive_effect(&mut ledger)?;
        assert_eq!(
            ledger.get_destructive_effect(&eff_nd)?.map(|r| r.status),
            Some(DestructiveEffectStatus::PotentiallyApplied)
        );
        // Verifying -> Applied (requires durable execution_started latch first)
        ledger.mark_destructive_started(&eff_nd, "lease-sync-nd", 1)?;
        let _ = rt_eg.apply_internal(ExecutionEvent::BeginVerify, now + 4)?;
        rt_eg.sync_destructive_effect(&mut ledger)?;
        assert_eq!(
            ledger.get_destructive_effect(&eff_nd)?.map(|r| r.status),
            Some(DestructiveEffectStatus::Applied)
        );
        // Missing lease_id while effect_guarded & irreversible -> Conflict
        let saved_lease = rt_eg.lease_id.take();
        assert!(matches!(
            rt_eg.sync_destructive_effect(&mut ledger),
            Err(ExecutionError::Conflict(
                "destructive runtime lacks a bound lease_id"
            ))
        ));
        rt_eg.lease_id = saved_lease;
        // Succeeded -> Completed
        let _ = rt_eg.apply_internal_with_evidence(
            ExecutionEvent::PostconditionsVerified,
            Some(ev_d),
            now + 5,
        )?;
        rt_eg.verified_postcondition_digest = Some(ev_d);
        rt_eg.sync_destructive_effect(&mut ledger)?;
        assert_eq!(
            ledger.get_destructive_effect(&eff_nd)?.map(|r| r.status),
            Some(DestructiveEffectStatus::Completed)
        );

        // 3. `finalize_receipt` / `finalize_receipt_inner` / `finalize_receipt_durable`:
        //    - permit-backed runtime without durable permit ledger -> Conflict
        //    - permit-backed runtime with missing durable watermark -> Conflict
        assert!(matches!(
            rt_eg.finalize_receipt(ev_d, now + 6),
            Err(ExecutionError::Conflict(
                "permit-backed execution runtimes must use finalize_receipt_durable with an ExecutionPermitLedger"
            ))
        ));
        assert!(matches!(
            rt_eg.finalize_receipt_inner(ev_d, None, now + 6),
            Err(ExecutionError::Conflict(
                "permit-backed execution runtimes require a durable permit ledger to finalize receipts"
            ))
        ));
        assert!(matches!(
            rt_eg.finalize_receipt_durable(ev_d, &mut ledger, now + 6),
            Err(ExecutionError::Conflict(
                "cannot finalize execution receipt without durable runtime progress watermark"
            ))
        ));

        Ok(())
    }

    #[test]
    fn non_destructive_effect_guarded_durable_progress_and_rehydrate_checks()
    -> Result<(), ExecutionError> {
        use crate::connector::{OperationAuthorizationRecord, OperationAuthorizationStatus};
        use crate::work_item::{SignedAuthorizationBounds, VerifiedPlanAction};
        use alloc::collections::BTreeMap;
        use munio_approver_verify::subject::ImpactClass;
        use munio_contracts::plan::ActionKind;

        let tenant = TenantId::parse("22222222-2222-4222-8222-222222222222")
            .map_err(|_| ExecutionError::Validation("invalid test tenant"))?;
        let plan_digest =
            try_sha512(b"nd-eg-plan").map_err(|_| ExecutionError::Validation("digest failed"))?;
        let now = 1_700_000_500_u64;

        let eff_nd = ActionEffectKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-nd-dur"),
            action_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
        };
        let sk_nd = StepPermitReplayKey {
            tenant_id: tenant.clone(),
            operation_id: String::from("op-nd-dur"),
            step_id: String::from("s-1"),
            target_id: String::from("host-01"),
            plan_digest,
            lease_id: String::from("lease-nd-dur"),
        };

        let make_rehydrate_ledger =
            |durable_status: DestructiveEffectStatus,
             wm_snap: Option<&ExecutionRuntimeSnapshot>|
             -> Result<InMemoryExecutionPermitLedger, ExecutionError> {
                let mut l = InMemoryExecutionPermitLedger::new();
                let mut actions = BTreeMap::new();
                actions.insert(
                    String::from("s-1"),
                    VerifiedPlanAction::for_test(
                        String::from("s-1"),
                        String::from("host-01"),
                        ActionKind::Converge,
                        ImpactClass::DisruptiveChange,
                        OperationStepKind::NonDestructive,
                    ),
                );
                let op_key = OperationAuthorizationKey {
                    tenant_id: tenant.clone(),
                    operation_id: String::from("op-nd-dur"),
                    plan_digest,
                };
                l.stage_pending_operation_authorization(OperationAuthorizationRecord {
                    key: op_key.clone(),
                    impact_class: ImpactClass::DisruptiveChange,
                    auth_bounds: SignedAuthorizationBounds::unbounded_for_test(),
                    approved_actions: actions,
                    quorum_replay_key: None,
                    quorum_consumed_at_unix: None,
                    status: OperationAuthorizationStatus::Pending,
                })?;
                l.finalize_operation_authorization(&op_key, None)?;
                commit_test_destructive_permit(&mut l, &sk_nd, &eff_nd, "lease-nd-dur", now)?;
                let _ = l.bind_destructive_runtime(&eff_nd, "lease-nd-dur")?;
                l.mark_destructive_started(&eff_nd, "lease-nd-dur", 1)?;
                match durable_status {
                    DestructiveEffectStatus::PotentiallyApplied => {}
                    DestructiveEffectStatus::Applied => {
                        l.advance_destructive_effect(
                            &eff_nd,
                            "lease-nd-dur",
                            DestructiveEffectStatus::Applied,
                        )?;
                    }
                    DestructiveEffectStatus::Completed => {
                        l.advance_destructive_effect(
                            &eff_nd,
                            "lease-nd-dur",
                            DestructiveEffectStatus::Applied,
                        )?;
                        l.advance_destructive_effect(
                            &eff_nd,
                            "lease-nd-dur",
                            DestructiveEffectStatus::Completed,
                        )?;
                    }
                    DestructiveEffectStatus::NotStarted => {}
                }
                if let Some(snap) = wm_snap {
                    let history_digest = compute_runtime_history_digest_with_extra(
                        snap.initial_state,
                        snap.initial_attempt,
                        &snap.history,
                        &[],
                    )?;
                    l.record_runtime_progress(
                        &sk_nd,
                        RuntimeProgressWatermark {
                            attempt: snap.attempt,
                            history_len: snap.history.len(),
                            last_state: snap.state,
                            history_digest,
                        },
                    )?;
                }
                Ok(l)
            };

        let mut ledger = make_rehydrate_ledger(DestructiveEffectStatus::PotentiallyApplied, None)?;
        let mut rt = ExecutionRuntime::new(
            tenant.clone(),
            String::from("op-nd-dur"),
            String::from("s-1"),
            String::from("host-01"),
            Some(String::from("lease-nd-dur")),
            plan_digest,
            OperationStepKind::NonDestructive,
        )?;
        rt.effect_guarded = true;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::Evaluate, &mut ledger, now)?;
        let _ =
            rt.apply_with_durable_progress(ExecutionEvent::RequireApproval, &mut ledger, now)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::Approve, &mut ledger, now)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::IssueLease, &mut ledger, now + 1)?;
        let _ =
            rt.apply_with_durable_progress(ExecutionEvent::StageInputs, &mut ledger, now + 2)?;
        let _ = rt.apply_with_durable_progress(ExecutionEvent::Start, &mut ledger, now + 3)?;

        // Durable guard is still PotentiallyApplied while Running.
        assert_eq!(
            ledger.get_destructive_effect(&eff_nd)?.map(|r| r.status),
            Some(DestructiveEffectStatus::PotentiallyApplied)
        );
        let running_snap = rt.snapshot();
        // Valid rehydrate while PotentiallyApplied + Running (execution_started matches durable latch).
        let pa_valid_ledger = make_rehydrate_ledger(
            DestructiveEffectStatus::PotentiallyApplied,
            Some(&running_snap),
        )?;
        assert_eq!(
            ExecutionRuntime::rehydrate(running_snap.clone(), &pa_valid_ledger)?.state(),
            ExecutionState::Running
        );
        // PotentiallyApplied rejects execution_started mismatch (false vs true).
        let mut wrong_started_snap = running_snap.clone();
        wrong_started_snap.execution_started = false;
        let pa_wrong_started_ledger = make_rehydrate_ledger(
            DestructiveEffectStatus::PotentiallyApplied,
            Some(&wrong_started_snap),
        )?;
        assert!(matches!(
            ExecutionRuntime::rehydrate(wrong_started_snap, &pa_wrong_started_ledger),
            Err(ExecutionError::Conflict(
                "effect-guarded snapshot conflicts with durable potentially-applied effect guard"
            ))
        ));
        // PotentiallyApplied rejects Verifying snapshot even when execution_started matches.
        let mut premature_verifying_snap = running_snap;
        premature_verifying_snap.state = ExecutionState::Verifying;
        let pa_verifying_ledger = make_rehydrate_ledger(
            DestructiveEffectStatus::PotentiallyApplied,
            Some(&premature_verifying_snap),
        )?;
        assert!(matches!(
            ExecutionRuntime::rehydrate(premature_verifying_snap, &pa_verifying_ledger),
            Err(ExecutionError::Conflict(
                "effect-guarded snapshot conflicts with durable potentially-applied effect guard"
            ))
        ));

        // Transition Running -> Verifying via apply_with_durable_progress must advance durable guard to Applied.
        assert_eq!(
            rt.apply_with_durable_progress(ExecutionEvent::BeginVerify, &mut ledger, now + 4)?,
            ExecutionState::Verifying
        );
        assert_eq!(
            ledger.get_destructive_effect(&eff_nd)?.map(|r| r.status),
            Some(DestructiveEffectStatus::Applied)
        );
        let verifying_snap = rt.snapshot();
        let applied_valid_ledger =
            make_rehydrate_ledger(DestructiveEffectStatus::Applied, Some(&verifying_snap))?;
        // Valid rehydrate while Applied + Verifying.
        assert_eq!(
            ExecutionRuntime::rehydrate(verifying_snap.clone(), &applied_valid_ledger)?.state(),
            ExecutionState::Verifying
        );
        // Applied rejects execution_started == false even when state is Failed.
        let mut applied_not_started = verifying_snap.clone();
        applied_not_started.state = ExecutionState::Failed;
        applied_not_started.execution_started = false;
        let applied_not_started_ledger =
            make_rehydrate_ledger(DestructiveEffectStatus::Applied, Some(&applied_not_started))?;
        assert!(matches!(
            ExecutionRuntime::rehydrate(applied_not_started, &applied_not_started_ledger),
            Err(ExecutionError::Conflict(
                "effect-guarded snapshot conflicts with applied durable effect guard"
            ))
        ));
        // Applied rejects Running snapshot even when execution_started == true.
        let mut applied_running = verifying_snap;
        applied_running.state = ExecutionState::Running;
        let applied_running_ledger =
            make_rehydrate_ledger(DestructiveEffectStatus::Applied, Some(&applied_running))?;
        assert!(matches!(
            ExecutionRuntime::rehydrate(applied_running, &applied_running_ledger),
            Err(ExecutionError::Conflict(
                "effect-guarded snapshot conflicts with applied durable effect guard"
            ))
        ));

        // Transition Verifying -> Succeeded via apply_with_durable_progress must advance durable guard to Completed.
        assert_eq!(
            rt.apply_with_durable_progress(
                ExecutionEvent::PostconditionsVerified,
                &mut ledger,
                now + 5,
            )?,
            ExecutionState::Succeeded
        );
        assert_eq!(
            ledger.get_destructive_effect(&eff_nd)?.map(|r| r.status),
            Some(DestructiveEffectStatus::Completed)
        );
        let mut succeeded_snap = rt.snapshot();
        if let Some(last) = succeeded_snap.history.last_mut() {
            last.evidence_digest = Some(plan_digest);
        }
        let completed_valid_ledger =
            make_rehydrate_ledger(DestructiveEffectStatus::Completed, Some(&succeeded_snap))?;
        assert_eq!(
            ExecutionRuntime::rehydrate(succeeded_snap.clone(), &completed_valid_ledger)?.state(),
            ExecutionState::Succeeded
        );
        // Completed rejects non-Succeeded snapshot.
        let mut completed_downgrade = succeeded_snap;
        completed_downgrade.state = ExecutionState::Verifying;
        let completed_downgrade_ledger = make_rehydrate_ledger(
            DestructiveEffectStatus::Completed,
            Some(&completed_downgrade),
        )?;
        assert!(matches!(
            ExecutionRuntime::rehydrate(completed_downgrade, &completed_downgrade_ledger),
            Err(ExecutionError::Conflict(
                "destructive snapshot downgrades completed durable effect guard"
            ))
        ));

        Ok(())
    }
}

//! Independent executor-side quorum verification and replay consumption.
//!
//! Executors never trust a server boolean. They recompute `H = sha512(MCJ-1(AuthorizationSubject))`,
//! `approver_set_digest`, and `approval_policy_digest`, independently verify the [`CompiledPlan`]
//! (plan, target scope, typed execution window, content digests, and minimum impact class),
//! enforce both subject timestamp validity (`issued_at <= now < expires_at`) and any scheduled
//! execution window (`start_unix_secs <= now < end_unix_secs`), compare signed governance
//! references and trust-root bindings against verified witnesses, validate every
//! [`CoSignatureEnvelope`] under `munio-crypto` policy-bound strict AND-verification, resolve each
//! enrolled `(key_id, signer_principal_id)` against the authenticated snapshot, reject requester
//! self-approval, revoked keys, and mixed subjects or domains, delegate distinct-human counting to
//! `munio-kernel::quorum::evaluate_quorum`, and consume replay keys by
//! `(tenant_id, ceremony_id, logical_operation, subject_digest)` through a [`ReplayStore`].

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::plan::CompiledPlan;
use munio_crypto::registry::{
    GovernanceTrustRootBinding, PolicyDecision, SignatureDomain, VerifiedProfileException,
    VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, PolicyVerifyError, verify_cosignature_envelope_with_policy,
};
use munio_kernel::KernelError;
use munio_kernel::quorum::{MAX_QUORUM_APPROVERS, QuorumDecision, evaluate_quorum};

use crate::activation::{DeviceActivationAssertion, verify_device_activation_assertion};
use crate::enrollment::{ApprovalPolicy, ApproverSetSnapshot};
use crate::error::ApproverError;
use crate::plan::{
    ActionImpactClassifier, CeremonyState, IndependentPlanView,
    verify_and_render_plan_with_classifier,
};
use crate::subject::{
    ApproverAttestation, AttestationSubjectType, AuthorityScope, AuthorizationSubject,
    AuthorizationSubjectInput, ImpactClass,
};

/// Replay-protection key bound to logical authorization semantics rather than randomized signature
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplayKey {
    tenant_id: TenantId,
    ceremony_id: String,
    logical_operation: String,
    subject_digest: Sha512Digest,
}

impl ReplayKey {
    /// Construct a validated replay key for `(subject, logical_operation)`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidSubject`] if `logical_operation` is not a canonical
    /// identifier.
    pub fn for_subject(
        subject: &AuthorizationSubject,
        logical_operation: &str,
    ) -> Result<Self, ApproverError> {
        if !is_canonical_identifier(logical_operation) {
            return Err(ApproverError::InvalidSubject(
                "logical_operation must be a canonical identifier",
            ));
        }
        Ok(Self {
            tenant_id: subject.fields().tenant_id.clone(),
            ceremony_id: subject.fields().ceremony_id.clone(),
            logical_operation: String::from(logical_operation),
            subject_digest: subject.subject_digest(),
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Ceremony identifier.
    #[must_use]
    pub fn ceremony_id(&self) -> &str {
        &self.ceremony_id
    }

    /// Logical operation identifier.
    #[must_use]
    pub fn logical_operation(&self) -> &str {
        &self.logical_operation
    }

    /// Common SHA-512 subject digest (`H`).
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }
}

/// Replay-consumption store rejecting duplicate execution of any consumed authorization by
/// independent `(tenant_id, ceremony_id)` and `subject_digest` uniqueness (never partitioned by an
/// unsigned operation label).
///
/// Production executors **must** back this trait with a durable, crash-safe store (for example
/// transactional unique constraints on both `(tenant_id, ceremony_id)` and `subject_digest`
/// persisted across restarts and replicas). [`ReplayGuard`] is an in-memory implementation
/// intended only for single-process tests and ephemeral harnesses.
///
/// # Retention Horizon Obligation
///
/// Durable [`ReplayStore`] implementations MUST retain every consumed `(tenant_id, ceremony_id,
/// subject_digest)` record for at least the entire active and recovery lifetime of any committed
/// operation authorization referencing that [`ReplayKey`] (including multi-action plans,
/// post-reboot resumes, and crash-recovery replays). Premature garbage collection while a
/// referenced operation remains active causes [`Self::is_exact_pair_consumed`] to return `false`
/// and fail closed on subsequent step-permit consumption.
pub trait ReplayStore {
    /// Check whether `key` (or its `(tenant_id, ceremony_id)` or `subject_digest`) has already
    /// been consumed.
    ///
    /// # Errors
    ///
    /// Returns an [`ApproverError`] if the underlying durable store cannot be queried.
    fn is_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError>;

    /// Check whether the exact `(tenant_id, ceremony_id, subject_digest)` pair of `key` has been
    /// recorded as consumed (distinguishing an exact match from an unrelated collision on only
    /// `ceremony_id` or only `subject_digest`).
    ///
    /// **Implementor migration and retention note:** Every [`ReplayStore`] implementation must
    /// track the full `(tenant_id, ceremony_id, subject_digest)` tuple alongside its per-ceremony
    /// and per-subject uniqueness indexes so exact-pair lookup cannot be spoofed by independent
    /// collisions on `ceremony_id` and `subject_digest` from two unrelated prior consumptions, and
    /// MUST retain the exact-pair tombstone for at least as long as any committed operation
    /// authorization citing `key` remains valid or recoverable.
    ///
    /// # Errors
    ///
    /// Returns an [`ApproverError`] if the underlying durable store cannot be queried.
    fn is_exact_pair_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError>;

    /// Atomically record `key` as consumed, failing closed with [`ApproverError::ReplayDetected`]
    /// if its `(tenant_id, ceremony_id)` or `subject_digest` was already recorded.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ReplayDetected`] if `key` was previously consumed, or another
    /// [`ApproverError`] if durable persistence fails.
    fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError>;
}

/// In-memory single-process [`ReplayStore`] enforcing independent uniqueness across both
/// `(tenant_id, ceremony_id)` and `subject_digest`, independent of `logical_operation`.
///
/// This type does **not** persist across process restarts or separate executor instances;
/// production executors must supply a durable [`ReplayStore`] implementation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReplayGuard {
    consumed_ceremonies: BTreeSet<(TenantId, String)>,
    consumed_subjects: BTreeSet<Sha512Digest>,
    consumed_pairs: BTreeSet<(TenantId, String, Sha512Digest)>,
}

impl ReplayGuard {
    /// Create an empty in-memory replay guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `key`'s `(tenant_id, ceremony_id)` or `subject_digest` has already been
    /// consumed in memory.
    #[must_use]
    pub fn is_consumed(&self, key: &ReplayKey) -> bool {
        self.consumed_ceremonies
            .contains(&(key.tenant_id.clone(), key.ceremony_id.clone()))
            || self.consumed_subjects.contains(&key.subject_digest)
    }

    /// Check whether `key`'s exact `(tenant_id, ceremony_id, subject_digest)` tuple has been
    /// consumed in memory.
    #[must_use]
    pub fn is_exact_pair_consumed(&self, key: &ReplayKey) -> bool {
        self.consumed_pairs.contains(&(
            key.tenant_id.clone(),
            key.ceremony_id.clone(),
            key.subject_digest,
        ))
    }

    /// Atomically record `key`'s `(tenant_id, ceremony_id)` and `subject_digest` as consumed in
    /// memory, failing closed with [`ApproverError::ReplayDetected`] if either was already
    /// present.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ReplayDetected`] if `(tenant_id, ceremony_id)` or
    /// `subject_digest` was previously consumed.
    pub fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError> {
        let ceremony_key = (key.tenant_id.clone(), key.ceremony_id.clone());
        if self.consumed_ceremonies.contains(&ceremony_key)
            || self.consumed_subjects.contains(&key.subject_digest)
        {
            return Err(ApproverError::ReplayDetected);
        }
        self.consumed_ceremonies.insert(ceremony_key);
        self.consumed_subjects.insert(key.subject_digest);
        self.consumed_pairs
            .insert((key.tenant_id, key.ceremony_id, key.subject_digest));
        Ok(())
    }
}

impl ReplayStore for ReplayGuard {
    fn is_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError> {
        Ok(Self::is_consumed(self, key))
    }

    fn is_exact_pair_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError> {
        Ok(Self::is_exact_pair_consumed(self, key))
    }

    fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError> {
        Self::consume(self, key)
    }
}

/// Independently trusted monotonic epoch floors maintained by the executor outside any untrusted
/// approval bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrustedEpochFloors {
    /// Minimum required monotonic recovery generation.
    pub min_recovery_generation: u64,
    /// Minimum required monotonic trust epoch.
    pub min_trust_epoch: u64,
    /// Minimum required monotonic revocation epoch.
    pub min_revocation_epoch: u64,
    /// Minimum required monotonic cryptographic profile epoch.
    pub min_profile_epoch: u64,
    /// Minimum required monotonic approver key-set epoch.
    pub min_key_set_epoch: u64,
}

impl TrustedEpochFloors {
    /// Extract monotonic epoch floors from an already-authenticated trusted [`ApprovalPolicy`].
    #[must_use]
    pub const fn from_policy(policy: &ApprovalPolicy) -> Self {
        let p = policy.fields();
        Self {
            min_recovery_generation: p.min_recovery_generation,
            min_trust_epoch: p.min_trust_epoch,
            min_revocation_epoch: p.min_revocation_epoch,
            min_profile_epoch: p.min_profile_epoch,
            min_key_set_epoch: p.min_key_set_epoch,
        }
    }
}

/// Validate subject validity window and all five monotonic epoch floors against `policy` at `now`.
///
/// # Errors
///
/// Returns [`ApproverError::Expired`] if validity duration exceeds `policy.max_validity_secs` or
/// `now` falls outside `[issued_at, expires_at)`, or [`ApproverError::EpochRegression`] if any
/// monotonic epoch falls below the policy floor.
pub fn validate_subject_window_and_epochs(
    fields: &AuthorizationSubjectInput,
    policy: &ApprovalPolicy,
    now: u64,
) -> Result<(), ApproverError> {
    let p = policy.fields();
    let duration = fields.expires_at.saturating_sub(fields.issued_at);
    if duration > p.max_validity_secs {
        return Err(ApproverError::Expired {
            issued_at: fields.issued_at,
            expires_at: fields.expires_at,
            now,
        });
    }
    if now < fields.issued_at || now >= fields.expires_at {
        return Err(ApproverError::Expired {
            issued_at: fields.issued_at,
            expires_at: fields.expires_at,
            now,
        });
    }
    if fields.recovery_generation < p.min_recovery_generation {
        return Err(ApproverError::EpochRegression {
            field: "recovery_generation",
            required_min: p.min_recovery_generation,
            found: fields.recovery_generation,
        });
    }
    if fields.trust_epoch < p.min_trust_epoch {
        return Err(ApproverError::EpochRegression {
            field: "trust_epoch",
            required_min: p.min_trust_epoch,
            found: fields.trust_epoch,
        });
    }
    if fields.revocation_epoch < p.min_revocation_epoch {
        return Err(ApproverError::EpochRegression {
            field: "revocation_epoch",
            required_min: p.min_revocation_epoch,
            found: fields.revocation_epoch,
        });
    }
    if fields.profile_epoch < p.min_profile_epoch {
        return Err(ApproverError::EpochRegression {
            field: "profile_epoch",
            required_min: p.min_profile_epoch,
            found: fields.profile_epoch,
        });
    }
    if fields.key_set_epoch < p.min_key_set_epoch {
        return Err(ApproverError::EpochRegression {
            field: "key_set_epoch",
            required_min: p.min_key_set_epoch,
            found: fields.key_set_epoch,
        });
    }
    Ok(())
}

/// Single human approver submission pairing the composite [`CoSignatureEnvelope`] over
/// `MCJ-1(ApproverAttestation)` with the device-signed [`DeviceActivationAssertion`] committed by
/// [`ApproverAttestation::activation_assertion_digest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedApproval {
    /// Policy-bound composite co-signature envelope over canonical `MCJ-1(ApproverAttestation)`.
    pub envelope: CoSignatureEnvelope,
    /// Device-signed per-approval hardware activation assertion verified independently by the
    /// executor against the enrolled hardware key and pinned [`crate::enrollment::HardwareActivationPolicy`].
    pub activation_assertion: DeviceActivationAssertion,
}

/// Cryptographic governance and verification context supplied by the executor.
pub struct VerificationContext<'a> {
    /// Expected logical operation identifier (must equal the signed `subject.logical_operation`).
    pub logical_operation: &'a str,
    /// Expected authority scope (must equal `subject.authority`).
    pub expected_authority: AuthorityScope,
    /// Expected signature domain (`TenantAuthorization` or `TrustRootUpdate`).
    pub expected_domain: SignatureDomain,
    /// Executor-pinned SHA-512 digest of the authoritative [`ApproverSetSnapshot`].
    pub expected_approver_set_digest: Sha512Digest,
    /// Executor-pinned SHA-512 digest of the authoritative [`ApprovalPolicy`].
    pub expected_approval_policy_digest: Sha512Digest,
    /// Independently trusted monotonic epoch floors enforced before signature verification.
    pub min_epochs: TrustedEpochFloors,
    /// Current trusted clock timestamp (seconds since Unix epoch).
    pub now: u64,
    /// Trusted authoritative action impact classifier (use
    /// [`crate::plan::ConservativeImpactClassifier`] when no domain-specific classifier is
    /// configured).
    pub impact_classifier: &'a dyn ActionImpactClassifier,
    /// Optional verified profile selection witness (must match `subject.profile_selection_ref`).
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified profile exception witness (must match `subject.profile_exception_ref`).
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding enforced against both `snapshot` and
    /// profile witnesses.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Pure-Rust signature verification provider.
    pub verifier: &'a dyn SignatureVerifier,
}

/// Opaque, non-cloneable, cryptographically verified distinct-human quorum proof constructible
/// exclusively by [`verify_quorum`].
///
/// All fields are private and [`Clone`] is intentionally unimplemented so downstream code cannot
/// forge a quorum witness, duplicate consumption authority, or reset [`CeremonyState`] after
/// consumption:
///
/// ```compile_fail
/// use munio_approver_verify::verifier::VerifiedQuorum;
///
/// fn cannot_forge(v: VerifiedQuorum) {
///     let _ = VerifiedQuorum { ..v };
/// }
/// ```
///
/// ```compile_fail
/// use munio_approver_verify::plan::CeremonyState;
/// use munio_approver_verify::verifier::VerifiedQuorum;
///
/// fn cannot_reset_state(mut v: VerifiedQuorum) {
///     v.state = CeremonyState::Verified;
/// }
/// ```
///
/// ```compile_fail
/// use munio_approver_verify::verifier::VerifiedQuorum;
///
/// fn cannot_clone(v: VerifiedQuorum) {
///     let _ = v.clone();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedQuorum {
    tenant_id: TenantId,
    ceremony_id: String,
    logical_operation: String,
    subject_digest: Sha512Digest,
    issued_at: u64,
    expires_at: u64,
    plan_view: IndependentPlanView,
    verified_humans: Vec<PrincipalId>,
    distinct_approvers: usize,
    policy_decision: PolicyDecision,
    state: CeremonyState,
}

impl VerifiedQuorum {
    /// Verified owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified ceremony identifier.
    #[must_use]
    pub fn ceremony_id(&self) -> &str {
        &self.ceremony_id
    }

    /// Verified logical operation bound at verification time.
    #[must_use]
    pub fn logical_operation(&self) -> &str {
        &self.logical_operation
    }

    /// Verified common SHA-512 subject digest (`H`).
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }

    /// Subject issuance timestamp (seconds since Unix epoch).
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Subject exclusive expiry timestamp (seconds since Unix epoch).
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Independently verified plan review summary (including optional typed execution window).
    #[must_use]
    pub const fn plan_view(&self) -> &IndependentPlanView {
        &self.plan_view
    }

    /// Sorted unique verified human principals who approved the subject.
    #[must_use]
    pub fn verified_humans(&self) -> &[PrincipalId] {
        &self.verified_humans
    }

    /// Number of distinct verified human approvers (always `>= policy.quorum.required()`).
    #[must_use]
    pub const fn distinct_approvers(&self) -> usize {
        self.distinct_approvers
    }

    /// Cryptographic policy decision recorded from the verified envelopes.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Current ceremony state (`Verified`, or `Consumed` after consumption).
    #[must_use]
    pub const fn state(&self) -> CeremonyState {
        self.state
    }

    /// Derive the exact [`ReplayKey`] bound to this verified quorum.
    #[must_use]
    pub fn replay_key(&self) -> ReplayKey {
        ReplayKey {
            tenant_id: self.tenant_id.clone(),
            ceremony_id: self.ceremony_id.clone(),
            logical_operation: self.logical_operation.clone(),
            subject_digest: self.subject_digest,
        }
    }

    fn check_consumption_time(&self, now: u64) -> Result<(), ApproverError> {
        if now < self.issued_at || now >= self.expires_at {
            return Err(ApproverError::Expired {
                issued_at: self.issued_at,
                expires_at: self.expires_at,
                now,
            });
        }
        if let Some(window) = &self.plan_view.execution_window
            && !window.contains(now)
        {
            return Err(ApproverError::OutsideExecutionWindow {
                start_unix_secs: window.start_unix_secs(),
                end_unix_secs: window.end_unix_secs(),
                now,
            });
        }
        Ok(())
    }

    /// Transition this verified quorum into [`CeremonyState::Consumed`] while validating both the
    /// subject validity window (`issued_at <= now < expires_at`) and any scheduled plan execution
    /// window (`start_unix_secs <= now < end_unix_secs`), then recording its internally derived
    /// [`ReplayKey`] in `replay_store`.
    ///
    /// Rejects expired or out-of-window witnesses **before** accessing `replay_store` or mutating
    /// witness state.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if already consumed,
    /// [`ApproverError::Expired`] if `now < issued_at` or `now >= expires_at`,
    /// [`ApproverError::OutsideExecutionWindow`] if the plan carries a typed execution window that
    /// does not contain `now`, or [`ApproverError::ReplayDetected`] if the bound replay key was
    /// already consumed.
    pub fn consume(
        &mut self,
        replay_store: &mut dyn ReplayStore,
        now: u64,
    ) -> Result<ReplayKey, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Consumed)?;
        self.check_consumption_time(now)?;
        let key = self.replay_key();
        replay_store.consume(key.clone())?;
        self.state = next;
        Ok(key)
    }

    /// Transition this verified quorum into [`CeremonyState::Consumed`] after proving that
    /// `expected_key` matches every verified field `(tenant_id, ceremony_id, logical_operation,
    /// subject_digest)` of this witness and that `now` lies within both the subject validity
    /// window and any scheduled plan execution window.
    ///
    /// Rejects key mismatches and expired/out-of-window witnesses **before** accessing
    /// `replay_store` or mutating witness state.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::MixedSubject`] if `expected_key` diverges on any bound field,
    /// [`ApproverError::InvalidTransition`] if already consumed, [`ApproverError::Expired`] if
    /// `now < issued_at` or `now >= expires_at`, [`ApproverError::OutsideExecutionWindow`] if
    /// `now` falls outside the plan's execution window, or [`ApproverError::ReplayDetected`] if
    /// already recorded in `replay_store`.
    pub fn consume_expected(
        &mut self,
        replay_store: &mut dyn ReplayStore,
        expected_key: &ReplayKey,
        now: u64,
    ) -> Result<(), ApproverError> {
        let bound_key = self.replay_key();
        if *expected_key != bound_key {
            return Err(ApproverError::MixedSubject);
        }
        let next = self.state.transition_to(CeremonyState::Consumed)?;
        self.check_consumption_time(now)?;
        replay_store.consume(bound_key)?;
        self.state = next;
        Ok(())
    }
}

fn validate_executor_epoch_floors(
    fields: &AuthorizationSubjectInput,
    policy: &ApprovalPolicy,
    floors: &TrustedEpochFloors,
) -> Result<(), ApproverError> {
    let p = policy.fields();
    let checks = [
        (
            "recovery_generation",
            p.min_recovery_generation,
            fields.recovery_generation,
            floors.min_recovery_generation,
        ),
        (
            "trust_epoch",
            p.min_trust_epoch,
            fields.trust_epoch,
            floors.min_trust_epoch,
        ),
        (
            "revocation_epoch",
            p.min_revocation_epoch,
            fields.revocation_epoch,
            floors.min_revocation_epoch,
        ),
        (
            "profile_epoch",
            p.min_profile_epoch,
            fields.profile_epoch,
            floors.min_profile_epoch,
        ),
        (
            "key_set_epoch",
            p.min_key_set_epoch,
            fields.key_set_epoch,
            floors.min_key_set_epoch,
        ),
    ];
    for (field, policy_min, subject_val, executor_min) in checks {
        if policy_min < executor_min {
            return Err(ApproverError::EpochRegression {
                field,
                required_min: executor_min,
                found: policy_min,
            });
        }
        if subject_val < executor_min {
            return Err(ApproverError::EpochRegression {
                field,
                required_min: executor_min,
                found: subject_val,
            });
        }
    }
    Ok(())
}

/// Shared subject-to-policy compatibility expectations enforced identically by both
/// [`verify_quorum`] and independent approver ceremony preparation.
pub struct SubjectPolicyExpectations<'a> {
    /// Expected logical operation identifier.
    pub logical_operation: &'a str,
    /// Expected authority scope.
    pub expected_authority: AuthorityScope,
    /// Expected signature domain (`TenantAuthorization` or `TrustRootUpdate`).
    pub expected_domain: SignatureDomain,
    /// Pinned SHA-512 digest of the authoritative [`ApproverSetSnapshot`].
    pub expected_approver_set_digest: Sha512Digest,
    /// Pinned SHA-512 digest of the authoritative [`ApprovalPolicy`].
    pub expected_approval_policy_digest: Sha512Digest,
    /// Independently trusted monotonic epoch floors.
    pub min_epochs: TrustedEpochFloors,
    /// Current trusted clock timestamp (seconds since Unix epoch).
    pub now: u64,
    /// Optional verified profile selection witness.
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified profile exception witness.
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding for `snapshot`.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
}

/// Enforce complete compatibility between `subject`, `snapshot`, `policy`, and `expected`.
///
/// # Errors
///
/// Returns [`ApproverError`] if any identity, domain, tenant, digest, trust-root, quorum,
/// component-order, witness, epoch, or validity check fails.
pub fn validate_subject_policy_compatibility(
    subject: &AuthorizationSubject,
    snapshot: &ApproverSetSnapshot,
    policy: &ApprovalPolicy,
    expected: &SubjectPolicyExpectations<'_>,
) -> Result<(), ApproverError> {
    let fields = subject.fields();
    let p = policy.fields();

    if !is_canonical_identifier(expected.logical_operation) {
        return Err(ApproverError::InvalidSubject(
            "logical_operation must be a canonical identifier",
        ));
    }
    if fields.logical_operation != expected.logical_operation {
        return Err(ApproverError::MixedSubject);
    }
    if fields.authority != expected.expected_authority {
        return Err(ApproverError::MixedSubject);
    }
    if fields.signature_domain != expected.expected_domain {
        return Err(ApproverError::MixedSubject);
    }
    if p.tenant_id != fields.tenant_id {
        return Err(ApproverError::InvalidPolicy(
            "approval policy tenant_id does not match subject tenant_id",
        ));
    }
    if *snapshot.tenant_id() != fields.tenant_id {
        return Err(ApproverError::InvalidEnrollment(
            "approver set snapshot tenant_id does not match subject tenant_id",
        ));
    }
    if let Some(expected_root) = expected.expected_trust_root
        && snapshot.governance_root_binding() != expected_root
    {
        return Err(ApproverError::EnrollmentAuthenticationFailed(
            "approver set snapshot trust root does not match expected governance trust root",
        ));
    }
    if policy.policy_digest() != expected.expected_approval_policy_digest {
        return Err(ApproverError::PolicyDigestMismatch);
    }
    if snapshot.snapshot_digest() != expected.expected_approver_set_digest {
        return Err(ApproverError::ApproverSetDigestMismatch);
    }
    if fields.approval_policy_digest != policy.policy_digest() {
        return Err(ApproverError::PolicyDigestMismatch);
    }
    if fields.approval_policy_revision != policy.policy_revision() {
        return Err(ApproverError::PolicyDigestMismatch);
    }
    if fields.approver_set_digest != snapshot.snapshot_digest() {
        return Err(ApproverError::ApproverSetDigestMismatch);
    }
    if fields.quorum != p.quorum {
        return Err(ApproverError::InvalidPolicy(
            "subject quorum does not match pinned approval policy",
        ));
    }
    if fields.assurance_label != p.assurance_label {
        return Err(ApproverError::InvalidPolicy(
            "subject assurance_label does not match pinned approval policy",
        ));
    }
    if expected.expected_domain == SignatureDomain::TrustRootUpdate
        && fields.impact_class != ImpactClass::TrustChange
    {
        return Err(ApproverError::InvalidSubject(
            "trust-root-update domain requires trust-change impact_class",
        ));
    }
    let expected_components: Vec<&str> = p.suite.component_algorithms().to_vec();
    let subject_components: Vec<&str> = fields
        .required_components
        .iter()
        .map(String::as_str)
        .collect();
    if subject_components != expected_components {
        return Err(ApproverError::InvalidPolicy(
            "subject required_components do not match pinned approval policy suite",
        ));
    }

    if expected
        .profile_selection
        .map(VerifiedProfileSelection::digest)
        .copied()
        != fields.profile_selection_ref
    {
        return Err(ApproverError::InvalidPolicy(
            "subject profile_selection_ref must match verified profile selection witness",
        ));
    }

    if expected
        .profile_exception
        .map(VerifiedProfileException::digest)
        .copied()
        != fields.profile_exception_ref
    {
        return Err(ApproverError::InvalidPolicy(
            "subject profile_exception_ref must match verified profile exception witness",
        ));
    }

    policy.validate_against_snapshot(snapshot, &fields.requester)?;
    validate_executor_epoch_floors(fields, policy, &expected.min_epochs)?;
    validate_subject_window_and_epochs(fields, policy, expected.now)?;
    Ok(())
}

/// Independently verify a complete set of approver [`CoSignatureEnvelope`] records against
/// `subject`, `plan`, `snapshot`, `policy`, and `ctx`.
///
/// Enforces every invariant fail-closed:
/// - `ctx.logical_operation` is a canonical identifier and matches `subject.logical_operation`,
/// - `subject.authority == ctx.expected_authority` and
///   `subject.signature_domain == ctx.expected_domain`,
/// - `policy.fields().tenant_id == subject.tenant_id` and
///   `snapshot.tenant_id() == &subject.tenant_id`,
/// - `snapshot.governance_root_binding()` matches `ctx.expected_trust_root` when supplied,
/// - `subject.approval_policy_digest == policy.policy_digest()` and
///   `subject.approval_policy_revision == policy.policy_revision()`,
/// - `subject.approver_set_digest == snapshot.snapshot_digest()`,
/// - `subject.quorum == policy.quorum` and `subject.assurance_label == policy.assurance_label`,
/// - `subject.required_components` matches `policy.suite.component_algorithms()` in exact order,
/// - `subject.profile_selection_ref` and `ctx.profile_selection` are both absent or both present
///   with identical SHA-512 witness digests,
/// - `subject.profile_exception_ref` and `ctx.profile_exception` are both absent or both present
///   with identical SHA-512 witness digests,
/// - `plan` matches `subject.tenant_id`, dual plan digests, dual target-scope digests, typed
///   execution-window digest, content digests, and minimum derived impact class,
/// - `ctx.now` satisfies both the subject validity window (`issued_at <= now < expires_at`) and
///   any scheduled plan execution window (`start_unix_secs <= now < end_unix_secs`),
/// - all five monotonic epoch floors hold against both `policy` and `ctx.min_epochs`,
/// - every submitted envelope passes policy-bound strict AND-verification under its enrolled
///   active composite key-set,
/// - every attestation carries `subject_digest == H` and
///   `subject_type == AttestationSubjectType::AuthorizationSubject` (rejecting mixed subjects and
///   governance-record subject types), matches `enrollment_binding_digest`, satisfies custody
///   policy (including at least one hardware-backed component), and never counts the requester,
/// - multiple envelopes or multiple enrolled keys for the same human count as **one** human vote
///   via [`munio_kernel::quorum::evaluate_quorum`].
///
/// # Errors
///
/// Returns [`ApproverError`] on any integrity, policy, enrollment, trust-root, custody,
/// execution-window, mixed-subject, self-approval, cryptographic, or quorum defect.
pub fn verify_quorum(
    subject: &AuthorizationSubject,
    plan: &CompiledPlan,
    snapshot: &ApproverSetSnapshot,
    policy: &ApprovalPolicy,
    approvals: &[SignedApproval],
    ctx: &VerificationContext<'_>,
) -> Result<VerifiedQuorum, ApproverError> {
    let fields = subject.fields();
    let p = policy.fields();

    validate_subject_policy_compatibility(
        subject,
        snapshot,
        policy,
        &SubjectPolicyExpectations {
            logical_operation: ctx.logical_operation,
            expected_authority: ctx.expected_authority,
            expected_domain: ctx.expected_domain,
            expected_approver_set_digest: ctx.expected_approver_set_digest,
            expected_approval_policy_digest: ctx.expected_approval_policy_digest,
            min_epochs: ctx.min_epochs,
            now: ctx.now,
            profile_selection: ctx.profile_selection,
            profile_exception: ctx.profile_exception,
            expected_trust_root: ctx.expected_trust_root,
        },
    )?;
    if approvals.len() > MAX_QUORUM_APPROVERS {
        return Err(ApproverError::Kernel(KernelError::TooManyQuorumApprovers {
            max: MAX_QUORUM_APPROVERS,
            found: approvals.len(),
        }));
    }

    let plan_view = verify_and_render_plan_with_classifier(subject, plan, ctx.impact_classifier)?;
    if let Some(window) = &plan_view.execution_window
        && !window.contains(ctx.now)
    {
        return Err(ApproverError::OutsideExecutionWindow {
            start_unix_secs: window.start_unix_secs(),
            end_unix_secs: window.end_unix_secs(),
            now: ctx.now,
        });
    }

    let expected_subject_digest = subject.subject_digest();
    let mut verified_principals = Vec::new();
    let mut verified_unique = BTreeSet::new();
    let mut seen_activation_nonces = BTreeSet::new();
    let mut last_decision: Option<PolicyDecision> = None;

    for approval in approvals {
        let envelope = &approval.envelope;
        let activation = &approval.activation_assertion;
        let attestation = ApproverAttestation::from_canonical_bytes(&envelope.canonical_subject)?;
        if attestation.subject_type != AttestationSubjectType::AuthorizationSubject
            || attestation.subject_digest != expected_subject_digest
        {
            return Err(ApproverError::MixedSubject);
        }
        if attestation.signer_principal_id == fields.requester {
            return Err(ApproverError::RequesterSelfApproval);
        }

        let enrollment =
            snapshot.resolve_active(&attestation.key_id, &attestation.signer_principal_id)?;
        if enrollment.binding_digest() != attestation.enrollment_binding_digest {
            return Err(ApproverError::AttestationMalformed(
                "enrollment_binding_digest mismatch",
            ));
        }
        if enrollment.suite() != p.suite {
            return Err(ApproverError::HardwareProfileUnavailable(
                "enrolled key suite does not match pinned approval policy suite",
            ));
        }

        let verified_activation_digest = verify_device_activation_assertion(
            activation,
            expected_subject_digest,
            ctx.expected_domain,
            p.suite,
            enrollment,
            &p.activation_policy,
            ctx.verifier,
        )?;
        if verified_activation_digest != attestation.activation_assertion_digest {
            return Err(ApproverError::ActivationRequired(
                "attestation activation_assertion_digest does not match device activation assertion",
            ));
        }
        if !seen_activation_nonces.insert(activation.challenge_nonce) {
            return Err(ApproverError::ActivationRequired(
                "duplicate hardware activation challenge nonce within quorum submission",
            ));
        }
        if activation.issued_at_unix_secs < fields.issued_at
            || activation.issued_at_unix_secs >= fields.expires_at
        {
            return Err(ApproverError::ActivationRequired(
                "hardware activation timestamp falls outside authorization subject window",
            ));
        }
        if attestation.signed_at_unix_secs < fields.issued_at
            || attestation.signed_at_unix_secs >= fields.expires_at
        {
            return Err(ApproverError::ActivationRequired(
                "attestation signing timestamp falls outside authorization subject window",
            ));
        }
        if attestation.signed_at_unix_secs < activation.issued_at_unix_secs {
            return Err(ApproverError::ActivationRequired(
                "attestation signing timestamp regressed before hardware activation timestamp",
            ));
        }
        if attestation.signed_at_unix_secs - activation.issued_at_unix_secs
            > p.activation_policy.max_activation_age_secs
        {
            return Err(ApproverError::ActivationRequired(
                "hardware activation permit exceeded policy max_activation_age_secs before signing",
            ));
        }
        if attestation.signed_at_unix_secs > ctx.now {
            return Err(ApproverError::ActivationRequired(
                "attestation signing timestamp is in the future relative to executor clock",
            ));
        }

        let trusted_keys = enrollment.trusted_component_keys();
        let decision = verify_cosignature_envelope_with_policy(
            envelope,
            p.profile,
            ctx.expected_domain,
            p.suite,
            fields.profile_epoch,
            ctx.profile_selection,
            ctx.profile_exception,
            ctx.expected_trust_root,
            Some(fields.assurance_label),
            &trusted_keys,
            ctx.verifier,
        )
        .map_err(|err| match err {
            PolicyVerifyError::Policy(policy_err) => ApproverError::CryptoPolicy(policy_err),
            _ => ApproverError::SignatureVerify(munio_crypto::verify::VerifyError::Integrity),
        })?;

        last_decision = Some(decision);
        verified_principals.push(attestation.signer_principal_id.clone());
        verified_unique.insert(attestation.signer_principal_id);
    }

    let quorum_decision =
        evaluate_quorum(p.quorum.required(), &verified_principals).map_err(|err| match err {
            KernelError::QuorumNotMet { required, distinct } => {
                ApproverError::QuorumNotMet { required, distinct }
            }
            other => ApproverError::Kernel(other),
        })?;

    let (QuorumDecision::Met { distinct_approvers }, Some(policy_decision)) =
        (quorum_decision, last_decision)
    else {
        return Err(ApproverError::QuorumNotMet {
            required: p.quorum.required(),
            distinct: verified_unique.len(),
        });
    };

    Ok(VerifiedQuorum {
        tenant_id: fields.tenant_id.clone(),
        ceremony_id: fields.ceremony_id.clone(),
        logical_operation: fields.logical_operation.clone(),
        subject_digest: expected_subject_digest,
        issued_at: fields.issued_at,
        expires_at: fields.expires_at,
        plan_view,
        verified_humans: verified_unique.into_iter().collect(),
        distinct_approvers,
        policy_decision,
        state: CeremonyState::Verified,
    })
}

#[cfg(test)]
mod replay_guard_tests {
    use alloc::string::String;

    use munio_contracts::digest::Sha512Digest;
    use munio_contracts::ids::TenantId;

    use super::{ReplayGuard, ReplayKey};
    use crate::error::ApproverError;

    #[test]
    fn replay_guard_enforces_ceremony_id_and_subject_digest_independently()
    -> Result<(), ApproverError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| ApproverError::InvalidSubject("invalid tenant"))?;
        let mut guard = ReplayGuard::new();
        let base = ReplayKey {
            tenant_id: tenant.clone(),
            ceremony_id: String::from("cer:indep-1"),
            logical_operation: String::from("op:indep"),
            subject_digest: Sha512Digest::from_bytes([0x41; 64]),
        };
        let same_ceremony_diff_digest = ReplayKey {
            tenant_id: tenant.clone(),
            ceremony_id: String::from("cer:indep-1"),
            logical_operation: String::from("op:indep"),
            subject_digest: Sha512Digest::from_bytes([0x42; 64]),
        };
        let diff_ceremony_same_digest = ReplayKey {
            tenant_id: tenant,
            ceremony_id: String::from("cer:indep-2"),
            logical_operation: String::from("op:indep"),
            subject_digest: Sha512Digest::from_bytes([0x41; 64]),
        };
        assert!(!guard.is_consumed(&base));
        assert!(!guard.is_exact_pair_consumed(&base));
        assert!(guard.consume(base.clone()).is_ok());
        assert!(guard.is_consumed(&base));
        assert!(guard.is_exact_pair_consumed(&base));
        assert!(guard.is_consumed(&same_ceremony_diff_digest));
        assert!(!guard.is_exact_pair_consumed(&same_ceremony_diff_digest));
        assert!(guard.is_consumed(&diff_ceremony_same_digest));
        assert!(!guard.is_exact_pair_consumed(&diff_ceremony_same_digest));
        assert!(matches!(
            guard.consume(same_ceremony_diff_digest),
            Err(ApproverError::ReplayDetected)
        ));
        assert!(matches!(
            guard.consume(diff_ceremony_same_digest),
            Err(ApproverError::ReplayDetected)
        ));
        Ok(())
    }
}

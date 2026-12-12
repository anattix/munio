//! Independent executor-side quorum verification and replay consumption.
//!
//! Executors never trust a server boolean. They recompute `H = sha512(MCJ-1(AuthorizationSubject))`,
//! `approver_set_digest`, and `approval_policy_digest`, independently verify the [`CompiledPlan`]
//! (plan, target scope, execution window, content digests, and minimum impact class), compare
//! signed governance references against verified witnesses, validate every [`CoSignatureEnvelope`]
//! under `munio-crypto` policy-bound strict AND-verification, resolve each enrolled
//! `(key_id, signer_principal_id)` against the current snapshot, reject requester self-approval,
//! revoked keys, and mixed subjects, delegate distinct-human counting to
//! `munio-kernel::quorum::evaluate_quorum`, and consume replay keys by
//! `(tenant_id, ceremony_id, logical_operation, subject_digest)` through a [`ReplayStore`].

use std::collections::BTreeSet;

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

use crate::ceremony::{
    CeremonyState, IndependentPlanView, validate_subject_window_and_epochs, verify_and_render_plan,
};
use crate::enrollment::{ApprovalPolicy, ApproverSetSnapshot};
use crate::error::ApproverError;
use crate::subject::{
    ApproverAttestation, AttestationSubjectType, AuthorizationSubject, ImpactClass,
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

/// Replay-consumption store rejecting duplicate execution of any consumed
/// `(tenant_id, ceremony_id, logical_operation, subject_digest)` key.
///
/// Production executors **must** back this trait with a durable, crash-safe store (for example a
/// transactional unique constraint persisted across restarts and replicas). [`ReplayGuard`] is an
/// in-memory implementation intended only for single-process tests and ephemeral harnesses.
pub trait ReplayStore {
    /// Check whether `key` has already been consumed.
    ///
    /// # Errors
    ///
    /// Returns an [`ApproverError`] if the underlying durable store cannot be queried.
    fn is_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError>;

    /// Atomically record `key` as consumed, failing closed with [`ApproverError::ReplayDetected`]
    /// if it was already present.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ReplayDetected`] if `key` was previously consumed, or another
    /// [`ApproverError`] if durable persistence fails.
    fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError>;
}

/// In-memory single-process [`ReplayStore`] rejecting duplicate execution of any consumed
/// `(tenant_id, ceremony_id, logical_operation, subject_digest)` key.
///
/// This type does **not** persist across process restarts or separate executor instances;
/// production executors must supply a durable [`ReplayStore`] implementation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReplayGuard {
    consumed: BTreeSet<ReplayKey>,
}

impl ReplayGuard {
    /// Create an empty in-memory replay guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `key` has already been consumed in memory.
    #[must_use]
    pub fn is_consumed(&self, key: &ReplayKey) -> bool {
        self.consumed.contains(key)
    }

    /// Record `key` as consumed in memory, failing closed with [`ApproverError::ReplayDetected`]
    /// if it was already present.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ReplayDetected`] if `key` was previously consumed.
    pub fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError> {
        if !self.consumed.insert(key) {
            return Err(ApproverError::ReplayDetected);
        }
        Ok(())
    }
}

impl ReplayStore for ReplayGuard {
    fn is_consumed(&self, key: &ReplayKey) -> Result<bool, ApproverError> {
        Ok(Self::is_consumed(self, key))
    }

    fn consume(&mut self, key: ReplayKey) -> Result<(), ApproverError> {
        Self::consume(self, key)
    }
}

/// Cryptographic governance and verification context supplied by the executor.
pub struct VerificationContext<'a> {
    /// Logical operation identifier bound into the verified quorum's replay key.
    pub logical_operation: &'a str,
    /// Expected signature domain (`TenantAuthorization` or `TrustRootUpdate`).
    pub expected_domain: SignatureDomain,
    /// Expected attestation subject type (`AuthorizationSubject` or exception/selection type).
    pub expected_subject_type: AttestationSubjectType,
    /// Current trusted clock timestamp (seconds since Unix epoch).
    pub now: u64,
    /// Optional verified profile selection witness (must match `subject.profile_selection_ref`).
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified profile exception witness (must match `subject.profile_exception_ref`).
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding for witnesses.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Pure-Rust signature verification provider.
    pub verifier: &'a dyn SignatureVerifier,
}

/// Opaque, cryptographically verified distinct-human quorum proof constructible exclusively by
/// [`verify_quorum`].
///
/// All fields are private so downstream code cannot forge a quorum witness or reset its
/// [`CeremonyState`] after consumption:
///
/// ```compile_fail
/// use munio_approver::verifier::VerifiedQuorum;
///
/// fn cannot_forge(v: VerifiedQuorum) {
///     let _ = VerifiedQuorum { ..v };
/// }
/// ```
///
/// ```compile_fail
/// use munio_approver::ceremony::CeremonyState;
/// use munio_approver::verifier::VerifiedQuorum;
///
/// fn cannot_reset_state(mut v: VerifiedQuorum) {
///     v.state = CeremonyState::Verified;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuorum {
    tenant_id: TenantId,
    ceremony_id: String,
    logical_operation: String,
    subject_digest: Sha512Digest,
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

    /// Independently verified plan review summary.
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

    /// Transition this verified quorum into [`CeremonyState::Consumed`] while recording its
    /// internally derived [`ReplayKey`] in `replay_store`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if already consumed, or
    /// [`ApproverError::ReplayDetected`] if the bound replay key was already consumed.
    pub fn consume(
        &mut self,
        replay_store: &mut dyn ReplayStore,
    ) -> Result<ReplayKey, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Consumed)?;
        let key = self.replay_key();
        replay_store.consume(key.clone())?;
        self.state = next;
        Ok(key)
    }

    /// Transition this verified quorum into [`CeremonyState::Consumed`] after proving that
    /// `expected_key` matches every verified field `(tenant_id, ceremony_id, logical_operation,
    /// subject_digest)` of this witness.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::MixedSubject`] if `expected_key` diverges on any bound field,
    /// [`ApproverError::InvalidTransition`] if already consumed, or
    /// [`ApproverError::ReplayDetected`] if already recorded in `replay_store`.
    pub fn consume_expected(
        &mut self,
        replay_store: &mut dyn ReplayStore,
        expected_key: &ReplayKey,
    ) -> Result<(), ApproverError> {
        let bound_key = self.replay_key();
        if *expected_key != bound_key {
            return Err(ApproverError::MixedSubject);
        }
        let next = self.state.transition_to(CeremonyState::Consumed)?;
        replay_store.consume(bound_key)?;
        self.state = next;
        Ok(())
    }
}

/// Independently verify a complete set of approver [`CoSignatureEnvelope`] records against
/// `subject`, `plan`, `snapshot`, `policy`, and `ctx`.
///
/// Enforces every invariant fail-closed:
/// - `ctx.logical_operation` is a canonical identifier,
/// - `subject.approval_policy_digest == policy.policy_digest()`,
/// - `subject.approver_set_digest == snapshot.snapshot_digest()`,
/// - `subject.quorum == policy.quorum` and `subject.assurance_label == policy.assurance_label`,
/// - `subject.required_components` matches `policy.suite.component_algorithms()` in exact order,
/// - `subject.profile_selection_ref` and `ctx.profile_selection` are both absent or both present
///   with identical SHA-512 witness digests,
/// - `subject.profile_exception_ref` and `ctx.profile_exception` are both absent or both present
///   with identical SHA-512 witness digests,
/// - `plan` matches `subject.tenant_id`, dual plan digests, dual target-scope digests, execution
///   window digest, content digests, and minimum derived impact class,
/// - `subject` validity window and all five monotonic epoch floors hold at `ctx.now`,
/// - every submitted envelope passes policy-bound strict AND-verification under its enrolled
///   active composite key-set,
/// - every attestation carries `subject_digest == H` and `subject_type == ctx.expected_subject_type`
///   (rejecting mixed subjects), matches `enrollment_binding_digest`, satisfies custody policy
///   (including at least one hardware-backed component), and never counts the requester,
/// - multiple envelopes or multiple enrolled keys for the same human count as **one** human vote
///   via [`munio_kernel::quorum::evaluate_quorum`].
///
/// # Errors
///
/// Returns [`ApproverError`] on any integrity, policy, enrollment, custody, mixed-subject,
/// self-approval, cryptographic, or quorum defect.
pub fn verify_quorum(
    subject: &AuthorizationSubject,
    plan: &CompiledPlan,
    snapshot: &ApproverSetSnapshot,
    policy: &ApprovalPolicy,
    envelopes: &[CoSignatureEnvelope],
    ctx: &VerificationContext<'_>,
) -> Result<VerifiedQuorum, ApproverError> {
    let fields = subject.fields();
    let p = policy.fields();

    if !is_canonical_identifier(ctx.logical_operation) {
        return Err(ApproverError::InvalidSubject(
            "logical_operation must be a canonical identifier",
        ));
    }
    if fields.approval_policy_digest != policy.policy_digest() {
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
    if ctx.expected_domain == SignatureDomain::TrustRootUpdate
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

    if ctx
        .profile_selection
        .map(VerifiedProfileSelection::digest)
        .copied()
        != fields.profile_selection_ref
    {
        return Err(ApproverError::InvalidPolicy(
            "subject profile_selection_ref must match verified profile selection witness",
        ));
    }

    if ctx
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
    validate_subject_window_and_epochs(fields, policy, ctx.now)?;
    if envelopes.len() > MAX_QUORUM_APPROVERS {
        return Err(ApproverError::Kernel(KernelError::TooManyQuorumApprovers {
            max: MAX_QUORUM_APPROVERS,
            found: envelopes.len(),
        }));
    }

    let plan_view = verify_and_render_plan(subject, plan)?;

    let expected_subject_digest = subject.subject_digest();
    let mut verified_principals = Vec::with_capacity(envelopes.len());
    let mut verified_unique = BTreeSet::new();
    let mut last_decision: Option<PolicyDecision> = None;

    for envelope in envelopes {
        let attestation = ApproverAttestation::from_canonical_bytes(&envelope.canonical_subject)?;
        if attestation.subject_type != ctx.expected_subject_type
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
        enrollment.validate_against_activation_policy(&p.activation_policy)?;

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
        logical_operation: String::from(ctx.logical_operation),
        subject_digest: expected_subject_digest,
        plan_view,
        verified_humans: verified_unique.into_iter().collect(),
        distinct_approvers,
        policy_decision,
        state: CeremonyState::Verified,
    })
}

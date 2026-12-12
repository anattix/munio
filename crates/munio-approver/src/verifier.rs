//! Independent executor-side quorum verification and replay consumption.
//!
//! Executors never trust a server boolean. They recompute `H = sha512(MCJ-1(AuthorizationSubject))`,
//! `approver_set_digest`, and `approval_policy_digest`, independently verify the [`CompiledPlan`],
//! validate every [`CoSignatureEnvelope`] under `munio-crypto` policy-bound strict AND-verification,
//! resolve each enrolled `(key_id, signer_principal_id)` against the current snapshot, reject
//! requester self-approval, revoked keys, and mixed subjects, delegate distinct-human counting to
//! `munio-kernel::quorum::evaluate_quorum`, and consume replay keys by
//! `(tenant_id, ceremony_id, logical_operation, subject_digest)`.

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
use crate::subject::{ApproverAttestation, AttestationSubjectType, AuthorizationSubject};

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

/// Monotonic in-memory replay consumption guard rejecting duplicate execution of any consumed
/// `(tenant_id, ceremony_id, logical_operation, subject_digest)` key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReplayGuard {
    consumed: BTreeSet<ReplayKey>,
}

impl ReplayGuard {
    /// Create an empty replay guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `key` has already been consumed.
    #[must_use]
    pub fn is_consumed(&self, key: &ReplayKey) -> bool {
        self.consumed.contains(key)
    }

    /// Record `key` as consumed, failing closed with [`ApproverError::ReplayDetected`] if it was
    /// already present.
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

/// Cryptographic governance and verification context supplied by the executor.
pub struct VerificationContext<'a> {
    /// Expected signature domain (`TenantAuthorization` or `TrustRootUpdate`).
    pub expected_domain: SignatureDomain,
    /// Expected attestation subject type (`AuthorizationSubject` or exception/selection type).
    pub expected_subject_type: AttestationSubjectType,
    /// Current trusted clock timestamp (seconds since Unix epoch).
    pub now: u64,
    /// Optional verified profile selection witness (required for CNSA or non-genesis selections).
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified profile exception witness (required for `mns2` reduced diversity).
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding for witnesses.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Pure-Rust signature verification provider.
    pub verifier: &'a dyn SignatureVerifier,
}

/// Cryptographically verified distinct-human quorum proof returned by [`verify_quorum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuorum {
    /// Independently verified plan review summary.
    pub plan_view: IndependentPlanView,
    /// Sorted unique verified human principals who approved the subject.
    pub verified_humans: Vec<PrincipalId>,
    /// Number of distinct verified human approvers (always `>= policy.quorum.required()`).
    pub distinct_approvers: usize,
    /// Cryptographic policy decision recorded from the verified envelopes.
    pub policy_decision: PolicyDecision,
    /// Resulting ceremony state (`Verified`, or `Consumed` after [`Self::consume`]).
    pub state: CeremonyState,
}

impl VerifiedQuorum {
    /// Transition this verified quorum into [`CeremonyState::Consumed`] while recording its
    /// [`ReplayKey`] in `replay_guard`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if already consumed, or
    /// [`ApproverError::ReplayDetected`] if the replay key was already consumed.
    pub fn consume(
        &mut self,
        replay_guard: &mut ReplayGuard,
        key: ReplayKey,
    ) -> Result<(), ApproverError> {
        let next = self.state.transition_to(CeremonyState::Consumed)?;
        replay_guard.consume(key)?;
        self.state = next;
        Ok(())
    }
}

/// Independently verify a complete set of approver [`CoSignatureEnvelope`] records against
/// `subject`, `plan`, `snapshot`, `policy`, and `ctx`.
///
/// Enforces every invariant fail-closed:
/// - `subject.approval_policy_digest == policy.policy_digest()`,
/// - `subject.approver_set_digest == snapshot.snapshot_digest()`,
/// - `subject.quorum == policy.quorum` and `subject.assurance_label == policy.assurance_label`,
/// - `subject.required_components` matches `policy.suite.component_algorithms()` in exact order,
/// - `plan` matches `subject.tenant_id`, `plan_digest`, and `secure_plan_digest`,
/// - `subject` validity window and all five monotonic epoch floors hold at `ctx.now`,
/// - every submitted envelope passes policy-bound strict AND-verification under its enrolled
///   active composite key-set,
/// - every attestation carries `subject_digest == H` and `subject_type == ctx.expected_subject_type`
///   (rejecting mixed subjects), matches `enrollment_binding_digest`, satisfies custody policy, and
///   never counts the requester,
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
        plan_view,
        verified_humans: verified_unique.into_iter().collect(),
        distinct_approvers,
        policy_decision,
        state: CeremonyState::Verified,
    })
}

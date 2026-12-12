//! Independent tenant approver ceremony: plan verification, deterministic review rendering,
//! per-signature hardware activation, and signed `CoSignatureEnvelope` emission.
//!
//! The approver independently fetches and verifies the original [`CompiledPlan`] against both
//! SHA-256 and SHA-512 digests in [`AuthorizationSubject`] without trusting any management-plane
//! UI rendering, enforces per-signature hardware activation (refusing cached touch and missing
//! hardware with `hardware_profile_unavailable`), and emits one [`CoSignatureEnvelope`] per human
//! over canonical `MCJ-1(ApproverAttestation)`.

use std::collections::BTreeSet;
use std::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::plan::{ActionKind, CompiledPlan};
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::verify::CoSignatureEnvelope;
use munio_custody::sign::{SignatureSigner, SigningComponentKey, sign_cosignature_envelope};

use crate::enrollment::{
    ApprovalPolicy, ApproverSetSnapshot, ComponentCustody, HardwareActivationPolicy,
};
use crate::error::ApproverError;
use crate::subject::{
    ApproverAttestation, AttestationSubjectType, AuthorizationSubject, ImpactClass, QuorumSpec,
};

/// Monotonic lifecycle state of an approval ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CeremonyState {
    /// Subject, policy, and approver snapshot were prepared and validated.
    Prepared,
    /// Original plan and subject digests were independently verified and rendered to the human.
    Reviewed,
    /// Per-signature hardware activation (PIN and fresh presence) succeeded for this subject.
    Activated,
    /// Complete composite `CoSignatureEnvelope` was produced for this approver.
    Signed,
    /// Executor independently verified the complete human quorum and cryptographic proofs.
    Verified,
    /// Execution consumed the authorization under replay protection.
    Consumed,
    /// Approver explicitly denied the authorization request (terminal).
    Denied,
    /// Subject validity window elapsed before completion (terminal).
    Expired,
    /// Enrolled key or ceremony was revoked (terminal).
    Revoked,
    /// Ceremony terminated due to hardware or integrity failure (terminal).
    Failed,
}

impl CeremonyState {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Reviewed => "reviewed",
            Self::Activated => "activated",
            Self::Signed => "signed",
            Self::Verified => "verified",
            Self::Consumed => "consumed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Failed => "failed",
        }
    }

    /// Return `true` iff this state is terminal and admits no further transitions.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Consumed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
        )
    }

    /// Validate whether transitioning from `self` to `next` is permitted by the monotonic ceremony
    /// state machine.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if `self` is terminal or `next` is not a valid
    /// successor state.
    pub const fn transition_to(self, next: Self) -> Result<Self, ApproverError> {
        let allowed = match self {
            Self::Prepared => matches!(
                next,
                Self::Reviewed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Reviewed => matches!(
                next,
                Self::Activated | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Activated => matches!(
                next,
                Self::Signed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Signed => matches!(
                next,
                Self::Verified | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Verified => matches!(
                next,
                Self::Consumed | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Consumed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed => false,
        };
        if allowed {
            Ok(next)
        } else {
            Err(ApproverError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

impl fmt::Display for CeremonyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Independently verified plan review summary rendered directly by the tenant approver artifact
/// without trusting any management-plane page or UI summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentPlanView {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical plan identifier.
    pub plan_id: String,
    /// Common SHA-512 subject digest (`H`) that the human approves.
    pub subject_digest: Sha512Digest,
    /// Impact class of the authorization subject.
    pub impact_class: ImpactClass,
    /// Required M-of-N distinct human quorum.
    pub quorum: QuorumSpec,
    /// Total action count inside the compiled plan.
    pub action_count: usize,
    /// Count of state-mutating `converge` actions.
    pub converge_action_count: usize,
    /// Sorted unique targets affected by the compiled plan.
    pub targets: Vec<String>,
    /// Monotonic recovery generation bound into the subject.
    pub recovery_generation: u64,
    /// Subject expiry timestamp (seconds since Unix epoch).
    pub expires_at: u64,
}

/// Independently verify that `plan` matches `subject`'s `tenant_id`, SHA-256 `plan_digest`, and
/// SHA-512 `secure_plan_digest`, returning a deterministic [`IndependentPlanView`].
///
/// # Errors
///
/// Returns [`ApproverError::PlanDigestMismatch`] if the tenant ID or either cryptographic digest
/// diverges from `subject`, or [`ApproverError::CanonicalEncode`] if digest computation fails.
pub fn verify_and_render_plan(
    subject: &AuthorizationSubject,
    plan: &CompiledPlan,
) -> Result<IndependentPlanView, ApproverError> {
    let fields = subject.fields();
    if plan.snapshot().tenant_id != fields.tenant_id {
        return Err(ApproverError::PlanDigestMismatch);
    }
    let observed_sha256 = try_sha256(plan.canonical_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash plan SHA-256"))?;
    let observed_sha512 = try_sha512(plan.canonical_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash plan SHA-512"))?;
    if observed_sha256 != fields.plan_digest || observed_sha512 != fields.secure_plan_digest {
        return Err(ApproverError::PlanDigestMismatch);
    }

    let mut targets = BTreeSet::new();
    let mut converge_action_count = 0usize;
    for action in &plan.snapshot().actions {
        targets.insert(action.target.clone());
        if action.kind == ActionKind::Converge {
            converge_action_count = converge_action_count.saturating_add(1);
        }
    }

    Ok(IndependentPlanView {
        tenant_id: fields.tenant_id.clone(),
        plan_id: plan.snapshot().plan_id.clone(),
        subject_digest: subject.subject_digest(),
        impact_class: fields.impact_class,
        quorum: fields.quorum,
        action_count: plan.snapshot().actions.len(),
        converge_action_count,
        targets: targets.into_iter().collect(),
        recovery_generation: fields.recovery_generation,
        expires_at: fields.expires_at,
    })
}

/// Proof of fresh per-signature hardware activation bound to one exact `subject_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareActivationProof {
    /// Exact SHA-512 subject digest (`H`) displayed to and confirmed by the human approver.
    pub subject_digest: Sha512Digest,
    /// Human principal performing the hardware activation.
    pub principal_id: PrincipalId,
    /// Enrolled composite key-set identifier activated for this signature.
    pub key_id: String,
    /// Whether PIN / user verification succeeded for this ceremony.
    pub pin_verified: bool,
    /// Whether fresh per-signature physical presence occurred (cached touch must be `false`).
    pub per_signature_presence_verified: bool,
    /// Non-zero fresh 32-byte activation nonce bound to this activation event.
    pub fresh_activation_nonce: [u8; 32],
    /// Real custody reported per component in exact suite order.
    pub component_custodies: Vec<(String, ComponentCustody)>,
}

impl HardwareActivationProof {
    /// Validate that this activation proof binds the exact subject, principal, key ID, PIN/presence
    /// requirements, non-zero activation nonce, and suite component custodies.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`], [`ApproverError::SubjectDigestMismatch`],
    /// [`ApproverError::HardwareProfileUnavailable`], or [`ApproverError::CustodyViolation`].
    pub fn validate(
        &self,
        expected_subject_digest: Sha512Digest,
        expected_principal: &PrincipalId,
        expected_key_id: &str,
        expected_suite: SignatureSuite,
        policy: &HardwareActivationPolicy,
    ) -> Result<(), ApproverError> {
        if self.subject_digest != expected_subject_digest {
            return Err(ApproverError::SubjectDigestMismatch);
        }
        if self.principal_id != *expected_principal || self.key_id != expected_key_id {
            return Err(ApproverError::ActivationRequired(
                "activation proof principal or key_id does not match approver session",
            ));
        }
        if policy.require_pin && !self.pin_verified {
            return Err(ApproverError::ActivationRequired(
                "PIN user verification is required by policy",
            ));
        }
        if !self.per_signature_presence_verified {
            return Err(ApproverError::ActivationRequired(
                "fresh per-signature hardware presence is required (cached touch is disallowed)",
            ));
        }
        if self.fresh_activation_nonce == [0u8; 32] {
            return Err(ApproverError::ActivationRequired(
                "fresh activation nonce cannot be all zeros",
            ));
        }
        let expected_algs = expected_suite.component_algorithms();
        if self.component_custodies.len() != expected_algs.len() {
            return Err(ApproverError::HardwareProfileUnavailable(
                "missing required hardware or tenant PQ signing component",
            ));
        }
        for ((alg, custody), expected_alg) in
            self.component_custodies.iter().zip(expected_algs.iter())
        {
            if alg != expected_alg {
                return Err(ApproverError::HardwareProfileUnavailable(
                    "component custody order does not match required suite",
                ));
            }
            policy.check_component_custody(alg, *custody, true)?;
        }
        Ok(())
    }
}

/// Provider-agnostic signing adapter for hardware tokens, tenant HSMs, or split classical-hardware
/// plus tenant-local-sealed PQ signing services.
pub trait HardwareApproverSigner {
    /// Report the currently available real custody for each component of `suite` under `key_id`.
    ///
    /// Missing hardware or unavailable PQ signing components must return
    /// [`ApproverError::HardwareProfileUnavailable`], never fall back to software.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] if any required component is absent.
    fn describe_custody(
        &self,
        suite: SignatureSuite,
        key_id: &str,
    ) -> Result<Vec<(String, ComponentCustody)>, ApproverError>;

    /// Perform per-signature hardware activation for `(subject_digest, principal_id, key_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] or
    /// [`ApproverError::ActivationRequired`] if hardware or human activation fails.
    fn activate_for_subject(
        &self,
        subject_digest: Sha512Digest,
        principal_id: &PrincipalId,
        key_id: &str,
    ) -> Result<HardwareActivationProof, ApproverError>;

    /// Sign `canonical_attestation` across all components of `suite` under `domain` using a
    /// verified [`HardwareActivationProof`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`], [`ApproverError::ActivationRequired`],
    /// or [`ApproverError::CustodySign`] on failure.
    fn sign_attestation(
        &self,
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_attestation: &[u8],
        activation: &HardwareActivationProof,
    ) -> Result<CoSignatureEnvelope, ApproverError>;
}

/// Concrete split-custody signer backed by [`munio_custody::sign::sign_cosignature_envelope`].
///
/// Tracks real [`ComponentCustody`] per slot and enforces fresh per-signature activation metadata
/// before delegating to the custody co-signature primitive. Missing component keys fail closed
/// with [`ApproverError::HardwareProfileUnavailable`].
pub struct CustodySplitSigner<'a> {
    key_id: String,
    suite: SignatureSuite,
    keys: Vec<(SigningComponentKey, ComponentCustody)>,
    signer: &'a dyn SignatureSigner,
    pin_verified: bool,
    per_signature_presence_verified: bool,
    activation_nonce: [u8; 32],
}

impl<'a> CustodySplitSigner<'a> {
    /// Construct a split-custody signer for `key_id` and `suite`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] if `keys` does not provide every
    /// component required by `suite` in exact order.
    pub fn new(
        key_id: String,
        suite: SignatureSuite,
        keys: Vec<(SigningComponentKey, ComponentCustody)>,
        signer: &'a dyn SignatureSigner,
        pin_verified: bool,
        per_signature_presence_verified: bool,
        activation_nonce: [u8; 32],
    ) -> Result<Self, ApproverError> {
        let expected = suite.component_algorithms();
        if keys.len() != expected.len()
            || keys
                .iter()
                .zip(expected.iter())
                .any(|((k, _), alg)| k.algorithm != *alg)
        {
            return Err(ApproverError::HardwareProfileUnavailable(
                "required hardware or PQ component key is missing for suite",
            ));
        }
        Ok(Self {
            key_id,
            suite,
            keys,
            signer,
            pin_verified,
            per_signature_presence_verified,
            activation_nonce,
        })
    }
}

impl HardwareApproverSigner for CustodySplitSigner<'_> {
    fn describe_custody(
        &self,
        suite: SignatureSuite,
        key_id: &str,
    ) -> Result<Vec<(String, ComponentCustody)>, ApproverError> {
        if suite != self.suite || key_id != self.key_id {
            return Err(ApproverError::HardwareProfileUnavailable(
                "requested suite or composite key_id is not loaded in hardware signer",
            ));
        }
        Ok(self
            .keys
            .iter()
            .map(|(k, c)| (k.algorithm.clone(), *c))
            .collect())
    }

    fn activate_for_subject(
        &self,
        subject_digest: Sha512Digest,
        principal_id: &PrincipalId,
        key_id: &str,
    ) -> Result<HardwareActivationProof, ApproverError> {
        let component_custodies = self.describe_custody(self.suite, key_id)?;
        Ok(HardwareActivationProof {
            subject_digest,
            principal_id: principal_id.clone(),
            key_id: String::from(key_id),
            pin_verified: self.pin_verified,
            per_signature_presence_verified: self.per_signature_presence_verified,
            fresh_activation_nonce: self.activation_nonce,
            component_custodies,
        })
    }

    fn sign_attestation(
        &self,
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_attestation: &[u8],
        activation: &HardwareActivationProof,
    ) -> Result<CoSignatureEnvelope, ApproverError> {
        if suite != self.suite || activation.key_id != self.key_id {
            return Err(ApproverError::HardwareProfileUnavailable(
                "hardware signer does not match activation suite or key_id",
            ));
        }
        let signing_keys: Vec<SigningComponentKey> = self
            .keys
            .iter()
            .map(|(k, _)| SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: munio_custody::secret::SecretVec::new(k.secret_key.as_slice().to_vec()),
            })
            .collect();
        sign_cosignature_envelope(
            domain,
            suite,
            canonical_attestation,
            &signing_keys,
            self.signer,
        )
        .map_err(ApproverError::CustodySign)
    }
}

/// Stateful per-human approver ceremony driving `Prepared -> Reviewed -> Activated -> Signed`.
#[derive(Debug)]
pub struct CeremonySession<'a> {
    subject: &'a AuthorizationSubject,
    snapshot: &'a ApproverSetSnapshot,
    policy: &'a ApprovalPolicy,
    principal_id: PrincipalId,
    key_id: String,
    state: CeremonyState,
    review_view: Option<IndependentPlanView>,
    activation: Option<HardwareActivationProof>,
}

impl<'a> CeremonySession<'a> {
    /// Prepare an independent approver ceremony after validating policy/snapshot digests,
    /// clock validity, epoch floors, enrollment, custody, and requester separation.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError`] if any subject, policy, snapshot, expiry, epoch, enrollment,
    /// custody, or requester-separation check fails.
    pub fn prepare(
        subject: &'a AuthorizationSubject,
        snapshot: &'a ApproverSetSnapshot,
        policy: &'a ApprovalPolicy,
        principal_id: PrincipalId,
        key_id: String,
        now: u64,
    ) -> Result<Self, ApproverError> {
        let fields = subject.fields();
        if fields.approval_policy_digest != policy.policy_digest() {
            return Err(ApproverError::PolicyDigestMismatch);
        }
        if fields.approver_set_digest != snapshot.snapshot_digest() {
            return Err(ApproverError::ApproverSetDigestMismatch);
        }
        if fields.quorum != policy.fields().quorum {
            return Err(ApproverError::InvalidPolicy(
                "subject quorum does not match pinned approval policy",
            ));
        }
        policy.validate_against_snapshot(snapshot, &fields.requester)?;
        validate_subject_window_and_epochs(fields, policy, now)?;

        if principal_id == fields.requester {
            return Err(ApproverError::RequesterSelfApproval);
        }
        let enrollment = snapshot.resolve_active(&key_id, &principal_id)?;
        if enrollment.suite() != policy.fields().suite {
            return Err(ApproverError::HardwareProfileUnavailable(
                "enrolled key suite does not match pinned approval policy suite",
            ));
        }
        enrollment.validate_against_activation_policy(&policy.fields().activation_policy)?;

        Ok(Self {
            subject,
            snapshot,
            policy,
            principal_id,
            key_id,
            state: CeremonyState::Prepared,
            review_view: None,
            activation: None,
        })
    }

    /// Current ceremony lifecycle state.
    #[must_use]
    pub const fn state(&self) -> CeremonyState {
        self.state
    }

    /// Independently verify `plan` against `subject` and render the review facts
    /// (`Prepared -> Reviewed`).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] or [`ApproverError::PlanDigestMismatch`].
    pub fn review_plan(
        &mut self,
        plan: &CompiledPlan,
    ) -> Result<&IndependentPlanView, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Reviewed)?;
        let view = verify_and_render_plan(self.subject, plan)?;
        self.state = next;
        self.review_view = Some(view);
        self.review_view
            .as_ref()
            .ok_or(ApproverError::InvalidTransition {
                from: CeremonyState::Prepared,
                to: CeremonyState::Reviewed,
            })
    }

    /// Explicitly deny the ceremony (moves to terminal [`CeremonyState::Denied`]).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if the ceremony is already signed or terminal.
    pub fn deny(&mut self) -> Result<(), ApproverError> {
        self.state = self.state.transition_to(CeremonyState::Denied)?;
        Ok(())
    }

    /// Perform fresh per-signature hardware activation bound to `H = subject.subject_digest()`
    /// (`Reviewed -> Activated`).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`], [`ApproverError::HardwareProfileUnavailable`],
    /// [`ApproverError::ActivationRequired`], or [`ApproverError::CustodyViolation`].
    pub fn activate(
        &mut self,
        signer: &dyn HardwareApproverSigner,
    ) -> Result<&HardwareActivationProof, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Activated)?;
        let suite = self.policy.fields().suite;
        let custodies = signer.describe_custody(suite, &self.key_id)?;
        let enrollment = self
            .snapshot
            .resolve_active(&self.key_id, &self.principal_id)?;
        let enrolled_custodies: Vec<(String, ComponentCustody)> = enrollment
            .components()
            .iter()
            .map(|c| (c.algorithm.clone(), c.custody))
            .collect();
        if custodies != enrolled_custodies {
            return Err(ApproverError::CustodyViolation(
                "live signer component custody does not match enrolled custody record",
            ));
        }

        let proof = signer.activate_for_subject(
            self.subject.subject_digest(),
            &self.principal_id,
            &self.key_id,
        )?;
        proof.validate(
            self.subject.subject_digest(),
            &self.principal_id,
            &self.key_id,
            suite,
            &self.policy.fields().activation_policy,
        )?;
        self.state = next;
        self.activation = Some(proof);
        self.activation
            .as_ref()
            .ok_or(ApproverError::ActivationRequired(
                "activation proof missing after activation step",
            ))
    }

    /// Emit the signed [`CoSignatureEnvelope`] over canonical `MCJ-1(ApproverAttestation)`
    /// (`Activated -> Signed`).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`], [`ApproverError::ActivationRequired`],
    /// [`ApproverError::Expired`], or signing errors.
    pub fn sign(
        &mut self,
        signer: &dyn HardwareApproverSigner,
        domain: SignatureDomain,
        subject_type: AttestationSubjectType,
        now: u64,
    ) -> Result<CoSignatureEnvelope, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Signed)?;
        validate_subject_window_and_epochs(self.subject.fields(), self.policy, now)?;
        let Some(activation) = self.activation.as_ref() else {
            return Err(ApproverError::ActivationRequired(
                "ceremony must be hardware-activated before signing",
            ));
        };
        let enrollment = self
            .snapshot
            .resolve_active(&self.key_id, &self.principal_id)?;
        let attestation = ApproverAttestation {
            subject_type,
            subject_digest: self.subject.subject_digest(),
            key_id: self.key_id.clone(),
            signer_principal_id: self.principal_id.clone(),
            enrollment_binding_digest: enrollment.binding_digest(),
        };
        let canonical_attestation = attestation.to_canonical_bytes()?;
        let envelope = signer.sign_attestation(
            domain,
            self.policy.fields().suite,
            &canonical_attestation,
            activation,
        )?;
        self.state = next;
        Ok(envelope)
    }
}

pub(crate) fn validate_subject_window_and_epochs(
    fields: &crate::subject::AuthorizationSubjectInput,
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

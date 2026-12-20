//! Self-Service Portal request lifecycle, cryptographically verified independent approver quorum
//! enforcement, checkpoint entitlement re-verification, revocable bounded-TTL execution dispatch
//! permits, and authenticated completion evidence.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256;
use munio_crypto::registry::PolicyDecision;
use munio_crypto::verify::CoSignatureEnvelope;
use munio_kernel::quorum::evaluate_quorum;

use crate::crypto::{
    AuthenticatedCaller, AuthorizedSelfServiceSigner, SelfServiceCryptoContext,
    SelfServiceSignerPurpose, TrustedNow, lookup_authorized_device_signer,
    lookup_authorized_signer, verify_selfservice_envelope,
};
use crate::entitlement::{ResolvedEntitlement, evaluate_self_service_entitlement};
use crate::error::{SelfServiceDenialCode, SelfServiceError};
use crate::model::{
    ApprovalPolicy, Assignment, CatalogItem, ExecutionContext, ExecutionRunnerRoute,
    PermittedNextAction, PortalRequestState, RecoveryClass, ScheduleWindow, SessionContext,
    is_valid_selfservice_id,
};

/// Maximum permitted portal request TTL in seconds (30 days).
pub const MAX_REQUEST_TTL_SECS: i64 = 30 * 86_400;

/// Maximum permitted execution dispatch permit TTL in seconds (15 minutes).
pub const MAX_DISPATCH_PERMIT_TTL_SECS: i64 = 900;

/// Maximum transition audit entries stored on a single portal request.
///
/// The final slot (`MAX_TRANSITION_HISTORY`) is reserved exclusively for a terminal transition
/// (`Completed`, `Failed`, `Canceled`, `Denied`, or `Expired`) so non-terminal lifecycle activity
/// can never wedge a request out of terminal recovery or quota pruning.
pub const MAX_TRANSITION_HISTORY: usize = 64;

/// Maximum number of `Unknown -> RestartRequired` reconciliation cycles permitted on a single
/// portal request before requiring terminal completion or failure.
pub const MAX_RESTART_UNKNOWN_CYCLES: usize = 8;

/// Maximum number of revoked-approver pruning audit events stored on a single portal request.
pub const MAX_APPROVAL_PRUNING_EVENTS: usize = 32;

/// Maximum number of consumed canonical approval attestation digests retained on a single portal
/// request to prevent replay of previously pruned approvals after same-key re-enrollment.
pub const MAX_CONSUMED_APPROVAL_DIGESTS: usize = 256;

/// Domain separation tag for canonical full portal request state digests.
const REQUEST_DIGEST_DOMAIN: &str = "munio.selfservice.portal-request.v1";

/// Domain separation tag for immutable request parameter bindings signed by independent approvers.
const REQUEST_BINDING_DIGEST_DOMAIN: &str = "munio.selfservice.portal-request-binding.v1";

/// Domain separation tag for canonical independent approver attestation payloads.
const APPROVAL_ATTESTATION_DOMAIN: &str = "munio.selfservice.approval-attestation.v1";

/// Domain separation tag for canonical independent approver denial attestation payloads.
const DENIAL_ATTESTATION_DOMAIN: &str = "munio.selfservice.denial-attestation.v1";

/// Domain separation tag for canonical execution dispatch permit payloads and digests.
const DISPATCH_PERMIT_DOMAIN: &str = "munio.selfservice.dispatch-permit.v1";

/// Domain separation tag for canonical execution completion evidence payloads.
const COMPLETION_EVIDENCE_DOMAIN: &str = "munio.selfservice.completion-evidence.v1";

/// Domain separation tag for hash-chained approval-pruning overflow rollup digests once
/// [`MAX_APPROVAL_PRUNING_EVENTS`] detailed events have been recorded.
const APPROVAL_PRUNING_OVERFLOW_DOMAIN: &str = "munio.selfservice.approval-pruning-overflow.v1";

/// Authority source behind an approval decision.
///
/// Approval must always come from an independent tenant authority rather than a single unverified
/// management-UI click.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ApprovalAuthority {
    /// Independent tenant approver authority backed by a verified composite co-signature envelope.
    IndependentTenantApprover,
    /// Management UI click without independent tenant authority; unconditionally rejected.
    ManagementUiClickOnly,
}

impl ApprovalAuthority {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IndependentTenantApprover => "independent-tenant-approver",
            Self::ManagementUiClickOnly => "management-ui-click-only",
        }
    }
}

/// Unverified wire approval attestation submitted for cryptographic verification before being
/// recorded against a pending [`PortalRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSubmission {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target portal request identifier.
    pub request_id: String,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Bound catalog item revision being approved.
    pub item_revision: u64,
    /// Bound entitlement revision being approved.
    pub entitlement_revision: u64,
    /// Canonical SHA-256 digest of the immutable request parameters (`PortalRequest::immutable_binding_digest`).
    pub request_binding_digest: Sha256Digest,
    /// Canonical approving principal (must differ from the requesting user).
    pub approver: PrincipalId,
    /// Authority channel that produced this approval.
    pub authority: ApprovalAuthority,
    /// UTC timestamp in seconds when the approval was signed.
    pub approved_at_secs: i64,
    /// SHA-256 digest of the underlying approval evidence record.
    pub evidence_digest: Sha256Digest,
    /// Composite post-quantum co-signature envelope over [`encode_approval_attestation_payload`].
    pub signature_envelope: CoSignatureEnvelope,
}

/// Encode the canonical MCJ-1 payload signed by an independent tenant approver for
/// [`ApprovalSubmission`].
///
/// # Errors
///
/// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit canonical fields avoid constructing partial unverified attestation structs"
)]
pub fn encode_approval_attestation_payload(
    tenant_id: &TenantId,
    request_id: &str,
    item_id: &str,
    item_revision: u64,
    entitlement_revision: u64,
    request_binding_digest: Sha256Digest,
    approver: &PrincipalId,
    authority: ApprovalAuthority,
    approved_at_secs: i64,
    evidence_digest: Sha256Digest,
) -> Result<Vec<u8>, SelfServiceError> {
    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(APPROVAL_ATTESTATION_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "request_id".to_owned(),
        JsonValue::String(request_id.to_owned()),
    );
    let _ = root.insert("item_id".to_owned(), JsonValue::String(item_id.to_owned()));
    let _ = root.insert(
        "item_revision".to_owned(),
        JsonValue::String(item_revision.to_string()),
    );
    let _ = root.insert(
        "entitlement_revision".to_owned(),
        JsonValue::String(entitlement_revision.to_string()),
    );
    let _ = root.insert(
        "request_binding_digest".to_owned(),
        JsonValue::String(request_binding_digest.to_hex()),
    );
    let _ = root.insert(
        "approver".to_owned(),
        JsonValue::String(approver.as_str().to_owned()),
    );
    let _ = root.insert(
        "authority".to_owned(),
        JsonValue::String(authority.as_str().to_owned()),
    );
    let _ = root.insert(
        "approved_at_secs".to_owned(),
        JsonValue::String(approved_at_secs.to_string()),
    );
    let _ = root.insert(
        "evidence_digest".to_owned(),
        JsonValue::String(evidence_digest.to_hex()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified independent tenant approval attestation.
///
/// All fields are private so callers outside `munio-selfservice` cannot fabricate or mutate a
/// verified attestation without passing [`VerifiedApprovalAttestation::verify`]. Field privacy is
/// verified by diagnostic-checked compile-fail tests in `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApprovalAttestation {
    tenant_id: TenantId,
    request_id: String,
    item_id: String,
    item_revision: u64,
    entitlement_revision: u64,
    request_binding_digest: Sha256Digest,
    approver: PrincipalId,
    authority: ApprovalAuthority,
    approved_at_secs: i64,
    evidence_digest: Sha256Digest,
    signature_envelope: CoSignatureEnvelope,
    policy_decision: PolicyDecision,
}

impl VerifiedApprovalAttestation {
    /// Verify an [`ApprovalSubmission`] against `authorized_signers` and active cryptographic
    /// policy `crypto`, returning an opaque [`VerifiedApprovalAttestation`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if structural bounds fail, the authority is not
    /// [`ApprovalAuthority::IndependentTenantApprover`], the approver is not enrolled in
    /// `authorized_signers` for [`SelfServiceSignerPurpose::IndependentTenantApprover`], or
    /// composite signature verification fails.
    pub fn verify(
        submission: ApprovalSubmission,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Self, SelfServiceError> {
        if !is_valid_selfservice_id(&submission.request_id) {
            return Err(SelfServiceError::InvalidField {
                field: "approval.request_id",
            });
        }
        if !is_valid_selfservice_id(&submission.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "approval.item_id",
            });
        }
        if submission.item_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "approval.item_revision",
            });
        }
        if submission.entitlement_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "approval.entitlement_revision",
            });
        }
        if submission.authority != ApprovalAuthority::IndependentTenantApprover {
            return Err(SelfServiceError::ApprovalNotIndependent);
        }

        let payload = encode_approval_attestation_payload(
            &submission.tenant_id,
            &submission.request_id,
            &submission.item_id,
            submission.item_revision,
            submission.entitlement_revision,
            submission.request_binding_digest,
            &submission.approver,
            submission.authority,
            submission.approved_at_secs,
            submission.evidence_digest,
        )?;
        let policy_decision = verify_selfservice_envelope(
            &submission.tenant_id,
            &submission.approver,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            None,
            &payload,
            &submission.signature_envelope,
            crypto,
            authorized_signers,
        )?;

        Ok(Self {
            tenant_id: submission.tenant_id,
            request_id: submission.request_id,
            item_id: submission.item_id,
            item_revision: submission.item_revision,
            entitlement_revision: submission.entitlement_revision,
            request_binding_digest: submission.request_binding_digest,
            approver: submission.approver,
            authority: submission.authority,
            approved_at_secs: submission.approved_at_secs,
            evidence_digest: submission.evidence_digest,
            signature_envelope: submission.signature_envelope,
            policy_decision,
        })
    }

    /// Re-verify this stored approval attestation against the current `authorized_signers` roster
    /// and active cryptographic policy `crypto`, returning the fresh [`PolicyDecision`].
    ///
    /// Fails closed if the approving principal was revoked from `authorized_signers`, their
    /// trusted keys rotated away, or cryptographic policy tightened after initial approval.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if canonical encoding, signer-roster lookup, or composite
    /// signature verification fails.
    pub fn revalidate(
        &self,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PolicyDecision, SelfServiceError> {
        let payload = encode_approval_attestation_payload(
            &self.tenant_id,
            &self.request_id,
            &self.item_id,
            self.item_revision,
            self.entitlement_revision,
            self.request_binding_digest,
            &self.approver,
            self.authority,
            self.approved_at_secs,
            self.evidence_digest,
        )?;
        verify_selfservice_envelope(
            &self.tenant_id,
            &self.approver,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            None,
            &payload,
            &self.signature_envelope,
            crypto,
            authorized_signers,
        )
    }

    /// Compute the deterministic SHA-256 digest of this attestation's canonical signed preimage
    /// ([`encode_approval_attestation_payload`]).
    ///
    /// Because this digest binds tenant, request, immutable request parameters, approver
    /// principal, authority, approval timestamp, and evidence digest, keying replay detection on
    /// this digest blocks exact attestation replays while preventing one approver's chosen
    /// `evidence_digest` from colliding with or blocking another distinct approver.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::Mcj1`] or [`SelfServiceError::Digest`] if canonical encoding or
    /// SHA-256 hashing fails.
    pub fn canonical_attestation_digest(&self) -> Result<Sha256Digest, SelfServiceError> {
        let payload = encode_approval_attestation_payload(
            &self.tenant_id,
            &self.request_id,
            &self.item_id,
            self.item_revision,
            self.entitlement_revision,
            self.request_binding_digest,
            &self.approver,
            self.authority,
            self.approved_at_secs,
            self.evidence_digest,
        )?;
        Ok(try_sha256(&payload)?)
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound portal request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Return the bound catalog item identifier.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// Return the bound catalog item revision.
    #[must_use]
    pub const fn item_revision(&self) -> u64 {
        self.item_revision
    }

    /// Return the bound entitlement revision.
    #[must_use]
    pub const fn entitlement_revision(&self) -> u64 {
        self.entitlement_revision
    }

    /// Return the bound immutable request parameter digest.
    #[must_use]
    pub const fn request_binding_digest(&self) -> Sha256Digest {
        self.request_binding_digest
    }

    /// Return the verified independent approving principal.
    #[must_use]
    pub const fn approver(&self) -> &PrincipalId {
        &self.approver
    }

    /// Return the verified approval authority.
    #[must_use]
    pub const fn authority(&self) -> ApprovalAuthority {
        self.authority
    }

    /// Return the UTC timestamp in seconds when the approval was recorded.
    #[must_use]
    pub const fn approved_at_secs(&self) -> i64 {
        self.approved_at_secs
    }

    /// Return the SHA-256 digest of the approval evidence record.
    #[must_use]
    pub const fn evidence_digest(&self) -> Sha256Digest {
        self.evidence_digest
    }

    /// Return the validated cryptographic [`PolicyDecision`] (including assurance label and any
    /// reduced-family-diversity warning) produced when this approval attestation was verified.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Unverified wire denial attestation submitted by an independent tenant approver before denying a
/// pre-execution [`PortalRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenialSubmission {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target portal request identifier.
    pub request_id: String,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Bound catalog item revision being denied.
    pub item_revision: u64,
    /// Bound entitlement revision being denied.
    pub entitlement_revision: u64,
    /// Canonical SHA-256 digest of the immutable request parameters (`PortalRequest::immutable_binding_digest`).
    pub request_binding_digest: Sha256Digest,
    /// Canonical denying principal enrolled for [`SelfServiceSignerPurpose::IndependentTenantApprover`].
    pub denier: PrincipalId,
    /// Authority channel that produced this denial (must be [`ApprovalAuthority::IndependentTenantApprover`]).
    pub authority: ApprovalAuthority,
    /// Structured denial reason code recorded on the denied request.
    pub denial_code: SelfServiceDenialCode,
    /// UTC timestamp in seconds when the denial was signed.
    pub denied_at_secs: i64,
    /// SHA-256 digest of the underlying denial evidence record.
    pub evidence_digest: Sha256Digest,
    /// Composite post-quantum co-signature envelope over [`encode_denial_attestation_payload`].
    pub signature_envelope: CoSignatureEnvelope,
}

/// Encode the canonical MCJ-1 payload signed by an independent tenant approver for
/// [`DenialSubmission`].
///
/// # Errors
///
/// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit canonical fields avoid constructing partial unverified denial structs"
)]
pub fn encode_denial_attestation_payload(
    tenant_id: &TenantId,
    request_id: &str,
    item_id: &str,
    item_revision: u64,
    entitlement_revision: u64,
    request_binding_digest: Sha256Digest,
    denier: &PrincipalId,
    authority: ApprovalAuthority,
    denial_code: SelfServiceDenialCode,
    denied_at_secs: i64,
    evidence_digest: Sha256Digest,
) -> Result<Vec<u8>, SelfServiceError> {
    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(DENIAL_ATTESTATION_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "request_id".to_owned(),
        JsonValue::String(request_id.to_owned()),
    );
    let _ = root.insert("item_id".to_owned(), JsonValue::String(item_id.to_owned()));
    let _ = root.insert(
        "item_revision".to_owned(),
        JsonValue::String(item_revision.to_string()),
    );
    let _ = root.insert(
        "entitlement_revision".to_owned(),
        JsonValue::String(entitlement_revision.to_string()),
    );
    let _ = root.insert(
        "request_binding_digest".to_owned(),
        JsonValue::String(request_binding_digest.to_hex()),
    );
    let _ = root.insert(
        "denier".to_owned(),
        JsonValue::String(denier.as_str().to_owned()),
    );
    let _ = root.insert(
        "authority".to_owned(),
        JsonValue::String(authority.as_str().to_owned()),
    );
    let _ = root.insert(
        "denial_code".to_owned(),
        JsonValue::String(denial_code.as_str().to_owned()),
    );
    let _ = root.insert(
        "denied_at_secs".to_owned(),
        JsonValue::String(denied_at_secs.to_string()),
    );
    let _ = root.insert(
        "evidence_digest".to_owned(),
        JsonValue::String(evidence_digest.to_hex()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified independent tenant denial attestation.
///
/// All fields are private so callers outside `munio-selfservice` cannot fabricate or mutate a
/// verified denial attestation without passing [`VerifiedDenialAttestation::verify`]. Field
/// privacy is verified by diagnostic-checked compile-fail tests in
/// `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDenialAttestation {
    tenant_id: TenantId,
    request_id: String,
    item_id: String,
    item_revision: u64,
    entitlement_revision: u64,
    request_binding_digest: Sha256Digest,
    denier: PrincipalId,
    authority: ApprovalAuthority,
    denial_code: SelfServiceDenialCode,
    denied_at_secs: i64,
    evidence_digest: Sha256Digest,
    signature_envelope: CoSignatureEnvelope,
    policy_decision: PolicyDecision,
}

impl VerifiedDenialAttestation {
    /// Verify a [`DenialSubmission`] against `authorized_signers` and active cryptographic policy
    /// `crypto`, returning an opaque [`VerifiedDenialAttestation`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if structural bounds fail, the authority is not
    /// [`ApprovalAuthority::IndependentTenantApprover`], the denier is not enrolled in
    /// `authorized_signers` for [`SelfServiceSignerPurpose::IndependentTenantApprover`], or
    /// composite signature verification fails.
    pub fn verify(
        submission: DenialSubmission,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Self, SelfServiceError> {
        if !is_valid_selfservice_id(&submission.request_id) {
            return Err(SelfServiceError::InvalidField {
                field: "denial.request_id",
            });
        }
        if !is_valid_selfservice_id(&submission.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "denial.item_id",
            });
        }
        if submission.item_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "denial.item_revision",
            });
        }
        if submission.entitlement_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "denial.entitlement_revision",
            });
        }
        if submission.authority != ApprovalAuthority::IndependentTenantApprover {
            return Err(SelfServiceError::ApprovalNotIndependent);
        }

        let payload = encode_denial_attestation_payload(
            &submission.tenant_id,
            &submission.request_id,
            &submission.item_id,
            submission.item_revision,
            submission.entitlement_revision,
            submission.request_binding_digest,
            &submission.denier,
            submission.authority,
            submission.denial_code,
            submission.denied_at_secs,
            submission.evidence_digest,
        )?;
        let policy_decision = verify_selfservice_envelope(
            &submission.tenant_id,
            &submission.denier,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            None,
            &payload,
            &submission.signature_envelope,
            crypto,
            authorized_signers,
        )?;

        Ok(Self {
            tenant_id: submission.tenant_id,
            request_id: submission.request_id,
            item_id: submission.item_id,
            item_revision: submission.item_revision,
            entitlement_revision: submission.entitlement_revision,
            request_binding_digest: submission.request_binding_digest,
            denier: submission.denier,
            authority: submission.authority,
            denial_code: submission.denial_code,
            denied_at_secs: submission.denied_at_secs,
            evidence_digest: submission.evidence_digest,
            signature_envelope: submission.signature_envelope,
            policy_decision,
        })
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound portal request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Return the bound catalog item identifier.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// Return the bound catalog item revision.
    #[must_use]
    pub const fn item_revision(&self) -> u64 {
        self.item_revision
    }

    /// Return the bound entitlement revision.
    #[must_use]
    pub const fn entitlement_revision(&self) -> u64 {
        self.entitlement_revision
    }

    /// Return the bound immutable request parameter digest.
    #[must_use]
    pub const fn request_binding_digest(&self) -> Sha256Digest {
        self.request_binding_digest
    }

    /// Return the verified independent denying principal.
    #[must_use]
    pub const fn denier(&self) -> &PrincipalId {
        &self.denier
    }

    /// Return the verified authority channel.
    #[must_use]
    pub const fn authority(&self) -> ApprovalAuthority {
        self.authority
    }

    /// Return the structured denial reason code.
    #[must_use]
    pub const fn denial_code(&self) -> SelfServiceDenialCode {
        self.denial_code
    }

    /// Return the UTC timestamp in seconds when the denial was signed.
    #[must_use]
    pub const fn denied_at_secs(&self) -> i64 {
        self.denied_at_secs
    }

    /// Return the SHA-256 digest of the denial evidence record.
    #[must_use]
    pub const fn evidence_digest(&self) -> Sha256Digest {
        self.evidence_digest
    }

    /// Return the validated cryptographic [`PolicyDecision`] produced when this denial attestation
    /// was verified.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Transport-authenticated and roster-authorized caller admitted to schedule or cancel a
/// [`PortalRequest`].
///
/// # Trusted composition boundary
///
/// Both variants rely on audited `L5`/`L6` transport/service composition code to authenticate the
/// peer before constructing the boundary inputs:
/// - [`Self::RequesterSession`] carries a publicly constructible [`SessionContext`] that must be
///   assembled only by trusted session-authentication adapters; this crate enforces exact
///   `(tenant_id, user_id, device_id, session_id)` binding against the target request.
/// - [`Self::DispatchAuthority`] carries an [`AuthenticatedCaller`] produced through an external
///   [`crate::crypto::TransportAuthenticator`] implementation trusted by the composition root; this crate
///   enforces tenant signer-roster membership for
///   [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`].
///
/// Neither type independently authenticates an identity asserted by untrusted in-process code.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum RequestActionAuthority<'a> {
    /// Active session belonging to the requesting user; must match this request's `tenant_id`,
    /// `user_id`, `device_id`, and `session_id`.
    RequesterSession(&'a SessionContext),
    /// Transport-authenticated control-plane dispatch or portal operator principal authorized
    /// against `authorized_signers` for [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`].
    DispatchAuthority {
        /// Transport-authenticated control-plane caller performing the action.
        caller: AuthenticatedCaller<'a>,
        /// Tenant-scoped authorized signer roster.
        authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
    },
}

/// Transport-authenticated and roster-authorized caller admitted to report restart requirements or
/// execution failure on a [`PortalRequest`].
///
/// Callers at the transport/service boundary MUST cryptographically authenticate the caller's
/// workload/device identity before constructing [`AuthenticatedCaller`]; `munio-selfservice` then
/// enforces tenant and device roster authorization against `authorized_signers`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ExecutionActionAuthority<'a> {
    /// Transport-authenticated device-scoped endpoint runner/reporter authorized against
    /// `authorized_signers` for [`SelfServiceSignerPurpose::ExecutionCompletionReporter`] bound to
    /// `self.device_id`.
    EndpointReporter {
        /// Transport-authenticated endpoint runner or reporter bound to `self.device_id`.
        caller: AuthenticatedCaller<'a>,
        /// Tenant-scoped authorized signer roster.
        authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
    },
    /// Transport-authenticated control-plane dispatch or reconciliation principal authorized
    /// against `authorized_signers` for [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`].
    DispatchAuthority {
        /// Transport-authenticated control-plane caller performing the action.
        caller: AuthenticatedCaller<'a>,
        /// Tenant-scoped authorized signer roster.
        authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
    },
}

/// Unverified wire completion evidence submitted by an endpoint/agent reporter before completing a
/// [`PortalRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionEvidenceSubmission {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target portal request identifier.
    pub request_id: String,
    /// Bound managed device identifier that executed the installation.
    pub device_id: String,
    /// Bound active session identifier associated with the request.
    pub session_id: String,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Bound catalog item revision that was installed.
    pub item_revision: u64,
    /// Bound signed content digest that was installed.
    pub content_digest: Sha256Digest,
    /// Canonical SHA-256 digest of the immutable request binding parameters.
    pub request_binding_digest: Sha256Digest,
    /// Consumed dispatch permit generation (`>= 1`) under which installation executed.
    pub permit_generation: u64,
    /// Authorized device-scoped endpoint/agent reporting principal.
    pub reporter: PrincipalId,
    /// UTC timestamp in seconds when post-install/post-restart inspection completed.
    pub observed_at_secs: i64,
    /// Whether post-restart verification succeeded on the endpoint after reboot.
    pub post_restart_verified: bool,
    /// SHA-256 digest of the underlying post-install verification evidence bundle.
    pub evidence_digest: Sha256Digest,
    /// Composite co-signature envelope over [`encode_completion_evidence_payload`].
    pub signature_envelope: CoSignatureEnvelope,
}

/// Encode the canonical MCJ-1 payload signed by a device-scoped execution completion reporter.
///
/// # Errors
///
/// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit canonical fields avoid partial unverified completion evidence structs"
)]
pub fn encode_completion_evidence_payload(
    tenant_id: &TenantId,
    request_id: &str,
    device_id: &str,
    session_id: &str,
    item_id: &str,
    item_revision: u64,
    content_digest: Sha256Digest,
    request_binding_digest: Sha256Digest,
    permit_generation: u64,
    reporter: &PrincipalId,
    observed_at_secs: i64,
    post_restart_verified: bool,
    evidence_digest: Sha256Digest,
) -> Result<Vec<u8>, SelfServiceError> {
    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(COMPLETION_EVIDENCE_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "request_id".to_owned(),
        JsonValue::String(request_id.to_owned()),
    );
    let _ = root.insert(
        "device_id".to_owned(),
        JsonValue::String(device_id.to_owned()),
    );
    let _ = root.insert(
        "session_id".to_owned(),
        JsonValue::String(session_id.to_owned()),
    );
    let _ = root.insert("item_id".to_owned(), JsonValue::String(item_id.to_owned()));
    let _ = root.insert(
        "item_revision".to_owned(),
        JsonValue::String(item_revision.to_string()),
    );
    let _ = root.insert(
        "content_digest".to_owned(),
        JsonValue::String(content_digest.to_hex()),
    );
    let _ = root.insert(
        "request_binding_digest".to_owned(),
        JsonValue::String(request_binding_digest.to_hex()),
    );
    let _ = root.insert(
        "permit_generation".to_owned(),
        JsonValue::String(permit_generation.to_string()),
    );
    let _ = root.insert(
        "reporter".to_owned(),
        JsonValue::String(reporter.as_str().to_owned()),
    );
    let _ = root.insert(
        "observed_at_secs".to_owned(),
        JsonValue::String(observed_at_secs.to_string()),
    );
    let _ = root.insert(
        "post_restart_verified".to_owned(),
        JsonValue::Bool(post_restart_verified),
    );
    let _ = root.insert(
        "evidence_digest".to_owned(),
        JsonValue::String(evidence_digest.to_hex()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Cryptographically verified execution completion evidence.
///
/// All fields are private so callers outside `munio-selfservice` cannot fabricate post-install or
/// post-restart verification evidence without passing [`VerifiedCompletionEvidence::verify`].
/// Field privacy is verified by diagnostic-checked compile-fail tests in
/// `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCompletionEvidence {
    tenant_id: TenantId,
    request_id: String,
    device_id: String,
    session_id: String,
    item_id: String,
    item_revision: u64,
    content_digest: Sha256Digest,
    request_binding_digest: Sha256Digest,
    permit_generation: u64,
    reporter: PrincipalId,
    observed_at_secs: i64,
    post_restart_verified: bool,
    evidence_digest: Sha256Digest,
    signature_envelope: CoSignatureEnvelope,
    policy_decision: PolicyDecision,
}

impl VerifiedCompletionEvidence {
    /// Verify a [`CompletionEvidenceSubmission`] against `authorized_signers` (bound to the exact
    /// `(tenant_id, reporter, ExecutionCompletionReporter, device_id)`) and active cryptographic
    /// policy `crypto`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if structural bounds fail, the reporter is not uniquely
    /// enrolled for [`SelfServiceSignerPurpose::ExecutionCompletionReporter`] on
    /// `submission.device_id`, or composite signature verification fails.
    pub fn verify(
        submission: CompletionEvidenceSubmission,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Self, SelfServiceError> {
        if !is_valid_selfservice_id(&submission.request_id) {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.request_id",
            });
        }
        if !is_valid_selfservice_id(&submission.device_id) {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.device_id",
            });
        }
        if !is_valid_selfservice_id(&submission.session_id) {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.session_id",
            });
        }
        if !is_valid_selfservice_id(&submission.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.item_id",
            });
        }
        if submission.item_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.item_revision",
            });
        }
        if submission.permit_generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.permit_generation",
            });
        }

        let payload = encode_completion_evidence_payload(
            &submission.tenant_id,
            &submission.request_id,
            &submission.device_id,
            &submission.session_id,
            &submission.item_id,
            submission.item_revision,
            submission.content_digest,
            submission.request_binding_digest,
            submission.permit_generation,
            &submission.reporter,
            submission.observed_at_secs,
            submission.post_restart_verified,
            submission.evidence_digest,
        )?;
        let policy_decision = verify_selfservice_envelope(
            &submission.tenant_id,
            &submission.reporter,
            SelfServiceSignerPurpose::ExecutionCompletionReporter,
            Some(submission.device_id.as_str()),
            &payload,
            &submission.signature_envelope,
            crypto,
            authorized_signers,
        )?;

        Ok(Self {
            tenant_id: submission.tenant_id,
            request_id: submission.request_id,
            device_id: submission.device_id,
            session_id: submission.session_id,
            item_id: submission.item_id,
            item_revision: submission.item_revision,
            content_digest: submission.content_digest,
            request_binding_digest: submission.request_binding_digest,
            permit_generation: submission.permit_generation,
            reporter: submission.reporter,
            observed_at_secs: submission.observed_at_secs,
            post_restart_verified: submission.post_restart_verified,
            evidence_digest: submission.evidence_digest,
            signature_envelope: submission.signature_envelope,
            policy_decision,
        })
    }

    /// Re-verify this completion evidence's composite co-signature envelope against the current
    /// active cryptographic policy `crypto` and current `authorized_signers` roster (bound to the
    /// exact `(tenant_id, reporter, ExecutionCompletionReporter, device_id)`).
    ///
    /// Prevents stale completion evidence signed by a rotated or revoked reporter key from
    /// completing a request even when the reporter principal identifier remains enrolled with new
    /// keys.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if canonical encoding fails, the reporter is no longer
    /// uniquely enrolled for [`SelfServiceSignerPurpose::ExecutionCompletionReporter`] on
    /// `self.device_id`, or composite co-signature verification fails against the current keys
    /// or cryptographic policy.
    pub fn revalidate(
        &self,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PolicyDecision, SelfServiceError> {
        let payload = encode_completion_evidence_payload(
            &self.tenant_id,
            &self.request_id,
            &self.device_id,
            &self.session_id,
            &self.item_id,
            self.item_revision,
            self.content_digest,
            self.request_binding_digest,
            self.permit_generation,
            &self.reporter,
            self.observed_at_secs,
            self.post_restart_verified,
            self.evidence_digest,
        )?;
        verify_selfservice_envelope(
            &self.tenant_id,
            &self.reporter,
            SelfServiceSignerPurpose::ExecutionCompletionReporter,
            Some(self.device_id.as_str()),
            &payload,
            &self.signature_envelope,
            crypto,
            authorized_signers,
        )
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound portal request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Return the bound managed device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Return the bound active session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Return the bound catalog item identifier.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// Return the bound catalog item revision.
    #[must_use]
    pub const fn item_revision(&self) -> u64 {
        self.item_revision
    }

    /// Return the bound installed artifact content digest.
    #[must_use]
    pub const fn content_digest(&self) -> Sha256Digest {
        self.content_digest
    }

    /// Return the bound immutable request parameter digest.
    #[must_use]
    pub const fn request_binding_digest(&self) -> Sha256Digest {
        self.request_binding_digest
    }

    /// Return the bound consumed dispatch permit generation.
    #[must_use]
    pub const fn permit_generation(&self) -> u64 {
        self.permit_generation
    }

    /// Return the verified completion reporting principal.
    #[must_use]
    pub const fn reporter(&self) -> &PrincipalId {
        &self.reporter
    }

    /// Return the UTC observation timestamp in seconds.
    #[must_use]
    pub const fn observed_at_secs(&self) -> i64 {
        self.observed_at_secs
    }

    /// Return whether post-restart endpoint verification succeeded.
    #[must_use]
    pub const fn post_restart_verified(&self) -> bool {
        self.post_restart_verified
    }

    /// Return the SHA-256 digest of the completion evidence bundle.
    #[must_use]
    pub const fn evidence_digest(&self) -> Sha256Digest {
        self.evidence_digest
    }

    /// Return the validated cryptographic [`PolicyDecision`] produced when this completion
    /// evidence was verified.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }
}

/// Typed provenance-distinguishing evidence digest attached to a [`PortalRequestTransition`].
///
/// Explicitly separates cryptographically verified signed attestation or completion evidence from
/// dispatch permits, verified downloaded content digests, and caller-reported failure digests so
/// audit consumers can never confuse unverified or non-co-signed digests with cryptographically
/// verified co-signature proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionEvidence {
    /// Digest extracted from a cryptographically verified independent approval or denial
    /// attestation envelope.
    VerifiedAttestation(Sha256Digest),
    /// Digest extracted from a cryptographically verified device completion evidence envelope.
    VerifiedCompletion(Sha256Digest),
    /// Canonical SHA-256 digest of a minted execution dispatch permit recorded on
    /// [`PortalRequest::begin_download`].
    DispatchPermit(Sha256Digest),
    /// Verified downloaded artifact SHA-256 digest matching `content_digest` recorded on
    /// [`PortalRequest::begin_install`].
    DownloadedContent(Sha256Digest),
    /// Digest reported by an authorized execution actor on [`PortalRequest::fail`] without a
    /// cryptographically verified evidence envelope.
    AuthorizedFailureReport(Sha256Digest),
}

impl TransitionEvidence {
    /// Return the canonical lowercase provenance classification tag.
    #[must_use]
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::VerifiedAttestation(_) => "verified-attestation",
            Self::VerifiedCompletion(_) => "verified-completion",
            Self::DispatchPermit(_) => "dispatch-permit",
            Self::DownloadedContent(_) => "downloaded-content",
            Self::AuthorizedFailureReport(_) => "authorized-failure-report",
        }
    }

    /// Return the underlying SHA-256 digest.
    #[must_use]
    pub const fn digest(self) -> Sha256Digest {
        match self {
            Self::VerifiedAttestation(digest)
            | Self::VerifiedCompletion(digest)
            | Self::DispatchPermit(digest)
            | Self::DownloadedContent(digest)
            | Self::AuthorizedFailureReport(digest) => digest,
        }
    }

    /// Return `true` only when this digest was extracted from a cryptographically verified
    /// co-signature envelope.
    #[must_use]
    pub const fn is_cryptographically_verified(self) -> bool {
        matches!(
            self,
            Self::VerifiedAttestation(_) | Self::VerifiedCompletion(_)
        )
    }
}

/// Immutable state-transition audit record appended to a [`PortalRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalRequestTransition {
    /// Monotonic transition sequence number starting at `1`.
    pub sequence: u64,
    /// Previous state.
    pub from: PortalRequestState,
    /// New state.
    pub to: PortalRequestState,
    /// Principal that drove the transition.
    pub actor: PrincipalId,
    /// UTC timestamp in seconds of the transition.
    pub timestamp_secs: i64,
    /// Optional structured denial reason code attached to the transition.
    pub denial_code: Option<SelfServiceDenialCode>,
    /// Optional provenance-tagged SHA-256 digest of verified attestation/completion evidence or an
    /// authorized failure report.
    pub evidence: Option<TransitionEvidence>,
    /// Cryptographic policy decision (profile, suite, assurance label, and reduced-family-diversity
    /// warning flag) observed when this transition verified signed attestations or completion
    /// evidence, if applicable.
    pub policy_decision: Option<PolicyDecision>,
}

/// Immutable audit record appended to a [`PortalRequest`] whenever revoked or invalidated
/// independent approver attestations are pruned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPruningEvent {
    /// Monotonic pruning event sequence number starting at `1`.
    pub sequence: u64,
    /// Roster-authorized control-plane principal that executed the pruning operation.
    pub actor: PrincipalId,
    /// UTC timestamp in seconds when pruning occurred.
    pub timestamp_secs: i64,
    /// Deterministically sorted revoked/invalidated approver principals removed.
    pub pruned_approvers: Vec<PrincipalId>,
}

/// Read-only status projection surfaced to Self-Service Portal users and tenant operators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalRequestView {
    /// Stable portal request identifier.
    pub request_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Requesting user principal.
    pub user_id: PrincipalId,
    /// Bound managed device identifier.
    pub device_id: String,
    /// Bound active session identifier.
    pub session_id: String,
    /// Requested catalog item identifier.
    pub item_id: String,
    /// Bound catalog item revision.
    pub item_revision: u64,
    /// Bound entitlement revision.
    pub entitlement_revision: u64,
    /// Bound signed content digest.
    pub content_digest: Sha256Digest,
    /// Bound execution context.
    pub context: ExecutionContext,
    /// Bound endpoint runner route.
    pub runner_route: ExecutionRunnerRoute,
    /// Current lifecycle state.
    pub state: PortalRequestState,
    /// Permitted next action surfaced by the portal.
    pub permitted_next_action: PermittedNextAction,
    /// Declared recovery class.
    pub recovery_class: RecoveryClass,
    /// Whether the catalog item declared a post-install endpoint restart.
    pub requires_restart: bool,
    /// Effective latched restart requirement (either declared by the catalog item or latched at
    /// runtime via [`PortalRequest::mark_restart_required`]).
    pub restart_required_effective: bool,
    /// Structured denial reason code when denied or failed.
    pub denial_code: Option<SelfServiceDenialCode>,
    /// Number of valid independent approvals currently recorded.
    pub approvals_recorded: usize,
    /// Number of distinct independent approvals required (`0` when auto-approved).
    pub approvals_required: usize,
    /// Scheduled execution timestamp in seconds if scheduled.
    pub scheduled_for_secs: Option<i64>,
    /// UTC creation timestamp in seconds.
    pub created_at_secs: i64,
    /// UTC timestamp in seconds of the latest state update.
    pub updated_at_secs: i64,
    /// Exclusive UTC request expiration timestamp in seconds.
    pub expires_at_secs: i64,
}

/// Wire carrier for an authenticated IPC execution dispatch permit transmitted from the control
/// plane to an endpoint runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDispatchPermitEnvelope {
    /// Bound portal request identifier.
    pub request_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Bound user principal.
    pub user_id: PrincipalId,
    /// Bound device identifier.
    pub device_id: String,
    /// Bound session identifier.
    pub session_id: String,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Bound catalog item revision.
    pub item_revision: u64,
    /// Bound signed artifact content digest.
    pub content_digest: Sha256Digest,
    /// Bound execution context.
    pub context: ExecutionContext,
    /// Verified endpoint runner route (`UserContextRunner` or `ConstrainedPrivilegedIpc`).
    pub runner_route: ExecutionRunnerRoute,
    /// Bound entitlement revision.
    pub entitlement_revision: u64,
    /// Monotonic per-request permit generation (`>= 1`).
    pub permit_generation: u64,
    /// UTC timestamp in seconds when this permit was minted.
    pub issued_at_secs: i64,
    /// Exclusive UTC timestamp in seconds when this permit expires.
    pub expires_at_secs: i64,
    /// Canonical MCJ-1 SHA-256 digest binding all permit fields.
    pub permit_digest: Sha256Digest,
    /// Authorized control-plane principal that signed this dispatch permit.
    pub authority: PrincipalId,
    /// Composite co-signature envelope over [`encode_dispatch_permit_payload`].
    pub signature_envelope: CoSignatureEnvelope,
}

/// Encode the canonical MCJ-1 payload for an [`ExecutionDispatchPermit`].
///
/// # Errors
///
/// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit canonical fields avoid partial unverified dispatch permit structs"
)]
pub fn encode_dispatch_permit_payload(
    request_id: &str,
    tenant_id: &TenantId,
    user_id: &PrincipalId,
    device_id: &str,
    session_id: &str,
    item_id: &str,
    item_revision: u64,
    content_digest: Sha256Digest,
    context: ExecutionContext,
    runner_route: ExecutionRunnerRoute,
    entitlement_revision: u64,
    permit_generation: u64,
    issued_at_secs: i64,
    expires_at_secs: i64,
    authority: &PrincipalId,
) -> Result<Vec<u8>, SelfServiceError> {
    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(DISPATCH_PERMIT_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "request_id".to_owned(),
        JsonValue::String(request_id.to_owned()),
    );
    let _ = root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "user_id".to_owned(),
        JsonValue::String(user_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "device_id".to_owned(),
        JsonValue::String(device_id.to_owned()),
    );
    let _ = root.insert(
        "session_id".to_owned(),
        JsonValue::String(session_id.to_owned()),
    );
    let _ = root.insert("item_id".to_owned(), JsonValue::String(item_id.to_owned()));
    let _ = root.insert(
        "item_revision".to_owned(),
        JsonValue::String(item_revision.to_string()),
    );
    let _ = root.insert(
        "content_digest".to_owned(),
        JsonValue::String(content_digest.to_hex()),
    );
    let _ = root.insert(
        "context".to_owned(),
        JsonValue::String(context.as_str().to_owned()),
    );
    let _ = root.insert(
        "runner_route".to_owned(),
        JsonValue::String(runner_route.as_str().to_owned()),
    );
    let _ = root.insert(
        "entitlement_revision".to_owned(),
        JsonValue::String(entitlement_revision.to_string()),
    );
    let _ = root.insert(
        "permit_generation".to_owned(),
        JsonValue::String(permit_generation.to_string()),
    );
    let _ = root.insert(
        "issued_at_secs".to_owned(),
        JsonValue::String(issued_at_secs.to_string()),
    );
    let _ = root.insert(
        "expires_at_secs".to_owned(),
        JsonValue::String(expires_at_secs.to_string()),
    );
    let _ = root.insert(
        "authority".to_owned(),
        JsonValue::String(authority.as_str().to_owned()),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Opaque, immutable dispatch authorization minted when a [`PortalRequest`] passes live
/// entitlement re-verification and transitions into [`PortalRequestState::Downloading`], or
/// reconstructed via [`ExecutionDispatchPermit::verify_from_transport`].
///
/// All fields are private so untrusted callers cannot forge, widen, or mutate an active permit.
/// Field privacy is verified by diagnostic-checked compile-fail tests in
/// `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionDispatchPermit {
    request_id: String,
    tenant_id: TenantId,
    user_id: PrincipalId,
    device_id: String,
    session_id: String,
    item_id: String,
    item_revision: u64,
    content_digest: Sha256Digest,
    context: ExecutionContext,
    runner_route: ExecutionRunnerRoute,
    entitlement_revision: u64,
    permit_generation: u64,
    issued_at_secs: i64,
    expires_at_secs: i64,
    authority: PrincipalId,
    permit_digest: Sha256Digest,
    policy_decision: Option<PolicyDecision>,
}

impl ExecutionDispatchPermit {
    /// Cryptographically verify a [`SignedDispatchPermitEnvelope`] received across a local IPC or
    /// network transport boundary, returning an opaque [`ExecutionDispatchPermit`].
    ///
    /// # Security Boundary
    ///
    /// Transport verification authenticates only the signed envelope, canonical payload digest,
    /// enrolled [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`], and bounded TTL window
    /// `[issued_at_secs, expires_at_secs)`. Revocation and single-use consumption are NOT decided
    /// from the wire envelope alone and MUST be enforced against authoritative [`PortalRequest`]
    /// state via [`PortalRequest::verify_active_permit`] and [`PortalRequest::begin_install`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if field validation fails, the TTL exceeds
    /// [`MAX_DISPATCH_PERMIT_TTL_SECS`], `now_secs` is outside `[issued_at_secs, expires_at_secs)`,
    /// the authority is not uniquely enrolled for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`], composite signature verification
    /// fails, or `permit_digest` does not match the canonical payload hash.
    pub fn verify_from_transport(
        wire: SignedDispatchPermitEnvelope,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Self, SelfServiceError> {
        let now_secs = now.secs();
        if !is_valid_selfservice_id(&wire.request_id) {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.request_id",
            });
        }
        if !is_valid_selfservice_id(&wire.device_id) {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.device_id",
            });
        }
        if !is_valid_selfservice_id(&wire.session_id) {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.session_id",
            });
        }
        if !is_valid_selfservice_id(&wire.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.item_id",
            });
        }
        if wire.item_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.item_revision",
            });
        }
        if wire.entitlement_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.entitlement_revision",
            });
        }
        if wire.permit_generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.permit_generation",
            });
        }
        if wire.runner_route != ExecutionRunnerRoute::for_context(wire.context) {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.runner_route",
            });
        }
        let ttl_secs = wire
            .expires_at_secs
            .checked_sub(wire.issued_at_secs)
            .ok_or(SelfServiceError::InvalidField {
                field: "dispatch_permit.ttl_secs",
            })?;
        if ttl_secs <= 0 || ttl_secs > MAX_DISPATCH_PERMIT_TTL_SECS {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.ttl_secs",
            });
        }
        if now_secs < wire.issued_at_secs {
            return Err(SelfServiceError::WindowClosed);
        }
        if now_secs >= wire.expires_at_secs {
            return Err(SelfServiceError::PermitExpired);
        }

        let payload = encode_dispatch_permit_payload(
            &wire.request_id,
            &wire.tenant_id,
            &wire.user_id,
            &wire.device_id,
            &wire.session_id,
            &wire.item_id,
            wire.item_revision,
            wire.content_digest,
            wire.context,
            wire.runner_route,
            wire.entitlement_revision,
            wire.permit_generation,
            wire.issued_at_secs,
            wire.expires_at_secs,
            &wire.authority,
        )?;
        let policy_decision = verify_selfservice_envelope(
            &wire.tenant_id,
            &wire.authority,
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            None,
            &payload,
            &wire.signature_envelope,
            crypto,
            authorized_signers,
        )?;

        let recomputed_digest = try_sha256(&payload)?;
        if recomputed_digest != wire.permit_digest {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.permit_digest",
            });
        }

        Ok(Self {
            request_id: wire.request_id,
            tenant_id: wire.tenant_id,
            user_id: wire.user_id,
            device_id: wire.device_id,
            session_id: wire.session_id,
            item_id: wire.item_id,
            item_revision: wire.item_revision,
            content_digest: wire.content_digest,
            context: wire.context,
            runner_route: wire.runner_route,
            entitlement_revision: wire.entitlement_revision,
            permit_generation: wire.permit_generation,
            issued_at_secs: wire.issued_at_secs,
            expires_at_secs: wire.expires_at_secs,
            authority: wire.authority,
            permit_digest: recomputed_digest,
            policy_decision: Some(policy_decision),
        })
    }

    /// Return the bound portal request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound user principal.
    #[must_use]
    pub const fn user_id(&self) -> &PrincipalId {
        &self.user_id
    }

    /// Return the bound managed device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Return the bound active session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Return the bound catalog item identifier.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// Return the bound catalog item revision.
    #[must_use]
    pub const fn item_revision(&self) -> u64 {
        self.item_revision
    }

    /// Return the bound signed content digest.
    #[must_use]
    pub const fn content_digest(&self) -> Sha256Digest {
        self.content_digest
    }

    /// Return the bound execution context.
    #[must_use]
    pub const fn context(&self) -> ExecutionContext {
        self.context
    }

    /// Return the verified endpoint runner route.
    #[must_use]
    pub const fn runner_route(&self) -> ExecutionRunnerRoute {
        self.runner_route
    }

    /// Return the bound entitlement revision.
    #[must_use]
    pub const fn entitlement_revision(&self) -> u64 {
        self.entitlement_revision
    }

    /// Return the monotonic per-request permit generation.
    #[must_use]
    pub const fn permit_generation(&self) -> u64 {
        self.permit_generation
    }

    /// Return the UTC timestamp in seconds when this permit was minted.
    #[must_use]
    pub const fn issued_at_secs(&self) -> i64 {
        self.issued_at_secs
    }

    /// Return the exclusive UTC expiration timestamp in seconds for this permit.
    #[must_use]
    pub const fn expires_at_secs(&self) -> i64 {
        self.expires_at_secs
    }

    /// Return the authorized control-plane principal that minted or signed this dispatch permit.
    #[must_use]
    pub const fn authority(&self) -> &PrincipalId {
        &self.authority
    }

    /// Return the canonical MCJ-1 SHA-256 digest binding all permit fields.
    #[must_use]
    pub const fn permit_digest(&self) -> Sha256Digest {
        self.permit_digest
    }

    /// Return the validated cryptographic [`PolicyDecision`] when this permit was verified from a
    /// signed transport envelope via [`Self::verify_from_transport`], or `None` when minted
    /// directly in memory by [`PortalRequest::begin_download`].
    #[must_use]
    pub const fn policy_decision(&self) -> Option<PolicyDecision> {
        self.policy_decision
    }

    /// Serialize the canonical MCJ-1 payload bytes of this permit for signing by a control-plane
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, SelfServiceError> {
        encode_dispatch_permit_payload(
            &self.request_id,
            &self.tenant_id,
            &self.user_id,
            &self.device_id,
            &self.session_id,
            &self.item_id,
            self.item_revision,
            self.content_digest,
            self.context,
            self.runner_route,
            self.entitlement_revision,
            self.permit_generation,
            self.issued_at_secs,
            self.expires_at_secs,
            &self.authority,
        )
    }
}

/// Stateful Self-Service Portal request enforcing the closed 13-state lifecycle, cryptographically
/// verified independent approval quorum, revocable bounded-TTL dispatch permits, and entitlement
/// re-verification across every checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalRequest {
    request_id: String,
    tenant_id: TenantId,
    user_id: PrincipalId,
    device_id: String,
    session_id: String,
    item_id: String,
    item_revision: u64,
    content_digest: Sha256Digest,
    winning_assignment_id: String,
    entitlement_revision: u64,
    context: ExecutionContext,
    runner_route: ExecutionRunnerRoute,
    approval_policy: ApprovalPolicy,
    schedule: ScheduleWindow,
    requires_restart: bool,
    restart_required_effective: bool,
    recovery_class: RecoveryClass,
    state: PortalRequestState,
    denial_code: Option<SelfServiceDenialCode>,
    scheduled_for_secs: Option<i64>,
    approvals: Vec<VerifiedApprovalAttestation>,
    consumed_approval_digests: BTreeSet<Sha256Digest>,
    approval_pruning_events: Vec<ApprovalPruningEvent>,
    approval_pruning_seq: u64,
    approval_pruning_overflow_count: u64,
    approval_pruning_overflow_latest_secs: Option<i64>,
    approval_pruning_overflow_digest: Option<Sha256Digest>,
    transitions: Vec<PortalRequestTransition>,
    transition_seq: u64,
    restart_unknown_cycles: usize,
    permit_generation: u64,
    active_permit_generation: Option<u64>,
    active_permit_expires_at_secs: Option<i64>,
    active_permit_digest: Option<Sha256Digest>,
    consumed_permit_generation: Option<u64>,
    created_at_secs: i64,
    updated_at_secs: i64,
    expires_at_secs: i64,
}

impl PortalRequest {
    /// Submit a new Self-Service Portal request in [`PortalRequestState::Requested`] after
    /// verifying live `available` entitlement at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if `request_id` or `request_ttl_secs` is invalid, if
    /// entitlement verification fails, or if expiration arithmetic overflows.
    pub fn submit(
        request_id: String,
        session: &SessionContext,
        item: &CatalogItem,
        assignments: &[Assignment],
        now: TrustedNow,
        request_ttl_secs: i64,
    ) -> Result<Self, SelfServiceError> {
        let now_secs = now.secs();
        if !is_valid_selfservice_id(&request_id) {
            return Err(SelfServiceError::InvalidField {
                field: "request.request_id",
            });
        }
        if request_ttl_secs <= 0 || request_ttl_secs > MAX_REQUEST_TTL_SECS {
            return Err(SelfServiceError::InvalidField {
                field: "request.ttl_secs",
            });
        }
        let ttl_expiry =
            now_secs
                .checked_add(request_ttl_secs)
                .ok_or(SelfServiceError::InvalidField {
                    field: "request.expires_at_secs",
                })?;

        let resolved = evaluate_self_service_entitlement(session, item, assignments, now_secs)?;
        let expires_at_secs = effective_expiry(ttl_expiry, resolved.schedule);

        Ok(Self {
            request_id,
            tenant_id: resolved.tenant_id,
            user_id: session.user_id.clone(),
            device_id: session.device_id.clone(),
            session_id: session.session_id.clone(),
            item_id: resolved.item_id,
            item_revision: resolved.item_revision,
            content_digest: resolved.content_digest,
            winning_assignment_id: resolved.winning_assignment_id,
            entitlement_revision: resolved.entitlement_revision,
            context: resolved.context,
            runner_route: resolved.runner_route,
            approval_policy: resolved.approval_policy,
            schedule: resolved.schedule,
            requires_restart: resolved.requires_restart,
            restart_required_effective: resolved.requires_restart,
            recovery_class: resolved.recovery_class,
            state: PortalRequestState::Requested,
            denial_code: None,
            scheduled_for_secs: None,
            approvals: Vec::new(),
            consumed_approval_digests: BTreeSet::new(),
            approval_pruning_events: Vec::new(),
            approval_pruning_seq: 0,
            approval_pruning_overflow_count: 0,
            approval_pruning_overflow_latest_secs: None,
            approval_pruning_overflow_digest: None,
            transitions: Vec::new(),
            transition_seq: 0,
            restart_unknown_cycles: 0,
            permit_generation: 0,
            active_permit_generation: None,
            active_permit_expires_at_secs: None,
            active_permit_digest: None,
            consumed_permit_generation: None,
            created_at_secs: now_secs,
            updated_at_secs: now_secs,
            expires_at_secs,
        })
    }

    /// Return whether this request matches the untouched initial state produced by
    /// [`PortalRequest::submit`] with no transitions, approvals, permits, or timestamp advances.
    #[must_use]
    pub(crate) fn is_fresh_submission(&self) -> bool {
        self.state == PortalRequestState::Requested
            && self.denial_code.is_none()
            && self.scheduled_for_secs.is_none()
            && self.approvals.is_empty()
            && self.consumed_approval_digests.is_empty()
            && self.approval_pruning_events.is_empty()
            && self.approval_pruning_seq == 0
            && self.approval_pruning_overflow_count == 0
            && self.approval_pruning_overflow_latest_secs.is_none()
            && self.approval_pruning_overflow_digest.is_none()
            && self.transitions.is_empty()
            && self.transition_seq == 0
            && self.restart_unknown_cycles == 0
            && self.permit_generation == 0
            && self.active_permit_generation.is_none()
            && self.active_permit_expires_at_secs.is_none()
            && self.active_permit_digest.is_none()
            && self.consumed_permit_generation.is_none()
            && self.restart_required_effective == self.requires_restart
            && self.created_at_secs == self.updated_at_secs
    }

    /// Return the stable request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the requesting user principal.
    #[must_use]
    pub const fn user_id(&self) -> &PrincipalId {
        &self.user_id
    }

    /// Return the bound device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Return the bound session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Return the bound catalog item identifier.
    #[must_use]
    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    /// Return the bound catalog item revision.
    #[must_use]
    pub const fn item_revision(&self) -> u64 {
        self.item_revision
    }

    /// Return the bound entitlement revision.
    #[must_use]
    pub const fn entitlement_revision(&self) -> u64 {
        self.entitlement_revision
    }

    /// Return the bound signed content digest.
    #[must_use]
    pub const fn content_digest(&self) -> Sha256Digest {
        self.content_digest
    }

    /// Return the bound execution context.
    #[must_use]
    pub const fn context(&self) -> ExecutionContext {
        self.context
    }

    /// Return the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> PortalRequestState {
        self.state
    }

    /// Return the approval policy bound to this request.
    #[must_use]
    pub const fn approval_policy(&self) -> ApprovalPolicy {
        self.approval_policy
    }

    /// Return the verified endpoint runner route bound to this request.
    #[must_use]
    pub const fn runner_route(&self) -> ExecutionRunnerRoute {
        self.runner_route
    }

    /// Return the declared recovery class bound to this request.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        self.recovery_class
    }

    /// Return whether the catalog item declared a post-install endpoint restart.
    #[must_use]
    pub const fn requires_restart(&self) -> bool {
        self.requires_restart
    }

    /// Return whether post-restart verification is effectively required for completion, either
    /// because the catalog item declared `requires_restart` or because
    /// [`PortalRequest::mark_restart_required`] latched the requirement at runtime.
    #[must_use]
    pub const fn restart_required_effective(&self) -> bool {
        self.restart_required_effective
    }

    /// Return recorded cryptographically verified independent approvals.
    #[must_use]
    pub fn approvals(&self) -> &[VerifiedApprovalAttestation] {
        &self.approvals
    }

    /// Return the append-only audit log of revoked-approver pruning events (bounded at
    /// [`MAX_APPROVAL_PRUNING_EVENTS`] detailed records; subsequent prunes fold into
    /// [`Self::approval_pruning_overflow_digest`]).
    #[must_use]
    pub fn approval_pruning_events(&self) -> &[ApprovalPruningEvent] {
        &self.approval_pruning_events
    }

    /// Return the monotonic sequence counter across all revoked-approver pruning events
    /// (detailed plus overflow).
    #[must_use]
    pub const fn approval_pruning_seq(&self) -> u64 {
        self.approval_pruning_seq
    }

    /// Return the number of revoked-approver pruning events folded into the bounded overflow
    /// rollup after [`MAX_APPROVAL_PRUNING_EVENTS`] detailed entries were recorded.
    #[must_use]
    pub const fn approval_pruning_overflow_count(&self) -> u64 {
        self.approval_pruning_overflow_count
    }

    /// Return the latest timestamp recorded by an overflow revoked-approver pruning event, if any.
    #[must_use]
    pub const fn approval_pruning_overflow_latest_secs(&self) -> Option<i64> {
        self.approval_pruning_overflow_latest_secs
    }

    /// Return the hash-chained canonical SHA-256 rollup digest covering all overflow
    /// revoked-approver pruning events, if any.
    #[must_use]
    pub const fn approval_pruning_overflow_digest(&self) -> Option<Sha256Digest> {
        self.approval_pruning_overflow_digest
    }

    /// Return the append-only state-transition audit log.
    #[must_use]
    pub fn transitions(&self) -> &[PortalRequestTransition] {
        &self.transitions
    }

    /// Return the number of `Unknown -> RestartRequired` reconciliation cycles observed.
    #[must_use]
    pub const fn restart_unknown_cycles(&self) -> usize {
        self.restart_unknown_cycles
    }

    /// Return the UTC creation timestamp in seconds.
    #[must_use]
    pub const fn created_at_secs(&self) -> i64 {
        self.created_at_secs
    }

    /// Return the UTC timestamp in seconds of the latest state update.
    #[must_use]
    pub const fn updated_at_secs(&self) -> i64 {
        self.updated_at_secs
    }

    /// Return the exclusive UTC expiration timestamp in seconds.
    #[must_use]
    pub const fn expires_at_secs(&self) -> i64 {
        self.expires_at_secs
    }

    /// Return the monotonic execution dispatch permit generation counter.
    #[must_use]
    pub(crate) const fn permit_generation(&self) -> u64 {
        self.permit_generation
    }

    /// Return the currently active execution dispatch permit generation, if any.
    #[must_use]
    pub const fn active_permit_generation(&self) -> Option<u64> {
        self.active_permit_generation
    }

    /// Return the exclusive UTC expiration timestamp in seconds of the currently active execution
    /// dispatch permit, if any.
    #[must_use]
    pub const fn active_permit_expires_at_secs(&self) -> Option<i64> {
        self.active_permit_expires_at_secs
    }

    /// Return the effective expiry timestamp in seconds at which [`PortalRequest::expire`]
    /// becomes eligible for the current state (`min(active_permit_expires_at_secs, expires_at_secs)`
    /// while `Downloading`, or `expires_at_secs` in pre-execution states).
    #[must_use]
    pub(crate) fn effective_expire_at_secs(&self) -> i64 {
        if self.state == PortalRequestState::Downloading {
            self.active_permit_expires_at_secs
                .map_or(self.expires_at_secs, |permit_exp| {
                    permit_exp.min(self.expires_at_secs)
                })
        } else {
            self.expires_at_secs
        }
    }

    /// Return the canonical SHA-256 digest of the currently active execution dispatch permit, if
    /// any.
    #[must_use]
    pub const fn active_permit_digest(&self) -> Option<Sha256Digest> {
        self.active_permit_digest
    }

    /// Return the consumed execution dispatch permit generation under which installation began, if
    /// any.
    #[must_use]
    pub const fn consumed_permit_generation(&self) -> Option<u64> {
        self.consumed_permit_generation
    }

    /// Build a read-only status projection for portal users and tenant operators.
    #[must_use]
    pub fn view(&self) -> PortalRequestView {
        let approvals_required = match self.approval_policy {
            ApprovalPolicy::AutoApproved => 0,
            ApprovalPolicy::IndependentQuorum { required_approvers } => required_approvers,
        };
        PortalRequestView {
            request_id: self.request_id.clone(),
            tenant_id: self.tenant_id.clone(),
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            session_id: self.session_id.clone(),
            item_id: self.item_id.clone(),
            item_revision: self.item_revision,
            entitlement_revision: self.entitlement_revision,
            content_digest: self.content_digest,
            context: self.context,
            runner_route: self.runner_route,
            state: self.state,
            permitted_next_action: self.state.permitted_next_action(),
            recovery_class: self.recovery_class,
            requires_restart: self.requires_restart,
            restart_required_effective: self.restart_required_effective,
            denial_code: self.denial_code,
            approvals_recorded: self.approvals.len(),
            approvals_required,
            scheduled_for_secs: self.scheduled_for_secs,
            created_at_secs: self.created_at_secs,
            updated_at_secs: self.updated_at_secs,
            expires_at_secs: self.expires_at_secs,
        }
    }

    /// Compute the deterministic canonical MCJ-1 SHA-256 digest of the immutable request binding
    /// parameters signed by independent tenant approvers.
    ///
    /// Because this digest covers every immutable request parameter (including tenant, user,
    /// device, session, item, revisions, content digest, assignment, context, runner route,
    /// approval policy, schedule window, restart flag, recovery class, creation time, and expiry)
    /// while excluding mutable approval/transition logs, multiple independent approvers can sign
    /// approvals concurrently without invalidating each other's signatures.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails or
    /// [`SelfServiceError::Digest`] if SHA-256 hashing fails.
    pub fn immutable_binding_digest(&self) -> Result<Sha256Digest, SelfServiceError> {
        let mut root = self.immutable_binding_fields();
        let _ = root.insert(
            "domain".to_owned(),
            JsonValue::String(REQUEST_BINDING_DIGEST_DOMAIN.to_owned()),
        );
        let encoded = JsonValue::Object(root).to_canonical_string()?;
        Ok(try_sha256(encoded.as_bytes())?)
    }

    /// Compute the deterministic canonical MCJ-1 SHA-256 digest covering the complete state of this
    /// portal request, including approval policy, schedule window, active dispatch permit state,
    /// full ordered approval records, and full ordered transition history.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails or
    /// [`SelfServiceError::Digest`] if SHA-256 hashing fails.
    pub fn canonical_digest(&self) -> Result<Sha256Digest, SelfServiceError> {
        let mut root = self.immutable_binding_fields();
        let _ = root.insert(
            "domain".to_owned(),
            JsonValue::String(REQUEST_DIGEST_DOMAIN.to_owned()),
        );
        let _ = root.insert(
            "restart_required_effective".to_owned(),
            JsonValue::Bool(self.restart_required_effective),
        );
        let _ = root.insert(
            "state".to_owned(),
            JsonValue::String(self.state.as_str().to_owned()),
        );
        let _ = root.insert(
            "denial_code".to_owned(),
            match self.denial_code {
                Some(code) => JsonValue::String(code.as_str().to_owned()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "scheduled_for_secs".to_owned(),
            match self.scheduled_for_secs {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "permit_generation".to_owned(),
            JsonValue::String(self.permit_generation.to_string()),
        );
        let _ = root.insert(
            "active_permit_generation".to_owned(),
            match self.active_permit_generation {
                Some(gen_num) => JsonValue::String(gen_num.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "active_permit_expires_at_secs".to_owned(),
            match self.active_permit_expires_at_secs {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "active_permit_digest".to_owned(),
            match self.active_permit_digest {
                Some(digest) => JsonValue::String(digest.to_hex()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "consumed_permit_generation".to_owned(),
            match self.consumed_permit_generation {
                Some(gen_num) => JsonValue::String(gen_num.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "transition_seq".to_owned(),
            JsonValue::String(self.transition_seq.to_string()),
        );
        let _ = root.insert(
            "approval_pruning_seq".to_owned(),
            JsonValue::String(self.approval_pruning_seq.to_string()),
        );
        let _ = root.insert(
            "restart_unknown_cycles".to_owned(),
            JsonValue::String(self.restart_unknown_cycles.to_string()),
        );
        let _ = root.insert(
            "updated_at_secs".to_owned(),
            JsonValue::String(self.updated_at_secs.to_string()),
        );

        let mut approval_entries = Vec::with_capacity(self.approvals.len());
        for approval in &self.approvals {
            let mut obj = BTreeMap::new();
            let _ = obj.insert(
                "approver".to_owned(),
                JsonValue::String(approval.approver.as_str().to_owned()),
            );
            let _ = obj.insert(
                "authority".to_owned(),
                JsonValue::String(approval.authority.as_str().to_owned()),
            );
            let _ = obj.insert(
                "approved_at_secs".to_owned(),
                JsonValue::String(approval.approved_at_secs.to_string()),
            );
            let _ = obj.insert(
                "item_revision".to_owned(),
                JsonValue::String(approval.item_revision.to_string()),
            );
            let _ = obj.insert(
                "entitlement_revision".to_owned(),
                JsonValue::String(approval.entitlement_revision.to_string()),
            );
            let _ = obj.insert(
                "request_binding_digest".to_owned(),
                JsonValue::String(approval.request_binding_digest.to_hex()),
            );
            let _ = obj.insert(
                "evidence_digest".to_owned(),
                JsonValue::String(approval.evidence_digest.to_hex()),
            );
            let _ = obj.insert(
                "policy_decision".to_owned(),
                policy_decision_json(Some(approval.policy_decision)),
            );
            approval_entries.push(JsonValue::Object(obj));
        }
        let _ = root.insert("approvals".to_owned(), JsonValue::Array(approval_entries));

        let consumed_digest_entries = self
            .consumed_approval_digests
            .iter()
            .map(|digest| JsonValue::String(digest.to_hex()))
            .collect();
        let _ = root.insert(
            "consumed_approval_digests".to_owned(),
            JsonValue::Array(consumed_digest_entries),
        );

        let mut pruning_entries = Vec::with_capacity(self.approval_pruning_events.len());
        for event in &self.approval_pruning_events {
            let mut obj = BTreeMap::new();
            let _ = obj.insert(
                "sequence".to_owned(),
                JsonValue::String(event.sequence.to_string()),
            );
            let _ = obj.insert(
                "actor".to_owned(),
                JsonValue::String(event.actor.as_str().to_owned()),
            );
            let _ = obj.insert(
                "timestamp_secs".to_owned(),
                JsonValue::String(event.timestamp_secs.to_string()),
            );
            let pruned_ids = event
                .pruned_approvers
                .iter()
                .map(|id| JsonValue::String(id.as_str().to_owned()))
                .collect();
            let _ = obj.insert("pruned_approvers".to_owned(), JsonValue::Array(pruned_ids));
            pruning_entries.push(JsonValue::Object(obj));
        }
        let _ = root.insert(
            "approval_pruning_events".to_owned(),
            JsonValue::Array(pruning_entries),
        );
        let _ = root.insert(
            "approval_pruning_overflow_count".to_owned(),
            JsonValue::String(self.approval_pruning_overflow_count.to_string()),
        );
        let _ = root.insert(
            "approval_pruning_overflow_latest_secs".to_owned(),
            match self.approval_pruning_overflow_latest_secs {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "approval_pruning_overflow_digest".to_owned(),
            match self.approval_pruning_overflow_digest {
                Some(digest) => JsonValue::String(digest.to_hex()),
                None => JsonValue::Null,
            },
        );

        let mut transition_entries = Vec::with_capacity(self.transitions.len());
        for transition in &self.transitions {
            let mut obj = BTreeMap::new();
            let _ = obj.insert(
                "sequence".to_owned(),
                JsonValue::String(transition.sequence.to_string()),
            );
            let _ = obj.insert(
                "from".to_owned(),
                JsonValue::String(transition.from.as_str().to_owned()),
            );
            let _ = obj.insert(
                "to".to_owned(),
                JsonValue::String(transition.to.as_str().to_owned()),
            );
            let _ = obj.insert(
                "actor".to_owned(),
                JsonValue::String(transition.actor.as_str().to_owned()),
            );
            let _ = obj.insert(
                "timestamp_secs".to_owned(),
                JsonValue::String(transition.timestamp_secs.to_string()),
            );
            let _ = obj.insert(
                "denial_code".to_owned(),
                match transition.denial_code {
                    Some(code) => JsonValue::String(code.as_str().to_owned()),
                    None => JsonValue::Null,
                },
            );
            let _ = obj.insert(
                "evidence_kind".to_owned(),
                match transition.evidence {
                    Some(evidence) => JsonValue::String(evidence.kind_str().to_owned()),
                    None => JsonValue::Null,
                },
            );
            let _ = obj.insert(
                "evidence_digest".to_owned(),
                match transition.evidence {
                    Some(evidence) => JsonValue::String(evidence.digest().to_hex()),
                    None => JsonValue::Null,
                },
            );
            let _ = obj.insert(
                "policy_decision".to_owned(),
                policy_decision_json(transition.policy_decision),
            );
            transition_entries.push(JsonValue::Object(obj));
        }
        let _ = root.insert(
            "transitions".to_owned(),
            JsonValue::Array(transition_entries),
        );

        let encoded = JsonValue::Object(root).to_canonical_string()?;
        Ok(try_sha256(encoded.as_bytes())?)
    }

    /// Advance a newly submitted request from [`PortalRequestState::Requested`] into either
    /// [`PortalRequestState::Approved`] (when auto-approved) or
    /// [`PortalRequestState::AwaitingApproval`] (when independent approver quorum is required).
    ///
    /// Verifies that `dispatch_authority` is uniquely enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] within `self.tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is not an
    /// authorized dispatch authority for `self.tenant_id`,
    /// [`SelfServiceError::InvalidStateTransition`] if not in `Requested`,
    /// [`SelfServiceError::DeadlinePassed`] if expired, or [`SelfServiceError::InvalidField`] if
    /// `now_secs` regresses before `updated_at_secs`.
    pub fn route_approval(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PortalRequestState, SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.verify_dispatch_authority(dispatch_authority, authorized_signers)?;
        let target = match self.approval_policy {
            ApprovalPolicy::AutoApproved => PortalRequestState::Approved,
            ApprovalPolicy::IndependentQuorum { .. } => PortalRequestState::AwaitingApproval,
        };
        if self.state != PortalRequestState::Requested {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: target.as_str(),
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;
        self.record_transition(target, actor, now_secs, None, None, None)?;
        Ok(self.state)
    }

    /// Revalidate every stored [`VerifiedApprovalAttestation`] against the current
    /// `authorized_signers` roster and cryptographic policy `crypto`, pruning any revoked or
    /// invalidated approver attestations so quorum can recover cleanly with fresh independent
    /// approvers.
    ///
    /// Returns the deterministically sorted list of pruned approver principals (empty when every
    /// stored approval remains valid, in which case neither the pruning audit log nor the
    /// transition log is modified).
    ///
    /// When at least one revoked approval is pruned:
    /// - Up to [`MAX_APPROVAL_PRUNING_EVENTS`] detailed [`ApprovalPruningEvent`] records are
    ///   appended to [`Self::approval_pruning_events`]; once that cap is reached, subsequent
    ///   pruning events still remove revoked approvals and fold monotonically into a bounded
    ///   hash-chained rollup ([`Self::approval_pruning_overflow_count`],
    ///   [`Self::approval_pruning_overflow_latest_secs`], and
    ///   [`Self::approval_pruning_overflow_digest`]), all included in [`Self::canonical_digest`].
    /// - If the request was in [`PortalRequestState::Approved`] or
    ///   [`PortalRequestState::Scheduled`], it transitions back to
    ///   [`PortalRequestState::AwaitingApproval`] and clears `scheduled_for_secs`.
    /// - If the request was already in [`PortalRequestState::AwaitingApproval`], no redundant
    ///   self-transition is appended to [`Self::transitions`], avoiding transition-history
    ///   exhaustion while preserving full pruning auditability.
    ///
    /// When no stored approval is revoked (`Ok(vec![])`), this method returns without mutating
    /// stored approvals, timestamps, or [`Self::canonical_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is not enrolled
    /// for [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] in `self.tenant_id`,
    /// [`SelfServiceError::InvalidStateTransition`] if the request is not a quorum-governed
    /// request in `AwaitingApproval`, `Approved`, or `Scheduled`, or timestamp/deadline/capacity
    /// errors.
    pub fn prune_revoked_approvals(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Vec<PrincipalId>, SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.verify_dispatch_authority(dispatch_authority, authorized_signers)?;
        let ApprovalPolicy::IndependentQuorum { .. } = self.approval_policy else {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::AwaitingApproval.as_str(),
            });
        };
        if !matches!(
            self.state,
            PortalRequestState::AwaitingApproval
                | PortalRequestState::Approved
                | PortalRequestState::Scheduled
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::AwaitingApproval.as_str(),
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;

        let mut retained = Vec::with_capacity(self.approvals.len());
        let mut pruned = Vec::new();
        for approval in &self.approvals {
            match approval.revalidate(crypto, authorized_signers) {
                Ok(decision) => {
                    let mut refreshed = approval.clone();
                    refreshed.policy_decision = decision;
                    retained.push(refreshed);
                }
                Err(
                    SelfServiceError::UnauthorizedSigner | SelfServiceError::SignatureVerify(_),
                ) => {
                    pruned.push(approval.approver.clone());
                }
                Err(other) => return Err(other),
            }
        }
        if pruned.is_empty() {
            return Ok(pruned);
        }
        let next_pruning_seq =
            self.approval_pruning_seq
                .checked_add(1)
                .ok_or(SelfServiceError::CapacityExceeded {
                    resource: "request.approval_pruning_seq",
                    limit: MAX_APPROVAL_PRUNING_EVENTS,
                })?;
        pruned.sort();
        let overflow_update = if self.approval_pruning_events.len() >= MAX_APPROVAL_PRUNING_EVENTS {
            let next_overflow_count = self.approval_pruning_overflow_count.checked_add(1).ok_or(
                SelfServiceError::CapacityExceeded {
                    resource: "request.approval_pruning_overflow_count",
                    limit: MAX_APPROVAL_PRUNING_EVENTS,
                },
            )?;
            let next_overflow_digest = compute_pruning_overflow_digest(
                self.approval_pruning_overflow_digest,
                next_pruning_seq,
                &actor,
                now_secs,
                &pruned,
            )?;
            Some((next_overflow_count, next_overflow_digest))
        } else {
            None
        };

        // Only record a state transition when actually demoting from Approved/Scheduled back to
        // AwaitingApproval; in-place pruning while already in AwaitingApproval is recorded in
        // `approval_pruning_events` (or the hash-chained overflow rollup once full) without
        // consuming transition history slots.
        if self.state != PortalRequestState::AwaitingApproval {
            self.record_transition(
                PortalRequestState::AwaitingApproval,
                actor.clone(),
                now_secs,
                None,
                None,
                None,
            )?;
        } else {
            self.updated_at_secs = now_secs;
        }
        self.approval_pruning_seq = next_pruning_seq;
        if let Some((next_overflow_count, next_overflow_digest)) = overflow_update {
            self.approval_pruning_overflow_count = next_overflow_count;
            self.approval_pruning_overflow_latest_secs = Some(now_secs);
            self.approval_pruning_overflow_digest = Some(next_overflow_digest);
        } else {
            self.approval_pruning_events.push(ApprovalPruningEvent {
                sequence: next_pruning_seq,
                actor,
                timestamp_secs: now_secs,
                pruned_approvers: pruned.clone(),
            });
        }
        self.approvals = retained;
        self.scheduled_for_secs = None;
        Ok(pruned)
    }

    /// Verify and record an independent tenant approval attestation while in
    /// [`PortalRequestState::AwaitingApproval`], verifying the composite co-signature envelope,
    /// re-verifying live entitlement, and delegating distinct-principal quorum counting to
    /// `munio_kernel::quorum::evaluate_quorum`.
    ///
    /// Transitions to [`PortalRequestState::Approved`] once distinct independent approvers meet
    /// the required threshold; remains in [`PortalRequestState::AwaitingApproval`] if more
    /// distinct approvers are still required.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if the request is not awaiting approval, cryptographic
    /// signature or signer-roster verification fails, the attestation crosses tenants or targets
    /// another request/revision/binding digest, the requester attempts self-approval, the
    /// authority is UI-click-only, the same approver already approved, live entitlement was
    /// revoked or drifted, or the request expired.
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint verification requires explicit submission, session, catalog, assignments, clock, crypto context, and signer roster"
    )]
    pub fn record_approval(
        &mut self,
        submission: ApprovalSubmission,
        session: &SessionContext,
        item: &CatalogItem,
        assignments: &[Assignment],
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PortalRequestState, SelfServiceError> {
        let now_secs = now.secs();
        let (
            PortalRequestState::AwaitingApproval,
            ApprovalPolicy::IndependentQuorum { required_approvers },
        ) = (self.state, self.approval_policy)
        else {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Approved.as_str(),
            });
        };

        if submission.tenant_id != self.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        if submission.authority != ApprovalAuthority::IndependentTenantApprover {
            return Err(SelfServiceError::ApprovalNotIndependent);
        }
        if submission.approver == self.user_id {
            return Err(SelfServiceError::SelfApprovalForbidden);
        }

        let attestation =
            VerifiedApprovalAttestation::verify(submission, crypto, authorized_signers)?;

        if attestation.request_id != self.request_id || attestation.item_id != self.item_id {
            return Err(SelfServiceError::InvalidField {
                field: "approval.target_binding",
            });
        }
        let expected_binding = self.immutable_binding_digest()?;
        if attestation.item_revision != self.item_revision
            || attestation.entitlement_revision != self.entitlement_revision
            || attestation.request_binding_digest != expected_binding
        {
            return Err(SelfServiceError::StaleRevision);
        }
        if attestation.approved_at_secs < self.created_at_secs
            || attestation.approved_at_secs > now_secs
        {
            return Err(SelfServiceError::InvalidField {
                field: "approval.approved_at_secs",
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;
        self.verify_session_binding(session)?;
        self.reverify_entitlement_checkpoint(session, item, assignments, now_secs)?;

        if self
            .approvals
            .iter()
            .any(|existing| existing.approver == attestation.approver)
        {
            return Err(SelfServiceError::InvalidField {
                field: "approval.duplicate_approver",
            });
        }
        let attestation_digest = attestation.canonical_attestation_digest()?;
        if self.consumed_approval_digests.contains(&attestation_digest) {
            return Err(SelfServiceError::InvalidField {
                field: "approval.replayed_evidence",
            });
        }
        let latest_pruned_at_secs = self
            .approval_pruning_events
            .iter()
            .filter(|event| event.pruned_approvers.contains(&attestation.approver))
            .map(|event| event.timestamp_secs)
            .max()
            .into_iter()
            .chain(self.approval_pruning_overflow_latest_secs)
            .max();
        if let Some(latest_pruned_at_secs) = latest_pruned_at_secs
            && attestation.approved_at_secs <= latest_pruned_at_secs
        {
            return Err(SelfServiceError::InvalidField {
                field: "approval.approved_at_secs",
            });
        }
        if self.consumed_approval_digests.len() >= MAX_CONSUMED_APPROVAL_DIGESTS {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "request.consumed_approval_digests",
                limit: MAX_CONSUMED_APPROVAL_DIGESTS,
            });
        }

        let actor = attestation.approver.clone();
        let evidence = attestation.evidence_digest;
        let approval_policy_decision = attestation.policy_decision;

        let mut approver_ids = Vec::with_capacity(self.approvals.len().saturating_add(1));
        let mut refreshed_decisions = Vec::with_capacity(self.approvals.len());
        for existing in &self.approvals {
            let decision = existing.revalidate(crypto, authorized_signers)?;
            refreshed_decisions.push(decision);
            approver_ids.push(existing.approver.clone());
        }
        approver_ids.push(actor.clone());

        match evaluate_quorum(required_approvers, &approver_ids) {
            Ok(_) => {
                self.record_transition(
                    PortalRequestState::Approved,
                    actor,
                    now_secs,
                    None,
                    Some(TransitionEvidence::VerifiedAttestation(evidence)),
                    Some(approval_policy_decision),
                )?;
                for (existing, decision) in self.approvals.iter_mut().zip(refreshed_decisions) {
                    existing.policy_decision = decision;
                }
                let _ = self.consumed_approval_digests.insert(attestation_digest);
                self.approvals.push(attestation);
                Ok(self.state)
            }
            Err(munio_kernel::KernelError::QuorumNotMet { .. }) => {
                for (existing, decision) in self.approvals.iter_mut().zip(refreshed_decisions) {
                    existing.policy_decision = decision;
                }
                let _ = self.consumed_approval_digests.insert(attestation_digest);
                self.approvals.push(attestation);
                self.updated_at_secs = now_secs;
                Ok(self.state)
            }
            Err(err) => Err(SelfServiceError::KernelQuorum(err)),
        }
    }

    /// Schedule an approved request for execution at `scheduled_for_secs`.
    ///
    /// Authorizes the caller via [`RequestActionAuthority`] (either the exact bound requesting
    /// user session or an enrolled [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`]) and
    /// derives the audit-log actor directly from that verified authority.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::TenantMismatch`], [`SelfServiceError::SessionMismatch`], or
    /// [`SelfServiceError::UnauthorizedSigner`] if caller authorization fails,
    /// [`SelfServiceError::InvalidStateTransition`] if not in `Approved`,
    /// [`SelfServiceError::InvalidField`] if `scheduled_for_secs < now_secs` or
    /// `scheduled_for_secs >= expires_at_secs`, or schedule/expiration errors.
    pub fn schedule(
        &mut self,
        authority: RequestActionAuthority<'_>,
        scheduled_for_secs: i64,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.resolve_request_action_actor(authority)?;
        if self.state != PortalRequestState::Approved {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Scheduled.as_str(),
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;
        if scheduled_for_secs < now_secs || scheduled_for_secs >= self.expires_at_secs {
            return Err(SelfServiceError::InvalidField {
                field: "request.scheduled_for_secs",
            });
        }
        self.schedule.check_open_at(scheduled_for_secs)?;
        self.record_transition(
            PortalRequestState::Scheduled,
            actor,
            now_secs,
            None,
            None,
            None,
        )?;
        self.scheduled_for_secs = Some(scheduled_for_secs);
        Ok(())
    }

    /// Re-verify live entitlement, stored approval attestations against current
    /// `authorized_signers` and `crypto` policy, and approval quorum at execution start,
    /// transition from [`PortalRequestState::Approved`] or [`PortalRequestState::Scheduled`] to
    /// [`PortalRequestState::Downloading`], and mint an opaque, bounded-TTL
    /// [`ExecutionDispatchPermit`].
    ///
    /// The minted permit expires at `min(now_secs + permit_ttl_secs, self.expires_at_secs)` (where
    /// `self.expires_at_secs` is already bounded by the verified `schedule.not_after_secs` and
    /// `schedule.deadline_secs`) and is invalidated automatically if the request is canceled,
    /// failed, denied, or expired before installation begins.
    ///
    /// # Security
    ///
    /// Verifies that `dispatch_authority` is uniquely enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] within `self.tenant_id`, and
    /// cryptographically re-verifies all stored independent approver signatures against the live
    /// `authorized_signers` roster and `crypto` policy before minting a permit.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if `dispatch_authority` is unauthorized, the state is invalid,
    /// `permit_ttl_secs` is outside `1..=MAX_DISPATCH_PERMIT_TTL_SECS`, the session does not
    /// match, the request expired, the scheduled time has not arrived, entitlement was revoked or
    /// drifted, or stored approval revalidation or quorum verification fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "execution-start checkpoint requires explicit dispatch authority, session, catalog, assignments, clock, permit TTL, crypto policy, and live signer roster"
    )]
    pub fn begin_download(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        session: &SessionContext,
        item: &CatalogItem,
        assignments: &[Assignment],
        now: TrustedNow,
        permit_ttl_secs: i64,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<ExecutionDispatchPermit, SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.verify_dispatch_authority(dispatch_authority, authorized_signers)?;
        if !matches!(
            self.state,
            PortalRequestState::Approved | PortalRequestState::Scheduled
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Downloading.as_str(),
            });
        }
        if permit_ttl_secs <= 0 || permit_ttl_secs > MAX_DISPATCH_PERMIT_TTL_SECS {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.ttl_secs",
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;
        if self.state == PortalRequestState::Scheduled
            && let Some(scheduled_for) = self.scheduled_for_secs
            && now_secs < scheduled_for
        {
            return Err(SelfServiceError::WindowClosed);
        }
        self.verify_session_binding(session)?;
        self.reverify_entitlement_checkpoint(session, item, assignments, now_secs)?;

        let mut refreshed_decisions = Vec::new();
        let mut quorum_policy_decision = None;
        if let ApprovalPolicy::IndependentQuorum { required_approvers } = self.approval_policy {
            let mut valid_approvers = Vec::with_capacity(self.approvals.len());
            refreshed_decisions.reserve(self.approvals.len());
            for entry in &self.approvals {
                let decision = entry.revalidate(crypto, authorized_signers)?;
                quorum_policy_decision = Some(decision);
                refreshed_decisions.push(decision);
                valid_approvers.push(entry.approver.clone());
            }
            let _ = evaluate_quorum(required_approvers, &valid_approvers)?;
        }

        let raw_permit_expiry =
            now_secs
                .checked_add(permit_ttl_secs)
                .ok_or(SelfServiceError::InvalidField {
                    field: "dispatch_permit.expires_at_secs",
                })?;
        let permit_expires_at_secs = raw_permit_expiry.min(self.expires_at_secs);
        let next_generation =
            self.permit_generation
                .checked_add(1)
                .ok_or(SelfServiceError::CapacityExceeded {
                    resource: "request.permit_generation",
                    limit: usize::MAX,
                })?;

        let permit_payload = encode_dispatch_permit_payload(
            &self.request_id,
            &self.tenant_id,
            &self.user_id,
            &self.device_id,
            &self.session_id,
            &self.item_id,
            self.item_revision,
            self.content_digest,
            self.context,
            self.runner_route,
            self.entitlement_revision,
            next_generation,
            now_secs,
            permit_expires_at_secs,
            &actor,
        )?;
        let permit_digest = try_sha256(&permit_payload)?;

        self.record_transition(
            PortalRequestState::Downloading,
            actor.clone(),
            now_secs,
            None,
            Some(TransitionEvidence::DispatchPermit(permit_digest)),
            quorum_policy_decision,
        )?;
        for (existing, decision) in self.approvals.iter_mut().zip(refreshed_decisions) {
            existing.policy_decision = decision;
        }
        self.permit_generation = next_generation;
        self.active_permit_generation = Some(next_generation);
        self.active_permit_expires_at_secs = Some(permit_expires_at_secs);
        self.active_permit_digest = Some(permit_digest);

        Ok(ExecutionDispatchPermit {
            request_id: self.request_id.clone(),
            tenant_id: self.tenant_id.clone(),
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            session_id: self.session_id.clone(),
            item_id: self.item_id.clone(),
            item_revision: self.item_revision,
            content_digest: self.content_digest,
            context: self.context,
            runner_route: self.runner_route,
            entitlement_revision: self.entitlement_revision,
            permit_generation: next_generation,
            issued_at_secs: now_secs,
            expires_at_secs: permit_expires_at_secs,
            authority: actor,
            permit_digest,
            policy_decision: None,
        })
    }

    /// Verify that `permit` is the active, unrevoked, unexpired dispatch permit bound to this
    /// request at `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::TenantMismatch`], [`SelfServiceError::SessionMismatch`],
    /// [`SelfServiceError::StaleRevision`], [`SelfServiceError::PermitRevoked`],
    /// [`SelfServiceError::WindowClosed`], or [`SelfServiceError::PermitExpired`] if any binding,
    /// revocation, or validity check fails.
    pub fn verify_active_permit(
        &self,
        permit: &ExecutionDispatchPermit,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        if permit.tenant_id != self.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        if permit.user_id != self.user_id
            || permit.device_id != self.device_id
            || permit.session_id != self.session_id
        {
            return Err(SelfServiceError::SessionMismatch);
        }
        if permit.request_id != self.request_id
            || permit.item_id != self.item_id
            || permit.item_revision != self.item_revision
            || permit.content_digest != self.content_digest
            || permit.context != self.context
            || permit.runner_route != self.runner_route
            || permit.entitlement_revision != self.entitlement_revision
        {
            return Err(SelfServiceError::StaleRevision);
        }
        if self.state != PortalRequestState::Downloading
            || self.active_permit_generation != Some(permit.permit_generation)
            || self.active_permit_expires_at_secs != Some(permit.expires_at_secs)
            || self.active_permit_digest != Some(permit.permit_digest)
        {
            return Err(SelfServiceError::PermitRevoked);
        }
        if now_secs < permit.issued_at_secs {
            return Err(SelfServiceError::WindowClosed);
        }
        if now_secs >= permit.expires_at_secs {
            return Err(SelfServiceError::PermitExpired);
        }
        let recomputed = try_sha256(&permit.canonical_payload()?)?;
        if recomputed != permit.permit_digest {
            return Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.permit_digest",
            });
        }
        Ok(())
    }

    /// Advance from [`PortalRequestState::Downloading`] to [`PortalRequestState::Installing`]
    /// only after verifying that `runner` is uniquely enrolled for
    /// `(self.tenant_id, runner, SelfServiceSignerPurpose::ExecutionCompletionReporter, self.device_id)`,
    /// confirming that `permit` is the active, unrevoked, unexpired dispatch permit for this
    /// request, verifying that `permit.authority()` remains enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`], and verifying that
    /// `downloaded_digest` matches `content_digest`.
    ///
    /// Consumes the active dispatch permit upon transition so it cannot be replayed, and records
    /// `consumed_permit_generation` so subsequent completion evidence must match this exact
    /// execution generation.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `runner` is not enrolled for this
    /// request's `(tenant_id, device_id)` or if `permit.authority()` was revoked from
    /// `authorized_signers`, [`SelfServiceError::PermitRevoked`] if the request was
    /// canceled after minting a permit or the permit is no longer active,
    /// [`SelfServiceError::PermitExpired`] if the permit TTL elapsed,
    /// [`SelfServiceError::InvalidStateTransition`] if not downloading,
    /// [`SelfServiceError::StaleRevision`] if `downloaded_digest != self.content_digest`, or
    /// binding/timestamp errors.
    pub fn begin_install(
        &mut self,
        runner: AuthenticatedCaller<'_>,
        permit: &ExecutionDispatchPermit,
        downloaded_digest: Sha256Digest,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let _ = lookup_authorized_device_signer(
            &self.tenant_id,
            runner.principal(),
            &self.device_id,
            authorized_signers,
        )?;
        if self.state == PortalRequestState::Canceled && self.permit_generation > 0 {
            return Err(SelfServiceError::PermitRevoked);
        }
        if self.state != PortalRequestState::Downloading {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Installing.as_str(),
            });
        }
        self.check_monotonic_timestamp(now_secs)?;
        self.verify_active_permit(permit, now)?;
        let _ = lookup_authorized_signer(
            &self.tenant_id,
            &permit.authority,
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            authorized_signers,
        )?;
        if downloaded_digest != self.content_digest {
            return Err(SelfServiceError::StaleRevision);
        }
        self.record_transition(
            PortalRequestState::Installing,
            runner.principal().clone(),
            now_secs,
            None,
            Some(TransitionEvidence::DownloadedContent(downloaded_digest)),
            permit.policy_decision,
        )?;
        self.consumed_permit_generation = Some(permit.permit_generation);
        self.clear_active_permit();
        Ok(())
    }

    /// Transition from [`PortalRequestState::Installing`] or [`PortalRequestState::Unknown`] to
    /// [`PortalRequestState::RestartRequired`], permanently latching
    /// [`PortalRequest::restart_required_effective`] to `true` so subsequent transitions through
    /// [`PortalRequestState::Unknown`] cannot bypass post-restart completion verification.
    ///
    /// Reconciliations from `Unknown` back to `RestartRequired` are bounded by
    /// [`MAX_RESTART_UNKNOWN_CYCLES`] so oscillation cannot exhaust transition history.
    ///
    /// Authorizes the caller via [`ExecutionActionAuthority`] (either the device-scoped endpoint
    /// reporter or an enrolled [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`]).
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if caller authorization fails,
    /// [`SelfServiceError::InvalidStateTransition`] if not installing or reconciling from unknown,
    /// or [`SelfServiceError::CapacityExceeded`] if [`MAX_RESTART_UNKNOWN_CYCLES`] is reached.
    pub fn mark_restart_required(
        &mut self,
        authority: ExecutionActionAuthority<'_>,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.resolve_execution_action_actor(authority)?;
        if !matches!(
            self.state,
            PortalRequestState::Installing | PortalRequestState::Unknown
        ) || (self.state == PortalRequestState::Unknown
            && self.consumed_permit_generation.is_none())
        {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::RestartRequired.as_str(),
            });
        }
        let from_unknown = self.state == PortalRequestState::Unknown;
        let next_cycles = if from_unknown {
            if self.restart_unknown_cycles >= MAX_RESTART_UNKNOWN_CYCLES {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "request.restart_unknown_cycles",
                    limit: MAX_RESTART_UNKNOWN_CYCLES,
                });
            }
            self.restart_unknown_cycles.checked_add(1).ok_or(
                SelfServiceError::CapacityExceeded {
                    resource: "request.restart_unknown_cycles",
                    limit: MAX_RESTART_UNKNOWN_CYCLES,
                },
            )?
        } else {
            self.restart_unknown_cycles
        };
        self.check_monotonic_timestamp(now_secs)?;
        self.record_transition(
            PortalRequestState::RestartRequired,
            actor,
            now_secs,
            None,
            None,
            None,
        )?;
        self.restart_unknown_cycles = next_cycles;
        self.restart_required_effective = true;
        Ok(())
    }

    /// Complete installation after cryptographically verified post-install (and, when required,
    /// post-restart) inspection evidence bound to the exact tenant, device, session, request
    /// binding digest, and consumed dispatch permit generation.
    ///
    /// The transition audit-log actor is derived directly from `evidence.reporter()` rather than
    /// accepting an unverified caller-supplied principal.
    ///
    /// Requests with `restart_required_effective == true` (either declared by the catalog item or
    /// latched by [`PortalRequest::mark_restart_required`]) cannot complete without verified
    /// completion evidence carrying `post_restart_verified == true`, even after reconciling
    /// through [`PortalRequestState::Unknown`].
    ///
    /// Re-verifies `evidence`'s composite co-signature envelope against the active cryptographic
    /// policy `crypto` and current `authorized_signers` roster so completion evidence signed by a
    /// rotated or revoked reporter key fails closed even when the reporter principal remains
    /// enrolled under newer keys.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidStateTransition`] if completion is not permitted from
    /// the current state, [`SelfServiceError::TenantMismatch`],
    /// [`SelfServiceError::SessionMismatch`], [`SelfServiceError::UnauthorizedSigner`] if
    /// `evidence.reporter()` is no longer enrolled for this tenant and device in
    /// `authorized_signers`, [`SelfServiceError::SignatureVerify`] or
    /// [`SelfServiceError::CryptoPolicy`] if re-verification against current signer keys or
    /// cryptographic policy fails, [`SelfServiceError::StaleRevision`] if `evidence` does not
    /// match this request or its consumed dispatch permit generation, or
    /// [`SelfServiceError::PostRestartEvidenceRequired`] if post-restart verification is required
    /// but absent.
    pub fn complete(
        &mut self,
        evidence: &VerifiedCompletionEvidence,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let allowed = match self.state {
            PortalRequestState::Installing => !self.restart_required_effective,
            PortalRequestState::RestartRequired | PortalRequestState::Unknown => true,
            _ => false,
        };
        if !allowed {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Completed.as_str(),
            });
        }
        self.check_monotonic_timestamp(now_secs)?;
        if evidence.tenant_id() != &self.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        if evidence.device_id() != self.device_id || evidence.session_id() != self.session_id {
            return Err(SelfServiceError::SessionMismatch);
        }
        let verified_policy_decision = evidence.revalidate(crypto, authorized_signers)?;
        let expected_binding = self.immutable_binding_digest()?;
        if evidence.request_id() != self.request_id
            || evidence.item_id() != self.item_id
            || evidence.item_revision() != self.item_revision
            || evidence.content_digest() != self.content_digest
            || evidence.request_binding_digest() != expected_binding
            || self.consumed_permit_generation != Some(evidence.permit_generation())
        {
            return Err(SelfServiceError::StaleRevision);
        }
        let mut min_observed_at_secs = self.created_at_secs;
        for transition in &self.transitions {
            if matches!(
                transition.to,
                PortalRequestState::Installing | PortalRequestState::RestartRequired
            ) {
                min_observed_at_secs = min_observed_at_secs.max(transition.timestamp_secs);
            }
        }
        if evidence.observed_at_secs() < min_observed_at_secs
            || evidence.observed_at_secs() > now_secs
        {
            return Err(SelfServiceError::InvalidField {
                field: "completion_evidence.observed_at_secs",
            });
        }
        if self.restart_required_effective && !evidence.post_restart_verified() {
            return Err(SelfServiceError::PostRestartEvidenceRequired);
        }

        self.record_transition(
            PortalRequestState::Completed,
            evidence.reporter().clone(),
            now_secs,
            None,
            Some(TransitionEvidence::VerifiedCompletion(
                evidence.evidence_digest(),
            )),
            Some(verified_policy_decision),
        )?;
        self.denial_code = None;
        self.clear_active_permit();
        Ok(())
    }

    /// Mark an in-flight or uncertain execution as [`PortalRequestState::Failed`].
    ///
    /// Invalidates any active dispatch permit. Authorizes the caller via
    /// [`ExecutionActionAuthority`] (either the device-scoped endpoint reporter or an enrolled
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`]). Any supplied
    /// `reported_failure_digest` is recorded explicitly as
    /// [`TransitionEvidence::AuthorizedFailureReport`] (with `policy_decision: None`) rather than
    /// cryptographically verified completion evidence.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if caller authorization fails, or
    /// [`SelfServiceError::InvalidStateTransition`] if not in `Downloading`, `Installing`,
    /// `RestartRequired`, or `Unknown`.
    pub fn fail(
        &mut self,
        authority: ExecutionActionAuthority<'_>,
        reported_failure_digest: Option<Sha256Digest>,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.resolve_execution_action_actor(authority)?;
        if !matches!(
            self.state,
            PortalRequestState::Downloading
                | PortalRequestState::Installing
                | PortalRequestState::RestartRequired
                | PortalRequestState::Unknown
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Failed.as_str(),
            });
        }
        self.check_monotonic_timestamp(now_secs)?;
        self.record_transition(
            PortalRequestState::Failed,
            actor,
            now_secs,
            Some(SelfServiceDenialCode::ExecutionFailed),
            reported_failure_digest.map(TransitionEvidence::AuthorizedFailureReport),
            None,
        )?;
        self.clear_active_permit();
        self.denial_code = Some(SelfServiceDenialCode::ExecutionFailed);
        Ok(())
    }

    /// Record an uncertain remote execution outcome as [`PortalRequestState::Unknown`] after
    /// connectivity loss or host interruption, requiring explicit reconciliation.
    ///
    /// Invalidates any active dispatch permit so uncertain downloads cannot start installation
    /// without reconciliation. Verifies that `dispatch_authority` is enrolled for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] in `self.tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is unauthorized,
    /// or [`SelfServiceError::InvalidStateTransition`] if not in `Downloading`, `Installing`, or
    /// `RestartRequired`.
    pub fn mark_unknown(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.verify_dispatch_authority(dispatch_authority, authorized_signers)?;
        if !matches!(
            self.state,
            PortalRequestState::Downloading
                | PortalRequestState::Installing
                | PortalRequestState::RestartRequired
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Unknown.as_str(),
            });
        }
        self.check_monotonic_timestamp(now_secs)?;
        self.record_transition(
            PortalRequestState::Unknown,
            actor,
            now_secs,
            None,
            None,
            None,
        )?;
        self.clear_active_permit();
        Ok(())
    }

    /// Cancel a request at a safe boundary before installation begins.
    ///
    /// Cancellation is permitted from `Requested`, `AwaitingApproval`, `Approved`, `Scheduled`,
    /// and `Downloading`, and is refused once `Installing`, `RestartRequired`, `Unknown`, or any
    /// terminal state is reached. Any active execution dispatch permit is revoked immediately.
    /// Authorizes the caller via [`RequestActionAuthority`].
    ///
    /// Expiration takes precedence over cancellation: once `now.secs() >= expires_at_secs`, this
    /// method fails closed with [`SelfServiceError::DeadlinePassed`] so overdue requests
    /// transition via [`PortalRequest::expire`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::TenantMismatch`], [`SelfServiceError::SessionMismatch`], or
    /// [`SelfServiceError::UnauthorizedSigner`] if caller authorization fails,
    /// [`SelfServiceError::DeadlinePassed`] if the request has already reached `expires_at_secs`,
    /// or [`SelfServiceError::InvalidStateTransition`] if cancellation is not safe in the current
    /// state.
    pub fn cancel(
        &mut self,
        authority: RequestActionAuthority<'_>,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.resolve_request_action_actor(authority)?;
        if !matches!(
            self.state,
            PortalRequestState::Requested
                | PortalRequestState::AwaitingApproval
                | PortalRequestState::Approved
                | PortalRequestState::Scheduled
                | PortalRequestState::Downloading
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Canceled.as_str(),
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;
        self.record_transition(
            PortalRequestState::Canceled,
            actor,
            now_secs,
            None,
            None,
            None,
        )?;
        self.clear_active_permit();
        Ok(())
    }

    /// Deny a pre-execution request with a cryptographically verified [`DenialSubmission`] signed
    /// by an independent tenant approver enrolled for
    /// [`SelfServiceSignerPurpose::IndependentTenantApprover`].
    ///
    /// The transition audit-log actor is derived directly from the verified `denier` principal.
    /// Expiration takes precedence over denial: once `now.secs() >= expires_at_secs`, this method
    /// fails closed with [`SelfServiceError::DeadlinePassed`] so overdue requests transition via
    /// [`PortalRequest::expire`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if the submission crosses tenants, uses
    /// [`ApprovalAuthority::ManagementUiClickOnly`], fails cryptographic signature or signer-roster
    /// verification, targets another request/revision/binding digest, carries an out-of-range
    /// timestamp, if the request has already reached `expires_at_secs`
    /// ([`SelfServiceError::DeadlinePassed`]), or if execution has already started or the request
    /// is already terminal.
    pub fn deny(
        &mut self,
        submission: DenialSubmission,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        if submission.tenant_id != self.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        if submission.authority != ApprovalAuthority::IndependentTenantApprover {
            return Err(SelfServiceError::ApprovalNotIndependent);
        }
        let attestation =
            VerifiedDenialAttestation::verify(submission, crypto, authorized_signers)?;
        if !matches!(
            self.state,
            PortalRequestState::Requested
                | PortalRequestState::AwaitingApproval
                | PortalRequestState::Approved
                | PortalRequestState::Scheduled
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Denied.as_str(),
            });
        }
        if attestation.request_id != self.request_id || attestation.item_id != self.item_id {
            return Err(SelfServiceError::InvalidField {
                field: "denial.target_binding",
            });
        }
        let expected_binding = self.immutable_binding_digest()?;
        if attestation.item_revision != self.item_revision
            || attestation.entitlement_revision != self.entitlement_revision
            || attestation.request_binding_digest != expected_binding
        {
            return Err(SelfServiceError::StaleRevision);
        }
        if attestation.denied_at_secs < self.created_at_secs
            || attestation.denied_at_secs > now_secs
        {
            return Err(SelfServiceError::InvalidField {
                field: "denial.denied_at_secs",
            });
        }
        self.check_monotonic_and_unexpired(now_secs)?;
        self.record_transition(
            PortalRequestState::Denied,
            attestation.denier,
            now_secs,
            Some(attestation.denial_code),
            Some(TransitionEvidence::VerifiedAttestation(
                attestation.evidence_digest,
            )),
            Some(attestation.policy_decision),
        )?;
        self.clear_active_permit();
        self.denial_code = Some(attestation.denial_code);
        Ok(())
    }

    /// Expire an overdue pre-execution or `Downloading` request once its deadline elapses
    /// (`now.secs() >= expires_at_secs` for pre-execution states, or
    /// `now.secs() >= min(active_permit_expires_at_secs, expires_at_secs)` while `Downloading`),
    /// revoking any active dispatch permit.
    ///
    /// Preserves the distinction from execution already underway on the endpoint: `Installing`,
    /// `RestartRequired`, `Unknown`, and terminal states fail closed with
    /// [`SelfServiceError::InvalidStateTransition`] and are reconciled through completion,
    /// failure, or abandoned-execution recovery.
    ///
    /// Verifies that `dispatch_authority` is uniquely enrolled for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] in `self.tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is unauthorized,
    /// [`SelfServiceError::InvalidStateTransition`] if not in a pre-execution or `Downloading`
    /// state, or [`SelfServiceError::WindowClosed`] if the effective deadline has not yet elapsed.
    pub fn expire(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        let now_secs = now.secs();
        let actor = self.verify_dispatch_authority(dispatch_authority, authorized_signers)?;
        if !matches!(
            self.state,
            PortalRequestState::Requested
                | PortalRequestState::AwaitingApproval
                | PortalRequestState::Approved
                | PortalRequestState::Scheduled
                | PortalRequestState::Downloading
        ) {
            return Err(SelfServiceError::InvalidStateTransition {
                from: self.state.as_str(),
                to: PortalRequestState::Expired.as_str(),
            });
        }
        self.check_monotonic_timestamp(now_secs)?;
        if now_secs < self.effective_expire_at_secs() {
            return Err(SelfServiceError::WindowClosed);
        }
        self.record_transition(
            PortalRequestState::Expired,
            actor,
            now_secs,
            Some(SelfServiceDenialCode::DeadlinePassed),
            None,
            None,
        )?;
        self.clear_active_permit();
        self.denial_code = Some(SelfServiceDenialCode::DeadlinePassed);
        Ok(())
    }

    const fn clear_active_permit(&mut self) {
        self.active_permit_generation = None;
        self.active_permit_expires_at_secs = None;
        self.active_permit_digest = None;
    }

    fn verify_dispatch_authority(
        &self,
        dispatch_authority: AuthenticatedCaller<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PrincipalId, SelfServiceError> {
        let principal = dispatch_authority.principal();
        let _ = lookup_authorized_signer(
            &self.tenant_id,
            principal,
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            authorized_signers,
        )?;
        Ok(principal.clone())
    }

    fn resolve_request_action_actor(
        &self,
        authority: RequestActionAuthority<'_>,
    ) -> Result<PrincipalId, SelfServiceError> {
        match authority {
            RequestActionAuthority::RequesterSession(session) => {
                self.verify_session_binding(session)?;
                Ok(session.user_id.clone())
            }
            RequestActionAuthority::DispatchAuthority {
                caller,
                authorized_signers,
            } => self.verify_dispatch_authority(caller, authorized_signers),
        }
    }

    fn resolve_execution_action_actor(
        &self,
        authority: ExecutionActionAuthority<'_>,
    ) -> Result<PrincipalId, SelfServiceError> {
        match authority {
            ExecutionActionAuthority::EndpointReporter {
                caller,
                authorized_signers,
            } => {
                let principal = caller.principal();
                let _ = lookup_authorized_device_signer(
                    &self.tenant_id,
                    principal,
                    &self.device_id,
                    authorized_signers,
                )?;
                Ok(principal.clone())
            }
            ExecutionActionAuthority::DispatchAuthority {
                caller,
                authorized_signers,
            } => self.verify_dispatch_authority(caller, authorized_signers),
        }
    }

    fn immutable_binding_fields(&self) -> BTreeMap<String, JsonValue> {
        let mut root = BTreeMap::new();
        let _ = root.insert(
            "request_id".to_owned(),
            JsonValue::String(self.request_id.clone()),
        );
        let _ = root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        let _ = root.insert(
            "user_id".to_owned(),
            JsonValue::String(self.user_id.as_str().to_owned()),
        );
        let _ = root.insert(
            "device_id".to_owned(),
            JsonValue::String(self.device_id.clone()),
        );
        let _ = root.insert(
            "session_id".to_owned(),
            JsonValue::String(self.session_id.clone()),
        );
        let _ = root.insert(
            "item_id".to_owned(),
            JsonValue::String(self.item_id.clone()),
        );
        let _ = root.insert(
            "item_revision".to_owned(),
            JsonValue::String(self.item_revision.to_string()),
        );
        let _ = root.insert(
            "content_digest".to_owned(),
            JsonValue::String(self.content_digest.to_hex()),
        );
        let _ = root.insert(
            "winning_assignment_id".to_owned(),
            JsonValue::String(self.winning_assignment_id.clone()),
        );
        let _ = root.insert(
            "entitlement_revision".to_owned(),
            JsonValue::String(self.entitlement_revision.to_string()),
        );
        let _ = root.insert(
            "context".to_owned(),
            JsonValue::String(self.context.as_str().to_owned()),
        );
        let _ = root.insert(
            "runner_route".to_owned(),
            JsonValue::String(self.runner_route.as_str().to_owned()),
        );
        let approval_policy_str = match self.approval_policy {
            ApprovalPolicy::AutoApproved => "auto".to_owned(),
            ApprovalPolicy::IndependentQuorum { required_approvers } => {
                format!("quorum:{required_approvers}")
            }
        };
        let _ = root.insert(
            "approval_policy".to_owned(),
            JsonValue::String(approval_policy_str),
        );
        let _ = root.insert(
            "schedule_not_before_secs".to_owned(),
            match self.schedule.not_before_secs {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "schedule_not_after_secs".to_owned(),
            match self.schedule.not_after_secs {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "schedule_deadline_secs".to_owned(),
            match self.schedule.deadline_secs {
                Some(ts) => JsonValue::String(ts.to_string()),
                None => JsonValue::Null,
            },
        );
        let _ = root.insert(
            "requires_restart".to_owned(),
            JsonValue::Bool(self.requires_restart),
        );
        let _ = root.insert(
            "recovery_class".to_owned(),
            JsonValue::String(self.recovery_class.as_str().to_owned()),
        );
        let _ = root.insert(
            "created_at_secs".to_owned(),
            JsonValue::String(self.created_at_secs.to_string()),
        );
        let _ = root.insert(
            "expires_at_secs".to_owned(),
            JsonValue::String(self.expires_at_secs.to_string()),
        );
        root
    }

    fn verify_session_binding(&self, session: &SessionContext) -> Result<(), SelfServiceError> {
        session.validate()?;
        if session.tenant_id != self.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        if session.user_id != self.user_id
            || session.device_id != self.device_id
            || session.session_id != self.session_id
        {
            return Err(SelfServiceError::SessionMismatch);
        }
        Ok(())
    }

    fn reverify_entitlement_checkpoint(
        &self,
        session: &SessionContext,
        item: &CatalogItem,
        assignments: &[Assignment],
        now_secs: i64,
    ) -> Result<(), SelfServiceError> {
        let resolved = match evaluate_self_service_entitlement(session, item, assignments, now_secs)
        {
            Ok(resolved) => resolved,
            Err(SelfServiceError::NotEntitled | SelfServiceError::Prohibited { .. }) => {
                return Err(SelfServiceError::EntitlementRevoked);
            }
            Err(err) => return Err(err),
        };
        self.assert_resolved_matches_binding(&resolved)
    }

    fn assert_resolved_matches_binding(
        &self,
        resolved: &ResolvedEntitlement,
    ) -> Result<(), SelfServiceError> {
        if resolved.item_id != self.item_id
            || resolved.item_revision != self.item_revision
            || resolved.content_digest != self.content_digest
            || resolved.winning_assignment_id != self.winning_assignment_id
            || resolved.entitlement_revision != self.entitlement_revision
            || resolved.context != self.context
            || resolved.runner_route != self.runner_route
            || resolved.approval_policy != self.approval_policy
            || resolved.schedule != self.schedule
            || resolved.requires_restart != self.requires_restart
            || resolved.recovery_class != self.recovery_class
        {
            return Err(SelfServiceError::StaleRevision);
        }
        Ok(())
    }

    fn check_monotonic_timestamp(&self, now_secs: i64) -> Result<(), SelfServiceError> {
        if now_secs < self.updated_at_secs {
            return Err(SelfServiceError::InvalidField {
                field: "request.timestamp_secs",
            });
        }
        Ok(())
    }

    fn check_monotonic_and_unexpired(&self, now_secs: i64) -> Result<(), SelfServiceError> {
        self.check_monotonic_timestamp(now_secs)?;
        if now_secs >= self.expires_at_secs {
            return Err(SelfServiceError::DeadlinePassed);
        }
        Ok(())
    }

    fn record_transition(
        &mut self,
        to: PortalRequestState,
        actor: PrincipalId,
        timestamp_secs: i64,
        denial_code: Option<SelfServiceDenialCode>,
        evidence: Option<TransitionEvidence>,
        policy_decision: Option<PolicyDecision>,
    ) -> Result<(), SelfServiceError> {
        let max_allowed = if to.is_terminal() {
            MAX_TRANSITION_HISTORY
        } else {
            MAX_TRANSITION_HISTORY.saturating_sub(1)
        };
        if self.transitions.len() >= max_allowed {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "request.transitions",
                limit: max_allowed,
            });
        }
        let from = self.state;
        let sequence =
            self.transition_seq
                .checked_add(1)
                .ok_or(SelfServiceError::CapacityExceeded {
                    resource: "request.transition_seq",
                    limit: MAX_TRANSITION_HISTORY,
                })?;
        self.transition_seq = sequence;
        self.transitions.push(PortalRequestTransition {
            sequence,
            from,
            to,
            actor,
            timestamp_secs,
            denial_code,
            evidence,
            policy_decision,
        });
        self.state = to;
        self.updated_at_secs = timestamp_secs;
        Ok(())
    }
}

fn compute_pruning_overflow_digest(
    previous_digest: Option<Sha256Digest>,
    sequence: u64,
    actor: &PrincipalId,
    timestamp_secs: i64,
    pruned_approvers: &[PrincipalId],
) -> Result<Sha256Digest, SelfServiceError> {
    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(APPROVAL_PRUNING_OVERFLOW_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "previous_digest".to_owned(),
        match previous_digest {
            Some(digest) => JsonValue::String(digest.to_hex()),
            None => JsonValue::Null,
        },
    );
    let _ = root.insert(
        "sequence".to_owned(),
        JsonValue::String(sequence.to_string()),
    );
    let _ = root.insert(
        "actor".to_owned(),
        JsonValue::String(actor.as_str().to_owned()),
    );
    let _ = root.insert(
        "timestamp_secs".to_owned(),
        JsonValue::String(timestamp_secs.to_string()),
    );
    let pruned_ids = pruned_approvers
        .iter()
        .map(|id| JsonValue::String(id.as_str().to_owned()))
        .collect();
    let _ = root.insert("pruned_approvers".to_owned(), JsonValue::Array(pruned_ids));
    let encoded = JsonValue::Object(root).to_canonical_string()?;
    Ok(try_sha256(encoded.as_bytes())?)
}

fn policy_decision_json(decision: Option<PolicyDecision>) -> JsonValue {
    let Some(decision) = decision else {
        return JsonValue::Null;
    };
    let mut obj = BTreeMap::new();
    let _ = obj.insert(
        "profile".to_owned(),
        JsonValue::String(decision.profile.as_str().to_owned()),
    );
    let _ = obj.insert(
        "suite".to_owned(),
        JsonValue::String(decision.suite.as_str().to_owned()),
    );
    let _ = obj.insert(
        "assurance_label".to_owned(),
        JsonValue::String(decision.assurance_label.as_str().to_owned()),
    );
    let _ = obj.insert(
        "crypto_reduced_family_diversity".to_owned(),
        JsonValue::Bool(decision.crypto_reduced_family_diversity),
    );
    let _ = obj.insert(
        "warning".to_owned(),
        match decision.warning() {
            Some(warning) => JsonValue::String(warning.to_owned()),
            None => JsonValue::Null,
        },
    );
    JsonValue::Object(obj)
}

fn effective_expiry(ttl_expiry: i64, schedule: ScheduleWindow) -> i64 {
    let mut expiry = ttl_expiry;
    if let Some(not_after) = schedule.not_after_secs {
        expiry = expiry.min(not_after);
    }
    if let Some(deadline) = schedule.deadline_secs {
        expiry = expiry.min(deadline);
    }
    expiry
}

#[cfg(test)]
impl PortalRequest {
    pub(crate) fn test_set_updated_at_secs(&mut self, value: i64) {
        self.updated_at_secs = value;
    }

    pub(crate) fn test_pop_transition(&mut self) {
        let _ = self.transitions.pop();
    }

    pub(crate) fn test_set_restart_unknown_cycles(&mut self, value: usize) {
        self.restart_unknown_cycles = value;
    }

    pub(crate) fn test_set_permit_generation(&mut self, value: u64) {
        self.permit_generation = value;
    }

    pub(crate) fn test_set_active_permit_generation(&mut self, value: Option<u64>) {
        self.active_permit_generation = value;
    }

    pub(crate) fn test_set_consumed_permit_generation(&mut self, value: Option<u64>) {
        self.consumed_permit_generation = value;
    }

    pub(crate) fn test_set_approval_pruning_seq(&mut self, value: u64) {
        self.approval_pruning_seq = value;
    }

    pub(crate) fn test_set_approval_pruning_overflow_count(&mut self, value: u64) {
        self.approval_pruning_overflow_count = value;
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::boxed::Box;
    use alloc::vec;
    use std::collections::BTreeSet;

    use munio_contracts::ids::{PrincipalId, TenantId};
    use munio_crypto::digest::try_sha256;
    use munio_crypto::registry::{CryptoProfile, SignatureSuite};
    use munio_crypto::roles::SignatureVerifier;

    use super::*;
    use crate::model::{AssignmentIntent, HostClass, TargetKind};

    struct UnitClock(i64);

    impl crate::crypto::TrustedTimeSource for UnitClock {
        fn now_secs(&self) -> Result<i64, SelfServiceError> {
            Ok(self.0)
        }
    }

    fn unit_now(secs: i64) -> Result<TrustedNow, SelfServiceError> {
        TrustedNow::sample(&UnitClock(secs))
    }

    struct UnusedVerifier;

    impl SignatureVerifier for UnusedVerifier {
        fn verify_component(
            &self,
            _algorithm: &str,
            _public_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
            _signature: &[u8],
        ) -> bool {
            false
        }
    }

    fn unit_crypto_context<'a>(
        verifier: &'a dyn SignatureVerifier,
    ) -> SelfServiceCryptoContext<'a> {
        SelfServiceCryptoContext {
            profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            profile_epoch: 1,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            verifier,
        }
    }

    #[test]
    fn verify_active_permit_checks_every_bound_field_independently()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = TenantId::parse("01960000-0000-7000-8000-000000000001")?;
        let user_id = PrincipalId::parse("alice")?;
        let session = SessionContext {
            tenant_id: tenant_id.clone(),
            user_id: user_id.clone(),
            device_id: "dev-1".to_owned(),
            session_id: "sess-1".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };
        let mut supported_contexts = BTreeSet::new();
        let _ = supported_contexts.insert(ExecutionContext::User);
        let _ = supported_contexts.insert(ExecutionContext::System);
        let mut supported_host_classes = BTreeSet::new();
        let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
        let item = CatalogItem {
            tenant_id: tenant_id.clone(),
            item_id: "app-iso".to_owned(),
            revision: 3,
            title: "Isolation App".to_owned(),
            content_digest: try_sha256(b"app-iso")?,
            supported_contexts,
            supported_host_classes,
            requires_restart: false,
            requires_directory_auth: false,
            recovery_class: RecoveryClass::TestedReversal,
            active: true,
        };
        let asgn = Assignment {
            assignment_id: "asgn-iso".to_owned(),
            tenant_id,
            item_id: "app-iso".to_owned(),
            target: TargetKind::User(user_id),
            intent: AssignmentIntent::Available,
            context: ExecutionContext::System,
            approval_policy: ApprovalPolicy::AutoApproved,
            schedule: ScheduleWindow::default(),
            precedence: 100,
            entitlement_revision: 4,
            active: true,
        };

        let verifier = UnusedVerifier;
        let crypto = unit_crypto_context(&verifier);
        let dispatch_id = PrincipalId::parse("svc-portal")?;
        let dispatch_keys = [munio_crypto::verify::TrustedComponentKey {
            algorithm: "ed25519".to_owned(),
            key_id: "k-disp".to_owned(),
            public_key: vec![0xBB; 32],
        }];
        let signers = [AuthorizedSelfServiceSigner {
            tenant_id: &asgn.tenant_id,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_keys,
        }];

        let mut req = PortalRequest::submit(
            "req-iso-1".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            unit_now(2_000)?,
            3_600,
        )?;
        struct UnitTransportAuth;
        impl crate::crypto::TransportAuthenticator for UnitTransportAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let dispatch_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &dispatch_id)?;
        let _ = req.route_approval(dispatch_caller, unit_now(2_001)?, &signers)?;
        let permit = req.begin_download(
            dispatch_caller,
            &session,
            &item,
            std::slice::from_ref(&asgn),
            unit_now(2_010)?,
            300,
            &crypto,
            &signers,
        )?;
        assert_eq!(permit.authority(), &dispatch_id);
        assert_eq!(req.active_permit_expires_at_secs(), Some(2_310));
        assert_eq!(req.effective_expire_at_secs(), 2_310);

        // Exact issued_at_secs boundary succeeds (kills `<` -> `<=`); strictly earlier fails.
        req.verify_active_permit(&permit, unit_now(2_010)?)?;
        assert_eq!(
            req.verify_active_permit(&permit, unit_now(2_008)?),
            Err(SelfServiceError::WindowClosed)
        );

        // Session-binding fields checked independently (`||` vs `&&`).
        let mut bad_user = permit.clone();
        bad_user.user_id = PrincipalId::parse("bob")?;
        assert_eq!(
            req.verify_active_permit(&bad_user, unit_now(2_020)?),
            Err(SelfServiceError::SessionMismatch)
        );
        let mut bad_dev = permit.clone();
        bad_dev.device_id = "dev-2".to_owned();
        assert_eq!(
            req.verify_active_permit(&bad_dev, unit_now(2_020)?),
            Err(SelfServiceError::SessionMismatch)
        );
        let mut bad_sess = permit.clone();
        bad_sess.session_id = "sess-2".to_owned();
        assert_eq!(
            req.verify_active_permit(&bad_sess, unit_now(2_020)?),
            Err(SelfServiceError::SessionMismatch)
        );

        // Request/item/content/execution-binding fields checked independently (`||` vs `&&`).
        let mut bad_item_id = permit.clone();
        bad_item_id.item_id = "app-other".to_owned();
        assert_eq!(
            req.verify_active_permit(&bad_item_id, unit_now(2_020)?),
            Err(SelfServiceError::StaleRevision)
        );
        let mut bad_item_rev = permit.clone();
        bad_item_rev.item_revision = 99;
        assert_eq!(
            req.verify_active_permit(&bad_item_rev, unit_now(2_020)?),
            Err(SelfServiceError::StaleRevision)
        );
        let mut bad_digest = permit.clone();
        bad_digest.content_digest = try_sha256(b"other-bin")?;
        assert_eq!(
            req.verify_active_permit(&bad_digest, unit_now(2_020)?),
            Err(SelfServiceError::StaleRevision)
        );
        let mut bad_ctx = permit.clone();
        bad_ctx.context = ExecutionContext::User;
        assert_eq!(
            req.verify_active_permit(&bad_ctx, unit_now(2_020)?),
            Err(SelfServiceError::StaleRevision)
        );
        let mut bad_route = permit.clone();
        bad_route.runner_route = ExecutionRunnerRoute::UserContextRunner;
        assert_eq!(
            req.verify_active_permit(&bad_route, unit_now(2_020)?),
            Err(SelfServiceError::StaleRevision)
        );
        let mut bad_erev = permit.clone();
        bad_erev.entitlement_revision = 99;
        assert_eq!(
            req.verify_active_permit(&bad_erev, unit_now(2_020)?),
            Err(SelfServiceError::StaleRevision)
        );

        // Active-permit state/generation/expiry/authority fields checked independently.
        let mut bad_gen = permit.clone();
        bad_gen.permit_generation = 2;
        assert_eq!(
            req.verify_active_permit(&bad_gen, unit_now(2_020)?),
            Err(SelfServiceError::PermitRevoked)
        );
        let mut bad_exp = permit.clone();
        bad_exp.expires_at_secs += 1;
        assert_eq!(
            req.verify_active_permit(&bad_exp, unit_now(2_020)?),
            Err(SelfServiceError::PermitRevoked)
        );
        let mut bad_authority = permit;
        bad_authority.authority = PrincipalId::parse("svc-rogue")?;
        assert_eq!(
            req.verify_active_permit(&bad_authority, unit_now(2_020)?),
            Err(SelfServiceError::InvalidField {
                field: "dispatch_permit.permit_digest",
            })
        );

        // assert_resolved_matches_binding checks every bound entitlement field independently
        // including runner_route, schedule, requires_restart, and recovery_class.
        let base_resolved =
            evaluate_self_service_entitlement(&session, &item, std::slice::from_ref(&asgn), 2_010)?;
        req.assert_resolved_matches_binding(&base_resolved)?;

        let mut drift_item = base_resolved.clone();
        drift_item.item_id = "app-other".to_owned();
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_item),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_item_rev = base_resolved.clone();
        drift_item_rev.item_revision = 99;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_item_rev),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_digest = base_resolved.clone();
        drift_digest.content_digest = try_sha256(b"other-content")?;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_digest),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_asgn = base_resolved.clone();
        drift_asgn.winning_assignment_id = "asgn-other".to_owned();
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_asgn),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_erev = base_resolved.clone();
        drift_erev.entitlement_revision = 99;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_erev),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_ctx = base_resolved.clone();
        drift_ctx.context = ExecutionContext::User;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_ctx),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_route = base_resolved.clone();
        drift_route.runner_route = ExecutionRunnerRoute::UserContextRunner;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_route),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_policy = base_resolved.clone();
        drift_policy.approval_policy = ApprovalPolicy::IndependentQuorum {
            required_approvers: 1,
        };
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_policy),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_schedule = base_resolved.clone();
        drift_schedule.schedule.not_after_secs = Some(9_999);
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_schedule),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_restart = base_resolved.clone();
        drift_restart.requires_restart = true;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_restart),
            Err(SelfServiceError::StaleRevision)
        );
        let mut drift_recovery = base_resolved;
        drift_recovery.recovery_class = RecoveryClass::Irreversible;
        assert_eq!(
            req.assert_resolved_matches_binding(&drift_recovery),
            Err(SelfServiceError::StaleRevision)
        );

        Ok(())
    }

    #[test]
    fn non_terminal_transitions_reserve_final_slot_exclusively_for_terminal_closure()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("01960000-0000-7000-8000-000000000001")?;
        let user = PrincipalId::parse("alice")?;
        let dispatch_id = PrincipalId::parse("svc-dispatch")?;
        let digest = try_sha256(b"app-bin")?;

        let session = SessionContext {
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            device_id: "dev-1".to_owned(),
            session_id: "sess-1".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };
        let mut supported_contexts = BTreeSet::new();
        let _ = supported_contexts.insert(ExecutionContext::System);
        let mut supported_host_classes = BTreeSet::new();
        let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
        let item = CatalogItem {
            tenant_id: tenant.clone(),
            item_id: "app-1".to_owned(),
            revision: 1,
            title: "App".to_owned(),
            content_digest: digest,
            supported_contexts,
            supported_host_classes,
            requires_restart: false,
            requires_directory_auth: false,
            recovery_class: RecoveryClass::TestedReversal,
            active: true,
        };
        let asgn = Assignment {
            assignment_id: "asgn-1".to_owned(),
            tenant_id: tenant.clone(),
            item_id: "app-1".to_owned(),
            target: TargetKind::Device("dev-1".to_owned()),
            intent: AssignmentIntent::Available,
            context: ExecutionContext::System,
            approval_policy: ApprovalPolicy::AutoApproved,
            schedule: ScheduleWindow::default(),
            precedence: 10,
            entitlement_revision: 1,
            active: true,
        };
        let dispatch_key = [munio_crypto::verify::TrustedComponentKey {
            algorithm: "ed25519".to_owned(),
            key_id: "dispatch-unit-key".to_owned(),
            public_key: vec![0x42; 32],
        }];
        let signers = [AuthorizedSelfServiceSigner {
            tenant_id: &tenant,
            principal_id: &dispatch_id,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &dispatch_key,
        }];

        let mut req = PortalRequest::submit(
            "req-cap-reserve".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            unit_now(2_000)?,
            10_000,
        )?;
        struct UnitTransportAuth;
        impl crate::crypto::TransportAuthenticator for UnitTransportAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let dispatch_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &dispatch_id)?;
        let _ = req.route_approval(dispatch_caller, unit_now(2_001)?, &signers)?;

        let non_terminal_cap = MAX_TRANSITION_HISTORY - 1;
        while req.transitions.len() < non_terminal_cap {
            let ts = 2_002 + i64::try_from(req.transitions.len())?;
            req.record_transition(
                PortalRequestState::Approved,
                dispatch_id.clone(),
                ts,
                None,
                None,
                None,
            )?;
        }
        assert_eq!(req.transitions.len(), non_terminal_cap);

        // One more non-terminal transition MUST fail closed with the reserved limit.
        assert_eq!(
            req.schedule(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                5_000,
                unit_now(2_100)?,
            ),
            Err(SelfServiceError::CapacityExceeded {
                resource: "request.transitions",
                limit: non_terminal_cap,
            })
        );
        assert_eq!(req.transitions.len(), non_terminal_cap);

        // Terminal transitions MUST still succeed by using the reserved final slot.
        let mut req_cancel = req.clone();
        req_cancel.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: dispatch_caller,
                authorized_signers: &signers,
            },
            unit_now(2_101)?,
        )?;
        assert_eq!(req_cancel.state(), PortalRequestState::Canceled);
        assert_eq!(req_cancel.transitions().len(), MAX_TRANSITION_HISTORY);

        let mut req_expire = req;
        req_expire.expire(dispatch_caller, unit_now(12_000)?, &signers)?;
        assert_eq!(req_expire.state(), PortalRequestState::Expired);
        assert_eq!(req_expire.transitions().len(), MAX_TRANSITION_HISTORY);

        Ok(())
    }

    #[test]
    fn consumed_approval_digests_capacity_bound_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        struct AlwaysPassVerifier;
        impl munio_crypto::roles::SignatureVerifier for AlwaysPassVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _message: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                true
            }
        }

        let tenant = TenantId::parse("01960000-0000-7000-8000-000000000002")?;
        let user = PrincipalId::parse("alice")?;
        let dispatch_id = PrincipalId::parse("svc-dispatch")?;
        let approver_id = PrincipalId::parse("bob-approver")?;
        let digest = try_sha256(b"app-bin-cap")?;

        let session = SessionContext {
            tenant_id: tenant.clone(),
            user_id: user,
            device_id: "dev-cap".to_owned(),
            session_id: "sess-cap".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };
        let mut supported_contexts = BTreeSet::new();
        let _ = supported_contexts.insert(ExecutionContext::System);
        let mut supported_host_classes = BTreeSet::new();
        let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
        let item = CatalogItem {
            tenant_id: tenant.clone(),
            item_id: "app-cap".to_owned(),
            revision: 1,
            title: "App Cap".to_owned(),
            content_digest: digest,
            supported_contexts,
            supported_host_classes,
            requires_restart: false,
            requires_directory_auth: false,
            recovery_class: RecoveryClass::TestedReversal,
            active: true,
        };
        let asgn = Assignment {
            assignment_id: "asgn-cap".to_owned(),
            tenant_id: tenant.clone(),
            item_id: "app-cap".to_owned(),
            target: TargetKind::Device("dev-cap".to_owned()),
            intent: AssignmentIntent::Available,
            context: ExecutionContext::System,
            approval_policy: ApprovalPolicy::IndependentQuorum {
                required_approvers: 1,
            },
            schedule: ScheduleWindow::default(),
            precedence: 10,
            entitlement_revision: 1,
            active: true,
        };
        let suite = munio_crypto::registry::SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let dispatch_keys: Vec<munio_crypto::verify::TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, alg)| munio_crypto::verify::TrustedComponentKey {
                algorithm: (*alg).to_owned(),
                key_id: format!("dispatch-{alg}-k{idx}"),
                public_key: vec![0x42u8.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
            })
            .collect();
        let approver_keys: Vec<munio_crypto::verify::TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, alg)| munio_crypto::verify::TrustedComponentKey {
                algorithm: (*alg).to_owned(),
                key_id: format!("bob-{alg}-k{idx}"),
                public_key: vec![0x11u8.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
            })
            .collect();
        let signers = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant,
                principal_id: &dispatch_id,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &dispatch_keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant,
                principal_id: &approver_id,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &approver_keys,
            },
        ];

        let mut req = PortalRequest::submit(
            "req-consumed-cap".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            unit_now(2_000)?,
            10_000,
        )?;
        struct UnitAuth;
        impl crate::crypto::TransportAuthenticator for UnitAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let dispatch_caller = AuthenticatedCaller::authenticate(&UnitAuth, &dispatch_id)?;
        let _ = req.route_approval(dispatch_caller, unit_now(2_001)?, &signers)?;

        let before_digest = req.canonical_digest()?;
        for idx in 0..MAX_CONSUMED_APPROVAL_DIGESTS {
            let d = try_sha256(format!("consumed-approval-{idx}").as_bytes())?;
            let _ = req.consumed_approval_digests.insert(d);
        }
        let filled_digest = req.canonical_digest()?;
        assert_ne!(before_digest, filled_digest);

        let binding = req.immutable_binding_digest()?;
        let fresh_evidence = try_sha256(b"fresh-approval-overflow")?;
        let payload = encode_approval_attestation_payload(
            &tenant,
            "req-consumed-cap",
            "app-cap",
            1,
            1,
            binding,
            &approver_id,
            ApprovalAuthority::IndependentTenantApprover,
            2_005,
            fresh_evidence,
        )?;
        let components = approver_keys
            .iter()
            .map(|key| munio_crypto::verify::ComponentSignature {
                algorithm: key.algorithm.clone(),
                key_id: key.key_id.clone(),
                signature: vec![0xaa; 32],
            })
            .collect();
        let envelope = munio_crypto::verify::CoSignatureEnvelope {
            domain: SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
            suite,
            subject_sha256: munio_crypto::digest::try_sha256(&payload)?,
            subject_sha512: munio_crypto::digest::try_sha512(&payload)?,
            canonical_subject: payload,
            components,
        };
        let verifier = AlwaysPassVerifier;
        let crypto = SelfServiceCryptoContext {
            profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
            expected_suite: suite,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            verifier: &verifier,
        };
        let submission = ApprovalSubmission {
            tenant_id: tenant.clone(),
            request_id: "req-consumed-cap".to_owned(),
            item_id: "app-cap".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: binding,
            approver: approver_id.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 2_005,
            evidence_digest: fresh_evidence,
            signature_envelope: envelope,
        };
        assert_eq!(
            req.record_approval(
                submission,
                &session,
                &item,
                std::slice::from_ref(&asgn),
                unit_now(2_010)?,
                &crypto,
                &signers,
            ),
            Err(SelfServiceError::CapacityExceeded {
                resource: "request.consumed_approval_digests",
                limit: MAX_CONSUMED_APPROVAL_DIGESTS,
            })
        );
        assert_eq!(req.state(), PortalRequestState::AwaitingApproval);
        assert_eq!(
            req.consumed_approval_digests.len(),
            MAX_CONSUMED_APPROVAL_DIGESTS
        );
        assert_eq!(req.canonical_digest()?, filled_digest);
        Ok(())
    }

    #[test]
    fn is_fresh_submission_rejects_every_non_initial_field_mutation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("01960000-0000-7000-8000-000000000003")?;
        let user = PrincipalId::parse("alice")?;
        let approver = PrincipalId::parse("bob-approver")?;
        let digest = try_sha256(b"app-bin-fresh")?;

        let session = SessionContext {
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            device_id: "dev-fresh".to_owned(),
            session_id: "sess-fresh".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };
        let mut supported_contexts = BTreeSet::new();
        let _ = supported_contexts.insert(ExecutionContext::User);
        let mut supported_host_classes = BTreeSet::new();
        let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
        let item = CatalogItem {
            tenant_id: tenant.clone(),
            item_id: "app-fresh".to_owned(),
            revision: 1,
            title: "Fresh App".to_owned(),
            content_digest: digest,
            supported_contexts,
            supported_host_classes,
            requires_restart: false,
            requires_directory_auth: false,
            recovery_class: RecoveryClass::TestedReversal,
            active: true,
        };
        let asgn = Assignment {
            assignment_id: "asgn-fresh".to_owned(),
            tenant_id: tenant.clone(),
            item_id: "app-fresh".to_owned(),
            target: TargetKind::User(user.clone()),
            intent: AssignmentIntent::Available,
            context: ExecutionContext::User,
            approval_policy: ApprovalPolicy::AutoApproved,
            schedule: ScheduleWindow::default(),
            precedence: 10,
            entitlement_revision: 1,
            active: true,
        };

        let base = PortalRequest::submit(
            "req-fresh".to_owned(),
            &session,
            &item,
            std::slice::from_ref(&asgn),
            unit_now(1_000)?,
            600,
        )?;
        assert!(base.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.state = PortalRequestState::Approved;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.denial_code = Some(SelfServiceDenialCode::ProhibitedByPolicy);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.scheduled_for_secs = Some(1_100);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.approvals.push(VerifiedApprovalAttestation {
            tenant_id: tenant,
            request_id: "req-fresh".to_owned(),
            item_id: "app-fresh".to_owned(),
            item_revision: 1,
            entitlement_revision: 1,
            request_binding_digest: base.immutable_binding_digest()?,
            approver: approver.clone(),
            authority: ApprovalAuthority::IndependentTenantApprover,
            approved_at_secs: 1_000,
            evidence_digest: digest,
            signature_envelope: munio_crypto::verify::CoSignatureEnvelope {
                domain: SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                suite: munio_crypto::registry::SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                subject_sha256: digest,
                subject_sha512: munio_crypto::digest::try_sha512(b"fresh")?,
                canonical_subject: Vec::new(),
                components: Vec::new(),
            },
            policy_decision: PolicyDecision {
                profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
                suite: munio_crypto::registry::SuiteId::Mns3Ed25519MlDsa65Slh192s,
                assurance_label: munio_crypto::registry::AssuranceLabel::FullDiversity,
                crypto_reduced_family_diversity: false,
            },
        });
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        let _ = mutated.consumed_approval_digests.insert(digest);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.approval_pruning_events.push(ApprovalPruningEvent {
            sequence: 1,
            actor: user.clone(),
            timestamp_secs: 1_000,
            pruned_approvers: vec![approver],
        });
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.approval_pruning_seq = 1;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.approval_pruning_overflow_count = 1;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.approval_pruning_overflow_latest_secs = Some(1_000);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.approval_pruning_overflow_digest = Some(digest);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.transitions.push(PortalRequestTransition {
            sequence: 1,
            from: PortalRequestState::Requested,
            to: PortalRequestState::Approved,
            actor: user,
            timestamp_secs: 1_000,
            evidence: None,
            denial_code: None,
            policy_decision: None,
        });
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.transition_seq = 1;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.restart_unknown_cycles = 1;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.permit_generation = 1;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.active_permit_generation = Some(1);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.active_permit_expires_at_secs = Some(1_100);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.active_permit_digest = Some(digest);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.consumed_permit_generation = Some(1);
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base.clone();
        mutated.restart_required_effective = !mutated.requires_restart;
        assert!(!mutated.is_fresh_submission());

        let mut mutated = base;
        mutated.updated_at_secs = mutated.created_at_secs + 1;
        assert!(!mutated.is_fresh_submission());

        Ok(())
    }

    #[test]
    fn policy_decision_json_encodes_none_full_and_reduced_diversity_warning()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(policy_decision_json(None), JsonValue::Null);

        let full = PolicyDecision {
            profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
            suite: munio_crypto::registry::SuiteId::Mns3Ed25519MlDsa65Slh192s,
            assurance_label: munio_crypto::registry::AssuranceLabel::FullDiversity,
            crypto_reduced_family_diversity: false,
        };
        let full_json = policy_decision_json(Some(full)).to_canonical_string()?;
        assert_eq!(
            full_json,
            r#"{"assurance_label":"full-diversity","crypto_reduced_family_diversity":false,"profile":"hybrid-defense-in-depth","suite":"mns3-ed25519-mldsa65-slh192s-01","warning":null}"#
        );

        let reduced = PolicyDecision {
            profile: munio_crypto::registry::CryptoProfile::HybridDefenseInDepth,
            suite: munio_crypto::registry::SuiteId::Mns2Ed25519MlDsa65,
            assurance_label: munio_crypto::registry::AssuranceLabel::ReducedDiversity,
            crypto_reduced_family_diversity: true,
        };
        let reduced_json = policy_decision_json(Some(reduced)).to_canonical_string()?;
        assert_eq!(
            reduced_json,
            r#"{"assurance_label":"reduced-diversity","crypto_reduced_family_diversity":true,"profile":"hybrid-defense-in-depth","suite":"mns2-ed25519-mldsa65-01","warning":"reduced-family-diversity"}"#
        );
        Ok(())
    }
}

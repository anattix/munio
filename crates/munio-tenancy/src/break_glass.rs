//! Time-bounded, fully audited, human-only break-glass emergency access lifecycle.
//!
//! Break-glass sessions:
//! - May only be initiated by a verified human principal with phishing-resistant MFA or hardware
//!   attestation AND explicit active tenant-scoped break-glass initiation entitlement (either an
//!   active direct binding in the target tenant with [`crate::identity::BreakGlassPermissions::can_initiate`]
//!   or a verified cross-tenant MSP delegation scoped to [`BREAK_GLASS_INITIATE_ACTION`] paired with
//!   an active MSP tenant and active initiator binding).
//! - Always enforce a bounded TTL (`<= 4 hours`), mandatory audit emission, security alerting, and
//!   session recording.
//! - Never waive device or host safety exclusions (for example hospital life-safety exclusions).
//! - Preserve terminal session history (`Expired`, `Revoked`, `EndedByEarlyReview`) across post-hoc
//!   review transitions.
//! - Require mandatory post-hoc M-of-N distinct-principal review (`>= 2` by policy) performed solely
//!   by verified, strongly authenticated, tenant-authorized human reviewers where the requester
//!   cannot count toward their own approval quorum.

use core::fmt;
use std::collections::BTreeSet;

use munio_contracts::ids::{PrincipalId, is_canonical_identifier};
use munio_contracts::tenancy::TenantId;
use munio_kernel::KernelError;
use munio_kernel::quorum::{QuorumDecision, evaluate_quorum};

use crate::error::TenancyError;
use crate::hierarchy::{OrgHierarchy, OrgUnitId};
use crate::identity::{
    ActionScope, DelegationContext, IssuerId, PrincipalBinding, PrincipalKind, SubjectId,
    VerifiedIdentity,
};
use crate::tenant::{Tenant, validate_display_text};

/// Maximum allowed duration for a break-glass emergency session (4 hours).
pub const MAX_BREAK_GLASS_TTL_SECS: u64 = 14_400;

/// Maximum character length for a break-glass justification reason.
pub const MAX_BREAK_GLASS_REASON_LEN: usize = 256;

/// Default and minimum distinct-principal quorum required for post-hoc break-glass review.
pub const DEFAULT_POST_HOC_REVIEW_QUORUM: usize = 2;

/// Canonical action scope required for delegated MSP break-glass initiation.
pub const BREAK_GLASS_INITIATE_ACTION: &str = "tenancy.break_glass.initiate";

/// Canonical break-glass session identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BreakGlassSessionId(String);

impl BreakGlassSessionId {
    /// Parse a canonical break-glass session identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` is not a canonical lowercase ASCII
    /// identifier.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        if !is_canonical_identifier(raw) {
            return Err(TenancyError::InvalidIdentifier {
                field: "break_glass_session_id",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BreakGlassSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state of a break-glass emergency access session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassStatus {
    /// Session is active within its bounded TTL window.
    Active,
    /// Session expired after reaching its TTL deadline.
    Expired,
    /// Session was explicitly revoked while active.
    Revoked,
    /// Post-hoc review quorum approved the emergency access.
    ReviewedApproved,
    /// Post-hoc review quorum flagged the emergency access for incident response.
    ReviewedFlagged,
}

impl BreakGlassStatus {
    /// Return `true` iff post-hoc review has already completed.
    #[must_use]
    pub const fn is_reviewed(self) -> bool {
        matches!(self, Self::ReviewedApproved | Self::ReviewedFlagged)
    }

    /// Return `true` iff the session's active access window has already terminated prior to review.
    #[must_use]
    pub const fn is_terminated(self) -> bool {
        matches!(self, Self::Expired | Self::Revoked)
    }
}

/// Preserved reason explaining how a break-glass session's active access window ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassTermination {
    /// Session ended naturally upon reaching its TTL deadline.
    Expired,
    /// Session was explicitly revoked before expiration.
    Revoked,
    /// Active session was closed early when post-hoc review completed before TTL expiration.
    EndedByEarlyReview,
}

/// Outcome recorded by the post-hoc break-glass review quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassReviewOutcome {
    /// Emergency access was justified and approved post-hoc.
    Approved,
    /// Emergency access was flagged for security incident investigation.
    FlaggedForIncident,
}

/// Trusted policy governing post-hoc break-glass review quorum requirements.
///
/// Enforces a minimum distinct-principal quorum of [`DEFAULT_POST_HOC_REVIEW_QUORUM`] (`2`) so
/// single-reviewer or zero-reviewer policies cannot be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreakGlassReviewPolicy {
    required_quorum: usize,
}

impl BreakGlassReviewPolicy {
    /// Construct a validated post-hoc break-glass review policy.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] (`field: "review_quorum"`) if
    /// `required_quorum < DEFAULT_POST_HOC_REVIEW_QUORUM`.
    pub const fn new(required_quorum: usize) -> Result<Self, TenancyError> {
        if required_quorum < DEFAULT_POST_HOC_REVIEW_QUORUM {
            return Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            });
        }
        Ok(Self { required_quorum })
    }

    /// Return the default review policy requiring [`DEFAULT_POST_HOC_REVIEW_QUORUM`] distinct
    /// tenant-authorized human reviewers.
    #[must_use]
    pub const fn default_policy() -> Self {
        Self {
            required_quorum: DEFAULT_POST_HOC_REVIEW_QUORUM,
        }
    }

    /// Return the required distinct-principal quorum count.
    #[must_use]
    pub const fn required_quorum(self) -> usize {
        self.required_quorum
    }
}

/// Verified tenant-specific entitlement required to initiate a break-glass emergency session.
#[derive(Debug, Clone, Copy)]
pub enum BreakGlassEntitlement<'a> {
    /// Active direct human binding in the target tenant with `can_initiate` break-glass permission.
    DirectBinding(&'a PrincipalBinding),
    /// Verified cross-tenant MSP delegation scoped to [`BREAK_GLASS_INITIATE_ACTION`] paired with
    /// an active grantee (MSP) tenant and active initiator binding.
    Delegated {
        /// Complete verified MSP delegation context.
        context: DelegationContext<'a>,
        /// Requested action scope (must equal [`BREAK_GLASS_INITIATE_ACTION`]).
        action: &'a ActionScope,
        /// Optional target organisational unit within the customer tenant.
        target_org_unit: Option<&'a OrgUnitId>,
        /// Optional customer tenant organisational hierarchy for ancestor matching.
        hierarchy: Option<&'a OrgHierarchy>,
    },
}

/// Authenticated and tenant-bound human reviewer participating in post-hoc break-glass review.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedReviewer<'a> {
    /// Cryptographically verified reviewer identity.
    pub identity: &'a VerifiedIdentity,
    /// Active direct binding in the target tenant granting `can_review` break-glass permission.
    pub binding: &'a PrincipalBinding,
}

/// Non-disableable telemetry and safety controls bound to every break-glass session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreakGlassMandatoryControls {
    /// Mandatory immutable audit stream emission is active.
    pub audit_stream_emitted: bool,
    /// Mandatory out-of-band security alert dispatch is active.
    pub security_alert_dispatched: bool,
    /// Mandatory session recording is enabled.
    pub session_recording_enabled: bool,
    /// Device and host safety exclusions are never waived by break-glass access.
    pub waives_device_safety_exclusions: bool,
}

impl BreakGlassMandatoryControls {
    /// The sole valid control posture enforced on every break-glass session.
    pub const ENFORCED: Self = Self {
        audit_stream_emitted: true,
        security_alert_dispatched: true,
        session_recording_enabled: true,
        waives_device_safety_exclusions: false,
    };
}

/// Audited, time-bounded break-glass emergency session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassSession {
    id: BreakGlassSessionId,
    tenant_id: TenantId,
    requester_id: PrincipalId,
    requester_issuer: IssuerId,
    requester_subject: SubjectId,
    reason: String,
    started_at_unix_secs: i64,
    expires_at_unix_secs: i64,
    status: BreakGlassStatus,
    termination: Option<BreakGlassTermination>,
    terminated_at_unix_secs: Option<i64>,
    controls: BreakGlassMandatoryControls,
    reviewers: Vec<PrincipalId>,
}

fn verify_human_strong_auth(identity: &VerifiedIdentity) -> Result<(), TenancyError> {
    match identity.kind() {
        PrincipalKind::AiAssistant => return Err(TenancyError::AiPrincipalForbidden),
        PrincipalKind::Service | PrincipalKind::Device => {
            return Err(TenancyError::HumanPrincipalRequired);
        }
        PrincipalKind::Human => {}
    }
    if !identity.assurance().is_strong_human_auth() {
        return Err(TenancyError::StrongAuthRequired);
    }
    Ok(())
}

fn verify_initiation_entitlement(
    tenant: &Tenant,
    identity: &VerifiedIdentity,
    entitlement: BreakGlassEntitlement<'_>,
    now_unix_secs: i64,
) -> Result<(), TenancyError> {
    match entitlement {
        BreakGlassEntitlement::DirectBinding(binding) => {
            if binding.tenant_id() != tenant.id()
                || !binding.matches_identity(identity)
                || !binding.break_glass_permissions().can_initiate()
            {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            Ok(())
        }
        BreakGlassEntitlement::Delegated {
            context,
            action,
            target_org_unit,
            hierarchy,
        } => {
            if action.as_str() != BREAK_GLASS_INITIATE_ACTION {
                return Err(TenancyError::DelegationScopeMismatch);
            }
            if context.grantee_tenant.id() != context.delegation.grantee_tenant_id() {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            context.grantee_tenant.require_active()?;
            if context.grantee_binding.tenant_id() != context.grantee_tenant.id()
                || !context.grantee_binding.matches_identity(identity)
                || !context
                    .grantee_binding
                    .break_glass_permissions()
                    .can_initiate()
            {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            if let Some(msp_parent) = tenant.msp_parent_id()
                && msp_parent != context.delegation.grantee_tenant_id()
            {
                return Err(TenancyError::CrossTenantAccessDenied);
            }
            context.delegation.validate_for(
                tenant.id(),
                identity,
                action,
                target_org_unit,
                hierarchy,
                now_unix_secs,
            )
        }
    }
}

impl BreakGlassSession {
    /// Initiate a new break-glass session after enforcing all principal, assurance, tenant,
    /// entitlement, and TTL invariants.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::AiPrincipalForbidden`] if `identity` is an AI assistant.
    /// - [`TenancyError::HumanPrincipalRequired`] if `identity` is a non-human service/device.
    /// - [`TenancyError::StrongAuthRequired`] if the human principal lacks phishing-resistant MFA
    ///   or hardware attestation.
    /// - [`TenancyError::TenantNotActive`] if `tenant` (or the delegated grantee tenant) is not
    ///   active.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if `identity` lacks an active
    ///   tenant-specific break-glass initiation entitlement.
    /// - [`TenancyError::DelegationRevoked`], [`TenancyError::DelegationExpired`],
    ///   [`TenancyError::DelegationScopeMismatch`], [`TenancyError::TenantResolutionDenied`], or
    ///   [`TenancyError::CrossTenantAccessDenied`] for invalid delegated initiation.
    /// - [`TenancyError::InvalidBreakGlassTtl`] if `ttl_secs == 0`, exceeds
    ///   [`MAX_BREAK_GLASS_TTL_SECS`], or overflows `now_unix_secs`.
    /// - [`TenancyError::InvalidIdentifier`] if `reason` fails display validation.
    pub fn initiate(
        id: BreakGlassSessionId,
        tenant: &Tenant,
        identity: &VerifiedIdentity,
        entitlement: BreakGlassEntitlement<'_>,
        reason: &str,
        now_unix_secs: i64,
        ttl_secs: u64,
    ) -> Result<Self, TenancyError> {
        verify_human_strong_auth(identity)?;
        tenant.require_active()?;
        verify_initiation_entitlement(tenant, identity, entitlement, now_unix_secs)?;
        if ttl_secs == 0 || ttl_secs > MAX_BREAK_GLASS_TTL_SECS {
            return Err(TenancyError::InvalidBreakGlassTtl);
        }
        let ttl_i64 = i64::try_from(ttl_secs).map_err(|_| TenancyError::InvalidBreakGlassTtl)?;
        let expires_at_unix_secs = now_unix_secs
            .checked_add(ttl_i64)
            .ok_or(TenancyError::InvalidBreakGlassTtl)?;
        let reason = validate_display_text(reason, MAX_BREAK_GLASS_REASON_LEN, "reason")?;

        Ok(Self {
            id,
            tenant_id: tenant.id().clone(),
            requester_id: identity.principal_id().clone(),
            requester_issuer: identity.issuer().clone(),
            requester_subject: identity.subject().clone(),
            reason,
            started_at_unix_secs: now_unix_secs,
            expires_at_unix_secs,
            status: BreakGlassStatus::Active,
            termination: None,
            terminated_at_unix_secs: None,
            controls: BreakGlassMandatoryControls::ENFORCED,
            reviewers: Vec::new(),
        })
    }

    /// Return the session identifier.
    #[must_use]
    pub const fn id(&self) -> &BreakGlassSessionId {
        &self.id
    }

    /// Return the target tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the human requester principal identifier.
    #[must_use]
    pub const fn requester_id(&self) -> &PrincipalId {
        &self.requester_id
    }

    /// Return the human requester's verified identity issuer.
    #[must_use]
    pub const fn requester_issuer(&self) -> &IssuerId {
        &self.requester_issuer
    }

    /// Return the human requester's verified identity subject.
    #[must_use]
    pub const fn requester_subject(&self) -> &SubjectId {
        &self.requester_subject
    }

    /// Return the recorded emergency justification.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Return the start timestamp (Unix seconds).
    #[must_use]
    pub const fn started_at_unix_secs(&self) -> i64 {
        self.started_at_unix_secs
    }

    /// Return the expiration timestamp (Unix seconds, exclusive).
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> i64 {
        self.expires_at_unix_secs
    }

    /// Return the current lifecycle status.
    #[must_use]
    pub const fn status(&self) -> BreakGlassStatus {
        self.status
    }

    /// Return how the active access window ended, preserved even after post-hoc review completes.
    #[must_use]
    pub const fn termination(&self) -> Option<BreakGlassTermination> {
        self.termination
    }

    /// Return the Unix timestamp when the active access window ended, if terminated.
    #[must_use]
    pub const fn terminated_at_unix_secs(&self) -> Option<i64> {
        self.terminated_at_unix_secs
    }

    /// Return the non-disableable telemetry and safety controls bound to this session.
    #[must_use]
    pub const fn mandatory_controls(&self) -> BreakGlassMandatoryControls {
        self.controls
    }

    /// Break-glass sessions NEVER waive device or host safety exclusions.
    #[must_use]
    pub const fn waives_device_safety_exclusions(&self) -> bool {
        false
    }

    /// Return the canonical deduplicated post-hoc reviewers recorded for this session.
    #[must_use]
    pub fn reviewers(&self) -> &[PrincipalId] {
        &self.reviewers
    }

    /// Return `true` iff this session is active at `now_unix_secs` (half-open `[start, expires)`).
    #[must_use]
    pub const fn is_active_at(&self, now_unix_secs: i64) -> bool {
        matches!(self.status, BreakGlassStatus::Active)
            && now_unix_secs >= self.started_at_unix_secs
            && now_unix_secs < self.expires_at_unix_secs
    }

    /// Transition an active session to [`BreakGlassStatus::Expired`] if its TTL has elapsed.
    ///
    /// Returns `true` if the status transitioned to `Expired`.
    pub const fn expire_if_elapsed(&mut self, now_unix_secs: i64) -> bool {
        if matches!(self.status, BreakGlassStatus::Active)
            && now_unix_secs >= self.expires_at_unix_secs
        {
            self.status = BreakGlassStatus::Expired;
            self.termination = Some(BreakGlassTermination::Expired);
            self.terminated_at_unix_secs = Some(self.expires_at_unix_secs);
            true
        } else {
            false
        }
    }

    /// Explicitly revoke an active, non-expired, unreviewed session.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if post-hoc review has already completed.
    /// - [`TenancyError::BreakGlassAlreadyTerminated`] if the session is already expired/revoked or
    ///   `now_unix_secs >= self.expires_at_unix_secs()`.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "revoked_at_unix_secs"`) if
    ///   `now_unix_secs < self.started_at_unix_secs()`.
    pub const fn revoke(&mut self, now_unix_secs: i64) -> Result<(), TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if self.status.is_terminated() || now_unix_secs >= self.expires_at_unix_secs {
            return Err(TenancyError::BreakGlassAlreadyTerminated);
        }
        if now_unix_secs < self.started_at_unix_secs {
            return Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs",
            });
        }
        self.status = BreakGlassStatus::Revoked;
        self.termination = Some(BreakGlassTermination::Revoked);
        self.terminated_at_unix_secs = Some(now_unix_secs);
        Ok(())
    }

    /// Record the mandatory post-hoc M-of-N distinct-principal review using a validated
    /// [`BreakGlassReviewPolicy`] and authenticated, tenant-authorized human reviewers.
    ///
    /// Reviewers are deduplicated by both `(issuer, subject)` identity and [`PrincipalId`] so a
    /// single human holding multiple principal aliases cannot self-approve or count twice toward
    /// the quorum. If the session was already expired or revoked, its original
    /// [`BreakGlassTermination`] and timestamp are preserved; otherwise termination is recorded as
    /// [`BreakGlassTermination::Expired`] (if elapsed at `now_unix_secs`) or
    /// [`BreakGlassTermination::EndedByEarlyReview`].
    ///
    /// Returns the number of distinct qualifying reviewers recorded.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if already reviewed.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "reviewed_at_unix_secs"`) if
    ///   `now_unix_secs < self.started_at_unix_secs()`.
    /// - [`TenancyError::AiPrincipalForbidden`], [`TenancyError::HumanPrincipalRequired`], or
    ///   [`TenancyError::StrongAuthRequired`] if any reviewer fails human strong-auth verification.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if any reviewer lacks an active direct
    ///   binding in this session's tenant with `can_review` permission matching their verified
    ///   identity.
    /// - [`TenancyError::RequesterCannotApproveSelf`] if any reviewer matches the session requester
    ///   by `PrincipalId` or `(issuer, subject)`.
    /// - [`TenancyError::BreakGlassQuorumNotMet`] if fewer than `policy.required_quorum()` distinct
    ///   reviewers are supplied.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "review_quorum"`) if the reviewer list
    ///   exceeds kernel quorum bounds.
    pub fn record_post_hoc_review(
        &mut self,
        policy: BreakGlassReviewPolicy,
        reviewers: &[AuthenticatedReviewer<'_>],
        outcome: BreakGlassReviewOutcome,
        now_unix_secs: i64,
    ) -> Result<usize, TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if now_unix_secs < self.started_at_unix_secs {
            return Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs",
            });
        }

        let mut seen_subjects: BTreeSet<(&IssuerId, &SubjectId)> = BTreeSet::new();
        let mut distinct_reviewer_ids: Vec<PrincipalId> = Vec::with_capacity(reviewers.len());
        for reviewer in reviewers {
            verify_human_strong_auth(reviewer.identity)?;
            if reviewer.binding.tenant_id() != &self.tenant_id
                || !reviewer.binding.matches_identity(reviewer.identity)
                || !reviewer.binding.break_glass_permissions().can_review()
            {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            if reviewer.identity.principal_id() == &self.requester_id
                || (reviewer.identity.issuer() == &self.requester_issuer
                    && reviewer.identity.subject() == &self.requester_subject)
            {
                return Err(TenancyError::RequesterCannotApproveSelf);
            }
            if seen_subjects.insert((reviewer.identity.issuer(), reviewer.identity.subject())) {
                distinct_reviewer_ids.push(reviewer.identity.principal_id().clone());
            }
        }

        let decision =
            evaluate_quorum(policy.required_quorum(), &distinct_reviewer_ids).map_err(|err| {
                match err {
                    KernelError::QuorumNotMet { required, distinct } => {
                        TenancyError::BreakGlassQuorumNotMet { required, distinct }
                    }
                    _ => TenancyError::InvalidIdentifier {
                        field: "review_quorum",
                    },
                }
            })?;
        let QuorumDecision::Met { distinct_approvers } = decision else {
            return Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            });
        };

        distinct_reviewer_ids.sort();
        distinct_reviewer_ids.dedup();
        if self.termination.is_none() {
            if now_unix_secs >= self.expires_at_unix_secs {
                self.termination = Some(BreakGlassTermination::Expired);
                self.terminated_at_unix_secs = Some(self.expires_at_unix_secs);
            } else {
                self.termination = Some(BreakGlassTermination::EndedByEarlyReview);
                self.terminated_at_unix_secs = Some(now_unix_secs);
            }
        }
        self.reviewers = distinct_reviewer_ids;
        self.status = match outcome {
            BreakGlassReviewOutcome::Approved => BreakGlassStatus::ReviewedApproved,
            BreakGlassReviewOutcome::FlaggedForIncident => BreakGlassStatus::ReviewedFlagged,
        };
        Ok(distinct_approvers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{
        AuthAssurance, BreakGlassPermissions, Delegation, DelegationId, OrgScope,
    };
    use crate::tenant::{CanonicalSlug, DataResidencyPolicy, RegionId, TenantQuotas};

    fn active_tenant(
        byte: u8,
        slug: &str,
        msp_parent: Option<TenantId>,
    ) -> Result<Tenant, TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let residency = DataResidencyPolicy::new(fr.clone(), vec![fr], true)?;
        let quotas = TenantQuotas::new(1_000, 500, 100, 100)?;
        let mut tenant = Tenant::new_provisioning(
            TenantId::from_bytes([byte; 16]),
            CanonicalSlug::parse(slug)?,
            "Hospital CH",
            msp_parent,
            residency,
            quotas,
        )?;
        tenant.activate()?;
        Ok(tenant)
    }

    fn principal(raw: &str) -> Result<PrincipalId, TenancyError> {
        PrincipalId::parse(raw).map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })
    }

    fn verified_with(
        raw: &str,
        kind: PrincipalKind,
        issuer: &str,
        subject: &str,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        VerifiedIdentity::new(
            principal(raw)?,
            kind,
            IssuerId::parse(issuer)?,
            SubjectId::parse(subject)?,
            assurance,
        )
    }

    fn verified(
        raw: &str,
        kind: PrincipalKind,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        let subject = raw.replace('@', ".");
        verified_with(raw, kind, "oidc.hospital.invalid", &subject, assurance)
    }

    fn binding_for(
        tenant_id: &TenantId,
        identity: &VerifiedIdentity,
        active: bool,
        perms: BreakGlassPermissions,
    ) -> Result<PrincipalBinding, TenancyError> {
        PrincipalBinding::new(
            tenant_id.clone(),
            identity.principal_id().clone(),
            identity.kind(),
            identity.issuer().clone(),
            identity.subject().clone(),
            active,
            OrgScope::whole_tenant(),
        )?
        .with_break_glass_permissions(perms)
    }

    #[test]
    fn break_glass_enforces_entitlement_human_strong_auth_ttl_and_post_hoc_quorum()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x44, "hospital-ch", None)?;
        let other_tenant = active_tenant(0x55, "other-hospital", None)?;
        let bg_id = BreakGlassSessionId::parse("bg-2026-001")?;
        assert_eq!(bg_id.as_str(), "bg-2026-001");
        assert_eq!(format!("{bg_id}"), "bg-2026-001");
        assert_eq!(
            BreakGlassSessionId::parse("BAD ID"),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_session_id"
            })
        );

        let strong = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let alice_init_binding =
            binding_for(tenant.id(), &strong, true, BreakGlassPermissions::INITIATOR)?;

        let ai = verified(
            "assistant-1",
            PrincipalKind::AiAssistant,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &ai,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::AiPrincipalForbidden)
        );

        let svc = verified(
            "svc-bot",
            PrincipalKind::Service,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &svc,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::HumanPrincipalRequired)
        );

        let weak = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &weak,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::StrongAuthRequired)
        );

        // Entitlement checks: wrong tenant, inactive binding, missing can_initiate, wrong issuer/subject.
        let wrong_tenant_binding = binding_for(
            other_tenant.id(),
            &strong,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&wrong_tenant_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let inactive_binding = binding_for(
            tenant.id(),
            &strong,
            false,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&inactive_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let review_only_binding =
            binding_for(tenant.id(), &strong, true, BreakGlassPermissions::REVIEWER)?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&review_only_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let foreign_alice = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "oidc.attacker.invalid",
            "alice.hosp.invalid",
            AuthAssurance::HardwareAttested,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &foreign_alice,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // TTL and display validation (including bidi spoofing).
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                1_000,
                0
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                1_000,
                MAX_BREAK_GLASS_TTL_SECS + 1
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "Incident",
                i64::MAX,
                60
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                "",
                1_000,
                60
            ),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );
        let Some(rlo) = char::from_u32(0x202E) else {
            return Err(TenancyError::InvalidIdentifier { field: "reason" });
        };
        let spoofed_reason = format!("ICU {rlo}tneicni");
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                &spoofed_reason,
                1_000,
                60
            ),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );

        let mut session = BreakGlassSession::initiate(
            bg_id.clone(),
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            "Restore ICU identity broker outage",
            1_000,
            MAX_BREAK_GLASS_TTL_SECS,
        )?;
        assert_eq!(session.id(), &bg_id);
        assert_eq!(session.tenant_id(), tenant.id());
        assert_eq!(session.requester_id().as_str(), "alice@hosp.invalid");
        assert_eq!(session.requester_issuer().as_str(), "oidc.hospital.invalid");
        assert_eq!(session.requester_subject().as_str(), "alice.hosp.invalid");
        assert_eq!(session.reason(), "Restore ICU identity broker outage");
        assert_eq!(session.started_at_unix_secs(), 1_000);
        assert_eq!(session.expires_at_unix_secs(), 15_400);
        assert_eq!(session.status(), BreakGlassStatus::Active);
        assert_eq!(session.termination(), None);
        assert_eq!(session.terminated_at_unix_secs(), None);
        let controls = session.mandatory_controls();
        assert_eq!(controls, BreakGlassMandatoryControls::ENFORCED);
        assert!(controls.audit_stream_emitted);
        assert!(controls.security_alert_dispatched);
        assert!(controls.session_recording_enabled);
        assert!(!controls.waives_device_safety_exclusions);
        assert!(!session.waives_device_safety_exclusions());
        assert!(session.is_active_at(1_000));
        assert!(session.is_active_at(15_399));
        assert!(!session.is_active_at(999));
        assert!(!session.is_active_at(15_400));

        // Revoking before start timestamp is rejected cleanly.
        assert_eq!(
            session.revoke(999),
            Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs"
            })
        );
        // Revoking at/after expiry without prior expire_if_elapsed fails as already terminated.
        assert_eq!(
            session.revoke(15_400),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );
        assert_eq!(session.status(), BreakGlassStatus::Active);

        assert!(!session.expire_if_elapsed(15_399));
        assert!(session.expire_if_elapsed(15_400));
        assert_eq!(session.status(), BreakGlassStatus::Expired);
        assert_eq!(session.termination(), Some(BreakGlassTermination::Expired));
        assert_eq!(session.terminated_at_unix_secs(), Some(15_400));
        assert!(!session.is_active_at(1_500));
        // Cannot revoke an already-expired session.
        assert_eq!(
            session.revoke(15_500),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );

        // Review policy rejects quorum < 2.
        assert_eq!(
            BreakGlassReviewPolicy::new(0),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        assert_eq!(
            BreakGlassReviewPolicy::new(1),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        let policy = BreakGlassReviewPolicy::default_policy();
        assert_eq!(policy.required_quorum(), 2);
        assert_eq!(BreakGlassReviewPolicy::new(3)?.required_quorum(), 3);

        let bob_id = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let bob_binding = binding_for(tenant.id(), &bob_id, true, BreakGlassPermissions::REVIEWER)?;
        let carol_id = verified(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol_binding = binding_for(
            tenant.id(),
            &carol_id,
            true,
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;
        let alice_dual_binding = binding_for(
            tenant.id(),
            &strong,
            true,
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;

        let bob_rev = AuthenticatedReviewer {
            identity: &bob_id,
            binding: &bob_binding,
        };
        let carol_rev = AuthenticatedReviewer {
            identity: &carol_id,
            binding: &carol_binding,
        };

        // Review timestamp before session start is rejected.
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[bob_rev, carol_rev],
                BreakGlassReviewOutcome::Approved,
                999,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );

        // Self-approval blocked (direct and same issuer/subject alias).
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &strong,
                        binding: &alice_dual_binding,
                    },
                    bob_rev,
                ],
                BreakGlassReviewOutcome::Approved,
                16_000,
            ),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        let alice_alias = verified_with(
            "alice-admin@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "alice.hosp.invalid",
            AuthAssurance::HardwareAttested,
        )?;
        let alice_alias_binding = binding_for(
            tenant.id(),
            &alice_alias,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &alice_alias,
                        binding: &alice_alias_binding,
                    },
                    bob_rev,
                ],
                BreakGlassReviewOutcome::Approved,
                16_000,
            ),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        // Duplicate reviewer (or second alias for same issuer+subject) cannot satisfy 2-of-N quorum.
        let bob_alias = verified_with(
            "bob-alt@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "bob.hosp.invalid",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let bob_alias_binding = binding_for(
            tenant.id(),
            &bob_alias,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    bob_rev,
                    AuthenticatedReviewer {
                        identity: &bob_alias,
                        binding: &bob_alias_binding,
                    },
                ],
                BreakGlassReviewOutcome::Approved,
                16_000,
            ),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 2,
                distinct: 1
            })
        );

        // Unauthorized / weak / foreign-tenant / non-human reviewers are rejected.
        let weak_bob = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &weak_bob,
                        binding: &bob_binding,
                    },
                    carol_rev,
                ],
                BreakGlassReviewOutcome::Approved,
                16_000,
            ),
            Err(TenancyError::StrongAuthRequired)
        );

        let bob_other_tenant = binding_for(
            other_tenant.id(),
            &bob_id,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &bob_id,
                        binding: &bob_other_tenant,
                    },
                    carol_rev,
                ],
                BreakGlassReviewOutcome::Approved,
                16_000,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let bob_no_review_perm =
            binding_for(tenant.id(), &bob_id, true, BreakGlassPermissions::INITIATOR)?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &bob_id,
                        binding: &bob_no_review_perm,
                    },
                    carol_rev,
                ],
                BreakGlassReviewOutcome::Approved,
                16_000,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Valid 2-of-N distinct review completes lifecycle and preserves Expired termination history.
        let distinct = session.record_post_hoc_review(
            policy,
            &[carol_rev, bob_rev, bob_rev],
            BreakGlassReviewOutcome::Approved,
            16_000,
        )?;
        assert_eq!(distinct, 2);
        assert_eq!(session.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(session.termination(), Some(BreakGlassTermination::Expired));
        assert_eq!(session.terminated_at_unix_secs(), Some(15_400));
        assert_eq!(
            session.reviewers(),
            &[
                bob_id.principal_id().clone(),
                carol_id.principal_id().clone()
            ]
        );

        // Re-review or revoke after review is denied.
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[bob_rev, carol_rev],
                BreakGlassReviewOutcome::Approved,
                16_100,
            ),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );
        assert_eq!(
            session.revoke(16_100),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );

        // Revoke + FlaggedForIncident path preserves Revoked termination history.
        let mut session2 = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-002")?,
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            "Emergency firewall recovery",
            2_000,
            600,
        )?;
        session2.revoke(2_120)?;
        assert_eq!(session2.status(), BreakGlassStatus::Revoked);
        assert_eq!(session2.termination(), Some(BreakGlassTermination::Revoked));
        assert_eq!(session2.terminated_at_unix_secs(), Some(2_120));
        assert_eq!(
            session2.revoke(2_200),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );
        session2.record_post_hoc_review(
            policy,
            &[bob_rev, carol_rev],
            BreakGlassReviewOutcome::FlaggedForIncident,
            2_300,
        )?;
        assert_eq!(session2.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(session2.termination(), Some(BreakGlassTermination::Revoked));
        assert_eq!(session2.terminated_at_unix_secs(), Some(2_120));

        // Early review on still-active session records EndedByEarlyReview; elapsed review records Expired.
        let mut session3 = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-003")?,
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            "Urgent certificate restore",
            3_000,
            600,
        )?;
        session3.record_post_hoc_review(
            policy,
            &[bob_rev, carol_rev],
            BreakGlassReviewOutcome::Approved,
            3_200,
        )?;
        assert_eq!(session3.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(
            session3.termination(),
            Some(BreakGlassTermination::EndedByEarlyReview)
        );
        assert_eq!(session3.terminated_at_unix_secs(), Some(3_200));

        let mut session4 = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-004")?,
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            "Post-expiry review without explicit expire call",
            4_000,
            600,
        )?;
        session4.record_post_hoc_review(
            policy,
            &[bob_rev, carol_rev],
            BreakGlassReviewOutcome::Approved,
            5_000,
        )?;
        assert_eq!(session4.termination(), Some(BreakGlassTermination::Expired));
        assert_eq!(session4.terminated_at_unix_secs(), Some(4_600));
        Ok(())
    }

    #[test]
    fn break_glass_delegated_initiation_enforces_msp_tenant_and_action_scope()
    -> Result<(), TenancyError> {
        let mut msp = active_tenant(0x71, "msp-ops", None)?;
        let wrong_msp = active_tenant(0x72, "other-msp", None)?;
        let customer = active_tenant(0x73, "clinic-nord", Some(msp.id().clone()))?;

        let tech = verified_with(
            "tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "tech-sub",
            AuthAssurance::HardwareAttested,
        )?;
        let tech_binding = binding_for(msp.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        let bg_action = ActionScope::parse(BREAK_GLASS_INITIATE_ACTION)?;
        let read_action = ActionScope::parse("fleet.read")?;
        let delegation = Delegation::new(
            DelegationId::parse("del-bg-1")?,
            customer.id().clone(),
            msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            OrgScope::whole_tenant(),
            1_000,
            2_000,
        )?;

        // Wrong action scope rejected.
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &read_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );

        // Wrong grantee tenant rejected.
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &wrong_msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Mismatched customer msp_parent_id rejected.
        let wrong_msp_del = Delegation::new(
            DelegationId::parse("del-bg-wrong")?,
            customer.id().clone(),
            wrong_msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            OrgScope::whole_tenant(),
            1_000,
            2_000,
        )?;
        let wrong_msp_tech_binding = binding_for(
            wrong_msp.id(),
            &tech,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &wrong_msp_del,
                        grantee_tenant: &wrong_msp,
                        grantee_binding: &wrong_msp_tech_binding,
                    },
                    action: &bg_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Technician binding from wrong tenant (matching identity + can_initiate) rejected.
        let wrong_tenant_binding =
            binding_for(customer.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &wrong_tenant_binding,
                    },
                    action: &bg_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Technician binding in MSP tenant for a different human (can_initiate = true) rejected.
        let other_tech = verified(
            "tech-other@msp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let other_tech_binding = binding_for(
            msp.id(),
            &other_tech,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &other_tech_binding,
                    },
                    action: &bg_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Technician without can_initiate in MSP tenant rejected.
        let tech_no_init = binding_for(msp.id(), &tech, true, BreakGlassPermissions::NONE)?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_no_init,
                    },
                    action: &bg_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Happy delegated initiation path succeeds.
        let session = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-msp-1")?,
            &customer,
            &tech,
            BreakGlassEntitlement::Delegated {
                context: DelegationContext {
                    delegation: &delegation,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                action: &bg_action,
                target_org_unit: None,
                hierarchy: None,
            },
            "MSP emergency identity recovery",
            1_500,
            600,
        )?;
        assert_eq!(session.tenant_id(), customer.id());
        assert_eq!(session.requester_id(), tech.principal_id());

        // Suspended MSP tenant immediately blocks delegated break-glass initiation.
        msp.suspend()?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-2")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                    target_org_unit: None,
                    hierarchy: None,
                },
                "MSP incident after suspend",
                1_500,
                600,
            ),
            Err(TenancyError::TenantNotActive {
                state: crate::tenant::TenantLifecycleState::Suspended
            })
        );
        Ok(())
    }

    #[test]
    fn revoke_and_review_accept_exact_started_at_boundary() -> Result<(), TenancyError> {
        let tenant = active_tenant(0x66, "tenant-boundary", None)?;
        let requester = verified(
            "req-b@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev1 = verified(
            "rev-b1@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev2 = verified(
            "rev-b2@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;

        let req_binding = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let rev1_binding = binding_for(tenant.id(), &rev1, true, BreakGlassPermissions::REVIEWER)?;
        let rev2_binding = binding_for(tenant.id(), &rev2, true, BreakGlassPermissions::REVIEWER)?;

        // Exact started_at timestamp succeeds for revoke.
        let mut s_revoke = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-bound-rev")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            "immediate revoke test",
            5_000,
            600,
        )?;
        s_revoke.revoke(5_000)?;
        assert_eq!(s_revoke.status(), BreakGlassStatus::Revoked);
        assert_eq!(s_revoke.terminated_at_unix_secs(), Some(5_000));

        // Exact started_at timestamp succeeds for post-hoc review.
        let mut s_review = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-bound-post")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            "immediate review test",
            5_000,
            600,
        )?;
        let policy = BreakGlassReviewPolicy::new(2)?;
        let reviewers = [
            AuthenticatedReviewer {
                identity: &rev1,
                binding: &rev1_binding,
            },
            AuthenticatedReviewer {
                identity: &rev2,
                binding: &rev2_binding,
            },
        ];
        let count = s_review.record_post_hoc_review(
            policy,
            &reviewers,
            BreakGlassReviewOutcome::Approved,
            5_000,
        )?;
        assert_eq!(count, 2);
        assert_eq!(s_review.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(s_review.terminated_at_unix_secs(), Some(5_000));
        Ok(())
    }
}

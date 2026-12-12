//! Time-bounded, fully audited, human-only break-glass emergency access lifecycle.
//!
//! Break-glass sessions:
//! - May only be initiated by a verified human principal with phishing-resistant MFA or hardware
//!   attestation (never by service, device, or AI assistant principals).
//! - Always enforce a bounded TTL (`<= 4 hours`), mandatory audit emission, security alerting, and
//!   session recording.
//! - Never waive device or host safety exclusions (for example hospital life-safety exclusions).
//! - Require mandatory post-hoc M-of-N distinct-principal review where the requester cannot count
//!   toward their own approval quorum.

use core::fmt;

use munio_contracts::ids::{PrincipalId, is_canonical_identifier};
use munio_contracts::tenancy::TenantId;
use munio_kernel::KernelError;
use munio_kernel::quorum::{QuorumDecision, evaluate_quorum};

use crate::error::TenancyError;
use crate::identity::{PrincipalKind, VerifiedIdentity};
use crate::tenant::{Tenant, validate_display_text};

/// Maximum allowed duration for a break-glass emergency session (4 hours).
pub const MAX_BREAK_GLASS_TTL_SECS: u64 = 14_400;

/// Maximum character length for a break-glass justification reason.
pub const MAX_BREAK_GLASS_REASON_LEN: usize = 256;

/// Default minimum distinct-principal quorum required for post-hoc break-glass review.
pub const DEFAULT_POST_HOC_REVIEW_QUORUM: usize = 2;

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
    /// Session was explicitly revoked before or after expiration.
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
    reason: String,
    started_at_unix_secs: i64,
    expires_at_unix_secs: i64,
    status: BreakGlassStatus,
    controls: BreakGlassMandatoryControls,
    reviewers: Vec<PrincipalId>,
}

impl BreakGlassSession {
    /// Initiate a new break-glass session after enforcing all principal, assurance, tenant, and
    /// TTL invariants.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::AiPrincipalForbidden`] if `identity` is an AI assistant.
    /// - [`TenancyError::HumanPrincipalRequired`] if `identity` is a non-human service/device.
    /// - [`TenancyError::StrongAuthRequired`] if the human principal lacks phishing-resistant MFA
    ///   or hardware attestation.
    /// - [`TenancyError::TenantNotActive`] if `tenant` is not active.
    /// - [`TenancyError::InvalidBreakGlassTtl`] if `ttl_secs == 0`, exceeds
    ///   [`MAX_BREAK_GLASS_TTL_SECS`], or overflows `now_unix_secs`.
    /// - [`TenancyError::InvalidIdentifier`] if `reason` fails validation.
    pub fn initiate(
        id: BreakGlassSessionId,
        tenant: &Tenant,
        identity: &VerifiedIdentity,
        reason: &str,
        now_unix_secs: i64,
        ttl_secs: u64,
    ) -> Result<Self, TenancyError> {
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
        tenant.require_active()?;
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
            reason,
            started_at_unix_secs: now_unix_secs,
            expires_at_unix_secs,
            status: BreakGlassStatus::Active,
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
            true
        } else {
            false
        }
    }

    /// Explicitly revoke an unreviewed session.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::BreakGlassAlreadyReviewed`] if post-hoc review has already completed.
    pub const fn revoke(&mut self) -> Result<(), TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        self.status = BreakGlassStatus::Revoked;
        Ok(())
    }

    /// Record the mandatory post-hoc M-of-N distinct-principal review.
    ///
    /// Returns the number of distinct qualifying reviewers recorded.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if already reviewed.
    /// - [`TenancyError::RequesterCannotApproveSelf`] if `reviewers` includes `self.requester_id`.
    /// - [`TenancyError::BreakGlassQuorumNotMet`] if fewer than `required_quorum` distinct
    ///   reviewers are supplied.
    /// - [`TenancyError::InvalidIdentifier`] if `required_quorum == 0` or the reviewer list
    ///   exceeds kernel quorum bounds.
    pub fn record_post_hoc_review(
        &mut self,
        required_quorum: usize,
        reviewers: &[PrincipalId],
        outcome: BreakGlassReviewOutcome,
    ) -> Result<usize, TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if reviewers
            .iter()
            .any(|reviewer| reviewer == &self.requester_id)
        {
            return Err(TenancyError::RequesterCannotApproveSelf);
        }
        let decision = evaluate_quorum(required_quorum, reviewers).map_err(|err| match err {
            KernelError::QuorumNotMet { required, distinct } => {
                TenancyError::BreakGlassQuorumNotMet { required, distinct }
            }
            _ => TenancyError::InvalidIdentifier {
                field: "review_quorum",
            },
        })?;
        let QuorumDecision::Met { distinct_approvers } = decision else {
            return Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            });
        };

        let mut unique = reviewers.to_vec();
        unique.sort();
        unique.dedup();
        self.reviewers = unique;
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
    use crate::identity::{AuthAssurance, IssuerId, SubjectId};
    use crate::tenant::{CanonicalSlug, DataResidencyPolicy, RegionId, TenantQuotas};

    fn active_tenant() -> Result<Tenant, TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let residency = DataResidencyPolicy::new(fr.clone(), vec![fr], true)?;
        let quotas = TenantQuotas::new(1_000, 500, 100, 100)?;
        let mut tenant = Tenant::new_provisioning(
            TenantId::from_bytes([0x44; 16]),
            CanonicalSlug::parse("hospital-ch")?,
            "Hospital CH",
            None,
            residency,
            quotas,
        )?;
        tenant.activate()?;
        Ok(tenant)
    }

    fn principal(raw: &str) -> Result<PrincipalId, TenancyError> {
        PrincipalId::parse(raw).map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })
    }

    fn verified(
        raw: &str,
        kind: PrincipalKind,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        VerifiedIdentity::new(
            principal(raw)?,
            kind,
            IssuerId::parse("oidc.hospital.invalid")?,
            SubjectId::parse("sub-id")?,
            assurance,
        )
    }

    #[test]
    fn break_glass_enforces_human_strong_auth_ttl_and_post_hoc_quorum() -> Result<(), TenancyError>
    {
        let tenant = active_tenant()?;
        let bg_id = BreakGlassSessionId::parse("bg-2026-001")?;
        assert_eq!(bg_id.as_str(), "bg-2026-001");
        assert_eq!(format!("{bg_id}"), "bg-2026-001");
        assert_eq!(
            BreakGlassSessionId::parse("BAD ID"),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_session_id"
            })
        );

        let ai = verified(
            "assistant-1",
            PrincipalKind::AiAssistant,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(bg_id.clone(), &tenant, &ai, "Incident", 1_000, 3_600),
            Err(TenancyError::AiPrincipalForbidden)
        );

        let svc = verified(
            "svc-bot",
            PrincipalKind::Service,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(bg_id.clone(), &tenant, &svc, "Incident", 1_000, 3_600),
            Err(TenancyError::HumanPrincipalRequired)
        );

        let weak = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(bg_id.clone(), &tenant, &weak, "Incident", 1_000, 3_600),
            Err(TenancyError::StrongAuthRequired)
        );

        let strong = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(bg_id.clone(), &tenant, &strong, "Incident", 1_000, 0),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                "Incident",
                1_000,
                MAX_BREAK_GLASS_TTL_SECS + 1
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(bg_id.clone(), &tenant, &strong, "Incident", i64::MAX, 60),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(bg_id.clone(), &tenant, &strong, "", 1_000, 60),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );

        let mut session = BreakGlassSession::initiate(
            bg_id.clone(),
            &tenant,
            &strong,
            "Restore ICU identity broker outage",
            1_000,
            MAX_BREAK_GLASS_TTL_SECS,
        )?;
        assert_eq!(session.id(), &bg_id);
        assert_eq!(session.tenant_id(), tenant.id());
        assert_eq!(session.requester_id().as_str(), "alice@hosp.invalid");
        assert_eq!(session.reason(), "Restore ICU identity broker outage");
        assert_eq!(session.started_at_unix_secs(), 1_000);
        assert_eq!(session.expires_at_unix_secs(), 15_400);
        assert_eq!(session.status(), BreakGlassStatus::Active);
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

        assert!(!session.expire_if_elapsed(15_399));
        assert!(session.expire_if_elapsed(15_400));
        assert_eq!(session.status(), BreakGlassStatus::Expired);
        assert!(!session.is_active_at(1_500));

        // Self-approval blocked.
        let bob = principal("bob@hosp.invalid")?;
        let carol = principal("carol@hosp.invalid")?;
        assert_eq!(
            session.record_post_hoc_review(
                DEFAULT_POST_HOC_REVIEW_QUORUM,
                &[principal("alice@hosp.invalid")?, bob.clone()],
                BreakGlassReviewOutcome::Approved
            ),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        // Duplicate reviewer cannot satisfy 2-of-N quorum.
        assert_eq!(
            session.record_post_hoc_review(
                DEFAULT_POST_HOC_REVIEW_QUORUM,
                &[bob.clone(), bob.clone()],
                BreakGlassReviewOutcome::Approved
            ),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 2,
                distinct: 1
            })
        );

        // Zero quorum threshold rejected.
        assert_eq!(
            session.record_post_hoc_review(
                0,
                core::slice::from_ref(&bob),
                BreakGlassReviewOutcome::Approved
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );

        // Valid 2-of-N distinct review completes lifecycle.
        let distinct = session.record_post_hoc_review(
            DEFAULT_POST_HOC_REVIEW_QUORUM,
            &[carol.clone(), bob.clone(), bob.clone()],
            BreakGlassReviewOutcome::Approved,
        )?;
        assert_eq!(distinct, 2);
        assert_eq!(session.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(session.reviewers(), &[bob.clone(), carol.clone()]);

        // Re-review or revoke after review is denied.
        assert_eq!(
            session.record_post_hoc_review(
                2,
                &[bob.clone(), carol.clone()],
                BreakGlassReviewOutcome::Approved
            ),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );
        assert_eq!(
            session.revoke(),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );

        // Revoke + FlaggedForIncident path.
        let mut session2 = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-002")?,
            &tenant,
            &strong,
            "Emergency firewall recovery",
            2_000,
            600,
        )?;
        session2.revoke()?;
        assert_eq!(session2.status(), BreakGlassStatus::Revoked);
        session2.record_post_hoc_review(
            2,
            &[bob, carol],
            BreakGlassReviewOutcome::FlaggedForIncident,
        )?;
        assert_eq!(session2.status(), BreakGlassStatus::ReviewedFlagged);
        Ok(())
    }
}

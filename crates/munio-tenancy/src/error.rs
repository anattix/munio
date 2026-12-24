//! Typed domain errors for `munio-tenancy`.

use alloc::string::String;
use core::fmt;

use munio_contracts::ids::format_escaped_bounded;

use crate::tenant::TenantLifecycleState;

/// Reason why completing tenant offboarding was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OffboardingBlockReason {
    /// A signed offboarding evidence bundle digest was not supplied.
    MissingSignedEvidenceBundle,
    /// A persistence transition into `Purged` omitted the required [`crate::tenant::OffboardingCompletionAudit`] receipt.
    MissingCompletionAudit,
    /// A supplied offboarding evidence digest was the all-zero placeholder digest.
    PlaceholderEvidenceDigest,
    /// The persisted tenant row's offboarding evidence digest did not match the verified completion audit receipt.
    EvidenceDigestMismatch,
    /// The offboarding evidence verifier or completion audit receipt was not bound to the repository's configured verifier context.
    UntrustedVerifierContext,
    /// An active legal hold prevents tenant data deletion.
    ActiveLegalHold,
    /// An active compliance retention obligation prevents tenant data deletion.
    ActiveRetentionObligation,
}

impl OffboardingBlockReason {
    /// Stable wire string for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingSignedEvidenceBundle => "missing_signed_evidence_bundle",
            Self::MissingCompletionAudit => "missing_completion_audit",
            Self::PlaceholderEvidenceDigest => "placeholder_evidence_digest",
            Self::EvidenceDigestMismatch => "evidence_digest_mismatch",
            Self::UntrustedVerifierContext => "untrusted_verifier_context",
            Self::ActiveLegalHold => "active_legal_hold",
            Self::ActiveRetentionObligation => "active_retention_obligation",
        }
    }
}

/// Quota dimension exceeded for a tenant or host rate check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuotaDimension {
    /// Tenant-wide ingest rate limit.
    IngestRate,
    /// Tenant-wide query rate limit.
    QueryRate,
    /// Tenant-wide concurrent job fan-out limit.
    JobFanout,
    /// Single-host rate limit.
    PerHostRate,
}

impl QuotaDimension {
    /// Stable wire string for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IngestRate => "ingest_rate",
            Self::QueryRate => "query_rate",
            Self::JobFanout => "job_fanout",
            Self::PerHostRate => "per_host_rate",
        }
    }
}

/// Deterministic error returned by `munio-tenancy` domain operations and ports.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenancyError {
    /// An identifier or validated field failed canonical validation.
    InvalidIdentifier {
        /// Logical field name.
        field: &'static str,
    },
    /// Input collection exceeded its bounded maximum capacity.
    CollectionLimitExceeded {
        /// Logical field name.
        field: &'static str,
        /// Maximum permitted entry count.
        max: usize,
    },
    /// Nil tenant UUID (`00000000-0000-0000-0000-000000000000`) is forbidden for concrete tenants.
    NilTenantForbidden,
    /// Requested tenant record was not found.
    TenantNotFound,
    /// Tenant record already exists.
    TenantAlreadyExists,
    /// Requested tenant lifecycle transition is not permitted.
    InvalidLifecycleTransition {
        /// Current lifecycle state.
        from: TenantLifecycleState,
        /// Rejected target lifecycle state.
        to: TenantLifecycleState,
    },
    /// Operation requires an active tenant.
    TenantNotActive {
        /// Observed lifecycle state.
        state: TenantLifecycleState,
    },
    /// Tenant offboarding completion was blocked by a governance guard.
    OffboardingBlocked {
        /// Blocking reason.
        reason: OffboardingBlockReason,
    },
    /// Caller identity is unverified and cannot establish tenant authority.
    IdentityUnverified,
    /// Human operator or MSP principal requires phishing-resistant MFA or hardware attestation.
    StrongAuthRequired,
    /// Verified identity holds neither a direct binding nor a valid delegation for the tenant.
    TenantResolutionDenied,
    /// Operation attempted to cross a tenant boundary without authorization.
    CrossTenantAccessDenied,
    /// Delegation grant was revoked.
    DelegationRevoked,
    /// Delegation grant is not valid at the evaluated timestamp.
    DelegationExpired,
    /// Delegation grant does not cover the requested action or organisational unit.
    DelegationScopeMismatch,
    /// AI assistant principals are forbidden from this operation.
    AiPrincipalForbidden,
    /// Operation is restricted to verified human principals.
    HumanPrincipalRequired,
    /// Break-glass operator cannot count toward their own post-hoc review quorum.
    RequesterCannotApproveSelf,
    /// Break-glass session was already reviewed.
    BreakGlassAlreadyReviewed,
    /// Break-glass session has already ended (expired or revoked) and cannot be revoked again.
    BreakGlassAlreadyTerminated,
    /// Principal lacks active tenant-specific break-glass initiation or review entitlement.
    BreakGlassEntitlementDenied,
    /// Break-glass TTL is invalid or exceeds the maximum permitted duration.
    InvalidBreakGlassTtl,
    /// Post-hoc break-glass review failed quorum verification.
    BreakGlassQuorumNotMet {
        /// Required distinct approvers.
        required: usize,
        /// Observed distinct approvers.
        distinct: usize,
    },
    /// Post-hoc break-glass review policy is weaker than the session's bound tenant requirement.
    BreakGlassPolicyDowngrade {
        /// Minimum distinct-principal quorum bound to the session at initiation.
        required: usize,
        /// Weaker quorum supplied at review or restoration time.
        supplied: usize,
    },
    /// Organisation hierarchy contains a cycle.
    HierarchyCycleDetected,
    /// Referenced parent organisational unit does not exist or is invalid.
    InvalidHierarchyParent,
    /// Referenced organisational unit does not exist.
    OrgUnitNotFound,
    /// Organisational unit identifier already exists in the hierarchy.
    DuplicateOrgUnit,
    /// Organisation hierarchy exceeded the maximum supported tree depth.
    HierarchyDepthExceeded,
    /// Network prefix CIDR failed validation.
    InvalidNetworkPrefix,
    /// Storage or administration region violated the tenant's data residency policy.
    ResidencyViolation,
    /// Quota configuration is invalid.
    InvalidQuotaConfig,
    /// Operation exceeded the tenant's configured quota.
    QuotaExceeded {
        /// Exceeded quota dimension.
        dimension: QuotaDimension,
    },
    /// Optimistic concurrency revision mismatch.
    Conflict {
        /// Expected revision.
        expected_revision: u64,
        /// Actual persisted revision.
        actual_revision: u64,
    },
    /// Storage repository adapter failure (sanitized).
    Repository(String),
}

impl TenancyError {
    /// Return a stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidIdentifier { .. } => "tenancy.invalid_identifier",
            Self::CollectionLimitExceeded { .. } => "tenancy.collection_limit_exceeded",
            Self::NilTenantForbidden => "tenancy.nil_tenant_forbidden",
            Self::TenantNotFound => "tenancy.tenant_not_found",
            Self::TenantAlreadyExists => "tenancy.tenant_already_exists",
            Self::InvalidLifecycleTransition { .. } => "tenancy.invalid_lifecycle_transition",
            Self::TenantNotActive { .. } => "tenancy.tenant_not_active",
            Self::OffboardingBlocked { .. } => "tenancy.offboarding_blocked",
            Self::IdentityUnverified => "tenancy.identity_unverified",
            Self::StrongAuthRequired => "tenancy.strong_auth_required",
            Self::TenantResolutionDenied => "tenancy.tenant_resolution_denied",
            Self::CrossTenantAccessDenied => "tenancy.cross_tenant_access_denied",
            Self::DelegationRevoked => "tenancy.delegation_revoked",
            Self::DelegationExpired => "tenancy.delegation_expired",
            Self::DelegationScopeMismatch => "tenancy.delegation_scope_mismatch",
            Self::AiPrincipalForbidden => "tenancy.ai_principal_forbidden",
            Self::HumanPrincipalRequired => "tenancy.human_principal_required",
            Self::RequesterCannotApproveSelf => "tenancy.requester_cannot_approve_self",
            Self::BreakGlassAlreadyReviewed => "tenancy.break_glass_already_reviewed",
            Self::BreakGlassAlreadyTerminated => "tenancy.break_glass_already_terminated",
            Self::BreakGlassEntitlementDenied => "tenancy.break_glass_entitlement_denied",
            Self::InvalidBreakGlassTtl => "tenancy.invalid_break_glass_ttl",
            Self::BreakGlassQuorumNotMet { .. } => "tenancy.break_glass_quorum_not_met",
            Self::BreakGlassPolicyDowngrade { .. } => "tenancy.break_glass_policy_downgrade",
            Self::HierarchyCycleDetected => "tenancy.hierarchy_cycle_detected",
            Self::InvalidHierarchyParent => "tenancy.invalid_hierarchy_parent",
            Self::OrgUnitNotFound => "tenancy.org_unit_not_found",
            Self::DuplicateOrgUnit => "tenancy.duplicate_org_unit",
            Self::HierarchyDepthExceeded => "tenancy.hierarchy_depth_exceeded",
            Self::InvalidNetworkPrefix => "tenancy.invalid_network_prefix",
            Self::ResidencyViolation => "tenancy.residency_violation",
            Self::InvalidQuotaConfig => "tenancy.invalid_quota_config",
            Self::QuotaExceeded { .. } => "tenancy.quota_exceeded",
            Self::Conflict { .. } => "tenancy.conflict",
            Self::Repository(_) => "tenancy.repository_error",
        }
    }
}

impl fmt::Display for TenancyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field } => {
                write!(f, "tenancy: invalid canonical value for field `{field}`")
            }
            Self::CollectionLimitExceeded { field, max } => {
                write!(
                    f,
                    "tenancy: collection field `{field}` exceeds maximum bound of {max} entries"
                )
            }
            Self::NilTenantForbidden => {
                f.write_str("tenancy: nil tenant UUID is not permitted for concrete tenants")
            }
            Self::TenantNotFound => f.write_str("tenancy: tenant not found"),
            Self::TenantAlreadyExists => f.write_str("tenancy: tenant already exists"),
            Self::InvalidLifecycleTransition { from, to } => write!(
                f,
                "tenancy: invalid lifecycle transition from `{}` to `{}`",
                from.as_str(),
                to.as_str()
            ),
            Self::TenantNotActive { state } => write!(
                f,
                "tenancy: operation requires active tenant (found `{}`)",
                state.as_str()
            ),
            Self::OffboardingBlocked { reason } => write!(
                f,
                "tenancy: offboarding completion blocked (`{}`)",
                reason.as_str()
            ),
            Self::IdentityUnverified => {
                f.write_str("tenancy: unverified identity cannot establish tenant authority")
            }
            Self::StrongAuthRequired => {
                f.write_str("tenancy: phishing-resistant MFA or hardware attestation is required")
            }
            Self::TenantResolutionDenied => {
                f.write_str("tenancy: verified identity has no valid grant for requested tenant")
            }
            Self::CrossTenantAccessDenied => f.write_str("tenancy: cross-tenant access is denied"),
            Self::DelegationRevoked => f.write_str("tenancy: delegation grant has been revoked"),
            Self::DelegationExpired => {
                f.write_str("tenancy: delegation grant is expired or not yet active")
            }
            Self::DelegationScopeMismatch => {
                f.write_str("tenancy: delegation does not permit requested action or org unit")
            }
            Self::AiPrincipalForbidden => {
                f.write_str("tenancy: AI assistant principals are forbidden from this operation")
            }
            Self::HumanPrincipalRequired => {
                f.write_str("tenancy: operation requires a verified human principal")
            }
            Self::RequesterCannotApproveSelf => {
                f.write_str("tenancy: break-glass operator cannot approve their own session")
            }
            Self::BreakGlassAlreadyReviewed => {
                f.write_str("tenancy: break-glass session has already been reviewed")
            }
            Self::BreakGlassAlreadyTerminated => {
                f.write_str("tenancy: break-glass session has already terminated")
            }
            Self::BreakGlassEntitlementDenied => f.write_str(
                "tenancy: principal lacks active tenant-specific break-glass entitlement",
            ),
            Self::InvalidBreakGlassTtl => {
                f.write_str("tenancy: break-glass TTL is invalid or exceeds maximum bound")
            }
            Self::BreakGlassQuorumNotMet { required, distinct } => write!(
                f,
                "tenancy: break-glass post-hoc review quorum not met ({distinct}/{required})"
            ),
            Self::BreakGlassPolicyDowngrade { required, supplied } => write!(
                f,
                "tenancy: break-glass review policy quorum ({supplied}) is below tenant requirement ({required})"
            ),
            Self::HierarchyCycleDetected => {
                f.write_str("tenancy: organisation hierarchy contains a cycle")
            }
            Self::InvalidHierarchyParent => {
                f.write_str("tenancy: parent organisation unit does not exist or is invalid")
            }
            Self::OrgUnitNotFound => f.write_str("tenancy: organisation unit not found"),
            Self::DuplicateOrgUnit => f.write_str("tenancy: duplicate organisation unit id"),
            Self::HierarchyDepthExceeded => {
                f.write_str("tenancy: organisation hierarchy depth exceeds maximum bound")
            }
            Self::InvalidNetworkPrefix => f.write_str("tenancy: invalid CIDR network prefix"),
            Self::ResidencyViolation => {
                f.write_str("tenancy: region violates tenant data residency policy")
            }
            Self::InvalidQuotaConfig => f.write_str(
                "tenancy: quota configuration values must be strictly positive and consistent",
            ),
            Self::QuotaExceeded { dimension } => {
                write!(
                    f,
                    "tenancy: tenant quota exceeded (`{}`)",
                    dimension.as_str()
                )
            }
            Self::Conflict {
                expected_revision,
                actual_revision,
            } => write!(
                f,
                "tenancy: optimistic concurrency conflict (expected={expected_revision}, actual={actual_revision})"
            ),
            Self::Repository(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "tenancy: repository error: {safe}")
            }
        }
    }
}

impl core::error::Error for TenancyError {}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::format;

    use super::*;

    #[test]
    fn all_error_variants_have_unique_codes_and_escaped_display() {
        let cases = [
            TenancyError::InvalidIdentifier { field: "slug" },
            TenancyError::CollectionLimitExceeded {
                field: "prefixes",
                max: 256,
            },
            TenancyError::NilTenantForbidden,
            TenancyError::TenantNotFound,
            TenancyError::TenantAlreadyExists,
            TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Provisioning,
                to: TenantLifecycleState::Purged,
            },
            TenancyError::TenantNotActive {
                state: TenantLifecycleState::Suspended,
            },
            TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle,
            },
            TenancyError::IdentityUnverified,
            TenancyError::StrongAuthRequired,
            TenancyError::TenantResolutionDenied,
            TenancyError::CrossTenantAccessDenied,
            TenancyError::DelegationRevoked,
            TenancyError::DelegationExpired,
            TenancyError::DelegationScopeMismatch,
            TenancyError::AiPrincipalForbidden,
            TenancyError::HumanPrincipalRequired,
            TenancyError::RequesterCannotApproveSelf,
            TenancyError::BreakGlassAlreadyReviewed,
            TenancyError::BreakGlassAlreadyTerminated,
            TenancyError::BreakGlassEntitlementDenied,
            TenancyError::InvalidBreakGlassTtl,
            TenancyError::BreakGlassQuorumNotMet {
                required: 2,
                distinct: 1,
            },
            TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            },
            TenancyError::HierarchyCycleDetected,
            TenancyError::InvalidHierarchyParent,
            TenancyError::OrgUnitNotFound,
            TenancyError::DuplicateOrgUnit,
            TenancyError::HierarchyDepthExceeded,
            TenancyError::InvalidNetworkPrefix,
            TenancyError::ResidencyViolation,
            TenancyError::InvalidQuotaConfig,
            TenancyError::QuotaExceeded {
                dimension: QuotaDimension::IngestRate,
            },
            TenancyError::Conflict {
                expected_revision: 1,
                actual_revision: 2,
            },
            TenancyError::Repository(String::from("db\x1b[31m\r\nerr")),
        ];

        let mut codes = BTreeSet::new();
        for err in &cases {
            assert!(codes.insert(err.code()), "duplicate code {}", err.code());
            assert!(err.code().starts_with("tenancy."));
            let text = format!("{err}");
            assert!(text.starts_with("tenancy:"));
            assert!(!text.contains('\x1b'));
            assert!(!text.contains('\r'));
            assert!(!text.contains('\n'));
            let dyn_err: &dyn core::error::Error = err;
            assert!(dyn_err.source().is_none());
        }
        assert_eq!(codes.len(), cases.len());

        // Exercise remaining enum Display/as_str arms.
        assert_eq!(
            OffboardingBlockReason::MissingSignedEvidenceBundle.as_str(),
            "missing_signed_evidence_bundle"
        );
        assert_eq!(
            OffboardingBlockReason::MissingCompletionAudit.as_str(),
            "missing_completion_audit"
        );
        assert_eq!(
            OffboardingBlockReason::PlaceholderEvidenceDigest.as_str(),
            "placeholder_evidence_digest"
        );
        assert_eq!(
            OffboardingBlockReason::EvidenceDigestMismatch.as_str(),
            "evidence_digest_mismatch"
        );
        assert_eq!(
            OffboardingBlockReason::UntrustedVerifierContext.as_str(),
            "untrusted_verifier_context"
        );
        assert_eq!(
            OffboardingBlockReason::ActiveLegalHold.as_str(),
            "active_legal_hold"
        );
        assert_eq!(
            OffboardingBlockReason::ActiveRetentionObligation.as_str(),
            "active_retention_obligation"
        );
        assert_eq!(QuotaDimension::QueryRate.as_str(), "query_rate");
        assert_eq!(QuotaDimension::JobFanout.as_str(), "job_fanout");
        assert_eq!(QuotaDimension::PerHostRate.as_str(), "per_host_rate");
    }
}

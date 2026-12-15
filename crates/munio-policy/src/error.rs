//! Deterministic error taxonomy for `munio-policy`.

use std::fmt;

use munio_contracts::ids::format_escaped_bounded;
use munio_contracts::mcj1::Mcj1Error;
use munio_contracts::plan::PlanCodecError;
use munio_crypto::digest::DigestError;
use munio_kernel::KernelError;
use munio_kernel::merge::MergeError;

/// Deterministic error returned by policy parsing, compilation, pruning, and compliance operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// Policy document contract version did not match `munio.policy/0.1`.
    UnsupportedContractVersion {
        /// Observed contract version string.
        found: String,
    },
    /// Required identifier or key failed canonical format validation.
    InvalidIdentifier {
        /// Name of the offending field.
        field: &'static str,
        /// Sanitized offending value.
        value: String,
    },
    /// MCJ-1 parsing or canonical serialization failed.
    Mcj1(Mcj1Error),
    /// Document failed schema validation (missing/invalid field or type mismatch).
    InvalidDocument(String),
    /// Document declared a critical extension that this compiler does not understand.
    UnsupportedCriticalExtension(String),
    /// Setting referenced a resource schema that is not pinned in the revision.
    UnpinnedResourceSchema(String),
    /// Resolved resource implementation metadata did not match the compiled resource schema pin.
    ResourceSchemaPinMismatch {
        /// Canonical resource identifier.
        resource_id: String,
        /// Exact mismatch description.
        reason: String,
    },
    /// Cryptographic digest operation failed (e.g. FIPS 180-4 input length bound overflow).
    Digest(DigestError),
    /// Setting value carried an executable or interpolated expression forbidden by the data DSL.
    ForbiddenExecutableExpression(String),
    /// Setting referenced an unknown or invalid partial order for `most-restrictive`.
    UnknownPartialOrder(String),
    /// Target predicate exceeded depth or node bounds, or referenced an unpinned schema attribute.
    InvalidPredicate(String),
    /// Scope hierarchy contained a cycle, unknown parent, cross-tenant edge, or depth overflow.
    InvalidScopeTree(String),
    /// Cross-tenant reference was rejected before evaluation.
    CrossTenantViolation,
    /// Merge algebra rejected conflicting, duplicate, incomparable, or invalid contributions.
    Merge {
        /// Setting key where merge failed.
        setting_key: String,
        /// Underlying kernel merge error.
        source: MergeError,
    },
    /// OS mechanism ownership or coexistence conflict detected across assignments.
    MechanismOwnershipConflict {
        /// Setting key or payload type with competing owners.
        setting_key: String,
        /// Reason describing the conflicting mechanism pair.
        reason: String,
    },
    /// Auto-correct lifecycle mode was requested without explicit pre-existing authorization.
    AutoCorrectNotAuthorized,
    /// Drift interval or jitter configuration fell outside admitted bounds.
    InvalidDriftSchedule(String),
    /// Plan compilation or kernel verification failed.
    Kernel(KernelError),
    /// Plan codec error while constructing or encoding the compiled plan.
    PlanCodec(PlanCodecError),
    /// Three-way prune precondition (ownership ledger authenticity, scope, or observation) was
    /// missing, stale, or uncertain; all deletions blocked fail-closed.
    PrunePreconditionUncertain(String),
    /// Three-way prune compare-and-swap apply validation failed.
    PruneApplyConflict(String),
    /// Compliance pack admission or projection failed (blocked pack, missing rights record, or
    /// forbidden prose / certification claim).
    ComplianceAdmissionDenied(String),
    /// Bounded collection limit exceeded.
    BoundExceeded {
        /// Name of the bounded collection.
        collection: &'static str,
        /// Maximum admitted cardinality.
        max: usize,
        /// Observed cardinality.
        found: usize,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedContractVersion { found } => {
                let safe = format_escaped_bounded(found, 64);
                write!(f, "policy: unsupported contract version `{safe}`")
            }
            Self::InvalidIdentifier { field, value } => {
                let safe = format_escaped_bounded(value, 64);
                write!(f, "policy: invalid identifier for `{field}`: `{safe}`")
            }
            Self::Mcj1(err) => write!(f, "policy: {err}"),
            Self::InvalidDocument(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: invalid document: {safe}")
            }
            Self::UnsupportedCriticalExtension(ext) => {
                let safe = format_escaped_bounded(ext, 64);
                write!(f, "policy: unsupported critical extension `{safe}`")
            }
            Self::UnpinnedResourceSchema(res) => {
                let safe = format_escaped_bounded(res, 64);
                write!(f, "policy: unpinned resource schema `{safe}`")
            }
            Self::ResourceSchemaPinMismatch {
                resource_id,
                reason,
            } => {
                let safe_id = format_escaped_bounded(resource_id, 64);
                let safe_reason = format_escaped_bounded(reason, 128);
                write!(
                    f,
                    "policy: resource schema pin mismatch on `{safe_id}`: {safe_reason}"
                )
            }
            Self::Digest(err) => write!(f, "policy: digest error: {err}"),
            Self::ForbiddenExecutableExpression(key) => {
                let safe = format_escaped_bounded(key, 64);
                write!(
                    f,
                    "policy: forbidden executable or interpolated expression in setting `{safe}`"
                )
            }
            Self::UnknownPartialOrder(id) => {
                let safe = format_escaped_bounded(id, 64);
                write!(f, "policy: unknown partial order `{safe}`")
            }
            Self::InvalidPredicate(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: invalid target predicate: {safe}")
            }
            Self::InvalidScopeTree(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: invalid scope tree: {safe}")
            }
            Self::CrossTenantViolation => {
                f.write_str("policy: cross-tenant reference rejected before evaluation")
            }
            Self::Merge {
                setting_key,
                source,
            } => {
                let safe = format_escaped_bounded(setting_key, 64);
                write!(f, "policy: merge failed for setting `{safe}`: {source}")
            }
            Self::MechanismOwnershipConflict {
                setting_key,
                reason,
            } => {
                let safe_key = format_escaped_bounded(setting_key, 64);
                let safe_reason = format_escaped_bounded(reason, 128);
                write!(
                    f,
                    "policy: mechanism ownership conflict on `{safe_key}`: {safe_reason}"
                )
            }
            Self::AutoCorrectNotAuthorized => f.write_str(
                "policy: auto-correct mode requires explicit pre-existing authorization",
            ),
            Self::InvalidDriftSchedule(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: invalid drift schedule: {safe}")
            }
            Self::Kernel(err) => write!(f, "policy: {err}"),
            Self::PlanCodec(err) => write!(f, "policy: {err}"),
            Self::PrunePreconditionUncertain(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: prune precondition uncertain: {safe}")
            }
            Self::PruneApplyConflict(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: prune apply conflict: {safe}")
            }
            Self::ComplianceAdmissionDenied(msg) => {
                let safe = format_escaped_bounded(msg, 128);
                write!(f, "policy: compliance admission denied: {safe}")
            }
            Self::BoundExceeded {
                collection,
                max,
                found,
            } => write!(
                f,
                "policy: `{collection}` length {found} exceeds maximum {max}"
            ),
        }
    }
}

impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Mcj1(err) => Some(err),
            Self::Digest(err) => Some(err),
            Self::Merge { source, .. } => Some(source),
            Self::Kernel(err) => Some(err),
            Self::PlanCodec(err) => Some(err),
            Self::UnsupportedContractVersion { .. }
            | Self::InvalidIdentifier { .. }
            | Self::InvalidDocument(_)
            | Self::UnsupportedCriticalExtension(_)
            | Self::UnpinnedResourceSchema(_)
            | Self::ResourceSchemaPinMismatch { .. }
            | Self::ForbiddenExecutableExpression(_)
            | Self::UnknownPartialOrder(_)
            | Self::InvalidPredicate(_)
            | Self::InvalidScopeTree(_)
            | Self::CrossTenantViolation
            | Self::MechanismOwnershipConflict { .. }
            | Self::AutoCorrectNotAuthorized
            | Self::InvalidDriftSchedule(_)
            | Self::PrunePreconditionUncertain(_)
            | Self::PruneApplyConflict(_)
            | Self::ComplianceAdmissionDenied(_)
            | Self::BoundExceeded { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_covers_all_variants() {
        let variants = [
            PolicyError::UnsupportedContractVersion {
                found: "munio.policy/9.9".to_owned(),
            },
            PolicyError::InvalidIdentifier {
                field: "policy_id",
                value: "bad id".to_owned(),
            },
            PolicyError::Mcj1(Mcj1Error::TrailingData),
            PolicyError::InvalidDocument("missing settings".to_owned()),
            PolicyError::UnsupportedCriticalExtension("ext.unknown/1".to_owned()),
            PolicyError::UnpinnedResourceSchema("res.firewall/1".to_owned()),
            PolicyError::ResourceSchemaPinMismatch {
                resource_id: "res.firewall/1".to_owned(),
                reason: "schema_digest mismatch".to_owned(),
            },
            PolicyError::Digest(DigestError::InputTooLong),
            PolicyError::ForbiddenExecutableExpression("ssh.banner".to_owned()),
            PolicyError::UnknownPartialOrder("po.tls".to_owned()),
            PolicyError::InvalidPredicate("depth exceeded".to_owned()),
            PolicyError::InvalidScopeTree("cycle detected".to_owned()),
            PolicyError::CrossTenantViolation,
            PolicyError::Merge {
                setting_key: "tls.min_version".to_owned(),
                source: MergeError::IncomparableValues,
            },
            PolicyError::MechanismOwnershipConflict {
                setting_key: "bitlocker.recovery".to_owned(),
                reason: "gp and mdm both claim ownership".to_owned(),
            },
            PolicyError::AutoCorrectNotAuthorized,
            PolicyError::InvalidDriftSchedule("interval zero".to_owned()),
            PolicyError::Kernel(KernelError::EmptyActionList),
            PolicyError::PlanCodec(PlanCodecError::EmptyActionList),
            PolicyError::PrunePreconditionUncertain("ledger signature invalid".to_owned()),
            PolicyError::PruneApplyConflict("observed revision drifted".to_owned()),
            PolicyError::ComplianceAdmissionDenied("pack blocked".to_owned()),
            PolicyError::BoundExceeded {
                collection: "settings",
                max: 256,
                found: 257,
            },
        ];
        for err in variants {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn error_source_exposes_wrapped_causes_and_returns_none_for_leaves() {
        use std::error::Error as _;

        let mcj1 = PolicyError::Mcj1(Mcj1Error::TrailingData);
        assert!(
            mcj1.source()
                .and_then(|s| s.downcast_ref::<Mcj1Error>())
                .is_some()
        );

        let digest = PolicyError::Digest(DigestError::InputTooLong);
        assert!(
            digest
                .source()
                .and_then(|s| s.downcast_ref::<DigestError>())
                .is_some()
        );

        let merge = PolicyError::Merge {
            setting_key: "tls.min_version".to_owned(),
            source: MergeError::IncomparableValues,
        };
        assert!(
            merge
                .source()
                .and_then(|s| s.downcast_ref::<MergeError>())
                .is_some()
        );

        let kernel = PolicyError::Kernel(KernelError::EmptyActionList);
        assert!(
            kernel
                .source()
                .and_then(|s| s.downcast_ref::<KernelError>())
                .is_some()
        );

        let plan_codec = PolicyError::PlanCodec(PlanCodecError::EmptyActionList);
        assert!(
            plan_codec
                .source()
                .and_then(|s| s.downcast_ref::<PlanCodecError>())
                .is_some()
        );

        assert!(PolicyError::CrossTenantViolation.source().is_none());
        assert!(PolicyError::AutoCorrectNotAuthorized.source().is_none());
        assert!(
            PolicyError::InvalidDocument("bad".to_owned())
                .source()
                .is_none()
        );
    }
}

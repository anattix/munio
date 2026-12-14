//! Typed error definitions and stable CLI exit-code mapping for `munio-inventory`.

use std::fmt;

use munio_contracts::ids::{MunioExitCode, format_escaped_bounded};

/// Maximum displayed characters for untrusted strings embedded in diagnostic messages.
const MAX_DIAG_CHARS: usize = 64;

/// Deterministic error returned by `munio-inventory` domain operations.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InventoryError {
    /// Asset identifier was not a canonical non-nil lowercase UUID (`8-4-4-4-12`).
    InvalidAssetId,
    /// Nil tenant identifier is forbidden for tenant-scoped inventory operations.
    NilTenant,
    /// Resource tenant identifier did not match the caller's tenant context.
    TenantMismatch,
    /// Required domain field failed structural or range validation.
    InvalidField {
        /// Name of the offending field.
        field: &'static str,
        /// Static validation detail.
        detail: &'static str,
    },
    /// Referenced tenant is not provisioned in the inventory store.
    TenantNotFound(String),
    /// Referenced asset does not exist in the specified tenant.
    AssetNotFound(String),
    /// Referenced asset is quarantined and excluded from targeting and evidence attribution.
    AssetQuarantined(String),
    /// Referenced asset is not in an active ingestible lifecycle state.
    AssetInactive(String),
    /// Snapshot ingestion requires an authenticated source.
    UnauthenticatedIngest,
    /// Bounded collection or payload limit was exceeded.
    LimitExceeded {
        /// Name of the bounded limit.
        limit: &'static str,
        /// Maximum permitted count or size.
        max: usize,
        /// Observed count or size.
        found: usize,
    },
    /// Entity with the same canonical identifier already exists in the tenant.
    DuplicateEntity {
        /// Entity category.
        kind: &'static str,
        /// Conflicting identifier.
        id: String,
    },
    /// Requested identity adjudication violates merge/split or quarantine preconditions.
    AdjudicationConflict(&'static str),
    /// Saved query or dynamic group evaluation exceeded its safety governor limits.
    QueryGovernorExceeded {
        /// Exceeded governor metric.
        metric: &'static str,
        /// Configured ceiling.
        limit: usize,
        /// Observed count or depth.
        observed: usize,
    },
    /// OpenGraph JSON serialization or import validation failed.
    GraphFormat(&'static str),
    /// Building or validating the Evidence 0.2 record for OCSF 5001 projection failed.
    EvidenceProjection(String),
}

impl InventoryError {
    /// Map this error to the stable Munio CLI exit code registry.
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::InvalidAssetId
            | Self::NilTenant
            | Self::InvalidField { .. }
            | Self::LimitExceeded { .. }
            | Self::GraphFormat(_)
            | Self::EvidenceProjection(_) => MunioExitCode::ValidationError,
            Self::TenantMismatch | Self::UnauthenticatedIngest => MunioExitCode::AuthDenied,
            Self::TenantNotFound(_) | Self::AssetNotFound(_) => MunioExitCode::NotFound,
            Self::DuplicateEntity { .. } | Self::AdjudicationConflict(_) => MunioExitCode::Conflict,
            Self::AssetQuarantined(_)
            | Self::AssetInactive(_)
            | Self::QueryGovernorExceeded { .. } => MunioExitCode::PolicyRefused,
        }
    }
}

impl fmt::Display for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAssetId => f.write_str(
                "inventory: asset id must be a canonical non-nil lowercase UUID (8-4-4-4-12)",
            ),
            Self::NilTenant => {
                f.write_str("inventory: nil tenant id is forbidden for inventory operations")
            }
            Self::TenantMismatch => {
                f.write_str("inventory: tenant id mismatch across inventory boundary")
            }
            Self::InvalidField { field, detail } => {
                write!(f, "inventory: invalid field `{field}`: {detail}")
            }
            Self::TenantNotFound(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                write!(f, "inventory: tenant `{safe}` not found")
            }
            Self::AssetNotFound(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                write!(f, "inventory: asset `{safe}` not found")
            }
            Self::AssetQuarantined(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                write!(
                    f,
                    "inventory: asset `{safe}` is quarantined from targeting and evidence attribution"
                )
            }
            Self::AssetInactive(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                write!(f, "inventory: asset `{safe}` is not active")
            }
            Self::UnauthenticatedIngest => {
                f.write_str("inventory: snapshot ingestion requires an authenticated source")
            }
            Self::LimitExceeded { limit, max, found } => {
                write!(f, "inventory: limit `{limit}` exceeded ({found} > {max})")
            }
            Self::DuplicateEntity { kind, id } => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                write!(f, "inventory: duplicate {kind} `{safe}`")
            }
            Self::AdjudicationConflict(detail) => {
                write!(f, "inventory: identity adjudication conflict: {detail}")
            }
            Self::QueryGovernorExceeded {
                metric,
                limit,
                observed,
            } => write!(
                f,
                "inventory: query governor exceeded on `{metric}` ({observed} > {limit})"
            ),
            Self::GraphFormat(detail) => {
                write!(f, "inventory: OpenGraph format error: {detail}")
            }
            Self::EvidenceProjection(detail) => {
                let safe = format_escaped_bounded(detail, MAX_DIAG_CHARS);
                write!(f, "inventory: evidence projection failed: {safe}")
            }
        }
    }
}

impl fmt::Debug for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAssetId => f.write_str("InvalidAssetId"),
            Self::NilTenant => f.write_str("NilTenant"),
            Self::TenantMismatch => f.write_str("TenantMismatch"),
            Self::InvalidField { field, detail } => f
                .debug_struct("InvalidField")
                .field("field", field)
                .field("detail", detail)
                .finish(),
            Self::TenantNotFound(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                f.debug_tuple("TenantNotFound").field(&safe).finish()
            }
            Self::AssetNotFound(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                f.debug_tuple("AssetNotFound").field(&safe).finish()
            }
            Self::AssetQuarantined(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                f.debug_tuple("AssetQuarantined").field(&safe).finish()
            }
            Self::AssetInactive(id) => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                f.debug_tuple("AssetInactive").field(&safe).finish()
            }
            Self::UnauthenticatedIngest => f.write_str("UnauthenticatedIngest"),
            Self::LimitExceeded { limit, max, found } => f
                .debug_struct("LimitExceeded")
                .field("limit", limit)
                .field("max", max)
                .field("found", found)
                .finish(),
            Self::DuplicateEntity { kind, id } => {
                let safe = format_escaped_bounded(id, MAX_DIAG_CHARS);
                f.debug_struct("DuplicateEntity")
                    .field("kind", kind)
                    .field("id", &safe)
                    .finish()
            }
            Self::AdjudicationConflict(detail) => {
                f.debug_tuple("AdjudicationConflict").field(detail).finish()
            }
            Self::QueryGovernorExceeded {
                metric,
                limit,
                observed,
            } => f
                .debug_struct("QueryGovernorExceeded")
                .field("metric", metric)
                .field("limit", limit)
                .field("observed", observed)
                .finish(),
            Self::GraphFormat(detail) => f.debug_tuple("GraphFormat").field(detail).finish(),
            Self::EvidenceProjection(detail) => {
                let safe = format_escaped_bounded(detail, MAX_DIAG_CHARS);
                f.debug_tuple("EvidenceProjection").field(&safe).finish()
            }
        }
    }
}

impl std::error::Error for InventoryError {}

//! Typed error taxonomy for secrets custody, storage key wrapping, PKI issuance, and providers.

use core::fmt;

use munio_contracts::ids::MunioExitCode;
use munio_custody::protection::ProtectedSealError;

use crate::health::CustodyHealthState;
use crate::reference::CustodyDomain;

/// Fail-closed error returned across `munio-secrets` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretsError {
    /// A [`crate::reference::SecretRef`] failed structural or canonical validation.
    InvalidSecretRef(&'static str),
    /// A caller attempted to access a custody domain forbidden to the management plane.
    ForbiddenCustodyDomain {
        /// Custody domain targeted by the caller.
        domain: CustodyDomain,
        /// Reason the domain is inaccessible.
        reason: &'static str,
    },
    /// Raw secret material was detected on a non-secret surface (CLI, plan, or evidence).
    SecretExposureDetected(&'static str),
    /// The secrets backend is not in an operational health state; static fallback is forbidden.
    CustodyUnavailable {
        /// Observed health state blocking secret-dependent work.
        state: CustodyHealthState,
        /// Diagnostic detail without secret values.
        reason: &'static str,
    },
    /// Auto-unseal configuration contains a direct or transitive circular dependency.
    CircularAutoUnseal(&'static str),
    /// Backup restore prerequisites (surviving seal keys plus independent tenant trust recovery)
    /// are not satisfied.
    RecoveryRequirementUnmet(&'static str),
    /// Workload authentication or AppRole bootstrap policy was violated.
    AuthPolicyViolation(&'static str),
    /// Workload lease or wrapped token has expired.
    LeaseExpired,
    /// Workload lease has been explicitly revoked.
    LeaseRevoked,
    /// Single-use response-wrapped bootstrap token has already been unwrapped.
    TokenAlreadyUnwrapped,
    /// Authenticated caller tenant does not match the requested resource tenant.
    TenantMismatch,
    /// Authenticated caller is not authorized for the requested purpose or path prefix.
    PathNotAuthorized(&'static str),
    /// A protected payload class cannot be wrapped raw; it must arrive already `mne3`-sealed.
    ProtectedClassRequiresMne3,
    /// Protected-payload escrow sealing failed at the `munio-custody` boundary.
    Protection(ProtectedSealError),
    /// Convergent encryption is explicitly forbidden for storage encryption.
    ConvergentEncryptionForbidden,
    /// Referenced storage KEK version does not exist or is below the minimum decryption version.
    KeyVersionUnavailable(u64),
    /// Active storage KEK version has reached or exceeded its automatic rotation cadence and must
    /// be rotated before encrypting new objects.
    KeyRotationRequired(u64),
    /// Referenced storage KEK version has been irreversibly destroyed.
    KeyVersionDestroyed(u64),
    /// Key retirement or destruction lacks required dependency and restore verification approval.
    KeyRetirementUnapproved(&'static str),
    /// Underlying AEAD authentication, DEK length, HKDF, or entropy integrity check failed.
    StorageIntegrityFailure(&'static str),
    /// Wrapped storage object revision did not match the caller's expected authoritative revision
    /// or a monotonic version/revision counter overflowed.
    StorageRevisionConflict(&'static str),
    /// Storage KEK ring configuration or input parameter violated a closed validation invariant.
    StorageConfigurationError(&'static str),
    /// PKI issuance request violated SAN, EKU, CA, TTL, or key-generation constraints.
    PkiConstraintViolation(&'static str),
    /// Session revalidation failed on trust-bundle epoch, revocation, RLS tenant, or expiry.
    SessionRevalidationFailed(&'static str),
    /// Provider adapter has not been qualified for the requested version or feature.
    ProviderNotQualified(&'static str),
    /// Offline custody profile refused an online provider call.
    OfflineCallForbidden(&'static str),
    /// Underlying transport request or response decoding failed.
    TransportFailure(&'static str),
    /// Requested secret or key identifier does not exist.
    NotFound,
}

impl SecretsError {
    /// Canonical machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidSecretRef(_) => "invalid_secret_ref",
            Self::ForbiddenCustodyDomain { .. } => "forbidden_custody_domain",
            Self::SecretExposureDetected(_) => "secret_exposure_detected",
            Self::CustodyUnavailable { .. } => "custody_unavailable",
            Self::CircularAutoUnseal(_) => "circular_auto_unseal",
            Self::RecoveryRequirementUnmet(_) => "recovery_requirement_unmet",
            Self::AuthPolicyViolation(_) => "auth_policy_violation",
            Self::LeaseExpired => "lease_expired",
            Self::LeaseRevoked => "lease_revoked",
            Self::TokenAlreadyUnwrapped => "token_already_unwrapped",
            Self::TenantMismatch => "tenant_mismatch",
            Self::PathNotAuthorized(_) => "path_not_authorized",
            Self::ProtectedClassRequiresMne3 => "protected_class_requires_mne3",
            Self::Protection(err) => err.code(),
            Self::ConvergentEncryptionForbidden => "convergent_encryption_forbidden",
            Self::KeyVersionUnavailable(_) => "key_version_unavailable",
            Self::KeyRotationRequired(_) => "key_rotation_required",
            Self::KeyVersionDestroyed(_) => "key_version_destroyed",
            Self::KeyRetirementUnapproved(_) => "key_retirement_unapproved",
            Self::StorageIntegrityFailure(_) => "storage_integrity_failure",
            Self::StorageRevisionConflict(_) => "storage_revision_conflict",
            Self::StorageConfigurationError(_) => "storage_configuration_error",
            Self::PkiConstraintViolation(_) => "pki_constraint_violation",
            Self::SessionRevalidationFailed(_) => "session_revalidation_failed",
            Self::ProviderNotQualified(_) => "provider_not_qualified",
            Self::OfflineCallForbidden(_) => "offline_call_forbidden",
            Self::TransportFailure(_) => "transport_failure",
            Self::NotFound => "secret_not_found",
        }
    }

    /// Canonical CLI exit code for this custody error.
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::InvalidSecretRef(_)
            | Self::CircularAutoUnseal(_)
            | Self::PkiConstraintViolation(_)
            | Self::ConvergentEncryptionForbidden
            | Self::StorageConfigurationError(_) => MunioExitCode::ValidationError,
            Self::NotFound | Self::KeyVersionUnavailable(_) => MunioExitCode::NotFound,
            Self::ForbiddenCustodyDomain { .. }
            | Self::AuthPolicyViolation(_)
            | Self::LeaseExpired
            | Self::LeaseRevoked
            | Self::TokenAlreadyUnwrapped
            | Self::TenantMismatch
            | Self::PathNotAuthorized(_)
            | Self::SessionRevalidationFailed(_) => MunioExitCode::AuthDenied,
            Self::StorageRevisionConflict(_) | Self::KeyVersionDestroyed(_) => {
                MunioExitCode::Conflict
            }
            Self::KeyRetirementUnapproved(_)
            | Self::KeyRotationRequired(_)
            | Self::SecretExposureDetected(_)
            | Self::ProviderNotQualified(_)
            | Self::OfflineCallForbidden(_)
            | Self::RecoveryRequirementUnmet(_) => MunioExitCode::PolicyRefused,
            Self::ProtectedClassRequiresMne3 => MunioExitCode::CryptoProfileUnavailable,
            Self::Protection(err) => err.exit_code(),
            Self::CustodyUnavailable { .. }
            | Self::TransportFailure(_)
            | Self::StorageIntegrityFailure(_) => MunioExitCode::GeneralError,
        }
    }
}

impl From<ProtectedSealError> for SecretsError {
    fn from(value: ProtectedSealError) -> Self {
        Self::Protection(value)
    }
}

impl fmt::Display for SecretsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretRef(msg) => write!(f, "invalid secret reference: {msg}"),
            Self::ForbiddenCustodyDomain { domain, reason } => {
                write!(f, "forbidden custody domain {}: {reason}", domain.as_str())
            }
            Self::SecretExposureDetected(msg) => {
                write!(f, "secret material detected on non-secret surface: {msg}")
            }
            Self::CustodyUnavailable { state, reason } => {
                write!(f, "custody unavailable ({}): {reason}", state.as_str())
            }
            Self::CircularAutoUnseal(msg) => write!(f, "circular auto-unseal dependency: {msg}"),
            Self::RecoveryRequirementUnmet(msg) => {
                write!(f, "backup recovery requirement unmet: {msg}")
            }
            Self::AuthPolicyViolation(msg) => write!(f, "workload auth policy violation: {msg}"),
            Self::LeaseExpired => f.write_str("workload lease or wrapped token has expired"),
            Self::LeaseRevoked => f.write_str("workload lease has been revoked"),
            Self::TokenAlreadyUnwrapped => {
                f.write_str("single-use response-wrapped token was already unwrapped")
            }
            Self::TenantMismatch => {
                f.write_str("caller tenant does not match target resource tenant")
            }
            Self::PathNotAuthorized(msg) => write!(f, "secret path not authorized: {msg}"),
            Self::ProtectedClassRequiresMne3 => f.write_str(
                "protected payload class must be mne3-sealed before storage encryption wrapping",
            ),
            Self::Protection(err) => write!(f, "custody protection failure: {err}"),
            Self::ConvergentEncryptionForbidden => {
                f.write_str("convergent storage encryption is forbidden")
            }
            Self::KeyVersionUnavailable(version) => {
                write!(f, "storage key version {version} is unavailable")
            }
            Self::KeyRotationRequired(version) => {
                write!(
                    f,
                    "storage key version {version} has exceeded its auto-rotation period and must be rotated"
                )
            }
            Self::KeyVersionDestroyed(version) => {
                write!(
                    f,
                    "storage key version {version} has been irreversibly destroyed"
                )
            }
            Self::KeyRetirementUnapproved(msg) => {
                write!(f, "storage key retirement unapproved: {msg}")
            }
            Self::StorageIntegrityFailure(msg) => {
                write!(f, "storage integrity failure: {msg}")
            }
            Self::StorageRevisionConflict(msg) => {
                write!(f, "storage revision conflict: {msg}")
            }
            Self::StorageConfigurationError(msg) => {
                write!(f, "storage configuration error: {msg}")
            }
            Self::PkiConstraintViolation(msg) => {
                write!(f, "PKI issuance constraint violation: {msg}")
            }
            Self::SessionRevalidationFailed(msg) => {
                write!(f, "session revalidation failed: {msg}")
            }
            Self::ProviderNotQualified(msg) => write!(f, "secrets provider not qualified: {msg}"),
            Self::OfflineCallForbidden(msg) => {
                write!(f, "offline custody profile forbids online call: {msg}")
            }
            Self::TransportFailure(msg) => write!(f, "secrets transport failure: {msg}"),
            Self::NotFound => f.write_str("requested secret or key was not found"),
        }
    }
}

impl std::error::Error for SecretsError {}

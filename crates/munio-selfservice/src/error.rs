//! Error taxonomy, stable denial reason codes, and CLI exit-code mapping for `munio-selfservice`.

use alloc::string::String;
use core::fmt;

use munio_contracts::ids::{MunioExitCode, format_escaped_bounded};
use munio_contracts::mcj1::Mcj1Error;
use munio_crypto::digest::DigestError;
use munio_crypto::registry::CryptoPolicyError;
use munio_crypto::verify::{PolicyVerifyError, VerifyError};
use munio_kernel::KernelError;

/// Maximum escaped byte length rendered for untrusted identifiers inside error messages.
const MAX_ERROR_DISPLAY_BYTES: usize = 64;

/// Stable, locale-independent machine denial reason code projected onto portal request views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SelfServiceDenialCode {
    /// Request or object crossed a tenant boundary.
    TenantMismatch,
    /// Authenticated user does not hold an active `available` entitlement for the item.
    NotEntitled,
    /// An active `prohibited` assignment or device restriction denies installation.
    ProhibitedByPolicy,
    /// Target, execution context, and host class form an unsupported combination.
    UnsupportedHostCombination,
    /// Catalog item requires enterprise directory authentication.
    DirectoryAuthRequired,
    /// Offline catalog cache is read-only and cannot initiate new installations.
    OfflineCacheReadOnly,
    /// Requesting user attempted to approve their own request.
    SelfApprovalForbidden,
    /// Distinct independent approvers did not meet the required quorum threshold.
    InsufficientApprovalQuorum,
    /// Approval lacked independent tenant authority (for example, UI click-only approval).
    ApprovalNotIndependent,
    /// Signer principal is not uniquely authorized for the requested tenant and signer purpose.
    UnauthorizedSigner,
    /// Cryptographic policy or composite signature verification failed.
    SignatureVerificationFailed,
    /// Active authenticated session does not match the session bound to the request or cache.
    SessionMismatch,
    /// Entitlement was revoked between request submission, approval, and execution.
    EntitlementRevoked,
    /// Entitlement or catalog item revision changed after request submission.
    StaleRevision,
    /// Requested execution window is closed at the evaluation timestamp.
    WindowClosed,
    /// Assignment deadline has already passed.
    DeadlinePassed,
    /// Issued execution dispatch permit was revoked or invalidated.
    PermitRevoked,
    /// Issued execution dispatch permit expired before execution began.
    PermitExpired,
    /// Offline catalog cache generation did not strictly advance past the previous snapshot.
    CacheRollbackDetected,
    /// Post-restart completion evidence was required but absent or unverified.
    PostRestartEvidenceRequired,
    /// Repository or evaluation capacity ceiling was reached.
    CapacityExceeded,
    /// Conflicting assignments matched with equal precedence and no admitted tie-breaker.
    AssignmentConflict,
    /// Requested portal state transition is invalid from the current state.
    InvalidTransition,
    /// Request execution failed or postcondition verification did not succeed.
    ExecutionFailed,
    /// Request was administratively denied.
    AdministrativeDenial,
}

impl SelfServiceDenialCode {
    /// All denial reason codes in canonical order.
    pub const ALL: [Self; 25] = [
        Self::TenantMismatch,
        Self::NotEntitled,
        Self::ProhibitedByPolicy,
        Self::UnsupportedHostCombination,
        Self::DirectoryAuthRequired,
        Self::OfflineCacheReadOnly,
        Self::SelfApprovalForbidden,
        Self::InsufficientApprovalQuorum,
        Self::ApprovalNotIndependent,
        Self::UnauthorizedSigner,
        Self::SignatureVerificationFailed,
        Self::SessionMismatch,
        Self::EntitlementRevoked,
        Self::StaleRevision,
        Self::WindowClosed,
        Self::DeadlinePassed,
        Self::PermitRevoked,
        Self::PermitExpired,
        Self::CacheRollbackDetected,
        Self::PostRestartEvidenceRequired,
        Self::CapacityExceeded,
        Self::AssignmentConflict,
        Self::InvalidTransition,
        Self::ExecutionFailed,
        Self::AdministrativeDenial,
    ];

    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TenantMismatch => "tenant-mismatch",
            Self::NotEntitled => "not-entitled",
            Self::ProhibitedByPolicy => "prohibited-by-policy",
            Self::UnsupportedHostCombination => "unsupported-host-combination",
            Self::DirectoryAuthRequired => "directory-auth-required",
            Self::OfflineCacheReadOnly => "offline-cache-read-only",
            Self::SelfApprovalForbidden => "self-approval-forbidden",
            Self::InsufficientApprovalQuorum => "insufficient-approval-quorum",
            Self::ApprovalNotIndependent => "approval-not-independent",
            Self::UnauthorizedSigner => "unauthorized-signer",
            Self::SignatureVerificationFailed => "signature-verification-failed",
            Self::SessionMismatch => "session-mismatch",
            Self::EntitlementRevoked => "entitlement-revoked",
            Self::StaleRevision => "stale-revision",
            Self::WindowClosed => "window-closed",
            Self::DeadlinePassed => "deadline-passed",
            Self::PermitRevoked => "permit-revoked",
            Self::PermitExpired => "permit-expired",
            Self::CacheRollbackDetected => "cache-rollback-detected",
            Self::PostRestartEvidenceRequired => "post-restart-evidence-required",
            Self::CapacityExceeded => "capacity-exceeded",
            Self::AssignmentConflict => "assignment-conflict",
            Self::InvalidTransition => "invalid-transition",
            Self::ExecutionFailed => "execution-failed",
            Self::AdministrativeDenial => "administrative-denial",
        }
    }

    /// Parse a canonical lowercase wire denial reason code.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tenant-mismatch" => Some(Self::TenantMismatch),
            "not-entitled" => Some(Self::NotEntitled),
            "prohibited-by-policy" => Some(Self::ProhibitedByPolicy),
            "unsupported-host-combination" => Some(Self::UnsupportedHostCombination),
            "directory-auth-required" => Some(Self::DirectoryAuthRequired),
            "offline-cache-read-only" => Some(Self::OfflineCacheReadOnly),
            "self-approval-forbidden" => Some(Self::SelfApprovalForbidden),
            "insufficient-approval-quorum" => Some(Self::InsufficientApprovalQuorum),
            "approval-not-independent" => Some(Self::ApprovalNotIndependent),
            "unauthorized-signer" => Some(Self::UnauthorizedSigner),
            "signature-verification-failed" => Some(Self::SignatureVerificationFailed),
            "session-mismatch" => Some(Self::SessionMismatch),
            "entitlement-revoked" => Some(Self::EntitlementRevoked),
            "stale-revision" => Some(Self::StaleRevision),
            "window-closed" => Some(Self::WindowClosed),
            "deadline-passed" => Some(Self::DeadlinePassed),
            "permit-revoked" => Some(Self::PermitRevoked),
            "permit-expired" => Some(Self::PermitExpired),
            "cache-rollback-detected" => Some(Self::CacheRollbackDetected),
            "post-restart-evidence-required" => Some(Self::PostRestartEvidenceRequired),
            "capacity-exceeded" => Some(Self::CapacityExceeded),
            "assignment-conflict" => Some(Self::AssignmentConflict),
            "invalid-transition" => Some(Self::InvalidTransition),
            "execution-failed" => Some(Self::ExecutionFailed),
            "administrative-denial" => Some(Self::AdministrativeDenial),
            _ => None,
        }
    }
}

/// Deterministic error returned by `munio-selfservice` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelfServiceError {
    /// A required field failed canonical identifier, bounded text, or invariant validation.
    InvalidField {
        /// Name of the offending field.
        field: &'static str,
    },
    /// Cross-tenant access or mixing of tenant-scoped objects was attempted.
    TenantMismatch,
    /// Authenticated session does not match the expected user, device, or session binding.
    SessionMismatch,
    /// Directory authentication cannot be used to claim local administrator privilege.
    LocalAdminNotConferred,
    /// Catalog item requires an enterprise directory-authenticated session.
    DirectoryAuthRequired,
    /// User is not entitled to request or execute the catalog item.
    NotEntitled,
    /// An active `prohibited` assignment or device security restriction blocks installation.
    Prohibited {
        /// Identifier of the blocking assignment.
        assignment_id: String,
    },
    /// Target kind, execution context, and host class form an unsupported combination.
    UnsupportedHostCombination {
        /// Static diagnostic reason describing why the combination is unsupported.
        reason: &'static str,
    },
    /// Two matching assignments conflicted at the same precedence without an admitted rule.
    AssignmentConflict {
        /// First conflicting assignment identifier.
        first_assignment_id: String,
        /// Second conflicting assignment identifier.
        second_assignment_id: String,
    },
    /// Offline catalog cache permits read-only inspection only and cannot start installations.
    OfflineCacheReadOnly,
    /// Requesting principal attempted to self-approve their own request.
    SelfApprovalForbidden,
    /// Approval lacked independent tenant authority (for example, management UI click only).
    ApprovalNotIndependent,
    /// Signer principal is not uniquely authorized in the tenant signer roster for the required
    /// purpose.
    UnauthorizedSigner,
    /// Cryptographic policy refused the signature profile, suite, domain, or witness.
    CryptoPolicy(CryptoPolicyError),
    /// Strict composite co-signature verification failed.
    SignatureVerify(VerifyError),
    /// Kernel quorum evaluation failed.
    KernelQuorum(KernelError),
    /// Entitlement was revoked between checkpoints.
    EntitlementRevoked,
    /// Entitlement, catalog item, or request digest revision changed since capture.
    StaleRevision,
    /// Schedule window is closed at the evaluation timestamp.
    WindowClosed,
    /// Assignment deadline has already passed.
    DeadlinePassed,
    /// Issued execution dispatch permit was revoked or no longer matches the active request state.
    PermitRevoked,
    /// Issued execution dispatch permit expired before consumption.
    PermitExpired,
    /// Incoming offline catalog cache generation did not strictly advance past the previous
    /// session snapshot generation.
    CacheRollbackDetected,
    /// Repository update attempted to mutate embedded `(tenant_id, request_id, user_id)` ownership
    /// keys.
    OwnershipInvariantViolation,
    /// Completion of a restart-requiring request lacked verified post-restart confirmation.
    PostRestartEvidenceRequired,
    /// Requested state transition is not allowed from the current state.
    InvalidStateTransition {
        /// Current state wire name.
        from: &'static str,
        /// Attempted target state wire name.
        to: &'static str,
    },
    /// Bounded collection or repository limit was exceeded.
    CapacityExceeded {
        /// Resource whose ceiling was reached.
        resource: &'static str,
        /// Maximum permitted count.
        limit: usize,
    },
    /// Duplicate request identifier already exists in the repository.
    DuplicateRequestId {
        /// Conflicting request identifier.
        request_id: String,
    },
    /// Requested record was not found within the caller's authorized scope.
    NotFound,
    /// Canonical MCJ-1 encoding failed.
    Mcj1(Mcj1Error),
    /// Cryptographic digest calculation failed.
    Digest(DigestError),
}

impl SelfServiceError {
    /// Map this error to its stable [`SelfServiceDenialCode`] when representing a request denial.
    #[must_use]
    pub const fn denial_code(&self) -> Option<SelfServiceDenialCode> {
        match self {
            Self::TenantMismatch => Some(SelfServiceDenialCode::TenantMismatch),
            Self::SessionMismatch => Some(SelfServiceDenialCode::SessionMismatch),
            Self::DirectoryAuthRequired => Some(SelfServiceDenialCode::DirectoryAuthRequired),
            Self::NotEntitled => Some(SelfServiceDenialCode::NotEntitled),
            Self::Prohibited { .. } => Some(SelfServiceDenialCode::ProhibitedByPolicy),
            Self::UnsupportedHostCombination { .. } => {
                Some(SelfServiceDenialCode::UnsupportedHostCombination)
            }
            Self::AssignmentConflict { .. } => Some(SelfServiceDenialCode::AssignmentConflict),
            Self::OfflineCacheReadOnly => Some(SelfServiceDenialCode::OfflineCacheReadOnly),
            Self::SelfApprovalForbidden => Some(SelfServiceDenialCode::SelfApprovalForbidden),
            Self::ApprovalNotIndependent => Some(SelfServiceDenialCode::ApprovalNotIndependent),
            Self::UnauthorizedSigner => Some(SelfServiceDenialCode::UnauthorizedSigner),
            Self::CryptoPolicy(_) | Self::SignatureVerify(_) => {
                Some(SelfServiceDenialCode::SignatureVerificationFailed)
            }
            Self::KernelQuorum(err) => match err {
                KernelError::QuorumNotMet { .. } => {
                    Some(SelfServiceDenialCode::InsufficientApprovalQuorum)
                }
                KernelError::TooManyQuorumApprovers { .. } => {
                    Some(SelfServiceDenialCode::CapacityExceeded)
                }
                KernelError::InvalidQuorumThreshold | _ => None,
            },
            Self::EntitlementRevoked => Some(SelfServiceDenialCode::EntitlementRevoked),
            Self::StaleRevision => Some(SelfServiceDenialCode::StaleRevision),
            Self::WindowClosed => Some(SelfServiceDenialCode::WindowClosed),
            Self::DeadlinePassed => Some(SelfServiceDenialCode::DeadlinePassed),
            Self::PermitRevoked => Some(SelfServiceDenialCode::PermitRevoked),
            Self::PermitExpired => Some(SelfServiceDenialCode::PermitExpired),
            Self::CacheRollbackDetected => Some(SelfServiceDenialCode::CacheRollbackDetected),
            Self::PostRestartEvidenceRequired => {
                Some(SelfServiceDenialCode::PostRestartEvidenceRequired)
            }
            Self::InvalidStateTransition { .. } => Some(SelfServiceDenialCode::InvalidTransition),
            Self::CapacityExceeded { .. } => Some(SelfServiceDenialCode::CapacityExceeded),
            Self::InvalidField { .. }
            | Self::LocalAdminNotConferred
            | Self::OwnershipInvariantViolation
            | Self::DuplicateRequestId { .. }
            | Self::NotFound
            | Self::Mcj1(_)
            | Self::Digest(_) => None,
        }
    }

    /// Map this error to the normative Munio CLI [`MunioExitCode`].
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::InvalidField { .. } | Self::Mcj1(_) | Self::Digest(_) => {
                MunioExitCode::ValidationError
            }
            Self::KernelQuorum(err) => match err {
                KernelError::InvalidQuorumThreshold
                | KernelError::TooManyQuorumApprovers { .. } => MunioExitCode::ValidationError,
                KernelError::QuorumNotMet { .. } | _ => MunioExitCode::PolicyRefused,
            },
            Self::NotFound => MunioExitCode::NotFound,
            Self::TenantMismatch
            | Self::SessionMismatch
            | Self::LocalAdminNotConferred
            | Self::DirectoryAuthRequired
            | Self::UnauthorizedSigner
            | Self::PermitRevoked
            | Self::PermitExpired => MunioExitCode::AuthDenied,
            Self::AssignmentConflict { .. }
            | Self::StaleRevision
            | Self::CacheRollbackDetected
            | Self::OwnershipInvariantViolation
            | Self::InvalidStateTransition { .. }
            | Self::DuplicateRequestId { .. } => MunioExitCode::Conflict,
            Self::NotEntitled
            | Self::Prohibited { .. }
            | Self::UnsupportedHostCombination { .. }
            | Self::OfflineCacheReadOnly
            | Self::SelfApprovalForbidden
            | Self::ApprovalNotIndependent
            | Self::EntitlementRevoked
            | Self::WindowClosed
            | Self::DeadlinePassed
            | Self::PostRestartEvidenceRequired
            | Self::CapacityExceeded { .. } => MunioExitCode::PolicyRefused,
            Self::CryptoPolicy(_) | Self::SignatureVerify(_) => {
                MunioExitCode::CryptoProfileUnavailable
            }
        }
    }
}

impl From<Mcj1Error> for SelfServiceError {
    fn from(err: Mcj1Error) -> Self {
        Self::Mcj1(err)
    }
}

impl From<DigestError> for SelfServiceError {
    fn from(err: DigestError) -> Self {
        Self::Digest(err)
    }
}

impl From<KernelError> for SelfServiceError {
    fn from(err: KernelError) -> Self {
        Self::KernelQuorum(err)
    }
}

impl From<PolicyVerifyError> for SelfServiceError {
    fn from(err: PolicyVerifyError) -> Self {
        match err {
            PolicyVerifyError::Policy(policy) => Self::CryptoPolicy(policy),
            _ => Self::SignatureVerify(VerifyError::Integrity),
        }
    }
}

impl fmt::Display for SelfServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field } => {
                write!(f, "selfservice: invalid field `{field}`")
            }
            Self::TenantMismatch => f.write_str("selfservice: cross-tenant access is forbidden"),
            Self::SessionMismatch => {
                f.write_str("selfservice: authenticated session does not match bound context")
            }
            Self::LocalAdminNotConferred => f.write_str(
                "selfservice: directory authentication never confers local admin rights",
            ),
            Self::DirectoryAuthRequired => f.write_str(
                "selfservice: catalog item requires enterprise directory authentication",
            ),
            Self::NotEntitled => {
                f.write_str("selfservice: caller is not entitled to this catalog item")
            }
            Self::Prohibited { assignment_id } => {
                let safe = format_escaped_bounded(assignment_id, MAX_ERROR_DISPLAY_BYTES);
                write!(
                    f,
                    "selfservice: installation prohibited by assignment `{safe}`"
                )
            }
            Self::UnsupportedHostCombination { reason } => {
                write!(f, "selfservice: unsupported host combination: {reason}")
            }
            Self::AssignmentConflict {
                first_assignment_id,
                second_assignment_id,
            } => {
                let first = format_escaped_bounded(first_assignment_id, MAX_ERROR_DISPLAY_BYTES);
                let second = format_escaped_bounded(second_assignment_id, MAX_ERROR_DISPLAY_BYTES);
                write!(
                    f,
                    "selfservice: conflicting assignments `{first}` and `{second}`"
                )
            }
            Self::OfflineCacheReadOnly => f.write_str(
                "selfservice: offline catalog cache is read-only and cannot start installs",
            ),
            Self::SelfApprovalForbidden => {
                f.write_str("selfservice: requesting user cannot approve their own request")
            }
            Self::ApprovalNotIndependent => {
                f.write_str("selfservice: approval requires independent tenant authority")
            }
            Self::UnauthorizedSigner => f.write_str(
                "selfservice: signer is not uniquely authorized for this tenant and purpose",
            ),
            Self::CryptoPolicy(err) => {
                write!(f, "selfservice: cryptographic policy refusal: {err}")
            }
            Self::SignatureVerify(err) => {
                write!(f, "selfservice: signature verification failed: {err}")
            }
            Self::KernelQuorum(err) => write!(f, "selfservice: approval quorum failed: {err}"),
            Self::EntitlementRevoked => {
                f.write_str("selfservice: entitlement was revoked before completion")
            }
            Self::StaleRevision => {
                f.write_str("selfservice: entitlement, item, or request revision is stale")
            }
            Self::WindowClosed => f.write_str("selfservice: requested schedule window is not open"),
            Self::DeadlinePassed => f.write_str("selfservice: assignment deadline has passed"),
            Self::PermitRevoked => {
                f.write_str("selfservice: execution dispatch permit was revoked or invalidated")
            }
            Self::PermitExpired => {
                f.write_str("selfservice: execution dispatch permit has expired")
            }
            Self::CacheRollbackDetected => {
                f.write_str("selfservice: offline catalog cache generation regressed or replayed")
            }
            Self::OwnershipInvariantViolation => f.write_str(
                "selfservice: repository update attempted to alter request ownership keys",
            ),
            Self::PostRestartEvidenceRequired => {
                f.write_str("selfservice: verified post-restart completion evidence is required")
            }
            Self::InvalidStateTransition { from, to } => {
                write!(
                    f,
                    "selfservice: invalid portal request transition from `{from}` to `{to}`"
                )
            }
            Self::CapacityExceeded { resource, limit } => {
                write!(
                    f,
                    "selfservice: capacity ceiling exceeded for `{resource}` (limit {limit})"
                )
            }
            Self::DuplicateRequestId { request_id } => {
                let safe = format_escaped_bounded(request_id, MAX_ERROR_DISPLAY_BYTES);
                write!(f, "selfservice: duplicate request identifier `{safe}`")
            }
            Self::NotFound => f.write_str("selfservice: record not found in caller scope"),
            Self::Mcj1(err) => write!(f, "selfservice: canonical encoding error: {err}"),
            Self::Digest(err) => write!(f, "selfservice: digest error: {err}"),
        }
    }
}

impl core::error::Error for SelfServiceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::CryptoPolicy(err) => Some(err),
            Self::SignatureVerify(err) => Some(err),
            Self::KernelQuorum(err) => Some(err),
            Self::Mcj1(err) => Some(err),
            Self::Digest(err) => Some(err),
            Self::InvalidField { .. }
            | Self::TenantMismatch
            | Self::SessionMismatch
            | Self::LocalAdminNotConferred
            | Self::DirectoryAuthRequired
            | Self::NotEntitled
            | Self::Prohibited { .. }
            | Self::UnsupportedHostCombination { .. }
            | Self::AssignmentConflict { .. }
            | Self::OfflineCacheReadOnly
            | Self::SelfApprovalForbidden
            | Self::ApprovalNotIndependent
            | Self::UnauthorizedSigner
            | Self::EntitlementRevoked
            | Self::StaleRevision
            | Self::WindowClosed
            | Self::DeadlinePassed
            | Self::PermitRevoked
            | Self::PermitExpired
            | Self::CacheRollbackDetected
            | Self::OwnershipInvariantViolation
            | Self::PostRestartEvidenceRequired
            | Self::InvalidStateTransition { .. }
            | Self::CapacityExceeded { .. }
            | Self::DuplicateRequestId { .. }
            | Self::NotFound => None,
        }
    }
}

//! Typed execution errors, wire refusal identifiers, and stable POSIX exit-code mappings.

use alloc::boxed::Box;
use core::fmt;

use munio_approver_verify::error::ApproverError;
use munio_contracts::ids::MunioExitCode;
use munio_crypto::verify::PolicyVerifyError;
use munio_kernel::KernelError;
use munio_kernel::exec_state::ExecStateError;
use munio_kernel::lease::LeaseError;

/// Prerequisite limit identifier for WinRM targets missing the TLS 1.3 hybrid-PQ floor.
pub const LIMIT_WINRM_PQ: &str = "LIM-WINRM-PQ";

/// Prerequisite limit identifier for SSH targets missing an admitted hybrid-PQ KEX floor.
pub const LIMIT_SSH_PQ: &str = "LIM-SSH-PQ";

/// Prerequisite limit identifier for high-impact agentless steps lacking an independent verifier.
pub const LIMIT_AUTH_AGENTLESS: &str = "LIM-AUTH-AGENTLESS";

/// Prerequisite limit identifier for unimplemented legacy WinRM authentication mechanisms.
pub const LIMIT_WINRM_LEGACY_MECH: &str = "LIM-WINRM-LEGACY-MECH";

/// Refusal code emitted when a required cryptographic transport or signature floor is absent.
pub const REFUSAL_CRYPTO_PROFILE_UNAVAILABLE: &str = "crypto_profile_unavailable";

/// Refusal code emitted when a high-impact agentless step lacks an independent tenant verifier.
pub const REFUSAL_INDEPENDENT_AUTHORIZATION_UNAVAILABLE: &str =
    "independent_authorization_unavailable";

/// Refusal code emitted when a capability or host-adapter transport is unavailable.
pub const REFUSAL_CAPABILITY_UNAVAILABLE: &str = "capability_unavailable";

/// Refusal code emitted when an SSH peer presents an unknown host key.
pub const REFUSAL_UNKNOWN_HOST_IDENTITY: &str = "unknown_host_identity";

/// Refusal code emitted when an SSH peer presents a changed host key.
pub const REFUSAL_HOST_KEY_MISMATCH: &str = "host_key_mismatch";

/// Refusal code emitted when an SSH peer presents an invalid, expired, or unauthorized host
/// certificate.
pub const REFUSAL_HOST_CERTIFICATE_INVALID: &str = "host_certificate_invalid";

/// Refusal code emitted when an agent hello fails protocol or floor negotiation.
pub const REFUSAL_PROTOCOL_INCOMPATIBLE: &str = "protocol_incompatible";

/// Refusal code emitted when an artifact, subject, or decrypted payload digest fails integrity.
pub const REFUSAL_INTEGRITY_MISMATCH: &str = "integrity_mismatch";

/// Deterministic error returned by `munio-execution` aggregates, verifiers, connectors, and IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecutionError {
    /// Input or aggregate schema validation failed.
    Validation(&'static str),
    /// Referenced aggregate or connector was not found.
    NotFound(&'static str),
    /// Concurrency revision conflict or duplicate registration.
    Conflict(&'static str),
    /// Authentication, peer ACL, tenant boundary, or authorization check failed.
    AuthDenied(&'static str),
    /// Cryptographic digest or canonical subject integrity mismatch (distinct from floor absence).
    IntegrityMismatch(&'static str),
    /// Cryptographic profile, transport floor, or signature integrity failure (exit 8).
    CryptoProfileUnavailable {
        /// Optional normative limit identifier (e.g., `LIM-WINRM-PQ`, `LIM-SSH-PQ`).
        limit_id: Option<&'static str>,
        /// Static diagnostic reason (never containing secret material).
        reason: &'static str,
    },
    /// Independent tenant verifier missing for a high-impact agentless step (exit 7).
    IndependentAuthorizationUnavailable {
        /// Normative limit identifier (`LIM-AUTH-AGENTLESS`).
        limit_id: &'static str,
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Capability, connector, or local host adapter is unavailable (exit 7).
    CapabilityUnavailable {
        /// Optional normative limit identifier (e.g., `LIM-WINRM-LEGACY-MECH`).
        limit_id: Option<&'static str>,
        /// Static diagnostic reason.
        reason: &'static str,
    },
    /// Target host identity is not pre-enrolled (TOFU is prohibited).
    UnknownHostIdentity,
    /// Target host key changed relative to enrolled pin or host CA.
    HostKeyMismatch,
    /// Target host certificate failed structural, principal, validity-window, critical-option, or
    /// cryptographic signature checks.
    HostCertificateInvalid(&'static str),
    /// Safety gate observed an active unsafe veto (`blocked`).
    SafetyBlocked(&'static str),
    /// Safety gate had missing, stale, conflicting, or indeterminate state (`safety-unknown`).
    SafetyUnknown(&'static str),
    /// Lease validation, parsing, or renewal error from `munio-kernel::lease`.
    Lease(LeaseError),
    /// Execution state transition error from `munio-kernel::exec_state`.
    ExecState(ExecStateError),
    /// Kernel planning or protection error.
    Kernel(KernelError),
    /// Delivery or governance co-signature verification failure.
    DeliverySignature(PolicyVerifyError),
    /// Independent tenant hardware quorum verification failure.
    Quorum(ApproverError),
    /// Privileged host-adapter IPC framing, bound, or correlation error.
    HostIpc(&'static str),
    /// Agentless connector execution failure (transport interruption maps to `Unknown`).
    Connector(&'static str),
    /// Primary execution failure accompanied by a secondary runtime state-recording or durable
    /// destructive-effect pre-start abort failure requiring operator reconciliation.
    StateRecordingFailed {
        /// Primary execution or pre-start validation error.
        primary: Box<Self>,
        /// Secondary runtime transition or ledger cleanup error.
        secondary: Box<Self>,
    },
}

impl ExecutionError {
    /// Return the stable Munio CLI POSIX exit code for this error.
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::Validation(_) | Self::HostIpc(_) => MunioExitCode::ValidationError,
            Self::NotFound(_) => MunioExitCode::NotFound,
            Self::Conflict(_) | Self::StateRecordingFailed { .. } => MunioExitCode::Conflict,
            Self::AuthDenied(_)
            | Self::IntegrityMismatch(_)
            | Self::UnknownHostIdentity
            | Self::HostKeyMismatch
            | Self::HostCertificateInvalid(_) => MunioExitCode::AuthDenied,
            Self::CryptoProfileUnavailable { .. } | Self::DeliverySignature(_) => {
                MunioExitCode::CryptoProfileUnavailable
            }
            Self::IndependentAuthorizationUnavailable { .. }
            | Self::CapabilityUnavailable { .. }
            | Self::SafetyBlocked(_)
            | Self::SafetyUnknown(_)
            | Self::Lease(_)
            | Self::ExecState(_) => MunioExitCode::PolicyRefused,
            Self::Kernel(_) => MunioExitCode::ValidationError,
            Self::Quorum(err) => err.exit_code(),
            Self::Connector(_) => MunioExitCode::GeneralError,
        }
    }

    /// Return the stable wire refusal code when applicable.
    ///
    /// For [`Self::StateRecordingFailed`], forwards the primary error's refusal code so callers do
    /// not lose stable refusal semantics (such as `host_key_mismatch` or `integrity_mismatch`) when
    /// a secondary state-recording or cleanup failure also occurred.
    #[must_use]
    pub fn refusal_code(&self) -> Option<&'static str> {
        match self {
            Self::CryptoProfileUnavailable { .. } | Self::DeliverySignature(_) => {
                Some(REFUSAL_CRYPTO_PROFILE_UNAVAILABLE)
            }
            Self::IndependentAuthorizationUnavailable { .. } => {
                Some(REFUSAL_INDEPENDENT_AUTHORIZATION_UNAVAILABLE)
            }
            Self::CapabilityUnavailable { .. } => Some(REFUSAL_CAPABILITY_UNAVAILABLE),
            Self::UnknownHostIdentity => Some(REFUSAL_UNKNOWN_HOST_IDENTITY),
            Self::HostKeyMismatch => Some(REFUSAL_HOST_KEY_MISMATCH),
            Self::HostCertificateInvalid(_) => Some(REFUSAL_HOST_CERTIFICATE_INVALID),
            Self::IntegrityMismatch(_) => Some(REFUSAL_INTEGRITY_MISMATCH),
            Self::StateRecordingFailed { primary, .. } => primary.refusal_code(),
            _ => None,
        }
    }
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "execution: validation error: {msg}"),
            Self::NotFound(msg) => write!(f, "execution: not found: {msg}"),
            Self::Conflict(msg) => write!(f, "execution: conflict: {msg}"),
            Self::AuthDenied(msg) => write!(f, "execution: authorization denied: {msg}"),
            Self::IntegrityMismatch(msg) => write!(f, "execution: integrity mismatch: {msg}"),
            Self::CryptoProfileUnavailable {
                limit_id: Some(lim),
                reason,
            } => write!(f, "execution: crypto_profile_unavailable ({lim}): {reason}"),
            Self::CryptoProfileUnavailable {
                limit_id: None,
                reason,
            } => write!(f, "execution: crypto_profile_unavailable: {reason}"),
            Self::IndependentAuthorizationUnavailable { limit_id, reason } => write!(
                f,
                "execution: independent_authorization_unavailable ({limit_id}): {reason}"
            ),
            Self::CapabilityUnavailable {
                limit_id: Some(lim),
                reason,
            } => write!(f, "execution: capability_unavailable ({lim}): {reason}"),
            Self::CapabilityUnavailable {
                limit_id: None,
                reason,
            } => write!(f, "execution: capability_unavailable: {reason}"),
            Self::UnknownHostIdentity => {
                f.write_str("execution: unknown_host_identity (TOFU is prohibited)")
            }
            Self::HostKeyMismatch => {
                f.write_str("execution: host_key_mismatch (host key differs from enrolled pin)")
            }
            Self::HostCertificateInvalid(msg) => {
                write!(f, "execution: host_certificate_invalid: {msg}")
            }
            Self::SafetyBlocked(msg) => write!(f, "execution: safety blocked: {msg}"),
            Self::SafetyUnknown(msg) => write!(f, "execution: safety-unknown: {msg}"),
            Self::Lease(err) => write!(f, "execution: {err}"),
            Self::ExecState(err) => write!(f, "execution: {err}"),
            Self::Kernel(err) => write!(f, "execution: {err}"),
            Self::DeliverySignature(err) => write!(f, "execution: delivery signature: {err}"),
            Self::Quorum(err) => write!(f, "execution: tenant quorum: {err}"),
            Self::HostIpc(msg) => write!(f, "execution: host IPC error: {msg}"),
            Self::Connector(msg) => write!(f, "execution: connector error: {msg}"),
            Self::StateRecordingFailed { primary, secondary } => write!(
                f,
                "execution: state recording failed after primary error ({primary}): secondary error ({secondary})"
            ),
        }
    }
}

impl core::error::Error for ExecutionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Lease(err) => Some(err),
            Self::ExecState(err) => Some(err),
            Self::Kernel(err) => Some(err),
            Self::DeliverySignature(err) => Some(err),
            Self::Quorum(err) => Some(err),
            Self::StateRecordingFailed { primary, .. } => Some(primary.as_ref()),
            Self::Validation(_)
            | Self::NotFound(_)
            | Self::Conflict(_)
            | Self::AuthDenied(_)
            | Self::IntegrityMismatch(_)
            | Self::CryptoProfileUnavailable { .. }
            | Self::IndependentAuthorizationUnavailable { .. }
            | Self::CapabilityUnavailable { .. }
            | Self::UnknownHostIdentity
            | Self::HostKeyMismatch
            | Self::HostCertificateInvalid(_)
            | Self::SafetyBlocked(_)
            | Self::SafetyUnknown(_)
            | Self::HostIpc(_)
            | Self::Connector(_) => None,
        }
    }
}

impl From<LeaseError> for ExecutionError {
    fn from(value: LeaseError) -> Self {
        Self::Lease(value)
    }
}

impl From<ExecStateError> for ExecutionError {
    fn from(value: ExecStateError) -> Self {
        Self::ExecState(value)
    }
}

impl From<KernelError> for ExecutionError {
    fn from(value: KernelError) -> Self {
        Self::Kernel(value)
    }
}

impl From<PolicyVerifyError> for ExecutionError {
    fn from(value: PolicyVerifyError) -> Self {
        Self::DeliverySignature(value)
    }
}

impl From<ApproverError> for ExecutionError {
    fn from(value: ApproverError) -> Self {
        Self::Quorum(value)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn state_recording_failed_forwards_primary_refusal_code() {
        let host_mismatch = ExecutionError::StateRecordingFailed {
            primary: Box::new(ExecutionError::HostKeyMismatch),
            secondary: Box::new(ExecutionError::Conflict("ledger write failed")),
        };
        assert_eq!(host_mismatch.exit_code(), MunioExitCode::Conflict);
        assert_eq!(
            host_mismatch.refusal_code(),
            Some(REFUSAL_HOST_KEY_MISMATCH)
        );

        let integrity = ExecutionError::StateRecordingFailed {
            primary: Box::new(ExecutionError::IntegrityMismatch("digest mismatch")),
            secondary: Box::new(ExecutionError::Conflict("cleanup failed")),
        };
        assert_eq!(integrity.refusal_code(), Some(REFUSAL_INTEGRITY_MISMATCH));

        let nested = ExecutionError::StateRecordingFailed {
            primary: Box::new(ExecutionError::StateRecordingFailed {
                primary: Box::new(ExecutionError::UnknownHostIdentity),
                secondary: Box::new(ExecutionError::Conflict("inner")),
            }),
            secondary: Box::new(ExecutionError::Conflict("outer")),
        };
        assert_eq!(nested.refusal_code(), Some(REFUSAL_UNKNOWN_HOST_IDENTITY));

        let no_refusal = ExecutionError::StateRecordingFailed {
            primary: Box::new(ExecutionError::Validation("bad field")),
            secondary: Box::new(ExecutionError::Conflict("cleanup failed")),
        };
        assert_eq!(no_refusal.refusal_code(), None);

        let cert_err = ExecutionError::HostCertificateInvalid("expired");
        assert_eq!(cert_err.exit_code(), MunioExitCode::AuthDenied);
        assert_eq!(
            cert_err.refusal_code(),
            Some(REFUSAL_HOST_CERTIFICATE_INVALID)
        );
        assert!(cert_err.to_string().contains("host_certificate_invalid"));
        assert!(cert_err.to_string().contains("expired"));
        assert!(core::error::Error::source(&cert_err).is_none());

        let wrapped_cert = ExecutionError::StateRecordingFailed {
            primary: Box::new(cert_err),
            secondary: Box::new(ExecutionError::Conflict("cleanup failed")),
        };
        assert_eq!(
            wrapped_cert.refusal_code(),
            Some(REFUSAL_HOST_CERTIFICATE_INVALID)
        );
    }
}

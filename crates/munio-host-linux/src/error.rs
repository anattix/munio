//! Error taxonomy and deterministic canonical detail-code mapping for the Linux host adapter.

use std::error::Error;
use std::fmt;

use munio_host::{
    DETAIL_CODE_DISPATCH_CANCELLED, DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
    DETAIL_CODE_EVIDENCE_HASH_FAILED, HostError,
};

/// Canonical `detail_code` emitted when a Linux host operation is invoked on a non-Linux target.
pub const DETAIL_CODE_LINUX_UNSUPPORTED_PLATFORM: &str = "linux-unsupported-platform";

/// Canonical `detail_code` emitted when a Linux path, mode, or ownership check denies access.
pub const DETAIL_CODE_LINUX_CONFINEMENT_DENIED: &str = "linux-confinement-denied";

/// Canonical `detail_code` emitted when a non-Linux or unsupported policy backend is requested.
pub const DETAIL_CODE_LINUX_POLICY_BACKEND_UNSUPPORTED: &str = "linux-policy-backend-unsupported";

/// Canonical `detail_code` emitted when a non-Linux service manager is requested.
pub const DETAIL_CODE_LINUX_SERVICE_MANAGER_UNSUPPORTED: &str = "linux-service-manager-unsupported";

/// Canonical `detail_code` emitted when a non-Linux package manager is requested.
pub const DETAIL_CODE_LINUX_PACKAGE_MANAGER_UNSUPPORTED: &str = "linux-package-manager-unsupported";

/// Canonical `detail_code` emitted when a Linux fact source fails bounded structural parsing.
pub const DETAIL_CODE_LINUX_FACT_PAYLOAD_INVALID: &str = "linux-fact-payload-invalid";

/// Canonical `detail_code` emitted when a managed Linux file exceeds the configured byte limit.
pub const DETAIL_CODE_LINUX_MANAGED_FILE_TOO_LARGE: &str = "linux-managed-file-too-large";

/// Canonical `detail_code` emitted when an observed content or artifact digest does not match.
pub const DETAIL_CODE_LINUX_DIGEST_MISMATCH: &str = "linux-digest-mismatch";

/// Canonical `detail_code` emitted when a Linux postcondition verification does not match.
pub const DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH: &str = "linux-postcondition-mismatch";

/// Canonical `detail_code` emitted when a privileged Linux system operation fails.
pub const DETAIL_CODE_LINUX_SYSTEM_OP_FAILED: &str = "linux-system-op-failed";

/// Canonical `detail_code` emitted on local Linux Unix-socket transport or credential failures.
pub const DETAIL_CODE_LINUX_IPC_TRANSPORT_ERROR: &str = "linux-ipc-transport-error";

/// Typed error surface for Linux host-adapter confinement, fact parsing, backend dispatch, and
/// local Unix-socket IPC transport operations.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxHostError {
    /// Live Linux syscall/IPC adapter was invoked on a non-Linux operating system.
    UnsupportedPlatform,
    /// Target path, `sysctl` key, file mode, or ownership failed Linux confinement checks.
    PathConfinement(&'static str),
    /// Requested policy setting backend or key is not supported on Linux.
    UnsupportedPolicyBackend(&'static str),
    /// Requested service manager backend is not supported on Linux.
    UnsupportedServiceManager(&'static str),
    /// Requested package manager backend is not supported on Linux.
    UnsupportedPackageManager(&'static str),
    /// Linux host fact input exceeded bounds or failed strict parsing.
    InvalidFactPayload(&'static str),
    /// Managed Linux file read or staged write payload exceeded the configured byte limit.
    ManagedFileTooLarge(&'static str),
    /// Monotonic execution deadline expired before or during Linux step execution.
    DeadlineExceeded,
    /// Caller cancellation signal fired before or during Linux step execution.
    Cancelled,
    /// Observed file or artifact digest did not match the pinned SHA-512 expectation.
    DigestMismatch(&'static str),
    /// Read-only postcondition observation did not match the declared expectation.
    PostconditionMismatch(&'static str),
    /// Underlying Linux system operation failed.
    SystemOperationFailed(&'static str),
    /// Local Linux Unix socket transport or `SO_PEERCRED` lookup failed.
    IpcTransport(&'static str),
    /// Domain-separated canonical evidence hashing failed.
    EvidenceHash(&'static str),
}

impl LinuxHostError {
    /// Deterministic canonical detail code (`munio_contracts::ids::is_canonical_identifier`)
    /// suitable for [`munio_host::HostStepExecutionOutput::detail_code`].
    #[must_use]
    pub const fn detail_code(&self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => DETAIL_CODE_LINUX_UNSUPPORTED_PLATFORM,
            Self::PathConfinement(_) => DETAIL_CODE_LINUX_CONFINEMENT_DENIED,
            Self::UnsupportedPolicyBackend(_) => DETAIL_CODE_LINUX_POLICY_BACKEND_UNSUPPORTED,
            Self::UnsupportedServiceManager(_) => DETAIL_CODE_LINUX_SERVICE_MANAGER_UNSUPPORTED,
            Self::UnsupportedPackageManager(_) => DETAIL_CODE_LINUX_PACKAGE_MANAGER_UNSUPPORTED,
            Self::InvalidFactPayload(_) => DETAIL_CODE_LINUX_FACT_PAYLOAD_INVALID,
            Self::ManagedFileTooLarge(_) => DETAIL_CODE_LINUX_MANAGED_FILE_TOO_LARGE,
            Self::DeadlineExceeded => DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
            Self::Cancelled => DETAIL_CODE_DISPATCH_CANCELLED,
            Self::DigestMismatch(_) => DETAIL_CODE_LINUX_DIGEST_MISMATCH,
            Self::PostconditionMismatch(_) => DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH,
            Self::SystemOperationFailed(_) => DETAIL_CODE_LINUX_SYSTEM_OP_FAILED,
            Self::IpcTransport(_) => DETAIL_CODE_LINUX_IPC_TRANSPORT_ERROR,
            Self::EvidenceHash(_) => DETAIL_CODE_EVIDENCE_HASH_FAILED,
        }
    }

    /// Convert this error into the OS-neutral [`HostError`] taxonomy.
    #[must_use]
    pub const fn into_host_error(self) -> HostError {
        match self {
            Self::UnsupportedPlatform => {
                HostError::BackendFailure("linux host adapter is unavailable on this platform")
            }
            Self::PathConfinement(msg)
            | Self::UnsupportedPolicyBackend(msg)
            | Self::UnsupportedServiceManager(msg)
            | Self::UnsupportedPackageManager(msg) => HostError::InvalidCommandParams(msg),
            Self::InvalidFactPayload(msg)
            | Self::ManagedFileTooLarge(msg)
            | Self::DigestMismatch(msg)
            | Self::PostconditionMismatch(msg)
            | Self::SystemOperationFailed(msg)
            | Self::EvidenceHash(msg) => HostError::BackendFailure(msg),
            Self::DeadlineExceeded => {
                HostError::Transport("linux host step monotonic deadline exceeded")
            }
            Self::Cancelled => HostError::Transport("linux host step cancelled by runtime"),
            Self::IpcTransport(msg) => HostError::Transport(msg),
        }
    }
}

impl From<LinuxHostError> for HostError {
    fn from(value: LinuxHostError) -> Self {
        value.into_host_error()
    }
}

impl fmt::Display for LinuxHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                f.write_str("linux host adapter is unsupported on this platform")
            }
            Self::PathConfinement(msg) => write!(f, "linux path confinement denied: {msg}"),
            Self::UnsupportedPolicyBackend(msg) => {
                write!(f, "unsupported linux policy backend: {msg}")
            }
            Self::UnsupportedServiceManager(msg) => {
                write!(f, "unsupported linux service manager: {msg}")
            }
            Self::UnsupportedPackageManager(msg) => {
                write!(f, "unsupported linux package manager: {msg}")
            }
            Self::InvalidFactPayload(msg) => write!(f, "invalid linux fact payload: {msg}"),
            Self::ManagedFileTooLarge(msg) => {
                write!(f, "managed linux file exceeds bounded size limit: {msg}")
            }
            Self::DeadlineExceeded => f.write_str("linux host step monotonic deadline exceeded"),
            Self::Cancelled => f.write_str("linux host step cancelled"),
            Self::DigestMismatch(msg) => write!(f, "linux digest mismatch: {msg}"),
            Self::PostconditionMismatch(msg) => {
                write!(f, "linux postcondition mismatch: {msg}")
            }
            Self::SystemOperationFailed(msg) => {
                write!(f, "linux system operation failed: {msg}")
            }
            Self::IpcTransport(msg) => write!(f, "linux host IPC transport error: {msg}"),
            Self::EvidenceHash(msg) => write!(f, "linux host evidence hashing failed: {msg}"),
        }
    }
}

impl Error for LinuxHostError {}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::is_canonical_identifier;

    use super::*;

    #[test]
    fn all_error_variants_have_canonical_detail_codes_display_and_host_error_mapping() {
        let cases = [
            (
                LinuxHostError::UnsupportedPlatform,
                DETAIL_CODE_LINUX_UNSUPPORTED_PLATFORM,
                HostError::BackendFailure("linux host adapter is unavailable on this platform"),
            ),
            (
                LinuxHostError::PathConfinement("outside root"),
                DETAIL_CODE_LINUX_CONFINEMENT_DENIED,
                HostError::InvalidCommandParams("outside root"),
            ),
            (
                LinuxHostError::UnsupportedPolicyBackend("registry"),
                DETAIL_CODE_LINUX_POLICY_BACKEND_UNSUPPORTED,
                HostError::InvalidCommandParams("registry"),
            ),
            (
                LinuxHostError::UnsupportedServiceManager("windows-scm"),
                DETAIL_CODE_LINUX_SERVICE_MANAGER_UNSUPPORTED,
                HostError::InvalidCommandParams("windows-scm"),
            ),
            (
                LinuxHostError::UnsupportedPackageManager("winget"),
                DETAIL_CODE_LINUX_PACKAGE_MANAGER_UNSUPPORTED,
                HostError::InvalidCommandParams("winget"),
            ),
            (
                LinuxHostError::InvalidFactPayload("oversized"),
                DETAIL_CODE_LINUX_FACT_PAYLOAD_INVALID,
                HostError::BackendFailure("oversized"),
            ),
            (
                LinuxHostError::ManagedFileTooLarge("too-large"),
                DETAIL_CODE_LINUX_MANAGED_FILE_TOO_LARGE,
                HostError::BackendFailure("too-large"),
            ),
            (
                LinuxHostError::DeadlineExceeded,
                DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
                HostError::Transport("linux host step monotonic deadline exceeded"),
            ),
            (
                LinuxHostError::Cancelled,
                DETAIL_CODE_DISPATCH_CANCELLED,
                HostError::Transport("linux host step cancelled by runtime"),
            ),
            (
                LinuxHostError::DigestMismatch("mismatch"),
                DETAIL_CODE_LINUX_DIGEST_MISMATCH,
                HostError::BackendFailure("mismatch"),
            ),
            (
                LinuxHostError::PostconditionMismatch("drift"),
                DETAIL_CODE_LINUX_POSTCONDITION_MISMATCH,
                HostError::BackendFailure("drift"),
            ),
            (
                LinuxHostError::SystemOperationFailed("io"),
                DETAIL_CODE_LINUX_SYSTEM_OP_FAILED,
                HostError::BackendFailure("io"),
            ),
            (
                LinuxHostError::IpcTransport("peercred"),
                DETAIL_CODE_LINUX_IPC_TRANSPORT_ERROR,
                HostError::Transport("peercred"),
            ),
            (
                LinuxHostError::EvidenceHash("hasher"),
                DETAIL_CODE_EVIDENCE_HASH_FAILED,
                HostError::BackendFailure("hasher"),
            ),
        ];

        for (err, expected_code, expected_host) in cases {
            assert_eq!(err.detail_code(), expected_code);
            assert!(is_canonical_identifier(err.detail_code()));
            assert!(!err.to_string().is_empty());
            assert_eq!(HostError::from(err.clone()), expected_host);
            assert_eq!(err.into_host_error(), expected_host);
        }
    }
}

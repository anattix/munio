//! Typed errors for `munio-connector-ssh` and deterministic mapping to
//! [`munio_execution::ExecutionError`].

use std::fmt;

use munio_execution::{ExecutionError, LIMIT_SSH_PQ};

/// Deterministic error returned by SSH framing, KEX negotiation, host-identity verification,
/// authentication, channel, fixed signed adapter, and transport operations.
///
/// Static diagnostic strings never include raw credential material, private keys, or secret
/// payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshError {
    /// Input configuration, endpoint, adapter path, or bounds validation failed.
    Validation(&'static str),
    /// Peer failed the SSH hybrid post-quantum KEX floor (or authorized exception floor).
    TransportFloorRefused(&'static str),
    /// Prohibited authentication mechanism or unauthorized legacy peer algorithm was requested.
    LegacyMechanismRefused(&'static str),
    /// Peer presented no host public key or an untrusted/unpinned Host CA root.
    UnknownHostIdentity,
    /// Peer host public key digest did not match the pre-enrolled pin.
    HostKeyMismatch,
    /// Peer host certificate failed structural, principal, validity-window, critical-option, or
    /// cryptographic signature checks.
    HostCertificateInvalid(&'static str),
    /// Client authentication failed or credential binding did not match.
    AuthFailed(&'static str),
    /// RFC 4251 / RFC 4253 binary wire, banner, or `SSH_MSG_KEXINIT` violation.
    Wire(&'static str),
    /// RFC 4254 exec channel state machine, exit outcome, or output ceiling violation.
    Channel(&'static str),
    /// Fixed signed adapter invocation or structured JSON response contract violation.
    Adapter(&'static str),
    /// Structured response digest, adapter binary attestation, or binding check failed.
    Integrity(&'static str),
    /// Active transport connection was interrupted mid-flight (maps to `ConnectionLost` during
    /// step execution or postcondition verification so the runtime records `Unknown`).
    ConnectionLost(&'static str),
    /// Local or remote transport failure outside mid-flight step loss.
    Transport(&'static str),
}

impl SshError {
    /// Convert this error into the canonical [`ExecutionError`] variant expected by
    /// `munio-execution`.
    #[must_use]
    pub fn into_execution_error(self) -> ExecutionError {
        match self {
            Self::Validation(msg) => ExecutionError::Validation(msg),
            Self::TransportFloorRefused(reason) => ExecutionError::CryptoProfileUnavailable {
                limit_id: Some(LIMIT_SSH_PQ),
                reason,
            },
            Self::LegacyMechanismRefused(reason) => ExecutionError::CapabilityUnavailable {
                limit_id: None,
                reason,
            },
            Self::UnknownHostIdentity => ExecutionError::UnknownHostIdentity,
            Self::HostKeyMismatch => ExecutionError::HostKeyMismatch,
            Self::HostCertificateInvalid(msg) => ExecutionError::HostCertificateInvalid(msg),
            Self::AuthFailed(msg) => ExecutionError::AuthDenied(msg),
            Self::Integrity(msg) => ExecutionError::IntegrityMismatch(msg),
            Self::Wire(msg)
            | Self::Channel(msg)
            | Self::Adapter(msg)
            | Self::ConnectionLost(msg)
            | Self::Transport(msg) => ExecutionError::Connector(msg),
        }
    }

    /// Returns `true` if this error represents a mid-flight connection interruption.
    #[must_use]
    pub const fn is_connection_lost(&self) -> bool {
        matches!(self, Self::ConnectionLost(_))
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "ssh validation error: {msg}"),
            Self::TransportFloorRefused(msg) => {
                write!(f, "ssh transport floor refused ({LIMIT_SSH_PQ}): {msg}")
            }
            Self::LegacyMechanismRefused(msg) => {
                write!(f, "ssh legacy mechanism refused: {msg}")
            }
            Self::UnknownHostIdentity => {
                f.write_str("ssh unknown host identity (unpinned host key or untrusted host CA)")
            }
            Self::HostKeyMismatch => {
                f.write_str("ssh host key mismatch (presented key differs from enrolled pin)")
            }
            Self::HostCertificateInvalid(msg) => {
                write!(f, "ssh host certificate invalid: {msg}")
            }
            Self::AuthFailed(msg) => write!(f, "ssh authentication failed: {msg}"),
            Self::Wire(msg) => write!(f, "ssh wire error: {msg}"),
            Self::Channel(msg) => write!(f, "ssh channel error: {msg}"),
            Self::Adapter(msg) => write!(f, "ssh fixed adapter error: {msg}"),
            Self::Integrity(msg) => write!(f, "ssh integrity error: {msg}"),
            Self::ConnectionLost(msg) => write!(f, "ssh connection lost: {msg}"),
            Self::Transport(msg) => write!(f, "ssh transport error: {msg}"),
        }
    }
}

impl std::error::Error for SshError {}

impl From<SshError> for ExecutionError {
    fn from(value: SshError) -> Self {
        value.into_execution_error()
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::MunioExitCode;
    use munio_execution::{
        REFUSAL_CAPABILITY_UNAVAILABLE, REFUSAL_CRYPTO_PROFILE_UNAVAILABLE,
        REFUSAL_HOST_CERTIFICATE_INVALID, REFUSAL_HOST_KEY_MISMATCH, REFUSAL_INTEGRITY_MISMATCH,
        REFUSAL_UNKNOWN_HOST_IDENTITY,
    };

    use super::*;

    #[test]
    fn error_mappings_preserve_normative_exit_and_refusal_codes() {
        let val: ExecutionError = SshError::Validation("bad field").into();
        assert_eq!(val.exit_code(), MunioExitCode::ValidationError);

        let floor: ExecutionError = SshError::TransportFloorRefused("classical kex").into();
        assert_eq!(floor.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(
            floor.refusal_code(),
            Some(REFUSAL_CRYPTO_PROFILE_UNAVAILABLE)
        );

        let legacy: ExecutionError = SshError::LegacyMechanismRefused("password auth").into();
        assert_eq!(legacy.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(legacy.refusal_code(), Some(REFUSAL_CAPABILITY_UNAVAILABLE));

        let unknown: ExecutionError = SshError::UnknownHostIdentity.into();
        assert_eq!(unknown.refusal_code(), Some(REFUSAL_UNKNOWN_HOST_IDENTITY));

        let mismatch: ExecutionError = SshError::HostKeyMismatch.into();
        assert_eq!(mismatch.refusal_code(), Some(REFUSAL_HOST_KEY_MISMATCH));

        let bad_cert: ExecutionError = SshError::HostCertificateInvalid("expired").into();
        assert_eq!(bad_cert.exit_code(), MunioExitCode::AuthDenied);
        assert_eq!(
            bad_cert.refusal_code(),
            Some(REFUSAL_HOST_CERTIFICATE_INVALID)
        );
        assert_ne!(bad_cert.refusal_code(), Some(REFUSAL_HOST_KEY_MISMATCH));
        assert_eq!(bad_cert, ExecutionError::HostCertificateInvalid("expired"));

        let auth: ExecutionError = SshError::AuthFailed("bad key").into();
        assert_eq!(auth.exit_code(), MunioExitCode::AuthDenied);

        let integrity: ExecutionError = SshError::Integrity("bad digest").into();
        assert_eq!(integrity.refusal_code(), Some(REFUSAL_INTEGRITY_MISMATCH));

        for err in [
            SshError::Wire("w"),
            SshError::Channel("c"),
            SshError::Adapter("a"),
            SshError::ConnectionLost("l"),
            SshError::Transport("t"),
        ] {
            assert_eq!(
                err.is_connection_lost(),
                matches!(err, SshError::ConnectionLost(_))
            );
            let mapped: ExecutionError = err.into();
            assert!(matches!(mapped, ExecutionError::Connector(_)));
        }
    }

    #[test]
    fn display_messages_are_non_empty_and_distinct() {
        let variants = [
            SshError::Validation("v"),
            SshError::TransportFloorRefused("f"),
            SshError::LegacyMechanismRefused("l"),
            SshError::UnknownHostIdentity,
            SshError::HostKeyMismatch,
            SshError::HostCertificateInvalid("hc"),
            SshError::AuthFailed("a"),
            SshError::Wire("w"),
            SshError::Channel("ch"),
            SshError::Adapter("ad"),
            SshError::Integrity("i"),
            SshError::ConnectionLost("cl"),
            SshError::Transport("tr"),
        ];
        let mut rendered = std::collections::BTreeSet::new();
        for err in variants {
            let s = err.to_string();
            assert!(!s.is_empty());
            assert!(rendered.insert(s));
        }
    }
}

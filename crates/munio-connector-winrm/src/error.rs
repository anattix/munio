//! Typed errors for `munio-connector-winrm` and deterministic mapping to
//! [`munio_execution::ExecutionError`].

use std::fmt;

use munio_execution::{ExecutionError, LIMIT_WINRM_LEGACY_MECH, LIMIT_WINRM_PQ};

/// Deterministic error returned by WinRM/WS-Man/PSRP framing, transport, auth, and execution
/// operations.
///
/// Static diagnostic strings never include raw credential material, tokens, or secret payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WinRmError {
    /// Input configuration, endpoint, or JEA policy validation failed.
    Validation(&'static str),
    /// Legacy WinRM authentication mechanism (NTLM, CredSSP, Basic, Digest) was requested and
    /// unconditionally refused under `LIM-WINRM-LEGACY-MECH`.
    LegacyMechanismRefused(&'static str),
    /// Target failed the TLS 1.3 hybrid-PQ (or bounded exception) cryptographic transport floor.
    TransportFloorRefused(&'static str),
    /// Remote peer presented no server certificate identity when pinning is required.
    UnknownHostIdentity,
    /// Remote peer server certificate SHA-512 digest did not match the enrolled pin.
    HostKeyMismatch,
    /// Authentication handshake, Kerberos mutual auth, or channel binding failed.
    AuthFailed(&'static str),
    /// Bounded XML 1.0 parser rejected malformed, DTD/ENTITY-bearing, or oversized input.
    Xml(&'static str),
    /// WS-Man SOAP 1.2 envelope, `RelatesTo` correlation, or HTTP/1.1 framing violation.
    WsMan(&'static str),
    /// Remote WinRM endpoint returned a SOAP 1.2 `Fault`.
    SoapFault {
        /// Bounded sanitized SOAP fault subcode or code.
        code: String,
        /// Bounded sanitized SOAP fault reason text.
        reason: String,
    },
    /// `[MS-PSRP]` binary fragment, reassembly, message header, or FSM violation.
    Psrp(&'static str),
    /// Structured typed output digest or contract integrity check failed.
    Integrity(&'static str),
    /// Active transport connection was interrupted mid-flight (maps to `ConnectionLost` during
    /// step execution or postcondition verification so the runtime records `Unknown`).
    ConnectionLost(&'static str),
    /// Local or remote transport error prior to or outside mid-flight step loss.
    Transport(&'static str),
}

impl WinRmError {
    /// Convert this error into the canonical [`ExecutionError`] variant expected by
    /// `munio-execution`.
    #[must_use]
    pub fn into_execution_error(self) -> ExecutionError {
        match self {
            Self::Validation(msg) => ExecutionError::Validation(msg),
            Self::LegacyMechanismRefused(reason) => ExecutionError::CapabilityUnavailable {
                limit_id: Some(LIMIT_WINRM_LEGACY_MECH),
                reason,
            },
            Self::TransportFloorRefused(reason) => ExecutionError::CryptoProfileUnavailable {
                limit_id: Some(LIMIT_WINRM_PQ),
                reason,
            },
            Self::UnknownHostIdentity => ExecutionError::UnknownHostIdentity,
            Self::HostKeyMismatch => ExecutionError::HostKeyMismatch,
            Self::AuthFailed(msg) => ExecutionError::AuthDenied(msg),
            Self::Integrity(msg) => ExecutionError::IntegrityMismatch(msg),
            Self::Xml(msg)
            | Self::WsMan(msg)
            | Self::Psrp(msg)
            | Self::ConnectionLost(msg)
            | Self::Transport(msg) => ExecutionError::Connector(msg),
            Self::SoapFault { .. } => ExecutionError::Connector("winrm remote returned SOAP fault"),
        }
    }

    /// Returns `true` if this error represents a mid-flight connection interruption.
    #[must_use]
    pub const fn is_connection_lost(&self) -> bool {
        matches!(self, Self::ConnectionLost(_))
    }
}

impl fmt::Display for WinRmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "winrm validation error: {msg}"),
            Self::LegacyMechanismRefused(msg) => {
                write!(
                    f,
                    "winrm legacy auth refused ({LIMIT_WINRM_LEGACY_MECH}): {msg}"
                )
            }
            Self::TransportFloorRefused(msg) => {
                write!(f, "winrm transport floor refused ({LIMIT_WINRM_PQ}): {msg}")
            }
            Self::UnknownHostIdentity => {
                f.write_str("winrm unknown host identity (pinned certificate missing)")
            }
            Self::HostKeyMismatch => {
                f.write_str("winrm host key mismatch (server certificate differs from pin)")
            }
            Self::AuthFailed(msg) => write!(f, "winrm authentication failed: {msg}"),
            Self::Xml(msg) => write!(f, "winrm xml error: {msg}"),
            Self::WsMan(msg) => write!(f, "winrm wsman error: {msg}"),
            Self::SoapFault { code, reason } => {
                write!(f, "winrm soap fault ({code}): {reason}")
            }
            Self::Psrp(msg) => write!(f, "winrm psrp error: {msg}"),
            Self::Integrity(msg) => write!(f, "winrm integrity error: {msg}"),
            Self::ConnectionLost(msg) => write!(f, "winrm connection lost: {msg}"),
            Self::Transport(msg) => write!(f, "winrm transport error: {msg}"),
        }
    }
}

impl std::error::Error for WinRmError {}

impl From<WinRmError> for ExecutionError {
    fn from(value: WinRmError) -> Self {
        value.into_execution_error()
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::MunioExitCode;
    use munio_execution::{
        REFUSAL_CAPABILITY_UNAVAILABLE, REFUSAL_CRYPTO_PROFILE_UNAVAILABLE,
        REFUSAL_HOST_KEY_MISMATCH, REFUSAL_INTEGRITY_MISMATCH, REFUSAL_UNKNOWN_HOST_IDENTITY,
    };

    use super::*;

    #[test]
    fn error_mappings_preserve_normative_exit_and_refusal_codes() {
        let legacy: ExecutionError = WinRmError::LegacyMechanismRefused("ntlm disabled").into();
        assert_eq!(legacy.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(legacy.refusal_code(), Some(REFUSAL_CAPABILITY_UNAVAILABLE));

        let floor: ExecutionError = WinRmError::TransportFloorRefused("tls12").into();
        assert_eq!(floor.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(
            floor.refusal_code(),
            Some(REFUSAL_CRYPTO_PROFILE_UNAVAILABLE)
        );

        let unknown: ExecutionError = WinRmError::UnknownHostIdentity.into();
        assert_eq!(unknown.refusal_code(), Some(REFUSAL_UNKNOWN_HOST_IDENTITY));

        let mismatch: ExecutionError = WinRmError::HostKeyMismatch.into();
        assert_eq!(mismatch.refusal_code(), Some(REFUSAL_HOST_KEY_MISMATCH));

        let integrity: ExecutionError = WinRmError::Integrity("bad digest").into();
        assert_eq!(integrity.refusal_code(), Some(REFUSAL_INTEGRITY_MISMATCH));

        let auth: ExecutionError = WinRmError::AuthFailed("bad token").into();
        assert_eq!(auth.exit_code(), MunioExitCode::AuthDenied);

        let val: ExecutionError = WinRmError::Validation("bad port").into();
        assert_eq!(val.exit_code(), MunioExitCode::ValidationError);

        let fault = WinRmError::SoapFault {
            code: String::from("s:Receiver"),
            reason: String::from("shell denied"),
        };
        assert!(!fault.is_connection_lost());
        assert_eq!(
            fault.to_string(),
            "winrm soap fault (s:Receiver): shell denied"
        );
        let fault_exec: ExecutionError = fault.into();
        assert_eq!(fault_exec.exit_code(), MunioExitCode::GeneralError);

        let lost = WinRmError::ConnectionLost("eof");
        assert!(lost.is_connection_lost());
        let lost_exec: ExecutionError = lost.into();
        assert_eq!(lost_exec.exit_code(), MunioExitCode::GeneralError);

        for err in [
            WinRmError::Validation("v"),
            WinRmError::LegacyMechanismRefused("l"),
            WinRmError::TransportFloorRefused("t"),
            WinRmError::UnknownHostIdentity,
            WinRmError::HostKeyMismatch,
            WinRmError::AuthFailed("a"),
            WinRmError::Xml("x"),
            WinRmError::WsMan("w"),
            WinRmError::Psrp("p"),
            WinRmError::Integrity("i"),
            WinRmError::ConnectionLost("c"),
            WinRmError::Transport("tr"),
        ] {
            assert!(!err.to_string().is_empty());
            let _ = err.into_execution_error();
        }
    }
}

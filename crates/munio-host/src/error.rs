//! Error taxonomy and uniform wire-error sanitization for the privileged local host adapter.

use std::error::Error;
use std::fmt;

use munio_contracts::ids::MunioExitCode;
use munio_execution::error::ExecutionError;
use munio_execution::host_ipc::sanitize_host_ipc_wire_error;

/// Uniform wire-safe error string for malformed host IPC frames or schemas.
pub const WIRE_ERROR_MALFORMED_FRAME: &str = "malformed host IPC frame";

/// Uniform wire-safe error string for all peer, concurrency, lease, replay, signature, and
/// authorization denials.
pub const WIRE_ERROR_REQUEST_DENIED: &str = "host IPC request denied";

/// Uniform canonical `detail_code` returned in a [`munio_execution::host_ipc::HostStepResponse`]
/// when typed command parameters fail closed-schema validation.
pub const DETAIL_CODE_INVALID_COMMAND_PARAMS: &str = "invalid-command-params";

/// Uniform canonical non-oracle `detail_code` returned in a
/// [`munio_execution::host_ipc::HostStepResponse`] when independent work-item re-verification
/// denies execution.
pub const DETAIL_CODE_REVERIFICATION_DENIED: &str = "reverification-denied";

/// Uniform canonical `detail_code` returned in a [`munio_execution::host_ipc::HostStepResponse`]
/// when the OS backend fails to execute an already verified host step.
pub const DETAIL_CODE_BACKEND_EXECUTION_FAILED: &str = "backend-execution-failed";

/// Uniform canonical `detail_code` returned when an OS backend emits an invalid outcome for the
/// dispatched action class (for example, a read-only action reporting `RebootRequired`).
pub const DETAIL_CODE_INVALID_BACKEND_OUTCOME: &str = "invalid-backend-outcome";

/// Uniform canonical `detail_code` returned when the monotonic request deadline or tightened
/// wall-clock authorization/lease validity window expires after independent re-verification and
/// before OS backend dispatch.
pub const DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED: &str = "dispatch-deadline-expired";

/// Uniform canonical `detail_code` returned when the caller-owned runtime cancellation signal is
/// observed after independent re-verification and strictly before OS backend dispatch.
pub const DETAIL_CODE_DISPATCH_CANCELLED: &str = "dispatch-cancelled";

/// Uniform canonical `detail_code` returned in a [`munio_execution::host_ipc::HostStepResponse`]
/// when internal domain-separated evidence hashing fails before backend dispatch (for example,
/// while verifying a policy setting `value_digest`).
pub const DETAIL_CODE_EVIDENCE_HASH_FAILED: &str = "evidence-hash-failed";

/// Uniform canonical `detail_code` returned in a [`munio_execution::host_ipc::HostStepResponse`]
/// when the protected local audit sink fails to durably persist a pre-dispatch audit record.
pub const DETAIL_CODE_AUDIT_RECORD_FAILED: &str = "audit-record-failed";

/// Typed error surface for `munio-host` command parsing, independent re-verification, and
/// privileged local IPC server handling.
///
/// This enum is `#[non_exhaustive]` so new diagnostic variants can be introduced without breaking
/// downstream callers:
///
/// ```compile_fail
/// use munio_host::HostError;
///
/// fn classify(err: HostError) -> u8 {
///     match err {
///         HostError::UnauthorizedPeer => 1,
///         HostError::ConcurrencyLimitExceeded => 2,
///         HostError::Execution(_) => 3,
///         HostError::InvalidCommandParams(_) => 4,
///         HostError::ReverificationDenied(_) => 5,
///         HostError::BackendFailure(_) => 6,
///         HostError::Transport(_) => 7,
///         HostError::InvalidServerConfig(_) => 8,
///         HostError::AuditFailure(_) => 9,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// OS-derived client peer identity was rejected by the server ACL before reading any bytes.
    UnauthorizedPeer,
    /// Server connection concurrency cap is saturated.
    ConcurrencyLimitExceeded,
    /// Underlying execution-layer host IPC, framing, lease, replay, or work-item error.
    Execution(ExecutionError),
    /// Typed host command parameters failed strict closed-schema validation.
    InvalidCommandParams(&'static str),
    /// Independent work-item re-verification or binding validation denied the step.
    ReverificationDenied(&'static str),
    /// Privileged OS host-step backend returned an execution failure.
    BackendFailure(&'static str),
    /// Local IPC transport, deadline, or evidence hashing failure.
    Transport(&'static str),
    /// Server configuration failed startup invariant checks.
    InvalidServerConfig(&'static str),
    /// Protected local audit sink failed to durably record an audit event.
    AuditFailure(&'static str),
}

impl HostError {
    /// Map this error to the deterministic Munio CLI/service exit code taxonomy.
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::UnauthorizedPeer | Self::ReverificationDenied(_) => MunioExitCode::AuthDenied,
            Self::ConcurrencyLimitExceeded => MunioExitCode::Conflict,
            Self::Execution(err) => err.exit_code(),
            Self::InvalidCommandParams(_) | Self::InvalidServerConfig(_) => {
                MunioExitCode::ValidationError
            }
            Self::BackendFailure(_) | Self::Transport(_) | Self::AuditFailure(_) => {
                MunioExitCode::GeneralError
            }
        }
    }

    /// Collapse this error into a uniform wire-safe message suitable for returning to an
    /// ACL-admitted local IPC peer without leaking lease, binding, replay, or internal
    /// verification oracles.
    #[must_use]
    pub const fn sanitize_for_wire(&self) -> &'static str {
        sanitize_wire_error(self)
    }
}

/// Normalize any [`HostError`] into one of the two uniform wire-safe error strings
/// ([`WIRE_ERROR_MALFORMED_FRAME`] or [`WIRE_ERROR_REQUEST_DENIED`]).
///
/// Detailed [`HostError`] variants are reserved for protected local operator audit logs and MUST
/// NEVER be echoed directly onto the local IPC transport.
#[must_use]
pub const fn sanitize_wire_error(err: &HostError) -> &'static str {
    match err {
        HostError::Execution(exec_err) => sanitize_host_ipc_wire_error(exec_err),
        HostError::InvalidCommandParams(_) => WIRE_ERROR_MALFORMED_FRAME,
        HostError::UnauthorizedPeer
        | HostError::ConcurrencyLimitExceeded
        | HostError::ReverificationDenied(_)
        | HostError::BackendFailure(_)
        | HostError::Transport(_)
        | HostError::InvalidServerConfig(_)
        | HostError::AuditFailure(_) => WIRE_ERROR_REQUEST_DENIED,
    }
}

impl From<ExecutionError> for HostError {
    fn from(value: ExecutionError) -> Self {
        Self::Execution(value)
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnauthorizedPeer => f.write_str("unauthorized host IPC peer"),
            Self::ConcurrencyLimitExceeded => {
                f.write_str("host IPC server concurrency limit exceeded")
            }
            Self::Execution(err) => write!(f, "host IPC execution error: {err}"),
            Self::InvalidCommandParams(msg) => write!(f, "invalid host command parameters: {msg}"),
            Self::ReverificationDenied(msg) => {
                write!(f, "independent host step re-verification denied: {msg}")
            }
            Self::BackendFailure(msg) => write!(f, "host step backend failure: {msg}"),
            Self::Transport(msg) => write!(f, "host IPC transport error: {msg}"),
            Self::InvalidServerConfig(msg) => {
                write!(f, "invalid host adapter server configuration: {msg}")
            }
            Self::AuditFailure(msg) => {
                write!(f, "host audit sink persistence failure: {msg}")
            }
        }
    }
}

impl Error for HostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Execution(err) => Some(err),
            Self::UnauthorizedPeer
            | Self::ConcurrencyLimitExceeded
            | Self::InvalidCommandParams(_)
            | Self::ReverificationDenied(_)
            | Self::BackendFailure(_)
            | Self::Transport(_)
            | Self::InvalidServerConfig(_)
            | Self::AuditFailure(_) => None,
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn str_bytes_eq(a: &str, b: &str) -> bool {
        let ab = a.as_bytes();
        let bb = b.as_bytes();
        if ab.len() != bb.len() {
            return false;
        }
        let mut idx = 0;
        while idx < ab.len() {
            if ab[idx] != bb[idx] {
                return false;
            }
            idx += 1;
        }
        true
    }

    fn verify_wire_collapse(err: &HostError, expect_malformed: bool) {
        let wire = sanitize_wire_error(err);
        let via_method = err.sanitize_for_wire();
        assert!(str_bytes_eq(wire, via_method));
        if expect_malformed {
            assert!(str_bytes_eq(wire, WIRE_ERROR_MALFORMED_FRAME));
            kani::cover!(str_bytes_eq(wire, WIRE_ERROR_MALFORMED_FRAME));
        } else {
            assert!(str_bytes_eq(wire, WIRE_ERROR_REQUEST_DENIED));
            kani::cover!(str_bytes_eq(wire, WIRE_ERROR_REQUEST_DENIED));
        }
    }

    #[kani::proof]
    #[kani::unwind(26)]
    fn kani_wire_error_sanitization_collapses_auth_oracles() {
        const E0: HostError = HostError::UnauthorizedPeer;
        const E1: HostError = HostError::ConcurrencyLimitExceeded;
        const E2: HostError = HostError::InvalidCommandParams("secret-param-detail");
        const E3: HostError = HostError::ReverificationDenied("secret-quorum-detail");
        const E4: HostError = HostError::BackendFailure("secret-os-detail");
        const E5: HostError = HostError::Transport("secret-pipe-detail");
        const E6: HostError = HostError::InvalidServerConfig("secret-cfg-detail");
        const E7: HostError = HostError::Execution(ExecutionError::HostIpc("secret-frame-detail"));
        const E8: HostError = HostError::Execution(ExecutionError::Validation("secret-field"));
        const E9: HostError =
            HostError::Execution(ExecutionError::AuthDenied("secret-lease-unknown"));
        const E10: HostError = HostError::Execution(ExecutionError::Conflict("secret-replay-hit"));
        const E11: HostError =
            HostError::Execution(ExecutionError::SafetyBlocked("secret-safety-veto"));
        const E12: HostError = HostError::Execution(ExecutionError::HostKeyMismatch);
        const E13: HostError =
            HostError::Execution(ExecutionError::NotFound("secret-missing-item"));
        const E14: HostError = HostError::AuditFailure("secret-audit-detail");

        let variant: u8 = kani::any();
        kani::assume(variant < 15);

        match variant {
            0 => verify_wire_collapse(&E0, false),
            1 => verify_wire_collapse(&E1, false),
            2 => verify_wire_collapse(&E2, true),
            3 => verify_wire_collapse(&E3, false),
            4 => verify_wire_collapse(&E4, false),
            5 => verify_wire_collapse(&E5, false),
            6 => verify_wire_collapse(&E6, false),
            7 => verify_wire_collapse(&E7, true),
            8 => verify_wire_collapse(&E8, true),
            9 => verify_wire_collapse(&E9, false),
            10 => verify_wire_collapse(&E10, false),
            11 => verify_wire_collapse(&E11, false),
            12 => verify_wire_collapse(&E12, false),
            13 => verify_wire_collapse(&E13, false),
            _ => verify_wire_collapse(&E14, false),
        }
    }
}

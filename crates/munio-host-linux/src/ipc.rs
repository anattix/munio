//! Platform-neutral Linux local Unix-socket IPC timeout clamping, `SO_PEERCRED` peer-identity
//! validation, and I/O error classification helpers.

use std::io;
use std::time::Duration;

use munio_execution::host_ipc::{HostIpcFrameReadError, PeerIdentity};

use crate::error::LinuxHostError;

/// Minimum non-zero socket timeout in microseconds (`1µs`) so Linux `SO_RCVTIMEO`/`SO_SNDTIMEO`
/// `struct timeval` never truncates a sub-microsecond positive duration into `0` (infinite wait).
pub const MIN_LINUX_SOCKET_TIMEOUT_MICROS: u64 = 1;

/// Maximum socket timeout in microseconds (`300s` / 5 minutes) applied to Linux `UnixStream`
/// reads and writes.
pub const MAX_LINUX_SOCKET_TIMEOUT_MICROS: u64 = 300_000_000;

/// Deterministic disposition for an `io::ErrorKind` observed during a Linux Unix-socket read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadIoDisposition {
    /// Syscall was interrupted by a signal (`EINTR`); retry read while deadline permits.
    RetryInterrupted,
    /// Socket read timed out (`WouldBlock` / `TimedOut`).
    TimedOut,
    /// Peer closed or reset the socket before completing the frame.
    Truncated,
    /// Non-timeout transport error.
    Transport,
}

/// Deterministic disposition for an `io::ErrorKind` observed during a Linux Unix-socket write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteIoDisposition {
    /// Syscall was interrupted by a signal (`EINTR`); retry write while deadline permits.
    RetryInterrupted,
    /// Socket write timed out (`WouldBlock` / `TimedOut`).
    TimedOut,
    /// Non-timeout transport write error.
    Transport,
}

/// Clamp and validate an optional socket timeout for Linux `SO_RCVTIMEO` / `SO_SNDTIMEO`.
///
/// - `None` disables the timeout.
/// - `Some(Duration::ZERO)` fails closed with [`HostIpcFrameReadError::TimeoutConfigurationFailed`]
///   because Linux treats a zero `struct timeval` as an infinite blocking wait rather than an
///   immediate timeout.
/// - Any positive sub-microsecond duration (`1ns..=999ns`) is rounded up to
///   [`MIN_LINUX_SOCKET_TIMEOUT_MICROS`] (`1µs`) for the same reason.
/// - Any duration exceeding [`MAX_LINUX_SOCKET_TIMEOUT_MICROS`] is clamped to
///   [`MAX_LINUX_SOCKET_TIMEOUT_MICROS`].
///
/// # Errors
///
/// Returns [`HostIpcFrameReadError::TimeoutConfigurationFailed`] when `timeout` is
/// `Some(Duration::ZERO)`.
pub fn clamp_linux_socket_timeout(
    timeout: Option<Duration>,
) -> Result<Option<Duration>, HostIpcFrameReadError> {
    let Some(dur) = timeout else {
        return Ok(None);
    };
    if dur.is_zero() {
        return Err(HostIpcFrameReadError::TimeoutConfigurationFailed);
    }
    let min_dur = Duration::from_micros(MIN_LINUX_SOCKET_TIMEOUT_MICROS);
    let max_dur = Duration::from_micros(MAX_LINUX_SOCKET_TIMEOUT_MICROS);
    Ok(Some(dur.clamp(min_dur, max_dur)))
}

/// Validate Linux `SO_PEERCRED` credentials and convert them into [`PeerIdentity::Unix`].
///
/// Fails closed if `uid == u32::MAX` or `gid == u32::MAX` (Linux `INVALID_UID`/`INVALID_GID`
/// sentinel when credentials are unmapped in the current user namespace) or if an observed peer
/// `pid` is non-positive (`<= 0`).
///
/// # Errors
///
/// Returns [`LinuxHostError::IpcTransport`] if any credential field carries an invalid sentinel.
pub const fn peer_identity_from_linux_ucred(
    uid: u32,
    gid: u32,
    pid: Option<i32>,
) -> Result<PeerIdentity, LinuxHostError> {
    if uid == u32::MAX || gid == u32::MAX {
        return Err(LinuxHostError::IpcTransport(
            "SO_PEERCRED returned unmapped INVALID_UID or INVALID_GID sentinel",
        ));
    }
    if let Some(p) = pid
        && p <= 0
    {
        return Err(LinuxHostError::IpcTransport(
            "SO_PEERCRED returned non-positive peer PID",
        ));
    }
    Ok(PeerIdentity::Unix { uid, gid })
}

/// Classify a Rust `std::io::ErrorKind` from a Linux Unix-socket `read()` call.
#[must_use]
pub const fn classify_read_io_error_kind(kind: io::ErrorKind) -> ReadIoDisposition {
    match kind {
        io::ErrorKind::Interrupted => ReadIoDisposition::RetryInterrupted,
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ReadIoDisposition::TimedOut,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe => ReadIoDisposition::Truncated,
        _ => ReadIoDisposition::Transport,
    }
}

/// Classify a Rust `std::io::ErrorKind` from a Linux Unix-socket `write()` call.
#[must_use]
pub const fn classify_write_io_error_kind(kind: io::ErrorKind) -> WriteIoDisposition {
    match kind {
        io::ErrorKind::Interrupted => WriteIoDisposition::RetryInterrupted,
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => WriteIoDisposition::TimedOut,
        _ => WriteIoDisposition::Transport,
    }
}

/// Verify that `target_os` supports live Linux Unix-socket IPC (`SO_PEERCRED`).
///
/// Returns `Ok(())` only for `"linux"` and fails closed with
/// [`LinuxHostError::UnsupportedPlatform`] for all other operating-system identifiers.
///
/// # Errors
///
/// Returns [`LinuxHostError::UnsupportedPlatform`] when `target_os` is not `"linux"`.
pub const fn ensure_linux_ipc_supported_for_target(target_os: &str) -> Result<(), LinuxHostError> {
    if matches!(target_os.as_bytes(), b"linux") {
        Ok(())
    } else {
        Err(LinuxHostError::UnsupportedPlatform)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_linux_ipc_timeout_and_peercred_bounds() {
        let secs: u64 = kani::any();
        let nanos: u32 = kani::any();
        kani::assume(nanos < 1_000_000_000);
        let dur = Duration::new(secs, nanos);

        let timeout_outcome_valid = match clamp_linux_socket_timeout(Some(dur)) {
            Ok(Some(clamped)) => {
                assert!(!dur.is_zero());
                assert!(clamped >= Duration::from_micros(MIN_LINUX_SOCKET_TIMEOUT_MICROS));
                assert!(clamped <= Duration::from_micros(MAX_LINUX_SOCKET_TIMEOUT_MICROS));
                kani::cover!(dur < Duration::from_micros(1));
                kani::cover!(dur > Duration::from_micros(MAX_LINUX_SOCKET_TIMEOUT_MICROS));
                kani::cover!(clamped == dur);
                true
            }
            Ok(None) => false,
            Err(err) => {
                assert!(dur.is_zero());
                assert!(matches!(
                    err,
                    HostIpcFrameReadError::TimeoutConfigurationFailed
                ));
                kani::cover!(dur.is_zero());
                true
            }
        };
        assert!(timeout_outcome_valid);

        assert!(matches!(clamp_linux_socket_timeout(None), Ok(None)));

        let uid: u32 = kani::any();
        let gid: u32 = kani::any();
        let has_pid: bool = kani::any();
        let raw_pid: i32 = kani::any();
        let pid = if has_pid { Some(raw_pid) } else { None };
        let peer_outcome_valid = match peer_identity_from_linux_ucred(uid, gid, pid) {
            Ok(PeerIdentity::Unix { uid: u, gid: g }) => {
                assert_eq!(u, uid);
                assert_eq!(g, gid);
                assert!(uid != u32::MAX);
                assert!(gid != u32::MAX);
                if let Some(p) = pid {
                    assert!(p > 0);
                }
                kani::cover!(uid == 0 && gid == 0);
                true
            }
            Ok(_) => false,
            Err(_) => {
                assert!(uid == u32::MAX || gid == u32::MAX || pid.is_some_and(|p| p <= 0));
                kani::cover!(uid == u32::MAX);
                kani::cover!(gid == u32::MAX);
                kani::cover!(pid == Some(0));
                true
            }
        };
        assert!(peer_outcome_valid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_linux_socket_timeout_enforces_zero_submicro_and_ceiling() {
        assert_eq!(clamp_linux_socket_timeout(None), Ok(None));
        assert_eq!(
            clamp_linux_socket_timeout(Some(Duration::ZERO)),
            Err(HostIpcFrameReadError::TimeoutConfigurationFailed)
        );
        assert_eq!(
            clamp_linux_socket_timeout(Some(Duration::from_nanos(1))),
            Ok(Some(Duration::from_micros(MIN_LINUX_SOCKET_TIMEOUT_MICROS)))
        );
        assert_eq!(
            clamp_linux_socket_timeout(Some(Duration::from_nanos(999))),
            Ok(Some(Duration::from_micros(MIN_LINUX_SOCKET_TIMEOUT_MICROS)))
        );
        assert_eq!(
            clamp_linux_socket_timeout(Some(Duration::from_millis(250))),
            Ok(Some(Duration::from_millis(250)))
        );
        assert_eq!(
            clamp_linux_socket_timeout(Some(Duration::from_secs(9999))),
            Ok(Some(Duration::from_micros(MAX_LINUX_SOCKET_TIMEOUT_MICROS)))
        );
    }

    #[test]
    fn peer_identity_from_linux_ucred_validates_uid_gid_and_pid() {
        assert_eq!(
            peer_identity_from_linux_ucred(1000, 1000, Some(42)),
            Ok(PeerIdentity::Unix {
                uid: 1000,
                gid: 1000
            })
        );
        assert_eq!(
            peer_identity_from_linux_ucred(0, 0, None),
            Ok(PeerIdentity::Unix { uid: 0, gid: 0 })
        );
        assert!(matches!(
            peer_identity_from_linux_ucred(u32::MAX, 1000, Some(42)),
            Err(LinuxHostError::IpcTransport(_))
        ));
        assert!(matches!(
            peer_identity_from_linux_ucred(1000, u32::MAX, Some(42)),
            Err(LinuxHostError::IpcTransport(_))
        ));
        assert!(matches!(
            peer_identity_from_linux_ucred(1000, 1000, Some(0)),
            Err(LinuxHostError::IpcTransport(_))
        ));
        assert!(matches!(
            peer_identity_from_linux_ucred(1000, 1000, Some(-1)),
            Err(LinuxHostError::IpcTransport(_))
        ));
    }

    #[test]
    fn io_error_classification_covers_all_dispositions() {
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::Interrupted),
            ReadIoDisposition::RetryInterrupted
        );
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::WouldBlock),
            ReadIoDisposition::TimedOut
        );
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::TimedOut),
            ReadIoDisposition::TimedOut
        );
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::UnexpectedEof),
            ReadIoDisposition::Truncated
        );
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::ConnectionReset),
            ReadIoDisposition::Truncated
        );
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::BrokenPipe),
            ReadIoDisposition::Truncated
        );
        assert_eq!(
            classify_read_io_error_kind(io::ErrorKind::PermissionDenied),
            ReadIoDisposition::Transport
        );

        assert_eq!(
            classify_write_io_error_kind(io::ErrorKind::Interrupted),
            WriteIoDisposition::RetryInterrupted
        );
        assert_eq!(
            classify_write_io_error_kind(io::ErrorKind::WouldBlock),
            WriteIoDisposition::TimedOut
        );
        assert_eq!(
            classify_write_io_error_kind(io::ErrorKind::TimedOut),
            WriteIoDisposition::TimedOut
        );
        assert_eq!(
            classify_write_io_error_kind(io::ErrorKind::BrokenPipe),
            WriteIoDisposition::Transport
        );
    }

    #[test]
    fn ensure_linux_ipc_supported_for_target_accepts_only_lowercase_linux() {
        assert_eq!(ensure_linux_ipc_supported_for_target("linux"), Ok(()));
        for unsupported in ["macos", "windows", "freebsd", "LINUX", "linux ", ""] {
            assert_eq!(
                ensure_linux_ipc_supported_for_target(unsupported),
                Err(LinuxHostError::UnsupportedPlatform)
            );
        }
        assert_eq!(
            ensure_linux_ipc_supported_for_target(std::env::consts::OS).is_ok(),
            cfg!(target_os = "linux")
        );
    }
}

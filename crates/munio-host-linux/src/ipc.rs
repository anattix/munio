//! Platform-neutral Linux local Unix-socket IPC timeout clamping, `SO_PEERCRED` peer-identity
//! validation, and I/O error classification helpers.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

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

/// Compute the remaining clamped Linux socket timeout until `deadline` relative to `now`.
///
/// Returns `None` once `now >= deadline` so callers fail closed immediately instead of issuing
/// another blocking syscall with a stale or zero timeout.
#[must_use]
pub fn remaining_socket_deadline_timeout(deadline: Instant, now: Instant) -> Option<Duration> {
    let remaining = deadline.checked_duration_since(now)?;
    if remaining.is_zero() {
        return None;
    }
    let min_dur = Duration::from_micros(MIN_LINUX_SOCKET_TIMEOUT_MICROS);
    let max_dur = Duration::from_micros(MAX_LINUX_SOCKET_TIMEOUT_MICROS);
    Some(remaining.clamp(min_dur, max_dur))
}

/// Read one chunk while enforcing an optional total monotonic `deadline` across `EINTR` retries.
///
/// Before every `read()` attempt (including after `EINTR`), recomputes the remaining budget and
/// updates the underlying socket read timeout via `set_timeout`.
///
/// # Errors
///
/// Returns [`HostIpcFrameReadError::TimedOut`] when `deadline` expires or the read times out,
/// [`HostIpcFrameReadError::TimeoutConfigurationFailed`] if updating the socket timeout fails,
/// [`HostIpcFrameReadError::Truncated`] on peer reset/EOF errors, or
/// [`HostIpcFrameReadError::Transport`] on other I/O errors.
pub fn read_chunk_with_deadline<R, FSet, FNow>(
    reader: &mut R,
    dst: &mut [u8],
    deadline: Option<Instant>,
    mut set_timeout: FSet,
    mut now: FNow,
) -> Result<usize, HostIpcFrameReadError>
where
    R: Read,
    FSet: FnMut(Option<Duration>) -> io::Result<()>,
    FNow: FnMut() -> Instant,
{
    loop {
        if let Some(dl) = deadline {
            let Some(rem) = remaining_socket_deadline_timeout(dl, now()) else {
                return Err(HostIpcFrameReadError::TimedOut);
            };
            set_timeout(Some(rem))
                .map_err(|_| HostIpcFrameReadError::TimeoutConfigurationFailed)?;
        }
        match reader.read(dst) {
            Ok(n) => return Ok(n),
            Err(err) => match classify_read_io_error_kind(err.kind()) {
                ReadIoDisposition::RetryInterrupted => continue,
                ReadIoDisposition::TimedOut => return Err(HostIpcFrameReadError::TimedOut),
                ReadIoDisposition::Truncated => return Err(HostIpcFrameReadError::Truncated),
                ReadIoDisposition::Transport => return Err(HostIpcFrameReadError::Transport),
            },
        }
    }
}

/// Write and flush an entire response frame while enforcing a single total monotonic deadline
/// derived from `write_timeout` across all partial writes, `EINTR` retries, and flush attempts.
///
/// # Errors
///
/// Returns [`LinuxHostError::DeadlineExceeded`] when the total monotonic write budget expires or
/// any write/flush syscall times out, or [`LinuxHostError::IpcTransport`] on invalid timeout
/// configuration, zero-byte write progress, or non-timeout transport errors.
pub fn write_frame_with_deadline<W, FSet, FNow>(
    writer: &mut W,
    frame: &[u8],
    write_timeout: Duration,
    mut set_timeout: FSet,
    mut now: FNow,
) -> Result<(), LinuxHostError>
where
    W: Write,
    FSet: FnMut(Option<Duration>) -> io::Result<()>,
    FNow: FnMut() -> Instant,
{
    let Some(clamped) = clamp_linux_socket_timeout(Some(write_timeout))
        .map_err(|_| LinuxHostError::IpcTransport("invalid Linux Unix-socket write timeout"))?
    else {
        return Err(LinuxHostError::IpcTransport(
            "invalid Linux Unix-socket write timeout",
        ));
    };
    let start = now();
    let deadline = start
        .checked_add(clamped)
        .ok_or(LinuxHostError::IpcTransport(
            "Linux Unix-socket write deadline overflowed monotonic clock",
        ))?;

    let mut written = 0usize;
    while written < frame.len() {
        let Some(rem) = remaining_socket_deadline_timeout(deadline, now()) else {
            return Err(LinuxHostError::DeadlineExceeded);
        };
        set_timeout(Some(rem)).map_err(|_| {
            LinuxHostError::IpcTransport("failed to configure Linux Unix-socket write timeout")
        })?;
        match writer.write(&frame[written..]) {
            Ok(0) => {
                return Err(LinuxHostError::IpcTransport(
                    "Linux Unix-socket write returned zero bytes before frame completed",
                ));
            }
            Ok(n) => written = written.saturating_add(n),
            Err(err) => match classify_write_io_error_kind(err.kind()) {
                WriteIoDisposition::RetryInterrupted => continue,
                WriteIoDisposition::TimedOut => return Err(LinuxHostError::DeadlineExceeded),
                WriteIoDisposition::Transport => {
                    return Err(LinuxHostError::IpcTransport(
                        "Linux Unix-socket response write failed",
                    ));
                }
            },
        }
    }

    loop {
        let Some(rem) = remaining_socket_deadline_timeout(deadline, now()) else {
            return Err(LinuxHostError::DeadlineExceeded);
        };
        set_timeout(Some(rem)).map_err(|_| {
            LinuxHostError::IpcTransport("failed to configure Linux Unix-socket flush timeout")
        })?;
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(err) => match classify_write_io_error_kind(err.kind()) {
                WriteIoDisposition::RetryInterrupted => continue,
                WriteIoDisposition::TimedOut => return Err(LinuxHostError::DeadlineExceeded),
                WriteIoDisposition::Transport => {
                    return Err(LinuxHostError::IpcTransport(
                        "Linux Unix-socket response flush failed",
                    ));
                }
            },
        }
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
    fn deadline_bounded_read_and_write_enforce_total_budget_across_partial_writes_and_eintr() {
        use std::cell::Cell;
        use std::collections::VecDeque;

        let t0 = Instant::now();
        assert_eq!(remaining_socket_deadline_timeout(t0, t0), None);
        assert_eq!(
            remaining_socket_deadline_timeout(t0, t0 + Duration::from_millis(1)),
            None
        );
        assert_eq!(
            remaining_socket_deadline_timeout(t0 + Duration::from_nanos(5), t0),
            Some(Duration::from_micros(MIN_LINUX_SOCKET_TIMEOUT_MICROS))
        );
        assert_eq!(
            remaining_socket_deadline_timeout(t0 + Duration::from_secs(9999), t0),
            Some(Duration::from_micros(MAX_LINUX_SOCKET_TIMEOUT_MICROS))
        );

        struct ScriptedWriter {
            writes: VecDeque<io::Result<usize>>,
            flushes: VecDeque<io::Result<()>>,
            sink: Vec<u8>,
        }
        impl Write for ScriptedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                match self.writes.pop_front() {
                    Some(Ok(n)) => {
                        let take = n.min(buf.len());
                        self.sink.extend_from_slice(&buf[..take]);
                        Ok(take)
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(0),
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushes.pop_front().unwrap_or(Ok(()))
            }
        }

        // Partial writes + EINTR on write and flush shrink timeout monotonically and succeed.
        let mut writer = ScriptedWriter {
            writes: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(2),
                Ok(3),
            ]),
            flushes: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(()),
            ]),
            sink: Vec::new(),
        };
        let elapsed_ms = Cell::new(0u64);
        let mut recorded_timeouts = Vec::new();
        let res = write_frame_with_deadline(
            &mut writer,
            b"hello",
            Duration::from_millis(100),
            |t| {
                recorded_timeouts.push(t);
                Ok(())
            },
            || {
                let cur = elapsed_ms.get();
                elapsed_ms.set(cur + 15);
                t0 + Duration::from_millis(cur)
            },
        );
        assert_eq!(res, Ok(()));
        assert_eq!(writer.sink, b"hello");
        // Five syscalls (write EINTR, write 2, write 3, flush EINTR, flush Ok); timeouts strictly shrink.
        assert_eq!(recorded_timeouts.len(), 5);
        assert_eq!(recorded_timeouts[0], Some(Duration::from_millis(85)));
        assert_eq!(recorded_timeouts[1], Some(Duration::from_millis(70)));
        assert_eq!(recorded_timeouts[2], Some(Duration::from_millis(55)));
        assert_eq!(recorded_timeouts[3], Some(Duration::from_millis(40)));
        assert_eq!(recorded_timeouts[4], Some(Duration::from_millis(25)));

        // Repeated EINTR exhausting total write deadline fails with DeadlineExceeded.
        let mut eintr_writer = ScriptedWriter {
            writes: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr-1")),
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr-2")),
            ]),
            flushes: VecDeque::new(),
            sink: Vec::new(),
        };
        let ticks = Cell::new(0u64);
        let err = write_frame_with_deadline(
            &mut eintr_writer,
            b"abc",
            Duration::from_millis(50),
            |_| Ok(()),
            || {
                let cur = ticks.get();
                ticks.set(cur + 30);
                t0 + Duration::from_millis(cur)
            },
        );
        assert_eq!(err, Err(LinuxHostError::DeadlineExceeded));

        // Exhausted budget before flush fails with DeadlineExceeded.
        let mut flush_expire_writer = ScriptedWriter {
            writes: VecDeque::from([Ok(3)]),
            flushes: VecDeque::from([Ok(())]),
            sink: Vec::new(),
        };
        let ticks_f = Cell::new(0u64);
        let err_f = write_frame_with_deadline(
            &mut flush_expire_writer,
            b"abc",
            Duration::from_millis(40),
            |_| Ok(()),
            || {
                let cur = ticks_f.get();
                ticks_f.set(cur + 25);
                t0 + Duration::from_millis(cur)
            },
        );
        assert_eq!(err_f, Err(LinuxHostError::DeadlineExceeded));

        // Zero-byte write, zero timeout, set_timeout failure, TimedOut, and Transport errors.
        let mut zero_writer = ScriptedWriter {
            writes: VecDeque::from([Ok(0)]),
            flushes: VecDeque::new(),
            sink: Vec::new(),
        };
        assert!(matches!(
            write_frame_with_deadline(&mut zero_writer, b"a", Duration::ZERO, |_| Ok(()), || t0),
            Err(LinuxHostError::IpcTransport(_))
        ));
        assert!(matches!(
            write_frame_with_deadline(
                &mut zero_writer,
                b"a",
                Duration::from_millis(10),
                |_| Ok(()),
                || t0
            ),
            Err(LinuxHostError::IpcTransport(_))
        ));
        let mut fail_set_writer = ScriptedWriter {
            writes: VecDeque::from([Ok(1)]),
            flushes: VecDeque::from([Ok(())]),
            sink: Vec::new(),
        };
        assert!(matches!(
            write_frame_with_deadline(
                &mut fail_set_writer,
                b"a",
                Duration::from_millis(10),
                |_| Err(io::Error::other("sockopt")),
                || t0
            ),
            Err(LinuxHostError::IpcTransport(_))
        ));
        let mut fail_flush_set_writer = ScriptedWriter {
            writes: VecDeque::from([Ok(1)]),
            flushes: VecDeque::from([Ok(())]),
            sink: Vec::new(),
        };
        let mut set_calls = 0usize;
        assert!(matches!(
            write_frame_with_deadline(
                &mut fail_flush_set_writer,
                b"a",
                Duration::from_millis(10),
                |_| {
                    set_calls += 1;
                    if set_calls == 2 {
                        Err(io::Error::other("flush-sockopt"))
                    } else {
                        Ok(())
                    }
                },
                || t0
            ),
            Err(LinuxHostError::IpcTransport(_))
        ));
        let mut write_to = ScriptedWriter {
            writes: VecDeque::from([Err(io::Error::new(io::ErrorKind::TimedOut, "to"))]),
            flushes: VecDeque::new(),
            sink: Vec::new(),
        };
        assert_eq!(
            write_frame_with_deadline(
                &mut write_to,
                b"a",
                Duration::from_millis(10),
                |_| Ok(()),
                || t0
            ),
            Err(LinuxHostError::DeadlineExceeded)
        );
        let mut write_tr = ScriptedWriter {
            writes: VecDeque::from([Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe"))]),
            flushes: VecDeque::new(),
            sink: Vec::new(),
        };
        assert!(matches!(
            write_frame_with_deadline(
                &mut write_tr,
                b"a",
                Duration::from_millis(10),
                |_| Ok(()),
                || t0
            ),
            Err(LinuxHostError::IpcTransport(_))
        ));
        let mut flush_to = ScriptedWriter {
            writes: VecDeque::from([Ok(1)]),
            flushes: VecDeque::from([Err(io::Error::new(io::ErrorKind::WouldBlock, "wb"))]),
            sink: Vec::new(),
        };
        assert_eq!(
            write_frame_with_deadline(
                &mut flush_to,
                b"a",
                Duration::from_millis(10),
                |_| Ok(()),
                || t0
            ),
            Err(LinuxHostError::DeadlineExceeded)
        );
        let mut flush_tr = ScriptedWriter {
            writes: VecDeque::from([Ok(1)]),
            flushes: VecDeque::from([Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe"))]),
            sink: Vec::new(),
        };
        assert!(matches!(
            write_frame_with_deadline(
                &mut flush_tr,
                b"a",
                Duration::from_millis(10),
                |_| Ok(()),
                || t0
            ),
            Err(LinuxHostError::IpcTransport(_))
        ));

        // Read loop with deadline across EINTR retries.
        struct ScriptedReader {
            reads: VecDeque<io::Result<Vec<u8>>>,
        }
        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.reads.pop_front() {
                    Some(Ok(bytes)) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(0),
                }
            }
        }

        let mut reader = ScriptedReader {
            reads: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                Ok(b"ok".to_vec()),
            ]),
        };
        let mut buf = [0u8; 8];
        let r_ticks = Cell::new(0u64);
        let mut read_timeouts = Vec::new();
        let read_res = read_chunk_with_deadline(
            &mut reader,
            &mut buf,
            Some(t0 + Duration::from_millis(50)),
            |t| {
                read_timeouts.push(t);
                Ok(())
            },
            || {
                let cur = r_ticks.get();
                r_ticks.set(cur + 20);
                t0 + Duration::from_millis(cur)
            },
        );
        assert_eq!(read_res, Ok(2));
        assert_eq!(&buf[..2], b"ok");
        assert_eq!(
            read_timeouts,
            vec![
                Some(Duration::from_millis(50)),
                Some(Duration::from_millis(30))
            ]
        );

        // Read deadline expiry across repeated EINTR returns TimedOut.
        let mut exp_reader = ScriptedReader {
            reads: VecDeque::from([Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"))]),
        };
        let r_exp = Cell::new(0u64);
        assert_eq!(
            read_chunk_with_deadline(
                &mut exp_reader,
                &mut buf,
                Some(t0 + Duration::from_millis(10)),
                |_| Ok(()),
                || {
                    let cur = r_exp.get();
                    r_exp.set(cur + 15);
                    t0 + Duration::from_millis(cur)
                },
            ),
            Err(HostIpcFrameReadError::TimedOut)
        );

        // Read without deadline + all error dispositions + set_timeout failure.
        let mut no_dl_reader = ScriptedReader {
            reads: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::TimedOut, "to")),
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "rst")),
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "perm")),
            ]),
        };
        assert_eq!(
            read_chunk_with_deadline(&mut no_dl_reader, &mut buf, None, |_| Ok(()), || t0),
            Err(HostIpcFrameReadError::TimedOut)
        );
        assert_eq!(
            read_chunk_with_deadline(&mut no_dl_reader, &mut buf, None, |_| Ok(()), || t0),
            Err(HostIpcFrameReadError::Truncated)
        );
        assert_eq!(
            read_chunk_with_deadline(&mut no_dl_reader, &mut buf, None, |_| Ok(()), || t0),
            Err(HostIpcFrameReadError::Transport)
        );
        let mut cfg_fail_reader = ScriptedReader {
            reads: VecDeque::from([Ok(b"x".to_vec())]),
        };
        assert_eq!(
            read_chunk_with_deadline(
                &mut cfg_fail_reader,
                &mut buf,
                Some(t0 + Duration::from_millis(10)),
                |_| Err(io::Error::other("sockopt")),
                || t0
            ),
            Err(HostIpcFrameReadError::TimeoutConfigurationFailed)
        );
    }
}

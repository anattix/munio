//! Bounded RFC 4254 SSH exec channel state machine preserving distinct exit status, exit signal,
//! stdout truncation, and stderr truncation accounting.

use crate::error::SshError;

/// Hard ceiling on buffered stdout bytes per SSH exec invocation (`512 KiB`).
pub const MAX_SSH_STDOUT_BYTES: usize = 512 * 1024;

/// Hard ceiling on buffered stderr bytes per SSH exec invocation (`128 KiB`).
pub const MAX_SSH_STDERR_BYTES: usize = 128 * 1024;

/// Maximum length of an RFC 4254 `exit-signal` name or diagnostic message (`128` bytes).
pub const MAX_EXIT_SIGNAL_BYTES: usize = 128;

/// Configurable per-channel output ceilings capped by crate-wide hard ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelLimits {
    /// Maximum stdout bytes retained before latching `stdout_truncated = true`.
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes retained before latching `stderr_truncated = true`.
    pub max_stderr_bytes: usize,
}

impl Default for ChannelLimits {
    fn default() -> Self {
        Self {
            max_stdout_bytes: MAX_SSH_STDOUT_BYTES,
            max_stderr_bytes: MAX_SSH_STDERR_BYTES,
        }
    }
}

impl ChannelLimits {
    /// Validate channel limits against crate-wide hard ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if either bound is zero or exceeds its hard ceiling.
    pub fn validate(&self) -> Result<(), SshError> {
        if self.max_stdout_bytes == 0 || self.max_stdout_bytes > MAX_SSH_STDOUT_BYTES {
            return Err(SshError::Validation(
                "ssh max_stdout_bytes must be within 1..=MAX_SSH_STDOUT_BYTES",
            ));
        }
        if self.max_stderr_bytes == 0 || self.max_stderr_bytes > MAX_SSH_STDERR_BYTES {
            return Err(SshError::Validation(
                "ssh max_stderr_bytes must be within 1..=MAX_SSH_STDERR_BYTES",
            ));
        }
        Ok(())
    }
}

/// RFC 4254 §6.10 distinct process termination outcome.
///
/// Exit codes, signals, and missing termination metadata remain strictly distinct so callers
/// never conflate signal-killed execution with a normal exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitOutcome {
    /// Remote process exited normally with numeric status code (`0` = success).
    ExitStatus(u32),
    /// Remote process terminated via POSIX signal.
    ExitSignal {
        /// Signal name without leading `SIG` per RFC 4254 §6.10 (for example `"KILL"`).
        signal_name: String,
        /// Whether a core dump was generated.
        core_dumped: bool,
        /// Sanitized optional diagnostic message.
        error_message: String,
    },
    /// Channel closed without transmitting either `exit-status` or `exit-signal`.
    Missing,
}

/// Completed RFC 4254 exec channel output with explicit truncation flags and exit outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelOutput {
    /// Bounded stdout bytes collected prior to truncation.
    pub stdout: Vec<u8>,
    /// Bounded stderr bytes collected prior to truncation.
    pub stderr: Vec<u8>,
    /// `true` iff stdout exceeded `ChannelLimits::max_stdout_bytes`.
    pub stdout_truncated: bool,
    /// `true` iff stderr exceeded `ChannelLimits::max_stderr_bytes`.
    pub stderr_truncated: bool,
    /// Distinct exit status / exit signal / missing outcome.
    pub exit: ExitOutcome,
}

impl ChannelOutput {
    /// Enforce configured stdout/stderr byte ceilings and `exit-signal` sanitization on a
    /// transport-returned [`ChannelOutput`] before retaining or parsing it.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `limits` are invalid or [`SshError::Channel`] if
    /// stdout/stderr exceed `limits` or `exit` contains invalid `exit-signal` metadata.
    pub fn validate(&self, limits: ChannelLimits) -> Result<(), SshError> {
        limits.validate()?;
        if self.stdout.len() > limits.max_stdout_bytes {
            return Err(SshError::Channel(
                "ssh channel stdout exceeds configured limit",
            ));
        }
        if self.stderr.len() > limits.max_stderr_bytes {
            return Err(SshError::Channel(
                "ssh channel stderr exceeds configured limit",
            ));
        }
        if let ExitOutcome::ExitSignal {
            signal_name,
            error_message,
            ..
        } = &self.exit
        {
            validate_exit_signal(signal_name, error_message)?;
        }
        Ok(())
    }
}

/// Validate RFC 4254 `exit-signal` metadata (`signal_name` and diagnostic `error_message`),
/// enforcing uppercase ASCII/digit/underscore signal names and strictly printable ASCII
/// (`0x20..=0x7E`) diagnostic text so ASCII/C1 controls, Unicode line/paragraph separators,
/// invisible/zero-width characters, tag characters, and bidirectional overrides are rejected.
///
/// # Errors
///
/// Returns [`SshError::Channel`] if `signal_name` or `error_message` violates length or
/// printable-character rules.
pub fn validate_exit_signal(signal_name: &str, error_message: &str) -> Result<(), SshError> {
    if signal_name.is_empty()
        || signal_name.len() > MAX_EXIT_SIGNAL_BYTES
        || !signal_name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(SshError::Channel("invalid ssh exit-signal name"));
    }
    if error_message.len() > MAX_EXIT_SIGNAL_BYTES {
        return Err(SshError::Channel(
            "ssh exit-signal diagnostic message exceeds bound",
        ));
    }
    if !error_message.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(SshError::Channel(
            "ssh exit-signal diagnostic message must contain only printable ASCII",
        ));
    }
    Ok(())
}

/// Lifecycle state of an RFC 4254 SSH exec channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelState {
    /// Channel not yet opened.
    Init,
    /// `SSH_MSG_CHANNEL_OPEN` confirmed (`SSH_MSG_CHANNEL_OPEN_CONFIRMATION`).
    Open,
    /// Fixed-adapter `exec` request accepted and stdin transmitted + EOF sent.
    ExecRunning,
    /// Remote sent `SSH_MSG_CHANNEL_EOF`.
    RemoteEof,
    /// Channel cleanly closed (`SSH_MSG_CHANNEL_CLOSE`).
    Closed,
}

/// Pure bounded accumulation helper shared by stdout/stderr stream collectors (also verified by
/// Kani).
pub fn append_bounded_stream(buf: &mut Vec<u8>, truncated: &mut bool, chunk: &[u8], limit: usize) {
    if *truncated {
        return;
    }
    let remaining = limit.saturating_sub(buf.len());
    if chunk.len() <= remaining {
        buf.extend_from_slice(chunk);
    } else {
        buf.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    }
}

/// RFC 4254 exec channel state machine.
#[derive(Debug, Clone)]
pub struct SshExecChannelFsm {
    state: ChannelState,
    limits: ChannelLimits,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    exit: ExitOutcome,
}

impl SshExecChannelFsm {
    /// Create a new exec channel FSM with validated limits.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if `limits` are invalid.
    pub fn new(limits: ChannelLimits) -> Result<Self, SshError> {
        limits.validate()?;
        Ok(Self {
            state: ChannelState::Init,
            limits,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::Missing,
        })
    }

    /// Current channel lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ChannelState {
        self.state
    }

    /// Transition `Init -> Open` upon receiving `SSH_MSG_CHANNEL_OPEN_CONFIRMATION`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if not in [`ChannelState::Init`].
    pub fn on_open_confirmed(&mut self) -> Result<(), SshError> {
        if self.state != ChannelState::Init {
            return Err(SshError::Channel(
                "ssh channel open confirmation received out of state",
            ));
        }
        self.state = ChannelState::Open;
        Ok(())
    }

    /// Transition `Open -> ExecRunning` once the fixed-adapter `exec` request is accepted and
    /// bounded stdin + client EOF have been sent.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if not in [`ChannelState::Open`].
    pub fn on_exec_started(&mut self) -> Result<(), SshError> {
        if self.state != ChannelState::Open {
            return Err(SshError::Channel("ssh exec started out of state"));
        }
        self.state = ChannelState::ExecRunning;
        Ok(())
    }

    /// Record incoming stdout bytes (`SSH_MSG_CHANNEL_DATA`).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if channel is not in [`ChannelState::ExecRunning`].
    pub fn on_stdout(&mut self, chunk: &[u8]) -> Result<(), SshError> {
        if self.state != ChannelState::ExecRunning {
            return Err(SshError::Channel(
                "ssh stdout received outside running exec",
            ));
        }
        append_bounded_stream(
            &mut self.stdout,
            &mut self.stdout_truncated,
            chunk,
            self.limits.max_stdout_bytes,
        );
        Ok(())
    }

    /// Record incoming stderr bytes (`SSH_MSG_CHANNEL_EXTENDED_DATA`, `SSH_EXTENDED_DATA_STDERR`).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if channel is not in [`ChannelState::ExecRunning`].
    pub fn on_stderr(&mut self, chunk: &[u8]) -> Result<(), SshError> {
        if self.state != ChannelState::ExecRunning {
            return Err(SshError::Channel(
                "ssh stderr received outside running exec",
            ));
        }
        append_bounded_stream(
            &mut self.stderr,
            &mut self.stderr_truncated,
            chunk,
            self.limits.max_stderr_bytes,
        );
        Ok(())
    }

    /// Record RFC 4254 `exit-status`. Must be received at most once.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if channel is not running/EOF or an exit outcome was already
    /// recorded.
    pub fn on_exit_status(&mut self, code: u32) -> Result<(), SshError> {
        if !matches!(
            self.state,
            ChannelState::ExecRunning | ChannelState::RemoteEof
        ) {
            return Err(SshError::Channel("ssh exit-status received out of state"));
        }
        if self.exit != ExitOutcome::Missing {
            return Err(SshError::Channel(
                "duplicate ssh exit-status or exit-signal received",
            ));
        }
        self.exit = ExitOutcome::ExitStatus(code);
        Ok(())
    }

    /// Record RFC 4254 `exit-signal`. Must be received at most once.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if channel is out of state, an exit outcome was already
    /// recorded, or signal metadata is empty/malformed/oversized.
    pub fn on_exit_signal(
        &mut self,
        signal_name: &str,
        core_dumped: bool,
        error_message: &str,
    ) -> Result<(), SshError> {
        if !matches!(
            self.state,
            ChannelState::ExecRunning | ChannelState::RemoteEof
        ) {
            return Err(SshError::Channel("ssh exit-signal received out of state"));
        }
        if self.exit != ExitOutcome::Missing {
            return Err(SshError::Channel(
                "duplicate ssh exit-status or exit-signal received",
            ));
        }
        validate_exit_signal(signal_name, error_message)?;
        self.exit = ExitOutcome::ExitSignal {
            signal_name: signal_name.to_owned(),
            core_dumped,
            error_message: error_message.to_owned(),
        };
        Ok(())
    }

    /// Record remote `SSH_MSG_CHANNEL_EOF`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if not in [`ChannelState::ExecRunning`].
    pub fn on_remote_eof(&mut self) -> Result<(), SshError> {
        if self.state != ChannelState::ExecRunning {
            return Err(SshError::Channel("ssh remote EOF received out of state"));
        }
        self.state = ChannelState::RemoteEof;
        Ok(())
    }

    /// Finalize the channel on `SSH_MSG_CHANNEL_CLOSE` and return [`ChannelOutput`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Channel`] if channel was never started or already closed.
    pub fn finish_on_close(mut self) -> Result<ChannelOutput, SshError> {
        if !matches!(
            self.state,
            ChannelState::ExecRunning | ChannelState::RemoteEof
        ) {
            return Err(SshError::Channel("ssh channel closed before exec started"));
        }
        self.state = ChannelState::Closed;
        Ok(ChannelOutput {
            stdout: self.stdout,
            stderr: self.stderr,
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
            exit: self.exit,
        })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_channel_accumulator_bounds_and_truncation_latch_monotonic() {
        let limit: usize = kani::any();
        kani::assume(limit > 0 && limit <= 4);
        let len1: usize = kani::any();
        let len2: usize = kani::any();
        kani::assume(len1 <= 4 && len2 <= 4);

        let data1 = [1u8; 4];
        let data2 = [2u8; 4];
        let mut buf = Vec::new();
        let mut trunc = false;

        append_bounded_stream(&mut buf, &mut trunc, &data1[..len1], limit);
        assert!(buf.len() <= limit);
        let trunc_after_1 = trunc;
        if len1 > limit {
            assert!(trunc);
            assert!(buf.len() == limit);
        } else {
            assert!(!trunc);
            assert!(buf.len() == len1);
        }

        append_bounded_stream(&mut buf, &mut trunc, &data2[..len2], limit);
        assert!(buf.len() <= limit);
        if trunc_after_1 {
            assert!(trunc);
        }
        if len1 + len2 > limit {
            assert!(trunc);
            assert!(buf.len() == limit);
        } else {
            assert!(!trunc);
            assert!(buf.len() == len1 + len2);
        }
        kani::cover!(trunc, "bounded accumulator reaches truncation latch");
        kani::cover!(
            !trunc && buf.len() == len1 + len2,
            "bounded accumulator accepts without truncation"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_validation_boundaries() {
        assert_eq!(ChannelLimits::default().validate(), Ok(()));
        assert!(
            ChannelLimits {
                max_stdout_bytes: 0,
                max_stderr_bytes: 16,
            }
            .validate()
            .is_err()
        );
        assert!(
            ChannelLimits {
                max_stdout_bytes: MAX_SSH_STDOUT_BYTES + 1,
                max_stderr_bytes: 16,
            }
            .validate()
            .is_err()
        );
        assert!(
            ChannelLimits {
                max_stdout_bytes: 16,
                max_stderr_bytes: 0,
            }
            .validate()
            .is_err()
        );
        assert!(
            ChannelLimits {
                max_stdout_bytes: 16,
                max_stderr_bytes: MAX_SSH_STDERR_BYTES + 1,
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn channel_fsm_tracks_truncation_exit_status_and_signal_distinctly()
    -> Result<(), Box<dyn std::error::Error>> {
        let limits = ChannelLimits {
            max_stdout_bytes: 5,
            max_stderr_bytes: 4,
        };
        let mut fsm = SshExecChannelFsm::new(limits)?;
        assert_eq!(fsm.state(), ChannelState::Init);
        assert!(fsm.on_exec_started().is_err());
        assert!(fsm.on_stdout(b"x").is_err());
        assert!(fsm.on_stderr(b"x").is_err());
        assert!(fsm.on_exit_status(0).is_err());
        assert!(fsm.on_exit_signal("TERM", false, "").is_err());
        assert!(fsm.on_remote_eof().is_err());

        assert_eq!(fsm.on_open_confirmed(), Ok(()));
        assert!(fsm.on_open_confirmed().is_err());
        assert_eq!(fsm.on_exec_started(), Ok(()));
        assert!(fsm.on_exec_started().is_err());

        assert_eq!(fsm.on_stdout(b"abc"), Ok(()));
        assert_eq!(fsm.on_stdout(b"defg"), Ok(()));
        assert_eq!(fsm.on_stdout(b"ignored"), Ok(()));
        assert_eq!(fsm.on_stderr(b"1234"), Ok(()));
        assert_eq!(fsm.on_stderr(b"5"), Ok(()));

        assert_eq!(fsm.on_remote_eof(), Ok(()));
        assert!(fsm.on_stdout(b"late").is_err());
        assert!(fsm.on_stderr(b"late").is_err());
        assert!(fsm.on_remote_eof().is_err());

        assert_eq!(fsm.on_exit_status(0), Ok(()));
        assert!(fsm.on_exit_status(1).is_err());
        assert!(fsm.on_exit_signal("KILL", false, "").is_err());

        let out = fsm.finish_on_close();
        assert_eq!(
            out,
            Ok(ChannelOutput {
                stdout: b"abcde".to_vec(),
                stderr: b"1234".to_vec(),
                stdout_truncated: true,
                stderr_truncated: true,
                exit: ExitOutcome::ExitStatus(0),
            })
        );

        // Signal termination path + exact ceiling and charset validation.
        assert_eq!(MAX_SSH_STDOUT_BYTES, 524_288);
        assert_eq!(MAX_SSH_STDERR_BYTES, 131_072);
        let mut fsm2 = SshExecChannelFsm::new(ChannelLimits::default())?;
        assert_eq!(fsm2.on_open_confirmed(), Ok(()));
        assert_eq!(fsm2.on_exec_started(), Ok(()));
        assert!(fsm2.on_exit_signal("", false, "").is_err());
        assert!(fsm2.on_exit_signal("kill", false, "").is_err());
        assert!(
            fsm2.on_exit_signal(&"A".repeat(MAX_EXIT_SIGNAL_BYTES + 1), false, "")
                .is_err()
        );
        assert!(
            fsm2.on_exit_signal(&"A".repeat(MAX_EXIT_SIGNAL_BYTES + 2), false, "")
                .is_err()
        );
        assert!(
            fsm2.on_exit_signal("KILL", false, &"x".repeat(MAX_EXIT_SIGNAL_BYTES + 1))
                .is_err()
        );
        let exact_sig = format!("SIG_9{}", "A".repeat(MAX_EXIT_SIGNAL_BYTES - 5));
        let exact_msg = "m".repeat(MAX_EXIT_SIGNAL_BYTES);
        assert_eq!(fsm2.on_exit_signal(&exact_sig, true, &exact_msg), Ok(()));
        assert!(fsm2.on_exit_signal("TERM", false, "").is_err());
        let out2 = fsm2.finish_on_close();
        assert_eq!(
            out2,
            Ok(ChannelOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                exit: ExitOutcome::ExitSignal {
                    signal_name: exact_sig,
                    core_dumped: true,
                    error_message: exact_msg,
                },
            })
        );

        // Closing before exec started fails.
        let fsm3 = SshExecChannelFsm::new(ChannelLimits::default())?;
        assert!(fsm3.finish_on_close().is_err());

        // Exit-signal error_message accepts only printable ASCII (0x20..=0x7E) and rejects ASCII
        // controls, C1 controls, Unicode line/paragraph separators, zero-width/invisible
        // formatters, interlinear annotations, tag characters, bidi overrides, and non-ASCII text.
        assert_eq!(
            validate_exit_signal("TERM", " ~graceful shutdown ok!"),
            Ok(())
        );
        for disallowed_cp in [
            0x00u32, 0x0A, 0x0D, 0x1B, 0x1F, 0x7F, 0x80, 0x85, 0x9F, 0x00E9, 0x061C, 0x200B,
            0x200C, 0x200D, 0x200E, 0x200F, 0x2028, 0x2029, 0x202A, 0x202E, 0x2060, 0x2064, 0x2066,
            0x2069, 0xFEFF, 0xFFF9, 0xFFFB, 0xE0000, 0xE007F,
        ] {
            if let Some(ch) = char::from_u32(disallowed_cp) {
                let msg = format!("bad{ch}msg");
                assert!(
                    validate_exit_signal("KILL", &msg).is_err(),
                    "must reject U+{disallowed_cp:04X}"
                );
            }
        }

        // ChannelOutput::validate enforces configured stdout/stderr ceilings and exit-signal rules.
        let tight = ChannelLimits {
            max_stdout_bytes: 4,
            max_stderr_bytes: 3,
        };
        let valid_out = ChannelOutput {
            stdout: b"abcd".to_vec(),
            stderr: b"xyz".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitStatus(0),
        };
        assert_eq!(valid_out.validate(tight), Ok(()));

        let over_stdout = ChannelOutput {
            stdout: b"abcde".to_vec(),
            ..valid_out.clone()
        };
        assert!(matches!(
            over_stdout.validate(tight),
            Err(SshError::Channel(_))
        ));

        let over_stderr = ChannelOutput {
            stderr: b"wxyz".to_vec(),
            ..valid_out.clone()
        };
        assert!(matches!(
            over_stderr.validate(tight),
            Err(SshError::Channel(_))
        ));

        let bad_sig_out = ChannelOutput {
            exit: ExitOutcome::ExitSignal {
                signal_name: "KILL".to_owned(),
                core_dumped: false,
                error_message: "esc\x1b[31m".to_owned(),
            },
            ..valid_out
        };
        assert!(matches!(
            bad_sig_out.validate(tight),
            Err(SshError::Channel(_))
        ));
        Ok(())
    }
}

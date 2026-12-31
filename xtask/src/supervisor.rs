//! Decision logic and protocol parsers for the bounded-step process supervisor (`ADR-0006`).
//!
//! Process spawning, polling loops, and OS teardown calls remain thin glue in `quality.rs`; all
//! validation, flag selection, status-file parsing, process-state classification, and outcome
//! evaluation live here under `[coverage.xtask_decisions]`.

use std::ffi::OsString;
use std::fs;
#[cfg(any(unix, test))]
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Maximum accepted size of the supervisor's recorded exit-status file.
#[cfg(any(unix, test))]
pub(crate) const MAX_STATUS_FILE_BYTES: usize = 64;

/// Target-specific POSIX `O_NONBLOCK | O_NOFOLLOW` flags used to open files (supervisor
/// exit-status files and hygiene rules/config files) without blocking on FIFOs/special devices or
/// following a final symlink component.
#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )
))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0x0104; // O_NONBLOCK (0x0004) | O_NOFOLLOW (0x0100)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
    )
))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0x2_0080; // O_NONBLOCK (0x0080) | O_NOFOLLOW (0o400000)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "sparc", target_arch = "sparc64")
))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0x2_4000; // O_NONBLOCK (0x4000) | O_NOFOLLOW (0o400000)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k",
    )
))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0o104_000; // O_NONBLOCK (0o004000) | O_NOFOLLOW (0o100000)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
pub(crate) const UNIX_SAFE_OPEN_FLAGS: i32 = 0o404_000; // O_NONBLOCK (0o004000) | O_NOFOLLOW (0o400000)

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
    ))
))]
compile_error!("unsupported Unix target OS for O_NONBLOCK | O_NOFOLLOW constants");

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k",
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    ))
))]
compile_error!(
    "unsupported Linux/Android target architecture for O_NONBLOCK | O_NOFOLLOW constants"
);

/// Observed lifecycle state of a monitored Unix process.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessState {
    /// Process is still executing (not a zombie or dead task).
    Alive,
    /// Process is absent or confirmed in zombie (`Z`) / dead (`X`/`x`) state.
    Terminated,
}

/// Observed lifecycle state of a monitored Unix process group anchored by its unreaped leader.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessGroupState {
    /// The process-group leader is still executing (not a zombie or dead task).
    LeaderAlive,
    /// The leader has exited (zombie/dead/absent) and at least one other live member remains
    /// in the process group (or absence of other live members could not be established).
    ExitedWithLiveMembers,
    /// The leader has exited (zombie/dead/absent) and zero other live members remain in the
    /// process group.
    ExitedNoLiveMembers,
}

/// Disposition for a non-zero `/bin/kill -s <SIG> -- -<pgid>` stderr message.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PgidKillErrorAction {
    /// Process group no longer exists (`ESRCH` / "No such process").
    BenignAbsent,
    /// Non-Linux `EPERM` ("Operation not permitted") where the caller must inspect `ps` to confirm
    /// only unreaped zombies remain in the process group.
    CheckLiveMembers,
    /// Unrecoverable failure that must be surfaced to the caller.
    Fatal,
}

#[cfg(any(unix, test))]
fn classify_unix_state_char(state_char: char) -> ProcessState {
    if matches!(state_char, 'Z' | 'X' | 'x') {
        ProcessState::Terminated
    } else {
        ProcessState::Alive
    }
}

/// Parse the single-character process state from Linux `/proc/<pid>/stat`, skipping the
/// parenthesized `comm` field via the last `')'` so process names containing spaces or nested
/// parentheses cannot corrupt state extraction.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat_state(stat_contents: &str) -> Result<ProcessState, String> {
    let (_, after_comm) = stat_contents
        .rsplit_once(')')
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing closing parenthesis".to_owned())?;
    let state_char = after_comm
        .trim_start()
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing state field".to_owned())?;
    Ok(classify_unix_state_char(state_char))
}

/// Parse the process-group ID (`pgrp`) and process state from Linux `/proc/<pid>/stat`,
/// skipping the parenthesized `comm` field via the last `')'`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat_pgid_and_state(
    stat_contents: &str,
) -> Result<(u32, ProcessState), String> {
    let (_, after_comm) = stat_contents
        .rsplit_once(')')
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing closing parenthesis".to_owned())?;
    let mut fields = after_comm.split_whitespace();
    let state_token = fields
        .next()
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing state field".to_owned())?;
    let state_char = state_token
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing state field".to_owned())?;
    let _ppid = fields
        .next()
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing ppid field".to_owned())?;
    let pgrp_str = fields
        .next()
        .ok_or_else(|| "malformed /proc/<pid>/stat: missing pgrp field".to_owned())?;
    let pgrp = pgrp_str
        .parse::<u32>()
        .map_err(|_| format!("malformed /proc/<pid>/stat: invalid pgrp `{pgrp_str}`"))?;
    Ok((pgrp, classify_unix_state_char(state_char)))
}

/// Linux `ESRCH` ("No such process") errno value returned by `/proc/<pid>/stat` reads when a
/// task exits between `open(2)` and `read(2)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) const LINUX_ESRCH: i32 = 3;

/// Return whether an I/O error reading Linux `/proc/<pid>/stat` means the process no longer
/// exists (`ENOENT` / [`ErrorKind::NotFound`] or `ESRCH`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_linux_proc_pid_absent_error(kind: ErrorKind, raw_os_error: Option<i32>) -> bool {
    kind == ErrorKind::NotFound || raw_os_error == Some(LINUX_ESRCH)
}

/// Return whether `ch` is a documented Darwin/BSD `ps(1)` secondary state modifier.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn is_darwin_ps_state_modifier(ch: char) -> bool {
    matches!(
        ch,
        '+' | '<' | '>' | 'A' | 'E' | 'L' | 'N' | 'S' | 's' | 'V' | 'W' | 'X'
    )
}

/// Classify a non-empty BSD/Darwin `ps` `state` token.
///
/// On Darwin, `ps(1)` emits `?` as the primary run-state when a live or transitioning Mach task
/// has no inspectable thread run-state (for example during spawn/exec or `P_WEXIT` teardown),
/// optionally followed by documented `ps(1)` secondary state modifiers (such as `?<`, `?+`,
/// `?E`, or `?E+`). Treat `?` plus zero or more documented Darwin modifiers as
/// [`ProcessState::Alive`] until the process transitions to `Z` or exits completely, while
/// continuing to fail closed on malformed tokens such as `?9`, `?x`, `?9E`, `?xE`, `??`, or `9`.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn classify_unix_ps_state_token(state_str: &str) -> Result<ProcessState, String> {
    if let Some(modifiers) = state_str.strip_prefix('?') {
        if modifiers.chars().all(is_darwin_ps_state_modifier) {
            return Ok(ProcessState::Alive);
        }
        return Err(format!("malformed ps state `{state_str}`"));
    }
    let state_char = state_str
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| format!("malformed ps state `{state_str}`"))?;
    Ok(classify_unix_state_char(state_char))
}

/// Parse the output of `/bin/ps -o state= -p <pid>` on non-Linux Unix hosts.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
pub(crate) fn parse_unix_ps_state(
    succeeded: bool,
    stdout: &str,
    stderr: &str,
) -> Result<ProcessState, String> {
    let trimmed = stdout.trim();
    if !succeeded {
        if trimmed.is_empty() && stderr.trim().is_empty() {
            return Ok(ProcessState::Terminated);
        }
        return Err(format!("ps failed: {}", stderr.trim()));
    }
    if trimmed.is_empty() {
        return Ok(ProcessState::Terminated);
    }
    classify_unix_ps_state_token(trimmed)
}

/// Inspect `/bin/ps -ax -o pgid=,state=` output on non-Linux Unix hosts to determine whether
/// any non-zombie member remains in process group `pgid`.
///
/// Darwin's `kill(-pgid, sig)` reports `EPERM` ("Operation not permitted") when the only
/// remaining member of a process group is an unreaped zombie; verifying that zero live members
/// remain distinguishes that benign zombie-only teardown from a genuine permission failure.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
pub(crate) fn parse_unix_ps_pgid_has_live_members(
    pgid: u32,
    succeeded: bool,
    stdout: &str,
    stderr: &str,
) -> Result<bool, String> {
    if !succeeded {
        return Err(format!("ps failed: {}", stderr.trim()));
    }
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(pgid_str) = parts.next() else {
            continue;
        };
        if pgid_str.parse::<u32>().ok() != Some(pgid) {
            continue;
        }
        let Some(state_str) = parts.next() else {
            return Err(format!("malformed ps row missing state for pgid {pgid}"));
        };
        if classify_unix_ps_state_token(state_str)? == ProcessState::Alive {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Inspect `/bin/ps -ax -o pid=,pgid=,state=` output on non-Linux Unix hosts to establish in
/// one snapshot both whether `leader_pid` has exited and whether any other live member remains
/// in process group `leader_pid`.
///
/// Fails closed on non-zero `ps` exit, empty output, or malformed rows.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
pub(crate) fn parse_unix_ps_group_state(
    leader_pid: u32,
    succeeded: bool,
    stdout: &str,
    stderr: &str,
) -> Result<ProcessGroupState, String> {
    if !succeeded {
        return Err(format!("ps failed: {}", stderr.trim()));
    }
    let mut saw_row = false;
    let mut leader_state: Option<ProcessState> = None;
    let mut other_live_member = false;
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let pid = pid_str
            .parse::<u32>()
            .map_err(|_| format!("malformed ps row invalid pid `{pid_str}`"))?;
        let Some(pgid_str) = parts.next() else {
            return Err(format!("malformed ps row missing pgid for pid {pid}"));
        };
        let pgid = pgid_str
            .parse::<u32>()
            .map_err(|_| format!("malformed ps row invalid pgid `{pgid_str}` for pid {pid}"))?;
        saw_row = true;
        if pid == leader_pid {
            let Some(state_str) = parts.next() else {
                return Err(format!("malformed ps row missing state for pid {pid}"));
            };
            leader_state = Some(classify_unix_ps_state_token(state_str)?);
        } else if pgid == leader_pid {
            let Some(state_str) = parts.next() else {
                return Err(format!(
                    "malformed ps row missing state for pgid {leader_pid}"
                ));
            };
            if classify_unix_ps_state_token(state_str)? == ProcessState::Alive {
                other_live_member = true;
            }
        }
    }
    if !saw_row {
        return Err("malformed ps output: empty process table".to_owned());
    }
    if leader_state == Some(ProcessState::Alive) {
        return Ok(ProcessGroupState::LeaderAlive);
    }
    if other_live_member {
        Ok(ProcessGroupState::ExitedWithLiveMembers)
    } else {
        Ok(ProcessGroupState::ExitedNoLiveMembers)
    }
}

/// Classify a failed `/bin/kill -s <SIG> -- -<pgid>` stderr payload according to OS semantics.
#[cfg(any(unix, test))]
pub(crate) fn classify_pgid_kill_error(is_linux: bool, stderr: &str) -> PgidKillErrorAction {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("no such process") {
        return PgidKillErrorAction::BenignAbsent;
    }
    if !is_linux && lower.contains("operation not permitted") {
        return PgidKillErrorAction::CheckLiveMembers;
    }
    PgidKillErrorAction::Fatal
}

fn format_path_io_error(action: &str, path: &Path, err: &std::io::Error) -> String {
    format!("{action} `{}`: {err}", path.display())
}

/// Resolve the base directory used for bounded-step supervisor status and xtask scratch
/// directories.
///
/// Resolution priority:
/// 1. Explicit non-empty `override_dir` (normalized via [`std::path::absolute`]).
/// 2. Explicit non-empty `runner_temp` (e.g., `RUNNER_TEMP` in CI), which MUST be an absolute path
///    pointing to an existing directory (otherwise fails closed with `invalid-runner-temp-dir`).
/// 3. OS fallback [`std::env::temp_dir`] normalized via [`std::path::absolute`].
pub(crate) fn resolve_temp_base_dir(
    override_dir: Option<OsString>,
    runner_temp: Option<OsString>,
) -> Result<PathBuf, String> {
    if let Some(value) = override_dir.filter(|value| !value.is_empty()) {
        let raw = PathBuf::from(value);
        return std::path::absolute(&raw).map_err(|err| {
            format_path_io_error("failed to resolve absolute temp base dir", &raw, &err)
        });
    }
    if let Some(value) = runner_temp.filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(value);
        if !candidate.is_absolute() || !fs::metadata(&candidate).is_ok_and(|meta| meta.is_dir()) {
            return Err("invalid-runner-temp-dir".to_owned());
        }
        return std::path::absolute(&candidate).map_err(|err| {
            format_path_io_error("failed to resolve absolute temp base dir", &candidate, &err)
        });
    }
    let raw = std::env::temp_dir();
    std::path::absolute(&raw)
        .map_err(|err| format_path_io_error("failed to resolve absolute temp base dir", &raw, &err))
}

/// Parse bounded bytes read from the supervisor exit-status file.
#[cfg(any(unix, test))]
fn parse_completed_exit_code_bytes(status_file: &Path, buf: &[u8]) -> Result<Option<i32>, String> {
    if buf.len() > MAX_STATUS_FILE_BYTES {
        return Err(format!(
            "supervisor exit status `{}` exceeds {MAX_STATUS_FILE_BYTES}-byte limit",
            status_file.display()
        ));
    }
    let raw = std::str::from_utf8(buf).map_err(|err| {
        format!(
            "non-utf8 supervisor exit status `{}`: {err}",
            status_file.display()
        )
    })?;
    if !raw.ends_with('\n') {
        return Ok(None);
    }
    raw.trim()
        .parse::<i32>()
        .map(Some)
        .map_err(|err| format!("malformed supervisor exit status `{}`: {err}", raw.trim()))
}

/// Read at most `MAX_STATUS_FILE_BYTES + 1` bytes from `reader` and parse the supervisor exit code.
#[cfg(any(unix, test))]
fn read_completed_exit_code_from_reader(
    status_file: &Path,
    reader: impl std::io::Read,
) -> Result<Option<i32>, String> {
    use std::io::Read;

    let mut buf = Vec::new();
    let read_limit = (MAX_STATUS_FILE_BYTES + 1) as u64;
    reader
        .take(read_limit)
        .read_to_end(&mut buf)
        .map_err(|err| {
            format_path_io_error("failed to read supervisor exit status", status_file, &err)
        })?;
    parse_completed_exit_code_bytes(status_file, &buf)
}

/// Read the supervisor exit-status file without blocking on FIFOs or following symlinks.
#[cfg(any(unix, test))]
pub(crate) fn read_completed_exit_code(status_file: &Path) -> Result<Option<i32>, String> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    open_opts.custom_flags(UNIX_SAFE_OPEN_FLAGS);

    let file = match open_opts.open(status_file) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format_path_io_error(
                "failed to open supervisor exit status",
                status_file,
                &err,
            ));
        }
    };

    let metadata = file.metadata().map_err(|err| {
        format_path_io_error(
            "failed to inspect supervisor exit status",
            status_file,
            &err,
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "supervisor exit status `{}` is not a regular file",
            status_file.display()
        ));
    }

    read_completed_exit_code_from_reader(status_file, file)
}

/// Build the validated `/bin/sh` argument vector for the bounded-step supervisor.
///
/// # Child stdin contract
///
/// The workload's stdin is unconditionally redirected from `/dev/null` (`< /dev/null`), so bounded
/// quality-gate commands immediately observe EOF on stdin rather than inheriting interactive input.
/// The supervisor's own piped stdin is reserved strictly for parent-to-supervisor teardown
/// synchronization so the process-group leader remains unreaped until the parent finishes
/// process-group cleanup.
#[cfg(any(unix, test))]
pub(crate) fn build_supervisor_shell_args(
    is_linux: bool,
    program: &str,
    args: &[&str],
    memory_limit_bytes: Option<u64>,
    status_file: &Path,
) -> Result<Vec<String>, String> {
    if !status_file.is_absolute() {
        return Err(format!(
            "blocked: supervisor status file path `{}` must be absolute",
            status_file.display()
        ));
    }

    let active_limit_bytes = memory_limit_bytes.filter(|&v| v > 0);
    if !is_linux && active_limit_bytes.is_some() {
        return Err("blocked: memory ceiling enforcement requires Linux (ulimit -v)".to_owned());
    }

    let status_file_str = status_file
        .to_str()
        .ok_or_else(|| "blocked: non-utf8 supervisor status file path".to_owned())?;

    // Run `program` inside a subshell owned by an unreaped `/bin/sh` process-group leader.
    // `trap ':' TERM` keeps the supervisor alive on timeout SIGTERM while `exec` automatically
    // resets SIGTERM to SIG_DFL for `program` and its descendants. Once `program` finishes,
    // `trap '' TERM` keeps the supervisor blocked on stdin EOF during parent SIGTERM teardown so
    // the leader PID/PGID stays live and unrecyclable until SIGKILL + explicit `child.wait()`.
    let mut sh_args = Vec::new();
    sh_args.push("-c".to_owned());
    if let Some(limit_bytes) = active_limit_bytes {
        let limit_kib = limit_bytes.div_ceil(1024).to_string();
        sh_args.push(
            concat!(
                "trap ':' TERM; ",
                "status_file=\"$1\"; limit_kib=\"$2\"; shift 2; ",
                "(ulimit -v \"$limit_kib\" && exec \"$@\") < /dev/null; ",
                "rc=$?; ",
                "trap '' TERM; ",
                "printf '%d\\n' \"$rc\" > \"$status_file\" || exit 125; ",
                "IFS= read -r _ || true; ",
                "exit \"$rc\"",
            )
            .to_owned(),
        );
        sh_args.push("_".to_owned());
        sh_args.push(status_file_str.to_owned());
        sh_args.push(limit_kib);
    } else {
        sh_args.push(
            concat!(
                "trap ':' TERM; ",
                "status_file=\"$1\"; shift; ",
                "(exec \"$@\") < /dev/null; ",
                "rc=$?; ",
                "trap '' TERM; ",
                "printf '%d\\n' \"$rc\" > \"$status_file\" || exit 125; ",
                "IFS= read -r _ || true; ",
                "exit \"$rc\"",
            )
            .to_owned(),
        );
        sh_args.push("_".to_owned());
        sh_args.push(status_file_str.to_owned());
    }
    sh_args.push(program.to_owned());
    sh_args.extend(args.iter().map(|arg| (*arg).to_owned()));
    Ok(sh_args)
}

/// Evaluate a completed supervised step by cross-checking the reaped OS exit status, the
/// supervisor-recorded status file, and process-group teardown status.
#[cfg(any(unix, test))]
pub(crate) fn evaluate_completed_step_outcome(
    program: &str,
    args: &[&str],
    wait_res: Result<(Option<i32>, String), String>,
    file_code: Result<Option<i32>, String>,
    cleanup: Result<(), String>,
) -> Result<(), String> {
    let mut err_msg = match wait_res {
        Err(wait_err) => Some(format!(
            "blocked: failed waiting for supervisor of `{program} {}`: {wait_err}",
            args.join(" ")
        )),
        Ok((None, status_desc)) => Some(format!(
            "blocked: command `{program} {}` terminated without exit code ({status_desc})",
            args.join(" ")
        )),
        Ok((Some(0), _)) => match file_code {
            Ok(Some(0)) => None,
            Ok(Some(recorded)) => Some(format!(
                "blocked: command `{program} {}` status-file mismatch (os exit code 0, recorded exit code {recorded})",
                args.join(" ")
            )),
            Ok(None) => Some(format!(
                "blocked: command `{program} {}` missing recorded supervisor exit status",
                args.join(" ")
            )),
            Err(file_err) => Some(format!("blocked: {file_err}")),
        },
        Ok((Some(code), _)) => Some(format!(
            "blocked: command `{program} {}` failed with exit code {code}",
            args.join(" ")
        )),
    };

    if let Some(ref mut msg) = err_msg {
        if let Err(cleanup_err) = cleanup {
            msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
        }
        return Err(std::mem::take(msg));
    }

    cleanup.map_err(|e| format!("blocked: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::process::Command;
    #[cfg(unix)]
    use std::time::{Duration, Instant};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirCleanup(PathBuf);

    impl Drop for TestDirCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_temp_dir_override() -> Option<OsString> {
        std::env::var_os("MUNIO_TEST_TMPDIR")
    }

    fn create_test_temp_dir(prefix: &str) -> Result<PathBuf, String> {
        let base = resolve_temp_base_dir(test_temp_dir_override(), None)?;
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let candidate = base.join(format!("{prefix}-{pid}-{nanos}"));
        fs::create_dir(&candidate).map_err(|err| err.to_string())?;
        Ok(candidate)
    }

    #[test]
    fn process_state_parsers_classify_live_zombie_dead_and_malformed_outputs() {
        assert_eq!(
            parse_linux_proc_stat_state("123 (sleep) S 1 123 123 0 -1"),
            Ok(ProcessState::Alive)
        );
        assert_eq!(
            parse_linux_proc_stat_state("123 (foo (bar) baz) R 1 123 123 0 -1"),
            Ok(ProcessState::Alive)
        );
        assert_eq!(
            parse_linux_proc_stat_state("123 (foo (bar)) Z 1 123 123 0 -1"),
            Ok(ProcessState::Terminated)
        );
        assert_eq!(
            parse_linux_proc_stat_state("123 (dead) X 1 123 123 0 -1"),
            Ok(ProcessState::Terminated)
        );
        assert_eq!(
            parse_linux_proc_stat_state("123 (dead) x 1 123 123 0 -1"),
            Ok(ProcessState::Terminated)
        );
        assert!(parse_linux_proc_stat_state("123 (unterminated S").is_err());
        assert!(parse_linux_proc_stat_state("123 (empty-state)   ").is_err());
        assert!(parse_linux_proc_stat_state("123 (numeric-state) 9 1").is_err());

        assert_eq!(
            parse_unix_ps_state(true, " S+\n", ""),
            Ok(ProcessState::Alive)
        );
        assert_eq!(
            parse_unix_ps_state(true, " Z+\n", ""),
            Ok(ProcessState::Terminated)
        );
        assert_eq!(
            parse_unix_ps_state(true, "X\n", ""),
            Ok(ProcessState::Terminated)
        );
        assert_eq!(
            parse_unix_ps_state(true, "x\n", ""),
            Ok(ProcessState::Terminated)
        );
        assert_eq!(
            parse_unix_ps_state(true, "  \n", ""),
            Ok(ProcessState::Terminated)
        );
        for valid_transient in [
            "?\n", "?+\n", "?<\n", "?>\n", "?A\n", "?E\n", "?L\n", "?N\n", "?S\n", "?s\n", "?V\n",
            "?W\n", "?X\n", "?E+\n", "?E<\n",
        ] {
            assert_eq!(
                parse_unix_ps_state(true, valid_transient, ""),
                Ok(ProcessState::Alive),
                "expected Alive for documented Darwin transient state `{valid_transient}`"
            );
        }
        for malformed_state in [
            "?9\n", "?x\n", "??\n", "?9E\n", "?xE\n", "?E9\n", "?Ex\n", "9\n",
        ] {
            assert!(
                parse_unix_ps_state(true, malformed_state, "").is_err(),
                "expected malformed error for `{malformed_state}`"
            );
        }
        assert!(is_linux_proc_pid_absent_error(ErrorKind::NotFound, None));
        assert!(is_linux_proc_pid_absent_error(
            ErrorKind::Other,
            Some(LINUX_ESRCH)
        ));
        assert!(!is_linux_proc_pid_absent_error(ErrorKind::Other, Some(2)));
        assert!(!is_linux_proc_pid_absent_error(ErrorKind::Other, Some(4)));
        assert!(!is_linux_proc_pid_absent_error(
            ErrorKind::PermissionDenied,
            None
        ));
        assert_eq!(
            parse_unix_ps_state(false, "", ""),
            Ok(ProcessState::Terminated)
        );
        assert!(parse_unix_ps_state(false, "", "ps: illegal option").is_err());
        assert!(parse_unix_ps_state(false, "S", "").is_err());

        assert_eq!(
            parse_unix_ps_pgid_has_live_members(4242, true, "", ""),
            Ok(false)
        );
        assert_eq!(
            parse_unix_ps_pgid_has_live_members(
                4242,
                true,
                "  100 S\n  100\n  4242 Z\n  4242 X+\n\n",
                ""
            ),
            Ok(false)
        );
        assert_eq!(
            parse_unix_ps_pgid_has_live_members(4242, true, "  4242 Z\n  4242 S+\n", ""),
            Ok(true)
        );
        assert_eq!(
            parse_unix_ps_pgid_has_live_members(4242, true, "  4242 Z\n  4242 ?<\n", ""),
            Ok(true)
        );
        assert!(parse_unix_ps_pgid_has_live_members(4242, true, "  4242 ?9\n", "").is_err());
        let missing_state = parse_unix_ps_pgid_has_live_members(4242, true, "  4242\n", "");
        assert!(
            matches!(missing_state, Err(ref msg) if msg.contains("missing state") && msg.contains("4242"))
        );
        assert!(parse_unix_ps_pgid_has_live_members(4242, true, "  4242 9+\n", "").is_err());
        assert!(parse_unix_ps_pgid_has_live_members(4242, false, "", "ps: denied").is_err());

        // Linux `/proc/<pid>/stat` (pgrp, state) parser.
        assert_eq!(
            parse_linux_proc_stat_pgid_and_state("4243 (sleep (nested)) S 4242 4242 4242 0 -1"),
            Ok((4242, ProcessState::Alive))
        );
        assert_eq!(
            parse_linux_proc_stat_pgid_and_state("4242 (git) Z 1 4242 4242 0 -1"),
            Ok((4242, ProcessState::Terminated))
        );
        assert_eq!(
            parse_linux_proc_stat_pgid_and_state("4244 (dead) X 1 4242 4242 0 -1"),
            Ok((4242, ProcessState::Terminated))
        );
        assert!(parse_linux_proc_stat_pgid_and_state("123 (no-close S 1 123").is_err());
        assert!(parse_linux_proc_stat_pgid_and_state("123 (empty)   ").is_err());
        assert!(parse_linux_proc_stat_pgid_and_state("123 (bad-state) 9 1 123").is_err());
        assert!(parse_linux_proc_stat_pgid_and_state("123 (no-ppid) S").is_err());
        assert!(parse_linux_proc_stat_pgid_and_state("123 (no-pgrp) S 1").is_err());
        assert!(parse_linux_proc_stat_pgid_and_state("123 (bad-pgrp) S 1 nope").is_err());

        // Non-Linux Unix `ps -ax -o pid=,pgid=,state=` process-group snapshot parser.
        assert_eq!(
            parse_unix_ps_group_state(4242, true, "  100 100 Ss\n  4242 4242 S+\n", ""),
            Ok(ProcessGroupState::LeaderAlive)
        );
        assert_eq!(
            parse_unix_ps_group_state(
                4242,
                true,
                "  100 100 Ss\n  4242 4242 ?E\n  4243 4242 S+\n",
                ""
            ),
            Ok(ProcessGroupState::LeaderAlive)
        );
        assert_eq!(
            parse_unix_ps_group_state(
                4242,
                true,
                "\n  100 100 Ss\n  4242 4242 Z+\n  4243 4242 Z\n",
                ""
            ),
            Ok(ProcessGroupState::ExitedNoLiveMembers)
        );
        assert_eq!(
            parse_unix_ps_group_state(4242, true, "  100 100 Ss\n", ""),
            Ok(ProcessGroupState::ExitedNoLiveMembers)
        );
        assert_eq!(
            parse_unix_ps_group_state(
                4242,
                true,
                "  100 100 Ss\n  4242 4242 Z+\n  4243 4242 S\n",
                ""
            ),
            Ok(ProcessGroupState::ExitedWithLiveMembers)
        );
        assert_eq!(
            parse_unix_ps_group_state(4242, true, "  100 100 Ss\n  4243 4242 ?E\n", ""),
            Ok(ProcessGroupState::ExitedWithLiveMembers)
        );
        assert!(parse_unix_ps_group_state(4242, false, "  100 100 Ss\n", "ps: denied").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "   \n\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  bad 100 S\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  100\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  100 bad S\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  4242 4242\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  4242 4242 9+\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  4243 4242\n", "").is_err());
        assert!(parse_unix_ps_group_state(4242, true, "  4243 4242 ?9\n", "").is_err());
    }

    #[test]
    fn classify_pgid_kill_error_distinguishes_linux_and_bsd_semantics() {
        assert_eq!(
            classify_pgid_kill_error(true, "kill: (-42): No such process"),
            PgidKillErrorAction::BenignAbsent
        );
        assert_eq!(
            classify_pgid_kill_error(false, "kill: -42: NO SUCH PROCESS"),
            PgidKillErrorAction::BenignAbsent
        );
        assert_eq!(
            classify_pgid_kill_error(false, "kill: -42: Operation not permitted"),
            PgidKillErrorAction::CheckLiveMembers
        );
        assert_eq!(
            classify_pgid_kill_error(true, "kill: (-42): Operation not permitted"),
            PgidKillErrorAction::Fatal
        );
        assert_eq!(
            classify_pgid_kill_error(false, "kill: invalid signal"),
            PgidKillErrorAction::Fatal
        );
    }

    #[test]
    fn build_supervisor_shell_args_validates_paths_limits_and_redirects_stdin() -> Result<(), String>
    {
        let rel_err =
            build_supervisor_shell_args(true, "true", &[], None, Path::new("exit-status"));
        assert!(
            matches!(rel_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("must be absolute"))
        );

        let status_file =
            resolve_temp_base_dir(test_temp_dir_override(), None)?.join("exit-status");
        let status_str = status_file.to_string_lossy().into_owned();

        // Non-Linux rejects positive memory ceilings and accepts None / Some(0).
        let non_linux_err =
            build_supervisor_shell_args(false, "cargo", &["kani"], Some(1), &status_file);
        assert!(
            matches!(non_linux_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("requires Linux"))
        );
        let non_linux_zero =
            build_supervisor_shell_args(false, "cargo", &["kani"], Some(0), &status_file)?;
        assert_eq!(non_linux_zero[0], "-c");
        assert!(non_linux_zero[1].contains("< /dev/null"));
        assert!(!non_linux_zero[1].contains("ulimit -v"));
        assert_eq!(non_linux_zero[2], "_");
        assert_eq!(non_linux_zero[3], status_str);
        assert_eq!(non_linux_zero[4], "cargo");
        assert_eq!(non_linux_zero[5], "kani");

        // Linux rounds positive byte ceilings up to KiB and passes them to `ulimit -v`.
        let linux_1025 = build_supervisor_shell_args(
            true,
            "cargo",
            &["kani", "--exact"],
            Some(1025),
            &status_file,
        )?;
        assert_eq!(linux_1025[0], "-c");
        assert!(linux_1025[1].contains("ulimit -v"));
        assert!(linux_1025[1].contains("< /dev/null"));
        assert_eq!(linux_1025[2], "_");
        assert_eq!(linux_1025[3], status_str);
        assert_eq!(linux_1025[4], "2");
        assert_eq!(linux_1025[5], "cargo");
        assert_eq!(linux_1025[6], "kani");
        assert_eq!(linux_1025[7], "--exact");

        let linux_1024 = build_supervisor_shell_args(true, "true", &[], Some(1024), &status_file)?;
        assert_eq!(linux_1024[4], "1");

        let linux_zero = build_supervisor_shell_args(true, "true", &[], Some(0), &status_file)?;
        assert!(!linux_zero[1].contains("ulimit -v"));

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;

            let non_utf8 = Path::new(OsStr::from_bytes(b"/tmp/munio-\xff-status"));
            let utf8_err = build_supervisor_shell_args(true, "true", &[], None, non_utf8);
            assert!(
                matches!(utf8_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("non-utf8"))
            );
        }

        Ok(())
    }

    #[test]
    fn resolve_temp_base_dir_and_completed_exit_code_handle_edge_cases() -> Result<(), String> {
        let default_dir = std::path::absolute(std::env::temp_dir()).map_err(|e| e.to_string())?;
        assert_eq!(resolve_temp_base_dir(None, None)?, default_dir);
        assert_eq!(
            resolve_temp_base_dir(Some(OsString::new()), Some(OsString::new()))?,
            default_dir
        );
        let expected_custom =
            std::path::absolute(Path::new("munio-custom-tmp")).map_err(|e| e.to_string())?;
        let resolved_custom =
            resolve_temp_base_dir(Some(OsString::from("munio-custom-tmp")), None)?;
        assert!(resolved_custom.is_absolute());
        assert_eq!(resolved_custom, expected_custom);

        let dir = create_test_temp_dir("munio-xtask-supervisor-status")?;
        let _guard = TestDirCleanup(dir.clone());
        let expected_runner = std::path::absolute(&dir).map_err(|e| e.to_string())?;
        assert_eq!(
            resolve_temp_base_dir(None, Some(dir.as_os_str().to_os_string()))?,
            expected_runner
        );
        assert_eq!(
            resolve_temp_base_dir(
                Some(OsString::from("munio-custom-tmp")),
                Some(dir.as_os_str().to_os_string()),
            )?,
            expected_custom
        );
        assert_eq!(
            resolve_temp_base_dir(None, Some(OsString::from("relative-runner-temp"))),
            Err("invalid-runner-temp-dir".to_owned())
        );
        let missing_runner = dir.join("does-not-exist");
        assert_eq!(
            resolve_temp_base_dir(None, Some(missing_runner.as_os_str().to_os_string())),
            Err("invalid-runner-temp-dir".to_owned())
        );
        let file_runner = dir.join("runner-is-file");
        fs::write(&file_runner, "not a dir").map_err(|e| e.to_string())?;
        assert_eq!(
            resolve_temp_base_dir(None, Some(file_runner.as_os_str().to_os_string())),
            Err("invalid-runner-temp-dir".to_owned())
        );
        let missing = dir.join("missing");
        assert_eq!(read_completed_exit_code(&missing), Ok(None));

        let partial = dir.join("partial");
        fs::write(&partial, "0").map_err(|e| e.to_string())?;
        assert_eq!(read_completed_exit_code(&partial), Ok(None));

        let malformed = dir.join("malformed");
        fs::write(&malformed, "not-an-int\n").map_err(|e| e.to_string())?;
        assert!(read_completed_exit_code(&malformed).is_err());

        let ok_file = dir.join("ok");
        fs::write(&ok_file, "42\n").map_err(|e| e.to_string())?;
        assert_eq!(read_completed_exit_code(&ok_file), Ok(Some(42)));

        let exact_limit = dir.join("exact-limit");
        let mut padded_64 = " ".repeat(MAX_STATUS_FILE_BYTES - 2);
        padded_64.push_str("0\n");
        assert_eq!(padded_64.len(), MAX_STATUS_FILE_BYTES);
        fs::write(&exact_limit, &padded_64).map_err(|e| e.to_string())?;
        assert_eq!(read_completed_exit_code(&exact_limit), Ok(Some(0)));

        let over_limit = dir.join("over-limit");
        let mut padded_65 = " ".repeat(MAX_STATUS_FILE_BYTES - 1);
        padded_65.push_str("0\n");
        assert_eq!(padded_65.len(), MAX_STATUS_FILE_BYTES + 1);
        fs::write(&over_limit, &padded_65).map_err(|e| e.to_string())?;
        let over_res = read_completed_exit_code(&over_limit);
        assert!(matches!(over_res, Err(ref msg) if msg.contains("exceeds")));

        let non_utf8 = dir.join("non-utf8");
        fs::write(&non_utf8, [0xFF_u8, b'\n']).map_err(|e| e.to_string())?;
        let utf8_res = read_completed_exit_code(&non_utf8);
        assert!(matches!(utf8_res, Err(ref msg) if msg.contains("non-utf8")));

        let subdir = dir.join("subdir");
        fs::create_dir(&subdir).map_err(|e| e.to_string())?;
        assert!(read_completed_exit_code(&subdir).is_err());

        #[cfg(unix)]
        {
            let fifo = dir.join("status.fifo");
            let mkfifo_status = Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map_err(|e| e.to_string())?;
            assert!(mkfifo_status.success());
            let fifo_start = Instant::now();
            let fifo_res = read_completed_exit_code(&fifo);
            assert!(fifo_start.elapsed() < Duration::from_secs(1));
            assert!(matches!(fifo_res, Err(ref msg) if msg.contains("not a regular file")));

            let symlink_dev_zero = dir.join("status-dev-zero.link");
            std::os::unix::fs::symlink("/dev/zero", &symlink_dev_zero)
                .map_err(|e| e.to_string())?;
            let link_start = Instant::now();
            let link_res = read_completed_exit_code(&symlink_dev_zero);
            assert!(link_start.elapsed() < Duration::from_secs(1));
            assert!(matches!(link_res, Err(ref msg) if msg.contains("failed to open")));

            let symlink_regular = dir.join("status-regular.link");
            std::os::unix::fs::symlink(&ok_file, &symlink_regular).map_err(|e| e.to_string())?;
            assert!(matches!(
                read_completed_exit_code(&symlink_regular),
                Err(ref msg) if msg.contains("failed to open")
            ));
        }
        Ok(())
    }

    #[test]
    fn evaluate_completed_step_outcome_requires_zero_os_exit_and_matching_status_file() {
        assert_eq!(
            evaluate_completed_step_outcome(
                "cargo",
                &["kani"],
                Ok((Some(0), "exit status: 0".to_owned())),
                Ok(Some(0)),
                Ok(()),
            ),
            Ok(())
        );

        let mismatch = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Ok(Some(1)),
            Ok(()),
        );
        assert!(
            matches!(mismatch, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("status-file mismatch"))
        );

        let missing = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Ok(None),
            Ok(()),
        );
        assert!(
            matches!(missing, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("missing recorded"))
        );

        let file_err = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Err("malformed supervisor exit status".to_owned()),
            Ok(()),
        );
        assert!(
            matches!(file_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("malformed"))
        );

        let cleanup_err = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Ok(Some(0)),
            Err("kill failed".to_owned()),
        );
        assert!(
            matches!(cleanup_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("kill failed"))
        );

        let nonzero_os = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(7), "exit status: 7".to_owned())),
            Ok(Some(0)),
            Ok(()),
        );
        assert!(
            matches!(nonzero_os, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exit code 7"))
        );

        let signaled = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((None, "signal: 9".to_owned())),
            Ok(Some(0)),
            Err("cleanup err".to_owned()),
        );
        assert!(matches!(
            signaled,
            Err(ref msg)
                if msg.starts_with("blocked:")
                    && msg.contains("terminated without exit code")
                    && msg.contains("cleanup err")
        ));

        let wait_err = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Err("ECHILD".to_owned()),
            Ok(Some(0)),
            Ok(()),
        );
        assert!(
            matches!(wait_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("ECHILD"))
        );

        struct FailingReader;
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("simulated read error"))
            }
        }
        let read_err =
            read_completed_exit_code_from_reader(Path::new("/tmp/status"), FailingReader);
        assert!(matches!(
            read_err,
            Err(ref msg) if msg.contains("failed to read supervisor exit status") && msg.contains("simulated read error")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_safe_open_flags_match_target_abi() {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, 0x0104);

        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
            )
        ))]
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, 0o404_000);

        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
            )
        ))]
        assert_eq!(UNIX_SAFE_OPEN_FLAGS, 0o104_000);
    }
}

//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cli::{resolve_input_path, validate_mutant_shard};
#[cfg(unix)]
use crate::evidence::ProcessState;
#[cfg(target_os = "linux")]
use crate::evidence::parse_linux_proc_stat_state;
use crate::evidence::{
    mutation_target_paths, parse_kani_gate_config, validate_bootstrap_tree_digest,
    verify_llvm_cov_json,
};
#[cfg(all(unix, not(target_os = "linux")))]
use crate::evidence::{parse_unix_ps_pgid_has_live_members, parse_unix_ps_state};
use crate::hygiene::run_hygiene;
use crate::mutants::{
    GitRunner, build_cargo_mutants_args, parse_and_verify_worker_plan, plan_mutations,
    render_mutation_plan_json,
};
use crate::policy::run_policy_check;

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

fn run_step(repo_root: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "command `{program} {}` failed with {status}",
            args.join(" ")
        ))
    }
}

fn run_step_capture_stdout(
    repo_root: &Path,
    program: &str,
    args: &[&str],
) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "command `{program} {}` failed with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|e| format!("non-utf8 stdout from `{program} {}`: {e}", args.join(" ")))
}

#[cfg(target_os = "linux")]
fn probe_process_state(pid: u32) -> Result<ProcessState, String> {
    let path = format!("/proc/{pid}/stat");
    match fs::read_to_string(&path) {
        Ok(contents) => parse_linux_proc_stat_state(&contents),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(ProcessState::Terminated),
        Err(err) => Err(format!("failed to read `{path}`: {err}")),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn probe_process_state(pid: u32) -> Result<ProcessState, String> {
    let pid_str = pid.to_string();
    let output = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["-o", "state=", "-p", &pid_str])
        .output()
        .map_err(|e| format!("failed to spawn `/bin/ps -o state= -p {pid}`: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_unix_ps_state(output.status.success(), &stdout, &stderr)
        .map_err(|err| format!("`/bin/ps -o state= -p {pid}` {err}"))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_group_has_live_members(pgid: u32) -> Result<bool, String> {
    let output = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["-ax", "-o", "pgid=,state="])
        .output()
        .map_err(|e| format!("failed to spawn `/bin/ps -ax -o pgid=,state=`: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_unix_ps_pgid_has_live_members(pgid, output.status.success(), &stdout, &stderr)
        .map_err(|err| format!("`/bin/ps -ax -o pgid=,state=` {err}"))
}

#[cfg(unix)]
fn is_benign_pgid_kill_error(pgid: u32, stderr: &str) -> Result<bool, String> {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("no such process") {
        return Ok(true);
    }
    #[cfg(not(target_os = "linux"))]
    if lower.contains("operation not permitted") {
        return Ok(!process_group_has_live_members(pgid)?);
    }
    let _ = pgid;
    Ok(false)
}

#[cfg(unix)]
fn terminate_process_group(pgid: u32) -> Result<(), String> {
    let target = format!("-{pgid}");
    let term_out = Command::new("/bin/kill")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["-s", "TERM", "--", &target])
        .output()
        .map_err(|e| format!("failed to spawn `/bin/kill -s TERM -- {target}`: {e}"))?;
    if !term_out.status.success() {
        let stderr = String::from_utf8_lossy(&term_out.stderr);
        if is_benign_pgid_kill_error(pgid, &stderr)? {
            return Ok(());
        }
        return Err(format!(
            "`/bin/kill -s TERM -- {target}` failed with {}: {}",
            term_out.status,
            stderr.trim()
        ));
    }
    std::thread::sleep(Duration::from_millis(50));
    let kill_out = Command::new("/bin/kill")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["-s", "KILL", "--", &target])
        .output()
        .map_err(|e| format!("failed to spawn `/bin/kill -s KILL -- {target}`: {e}"))?;
    if !kill_out.status.success() {
        let stderr = String::from_utf8_lossy(&kill_out.stderr);
        if !is_benign_pgid_kill_error(pgid, &stderr)? {
            return Err(format!(
                "`/bin/kill -s KILL -- {target}` failed with {}: {}",
                kill_out.status,
                stderr.trim()
            ));
        }
    }
    Ok(())
}

#[cfg(any(unix, test))]
struct TempDirCleanup(PathBuf);

#[cfg(any(unix, test))]
impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(any(unix, test))]
const MAX_STATUS_FILE_BYTES: usize = 64;

/// Target-specific POSIX `O_NONBLOCK | O_NOFOLLOW` flags used to open the supervisor exit-status
/// file without blocking on FIFOs/special devices or following symlinks.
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
const UNIX_STATUS_OPEN_FLAGS: i32 = 0x0104; // O_NONBLOCK (0x0004) | O_NOFOLLOW (0x0100)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "mips", target_arch = "mips64")
))]
const UNIX_STATUS_OPEN_FLAGS: i32 = 0x2_0080; // O_NONBLOCK (0x0080) | O_NOFOLLOW (0o400000)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "sparc", target_arch = "sparc64")
))]
const UNIX_STATUS_OPEN_FLAGS: i32 = 0x2_4000; // O_NONBLOCK (0x4000) | O_NOFOLLOW (0o400000)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )
))]
const UNIX_STATUS_OPEN_FLAGS: i32 = 0o104_000; // O_NONBLOCK (0o004000) | O_NOFOLLOW (0o100000)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))
))]
const UNIX_STATUS_OPEN_FLAGS: i32 = 0o404_000; // O_NONBLOCK (0o004000) | O_NOFOLLOW (0o400000)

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
compile_error!("unsupported Unix target for O_NONBLOCK | O_NOFOLLOW constants");

#[cfg(any(unix, test))]
fn read_completed_exit_code(status_file: &Path) -> Result<Option<i32>, String> {
    use std::io::Read;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    open_opts.custom_flags(UNIX_STATUS_OPEN_FLAGS);

    let file = match open_opts.open(status_file) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to open supervisor exit status `{}`: {err}",
                status_file.display()
            ));
        }
    };

    let metadata = file.metadata().map_err(|err| {
        format!(
            "failed to inspect supervisor exit status `{}`: {err}",
            status_file.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "supervisor exit status `{}` is not a regular file",
            status_file.display()
        ));
    }

    let mut buf = Vec::with_capacity(MAX_STATUS_FILE_BYTES + 1);
    let read_limit = (MAX_STATUS_FILE_BYTES + 1) as u64;
    file.take(read_limit).read_to_end(&mut buf).map_err(|err| {
        format!(
            "failed to read supervisor exit status `{}`: {err}",
            status_file.display()
        )
    })?;
    if buf.len() > MAX_STATUS_FILE_BYTES {
        return Err(format!(
            "supervisor exit status `{}` exceeds {MAX_STATUS_FILE_BYTES}-byte limit",
            status_file.display()
        ));
    }
    let raw = String::from_utf8(buf).map_err(|err| {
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

/// Build a `/bin/sh` supervisor command that executes `program` in a dedicated process group
/// (`setpgid(0, 0)`), optionally applies a Linux virtual-memory cap (`ulimit -v`), and records the
/// workload's exit code to the absolute `status_file` path.
///
/// # Child stdin contract
///
/// The workload's stdin is unconditionally redirected from `/dev/null` (`</dev/null>`), so bounded
/// quality-gate commands immediately observe EOF on stdin rather than inheriting interactive input.
/// The supervisor's own piped stdin is reserved strictly for parent-to-supervisor teardown
/// synchronization so the process-group leader remains unreaped until the parent finishes
/// process-group cleanup.
#[cfg(unix)]
fn build_bounded_command(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    memory_limit_bytes: Option<u64>,
    status_file: &Path,
) -> Result<Command, String> {
    if !status_file.is_absolute() {
        return Err(format!(
            "blocked: supervisor status file path `{}` must be absolute",
            status_file.display()
        ));
    }

    #[cfg(not(target_os = "linux"))]
    if memory_limit_bytes.is_some_and(|v| v > 0) {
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
    #[cfg(target_os = "linux")]
    let mut cmd = if let Some(limit_bytes) = memory_limit_bytes.filter(|&v| v > 0) {
        let limit_kib = limit_bytes.div_ceil(1024).to_string();
        let mut sh = Command::new("/bin/sh");
        sh.args([
            "-c",
            concat!(
                "trap ':' TERM; ",
                "status_file=\"$1\"; limit_kib=\"$2\"; shift 2; ",
                "(ulimit -v \"$limit_kib\" && exec \"$@\") </dev/null; ",
                "rc=$?; ",
                "trap '' TERM; ",
                "printf '%d\\n' \"$rc\" > \"$status_file\" || exit 125; ",
                "IFS= read -r _ || true; ",
                "exit \"$rc\"",
            ),
            "_",
            status_file_str,
            &limit_kib,
            program,
        ]);
        sh.args(args);
        sh
    } else {
        let mut sh = Command::new("/bin/sh");
        sh.args([
            "-c",
            concat!(
                "trap ':' TERM; ",
                "status_file=\"$1\"; shift; ",
                "(exec \"$@\") </dev/null; ",
                "rc=$?; ",
                "trap '' TERM; ",
                "printf '%d\\n' \"$rc\" > \"$status_file\" || exit 125; ",
                "IFS= read -r _ || true; ",
                "exit \"$rc\"",
            ),
            "_",
            status_file_str,
            program,
        ]);
        sh.args(args);
        sh
    };

    #[cfg(not(target_os = "linux"))]
    let mut cmd = {
        let mut sh = Command::new("/bin/sh");
        sh.args([
            "-c",
            concat!(
                "trap ':' TERM; ",
                "status_file=\"$1\"; shift; ",
                "(exec \"$@\") </dev/null; ",
                "rc=$?; ",
                "trap '' TERM; ",
                "printf '%d\\n' \"$rc\" > \"$status_file\" || exit 125; ",
                "IFS= read -r _ || true; ",
                "exit \"$rc\"",
            ),
            "_",
            status_file_str,
            program,
        ]);
        sh.args(args);
        sh
    };

    cmd.stdin(Stdio::piped());
    cmd.current_dir(repo_root);
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    Ok(cmd)
}

#[cfg(any(unix, test))]
fn evaluate_completed_step_outcome(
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

#[cfg(unix)]
#[expect(
    clippy::too_many_arguments,
    reason = "internal supervisor completion helper receiving bounded deadline, status path, and child handles"
)]
fn finalize_completed_step(
    program: &str,
    args: &[&str],
    pgid: u32,
    status_file: &Path,
    deadline: Instant,
    timeout_secs: u64,
    stdin_guard: Option<std::process::ChildStdin>,
    child: &mut std::process::Child,
) -> Result<(), String> {
    // Release the supervisor's stdin EOF guard first so a legitimately finished supervisor exits
    // naturally with its authentic OS exit status (`exit "$rc"`). A workload that forged the
    // writable status file prematurely has not finished yet, so the supervisor remains alive until
    // the workload completes or the existing deadline expires.
    drop(stdin_guard);

    loop {
        match probe_process_state(pgid) {
            Ok(ProcessState::Terminated) => break,
            Err(probe_err) => {
                return teardown_and_fail(
                    pgid,
                    None,
                    child,
                    format!(
                        "blocked: failed inspecting supervisor for `{program} {}` during completion: {probe_err}",
                        args.join(" ")
                    ),
                );
            }
            Ok(ProcessState::Alive) => {
                if Instant::now() >= deadline {
                    return teardown_and_fail(
                        pgid,
                        None,
                        child,
                        format!(
                            "blocked: command `{program} {}` exceeded timeout of {timeout_secs}s",
                            args.join(" ")
                        ),
                    );
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }

    // The supervisor is now an unreaped zombie: its authentic OS exit status is already locked in
    // the kernel and its PID/PGID remains reserved until `child.wait()`, so process-group teardown
    // cannot hit a recycled PGID and cannot alter the supervisor's exit status.
    let cleanup = terminate_process_group(pgid);
    let wait_res = child
        .wait()
        .map(|status| (status.code(), format!("{status}")))
        .map_err(|err| err.to_string());
    let file_code = read_completed_exit_code(status_file);
    evaluate_completed_step_outcome(program, args, wait_res, file_code, cleanup)
}

#[cfg(unix)]
fn teardown_and_fail(
    pgid: u32,
    stdin_guard: Option<std::process::ChildStdin>,
    child: &mut std::process::Child,
    mut msg: String,
) -> Result<(), String> {
    let cleanup = terminate_process_group(pgid);
    drop(stdin_guard);
    let _ = child.kill();
    let _ = child.wait();
    if let Err(cleanup_err) = cleanup {
        msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
    }
    Err(msg)
}

fn run_step_with_timeout(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
    memory_limit_bytes: Option<u64>,
) -> Result<(), String> {
    run_step_with_timeout_options(
        repo_root,
        program,
        args,
        timeout_secs,
        memory_limit_bytes,
        None,
        None,
        None,
    )
}

#[cfg(unix)]
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper separating test-injected temp dir and stdio pipes from production defaults"
)]
fn run_step_with_timeout_options(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
    memory_limit_bytes: Option<u64>,
    temp_base_override: Option<OsString>,
    stdout_cfg: Option<Stdio>,
    stderr_cfg: Option<Stdio>,
) -> Result<(), String> {
    let status_dir =
        create_exclusive_temp_dir_with_override("munio-xtask-pgroup", temp_base_override)
            .map_err(|e| format!("blocked: {e}"))?;
    let _status_dir_guard = TempDirCleanup(status_dir.clone());
    let status_file = status_dir.join("exit-status");

    let mut cmd =
        build_bounded_command(repo_root, program, args, memory_limit_bytes, &status_file)?;
    if let Some(stdout) = stdout_cfg {
        cmd.stdout(stdout);
    }
    if let Some(stderr) = stderr_cfg {
        cmd.stderr(stderr);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("blocked: failed to spawn `{program}`: {e}"))?;
    let stdin_guard = child.stdin.take();
    let pgid = child.id();

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        // Treat the supervisor status file strictly as a completion hint: once populated, release
        // the stdin EOF guard, wait (bounded by `deadline`) for the supervisor to terminate
        // unreaped, tear down surviving descendants, and verify the reaped OS exit status.
        match read_completed_exit_code(&status_file) {
            Ok(Some(_hint)) => {
                return finalize_completed_step(
                    program,
                    args,
                    pgid,
                    &status_file,
                    deadline,
                    timeout_secs,
                    stdin_guard,
                    &mut child,
                );
            }
            Err(status_err) => {
                return teardown_and_fail(
                    pgid,
                    stdin_guard,
                    &mut child,
                    format!("blocked: {status_err}"),
                );
            }
            Ok(None) => {}
        }

        // Detect premature supervisor termination without reaping `child`: an unreaped zombie
        // still owns `pgid`, so `terminate_process_group(pgid)` cannot hit a recycled PGID.
        match probe_process_state(pgid) {
            Ok(ProcessState::Terminated) => match read_completed_exit_code(&status_file) {
                Ok(Some(_hint)) => {
                    return finalize_completed_step(
                        program,
                        args,
                        pgid,
                        &status_file,
                        deadline,
                        timeout_secs,
                        stdin_guard,
                        &mut child,
                    );
                }
                Err(status_err) => {
                    return teardown_and_fail(
                        pgid,
                        stdin_guard,
                        &mut child,
                        format!("blocked: {status_err}"),
                    );
                }
                Ok(None) => {
                    let cleanup = terminate_process_group(pgid);
                    drop(stdin_guard);
                    let wait_desc = match child.wait() {
                        Ok(status) => format!("{status}"),
                        Err(err) => format!("wait error: {err}"),
                    };
                    let mut msg = format!(
                        "blocked: supervisor for `{program} {}` exited unexpectedly with {wait_desc}",
                        args.join(" ")
                    );
                    if let Err(cleanup_err) = cleanup {
                        msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
                    }
                    return Err(msg);
                }
            },
            Err(probe_err) => {
                return teardown_and_fail(
                    pgid,
                    stdin_guard,
                    &mut child,
                    format!(
                        "blocked: failed inspecting supervisor for `{program} {}`: {probe_err}",
                        args.join(" ")
                    ),
                );
            }
            Ok(ProcessState::Alive) => {
                if Instant::now() >= deadline {
                    return teardown_and_fail(
                        pgid,
                        stdin_guard,
                        &mut child,
                        format!(
                            "blocked: command `{program} {}` exceeded timeout of {timeout_secs}s",
                            args.join(" ")
                        ),
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

#[cfg(not(unix))]
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper matching the Unix bounded-step runner signature"
)]
fn run_step_with_timeout_options(
    _repo_root: &Path,
    _program: &str,
    _args: &[&str],
    _timeout_secs: u64,
    _memory_limit_bytes: Option<u64>,
    _temp_base_override: Option<OsString>,
    _stdout_cfg: Option<Stdio>,
    _stderr_cfg: Option<Stdio>,
) -> Result<(), String> {
    Err("blocked: process-group timeout enforcement is unsupported on non-Unix hosts".to_owned())
}

/// Resolve the base directory used for bounded-step supervisor status directories.
///
/// Defaults in production to [`std::env::temp_dir`] (accepting an explicit test-only
/// `override_dir` when non-empty) and normalizes the result to an absolute path via
/// [`std::path::absolute`] so parent and child processes with distinct working directories
/// always agree on the status-file location.
fn resolve_temp_base_dir(override_dir: Option<OsString>) -> Result<PathBuf, String> {
    let raw = override_dir
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    std::path::absolute(&raw).map_err(|err| {
        format!(
            "failed to resolve absolute temp base dir `{}`: {err}",
            raw.display()
        )
    })
}

fn create_exclusive_temp_dir_with_override(
    prefix: &str,
    override_dir: Option<OsString>,
) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = resolve_temp_base_dir(override_dir)?;

    for attempt in 0u32..64 {
        let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{attempt}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create exclusive temp dir `{}`: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temp dir under `{}` for prefix `{prefix}`",
        base.display()
    ))
}

fn create_exclusive_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    create_exclusive_temp_dir_with_override(prefix, None)
}

/// Run `cargo llvm-cov` and verify per-file coverage floors declared in `ci/gates.toml`.
pub(crate) fn run_verify_coverage(repo_root: &Path) -> Result<(), String> {
    let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
        .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
    for rule in crate::evidence::parse_coverage_rules(&gates_toml)? {
        if !repo_root.join(&rule.path).is_file() {
            return Err(format!(
                "blocked: coverage target `{}` declared in ci/gates.toml does not exist",
                rule.path
            ));
        }
    }
    let cargo = cargo_bin();
    let cov_json = run_step_capture_stdout(
        repo_root,
        &cargo,
        &[
            "llvm-cov",
            "--workspace",
            "--locked",
            "--json",
            "--summary-only",
        ],
    )?;
    verify_llvm_cov_json(&gates_toml, &cov_json)
}

fn run_step_capture_stdout_bytes(
    repo_root: &Path,
    program: &str,
    args: &[&str],
) -> Result<Vec<u8>, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "command `{program} {}` failed with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        ));
    }
    Ok(output.stdout)
}

struct SystemGitRunner<'a> {
    repo_root: &'a Path,
}

impl GitRunner for SystemGitRunner<'_> {
    fn run_git(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        run_step_capture_stdout_bytes(self.repo_root, "git", args)
    }
}

fn load_declared_mutation_targets(repo_root: &Path) -> Result<Vec<String>, String> {
    let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
        .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
    let mutation_paths = mutation_target_paths(&gates_toml)?;
    for path in &mutation_paths {
        if !repo_root.join(path).is_file() {
            return Err(format!(
                "blocked: mutation target `{path}` declared in ci/gates.toml does not exist"
            ));
        }
    }
    Ok(mutation_paths)
}

fn execute_cargo_mutants(
    repo_root: &Path,
    shard: Option<&str>,
    mutation_targets: &[String],
) -> Result<(), String> {
    let cargo = cargo_bin();
    let mutants_out = create_exclusive_temp_dir("munio-xtask-mutants")?;
    let mutants_out_str = mutants_out
        .to_str()
        .ok_or_else(|| "non-utf8 mutants output directory".to_owned())?;
    let owned_args = build_cargo_mutants_args(mutants_out_str, shard, mutation_targets);
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let mutants_res = run_step(repo_root, &cargo, &arg_refs);
    let _ = fs::remove_dir_all(&mutants_out);
    mutants_res
}

/// Compute and print the deterministic digest-bound mutation execution plan JSON to stdout.
pub(crate) fn run_plan_mutants(
    repo_root: &Path,
    diff_base: Option<&str>,
    pr_shards: u32,
    full_shards: u32,
) -> Result<(), String> {
    let mutation_paths = load_declared_mutation_targets(repo_root)?;
    let git = SystemGitRunner { repo_root };
    let plan = plan_mutations(&git, diff_base, &mutation_paths, pr_shards, full_shards)?;
    println!("{}", render_mutation_plan_json(&plan));
    Ok(())
}

/// Verify an immutable planner-produced mutation plan file against its expected SHA-256 digest
/// and live Git state, then execute `cargo mutants` for the requested shard.
pub(crate) fn run_verify_mutants_from_plan(
    repo_root: &Path,
    plan_file: &str,
    expected_digest: &str,
    shard: &str,
) -> Result<(), String> {
    let mutation_paths = load_declared_mutation_targets(repo_root)?;
    let plan_path = resolve_input_path(repo_root, plan_file);
    let plan_json = fs::read_to_string(&plan_path).map_err(|e| {
        format!(
            "failed to read mutation plan `{}`: {e}",
            plan_path.display()
        )
    })?;
    let git = SystemGitRunner { repo_root };
    let plan =
        parse_and_verify_worker_plan(&git, &plan_json, expected_digest, shard, &mutation_paths)?;
    execute_cargo_mutants(repo_root, Some(shard), &plan.targets)
}

/// Run `cargo mutants` across all declared targets in `ci/gates.toml`, optionally scoped to one
/// deterministic round-robin shard (`K/N`).
pub(crate) fn run_verify_mutants_direct(
    repo_root: &Path,
    shard: Option<&str>,
) -> Result<(), String> {
    if let Some(s) = shard {
        validate_mutant_shard(s)?;
    }
    let mutation_paths = load_declared_mutation_targets(repo_root)?;
    execute_cargo_mutants(repo_root, shard, &mutation_paths)
}

/// Run `cargo mutants` across all zero-surviving-mutant targets declared in `ci/gates.toml`.
pub(crate) fn run_verify_mutants(repo_root: &Path) -> Result<(), String> {
    run_verify_mutants_direct(repo_root, None)
}

fn read_tightening_override(var: &str, ceiling: u64) -> Result<u64, String> {
    match std::env::var(var) {
        Ok(raw) => crate::cli::validate_tightening_override(var, Some(&raw), ceiling),
        Err(std::env::VarError::NotPresent) => {
            crate::cli::validate_tightening_override(var, None, ceiling)
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("blocked: non-UTF-8 value for {var}"))
        }
    }
}

/// Execute every bounded Kani harness declared in `ci/gates.toml` under timeout and memory bounds.
pub(crate) fn run_verify_kani(repo_root: &Path) -> Result<(), String> {
    let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
        .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
    let kani_cfg = parse_kani_gate_config(&gates_toml)?;
    let cargo = cargo_bin();

    let kani_timeout_secs = read_tightening_override(
        "MUNIO_XTASK_KANI_TIMEOUT_SECS",
        kani_cfg.harness_timeout_seconds,
    )?;
    let kani_memory_limit_bytes = read_tightening_override(
        "MUNIO_XTASK_KANI_MEMORY_LIMIT_BYTES",
        kani_cfg.harness_memory_limit_bytes,
    )?;

    for target in &kani_cfg.harnesses {
        run_step_with_timeout(
            repo_root,
            &cargo,
            &[
                "kani",
                "-p",
                &target.package,
                "--exact",
                "--harness",
                &target.harness,
                "--solver",
                &kani_cfg.solver,
            ],
            kani_timeout_secs,
            Some(kani_memory_limit_bytes),
        )?;
    }
    Ok(())
}

/// Execute the requested CI tier (`fast`, `full`, or `release`) against `repo_root`.
pub(crate) fn run_ci(
    repo_root: &Path,
    tier: &str,
    bootstrap_tree_digest: Option<&str>,
) -> Result<(), String> {
    if let Some(digest) = bootstrap_tree_digest {
        validate_bootstrap_tree_digest(digest)?;
    }

    run_policy_check(repo_root)?;
    run_hygiene(repo_root)?;

    let cargo = cargo_bin();

    match tier {
        "fast" => {
            run_step(repo_root, &cargo, &["fmt", "--all", "--", "--check"])?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
            )?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "nextest",
                    "run",
                    "--workspace",
                    "--locked",
                    "--profile",
                    "ci",
                ],
            )?;
            Ok(())
        }
        "full" | "release" => {
            run_step(repo_root, &cargo, &["fmt", "--all", "--", "--check"])?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
            )?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "nextest",
                    "run",
                    "--workspace",
                    "--locked",
                    "--profile",
                    "ci",
                ],
            )?;
            run_step(
                repo_root,
                &cargo,
                &["test", "--workspace", "--doc", "--locked"],
            )?;
            run_step(
                repo_root,
                &cargo,
                &["deny", "--locked", "--offline", "--all-features", "check"],
            )?;
            run_step(repo_root, &cargo, &["vet", "--locked"])?;

            run_verify_coverage(repo_root)?;
            run_verify_mutants(repo_root)?;
            run_verify_kani(repo_root)?;
            Ok(())
        }
        other => Err(format!("unknown-ci-tier: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_temp_dir_override() -> Option<OsString> {
        std::env::var_os("MUNIO_TEST_TMPDIR")
    }

    #[cfg(unix)]
    #[test]
    fn build_bounded_command_enforces_platform_memory_control() -> Result<(), String> {
        let root = Path::new(".");
        let relative_status = Path::new("exit-status");
        let rel_err = build_bounded_command(root, "true", &[], None, relative_status);
        assert!(
            matches!(rel_err, Err(ref msg) if msg.contains("must be absolute")),
            "relative status_file must fail closed, got {rel_err:?}"
        );

        let status_file = resolve_temp_base_dir(test_temp_dir_override())?.join("exit-status");
        let res = build_bounded_command(root, "true", &[], Some(1024 * 1024), &status_file);
        let zero_res = build_bounded_command(root, "true", &[], Some(0), &status_file);
        #[cfg(target_os = "linux")]
        {
            assert!(res.is_ok(), "Linux must wrap memory limit via ulimit -v");
            if let Ok(cmd) = res {
                let rendered = cmd
                    .get_args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>();
                assert!(
                    rendered.iter().any(|arg| arg.contains("ulimit -v")),
                    "expected ulimit -v wrapper for non-zero limit: {rendered:?}"
                );
                assert!(
                    rendered.iter().any(|arg| arg == "1024"),
                    "expected 1024 KiB limit argument: {rendered:?}"
                );
            }
            assert!(zero_res.is_ok(), "zero memory limit means unlimited");
            if let Ok(cmd) = zero_res {
                let rendered = cmd
                    .get_args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>();
                assert!(
                    rendered.iter().all(|arg| !arg.contains("ulimit -v")),
                    "zero memory limit must not wrap ulimit -v: {rendered:?}"
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(
                res.is_err(),
                "non-Linux must fail closed when memory limit is requested"
            );
            if let Err(err) = res {
                assert!(err.starts_with("blocked:"), "unexpected error: {err}");
            }
            assert!(
                zero_res.is_ok(),
                "non-Linux must accept zero memory limit as unlimited"
            );
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[test]
    fn run_step_with_timeout_fails_closed_on_non_unix() {
        let res = run_step_with_timeout(Path::new("."), "true", &[], 5, None);
        assert!(
            matches!(res, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("non-Unix")),
            "expected fail-closed non-Unix error, got {res:?}"
        );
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
            matches!(mismatch, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("status-file mismatch")),
            "expected mismatch failure, got {mismatch:?}"
        );

        let missing = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Ok(None),
            Ok(()),
        );
        assert!(
            matches!(missing, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("missing recorded")),
            "expected missing-file failure, got {missing:?}"
        );

        let file_err = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Err("malformed supervisor exit status".to_owned()),
            Ok(()),
        );
        assert!(
            matches!(file_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("malformed")),
            "expected malformed-file failure, got {file_err:?}"
        );

        let cleanup_err = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(0), "exit status: 0".to_owned())),
            Ok(Some(0)),
            Err("kill failed".to_owned()),
        );
        assert!(
            matches!(cleanup_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("kill failed")),
            "expected cleanup failure, got {cleanup_err:?}"
        );

        let nonzero_os = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((Some(7), "exit status: 7".to_owned())),
            Ok(Some(0)),
            Ok(()),
        );
        assert!(
            matches!(nonzero_os, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exit code 7")),
            "expected non-zero OS exit failure, got {nonzero_os:?}"
        );

        let signaled = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Ok((None, "signal: 9".to_owned())),
            Ok(Some(0)),
            Err("cleanup err".to_owned()),
        );
        assert!(
            matches!(
                signaled,
                Err(ref msg)
                    if msg.starts_with("blocked:")
                        && msg.contains("terminated without exit code")
                        && msg.contains("cleanup err")
            ),
            "expected signal failure with cleanup context, got {signaled:?}"
        );

        let wait_err = evaluate_completed_step_outcome(
            "cargo",
            &["kani"],
            Err("ECHILD".to_owned()),
            Ok(Some(0)),
            Ok(()),
        );
        assert!(
            matches!(wait_err, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("ECHILD")),
            "expected wait error failure, got {wait_err:?}"
        );
    }

    #[cfg(unix)]
    fn wait_for_process_terminated(pid: u32, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            match probe_process_state(pid)? {
                ProcessState::Terminated => return Ok(()),
                ProcessState::Alive => {
                    if Instant::now() >= deadline {
                        return Err(format!("process {pid} remained alive after teardown"));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn probe_process_identity(pid: u32) -> Option<String> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let close_paren = stat.rfind(')')?;
        let fields: Vec<&str> = stat[close_paren + 1..].split_whitespace().collect();
        // After `)` (comm): index 0 is state, index 1 is ppid (field 4), index 19 is starttime (field 22).
        let ppid = *fields.get(1)?;
        let starttime = *fields.get(19)?;
        Some(format!("{ppid}:{starttime}"))
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn probe_process_identity(pid: u32) -> Option<String> {
        let pid_str = pid.to_string();
        let output = Command::new("/bin/ps")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .args(["-o", "ppid=,lstart=", "-p", &pid_str])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let identity = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if identity.is_empty() {
            None
        } else {
            Some(identity)
        }
    }

    #[cfg(unix)]
    fn relative_path_between(from_abs: &Path, to_abs: &Path) -> PathBuf {
        let from_parts: Vec<_> = from_abs.components().collect();
        let to_parts: Vec<_> = to_abs.components().collect();
        let common = from_parts
            .iter()
            .zip(to_parts.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let mut rel = PathBuf::new();
        for _ in common..from_parts.len() {
            rel.push("..");
        }
        for part in &to_parts[common..] {
            rel.push(part.as_os_str());
        }
        rel
    }

    #[cfg(unix)]
    #[test]
    fn probe_process_state_distinguishes_live_unreaped_zombie_and_reaped_pids() -> Result<(), String>
    {
        // Live process control.
        let mut live = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .map_err(|e| format!("spawn live control: {e}"))?;
        let live_pid = live.id();
        let live_state = probe_process_state(live_pid);
        let _ = live.kill();
        let _ = live.wait();
        assert_eq!(live_state, Ok(ProcessState::Alive));

        // Unreaped zombie control: child exits immediately while parent withholds `wait()`,
        // proving termination detection does not depend on PID 1 reaping behavior.
        let mut zombie = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .map_err(|e| format!("spawn zombie control: {e}"))?;
        let zombie_pid = zombie.id();
        let zombie_res = wait_for_process_terminated(zombie_pid, Duration::from_secs(2));
        let pre_reap_identity = probe_process_identity(zombie_pid);
        let _ = zombie.wait();
        zombie_res?;

        // Reaped / absent PID control: tolerate OS PID reassignment by comparing recorded
        // process identity (`ppid` + start time) if the numeric PID became live again.
        match probe_process_state(zombie_pid) {
            Ok(ProcessState::Terminated) => {}
            Ok(ProcessState::Alive) => {
                let post_reap_identity = probe_process_identity(zombie_pid);
                assert!(
                    pre_reap_identity.is_some()
                        && post_reap_identity.is_some()
                        && post_reap_identity != pre_reap_identity,
                    "reaped pid {zombie_pid} remained alive with unchanged identity {pre_reap_identity:?} / {post_reap_identity:?}"
                );
            }
            Err(err) => {
                return Err(format!(
                    "post-reap probe failed for pid {zombie_pid}: {err}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn resolve_temp_base_dir_and_completed_exit_code_handle_edge_cases() -> Result<(), String> {
        let default_dir = std::path::absolute(std::env::temp_dir())
            .map_err(|e| format!("absolute temp_dir: {e}"))?;
        assert_eq!(resolve_temp_base_dir(None)?, default_dir);
        assert_eq!(resolve_temp_base_dir(Some(OsString::new()))?, default_dir);
        let expected_custom = std::path::absolute(Path::new("munio-custom-tmp"))
            .map_err(|e| format!("absolute custom: {e}"))?;
        let resolved_custom = resolve_temp_base_dir(Some(OsString::from("munio-custom-tmp")))?;
        assert!(resolved_custom.is_absolute());
        assert_eq!(resolved_custom, expected_custom);

        let dir = create_exclusive_temp_dir_with_override(
            "munio-xtask-status-test",
            test_temp_dir_override(),
        )?;
        let _guard = TempDirCleanup(dir.clone());
        let missing = dir.join("missing");
        assert_eq!(read_completed_exit_code(&missing), Ok(None));

        let partial = dir.join("partial");
        fs::write(&partial, "0").map_err(|e| format!("write partial: {e}"))?;
        assert_eq!(read_completed_exit_code(&partial), Ok(None));

        let malformed = dir.join("malformed");
        fs::write(&malformed, "not-an-int\n").map_err(|e| format!("write malformed: {e}"))?;
        assert!(read_completed_exit_code(&malformed).is_err());

        let ok_file = dir.join("ok");
        fs::write(&ok_file, "42\n").map_err(|e| format!("write ok: {e}"))?;
        assert_eq!(read_completed_exit_code(&ok_file), Ok(Some(42)));

        let exact_limit = dir.join("exact-limit");
        let mut padded_64 = " ".repeat(MAX_STATUS_FILE_BYTES - 2);
        padded_64.push_str("0\n");
        assert_eq!(padded_64.len(), MAX_STATUS_FILE_BYTES);
        fs::write(&exact_limit, &padded_64).map_err(|e| format!("write exact-limit: {e}"))?;
        assert_eq!(read_completed_exit_code(&exact_limit), Ok(Some(0)));

        let over_limit = dir.join("over-limit");
        fs::write(&over_limit, " ".repeat(MAX_STATUS_FILE_BYTES + 1))
            .map_err(|e| format!("write over-limit: {e}"))?;
        let over_res = read_completed_exit_code(&over_limit);
        assert!(
            matches!(over_res, Err(ref msg) if msg.contains("exceeds")),
            "expected size-limit error, got {over_res:?}"
        );

        let non_utf8 = dir.join("non-utf8");
        fs::write(&non_utf8, [0xFF_u8, b'\n']).map_err(|e| format!("write non-utf8: {e}"))?;
        let utf8_res = read_completed_exit_code(&non_utf8);
        assert!(
            matches!(utf8_res, Err(ref msg) if msg.contains("non-utf8")),
            "expected non-utf8 error, got {utf8_res:?}"
        );

        let subdir = dir.join("subdir");
        fs::create_dir(&subdir).map_err(|e| format!("create subdir: {e}"))?;
        assert!(
            read_completed_exit_code(&subdir).is_err(),
            "directory status path must fail closed"
        );

        #[cfg(unix)]
        {
            let fifo = dir.join("status.fifo");
            let mkfifo_status = Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map_err(|e| format!("spawn mkfifo: {e}"))?;
            assert!(mkfifo_status.success(), "mkfifo failed: {mkfifo_status}");
            let fifo_start = Instant::now();
            let fifo_res = read_completed_exit_code(&fifo);
            assert!(
                fifo_start.elapsed() < Duration::from_secs(1),
                "FIFO status-file open must be nonblocking"
            );
            assert!(
                matches!(fifo_res, Err(ref msg) if msg.contains("not a regular file")),
                "FIFO status path must fail closed, got {fifo_res:?}"
            );

            let symlink_dev_zero = dir.join("status-dev-zero.link");
            std::os::unix::fs::symlink("/dev/zero", &symlink_dev_zero)
                .map_err(|e| format!("symlink /dev/zero: {e}"))?;
            let link_start = Instant::now();
            let link_res = read_completed_exit_code(&symlink_dev_zero);
            assert!(
                link_start.elapsed() < Duration::from_secs(1),
                "symlink status-file open must not follow /dev/zero"
            );
            assert!(
                matches!(link_res, Err(ref msg) if msg.contains("failed to open")),
                "symlink status path must fail closed via O_NOFOLLOW, got {link_res:?}"
            );

            let symlink_regular = dir.join("status-regular.link");
            std::os::unix::fs::symlink(&ok_file, &symlink_regular)
                .map_err(|e| format!("symlink regular: {e}"))?;
            assert!(
                matches!(
                    read_completed_exit_code(&symlink_regular),
                    Err(ref msg) if msg.contains("failed to open")
                ),
                "symlink to regular file must also fail closed via O_NOFOLLOW"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn run_step_with_timeout_tears_down_descendants_before_reaping_supervisor() -> Result<(), String>
    {
        use std::io::Read;
        use std::sync::mpsc;

        let root = Path::new(".");
        let run_test_step = |program: &str, args: &[&str], timeout_secs: u64| {
            run_step_with_timeout_options(
                root,
                program,
                args,
                timeout_secs,
                None,
                test_temp_dir_override(),
                None,
                None,
            )
        };

        assert_eq!(run_test_step("/bin/sh", &["-c", "exit 0"], 5), Ok(()));

        // Child-stdin EOF contract: bounded workloads always receive `/dev/null` on stdin.
        assert_eq!(
            run_test_step("/bin/sh", &["-c", "data=$(cat); test -z \"$data\""], 5,),
            Ok(())
        );

        let failed = run_test_step("/bin/sh", &["-c", "exit 7"], 5);
        assert!(
            matches!(failed, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exit code 7")),
            "expected exit-code-7 failure, got {failed:?}"
        );

        let timed_out = run_test_step("/bin/sh", &["-c", "sleep 30"], 1);
        assert!(
            matches!(timed_out, Err(ref msg) if msg.contains("exceeded timeout")),
            "expected timeout failure, got {timed_out:?}"
        );

        // Relative temporary-directory override with distinct caller and repository working dirs
        // must still resolve to a single shared absolute status path.
        let rel_scratch = create_exclusive_temp_dir_with_override(
            "munio-xtask-reltmp",
            test_temp_dir_override(),
        )?;
        let _rel_scratch_guard = TempDirCleanup(rel_scratch.clone());
        let distinct_repo_dir = rel_scratch.join("distinct-repo-root");
        fs::create_dir(&distinct_repo_dir).map_err(|e| format!("mkdir distinct_repo_dir: {e}"))?;
        let cwd = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
        let rel_override = relative_path_between(&cwd, &rel_scratch);
        assert!(
            rel_override.is_relative(),
            "expected relative path, got `{}`",
            rel_override.display()
        );
        assert_eq!(
            run_step_with_timeout_options(
                &distinct_repo_dir,
                "/bin/sh",
                &["-c", "exit 0"],
                5,
                None,
                Some(rel_override.into_os_string()),
                None,
                None,
            ),
            Ok(())
        );

        // Premature completion metadata regressions: a workload writing `0\n` into the supervisor
        // status file before finishing cannot make a failing, killed, or hanging workload pass.
        let spoof_base = create_exclusive_temp_dir_with_override(
            "munio-xtask-spoof-base",
            test_temp_dir_override(),
        )?;
        let _spoof_base_guard = TempDirCleanup(spoof_base.clone());
        let spoof_base_str = spoof_base
            .to_str()
            .ok_or_else(|| "non-utf8 spoof base path".to_owned())?;

        // Case 1: workload forges `0\n`, pauses so the parent observes the hint while the
        // workload is still running, then exits `7`.
        let spoof_exit7_script = concat!(
            "for d in \"$1\"/munio-xtask-pgroup-*; do ",
            "if [ -d \"$d\" ]; then printf '0\\n' > \"$d/exit-status\"; fi; ",
            "done; ",
            "sleep 1; exit 7",
        );
        let spoof_exit7 = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &["-c", spoof_exit7_script, "_", spoof_base_str],
            5,
            None,
            Some(spoof_base.as_os_str().to_os_string()),
            None,
            None,
        );
        assert!(
            matches!(spoof_exit7, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exit code 7")),
            "forged zero status file must not mask non-zero exit code 7, got {spoof_exit7:?}"
        );

        // Case 2: workload forges `0\n` and kills its supervisor with SIGKILL.
        let spoof_sigkill_script = concat!(
            "for d in \"$1\"/munio-xtask-pgroup-*; do ",
            "if [ -d \"$d\" ]; then printf '0\\n' > \"$d/exit-status\"; fi; ",
            "done; ",
            "kill -9 \"$PPID\"",
        );
        let spoof_sigkill = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &["-c", spoof_sigkill_script, "_", spoof_base_str],
            5,
            None,
            Some(spoof_base.as_os_str().to_os_string()),
            None,
            None,
        );
        assert!(
            matches!(spoof_sigkill, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("terminated without exit code")),
            "forged zero status file must not mask signaled supervisor exit, got {spoof_sigkill:?}"
        );

        // Case 3: workload forges `0\n`, spawns a descendant, and hangs past the deadline.
        let spoof_hang_pid_file = spoof_base.join("spoof-hang-descendant.pid");
        let spoof_hang_pid_str = spoof_hang_pid_file
            .to_str()
            .ok_or_else(|| "non-utf8 spoof hang pid file".to_owned())?;
        let spoof_hang_script = concat!(
            "sleep 30 & printf '%s' \"$!\" > \"$2\"; ",
            "for d in \"$1\"/munio-xtask-pgroup-*; do ",
            "if [ -d \"$d\" ]; then printf '0\\n' > \"$d/exit-status\"; fi; ",
            "done; ",
            "sleep 30",
        );
        let spoof_hang = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &[
                "-c",
                spoof_hang_script,
                "_",
                spoof_base_str,
                spoof_hang_pid_str,
            ],
            1,
            None,
            Some(spoof_base.as_os_str().to_os_string()),
            None,
            None,
        );
        assert!(
            matches!(spoof_hang, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exceeded timeout")),
            "forged zero status file must not mask hanging workload timeout, got {spoof_hang:?}"
        );
        let spoof_hang_pid: u32 = fs::read_to_string(&spoof_hang_pid_file)
            .map_err(|e| format!("read spoof hang descendant pid: {e}"))?
            .trim()
            .parse()
            .map_err(|e| format!("parse spoof hang descendant pid: {e}"))?;
        wait_for_process_terminated(spoof_hang_pid, Duration::from_secs(2))?;

        // Case 4: workload replaces the status path with a FIFO (no writer open), spawns a
        // descendant, and hangs. Parent must fail closed without blocking and complete within the
        // configured timeout plus teardown grace while terminating the descendant.
        let fifo_pid_file = spoof_base.join("fifo-descendant.pid");
        let fifo_pid_str = fifo_pid_file
            .to_str()
            .ok_or_else(|| "non-utf8 fifo pid file".to_owned())?;
        let fifo_script = concat!(
            "sleep 30 & printf '%s' \"$!\" > \"$2\"; ",
            "for d in \"$1\"/munio-xtask-pgroup-*; do ",
            "if [ -d \"$d\" ]; then rm -f \"$d/exit-status\" && mkfifo \"$d/exit-status\"; fi; ",
            "done; ",
            "sleep 30",
        );
        let fifo_timeout_secs = 2_u64;
        let teardown_grace = Duration::from_secs(2);
        let fifo_start = Instant::now();
        let fifo_step = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &["-c", fifo_script, "_", spoof_base_str, fifo_pid_str],
            fifo_timeout_secs,
            None,
            Some(spoof_base.as_os_str().to_os_string()),
            None,
            None,
        );
        let fifo_elapsed = fifo_start.elapsed();
        assert!(
            fifo_elapsed <= Duration::from_secs(fifo_timeout_secs) + teardown_grace,
            "FIFO status file must complete within timeout + teardown grace, took {fifo_elapsed:?}"
        );
        assert!(
            matches!(fifo_step, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("not a regular file")),
            "FIFO status file must fail closed, got {fifo_step:?}"
        );
        let fifo_descendant_pid: u32 = fs::read_to_string(&fifo_pid_file)
            .map_err(|e| format!("read fifo descendant pid: {e}"))?
            .trim()
            .parse()
            .map_err(|e| format!("parse fifo descendant pid: {e}"))?;
        wait_for_process_terminated(fifo_descendant_pid, Duration::from_secs(2))?;

        // Case 5: workload replaces the status path with a symlink to `/dev/zero`, spawns a
        // descendant, and hangs. Parent must reject the symlink via `O_NOFOLLOW` within the
        // configured timeout plus teardown grace without unbounded reads.
        let link_pid_file = spoof_base.join("symlink-descendant.pid");
        let link_pid_str = link_pid_file
            .to_str()
            .ok_or_else(|| "non-utf8 symlink pid file".to_owned())?;
        let link_script = concat!(
            "sleep 30 & printf '%s' \"$!\" > \"$2\"; ",
            "for d in \"$1\"/munio-xtask-pgroup-*; do ",
            "if [ -d \"$d\" ]; then ln -sf /dev/zero \"$d/exit-status\"; fi; ",
            "done; ",
            "sleep 30",
        );
        let link_start = Instant::now();
        let link_step = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &["-c", link_script, "_", spoof_base_str, link_pid_str],
            fifo_timeout_secs,
            None,
            Some(spoof_base.as_os_str().to_os_string()),
            None,
            None,
        );
        let link_elapsed = link_start.elapsed();
        assert!(
            link_elapsed <= Duration::from_secs(fifo_timeout_secs) + teardown_grace,
            "special-file symlink status path must complete within timeout + teardown grace, took {link_elapsed:?}"
        );
        assert!(
            matches!(link_step, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("failed to open")),
            "special-file symlink status path must fail closed, got {link_step:?}"
        );
        let link_descendant_pid: u32 = fs::read_to_string(&link_pid_file)
            .map_err(|e| format!("read symlink descendant pid: {e}"))?
            .trim()
            .parse()
            .map_err(|e| format!("parse symlink descendant pid: {e}"))?;
        wait_for_process_terminated(link_descendant_pid, Duration::from_secs(2))?;

        // Case 6: workload writes an oversized regular status file (>64 bytes) and hangs.
        let big_script = concat!(
            "for d in \"$1\"/munio-xtask-pgroup-*; do ",
            "if [ -d \"$d\" ]; then printf '%0128d\\n' 0 > \"$d/exit-status\"; fi; ",
            "done; ",
            "sleep 30",
        );
        let big_start = Instant::now();
        let big_step = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &["-c", big_script, "_", spoof_base_str],
            fifo_timeout_secs,
            None,
            Some(spoof_base.as_os_str().to_os_string()),
            None,
            None,
        );
        let big_elapsed = big_start.elapsed();
        assert!(
            big_elapsed <= Duration::from_secs(fifo_timeout_secs) + teardown_grace,
            "oversized status file must complete within timeout + teardown grace, took {big_elapsed:?}"
        );
        assert!(
            matches!(big_step, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exceeds")),
            "oversized status file must fail closed, got {big_step:?}"
        );

        // Orphaned grandchild spawned by a succeeding command must be terminated while the
        // supervisor still owns the PGID.
        let tmp = create_exclusive_temp_dir_with_override(
            "munio-xtask-orphan-test",
            test_temp_dir_override(),
        )?;
        let _tmp_guard = TempDirCleanup(tmp.clone());
        let pid_file = tmp.join("grandchild.pid");
        let pid_file_str = pid_file
            .to_str()
            .ok_or_else(|| "non-utf8 pid file path".to_owned())?;
        let orphan_script = "sleep 30 & printf '%s' \"$!\" > \"$1\"; exit 0";
        assert_eq!(
            run_test_step("/bin/sh", &["-c", orphan_script, "_", pid_file_str], 5),
            Ok(())
        );
        let grandchild_pid: u32 = fs::read_to_string(&pid_file)
            .map_err(|e| format!("read grandchild pid: {e}"))?
            .trim()
            .parse()
            .map_err(|e| format!("parse grandchild pid: {e}"))?;
        wait_for_process_terminated(grandchild_pid, Duration::from_secs(2))?;

        // If the supervisor dies prematurely while a background descendant is active and holds
        // an inherited stdout pipe, fail closed AND tear down the process group before reaping
        // so both the descendant terminates and the stdout pipe reaches EOF immediately.
        let prem_pid_file = tmp.join("premature-grandchild.pid");
        let prem_pid_file_str = prem_pid_file
            .to_str()
            .ok_or_else(|| "non-utf8 premature pid file path".to_owned())?;
        let (mut out_read, out_write) =
            std::io::pipe().map_err(|e| format!("create stdout pipe: {e}"))?;
        let prem_script = "sleep 30 & printf '%s' \"$!\" > \"$1\"; kill -9 \"$PPID\"";
        let prem = run_step_with_timeout_options(
            root,
            "/bin/sh",
            &["-c", prem_script, "_", prem_pid_file_str],
            5,
            None,
            test_temp_dir_override(),
            Some(Stdio::from(out_write)),
            None,
        );
        assert!(
            matches!(prem, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exited unexpectedly")),
            "expected fail-closed error on premature supervisor exit, got {prem:?}"
        );
        let prem_grandchild_pid: u32 = fs::read_to_string(&prem_pid_file)
            .map_err(|e| format!("read premature grandchild pid: {e}"))?
            .trim()
            .parse()
            .map_err(|e| format!("parse premature grandchild pid: {e}"))?;
        wait_for_process_terminated(prem_grandchild_pid, Duration::from_secs(2))?;

        let (eof_tx, eof_rx) = mpsc::channel();
        let reader_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let res = out_read.read_to_end(&mut buf);
            let _ = eof_tx.send(res);
        });
        match eof_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(format!("stdout pipe read failed: {err}")),
            Err(_) => {
                return Err(
                    "stdout pipe did not reach EOF after premature supervisor teardown".to_owned(),
                );
            }
        }
        let _ = reader_handle.join();

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_status_open_flags_match_platform_nonblock_and_nofollow_bits() {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        let (o_nonblock, o_nofollow) = (0x0004_i32, 0x0100_i32);

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (o_nonblock, o_nofollow) = {
            #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
            let nonblock = 0x0080_i32;
            #[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
            let nonblock = 0x4000_i32;
            #[cfg(not(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
            )))]
            let nonblock = 0o4000_i32;

            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            ))]
            let nofollow = 0o100_000_i32;
            #[cfg(not(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
            )))]
            let nofollow = 0o400_000_i32;

            (nonblock, nofollow)
        };

        assert_eq!(o_nonblock & o_nofollow, 0);
        assert_eq!(UNIX_STATUS_OPEN_FLAGS, o_nonblock | o_nofollow);
    }
}

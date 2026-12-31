//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).
//!
//! All supervisor protocol, flag-selection, process-state parsing, and completion-outcome
//! decisions live in `crate::supervisor`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cli::{resolve_input_path, validate_mutant_shard};
use crate::evidence::{
    MAX_COVERAGE_SOURCE_BYTES, confined_entry_kind_from_flags, mutation_target_paths,
    parse_coverage_rules, parse_kani_gate_config, plan_confined_traversal,
    select_confined_final_inode, select_kani_shard_harnesses, validate_bootstrap_tree_digest,
    validate_confined_open_target, validate_confined_opened_file, validate_confined_path_entry,
    validate_confined_read_bytes, validate_supported_llvm_version,
    verify_contracts_isolated_doctest_output, verify_kani_log_output, verify_llvm_cov_json,
};
use crate::hygiene::run_hygiene;
use crate::mutants::{
    GitRunner, MutantOutcomeSummary, MutationPlanDiagnostics, build_cargo_mutants_args,
    build_feature_gated_cargo_mutants_args, count_nonempty_outcome_lines,
    feature_gated_mutation_runs, format_mutation_shard_timings_line, parse_and_verify_worker_plan,
    parse_cargo_mutants_outcomes_timings, parse_workspace_package_roots,
    plan_mutations_with_diagnostics, render_mutation_plan_diagnostics_json,
    render_mutation_plan_json, validate_diagnostics_output_path,
    validate_diagnostics_parent_identity, validate_diagnostics_target_metadata,
    verify_feature_gated_mutant_summary,
};
use crate::policy::{
    resolve_ambient_cargo_home_abs, resolve_cargo_executable, run_policy_check,
    validate_ambient_cargo_env_os, validate_ambient_cargo_home_dir, validate_neutral_cwd_ancestors,
};
use crate::supervisor::resolve_temp_base_dir;
#[cfg(unix)]
use crate::supervisor::{
    PgidKillErrorAction, ProcessGroupState, ProcessState, build_supervisor_shell_args,
    classify_pgid_kill_error, evaluate_completed_step_outcome, read_completed_exit_code,
};
#[cfg(target_os = "linux")]
use crate::supervisor::{
    is_linux_proc_pid_absent_error, parse_linux_proc_stat_pgid_and_state,
    parse_linux_proc_stat_state,
};
#[cfg(all(unix, not(target_os = "linux")))]
use crate::supervisor::{
    parse_unix_ps_group_state, parse_unix_ps_pgid_has_live_members, parse_unix_ps_state,
};

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

/// Read offline, locked, full-resolution workspace metadata JSON via `cargo metadata`
/// from a neutral working directory with explicit manifest, Cargo config, and validated
/// Rustup toolchain channel.
pub(crate) fn read_workspace_cargo_metadata(
    repo_root: &Path,
    toolchain_channel: &str,
) -> Result<String, String> {
    read_workspace_cargo_metadata_inner(repo_root, toolchain_channel, false, false)
}

/// Read offline, locked, full-resolution `--all-features` workspace metadata JSON via
/// `cargo metadata` from a neutral working directory with explicit manifest, Cargo config,
/// and validated Rustup toolchain channel.
pub(crate) fn read_workspace_cargo_metadata_all_features(
    repo_root: &Path,
    toolchain_channel: &str,
) -> Result<String, String> {
    read_workspace_cargo_metadata_inner(repo_root, toolchain_channel, true, false)
}

/// Read offline, locked, workspace-only (`--no-deps`) metadata JSON via `cargo metadata` from
/// a neutral working directory without requiring an external registry cache.
pub(crate) fn read_workspace_cargo_metadata_no_deps(
    repo_root: &Path,
    toolchain_channel: &str,
) -> Result<String, String> {
    read_workspace_cargo_metadata_inner(repo_root, toolchain_channel, false, true)
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_workspace_cargo_metadata_inner(
    repo_root: &Path,
    toolchain_channel: &str,
    all_features: bool,
    no_deps: bool,
) -> Result<String, String> {
    let parent_cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    let cargo = resolve_cargo_executable(std::env::var_os("CARGO").as_deref(), &parent_cwd);
    let abs_root = if repo_root.is_absolute() {
        repo_root.to_path_buf()
    } else {
        parent_cwd.join(repo_root)
    };
    let manifest_path = abs_root.join("Cargo.toml");
    let config_path = abs_root.join(".cargo").join("config.toml");
    let cargo_home_raw = std::env::var_os("CARGO_HOME");
    #[cfg(windows)]
    let home_raw = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let home_raw = std::env::var_os("HOME");
    let abs_cargo_home = resolve_ambient_cargo_home_abs(
        cargo_home_raw.as_deref(),
        home_raw.as_deref(),
        &parent_cwd,
    )?;
    let neutral_cwd = TempDirGuard(create_exclusive_temp_dir_with_override(
        "munio-xtask-cargo-meta",
        None,
    )?);
    validate_neutral_cwd_ancestors(neutral_cwd.path())?;
    validate_ambient_cargo_home_dir(&abs_cargo_home)?;
    let raw_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    validate_ambient_cargo_env_os(raw_env.iter().map(|(k, v)| (k.as_os_str(), v.as_os_str())))?;
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(neutral_cwd.path())
        .env("CARGO_HOME", &abs_cargo_home)
        .env("RUSTUP_TOOLCHAIN", toolchain_channel)
        .arg("metadata")
        .arg("--format-version")
        .arg("1")
        .arg("--manifest-path")
        .arg(&manifest_path)
        .arg("--config")
        .arg(&config_path);
    if no_deps {
        cmd.arg("--no-deps");
    } else if all_features {
        cmd.arg("--all-features");
    }
    cmd.arg("--offline").arg("--locked");
    let output = cmd
        .output()
        .map_err(|e| format!("failed to spawn `{}`: {e}", cargo.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "command `{} metadata` failed with {}: {}",
            cargo.display(),
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|e| format!("non-utf8 stdout from `{} metadata`: {e}", cargo.display()))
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
pub(crate) fn probe_process_state(pid: u32) -> Result<ProcessState, String> {
    let path = format!("/proc/{pid}/stat");
    match fs::read_to_string(&path) {
        Ok(contents) => parse_linux_proc_stat_state(&contents),
        Err(err) if is_linux_proc_pid_absent_error(err.kind(), err.raw_os_error()) => {
            Ok(ProcessState::Terminated)
        }
        Err(err) => Err(format!("failed to read `{path}`: {err}")),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn probe_process_state(pid: u32) -> Result<ProcessState, String> {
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

#[cfg(target_os = "linux")]
pub(crate) fn probe_process_group_state(leader_pid: u32) -> Result<ProcessGroupState, String> {
    if probe_process_state(leader_pid)? == ProcessState::Alive {
        return Ok(ProcessGroupState::LeaderAlive);
    }
    let entries = fs::read_dir("/proc").map_err(|err| format!("failed to read `/proc`: {err}"))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to read `/proc` entry: {err}"))?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == leader_pid {
            continue;
        }
        let path = format!("/proc/{pid}/stat");
        let contents = match fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(err) if is_linux_proc_pid_absent_error(err.kind(), err.raw_os_error()) => continue,
            Err(_) => return Ok(ProcessGroupState::ExitedWithLiveMembers),
        };
        match parse_linux_proc_stat_pgid_and_state(&contents) {
            Ok((pgrp, ProcessState::Alive)) if pgrp == leader_pid => {
                return Ok(ProcessGroupState::ExitedWithLiveMembers);
            }
            Ok(_) => {}
            Err(_) => return Ok(ProcessGroupState::ExitedWithLiveMembers),
        }
    }
    Ok(ProcessGroupState::ExitedNoLiveMembers)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn probe_process_group_state(leader_pid: u32) -> Result<ProcessGroupState, String> {
    let output = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["-ax", "-o", "pid=,pgid=,state="])
        .output()
        .map_err(|e| format!("failed to spawn `/bin/ps -ax -o pid=,pgid=,state=`: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_unix_ps_group_state(leader_pid, output.status.success(), &stdout, &stderr)
        .map_err(|err| format!("`/bin/ps -ax -o pid=,pgid=,state=` {err}"))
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
    match classify_pgid_kill_error(cfg!(target_os = "linux"), stderr) {
        PgidKillErrorAction::BenignAbsent => Ok(true),
        PgidKillErrorAction::CheckLiveMembers => {
            #[cfg(not(target_os = "linux"))]
            {
                Ok(!process_group_has_live_members(pgid)?)
            }
            #[cfg(target_os = "linux")]
            {
                let _ = pgid;
                Ok(false)
            }
        }
        PgidKillErrorAction::Fatal => Ok(false),
    }
}

#[cfg(unix)]
pub(crate) fn terminate_process_group(pgid: u32) -> Result<(), String> {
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

/// Immediately terminate any remaining members of Unix process group `pgid` with `SIGKILL`
/// without a `SIGTERM` grace sleep.
///
/// Use once the direct child process has already exited (zombie state), where its authentic exit
/// status is locked in and any stray descendants holding pipes open should be cleaned up promptly
/// before reaping.
#[cfg(unix)]
pub(crate) fn kill_process_group_immediate(pgid: u32) -> Result<(), String> {
    let target = format!("-{pgid}");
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

/// Build a `/bin/sh` supervisor command that executes `program` in a dedicated process group
/// (`setpgid(0, 0)`), optionally applies a Linux virtual-memory cap (`ulimit -v`), and records the
/// workload's exit code to the absolute `status_file` path.
///
/// # Child stdin contract
///
/// The workload's stdin is unconditionally redirected from `/dev/null` (`< /dev/null`), so bounded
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
    let sh_args = build_supervisor_shell_args(
        cfg!(target_os = "linux"),
        program,
        args,
        memory_limit_bytes,
        status_file,
    )?;
    let mut cmd = Command::new("/bin/sh");
    cmd.args(sh_args);
    cmd.stdin(Stdio::piped());
    cmd.current_dir(repo_root);
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    Ok(cmd)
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

fn create_exclusive_temp_dir_with_override(
    prefix: &str,
    override_dir: Option<OsString>,
) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = resolve_temp_base_dir(override_dir, std::env::var_os("RUNNER_TEMP"))?;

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

fn rustc_bin() -> String {
    std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned())
}

#[cfg(unix)]
fn inode_pair(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn inode_pair(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn file_nlink(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.nlink())
}

#[cfg(not(unix))]
fn file_nlink(_meta: &fs::Metadata) -> Option<u64> {
    None
}

/// Read a coverage-gated source file strictly confined to `repo_root`: performs filesystem
/// traversal and bounded reads while delegating all confinement decisions to `crate::evidence`.
pub(crate) fn read_confined_coverage_source(
    repo_root: &Path,
    rel_path: &str,
    section: &str,
) -> Result<String, String> {
    read_confined_coverage_source_with_limit(
        repo_root,
        rel_path,
        section,
        MAX_COVERAGE_SOURCE_BYTES,
    )
}

fn read_confined_coverage_source_with_limit(
    repo_root: &Path,
    rel_path: &str,
    section: &str,
    max_bytes: u64,
) -> Result<String, String> {
    let steps = plan_confined_traversal(rel_path, section)?;
    let canonical_root = fs::canonicalize(repo_root).map_err(|e| {
        format!(
            "failed to canonicalize repository root `{}`: {e}",
            repo_root.display()
        )
    })?;
    let mut cursor = canonical_root.clone();
    let mut expected_inode: Option<(u64, u64)> = None;
    for step in &steps {
        cursor.push(&step.segment);
        let meta = fs::symlink_metadata(&cursor).map_err(|_| {
            format!(
                "blocked: coverage target `{rel_path}` declared in ci/gates.toml does not exist"
            )
        })?;
        let file_type = meta.file_type();
        validate_confined_path_entry(
            rel_path,
            &cursor.display().to_string(),
            confined_entry_kind_from_flags(
                file_type.is_symlink(),
                file_type.is_dir(),
                file_type.is_file(),
            ),
            step.is_final,
        )?;
        expected_inode =
            select_confined_final_inode(expected_inode, step.is_final, inode_pair(&meta));
    }
    let canonical_target = fs::canonicalize(&cursor)
        .map_err(|e| format!("failed to canonicalize coverage target `{rel_path}`: {e}"))?;
    validate_confined_open_target(&canonical_root, &canonical_target, rel_path)?;
    let file = fs::File::open(&canonical_target)
        .map_err(|e| format!("failed to open coverage target `{rel_path}`: {e}"))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed to stat opened coverage target `{rel_path}`: {e}"))?;
    let actual_inode = inode_pair(&opened_meta);
    validate_confined_opened_file(
        rel_path,
        opened_meta.is_file(),
        expected_inode,
        actual_inode,
    )?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read coverage target `{rel_path}`: {e}"))?;
    validate_confined_read_bytes(rel_path, bytes, max_bytes)
}

fn collect_coverage_sources_for_os(
    repo_root: &Path,
    rules: &[crate::evidence::CoverageRule],
    host_os: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut source_files = BTreeMap::new();
    for rule in rules {
        if !rule.applies_to_os(host_os) {
            continue;
        }
        let source = read_confined_coverage_source(repo_root, &rule.path, &rule.section)?;
        source_files.insert(rule.path.clone(), source);
    }
    Ok(source_files)
}

/// Run `cargo llvm-cov` and verify per-file production-only coverage floors declared in
/// `ci/gates.toml`.
pub(crate) fn run_verify_coverage(repo_root: &Path) -> Result<(), String> {
    let rustc = rustc_bin();
    let rustc_vv = run_step_capture_stdout(repo_root, &rustc, &["-vV"])?;
    validate_supported_llvm_version(&rustc_vv)?;
    let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
        .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
    let rules = parse_coverage_rules(&gates_toml)?;
    let source_files = collect_coverage_sources_for_os(repo_root, &rules, std::env::consts::OS)?;
    let cargo = cargo_bin();
    let cov_json = run_step_capture_stdout(
        repo_root,
        &cargo,
        &["llvm-cov", "--workspace", "--locked", "--json"],
    )?;
    verify_llvm_cov_json(&gates_toml, &cov_json, &source_files)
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

fn load_workspace_package_roots(repo_root: &Path) -> Result<Vec<String>, String> {
    let cargo_toml = fs::read_to_string(repo_root.join("Cargo.toml"))
        .map_err(|e| format!("failed to read Cargo.toml: {e}"))?;
    let package_roots = parse_workspace_package_roots(&cargo_toml)?;
    for pkg_root in &package_roots {
        if !repo_root.join(pkg_root).join("Cargo.toml").is_file() {
            return Err(format!(
                "blocked: workspace member `{pkg_root}` declared in Cargo.toml has no Cargo.toml manifest"
            ));
        }
    }
    Ok(package_roots)
}

/// Maximum bounded size for reading `cargo-mutants` `outcomes.json` (64 MiB covers full-workspace
/// shard outcome manifests without permitting unbounded heap growth on malformed runner files).
const MAX_MUTANTS_OUTCOMES_BYTES: u64 = 67_108_864;

fn format_unavailable_timings_line(pass_label: &str, shard: Option<&str>, reason: &str) -> String {
    let shard_label = shard.unwrap_or("all");
    format!(
        "mutation-shard-timings: pass={pass_label} shard={shard_label} status=unavailable reason={reason}"
    )
}

fn render_mutation_shard_timings_output(
    out_root: &Path,
    pass_label: &str,
    shard: Option<&str>,
) -> String {
    let Ok(dir) = resolve_mutants_out_dir(out_root) else {
        return format_unavailable_timings_line(pass_label, shard, "output-dir-unresolved");
    };
    let outcomes_path = dir.join("outcomes.json");
    let text = match read_bounded_utf8_file(&outcomes_path, MAX_MUTANTS_OUTCOMES_BYTES) {
        Ok(text) => text,
        Err(_) => {
            let reason = if outcomes_path.exists() {
                "outcomes-read-failed"
            } else {
                "outcomes-missing"
            };
            return format_unavailable_timings_line(pass_label, shard, reason);
        }
    };
    match parse_cargo_mutants_outcomes_timings(&text) {
        Ok(timings) => format_mutation_shard_timings_line(pass_label, shard, &timings),
        Err(err) => {
            let shard_label = shard.unwrap_or("all");
            format!(
                "mutation-shard-timings: pass={pass_label} shard={shard_label} status=unavailable reason=parse-error detail={err}"
            )
        }
    }
}

fn emit_mutation_shard_timings_to(
    writer: &mut impl Write,
    out_root: &Path,
    pass_label: &str,
    shard: Option<&str>,
) -> std::io::Result<()> {
    let line = render_mutation_shard_timings_output(out_root, pass_label, shard);
    writeln!(writer, "{line}")
}

fn emit_mutation_shard_timings(out_root: &Path, pass_label: &str, shard: Option<&str>) {
    let mut stderr = std::io::stderr();
    // Best-effort diagnostic logging: stderr write errors must never alter the mutation gate outcome.
    drop(emit_mutation_shard_timings_to(
        &mut stderr,
        out_root,
        pass_label,
        shard,
    ));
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
    emit_mutation_shard_timings(&mutants_out, "default", shard);
    let _ = fs::remove_dir_all(&mutants_out);
    mutants_res?;

    for (group, matched_targets) in feature_gated_mutation_runs(shard, mutation_targets) {
        let fg_out = create_exclusive_temp_dir("munio-xtask-mutants-fg")?;
        let fg_out_str = fg_out
            .to_str()
            .ok_or_else(|| "non-utf8 mutants output directory".to_owned())?;
        let fg_args = build_feature_gated_cargo_mutants_args(fg_out_str, group, &matched_targets);
        let fg_refs: Vec<&str> = fg_args.iter().map(String::as_str).collect();
        let fg_res = run_step(repo_root, &cargo, &fg_refs);
        let group_label = format!(
            "{} --features {} (re={})",
            group.package, group.features, group.include_re
        );
        emit_mutation_shard_timings(&fg_out, &group_label, shard);
        let verify_res = fg_res.and_then(|()| {
            let summary = read_feature_gated_mutant_summary(&fg_out)?;
            verify_feature_gated_mutant_summary(&group_label, summary)
        });
        if let Err(err) = &verify_res {
            eprintln!(
                "feature-gated mutation verification failed (diagnostics retained at {}): {err}",
                fg_out.display()
            );
            return verify_res;
        }
        let _ = fs::remove_dir_all(&fg_out);
    }
    Ok(())
}

fn read_outcome_line_count(path: &Path) -> Result<usize, String> {
    if !path.exists() {
        return Ok(0);
    }
    let text = fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(count_nonempty_outcome_lines(&text))
}

fn resolve_mutants_out_dir(out_root: &Path) -> Result<PathBuf, String> {
    let nested = out_root.join("mutants.out");
    if nested.is_dir() {
        return Ok(nested);
    }
    if out_root.join("caught.txt").exists()
        || out_root.join("missed.txt").exists()
        || out_root.join("timeout.txt").exists()
        || out_root.join("unviable.txt").exists()
        || out_root.join("outcomes.json").exists()
    {
        return Ok(out_root.to_path_buf());
    }
    Err(format!(
        "cargo mutants output directory {} missing outcome summary files",
        out_root.display()
    ))
}

fn read_feature_gated_mutant_summary(out_root: &Path) -> Result<MutantOutcomeSummary, String> {
    let dir = resolve_mutants_out_dir(out_root)?;
    Ok(MutantOutcomeSummary {
        caught: read_outcome_line_count(&dir.join("caught.txt"))?,
        missed: read_outcome_line_count(&dir.join("missed.txt"))?,
        timeout: read_outcome_line_count(&dir.join("timeout.txt"))?,
        unviable: read_outcome_line_count(&dir.join("unviable.txt"))?,
    })
}

fn load_workspace_metadata_no_deps(repo_root: &Path) -> Result<String, String> {
    let toolchain_channel = crate::policy::validate_rust_toolchain_configs(repo_root)?;
    read_workspace_cargo_metadata_no_deps(repo_root, &toolchain_channel)
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn inspect_existing_diagnostics_destination(target: &Path) -> Result<(), String> {
    match fs::symlink_metadata(target) {
        Ok(meta) => validate_diagnostics_target_metadata(
            meta.file_type().is_symlink(),
            meta.file_type().is_file(),
            file_nlink(&meta),
        ),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect diagnostics destination `{}`: {err}",
            target.display()
        )),
    }
}

type RetainedParentDir = (Option<fs::File>, Option<(u64, u64)>);

#[cfg(unix)]
fn retain_validated_parent_dir(canonical_parent: &Path) -> Result<RetainedParentDir, String> {
    let handle = fs::File::open(canonical_parent).map_err(|e| {
        format!(
            "failed to open diagnostics parent `{}`: {e}",
            canonical_parent.display()
        )
    })?;
    let meta = handle.metadata().map_err(|e| {
        format!(
            "failed to stat diagnostics parent `{}`: {e}",
            canonical_parent.display()
        )
    })?;
    if !meta.is_dir() {
        return Err("invalid-diagnostics-file-path".to_owned());
    }
    let expected = inode_pair(&meta);
    let path_meta = fs::symlink_metadata(canonical_parent).map_err(|e| {
        format!(
            "failed to inspect diagnostics parent `{}`: {e}",
            canonical_parent.display()
        )
    })?;
    validate_diagnostics_parent_identity(expected, inode_pair(&path_meta))?;
    Ok((Some(handle), expected))
}

#[cfg(not(unix))]
fn retain_validated_parent_dir(_canonical_parent: &Path) -> Result<RetainedParentDir, String> {
    Ok((None, None))
}

fn reverify_diagnostics_parent(
    canonical_root: &Path,
    canonical_parent: &Path,
    file_name: &str,
    expected_parent_id: Option<(u64, u64)>,
) -> Result<(), String> {
    let current_canonical = fs::canonicalize(canonical_parent).map_err(|e| {
        format!(
            "failed to canonicalize diagnostics parent `{}`: {e}",
            canonical_parent.display()
        )
    })?;
    validate_diagnostics_output_path(canonical_root, &current_canonical, file_name)?;
    if current_canonical != canonical_parent {
        return Err("diagnostics-parent-dir-changed".to_owned());
    }
    let path_meta = fs::symlink_metadata(canonical_parent).map_err(|e| {
        format!(
            "failed to inspect diagnostics parent `{}`: {e}",
            canonical_parent.display()
        )
    })?;
    validate_diagnostics_parent_identity(expected_parent_id, inode_pair(&path_meta))
}

fn create_exclusive_diagnostics_temp_file(
    canonical_parent: &Path,
    file_name: &str,
) -> Result<(PathBuf, fs::File), String> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for attempt in 0u32..64 {
        let tmp_name = format!(".{file_name}.munio-diag-tmp-{pid}-{nanos}-{attempt}");
        let tmp_path = canonical_parent.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(crate::supervisor::UNIX_SAFE_OPEN_FLAGS);
        }
        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temporary diagnostics file `{}`: {err}",
                    tmp_path.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temporary diagnostics file in `{}`",
        canonical_parent.display()
    ))
}

/// Write auxiliary mutation-plan diagnostics JSON strictly outside the repository checkout.
///
/// Trust assumption: `raw_path` targets a caller-controlled local scratch directory (such as
/// `RUNNER_TEMP`). Retaining the parent directory handle and re-verifying `(dev, ino)` before
/// `fs::rename` detects parent replacement between staging and rename on Unix, but path-based
/// temporary-file creation and `fs::rename` are not atomic against a concurrent local writer
/// with permission to alter the parent directory ancestry (descriptor-relative `openat`/`renameat`
/// is intentionally omitted so `xtask` avoids adding OS-FFI crate dependencies).
fn write_mutation_plan_diagnostics(
    repo_root: &Path,
    raw_path: &str,
    diagnostics: &MutationPlanDiagnostics,
) -> Result<(), String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    let requested = resolve_input_path(&cwd, raw_path);
    let file_name = requested
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| "invalid-diagnostics-file-path".to_owned())?;
    let parent = requested
        .parent()
        .ok_or_else(|| "invalid-diagnostics-file-path".to_owned())?;
    let canonical_root = fs::canonicalize(repo_root).map_err(|e| {
        format!(
            "failed to canonicalize repository root `{}`: {e}",
            repo_root.display()
        )
    })?;
    let canonical_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "failed to canonicalize diagnostics parent `{}`: {e}",
            parent.display()
        )
    })?;
    validate_diagnostics_output_path(&canonical_root, &canonical_parent, file_name)?;
    let (_parent_handle, expected_parent_id) = retain_validated_parent_dir(&canonical_parent)?;
    let target = canonical_parent.join(file_name);
    inspect_existing_diagnostics_destination(&target)?;

    let (tmp_path, mut tmp_file) =
        create_exclusive_diagnostics_temp_file(&canonical_parent, file_name)?;
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let opened_meta = tmp_file.metadata().map_err(|e| {
        format!(
            "failed to stat temporary diagnostics file `{}`: {e}",
            tmp_path.display()
        )
    })?;
    validate_diagnostics_target_metadata(false, opened_meta.is_file(), file_nlink(&opened_meta))?;

    let body = format!("{}\n", render_mutation_plan_diagnostics_json(diagnostics));
    tmp_file.write_all(body.as_bytes()).map_err(|e| {
        format!(
            "failed to write temporary diagnostics file `{}`: {e}",
            tmp_path.display()
        )
    })?;
    tmp_file.sync_all().map_err(|e| {
        format!(
            "failed to sync temporary diagnostics file `{}`: {e}",
            tmp_path.display()
        )
    })?;
    drop(tmp_file);

    reverify_diagnostics_parent(
        &canonical_root,
        &canonical_parent,
        file_name,
        expected_parent_id,
    )?;
    inspect_existing_diagnostics_destination(&target)?;
    fs::rename(&tmp_path, &target).map_err(|e| {
        format!(
            "failed to replace diagnostics file `{}`: {e}",
            target.display()
        )
    })?;
    tmp_guard.disarm();
    Ok(())
}

/// Compute and print the deterministic digest-bound mutation execution plan JSON to stdout,
/// optionally writing out-of-checkout diagnostics JSON to `diagnostics_file`.
pub(crate) fn run_plan_mutants(
    repo_root: &Path,
    diff_base: Option<&str>,
    pr_shards: u32,
    full_shards: u32,
    diagnostics_file: Option<&str>,
) -> Result<(), String> {
    let mutation_paths = load_declared_mutation_targets(repo_root)?;
    let package_roots = load_workspace_package_roots(repo_root)?;
    let metadata_json = load_workspace_metadata_no_deps(repo_root);
    let git = SystemGitRunner { repo_root };
    let (plan, diagnostics) = plan_mutations_with_diagnostics(
        &git,
        diff_base,
        &mutation_paths,
        &package_roots,
        metadata_json.as_deref().map_err(String::as_str),
        pr_shards,
        full_shards,
    )?;
    if let Some(diag_path) = diagnostics_file {
        write_mutation_plan_diagnostics(repo_root, diag_path, &diagnostics)?;
    }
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
    let package_roots = load_workspace_package_roots(repo_root)?;
    let metadata_json = load_workspace_metadata_no_deps(repo_root);
    let plan_path = resolve_input_path(repo_root, plan_file);
    let plan_json = fs::read_to_string(&plan_path).map_err(|e| {
        format!(
            "failed to read mutation plan `{}`: {e}",
            plan_path.display()
        )
    })?;
    let git = SystemGitRunner { repo_root };
    let plan = parse_and_verify_worker_plan(
        &git,
        &plan_json,
        expected_digest,
        shard,
        &mutation_paths,
        &package_roots,
        metadata_json.as_deref().map_err(String::as_str),
    )?;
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

const MAX_KANI_LOG_BYTES: u64 = 64 * 1024 * 1024;

fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "log file `{}` exceeds maximum bounded size of {max_bytes} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("log file `{}` is not valid utf-8: {e}", path.display()))
}

/// Execute bounded Kani harnesses declared in `ci/gates.toml` (all or a single shard) under
/// timeout and memory bounds.
pub(crate) fn run_verify_kani(repo_root: &Path, shard: Option<(u32, u32)>) -> Result<(), String> {
    let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
        .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
    let kani_cfg = parse_kani_gate_config(&gates_toml)?;
    let selected = select_kani_shard_harnesses(&kani_cfg.harnesses, shard)?;
    let cargo = cargo_bin();

    let kani_timeout_secs = read_tightening_override(
        "MUNIO_XTASK_KANI_TIMEOUT_SECS",
        kani_cfg.harness_timeout_seconds,
    )?;
    let kani_memory_limit_bytes = read_tightening_override(
        "MUNIO_XTASK_KANI_MEMORY_LIMIT_BYTES",
        kani_cfg.harness_memory_limit_bytes,
    )?;

    let log_dir =
        create_exclusive_temp_dir("munio-xtask-kani-logs").map_err(|e| format!("blocked: {e}"))?;
    let verify_result = (|| -> Result<(), String> {
        for (idx, target) in selected.iter().enumerate() {
            let log_path = log_dir.join(format!("harness-{idx}.log"));
            let log_path_str = log_path
                .to_str()
                .ok_or_else(|| "non-utf8 kani log path".to_owned())?;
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
                    "--output-format",
                    "regular",
                    "--log-file",
                    log_path_str,
                ],
                kani_timeout_secs,
                Some(kani_memory_limit_bytes),
            )?;
            let log_text = read_bounded_utf8_file(&log_path, MAX_KANI_LOG_BYTES).map_err(|e| {
                format!(
                    "failed to read kani log `{}` for `{}`: {e}",
                    log_path.display(),
                    target.harness
                )
            })?;
            verify_kani_log_output(&target.harness, &log_text)?;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&log_dir);
    verify_result
}

/// Run isolated `munio-contracts` doctests without workspace feature unification and verify
/// that all feature-gated `compile_fail` boundary doctests executed and passed.
pub(crate) fn run_verify_contracts_doctests(repo_root: &Path) -> Result<(), String> {
    let parent_cwd =
        std::env::current_dir().map_err(|e| format!("failed to resolve current directory: {e}"))?;
    let abs_root = if repo_root.is_absolute() {
        repo_root.to_path_buf()
    } else {
        parent_cwd.join(repo_root)
    };
    let manifest_path = abs_root.join("Cargo.toml");
    let manifest_str = manifest_path
        .to_str()
        .ok_or_else(|| "non-utf8 workspace manifest path".to_owned())?;
    let cargo = cargo_bin();
    let output = Command::new(&cargo)
        .current_dir(&abs_root)
        .args([
            "test",
            "--manifest-path",
            manifest_str,
            "--package",
            "munio-contracts",
            "--doc",
            "--locked",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            format!("failed to run `{cargo} test --package munio-contracts --doc --locked`: {e}")
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "isolated munio-contracts doctests failed ({}):\n{stdout}\n{stderr}",
            output.status
        ));
    }
    verify_contracts_isolated_doctest_output(&stdout)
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
            run_verify_contracts_doctests(repo_root)?;
            run_step(
                repo_root,
                &cargo,
                &["deny", "--locked", "--offline", "--all-features", "check"],
            )?;
            run_step(repo_root, &cargo, &["vet", "--locked"])?;

            run_verify_coverage(repo_root)?;
            run_verify_mutants(repo_root)?;
            run_verify_kani(repo_root, None)?;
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

        let status_file =
            resolve_temp_base_dir(test_temp_dir_override(), None)?.join("exit-status");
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

    #[cfg(unix)]
    #[test]
    fn kill_process_group_immediate_terminates_live_group_and_avoids_zombie_grace_sleep()
    -> Result<(), String> {
        use std::os::unix::process::CommandExt as _;

        // 1. Live process group ignoring SIGTERM is still killed immediately via SIGKILL.
        let mut live_cmd = Command::new("/bin/sh");
        live_cmd.args(["-c", "trap '' TERM; sleep 30"]);
        live_cmd.process_group(0);
        let mut live = live_cmd
            .spawn()
            .map_err(|e| format!("spawn live process group: {e}"))?;
        let live_pgid = live.id();
        kill_process_group_immediate(live_pgid)?;
        let term_res = wait_for_process_terminated(live_pgid, Duration::from_secs(2));
        let _ = live.wait();
        term_res?;

        // 2. Repeated immediate cleanup on an unreaped zombie leader succeeds cleanly without
        //    blocking (generous outer hang ceiling for loaded CI runners).
        let mut zombie_cmd = Command::new("/bin/sh");
        zombie_cmd.args(["-c", "exit 0"]);
        zombie_cmd.process_group(0);
        let mut zombie = zombie_cmd
            .spawn()
            .map_err(|e| format!("spawn zombie leader: {e}"))?;
        let zombie_pgid = zombie.id();
        let zombie_ready = wait_for_process_terminated(zombie_pgid, Duration::from_secs(2));
        if let Err(err) = zombie_ready {
            let _ = zombie.kill();
            let _ = zombie.wait();
            return Err(err);
        }
        let start = Instant::now();
        for _ in 0..4 {
            kill_process_group_immediate(zombie_pgid)?;
        }
        let elapsed = start.elapsed();
        let _ = zombie.wait();
        assert!(
            elapsed < Duration::from_secs(5),
            "4 immediate zombie-leader cleanups exceeded hang ceiling ({elapsed:?})"
        );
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

    #[test]
    fn read_bounded_utf8_file_enforces_exact_size_limit_and_utf8() -> Result<(), String> {
        let dir = create_exclusive_temp_dir_with_override(
            "munio-xtask-bounded-log-test",
            test_temp_dir_override(),
        )?;
        let _guard = TempDirCleanup(dir.clone());

        let exact = dir.join("exact.log");
        fs::write(&exact, b"abcd").map_err(|e| format!("write exact: {e}"))?;
        assert_eq!(read_bounded_utf8_file(&exact, 4)?, "abcd");

        let oversized = dir.join("oversized.log");
        fs::write(&oversized, b"abcde").map_err(|e| format!("write oversized: {e}"))?;
        let oversized_err = read_bounded_utf8_file(&oversized, 4)
            .err()
            .ok_or_else(|| "oversized file must fail closed".to_owned())?;
        assert!(oversized_err.contains("exceeds maximum bounded size of 4 bytes"));

        let bad_utf8 = dir.join("bad-utf8.log");
        fs::write(&bad_utf8, [0xFFu8, 0xFE]).map_err(|e| format!("write bad utf8: {e}"))?;
        let utf8_err = read_bounded_utf8_file(&bad_utf8, 4)
            .err()
            .ok_or_else(|| "invalid utf-8 file must fail closed".to_owned())?;
        assert!(utf8_err.contains("not valid utf-8"));

        let missing_err = read_bounded_utf8_file(&dir.join("missing.log"), 4)
            .err()
            .ok_or_else(|| "missing file must fail closed".to_owned())?;
        assert!(missing_err.contains("failed to open"));

        Ok(())
    }

    #[test]
    fn read_confined_coverage_source_enforces_root_confinement_symlinks_and_limits()
    -> Result<(), String> {
        let workspace = create_exclusive_temp_dir_with_override(
            "munio-xtask-confined-src",
            test_temp_dir_override(),
        )?;
        let _guard = TempDirCleanup(workspace.clone());
        let root = workspace.join("repo");
        let outside = workspace.join("outside.rs");
        fs::create_dir_all(root.join("crates/demo/src"))
            .map_err(|e| format!("mkdir demo src: {e}"))?;
        fs::write(&outside, "fn secret() {}\n").map_err(|e| format!("write outside: {e}"))?;

        let valid = root.join("crates/demo/src/lib.rs");
        fs::write(&valid, "fn ok() {}\n").map_err(|e| format!("write valid: {e}"))?;
        assert_eq!(
            read_confined_coverage_source(&root, "crates/demo/src/lib.rs", "coverage.demo")?,
            "fn ok() {}\n"
        );

        // Path validation rejects traversal and absolute paths before touching disk.
        let trav_err = read_confined_coverage_source(&root, "../outside.rs", "coverage.demo")
            .err()
            .ok_or_else(|| "traversal must fail closed".to_owned())?;
        assert!(trav_err.contains("unsafe path traversal"));
        let abs_err = read_confined_coverage_source(&root, "/etc/passwd", "coverage.demo")
            .err()
            .ok_or_else(|| "absolute path must fail closed".to_owned())?;
        assert!(abs_err.contains("non-relative"));

        // Missing file, directory target, and non-directory intermediate component fail closed.
        let missing_err =
            read_confined_coverage_source(&root, "crates/demo/src/missing.rs", "coverage.demo")
                .err()
                .ok_or_else(|| "missing target must fail closed".to_owned())?;
        assert!(missing_err.contains("does not exist"));

        let dir_err = read_confined_coverage_source(&root, "crates/demo/src", "coverage.demo")
            .err()
            .ok_or_else(|| "directory target must fail closed".to_owned())?;
        assert!(dir_err.contains("not a regular file"));

        let non_dir_parent_err = read_confined_coverage_source(
            &root,
            "crates/demo/src/lib.rs/child.rs",
            "coverage.demo",
        )
        .err()
        .ok_or_else(|| "non-directory parent must fail closed".to_owned())?;
        assert!(
            non_dir_parent_err.contains("non-directory parent")
                || non_dir_parent_err.contains("does not exist")
        );

        // Exact size boundary and UTF-8 enforcement.
        let exact = root.join("crates/demo/src/exact.rs");
        fs::write(&exact, b"abcd").map_err(|e| format!("write exact: {e}"))?;
        assert_eq!(
            read_confined_coverage_source_with_limit(
                &root,
                "crates/demo/src/exact.rs",
                "coverage.demo",
                4
            )?,
            "abcd"
        );
        let over_err = read_confined_coverage_source_with_limit(
            &root,
            "crates/demo/src/exact.rs",
            "coverage.demo",
            3,
        )
        .err()
        .ok_or_else(|| "oversized source must fail closed".to_owned())?;
        assert!(over_err.contains("exceeds 3 byte limit"));

        let bad_utf8 = root.join("crates/demo/src/bad_utf8.rs");
        fs::write(&bad_utf8, [0xFFu8, 0xFE]).map_err(|e| format!("write bad utf8: {e}"))?;
        let utf8_err =
            read_confined_coverage_source(&root, "crates/demo/src/bad_utf8.rs", "coverage.demo")
                .err()
                .ok_or_else(|| "invalid utf8 must fail closed".to_owned())?;
        assert!(utf8_err.contains("not valid UTF-8"));

        // Direct confinement helper checks (delegated to `crate::evidence`).
        let canonical_root =
            fs::canonicalize(&root).map_err(|e| format!("canonicalize root: {e}"))?;
        let canonical_outside =
            fs::canonicalize(&outside).map_err(|e| format!("canonicalize outside: {e}"))?;
        validate_confined_open_target(
            &canonical_root,
            &canonical_root.join("crates/demo/src/lib.rs"),
            "crates/demo/src/lib.rs",
        )?;
        let outside_err =
            validate_confined_open_target(&canonical_root, &canonical_outside, "escape.rs")
                .err()
                .ok_or_else(|| "outside canonical target must fail closed".to_owned())?;
        assert!(outside_err.contains("resolves outside repository root"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            validate_confined_opened_file(
                "crates/demo/src/lib.rs",
                true,
                Some((1, 2)),
                Some((1, 2)),
            )?;
            let inode_err = validate_confined_opened_file(
                "crates/demo/src/lib.rs",
                true,
                Some((1, 2)),
                Some((1, 3)),
            )
            .err()
            .ok_or_else(|| "inode drift must fail closed".to_owned())?;
            assert!(inode_err.contains("changed concurrently during open"));

            let file_link = root.join("crates/demo/src/link.rs");
            symlink(&outside, &file_link).map_err(|e| format!("symlink file: {e}"))?;
            let link_err =
                read_confined_coverage_source(&root, "crates/demo/src/link.rs", "coverage.demo")
                    .err()
                    .ok_or_else(|| "file symlink must fail closed".to_owned())?;
            assert!(link_err.contains("traverses symlink"));

            let outside_dir = workspace.join("outside-dir");
            fs::create_dir_all(&outside_dir).map_err(|e| format!("mkdir outside dir: {e}"))?;
            fs::write(outside_dir.join("leaf.rs"), "fn escaped() {}\n")
                .map_err(|e| format!("write outside leaf: {e}"))?;
            let dir_link = root.join("crates/demo/linked-dir");
            symlink(&outside_dir, &dir_link).map_err(|e| format!("symlink dir: {e}"))?;
            let dir_link_err = read_confined_coverage_source(
                &root,
                "crates/demo/linked-dir/leaf.rs",
                "coverage.demo",
            )
            .err()
            .ok_or_else(|| "intermediate directory symlink must fail closed".to_owned())?;
            assert!(dir_link_err.contains("traverses symlink"));
        }

        Ok(())
    }

    #[test]
    fn temp_dir_guard_removes_directory_on_drop() -> Result<(), String> {
        let dir = create_exclusive_temp_dir_with_override(
            "munio-xtask-temp-guard-test",
            test_temp_dir_override(),
        )?;
        let guard = TempDirGuard(dir.clone());
        assert_eq!(guard.path(), dir.as_path());
        assert!(dir.exists());
        drop(guard);
        assert!(
            !dir.exists(),
            "TempDirGuard::drop must remove temporary directory {}",
            dir.display()
        );
        Ok(())
    }

    #[test]
    fn read_feature_gated_mutant_summary_supports_nested_and_flat_layouts() -> Result<(), String> {
        let dir = create_exclusive_temp_dir_with_override(
            "munio-xtask-fg-mutants-test",
            test_temp_dir_override(),
        )?;
        let _guard = TempDirGuard(dir.clone());

        let missing_err = read_feature_gated_mutant_summary(&dir)
            .err()
            .ok_or_else(|| "missing outcome files must fail closed".to_owned())?;
        assert!(missing_err.contains("missing outcome summary files"));

        let nested = dir.join("mutants.out");
        fs::create_dir_all(&nested).map_err(|e| format!("create mutants.out: {e}"))?;
        fs::write(nested.join("unviable.txt"), "m1\nm2\n")
            .map_err(|e| format!("write unviable: {e}"))?;
        fs::write(nested.join("caught.txt"), "m3\n").map_err(|e| format!("write caught: {e}"))?;
        assert_eq!(
            read_feature_gated_mutant_summary(&dir)?,
            MutantOutcomeSummary {
                caught: 1,
                missed: 0,
                timeout: 0,
                unviable: 2,
            }
        );

        let flat = create_exclusive_temp_dir_with_override(
            "munio-xtask-fg-mutants-flat-test",
            test_temp_dir_override(),
        )?;
        let _flat_guard = TempDirGuard(flat.clone());
        fs::write(flat.join("caught.txt"), "m_flat\n")
            .map_err(|e| format!("write flat caught: {e}"))?;
        assert_eq!(
            read_feature_gated_mutant_summary(&flat)?,
            MutantOutcomeSummary {
                caught: 1,
                missed: 0,
                timeout: 0,
                unviable: 0,
            }
        );
        Ok(())
    }

    #[test]
    fn collect_coverage_sources_for_os_skips_non_matching_target_os() -> Result<(), String> {
        let dir = create_exclusive_temp_dir_with_override(
            "munio-xtask-cov-os-filter-test",
            test_temp_dir_override(),
        )?;
        let _guard = TempDirGuard(dir.clone());
        let src_dir = dir.join("crates/demo/src");
        fs::create_dir_all(&src_dir).map_err(|e| format!("create src dir: {e}"))?;
        fs::write(src_dir.join("lib.rs"), "pub fn ok() -> u32 { 1 }\n")
            .map_err(|e| format!("write lib.rs: {e}"))?;

        let gates_toml = concat!(
            "[coverage.shared]\n",
            "paths = [\"crates/demo/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "[coverage.linux_only]\n",
            "target_os = \"linux\"\n",
            "paths = [\"crates/demo/src/linux_os.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
        );
        let rules = parse_coverage_rules(gates_toml)?;

        let macos_sources = collect_coverage_sources_for_os(&dir, &rules, "macos")?;
        assert_eq!(macos_sources.len(), 1);
        assert!(macos_sources.contains_key("crates/demo/src/lib.rs"));

        assert!(
            collect_coverage_sources_for_os(&dir, &rules, "linux").is_err(),
            "linux host must fail closed when linux-only coverage source is missing"
        );
        Ok(())
    }

    #[test]
    fn write_mutation_plan_diagnostics_enforces_out_of_checkout_and_rejects_symlinks()
    -> Result<(), String> {
        let workspace = create_exclusive_temp_dir_with_override(
            "munio-xtask-plan-diag-test",
            test_temp_dir_override(),
        )?;
        let _guard = TempDirGuard(workspace.clone());
        let repo_root = workspace.join("repo");
        let outside = workspace.join("outside");
        fs::create_dir_all(&repo_root).map_err(|e| format!("mkdir repo: {e}"))?;
        fs::create_dir_all(&outside).map_err(|e| format!("mkdir outside: {e}"))?;

        let diag = MutationPlanDiagnostics {
            schema_version: crate::mutants::MUTATION_PLAN_DIAGNOSTICS_SCHEMA_VERSION,
            mode: crate::mutants::MutationMode::Skip,
            reason: "inert-files-only".to_owned(),
            head_oid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            base_oid: Some("1111111111111111111111111111111111111111".to_owned()),
            plan_digest: "b".repeat(64),
            changed_paths_total: 1,
            inert_paths: vec!["README.md".to_owned()],
            scoped_rust_paths: Vec::new(),
            non_inert_non_scoped_paths: Vec::new(),
            affected_packages: Vec::new(),
            reverse_dependency_closure: Vec::new(),
            closure_target_count: 0,
            selected_target_count: 0,
            declared_target_count: 10,
            shard_count: 0,
            preparation_failure_class: None,
        };

        let out_file = outside.join("mutation-plan-diagnostics.json");
        let out_str = out_file
            .to_str()
            .ok_or_else(|| "non-utf8 test path".to_owned())?;
        write_mutation_plan_diagnostics(&repo_root, out_str, &diag)?;
        let written = fs::read_to_string(&out_file).map_err(|e| format!("read diag: {e}"))?;
        assert!(written.contains("\"reason\":\"inert-files-only\""));
        assert!(written.ends_with('\n'));
        // Overwriting an existing single-linked regular file replaces atomically.
        write_mutation_plan_diagnostics(&repo_root, out_str, &diag)?;
        let overwritten = fs::read_to_string(&out_file).map_err(|e| format!("read diag: {e}"))?;
        assert_eq!(overwritten, written);

        let inside_file = repo_root.join("diag.json");
        let inside_str = inside_file
            .to_str()
            .ok_or_else(|| "non-utf8 inside path".to_owned())?;
        let inside_err = write_mutation_plan_diagnostics(&repo_root, inside_str, &diag)
            .err()
            .ok_or_else(|| "in-checkout diagnostics file must fail closed".to_owned())?;
        assert_eq!(inside_err, "diagnostics-file-inside-checkout");

        // Directory destination must fail closed with diagnostics-file-not-regular.
        let dir_dest = outside.join("existing-dir");
        fs::create_dir_all(&dir_dest).map_err(|e| format!("mkdir dir_dest: {e}"))?;
        let dir_str = dir_dest
            .to_str()
            .ok_or_else(|| "non-utf8 dir path".to_owned())?;
        let dir_err = write_mutation_plan_diagnostics(&repo_root, dir_str, &diag)
            .err()
            .ok_or_else(|| "directory diagnostics target must fail closed".to_owned())?;
        assert_eq!(dir_err, "diagnostics-file-not-regular");
        assert!(dir_dest.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_target = outside.join("real.json");
            fs::write(&real_target, "sentinel-symlink\n")
                .map_err(|e| format!("write real: {e}"))?;
            let link_path = outside.join("link.json");
            symlink(&real_target, &link_path).map_err(|e| format!("symlink: {e}"))?;
            let link_str = link_path
                .to_str()
                .ok_or_else(|| "non-utf8 link path".to_owned())?;
            let link_err = write_mutation_plan_diagnostics(&repo_root, link_str, &diag)
                .err()
                .ok_or_else(|| "symlink diagnostics target must fail closed".to_owned())?;
            assert_eq!(link_err, "diagnostics-file-symlink-forbidden");
            assert_eq!(
                fs::read_to_string(&real_target).map_err(|e| format!("read real: {e}"))?,
                "sentinel-symlink\n"
            );

            // Hard-linked destination pointing into checkout must fail closed and preserve data.
            let checkout_file = repo_root.join("checkout-sentinel.txt");
            fs::write(&checkout_file, "checkout-intact\n")
                .map_err(|e| format!("write checkout sentinel: {e}"))?;
            let hardlink_dest = outside.join("hardlink.json");
            fs::hard_link(&checkout_file, &hardlink_dest).map_err(|e| format!("hard_link: {e}"))?;
            let hardlink_str = hardlink_dest
                .to_str()
                .ok_or_else(|| "non-utf8 hardlink path".to_owned())?;
            let hardlink_err = write_mutation_plan_diagnostics(&repo_root, hardlink_str, &diag)
                .err()
                .ok_or_else(|| "hard-linked diagnostics target must fail closed".to_owned())?;
            assert_eq!(hardlink_err, "diagnostics-file-hardlink-forbidden");
            assert_eq!(
                fs::read_to_string(&checkout_file)
                    .map_err(|e| format!("read checkout sentinel: {e}"))?,
                "checkout-intact\n"
            );

            // Character device (/dev/null) must fail closed with diagnostics-file-not-regular.
            let dev_null_err = write_mutation_plan_diagnostics(&repo_root, "/dev/null", &diag)
                .err()
                .ok_or_else(|| "character device diagnostics target must fail closed".to_owned())?;
            assert_eq!(dev_null_err, "diagnostics-file-not-regular");

            // FIFO destination must fail closed with diagnostics-file-not-regular without blocking.
            let fifo_path = outside.join("diag.fifo");
            let mkfifo_status = Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .map_err(|e| format!("spawn mkfifo: {e}"))?;
            assert!(mkfifo_status.success(), "mkfifo failed");
            let fifo_str = fifo_path
                .to_str()
                .ok_or_else(|| "non-utf8 fifo path".to_owned())?;
            let fifo_err = write_mutation_plan_diagnostics(&repo_root, fifo_str, &diag)
                .err()
                .ok_or_else(|| "fifo diagnostics target must fail closed".to_owned())?;
            assert_eq!(fifo_err, "diagnostics-file-not-regular");

            // Direct unit checks for parent directory custody and re-verification.
            let canon_root =
                fs::canonicalize(&repo_root).map_err(|e| format!("canon root: {e}"))?;
            let canon_outside =
                fs::canonicalize(&outside).map_err(|e| format!("canon outside: {e}"))?;
            let (parent_handle, parent_id) = retain_validated_parent_dir(&canon_outside)?;
            assert!(parent_handle.is_some());
            assert!(parent_id.is_some());
            let file_parent_err = retain_validated_parent_dir(&real_target)
                .err()
                .ok_or_else(|| "file as parent dir must fail closed".to_owned())?;
            assert_eq!(file_parent_err, "invalid-diagnostics-file-path");

            reverify_diagnostics_parent(&canon_root, &canon_outside, "diag.json", parent_id)?;
            let wrong_id = parent_id.map(|(dev, ino)| (dev, ino.wrapping_add(1)));
            assert_eq!(
                reverify_diagnostics_parent(&canon_root, &canon_outside, "diag.json", wrong_id),
                Err("diagnostics-parent-dir-changed".to_owned())
            );
            let parent_link = workspace.join("outside-link");
            symlink(&canon_outside, &parent_link).map_err(|e| format!("symlink parent: {e}"))?;
            assert_eq!(
                reverify_diagnostics_parent(&canon_root, &parent_link, "diag.json", parent_id),
                Err("diagnostics-parent-dir-changed".to_owned())
            );
            assert_eq!(
                reverify_diagnostics_parent(&canon_root, &canon_root, "diag.json", None),
                Err("diagnostics-file-inside-checkout".to_owned())
            );
        }

        // Direct unit check for TempFileGuard RAII cleanup (armed vs disarmed).
        let armed_path = outside.join("armed-tmp.json");
        fs::write(&armed_path, "tmp").map_err(|e| format!("write armed: {e}"))?;
        {
            let _armed = TempFileGuard::new(armed_path.clone());
        }
        assert!(!armed_path.exists());
        let disarmed_path = outside.join("disarmed-tmp.json");
        fs::write(&disarmed_path, "keep").map_err(|e| format!("write disarmed: {e}"))?;
        {
            let mut disarmed = TempFileGuard::new(disarmed_path.clone());
            disarmed.disarm();
        }
        assert!(disarmed_path.exists());

        let timings_dir = workspace.join("timings-out");
        fs::create_dir_all(&timings_dir).map_err(|e| format!("mkdir timings: {e}"))?;
        let unresolved_out =
            render_mutation_shard_timings_output(&timings_dir, "default", Some("1/4"));
        assert_eq!(
            unresolved_out,
            "mutation-shard-timings: pass=default shard=1/4 status=unavailable reason=output-dir-unresolved"
        );
        let mut unresolved_buf = Vec::new();
        emit_mutation_shard_timings_to(&mut unresolved_buf, &timings_dir, "default", Some("1/4"))
            .map_err(|e| format!("emit unresolved: {e}"))?;
        assert_eq!(
            String::from_utf8(unresolved_buf).map_err(|e| format!("utf8: {e}"))?,
            "mutation-shard-timings: pass=default shard=1/4 status=unavailable reason=output-dir-unresolved\n"
        );

        let unreadable_dir = workspace.join("timings-unreadable");
        fs::create_dir_all(unreadable_dir.join("mutants.out/outcomes.json"))
            .map_err(|e| format!("mkdir unreadable outcomes dir: {e}"))?;
        let unreadable_out = render_mutation_shard_timings_output(&unreadable_dir, "default", None);
        assert_eq!(
            unreadable_out,
            "mutation-shard-timings: pass=default shard=all status=unavailable reason=outcomes-read-failed"
        );

        let missing_outcomes_dir = workspace.join("timings-missing-outcomes");
        fs::create_dir_all(missing_outcomes_dir.join("mutants.out"))
            .map_err(|e| format!("mkdir missing outcomes dir: {e}"))?;
        fs::write(missing_outcomes_dir.join("mutants.out/caught.txt"), "")
            .map_err(|e| format!("write marker: {e}"))?;
        let missing_outcomes_out =
            render_mutation_shard_timings_output(&missing_outcomes_dir, "default", Some("3/4"));
        assert_eq!(
            missing_outcomes_out,
            "mutation-shard-timings: pass=default shard=3/4 status=unavailable reason=outcomes-missing"
        );

        fs::write(
            timings_dir.join("outcomes.json"),
            r#"{"outcomes":[{"scenario":"Baseline","summary":"Success","phase_results":[{"phase":"Build","duration":1.2},{"phase":"Test","duration":0.3}]}]}"#,
        )
        .map_err(|e| format!("write outcomes: {e}"))?;
        assert_eq!(resolve_mutants_out_dir(&timings_dir)?, timings_dir);
        let mut ok_buf = Vec::new();
        emit_mutation_shard_timings_to(&mut ok_buf, &timings_dir, "default", Some("1/4"))
            .map_err(|e| format!("emit ok: {e}"))?;
        let ok_line = String::from_utf8(ok_buf).map_err(|e| format!("utf8: {e}"))?;
        assert_eq!(
            ok_line,
            "mutation-shard-timings: pass=default shard=1/4 outcomes=1 caught=0 missed=0 timeout=0 unviable=0 baseline_build_ms=1200 baseline_test_ms=300 first_mutant_build_ms=none first_mutant_test_ms=none total_build_ms=1200 total_test_ms=300\n"
        );
        emit_mutation_shard_timings(&timings_dir, "default", Some("1/4"));

        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "simulated stderr failure",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(
            emit_mutation_shard_timings_to(
                &mut FailingWriter,
                &timings_dir,
                "default",
                Some("1/4")
            )
            .is_err()
        );

        let bad_timings_dir = workspace.join("timings-bad");
        fs::create_dir_all(&bad_timings_dir).map_err(|e| format!("mkdir bad timings: {e}"))?;
        fs::write(bad_timings_dir.join("outcomes.json"), "{not-json")
            .map_err(|e| format!("write bad outcomes: {e}"))?;
        let mut bad_buf = Vec::new();
        emit_mutation_shard_timings_to(&mut bad_buf, &bad_timings_dir, "default", Some("2/4"))
            .map_err(|e| format!("emit bad: {e}"))?;
        let bad_line = String::from_utf8(bad_buf).map_err(|e| format!("utf8: {e}"))?;
        assert_eq!(
            bad_line,
            "mutation-shard-timings: pass=default shard=2/4 status=unavailable reason=parse-error detail=invalid-outcomes-json\n"
        );

        Ok(())
    }
}

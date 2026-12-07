//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cli::{resolve_input_path, validate_mutant_shard};
use crate::evidence::{
    mutation_target_paths, parse_kani_gate_config, validate_bootstrap_tree_digest,
    verify_llvm_cov_json,
};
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
        if stderr.to_ascii_lowercase().contains("no such process") {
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
        if !stderr.to_ascii_lowercase().contains("no such process") {
            return Err(format!(
                "`/bin/kill -s KILL -- {target}` failed with {}: {}",
                kill_out.status,
                stderr.trim()
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn terminate_process_group(_pgid: u32) -> Result<(), String> {
    Err("process-group teardown is unsupported on non-Unix hosts".to_owned())
}

struct TempDirCleanup(PathBuf);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_completed_exit_code(status_file: &Path) -> Result<Option<i32>, String> {
    let raw = match fs::read_to_string(status_file) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to read supervisor exit status `{}`: {err}",
                status_file.display()
            ));
        }
    };
    if !raw.ends_with('\n') {
        return Ok(None);
    }
    raw.trim()
        .parse::<i32>()
        .map(Some)
        .map_err(|err| format!("malformed supervisor exit status `{}`: {err}", raw.trim()))
}

#[cfg(unix)]
fn build_bounded_command(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    memory_limit_bytes: Option<u64>,
    status_file: &Path,
) -> Result<Command, String> {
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

#[cfg(not(unix))]
fn build_bounded_command(
    _repo_root: &Path,
    _program: &str,
    _args: &[&str],
    _memory_limit_bytes: Option<u64>,
    _status_file: &Path,
) -> Result<Command, String> {
    Err("blocked: process-group timeout enforcement is unsupported on non-Unix hosts".to_owned())
}

fn run_step_with_timeout(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
    memory_limit_bytes: Option<u64>,
) -> Result<(), String> {
    let status_dir =
        create_exclusive_temp_dir("munio-xtask-pgroup").map_err(|e| format!("blocked: {e}"))?;
    let _status_dir_guard = TempDirCleanup(status_dir.clone());
    let status_file = status_dir.join("exit-status");

    let mut child =
        build_bounded_command(repo_root, program, args, memory_limit_bytes, &status_file)?
            .spawn()
            .map_err(|e| format!("blocked: failed to spawn `{program}`: {e}"))?;
    let stdin_guard = child.stdin.take();
    let pgid = child.id();

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        // Inspect completion before `try_wait` so `child` remains unreaped (and `pgid`
        // unrecyclable by the OS) while `terminate_process_group(pgid)` tears down any
        // surviving descendants in the group.
        match read_completed_exit_code(&status_file) {
            Ok(Some(code)) => {
                let cleanup = terminate_process_group(pgid);
                drop(stdin_guard);
                let _ = child.kill();
                let _ = child.wait();
                if code == 0 {
                    cleanup.map_err(|e| format!("blocked: {e}"))?;
                    return Ok(());
                }
                let mut msg = format!(
                    "blocked: command `{program} {}` failed with exit code {code}",
                    args.join(" ")
                );
                if let Err(cleanup_err) = cleanup {
                    msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
                }
                return Err(msg);
            }
            Err(status_err) => {
                let cleanup = terminate_process_group(pgid);
                drop(stdin_guard);
                let _ = child.kill();
                let _ = child.wait();
                let mut msg = format!("blocked: {status_err}");
                if let Err(cleanup_err) = cleanup {
                    msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
                }
                return Err(msg);
            }
            Ok(None) => {}
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                // `child` has already been reaped; never signal `pgid` after reaping because
                // the OS may immediately recycle the process-group leader PID.
                drop(stdin_guard);
                return Err(format!(
                    "blocked: supervisor for `{program} {}` exited unexpectedly with {status}",
                    args.join(" ")
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let cleanup = terminate_process_group(pgid);
                    drop(stdin_guard);
                    let _ = child.kill();
                    let _ = child.wait();
                    let mut msg = format!(
                        "blocked: command `{program} {}` exceeded timeout of {timeout_secs}s",
                        args.join(" ")
                    );
                    if let Err(cleanup_err) = cleanup {
                        msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
                    }
                    return Err(msg);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let cleanup = terminate_process_group(pgid);
                drop(stdin_guard);
                let _ = child.kill();
                let _ = child.wait();
                let mut msg = format!(
                    "blocked: failed waiting on `{program} {}`: {e}",
                    args.join(" ")
                );
                if let Err(cleanup_err) = cleanup {
                    msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
                }
                return Err(msg);
            }
        }
    }
}

fn resolve_temp_base_dir(override_dir: Option<OsString>) -> PathBuf {
    override_dir
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

fn create_exclusive_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = resolve_temp_base_dir(std::env::var_os("MUNIO_TEST_TMPDIR"));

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

    #[test]
    fn build_bounded_command_enforces_platform_memory_control() {
        let root = Path::new(".");
        let status_file = Path::new("exit-status");
        let res = build_bounded_command(root, "true", &[], Some(1024 * 1024), status_file);
        let zero_res = build_bounded_command(root, "true", &[], Some(0), status_file);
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
    }

    #[test]
    fn resolve_temp_base_dir_and_completed_exit_code_handle_edge_cases() -> Result<(), String> {
        let default_dir = std::env::temp_dir();
        assert_eq!(resolve_temp_base_dir(None), default_dir);
        assert_eq!(resolve_temp_base_dir(Some(OsString::new())), default_dir);
        assert_eq!(
            resolve_temp_base_dir(Some(OsString::from("munio-custom-tmp"))),
            PathBuf::from("munio-custom-tmp")
        );

        let dir = create_exclusive_temp_dir("munio-xtask-status-test")?;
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
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn run_step_with_timeout_tears_down_descendants_before_reaping_supervisor() -> Result<(), String>
    {
        let root = Path::new(".");

        assert_eq!(
            run_step_with_timeout(root, "/bin/sh", &["-c", "exit 0"], 5, None),
            Ok(())
        );

        let failed = run_step_with_timeout(root, "/bin/sh", &["-c", "exit 7"], 5, None);
        assert!(
            matches!(failed, Err(ref msg) if msg.starts_with("blocked:") && msg.contains("exit code 7")),
            "expected exit-code-7 failure, got {failed:?}"
        );

        let timed_out = run_step_with_timeout(root, "/bin/sh", &["-c", "sleep 30"], 1, None);
        assert!(
            matches!(timed_out, Err(ref msg) if msg.contains("exceeded timeout")),
            "expected timeout failure, got {timed_out:?}"
        );

        // Orphaned grandchild spawned by a succeeding command must be terminated while the
        // supervisor still owns the PGID.
        let tmp = create_exclusive_temp_dir("munio-xtask-orphan-test")?;
        let _tmp_guard = TempDirCleanup(tmp.clone());
        let pid_file = tmp.join("grandchild.pid");
        let pid_file_str = pid_file
            .to_str()
            .ok_or_else(|| "non-utf8 pid file path".to_owned())?;
        let orphan_script = "sleep 30 & printf '%s' \"$!\" > \"$1\"; exit 0";
        assert_eq!(
            run_step_with_timeout(
                root,
                "/bin/sh",
                &["-c", orphan_script, "_", pid_file_str],
                5,
                None
            ),
            Ok(())
        );
        let grandchild_pid = fs::read_to_string(&pid_file)
            .map_err(|e| format!("read grandchild pid: {e}"))?
            .trim()
            .to_owned();
        assert!(
            !grandchild_pid.is_empty() && grandchild_pid.bytes().all(|b| b.is_ascii_digit()),
            "expected numeric grandchild pid, got `{grandchild_pid}`"
        );
        let probe = Command::new("/bin/kill")
            .args(["-0", &grandchild_pid])
            .output()
            .map_err(|e| format!("probe grandchild pid: {e}"))?;
        assert!(
            !probe.status.success(),
            "orphaned grandchild {grandchild_pid} must be dead after process-group teardown"
        );

        // If the supervisor dies prematurely before writing status, fail closed cleanly.
        let prem = run_step_with_timeout(root, "/bin/sh", &["-c", "kill -9 $PPID"], 5, None);
        assert!(
            matches!(prem, Err(ref msg) if msg.starts_with("blocked:")),
            "expected fail-closed error on premature supervisor exit, got {prem:?}"
        );

        Ok(())
    }
}

//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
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

#[cfg(unix)]
fn build_bounded_command(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    memory_limit_bytes: Option<u64>,
) -> Result<Command, String> {
    #[cfg(target_os = "linux")]
    let mut cmd = if let Some(limit_bytes) = memory_limit_bytes.filter(|&v| v > 0) {
        let limit_kib = limit_bytes.div_ceil(1024).to_string();
        let mut sh = Command::new("/bin/sh");
        sh.args([
            "-c",
            r#"ulimit -v "$1" && shift && exec "$@""#,
            "_",
            &limit_kib,
            program,
        ]);
        sh.args(args);
        sh
    } else {
        let mut direct = Command::new(program);
        direct.args(args);
        direct
    };

    #[cfg(not(target_os = "linux"))]
    let mut cmd = {
        if memory_limit_bytes.is_some_and(|v| v > 0) {
            return Err(
                "blocked: memory ceiling enforcement requires Linux (ulimit -v)".to_owned(),
            );
        }
        let mut direct = Command::new(program);
        direct.args(args);
        direct
    };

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
    let mut child = build_bounded_command(repo_root, program, args, memory_limit_bytes)?
        .spawn()
        .map_err(|e| format!("blocked: failed to spawn `{program}`: {e}"))?;
    let pgid = child.id();

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let cleanup = terminate_process_group(pgid);
                if status.success() {
                    cleanup.map_err(|e| format!("blocked: {e}"))?;
                    return Ok(());
                }
                let mut msg = format!(
                    "blocked: command `{program} {}` failed with {status}",
                    args.join(" ")
                );
                if let Err(cleanup_err) = cleanup {
                    msg.push_str(&format!(" (process-group cleanup error: {cleanup_err})"));
                }
                return Err(msg);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let cleanup = terminate_process_group(pgid);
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

fn create_exclusive_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();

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
        let res = build_bounded_command(root, "true", &[], Some(1024 * 1024));
        #[cfg(target_os = "linux")]
        {
            assert!(res.is_ok(), "Linux must wrap memory limit via ulimit -v");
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
        }
    }
}

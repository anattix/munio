//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cli::{
    DEFAULT_FULL_MUTANT_SHARDS, DEFAULT_PR_MUTANT_SHARDS, validate_git_rev_arg,
    validate_mutant_shard,
};
use crate::evidence::{
    mutation_target_paths, parse_kani_gate_config, validate_bootstrap_tree_digest,
    verify_llvm_cov_json,
};
use crate::hygiene::run_hygiene;
use crate::mutants::{
    DiffDiscovery, MutationMode, build_cargo_mutants_args, decide_mutation_plan,
    parse_nul_delimited_paths, render_mutation_plan_json, validate_git_oid_hex,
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

fn git_resolve_commit_oid(repo_root: &Path, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let raw = run_step_capture_stdout(
        repo_root,
        "git",
        &["rev-parse", "--verify", "--end-of-options", &spec],
    )?;
    Ok(validate_git_oid_hex(&raw)?.to_owned())
}

fn git_resolve_merge_base(
    repo_root: &Path,
    base_oid: &str,
    head_oid: &str,
) -> Result<String, String> {
    let raw = run_step_capture_stdout(repo_root, "git", &["merge-base", base_oid, head_oid])?;
    Ok(validate_git_oid_hex(&raw)?.to_owned())
}

enum OwnedDiffDiscovery {
    NotRequested,
    DirtyWorkingTree,
    Failed,
    Clean {
        merge_base: String,
        head_oid: String,
        changed_paths: Vec<String>,
    },
}

impl OwnedDiffDiscovery {
    fn as_decision_input(&self) -> DiffDiscovery<'_> {
        match self {
            Self::NotRequested => DiffDiscovery::NotRequested,
            Self::DirtyWorkingTree => DiffDiscovery::DirtyWorkingTree,
            Self::Failed => DiffDiscovery::Failed,
            Self::Clean { changed_paths, .. } => DiffDiscovery::Clean(changed_paths),
        }
    }
}

fn collect_git_diff_discovery(repo_root: &Path, diff_base: Option<&str>) -> OwnedDiffDiscovery {
    let Some(base_rev) = diff_base else {
        return OwnedDiffDiscovery::NotRequested;
    };
    let Ok(status_bytes) =
        run_step_capture_stdout_bytes(repo_root, "git", &["status", "--porcelain=v1", "-z"])
    else {
        return OwnedDiffDiscovery::Failed;
    };
    if !status_bytes.is_empty() {
        return OwnedDiffDiscovery::DirtyWorkingTree;
    }
    let Ok(base_oid) = git_resolve_commit_oid(repo_root, base_rev) else {
        return OwnedDiffDiscovery::Failed;
    };
    let Ok(head_oid) = git_resolve_commit_oid(repo_root, "HEAD") else {
        return OwnedDiffDiscovery::Failed;
    };
    let Ok(merge_base) = git_resolve_merge_base(repo_root, &base_oid, &head_oid) else {
        return OwnedDiffDiscovery::Failed;
    };
    let Ok(raw_paths) = run_step_capture_stdout_bytes(
        repo_root,
        "git",
        &[
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.renames=false",
            "diff",
            "--name-only",
            "-z",
            &merge_base,
            &head_oid,
        ],
    ) else {
        return OwnedDiffDiscovery::Failed;
    };
    let Ok(changed_paths) = parse_nul_delimited_paths(&raw_paths) else {
        return OwnedDiffDiscovery::Failed;
    };
    OwnedDiffDiscovery::Clean {
        merge_base,
        head_oid,
        changed_paths,
    }
}

fn git_diff_unified_for_targets(
    repo_root: &Path,
    merge_base: &str,
    head_oid: &str,
    mutation_paths: &[String],
) -> Result<String, String> {
    let mut args: Vec<&str> = vec![
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.renames=false",
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-ext-diff",
        "--no-color",
        merge_base,
        head_oid,
        "--",
    ];
    for path in mutation_paths {
        args.push(path.as_str());
    }
    run_step_capture_stdout(repo_root, "git", &args)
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

/// Compute and print the deterministic fail-closed mutation execution plan JSON to stdout.
pub(crate) fn run_plan_mutants(
    repo_root: &Path,
    diff_base: Option<&str>,
    pr_shards: u32,
    full_shards: u32,
) -> Result<(), String> {
    if let Some(base_rev) = diff_base {
        validate_git_rev_arg(base_rev)?;
    }
    let mutation_paths = load_declared_mutation_targets(repo_root)?;
    let discovery = collect_git_diff_discovery(repo_root, diff_base);
    let plan = decide_mutation_plan(
        discovery.as_decision_input(),
        &mutation_paths,
        pr_shards,
        full_shards,
    )?;
    println!("{}", render_mutation_plan_json(&plan));
    Ok(())
}

/// Run `cargo mutants` across declared targets in `ci/gates.toml`, optionally scoped to one
/// deterministic round-robin shard (`K/N`) and an optional fail-closed diff base (`--diff-base`).
pub(crate) fn run_verify_mutants_with_options(
    repo_root: &Path,
    shard: Option<&str>,
    diff_base: Option<&str>,
) -> Result<(), String> {
    if let Some(s) = shard {
        validate_mutant_shard(s)?;
    }
    if let Some(base_rev) = diff_base {
        validate_git_rev_arg(base_rev)?;
    }
    let mutation_paths = load_declared_mutation_targets(repo_root)?;
    let discovery = collect_git_diff_discovery(repo_root, diff_base);
    let plan = decide_mutation_plan(
        discovery.as_decision_input(),
        &mutation_paths,
        DEFAULT_PR_MUTANT_SHARDS,
        DEFAULT_FULL_MUTANT_SHARDS,
    )?;
    let cargo = cargo_bin();

    let mutants_out = create_exclusive_temp_dir("munio-xtask-mutants")?;
    let mutants_out_str = mutants_out
        .to_str()
        .ok_or_else(|| "non-utf8 mutants output directory".to_owned())?;

    let mut diff_file_str: Option<String> = None;
    if plan.mode == MutationMode::Diff
        && let OwnedDiffDiscovery::Clean {
            ref merge_base,
            ref head_oid,
            ..
        } = discovery
        && let Ok(unified_diff) =
            git_diff_unified_for_targets(repo_root, merge_base, head_oid, &mutation_paths)
    {
        let diff_path = mutants_out.join("scope.diff");
        if let Err(err) = fs::write(&diff_path, unified_diff) {
            let _ = fs::remove_dir_all(&mutants_out);
            return Err(format!(
                "failed to write scoped mutation diff `{}`: {err}",
                diff_path.display()
            ));
        }
        let Some(path_str) = diff_path.to_str() else {
            let _ = fs::remove_dir_all(&mutants_out);
            return Err("non-utf8 scoped mutation diff path".to_owned());
        };
        diff_file_str = Some(path_str.to_owned());
    }

    let owned_args = build_cargo_mutants_args(
        mutants_out_str,
        shard,
        diff_file_str.as_deref(),
        &mutation_paths,
    );
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let mutants_res = run_step(repo_root, &cargo, &arg_refs);
    let _ = fs::remove_dir_all(&mutants_out);
    mutants_res
}

/// Run `cargo mutants` across all zero-surviving-mutant targets declared in `ci/gates.toml`.
pub(crate) fn run_verify_mutants(repo_root: &Path) -> Result<(), String> {
    run_verify_mutants_with_options(repo_root, None, None)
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

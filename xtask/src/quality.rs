//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::evidence::{
    mutation_target_paths, parse_kani_gate_config, validate_bootstrap_tree_digest,
    verify_llvm_cov_json,
};
use crate::hygiene::run_hygiene;
use crate::policy::run_policy_check;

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

fn run_step_with_timeout(
    repo_root: &Path,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .spawn()
        .map_err(|e| format!("blocked: failed to spawn `{program}`: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!(
                    "blocked: command `{program} {}` failed with {status}",
                    args.join(" ")
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "blocked: command `{program} {}` exceeded timeout of {timeout_secs}s",
                        args.join(" ")
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "blocked: failed waiting on `{program} {}`: {e}",
                    args.join(" ")
                ));
            }
        }
    }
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

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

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
            let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
                .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
            let mutation_paths = mutation_target_paths(&gates_toml)?;
            let kani_cfg = parse_kani_gate_config(&gates_toml)?;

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
            run_step(repo_root, &cargo, &["deny", "--all-features", "check"])?;
            run_step(repo_root, &cargo, &["vet", "--locked"])?;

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
            verify_llvm_cov_json(&gates_toml, &cov_json)?;

            let mutants_out =
                std::env::temp_dir().join(format!("munio-xtask-mutants-{}", std::process::id()));
            let mutants_out_str = mutants_out
                .to_str()
                .ok_or_else(|| "non-utf8 mutants output directory".to_owned())?;
            let mut mutants_args: Vec<&str> = vec![
                "mutants",
                "--no-times",
                "--timeout",
                "60",
                "-o",
                mutants_out_str,
            ];
            for path in &mutation_paths {
                mutants_args.push("-f");
                mutants_args.push(path.as_str());
            }
            let mutants_res = run_step(repo_root, &cargo, &mutants_args);
            let _ = fs::remove_dir_all(&mutants_out);
            mutants_res?;

            let kani_timeout_secs = std::env::var("MUNIO_XTASK_KANI_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(kani_cfg.harness_timeout_seconds);
            for target in &kani_cfg.harnesses {
                run_step_with_timeout(
                    repo_root,
                    &cargo,
                    &[
                        "kani",
                        "-p",
                        &target.package,
                        "--harness",
                        &target.harness,
                        "--solver",
                        &kani_cfg.solver,
                    ],
                    kani_timeout_secs,
                )?;
            }
            Ok(())
        }
        other => Err(format!("unknown-ci-tier: {other}")),
    }
}

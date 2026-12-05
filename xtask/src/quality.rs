//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::evidence::{
    mutation_target_paths, validate_bootstrap_tree_digest, verify_llvm_cov_json,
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

            let mut mutants_args: Vec<&str> = vec!["mutants", "--no-times", "--timeout", "60"];
            for path in &mutation_paths {
                mutants_args.push("-f");
                mutants_args.push(path.as_str());
            }
            run_step(repo_root, &cargo, &mutants_args)?;
            run_step(repo_root, &cargo, &["kani", "--workspace"])?;
            Ok(())
        }
        other => Err(format!("unknown-ci-tier: {other}")),
    }
}

//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::path::Path;
use std::process::Command;

use crate::evidence::validate_bootstrap_tree_digest;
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
            run_step(repo_root, &cargo, &["vet"])?;
            Ok(())
        }
        other => Err(format!("unknown-ci-tier: {other}")),
    }
}

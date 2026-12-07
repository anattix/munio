//! Fail-closed diff-scoping and shard planning decisions for `xtask verify-mutants`
//! (`ADR-0006` decision scope).

use crate::cli::MAX_MUTANT_SHARDS;

/// Execution mode selected for a mutation testing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MutationMode {
    /// Run `cargo mutants --in-diff` scoped to pull request changes.
    Diff,
    /// Run `cargo mutants` across all declared workspace mutation targets.
    Full,
}

impl MutationMode {
    /// Machine-readable mode identifier emitted in plan JSON and CI outputs.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Diff => "diff",
            Self::Full => "full",
        }
    }
}

/// Outcome of optional Git diff discovery for fail-closed mutation planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffDiscovery<'a> {
    /// Full-workspace sweep requested directly (no `--diff-base`).
    NotRequested,
    /// Repository working tree has uncommitted or untracked modifications.
    DirtyWorkingTree,
    /// Git revision resolution, merge-base lookup, or diff parsing failed.
    Failed,
    /// Clean diff against merge-base yielded these repository-relative changed paths.
    Clean(&'a [String]),
}

/// Deterministic shard and mode plan for `xtask verify-mutants`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MutationPlan {
    pub(crate) mode: MutationMode,
    pub(crate) reason: &'static str,
    pub(crate) shards: Vec<String>,
}

/// Validate a 40-character lowercase hexadecimal Git commit object ID.
pub(crate) fn validate_git_oid_hex(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 40
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid-git-oid".to_owned());
    }
    Ok(trimmed)
}

/// Parse NUL-delimited repository-relative paths emitted by `git diff --name-only -z`.
pub(crate) fn parse_nul_delimited_paths(raw: &[u8]) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let body = raw.strip_suffix(&[0]).unwrap_or(raw);
    if body.is_empty() {
        return Err("empty-diff-path".to_owned());
    }
    let mut paths = Vec::new();
    for segment in body.split(|&b| b == 0) {
        if segment.is_empty() {
            return Err("empty-diff-path".to_owned());
        }
        let path = std::str::from_utf8(segment).map_err(|_| "non-utf8-diff-path".to_owned())?;
        if path.starts_with('/')
            || path.contains(['\\', '\r', '\n'])
            || path
                .split('/')
                .any(|comp| comp.is_empty() || comp == "." || comp == "..")
        {
            return Err("unsafe-diff-path".to_owned());
        }
        paths.push(path.to_owned());
    }
    Ok(paths)
}

fn matches_dir_prefix(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Return `true` when a changed path modifies shared CI, workspace, toolchain, or harness
/// configuration and therefore must trigger a full-workspace mutation sweep.
pub(crate) fn is_full_sweep_trigger(path: &str) -> bool {
    matches!(
        path,
        ".github/workflows/ci.yml"
            | "ci/gates.toml"
            | "ci/tools.lock.toml"
            | "Cargo.toml"
            | "Cargo.lock"
            | "rust-toolchain.toml"
            | "mutants.toml"
            | ".mutants.toml"
    ) || matches_dir_prefix(path, "xtask")
        || matches_dir_prefix(path, ".cargo")
        || matches_dir_prefix(path, ".config")
        || path.ends_with("/Cargo.toml")
        || path == "build.rs"
        || path.ends_with("/build.rs")
}

/// Extract the crate directory prefix owning a `.../src/...` mutation target path.
pub(crate) fn crate_root_prefix(path: &str) -> Option<&str> {
    path.split_once("/src/")
        .map(|(prefix, _)| prefix)
        .filter(|prefix| !prefix.is_empty())
}

/// Return `true` when `path` is a non-target `.rs` file (such as an integration test or crate root)
/// inside a crate that owns at least one declared mutation target.
pub(crate) fn is_mutation_crate_support_rs(path: &str, mutation_targets: &[String]) -> bool {
    if !path.ends_with(".rs") || mutation_targets.iter().any(|target| target == path) {
        return false;
    }
    mutation_targets
        .iter()
        .filter_map(|target| crate_root_prefix(target))
        .any(|crate_root| matches_dir_prefix(path, crate_root))
}

/// Build deterministic round-robin shard specifications (`0/N .. (N-1)/N`).
pub(crate) fn build_shard_specs(count: u32) -> Result<Vec<String>, String> {
    if count == 0 || count > MAX_MUTANT_SHARDS {
        return Err("invalid-shard-count".to_owned());
    }
    Ok((0..count).map(|idx| format!("{idx}/{count}")).collect())
}

/// Decide fail-closed mutation execution scope and shard matrix from a [`DiffDiscovery`] outcome.
///
/// - When [`DiffDiscovery::NotRequested`] (`push` to `main`, nightly `schedule`, or explicit full
///   run), selects full-workspace sweep across `full_shards`.
/// - When working tree is dirty, diff computation fails, diff is empty, touches a full-sweep
///   trigger path, or touches a support `.rs` file inside a mutation-gated crate, fails closed to
///   full-workspace sweep across `full_shards`.
/// - When only declared mutation target files (and non-trigger files) change, selects diff-scoped
///   execution across `pr_shards`.
/// - When no declared mutation targets and no triggers change, selects diff-scoped execution with
///   a single verification shard (`0/1`).
pub(crate) fn decide_mutation_plan(
    diff_discovery: DiffDiscovery<'_>,
    mutation_targets: &[String],
    pr_shards: u32,
    full_shards: u32,
) -> Result<MutationPlan, String> {
    if mutation_targets.is_empty() {
        return Err("empty-mutation-targets".to_owned());
    }
    if pr_shards == 0 || full_shards > MAX_MUTANT_SHARDS || pr_shards > full_shards {
        return Err("invalid-shard-count".to_owned());
    }

    let changed_paths = match diff_discovery {
        DiffDiscovery::NotRequested => {
            return Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "full-workspace-requested",
                shards: build_shard_specs(full_shards)?,
            });
        }
        DiffDiscovery::DirtyWorkingTree => {
            return Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "dirty-working-tree",
                shards: build_shard_specs(full_shards)?,
            });
        }
        DiffDiscovery::Failed => {
            return Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "diff-computation-failed",
                shards: build_shard_specs(full_shards)?,
            });
        }
        DiffDiscovery::Clean(paths) => paths,
    };

    if changed_paths.is_empty() {
        return Ok(MutationPlan {
            mode: MutationMode::Full,
            reason: "empty-diff-range",
            shards: build_shard_specs(full_shards)?,
        });
    }

    if changed_paths.iter().any(|path| is_full_sweep_trigger(path)) {
        return Ok(MutationPlan {
            mode: MutationMode::Full,
            reason: "full-sweep-trigger-changed",
            shards: build_shard_specs(full_shards)?,
        });
    }

    if changed_paths
        .iter()
        .any(|path| is_mutation_crate_support_rs(path, mutation_targets))
    {
        return Ok(MutationPlan {
            mode: MutationMode::Full,
            reason: "mutation-crate-support-file-changed",
            shards: build_shard_specs(full_shards)?,
        });
    }

    let touches_mutation_target = changed_paths
        .iter()
        .any(|path| mutation_targets.iter().any(|target| target == path));
    if touches_mutation_target {
        Ok(MutationPlan {
            mode: MutationMode::Diff,
            reason: "diff-scoped",
            shards: build_shard_specs(pr_shards)?,
        })
    } else {
        Ok(MutationPlan {
            mode: MutationMode::Diff,
            reason: "no-mutation-targets-changed",
            shards: build_shard_specs(1)?,
        })
    }
}

/// Render a [`MutationPlan`] as compact deterministic JSON.
pub(crate) fn render_mutation_plan_json(plan: &MutationPlan) -> String {
    let shards_json: Vec<String> = plan
        .shards
        .iter()
        .map(|shard| format!("\"{shard}\""))
        .collect();
    format!(
        r#"{{"mode":"{}","reason":"{}","shards":[{}]}}"#,
        plan.mode.as_str(),
        plan.reason,
        shards_json.join(",")
    )
}

/// Build the `cargo mutants` argument vector for full or diff-scoped execution.
pub(crate) fn build_cargo_mutants_args(
    mutants_out_str: &str,
    shard: Option<&str>,
    in_diff_path: Option<&str>,
    mutation_targets: &[String],
) -> Vec<String> {
    let mut args = vec![
        "mutants".to_owned(),
        "--no-times".to_owned(),
        "--timeout".to_owned(),
        "60".to_owned(),
        "-o".to_owned(),
        mutants_out_str.to_owned(),
    ];
    if let Some(shard_spec) = shard {
        args.push("--shard".to_owned());
        args.push(shard_spec.to_owned());
        args.push("--sharding".to_owned());
        args.push("round-robin".to_owned());
    }
    if let Some(diff_path) = in_diff_path {
        args.push("--in-diff".to_owned());
        args.push(diff_path.to_owned());
    }
    for path in mutation_targets {
        args.push("-f".to_owned());
        args.push(path.clone());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn validate_git_oid_hex_accepts_lowercase_40_hex_and_rejects_malformed() {
        let valid = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(validate_git_oid_hex(valid), Ok(valid));
        assert_eq!(validate_git_oid_hex(&format!("  {valid}\n")), Ok(valid));
        for bad in [
            "",
            "0123456789abcdef0123456789abcdef0123456",
            "0123456789abcdef0123456789abcdef012345678",
            "0123456789ABCDEF0123456789abcdef01234567",
            "0123456789abcdef0123456789abcdef0123456g",
            "0123456789abcdef0123456789abcdef0123456/",
            "0123456789abcdef0123456789abcdef0123456:",
            "0123456789abcdef0123456789abcdef0123456`",
        ] {
            assert_eq!(
                validate_git_oid_hex(bad),
                Err("invalid-git-oid".to_owned()),
                "expected `{bad}` to fail"
            );
        }
    }

    #[test]
    fn parse_nul_delimited_paths_handles_valid_and_rejects_unsafe_or_malformed() {
        assert_eq!(parse_nul_delimited_paths(b""), Ok(Vec::new()));
        assert_eq!(
            parse_nul_delimited_paths(b"README.md\0crates/munio-kernel/src/trust.rs\0"),
            Ok(vec_s(&["README.md", "crates/munio-kernel/src/trust.rs"]))
        );
        assert_eq!(
            parse_nul_delimited_paths(b"README.md"),
            Ok(vec_s(&["README.md"]))
        );
        assert_eq!(
            parse_nul_delimited_paths(b"\0"),
            Err("empty-diff-path".to_owned())
        );
        assert_eq!(
            parse_nul_delimited_paths(b"README.md\0\0Cargo.toml\0"),
            Err("empty-diff-path".to_owned())
        );
        assert_eq!(
            parse_nul_delimited_paths(&[0xff, 0]),
            Err("non-utf8-diff-path".to_owned())
        );
        for bad in [
            b"/etc/passwd\0".as_slice(),
            b"crates\\munio\\src\\lib.rs\0".as_slice(),
            b"crates/munio\nfile.rs\0".as_slice(),
            b"crates/munio\rfile.rs\0".as_slice(),
            b"crates/../Cargo.toml\0".as_slice(),
            b"./README.md\0".as_slice(),
            b"crates//lib.rs\0".as_slice(),
            b"crates/\0".as_slice(),
        ] {
            assert_eq!(
                parse_nul_delimited_paths(bad),
                Err("unsafe-diff-path".to_owned()),
                "expected `{bad:?}` to fail"
            );
        }
    }

    #[test]
    fn full_sweep_trigger_and_crate_support_classification_match_exact_boundaries() {
        for trigger in [
            ".github/workflows/ci.yml",
            "ci/gates.toml",
            "ci/tools.lock.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "mutants.toml",
            ".mutants.toml",
            "xtask",
            "xtask/src/cli.rs",
            "xtask/tests/governance.rs",
            ".cargo",
            ".cargo/config.toml",
            ".config",
            ".config/nextest.toml",
            "crates/munio-kernel/Cargo.toml",
            "build.rs",
            "crates/munio-kernel/build.rs",
        ] {
            assert!(
                is_full_sweep_trigger(trigger),
                "expected `{trigger}` to trigger full sweep"
            );
        }

        for non_trigger in [
            "README.md",
            "crates/munio-kernel/src/trust.rs",
            "xtask-docs/readme.md",
            ".cargo-cache/data",
            ".config-backup/nextest.toml",
            "crates/munio-kernel/Cargo.toml.bak",
            "crates/munio-kernel/myCargo.toml",
            "crates/munio-kernel/src/rebuild.rs",
        ] {
            assert!(
                !is_full_sweep_trigger(non_trigger),
                "expected `{non_trigger}` not to trigger full sweep"
            );
        }

        assert_eq!(
            crate_root_prefix("crates/munio-kernel/src/trust.rs"),
            Some("crates/munio-kernel")
        );
        assert_eq!(crate_root_prefix("xtask/src/cli.rs"), Some("xtask"));
        assert_eq!(crate_root_prefix("/src/lib.rs"), None);
        assert_eq!(crate_root_prefix("README.md"), None);

        let targets = vec_s(&[
            "xtask/src/cli.rs",
            "crates/munio-kernel/src/trust.rs",
            "crates/munio-contracts/src/digest.rs",
        ]);
        assert!(is_mutation_crate_support_rs(
            "crates/munio-kernel/tests/integration.rs",
            &targets
        ));
        assert!(is_mutation_crate_support_rs(
            "crates/munio-kernel/src/lib.rs",
            &targets
        ));
        assert!(!is_mutation_crate_support_rs(
            "crates/munio-kernel/src/trust.rs",
            &targets
        ));
        assert!(!is_mutation_crate_support_rs(
            "crates/munio-kernel/README.md",
            &targets
        ));
        assert!(!is_mutation_crate_support_rs(
            "crates/munio-kernel-extra/src/lib.rs",
            &targets
        ));
        assert!(!is_mutation_crate_support_rs(
            "crates/munio-cli/src/lib.rs",
            &targets
        ));
    }

    #[test]
    fn build_shard_specs_enforces_bounds() {
        assert_eq!(build_shard_specs(0), Err("invalid-shard-count".to_owned()));
        assert_eq!(build_shard_specs(1), Ok(vec_s(&["0/1"])));
        assert_eq!(
            build_shard_specs(4),
            Ok(vec_s(&["0/4", "1/4", "2/4", "3/4"]))
        );
        let max_shards = build_shard_specs(MAX_MUTANT_SHARDS);
        assert!(max_shards.is_ok());
        if let Ok(list) = max_shards {
            assert_eq!(list.len(), MAX_MUTANT_SHARDS as usize);
            assert_eq!(list.first().map(String::as_str), Some("0/64"));
            assert_eq!(list.last().map(String::as_str), Some("63/64"));
        }
        assert_eq!(
            build_shard_specs(MAX_MUTANT_SHARDS + 1),
            Err("invalid-shard-count".to_owned())
        );
    }

    #[test]
    fn decide_mutation_plan_covers_all_modes_fallbacks_and_bounds() {
        let targets = vec_s(&[
            "xtask/src/cli.rs",
            "crates/munio-kernel/src/trust.rs",
            "crates/munio-contracts/src/digest.rs",
        ]);
        let empty_targets: Vec<String> = Vec::new();

        let docs_files = vec_s(&["README.md", "crates/munio-cli/src/lib.rs"]);
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::NotRequested, &empty_targets, 4, 12),
            Err("empty-mutation-targets".to_owned())
        );
        for (pr, full) in [
            (0, 12),
            (MAX_MUTANT_SHARDS + 1, 12),
            (4, 0),
            (4, MAX_MUTANT_SHARDS + 1),
            (4, MAX_MUTANT_SHARDS + 2),
            (13, 12),
        ] {
            assert_eq!(
                decide_mutation_plan(DiffDiscovery::Clean(&docs_files), &targets, pr, full),
                Err("invalid-shard-count".to_owned()),
                "expected ({pr}, {full}) to fail"
            );
        }

        // Upper boundary MAX_MUTANT_SHARDS is valid for both pr_shards and full_shards.
        assert_eq!(
            decide_mutation_plan(
                DiffDiscovery::Clean(&docs_files),
                &targets,
                MAX_MUTANT_SHARDS,
                MAX_MUTANT_SHARDS,
            ),
            Ok(MutationPlan {
                mode: MutationMode::Diff,
                reason: "no-mutation-targets-changed",
                shards: vec_s(&["0/1"]),
            })
        );

        // Equal pr_shards == full_shards is valid.
        let equal = decide_mutation_plan(DiffDiscovery::NotRequested, &targets, 4, 4);
        assert_eq!(
            equal,
            Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "full-workspace-requested",
                shards: vec_s(&["0/4", "1/4", "2/4", "3/4"]),
            })
        );

        // Dirty working tree fails closed to full workspace.
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::DirtyWorkingTree, &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "dirty-working-tree",
                shards: vec_s(&["0/3", "1/3", "2/3"]),
            })
        );

        // Diff computation failure fails closed to full workspace.
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::Failed, &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "diff-computation-failed",
                shards: vec_s(&["0/3", "1/3", "2/3"]),
            })
        );

        // Empty diff fails closed to full workspace.
        let no_files: Vec<String> = Vec::new();
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::Clean(&no_files), &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "empty-diff-range",
                shards: vec_s(&["0/3", "1/3", "2/3"]),
            })
        );

        // Full-sweep trigger falls back to full workspace.
        let trigger_files = vec_s(&["crates/munio-kernel/src/trust.rs", "Cargo.toml"]);
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::Clean(&trigger_files), &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "full-sweep-trigger-changed",
                shards: vec_s(&["0/3", "1/3", "2/3"]),
            })
        );

        // Support `.rs` file inside a mutation-gated crate falls back to full workspace.
        let support_files = vec_s(&["crates/munio-kernel/tests/trust_integration.rs"]);
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::Clean(&support_files), &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Full,
                reason: "mutation-crate-support-file-changed",
                shards: vec_s(&["0/3", "1/3", "2/3"]),
            })
        );

        // Declared mutation target change runs diff-scoped across pr_shards.
        let target_files = vec_s(&["crates/munio-kernel/src/trust.rs", "README.md"]);
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::Clean(&target_files), &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Diff,
                reason: "diff-scoped",
                shards: vec_s(&["0/2", "1/2"]),
            })
        );

        // Docs-only or non-mutation crate change runs single diff-scoped verification shard.
        assert_eq!(
            decide_mutation_plan(DiffDiscovery::Clean(&docs_files), &targets, 2, 3),
            Ok(MutationPlan {
                mode: MutationMode::Diff,
                reason: "no-mutation-targets-changed",
                shards: vec_s(&["0/1"]),
            })
        );
    }

    #[test]
    fn render_mutation_plan_json_and_build_cargo_mutants_args_are_exact() {
        let plan = MutationPlan {
            mode: MutationMode::Diff,
            reason: "diff-scoped",
            shards: vec_s(&["0/2", "1/2"]),
        };
        let rendered = render_mutation_plan_json(&plan);
        assert_eq!(
            rendered,
            r#"{"mode":"diff","reason":"diff-scoped","shards":["0/2","1/2"]}"#
        );
        assert!(crate::evidence::parse_json_strict(&rendered).is_ok());

        let full_plan = MutationPlan {
            mode: MutationMode::Full,
            reason: "full-workspace-requested",
            shards: vec_s(&["0/1"]),
        };
        assert_eq!(
            render_mutation_plan_json(&full_plan),
            r#"{"mode":"full","reason":"full-workspace-requested","shards":["0/1"]}"#
        );

        let targets = vec_s(&["crates/munio-kernel/src/trust.rs"]);
        assert_eq!(
            build_cargo_mutants_args("/tmp/out", None, None, &targets),
            vec_s(&[
                "mutants",
                "--no-times",
                "--timeout",
                "60",
                "-o",
                "/tmp/out",
                "-f",
                "crates/munio-kernel/src/trust.rs",
            ])
        );
        assert_eq!(
            build_cargo_mutants_args(
                "/tmp/out",
                Some("1/4"),
                Some("/tmp/out/scope.diff"),
                &targets
            ),
            vec_s(&[
                "mutants",
                "--no-times",
                "--timeout",
                "60",
                "-o",
                "/tmp/out",
                "--shard",
                "1/4",
                "--sharding",
                "round-robin",
                "--in-diff",
                "/tmp/out/scope.diff",
                "-f",
                "crates/munio-kernel/src/trust.rs",
            ])
        );
    }
}

//! CLI argument parsing and validation decisions for `xtask` (`ADR-0006` decision scope).

use std::path::{Path, PathBuf};

/// Default round-robin shard count for diff-scoped pull request mutation runs.
pub(crate) const DEFAULT_PR_MUTANT_SHARDS: u32 = 8;
/// Default round-robin shard count for full-workspace mutation runs.
pub(crate) const DEFAULT_FULL_MUTANT_SHARDS: u32 = 64;
/// Upper bound on round-robin mutation shards accepted by `xtask verify-mutants`.
pub(crate) const MAX_MUTANT_SHARDS: u32 = 128;
/// Upper bound on round-robin Kani shards accepted by `xtask verify-kani`.
pub(crate) const MAX_KANI_SHARDS: u32 = 64;

/// Parsed arguments for `xtask verify-kani`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifyKaniArgs {
    pub(crate) root: PathBuf,
    pub(crate) shard: Option<(u32, u32)>,
}

/// Parsed arguments for `xtask verify-mutants`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifyMutantsArgs<'a> {
    pub(crate) root: PathBuf,
    pub(crate) shard: Option<&'a str>,
    pub(crate) diff_base: Option<&'a str>,
    pub(crate) plan: bool,
    pub(crate) diagnostics_file: Option<&'a str>,
    pub(crate) plan_file: Option<&'a str>,
    pub(crate) expected_plan_digest: Option<&'a str>,
    pub(crate) pr_shards: u32,
    pub(crate) full_shards: u32,
}

/// Parsed arguments for `xtask evidence-check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvidenceCheckArgs<'a> {
    pub(crate) root: PathBuf,
    pub(crate) expected_commit: &'a str,
    pub(crate) base_commit: Option<&'a str>,
    pub(crate) schema_only: bool,
    pub(crate) as_of_unix: Option<u64>,
    pub(crate) payload: Option<&'a str>,
    pub(crate) file: Option<&'a str>,
    pub(crate) exclude_identities: Vec<&'a str>,
}

/// Ruleset target kind verified by `xtask ruleset-drift`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RulesetDriftTarget {
    Branch,
    Tag,
}

/// Parsed arguments for `xtask ruleset-drift`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RulesetDriftArgs<'a> {
    pub(crate) root: PathBuf,
    pub(crate) target: RulesetDriftTarget,
    pub(crate) expected_path: &'a str,
    pub(crate) observed_path: &'a str,
}

/// Parsed arguments for `xtask deps-update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepsUpdateArgs<'a> {
    pub(crate) as_of: &'a str,
    pub(crate) min_age_days: u64,
}

/// Parsed arguments for `xtask ci`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CiArgs<'a> {
    pub(crate) root: PathBuf,
    pub(crate) tier: &'a str,
    pub(crate) bootstrap_tree_digest: Option<&'a str>,
}

/// Parsed arguments for `xtask hygiene`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HygieneArgs<'a> {
    pub(crate) root: PathBuf,
    pub(crate) rules_file: Option<&'a str>,
    pub(crate) extra_rules_file: Option<&'a str>,
    pub(crate) check_text: Option<&'a str>,
    pub(crate) check_text_file: Option<&'a str>,
    pub(crate) check_text_stdin: bool,
    pub(crate) check_git_range: Option<&'a str>,
}

/// Operating mode for `xtask notice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoticeMode {
    Check,
    Write,
}

/// Parsed arguments for `xtask notice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoticeArgs {
    pub(crate) root: PathBuf,
    pub(crate) mode: NoticeMode,
}

/// Operating mode for `xtask deps-age`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DepsAgeMode<'a> {
    Provision {
        pubtimes_out: &'a str,
        pubtimes_sha256_out: Option<&'a str>,
    },
    Check {
        pubtimes_file: &'a str,
        pubtimes_sha256: &'a str,
        advisory_db: Option<&'a str>,
    },
}

/// Parsed arguments for `xtask deps-age`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepsAgeArgs<'a> {
    pub(crate) root: PathBuf,
    pub(crate) diff_base: &'a str,
    pub(crate) mode: DepsAgeMode<'a>,
}

fn validate_sha256_hex(raw: &str, err_code: &str) -> Result<(), String> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(err_code.to_owned());
    }
    Ok(())
}

/// Validate a 64-character lowercase hexadecimal SHA-256 mutation plan digest.
pub(crate) fn validate_plan_digest(raw: &str) -> Result<(), String> {
    validate_sha256_hex(raw, "invalid-plan-digest")
}

/// Validate a 64-character lowercase hexadecimal SHA-256 publish-time snapshot digest.
pub(crate) fn validate_pubtimes_sha256(raw: &str) -> Result<(), String> {
    validate_sha256_hex(raw, "invalid-pubtimes-sha256")
}

/// Validate a single Git commit-ish argument passed to `--diff-base`.
pub(crate) fn validate_git_rev_arg(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.contains("..")
        || raw.contains(':')
        || raw.contains("@{")
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("invalid-diff-base-argument".to_owned());
    }
    Ok(())
}

fn parse_shard_count(raw: &str) -> Result<u32, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid-shard-count".to_owned());
    }
    let count = raw
        .parse::<u32>()
        .map_err(|_| "invalid-shard-count".to_owned())?;
    if count == 0 || count > MAX_MUTANT_SHARDS {
        return Err("invalid-shard-count".to_owned());
    }
    Ok(count)
}

/// Validate a canonical `<K>/<N>` Kani shard specification (`0 <= K < N <= MAX_KANI_SHARDS`,
/// canonical ASCII decimal without leading zeros).
pub(crate) fn parse_kani_shard(raw: &str) -> Result<(u32, u32), String> {
    let Some((k_str, n_str)) = raw.split_once('/') else {
        return Err("invalid-kani-shard".to_owned());
    };
    let k = k_str
        .parse::<u32>()
        .map_err(|_| "invalid-kani-shard".to_owned())?;
    let n = n_str
        .parse::<u32>()
        .map_err(|_| "invalid-kani-shard".to_owned())?;
    if n == 0 || n > MAX_KANI_SHARDS || k >= n || raw != format!("{k}/{n}") {
        return Err("invalid-kani-shard".to_owned());
    }
    Ok((k, n))
}

/// Parse arguments for `xtask verify-kani` (`--root`, `--shard`).
pub(crate) fn parse_verify_kani_args(
    args: &[String],
    default_root: &Path,
) -> Result<VerifyKaniArgs, String> {
    let mut root: Option<PathBuf> = None;
    let mut shard: Option<(u32, u32)> = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-root-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--shard" => {
                if shard.is_some() {
                    return Err("duplicate-shard-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-shard-argument")?;
                shard = Some(parse_kani_shard(val)?);
            }
            _ => return Err("unknown-flag".to_owned()),
        }
    }
    Ok(VerifyKaniArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        shard,
    })
}

/// Validate a `cargo mutants --shard <K/N>` specification (`0 <= K < N`, ASCII digits only).
pub(crate) fn validate_mutant_shard(raw: &str) -> Result<(), String> {
    let Some((k_str, n_str)) = raw.split_once('/') else {
        return Err("invalid-mutant-shard".to_owned());
    };
    if !k_str.bytes().all(|b| b.is_ascii_digit()) || !n_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid-mutant-shard".to_owned());
    }
    let k = k_str
        .parse::<u32>()
        .map_err(|_| "invalid-mutant-shard".to_owned())?;
    let n = n_str
        .parse::<u32>()
        .map_err(|_| "invalid-mutant-shard".to_owned())?;
    if k >= n {
        return Err("invalid-mutant-shard".to_owned());
    }
    Ok(())
}

/// Validate an optional positive integer tightening override against a policy ceiling.
pub(crate) fn validate_tightening_override(
    var: &str,
    raw: Option<&str>,
    ceiling: u64,
) -> Result<u64, String> {
    let Some(raw) = raw else {
        return Ok(ceiling);
    };
    let parsed = raw
        .parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("blocked: invalid positive integer for {var}: `{raw}`"))?;
    if parsed > ceiling {
        return Err(format!(
            "blocked: {var} ({parsed}) exceeds ci/gates.toml policy ceiling ({ceiling})"
        ));
    }
    Ok(parsed)
}

/// Resolve an input path relative to `root` when relative, or preserve it unchanged when absolute.
pub(crate) fn resolve_input_path(root: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn next_non_flag<'a>(
    iter: &mut std::slice::Iter<'a, String>,
    missing_err: &str,
) -> Result<&'a str, String> {
    let Some(val) = iter.next().map(String::as_str) else {
        return Err(missing_err.to_owned());
    };
    if val.starts_with("--") {
        return Err(missing_err.to_owned());
    }
    Ok(val)
}

/// Parse arguments for subcommands that accept only `--root <dir>`.
pub(crate) fn parse_root_only_args(
    args: &[String],
    default_root: &Path,
) -> Result<PathBuf, String> {
    let mut root: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-root-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            _ => return Err("unknown-flag".to_owned()),
        }
    }
    Ok(root.unwrap_or_else(|| default_root.to_path_buf()))
}

/// Parse arguments for `xtask verify-mutants` (`--root`, `--shard`, `--diff-base`, `--plan`,
/// `--diagnostics-file`, `--plan-file`, `--expected-plan-digest`, `--pr-shards`, `--full-shards`).
pub(crate) fn parse_verify_mutants_args<'a>(
    args: &'a [String],
    default_root: &Path,
) -> Result<VerifyMutantsArgs<'a>, String> {
    let mut root: Option<PathBuf> = None;
    let mut shard: Option<&'a str> = None;
    let mut diff_base: Option<&'a str> = None;
    let mut plan = false;
    let mut diagnostics_file: Option<&'a str> = None;
    let mut plan_file: Option<&'a str> = None;
    let mut expected_plan_digest: Option<&'a str> = None;
    let mut pr_shards: Option<u32> = None;
    let mut full_shards: Option<u32> = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-root-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--shard" => {
                if shard.is_some() {
                    return Err("duplicate-shard-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-shard-argument")?;
                validate_mutant_shard(val)?;
                shard = Some(val);
            }
            "--diff-base" => {
                if diff_base.is_some() {
                    return Err("duplicate-diff-base-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-diff-base-argument")?;
                validate_git_rev_arg(val)?;
                diff_base = Some(val);
            }
            "--plan" => {
                if plan {
                    return Err("duplicate-plan-flag".to_owned());
                }
                plan = true;
            }
            "--diagnostics-file" => {
                if diagnostics_file.is_some() {
                    return Err("duplicate-diagnostics-file-flag".to_owned());
                }
                diagnostics_file = Some(next_non_flag(
                    &mut iter,
                    "missing-diagnostics-file-argument",
                )?);
            }
            "--plan-file" => {
                if plan_file.is_some() {
                    return Err("duplicate-plan-file-flag".to_owned());
                }
                plan_file = Some(next_non_flag(&mut iter, "missing-plan-file-argument")?);
            }
            "--expected-plan-digest" => {
                if expected_plan_digest.is_some() {
                    return Err("duplicate-expected-plan-digest-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-expected-plan-digest-argument")?;
                validate_plan_digest(val)?;
                expected_plan_digest = Some(val);
            }
            "--pr-shards" => {
                if pr_shards.is_some() {
                    return Err("duplicate-pr-shards-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-pr-shards-argument")?;
                pr_shards = Some(parse_shard_count(val)?);
            }
            "--full-shards" => {
                if full_shards.is_some() {
                    return Err("duplicate-full-shards-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-full-shards-argument")?;
                full_shards = Some(parse_shard_count(val)?);
            }
            _ => return Err("unknown-flag".to_owned()),
        }
    }
    if plan_file.is_some() != expected_plan_digest.is_some() {
        return Err("plan-file-and-digest-must-pair".to_owned());
    }
    if plan && (shard.is_some() || plan_file.is_some()) {
        return Err("conflicting-verify-mutants-flags".to_owned());
    }
    if !plan && diff_base.is_some() {
        return Err("diff-base-requires-plan".to_owned());
    }
    if !plan && diagnostics_file.is_some() {
        return Err("diagnostics-file-requires-plan".to_owned());
    }
    if !plan && (pr_shards.is_some() || full_shards.is_some()) {
        return Err("shard-count-requires-plan".to_owned());
    }
    if plan_file.is_some() && shard.is_none() {
        return Err("plan-file-requires-shard".to_owned());
    }
    let pr_shards_val = pr_shards.unwrap_or(DEFAULT_PR_MUTANT_SHARDS);
    let full_shards_val = full_shards.unwrap_or(DEFAULT_FULL_MUTANT_SHARDS);
    if pr_shards_val > full_shards_val {
        return Err("invalid-shard-count".to_owned());
    }
    Ok(VerifyMutantsArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        shard,
        diff_base,
        plan,
        diagnostics_file,
        plan_file,
        expected_plan_digest,
        pr_shards: pr_shards_val,
        full_shards: full_shards_val,
    })
}

fn is_known_evidence_check_flag(val: &str) -> bool {
    matches!(
        val,
        "--root"
            | "--expected-commit"
            | "--base-commit"
            | "--schema-only"
            | "--as-of-unix"
            | "--payload"
            | "--file"
            | "--exclude-identity"
    )
}

/// Parse and validate arguments for `xtask evidence-check`, enforcing `--as-of-unix` restriction
/// to `--schema-only`, exclusive input modes, and required commit binding.
pub(crate) fn parse_evidence_check_args<'a>(
    args: &'a [String],
    default_root: &Path,
) -> Result<EvidenceCheckArgs<'a>, String> {
    let mut root: Option<PathBuf> = None;
    let mut expected_commit: Option<&'a str> = None;
    let mut base_commit: Option<&'a str> = None;
    let mut schema_only = false;
    let mut raw_as_of_unix: Option<&'a str> = None;
    let mut payload: Option<&'a str> = None;
    let mut file: Option<&'a str> = None;
    let mut exclude_identities: Vec<&'a str> = Vec::new();
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--expected-commit" => {
                if expected_commit.is_some() {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                expected_commit = Some(next_non_flag(&mut iter, "missing-expected-commit")?);
            }
            "--base-commit" => {
                if base_commit.is_some() {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                base_commit = Some(next_non_flag(&mut iter, "missing-base-commit")?);
            }
            "--schema-only" => {
                if schema_only {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                schema_only = true;
            }
            "--as-of-unix" => {
                if raw_as_of_unix.is_some() {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                raw_as_of_unix = Some(next_non_flag(&mut iter, "missing-as-of-unix-argument")?);
            }
            "--payload" => {
                if payload.is_some() {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                let Some(val) = iter.next().map(String::as_str) else {
                    return Err("missing-evidence-input".to_owned());
                };
                if is_known_evidence_check_flag(val) {
                    return Err("missing-evidence-input".to_owned());
                }
                payload = Some(val);
            }
            "--file" => {
                if file.is_some() {
                    return Err("duplicate-evidence-check-flag".to_owned());
                }
                file = Some(next_non_flag(&mut iter, "missing-evidence-input")?);
            }
            "--exclude-identity" => {
                exclude_identities.push(next_non_flag(
                    &mut iter,
                    "missing-exclude-identity-argument",
                )?);
            }
            _ => return Err("unknown-evidence-check-flag".to_owned()),
        }
    }

    let expected_commit = expected_commit.ok_or_else(|| "missing-expected-commit".to_owned())?;
    if payload.is_some() && file.is_some() {
        return Err("conflicting-evidence-input".to_owned());
    }
    let as_of_unix = match raw_as_of_unix {
        Some(_) if !schema_only => return Err("as-of-unix-requires-schema-only".to_owned()),
        Some(raw) => Some(
            raw.parse::<u64>()
                .map_err(|_| "invalid-as-of-unix".to_owned())?,
        ),
        None => None,
    };
    if payload.is_none() && file.is_none() {
        return Err("missing-evidence-input".to_owned());
    }

    Ok(EvidenceCheckArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        expected_commit,
        base_commit,
        schema_only,
        as_of_unix,
        payload,
        file,
        exclude_identities,
    })
}

/// Parse arguments for `xtask ruleset-drift`.
pub(crate) fn parse_ruleset_drift_args<'a>(
    args: &'a [String],
    default_root: &Path,
) -> Result<RulesetDriftArgs<'a>, String> {
    let mut root: Option<PathBuf> = None;
    let mut target: Option<RulesetDriftTarget> = None;
    let mut expected_path: Option<&'a str> = None;
    let mut observed_path: Option<&'a str> = None;
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-ruleset-drift-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--target" => {
                if target.is_some() {
                    return Err("duplicate-ruleset-drift-flag".to_owned());
                }
                let raw = next_non_flag(&mut iter, "missing-ruleset-drift-target")?;
                target = Some(match raw {
                    "branch" => RulesetDriftTarget::Branch,
                    "tag" => RulesetDriftTarget::Tag,
                    _ => return Err("invalid-ruleset-drift-target".to_owned()),
                });
            }
            "--expected" => {
                if expected_path.is_some() {
                    return Err("duplicate-ruleset-drift-flag".to_owned());
                }
                expected_path = Some(next_non_flag(&mut iter, "missing-expected-ruleset-path")?);
            }
            "--observed" => {
                if observed_path.is_some() {
                    return Err("duplicate-ruleset-drift-flag".to_owned());
                }
                observed_path = Some(next_non_flag(&mut iter, "missing-observed-ruleset-path")?);
            }
            _ => return Err("unknown-ruleset-drift-flag".to_owned()),
        }
    }

    Ok(RulesetDriftArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        target: target.ok_or_else(|| "missing-ruleset-drift-target".to_owned())?,
        expected_path: expected_path.ok_or_else(|| "missing-expected-ruleset-path".to_owned())?,
        observed_path: observed_path.ok_or_else(|| "missing-observed-ruleset-path".to_owned())?,
    })
}

/// Parse arguments for `xtask deps-update`.
pub(crate) fn parse_deps_update_args<'a>(args: &'a [String]) -> Result<DepsUpdateArgs<'a>, String> {
    let mut plan = false;
    let mut as_of: Option<&'a str> = None;
    let mut min_age: Option<&'a str> = None;
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--plan" => {
                if plan {
                    return Err("duplicate-deps-update-flag".to_owned());
                }
                plan = true;
            }
            "--as-of" => {
                if as_of.is_some() {
                    return Err("duplicate-deps-update-flag".to_owned());
                }
                as_of = Some(next_non_flag(&mut iter, "missing-as-of-argument")?);
            }
            "--min-age-days" => {
                if min_age.is_some() {
                    return Err("duplicate-deps-update-flag".to_owned());
                }
                min_age = Some(next_non_flag(&mut iter, "missing-min-age-days-argument")?);
            }
            _ => return Err("unknown-deps-update-flag".to_owned()),
        }
    }

    if !plan {
        return Err("deps-update-requires-plan-flag".to_owned());
    }
    let as_of = as_of.ok_or_else(|| "missing-as-of-argument".to_owned())?;
    let min_age_days = match min_age {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| "invalid-minimum-publish-age".to_owned())?,
        None => 7,
    };
    Ok(DepsUpdateArgs {
        as_of,
        min_age_days,
    })
}

/// Parse arguments for `xtask ci`.
pub(crate) fn parse_ci_args<'a>(
    args: &'a [String],
    default_root: &Path,
) -> Result<CiArgs<'a>, String> {
    let mut root: Option<PathBuf> = None;
    let mut tier: Option<&'a str> = None;
    let mut bootstrap_tree_digest: Option<&'a str> = None;
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-ci-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--tier" => {
                if tier.is_some() {
                    return Err("duplicate-ci-flag".to_owned());
                }
                tier = Some(next_non_flag(&mut iter, "missing-tier-argument")?);
            }
            "--bootstrap-tree-digest" => {
                if bootstrap_tree_digest.is_some() {
                    return Err("duplicate-ci-flag".to_owned());
                }
                bootstrap_tree_digest = Some(next_non_flag(
                    &mut iter,
                    "missing-bootstrap-tree-digest-argument",
                )?);
            }
            _ => return Err("unknown-ci-flag".to_owned()),
        }
    }

    Ok(CiArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        tier: tier.unwrap_or("fast"),
        bootstrap_tree_digest,
    })
}

fn is_known_hygiene_flag(val: &str) -> bool {
    matches!(
        val,
        "--root"
            | "--rules-file"
            | "--extra-rules-file"
            | "--check-text"
            | "--check-text-file"
            | "--check-text-stdin"
            | "--check-git-range"
    )
}

fn next_hygiene_val<'a>(
    iter: &mut std::slice::Iter<'a, String>,
    missing_err: &str,
) -> Result<&'a str, String> {
    let Some(val) = iter.next().map(String::as_str) else {
        return Err(missing_err.to_owned());
    };
    if is_known_hygiene_flag(val) {
        return Err(missing_err.to_owned());
    }
    Ok(val)
}

/// Parse arguments for `xtask hygiene`, enforcing strict mutual exclusivity across all input modes.
pub(crate) fn parse_hygiene_args<'a>(
    args: &'a [String],
    default_root: &Path,
) -> Result<HygieneArgs<'a>, String> {
    let mut root: Option<PathBuf> = None;
    let mut rules_file: Option<&'a str> = None;
    let mut extra_rules_file: Option<&'a str> = None;
    let mut check_text: Option<&'a str> = None;
    let mut check_text_file: Option<&'a str> = None;
    let mut check_text_stdin = false;
    let mut check_git_range: Option<&'a str> = None;
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                root = Some(PathBuf::from(next_hygiene_val(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--rules-file" => {
                if rules_file.is_some() {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                rules_file = Some(next_hygiene_val(&mut iter, "missing-rules-file-argument")?);
            }
            "--extra-rules-file" => {
                if extra_rules_file.is_some() {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                extra_rules_file = Some(next_hygiene_val(
                    &mut iter,
                    "missing-extra-rules-file-argument",
                )?);
            }
            "--check-text" => {
                if check_text.is_some() {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                check_text = Some(next_hygiene_val(&mut iter, "missing-check-text-argument")?);
            }
            "--check-text-file" => {
                if check_text_file.is_some() {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                check_text_file = Some(next_hygiene_val(
                    &mut iter,
                    "missing-check-text-file-argument",
                )?);
            }
            "--check-text-stdin" => {
                if check_text_stdin {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                check_text_stdin = true;
            }
            "--check-git-range" => {
                if check_git_range.is_some() {
                    return Err("duplicate-hygiene-flag".to_owned());
                }
                check_git_range = Some(next_hygiene_val(&mut iter, "missing-git-range-argument")?);
            }
            _ => return Err("unknown-hygiene-flag".to_owned()),
        }
    }

    let active_modes = usize::from(check_text.is_some())
        + usize::from(check_text_file.is_some())
        + usize::from(check_text_stdin)
        + usize::from(check_git_range.is_some());
    if active_modes > 1 {
        return Err("conflicting-hygiene-modes".to_owned());
    }

    Ok(HygieneArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        rules_file,
        extra_rules_file,
        check_text,
        check_text_file,
        check_text_stdin,
        check_git_range,
    })
}

/// Parse arguments for `xtask notice` (`--root <dir>`, exactly one of `--check` or `--write`).
pub(crate) fn parse_notice_args(
    args: &[String],
    default_root: &Path,
) -> Result<NoticeArgs, String> {
    let mut root: Option<PathBuf> = None;
    let mut check = false;
    let mut write = false;
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-notice-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--check" => {
                if check {
                    return Err("duplicate-notice-flag".to_owned());
                }
                check = true;
            }
            "--write" => {
                if write {
                    return Err("duplicate-notice-flag".to_owned());
                }
                write = true;
            }
            _ => return Err("unknown-notice-flag".to_owned()),
        }
    }

    let mode = match (check, write) {
        (true, false) => NoticeMode::Check,
        (false, true) => NoticeMode::Write,
        (true, true) => return Err("conflicting-notice-modes".to_owned()),
        (false, false) => return Err("missing-notice-mode".to_owned()),
    };

    Ok(NoticeArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        mode,
    })
}

/// Parse arguments for `xtask deps-age` (`--root <dir>`, required `--diff-base <rev>`, and
/// mutually exclusive `--provision --pubtimes-out <path> [--pubtimes-sha256-out <path>]` vs
/// `--check --offline --pubtimes-file <path> --pubtimes-sha256 <64-hex> [--advisory-db <path>]`).
pub(crate) fn parse_deps_age_args<'a>(
    args: &'a [String],
    default_root: &Path,
) -> Result<DepsAgeArgs<'a>, String> {
    let mut root: Option<PathBuf> = None;
    let mut diff_base: Option<&'a str> = None;
    let mut check = false;
    let mut provision = false;
    let mut offline = false;
    let mut pubtimes_file: Option<&'a str> = None;
    let mut pubtimes_sha256: Option<&'a str> = None;
    let mut advisory_db: Option<&'a str> = None;
    let mut pubtimes_out: Option<&'a str> = None;
    let mut pubtimes_sha256_out: Option<&'a str> = None;
    let mut iter = args.iter();

    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                root = Some(PathBuf::from(next_non_flag(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--diff-base" => {
                if diff_base.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-diff-base-argument")?;
                validate_git_rev_arg(val)?;
                diff_base = Some(val);
            }
            "--check" => {
                if check {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                check = true;
            }
            "--provision" => {
                if provision {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                provision = true;
            }
            "--offline" => {
                if offline {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                offline = true;
            }
            "--pubtimes-file" => {
                if pubtimes_file.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                pubtimes_file = Some(next_non_flag(&mut iter, "missing-pubtimes-file-argument")?);
            }
            "--pubtimes-sha256" => {
                if pubtimes_sha256.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                let val = next_non_flag(&mut iter, "missing-pubtimes-sha256-argument")?;
                validate_pubtimes_sha256(val)?;
                pubtimes_sha256 = Some(val);
            }
            "--advisory-db" => {
                if advisory_db.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                advisory_db = Some(next_non_flag(&mut iter, "missing-advisory-db-argument")?);
            }
            "--pubtimes-out" => {
                if pubtimes_out.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                pubtimes_out = Some(next_non_flag(&mut iter, "missing-pubtimes-out-argument")?);
            }
            "--pubtimes-sha256-out" => {
                if pubtimes_sha256_out.is_some() {
                    return Err("duplicate-deps-age-flag".to_owned());
                }
                pubtimes_sha256_out = Some(next_non_flag(
                    &mut iter,
                    "missing-pubtimes-sha256-out-argument",
                )?);
            }
            _ => return Err("unknown-deps-age-flag".to_owned()),
        }
    }

    let mode = match (check, provision) {
        (true, false) => {
            if pubtimes_out.is_some() {
                return Err("pubtimes-out-requires-provision-mode".to_owned());
            }
            if pubtimes_sha256_out.is_some() {
                return Err("pubtimes-sha256-out-requires-provision-mode".to_owned());
            }
            if !offline {
                return Err("check-requires-offline".to_owned());
            }
            let pubtimes_file =
                pubtimes_file.ok_or_else(|| "missing-pubtimes-file-argument".to_owned())?;
            let pubtimes_sha256 =
                pubtimes_sha256.ok_or_else(|| "missing-pubtimes-sha256-argument".to_owned())?;
            DepsAgeMode::Check {
                pubtimes_file,
                pubtimes_sha256,
                advisory_db,
            }
        }
        (false, true) => {
            if offline {
                return Err("offline-requires-check-mode".to_owned());
            }
            if pubtimes_file.is_some() {
                return Err("pubtimes-file-requires-check-mode".to_owned());
            }
            if pubtimes_sha256.is_some() {
                return Err("pubtimes-sha256-requires-check-mode".to_owned());
            }
            if advisory_db.is_some() {
                return Err("advisory-db-requires-check-mode".to_owned());
            }
            let out = pubtimes_out.ok_or_else(|| "missing-pubtimes-out-argument".to_owned())?;
            DepsAgeMode::Provision {
                pubtimes_out: out,
                pubtimes_sha256_out,
            }
        }
        (true, true) => return Err("conflicting-deps-age-modes".to_owned()),
        (false, false) => return Err("missing-deps-age-mode".to_owned()),
    };

    let diff_base = diff_base.ok_or_else(|| "missing-diff-base-argument".to_owned())?;
    Ok(DepsAgeArgs {
        root: root.unwrap_or_else(|| default_root.to_path_buf()),
        diff_base,
        mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn validate_mutant_shard_accepts_valid_and_rejects_malformed() {
        assert_eq!(validate_mutant_shard("0/1"), Ok(()));
        assert_eq!(validate_mutant_shard("0/12"), Ok(()));
        assert_eq!(validate_mutant_shard("11/12"), Ok(()));
        for bad in [
            "",
            "0",
            "0/",
            "/12",
            "0/0",
            "12/12",
            "13/12",
            "-1/12",
            "+0/12",
            "0/+12",
            "0/12/1",
            "a/12",
            "0/b",
            " 0/12",
            "0/12 ",
            "99999999999999/999999999999999",
            "0/999999999999999",
        ] {
            assert_eq!(
                validate_mutant_shard(bad),
                Err("invalid-mutant-shard".to_owned()),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn resolve_input_path_handles_relative_and_absolute_paths() {
        let root = Path::new("/workspace/repo");
        assert_eq!(
            resolve_input_path(root, "ci/rules.toml"),
            PathBuf::from("/workspace/repo/ci/rules.toml")
        );
        assert_eq!(
            resolve_input_path(root, "/etc/rules.toml"),
            PathBuf::from("/etc/rules.toml")
        );
    }

    #[test]
    fn parse_root_only_and_verify_mutants_args_enforce_all_constraints() {
        let def = Path::new("/default");
        assert_eq!(
            parse_root_only_args(&[], def),
            Ok(PathBuf::from("/default"))
        );
        assert_eq!(
            parse_root_only_args(&vec_s(&["--root", "/custom"]), def),
            Ok(PathBuf::from("/custom"))
        );
        assert_eq!(
            parse_root_only_args(&vec_s(&["--root"]), def),
            Err("missing-root-argument".to_owned())
        );
        assert_eq!(
            parse_root_only_args(&vec_s(&["--root", "--other"]), def),
            Err("missing-root-argument".to_owned())
        );
        assert_eq!(
            parse_root_only_args(&vec_s(&["--root", "/a", "--root", "/b"]), def),
            Err("duplicate-root-flag".to_owned())
        );
        assert_eq!(
            parse_root_only_args(&vec_s(&["--bogus"]), def),
            Err("unknown-flag".to_owned())
        );

        let valid_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(validate_plan_digest(valid_digest), Ok(()));
        for bad_digest in [
            "",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde/",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde:",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde`",
        ] {
            assert_eq!(
                validate_plan_digest(bad_digest),
                Err("invalid-plan-digest".to_owned()),
                "validate_plan_digest({bad_digest:?})"
            );
        }

        assert_eq!(DEFAULT_PR_MUTANT_SHARDS, 8);
        assert_eq!(DEFAULT_FULL_MUTANT_SHARDS, 64);
        assert_eq!(MAX_MUTANT_SHARDS, 128);
        assert_eq!(
            parse_verify_mutants_args(&[], def),
            Ok(VerifyMutantsArgs {
                root: PathBuf::from("/default"),
                shard: None,
                diff_base: None,
                plan: false,
                diagnostics_file: None,
                plan_file: None,
                expected_plan_digest: None,
                pr_shards: 8,
                full_shards: 64,
            })
        );
        assert_eq!(
            parse_verify_mutants_args(
                &vec_s(&[
                    "--root",
                    "/repo",
                    "--shard",
                    "0/4",
                    "--plan-file",
                    "/tmp/plan.json",
                    "--expected-plan-digest",
                    valid_digest,
                ]),
                def,
            ),
            Ok(VerifyMutantsArgs {
                root: PathBuf::from("/repo"),
                shard: Some("0/4"),
                diff_base: None,
                plan: false,
                diagnostics_file: None,
                plan_file: Some("/tmp/plan.json"),
                expected_plan_digest: Some(valid_digest),
                pr_shards: DEFAULT_PR_MUTANT_SHARDS,
                full_shards: DEFAULT_FULL_MUTANT_SHARDS,
            })
        );
        assert_eq!(
            parse_verify_mutants_args(&vec_s(&["--shard", "11/12"]), def),
            Ok(VerifyMutantsArgs {
                root: PathBuf::from("/default"),
                shard: Some("11/12"),
                diff_base: None,
                plan: false,
                diagnostics_file: None,
                plan_file: None,
                expected_plan_digest: None,
                pr_shards: DEFAULT_PR_MUTANT_SHARDS,
                full_shards: DEFAULT_FULL_MUTANT_SHARDS,
            })
        );
        assert_eq!(
            parse_verify_mutants_args(
                &vec_s(&[
                    "--plan",
                    "--diff-base",
                    "0123456789abcdef0123456789abcdef01234567",
                    "--diagnostics-file",
                    "/tmp/mutation-plan-diagnostics.json",
                    "--pr-shards",
                    "4",
                    "--full-shards",
                    "128",
                ]),
                def,
            ),
            Ok(VerifyMutantsArgs {
                root: PathBuf::from("/default"),
                shard: None,
                diff_base: Some("0123456789abcdef0123456789abcdef01234567"),
                plan: true,
                diagnostics_file: Some("/tmp/mutation-plan-diagnostics.json"),
                plan_file: None,
                expected_plan_digest: None,
                pr_shards: 4,
                full_shards: 128,
            })
        );
        assert_eq!(
            parse_verify_mutants_args(
                &vec_s(&["--plan", "--pr-shards", "4", "--full-shards", "4"]),
                def,
            ),
            Ok(VerifyMutantsArgs {
                root: PathBuf::from("/default"),
                shard: None,
                diff_base: None,
                plan: true,
                diagnostics_file: None,
                plan_file: None,
                expected_plan_digest: None,
                pr_shards: 4,
                full_shards: 4,
            })
        );
        assert_eq!(validate_git_rev_arg("origin/main"), Ok(()));
        assert_eq!(validate_git_rev_arg("HEAD~1"), Ok(()));
        for bad_rev in [
            "",
            "-HEAD",
            "--all",
            "a..b",
            "HEAD:Cargo.lock",
            "HEAD@{0}",
            "main@{yesterday}",
            "origin main",
            "origin\nmain",
            "origin\x00main",
        ] {
            assert_eq!(
                validate_git_rev_arg(bad_rev),
                Err("invalid-diff-base-argument".to_owned()),
                "validate_git_rev_arg({bad_rev:?})"
            );
        }
        for (args, expected) in [
            (vec_s(&["--root"]), "missing-root-argument"),
            (vec_s(&["--root", "--shard"]), "missing-root-argument"),
            (
                vec_s(&["--root", "/a", "--root", "/b"]),
                "duplicate-root-flag",
            ),
            (vec_s(&["--shard"]), "missing-shard-argument"),
            (vec_s(&["--shard", "--root"]), "missing-shard-argument"),
            (
                vec_s(&["--shard", "0/12", "--shard", "1/12"]),
                "duplicate-shard-flag",
            ),
            (vec_s(&["--shard", "+0/12"]), "invalid-mutant-shard"),
            (vec_s(&["--shard", "0/+12"]), "invalid-mutant-shard"),
            (vec_s(&["--shard", "12/12"]), "invalid-mutant-shard"),
            (vec_s(&["--diff-base"]), "missing-diff-base-argument"),
            (
                vec_s(&["--diff-base", "--plan"]),
                "missing-diff-base-argument",
            ),
            (
                vec_s(&["--diff-base", "main", "--diff-base", "HEAD"]),
                "duplicate-diff-base-flag",
            ),
            (
                vec_s(&["--diff-base", "-bad"]),
                "invalid-diff-base-argument",
            ),
            (
                vec_s(&["--diff-base", "a..b"]),
                "invalid-diff-base-argument",
            ),
            (vec_s(&["--plan", "--plan"]), "duplicate-plan-flag"),
            (
                vec_s(&["--plan", "--diagnostics-file"]),
                "missing-diagnostics-file-argument",
            ),
            (
                vec_s(&["--plan", "--diagnostics-file", "--diff-base"]),
                "missing-diagnostics-file-argument",
            ),
            (
                vec_s(&[
                    "--plan",
                    "--diagnostics-file",
                    "/tmp/a.json",
                    "--diagnostics-file",
                    "/tmp/b.json",
                ]),
                "duplicate-diagnostics-file-flag",
            ),
            (
                vec_s(&["--diagnostics-file", "/tmp/diag.json"]),
                "diagnostics-file-requires-plan",
            ),
            (vec_s(&["--plan-file"]), "missing-plan-file-argument"),
            (
                vec_s(&["--plan-file", "--shard"]),
                "missing-plan-file-argument",
            ),
            (
                vec_s(&["--plan-file", "/a", "--plan-file", "/b"]),
                "duplicate-plan-file-flag",
            ),
            (
                vec_s(&["--expected-plan-digest"]),
                "missing-expected-plan-digest-argument",
            ),
            (
                vec_s(&["--expected-plan-digest", "--shard"]),
                "missing-expected-plan-digest-argument",
            ),
            (
                vec_s(&[
                    "--expected-plan-digest",
                    valid_digest,
                    "--expected-plan-digest",
                    valid_digest,
                ]),
                "duplicate-expected-plan-digest-flag",
            ),
            (
                vec_s(&["--expected-plan-digest", "not-a-sha256"]),
                "invalid-plan-digest",
            ),
            (
                vec_s(&["--plan-file", "/tmp/plan.json", "--shard", "0/4"]),
                "plan-file-and-digest-must-pair",
            ),
            (
                vec_s(&["--expected-plan-digest", valid_digest, "--shard", "0/4"]),
                "plan-file-and-digest-must-pair",
            ),
            (
                vec_s(&["--plan", "--shard", "0/4"]),
                "conflicting-verify-mutants-flags",
            ),
            (
                vec_s(&[
                    "--plan",
                    "--plan-file",
                    "/tmp/plan.json",
                    "--expected-plan-digest",
                    valid_digest,
                ]),
                "conflicting-verify-mutants-flags",
            ),
            (
                vec_s(&["--diff-base", "origin/main"]),
                "diff-base-requires-plan",
            ),
            (
                vec_s(&[
                    "--plan-file",
                    "/tmp/plan.json",
                    "--expected-plan-digest",
                    valid_digest,
                ]),
                "plan-file-requires-shard",
            ),
            (vec_s(&["--pr-shards"]), "missing-pr-shards-argument"),
            (
                vec_s(&["--pr-shards", "--plan"]),
                "missing-pr-shards-argument",
            ),
            (
                vec_s(&["--plan", "--pr-shards", "2", "--pr-shards", "4"]),
                "duplicate-pr-shards-flag",
            ),
            (vec_s(&["--plan", "--pr-shards", ""]), "invalid-shard-count"),
            (
                vec_s(&["--plan", "--pr-shards", "+4"]),
                "invalid-shard-count",
            ),
            (
                vec_s(&["--plan", "--pr-shards", "0"]),
                "invalid-shard-count",
            ),
            (
                vec_s(&["--plan", "--pr-shards", "129"]),
                "invalid-shard-count",
            ),
            (
                vec_s(&["--plan", "--pr-shards", "999999999999999"]),
                "invalid-shard-count",
            ),
            (vec_s(&["--full-shards"]), "missing-full-shards-argument"),
            (
                vec_s(&["--full-shards", "--plan"]),
                "missing-full-shards-argument",
            ),
            (
                vec_s(&["--plan", "--full-shards", "8", "--full-shards", "12"]),
                "duplicate-full-shards-flag",
            ),
            (
                vec_s(&["--plan", "--full-shards", "0"]),
                "invalid-shard-count",
            ),
            (
                vec_s(&["--plan", "--full-shards", "129"]),
                "invalid-shard-count",
            ),
            (vec_s(&["--pr-shards", "4"]), "shard-count-requires-plan"),
            (vec_s(&["--full-shards", "12"]), "shard-count-requires-plan"),
            (
                vec_s(&["--plan", "--pr-shards", "13", "--full-shards", "12"]),
                "invalid-shard-count",
            ),
            (vec_s(&["--unknown"]), "unknown-flag"),
        ] {
            assert_eq!(
                parse_verify_mutants_args(&args, def),
                Err(expected.to_owned()),
                "verify-mutants({args:?})"
            );
        }
    }

    #[test]
    fn parse_verify_kani_args_validates_root_and_canonical_shards() {
        let def = Path::new("/default");
        assert_eq!(
            parse_verify_kani_args(&[], def),
            Ok(VerifyKaniArgs {
                root: def.to_path_buf(),
                shard: None,
            })
        );
        assert_eq!(
            parse_verify_kani_args(&vec_s(&["--root", "/repo", "--shard", "0/8"]), def),
            Ok(VerifyKaniArgs {
                root: PathBuf::from("/repo"),
                shard: Some((0, 8)),
            })
        );
        assert_eq!(
            parse_verify_kani_args(&vec_s(&["--shard", "63/64"]), def),
            Ok(VerifyKaniArgs {
                root: def.to_path_buf(),
                shard: Some((63, 64)),
            })
        );
        for (args, expected) in [
            (vec_s(&["--root"]), "missing-root-argument"),
            (vec_s(&["--root", "--shard"]), "missing-root-argument"),
            (
                vec_s(&["--root", "/a", "--root", "/b"]),
                "duplicate-root-flag",
            ),
            (vec_s(&["--shard"]), "missing-shard-argument"),
            (vec_s(&["--shard", "--root"]), "missing-shard-argument"),
            (
                vec_s(&["--shard", "0/4", "--shard", "1/4"]),
                "duplicate-shard-flag",
            ),
            (vec_s(&["--shard", "0"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "/4"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "0/"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "0/0"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "4/4"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "5/4"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "0/65"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "00/8"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "0/08"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "-1/4"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "a/4"]), "invalid-kani-shard"),
            (vec_s(&["--shard", "0/b"]), "invalid-kani-shard"),
            (
                vec_s(&["--shard", "999999999999999/4"]),
                "invalid-kani-shard",
            ),
            (
                vec_s(&["--shard", "0/999999999999999"]),
                "invalid-kani-shard",
            ),
            (vec_s(&["--unknown"]), "unknown-flag"),
        ] {
            assert_eq!(
                parse_verify_kani_args(&args, def),
                Err(expected.to_owned()),
                "verify-kani({args:?})"
            );
        }
    }

    #[test]
    fn parse_evidence_check_args_enforces_schema_only_as_of_unix_and_all_flags() {
        let def = Path::new("/default");
        let full = vec_s(&[
            "--root",
            "/repo",
            "--expected-commit",
            "abc123",
            "--base-commit",
            "def456",
            "--schema-only",
            "--as-of-unix",
            "1700000500",
            "--payload",
            "--not-a-known-flag-payload",
            "--exclude-identity",
            "alice@example.org",
            "--exclude-identity",
            "bob@example.org",
        ]);
        assert_eq!(
            parse_evidence_check_args(&full, def),
            Ok(EvidenceCheckArgs {
                root: PathBuf::from("/repo"),
                expected_commit: "abc123",
                base_commit: Some("def456"),
                schema_only: true,
                as_of_unix: Some(1_700_000_500),
                payload: Some("--not-a-known-flag-payload"),
                file: None,
                exclude_identities: vec!["alice@example.org", "bob@example.org"],
            })
        );

        let file_only = vec_s(&["--expected-commit", "abc123", "--file", "ev.json"]);
        assert_eq!(
            parse_evidence_check_args(&file_only, def),
            Ok(EvidenceCheckArgs {
                root: PathBuf::from("/default"),
                expected_commit: "abc123",
                base_commit: None,
                schema_only: false,
                as_of_unix: None,
                payload: None,
                file: Some("ev.json"),
                exclude_identities: Vec::new(),
            })
        );

        for known_flag in [
            "--root",
            "--expected-commit",
            "--base-commit",
            "--schema-only",
            "--as-of-unix",
            "--payload",
            "--file",
            "--exclude-identity",
        ] {
            assert_eq!(
                parse_evidence_check_args(
                    &vec_s(&["--expected-commit", "abc", "--payload", known_flag]),
                    def,
                ),
                Err("missing-evidence-input".to_owned()),
                "payload followed by known flag `{known_flag}`"
            );
        }

        for (args, expected) in [
            (vec_s(&["--root"]), "missing-root-argument"),
            (
                vec_s(&["--root", "/a", "--root", "/b"]),
                "duplicate-evidence-check-flag",
            ),
            (vec_s(&["--expected-commit"]), "missing-expected-commit"),
            (
                vec_s(&["--expected-commit", "a", "--expected-commit", "b"]),
                "duplicate-evidence-check-flag",
            ),
            (vec_s(&["--base-commit"]), "missing-base-commit"),
            (
                vec_s(&["--base-commit", "a", "--base-commit", "b"]),
                "duplicate-evidence-check-flag",
            ),
            (
                vec_s(&["--schema-only", "--schema-only"]),
                "duplicate-evidence-check-flag",
            ),
            (vec_s(&["--as-of-unix"]), "missing-as-of-unix-argument"),
            (
                vec_s(&["--as-of-unix", "1", "--as-of-unix", "2"]),
                "duplicate-evidence-check-flag",
            ),
            (vec_s(&["--payload"]), "missing-evidence-input"),
            (
                vec_s(&["--payload", "a", "--payload", "b"]),
                "duplicate-evidence-check-flag",
            ),
            (vec_s(&["--file"]), "missing-evidence-input"),
            (
                vec_s(&["--file", "a", "--file", "b"]),
                "duplicate-evidence-check-flag",
            ),
            (
                vec_s(&["--exclude-identity"]),
                "missing-exclude-identity-argument",
            ),
            (vec_s(&["--unknown"]), "unknown-evidence-check-flag"),
            (vec_s(&["--payload", "{}"]), "missing-expected-commit"),
            (
                vec_s(&["--expected-commit", "a", "--payload", "{}", "--file", "f"]),
                "conflicting-evidence-input",
            ),
            (
                vec_s(&[
                    "--expected-commit",
                    "a",
                    "--as-of-unix",
                    "10",
                    "--payload",
                    "{}",
                ]),
                "as-of-unix-requires-schema-only",
            ),
            (
                vec_s(&[
                    "--expected-commit",
                    "a",
                    "--schema-only",
                    "--as-of-unix",
                    "not-a-number",
                    "--payload",
                    "{}",
                ]),
                "invalid-as-of-unix",
            ),
            (vec_s(&["--expected-commit", "a"]), "missing-evidence-input"),
        ] {
            assert_eq!(
                parse_evidence_check_args(&args, def),
                Err(expected.to_owned()),
                "evidence-check({args:?})"
            );
        }
    }

    #[test]
    fn parse_ruleset_drift_deps_update_and_ci_args_enforce_all_constraints() {
        let def = Path::new("/default");

        assert_eq!(
            parse_ruleset_drift_args(
                &vec_s(&[
                    "--root",
                    "/r",
                    "--target",
                    "branch",
                    "--expected",
                    "a.json",
                    "--observed",
                    "b.json"
                ]),
                def,
            ),
            Ok(RulesetDriftArgs {
                root: PathBuf::from("/r"),
                target: RulesetDriftTarget::Branch,
                expected_path: "a.json",
                observed_path: "b.json",
            })
        );
        assert_eq!(
            parse_ruleset_drift_args(
                &vec_s(&[
                    "--target",
                    "branch",
                    "--expected",
                    "a.json",
                    "--observed",
                    "b.json",
                ]),
                def,
            ),
            Ok(RulesetDriftArgs {
                root: PathBuf::from("/default"),
                target: RulesetDriftTarget::Branch,
                expected_path: "a.json",
                observed_path: "b.json",
            })
        );
        assert_eq!(
            parse_ruleset_drift_args(
                &vec_s(&[
                    "--target",
                    "tag",
                    "--expected",
                    "a.json",
                    "--observed",
                    "b.json",
                ]),
                def,
            ),
            Ok(RulesetDriftArgs {
                root: PathBuf::from("/default"),
                target: RulesetDriftTarget::Tag,
                expected_path: "a.json",
                observed_path: "b.json",
            })
        );
        for (args, expected) in [
            (vec_s(&["--root"]), "missing-root-argument"),
            (
                vec_s(&["--root", "/a", "--root", "/b"]),
                "duplicate-ruleset-drift-flag",
            ),
            (
                vec_s(&["--expected", "a.json", "--observed", "b.json"]),
                "missing-ruleset-drift-target",
            ),
            (vec_s(&["--target"]), "missing-ruleset-drift-target"),
            (
                vec_s(&["--target", "branch", "--target", "tag"]),
                "duplicate-ruleset-drift-flag",
            ),
            (
                vec_s(&["--target", "release", "--expected", "a", "--observed", "b"]),
                "invalid-ruleset-drift-target",
            ),
            (vec_s(&["--expected"]), "missing-expected-ruleset-path"),
            (
                vec_s(&["--expected", "a", "--expected", "b"]),
                "duplicate-ruleset-drift-flag",
            ),
            (vec_s(&["--observed"]), "missing-observed-ruleset-path"),
            (
                vec_s(&["--observed", "a", "--observed", "b"]),
                "duplicate-ruleset-drift-flag",
            ),
            (vec_s(&["--bogus"]), "unknown-ruleset-drift-flag"),
            (
                vec_s(&["--target", "branch", "--observed", "b"]),
                "missing-expected-ruleset-path",
            ),
            (
                vec_s(&["--target", "branch", "--expected", "a"]),
                "missing-observed-ruleset-path",
            ),
        ] {
            assert_eq!(
                parse_ruleset_drift_args(&args, def),
                Err(expected.to_owned()),
                "ruleset-drift({args:?})"
            );
        }

        assert_eq!(
            parse_deps_update_args(&vec_s(&["--plan", "--as-of", "2026-12-07T00:00:00Z"])),
            Ok(DepsUpdateArgs {
                as_of: "2026-12-07T00:00:00Z",
                min_age_days: 7,
            })
        );
        assert_eq!(
            parse_deps_update_args(&vec_s(&[
                "--plan",
                "--as-of",
                "2026-12-07T00:00:00Z",
                "--min-age-days",
                "14",
            ])),
            Ok(DepsUpdateArgs {
                as_of: "2026-12-07T00:00:00Z",
                min_age_days: 14,
            })
        );
        for (args, expected) in [
            (
                vec_s(&["--plan", "--plan", "--as-of", "t"]),
                "duplicate-deps-update-flag",
            ),
            (vec_s(&["--plan", "--as-of"]), "missing-as-of-argument"),
            (
                vec_s(&["--plan", "--as-of", "a", "--as-of", "b"]),
                "duplicate-deps-update-flag",
            ),
            (
                vec_s(&["--plan", "--as-of", "t", "--min-age-days"]),
                "missing-min-age-days-argument",
            ),
            (
                vec_s(&["--plan", "--min-age-days", "7", "--min-age-days", "8"]),
                "duplicate-deps-update-flag",
            ),
            (vec_s(&["--unknown"]), "unknown-deps-update-flag"),
            (
                vec_s(&["--as-of", "2026-12-07T00:00:00Z"]),
                "deps-update-requires-plan-flag",
            ),
            (vec_s(&["--plan"]), "missing-as-of-argument"),
            (
                vec_s(&["--plan", "--as-of", "t", "--min-age-days", "nope"]),
                "invalid-minimum-publish-age",
            ),
        ] {
            assert_eq!(
                parse_deps_update_args(&args),
                Err(expected.to_owned()),
                "deps-update({args:?})"
            );
        }

        assert_eq!(
            parse_ci_args(&[], def),
            Ok(CiArgs {
                root: PathBuf::from("/default"),
                tier: "fast",
                bootstrap_tree_digest: None,
            })
        );
        assert_eq!(
            parse_ci_args(
                &vec_s(&[
                    "--root",
                    "/r",
                    "--tier",
                    "full",
                    "--bootstrap-tree-digest",
                    "deadbeef",
                ]),
                def,
            ),
            Ok(CiArgs {
                root: PathBuf::from("/r"),
                tier: "full",
                bootstrap_tree_digest: Some("deadbeef"),
            })
        );
        for (args, expected) in [
            (vec_s(&["--root"]), "missing-root-argument"),
            (
                vec_s(&["--root", "/a", "--root", "/b"]),
                "duplicate-ci-flag",
            ),
            (vec_s(&["--tier"]), "missing-tier-argument"),
            (
                vec_s(&["--tier", "fast", "--tier", "full"]),
                "duplicate-ci-flag",
            ),
            (
                vec_s(&["--bootstrap-tree-digest"]),
                "missing-bootstrap-tree-digest-argument",
            ),
            (
                vec_s(&[
                    "--bootstrap-tree-digest",
                    "a",
                    "--bootstrap-tree-digest",
                    "b",
                ]),
                "duplicate-ci-flag",
            ),
            (vec_s(&["--unknown"]), "unknown-ci-flag"),
        ] {
            assert_eq!(
                parse_ci_args(&args, def),
                Err(expected.to_owned()),
                "ci({args:?})"
            );
        }
    }

    #[test]
    fn parse_hygiene_args_enforces_mode_exclusivity_for_every_text_and_range_pair() {
        let def = Path::new("/default");

        assert_eq!(
            parse_hygiene_args(
                &vec_s(&[
                    "--root",
                    "/r",
                    "--rules-file",
                    "a.toml",
                    "--extra-rules-file",
                    "b.toml",
                    "--check-text",
                    "--hyphen-text-allowed",
                ]),
                def,
            ),
            Ok(HygieneArgs {
                root: PathBuf::from("/r"),
                rules_file: Some("a.toml"),
                extra_rules_file: Some("b.toml"),
                check_text: Some("--hyphen-text-allowed"),
                check_text_file: None,
                check_text_stdin: false,
                check_git_range: None,
            })
        );
        assert_eq!(
            parse_hygiene_args(&vec_s(&["--check-text-file", "in.txt"]), def),
            Ok(HygieneArgs {
                root: PathBuf::from("/default"),
                rules_file: None,
                extra_rules_file: None,
                check_text: None,
                check_text_file: Some("in.txt"),
                check_text_stdin: false,
                check_git_range: None,
            })
        );
        assert_eq!(
            parse_hygiene_args(&vec_s(&["--check-text-stdin"]), def),
            Ok(HygieneArgs {
                root: PathBuf::from("/default"),
                rules_file: None,
                extra_rules_file: None,
                check_text: None,
                check_text_file: None,
                check_text_stdin: true,
                check_git_range: None,
            })
        );
        assert_eq!(
            parse_hygiene_args(&vec_s(&["--check-git-range", "a..b"]), def),
            Ok(HygieneArgs {
                root: PathBuf::from("/default"),
                rules_file: None,
                extra_rules_file: None,
                check_text: None,
                check_text_file: None,
                check_text_stdin: false,
                check_git_range: Some("a..b"),
            })
        );

        // Every pair of conflicting input modes must fail closed.
        for conflict in [
            vec_s(&["--check-text", "hi", "--check-git-range", "a..b"]),
            vec_s(&["--check-text-file", "f.txt", "--check-git-range", "a..b"]),
            vec_s(&["--check-text-stdin", "--check-git-range", "a..b"]),
            vec_s(&["--check-text", "hi", "--check-text-file", "f.txt"]),
            vec_s(&["--check-text", "hi", "--check-text-stdin"]),
            vec_s(&["--check-text-file", "f.txt", "--check-text-stdin"]),
        ] {
            assert_eq!(
                parse_hygiene_args(&conflict, def),
                Err("conflicting-hygiene-modes".to_owned()),
                "expected conflicting-hygiene-modes for {conflict:?}"
            );
        }

        // Known hygiene flags cannot be swallowed as missing option values.
        for known in [
            "--root",
            "--rules-file",
            "--extra-rules-file",
            "--check-text",
            "--check-text-file",
            "--check-text-stdin",
            "--check-git-range",
        ] {
            assert_eq!(
                parse_hygiene_args(&vec_s(&["--check-text", known]), def),
                Err("missing-check-text-argument".to_owned()),
                "known flag `{known}` after --check-text"
            );
        }

        for (args, expected) in [
            (vec_s(&["--root"]), "missing-root-argument"),
            (
                vec_s(&["--root", "/a", "--root", "/b"]),
                "duplicate-hygiene-flag",
            ),
            (vec_s(&["--rules-file"]), "missing-rules-file-argument"),
            (
                vec_s(&["--rules-file", "a", "--rules-file", "b"]),
                "duplicate-hygiene-flag",
            ),
            (
                vec_s(&["--extra-rules-file"]),
                "missing-extra-rules-file-argument",
            ),
            (
                vec_s(&["--extra-rules-file", "a", "--extra-rules-file", "b"]),
                "duplicate-hygiene-flag",
            ),
            (vec_s(&["--check-text"]), "missing-check-text-argument"),
            (
                vec_s(&["--check-text", "a", "--check-text", "b"]),
                "duplicate-hygiene-flag",
            ),
            (
                vec_s(&["--check-text-file"]),
                "missing-check-text-file-argument",
            ),
            (
                vec_s(&["--check-text-file", "a", "--check-text-file", "b"]),
                "duplicate-hygiene-flag",
            ),
            (
                vec_s(&["--check-text-stdin", "--check-text-stdin"]),
                "duplicate-hygiene-flag",
            ),
            (vec_s(&["--check-git-range"]), "missing-git-range-argument"),
            (
                vec_s(&["--check-git-range", "a..b", "--check-git-range", "c..d"]),
                "duplicate-hygiene-flag",
            ),
            (vec_s(&["--bogus"]), "unknown-hygiene-flag"),
        ] {
            assert_eq!(
                parse_hygiene_args(&args, def),
                Err(expected.to_owned()),
                "hygiene({args:?})"
            );
        }
    }

    #[test]
    fn validate_tightening_override_enforces_positive_bounded_values() {
        assert_eq!(validate_tightening_override("KANI_T", None, 120), Ok(120));
        assert_eq!(
            validate_tightening_override("KANI_T", Some("1"), 120),
            Ok(1)
        );
        assert_eq!(
            validate_tightening_override("KANI_T", Some("120"), 120),
            Ok(120)
        );
        assert!(validate_tightening_override("KANI_T", Some("0"), 120).is_err());
        assert!(validate_tightening_override("KANI_T", Some("abc"), 120).is_err());
        assert!(validate_tightening_override("KANI_T", Some("121"), 120).is_err());
    }

    #[test]
    fn parse_notice_args_enforces_exact_mode_and_flags() {
        let def = Path::new("/default");
        assert_eq!(
            parse_notice_args(&vec_s(&["--check"]), def),
            Ok(NoticeArgs {
                root: PathBuf::from("/default"),
                mode: NoticeMode::Check,
            })
        );
        assert_eq!(
            parse_notice_args(&vec_s(&["--write", "--root", "/repo"]), def),
            Ok(NoticeArgs {
                root: PathBuf::from("/repo"),
                mode: NoticeMode::Write,
            })
        );
        for (args, expected) in [
            (vec_s(&[]), "missing-notice-mode"),
            (vec_s(&["--root", "/repo"]), "missing-notice-mode"),
            (vec_s(&["--check", "--write"]), "conflicting-notice-modes"),
            (vec_s(&["--check", "--check"]), "duplicate-notice-flag"),
            (vec_s(&["--write", "--write"]), "duplicate-notice-flag"),
            (
                vec_s(&["--root", "/a", "--root", "/b", "--check"]),
                "duplicate-notice-flag",
            ),
            (vec_s(&["--root"]), "missing-root-argument"),
            (vec_s(&["--root", "--check"]), "missing-root-argument"),
            (vec_s(&["--bogus"]), "unknown-notice-flag"),
        ] {
            assert_eq!(
                parse_notice_args(&args, def),
                Err(expected.to_owned()),
                "notice({args:?})"
            );
        }
    }

    #[test]
    fn parse_deps_age_args_enforces_decoupled_modes_and_flags() {
        let def = Path::new("/default");
        let valid_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_deps_age_args(
                &vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "origin/main",
                    "--pubtimes-file",
                    "/tmp/pubtimes.json",
                    "--pubtimes-sha256",
                    valid_sha,
                ]),
                def,
            ),
            Ok(DepsAgeArgs {
                root: PathBuf::from("/default"),
                diff_base: "origin/main",
                mode: DepsAgeMode::Check {
                    pubtimes_file: "/tmp/pubtimes.json",
                    pubtimes_sha256: valid_sha,
                    advisory_db: None,
                },
            })
        );
        assert_eq!(
            parse_deps_age_args(
                &vec_s(&[
                    "--root",
                    "/repo",
                    "--check",
                    "--offline",
                    "--diff-base",
                    "abcdef1234",
                    "--pubtimes-file",
                    "/tmp/pubtimes.json",
                    "--pubtimes-sha256",
                    valid_sha,
                    "--advisory-db",
                    "/tmp/advisory-db",
                ]),
                def,
            ),
            Ok(DepsAgeArgs {
                root: PathBuf::from("/repo"),
                diff_base: "abcdef1234",
                mode: DepsAgeMode::Check {
                    pubtimes_file: "/tmp/pubtimes.json",
                    pubtimes_sha256: valid_sha,
                    advisory_db: Some("/tmp/advisory-db"),
                },
            })
        );
        assert_eq!(
            parse_deps_age_args(
                &vec_s(&[
                    "--provision",
                    "--diff-base",
                    "origin/main",
                    "--pubtimes-out",
                    "/tmp/out.json",
                ]),
                def,
            ),
            Ok(DepsAgeArgs {
                root: PathBuf::from("/default"),
                diff_base: "origin/main",
                mode: DepsAgeMode::Provision {
                    pubtimes_out: "/tmp/out.json",
                    pubtimes_sha256_out: None,
                },
            })
        );
        assert_eq!(
            parse_deps_age_args(
                &vec_s(&[
                    "--provision",
                    "--diff-base",
                    "origin/main",
                    "--pubtimes-out",
                    "/tmp/out.json",
                    "--pubtimes-sha256-out",
                    "/tmp/out.sha256",
                ]),
                def,
            ),
            Ok(DepsAgeArgs {
                root: PathBuf::from("/default"),
                diff_base: "origin/main",
                mode: DepsAgeMode::Provision {
                    pubtimes_out: "/tmp/out.json",
                    pubtimes_sha256_out: Some("/tmp/out.sha256"),
                },
            })
        );

        for (args, expected) in [
            (vec_s(&[]), "missing-deps-age-mode"),
            (vec_s(&["--diff-base", "HEAD"]), "missing-deps-age-mode"),
            (
                vec_s(&[
                    "--check",
                    "--provision",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "conflicting-deps-age-modes",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--pubtimes-file",
                    "/tmp/in.json",
                    "--pubtimes-sha256",
                    valid_sha,
                ]),
                "missing-diff-base-argument",
            ),
            (
                vec_s(&["--provision", "--pubtimes-out", "/tmp/o.json"]),
                "missing-diff-base-argument",
            ),
            (
                vec_s(&["--provision", "--diff-base", "HEAD"]),
                "missing-pubtimes-out-argument",
            ),
            (
                vec_s(&[
                    "--check",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/tmp/in.json",
                    "--pubtimes-sha256",
                    valid_sha,
                ]),
                "check-requires-offline",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-sha256",
                    valid_sha,
                ]),
                "missing-pubtimes-file-argument",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/tmp/in.json",
                ]),
                "missing-pubtimes-sha256-argument",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "pubtimes-out-requires-provision-mode",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-sha256-out",
                    "/tmp/o.sha256",
                ]),
                "pubtimes-sha256-out-requires-provision-mode",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/tmp/in.json",
                    "--pubtimes-sha256",
                    "not-hex",
                ]),
                "invalid-pubtimes-sha256",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/tmp/in.json",
                    "--pubtimes-sha256",
                    "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
                ]),
                "invalid-pubtimes-sha256",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "offline-requires-check-mode",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--pubtimes-file",
                    "/tmp/in.json",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "pubtimes-file-requires-check-mode",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--pubtimes-sha256",
                    valid_sha,
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "pubtimes-sha256-requires-check-mode",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--advisory-db",
                    "/tmp/adv-db",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "advisory-db-requires-check-mode",
            ),
            (
                vec_s(&["--check", "--offline", "--diff-base", "a..b"]),
                "invalid-diff-base-argument",
            ),
            (
                vec_s(&["--check", "--offline", "--diff-base", "-bad"]),
                "invalid-diff-base-argument",
            ),
            (
                vec_s(&["--check", "--offline", "--diff-base", "HEAD:Cargo.lock"]),
                "invalid-diff-base-argument",
            ),
            (
                vec_s(&["--check", "--offline", "--diff-base", "HEAD@{0}"]),
                "invalid-diff-base-argument",
            ),
            (vec_s(&["--root"]), "missing-root-argument"),
            (vec_s(&["--diff-base"]), "missing-diff-base-argument"),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                ]),
                "missing-pubtimes-file-argument",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/tmp/in.json",
                    "--pubtimes-sha256",
                ]),
                "missing-pubtimes-sha256-argument",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--advisory-db",
                ]),
                "missing-advisory-db-argument",
            ),
            (
                vec_s(&["--provision", "--diff-base", "HEAD", "--pubtimes-out"]),
                "missing-pubtimes-out-argument",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                    "--pubtimes-sha256-out",
                ]),
                "missing-pubtimes-sha256-out-argument",
            ),
            (
                vec_s(&[
                    "--root",
                    "/a",
                    "--root",
                    "/b",
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "a",
                    "--diff-base",
                    "b",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&["--check", "--check", "--offline", "--diff-base", "HEAD"]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--provision",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/tmp/o.json",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&["--check", "--offline", "--offline", "--diff-base", "HEAD"]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/a",
                    "--pubtimes-file",
                    "/b",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-file",
                    "/a",
                    "--pubtimes-sha256",
                    valid_sha,
                    "--pubtimes-sha256",
                    valid_sha,
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--check",
                    "--offline",
                    "--diff-base",
                    "HEAD",
                    "--advisory-db",
                    "/a",
                    "--advisory-db",
                    "/b",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/a",
                    "--pubtimes-out",
                    "/b",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&[
                    "--provision",
                    "--diff-base",
                    "HEAD",
                    "--pubtimes-out",
                    "/a",
                    "--pubtimes-sha256-out",
                    "/b",
                    "--pubtimes-sha256-out",
                    "/c",
                ]),
                "duplicate-deps-age-flag",
            ),
            (
                vec_s(&["--check", "--offline", "--diff-base", "HEAD", "--bogus"]),
                "unknown-deps-age-flag",
            ),
        ] {
            assert_eq!(
                parse_deps_age_args(&args, def),
                Err(expected.to_owned()),
                "deps-age({args:?})"
            );
        }
    }
}

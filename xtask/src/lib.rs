//! Executable governance, hygiene, evidence, and quality-gate runner for Munio.
//!
//! # Example
//!
//! ```
//! let result = xtask::run([
//!     "deps-update",
//!     "--plan",
//!     "--as-of",
//!     "2026-12-02T00:00:00Z",
//! ]);
//! assert!(result.is_ok());
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) mod evidence;
pub(crate) mod hygiene;
pub(crate) mod policy;
pub(crate) mod quality;

/// Typed error returned by [`run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XtaskError {
    reason: String,
}

impl XtaskError {
    /// Construct a new [`XtaskError`] carrying a machine-readable reason code or message.
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    /// Return the machine-readable reason string.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for XtaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for XtaskError {}

fn default_repo_root() -> PathBuf {
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let p = PathBuf::from(manifest_dir);
        if let Some(parent) = p.parent()
            && parent.join("Cargo.toml").exists()
        {
            return parent.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn parse_verify_mutants_args(args: &[String]) -> Result<(PathBuf, Option<&str>), XtaskError> {
    let mut root: Option<PathBuf> = None;
    let mut shard: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--root" => {
                if root.is_some() {
                    return Err(XtaskError::new("duplicate-root-flag"));
                }
                let Some(val) = args.get(idx + 1).map(String::as_str) else {
                    return Err(XtaskError::new("missing-root-argument"));
                };
                if val.starts_with("--") {
                    return Err(XtaskError::new("missing-root-argument"));
                }
                root = Some(PathBuf::from(val));
                idx += 2;
            }
            "--shard" => {
                if shard.is_some() {
                    return Err(XtaskError::new("duplicate-shard-flag"));
                }
                let Some(val) = args.get(idx + 1).map(String::as_str) else {
                    return Err(XtaskError::new("missing-shard-argument"));
                };
                if val.starts_with("--") {
                    return Err(XtaskError::new("missing-shard-argument"));
                }
                quality::validate_mutant_shard(val).map_err(XtaskError::new)?;
                shard = Some(val);
                idx += 2;
            }
            _ => return Err(XtaskError::new("unknown-flag")),
        }
    }
    Ok((root.unwrap_or_else(default_repo_root), shard))
}

fn parse_root_only_args(args: &[String]) -> Result<PathBuf, XtaskError> {
    let mut root: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--root" => {
                if root.is_some() {
                    return Err(XtaskError::new("duplicate-root-flag"));
                }
                let Some(val) = args.get(idx + 1).map(String::as_str) else {
                    return Err(XtaskError::new("missing-root-argument"));
                };
                if val.starts_with("--") {
                    return Err(XtaskError::new("missing-root-argument"));
                }
                root = Some(PathBuf::from(val));
                idx += 2;
            }
            _ => return Err(XtaskError::new("unknown-flag")),
        }
    }
    Ok(root.unwrap_or_else(default_repo_root))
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

struct EvidenceCheckArgs<'a> {
    root: PathBuf,
    expected_commit: &'a str,
    base_commit: Option<&'a str>,
    schema_only: bool,
    as_of_unix: Option<&'a str>,
    payload: Option<&'a str>,
    file: Option<&'a str>,
    exclude_identities: Vec<&'a str>,
}

fn parse_evidence_check_args(args: &[String]) -> Result<EvidenceCheckArgs<'_>, XtaskError> {
    let mut root: Option<PathBuf> = None;
    let mut expected_commit: Option<&str> = None;
    let mut base_commit: Option<&str> = None;
    let mut schema_only = false;
    let mut as_of_unix: Option<&str> = None;
    let mut payload: Option<&str> = None;
    let mut file: Option<&str> = None;
    let mut exclude_identities: Vec<&str> = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        let next_non_flag_val = |i: usize, missing_err: &str| -> Result<&str, XtaskError> {
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return Err(XtaskError::new(missing_err));
            };
            if val.starts_with("--") {
                return Err(XtaskError::new(missing_err));
            }
            Ok(val)
        };
        match args[idx].as_str() {
            "--root" => {
                if root.is_some() {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                root = Some(PathBuf::from(next_non_flag_val(
                    idx,
                    "missing-root-argument",
                )?));
                idx += 2;
            }
            "--expected-commit" => {
                if expected_commit.is_some() {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                expected_commit = Some(next_non_flag_val(idx, "missing-expected-commit")?);
                idx += 2;
            }
            "--base-commit" => {
                if base_commit.is_some() {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                base_commit = Some(next_non_flag_val(idx, "missing-base-commit")?);
                idx += 2;
            }
            "--schema-only" => {
                if schema_only {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                schema_only = true;
                idx += 1;
            }
            "--as-of-unix" => {
                if as_of_unix.is_some() {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                as_of_unix = Some(next_non_flag_val(idx, "missing-as-of-unix-argument")?);
                idx += 2;
            }
            "--payload" => {
                if payload.is_some() {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                let Some(val) = args.get(idx + 1).map(String::as_str) else {
                    return Err(XtaskError::new("missing-evidence-input"));
                };
                if is_known_evidence_check_flag(val) {
                    return Err(XtaskError::new("missing-evidence-input"));
                }
                payload = Some(val);
                idx += 2;
            }
            "--file" => {
                if file.is_some() {
                    return Err(XtaskError::new("duplicate-evidence-check-flag"));
                }
                file = Some(next_non_flag_val(idx, "missing-evidence-input")?);
                idx += 2;
            }
            "--exclude-identity" => {
                exclude_identities
                    .push(next_non_flag_val(idx, "missing-exclude-identity-argument")?);
                idx += 2;
            }
            _ => return Err(XtaskError::new("unknown-evidence-check-flag")),
        }
    }
    let expected_commit =
        expected_commit.ok_or_else(|| XtaskError::new("missing-expected-commit"))?;
    if payload.is_some() && file.is_some() {
        return Err(XtaskError::new("conflicting-evidence-input"));
    }
    Ok(EvidenceCheckArgs {
        root: root.unwrap_or_else(default_repo_root),
        expected_commit,
        base_commit,
        schema_only,
        as_of_unix,
        payload,
        file,
        exclude_identities,
    })
}

struct RulesetDriftArgs<'a> {
    root: PathBuf,
    expected_path: &'a str,
    observed_path: &'a str,
}

fn parse_ruleset_drift_args(args: &[String]) -> Result<RulesetDriftArgs<'_>, XtaskError> {
    let mut root: Option<PathBuf> = None;
    let mut expected_path: Option<&str> = None;
    let mut observed_path: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        let next_non_flag_val = |i: usize, missing_err: &str| -> Result<&str, XtaskError> {
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return Err(XtaskError::new(missing_err));
            };
            if val.starts_with("--") {
                return Err(XtaskError::new(missing_err));
            }
            Ok(val)
        };
        match args[idx].as_str() {
            "--root" => {
                if root.is_some() {
                    return Err(XtaskError::new("duplicate-ruleset-drift-flag"));
                }
                root = Some(PathBuf::from(next_non_flag_val(
                    idx,
                    "missing-root-argument",
                )?));
                idx += 2;
            }
            "--expected" => {
                if expected_path.is_some() {
                    return Err(XtaskError::new("duplicate-ruleset-drift-flag"));
                }
                expected_path = Some(next_non_flag_val(idx, "missing-expected-ruleset-path")?);
                idx += 2;
            }
            "--observed" => {
                if observed_path.is_some() {
                    return Err(XtaskError::new("duplicate-ruleset-drift-flag"));
                }
                observed_path = Some(next_non_flag_val(idx, "missing-observed-ruleset-path")?);
                idx += 2;
            }
            _ => return Err(XtaskError::new("unknown-ruleset-drift-flag")),
        }
    }
    Ok(RulesetDriftArgs {
        root: root.unwrap_or_else(default_repo_root),
        expected_path: expected_path
            .ok_or_else(|| XtaskError::new("missing-expected-ruleset-path"))?,
        observed_path: observed_path
            .ok_or_else(|| XtaskError::new("missing-observed-ruleset-path"))?,
    })
}

struct DepsUpdateArgs<'a> {
    plan: bool,
    as_of: &'a str,
    min_age: Option<&'a str>,
}

fn next_non_flag_from_iter<'a>(
    iter: &mut std::slice::Iter<'a, String>,
    missing_err: &str,
) -> Result<&'a str, XtaskError> {
    let Some(val) = iter.next().map(String::as_str) else {
        return Err(XtaskError::new(missing_err));
    };
    if val.starts_with("--") {
        return Err(XtaskError::new(missing_err));
    }
    Ok(val)
}

fn parse_deps_update_args(args: &[String]) -> Result<DepsUpdateArgs<'_>, XtaskError> {
    let mut plan = false;
    let mut as_of: Option<&str> = None;
    let mut min_age: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--plan" => {
                if plan {
                    return Err(XtaskError::new("duplicate-deps-update-flag"));
                }
                plan = true;
            }
            "--as-of" => {
                if as_of.is_some() {
                    return Err(XtaskError::new("duplicate-deps-update-flag"));
                }
                as_of = Some(next_non_flag_from_iter(
                    &mut iter,
                    "missing-as-of-argument",
                )?);
            }
            "--min-age-days" => {
                if min_age.is_some() {
                    return Err(XtaskError::new("duplicate-deps-update-flag"));
                }
                min_age = Some(next_non_flag_from_iter(
                    &mut iter,
                    "missing-min-age-days-argument",
                )?);
            }
            _ => return Err(XtaskError::new("unknown-deps-update-flag")),
        }
    }
    if !plan {
        return Err(XtaskError::new("deps-update-requires-plan-flag"));
    }
    let as_of = as_of.ok_or_else(|| XtaskError::new("missing-as-of-argument"))?;
    Ok(DepsUpdateArgs {
        plan,
        as_of,
        min_age,
    })
}

struct CiArgs<'a> {
    root: PathBuf,
    tier: &'a str,
    bootstrap_tree_digest: Option<&'a str>,
}

fn parse_ci_args(args: &[String]) -> Result<CiArgs<'_>, XtaskError> {
    let mut root: Option<PathBuf> = None;
    let mut tier: Option<&str> = None;
    let mut bootstrap_tree_digest: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next().map(String::as_str) {
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(XtaskError::new("duplicate-ci-flag"));
                }
                root = Some(PathBuf::from(next_non_flag_from_iter(
                    &mut iter,
                    "missing-root-argument",
                )?));
            }
            "--tier" => {
                if tier.is_some() {
                    return Err(XtaskError::new("duplicate-ci-flag"));
                }
                tier = Some(next_non_flag_from_iter(&mut iter, "missing-tier-argument")?);
            }
            "--bootstrap-tree-digest" => {
                if bootstrap_tree_digest.is_some() {
                    return Err(XtaskError::new("duplicate-ci-flag"));
                }
                bootstrap_tree_digest = Some(next_non_flag_from_iter(
                    &mut iter,
                    "missing-bootstrap-tree-digest-argument",
                )?);
            }
            _ => return Err(XtaskError::new("unknown-ci-flag")),
        }
    }
    Ok(CiArgs {
        root: root.unwrap_or_else(default_repo_root),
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

struct HygieneArgs<'a> {
    root: PathBuf,
    rules_file: Option<&'a str>,
    extra_rules_file: Option<&'a str>,
    check_text: Option<&'a str>,
    check_text_file: Option<&'a str>,
    check_text_stdin: bool,
    check_git_range: Option<&'a str>,
}

fn parse_hygiene_args(args: &[String]) -> Result<HygieneArgs<'_>, XtaskError> {
    let mut root: Option<PathBuf> = None;
    let mut rules_file: Option<&str> = None;
    let mut extra_rules_file: Option<&str> = None;
    let mut check_text: Option<&str> = None;
    let mut check_text_file: Option<&str> = None;
    let mut check_text_stdin = false;
    let mut check_git_range: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let next_val = |missing_err: &str| -> Result<&str, XtaskError> {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(XtaskError::new(missing_err));
            };
            if is_known_hygiene_flag(val) {
                return Err(XtaskError::new(missing_err));
            }
            Ok(val)
        };
        match flag {
            "--root" => {
                if root.is_some() {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                root = Some(PathBuf::from(next_val("missing-root-argument")?));
                idx += 2;
            }
            "--rules-file" => {
                if rules_file.is_some() {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                rules_file = Some(next_val("missing-rules-file-argument")?);
                idx += 2;
            }
            "--extra-rules-file" => {
                if extra_rules_file.is_some() {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                extra_rules_file = Some(next_val("missing-extra-rules-file-argument")?);
                idx += 2;
            }
            "--check-text" => {
                if check_text.is_some() {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                check_text = Some(next_val("missing-check-text-argument")?);
                idx += 2;
            }
            "--check-text-file" => {
                if check_text_file.is_some() {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                check_text_file = Some(next_val("missing-check-text-file-argument")?);
                idx += 2;
            }
            "--check-text-stdin" => {
                if check_text_stdin {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                check_text_stdin = true;
                idx += 1;
            }
            "--check-git-range" => {
                if check_git_range.is_some() {
                    return Err(XtaskError::new("duplicate-hygiene-flag"));
                }
                check_git_range = Some(next_val("missing-git-range-argument")?);
                idx += 2;
            }
            _ => return Err(XtaskError::new("unknown-hygiene-flag")),
        }
    }
    let active_modes = usize::from(check_text.is_some())
        + usize::from(check_text_file.is_some())
        + usize::from(check_text_stdin)
        + usize::from(check_git_range.is_some());
    if active_modes > 1 {
        return Err(XtaskError::new("conflicting-hygiene-modes"));
    }
    Ok(HygieneArgs {
        root: root.unwrap_or_else(default_repo_root),
        rules_file,
        extra_rules_file,
        check_text,
        check_text_file,
        check_text_stdin,
        check_git_range,
    })
}

fn run_evidence_check(args: &[String]) -> Result<(), XtaskError> {
    let parsed = parse_evidence_check_args(args)?;
    let as_of_unix = match parsed.as_of_unix {
        Some(_) if !parsed.schema_only => {
            return Err(XtaskError::new("as-of-unix-requires-schema-only"));
        }
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| XtaskError::new("invalid-as-of-unix"))?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| XtaskError::new("system-clock-before-unix-epoch"))?
            .as_secs(),
    };
    let gatekeeper_toml = fs::read_to_string(parsed.root.join("governance/gatekeeper.toml"))
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let gatekeeper_policy =
        evidence::parse_gatekeeper_policy(&gatekeeper_toml).map_err(XtaskError::new)?;
    let payload_owned: String;
    let payload: &str = if let Some(inline) = parsed.payload {
        inline
    } else if let Some(path) = parsed.file {
        let resolved = resolve_hygiene_input_path(&parsed.root, path);
        payload_owned =
            fs::read_to_string(&resolved).map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
        &payload_owned
    } else {
        return Err(XtaskError::new("missing-evidence-input"));
    };

    if parsed.schema_only {
        evidence::validate_evidence_schema_for_policy(
            payload,
            &gatekeeper_policy,
            parsed.expected_commit,
            as_of_unix,
        )
        .map_err(XtaskError::new)
    } else if !gatekeeper_policy.activation_enabled {
        evidence::validate_evidence_schema_for_policy(
            payload,
            &gatekeeper_policy,
            parsed.expected_commit,
            as_of_unix,
        )
        .map_err(XtaskError::new)?;
        Err(XtaskError::new(
            "blocked: cryptographic-signature-verifier-unprovisioned",
        ))
    } else {
        let base_commit = parsed
            .base_commit
            .ok_or_else(|| XtaskError::new("missing-base-commit"))?;
        let identities_toml = fs::read_to_string(parsed.root.join("governance/identities.toml"))
            .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
        let registry =
            evidence::parse_identity_registry(&identities_toml).map_err(XtaskError::new)?;
        let mut excluded = hygiene::collect_commit_range_identities(
            &parsed.root,
            base_commit,
            parsed.expected_commit,
        )
        .map_err(XtaskError::new)?;
        for extra in parsed.exclude_identities {
            excluded.insert(extra.trim().to_ascii_lowercase());
        }
        let identities = evidence::ContributionIdentityContext {
            registered_reviewers: &registry.registered_reviewers,
            registered_security_authorizers: &registry.registered_security_authorizers,
            identity_aliases: &registry.identity_aliases,
            non_reviewer_contributors: &registry.non_reviewer_contributors,
            excluded_identities: &excluded,
        };
        evidence::verify_authenticated_evidence(
            payload,
            &gatekeeper_policy,
            parsed.expected_commit,
            as_of_unix,
            &identities,
        )
        .map_err(XtaskError::new)
    }
}

fn run_ruleset_drift(args: &[String]) -> Result<(), XtaskError> {
    let parsed = parse_ruleset_drift_args(args)?;
    let gatekeeper_toml = fs::read_to_string(parsed.root.join("governance/gatekeeper.toml"))
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let gatekeeper_policy =
        evidence::parse_gatekeeper_policy(&gatekeeper_toml).map_err(XtaskError::new)?;
    let expected = fs::read_to_string(parsed.expected_path)
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let observed = fs::read_to_string(parsed.observed_path)
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    policy::compare_ruleset_snapshot_for_policy(&expected, &observed, &gatekeeper_policy)
        .map_err(XtaskError::new)
}

fn run_deps_update(args: &[String]) -> Result<(), XtaskError> {
    let parsed = parse_deps_update_args(args)?;
    let _ = parsed.plan;
    let min_age = match parsed.min_age {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| XtaskError::new("invalid-minimum-publish-age"))?,
        None => 7,
    };
    let _plan = hygiene::plan_dependency_updates(parsed.as_of, min_age).map_err(XtaskError::new)?;
    Ok(())
}

/// Resolve a hygiene input path (`--rules-file`, `--extra-rules-file`, `--check-text-file`)
/// against the selected `--root` directory when relative, or preserve it unchanged when absolute.
/// When `--root` is omitted, `root` defaults to `.` (the caller's working directory).
fn resolve_hygiene_input_path(root: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

/// Dispatch an `xtask` CLI invocation from an iterator of argument strings.
///
/// # Errors
///
/// Returns [`XtaskError`] with a deterministic reason code when any governance, hygiene,
/// evidence, or quality check fails.
pub fn run<I, S>(args: I) -> Result<(), XtaskError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let argv: Vec<String> = args.into_iter().map(Into::into).collect();
    let Some(cmd) = argv.first().map(String::as_str) else {
        return Err(XtaskError::new("missing-subcommand"));
    };
    let rest = &argv[1..];
    match cmd {
        "policy-check" => {
            let root = parse_root_only_args(rest)?;
            policy::run_policy_check(&root).map_err(XtaskError::new)
        }
        "hygiene" => {
            let parsed = parse_hygiene_args(rest)?;
            let mut policy = match parsed.rules_file {
                Some(path) => {
                    let resolved = resolve_hygiene_input_path(&parsed.root, path);
                    hygiene::load_enforced_text_hygiene_rules(&resolved).map_err(XtaskError::new)?
                }
                None => hygiene::load_pinned_text_hygiene_rules(&parsed.root)
                    .map_err(XtaskError::new)?,
            };
            if let Some(extra_path) = parsed.extra_rules_file {
                let resolved = resolve_hygiene_input_path(&parsed.root, extra_path);
                let extra = hygiene::load_text_hygiene_rules(&resolved).map_err(XtaskError::new)?;
                policy.merge(extra);
            }
            if let Some(text) = parsed.check_text {
                hygiene::validate_text_neutrality_with_policy(text, &policy)
                    .map_err(XtaskError::new)
            } else if let Some(path) = parsed.check_text_file {
                let resolved = resolve_hygiene_input_path(&parsed.root, path);
                let bytes = hygiene::read_file_bounded(&resolved, hygiene::MAX_HYGIENE_FILE_BYTES)
                    .map_err(XtaskError::new)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| XtaskError::new("invalid-utf8-repository-file"))?;
                hygiene::validate_text_neutrality_with_policy(&text, &policy)
                    .map_err(XtaskError::new)
            } else if parsed.check_text_stdin {
                let bytes =
                    hygiene::read_bounded(std::io::stdin(), hygiene::MAX_HYGIENE_FILE_BYTES)
                        .map_err(XtaskError::new)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| XtaskError::new("invalid-utf8-repository-file"))?;
                hygiene::validate_text_neutrality_with_policy(&text, &policy)
                    .map_err(XtaskError::new)
            } else if let Some(range) = parsed.check_git_range {
                hygiene::validate_git_commit_range_with_policy(&parsed.root, range, &policy, true)
                    .map_err(XtaskError::new)
            } else {
                hygiene::run_hygiene_with_policy(&parsed.root, &policy).map_err(XtaskError::new)
            }
        }
        "evidence-check" => run_evidence_check(rest),
        "ruleset-drift" => run_ruleset_drift(rest),
        "deps-update" => run_deps_update(rest),
        "ci" => {
            let parsed = parse_ci_args(rest)?;
            quality::run_ci(&parsed.root, parsed.tier, parsed.bootstrap_tree_digest)
                .map_err(XtaskError::new)
        }
        "verify-coverage" => {
            let root = parse_root_only_args(rest)?;
            quality::run_verify_coverage(&root).map_err(XtaskError::new)
        }
        "verify-mutants" => {
            let (root, shard) = parse_verify_mutants_args(rest)?;
            quality::run_verify_mutants_sharded(&root, shard).map_err(XtaskError::new)
        }
        "verify-kani" => {
            let root = parse_root_only_args(rest)?;
            quality::run_verify_kani(&root).map_err(XtaskError::new)
        }
        other => Err(XtaskError::new(format!("unknown-subcommand: {other}"))),
    }
}

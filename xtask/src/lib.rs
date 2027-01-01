//! Executable governance, hygiene, evidence, and quality-gate runner for Munio.
//!
//! This crate root is thin dispatch glue (`ADR-0006`); all CLI parsing and validation decisions
//! live in the mutation- and coverage-gated decision modules
//! (`cli`, `deps_age`, `policy`, `hygiene`, `evidence`, `mutants`, `supervisor`, `toml_doc`).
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
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) mod cli;
pub(crate) mod deps_age;
pub(crate) mod evidence;
pub(crate) mod hygiene;
pub(crate) mod mutants;
pub(crate) mod policy;
pub(crate) mod quality;
pub(crate) mod supervisor;
pub(crate) mod toml_doc;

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

fn run_evidence_check(args: &[String]) -> Result<(), XtaskError> {
    let default_root = default_repo_root();
    let parsed = cli::parse_evidence_check_args(args, &default_root).map_err(XtaskError::new)?;
    let as_of_unix = match parsed.as_of_unix {
        Some(ts) => ts,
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
        let resolved = cli::resolve_input_path(&parsed.root, path);
        payload_owned =
            fs::read_to_string(&resolved).map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
        &payload_owned
    } else {
        return Err(XtaskError::new("io-error: missing-payload"));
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
    let default_root = default_repo_root();
    let parsed = cli::parse_ruleset_drift_args(args, &default_root).map_err(XtaskError::new)?;
    let gatekeeper_toml = fs::read_to_string(parsed.root.join("governance/gatekeeper.toml"))
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let gatekeeper_policy =
        evidence::parse_gatekeeper_policy(&gatekeeper_toml).map_err(XtaskError::new)?;
    let expected = fs::read_to_string(parsed.expected_path)
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let observed = fs::read_to_string(parsed.observed_path)
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    match parsed.target {
        cli::RulesetDriftTarget::Branch => {
            policy::compare_ruleset_snapshot_for_policy(&expected, &observed, &gatekeeper_policy)
        }
        cli::RulesetDriftTarget::Tag => policy::compare_tag_ruleset_snapshot_for_policy(
            &expected,
            &observed,
            &gatekeeper_policy,
        ),
    }
    .map_err(XtaskError::new)
}

fn run_deps_update(args: &[String]) -> Result<(), XtaskError> {
    let parsed = cli::parse_deps_update_args(args).map_err(XtaskError::new)?;
    let _plan = hygiene::plan_dependency_updates(parsed.as_of, parsed.min_age_days)
        .map_err(XtaskError::new)?;
    Ok(())
}

fn run_deps_age(args: &[String]) -> Result<(), XtaskError> {
    let default_root = default_repo_root();
    let parsed = cli::parse_deps_age_args(args, &default_root).map_err(XtaskError::new)?;
    match parsed.mode {
        cli::DepsAgeMode::Provision {
            pubtimes_out,
            pubtimes_sha256_out,
        } => {
            let out_path = cli::resolve_input_path(&parsed.root, pubtimes_out);
            let sha_out_path =
                pubtimes_sha256_out.map(|p| cli::resolve_input_path(&parsed.root, p));
            deps_age::run_deps_age_provision(
                &parsed.root,
                parsed.diff_base,
                &out_path,
                sha_out_path.as_deref(),
            )
            .map_err(XtaskError::new)
        }
        cli::DepsAgeMode::Check {
            pubtimes_file,
            pubtimes_sha256,
            advisory_db,
        } => {
            let resolved_pubtimes = cli::resolve_input_path(&parsed.root, pubtimes_file);
            let resolved_advisory_db =
                advisory_db.map(|p| cli::resolve_input_path(&parsed.root, p));
            deps_age::run_deps_age_check(
                &parsed.root,
                parsed.diff_base,
                &resolved_pubtimes,
                pubtimes_sha256,
                resolved_advisory_db.as_deref(),
            )
            .map_err(XtaskError::new)
        }
    }
}

fn run_hygiene_cmd(args: &[String]) -> Result<(), XtaskError> {
    let default_root = default_repo_root();
    let parsed = cli::parse_hygiene_args(args, &default_root).map_err(XtaskError::new)?;
    let mut policy = match parsed.rules_file {
        Some(path) => {
            let resolved = cli::resolve_input_path(&parsed.root, path);
            hygiene::load_enforced_text_hygiene_rules(&resolved).map_err(XtaskError::new)?
        }
        None => hygiene::load_pinned_text_hygiene_rules(&parsed.root).map_err(XtaskError::new)?,
    };
    if let Some(extra_path) = parsed.extra_rules_file {
        let resolved = cli::resolve_input_path(&parsed.root, extra_path);
        let extra = hygiene::load_text_hygiene_rules(&resolved).map_err(XtaskError::new)?;
        policy.merge(extra);
    }
    if let Some(text) = parsed.check_text {
        hygiene::validate_text_neutrality_with_policy(text, &policy).map_err(XtaskError::new)
    } else if let Some(path) = parsed.check_text_file {
        let resolved = cli::resolve_input_path(&parsed.root, path);
        let bytes = hygiene::read_file_bounded(&resolved, hygiene::MAX_HYGIENE_FILE_BYTES)
            .map_err(XtaskError::new)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| XtaskError::new("invalid-utf8-repository-file"))?;
        hygiene::validate_text_neutrality_with_policy(&text, &policy).map_err(XtaskError::new)
    } else if parsed.check_text_stdin {
        let bytes = hygiene::read_bounded(std::io::stdin(), hygiene::MAX_HYGIENE_FILE_BYTES)
            .map_err(XtaskError::new)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| XtaskError::new("invalid-utf8-repository-file"))?;
        hygiene::validate_text_neutrality_with_policy(&text, &policy).map_err(XtaskError::new)
    } else if let Some(range) = parsed.check_git_range {
        hygiene::validate_git_commit_range_with_policy(&parsed.root, range, &policy, true)
            .map_err(XtaskError::new)
    } else {
        hygiene::run_hygiene_with_policy(&parsed.root, &policy).map_err(XtaskError::new)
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
    let default_root = default_repo_root();
    match cmd {
        "policy-check" => {
            let root = cli::parse_root_only_args(rest, &default_root).map_err(XtaskError::new)?;
            policy::run_policy_check(&root).map_err(XtaskError::new)
        }
        "notice" => {
            let parsed = cli::parse_notice_args(rest, &default_root).map_err(XtaskError::new)?;
            policy::run_notice(&parsed.root, parsed.mode == cli::NoticeMode::Write)
                .map_err(XtaskError::new)
        }
        "hygiene" => run_hygiene_cmd(rest),
        "evidence-check" => run_evidence_check(rest),
        "ruleset-drift" => run_ruleset_drift(rest),
        "deps-update" => run_deps_update(rest),
        "deps-age" => run_deps_age(rest),
        "ci" => {
            let parsed = cli::parse_ci_args(rest, &default_root).map_err(XtaskError::new)?;
            quality::run_ci(&parsed.root, parsed.tier, parsed.bootstrap_tree_digest)
                .map_err(XtaskError::new)
        }
        "verify-coverage" => {
            let root = cli::parse_root_only_args(rest, &default_root).map_err(XtaskError::new)?;
            quality::run_verify_coverage(&root).map_err(XtaskError::new)
        }
        "verify-contracts-doctests" => {
            let root = cli::parse_root_only_args(rest, &default_root).map_err(XtaskError::new)?;
            quality::run_verify_contracts_doctests(&root).map_err(XtaskError::new)
        }
        "verify-mutants" => {
            let parsed =
                cli::parse_verify_mutants_args(rest, &default_root).map_err(XtaskError::new)?;
            if parsed.plan {
                quality::run_plan_mutants(
                    &parsed.root,
                    parsed.diff_base,
                    parsed.pr_shards,
                    parsed.full_shards,
                    parsed.diagnostics_file,
                )
                .map_err(XtaskError::new)
            } else if let (Some(plan_file), Some(expected_digest), Some(shard)) =
                (parsed.plan_file, parsed.expected_plan_digest, parsed.shard)
            {
                quality::run_verify_mutants_from_plan(
                    &parsed.root,
                    plan_file,
                    expected_digest,
                    shard,
                )
                .map_err(XtaskError::new)
            } else {
                quality::run_verify_mutants_direct(&parsed.root, parsed.shard)
                    .map_err(XtaskError::new)
            }
        }
        "verify-kani" => {
            let parsed =
                cli::parse_verify_kani_args(rest, &default_root).map_err(XtaskError::new)?;
            quality::run_verify_kani(&parsed.root, parsed.shard).map_err(XtaskError::new)
        }
        other => Err(XtaskError::new(format!("unknown-subcommand: {other}"))),
    }
}

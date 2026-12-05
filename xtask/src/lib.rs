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

fn parse_optional_root(args: &[String]) -> Result<PathBuf, XtaskError> {
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--root" {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| XtaskError::new("missing-root-argument"))?;
            return Ok(PathBuf::from(val));
        }
        idx += 1;
    }
    Ok(default_repo_root())
}

fn find_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == flag {
            return args.get(idx + 1).map(String::as_str);
        }
        idx += 1;
    }
    None
}

fn run_evidence_check(args: &[String]) -> Result<(), XtaskError> {
    let root = parse_optional_root(args)?;
    let expected_commit = find_flag_value(args, "--expected-commit")
        .ok_or_else(|| XtaskError::new("missing-expected-commit"))?;
    let as_of_unix = match find_flag_value(args, "--as-of-unix") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| XtaskError::new("invalid-as-of-unix"))?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| XtaskError::new("system-clock-before-unix-epoch"))?
            .as_secs(),
    };
    let schema_only = args.iter().any(|a| a == "--schema-only");
    let gatekeeper_toml = fs::read_to_string(root.join("governance/gatekeeper.toml"))
        .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let allowed_lanes =
        evidence::parse_required_provider_lanes(&gatekeeper_toml).map_err(XtaskError::new)?;
    let payload_owned: String;
    let payload: &str = if let Some(inline) = find_flag_value(args, "--payload") {
        inline
    } else if let Some(path) = find_flag_value(args, "--file") {
        payload_owned = fs::read_to_string(Path::new(path))
            .map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
        &payload_owned
    } else {
        return Err(XtaskError::new("missing-evidence-input"));
    };

    if schema_only {
        evidence::validate_evidence_schema_for_lanes(
            payload,
            &allowed_lanes,
            expected_commit,
            as_of_unix,
        )
        .map_err(XtaskError::new)
    } else {
        evidence::verify_authenticated_evidence(
            payload,
            &allowed_lanes,
            expected_commit,
            as_of_unix,
        )
        .map_err(XtaskError::new)
    }
}

fn run_ruleset_drift(args: &[String]) -> Result<(), XtaskError> {
    let expected_path = find_flag_value(args, "--expected")
        .ok_or_else(|| XtaskError::new("missing-expected-ruleset-path"))?;
    let observed_path = find_flag_value(args, "--observed")
        .ok_or_else(|| XtaskError::new("missing-observed-ruleset-path"))?;
    let expected =
        fs::read_to_string(expected_path).map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    let observed =
        fs::read_to_string(observed_path).map_err(|e| XtaskError::new(format!("io-error: {e}")))?;
    policy::compare_ruleset_snapshot(&expected, &observed).map_err(XtaskError::new)
}

fn run_deps_update(args: &[String]) -> Result<(), XtaskError> {
    if !args.iter().any(|a| a == "--plan") {
        return Err(XtaskError::new("deps-update-requires-plan-flag"));
    }
    let as_of = find_flag_value(args, "--as-of")
        .ok_or_else(|| XtaskError::new("missing-as-of-argument"))?;
    let min_age = match find_flag_value(args, "--min-age-days") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| XtaskError::new("invalid-minimum-publish-age"))?,
        None => 7,
    };
    let _plan = hygiene::plan_dependency_updates(as_of, min_age).map_err(XtaskError::new)?;
    Ok(())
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
            let root = parse_optional_root(rest)?;
            policy::run_policy_check(&root).map_err(XtaskError::new)
        }
        "hygiene" => {
            let root = parse_optional_root(rest)?;
            hygiene::run_hygiene(&root).map_err(XtaskError::new)
        }
        "evidence-check" => run_evidence_check(rest),
        "ruleset-drift" => run_ruleset_drift(rest),
        "deps-update" => run_deps_update(rest),
        "ci" => {
            let root = parse_optional_root(rest)?;
            let tier = find_flag_value(rest, "--tier").unwrap_or("fast");
            let digest = find_flag_value(rest, "--bootstrap-tree-digest");
            quality::run_ci(&root, tier, digest).map_err(XtaskError::new)
        }
        "verify-coverage" => {
            let root = parse_optional_root(rest)?;
            quality::run_verify_coverage(&root).map_err(XtaskError::new)
        }
        "verify-mutants" => {
            let root = parse_optional_root(rest)?;
            quality::run_verify_mutants(&root).map_err(XtaskError::new)
        }
        "verify-kani" => {
            let root = parse_optional_root(rest)?;
            quality::run_verify_kani(&root).map_err(XtaskError::new)
        }
        other => Err(XtaskError::new(format!("unknown-subcommand: {other}"))),
    }
}

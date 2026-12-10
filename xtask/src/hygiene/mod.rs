//! Repository hygiene and projection consistency checks.

use std::fs;
use std::path::Path;

mod budget;
mod git;
mod markup;
mod matching;
mod normalize;
mod policy;
mod ratios;

#[cfg(test)]
mod tests;

pub(crate) use budget::{
    MAX_HYGIENE_AGGREGATE_BYTES, MAX_HYGIENE_FILE_BYTES, read_bounded, read_file_bounded,
    sha256_hex,
};
pub(crate) use git::{collect_commit_range_identities, validate_git_commit_range_with_policy};
pub(crate) use matching::validate_text_neutrality_with_policy;
pub(crate) use policy::{
    TextHygienePolicy, load_enforced_text_hygiene_rules, load_pinned_text_hygiene_rules,
    load_text_hygiene_rules, plan_dependency_updates, unquote_toml_string,
    validate_codeowners_drift, validate_cooldown_projection, validate_glue_ownership,
};

use git::scan_tree_for_internal_endpoints;

fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("io-error: {e}"))
}

/// Execute all hygiene checks against `repo_root` using the pinned repository ruleset.
pub(crate) fn run_hygiene(repo_root: &Path) -> Result<(), String> {
    let policy = load_pinned_text_hygiene_rules(repo_root)?;
    run_hygiene_with_policy(repo_root, &policy)
}

/// Execute all hygiene checks against `repo_root`.
pub(crate) fn run_hygiene_with_policy(
    repo_root: &Path,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    let cargo_config = read_text(repo_root, ".cargo/config.toml")?;
    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let ownership_toml = read_text(repo_root, "governance/ownership.toml")?;
    let codeowners = read_text(repo_root, ".github/CODEOWNERS")?;

    validate_cooldown_projection(&cargo_config, &gates_toml)?;
    validate_codeowners_drift(&ownership_toml, &codeowners)?;
    let glue_array = crate::policy::extract_toml_array(&gates_toml, "coverage.xtask_glue", "paths")
        .ok_or_else(|| "missing-xtask-glue-paths".to_owned())?;
    let glue_paths = crate::policy::parse_string_list(&glue_array);
    if glue_paths.is_empty() {
        return Err("missing-xtask-glue-paths".to_owned());
    }
    for rel_path in &glue_paths {
        let glue_src = read_text(repo_root, rel_path)?;
        validate_glue_ownership(&glue_src)?;
    }
    scan_tree_for_internal_endpoints(repo_root, policy)?;
    Ok(())
}

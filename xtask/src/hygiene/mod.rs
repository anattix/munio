//! Repository hygiene and projection consistency checks.
//!
//! ## Neutrality word-boundary and concatenation policy
//!
//! Neutrality matchers establish word boundaries at:
//! 1. Non-word Unicode characters and configured term separators (spaces, hyphens, underscores,
//!    and punctuation).
//! 2. Explicit camelCase / PascalCase transitions backed by positive [`SourceCharCase`]
//!    provenance (`KnownLower` or non-uppercase preceding `KnownUpper` / `UnicodeUpper`, and
//!    acronym-to-TitleCase uppercase -> uppercase followed by `KnownLower`, `UnicodeLower`, or a
//!    digit-leet run leading into a lowercase letter). This catches configured labels joined after
//!    a preceding word — including Latin-diacritic, Cyrillic/Greek confusable, and leetspeak
//!    forms such as `myLabel`, `prefixLabelHelper`, `FOOLabel`, `FOOL0bel`, `v2Label`, or
//!    `myÉpoch1` — without weakening lowercase/all-caps inflection exemptions or fabricating
//!    boundaries on small-capital, modifier-letter, or other ambiguous characters.
//!
//! **Fully lowercase and all-caps-to-lowercase concatenations policy:** Arbitrary fully lowercase
//! alphabetic concatenations with neither a separator nor a case transition (for example `mylabel`
//! or ordinary compound words such as `backstage`, `footsteps`, `microwaves`, or `recommit`), as
//! well as all-caps prefixes glued directly onto a fully lowercase stem without a TitleCase
//! boundary (for example `PREFIXlabel`), are intentionally **out of scope** for substring matching,
//! outside the explicit authorship-suffix list (`AUTHORSHIP_COMPOUND_SUFFIXES`), numeric-affix
//! stripping (`strip_numeric_affix_stem`), and glued single-letter prefix rules
//! (`matches_concatenated_lettered_prefix`). This prevents false positives on ordinary English and
//! technical compound identifiers while preserving fail-closed detection on explicit identifier
//! boundaries and homoglyph evasions.

use std::path::Path;

mod budget;
mod encoded;
mod git;
mod lifetimes;
mod markup;
mod matching;
mod normalize;
mod policy;
mod ratios;

#[cfg(test)]
mod tests;

pub(crate) use budget::{
    MAX_HYGIENE_AGGREGATE_BYTES, MAX_HYGIENE_FILE_BYTES, read_bounded, read_file_bounded,
    try_sha256_hex,
};
pub(crate) use git::{
    collect_commit_range_identities, read_git_file_at_rev_optional,
    validate_git_commit_range_with_policy, verify_git_annotated_tag_exists,
};
pub(crate) use matching::validate_text_neutrality_with_policy;
pub(crate) use policy::{
    TextHygienePolicy, load_enforced_text_hygiene_rules, load_pinned_text_hygiene_rules,
    load_text_hygiene_rules, plan_dependency_updates, unquote_toml_string,
    validate_codeowners_drift, validate_cooldown_projection, validate_glue_ownership,
};

#[cfg(doc)]
use normalize::SourceCharCase;

use budget::read_regular_file_utf8_bounded;
use git::scan_tree_for_internal_endpoints;

fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    read_regular_file_utf8_bounded(&root.join(rel), MAX_HYGIENE_FILE_BYTES)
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
        .map_err(|err| format!("invalid-xtask-glue-paths: {err}"))?
        .ok_or_else(|| "missing-xtask-glue-paths".to_owned())?;
    let glue_paths = crate::policy::parse_string_list(&glue_array)
        .map_err(|err| format!("invalid-xtask-glue-paths: {err}"))?;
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

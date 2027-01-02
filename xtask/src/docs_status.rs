//! Crate registry, evidence-gated `README.md` block rendering, and documentation drift checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cli::DocsStatusMode;
use crate::evidence::{
    JsonValue, parse_coverage_rules, parse_json_strict, parse_kani_gate_config, strip_toml_comment,
};
use crate::hygiene::{
    MAX_HYGIENE_FILE_BYTES, TextHygienePolicy, load_pinned_text_hygiene_rules,
    read_git_file_at_rev_optional, try_sha256_hex, validate_text_neutrality_with_policy,
    verify_git_annotated_tag_exists,
};
use crate::policy::{
    CANONICAL_APACHE_2_LICENSE_LEN, CANONICAL_APACHE_2_LICENSE_SHA256, JobParseMode, WorkflowJob,
    WorkflowStep, current_utc_date, extract_toml_array, extract_toml_string,
    is_failure_suppressed_flag, parse_iso_date_ymd, parse_workflow_jobs_raw,
    parse_workflow_top_level, parse_workflow_top_level_permissions, read_confined_optional_bytes,
    read_text, resolve_confined_existing_path, validate_governance_exceptions,
    validate_labels_catalog, validate_rust_toolchain_configs, validate_supply_chain_vet_exemptions,
};

const MAX_SUMMARY_CHARS: usize = 80;
const MAX_LIMITATIONS_CHARS: usize = 120;
const ALLOWED_ROLES: [&str; 4] = ["library", "binary", "tooling", "test-support"];
const ALLOWED_MATURITIES: [&str; 4] = ["unassessed", "experimental", "preview", "stable"];
const REQUIRED_GENERATED_BLOCKS: [&str; 5] = [
    "badges",
    "release-status",
    "crate-table",
    "assurance",
    "releases",
];
const REQUIRED_COMMUNITY_DOCS: [&str; 4] = [
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
];
const OPTIONAL_COMMUNITY_DOCS: [&str; 1] = ["SUPPORT.md"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrateEntry {
    pub(crate) package: String,
    pub(crate) path: String,
    pub(crate) area: String,
    pub(crate) role: String,
    pub(crate) maturity: String,
    pub(crate) since: String,
    pub(crate) summary: String,
    pub(crate) limitations: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrateRegistry {
    pub(crate) crates: Vec<CrateEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseHeading {
    pub(crate) version: String,
    pub(crate) date: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RepoStateSnapshot {
    pub(crate) has_discussions: bool,
    pub(crate) private_vulnerability_reporting: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BadgeEvidence {
    pub(crate) repo_slug: String,
    pub(crate) has_ci_workflow: bool,
    pub(crate) license_canonical: bool,
    pub(crate) toolchain_channel: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AssuranceEvidence {
    pub(crate) kani_harness_count: Option<usize>,
    pub(crate) decision_coverage_floor: Option<u64>,
    pub(crate) cli_coverage_floor: Option<u64>,
    pub(crate) zero_survivor_mutation: bool,
    pub(crate) postgres_majors: Vec<String>,
    pub(crate) vet_exemption_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RenderedBlocks {
    pub(crate) badges: String,
    pub(crate) release_status: String,
    pub(crate) crate_table: String,
    pub(crate) assurance: String,
    pub(crate) releases: String,
}

fn parse_toml_basic_string(raw: &str, err_code: &str) -> Result<String, String> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| err_code.to_owned())?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                _ => return Err(err_code.to_owned()),
            }
        } else if ch == '"' || ch == '\r' || ch == '\n' {
            return Err(err_code.to_owned());
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_strict_toml_string_array(array_body: &str, err_code: &str) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut rest = array_body;
    let mut expect_item_or_end = true;

    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
        if rest.is_empty() {
            break;
        }
        if !expect_item_or_end {
            let Some(after_comma) = rest.strip_prefix(',') else {
                return Err(err_code.to_owned());
            };
            rest = after_comma;
            expect_item_or_end = true;
            continue;
        }
        if !rest.starts_with('"') {
            return Err(err_code.to_owned());
        }
        let mut escaped = false;
        let mut end_idx = None;
        for (offset, ch) in rest.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end_idx = Some(offset + 1);
                break;
            }
        }
        let Some(end) = end_idx else {
            return Err(err_code.to_owned());
        };
        items.push(parse_toml_basic_string(&rest[..end], err_code)?);
        rest = &rest[end..];
        expect_item_or_end = false;
    }

    Ok(items)
}

fn is_safe_relative_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let mut saw_segment = false;
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        saw_segment = true;
    }
    saw_segment
}

fn is_canonical_semver_triplet(raw: &str) -> bool {
    let mut parts = raw.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch].iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    })
}

fn parse_stable_train_patch(version: &str) -> Option<u64> {
    let patch = version.strip_prefix("0.1.")?;
    if !patch.bytes().all(|b| b.is_ascii_digit()) || (patch.len() > 1 && patch.starts_with('0')) {
        return None;
    }
    patch.parse::<u64>().ok()
}

/// Extract valid `## [X.Y.Z] - YYYY-MM-DD` release headings from `CHANGELOG.md`.
pub(crate) fn parse_changelog_releases(changelog: &str) -> Vec<ReleaseHeading> {
    let mut releases = Vec::new();
    for raw_line in changelog.lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some(rest) = line.strip_prefix("## [") else {
            continue;
        };
        let Some((version, date)) = rest.split_once("] - ") else {
            continue;
        };
        if is_canonical_semver_triplet(version) && parse_iso_date_ymd(date).is_ok() {
            releases.push(ReleaseHeading {
                version: version.to_owned(),
                date: date.to_owned(),
            });
        }
    }
    releases
}

/// Return the highest-patch `0.1.N` release heading regardless of changelog ordering.
pub(crate) fn latest_stable_train_release(releases: &[ReleaseHeading]) -> Option<&ReleaseHeading> {
    releases
        .iter()
        .filter_map(|heading| Some((parse_stable_train_patch(&heading.version)?, heading)))
        .max_by_key(|(patch, _)| *patch)
        .map(|(_, heading)| heading)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegistrySection {
    TopLevel,
    Crate,
}

fn finalize_crate_fields(fields: BTreeMap<String, String>) -> Result<CrateEntry, String> {
    let get_required = |key: &str| -> Result<String, String> {
        fields
            .get(key)
            .cloned()
            .ok_or_else(|| format!("crate-registry-invalid: missing required field `{key}`"))
    };
    let package = get_required("package")?;
    let path = get_required("path")?;
    let area = get_required("area")?;
    let role = get_required("role")?;
    let maturity = get_required("maturity")?;
    let since = get_required("since")?;
    let summary = get_required("summary")?;
    let limitations = fields.get("limitations").cloned().unwrap_or_default();
    Ok(CrateEntry {
        package,
        path,
        area,
        role,
        maturity,
        since,
        summary,
        limitations,
    })
}

/// Strictly parse `governance/crates.toml`.
pub(crate) fn parse_crate_registry(crates_toml: &str) -> Result<CrateRegistry, String> {
    if crates_toml.contains('\r') {
        return Err("crate-registry-invalid: crlf line endings are forbidden".to_owned());
    }
    let mut section = RegistrySection::TopLevel;
    let mut saw_schema_version = false;
    let mut crates = Vec::new();
    let mut current_fields: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in crates_toml.split('\n') {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            if section == RegistrySection::Crate {
                crates.push(finalize_crate_fields(std::mem::take(&mut current_fields))?);
            }
            section = match trimmed {
                "[[crates]]" => RegistrySection::Crate,
                _ => {
                    return Err("crate-registry-invalid: unexpected section header".to_owned());
                }
            };
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err("crate-registry-invalid: malformed key-value line".to_owned());
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match section {
            RegistrySection::TopLevel => {
                if key == "schema_version" && val == "1" && !saw_schema_version {
                    saw_schema_version = true;
                } else {
                    return Err(
                        "crate-registry-invalid: expected single schema_version = 1".to_owned()
                    );
                }
            }
            RegistrySection::Crate => {
                if !matches!(
                    key,
                    "package"
                        | "path"
                        | "area"
                        | "role"
                        | "maturity"
                        | "since"
                        | "summary"
                        | "limitations"
                ) || current_fields.contains_key(key)
                {
                    return Err("crate-registry-invalid: unknown or duplicate field".to_owned());
                }
                let parsed =
                    parse_toml_basic_string(val, "crate-registry-invalid: invalid string value")?;
                current_fields.insert(key.to_owned(), parsed);
            }
        }
    }

    if section == RegistrySection::Crate {
        crates.push(finalize_crate_fields(current_fields)?);
    }

    if !saw_schema_version || crates.is_empty() {
        return Err("crate-registry-invalid: missing schema_version or crates".to_owned());
    }

    Ok(CrateRegistry { crates })
}

/// Extract valid `area/*` label suffixes from the declared label catalog.
pub(crate) fn extract_declared_area_suffixes(
    declared_labels: &BTreeSet<String>,
) -> BTreeSet<String> {
    declared_labels
        .iter()
        .filter_map(|label| label.strip_prefix("area/").map(str::to_owned))
        .collect()
}

/// Return true when `word` appears as a case-insensitive ASCII whole word in `text`.
pub(crate) fn contains_ascii_word_case_insensitive(text: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let hay = text.to_ascii_lowercase();
    let needle = word.to_ascii_lowercase();
    let hay_bytes = hay.as_bytes();
    let needle_bytes = needle.as_bytes();
    hay_bytes
        .windows(needle_bytes.len())
        .enumerate()
        .any(|(start, window)| {
            window == needle_bytes
                && start
                    .checked_sub(1)
                    .is_none_or(|prev| !is_word_byte(hay_bytes[prev]))
                && hay_bytes
                    .get(start.saturating_add(needle_bytes.len()))
                    .is_none_or(|&next| !is_word_byte(next))
        })
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_token_delimited(text: &str, token: &str) -> Option<usize> {
    if token.is_empty() {
        return None;
    }
    let hay_bytes = text.as_bytes();
    let token_bytes = token.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    hay_bytes
        .windows(token_bytes.len())
        .enumerate()
        .find_map(|(start, window)| {
            (window == token_bytes
                && start
                    .checked_sub(1)
                    .is_none_or(|prev| !is_ident(hay_bytes[prev]))
                && hay_bytes
                    .get(start.saturating_add(token_bytes.len()))
                    .is_none_or(|&next| !is_ident(next)))
            .then_some(start)
        })
}

fn contains_token_delimited(text: &str, token: &str) -> bool {
    find_token_delimited(text, token).is_some()
}

fn contains_ordered_token_pair(text: &str, from: &str, to: &str) -> bool {
    let Some(first_start) = find_token_delimited(text, from) else {
        return false;
    };
    let rest = &text[first_start.saturating_add(from.len())..];
    contains_token_delimited(rest, to)
}

fn crate_field_invalid(package: &str, field: &str) -> String {
    format!("crate-registry-invalid: crate `{package}` has invalid `{field}`")
}

/// Validate all semantic invariants of `governance/crates.toml` entries.
pub(crate) fn validate_crate_registry_entries(
    registry: &CrateRegistry,
    declared_areas: &BTreeSet<String>,
    released_versions: &BTreeSet<String>,
    hygiene_policy: &TextHygienePolicy,
    product_token: &str,
) -> Result<(), String> {
    for entry in &registry.crates {
        if entry.package.is_empty()
            || !entry
                .package
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err("crate-registry-invalid: entry has invalid package name".to_owned());
        }
        let pkg = entry.package.as_str();
        if !is_safe_relative_path(&entry.path) {
            return Err(crate_field_invalid(pkg, "path"));
        }
        if !declared_areas.contains(&entry.area) {
            return Err(crate_field_invalid(pkg, "area"));
        }
        if !ALLOWED_ROLES.contains(&entry.role.as_str()) {
            return Err(crate_field_invalid(pkg, "role"));
        }
        if !ALLOWED_MATURITIES.contains(&entry.maturity.as_str()) {
            return Err(crate_field_invalid(pkg, "maturity"));
        }
        if entry.maturity == "stable" && entry.since == "unreleased" {
            return Err(crate_field_invalid(pkg, "since"));
        }
        if entry.since != "unreleased" && !released_versions.contains(&entry.since) {
            return Err(crate_field_invalid(pkg, "since"));
        }
        if entry.summary.is_empty()
            || entry.summary.trim() != entry.summary
            || entry.summary.chars().count() > MAX_SUMMARY_CHARS
            || entry.summary.contains('|')
            || entry.summary.bytes().any(|b| b.is_ascii_control())
            || contains_ascii_word_case_insensitive(&entry.summary, product_token)
        {
            return Err(crate_field_invalid(pkg, "summary"));
        }
        validate_text_neutrality_with_policy(&entry.summary, hygiene_policy)
            .map_err(|_| crate_field_invalid(pkg, "summary"))?;

        if entry.limitations.chars().count() > MAX_LIMITATIONS_CHARS
            || entry.limitations.trim() != entry.limitations
            || entry.limitations.bytes().any(|b| b.is_ascii_control())
            || contains_ascii_word_case_insensitive(&entry.limitations, product_token)
        {
            return Err(crate_field_invalid(pkg, "limitations"));
        }
        if !entry.limitations.is_empty() {
            validate_text_neutrality_with_policy(&entry.limitations, hygiene_policy)
                .map_err(|_| crate_field_invalid(pkg, "limitations"))?;
        }
    }
    Ok(())
}

/// Extract `[workspace].members` in exact declaration order from root `Cargo.toml`.
pub(crate) fn parse_workspace_members_order(root_cargo_toml: &str) -> Result<Vec<String>, String> {
    let array_body = extract_toml_array(root_cargo_toml, "workspace", "members")
        .map_err(|_| "crate-registry-drift".to_owned())?
        .ok_or_else(|| "crate-registry-drift".to_owned())?;
    let members = parse_strict_toml_string_array(&array_body, "crate-registry-drift")?;
    if members.is_empty() {
        return Err("crate-registry-drift".to_owned());
    }
    Ok(members)
}

fn normalize_member_rel_path(workspace_root: &str, manifest_path: &str) -> Result<String, String> {
    let norm_root = workspace_root.replace('\\', "/");
    let norm_root = norm_root.trim_end_matches('/');
    let norm_manifest = manifest_path.replace('\\', "/");
    let rel = norm_manifest
        .strip_prefix(norm_root)
        .and_then(|s| s.strip_prefix('/'))
        .ok_or_else(|| "crate-registry-drift".to_owned())?;
    let dir = rel
        .strip_suffix("/Cargo.toml")
        .ok_or_else(|| "crate-registry-drift".to_owned())?;
    if !is_safe_relative_path(dir) {
        return Err("crate-registry-drift".to_owned());
    }
    Ok(dir.to_owned())
}

/// Extract `(relative_member_path -> package_name)` from offline `cargo metadata` JSON.
pub(crate) fn parse_metadata_workspace_members(
    cargo_metadata_json: &str,
) -> Result<BTreeMap<String, String>, String> {
    let parsed =
        parse_json_strict(cargo_metadata_json).map_err(|_| "crate-registry-drift".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("crate-registry-drift".to_owned());
    };
    let Some(JsonValue::String(workspace_root)) = root.get("workspace_root") else {
        return Err("crate-registry-drift".to_owned());
    };
    let Some(JsonValue::Array(raw_members)) = root.get("workspace_members") else {
        return Err("crate-registry-drift".to_owned());
    };
    let mut member_ids = BTreeSet::new();
    for item in raw_members {
        let JsonValue::String(id) = item else {
            return Err("crate-registry-drift".to_owned());
        };
        member_ids.insert(id.as_str());
    }
    let Some(JsonValue::Array(packages)) = root.get("packages") else {
        return Err("crate-registry-drift".to_owned());
    };
    let mut result = BTreeMap::new();
    for raw_pkg in packages {
        let JsonValue::Object(pkg) = raw_pkg else {
            return Err("crate-registry-drift".to_owned());
        };
        let Some(JsonValue::String(id)) = pkg.get("id") else {
            return Err("crate-registry-drift".to_owned());
        };
        if !member_ids.contains(id.as_str()) {
            continue;
        }
        let Some(JsonValue::String(name)) = pkg.get("name") else {
            return Err("crate-registry-drift".to_owned());
        };
        let Some(JsonValue::String(manifest_path)) = pkg.get("manifest_path") else {
            return Err("crate-registry-drift".to_owned());
        };
        let rel_dir = normalize_member_rel_path(workspace_root, manifest_path)?;
        if result.insert(rel_dir, name.clone()).is_some() {
            return Err("crate-registry-drift".to_owned());
        }
    }
    if result.len() != member_ids.len() {
        return Err("crate-registry-drift".to_owned());
    }
    Ok(result)
}

/// Verify that `governance/crates.toml` covers `[workspace].members` in exact order with matching
/// Cargo manifest package names.
pub(crate) fn validate_registry_matches_workspace(
    registry: &CrateRegistry,
    member_order: &[String],
    metadata_members: &BTreeMap<String, String>,
) -> Result<(), String> {
    if registry.crates.len() != member_order.len() || member_order.len() != metadata_members.len() {
        return Err("crate-registry-drift".to_owned());
    }
    let mut seen_packages = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    for (entry, expected_path) in registry.crates.iter().zip(member_order.iter()) {
        if entry.path != *expected_path {
            return Err("crate-registry-drift".to_owned());
        }
        if !seen_paths.insert(entry.path.as_str()) || !seen_packages.insert(entry.package.as_str())
        {
            return Err("crate-registry-drift".to_owned());
        }
        let Some(expected_pkg) = metadata_members.get(&entry.path) else {
            return Err("crate-registry-drift".to_owned());
        };
        if entry.package != *expected_pkg {
            return Err("crate-registry-drift".to_owned());
        }
    }
    Ok(())
}

/// Extract the `## [Unreleased]` section body from `CHANGELOG.md`.
fn extract_unreleased_changelog_section(changelog: &str) -> Option<String> {
    let mut in_section = false;
    let mut lines = Vec::new();
    for raw_line in changelog.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line == "## [Unreleased]" {
            in_section = true;
            continue;
        }
        if in_section {
            if line.starts_with("## ") {
                break;
            }
            lines.push(line);
        }
    }
    in_section.then(|| lines.join("\n"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrateTransition<'a> {
    MaturityChanged {
        package: &'a str,
        from: &'a str,
        to: &'a str,
    },
    SinceChanged {
        package: &'a str,
        from: &'a str,
        to: &'a str,
    },
    AddedElevatedMaturity {
        package: &'a str,
        to: &'a str,
    },
    AddedReleasedSince {
        package: &'a str,
        to: &'a str,
    },
    Removed {
        package: &'a str,
    },
}

fn contains_ascii_phrase_case_insensitive(haystack: &str, phrase: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    lower.match_indices(phrase).any(|(start, _)| {
        let end = start + phrase.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        before_ok && after_ok
    })
}

fn contains_since_key_delimiter(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    lower.match_indices("since").any(|(start, _)| {
        let end = start + 5;
        let before_ok = start == 0
            || (!bytes[start - 1].is_ascii_alphanumeric()
                && bytes[start - 1] != b'-'
                && bytes[start - 1] != b'_');
        before_ok && matches!(bytes.get(end), Some(b':' | b'='))
    })
}

fn contains_since_field_marker(bullet: &str) -> bool {
    bullet.contains("`since`")
        || contains_since_key_delimiter(bullet)
        || contains_ascii_phrase_case_insensitive(bullet, "release baseline")
}

fn extract_unreleased_bullets(unreleased: &str) -> Vec<String> {
    let mut bullets = Vec::new();
    let mut current: Option<String> = None;
    let mut fence_state: Option<CodeFenceState> = None;

    for raw_line in unreleased.lines() {
        let line = raw_line.trim_end_matches('\r');
        if update_code_fence_state(&mut fence_state, line) {
            if let Some(done) = current.take() {
                bullets.push(done);
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if let Some(done) = current.take() {
                bullets.push(done);
            }
            continue;
        }
        if let Some(item_body) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("+ "))
        {
            if let Some(done) = current.take() {
                bullets.push(done);
            }
            current = Some(item_body.to_owned());
        } else if let Some(active) = current.as_mut() {
            active.push(' ');
            active.push_str(trimmed);
        }
    }
    if let Some(done) = current {
        bullets.push(done);
    }
    bullets
}

fn bullet_documents_transition(bullet: &str, transition: CrateTransition<'_>) -> bool {
    match transition {
        CrateTransition::MaturityChanged { package, from, to } => {
            contains_token_delimited(bullet, package)
                && contains_ascii_word_case_insensitive(bullet, "maturity")
                && contains_ordered_token_pair(bullet, from, to)
        }
        CrateTransition::SinceChanged { package, from, to } => {
            contains_token_delimited(bullet, package)
                && contains_since_field_marker(bullet)
                && contains_ordered_token_pair(bullet, from, to)
        }
        CrateTransition::AddedElevatedMaturity { package, to } => {
            contains_token_delimited(bullet, package)
                && contains_ascii_word_case_insensitive(bullet, "maturity")
                && contains_token_delimited(bullet, to)
        }
        CrateTransition::AddedReleasedSince { package, to } => {
            contains_token_delimited(bullet, package)
                && contains_since_field_marker(bullet)
                && contains_token_delimited(bullet, to)
        }
        CrateTransition::Removed { package } => {
            contains_token_delimited(bullet, package)
                && (contains_ascii_word_case_insensitive(bullet, "remove")
                    || contains_ascii_word_case_insensitive(bullet, "removed"))
        }
    }
}

/// Verify that every crate maturity transition, release-baseline (`since`) change, or crate
/// removal relative to `base_registry` is explicitly documented in an `[Unreleased]` bullet in
/// `CHANGELOG.md` with its field keyword and ordered `(from -> to)` tokens.
pub(crate) fn validate_maturity_transitions(
    base_registry: &CrateRegistry,
    current_registry: &CrateRegistry,
    changelog: &str,
) -> Result<(), String> {
    let base_map: BTreeMap<&str, (&str, &str)> = base_registry
        .crates
        .iter()
        .map(|entry| {
            (
                entry.package.as_str(),
                (entry.maturity.as_str(), entry.since.as_str()),
            )
        })
        .collect();
    let mut current_packages = BTreeSet::new();
    let mut transitions: Vec<CrateTransition<'_>> = Vec::new();
    for entry in &current_registry.crates {
        current_packages.insert(entry.package.as_str());
        match base_map.get(entry.package.as_str()) {
            Some(&(prev_maturity, prev_since)) => {
                if prev_maturity != entry.maturity.as_str() {
                    transitions.push(CrateTransition::MaturityChanged {
                        package: entry.package.as_str(),
                        from: prev_maturity,
                        to: entry.maturity.as_str(),
                    });
                }
                if prev_since != entry.since.as_str() {
                    transitions.push(CrateTransition::SinceChanged {
                        package: entry.package.as_str(),
                        from: prev_since,
                        to: entry.since.as_str(),
                    });
                }
            }
            None => {
                if matches!(entry.maturity.as_str(), "preview" | "stable") {
                    transitions.push(CrateTransition::AddedElevatedMaturity {
                        package: entry.package.as_str(),
                        to: entry.maturity.as_str(),
                    });
                }
                if entry.since != "unreleased" {
                    transitions.push(CrateTransition::AddedReleasedSince {
                        package: entry.package.as_str(),
                        to: entry.since.as_str(),
                    });
                }
            }
        }
    }
    for &package in base_map.keys() {
        if !current_packages.contains(package) {
            transitions.push(CrateTransition::Removed { package });
        }
    }
    if transitions.is_empty() {
        return Ok(());
    }
    let Some(unreleased) = extract_unreleased_changelog_section(changelog) else {
        return Err("changelog-transition-missing".to_owned());
    };
    let bullets = extract_unreleased_bullets(&unreleased);
    for transition in transitions {
        let documented = bullets
            .iter()
            .any(|bullet| bullet_documents_transition(bullet, transition));
        if !documented {
            return Err("changelog-transition-missing".to_owned());
        }
    }
    Ok(())
}

fn is_numbered_adr_filename(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".md") else {
        return false;
    };
    let bytes = stem.as_bytes();
    bytes.len() > 5 && bytes[0..4].iter().all(u8::is_ascii_digit) && bytes[4] == b'-'
}

/// Parse `[docs].adrs` from `governance/inventory.toml`.
pub(crate) fn parse_inventory_adrs(inventory_toml: &str) -> Result<Vec<String>, String> {
    let array_body = extract_toml_array(inventory_toml, "docs", "adrs")
        .map_err(|_| "adr-inventory-drift".to_owned())?
        .ok_or_else(|| "adr-inventory-drift".to_owned())?;
    let adrs = parse_strict_toml_string_array(&array_body, "adr-inventory-drift")?;
    let mut seen = BTreeSet::new();
    for item in &adrs {
        if !is_safe_relative_path(item) || !seen.insert(item.as_str()) {
            return Err("adr-inventory-drift".to_owned());
        }
    }
    Ok(adrs)
}

/// Verify that `governance/inventory.toml` `[docs].adrs` equals the exact set of numbered decision
/// records under `docs/decisions/`.
pub(crate) fn validate_adr_inventory(repo_root: &Path, inventory_toml: &str) -> Result<(), String> {
    let declared = parse_inventory_adrs(inventory_toml)?;
    let declared_set: BTreeSet<String> = declared.into_iter().collect();
    let decisions_dir =
        resolve_confined_existing_path(repo_root, Path::new("docs/decisions"), false, true)
            .map_err(|_| "adr-inventory-drift".to_owned())?;
    let entries = fs::read_dir(&decisions_dir).map_err(|_| "adr-inventory-drift".to_owned())?;
    let mut discovered = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|_| "adr-inventory-drift".to_owned())?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !is_numbered_adr_filename(name) {
            continue;
        }
        let rel = format!("docs/decisions/{name}");
        let confined = resolve_confined_existing_path(repo_root, Path::new(&rel), true, false)
            .map_err(|_| "adr-inventory-drift".to_owned())?;
        let content =
            fs::read_to_string(&confined).map_err(|_| "adr-inventory-drift".to_owned())?;
        if content.trim().is_empty() {
            return Err("adr-inventory-drift".to_owned());
        }
        discovered.insert(rel);
    }
    if discovered != declared_set {
        return Err("adr-inventory-drift".to_owned());
    }
    Ok(())
}

const REPO_SLUG_INVALID_ERR: &str =
    "crate-registry-invalid: Cargo.toml workspace.package.repository";
const MUTATION_SHARDS_REQUIRED_IF: &str = "needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''";

/// Extract `<org>/<repo>` slug from `[workspace.package].repository` in `Cargo.toml`.
pub(crate) fn extract_repo_slug(root_cargo_toml: &str) -> Result<String, String> {
    let url = extract_toml_string(root_cargo_toml, "workspace.package", "repository")
        .map_err(|_| REPO_SLUG_INVALID_ERR.to_owned())?
        .ok_or_else(|| REPO_SLUG_INVALID_ERR.to_owned())?;
    let rest = url
        .strip_prefix("https://github.com/")
        .ok_or_else(|| REPO_SLUG_INVALID_ERR.to_owned())?;
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let Some((org, repo)) = rest.split_once('/') else {
        return Err(REPO_SLUG_INVALID_ERR.to_owned());
    };
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    if !valid_seg(org) || !valid_seg(repo) {
        return Err(REPO_SLUG_INVALID_ERR.to_owned());
    }
    Ok(format!("{org}/{repo}"))
}

fn parse_ci_jobs_map(ci_yml: &str) -> Option<BTreeMap<String, WorkflowJob>> {
    let parsed = parse_workflow_jobs_raw(ci_yml, JobParseMode::AllJobsEnvAudit).ok()?;
    let mut map = BTreeMap::new();
    for (id, job, job_err) in parsed {
        if job_err.is_some() {
            return None;
        }
        map.insert(id, job);
    }
    Some(map)
}

fn job_is_actively_enforced(job: &WorkflowJob, allowed_if: Option<&str>) -> bool {
    !is_failure_suppressed_flag(job.continue_on_error.as_deref())
        && job.if_expr.as_deref() == allowed_if
}

/// Extract ordered unique PostgreSQL major versions from the active
/// `postgres-rls-conformance-matrix` + `postgres-rls-conformance` job pair in
/// `.github/workflows/ci.yml`.
pub(crate) fn extract_postgres_majors_from_ci(ci_yml: &str) -> Vec<String> {
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return Vec::new();
    };
    let Some(matrix_job) = jobs.get("postgres-rls-conformance-matrix") else {
        return Vec::new();
    };
    let Some(gate_job) = jobs.get("postgres-rls-conformance") else {
        return Vec::new();
    };
    if !job_is_actively_enforced(matrix_job, None)
        || !job_is_actively_enforced(gate_job, Some("always()"))
        || gate_job.name.as_deref() != Some("PostgreSQL RLS Conformance")
        || !gate_job
            .needs
            .iter()
            .any(|dep| dep == "postgres-rls-conformance-matrix")
    {
        return Vec::new();
    }
    let mut majors = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &matrix_job.matrix_include {
        if let Some(candidate) = entry.get("pg_version")
            && !candidate.is_empty()
            && candidate.bytes().all(|b| b.is_ascii_digit())
            && seen.insert(candidate.clone())
        {
            majors.push(candidate.clone());
        }
    }
    majors
}

fn is_daily_cron_expression(expr: &str) -> bool {
    let fields: Vec<&str> = expr.split_ascii_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    let minute_ok = fields[0].bytes().all(|b| b.is_ascii_digit())
        && fields[0].parse::<u8>().is_ok_and(|m| m <= 59);
    let hour_ok = fields[1].bytes().all(|b| b.is_ascii_digit())
        && fields[1].parse::<u8>().is_ok_and(|h| h <= 23);
    minute_ok && hour_ok && fields[2] == "*" && fields[3] == "*" && fields[4] == "*"
}

/// Return true when `.github/workflows/ci.yml` declares `push` to `main` and a daily `schedule`
/// cron trigger, actively enforces `mutation-plan`, `mutation-shards`, and `coverage-and-mutants`
/// (`Coverage & Mutation Gates`), and `.github/rulesets/branches.json` requires that context.
pub(crate) fn ci_enforces_main_and_daily_mutation_sweeps(ci_yml: &str, ruleset_json: &str) -> bool {
    if !ruleset_has_required_context(ruleset_json, "Coverage & Mutation Gates") {
        return false;
    }
    let Ok(top) = parse_workflow_top_level(ci_yml) else {
        return false;
    };
    let pushes_main = top.triggers.has_push
        && top
            .triggers
            .push_branches
            .as_deref()
            .is_some_and(|branches| branches.iter().any(|b| b == "main"));
    let has_daily_schedule = top.events.contains("schedule")
        && top
            .triggers
            .schedule_crons
            .iter()
            .any(|cron| is_daily_cron_expression(cron));
    if !pushes_main || !has_daily_schedule {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(plan_job) = jobs.get("mutation-plan") else {
        return false;
    };
    let Some(shards_job) = jobs.get("mutation-shards") else {
        return false;
    };
    let Some(gate_job) = jobs.get("coverage-and-mutants") else {
        return false;
    };
    job_is_actively_enforced(plan_job, None)
        && job_is_actively_enforced(shards_job, Some(MUTATION_SHARDS_REQUIRED_IF))
        && shards_job.needs.iter().any(|dep| dep == "mutation-plan")
        && job_is_actively_enforced(gate_job, Some("always()"))
        && gate_job.name.as_deref() == Some("Coverage & Mutation Gates")
        && gate_job.needs.iter().any(|dep| dep == "mutation-plan")
        && gate_job.needs.iter().any(|dep| dep == "mutation-shards")
}

/// Return true when `.github/workflows/ci.yml` declares both `pull_request` and `push` to `main`
/// triggers and actively enforces `kani-proofs-matrix` + `kani-proofs`
/// (`Bounded Kani Formal Verification`).
pub(crate) fn ci_runs_kani_on_pr_and_main(ci_yml: &str) -> bool {
    let Ok(top) = parse_workflow_top_level(ci_yml) else {
        return false;
    };
    let pushes_main = top.triggers.has_push
        && top
            .triggers
            .push_branches
            .as_deref()
            .is_some_and(|branches| branches.iter().any(|b| b == "main"));
    if !top.events.contains("pull_request") || !pushes_main {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(matrix_job) = jobs.get("kani-proofs-matrix") else {
        return false;
    };
    let Some(gate_job) = jobs.get("kani-proofs") else {
        return false;
    };
    job_is_actively_enforced(matrix_job, None)
        && job_is_actively_enforced(gate_job, Some("always()"))
        && gate_job.name.as_deref() == Some("Bounded Kani Formal Verification")
        && gate_job.needs.iter().any(|dep| dep == "kani-proofs-matrix")
}

/// Return true when `.github/rulesets/branches.json` lists `context` as a required status check.
pub(crate) fn ruleset_has_required_context(ruleset_json: &str, context: &str) -> bool {
    let Ok(JsonValue::Object(root)) = parse_json_strict(ruleset_json) else {
        return false;
    };
    let Some(JsonValue::Array(rules)) = root.get("rules") else {
        return false;
    };
    for rule in rules {
        let JsonValue::Object(rule_obj) = rule else {
            continue;
        };
        if !matches!(
            rule_obj.get("type"),
            Some(JsonValue::String(kind)) if kind == "required_status_checks"
        ) {
            continue;
        }
        let Some(JsonValue::Object(params)) = rule_obj.get("parameters") else {
            continue;
        };
        let Some(JsonValue::Array(checks)) = params.get("required_status_checks") else {
            continue;
        };
        for check in checks {
            if let JsonValue::Object(check_obj) = check
                && matches!(
                    check_obj.get("context"),
                    Some(JsonValue::String(name)) if name == context
                )
            {
                return true;
            }
        }
    }
    false
}

fn step_runs_enforced_command(step: &WorkflowStep, expected_command: &str) -> bool {
    !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.if_expr.is_none()
        && step.run.as_deref().is_some_and(|script| {
            script
                .lines()
                .map(str::trim)
                .any(|line| line == expected_command)
        })
}

fn job_runs_enforced_command(job: &WorkflowJob, expected_command: &str) -> bool {
    job.steps
        .iter()
        .any(|step| step_runs_enforced_command(step, expected_command))
}

/// Return true when `.github/workflows/ci.yml` actively enforces `coverage-check`
/// (`cargo xtask verify-coverage`) aggregated by `coverage-and-mutants`
/// (`Coverage & Mutation Gates`) and `.github/rulesets/branches.json` requires that context.
pub(crate) fn ci_enforces_coverage(ci_yml: &str, ruleset_json: &str) -> bool {
    if !ruleset_has_required_context(ruleset_json, "Coverage & Mutation Gates") {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(cov_job) = jobs.get("coverage-check") else {
        return false;
    };
    let Some(gate_job) = jobs.get("coverage-and-mutants") else {
        return false;
    };
    job_is_actively_enforced(cov_job, None)
        && job_runs_enforced_command(cov_job, "cargo xtask verify-coverage")
        && job_is_actively_enforced(gate_job, Some("always()"))
        && gate_job.name.as_deref() == Some("Coverage & Mutation Gates")
        && gate_job.needs.iter().any(|dep| dep == "coverage-check")
}

/// Return true when `.github/workflows/ci.yml` actively enforces `supply-chain`
/// (`Supply-Chain Gates`) running both `cargo deny --locked --offline --all-features check` and
/// `cargo vet --locked`, and `.github/rulesets/branches.json` requires that context.
pub(crate) fn ci_enforces_supply_chain(ci_yml: &str, ruleset_json: &str) -> bool {
    if !ruleset_has_required_context(ruleset_json, "Supply-Chain Gates") {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(sc_job) = jobs.get("supply-chain") else {
        return false;
    };
    job_is_actively_enforced(sc_job, None)
        && sc_job.name.as_deref() == Some("Supply-Chain Gates")
        && job_runs_enforced_command(sc_job, "cargo deny --locked --offline --all-features check")
        && job_runs_enforced_command(sc_job, "cargo vet --locked")
}

fn effective_job_permission<'a>(
    top_perms: &'a BTreeMap<String, String>,
    job: &'a WorkflowJob,
    scope: &str,
) -> Option<&'a str> {
    if job.has_permissions {
        job.permissions.get(scope).map(String::as_str)
    } else {
        top_perms.get(scope).map(String::as_str)
    }
}

fn is_pinned_attest_build_provenance_step(step: &WorkflowStep) -> bool {
    !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.if_expr.is_none()
        && step
            .uses
            .as_deref()
            .and_then(|u| u.strip_prefix("actions/attest-build-provenance@"))
            .is_some_and(|sha| {
                sha.len() == 40
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
}

/// Return true when `.github/workflows/release.yml` parses cleanly and contains an actively
/// enforced job granting `id-token: write` and `attestations: write` with a SHA-pinned
/// `actions/attest-build-provenance` step.
pub(crate) fn release_workflow_produces_provenance(release_yml: &str) -> bool {
    let Ok(top_perms) = parse_workflow_top_level_permissions(release_yml) else {
        return false;
    };
    let Some(jobs) = parse_ci_jobs_map(release_yml) else {
        return false;
    };
    jobs.values().any(|job| {
        job_is_actively_enforced(job, None)
            && effective_job_permission(&top_perms, job, "id-token") == Some("write")
            && effective_job_permission(&top_perms, job, "attestations") == Some("write")
            && job.steps.iter().any(is_pinned_attest_build_provenance_step)
    })
}

fn map_maturity_base_git_error(err: String) -> String {
    match err.as_str() {
        "invalid-git-rev" => "invalid-maturity-base-rev".to_owned(),
        "git-blob-not-utf8" => "maturity-base-unreadable".to_owned(),
        _ => err,
    }
}

fn deny_enforces_apache_2_only(deny_toml: &str) -> bool {
    for raw_line in deny_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        let section = trimmed
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
            .map(str::trim);
        if section == Some("licenses.exceptions") {
            return false;
        }
    }
    let Ok(Some(allow_body)) = extract_toml_array(deny_toml, "licenses", "allow") else {
        return false;
    };
    let Ok(allow_items) = parse_strict_toml_string_array(&allow_body, "invalid") else {
        return false;
    };
    if allow_items.as_slice() != ["Apache-2.0"] {
        return false;
    }
    match extract_toml_array(deny_toml, "licenses", "exceptions") {
        Ok(None) => true,
        Ok(Some(exc_body)) => exc_body.trim().is_empty(),
        Err(_) => false,
    }
}

fn has_zero_survivor_mutation_policy(gates_toml: &str) -> bool {
    let mut in_xtask = false;
    let mut in_core = false;
    let mut xtask_zero = false;
    let mut core_zero = false;

    for raw_line in gates_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.starts_with('[') {
            in_xtask = trimmed == "[coverage.xtask_decisions]";
            in_core = trimmed == "[coverage.core_decisions]";
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "maximum_surviving_viable_non_equivalent_mutants_per_file"
            && v.trim() == "0"
        {
            if in_xtask {
                xtask_zero = true;
            } else if in_core {
                core_zero = true;
            }
        }
    }
    xtask_zero && core_zero
}

fn format_natural_list(items: &[String]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].clone(),
        _ => {
            let head = &items[..items.len() - 1];
            format!("{} and {}", head.join(", "), items[items.len() - 1])
        }
    }
}

/// Render the `badges` generated block strictly from verified predicates.
pub(crate) fn render_badges_block(evidence: &BadgeEvidence) -> String {
    let mut lines = Vec::new();
    if evidence.has_ci_workflow {
        lines.push(format!(
            "[![CI](https://github.com/{slug}/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/{slug}/actions/workflows/ci.yml?query=branch%3Amain)",
            slug = evidence.repo_slug
        ));
    }
    if evidence.license_canonical {
        lines.push(
            "[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)"
                .to_owned(),
        );
    }
    lines.push(format!(
        "[![Rust {ch}](https://img.shields.io/badge/rust-{ch}-orange.svg)](rust-toolchain.toml)",
        ch = evidence.toolchain_channel
    ));
    lines.join("\n")
}

/// Render the `release-status` generated block from `CHANGELOG.md` release headings.
pub(crate) fn render_release_status_block(
    repo_slug: &str,
    latest_release: Option<&ReleaseHeading>,
) -> String {
    match latest_release {
        None => "**Status: pre-release.** No version has been published yet.".to_owned(),
        Some(release) => format!(
            "**Status: released.** Latest version: [`v{ver}`](https://github.com/{repo_slug}/releases/tag/v{ver}) ({date}).",
            ver = release.version,
            date = release.date
        ),
    }
}

/// Render the `crate-table` generated block in `Cargo.toml` member order, followed by any
/// declared crate limitations.
pub(crate) fn render_crate_table_block(registry: &CrateRegistry) -> String {
    let mut lines = Vec::with_capacity(registry.crates.len() + 2);
    lines.push("| Crate | Area | Role | Maturity | Since | Summary |".to_owned());
    lines.push("|---|---|---|---|---|---|".to_owned());
    for entry in &registry.crates {
        lines.push(format!(
            "| `{}` | {} | {} | {} | {} | {} |",
            entry.package, entry.area, entry.role, entry.maturity, entry.since, entry.summary
        ));
    }
    let with_limitations: Vec<&CrateEntry> = registry
        .crates
        .iter()
        .filter(|entry| !entry.limitations.is_empty())
        .collect();
    if !with_limitations.is_empty() {
        lines.push(String::new());
        lines.push("Declared crate limitations:".to_owned());
        for entry in with_limitations {
            lines.push(format!("- `{}`: {}", entry.package, entry.limitations));
        }
    }
    lines.join("\n")
}

/// Render the `assurance` generated block strictly from verified evidence predicates.
pub(crate) fn render_assurance_block(evidence: &AssuranceEvidence) -> String {
    let mut lines = Vec::new();
    if let Some(count) = evidence.kani_harness_count {
        lines.push(format!(
            "- {count} bounded Kani harnesses, checked in CI on every pull request and on `main`."
        ));
    }
    if let Some(floor) = evidence.decision_coverage_floor {
        lines.push(format!(
            "- Per-file line coverage of at least {floor} % for declared decision files."
        ));
    }
    if let Some(floor) = evidence.cli_coverage_floor {
        lines.push(format!(
            "- Per-file line coverage of at least {floor} % for the CLI surface."
        ));
    }
    if evidence.zero_survivor_mutation {
        lines.push(
            "- Zero surviving viable mutants on declared decision files; full-workspace mutation sweeps run on `main` and nightly."
                .to_owned(),
        );
    }
    if !evidence.postgres_majors.is_empty() {
        let joined = format_natural_list(&evidence.postgres_majors);
        lines.push(format!(
            "- PostgreSQL row-level-security conformance on majors {joined}."
        ));
    }
    if let Some(exemptions) = evidence.vet_exemption_count {
        let clause = match exemptions {
            0 => "all dependencies are audited with cargo-vet with zero exemptions.".to_owned(),
            1 => "dependencies are audited with cargo-vet, with 1 time-limited exemption listed in `supply-chain/config.toml`.".to_owned(),
            n => format!(
                "dependencies are audited with cargo-vet, with {n} time-limited exemptions listed in `supply-chain/config.toml`."
            ),
        };
        lines.push(format!(
            "- Dependency licenses must be satisfiable under Apache-2.0 (cargo-deny); {clause}"
        ));
    }
    lines.join("\n")
}

/// Render the `releases` generated block from `CHANGELOG.md` release headings.
pub(crate) fn render_releases_block(
    repo_slug: &str,
    latest_release: Option<&ReleaseHeading>,
) -> String {
    match latest_release {
        None => "No releases yet.".to_owned(),
        Some(release) => format!(
            concat!(
                "Latest release: [`v{ver}`](https://github.com/{repo_slug}/releases/tag/v{ver}) ({date}).\n",
                "\n",
                "Verify release archives against the signed workflow provenance:\n",
                "\n",
                "```sh\n",
                "gh attestation verify <archive> --repo {repo_slug} \\\n",
                "  --signer-workflow {repo_slug}/.github/workflows/release.yml\n",
                "```",
            ),
            ver = release.version,
            date = release.date,
            repo_slug = repo_slug,
        ),
    }
}

fn block_content<'a>(blocks: &'a RenderedBlocks, name: &str) -> Option<&'a str> {
    match name {
        "badges" => Some(&blocks.badges),
        "release-status" => Some(&blocks.release_status),
        "crate-table" => Some(&blocks.crate_table),
        "assurance" => Some(&blocks.assurance),
        "releases" => Some(&blocks.releases),
        _ => None,
    }
}

fn parse_begin_marker(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("<!-- BEGIN GENERATED: ")?;
    let inner = rest.strip_suffix(" -->")?;
    let (name, _meta) = inner.split_once(" (")?;
    if !inner.ends_with(')') || name.is_empty() {
        return None;
    }
    Some(name)
}

fn parse_end_marker(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("<!-- END GENERATED: ")?;
    let name = rest.strip_suffix(" -->")?;
    if name.is_empty() {
        return None;
    }
    Some(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CodeFenceState {
    ch: u8,
    len: usize,
}

fn parse_code_fence_open(line: &str) -> Option<CodeFenceState> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &line[leading_spaces..];
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = rest.bytes().take_while(|&b| b == first).count();
    if len < 3 {
        return None;
    }
    let info = &rest[len..];
    if first == b'`' && info.contains('`') {
        return None;
    }
    Some(CodeFenceState { ch: first, len })
}

fn is_code_fence_close(line: &str, open: CodeFenceState) -> bool {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return false;
    }
    let rest = &line[leading_spaces..];
    let len = rest.bytes().take_while(|&b| b == open.ch).count();
    len >= open.len && rest[len..].bytes().all(|b| b == b' ' || b == b'\t')
}

/// Update CommonMark fenced code block state for `line`.
/// Returns `true` when `line` opens, continues, or closes a fenced code block.
fn update_code_fence_state(state: &mut Option<CodeFenceState>, line: &str) -> bool {
    if let Some(open) = *state {
        if is_code_fence_close(line, open) {
            *state = None;
        }
        return true;
    }
    if let Some(open) = parse_code_fence_open(line) {
        *state = Some(open);
        return true;
    }
    false
}

/// Rewrite every `BEGIN/END GENERATED` block in `readme` deterministically.
///
/// Fails closed if any required block is missing, duplicated, unknown, unclosed, or contains CRLF.
/// Markers inside prose fenced code blocks are preserved verbatim.
pub(crate) fn rewrite_generated_blocks(
    readme: &str,
    blocks: &RenderedBlocks,
) -> Result<String, String> {
    if readme.contains('\r') || !readme.ends_with('\n') {
        return Err("readme-generated-block-drift".to_owned());
    }
    let mut out_lines: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut active_block: Option<String> = None;
    let mut fence_state: Option<CodeFenceState> = None;

    for line in readme.strip_suffix('\n').unwrap_or(readme).split('\n') {
        if let Some(current) = active_block.as_deref() {
            if let Some(end_name) = parse_end_marker(line) {
                if end_name != current {
                    return Err("readme-generated-block-drift".to_owned());
                }
                let rendered = block_content(blocks, current)
                    .ok_or_else(|| "readme-generated-block-drift".to_owned())?;
                if !rendered.is_empty() {
                    for rendered_line in rendered.split('\n') {
                        if rendered_line.ends_with(' ') || rendered_line.ends_with('\t') {
                            return Err("readme-generated-block-drift".to_owned());
                        }
                        out_lines.push(rendered_line.to_owned());
                    }
                }
                out_lines.push(line.to_owned());
                active_block = None;
            } else if parse_begin_marker(line).is_some() {
                return Err("readme-generated-block-drift".to_owned());
            }
            continue;
        }

        if update_code_fence_state(&mut fence_state, line) {
            out_lines.push(line.to_owned());
            continue;
        }
        if let Some(begin_name) = parse_begin_marker(line) {
            if block_content(blocks, begin_name).is_none() || !seen.insert(begin_name.to_owned()) {
                return Err("readme-generated-block-drift".to_owned());
            }
            out_lines.push(line.to_owned());
            active_block = Some(begin_name.to_owned());
            continue;
        }
        if parse_end_marker(line).is_some() {
            return Err("readme-generated-block-drift".to_owned());
        }
        out_lines.push(line.to_owned());
    }

    if active_block.is_some() {
        return Err("readme-generated-block-drift".to_owned());
    }
    for required in REQUIRED_GENERATED_BLOCKS {
        if !seen.contains(required) {
            return Err("readme-generated-block-drift".to_owned());
        }
    }

    let mut result = out_lines.join("\n");
    result.push('\n');
    Ok(result)
}

/// Extract the single-word product name from the first H1 heading of `README.md`.
pub(crate) fn extract_readme_product_token(readme: &str) -> Result<String, String> {
    for raw_line in readme.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(title) = trimmed.strip_prefix("# ") else {
            return Err("readme-name-isolation".to_owned());
        };
        let token = title.trim();
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("readme-name-isolation".to_owned());
        }
        return Ok(token.to_ascii_lowercase());
    }
    Err("readme-name-isolation".to_owned())
}

fn strip_markdown_link_targets(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut paren_depth: usize = 0;
    let mut prev_was_rbracket = false;
    for ch in line.chars() {
        if paren_depth > 0 {
            if ch == '(' {
                paren_depth = paren_depth.saturating_add(1);
            } else if ch == ')' {
                paren_depth = paren_depth.saturating_sub(1);
                if paren_depth == 0 {
                    out.push(')');
                }
            }
        } else if prev_was_rbracket && ch == '(' {
            prev_was_rbracket = false;
            paren_depth = 1;
            out.push('(');
        } else {
            prev_was_rbracket = ch == ']';
            out.push(ch);
        }
    }
    out
}

/// Enforce product-name isolation and repository text hygiene on `README.md`.
pub(crate) fn validate_readme_name_isolation(
    readme: &str,
    hygiene_policy: &TextHygienePolicy,
) -> Result<(), String> {
    if readme.contains('\r') {
        return Err("readme-name-isolation".to_owned());
    }
    let product_token = extract_readme_product_token(readme)?;
    let mut saw_h1 = false;
    let mut in_generated = false;
    let mut fence_state: Option<CodeFenceState> = None;

    for line in readme.split('\n') {
        if in_generated {
            if parse_end_marker(line).is_some() {
                in_generated = false;
            }
            continue;
        }
        if update_code_fence_state(&mut fence_state, line) {
            continue;
        }
        if parse_begin_marker(line).is_some() {
            in_generated = true;
            continue;
        }
        let trimmed = line.trim_start();
        if !saw_h1 && trimmed.starts_with("# ") {
            saw_h1 = true;
            continue;
        }
        let prose_only = strip_markdown_link_targets(line);
        if contains_ascii_word_case_insensitive(&prose_only, &product_token) {
            return Err("readme-name-isolation".to_owned());
        }
    }

    validate_text_neutrality_with_policy(readme, hygiene_policy)
        .map_err(|_| "readme-name-isolation".to_owned())
}

struct ScannedMarkdown {
    prose_doc: String,
    ref_defs: BTreeMap<String, String>,
    headings: Vec<String>,
}

fn skip_yaml_front_matter(lines: &[&str]) -> usize {
    if lines
        .first()
        .is_some_and(|line| line.trim_end_matches([' ', '\t']) == "---")
    {
        for (idx, line) in lines.iter().enumerate().skip(1) {
            let trimmed = line.trim_end_matches([' ', '\t']);
            if trimmed == "---" || trimmed == "..." {
                return idx + 1;
            }
        }
    }
    0
}

fn leading_indent_columns(s: &str, start_col: usize) -> (usize, &str) {
    let mut col = start_col;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b' ' => col += 1,
            b'\t' => col += 4 - (col % 4),
            _ => return (col - start_col, &s[idx..]),
        }
    }
    (col - start_col, "")
}

fn strip_blockquote_prefixes(mut line: &str) -> (usize, usize, &str) {
    let mut depth = 0usize;
    let mut extra_cols = 0usize;
    loop {
        let (indent, rest) = leading_indent_columns(line, extra_cols);
        let total_indent = extra_cols + indent;
        if total_indent > 3 {
            return (depth, total_indent, rest);
        }
        let Some(after_gt) = rest.strip_prefix('>') else {
            return (depth, total_indent, rest);
        };
        depth += 1;
        let col_after_gt = total_indent + 1;
        if let Some(after_sp) = after_gt.strip_prefix(' ') {
            extra_cols = 0;
            line = after_sp;
        } else if let Some(after_tab) = after_gt.strip_prefix('\t') {
            extra_cols = (4 - (col_after_gt % 4)) - 1;
            line = after_tab;
        } else {
            extra_cols = 0;
            line = after_gt;
        }
    }
}

fn is_thematic_break(rest: &str) -> bool {
    let mut marker = None;
    let mut count = 0usize;
    for b in rest.bytes() {
        match b {
            b' ' | b'\t' => {}
            b'-' | b'*' | b'_' => {
                if let Some(m) = marker {
                    if m != b {
                        return false;
                    }
                } else {
                    marker = Some(b);
                }
                count += 1;
            }
            _ => return false,
        }
    }
    count >= 3
}

fn is_setext_underline(rest: &str) -> bool {
    let trimmed = rest.trim_end_matches([' ', '\t']);
    !trimmed.is_empty()
        && (trimmed.bytes().all(|b| b == b'=') || trimmed.bytes().all(|b| b == b'-'))
}

fn parse_atx_heading(rest: &str) -> Option<&str> {
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let after = &rest[hashes..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    let trimmed = after.trim_matches([' ', '\t']);
    let without_closing = trimmed.trim_end_matches('#');
    let title = if without_closing.len() == trimmed.len() {
        trimmed
    } else if without_closing.is_empty()
        || without_closing.ends_with(' ')
        || without_closing.ends_with('\t')
    {
        without_closing.trim_end_matches([' ', '\t'])
    } else {
        trimmed
    };
    Some(title)
}

fn parse_list_marker(rest: &str, marker_col: usize) -> Option<(usize, usize, &str)> {
    let bytes = rest.as_bytes();
    let marker_len = match *bytes.first()? {
        b'-' | b'*' | b'+' => 1usize,
        b if b.is_ascii_digit() => {
            let digits = bytes.iter().take_while(|&&c| c.is_ascii_digit()).count();
            if digits > 9 || !matches!(bytes.get(digits), Some(b'.' | b')')) {
                return None;
            }
            digits + 1
        }
        _ => return None,
    };
    let after_marker = &rest[marker_len..];
    if !after_marker.is_empty() && !after_marker.starts_with(' ') && !after_marker.starts_with('\t')
    {
        return None;
    }
    let (ws_cols, content_rest) = leading_indent_columns(after_marker, marker_col + marker_len);
    let (content_col, rel_indent) = if content_rest.is_empty() || ws_cols > 4 {
        (marker_col + marker_len + 1, ws_cols.saturating_sub(1))
    } else {
        (marker_col + marker_len + ws_cols, 0)
    };
    Some((content_col, rel_indent, content_rest))
}

fn scan_markdown_blocks(markdown: &str) -> ScannedMarkdown {
    let raw_lines: Vec<&str> = markdown.lines().map(|l| l.trim_end_matches('\r')).collect();
    let start_idx = skip_yaml_front_matter(&raw_lines);

    let mut prose_lines: Vec<&str> = Vec::new();
    let mut ref_defs: BTreeMap<String, String> = BTreeMap::new();
    let mut headings: Vec<String> = Vec::new();

    let mut fence_state: Option<(usize, CodeFenceState)> = None;
    let mut list_stack: Vec<usize> = Vec::new();
    let mut para_lines: Vec<&str> = Vec::new();
    let mut prev_bq_depth = 0usize;

    let mut line_idx = start_idx;
    while line_idx < raw_lines.len() {
        let cur_idx = line_idx;
        line_idx = line_idx.saturating_add(1);
        let line = raw_lines[cur_idx];
        let (bq_depth, total_indent, rest) = strip_blockquote_prefixes(line);
        if bq_depth != prev_bq_depth {
            para_lines.clear();
            list_stack.clear();
            if let Some((fence_bq, _)) = fence_state
                && bq_depth < fence_bq
            {
                fence_state = None;
            }
            prev_bq_depth = bq_depth;
        }

        if rest.is_empty() {
            para_lines.clear();
            prose_lines.push("");
            continue;
        }

        while let Some(&top_indent) = list_stack.last() {
            if total_indent < top_indent {
                list_stack.pop();
            } else {
                break;
            }
        }
        let mut base_indent = list_stack.last().copied().unwrap_or(0);
        let mut rel_indent = total_indent.saturating_sub(base_indent);
        let mut content = rest;

        if let Some((_, open)) = fence_state {
            if rel_indent <= 3 && is_code_fence_close(content, open) {
                fence_state = None;
            }
            prose_lines.push("");
            continue;
        }

        // CommonMark §4.4: an indented code block starts/continues at 4+ columns when not
        // interrupting an open paragraph.
        if para_lines.is_empty() && rel_indent >= 4 {
            prose_lines.push("");
            continue;
        }

        // CommonMark §4.3: setext heading underline directly below an open paragraph.
        if !para_lines.is_empty() && rel_indent <= 3 && is_setext_underline(content) {
            headings.push(para_lines.join(" "));
            para_lines.clear();
            prose_lines.push("");
            continue;
        }

        // Unwrap nested list item markers at indent <= 3 (unless thematic break).
        while rel_indent <= 3 && !is_thematic_break(content) {
            let Some((next_base, next_rel, next_content)) =
                parse_list_marker(content, base_indent + rel_indent)
            else {
                break;
            };
            para_lines.clear();
            list_stack.push(next_base);
            base_indent = next_base;
            rel_indent = next_rel;
            content = next_content;
            if content.is_empty() {
                break;
            }
        }

        if content.is_empty() {
            prose_lines.push("");
            continue;
        }

        if para_lines.is_empty() && rel_indent >= 4 {
            prose_lines.push("");
            continue;
        }

        if rel_indent <= 3 {
            if let Some(open) = parse_code_fence_open(content) {
                para_lines.clear();
                fence_state = Some((bq_depth, open));
                prose_lines.push("");
                continue;
            }
            if is_thematic_break(content) {
                para_lines.clear();
                prose_lines.push("");
                continue;
            }
            if let Some(atx_title) = parse_atx_heading(content) {
                para_lines.clear();
                headings.push(atx_title.to_owned());
                prose_lines.push(content);
                continue;
            }
            if para_lines.is_empty()
                && let Some((label, dest, consumed)) = try_parse_reference_definition(
                    &raw_lines,
                    cur_idx,
                    content,
                    bq_depth,
                    base_indent,
                )
            {
                ref_defs.entry(label).or_insert(dest);
                prose_lines.extend(std::iter::repeat_n("", consumed));
                line_idx = cur_idx.saturating_add(consumed);
                continue;
            }
        }

        para_lines.push(content);
        prose_lines.push(content);
    }

    ScannedMarkdown {
        prose_doc: prose_lines.join("\n"),
        ref_defs,
        headings,
    }
}

fn find_matching_bracket(s: &str, open_bracket_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut skip_until = 0usize;
    for (scan, &b) in bytes.iter().enumerate().skip(open_bracket_idx + 1) {
        if scan < skip_until {
            continue;
        }
        if b == b'\\' {
            skip_until = scan + 2;
            continue;
        }
        if b == b'`' {
            let tail = bytes[scan + 1..].iter().take_while(|&&c| c == b'`').count();
            let run_len = tail + 1;
            skip_until = find_matching_backtick_run(bytes, scan + run_len, run_len)
                .unwrap_or(scan + run_len);
            continue;
        }
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
            if depth == 0 {
                return Some(scan);
            }
        }
    }
    None
}

fn parse_inline_html_tag_end(s: &str, lt_idx: usize) -> Option<usize> {
    let rest = &s[lt_idx..];
    if let Some(after_comment) = rest.strip_prefix("<!--") {
        let end = after_comment.find("-->")?;
        return Some(lt_idx + 4 + end + 3);
    }
    let after_lt = &rest[1..];
    let after_slash = after_lt.strip_prefix('/').unwrap_or(after_lt);
    let first = *after_slash.as_bytes().first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let close = rest.find('>')?;
    Some(lt_idx + close + 1)
}

/// Complete WHATWG HTML5 semicolon-terminated named character reference table (GFM §6.2,
/// 2,125 entries including multi-codepoint sequences), strictly sorted by ASCII name for
/// deterministic binary search.
const NAMED_HTML_ENTITIES: &[(&str, &str)] = &[
    ("AElig", "\u{00C6}"),
    ("AMP", "&"),
    ("Aacute", "\u{00C1}"),
    ("Abreve", "\u{0102}"),
    ("Acirc", "\u{00C2}"),
    ("Acy", "\u{0410}"),
    ("Afr", "\u{1D504}"),
    ("Agrave", "\u{00C0}"),
    ("Alpha", "\u{0391}"),
    ("Amacr", "\u{0100}"),
    ("And", "\u{2A53}"),
    ("Aogon", "\u{0104}"),
    ("Aopf", "\u{1D538}"),
    ("ApplyFunction", "\u{2061}"),
    ("Aring", "\u{00C5}"),
    ("Ascr", "\u{1D49C}"),
    ("Assign", "\u{2254}"),
    ("Atilde", "\u{00C3}"),
    ("Auml", "\u{00C4}"),
    ("Backslash", "\u{2216}"),
    ("Barv", "\u{2AE7}"),
    ("Barwed", "\u{2306}"),
    ("Bcy", "\u{0411}"),
    ("Because", "\u{2235}"),
    ("Bernoullis", "\u{212C}"),
    ("Beta", "\u{0392}"),
    ("Bfr", "\u{1D505}"),
    ("Bopf", "\u{1D539}"),
    ("Breve", "\u{02D8}"),
    ("Bscr", "\u{212C}"),
    ("Bumpeq", "\u{224E}"),
    ("CHcy", "\u{0427}"),
    ("COPY", "\u{00A9}"),
    ("Cacute", "\u{0106}"),
    ("Cap", "\u{22D2}"),
    ("CapitalDifferentialD", "\u{2145}"),
    ("Cayleys", "\u{212D}"),
    ("Ccaron", "\u{010C}"),
    ("Ccedil", "\u{00C7}"),
    ("Ccirc", "\u{0108}"),
    ("Cconint", "\u{2230}"),
    ("Cdot", "\u{010A}"),
    ("Cedilla", "\u{00B8}"),
    ("CenterDot", "\u{00B7}"),
    ("Cfr", "\u{212D}"),
    ("Chi", "\u{03A7}"),
    ("CircleDot", "\u{2299}"),
    ("CircleMinus", "\u{2296}"),
    ("CirclePlus", "\u{2295}"),
    ("CircleTimes", "\u{2297}"),
    ("ClockwiseContourIntegral", "\u{2232}"),
    ("CloseCurlyDoubleQuote", "\u{201D}"),
    ("CloseCurlyQuote", "\u{2019}"),
    ("Colon", "\u{2237}"),
    ("Colone", "\u{2A74}"),
    ("Congruent", "\u{2261}"),
    ("Conint", "\u{222F}"),
    ("ContourIntegral", "\u{222E}"),
    ("Copf", "\u{2102}"),
    ("Coproduct", "\u{2210}"),
    ("CounterClockwiseContourIntegral", "\u{2233}"),
    ("Cross", "\u{2A2F}"),
    ("Cscr", "\u{1D49E}"),
    ("Cup", "\u{22D3}"),
    ("CupCap", "\u{224D}"),
    ("DD", "\u{2145}"),
    ("DDotrahd", "\u{2911}"),
    ("DJcy", "\u{0402}"),
    ("DScy", "\u{0405}"),
    ("DZcy", "\u{040F}"),
    ("Dagger", "\u{2021}"),
    ("Darr", "\u{21A1}"),
    ("Dashv", "\u{2AE4}"),
    ("Dcaron", "\u{010E}"),
    ("Dcy", "\u{0414}"),
    ("Del", "\u{2207}"),
    ("Delta", "\u{0394}"),
    ("Dfr", "\u{1D507}"),
    ("DiacriticalAcute", "\u{00B4}"),
    ("DiacriticalDot", "\u{02D9}"),
    ("DiacriticalDoubleAcute", "\u{02DD}"),
    ("DiacriticalGrave", "`"),
    ("DiacriticalTilde", "\u{02DC}"),
    ("Diamond", "\u{22C4}"),
    ("DifferentialD", "\u{2146}"),
    ("Dopf", "\u{1D53B}"),
    ("Dot", "\u{00A8}"),
    ("DotDot", "\u{20DC}"),
    ("DotEqual", "\u{2250}"),
    ("DoubleContourIntegral", "\u{222F}"),
    ("DoubleDot", "\u{00A8}"),
    ("DoubleDownArrow", "\u{21D3}"),
    ("DoubleLeftArrow", "\u{21D0}"),
    ("DoubleLeftRightArrow", "\u{21D4}"),
    ("DoubleLeftTee", "\u{2AE4}"),
    ("DoubleLongLeftArrow", "\u{27F8}"),
    ("DoubleLongLeftRightArrow", "\u{27FA}"),
    ("DoubleLongRightArrow", "\u{27F9}"),
    ("DoubleRightArrow", "\u{21D2}"),
    ("DoubleRightTee", "\u{22A8}"),
    ("DoubleUpArrow", "\u{21D1}"),
    ("DoubleUpDownArrow", "\u{21D5}"),
    ("DoubleVerticalBar", "\u{2225}"),
    ("DownArrow", "\u{2193}"),
    ("DownArrowBar", "\u{2913}"),
    ("DownArrowUpArrow", "\u{21F5}"),
    ("DownBreve", "\u{0311}"),
    ("DownLeftRightVector", "\u{2950}"),
    ("DownLeftTeeVector", "\u{295E}"),
    ("DownLeftVector", "\u{21BD}"),
    ("DownLeftVectorBar", "\u{2956}"),
    ("DownRightTeeVector", "\u{295F}"),
    ("DownRightVector", "\u{21C1}"),
    ("DownRightVectorBar", "\u{2957}"),
    ("DownTee", "\u{22A4}"),
    ("DownTeeArrow", "\u{21A7}"),
    ("Downarrow", "\u{21D3}"),
    ("Dscr", "\u{1D49F}"),
    ("Dstrok", "\u{0110}"),
    ("ENG", "\u{014A}"),
    ("ETH", "\u{00D0}"),
    ("Eacute", "\u{00C9}"),
    ("Ecaron", "\u{011A}"),
    ("Ecirc", "\u{00CA}"),
    ("Ecy", "\u{042D}"),
    ("Edot", "\u{0116}"),
    ("Efr", "\u{1D508}"),
    ("Egrave", "\u{00C8}"),
    ("Element", "\u{2208}"),
    ("Emacr", "\u{0112}"),
    ("EmptySmallSquare", "\u{25FB}"),
    ("EmptyVerySmallSquare", "\u{25AB}"),
    ("Eogon", "\u{0118}"),
    ("Eopf", "\u{1D53C}"),
    ("Epsilon", "\u{0395}"),
    ("Equal", "\u{2A75}"),
    ("EqualTilde", "\u{2242}"),
    ("Equilibrium", "\u{21CC}"),
    ("Escr", "\u{2130}"),
    ("Esim", "\u{2A73}"),
    ("Eta", "\u{0397}"),
    ("Euml", "\u{00CB}"),
    ("Exists", "\u{2203}"),
    ("ExponentialE", "\u{2147}"),
    ("Fcy", "\u{0424}"),
    ("Ffr", "\u{1D509}"),
    ("FilledSmallSquare", "\u{25FC}"),
    ("FilledVerySmallSquare", "\u{25AA}"),
    ("Fopf", "\u{1D53D}"),
    ("ForAll", "\u{2200}"),
    ("Fouriertrf", "\u{2131}"),
    ("Fscr", "\u{2131}"),
    ("GJcy", "\u{0403}"),
    ("GT", ">"),
    ("Gamma", "\u{0393}"),
    ("Gammad", "\u{03DC}"),
    ("Gbreve", "\u{011E}"),
    ("Gcedil", "\u{0122}"),
    ("Gcirc", "\u{011C}"),
    ("Gcy", "\u{0413}"),
    ("Gdot", "\u{0120}"),
    ("Gfr", "\u{1D50A}"),
    ("Gg", "\u{22D9}"),
    ("Gopf", "\u{1D53E}"),
    ("GreaterEqual", "\u{2265}"),
    ("GreaterEqualLess", "\u{22DB}"),
    ("GreaterFullEqual", "\u{2267}"),
    ("GreaterGreater", "\u{2AA2}"),
    ("GreaterLess", "\u{2277}"),
    ("GreaterSlantEqual", "\u{2A7E}"),
    ("GreaterTilde", "\u{2273}"),
    ("Gscr", "\u{1D4A2}"),
    ("Gt", "\u{226B}"),
    ("HARDcy", "\u{042A}"),
    ("Hacek", "\u{02C7}"),
    ("Hat", "^"),
    ("Hcirc", "\u{0124}"),
    ("Hfr", "\u{210C}"),
    ("HilbertSpace", "\u{210B}"),
    ("Hopf", "\u{210D}"),
    ("HorizontalLine", "\u{2500}"),
    ("Hscr", "\u{210B}"),
    ("Hstrok", "\u{0126}"),
    ("HumpDownHump", "\u{224E}"),
    ("HumpEqual", "\u{224F}"),
    ("IEcy", "\u{0415}"),
    ("IJlig", "\u{0132}"),
    ("IOcy", "\u{0401}"),
    ("Iacute", "\u{00CD}"),
    ("Icirc", "\u{00CE}"),
    ("Icy", "\u{0418}"),
    ("Idot", "\u{0130}"),
    ("Ifr", "\u{2111}"),
    ("Igrave", "\u{00CC}"),
    ("Im", "\u{2111}"),
    ("Imacr", "\u{012A}"),
    ("ImaginaryI", "\u{2148}"),
    ("Implies", "\u{21D2}"),
    ("Int", "\u{222C}"),
    ("Integral", "\u{222B}"),
    ("Intersection", "\u{22C2}"),
    ("InvisibleComma", "\u{2063}"),
    ("InvisibleTimes", "\u{2062}"),
    ("Iogon", "\u{012E}"),
    ("Iopf", "\u{1D540}"),
    ("Iota", "\u{0399}"),
    ("Iscr", "\u{2110}"),
    ("Itilde", "\u{0128}"),
    ("Iukcy", "\u{0406}"),
    ("Iuml", "\u{00CF}"),
    ("Jcirc", "\u{0134}"),
    ("Jcy", "\u{0419}"),
    ("Jfr", "\u{1D50D}"),
    ("Jopf", "\u{1D541}"),
    ("Jscr", "\u{1D4A5}"),
    ("Jsercy", "\u{0408}"),
    ("Jukcy", "\u{0404}"),
    ("KHcy", "\u{0425}"),
    ("KJcy", "\u{040C}"),
    ("Kappa", "\u{039A}"),
    ("Kcedil", "\u{0136}"),
    ("Kcy", "\u{041A}"),
    ("Kfr", "\u{1D50E}"),
    ("Kopf", "\u{1D542}"),
    ("Kscr", "\u{1D4A6}"),
    ("LJcy", "\u{0409}"),
    ("LT", "<"),
    ("Lacute", "\u{0139}"),
    ("Lambda", "\u{039B}"),
    ("Lang", "\u{27EA}"),
    ("Laplacetrf", "\u{2112}"),
    ("Larr", "\u{219E}"),
    ("Lcaron", "\u{013D}"),
    ("Lcedil", "\u{013B}"),
    ("Lcy", "\u{041B}"),
    ("LeftAngleBracket", "\u{27E8}"),
    ("LeftArrow", "\u{2190}"),
    ("LeftArrowBar", "\u{21E4}"),
    ("LeftArrowRightArrow", "\u{21C6}"),
    ("LeftCeiling", "\u{2308}"),
    ("LeftDoubleBracket", "\u{27E6}"),
    ("LeftDownTeeVector", "\u{2961}"),
    ("LeftDownVector", "\u{21C3}"),
    ("LeftDownVectorBar", "\u{2959}"),
    ("LeftFloor", "\u{230A}"),
    ("LeftRightArrow", "\u{2194}"),
    ("LeftRightVector", "\u{294E}"),
    ("LeftTee", "\u{22A3}"),
    ("LeftTeeArrow", "\u{21A4}"),
    ("LeftTeeVector", "\u{295A}"),
    ("LeftTriangle", "\u{22B2}"),
    ("LeftTriangleBar", "\u{29CF}"),
    ("LeftTriangleEqual", "\u{22B4}"),
    ("LeftUpDownVector", "\u{2951}"),
    ("LeftUpTeeVector", "\u{2960}"),
    ("LeftUpVector", "\u{21BF}"),
    ("LeftUpVectorBar", "\u{2958}"),
    ("LeftVector", "\u{21BC}"),
    ("LeftVectorBar", "\u{2952}"),
    ("Leftarrow", "\u{21D0}"),
    ("Leftrightarrow", "\u{21D4}"),
    ("LessEqualGreater", "\u{22DA}"),
    ("LessFullEqual", "\u{2266}"),
    ("LessGreater", "\u{2276}"),
    ("LessLess", "\u{2AA1}"),
    ("LessSlantEqual", "\u{2A7D}"),
    ("LessTilde", "\u{2272}"),
    ("Lfr", "\u{1D50F}"),
    ("Ll", "\u{22D8}"),
    ("Lleftarrow", "\u{21DA}"),
    ("Lmidot", "\u{013F}"),
    ("LongLeftArrow", "\u{27F5}"),
    ("LongLeftRightArrow", "\u{27F7}"),
    ("LongRightArrow", "\u{27F6}"),
    ("Longleftarrow", "\u{27F8}"),
    ("Longleftrightarrow", "\u{27FA}"),
    ("Longrightarrow", "\u{27F9}"),
    ("Lopf", "\u{1D543}"),
    ("LowerLeftArrow", "\u{2199}"),
    ("LowerRightArrow", "\u{2198}"),
    ("Lscr", "\u{2112}"),
    ("Lsh", "\u{21B0}"),
    ("Lstrok", "\u{0141}"),
    ("Lt", "\u{226A}"),
    ("Map", "\u{2905}"),
    ("Mcy", "\u{041C}"),
    ("MediumSpace", "\u{205F}"),
    ("Mellintrf", "\u{2133}"),
    ("Mfr", "\u{1D510}"),
    ("MinusPlus", "\u{2213}"),
    ("Mopf", "\u{1D544}"),
    ("Mscr", "\u{2133}"),
    ("Mu", "\u{039C}"),
    ("NJcy", "\u{040A}"),
    ("Nacute", "\u{0143}"),
    ("Ncaron", "\u{0147}"),
    ("Ncedil", "\u{0145}"),
    ("Ncy", "\u{041D}"),
    ("NegativeMediumSpace", "\u{200B}"),
    ("NegativeThickSpace", "\u{200B}"),
    ("NegativeThinSpace", "\u{200B}"),
    ("NegativeVeryThinSpace", "\u{200B}"),
    ("NestedGreaterGreater", "\u{226B}"),
    ("NestedLessLess", "\u{226A}"),
    ("NewLine", "\n"),
    ("Nfr", "\u{1D511}"),
    ("NoBreak", "\u{2060}"),
    ("NonBreakingSpace", "\u{00A0}"),
    ("Nopf", "\u{2115}"),
    ("Not", "\u{2AEC}"),
    ("NotCongruent", "\u{2262}"),
    ("NotCupCap", "\u{226D}"),
    ("NotDoubleVerticalBar", "\u{2226}"),
    ("NotElement", "\u{2209}"),
    ("NotEqual", "\u{2260}"),
    ("NotEqualTilde", "\u{2242}\u{0338}"),
    ("NotExists", "\u{2204}"),
    ("NotGreater", "\u{226F}"),
    ("NotGreaterEqual", "\u{2271}"),
    ("NotGreaterFullEqual", "\u{2267}\u{0338}"),
    ("NotGreaterGreater", "\u{226B}\u{0338}"),
    ("NotGreaterLess", "\u{2279}"),
    ("NotGreaterSlantEqual", "\u{2A7E}\u{0338}"),
    ("NotGreaterTilde", "\u{2275}"),
    ("NotHumpDownHump", "\u{224E}\u{0338}"),
    ("NotHumpEqual", "\u{224F}\u{0338}"),
    ("NotLeftTriangle", "\u{22EA}"),
    ("NotLeftTriangleBar", "\u{29CF}\u{0338}"),
    ("NotLeftTriangleEqual", "\u{22EC}"),
    ("NotLess", "\u{226E}"),
    ("NotLessEqual", "\u{2270}"),
    ("NotLessGreater", "\u{2278}"),
    ("NotLessLess", "\u{226A}\u{0338}"),
    ("NotLessSlantEqual", "\u{2A7D}\u{0338}"),
    ("NotLessTilde", "\u{2274}"),
    ("NotNestedGreaterGreater", "\u{2AA2}\u{0338}"),
    ("NotNestedLessLess", "\u{2AA1}\u{0338}"),
    ("NotPrecedes", "\u{2280}"),
    ("NotPrecedesEqual", "\u{2AAF}\u{0338}"),
    ("NotPrecedesSlantEqual", "\u{22E0}"),
    ("NotReverseElement", "\u{220C}"),
    ("NotRightTriangle", "\u{22EB}"),
    ("NotRightTriangleBar", "\u{29D0}\u{0338}"),
    ("NotRightTriangleEqual", "\u{22ED}"),
    ("NotSquareSubset", "\u{228F}\u{0338}"),
    ("NotSquareSubsetEqual", "\u{22E2}"),
    ("NotSquareSuperset", "\u{2290}\u{0338}"),
    ("NotSquareSupersetEqual", "\u{22E3}"),
    ("NotSubset", "\u{2282}\u{20D2}"),
    ("NotSubsetEqual", "\u{2288}"),
    ("NotSucceeds", "\u{2281}"),
    ("NotSucceedsEqual", "\u{2AB0}\u{0338}"),
    ("NotSucceedsSlantEqual", "\u{22E1}"),
    ("NotSucceedsTilde", "\u{227F}\u{0338}"),
    ("NotSuperset", "\u{2283}\u{20D2}"),
    ("NotSupersetEqual", "\u{2289}"),
    ("NotTilde", "\u{2241}"),
    ("NotTildeEqual", "\u{2244}"),
    ("NotTildeFullEqual", "\u{2247}"),
    ("NotTildeTilde", "\u{2249}"),
    ("NotVerticalBar", "\u{2224}"),
    ("Nscr", "\u{1D4A9}"),
    ("Ntilde", "\u{00D1}"),
    ("Nu", "\u{039D}"),
    ("OElig", "\u{0152}"),
    ("Oacute", "\u{00D3}"),
    ("Ocirc", "\u{00D4}"),
    ("Ocy", "\u{041E}"),
    ("Odblac", "\u{0150}"),
    ("Ofr", "\u{1D512}"),
    ("Ograve", "\u{00D2}"),
    ("Omacr", "\u{014C}"),
    ("Omega", "\u{03A9}"),
    ("Omicron", "\u{039F}"),
    ("Oopf", "\u{1D546}"),
    ("OpenCurlyDoubleQuote", "\u{201C}"),
    ("OpenCurlyQuote", "\u{2018}"),
    ("Or", "\u{2A54}"),
    ("Oscr", "\u{1D4AA}"),
    ("Oslash", "\u{00D8}"),
    ("Otilde", "\u{00D5}"),
    ("Otimes", "\u{2A37}"),
    ("Ouml", "\u{00D6}"),
    ("OverBar", "\u{203E}"),
    ("OverBrace", "\u{23DE}"),
    ("OverBracket", "\u{23B4}"),
    ("OverParenthesis", "\u{23DC}"),
    ("PartialD", "\u{2202}"),
    ("Pcy", "\u{041F}"),
    ("Pfr", "\u{1D513}"),
    ("Phi", "\u{03A6}"),
    ("Pi", "\u{03A0}"),
    ("PlusMinus", "\u{00B1}"),
    ("Poincareplane", "\u{210C}"),
    ("Popf", "\u{2119}"),
    ("Pr", "\u{2ABB}"),
    ("Precedes", "\u{227A}"),
    ("PrecedesEqual", "\u{2AAF}"),
    ("PrecedesSlantEqual", "\u{227C}"),
    ("PrecedesTilde", "\u{227E}"),
    ("Prime", "\u{2033}"),
    ("Product", "\u{220F}"),
    ("Proportion", "\u{2237}"),
    ("Proportional", "\u{221D}"),
    ("Pscr", "\u{1D4AB}"),
    ("Psi", "\u{03A8}"),
    ("QUOT", "\""),
    ("Qfr", "\u{1D514}"),
    ("Qopf", "\u{211A}"),
    ("Qscr", "\u{1D4AC}"),
    ("RBarr", "\u{2910}"),
    ("REG", "\u{00AE}"),
    ("Racute", "\u{0154}"),
    ("Rang", "\u{27EB}"),
    ("Rarr", "\u{21A0}"),
    ("Rarrtl", "\u{2916}"),
    ("Rcaron", "\u{0158}"),
    ("Rcedil", "\u{0156}"),
    ("Rcy", "\u{0420}"),
    ("Re", "\u{211C}"),
    ("ReverseElement", "\u{220B}"),
    ("ReverseEquilibrium", "\u{21CB}"),
    ("ReverseUpEquilibrium", "\u{296F}"),
    ("Rfr", "\u{211C}"),
    ("Rho", "\u{03A1}"),
    ("RightAngleBracket", "\u{27E9}"),
    ("RightArrow", "\u{2192}"),
    ("RightArrowBar", "\u{21E5}"),
    ("RightArrowLeftArrow", "\u{21C4}"),
    ("RightCeiling", "\u{2309}"),
    ("RightDoubleBracket", "\u{27E7}"),
    ("RightDownTeeVector", "\u{295D}"),
    ("RightDownVector", "\u{21C2}"),
    ("RightDownVectorBar", "\u{2955}"),
    ("RightFloor", "\u{230B}"),
    ("RightTee", "\u{22A2}"),
    ("RightTeeArrow", "\u{21A6}"),
    ("RightTeeVector", "\u{295B}"),
    ("RightTriangle", "\u{22B3}"),
    ("RightTriangleBar", "\u{29D0}"),
    ("RightTriangleEqual", "\u{22B5}"),
    ("RightUpDownVector", "\u{294F}"),
    ("RightUpTeeVector", "\u{295C}"),
    ("RightUpVector", "\u{21BE}"),
    ("RightUpVectorBar", "\u{2954}"),
    ("RightVector", "\u{21C0}"),
    ("RightVectorBar", "\u{2953}"),
    ("Rightarrow", "\u{21D2}"),
    ("Ropf", "\u{211D}"),
    ("RoundImplies", "\u{2970}"),
    ("Rrightarrow", "\u{21DB}"),
    ("Rscr", "\u{211B}"),
    ("Rsh", "\u{21B1}"),
    ("RuleDelayed", "\u{29F4}"),
    ("SHCHcy", "\u{0429}"),
    ("SHcy", "\u{0428}"),
    ("SOFTcy", "\u{042C}"),
    ("Sacute", "\u{015A}"),
    ("Sc", "\u{2ABC}"),
    ("Scaron", "\u{0160}"),
    ("Scedil", "\u{015E}"),
    ("Scirc", "\u{015C}"),
    ("Scy", "\u{0421}"),
    ("Sfr", "\u{1D516}"),
    ("ShortDownArrow", "\u{2193}"),
    ("ShortLeftArrow", "\u{2190}"),
    ("ShortRightArrow", "\u{2192}"),
    ("ShortUpArrow", "\u{2191}"),
    ("Sigma", "\u{03A3}"),
    ("SmallCircle", "\u{2218}"),
    ("Sopf", "\u{1D54A}"),
    ("Sqrt", "\u{221A}"),
    ("Square", "\u{25A1}"),
    ("SquareIntersection", "\u{2293}"),
    ("SquareSubset", "\u{228F}"),
    ("SquareSubsetEqual", "\u{2291}"),
    ("SquareSuperset", "\u{2290}"),
    ("SquareSupersetEqual", "\u{2292}"),
    ("SquareUnion", "\u{2294}"),
    ("Sscr", "\u{1D4AE}"),
    ("Star", "\u{22C6}"),
    ("Sub", "\u{22D0}"),
    ("Subset", "\u{22D0}"),
    ("SubsetEqual", "\u{2286}"),
    ("Succeeds", "\u{227B}"),
    ("SucceedsEqual", "\u{2AB0}"),
    ("SucceedsSlantEqual", "\u{227D}"),
    ("SucceedsTilde", "\u{227F}"),
    ("SuchThat", "\u{220B}"),
    ("Sum", "\u{2211}"),
    ("Sup", "\u{22D1}"),
    ("Superset", "\u{2283}"),
    ("SupersetEqual", "\u{2287}"),
    ("Supset", "\u{22D1}"),
    ("THORN", "\u{00DE}"),
    ("TRADE", "\u{2122}"),
    ("TSHcy", "\u{040B}"),
    ("TScy", "\u{0426}"),
    ("Tab", "\t"),
    ("Tau", "\u{03A4}"),
    ("Tcaron", "\u{0164}"),
    ("Tcedil", "\u{0162}"),
    ("Tcy", "\u{0422}"),
    ("Tfr", "\u{1D517}"),
    ("Therefore", "\u{2234}"),
    ("Theta", "\u{0398}"),
    ("ThickSpace", "\u{205F}\u{200A}"),
    ("ThinSpace", "\u{2009}"),
    ("Tilde", "\u{223C}"),
    ("TildeEqual", "\u{2243}"),
    ("TildeFullEqual", "\u{2245}"),
    ("TildeTilde", "\u{2248}"),
    ("Topf", "\u{1D54B}"),
    ("TripleDot", "\u{20DB}"),
    ("Tscr", "\u{1D4AF}"),
    ("Tstrok", "\u{0166}"),
    ("Uacute", "\u{00DA}"),
    ("Uarr", "\u{219F}"),
    ("Uarrocir", "\u{2949}"),
    ("Ubrcy", "\u{040E}"),
    ("Ubreve", "\u{016C}"),
    ("Ucirc", "\u{00DB}"),
    ("Ucy", "\u{0423}"),
    ("Udblac", "\u{0170}"),
    ("Ufr", "\u{1D518}"),
    ("Ugrave", "\u{00D9}"),
    ("Umacr", "\u{016A}"),
    ("UnderBar", "_"),
    ("UnderBrace", "\u{23DF}"),
    ("UnderBracket", "\u{23B5}"),
    ("UnderParenthesis", "\u{23DD}"),
    ("Union", "\u{22C3}"),
    ("UnionPlus", "\u{228E}"),
    ("Uogon", "\u{0172}"),
    ("Uopf", "\u{1D54C}"),
    ("UpArrow", "\u{2191}"),
    ("UpArrowBar", "\u{2912}"),
    ("UpArrowDownArrow", "\u{21C5}"),
    ("UpDownArrow", "\u{2195}"),
    ("UpEquilibrium", "\u{296E}"),
    ("UpTee", "\u{22A5}"),
    ("UpTeeArrow", "\u{21A5}"),
    ("Uparrow", "\u{21D1}"),
    ("Updownarrow", "\u{21D5}"),
    ("UpperLeftArrow", "\u{2196}"),
    ("UpperRightArrow", "\u{2197}"),
    ("Upsi", "\u{03D2}"),
    ("Upsilon", "\u{03A5}"),
    ("Uring", "\u{016E}"),
    ("Uscr", "\u{1D4B0}"),
    ("Utilde", "\u{0168}"),
    ("Uuml", "\u{00DC}"),
    ("VDash", "\u{22AB}"),
    ("Vbar", "\u{2AEB}"),
    ("Vcy", "\u{0412}"),
    ("Vdash", "\u{22A9}"),
    ("Vdashl", "\u{2AE6}"),
    ("Vee", "\u{22C1}"),
    ("Verbar", "\u{2016}"),
    ("Vert", "\u{2016}"),
    ("VerticalBar", "\u{2223}"),
    ("VerticalLine", "|"),
    ("VerticalSeparator", "\u{2758}"),
    ("VerticalTilde", "\u{2240}"),
    ("VeryThinSpace", "\u{200A}"),
    ("Vfr", "\u{1D519}"),
    ("Vopf", "\u{1D54D}"),
    ("Vscr", "\u{1D4B1}"),
    ("Vvdash", "\u{22AA}"),
    ("Wcirc", "\u{0174}"),
    ("Wedge", "\u{22C0}"),
    ("Wfr", "\u{1D51A}"),
    ("Wopf", "\u{1D54E}"),
    ("Wscr", "\u{1D4B2}"),
    ("Xfr", "\u{1D51B}"),
    ("Xi", "\u{039E}"),
    ("Xopf", "\u{1D54F}"),
    ("Xscr", "\u{1D4B3}"),
    ("YAcy", "\u{042F}"),
    ("YIcy", "\u{0407}"),
    ("YUcy", "\u{042E}"),
    ("Yacute", "\u{00DD}"),
    ("Ycirc", "\u{0176}"),
    ("Ycy", "\u{042B}"),
    ("Yfr", "\u{1D51C}"),
    ("Yopf", "\u{1D550}"),
    ("Yscr", "\u{1D4B4}"),
    ("Yuml", "\u{0178}"),
    ("ZHcy", "\u{0416}"),
    ("Zacute", "\u{0179}"),
    ("Zcaron", "\u{017D}"),
    ("Zcy", "\u{0417}"),
    ("Zdot", "\u{017B}"),
    ("ZeroWidthSpace", "\u{200B}"),
    ("Zeta", "\u{0396}"),
    ("Zfr", "\u{2128}"),
    ("Zopf", "\u{2124}"),
    ("Zscr", "\u{1D4B5}"),
    ("aacute", "\u{00E1}"),
    ("abreve", "\u{0103}"),
    ("ac", "\u{223E}"),
    ("acE", "\u{223E}\u{0333}"),
    ("acd", "\u{223F}"),
    ("acirc", "\u{00E2}"),
    ("acute", "\u{00B4}"),
    ("acy", "\u{0430}"),
    ("aelig", "\u{00E6}"),
    ("af", "\u{2061}"),
    ("afr", "\u{1D51E}"),
    ("agrave", "\u{00E0}"),
    ("alefsym", "\u{2135}"),
    ("aleph", "\u{2135}"),
    ("alpha", "\u{03B1}"),
    ("amacr", "\u{0101}"),
    ("amalg", "\u{2A3F}"),
    ("amp", "&"),
    ("and", "\u{2227}"),
    ("andand", "\u{2A55}"),
    ("andd", "\u{2A5C}"),
    ("andslope", "\u{2A58}"),
    ("andv", "\u{2A5A}"),
    ("ang", "\u{2220}"),
    ("ange", "\u{29A4}"),
    ("angle", "\u{2220}"),
    ("angmsd", "\u{2221}"),
    ("angmsdaa", "\u{29A8}"),
    ("angmsdab", "\u{29A9}"),
    ("angmsdac", "\u{29AA}"),
    ("angmsdad", "\u{29AB}"),
    ("angmsdae", "\u{29AC}"),
    ("angmsdaf", "\u{29AD}"),
    ("angmsdag", "\u{29AE}"),
    ("angmsdah", "\u{29AF}"),
    ("angrt", "\u{221F}"),
    ("angrtvb", "\u{22BE}"),
    ("angrtvbd", "\u{299D}"),
    ("angsph", "\u{2222}"),
    ("angst", "\u{00C5}"),
    ("angzarr", "\u{237C}"),
    ("aogon", "\u{0105}"),
    ("aopf", "\u{1D552}"),
    ("ap", "\u{2248}"),
    ("apE", "\u{2A70}"),
    ("apacir", "\u{2A6F}"),
    ("ape", "\u{224A}"),
    ("apid", "\u{224B}"),
    ("apos", "'"),
    ("approx", "\u{2248}"),
    ("approxeq", "\u{224A}"),
    ("aring", "\u{00E5}"),
    ("ascr", "\u{1D4B6}"),
    ("ast", "*"),
    ("asymp", "\u{2248}"),
    ("asympeq", "\u{224D}"),
    ("atilde", "\u{00E3}"),
    ("auml", "\u{00E4}"),
    ("awconint", "\u{2233}"),
    ("awint", "\u{2A11}"),
    ("bNot", "\u{2AED}"),
    ("backcong", "\u{224C}"),
    ("backepsilon", "\u{03F6}"),
    ("backprime", "\u{2035}"),
    ("backsim", "\u{223D}"),
    ("backsimeq", "\u{22CD}"),
    ("barvee", "\u{22BD}"),
    ("barwed", "\u{2305}"),
    ("barwedge", "\u{2305}"),
    ("bbrk", "\u{23B5}"),
    ("bbrktbrk", "\u{23B6}"),
    ("bcong", "\u{224C}"),
    ("bcy", "\u{0431}"),
    ("bdquo", "\u{201E}"),
    ("becaus", "\u{2235}"),
    ("because", "\u{2235}"),
    ("bemptyv", "\u{29B0}"),
    ("bepsi", "\u{03F6}"),
    ("bernou", "\u{212C}"),
    ("beta", "\u{03B2}"),
    ("beth", "\u{2136}"),
    ("between", "\u{226C}"),
    ("bfr", "\u{1D51F}"),
    ("bigcap", "\u{22C2}"),
    ("bigcirc", "\u{25EF}"),
    ("bigcup", "\u{22C3}"),
    ("bigodot", "\u{2A00}"),
    ("bigoplus", "\u{2A01}"),
    ("bigotimes", "\u{2A02}"),
    ("bigsqcup", "\u{2A06}"),
    ("bigstar", "\u{2605}"),
    ("bigtriangledown", "\u{25BD}"),
    ("bigtriangleup", "\u{25B3}"),
    ("biguplus", "\u{2A04}"),
    ("bigvee", "\u{22C1}"),
    ("bigwedge", "\u{22C0}"),
    ("bkarow", "\u{290D}"),
    ("blacklozenge", "\u{29EB}"),
    ("blacksquare", "\u{25AA}"),
    ("blacktriangle", "\u{25B4}"),
    ("blacktriangledown", "\u{25BE}"),
    ("blacktriangleleft", "\u{25C2}"),
    ("blacktriangleright", "\u{25B8}"),
    ("blank", "\u{2423}"),
    ("blk12", "\u{2592}"),
    ("blk14", "\u{2591}"),
    ("blk34", "\u{2593}"),
    ("block", "\u{2588}"),
    ("bne", "=\u{20E5}"),
    ("bnequiv", "\u{2261}\u{20E5}"),
    ("bnot", "\u{2310}"),
    ("bopf", "\u{1D553}"),
    ("bot", "\u{22A5}"),
    ("bottom", "\u{22A5}"),
    ("bowtie", "\u{22C8}"),
    ("boxDL", "\u{2557}"),
    ("boxDR", "\u{2554}"),
    ("boxDl", "\u{2556}"),
    ("boxDr", "\u{2553}"),
    ("boxH", "\u{2550}"),
    ("boxHD", "\u{2566}"),
    ("boxHU", "\u{2569}"),
    ("boxHd", "\u{2564}"),
    ("boxHu", "\u{2567}"),
    ("boxUL", "\u{255D}"),
    ("boxUR", "\u{255A}"),
    ("boxUl", "\u{255C}"),
    ("boxUr", "\u{2559}"),
    ("boxV", "\u{2551}"),
    ("boxVH", "\u{256C}"),
    ("boxVL", "\u{2563}"),
    ("boxVR", "\u{2560}"),
    ("boxVh", "\u{256B}"),
    ("boxVl", "\u{2562}"),
    ("boxVr", "\u{255F}"),
    ("boxbox", "\u{29C9}"),
    ("boxdL", "\u{2555}"),
    ("boxdR", "\u{2552}"),
    ("boxdl", "\u{2510}"),
    ("boxdr", "\u{250C}"),
    ("boxh", "\u{2500}"),
    ("boxhD", "\u{2565}"),
    ("boxhU", "\u{2568}"),
    ("boxhd", "\u{252C}"),
    ("boxhu", "\u{2534}"),
    ("boxminus", "\u{229F}"),
    ("boxplus", "\u{229E}"),
    ("boxtimes", "\u{22A0}"),
    ("boxuL", "\u{255B}"),
    ("boxuR", "\u{2558}"),
    ("boxul", "\u{2518}"),
    ("boxur", "\u{2514}"),
    ("boxv", "\u{2502}"),
    ("boxvH", "\u{256A}"),
    ("boxvL", "\u{2561}"),
    ("boxvR", "\u{255E}"),
    ("boxvh", "\u{253C}"),
    ("boxvl", "\u{2524}"),
    ("boxvr", "\u{251C}"),
    ("bprime", "\u{2035}"),
    ("breve", "\u{02D8}"),
    ("brvbar", "\u{00A6}"),
    ("bscr", "\u{1D4B7}"),
    ("bsemi", "\u{204F}"),
    ("bsim", "\u{223D}"),
    ("bsime", "\u{22CD}"),
    ("bsol", "\\"),
    ("bsolb", "\u{29C5}"),
    ("bsolhsub", "\u{27C8}"),
    ("bull", "\u{2022}"),
    ("bullet", "\u{2022}"),
    ("bump", "\u{224E}"),
    ("bumpE", "\u{2AAE}"),
    ("bumpe", "\u{224F}"),
    ("bumpeq", "\u{224F}"),
    ("cacute", "\u{0107}"),
    ("cap", "\u{2229}"),
    ("capand", "\u{2A44}"),
    ("capbrcup", "\u{2A49}"),
    ("capcap", "\u{2A4B}"),
    ("capcup", "\u{2A47}"),
    ("capdot", "\u{2A40}"),
    ("caps", "\u{2229}\u{FE00}"),
    ("caret", "\u{2041}"),
    ("caron", "\u{02C7}"),
    ("ccaps", "\u{2A4D}"),
    ("ccaron", "\u{010D}"),
    ("ccedil", "\u{00E7}"),
    ("ccirc", "\u{0109}"),
    ("ccups", "\u{2A4C}"),
    ("ccupssm", "\u{2A50}"),
    ("cdot", "\u{010B}"),
    ("cedil", "\u{00B8}"),
    ("cemptyv", "\u{29B2}"),
    ("cent", "\u{00A2}"),
    ("centerdot", "\u{00B7}"),
    ("cfr", "\u{1D520}"),
    ("chcy", "\u{0447}"),
    ("check", "\u{2713}"),
    ("checkmark", "\u{2713}"),
    ("chi", "\u{03C7}"),
    ("cir", "\u{25CB}"),
    ("cirE", "\u{29C3}"),
    ("circ", "\u{02C6}"),
    ("circeq", "\u{2257}"),
    ("circlearrowleft", "\u{21BA}"),
    ("circlearrowright", "\u{21BB}"),
    ("circledR", "\u{00AE}"),
    ("circledS", "\u{24C8}"),
    ("circledast", "\u{229B}"),
    ("circledcirc", "\u{229A}"),
    ("circleddash", "\u{229D}"),
    ("cire", "\u{2257}"),
    ("cirfnint", "\u{2A10}"),
    ("cirmid", "\u{2AEF}"),
    ("cirscir", "\u{29C2}"),
    ("clubs", "\u{2663}"),
    ("clubsuit", "\u{2663}"),
    ("colon", ":"),
    ("colone", "\u{2254}"),
    ("coloneq", "\u{2254}"),
    ("comma", ","),
    ("commat", "@"),
    ("comp", "\u{2201}"),
    ("compfn", "\u{2218}"),
    ("complement", "\u{2201}"),
    ("complexes", "\u{2102}"),
    ("cong", "\u{2245}"),
    ("congdot", "\u{2A6D}"),
    ("conint", "\u{222E}"),
    ("copf", "\u{1D554}"),
    ("coprod", "\u{2210}"),
    ("copy", "\u{00A9}"),
    ("copysr", "\u{2117}"),
    ("crarr", "\u{21B5}"),
    ("cross", "\u{2717}"),
    ("cscr", "\u{1D4B8}"),
    ("csub", "\u{2ACF}"),
    ("csube", "\u{2AD1}"),
    ("csup", "\u{2AD0}"),
    ("csupe", "\u{2AD2}"),
    ("ctdot", "\u{22EF}"),
    ("cudarrl", "\u{2938}"),
    ("cudarrr", "\u{2935}"),
    ("cuepr", "\u{22DE}"),
    ("cuesc", "\u{22DF}"),
    ("cularr", "\u{21B6}"),
    ("cularrp", "\u{293D}"),
    ("cup", "\u{222A}"),
    ("cupbrcap", "\u{2A48}"),
    ("cupcap", "\u{2A46}"),
    ("cupcup", "\u{2A4A}"),
    ("cupdot", "\u{228D}"),
    ("cupor", "\u{2A45}"),
    ("cups", "\u{222A}\u{FE00}"),
    ("curarr", "\u{21B7}"),
    ("curarrm", "\u{293C}"),
    ("curlyeqprec", "\u{22DE}"),
    ("curlyeqsucc", "\u{22DF}"),
    ("curlyvee", "\u{22CE}"),
    ("curlywedge", "\u{22CF}"),
    ("curren", "\u{00A4}"),
    ("curvearrowleft", "\u{21B6}"),
    ("curvearrowright", "\u{21B7}"),
    ("cuvee", "\u{22CE}"),
    ("cuwed", "\u{22CF}"),
    ("cwconint", "\u{2232}"),
    ("cwint", "\u{2231}"),
    ("cylcty", "\u{232D}"),
    ("dArr", "\u{21D3}"),
    ("dHar", "\u{2965}"),
    ("dagger", "\u{2020}"),
    ("daleth", "\u{2138}"),
    ("darr", "\u{2193}"),
    ("dash", "\u{2010}"),
    ("dashv", "\u{22A3}"),
    ("dbkarow", "\u{290F}"),
    ("dblac", "\u{02DD}"),
    ("dcaron", "\u{010F}"),
    ("dcy", "\u{0434}"),
    ("dd", "\u{2146}"),
    ("ddagger", "\u{2021}"),
    ("ddarr", "\u{21CA}"),
    ("ddotseq", "\u{2A77}"),
    ("deg", "\u{00B0}"),
    ("delta", "\u{03B4}"),
    ("demptyv", "\u{29B1}"),
    ("dfisht", "\u{297F}"),
    ("dfr", "\u{1D521}"),
    ("dharl", "\u{21C3}"),
    ("dharr", "\u{21C2}"),
    ("diam", "\u{22C4}"),
    ("diamond", "\u{22C4}"),
    ("diamondsuit", "\u{2666}"),
    ("diams", "\u{2666}"),
    ("die", "\u{00A8}"),
    ("digamma", "\u{03DD}"),
    ("disin", "\u{22F2}"),
    ("div", "\u{00F7}"),
    ("divide", "\u{00F7}"),
    ("divideontimes", "\u{22C7}"),
    ("divonx", "\u{22C7}"),
    ("djcy", "\u{0452}"),
    ("dlcorn", "\u{231E}"),
    ("dlcrop", "\u{230D}"),
    ("dollar", "$"),
    ("dopf", "\u{1D555}"),
    ("dot", "\u{02D9}"),
    ("doteq", "\u{2250}"),
    ("doteqdot", "\u{2251}"),
    ("dotminus", "\u{2238}"),
    ("dotplus", "\u{2214}"),
    ("dotsquare", "\u{22A1}"),
    ("doublebarwedge", "\u{2306}"),
    ("downarrow", "\u{2193}"),
    ("downdownarrows", "\u{21CA}"),
    ("downharpoonleft", "\u{21C3}"),
    ("downharpoonright", "\u{21C2}"),
    ("drbkarow", "\u{2910}"),
    ("drcorn", "\u{231F}"),
    ("drcrop", "\u{230C}"),
    ("dscr", "\u{1D4B9}"),
    ("dscy", "\u{0455}"),
    ("dsol", "\u{29F6}"),
    ("dstrok", "\u{0111}"),
    ("dtdot", "\u{22F1}"),
    ("dtri", "\u{25BF}"),
    ("dtrif", "\u{25BE}"),
    ("duarr", "\u{21F5}"),
    ("duhar", "\u{296F}"),
    ("dwangle", "\u{29A6}"),
    ("dzcy", "\u{045F}"),
    ("dzigrarr", "\u{27FF}"),
    ("eDDot", "\u{2A77}"),
    ("eDot", "\u{2251}"),
    ("eacute", "\u{00E9}"),
    ("easter", "\u{2A6E}"),
    ("ecaron", "\u{011B}"),
    ("ecir", "\u{2256}"),
    ("ecirc", "\u{00EA}"),
    ("ecolon", "\u{2255}"),
    ("ecy", "\u{044D}"),
    ("edot", "\u{0117}"),
    ("ee", "\u{2147}"),
    ("efDot", "\u{2252}"),
    ("efr", "\u{1D522}"),
    ("eg", "\u{2A9A}"),
    ("egrave", "\u{00E8}"),
    ("egs", "\u{2A96}"),
    ("egsdot", "\u{2A98}"),
    ("el", "\u{2A99}"),
    ("elinters", "\u{23E7}"),
    ("ell", "\u{2113}"),
    ("els", "\u{2A95}"),
    ("elsdot", "\u{2A97}"),
    ("emacr", "\u{0113}"),
    ("empty", "\u{2205}"),
    ("emptyset", "\u{2205}"),
    ("emptyv", "\u{2205}"),
    ("emsp", "\u{2003}"),
    ("emsp13", "\u{2004}"),
    ("emsp14", "\u{2005}"),
    ("eng", "\u{014B}"),
    ("ensp", "\u{2002}"),
    ("eogon", "\u{0119}"),
    ("eopf", "\u{1D556}"),
    ("epar", "\u{22D5}"),
    ("eparsl", "\u{29E3}"),
    ("eplus", "\u{2A71}"),
    ("epsi", "\u{03B5}"),
    ("epsilon", "\u{03B5}"),
    ("epsiv", "\u{03F5}"),
    ("eqcirc", "\u{2256}"),
    ("eqcolon", "\u{2255}"),
    ("eqsim", "\u{2242}"),
    ("eqslantgtr", "\u{2A96}"),
    ("eqslantless", "\u{2A95}"),
    ("equals", "="),
    ("equest", "\u{225F}"),
    ("equiv", "\u{2261}"),
    ("equivDD", "\u{2A78}"),
    ("eqvparsl", "\u{29E5}"),
    ("erDot", "\u{2253}"),
    ("erarr", "\u{2971}"),
    ("escr", "\u{212F}"),
    ("esdot", "\u{2250}"),
    ("esim", "\u{2242}"),
    ("eta", "\u{03B7}"),
    ("eth", "\u{00F0}"),
    ("euml", "\u{00EB}"),
    ("euro", "\u{20AC}"),
    ("excl", "!"),
    ("exist", "\u{2203}"),
    ("expectation", "\u{2130}"),
    ("exponentiale", "\u{2147}"),
    ("fallingdotseq", "\u{2252}"),
    ("fcy", "\u{0444}"),
    ("female", "\u{2640}"),
    ("ffilig", "\u{FB03}"),
    ("fflig", "\u{FB00}"),
    ("ffllig", "\u{FB04}"),
    ("ffr", "\u{1D523}"),
    ("filig", "\u{FB01}"),
    ("fjlig", "fj"),
    ("flat", "\u{266D}"),
    ("fllig", "\u{FB02}"),
    ("fltns", "\u{25B1}"),
    ("fnof", "\u{0192}"),
    ("fopf", "\u{1D557}"),
    ("forall", "\u{2200}"),
    ("fork", "\u{22D4}"),
    ("forkv", "\u{2AD9}"),
    ("fpartint", "\u{2A0D}"),
    ("frac12", "\u{00BD}"),
    ("frac13", "\u{2153}"),
    ("frac14", "\u{00BC}"),
    ("frac15", "\u{2155}"),
    ("frac16", "\u{2159}"),
    ("frac18", "\u{215B}"),
    ("frac23", "\u{2154}"),
    ("frac25", "\u{2156}"),
    ("frac34", "\u{00BE}"),
    ("frac35", "\u{2157}"),
    ("frac38", "\u{215C}"),
    ("frac45", "\u{2158}"),
    ("frac56", "\u{215A}"),
    ("frac58", "\u{215D}"),
    ("frac78", "\u{215E}"),
    ("frasl", "\u{2044}"),
    ("frown", "\u{2322}"),
    ("fscr", "\u{1D4BB}"),
    ("gE", "\u{2267}"),
    ("gEl", "\u{2A8C}"),
    ("gacute", "\u{01F5}"),
    ("gamma", "\u{03B3}"),
    ("gammad", "\u{03DD}"),
    ("gap", "\u{2A86}"),
    ("gbreve", "\u{011F}"),
    ("gcirc", "\u{011D}"),
    ("gcy", "\u{0433}"),
    ("gdot", "\u{0121}"),
    ("ge", "\u{2265}"),
    ("gel", "\u{22DB}"),
    ("geq", "\u{2265}"),
    ("geqq", "\u{2267}"),
    ("geqslant", "\u{2A7E}"),
    ("ges", "\u{2A7E}"),
    ("gescc", "\u{2AA9}"),
    ("gesdot", "\u{2A80}"),
    ("gesdoto", "\u{2A82}"),
    ("gesdotol", "\u{2A84}"),
    ("gesl", "\u{22DB}\u{FE00}"),
    ("gesles", "\u{2A94}"),
    ("gfr", "\u{1D524}"),
    ("gg", "\u{226B}"),
    ("ggg", "\u{22D9}"),
    ("gimel", "\u{2137}"),
    ("gjcy", "\u{0453}"),
    ("gl", "\u{2277}"),
    ("glE", "\u{2A92}"),
    ("gla", "\u{2AA5}"),
    ("glj", "\u{2AA4}"),
    ("gnE", "\u{2269}"),
    ("gnap", "\u{2A8A}"),
    ("gnapprox", "\u{2A8A}"),
    ("gne", "\u{2A88}"),
    ("gneq", "\u{2A88}"),
    ("gneqq", "\u{2269}"),
    ("gnsim", "\u{22E7}"),
    ("gopf", "\u{1D558}"),
    ("grave", "`"),
    ("gscr", "\u{210A}"),
    ("gsim", "\u{2273}"),
    ("gsime", "\u{2A8E}"),
    ("gsiml", "\u{2A90}"),
    ("gt", ">"),
    ("gtcc", "\u{2AA7}"),
    ("gtcir", "\u{2A7A}"),
    ("gtdot", "\u{22D7}"),
    ("gtlPar", "\u{2995}"),
    ("gtquest", "\u{2A7C}"),
    ("gtrapprox", "\u{2A86}"),
    ("gtrarr", "\u{2978}"),
    ("gtrdot", "\u{22D7}"),
    ("gtreqless", "\u{22DB}"),
    ("gtreqqless", "\u{2A8C}"),
    ("gtrless", "\u{2277}"),
    ("gtrsim", "\u{2273}"),
    ("gvertneqq", "\u{2269}\u{FE00}"),
    ("gvnE", "\u{2269}\u{FE00}"),
    ("hArr", "\u{21D4}"),
    ("hairsp", "\u{200A}"),
    ("half", "\u{00BD}"),
    ("hamilt", "\u{210B}"),
    ("hardcy", "\u{044A}"),
    ("harr", "\u{2194}"),
    ("harrcir", "\u{2948}"),
    ("harrw", "\u{21AD}"),
    ("hbar", "\u{210F}"),
    ("hcirc", "\u{0125}"),
    ("hearts", "\u{2665}"),
    ("heartsuit", "\u{2665}"),
    ("hellip", "\u{2026}"),
    ("hercon", "\u{22B9}"),
    ("hfr", "\u{1D525}"),
    ("hksearow", "\u{2925}"),
    ("hkswarow", "\u{2926}"),
    ("hoarr", "\u{21FF}"),
    ("homtht", "\u{223B}"),
    ("hookleftarrow", "\u{21A9}"),
    ("hookrightarrow", "\u{21AA}"),
    ("hopf", "\u{1D559}"),
    ("horbar", "\u{2015}"),
    ("hscr", "\u{1D4BD}"),
    ("hslash", "\u{210F}"),
    ("hstrok", "\u{0127}"),
    ("hybull", "\u{2043}"),
    ("hyphen", "\u{2010}"),
    ("iacute", "\u{00ED}"),
    ("ic", "\u{2063}"),
    ("icirc", "\u{00EE}"),
    ("icy", "\u{0438}"),
    ("iecy", "\u{0435}"),
    ("iexcl", "\u{00A1}"),
    ("iff", "\u{21D4}"),
    ("ifr", "\u{1D526}"),
    ("igrave", "\u{00EC}"),
    ("ii", "\u{2148}"),
    ("iiiint", "\u{2A0C}"),
    ("iiint", "\u{222D}"),
    ("iinfin", "\u{29DC}"),
    ("iiota", "\u{2129}"),
    ("ijlig", "\u{0133}"),
    ("imacr", "\u{012B}"),
    ("image", "\u{2111}"),
    ("imagline", "\u{2110}"),
    ("imagpart", "\u{2111}"),
    ("imath", "\u{0131}"),
    ("imof", "\u{22B7}"),
    ("imped", "\u{01B5}"),
    ("in", "\u{2208}"),
    ("incare", "\u{2105}"),
    ("infin", "\u{221E}"),
    ("infintie", "\u{29DD}"),
    ("inodot", "\u{0131}"),
    ("int", "\u{222B}"),
    ("intcal", "\u{22BA}"),
    ("integers", "\u{2124}"),
    ("intercal", "\u{22BA}"),
    ("intlarhk", "\u{2A17}"),
    ("intprod", "\u{2A3C}"),
    ("iocy", "\u{0451}"),
    ("iogon", "\u{012F}"),
    ("iopf", "\u{1D55A}"),
    ("iota", "\u{03B9}"),
    ("iprod", "\u{2A3C}"),
    ("iquest", "\u{00BF}"),
    ("iscr", "\u{1D4BE}"),
    ("isin", "\u{2208}"),
    ("isinE", "\u{22F9}"),
    ("isindot", "\u{22F5}"),
    ("isins", "\u{22F4}"),
    ("isinsv", "\u{22F3}"),
    ("isinv", "\u{2208}"),
    ("it", "\u{2062}"),
    ("itilde", "\u{0129}"),
    ("iukcy", "\u{0456}"),
    ("iuml", "\u{00EF}"),
    ("jcirc", "\u{0135}"),
    ("jcy", "\u{0439}"),
    ("jfr", "\u{1D527}"),
    ("jmath", "\u{0237}"),
    ("jopf", "\u{1D55B}"),
    ("jscr", "\u{1D4BF}"),
    ("jsercy", "\u{0458}"),
    ("jukcy", "\u{0454}"),
    ("kappa", "\u{03BA}"),
    ("kappav", "\u{03F0}"),
    ("kcedil", "\u{0137}"),
    ("kcy", "\u{043A}"),
    ("kfr", "\u{1D528}"),
    ("kgreen", "\u{0138}"),
    ("khcy", "\u{0445}"),
    ("kjcy", "\u{045C}"),
    ("kopf", "\u{1D55C}"),
    ("kscr", "\u{1D4C0}"),
    ("lAarr", "\u{21DA}"),
    ("lArr", "\u{21D0}"),
    ("lAtail", "\u{291B}"),
    ("lBarr", "\u{290E}"),
    ("lE", "\u{2266}"),
    ("lEg", "\u{2A8B}"),
    ("lHar", "\u{2962}"),
    ("lacute", "\u{013A}"),
    ("laemptyv", "\u{29B4}"),
    ("lagran", "\u{2112}"),
    ("lambda", "\u{03BB}"),
    ("lang", "\u{27E8}"),
    ("langd", "\u{2991}"),
    ("langle", "\u{27E8}"),
    ("lap", "\u{2A85}"),
    ("laquo", "\u{00AB}"),
    ("larr", "\u{2190}"),
    ("larrb", "\u{21E4}"),
    ("larrbfs", "\u{291F}"),
    ("larrfs", "\u{291D}"),
    ("larrhk", "\u{21A9}"),
    ("larrlp", "\u{21AB}"),
    ("larrpl", "\u{2939}"),
    ("larrsim", "\u{2973}"),
    ("larrtl", "\u{21A2}"),
    ("lat", "\u{2AAB}"),
    ("latail", "\u{2919}"),
    ("late", "\u{2AAD}"),
    ("lates", "\u{2AAD}\u{FE00}"),
    ("lbarr", "\u{290C}"),
    ("lbbrk", "\u{2772}"),
    ("lbrace", "{"),
    ("lbrack", "["),
    ("lbrke", "\u{298B}"),
    ("lbrksld", "\u{298F}"),
    ("lbrkslu", "\u{298D}"),
    ("lcaron", "\u{013E}"),
    ("lcedil", "\u{013C}"),
    ("lceil", "\u{2308}"),
    ("lcub", "{"),
    ("lcy", "\u{043B}"),
    ("ldca", "\u{2936}"),
    ("ldquo", "\u{201C}"),
    ("ldquor", "\u{201E}"),
    ("ldrdhar", "\u{2967}"),
    ("ldrushar", "\u{294B}"),
    ("ldsh", "\u{21B2}"),
    ("le", "\u{2264}"),
    ("leftarrow", "\u{2190}"),
    ("leftarrowtail", "\u{21A2}"),
    ("leftharpoondown", "\u{21BD}"),
    ("leftharpoonup", "\u{21BC}"),
    ("leftleftarrows", "\u{21C7}"),
    ("leftrightarrow", "\u{2194}"),
    ("leftrightarrows", "\u{21C6}"),
    ("leftrightharpoons", "\u{21CB}"),
    ("leftrightsquigarrow", "\u{21AD}"),
    ("leftthreetimes", "\u{22CB}"),
    ("leg", "\u{22DA}"),
    ("leq", "\u{2264}"),
    ("leqq", "\u{2266}"),
    ("leqslant", "\u{2A7D}"),
    ("les", "\u{2A7D}"),
    ("lescc", "\u{2AA8}"),
    ("lesdot", "\u{2A7F}"),
    ("lesdoto", "\u{2A81}"),
    ("lesdotor", "\u{2A83}"),
    ("lesg", "\u{22DA}\u{FE00}"),
    ("lesges", "\u{2A93}"),
    ("lessapprox", "\u{2A85}"),
    ("lessdot", "\u{22D6}"),
    ("lesseqgtr", "\u{22DA}"),
    ("lesseqqgtr", "\u{2A8B}"),
    ("lessgtr", "\u{2276}"),
    ("lesssim", "\u{2272}"),
    ("lfisht", "\u{297C}"),
    ("lfloor", "\u{230A}"),
    ("lfr", "\u{1D529}"),
    ("lg", "\u{2276}"),
    ("lgE", "\u{2A91}"),
    ("lhard", "\u{21BD}"),
    ("lharu", "\u{21BC}"),
    ("lharul", "\u{296A}"),
    ("lhblk", "\u{2584}"),
    ("ljcy", "\u{0459}"),
    ("ll", "\u{226A}"),
    ("llarr", "\u{21C7}"),
    ("llcorner", "\u{231E}"),
    ("llhard", "\u{296B}"),
    ("lltri", "\u{25FA}"),
    ("lmidot", "\u{0140}"),
    ("lmoust", "\u{23B0}"),
    ("lmoustache", "\u{23B0}"),
    ("lnE", "\u{2268}"),
    ("lnap", "\u{2A89}"),
    ("lnapprox", "\u{2A89}"),
    ("lne", "\u{2A87}"),
    ("lneq", "\u{2A87}"),
    ("lneqq", "\u{2268}"),
    ("lnsim", "\u{22E6}"),
    ("loang", "\u{27EC}"),
    ("loarr", "\u{21FD}"),
    ("lobrk", "\u{27E6}"),
    ("longleftarrow", "\u{27F5}"),
    ("longleftrightarrow", "\u{27F7}"),
    ("longmapsto", "\u{27FC}"),
    ("longrightarrow", "\u{27F6}"),
    ("looparrowleft", "\u{21AB}"),
    ("looparrowright", "\u{21AC}"),
    ("lopar", "\u{2985}"),
    ("lopf", "\u{1D55D}"),
    ("loplus", "\u{2A2D}"),
    ("lotimes", "\u{2A34}"),
    ("lowast", "\u{2217}"),
    ("lowbar", "_"),
    ("loz", "\u{25CA}"),
    ("lozenge", "\u{25CA}"),
    ("lozf", "\u{29EB}"),
    ("lpar", "("),
    ("lparlt", "\u{2993}"),
    ("lrarr", "\u{21C6}"),
    ("lrcorner", "\u{231F}"),
    ("lrhar", "\u{21CB}"),
    ("lrhard", "\u{296D}"),
    ("lrtri", "\u{22BF}"),
    ("lsaquo", "\u{2039}"),
    ("lscr", "\u{1D4C1}"),
    ("lsh", "\u{21B0}"),
    ("lsim", "\u{2272}"),
    ("lsime", "\u{2A8D}"),
    ("lsimg", "\u{2A8F}"),
    ("lsqb", "["),
    ("lsquo", "\u{2018}"),
    ("lsquor", "\u{201A}"),
    ("lstrok", "\u{0142}"),
    ("lt", "<"),
    ("ltcc", "\u{2AA6}"),
    ("ltcir", "\u{2A79}"),
    ("ltdot", "\u{22D6}"),
    ("lthree", "\u{22CB}"),
    ("ltimes", "\u{22C9}"),
    ("ltlarr", "\u{2976}"),
    ("ltquest", "\u{2A7B}"),
    ("ltrPar", "\u{2996}"),
    ("ltri", "\u{25C3}"),
    ("ltrie", "\u{22B4}"),
    ("ltrif", "\u{25C2}"),
    ("lurdshar", "\u{294A}"),
    ("luruhar", "\u{2966}"),
    ("lvertneqq", "\u{2268}\u{FE00}"),
    ("lvnE", "\u{2268}\u{FE00}"),
    ("mDDot", "\u{223A}"),
    ("macr", "\u{00AF}"),
    ("male", "\u{2642}"),
    ("malt", "\u{2720}"),
    ("maltese", "\u{2720}"),
    ("map", "\u{21A6}"),
    ("mapsto", "\u{21A6}"),
    ("mapstodown", "\u{21A7}"),
    ("mapstoleft", "\u{21A4}"),
    ("mapstoup", "\u{21A5}"),
    ("marker", "\u{25AE}"),
    ("mcomma", "\u{2A29}"),
    ("mcy", "\u{043C}"),
    ("mdash", "\u{2014}"),
    ("measuredangle", "\u{2221}"),
    ("mfr", "\u{1D52A}"),
    ("mho", "\u{2127}"),
    ("micro", "\u{00B5}"),
    ("mid", "\u{2223}"),
    ("midast", "*"),
    ("midcir", "\u{2AF0}"),
    ("middot", "\u{00B7}"),
    ("minus", "\u{2212}"),
    ("minusb", "\u{229F}"),
    ("minusd", "\u{2238}"),
    ("minusdu", "\u{2A2A}"),
    ("mlcp", "\u{2ADB}"),
    ("mldr", "\u{2026}"),
    ("mnplus", "\u{2213}"),
    ("models", "\u{22A7}"),
    ("mopf", "\u{1D55E}"),
    ("mp", "\u{2213}"),
    ("mscr", "\u{1D4C2}"),
    ("mstpos", "\u{223E}"),
    ("mu", "\u{03BC}"),
    ("multimap", "\u{22B8}"),
    ("mumap", "\u{22B8}"),
    ("nGg", "\u{22D9}\u{0338}"),
    ("nGt", "\u{226B}\u{20D2}"),
    ("nGtv", "\u{226B}\u{0338}"),
    ("nLeftarrow", "\u{21CD}"),
    ("nLeftrightarrow", "\u{21CE}"),
    ("nLl", "\u{22D8}\u{0338}"),
    ("nLt", "\u{226A}\u{20D2}"),
    ("nLtv", "\u{226A}\u{0338}"),
    ("nRightarrow", "\u{21CF}"),
    ("nVDash", "\u{22AF}"),
    ("nVdash", "\u{22AE}"),
    ("nabla", "\u{2207}"),
    ("nacute", "\u{0144}"),
    ("nang", "\u{2220}\u{20D2}"),
    ("nap", "\u{2249}"),
    ("napE", "\u{2A70}\u{0338}"),
    ("napid", "\u{224B}\u{0338}"),
    ("napos", "\u{0149}"),
    ("napprox", "\u{2249}"),
    ("natur", "\u{266E}"),
    ("natural", "\u{266E}"),
    ("naturals", "\u{2115}"),
    ("nbsp", "\u{00A0}"),
    ("nbump", "\u{224E}\u{0338}"),
    ("nbumpe", "\u{224F}\u{0338}"),
    ("ncap", "\u{2A43}"),
    ("ncaron", "\u{0148}"),
    ("ncedil", "\u{0146}"),
    ("ncong", "\u{2247}"),
    ("ncongdot", "\u{2A6D}\u{0338}"),
    ("ncup", "\u{2A42}"),
    ("ncy", "\u{043D}"),
    ("ndash", "\u{2013}"),
    ("ne", "\u{2260}"),
    ("neArr", "\u{21D7}"),
    ("nearhk", "\u{2924}"),
    ("nearr", "\u{2197}"),
    ("nearrow", "\u{2197}"),
    ("nedot", "\u{2250}\u{0338}"),
    ("nequiv", "\u{2262}"),
    ("nesear", "\u{2928}"),
    ("nesim", "\u{2242}\u{0338}"),
    ("nexist", "\u{2204}"),
    ("nexists", "\u{2204}"),
    ("nfr", "\u{1D52B}"),
    ("ngE", "\u{2267}\u{0338}"),
    ("nge", "\u{2271}"),
    ("ngeq", "\u{2271}"),
    ("ngeqq", "\u{2267}\u{0338}"),
    ("ngeqslant", "\u{2A7E}\u{0338}"),
    ("nges", "\u{2A7E}\u{0338}"),
    ("ngsim", "\u{2275}"),
    ("ngt", "\u{226F}"),
    ("ngtr", "\u{226F}"),
    ("nhArr", "\u{21CE}"),
    ("nharr", "\u{21AE}"),
    ("nhpar", "\u{2AF2}"),
    ("ni", "\u{220B}"),
    ("nis", "\u{22FC}"),
    ("nisd", "\u{22FA}"),
    ("niv", "\u{220B}"),
    ("njcy", "\u{045A}"),
    ("nlArr", "\u{21CD}"),
    ("nlE", "\u{2266}\u{0338}"),
    ("nlarr", "\u{219A}"),
    ("nldr", "\u{2025}"),
    ("nle", "\u{2270}"),
    ("nleftarrow", "\u{219A}"),
    ("nleftrightarrow", "\u{21AE}"),
    ("nleq", "\u{2270}"),
    ("nleqq", "\u{2266}\u{0338}"),
    ("nleqslant", "\u{2A7D}\u{0338}"),
    ("nles", "\u{2A7D}\u{0338}"),
    ("nless", "\u{226E}"),
    ("nlsim", "\u{2274}"),
    ("nlt", "\u{226E}"),
    ("nltri", "\u{22EA}"),
    ("nltrie", "\u{22EC}"),
    ("nmid", "\u{2224}"),
    ("nopf", "\u{1D55F}"),
    ("not", "\u{00AC}"),
    ("notin", "\u{2209}"),
    ("notinE", "\u{22F9}\u{0338}"),
    ("notindot", "\u{22F5}\u{0338}"),
    ("notinva", "\u{2209}"),
    ("notinvb", "\u{22F7}"),
    ("notinvc", "\u{22F6}"),
    ("notni", "\u{220C}"),
    ("notniva", "\u{220C}"),
    ("notnivb", "\u{22FE}"),
    ("notnivc", "\u{22FD}"),
    ("npar", "\u{2226}"),
    ("nparallel", "\u{2226}"),
    ("nparsl", "\u{2AFD}\u{20E5}"),
    ("npart", "\u{2202}\u{0338}"),
    ("npolint", "\u{2A14}"),
    ("npr", "\u{2280}"),
    ("nprcue", "\u{22E0}"),
    ("npre", "\u{2AAF}\u{0338}"),
    ("nprec", "\u{2280}"),
    ("npreceq", "\u{2AAF}\u{0338}"),
    ("nrArr", "\u{21CF}"),
    ("nrarr", "\u{219B}"),
    ("nrarrc", "\u{2933}\u{0338}"),
    ("nrarrw", "\u{219D}\u{0338}"),
    ("nrightarrow", "\u{219B}"),
    ("nrtri", "\u{22EB}"),
    ("nrtrie", "\u{22ED}"),
    ("nsc", "\u{2281}"),
    ("nsccue", "\u{22E1}"),
    ("nsce", "\u{2AB0}\u{0338}"),
    ("nscr", "\u{1D4C3}"),
    ("nshortmid", "\u{2224}"),
    ("nshortparallel", "\u{2226}"),
    ("nsim", "\u{2241}"),
    ("nsime", "\u{2244}"),
    ("nsimeq", "\u{2244}"),
    ("nsmid", "\u{2224}"),
    ("nspar", "\u{2226}"),
    ("nsqsube", "\u{22E2}"),
    ("nsqsupe", "\u{22E3}"),
    ("nsub", "\u{2284}"),
    ("nsubE", "\u{2AC5}\u{0338}"),
    ("nsube", "\u{2288}"),
    ("nsubset", "\u{2282}\u{20D2}"),
    ("nsubseteq", "\u{2288}"),
    ("nsubseteqq", "\u{2AC5}\u{0338}"),
    ("nsucc", "\u{2281}"),
    ("nsucceq", "\u{2AB0}\u{0338}"),
    ("nsup", "\u{2285}"),
    ("nsupE", "\u{2AC6}\u{0338}"),
    ("nsupe", "\u{2289}"),
    ("nsupset", "\u{2283}\u{20D2}"),
    ("nsupseteq", "\u{2289}"),
    ("nsupseteqq", "\u{2AC6}\u{0338}"),
    ("ntgl", "\u{2279}"),
    ("ntilde", "\u{00F1}"),
    ("ntlg", "\u{2278}"),
    ("ntriangleleft", "\u{22EA}"),
    ("ntrianglelefteq", "\u{22EC}"),
    ("ntriangleright", "\u{22EB}"),
    ("ntrianglerighteq", "\u{22ED}"),
    ("nu", "\u{03BD}"),
    ("num", "#"),
    ("numero", "\u{2116}"),
    ("numsp", "\u{2007}"),
    ("nvDash", "\u{22AD}"),
    ("nvHarr", "\u{2904}"),
    ("nvap", "\u{224D}\u{20D2}"),
    ("nvdash", "\u{22AC}"),
    ("nvge", "\u{2265}\u{20D2}"),
    ("nvgt", ">\u{20D2}"),
    ("nvinfin", "\u{29DE}"),
    ("nvlArr", "\u{2902}"),
    ("nvle", "\u{2264}\u{20D2}"),
    ("nvlt", "<\u{20D2}"),
    ("nvltrie", "\u{22B4}\u{20D2}"),
    ("nvrArr", "\u{2903}"),
    ("nvrtrie", "\u{22B5}\u{20D2}"),
    ("nvsim", "\u{223C}\u{20D2}"),
    ("nwArr", "\u{21D6}"),
    ("nwarhk", "\u{2923}"),
    ("nwarr", "\u{2196}"),
    ("nwarrow", "\u{2196}"),
    ("nwnear", "\u{2927}"),
    ("oS", "\u{24C8}"),
    ("oacute", "\u{00F3}"),
    ("oast", "\u{229B}"),
    ("ocir", "\u{229A}"),
    ("ocirc", "\u{00F4}"),
    ("ocy", "\u{043E}"),
    ("odash", "\u{229D}"),
    ("odblac", "\u{0151}"),
    ("odiv", "\u{2A38}"),
    ("odot", "\u{2299}"),
    ("odsold", "\u{29BC}"),
    ("oelig", "\u{0153}"),
    ("ofcir", "\u{29BF}"),
    ("ofr", "\u{1D52C}"),
    ("ogon", "\u{02DB}"),
    ("ograve", "\u{00F2}"),
    ("ogt", "\u{29C1}"),
    ("ohbar", "\u{29B5}"),
    ("ohm", "\u{03A9}"),
    ("oint", "\u{222E}"),
    ("olarr", "\u{21BA}"),
    ("olcir", "\u{29BE}"),
    ("olcross", "\u{29BB}"),
    ("oline", "\u{203E}"),
    ("olt", "\u{29C0}"),
    ("omacr", "\u{014D}"),
    ("omega", "\u{03C9}"),
    ("omicron", "\u{03BF}"),
    ("omid", "\u{29B6}"),
    ("ominus", "\u{2296}"),
    ("oopf", "\u{1D560}"),
    ("opar", "\u{29B7}"),
    ("operp", "\u{29B9}"),
    ("oplus", "\u{2295}"),
    ("or", "\u{2228}"),
    ("orarr", "\u{21BB}"),
    ("ord", "\u{2A5D}"),
    ("order", "\u{2134}"),
    ("orderof", "\u{2134}"),
    ("ordf", "\u{00AA}"),
    ("ordm", "\u{00BA}"),
    ("origof", "\u{22B6}"),
    ("oror", "\u{2A56}"),
    ("orslope", "\u{2A57}"),
    ("orv", "\u{2A5B}"),
    ("oscr", "\u{2134}"),
    ("oslash", "\u{00F8}"),
    ("osol", "\u{2298}"),
    ("otilde", "\u{00F5}"),
    ("otimes", "\u{2297}"),
    ("otimesas", "\u{2A36}"),
    ("ouml", "\u{00F6}"),
    ("ovbar", "\u{233D}"),
    ("par", "\u{2225}"),
    ("para", "\u{00B6}"),
    ("parallel", "\u{2225}"),
    ("parsim", "\u{2AF3}"),
    ("parsl", "\u{2AFD}"),
    ("part", "\u{2202}"),
    ("pcy", "\u{043F}"),
    ("percnt", "%"),
    ("period", "."),
    ("permil", "\u{2030}"),
    ("perp", "\u{22A5}"),
    ("pertenk", "\u{2031}"),
    ("pfr", "\u{1D52D}"),
    ("phi", "\u{03C6}"),
    ("phiv", "\u{03D5}"),
    ("phmmat", "\u{2133}"),
    ("phone", "\u{260E}"),
    ("pi", "\u{03C0}"),
    ("pitchfork", "\u{22D4}"),
    ("piv", "\u{03D6}"),
    ("planck", "\u{210F}"),
    ("planckh", "\u{210E}"),
    ("plankv", "\u{210F}"),
    ("plus", "+"),
    ("plusacir", "\u{2A23}"),
    ("plusb", "\u{229E}"),
    ("pluscir", "\u{2A22}"),
    ("plusdo", "\u{2214}"),
    ("plusdu", "\u{2A25}"),
    ("pluse", "\u{2A72}"),
    ("plusmn", "\u{00B1}"),
    ("plussim", "\u{2A26}"),
    ("plustwo", "\u{2A27}"),
    ("pm", "\u{00B1}"),
    ("pointint", "\u{2A15}"),
    ("popf", "\u{1D561}"),
    ("pound", "\u{00A3}"),
    ("pr", "\u{227A}"),
    ("prE", "\u{2AB3}"),
    ("prap", "\u{2AB7}"),
    ("prcue", "\u{227C}"),
    ("pre", "\u{2AAF}"),
    ("prec", "\u{227A}"),
    ("precapprox", "\u{2AB7}"),
    ("preccurlyeq", "\u{227C}"),
    ("preceq", "\u{2AAF}"),
    ("precnapprox", "\u{2AB9}"),
    ("precneqq", "\u{2AB5}"),
    ("precnsim", "\u{22E8}"),
    ("precsim", "\u{227E}"),
    ("prime", "\u{2032}"),
    ("primes", "\u{2119}"),
    ("prnE", "\u{2AB5}"),
    ("prnap", "\u{2AB9}"),
    ("prnsim", "\u{22E8}"),
    ("prod", "\u{220F}"),
    ("profalar", "\u{232E}"),
    ("profline", "\u{2312}"),
    ("profsurf", "\u{2313}"),
    ("prop", "\u{221D}"),
    ("propto", "\u{221D}"),
    ("prsim", "\u{227E}"),
    ("prurel", "\u{22B0}"),
    ("pscr", "\u{1D4C5}"),
    ("psi", "\u{03C8}"),
    ("puncsp", "\u{2008}"),
    ("qfr", "\u{1D52E}"),
    ("qint", "\u{2A0C}"),
    ("qopf", "\u{1D562}"),
    ("qprime", "\u{2057}"),
    ("qscr", "\u{1D4C6}"),
    ("quaternions", "\u{210D}"),
    ("quatint", "\u{2A16}"),
    ("quest", "?"),
    ("questeq", "\u{225F}"),
    ("quot", "\""),
    ("rAarr", "\u{21DB}"),
    ("rArr", "\u{21D2}"),
    ("rAtail", "\u{291C}"),
    ("rBarr", "\u{290F}"),
    ("rHar", "\u{2964}"),
    ("race", "\u{223D}\u{0331}"),
    ("racute", "\u{0155}"),
    ("radic", "\u{221A}"),
    ("raemptyv", "\u{29B3}"),
    ("rang", "\u{27E9}"),
    ("rangd", "\u{2992}"),
    ("range", "\u{29A5}"),
    ("rangle", "\u{27E9}"),
    ("raquo", "\u{00BB}"),
    ("rarr", "\u{2192}"),
    ("rarrap", "\u{2975}"),
    ("rarrb", "\u{21E5}"),
    ("rarrbfs", "\u{2920}"),
    ("rarrc", "\u{2933}"),
    ("rarrfs", "\u{291E}"),
    ("rarrhk", "\u{21AA}"),
    ("rarrlp", "\u{21AC}"),
    ("rarrpl", "\u{2945}"),
    ("rarrsim", "\u{2974}"),
    ("rarrtl", "\u{21A3}"),
    ("rarrw", "\u{219D}"),
    ("ratail", "\u{291A}"),
    ("ratio", "\u{2236}"),
    ("rationals", "\u{211A}"),
    ("rbarr", "\u{290D}"),
    ("rbbrk", "\u{2773}"),
    ("rbrace", "}"),
    ("rbrack", "]"),
    ("rbrke", "\u{298C}"),
    ("rbrksld", "\u{298E}"),
    ("rbrkslu", "\u{2990}"),
    ("rcaron", "\u{0159}"),
    ("rcedil", "\u{0157}"),
    ("rceil", "\u{2309}"),
    ("rcub", "}"),
    ("rcy", "\u{0440}"),
    ("rdca", "\u{2937}"),
    ("rdldhar", "\u{2969}"),
    ("rdquo", "\u{201D}"),
    ("rdquor", "\u{201D}"),
    ("rdsh", "\u{21B3}"),
    ("real", "\u{211C}"),
    ("realine", "\u{211B}"),
    ("realpart", "\u{211C}"),
    ("reals", "\u{211D}"),
    ("rect", "\u{25AD}"),
    ("reg", "\u{00AE}"),
    ("rfisht", "\u{297D}"),
    ("rfloor", "\u{230B}"),
    ("rfr", "\u{1D52F}"),
    ("rhard", "\u{21C1}"),
    ("rharu", "\u{21C0}"),
    ("rharul", "\u{296C}"),
    ("rho", "\u{03C1}"),
    ("rhov", "\u{03F1}"),
    ("rightarrow", "\u{2192}"),
    ("rightarrowtail", "\u{21A3}"),
    ("rightharpoondown", "\u{21C1}"),
    ("rightharpoonup", "\u{21C0}"),
    ("rightleftarrows", "\u{21C4}"),
    ("rightleftharpoons", "\u{21CC}"),
    ("rightrightarrows", "\u{21C9}"),
    ("rightsquigarrow", "\u{219D}"),
    ("rightthreetimes", "\u{22CC}"),
    ("ring", "\u{02DA}"),
    ("risingdotseq", "\u{2253}"),
    ("rlarr", "\u{21C4}"),
    ("rlhar", "\u{21CC}"),
    ("rmoust", "\u{23B1}"),
    ("rmoustache", "\u{23B1}"),
    ("rnmid", "\u{2AEE}"),
    ("roang", "\u{27ED}"),
    ("roarr", "\u{21FE}"),
    ("robrk", "\u{27E7}"),
    ("ropar", "\u{2986}"),
    ("ropf", "\u{1D563}"),
    ("roplus", "\u{2A2E}"),
    ("rotimes", "\u{2A35}"),
    ("rpar", ")"),
    ("rpargt", "\u{2994}"),
    ("rppolint", "\u{2A12}"),
    ("rrarr", "\u{21C9}"),
    ("rsaquo", "\u{203A}"),
    ("rscr", "\u{1D4C7}"),
    ("rsh", "\u{21B1}"),
    ("rsqb", "]"),
    ("rsquo", "\u{2019}"),
    ("rsquor", "\u{2019}"),
    ("rthree", "\u{22CC}"),
    ("rtimes", "\u{22CA}"),
    ("rtri", "\u{25B9}"),
    ("rtrie", "\u{22B5}"),
    ("rtrif", "\u{25B8}"),
    ("rtriltri", "\u{29CE}"),
    ("ruluhar", "\u{2968}"),
    ("rx", "\u{211E}"),
    ("sacute", "\u{015B}"),
    ("sbquo", "\u{201A}"),
    ("sc", "\u{227B}"),
    ("scE", "\u{2AB4}"),
    ("scap", "\u{2AB8}"),
    ("scaron", "\u{0161}"),
    ("sccue", "\u{227D}"),
    ("sce", "\u{2AB0}"),
    ("scedil", "\u{015F}"),
    ("scirc", "\u{015D}"),
    ("scnE", "\u{2AB6}"),
    ("scnap", "\u{2ABA}"),
    ("scnsim", "\u{22E9}"),
    ("scpolint", "\u{2A13}"),
    ("scsim", "\u{227F}"),
    ("scy", "\u{0441}"),
    ("sdot", "\u{22C5}"),
    ("sdotb", "\u{22A1}"),
    ("sdote", "\u{2A66}"),
    ("seArr", "\u{21D8}"),
    ("searhk", "\u{2925}"),
    ("searr", "\u{2198}"),
    ("searrow", "\u{2198}"),
    ("sect", "\u{00A7}"),
    ("semi", ";"),
    ("seswar", "\u{2929}"),
    ("setminus", "\u{2216}"),
    ("setmn", "\u{2216}"),
    ("sext", "\u{2736}"),
    ("sfr", "\u{1D530}"),
    ("sfrown", "\u{2322}"),
    ("sharp", "\u{266F}"),
    ("shchcy", "\u{0449}"),
    ("shcy", "\u{0448}"),
    ("shortmid", "\u{2223}"),
    ("shortparallel", "\u{2225}"),
    ("shy", "\u{00AD}"),
    ("sigma", "\u{03C3}"),
    ("sigmaf", "\u{03C2}"),
    ("sigmav", "\u{03C2}"),
    ("sim", "\u{223C}"),
    ("simdot", "\u{2A6A}"),
    ("sime", "\u{2243}"),
    ("simeq", "\u{2243}"),
    ("simg", "\u{2A9E}"),
    ("simgE", "\u{2AA0}"),
    ("siml", "\u{2A9D}"),
    ("simlE", "\u{2A9F}"),
    ("simne", "\u{2246}"),
    ("simplus", "\u{2A24}"),
    ("simrarr", "\u{2972}"),
    ("slarr", "\u{2190}"),
    ("smallsetminus", "\u{2216}"),
    ("smashp", "\u{2A33}"),
    ("smeparsl", "\u{29E4}"),
    ("smid", "\u{2223}"),
    ("smile", "\u{2323}"),
    ("smt", "\u{2AAA}"),
    ("smte", "\u{2AAC}"),
    ("smtes", "\u{2AAC}\u{FE00}"),
    ("softcy", "\u{044C}"),
    ("sol", "/"),
    ("solb", "\u{29C4}"),
    ("solbar", "\u{233F}"),
    ("sopf", "\u{1D564}"),
    ("spades", "\u{2660}"),
    ("spadesuit", "\u{2660}"),
    ("spar", "\u{2225}"),
    ("sqcap", "\u{2293}"),
    ("sqcaps", "\u{2293}\u{FE00}"),
    ("sqcup", "\u{2294}"),
    ("sqcups", "\u{2294}\u{FE00}"),
    ("sqsub", "\u{228F}"),
    ("sqsube", "\u{2291}"),
    ("sqsubset", "\u{228F}"),
    ("sqsubseteq", "\u{2291}"),
    ("sqsup", "\u{2290}"),
    ("sqsupe", "\u{2292}"),
    ("sqsupset", "\u{2290}"),
    ("sqsupseteq", "\u{2292}"),
    ("squ", "\u{25A1}"),
    ("square", "\u{25A1}"),
    ("squarf", "\u{25AA}"),
    ("squf", "\u{25AA}"),
    ("srarr", "\u{2192}"),
    ("sscr", "\u{1D4C8}"),
    ("ssetmn", "\u{2216}"),
    ("ssmile", "\u{2323}"),
    ("sstarf", "\u{22C6}"),
    ("star", "\u{2606}"),
    ("starf", "\u{2605}"),
    ("straightepsilon", "\u{03F5}"),
    ("straightphi", "\u{03D5}"),
    ("strns", "\u{00AF}"),
    ("sub", "\u{2282}"),
    ("subE", "\u{2AC5}"),
    ("subdot", "\u{2ABD}"),
    ("sube", "\u{2286}"),
    ("subedot", "\u{2AC3}"),
    ("submult", "\u{2AC1}"),
    ("subnE", "\u{2ACB}"),
    ("subne", "\u{228A}"),
    ("subplus", "\u{2ABF}"),
    ("subrarr", "\u{2979}"),
    ("subset", "\u{2282}"),
    ("subseteq", "\u{2286}"),
    ("subseteqq", "\u{2AC5}"),
    ("subsetneq", "\u{228A}"),
    ("subsetneqq", "\u{2ACB}"),
    ("subsim", "\u{2AC7}"),
    ("subsub", "\u{2AD5}"),
    ("subsup", "\u{2AD3}"),
    ("succ", "\u{227B}"),
    ("succapprox", "\u{2AB8}"),
    ("succcurlyeq", "\u{227D}"),
    ("succeq", "\u{2AB0}"),
    ("succnapprox", "\u{2ABA}"),
    ("succneqq", "\u{2AB6}"),
    ("succnsim", "\u{22E9}"),
    ("succsim", "\u{227F}"),
    ("sum", "\u{2211}"),
    ("sung", "\u{266A}"),
    ("sup", "\u{2283}"),
    ("sup1", "\u{00B9}"),
    ("sup2", "\u{00B2}"),
    ("sup3", "\u{00B3}"),
    ("supE", "\u{2AC6}"),
    ("supdot", "\u{2ABE}"),
    ("supdsub", "\u{2AD8}"),
    ("supe", "\u{2287}"),
    ("supedot", "\u{2AC4}"),
    ("suphsol", "\u{27C9}"),
    ("suphsub", "\u{2AD7}"),
    ("suplarr", "\u{297B}"),
    ("supmult", "\u{2AC2}"),
    ("supnE", "\u{2ACC}"),
    ("supne", "\u{228B}"),
    ("supplus", "\u{2AC0}"),
    ("supset", "\u{2283}"),
    ("supseteq", "\u{2287}"),
    ("supseteqq", "\u{2AC6}"),
    ("supsetneq", "\u{228B}"),
    ("supsetneqq", "\u{2ACC}"),
    ("supsim", "\u{2AC8}"),
    ("supsub", "\u{2AD4}"),
    ("supsup", "\u{2AD6}"),
    ("swArr", "\u{21D9}"),
    ("swarhk", "\u{2926}"),
    ("swarr", "\u{2199}"),
    ("swarrow", "\u{2199}"),
    ("swnwar", "\u{292A}"),
    ("szlig", "\u{00DF}"),
    ("target", "\u{2316}"),
    ("tau", "\u{03C4}"),
    ("tbrk", "\u{23B4}"),
    ("tcaron", "\u{0165}"),
    ("tcedil", "\u{0163}"),
    ("tcy", "\u{0442}"),
    ("tdot", "\u{20DB}"),
    ("telrec", "\u{2315}"),
    ("tfr", "\u{1D531}"),
    ("there4", "\u{2234}"),
    ("therefore", "\u{2234}"),
    ("theta", "\u{03B8}"),
    ("thetasym", "\u{03D1}"),
    ("thetav", "\u{03D1}"),
    ("thickapprox", "\u{2248}"),
    ("thicksim", "\u{223C}"),
    ("thinsp", "\u{2009}"),
    ("thkap", "\u{2248}"),
    ("thksim", "\u{223C}"),
    ("thorn", "\u{00FE}"),
    ("tilde", "\u{02DC}"),
    ("times", "\u{00D7}"),
    ("timesb", "\u{22A0}"),
    ("timesbar", "\u{2A31}"),
    ("timesd", "\u{2A30}"),
    ("tint", "\u{222D}"),
    ("toea", "\u{2928}"),
    ("top", "\u{22A4}"),
    ("topbot", "\u{2336}"),
    ("topcir", "\u{2AF1}"),
    ("topf", "\u{1D565}"),
    ("topfork", "\u{2ADA}"),
    ("tosa", "\u{2929}"),
    ("tprime", "\u{2034}"),
    ("trade", "\u{2122}"),
    ("triangle", "\u{25B5}"),
    ("triangledown", "\u{25BF}"),
    ("triangleleft", "\u{25C3}"),
    ("trianglelefteq", "\u{22B4}"),
    ("triangleq", "\u{225C}"),
    ("triangleright", "\u{25B9}"),
    ("trianglerighteq", "\u{22B5}"),
    ("tridot", "\u{25EC}"),
    ("trie", "\u{225C}"),
    ("triminus", "\u{2A3A}"),
    ("triplus", "\u{2A39}"),
    ("trisb", "\u{29CD}"),
    ("tritime", "\u{2A3B}"),
    ("trpezium", "\u{23E2}"),
    ("tscr", "\u{1D4C9}"),
    ("tscy", "\u{0446}"),
    ("tshcy", "\u{045B}"),
    ("tstrok", "\u{0167}"),
    ("twixt", "\u{226C}"),
    ("twoheadleftarrow", "\u{219E}"),
    ("twoheadrightarrow", "\u{21A0}"),
    ("uArr", "\u{21D1}"),
    ("uHar", "\u{2963}"),
    ("uacute", "\u{00FA}"),
    ("uarr", "\u{2191}"),
    ("ubrcy", "\u{045E}"),
    ("ubreve", "\u{016D}"),
    ("ucirc", "\u{00FB}"),
    ("ucy", "\u{0443}"),
    ("udarr", "\u{21C5}"),
    ("udblac", "\u{0171}"),
    ("udhar", "\u{296E}"),
    ("ufisht", "\u{297E}"),
    ("ufr", "\u{1D532}"),
    ("ugrave", "\u{00F9}"),
    ("uharl", "\u{21BF}"),
    ("uharr", "\u{21BE}"),
    ("uhblk", "\u{2580}"),
    ("ulcorn", "\u{231C}"),
    ("ulcorner", "\u{231C}"),
    ("ulcrop", "\u{230F}"),
    ("ultri", "\u{25F8}"),
    ("umacr", "\u{016B}"),
    ("uml", "\u{00A8}"),
    ("uogon", "\u{0173}"),
    ("uopf", "\u{1D566}"),
    ("uparrow", "\u{2191}"),
    ("updownarrow", "\u{2195}"),
    ("upharpoonleft", "\u{21BF}"),
    ("upharpoonright", "\u{21BE}"),
    ("uplus", "\u{228E}"),
    ("upsi", "\u{03C5}"),
    ("upsih", "\u{03D2}"),
    ("upsilon", "\u{03C5}"),
    ("upuparrows", "\u{21C8}"),
    ("urcorn", "\u{231D}"),
    ("urcorner", "\u{231D}"),
    ("urcrop", "\u{230E}"),
    ("uring", "\u{016F}"),
    ("urtri", "\u{25F9}"),
    ("uscr", "\u{1D4CA}"),
    ("utdot", "\u{22F0}"),
    ("utilde", "\u{0169}"),
    ("utri", "\u{25B5}"),
    ("utrif", "\u{25B4}"),
    ("uuarr", "\u{21C8}"),
    ("uuml", "\u{00FC}"),
    ("uwangle", "\u{29A7}"),
    ("vArr", "\u{21D5}"),
    ("vBar", "\u{2AE8}"),
    ("vBarv", "\u{2AE9}"),
    ("vDash", "\u{22A8}"),
    ("vangrt", "\u{299C}"),
    ("varepsilon", "\u{03F5}"),
    ("varkappa", "\u{03F0}"),
    ("varnothing", "\u{2205}"),
    ("varphi", "\u{03D5}"),
    ("varpi", "\u{03D6}"),
    ("varpropto", "\u{221D}"),
    ("varr", "\u{2195}"),
    ("varrho", "\u{03F1}"),
    ("varsigma", "\u{03C2}"),
    ("varsubsetneq", "\u{228A}\u{FE00}"),
    ("varsubsetneqq", "\u{2ACB}\u{FE00}"),
    ("varsupsetneq", "\u{228B}\u{FE00}"),
    ("varsupsetneqq", "\u{2ACC}\u{FE00}"),
    ("vartheta", "\u{03D1}"),
    ("vartriangleleft", "\u{22B2}"),
    ("vartriangleright", "\u{22B3}"),
    ("vcy", "\u{0432}"),
    ("vdash", "\u{22A2}"),
    ("vee", "\u{2228}"),
    ("veebar", "\u{22BB}"),
    ("veeeq", "\u{225A}"),
    ("vellip", "\u{22EE}"),
    ("verbar", "|"),
    ("vert", "|"),
    ("vfr", "\u{1D533}"),
    ("vltri", "\u{22B2}"),
    ("vnsub", "\u{2282}\u{20D2}"),
    ("vnsup", "\u{2283}\u{20D2}"),
    ("vopf", "\u{1D567}"),
    ("vprop", "\u{221D}"),
    ("vrtri", "\u{22B3}"),
    ("vscr", "\u{1D4CB}"),
    ("vsubnE", "\u{2ACB}\u{FE00}"),
    ("vsubne", "\u{228A}\u{FE00}"),
    ("vsupnE", "\u{2ACC}\u{FE00}"),
    ("vsupne", "\u{228B}\u{FE00}"),
    ("vzigzag", "\u{299A}"),
    ("wcirc", "\u{0175}"),
    ("wedbar", "\u{2A5F}"),
    ("wedge", "\u{2227}"),
    ("wedgeq", "\u{2259}"),
    ("weierp", "\u{2118}"),
    ("wfr", "\u{1D534}"),
    ("wopf", "\u{1D568}"),
    ("wp", "\u{2118}"),
    ("wr", "\u{2240}"),
    ("wreath", "\u{2240}"),
    ("wscr", "\u{1D4CC}"),
    ("xcap", "\u{22C2}"),
    ("xcirc", "\u{25EF}"),
    ("xcup", "\u{22C3}"),
    ("xdtri", "\u{25BD}"),
    ("xfr", "\u{1D535}"),
    ("xhArr", "\u{27FA}"),
    ("xharr", "\u{27F7}"),
    ("xi", "\u{03BE}"),
    ("xlArr", "\u{27F8}"),
    ("xlarr", "\u{27F5}"),
    ("xmap", "\u{27FC}"),
    ("xnis", "\u{22FB}"),
    ("xodot", "\u{2A00}"),
    ("xopf", "\u{1D569}"),
    ("xoplus", "\u{2A01}"),
    ("xotime", "\u{2A02}"),
    ("xrArr", "\u{27F9}"),
    ("xrarr", "\u{27F6}"),
    ("xscr", "\u{1D4CD}"),
    ("xsqcup", "\u{2A06}"),
    ("xuplus", "\u{2A04}"),
    ("xutri", "\u{25B3}"),
    ("xvee", "\u{22C1}"),
    ("xwedge", "\u{22C0}"),
    ("yacute", "\u{00FD}"),
    ("yacy", "\u{044F}"),
    ("ycirc", "\u{0177}"),
    ("ycy", "\u{044B}"),
    ("yen", "\u{00A5}"),
    ("yfr", "\u{1D536}"),
    ("yicy", "\u{0457}"),
    ("yopf", "\u{1D56A}"),
    ("yscr", "\u{1D4CE}"),
    ("yucy", "\u{044E}"),
    ("yuml", "\u{00FF}"),
    ("zacute", "\u{017A}"),
    ("zcaron", "\u{017E}"),
    ("zcy", "\u{0437}"),
    ("zdot", "\u{017C}"),
    ("zeetrf", "\u{2128}"),
    ("zeta", "\u{03B6}"),
    ("zfr", "\u{1D537}"),
    ("zhcy", "\u{0436}"),
    ("zigrarr", "\u{21DD}"),
    ("zopf", "\u{1D56B}"),
    ("zscr", "\u{1D4CF}"),
    ("zwj", "\u{200D}"),
    ("zwnj", "\u{200C}"),
];

const MAX_CHAR_REF_BYTES: usize = 33;

fn decode_numeric_char_ref(val: u32) -> char {
    if val == 0 {
        return char::REPLACEMENT_CHARACTER;
    }
    char::from_u32(val).unwrap_or(char::REPLACEMENT_CHARACTER)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodedCharRef {
    Char(char),
    Str(&'static str),
}

impl DecodedCharRef {
    fn push_to(self, out: &mut String) {
        match self {
            Self::Char(ch) => out.push(ch),
            Self::Str(text) => out.push_str(text),
        }
    }
}

fn decode_markdown_char_ref(s: &str) -> Option<(DecodedCharRef, usize)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'&') {
        return None;
    }
    let limit = bytes.len().min(MAX_CHAR_REF_BYTES);
    let rel_semi = bytes[1..limit].iter().position(|&b| b == b';')?;
    let semi_idx = rel_semi + 1;
    let body = &s[1..semi_idx];
    let consumed = semi_idx + 1;

    if let Some(num) = body.strip_prefix('#') {
        if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            if !(1..=6).contains(&hex.len()) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let val = u32::from_str_radix(hex, 16).ok()?;
            return Some((DecodedCharRef::Char(decode_numeric_char_ref(val)), consumed));
        }
        if !(1..=7).contains(&num.len()) || !num.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val = num.parse::<u32>().ok()?;
        return Some((DecodedCharRef::Char(decode_numeric_char_ref(val)), consumed));
    }

    if body == "lrm" {
        return char::from_u32(0x200E).map(|ch| (DecodedCharRef::Char(ch), consumed));
    }
    if body == "rlm" {
        return char::from_u32(0x200F).map(|ch| (DecodedCharRef::Char(ch), consumed));
    }

    let idx = NAMED_HTML_ENTITIES
        .binary_search_by_key(&body, |&(name, _)| name)
        .ok()?;
    Some((DecodedCharRef::Str(NAMED_HTML_ENTITIES[idx].1), consumed))
}

struct UnderscoreRun {
    out_start: usize,
    orig_len: usize,
    remaining: usize,
    can_open: bool,
    can_close: bool,
}

fn strip_matched_underscore_delimiters(out: &mut String, runs: &mut [UnderscoreRun]) {
    let mut remove_ranges: Vec<(usize, usize)> = Vec::new();
    for closer_idx in 0..runs.len() {
        while runs[closer_idx].can_close && runs[closer_idx].remaining > 0 {
            let mut matched_opener = None;
            for opener_idx in (0..closer_idx).rev() {
                let opener = &runs[opener_idx];
                if !opener.can_open || opener.remaining == 0 {
                    continue;
                }
                let closer = &runs[closer_idx];
                // CommonMark §6.2 Rule 9/10: when either delimiter can both open and close,
                // forbid matching if `(opener + closer) % 3 == 0` unless both are multiples of 3
                // (since `(a + b) % 3 == 0`, `a % 3 == 0` iff `b % 3 == 0`).
                if (opener.can_close || closer.can_open)
                    && (opener.orig_len + closer.orig_len).is_multiple_of(3)
                    && !opener.orig_len.is_multiple_of(3)
                {
                    continue;
                }
                matched_opener = Some(opener_idx);
                break;
            }
            let Some(opener_idx) = matched_opener else {
                break;
            };
            let use_delims = if runs[opener_idx].remaining >= 2 && runs[closer_idx].remaining >= 2 {
                2
            } else {
                1
            };
            let opener_end = runs[opener_idx].out_start + runs[opener_idx].remaining;
            remove_ranges.push((opener_end - use_delims, opener_end));
            runs[opener_idx].remaining -= use_delims;

            let closer_used = runs[closer_idx].orig_len - runs[closer_idx].remaining;
            let closer_pos = runs[closer_idx].out_start + closer_used;
            remove_ranges.push((closer_pos, closer_pos + use_delims));
            runs[closer_idx].remaining -= use_delims;

            for inner in &mut runs[opener_idx + 1..closer_idx] {
                inner.remaining = 0;
            }
        }
    }
    if remove_ranges.is_empty() {
        return;
    }
    remove_ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut filtered = String::with_capacity(out.len());
    let mut cursor = 0usize;
    for (start, end) in remove_ranges {
        if let Some(seg) = out.get(cursor..start) {
            filtered.push_str(seg);
        }
        cursor = cursor.max(end);
    }
    filtered.push_str(&out[cursor..]);
    *out = filtered;
}

fn markdown_inline_visible_text(raw: &str, ref_defs: &BTreeMap<String, String>) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut underscore_runs: Vec<UnderscoreRun> = Vec::new();
    let mut skip_until = 0usize;

    for (idx, ch) in raw.char_indices() {
        if idx < skip_until {
            continue;
        }
        let b = bytes[idx];
        if b == b'\\' && bytes.get(idx + 1).is_some_and(u8::is_ascii_punctuation) {
            out.push(bytes[idx + 1] as char);
            skip_until = idx + 2;
            continue;
        }
        if b == b'`' {
            let tail = bytes[idx + 1..].iter().take_while(|&&c| c == b'`').count();
            let run_len = tail + 1;
            if let Some(after) = find_matching_backtick_run(bytes, idx + run_len, run_len) {
                let mut inner = &raw[idx + run_len..after - run_len];
                if inner.len() >= 2
                    && inner.starts_with(' ')
                    && inner.ends_with(' ')
                    && inner.bytes().any(|c| c != b' ')
                {
                    inner = &inner[1..inner.len() - 1];
                }
                out.push_str(inner);
                skip_until = after;
            } else {
                out.push_str(&raw[idx..idx + run_len]);
                skip_until = idx + run_len;
            }
            continue;
        }
        if b == b'&'
            && let Some((decoded, consumed)) = decode_markdown_char_ref(&raw[idx..])
        {
            decoded.push_to(&mut out);
            skip_until = idx + consumed;
            continue;
        }
        if b == b'<' {
            if let Some(rel_close) = raw[idx + 1..].find('>') {
                let candidate = &raw[idx + 1..idx + 1 + rel_close];
                if is_http_or_https_url(candidate)
                    && !candidate
                        .bytes()
                        .any(|c| c.is_ascii_whitespace() || c == b'<')
                {
                    out.push_str(candidate);
                    skip_until = idx + rel_close + 2;
                    continue;
                }
            }
            if let Some(after_tag) = parse_inline_html_tag_end(raw, idx) {
                skip_until = after_tag;
                continue;
            }
            out.push('<');
            continue;
        }
        if (b == b'!' && bytes.get(idx + 1) == Some(&b'[')) || b == b'[' {
            let open_bracket = if b == b'!' { idx + 1 } else { idx };
            if let Some(close_bracket) = find_matching_bracket(raw, open_bracket) {
                let span = &raw[open_bracket + 1..close_bracket];
                if bytes.get(close_bracket + 1) == Some(&b'(')
                    && let Some((_, next_idx)) = parse_inline_link_tail(raw, close_bracket + 1)
                {
                    out.push_str(&markdown_inline_visible_text(span, ref_defs));
                    skip_until = next_idx;
                    continue;
                }
                if bytes.get(close_bracket + 1) == Some(&b'[')
                    && let Some((raw_ref, next_idx)) = parse_ref_label_tail(raw, close_bracket + 1)
                {
                    let lookup = if raw_ref.trim().is_empty() {
                        normalize_markdown_ref_label(span)
                    } else {
                        normalize_markdown_ref_label(raw_ref)
                    };
                    if ref_defs.contains_key(&lookup) {
                        out.push_str(&markdown_inline_visible_text(span, ref_defs));
                        skip_until = next_idx;
                        continue;
                    }
                }
                let shortcut_key = normalize_markdown_ref_label(span);
                if ref_defs.contains_key(&shortcut_key) {
                    out.push_str(&markdown_inline_visible_text(span, ref_defs));
                    skip_until = close_bracket + 1;
                    continue;
                }
            }
            out.push(ch);
            continue;
        }
        if b == b'_' {
            let run_len = bytes[idx..].iter().take_while(|&&c| c == b'_').count();
            let prev_ch = raw[..idx].chars().next_back();
            let next_ch = raw[idx + run_len..].chars().next();
            let prev_ws = prev_ch.is_none_or(char::is_whitespace);
            let next_ws = next_ch.is_none_or(char::is_whitespace);
            let prev_punct = prev_ch.is_some_and(|c| c.is_ascii_punctuation());
            let next_punct = next_ch.is_some_and(|c| c.is_ascii_punctuation());
            let left_flanking = !next_ws && (!next_punct || prev_ws || prev_punct);
            let right_flanking = !prev_ws && (!prev_punct || next_ws || next_punct);
            let can_open = left_flanking && (!right_flanking || prev_punct);
            let can_close = right_flanking && (!left_flanking || next_punct);
            let out_start = out.len();
            out.push_str(&raw[idx..idx + run_len]);
            if can_open || can_close {
                underscore_runs.push(UnderscoreRun {
                    out_start,
                    orig_len: run_len,
                    remaining: run_len,
                    can_open,
                    can_close,
                });
            }
            skip_until = idx + run_len;
            continue;
        }
        if b == b'*' || b == b'~' {
            continue;
        }
        out.push(ch);
    }
    if !underscore_runs.is_empty() {
        strip_matched_underscore_delimiters(&mut out, &mut underscore_runs);
    }
    out
}

/// Extract GitHub-style heading anchors from a Markdown document (ATX and setext headings,
/// rendering visible inline text while excluding YAML front-matter and fenced/indented code
/// blocks).
pub(crate) fn extract_markdown_heading_slugs(markdown: &str) -> BTreeSet<String> {
    let scanned = scan_markdown_blocks(markdown);
    let mut slugs = BTreeSet::new();

    for raw_heading in &scanned.headings {
        let visible = markdown_inline_visible_text(raw_heading, &scanned.ref_defs);
        let mut base = String::new();
        for ch in visible.trim().chars() {
            if ch.is_alphanumeric() {
                for lower in ch.to_lowercase() {
                    base.push(lower);
                }
            } else if ch == '-' || ch == '_' {
                base.push(ch);
            } else if ch == ' ' {
                base.push('-');
            }
        }
        if base.is_empty() {
            continue;
        }
        let slug = if slugs.contains(&base) {
            (1..=slugs.len())
                .map(|suffix| format!("{base}-{suffix}"))
                .find(|candidate| !slugs.contains(candidate))
                .unwrap_or(base)
        } else {
            base
        };
        slugs.insert(slug);
    }
    slugs
}

fn parse_markdown_destination_with_rest(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim_start_matches([' ', '\t']);
    if let Some(after_open) = trimmed.strip_prefix('<') {
        let bytes = after_open.as_bytes();
        let mut scan = 0usize;
        while let Some(&b) = bytes.get(scan) {
            if b == b'\\'
                && bytes
                    .get(scan.saturating_add(1))
                    .is_some_and(u8::is_ascii_punctuation)
            {
                scan = scan.saturating_add(2);
                continue;
            }
            if b == b'<' {
                return None;
            }
            if b == b'>' {
                let dest = after_open[..scan].trim();
                let rest = &after_open[scan.saturating_add(1)..];
                return (!dest.is_empty()).then_some((dest, rest));
            }
            scan = scan.saturating_add(1);
        }
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut scan = 0usize;
    let mut paren_depth = 0usize;
    while let Some(&b) = bytes.get(scan) {
        if b == b'\\'
            && bytes
                .get(scan.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            scan = scan.saturating_add(2);
            continue;
        }
        if b == b' ' || b == b'\t' {
            break;
        }
        if b.is_ascii_control() {
            return None;
        }
        if b == b'(' {
            paren_depth = paren_depth.saturating_add(1);
        } else if b == b')' {
            if paren_depth == 0 {
                return None;
            }
            paren_depth = paren_depth.saturating_sub(1);
        }
        scan = scan.saturating_add(1);
    }
    if scan == 0 || paren_depth != 0 {
        return None;
    }
    Some((&trimmed[..scan], &trimmed[scan..]))
}

fn normalize_markdown_ref_label(raw: &str) -> String {
    raw.split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn parse_ref_title_lines(
    raw_lines: &[&str],
    first_line_idx: usize,
    first_slice: &str,
    bq_depth: usize,
    base_indent: usize,
) -> Option<usize> {
    let open = *first_slice.as_bytes().first()?;
    let close = match open {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    let mut cur_idx = first_line_idx;
    let mut slice = &first_slice[1..];
    loop {
        let bytes = slice.as_bytes();
        let mut scan = 0usize;
        while let Some(&b) = bytes.get(scan) {
            if b == b'\\'
                && bytes
                    .get(scan.saturating_add(1))
                    .is_some_and(u8::is_ascii_punctuation)
            {
                scan = scan.saturating_add(2);
                continue;
            }
            if open == b'(' && b == b'(' {
                return None;
            }
            if b == close {
                let trailing = &slice[scan.saturating_add(1)..];
                return trailing
                    .trim_matches([' ', '\t'])
                    .is_empty()
                    .then_some(cur_idx);
            }
            scan = scan.saturating_add(1);
        }
        cur_idx = cur_idx.saturating_add(1);
        let next_line = *raw_lines.get(cur_idx)?;
        let (next_bq, next_indent, next_rest) = strip_blockquote_prefixes(next_line);
        if next_bq != bq_depth || next_indent < base_indent || next_rest.is_empty() {
            return None;
        }
        slice = next_rest;
    }
}

/// Parse a GFM §4.7 link reference definition starting at `start_idx`, supporting destinations on
/// the following line and optional single-line or multiline titles.
fn try_parse_reference_definition(
    raw_lines: &[&str],
    start_idx: usize,
    first_content: &str,
    bq_depth: usize,
    base_indent: usize,
) -> Option<(String, String, usize)> {
    let rest = first_content.trim_start().strip_prefix('[')?;
    let (raw_label, after_colon) = rest.split_once("]:")?;
    if raw_label.contains('[') || raw_label.contains(']') {
        return None;
    }
    let label = normalize_markdown_ref_label(raw_label);
    if label.is_empty() {
        return None;
    }
    let after_colon_trimmed = after_colon.trim_start_matches([' ', '\t']);
    let (dest_line_idx, dest_slice) = if after_colon_trimmed.is_empty() {
        let next_idx = start_idx.saturating_add(1);
        let next_line = *raw_lines.get(next_idx)?;
        let (next_bq, next_indent, next_rest) = strip_blockquote_prefixes(next_line);
        if next_bq != bq_depth || next_indent < base_indent || next_rest.is_empty() {
            return None;
        }
        (next_idx, next_rest)
    } else {
        (start_idx, after_colon_trimmed)
    };
    let (dest, after_dest) = parse_markdown_destination_with_rest(dest_slice)?;
    let rem = after_dest.trim_start_matches([' ', '\t']);
    let end_idx = if !rem.is_empty() {
        if rem.len() == after_dest.len() {
            return None;
        }
        parse_ref_title_lines(raw_lines, dest_line_idx, rem, bq_depth, base_indent)?
    } else if let Some(&next_line) = raw_lines.get(dest_line_idx.saturating_add(1)) {
        let (next_bq, next_indent, next_rest) = strip_blockquote_prefixes(next_line);
        if next_bq == bq_depth
            && next_indent >= base_indent
            && !next_rest.is_empty()
            && let Some(title_end) = parse_ref_title_lines(
                raw_lines,
                dest_line_idx.saturating_add(1),
                next_rest,
                bq_depth,
                base_indent,
            )
        {
            title_end
        } else {
            dest_line_idx
        }
    } else {
        dest_line_idx
    };
    let consumed = end_idx.saturating_sub(start_idx).saturating_add(1);
    Some((label, unescape_markdown_destination(dest), consumed))
}

fn skip_optional_markdown_ws(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let mut saw_newline = false;
    while let Some(&b) = bytes.get(pos) {
        match b {
            b' ' | b'\t' => pos = pos.saturating_add(1),
            b'\n' => {
                if saw_newline {
                    return None;
                }
                saw_newline = true;
                pos = pos.saturating_add(1);
            }
            _ => break,
        }
    }
    Some(pos)
}

fn parse_inline_link_title(bytes: &[u8], pos: usize) -> Option<usize> {
    let open = *bytes.get(pos)?;
    let close = match open {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    let mut scan = pos.saturating_add(1);
    while let Some(&b) = bytes.get(scan) {
        if b == b'\\'
            && bytes
                .get(scan.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            scan = scan.saturating_add(2);
            continue;
        }
        if b == b'\n' && bytes.get(scan.saturating_add(1)) == Some(&b'\n') {
            return None;
        }
        if open == b'(' && b == b'(' {
            return None;
        }
        if b == close {
            return Some(scan.saturating_add(1));
        }
        scan = scan.saturating_add(1);
    }
    None
}

fn unescape_markdown_destination(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut skip_until = 0usize;
    for (idx, ch) in raw.char_indices() {
        if idx < skip_until {
            continue;
        }
        if bytes[idx] == b'\\' && bytes.get(idx + 1).is_some_and(u8::is_ascii_punctuation) {
            out.push(bytes[idx + 1] as char);
            skip_until = idx + 2;
        } else if bytes[idx] == b'&'
            && let Some((decoded, consumed)) = decode_markdown_char_ref(&raw[idx..])
        {
            decoded.push_to(&mut out);
            skip_until = idx + consumed;
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_inline_link_tail(doc: &str, open_paren_idx: usize) -> Option<(Option<String>, usize)> {
    let bytes = doc.as_bytes();
    let mut pos = skip_optional_markdown_ws(bytes, open_paren_idx.saturating_add(1))?;
    if bytes.get(pos) == Some(&b')') {
        return Some((None, pos.saturating_add(1)));
    }
    let dest = if bytes.get(pos) == Some(&b'<') {
        let start = pos.saturating_add(1);
        let mut scan = start;
        let mut end = None;
        while let Some(&b) = bytes.get(scan) {
            if b == b'\\'
                && bytes
                    .get(scan.saturating_add(1))
                    .is_some_and(u8::is_ascii_punctuation)
            {
                scan = scan.saturating_add(2);
                continue;
            }
            if b == b'<' || b == b'\n' || b == b'\r' {
                return None;
            }
            if b == b'>' {
                end = Some(scan);
                break;
            }
            scan = scan.saturating_add(1);
        }
        let close = end?;
        pos = close.saturating_add(1);
        doc[start..close].trim()
    } else {
        let start = pos;
        let mut depth = 0usize;
        while let Some(&b) = bytes.get(pos) {
            if b == b'\\'
                && bytes
                    .get(pos.saturating_add(1))
                    .is_some_and(u8::is_ascii_punctuation)
            {
                pos = pos.saturating_add(2);
                continue;
            }
            if b == b' ' || b.is_ascii_control() {
                break;
            }
            if b == b'(' {
                depth = depth.saturating_add(1);
                pos = pos.saturating_add(1);
            } else if b == b')' {
                if depth == 0 {
                    break;
                }
                depth = depth.saturating_sub(1);
                pos = pos.saturating_add(1);
            } else {
                pos = pos.saturating_add(1);
            }
        }
        if depth != 0 {
            return None;
        }
        &doc[start..pos]
    };
    let dest = (!dest.is_empty()).then(|| unescape_markdown_destination(dest));
    let after_dest = pos;
    pos = skip_optional_markdown_ws(bytes, pos)?;
    if bytes.get(pos) == Some(&b')') {
        return Some((dest, pos.saturating_add(1)));
    }
    if pos == after_dest {
        return None;
    }
    pos = parse_inline_link_title(bytes, pos)?;
    pos = skip_optional_markdown_ws(bytes, pos)?;
    if bytes.get(pos) != Some(&b')') {
        return None;
    }
    Some((dest, pos.saturating_add(1)))
}

fn find_matching_backtick_run(bytes: &[u8], start: usize, run_len: usize) -> Option<usize> {
    let mut scan = start;
    while scan < bytes.len() {
        if bytes[scan] == b'\n' && bytes.get(scan.saturating_add(1)) == Some(&b'\n') {
            return None;
        }
        if bytes[scan] == b'`' {
            let tail = bytes[scan.saturating_add(1)..]
                .iter()
                .take_while(|&&b| b == b'`')
                .count();
            let count = tail.saturating_add(1);
            if count == run_len {
                return Some(scan.saturating_add(count));
            }
            scan = scan.saturating_add(count);
            continue;
        }
        scan = scan.saturating_add(1);
    }
    None
}

fn parse_ref_label_tail(doc: &str, open_bracket_idx: usize) -> Option<(&str, usize)> {
    let bytes = doc.as_bytes();
    let start = open_bracket_idx.saturating_add(1);
    let mut scan = start;
    while let Some(&b) = bytes.get(scan) {
        if b == b'\\'
            && bytes
                .get(scan.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            scan = scan.saturating_add(2);
            continue;
        }
        if b == b'['
            || b == b'`'
            || (b == b'\n' && bytes.get(scan.saturating_add(1)) == Some(&b'\n'))
        {
            return None;
        }
        if b == b']' {
            return Some((&doc[start..scan], scan.saturating_add(1)));
        }
        scan = scan.saturating_add(1);
    }
    None
}

/// Extract all Markdown inline links (`[...](target)` and `![...](target)`), reference links
/// (`[text][label]`, `[label][]`, `[label]`), and HTTP(S) autolinks (`<https://...>`) outside
/// YAML front-matter, CommonMark fenced and indented code blocks, and equal-length backtick inline
/// code spans.
pub(crate) fn extract_markdown_links(markdown: &str) -> Vec<String> {
    let scanned = scan_markdown_blocks(markdown);
    let doc = scanned.prose_doc;
    let ref_defs = scanned.ref_defs;
    let bytes = doc.as_bytes();
    let mut links = Vec::new();
    let mut bracket_starts: Vec<usize> = Vec::new();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'\\'
            && bytes
                .get(idx.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            idx = idx.saturating_add(2);
            continue;
        }
        if b == b'\n' && bytes.get(idx.saturating_add(1)) == Some(&b'\n') {
            bracket_starts.clear();
            idx = idx.saturating_add(1);
            continue;
        }
        if b == b'`' {
            let tail = bytes[idx.saturating_add(1)..]
                .iter()
                .take_while(|&&c| c == b'`')
                .count();
            let run_len = tail.saturating_add(1);
            if let Some(after_close) =
                find_matching_backtick_run(bytes, idx.saturating_add(run_len), run_len)
            {
                idx = after_close;
            } else {
                idx = idx.saturating_add(run_len);
            }
            continue;
        }
        if b == b'<'
            && let Some(rel_close) = doc[idx.saturating_add(1)..].find('>')
        {
            let candidate =
                &doc[idx.saturating_add(1)..idx.saturating_add(1).saturating_add(rel_close)];
            if is_http_or_https_url(candidate)
                && !candidate
                    .bytes()
                    .any(|c| c.is_ascii_whitespace() || c == b'<')
            {
                links.push(candidate.to_owned());
                idx = idx.saturating_add(rel_close).saturating_add(2);
                continue;
            }
        }
        if b == b'[' {
            bracket_starts.push(idx.saturating_add(1));
            idx = idx.saturating_add(1);
            continue;
        }
        if b == b']'
            && let Some(span) = bracket_starts.pop().map(|start| &doc[start..idx])
        {
            if bytes.get(idx.saturating_add(1)) == Some(&b'(') {
                if let Some((maybe_target, next_idx)) =
                    parse_inline_link_tail(&doc, idx.saturating_add(1))
                {
                    if let Some(target) = maybe_target {
                        links.push(target);
                    }
                    idx = next_idx;
                    continue;
                }
            } else if bytes.get(idx.saturating_add(1)) == Some(&b'[')
                && let Some((raw_ref, next_idx)) = parse_ref_label_tail(&doc, idx.saturating_add(1))
            {
                let lookup = if raw_ref.trim().is_empty() {
                    normalize_markdown_ref_label(span)
                } else {
                    normalize_markdown_ref_label(raw_ref)
                };
                if let Some(dest) = ref_defs.get(&lookup) {
                    links.push(dest.clone());
                    idx = next_idx;
                    continue;
                }
            } else if !span.contains('`') {
                let key = normalize_markdown_ref_label(span);
                if let Some(dest) = ref_defs.get(&key) {
                    links.push(dest.clone());
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    links
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8_once(input: &str) -> Option<String> {
    let mut rest = input.as_bytes();
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let [hi_b, lo_b, remaining @ ..] = tail else {
                return None;
            };
            let hi = decode_hex_nibble(*hi_b)?;
            let lo = decode_hex_nibble(*lo_b)?;
            decoded.push(hi * 16 + lo);
            rest = remaining;
        } else {
            decoded.push(first);
            rest = tail;
        }
    }
    String::from_utf8(decoded).ok()
}

fn split_local_uri_components(target: &str) -> (&str, Option<&str>) {
    let (before_frag, frag) = match target.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (target, None),
    };
    let path = before_frag.split_once('?').map_or(before_frag, |(p, _)| p);
    (path, frag)
}

fn normalize_relative_repo_target(doc_rel_path: &str, link_path: &str) -> Option<PathBuf> {
    if link_path.is_empty()
        || link_path.starts_with('/')
        || link_path.contains('\\')
        || link_path.chars().any(char::is_control)
    {
        return None;
    }
    let parent = Path::new(doc_rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined = parent.join(link_path.trim_end_matches('/'));
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if normalized.as_os_str().is_empty() {
        return None;
    }
    Some(normalized)
}

const REPO_STATE_ERR_PREFIX: &str = "repository-state-invalid: governance/repository-state.toml: ";

/// Strictly parse `governance/repository-state.toml` feature flags (`has_discussions`,
/// `private_vulnerability_reporting`). Rejects missing, duplicate, or unknown keys, non-boolean
/// values, and section headers fail-closed.
pub(crate) fn parse_repo_state_snapshot(toml_text: &str) -> Result<RepoStateSnapshot, String> {
    let mut has_discussions: Option<bool> = None;
    let mut private_vulnerability_reporting: Option<bool> = None;
    for raw_line in toml_text.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            return Err(format!("{REPO_STATE_ERR_PREFIX}unexpected section header"));
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!("{REPO_STATE_ERR_PREFIX}malformed key-value line"));
        };
        let key = k.trim();
        let val = match v.trim() {
            "true" => true,
            "false" => false,
            _ => return Err(format!("{REPO_STATE_ERR_PREFIX}non-boolean value")),
        };
        match key {
            "has_discussions" => {
                if has_discussions.replace(val).is_some() {
                    return Err(format!("{REPO_STATE_ERR_PREFIX}duplicate key"));
                }
            }
            "private_vulnerability_reporting" => {
                if private_vulnerability_reporting.replace(val).is_some() {
                    return Err(format!("{REPO_STATE_ERR_PREFIX}duplicate key"));
                }
            }
            _ => return Err(format!("{REPO_STATE_ERR_PREFIX}unknown key")),
        }
    }
    let Some(has_discussions) = has_discussions else {
        return Err(format!("{REPO_STATE_ERR_PREFIX}missing required key"));
    };
    let Some(private_vulnerability_reporting) = private_vulnerability_reporting else {
        return Err(format!("{REPO_STATE_ERR_PREFIX}missing required key"));
    };
    Ok(RepoStateSnapshot {
        has_discussions,
        private_vulnerability_reporting,
    })
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &input[prefix.len()..])
}

fn is_http_or_https_url(raw: &str) -> bool {
    strip_ascii_prefix_ignore_case(raw, "https://").is_some()
        || strip_ascii_prefix_ignore_case(raw, "http://").is_some()
}

fn extract_github_repo_subpath<'a>(url: &'a str, repo_slug: &str) -> Option<&'a str> {
    let after_scheme = strip_ascii_prefix_ignore_case(url, "https://")
        .or_else(|| strip_ascii_prefix_ignore_case(url, "http://"))?;
    let after_host = strip_ascii_prefix_ignore_case(after_scheme, "github.com/")
        .or_else(|| strip_ascii_prefix_ignore_case(after_scheme, "www.github.com/"))?;
    let after_slug = strip_ascii_prefix_ignore_case(after_host, repo_slug)?;
    after_slug.strip_prefix('/')
}

fn github_repo_route_path(subpath: &str) -> String {
    let path_only = subpath
        .split_once(['?', '#'])
        .map_or(subpath, |(path, _)| path);
    path_only.trim_matches('/').to_ascii_lowercase()
}

fn validate_single_doc_links(
    repo_root: &Path,
    doc_rel_path: &str,
    content: &str,
    repo_slug: &str,
    repo_state: RepoStateSnapshot,
) -> Result<(), String> {
    let mut self_slugs: Option<BTreeSet<String>> = None;

    for target in extract_markdown_links(content) {
        if strip_ascii_prefix_ignore_case(&target, "mailto:").is_some() {
            continue;
        }
        if is_http_or_https_url(&target) {
            if let Some(subpath) = extract_github_repo_subpath(&target, repo_slug) {
                let route = github_repo_route_path(subpath);
                if route == "discussions" || route.starts_with("discussions/") {
                    if !repo_state.has_discussions {
                        return Err("doc-link-broken".to_owned());
                    }
                } else if (route == "security/advisories"
                    || route.starts_with("security/advisories/"))
                    && !repo_state.private_vulnerability_reporting
                {
                    return Err("doc-link-broken".to_owned());
                }
            }
            continue;
        }
        if let Some(raw_fragment) = target.strip_prefix('#') {
            if raw_fragment.is_empty() {
                return Err("doc-link-broken".to_owned());
            }
            let fragment = percent_decode_utf8_once(raw_fragment)
                .ok_or_else(|| "doc-link-broken".to_owned())?;
            let slugs = self_slugs.get_or_insert_with(|| extract_markdown_heading_slugs(content));
            if !slugs.contains(&fragment) {
                return Err("doc-link-broken".to_owned());
            }
            continue;
        }

        let (raw_path, raw_fragment) = split_local_uri_components(&target);
        let decoded_path =
            percent_decode_utf8_once(raw_path).ok_or_else(|| "doc-link-broken".to_owned())?;
        let decoded_fragment = match raw_fragment {
            Some(raw_frag) => {
                if raw_frag.is_empty() {
                    return Err("doc-link-broken".to_owned());
                }
                Some(
                    percent_decode_utf8_once(raw_frag)
                        .ok_or_else(|| "doc-link-broken".to_owned())?,
                )
            }
            None => None,
        };
        let Some(rel_target) = normalize_relative_repo_target(doc_rel_path, &decoded_path) else {
            return Err("doc-link-broken".to_owned());
        };
        let full_target = resolve_confined_existing_path(
            repo_root,
            &rel_target,
            decoded_fragment.is_some(),
            false,
        )
        .map_err(|_| "doc-link-broken".to_owned())?;
        if let Some(frag) = decoded_fragment {
            let target_content =
                fs::read_to_string(&full_target).map_err(|_| "doc-link-broken".to_owned())?;
            let slugs = extract_markdown_heading_slugs(&target_content);
            if !slugs.contains(&frag) {
                return Err("doc-link-broken".to_owned());
            }
        }
    }
    Ok(())
}

/// Validate all relative links, fragments, and repository-feature links across community docs.
pub(crate) fn validate_community_doc_links(
    repo_root: &Path,
    repo_slug: &str,
    readme_override: Option<&str>,
    repo_state: RepoStateSnapshot,
) -> Result<(), String> {
    for rel in REQUIRED_COMMUNITY_DOCS {
        let owned: String;
        let content = if rel == "README.md"
            && let Some(override_text) = readme_override
        {
            override_text
        } else {
            owned = read_text(repo_root, rel).map_err(|_| "doc-link-broken".to_owned())?;
            &owned
        };
        validate_single_doc_links(repo_root, rel, content, repo_slug, repo_state)?;
    }
    for rel in OPTIONAL_COMMUNITY_DOCS {
        if let Some(bytes) = read_confined_optional_bytes(repo_root, Path::new(rel))
            .map_err(|_| "doc-link-broken".to_owned())?
        {
            let content = String::from_utf8(bytes).map_err(|_| "doc-link-broken".to_owned())?;
            validate_single_doc_links(repo_root, rel, &content, repo_slug, repo_state)?;
        }
    }
    Ok(())
}

fn load_repo_state_snapshot(repo_root: &Path) -> Result<RepoStateSnapshot, String> {
    let text = read_text(repo_root, "governance/repository-state.toml")
        .map_err(|_| format!("{REPO_STATE_ERR_PREFIX}unreadable"))?;
    parse_repo_state_snapshot(&text)
}

fn read_maturity_base_file(repo_root: &Path, raw_path: &str) -> Result<String, String> {
    let resolved = resolve_confined_existing_path(repo_root, Path::new(raw_path), true, false)
        .map_err(|_| {
            "maturity-base-unreadable: path must be a regular file inside repository".to_owned()
        })?;
    fs::read_to_string(&resolved)
        .map_err(|_| "maturity-base-unreadable: failed to read file".to_owned())
}

static README_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_readme_atomically(repo_root: &Path, content: &str) -> Result<(), String> {
    write_readme_atomically_with_seq(repo_root, content, &README_WRITE_SEQ)
}

fn write_readme_atomically_with_seq(
    repo_root: &Path,
    content: &str,
    seq_counter: &AtomicU64,
) -> Result<(), String> {
    let target = resolve_confined_existing_path(repo_root, Path::new("README.md"), true, false)
        .map_err(|e| format!("write-readme-failed: {e}"))?;
    #[cfg(unix)]
    let orig_perms = fs::metadata(&target)
        .map_err(|e| format!("write-readme-failed: {e}"))?
        .permissions();
    let parent = target
        .parent()
        .ok_or_else(|| "write-readme-failed: missing-parent".to_owned())?;
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".README.md.xtask-tmp-{pid}-{seq}"));
        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            open_opts.mode(orig_perms.mode());
        }
        match open_opts.open(&tmp_path) {
            Ok(mut file) => {
                let mut guard = TempFileGuard::new(tmp_path.clone());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let actual_mode = file
                        .metadata()
                        .map_err(|e| format!("write-readme-failed: {e}"))?
                        .permissions()
                        .mode();
                    if actual_mode != orig_perms.mode() {
                        file.set_permissions(orig_perms.clone())
                            .map_err(|e| format!("write-readme-failed: {e}"))?;
                    }
                }
                file.write_all(content.as_bytes())
                    .map_err(|e| format!("write-readme-failed: {e}"))?;
                file.sync_all()
                    .map_err(|e| format!("write-readme-failed: {e}"))?;
                drop(file);
                fs::rename(&tmp_path, &target).map_err(|e| format!("write-readme-failed: {e}"))?;
                #[cfg(unix)]
                {
                    fs::File::open(parent)
                        .and_then(|dir| dir.sync_all())
                        .map_err(|e| format!("write-readme-failed: {e}"))?;
                }
                guard.disarm();
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("write-readme-failed: {err}")),
        }
    }
    Err("write-readme-failed: temp-path-exhausted".to_owned())
}

fn build_rendered_blocks(
    repo_root: &Path,
    root_cargo_toml: &str,
    registry: &CrateRegistry,
    changelog: &str,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    require_release_evidence: bool,
) -> Result<(String, RenderedBlocks), String> {
    build_rendered_blocks_with_tag_verifier(
        repo_root,
        root_cargo_toml,
        registry,
        changelog,
        toolchain_channel,
        vet_exemption_count,
        require_release_evidence,
        verify_git_annotated_tag_exists,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal builder accepts injected tag verifier and release-evidence mode for unit testing."
)]
fn build_rendered_blocks_with_tag_verifier<F>(
    repo_root: &Path,
    root_cargo_toml: &str,
    registry: &CrateRegistry,
    changelog: &str,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    require_release_evidence: bool,
    tag_verifier: F,
) -> Result<(String, RenderedBlocks), String>
where
    F: Fn(&Path, &str) -> Result<bool, String>,
{
    let repo_slug = extract_repo_slug(root_cargo_toml)?;
    let ci_yml_bytes =
        read_confined_optional_bytes(repo_root, Path::new(".github/workflows/ci.yml"))?;
    let has_ci_workflow = ci_yml_bytes.is_some();
    let ci_yml = match ci_yml_bytes {
        Some(bytes) => String::from_utf8(bytes).map_err(|e| format!("io-error: {e}"))?,
        None => String::new(),
    };

    let license_canonical = read_confined_optional_bytes(repo_root, Path::new("LICENSE"))?
        .is_some_and(|bytes| {
            bytes.len() == CANONICAL_APACHE_2_LICENSE_LEN
                && try_sha256_hex(&bytes)
                    .is_ok_and(|digest| digest == CANONICAL_APACHE_2_LICENSE_SHA256)
        });

    let badges = render_badges_block(&BadgeEvidence {
        repo_slug: repo_slug.clone(),
        has_ci_workflow,
        license_canonical,
        toolchain_channel: toolchain_channel.to_owned(),
    });

    let releases_list = parse_changelog_releases(changelog);
    let latest_release = latest_stable_train_release(&releases_list);
    if let Some(release) = latest_release {
        let has_provenance_workflow =
            read_confined_optional_bytes(repo_root, Path::new(".github/workflows/release.yml"))?
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .is_some_and(|yml| release_workflow_produces_provenance(&yml));
        if !has_provenance_workflow {
            return Err("release-evidence-missing".to_owned());
        }
        if require_release_evidence {
            let tag_name = format!("v{}", release.version);
            if !tag_verifier(repo_root, &tag_name)? {
                return Err("release-evidence-missing".to_owned());
            }
        }
    } else if require_release_evidence {
        return Err("release-evidence-missing".to_owned());
    }
    let release_status = render_release_status_block(&repo_slug, latest_release);
    let crate_table = render_crate_table_block(registry);
    let releases = render_releases_block(&repo_slug, latest_release);

    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let ruleset_json = read_text(repo_root, ".github/rulesets/branches.json")?;
    let deny_toml = read_text(repo_root, "deny.toml")?;

    let kani_harness_count = parse_kani_gate_config(&gates_toml).ok().and_then(|cfg| {
        (ruleset_has_required_context(&ruleset_json, "Bounded Kani Formal Verification")
            && ci_runs_kani_on_pr_and_main(&ci_yml))
        .then_some(cfg.harnesses.len())
    });

    let (decision_coverage_floor, cli_coverage_floor) =
        if ci_enforces_coverage(&ci_yml, &ruleset_json) {
            parse_coverage_rules(&gates_toml).map_or((None, None), |rules| {
                let mut xtask_floor = None;
                let mut core_floor = None;
                let mut cli_floor = None;
                for rule in rules {
                    if rule.section == "coverage.xtask_decisions" {
                        xtask_floor = Some(rule.min_line_percent);
                    } else if rule.section == "coverage.core_decisions" {
                        core_floor = Some(rule.min_line_percent);
                    } else if rule.section == "coverage.cli_surface" {
                        cli_floor = Some(rule.min_line_percent);
                    }
                }
                let decision = match (xtask_floor, core_floor) {
                    (Some(a), Some(b)) if a == b && a > 0 => Some(a),
                    _ => None,
                };
                let cli = cli_floor.filter(|&v| v > 0);
                (decision, cli)
            })
        } else {
            (None, None)
        };

    let zero_survivor_mutation = has_zero_survivor_mutation_policy(&gates_toml)
        && ci_enforces_main_and_daily_mutation_sweeps(&ci_yml, &ruleset_json);

    let postgres_majors =
        if ruleset_has_required_context(&ruleset_json, "PostgreSQL RLS Conformance") {
            extract_postgres_majors_from_ci(&ci_yml)
        } else {
            Vec::new()
        };

    let validated_vet_exemption_count = (deny_enforces_apache_2_only(&deny_toml)
        && ci_enforces_supply_chain(&ci_yml, &ruleset_json))
    .then_some(vet_exemption_count);

    let assurance = render_assurance_block(&AssuranceEvidence {
        kani_harness_count,
        decision_coverage_floor,
        cli_coverage_floor,
        zero_survivor_mutation,
        postgres_majors,
        vet_exemption_count: validated_vet_exemption_count,
    });

    Ok((
        repo_slug,
        RenderedBlocks {
            badges,
            release_status,
            crate_table,
            assurance,
            releases,
        },
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal entry point accepts pre-validated policy inputs to avoid duplicate parsing and subprocess work."
)]
fn execute_docs_status_with_inputs(
    repo_root: &Path,
    cargo_metadata_json: &str,
    hygiene_policy: &TextHygienePolicy,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    mode: DocsStatusMode,
    maturity_base: Option<&str>,
    maturity_base_rev: Option<&str>,
    require_release_evidence: bool,
) -> Result<(), String> {
    if maturity_base.is_some() && maturity_base_rev.is_some() {
        return Err("conflicting-maturity-base-flags".to_owned());
    }
    if matches!(mode, DocsStatusMode::Write) && require_release_evidence {
        return Err("require-release-evidence-requires-check".to_owned());
    }
    let root_cargo_toml = read_text(repo_root, "Cargo.toml")?;
    let crates_toml = read_text(repo_root, "governance/crates.toml")
        .map_err(|_| "crate-registry-invalid: governance/crates.toml: unreadable".to_owned())?;
    let labels_json = read_text(repo_root, ".github/labels.json")?;
    let changelog = read_text(repo_root, "CHANGELOG.md")?;
    let inventory_toml = read_text(repo_root, "governance/inventory.toml")?;
    let readme = read_text(repo_root, "README.md")?;

    let declared_labels = validate_labels_catalog(&labels_json, hygiene_policy)?;
    let declared_areas = extract_declared_area_suffixes(&declared_labels);
    let releases = parse_changelog_releases(&changelog);
    let released_versions: BTreeSet<String> = releases.iter().map(|r| r.version.clone()).collect();
    let product_token = extract_readme_product_token(&readme)?;

    let registry = parse_crate_registry(&crates_toml)?;
    validate_crate_registry_entries(
        &registry,
        &declared_areas,
        &released_versions,
        hygiene_policy,
        &product_token,
    )?;

    let member_order = parse_workspace_members_order(&root_cargo_toml)?;
    let metadata_members = parse_metadata_workspace_members(cargo_metadata_json)?;
    validate_registry_matches_workspace(&registry, &member_order, &metadata_members)?;

    if let Some(base_raw) = maturity_base {
        let base_toml = read_maturity_base_file(repo_root, base_raw)?;
        let base_registry = parse_crate_registry(&base_toml)?;
        validate_maturity_transitions(&base_registry, &registry, &changelog)?;
    } else if let Some(base_rev) = maturity_base_rev {
        let base_registry = match read_git_file_at_rev_optional(
            repo_root,
            base_rev,
            "governance/crates.toml",
            MAX_HYGIENE_FILE_BYTES,
        )
        .map_err(map_maturity_base_git_error)?
        {
            Some(base_toml) => parse_crate_registry(&base_toml)?,
            None => CrateRegistry { crates: Vec::new() },
        };
        validate_maturity_transitions(&base_registry, &registry, &changelog)?;
    }

    validate_adr_inventory(repo_root, &inventory_toml)?;

    let (repo_slug, rendered) = build_rendered_blocks(
        repo_root,
        &root_cargo_toml,
        &registry,
        &changelog,
        toolchain_channel,
        vet_exemption_count,
        require_release_evidence,
    )?;

    let rewritten = rewrite_generated_blocks(&readme, &rendered)?;
    let repo_state = load_repo_state_snapshot(repo_root)?;

    match mode {
        DocsStatusMode::Check => {
            if readme != rewritten {
                return Err("readme-generated-block-drift".to_owned());
            }
            validate_readme_name_isolation(&readme, hygiene_policy)?;
            validate_community_doc_links(repo_root, &repo_slug, None, repo_state)?;
            Ok(())
        }
        DocsStatusMode::Write => {
            validate_readme_name_isolation(&rewritten, hygiene_policy)?;
            validate_community_doc_links(repo_root, &repo_slug, Some(&rewritten), repo_state)?;
            write_readme_atomically(repo_root, &rewritten)
        }
    }
}

/// Validate crate registry, ADR inventory, README generated blocks, links, and name isolation
/// inside `policy-check`.
pub(crate) fn validate_docs_status(
    repo_root: &Path,
    cargo_metadata_json: &str,
    hygiene_policy: &TextHygienePolicy,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    maturity_base: Option<&str>,
    maturity_base_rev: Option<&str>,
) -> Result<(), String> {
    execute_docs_status_with_inputs(
        repo_root,
        cargo_metadata_json,
        hygiene_policy,
        toolchain_channel,
        vet_exemption_count,
        DocsStatusMode::Check,
        maturity_base,
        maturity_base_rev,
        false,
    )
}

/// CLI entrypoint for `cargo xtask docs-status --check|--write`.
pub(crate) fn run_docs_status(
    repo_root: &Path,
    mode: DocsStatusMode,
    maturity_base: Option<&str>,
    maturity_base_rev: Option<&str>,
    require_release_evidence: bool,
) -> Result<(), String> {
    let toolchain_channel = validate_rust_toolchain_configs(repo_root)?;
    let cargo_metadata_json =
        crate::quality::read_workspace_cargo_metadata(repo_root, &toolchain_channel)?;
    let hygiene_policy = load_pinned_text_hygiene_rules(repo_root)?;
    let today_utc = current_utc_date()?;
    let exceptions_toml = read_text(repo_root, "governance/exceptions.toml")?;
    let identities_toml = read_text(repo_root, "governance/identities.toml")?;
    let vet_config_toml = read_text(repo_root, "supply-chain/config.toml")?;
    let validated_exceptions =
        validate_governance_exceptions(repo_root, &exceptions_toml, &identities_toml, today_utc)?;
    let vet_exemption_count =
        validate_supply_chain_vet_exemptions(&vet_config_toml, &validated_exceptions)?;
    execute_docs_status_with_inputs(
        repo_root,
        &cargo_metadata_json,
        &hygiene_policy,
        &toolchain_channel,
        vet_exemption_count,
        mode,
        maturity_base,
        maturity_base_rev,
        require_release_evidence,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_markdown_destination(raw: &str) -> Option<&str> {
        parse_markdown_destination_with_rest(raw.trim()).map(|(dest, _)| dest)
    }

    fn parse_markdown_reference_definition(line: &str) -> Option<(String, String)> {
        try_parse_reference_definition(&[line], 0, line.trim_start(), 0, 0)
            .map(|(label, dest, _)| (label, dest))
    }

    fn empty_hygiene() -> TextHygienePolicy {
        TextHygienePolicy::default()
    }

    fn sample_registry_toml() -> &'static str {
        concat!(
            "schema_version = 1\n",
            "\n",
            "[[crates]]\n",
            "package = \"demo-core\"\n",
            "path = \"crates/demo-core\"\n",
            "area = \"contracts\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Canonical wire formats and identifiers\"\n",
            "limitations = \"\"\n",
            "\n",
            "[[crates]]\n",
            "package = \"xtask\"\n",
            "path = \"xtask\"\n",
            "area = \"governance\"\n",
            "role = \"tooling\"\n",
            "maturity = \"experimental\"\n",
            "since = \"0.1.0\"\n",
            "summary = \"Repository automation runner\"\n",
            "limitations = \"Offline checks only\"\n",
        )
    }

    fn sample_areas() -> BTreeSet<String> {
        ["contracts", "governance", "ci"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn parse_and_validate_crate_registry_accepts_valid_and_rejects_malformed() {
        let reg = parse_crate_registry(sample_registry_toml()).ok();
        assert!(reg.is_some());
        let reg = match reg {
            Some(r) => r,
            None => return,
        };
        assert_eq!(reg.crates.len(), 2);
        let released: BTreeSet<String> = ["0.1.0".to_owned()].into_iter().collect();
        assert_eq!(
            validate_crate_registry_entries(
                &reg,
                &sample_areas(),
                &released,
                &empty_hygiene(),
                "demo"
            ),
            Ok(())
        );

        // Reject CRLF, bad schema version, unknown/removed section, duplicate key, missing required key
        for bad_toml in [
            sample_registry_toml().replace('\n', "\r\n"),
            sample_registry_toml().replace("schema_version = 1", "schema_version = 2"),
            format!("{}\n[extra]\na = \"b\"\n", sample_registry_toml()),
            format!(
                "{}\n[[root_paths]]\npath = \"governance/\"\narea = \"governance\"\n",
                sample_registry_toml()
            ),
            "schema_version = 1\n[[crates]]\npackage = \"a\"\npackage = \"b\"\n".to_owned(),
            "schema_version = 1\n[[crates]]\npackage = \"a\"\n".to_owned(),
            "schema_version = 1\n".to_owned(),
            "schema_version = 1\n[[crates]]\nunknown = \"x\"\n".to_owned(),
            "schema_version = 1\nnot-a-kv-line\n".to_owned(),
        ] {
            let err = parse_crate_registry(&bad_toml);
            assert!(
                matches!(err, Err(ref msg) if msg.starts_with("crate-registry-invalid: ")),
                "expected structured crate-registry-invalid for:\n{bad_toml}\ngot: {err:?}"
            );
        }
    }

    #[test]
    fn validate_crate_registry_entries_rejects_every_invalid_field() {
        let base = match parse_crate_registry(sample_registry_toml()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let areas = sample_areas();
        let released: BTreeSet<String> = ["0.1.0".to_owned()].into_iter().collect();

        // Unknown area
        let mut bad = base.clone();
        bad.crates[0].area = "missing".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `area`".to_owned())
        );
        // Invalid role
        let mut bad = base.clone();
        bad.crates[0].role = "daemon".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `role`".to_owned())
        );
        // Invalid maturity
        let mut bad = base.clone();
        bad.crates[0].maturity = "beta".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `maturity`".to_owned())
        );
        // Stable maturity cannot pair with unreleased since
        let mut bad = base.clone();
        bad.crates[0].maturity = "stable".to_owned();
        bad.crates[0].since = "unreleased".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `since`".to_owned())
        );
        // Stable maturity with a released version passes
        let mut good_stable = base.clone();
        good_stable.crates[0].maturity = "stable".to_owned();
        good_stable.crates[0].since = "0.1.0".to_owned();
        assert_eq!(
            validate_crate_registry_entries(
                &good_stable,
                &areas,
                &released,
                &empty_hygiene(),
                "demo"
            ),
            Ok(())
        );
        // Unknown since version
        let mut bad = base.clone();
        bad.crates[0].since = "0.1.9".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `since`".to_owned())
        );
        // Summary too long / pipe / product name / leading space
        let mut bad = base.clone();
        bad.crates[0].summary = "a".repeat(81);
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
        );
        let mut bad = base.clone();
        bad.crates[0].summary = "Bad | pipe".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
        );
        let mut bad = base.clone();
        bad.crates[0].summary = "Mentions Demo inside summary".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
        );
        let mut bad = base.clone();
        bad.crates[0].summary = " leading space".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
        );
        // Limitations too long / product name
        let mut bad = base.clone();
        bad.crates[0].limitations = "x".repeat(121);
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
        );
        let mut bad = base.clone();
        bad.crates[0].limitations = "Mentions Demo inside limitations".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
        );
        // Bad package name and bad path
        let mut bad = base.clone();
        bad.crates[0].package = "UPPER".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: entry has invalid package name".to_owned())
        );
        let mut bad = base;
        bad.crates[0].path = "../escape".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `path`".to_owned())
        );
    }

    #[test]
    fn registry_workspace_matching_detects_order_missing_extra_and_name_drift() {
        let reg = match parse_crate_registry(sample_registry_toml()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let order = vec!["crates/demo-core".to_owned(), "xtask".to_owned()];
        let meta: BTreeMap<String, String> = [
            ("crates/demo-core".to_owned(), "demo-core".to_owned()),
            ("xtask".to_owned(), "xtask".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            validate_registry_matches_workspace(&reg, &order, &meta),
            Ok(())
        );

        // Swapped order fails
        let swapped = vec!["xtask".to_owned(), "crates/demo-core".to_owned()];
        assert_eq!(
            validate_registry_matches_workspace(&reg, &swapped, &meta),
            Err("crate-registry-drift".to_owned())
        );

        // Wrong package name fails
        let mut wrong_pkg = meta.clone();
        wrong_pkg.insert("crates/demo-core".to_owned(), "other-core".to_owned());
        assert_eq!(
            validate_registry_matches_workspace(&reg, &order, &wrong_pkg),
            Err("crate-registry-drift".to_owned())
        );

        // Extra member fails
        let extra = vec![
            "crates/demo-core".to_owned(),
            "xtask".to_owned(),
            "crates/extra".to_owned(),
        ];
        assert_eq!(
            validate_registry_matches_workspace(&reg, &extra, &meta),
            Err("crate-registry-drift".to_owned())
        );
    }

    #[test]
    fn metadata_member_parser_extracts_relative_paths() {
        let json = r#"{
            "workspace_root": "/repo",
            "workspace_members": ["demo-core 0.1.0 (path+file:///repo/crates/demo-core)"],
            "packages": [
                {"id": "demo-core 0.1.0 (path+file:///repo/crates/demo-core)", "name": "demo-core", "manifest_path": "/repo/crates/demo-core/Cargo.toml"},
                {"id": "ext 1.0.0", "name": "ext", "manifest_path": "/cargo/ext/Cargo.toml"}
            ]
        }"#;
        let map = parse_metadata_workspace_members(json).ok();
        assert_eq!(
            map,
            Some(
                [("crates/demo-core".to_owned(), "demo-core".to_owned())]
                    .into_iter()
                    .collect()
            )
        );
        assert_eq!(
            parse_metadata_workspace_members("{}"),
            Err("crate-registry-drift".to_owned())
        );
    }

    #[test]
    fn changelog_release_headings_and_maturity_transitions_are_enforced() {
        let changelog = "\
# Changelog\n\
\n\
## [Unreleased]\n\
\n\
- Promote `demo-core` maturity from `unassessed` to `preview`.\n\
\n\
## [0.1.0] - 2026-12-27\n\
\n\
- Initial release.\n\
\n\
## [0.1.0-rc.1] - 2026-12-20\n\
";
        let releases = parse_changelog_releases(changelog);
        assert_eq!(
            releases,
            vec![ReleaseHeading {
                version: "0.1.0".to_owned(),
                date: "2026-12-27".to_owned(),
            }]
        );
        assert_eq!(
            latest_stable_train_release(&releases).map(|r| r.version.as_str()),
            Some("0.1.0")
        );

        let base = match parse_crate_registry(sample_registry_toml()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let mut promoted = base.clone();
        promoted.crates[0].maturity = "preview".to_owned();
        assert_eq!(
            validate_maturity_transitions(&base, &promoted, changelog),
            Ok(())
        );
        // Reversed order or missing field keyword fails closed
        assert_eq!(
            validate_maturity_transitions(
                &base,
                &promoted,
                "# Changelog\n\n## [Unreleased]\n\n- Move `demo-core` maturity `preview` <- `unassessed`.\n"
            ),
            Err("changelog-transition-missing".to_owned())
        );
        assert_eq!(
            validate_maturity_transitions(
                &base,
                &promoted,
                "# Changelog\n\n## [Unreleased]\n\n- Move `demo-core` from `unassessed` to `preview`.\n"
            ),
            Err("changelog-transition-missing".to_owned())
        );
        assert_eq!(
            validate_maturity_transitions(&base, &base, "# Changelog\n"),
            Ok(())
        );
        let mut undocumented = base.clone();
        undocumented.crates[0].maturity = "stable".to_owned();
        assert_eq!(
            validate_maturity_transitions(&base, &undocumented, changelog),
            Err("changelog-transition-missing".to_owned())
        );
        assert_eq!(
            validate_maturity_transitions(&base, &promoted, "# Changelog\n"),
            Err("changelog-transition-missing".to_owned())
        );

        // Newly added crates starting at unassessed/experimental with since="unreleased" need no
        // changelog bullet, whereas newly added crates starting at preview/stable OR with a
        // released `since` version require one naming the field keyword.
        let empty_base = CrateRegistry { crates: Vec::new() };
        let mut unreleased_base = base.clone();
        unreleased_base.crates[1].since = "unreleased".to_owned();
        assert_eq!(
            validate_maturity_transitions(&empty_base, &unreleased_base, "# Changelog\n"),
            Ok(())
        );
        assert_eq!(
            validate_maturity_transitions(&empty_base, &base, "# Changelog\n"),
            Err("changelog-transition-missing".to_owned())
        );
        let added_since_changelog =
            "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` `since` `0.1.0`.\n";
        assert_eq!(
            validate_maturity_transitions(&empty_base, &base, added_since_changelog),
            Ok(())
        );
        // Incidental English "since" without structured marker must fail closed
        assert_eq!(
            validate_maturity_transitions(
                &empty_base,
                &base,
                "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` at `0.1.0` since it shipped.\n"
            ),
            Err("changelog-transition-missing".to_owned())
        );
        assert_eq!(
            validate_maturity_transitions(
                &empty_base,
                &base,
                "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` baseline at `0.1.0`.\n"
            ),
            Err("changelog-transition-missing".to_owned())
        );
        // Structured `since:`, `since=`, and `release baseline` markers pass
        for structured_added in [
            "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` since: `0.1.0`.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` since=0.1.0.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` release baseline `0.1.0`.\n",
        ] {
            assert_eq!(
                validate_maturity_transitions(&empty_base, &base, structured_added),
                Ok(()),
                "expected Ok for {structured_added}"
            );
        }
        let mut promoted_unreleased = unreleased_base.clone();
        promoted_unreleased.crates[0].maturity = "preview".to_owned();
        assert_eq!(
            validate_maturity_transitions(&empty_base, &promoted_unreleased, "# Changelog\n"),
            Err("changelog-transition-missing".to_owned())
        );
        assert_eq!(
            validate_maturity_transitions(&empty_base, &promoted_unreleased, changelog),
            Ok(())
        );
        let mut new_stable = unreleased_base.clone();
        new_stable.crates[0].maturity = "stable".to_owned();
        assert_eq!(
            validate_maturity_transitions(&empty_base, &new_stable, changelog),
            Err("changelog-transition-missing".to_owned())
        );

        // Changing `since` on an existing crate requires structured `since` marker + ordered `from -> to`.
        let mut since_bumped = base.clone();
        since_bumped.crates[0].since = "0.1.0".to_owned();
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, changelog),
            Err("changelog-transition-missing".to_owned())
        );
        let since_changelog = "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` `since` from `unreleased` to `0.1.0`.\n";
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, since_changelog),
            Ok(())
        );
        // Wrapped continuation line within the same bullet passes; separate bullets fail
        let wrapped_since_changelog = concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "+ Update `demo-core` `since` from `unreleased`\n",
            "  to `0.1.0`.\n",
        );
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, wrapped_since_changelog),
            Ok(())
        );
        let split_bullets_changelog = concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "- Update `demo-core` `since` from `unreleased`.\n",
            "- Target `0.1.0`.\n",
        );
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, split_bullets_changelog),
            Err("changelog-transition-missing".to_owned())
        );
        let fenced_in_unreleased = concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "- Update `demo-core` `since` from `unreleased`\n",
            "```md\n",
            "to `0.1.0`\n",
            "```\n",
        );
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, fenced_in_unreleased),
            Err("changelog-transition-missing".to_owned())
        );
        let heading_splits_bullet = concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "- Update `demo-core` `since` from `unreleased`\n",
            "### Changed\n",
            "to `0.1.0`\n",
        );
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, heading_splits_bullet),
            Err("changelog-transition-missing".to_owned())
        );
        // Incidental English "since" or identifier prefix `mysince:` must fail closed
        for bad_since in [
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` from `unreleased` to `0.1.0` since it stabilized.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` mysince: `unreleased` to `0.1.0`.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` my-since: `unreleased` to `0.1.0`.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` my_since: `unreleased` to `0.1.0`.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` prerelease baseline from `unreleased` to `0.1.0`.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` release baselines from `unreleased` to `0.1.0`.\n",
            "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` `since` `0.1.0` (was `unreleased`).\n",
        ] {
            assert_eq!(
                validate_maturity_transitions(&base, &since_bumped, bad_since),
                Err("changelog-transition-missing".to_owned()),
                "expected Err for {bad_since}"
            );
        }
        // Prefix false match followed by real structured marker still succeeds
        assert_eq!(
            validate_maturity_transitions(
                &base,
                &since_bumped,
                "# Changelog\n\n## [Unreleased]\n\n- Note mysince and prerelease baseline; update `demo-core` since: `unreleased` -> `0.1.0`.\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_maturity_transitions(
                &base,
                &since_bumped,
                "# Changelog\n\n## [Unreleased]\n\n- Note prerelease baselines; update `demo-core` release baseline `unreleased` -> `0.1.0`.\n"
            ),
            Ok(())
        );

        // Removing a crate requires an [Unreleased] bullet naming package + remove/removed.
        let mut removed_one = base.clone();
        removed_one.crates.pop();
        assert_eq!(
            validate_maturity_transitions(&base, &removed_one, changelog),
            Err("changelog-transition-missing".to_owned())
        );
        assert_eq!(
            validate_maturity_transitions(
                &base,
                &removed_one,
                "# Changelog\n\n## [Unreleased]\n\n- Mention `xtask` without deleting.\n"
            ),
            Err("changelog-transition-missing".to_owned())
        );
        let removed_changelog =
            "# Changelog\n\n## [Unreleased]\n\n- Remove `xtask` from the workspace.\n";
        assert_eq!(
            validate_maturity_transitions(&base, &removed_one, removed_changelog),
            Ok(())
        );
        let removed_past_changelog =
            "# Changelog\n\n## [Unreleased]\n\n- Removed `xtask` from the workspace.\n";
        assert_eq!(
            validate_maturity_transitions(&base, &removed_one, removed_past_changelog),
            Ok(())
        );
    }

    #[test]
    fn evidence_gated_renderers_omit_lines_when_predicates_fail() {
        let full_badges = render_badges_block(&BadgeEvidence {
            repo_slug: "org/repo".to_owned(),
            has_ci_workflow: true,
            license_canonical: true,
            toolchain_channel: "1.100.1".to_owned(),
        });
        assert!(full_badges.contains("workflows/ci.yml/badge.svg"));
        assert!(full_badges.contains("license-Apache--2.0"));
        assert!(full_badges.contains("rust-1.100.1"));

        let minimal_badges = render_badges_block(&BadgeEvidence {
            repo_slug: "org/repo".to_owned(),
            has_ci_workflow: false,
            license_canonical: false,
            toolchain_channel: "1.100.1".to_owned(),
        });
        assert!(!minimal_badges.contains("workflows/ci.yml"));
        assert!(!minimal_badges.contains("Apache--2.0"));
        assert!(minimal_badges.contains("rust-1.100.1"));

        assert_eq!(
            render_release_status_block("org/repo", None),
            "**Status: pre-release.** No version has been published yet."
        );
        assert_eq!(render_releases_block("org/repo", None), "No releases yet.");

        let rel = ReleaseHeading {
            version: "0.1.0".to_owned(),
            date: "2026-12-27".to_owned(),
        };
        assert_eq!(
            render_release_status_block("org/repo", Some(&rel)),
            "**Status: released.** Latest version: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27)."
        );
        assert_eq!(
            render_releases_block("org/repo", Some(&rel)),
            concat!(
                "Latest release: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27).\n",
                "\n",
                "Verify release archives against the signed workflow provenance:\n",
                "\n",
                "```sh\n",
                "gh attestation verify <archive> --repo org/repo \\\n",
                "  --signer-workflow org/repo/.github/workflows/release.yml\n",
                "```",
            )
        );

        let full_assurance = render_assurance_block(&AssuranceEvidence {
            kani_harness_count: Some(161),
            decision_coverage_floor: Some(95),
            cli_coverage_floor: Some(90),
            zero_survivor_mutation: true,
            postgres_majors: vec!["15".to_owned(), "16".to_owned(), "17".to_owned()],
            vet_exemption_count: Some(5),
        });
        assert!(full_assurance.contains("161 bounded Kani harnesses"));
        assert!(full_assurance.contains("at least 95 % for declared decision files"));
        assert!(full_assurance.contains("at least 90 % for the CLI surface"));
        assert!(full_assurance.contains("Zero surviving viable mutants"));
        assert!(full_assurance.contains("majors 15, 16 and 17"));
        assert!(full_assurance.contains("5 time-limited exemptions"));

        let zero_ex = render_assurance_block(&AssuranceEvidence {
            kani_harness_count: None,
            decision_coverage_floor: None,
            cli_coverage_floor: None,
            zero_survivor_mutation: false,
            postgres_majors: vec!["19".to_owned()],
            vet_exemption_count: Some(0),
        });
        assert!(!zero_ex.contains("Kani"));
        assert!(!zero_ex.contains("coverage"));
        assert!(!zero_ex.contains("mutants"));
        assert!(zero_ex.contains("majors 19."));
        assert!(zero_ex.contains("zero exemptions."));

        let one_ex = render_assurance_block(&AssuranceEvidence {
            kani_harness_count: None,
            decision_coverage_floor: None,
            cli_coverage_floor: None,
            zero_survivor_mutation: false,
            postgres_majors: vec!["18".to_owned(), "19".to_owned()],
            vet_exemption_count: Some(1),
        });
        assert!(one_ex.contains("majors 18 and 19."));
        assert!(one_ex.contains("1 time-limited exemption listed"));
    }

    #[test]
    fn rewrite_generated_blocks_is_idempotent_and_rejects_malformed_markers() {
        let blocks = RenderedBlocks {
            badges: "badge".to_owned(),
            release_status: "status".to_owned(),
            crate_table: "table".to_owned(),
            assurance: "assurance".to_owned(),
            releases: "releases".to_owned(),
        };
        let template = "\
# Demo\n\
\n\
<!-- BEGIN GENERATED: badges (source: rust-toolchain.toml) -->\n\
old\n\
<!-- END GENERATED: badges -->\n\
<!-- BEGIN GENERATED: release-status (source: CHANGELOG.md) -->\n\
old\n\
<!-- END GENERATED: release-status -->\n\
<!-- BEGIN GENERATED: crate-table (source: governance/crates.toml) -->\n\
old\n\
<!-- END GENERATED: crate-table -->\n\
<!-- BEGIN GENERATED: assurance (sources: ci/gates.toml) -->\n\
old\n\
<!-- END GENERATED: assurance -->\n\
<!-- BEGIN GENERATED: releases (source: CHANGELOG.md) -->\n\
old\n\
<!-- END GENERATED: releases -->\n";
        let once = match rewrite_generated_blocks(template, &blocks) {
            Ok(s) => s,
            Err(_) => return,
        };
        let twice = rewrite_generated_blocks(&once, &blocks);
        assert_eq!(twice, Ok(once.clone()));
        assert!(once.contains("\nbadge\n"));
        assert!(once.contains("\ntable\n"));

        // Missing block fails
        assert_eq!(
            rewrite_generated_blocks("# Demo\n", &blocks),
            Err("readme-generated-block-drift".to_owned())
        );
        // Unclosed block fails
        assert_eq!(
            rewrite_generated_blocks(
                "# Demo\n<!-- BEGIN GENERATED: badges (source: x) -->\n",
                &blocks
            ),
            Err("readme-generated-block-drift".to_owned())
        );
        // Mismatched end marker fails
        assert_eq!(
            rewrite_generated_blocks(
                "# Demo\n<!-- BEGIN GENERATED: badges (source: x) -->\n<!-- END GENERATED: releases -->\n",
                &blocks
            ),
            Err("readme-generated-block-drift".to_owned())
        );
        // Duplicate block fails
        let dup = format!(
            "{once}<!-- BEGIN GENERATED: badges (source: x) -->\nbadge\n<!-- END GENERATED: badges -->\n"
        );
        assert_eq!(
            rewrite_generated_blocks(&dup, &blocks),
            Err("readme-generated-block-drift".to_owned())
        );
    }

    #[test]
    fn readme_name_isolation_allows_h1_generated_code_and_urls_but_rejects_prose() {
        let valid = "\
# Demo\n\
\n\
<!-- BEGIN GENERATED: badges (source: x) -->\n\
Demo inside generated block\n\
<!-- END GENERATED: badges -->\n\
\n\
The platform runs checks.\n\
\n\
```sh\n\
cargo run --package demo -- --help\n\
```\n\
\n\
See [issues](https://github.com/org/demo/issues/new/choose).\n";
        assert_eq!(
            validate_readme_name_isolation(valid, &empty_hygiene()),
            Ok(())
        );

        let prose_leak = valid.replace("The platform", "Demo");
        assert_eq!(
            validate_readme_name_isolation(&prose_leak, &empty_hygiene()),
            Err("readme-name-isolation".to_owned())
        );
        assert_eq!(
            validate_readme_name_isolation("No heading here\n", &empty_hygiene()),
            Err("readme-name-isolation".to_owned())
        );
    }

    #[test]
    fn markdown_links_and_heading_slugs_extract_and_validate() {
        let md = "\
# Top Heading\n\
\n\
## Verify It Yourself\n\
\n\
## Verify It Yourself\n\
\n\
## Sécurité & Prüfung\n\
\n\
```sh\n\
[ignored](broken.md)\n\
[ignored-ref]: broken-ref.md\n\
<https://ignored.example>\n\
```\n\
\n\
Inline `[also-ignored](nope.md)` and `<https://also-ignored.example>` and real [link](docs/a.md#verify-it-yourself-1)\n\
and spaced [guide](<docs/my guide.md> \"title\") and badge [![CI](https://example.com/a.svg)](LICENSE)\n\
and ref [docs][Guide Ref] plus [collapsed][] plus [shortcut] plus <https://example.com/auto>.\n\
\n\
[guide ref]: <docs/ref guide.md> \"ref title\"\n\
[collapsed]: docs/collapsed.md\n\
[shortcut]: docs/shortcut.md\n";
        let slugs = extract_markdown_heading_slugs(md);
        assert!(slugs.contains("top-heading"));
        assert!(slugs.contains("verify-it-yourself"));
        assert!(slugs.contains("verify-it-yourself-1"));
        assert!(slugs.contains("sécurité--prüfung"));

        let links = extract_markdown_links(md);
        assert_eq!(
            links,
            vec![
                "docs/a.md#verify-it-yourself-1".to_owned(),
                "docs/my guide.md".to_owned(),
                "https://example.com/a.svg".to_owned(),
                "LICENSE".to_owned(),
                "docs/ref guide.md".to_owned(),
                "docs/collapsed.md".to_owned(),
                "docs/shortcut.md".to_owned(),
                "https://example.com/auto".to_owned(),
            ]
        );
    }

    #[test]
    fn ci_and_repo_slug_helpers_evaluate_predicates_accurately() {
        let ci = concat!(
            "on:\n",
            "  pull_request:\n",
            "  push:\n",
            "    branches: [main]\n",
            "  schedule:\n",
            "    - cron: '0 3 * * *'\n",
            "jobs:\n",
            "  mutation-plan:\n",
            "    runs-on: ubuntu-24.04\n",
            "  mutation-shards:\n",
            "    needs: [mutation-plan]\n",
            "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
            "  coverage-and-mutants:\n",
            "    name: Coverage & Mutation Gates\n",
            "    needs: [mutation-plan, mutation-shards]\n",
            "    if: always()\n",
            "  kani-proofs-matrix:\n",
            "    runs-on: ubuntu-24.04\n",
            "  kani-proofs:\n",
            "    name: Bounded Kani Formal Verification\n",
            "    needs: [kani-proofs-matrix]\n",
            "    if: always()\n",
            "  postgres-rls-conformance-matrix:\n",
            "    strategy:\n",
            "      matrix:\n",
            "        include:\n",
            "          - pg_version: \"15\"\n",
            "          - pg_version: \"18\"\n",
            "          - pg_version: \"19\"\n",
            "  postgres-rls-conformance:\n",
            "    name: PostgreSQL RLS Conformance\n",
            "    needs: [postgres-rls-conformance-matrix]\n",
            "    if: always()\n",
            "  next-job:\n",
            "    steps:\n",
            "      - run: echo \"pg_version: 99\"\n",
        );
        let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
        assert!(ci_enforces_main_and_daily_mutation_sweeps(
            ci,
            cov_mut_ruleset
        ));
        assert!(ci_runs_kani_on_pr_and_main(ci));
        assert_eq!(
            extract_postgres_majors_from_ci(ci),
            vec!["15".to_owned(), "18".to_owned(), "19".to_owned()]
        );

        // Block-list push branches, quotes, comments, blank lines, and negative cases for Kani CI predicate
        let ci_block_branches = concat!(
            "on:\n",
            "\n",
            "  # comment inside on:\n",
            "  pull_request:\n",
            "  push:\n",
            "    branches:\n",
            "      - develop\n",
            "      - 'main'\n",
            "jobs:\n",
            "  kani-proofs-matrix:\n",
            "    runs-on: ubuntu-24.04\n",
            "  kani-proofs:\n",
            "    name: \"Bounded Kani Formal Verification\"\n",
            "    needs: [kani-proofs-matrix]\n",
            "    if: always()\n",
        );
        assert!(ci_runs_kani_on_pr_and_main(ci_block_branches));
        assert!(ci_runs_kani_on_pr_and_main(
            "on:\n  pull_request:\n  push:\n    branches: [dev, \"main\"]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n"
        ));
        for failing_ci in [
            // Missing pull_request
            "on:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
            // Missing push to main (only develop)
            "on:\n  pull_request:\n  push:\n    branches: [develop]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
            // Missing Kani job name
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Other Job\n    needs: [kani-proofs-matrix]\n    if: always()\n",
            // Missing kani-proofs-matrix job
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
            // Missing kani-proofs gate job
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n",
            // Disabled via if: false or continue-on-error: true
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    if: false\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    continue-on-error: true\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [other]\n    if: always()\n",
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: false\n",
            "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n    continue-on-error: true\n",
            // Branches under pull_request must not satisfy push.branches
            "on:\n  pull_request:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        ] {
            assert!(
                !ci_runs_kani_on_pr_and_main(failing_ci),
                "expected false for:\n{failing_ci}"
            );
        }

        assert_eq!(
            extract_repo_slug(
                "[workspace.package]\nrepository = \"https://github.com/anattix/munio\"\n"
            ),
            Ok("anattix/munio".to_owned())
        );
        assert_eq!(
            extract_repo_slug("[workspace.package]\nrepository = \"https://example.com/a/b\"\n"),
            Err(REPO_SLUG_INVALID_ERR.to_owned())
        );
    }

    #[test]
    fn repo_state_snapshot_parser_handles_feature_toggles() {
        assert_eq!(
            parse_repo_state_snapshot(
                "# tracked repository state\n\nhas_discussions = true\nprivate_vulnerability_reporting = false\n"
            ),
            Ok(RepoStateSnapshot {
                has_discussions: true,
                private_vulnerability_reporting: false,
            })
        );
        for bad in [
            "has_discussions = maybe\nprivate_vulnerability_reporting = true\n",
            "has_discussions = false\nprivate_vulnerability_reporting = maybe\n",
            "not-a-key-value\n",
            // Missing required key
            "has_discussions = false\n",
            "private_vulnerability_reporting = true\n",
            // Duplicate keys
            "has_discussions = false\nhas_discussions = false\nprivate_vulnerability_reporting = true\n",
            "has_discussions = false\nprivate_vulnerability_reporting = true\nprivate_vulnerability_reporting = true\n",
            // Unknown key or section header rejected fail-closed
            "[state]\nhas_discussions = false\nprivate_vulnerability_reporting = true\n",
            "has_discussions = false\nprivate_vulnerability_reporting = true\nunknown = true\n",
        ] {
            let err = parse_repo_state_snapshot(bad);
            assert!(
                matches!(err, Err(ref msg) if msg.starts_with(REPO_STATE_ERR_PREFIX)),
                "expected repository-state-invalid for {bad}, got {err:?}"
            );
        }
    }

    #[test]
    fn toml_and_path_and_semver_parsers_enforce_every_edge_case() {
        // parse_toml_basic_string escapes and rejections
        assert_eq!(
            parse_toml_basic_string("\"a\\\"b\\\\c\\td\"", "e"),
            Ok("a\"b\\c\td".to_owned())
        );
        assert_eq!(
            parse_toml_basic_string("\"bad\\n\"", "e"),
            Err("e".to_owned())
        );
        assert_eq!(
            parse_toml_basic_string("\"a\"b\"", "e"),
            Err("e".to_owned())
        );
        assert_eq!(
            parse_toml_basic_string("\"a\nb\"", "e"),
            Err("e".to_owned())
        );
        assert_eq!(
            parse_toml_basic_string("no-quotes", "e"),
            Err("e".to_owned())
        );

        // parse_strict_toml_string_array
        assert_eq!(
            parse_strict_toml_string_array("\n\t \"a\\\"1\",\n  \"b\" , ", "e"),
            Ok(vec!["a\"1".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            parse_strict_toml_string_array("\"a\" \"b\"", "e"),
            Err("e".to_owned())
        );
        assert_eq!(
            parse_strict_toml_string_array("123", "e"),
            Err("e".to_owned())
        );
        assert_eq!(
            parse_strict_toml_string_array("\"unclosed", "e"),
            Err("e".to_owned())
        );

        // is_safe_relative_path
        assert!(is_safe_relative_path("crates/a"));
        assert!(!is_safe_relative_path("crates/a/"));
        assert!(!is_safe_relative_path("/"));
        assert!(!is_safe_relative_path(""));
        assert!(!is_safe_relative_path("a\\b"));
        assert!(!is_safe_relative_path("a\0b"));
        assert!(!is_safe_relative_path("a//b"));
        assert!(!is_safe_relative_path("."));
        assert!(!is_safe_relative_path("a/./b"));
        assert!(!is_safe_relative_path("a/../b"));

        // semver and stable train
        assert!(is_canonical_semver_triplet("0.1.0"));
        assert!(is_canonical_semver_triplet("12.34.56"));
        assert!(!is_canonical_semver_triplet("01.0.0"));
        assert!(!is_canonical_semver_triplet("0.01.0"));
        assert!(!is_canonical_semver_triplet("0.1.01"));
        assert!(!is_canonical_semver_triplet("0.1"));
        assert!(!is_canonical_semver_triplet("0.1.0.1"));
        assert!(!is_canonical_semver_triplet("0.1.a"));
        assert_eq!(parse_stable_train_patch("0.1.0"), Some(0));
        assert_eq!(parse_stable_train_patch("0.1.12"), Some(12));
        assert_eq!(parse_stable_train_patch("0.1.01"), None);
        assert_eq!(parse_stable_train_patch("0.1."), None);
        assert_eq!(parse_stable_train_patch("0.2.0"), None);
        assert_eq!(parse_stable_train_patch("1.0.0"), None);

        // latest_stable_train_release picks the numerically highest 0.1.N regardless of ordering
        let releases = parse_changelog_releases(
            "## [1.0.0] - 2027-01-01\r\n## [bad\r\n## [0.1.9] - 2026-12-28\r\n## [0.1.10] - 2026-12-29\r\n## [0.1.2] - 2026-12-27\r\n## [0.1.0] - bad-date\r\n",
        );
        assert_eq!(releases.len(), 4);
        assert_eq!(
            latest_stable_train_release(&releases).map(|r| r.version.as_str()),
            Some("0.1.10")
        );
        let reversed_order =
            parse_changelog_releases("## [0.1.10] - 2026-12-29\n## [0.1.9] - 2026-12-28\n");
        assert_eq!(
            latest_stable_train_release(&reversed_order).map(|r| r.version.as_str()),
            Some("0.1.10")
        );
        assert_eq!(latest_stable_train_release(&releases[..1]), None);
    }

    #[test]
    fn registry_and_token_and_metadata_edge_cases_are_covered() {
        // Omitted optional limitations
        let minimal = concat!(
            "schema_version = 1\n",
            "[[crates]]\n",
            "package = \"demo-core\"\n",
            "path = \"crates/demo-core\"\n",
            "area = \"contracts\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Core types\"\n",
        );
        let parsed = parse_crate_registry(minimal);
        assert!(parsed.is_ok());
        let Ok(parsed) = parsed else {
            return;
        };
        assert_eq!(parsed.crates.len(), 1);
        assert_eq!(parsed.crates[0].limitations, "");

        // Missing schema_version / duplicate schema_version / missing required field
        assert_eq!(
            parse_crate_registry("[[crates]]\npackage = \"a\"\n"),
            Err("crate-registry-invalid: missing required field `path`".to_owned())
        );
        assert_eq!(
            parse_crate_registry(minimal.trim_start_matches("schema_version = 1\n")),
            Err("crate-registry-invalid: missing schema_version or crates".to_owned())
        );
        assert_eq!(
            parse_crate_registry("schema_version = 1\n"),
            Err("crate-registry-invalid: missing schema_version or crates".to_owned())
        );
        assert_eq!(
            parse_crate_registry("schema_version = 1\nschema_version = 1\n"),
            Err("crate-registry-invalid: expected single schema_version = 1".to_owned())
        );

        // Word/token boundary checks with false prefix/suffix before true match
        assert!(!contains_ascii_word_case_insensitive("demo", ""));
        assert!(!contains_ascii_word_case_insensitive(
            "demos xdemo demo_1",
            "demo"
        ));
        assert!(contains_ascii_word_case_insensitive(
            "demos and Demo!",
            "demo"
        ));
        assert!(!contains_token_delimited("demo-core", ""));
        assert!(!contains_token_delimited(
            "my-demo-core demo-core-2 demo-core_x",
            "demo-core"
        ));
        assert!(contains_token_delimited(
            "my-demo-core and `demo-core`",
            "demo-core"
        ));

        // Hygiene policy + control char checks in validate_crate_registry_entries
        let mut hygiene = TextHygienePolicy::default();
        hygiene.forbidden_terms.push("bannedword".to_owned());
        let areas = sample_areas();
        let released: BTreeSet<String> = ["0.1.0".to_owned()].into_iter().collect();

        let mut bad = parsed.clone();
        bad.crates[0].summary = "Uses bannedword".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
        );
        let mut bad = parsed.clone();
        bad.crates[0].limitations = "Uses bannedword".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
        );
        let mut bad = parsed.clone();
        bad.crates[0].limitations = " leading".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
        );
        let mut bad = parsed.clone();
        bad.crates[0].limitations = "bad\tctrl".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
        );
        let mut bad = parsed.clone();
        bad.crates[0].summary = "bad\tctrl".to_owned();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
            Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
        );
        let mut bad = parsed;
        bad.crates[0].package = String::new();
        assert_eq!(
            validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
            Err("crate-registry-invalid: entry has invalid package name".to_owned())
        );

        // parse_workspace_members_order
        assert_eq!(
            parse_workspace_members_order("[workspace]\nmembers = [\"crates/a\", \"xtask\"]\n"),
            Ok(vec!["crates/a".to_owned(), "xtask".to_owned()])
        );
        assert_eq!(
            parse_workspace_members_order("[workspace]\nmembers = []\n"),
            Err("crate-registry-drift".to_owned())
        );
        assert_eq!(
            parse_workspace_members_order("[workspace]\n"),
            Err("crate-registry-drift".to_owned())
        );
        assert_eq!(
            parse_workspace_members_order("[workspace]\nmembers = [\"crates/a\"\n"),
            Err("crate-registry-drift".to_owned())
        );

        // normalize_member_rel_path & parse_metadata_workspace_members error branches
        assert_eq!(
            normalize_member_rel_path(r"C:\repo\", r"C:\repo\crates\a\Cargo.toml"),
            Ok("crates/a".to_owned())
        );
        assert_eq!(
            normalize_member_rel_path("/repo", "/other/crates/a/Cargo.toml"),
            Err("crate-registry-drift".to_owned())
        );
        assert_eq!(
            normalize_member_rel_path("/repo", "/repo/crates/a/Other.toml"),
            Err("crate-registry-drift".to_owned())
        );
        assert_eq!(
            normalize_member_rel_path("/repo", "/repo/crates/../a/Cargo.toml"),
            Err("crate-registry-drift".to_owned())
        );

        for malformed in [
            "[]",
            r#"{"workspace_root": 1}"#,
            r#"{"workspace_root": "/r", "workspace_members": 1}"#,
            r#"{"workspace_root": "/r", "workspace_members": [1], "packages": []}"#,
            r#"{"workspace_root": "/r", "workspace_members": [], "packages": 1}"#,
            r#"{"workspace_root": "/r", "workspace_members": [], "packages": [1]}"#,
            r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": [{}]}"#,
            r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": [{"id":"a"}]}"#,
            r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": [{"id":"a","name":"a"}]}"#,
            r#"{"workspace_root": "/r", "workspace_members": ["a","b"], "packages": [{"id":"a","name":"a","manifest_path":"/r/c/Cargo.toml"},{"id":"b","name":"b","manifest_path":"/r/c/Cargo.toml"}]}"#,
            r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": []}"#,
        ] {
            assert_eq!(
                parse_metadata_workspace_members(malformed),
                Err("crate-registry-drift".to_owned()),
                "expected error for {malformed}"
            );
        }

        // validate_registry_matches_workspace duplicate / missing metadata key
        let dup_reg = CrateRegistry {
            crates: vec![
                CrateEntry {
                    package: "a".to_owned(),
                    path: "crates/a".to_owned(),
                    area: "contracts".to_owned(),
                    role: "library".to_owned(),
                    maturity: "unassessed".to_owned(),
                    since: "unreleased".to_owned(),
                    summary: "A".to_owned(),
                    limitations: String::new(),
                },
                CrateEntry {
                    package: "a".to_owned(),
                    path: "crates/b".to_owned(),
                    area: "contracts".to_owned(),
                    role: "library".to_owned(),
                    maturity: "unassessed".to_owned(),
                    since: "unreleased".to_owned(),
                    summary: "B".to_owned(),
                    limitations: String::new(),
                },
            ],
        };
        let order = vec!["crates/a".to_owned(), "crates/b".to_owned()];
        let meta: BTreeMap<String, String> = [
            ("crates/a".to_owned(), "a".to_owned()),
            ("crates/b".to_owned(), "b".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            validate_registry_matches_workspace(&dup_reg, &order, &meta),
            Err("crate-registry-drift".to_owned())
        );
        let meta_missing_key: BTreeMap<String, String> = [
            ("crates/a".to_owned(), "a".to_owned()),
            ("crates/c".to_owned(), "c".to_owned()),
        ]
        .into_iter()
        .collect();
        let mut distinct_reg = dup_reg;
        distinct_reg.crates[1].package = "b".to_owned();
        assert_eq!(
            validate_registry_matches_workspace(&distinct_reg, &order, &meta_missing_key),
            Err("crate-registry-drift".to_owned())
        );
    }

    #[test]
    fn predicates_markers_and_markdown_edge_cases_are_covered() {
        // extract_repo_slug variants
        assert_eq!(
            extract_repo_slug(
                "[workspace.package]\nrepository = \"https://github.com/anattix/munio.git\"\n"
            ),
            Ok("anattix/munio".to_owned())
        );
        assert_eq!(
            extract_repo_slug(
                "[workspace.package]\nrepository = \"https://github.com/anattix/munio/\"\n"
            ),
            Ok("anattix/munio".to_owned())
        );
        for bad_cargo in [
            "[workspace.package]\n",
            "[workspace.package]\nrepository = \"https://github.com/onlyorg\"\n",
            "[workspace.package]\nrepository = \"https://github.com/org/repo/extra\"\n",
            "[workspace.package]\nrepository = \"https://github.com/org/bad$repo\"\n",
        ] {
            assert_eq!(
                extract_repo_slug(bad_cargo),
                Err(REPO_SLUG_INVALID_ERR.to_owned())
            );
        }

        // ci_enforces_main_and_daily_mutation_sweeps false cases
        let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
        assert!(!ci_enforces_main_and_daily_mutation_sweeps(
            "on:\n  push:\njobs:\n  schedule:\n",
            cov_mut_ruleset
        ));
        assert!(!ci_enforces_main_and_daily_mutation_sweeps(
            "on:\n  schedule:\n",
            cov_mut_ruleset
        ));

        // ruleset_has_required_context edge cases
        assert!(!ruleset_has_required_context("not-json", "Kani"));
        assert!(!ruleset_has_required_context("{}", "Kani"));
        assert!(!ruleset_has_required_context(
            r#"{"rules":[1,{"type":"other"},{"type":"required_status_checks"},{"type":"required_status_checks","parameters":{}},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Other"}]}}]}"#,
            "Kani"
        ));
        assert!(ruleset_has_required_context(
            r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Kani"}]}}]}"#,
            "Kani"
        ));

        // deny_enforces_apache_2_only
        assert!(!deny_enforces_apache_2_only("[advisories]\n"));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"MIT\"]\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\", \"MIT\"]\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\", \"GPL-3.0-only\"]\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = [{ allow = [\"MIT\"], crate = \"foo\" }]\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = \"invalid\"\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"]\n[[licenses.exceptions]]\ncrate = \"foo\"\n"
        ));
        assert!(!deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"]\n[licenses.exceptions]\ncrate = \"foo\"\n"
        ));
        assert!(deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"]\n"
        ));
        assert!(deny_enforces_apache_2_only(
            "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = []\n[licenses.private]\nignore = false\n"
        ));

        // has_zero_survivor_mutation_policy & format_natural_list
        assert!(has_zero_survivor_mutation_policy(concat!(
            "[coverage.xtask_decisions]\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.core_decisions]\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        )));
        assert!(!has_zero_survivor_mutation_policy(concat!(
            "[coverage.xtask_decisions]\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.core_decisions]\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 1\n",
        )));
        assert_eq!(format_natural_list(&[]), "");

        // rewrite_generated_blocks edge cases
        let blocks = RenderedBlocks {
            badges: "b".to_owned(),
            release_status: "rs".to_owned(),
            crate_table: "ct".to_owned(),
            assurance: String::new(),
            releases: "rel".to_owned(),
        };
        assert_eq!(
            rewrite_generated_blocks("# Demo\r\n", &blocks),
            Err("readme-generated-block-drift".to_owned())
        );
        assert_eq!(
            rewrite_generated_blocks("# Demo", &blocks),
            Err("readme-generated-block-drift".to_owned())
        );
        assert_eq!(
            rewrite_generated_blocks("# Demo\n<!-- END GENERATED: badges -->\n", &blocks),
            Err("readme-generated-block-drift".to_owned())
        );
        assert_eq!(
            rewrite_generated_blocks(
                "# Demo\n<!-- BEGIN GENERATED: unknown (x) -->\n<!-- END GENERATED: unknown -->\n",
                &blocks
            ),
            Err("readme-generated-block-drift".to_owned())
        );
        assert_eq!(
            rewrite_generated_blocks(
                "# Demo\n<!-- BEGIN GENERATED: badges (x) -->\n<!-- BEGIN GENERATED: releases (x) -->\n<!-- END GENERATED: badges -->\n",
                &blocks
            ),
            Err("readme-generated-block-drift".to_owned())
        );
        let trailing_ws_blocks = RenderedBlocks {
            badges: "bad ".to_owned(),
            ..blocks.clone()
        };
        let min_readme = concat!(
            "# Demo\n",
            "<!-- BEGIN GENERATED: badges (x) -->\n<!-- END GENERATED: badges -->\n",
            "<!-- BEGIN GENERATED: release-status (x) -->\n<!-- END GENERATED: release-status -->\n",
            "<!-- BEGIN GENERATED: crate-table (x) -->\n<!-- END GENERATED: crate-table -->\n",
            "<!-- BEGIN GENERATED: assurance (x) -->\n<!-- END GENERATED: assurance -->\n",
            "<!-- BEGIN GENERATED: releases (x) -->\n<!-- END GENERATED: releases -->\n",
        );
        assert!(rewrite_generated_blocks(min_readme, &blocks).is_ok());
        assert_eq!(
            rewrite_generated_blocks(min_readme, &trailing_ws_blocks),
            Err("readme-generated-block-drift".to_owned())
        );
        assert_eq!(parse_begin_marker("<!-- BEGIN GENERATED:  (x) -->"), None);
        assert_eq!(
            parse_begin_marker("<!-- BEGIN GENERATED: badges (x -->"),
            None
        );
        assert_eq!(parse_end_marker("<!-- END GENERATED:  -->"), None);

        // extract_readme_product_token & validate_readme_name_isolation edge cases
        assert_eq!(
            extract_readme_product_token("\n\n# Demo\n"),
            Ok("demo".to_owned())
        );
        assert_eq!(
            extract_readme_product_token("   \n"),
            Err("readme-name-isolation".to_owned())
        );
        assert_eq!(
            extract_readme_product_token("# Two Words\n"),
            Err("readme-name-isolation".to_owned())
        );
        assert_eq!(
            validate_readme_name_isolation("# Demo\r\n", &empty_hygiene()),
            Err("readme-name-isolation".to_owned())
        );
        let tilde_and_parens = concat!(
            "# Demo\n\n",
            "~~~sh\nDemo in tilde fence\n~~~\n\n",
            "See [spec](https://example.com/demo(1)).\n",
        );
        assert_eq!(
            validate_readme_name_isolation(tilde_and_parens, &empty_hygiene()),
            Ok(())
        );
        let mut hygiene = TextHygienePolicy::default();
        hygiene.forbidden_terms.push("forbidden".to_owned());
        assert_eq!(
            validate_readme_name_isolation("# Demo\n\nThis is forbidden.\n", &hygiene),
            Err("readme-name-isolation".to_owned())
        );

        // Markdown headings, links, and relative target normalization
        let md = concat!(
            "~~~md\n# Ignored\n[ignored](a.md)\n~~~\n",
            "####### TooDeep\n",
            "#NoSpace\n",
            "# !!!\n",
            "## Keep_Me-1 ##\n",
            "[nested](https://ex.com/a(b)) [angle](<docs/a.md> \"title\") [empty]() [broken](unclosed\n",
        );
        let slugs = extract_markdown_heading_slugs(md);
        assert_eq!(slugs, ["keep_me-1".to_owned()].into_iter().collect());
        assert_eq!(
            extract_markdown_links(md),
            vec!["https://ex.com/a(b)".to_owned(), "docs/a.md".to_owned()]
        );

        assert_eq!(
            normalize_relative_repo_target("docs/a.md", "../README.md"),
            Some(PathBuf::from("README.md"))
        );
        assert_eq!(
            normalize_relative_repo_target("README.md", "./LICENSE"),
            Some(PathBuf::from("LICENSE"))
        );
        for bad_rel in ["", "/abs", "a\\b", "a\0b", "../escape", "."] {
            assert_eq!(normalize_relative_repo_target("README.md", bad_rel), None);
        }

        // parse_inventory_adrs edge cases
        assert_eq!(
            parse_inventory_adrs("[docs]\n"),
            Err("adr-inventory-drift".to_owned())
        );
        assert_eq!(
            parse_inventory_adrs("[docs]\nadrs = [\"docs/decisions/0001-a.md\"\n"),
            Err("adr-inventory-drift".to_owned())
        );
        assert_eq!(
            parse_inventory_adrs(
                "[docs]\nadrs = [\"docs/decisions/0001-a.md\", \"docs/decisions/0001-a.md\"]\n"
            ),
            Err("adr-inventory-drift".to_owned())
        );
        assert_eq!(
            parse_inventory_adrs("[docs]\nadrs = [\"../escape.md\"]\n"),
            Err("adr-inventory-drift".to_owned())
        );
    }

    #[test]
    fn filesystem_docs_status_adr_links_and_blocks_cover_all_branches() {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let unique = format!(
            "munio-docs-status-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let tmp = base.join(unique);
        let _ = fs::remove_dir_all(&tmp);
        let created = fs::create_dir_all(&tmp);
        assert!(created.is_ok());
        if created.is_err() {
            return;
        }

        // 1. ADR inventory checks
        let inv = "[docs]\nadrs = [\"docs/decisions/0001-core.md\"]\n";
        assert_eq!(
            validate_adr_inventory(&tmp, inv),
            Err("adr-inventory-drift".to_owned())
        );
        let decisions = tmp.join("docs/decisions");
        assert!(fs::create_dir_all(&decisions).is_ok());
        assert!(fs::write(decisions.join("README.md"), "# Index\n").is_ok());
        assert!(fs::write(decisions.join("123-short.md"), "# Short\n").is_ok());
        assert!(fs::write(decisions.join("0001-core.md"), "   \n").is_ok());
        assert_eq!(
            validate_adr_inventory(&tmp, inv),
            Err("adr-inventory-drift".to_owned())
        );
        assert!(fs::write(decisions.join("0001-core.md"), "# Core\n").is_ok());
        assert_eq!(validate_adr_inventory(&tmp, inv), Ok(()));
        assert!(fs::create_dir_all(decisions.join("0002-dir.md")).is_ok());
        assert_eq!(
            validate_adr_inventory(&tmp, inv),
            Err("adr-inventory-drift".to_owned())
        );
        let _ = fs::remove_dir_all(decisions.join("0002-dir.md"));
        assert!(fs::write(decisions.join("0002-extra.md"), "# Extra\n").is_ok());
        assert_eq!(
            validate_adr_inventory(&tmp, inv),
            Err("adr-inventory-drift".to_owned())
        );
        let _ = fs::remove_file(decisions.join("0002-extra.md"));

        // 2. Community doc links & repository-state.toml (must fail closed when absent)
        assert_eq!(
            load_repo_state_snapshot(&tmp),
            Err(format!("{REPO_STATE_ERR_PREFIX}unreadable"))
        );
        assert!(fs::create_dir_all(tmp.join("governance")).is_ok());
        assert!(
            fs::write(
                tmp.join("governance/repository-state.toml"),
                "has_discussions = true\nprivate_vulnerability_reporting = false\n"
            )
            .is_ok()
        );
        assert_eq!(
            load_repo_state_snapshot(&tmp),
            Ok(RepoStateSnapshot {
                has_discussions: true,
                private_vulnerability_reporting: false,
            })
        );
        assert!(
            fs::write(
                tmp.join("governance/repository-state.toml"),
                "has_discussions = false\nprivate_vulnerability_reporting = true\n"
            )
            .is_ok()
        );

        assert!(fs::write(tmp.join("LICENSE"), "custom").is_ok());
        assert!(
            fs::write(
                tmp.join("SECURITY.md"),
                "# Security\n\n[Mail](mailto:sec@example.com)\n"
            )
            .is_ok()
        );
        assert!(
            fs::write(
                tmp.join("CONTRIBUTING.md"),
                "# Contributing\n\n## Steps\n\n[Self](#steps)\n"
            )
            .is_ok()
        );
        assert!(
            fs::write(
                tmp.join("GOVERNANCE.md"),
                "# Governance\n\n[Contrib](CONTRIBUTING.md#steps)\n"
            )
            .is_ok()
        );
        assert!(fs::write(tmp.join("README.md"), "# Demo\n\n[License](LICENSE)\n").is_ok());
        assert!(
            fs::write(
                tmp.join("SUPPORT.md"),
                "# Support\n\n[Ext](https://example.com)\n"
            )
            .is_ok()
        );

        let default_state = RepoStateSnapshot {
            has_discussions: false,
            private_vulnerability_reporting: true,
        };
        assert_eq!(
            validate_community_doc_links(&tmp, "org/repo", None, default_state),
            Ok(())
        );
        // Discussions blocked when disabled, allowed when enabled
        let disc_md = "# Demo\n\n[Discuss](https://github.com/org/repo/discussions)\n";
        assert_eq!(
            validate_community_doc_links(&tmp, "org/repo", Some(disc_md), default_state),
            Err("doc-link-broken".to_owned())
        );
        assert_eq!(
            validate_community_doc_links(
                &tmp,
                "org/repo",
                Some(disc_md),
                RepoStateSnapshot {
                    has_discussions: true,
                    private_vulnerability_reporting: true,
                }
            ),
            Ok(())
        );
        // Advisories blocked when disabled, allowed when enabled
        let adv_md = "# Demo\n\n[Adv](https://github.com/org/repo/security/advisories/new)\n";
        assert_eq!(
            validate_community_doc_links(&tmp, "org/repo", Some(adv_md), default_state),
            Ok(())
        );
        assert_eq!(
            validate_community_doc_links(
                &tmp,
                "org/repo",
                Some(adv_md),
                RepoStateSnapshot {
                    has_discussions: false,
                    private_vulnerability_reporting: false,
                }
            ),
            Err("doc-link-broken".to_owned())
        );
        // Broken fragment / empty fragment / missing file / dir fragment / broken SUPPORT.md
        for broken in [
            "# Demo\n\n[Empty](#)\n",
            "# Demo\n\n[Miss](#nope)\n",
            "# Demo\n\n[MissFile](nope.md)\n",
            "# Demo\n\n[EmptyFrag](CONTRIBUTING.md#)\n",
            "# Demo\n\n[BadFrag](CONTRIBUTING.md#missing)\n",
            "# Demo\n\n[DirFrag](docs#steps)\n",
            "# Demo\n\n[Escape](../outside.md)\n",
        ] {
            assert_eq!(
                validate_community_doc_links(&tmp, "org/repo", Some(broken), default_state),
                Err("doc-link-broken".to_owned()),
                "expected failure for {broken}"
            );
        }
        assert!(fs::write(tmp.join("SUPPORT.md"), "# Support\n\n[Broken](nope.md)\n").is_ok());
        assert_eq!(
            validate_community_doc_links(&tmp, "org/repo", None, default_state),
            Err("doc-link-broken".to_owned())
        );
        let _ = fs::remove_file(tmp.join("SUPPORT.md"));

        // 3. build_rendered_blocks + execute_docs_status_with_inputs (Check/Write/maturity-base)
        assert!(fs::create_dir_all(tmp.join(".github/rulesets")).is_ok());
        assert!(fs::create_dir_all(tmp.join("ci")).is_ok());
        assert!(fs::create_dir_all(tmp.join("supply-chain")).is_ok());
        let cargo_toml = concat!(
            "[workspace]\nmembers = [\"crates/demo-core\"]\n",
            "[workspace.package]\nrepository = \"https://github.com/org/demo\"\n",
        );
        let crates_toml = concat!(
            "schema_version = 1\n",
            "[[crates]]\n",
            "package = \"demo-core\"\n",
            "path = \"crates/demo-core\"\n",
            "area = \"contracts\"\n",
            "role = \"library\"\n",
            "maturity = \"preview\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Core domain types\"\n",
            "limitations = \"\"\n",
        );
        let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let labels_json =
            fs::read_to_string(real_root.join(".github/labels.json")).unwrap_or_default();
        let changelog = "# Changelog\n\n## [Unreleased]\n\n- Promote `demo-core` maturity from `experimental` to `preview`.\n";
        let gates_toml = concat!(
            "[kani]\nmode = \"ci\"\nharnesses = [\"h1\"]\n",
            "[coverage.xtask_decisions]\nmin_line_percent = 95\nfiles = [\"xtask/src/cli.rs\"]\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.core_decisions]\nmin_line_percent = 90\nfiles = [\"crates/demo-core/src/lib.rs\"]\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.cli_surface]\nmin_line_percent = 90\nfiles = [\"crates/demo-core/src/lib.rs\"]\n",
        );
        assert!(fs::write(tmp.join("Cargo.toml"), cargo_toml).is_ok());
        assert!(
            fs::write(
                tmp.join("rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.100.1\"\n"
            )
            .is_ok()
        );
        assert!(fs::write(tmp.join("governance/crates.toml"), crates_toml).is_ok());
        assert!(fs::write(tmp.join(".github/labels.json"), labels_json).is_ok());
        assert!(fs::write(tmp.join("CHANGELOG.md"), changelog).is_ok());
        assert!(fs::write(tmp.join("governance/inventory.toml"), inv).is_ok());
        assert!(fs::write(tmp.join("ci/gates.toml"), gates_toml).is_ok());
        assert!(
            fs::write(
                tmp.join(".github/rulesets/branches.json"),
                r#"{"rules":[]}"#
            )
            .is_ok()
        );
        assert!(fs::write(tmp.join("deny.toml"), "[licenses]\nallow = [\"MIT\"]\n").is_ok());
        assert!(fs::write(tmp.join("supply-chain/config.toml"), "").is_ok());
        assert!(fs::write(tmp.join("governance/exceptions.toml"), "").is_ok());
        let seed_readme = concat!(
            "# Demo\n\n",
            "<!-- BEGIN GENERATED: badges (source: rust-toolchain.toml) -->\nold\n<!-- END GENERATED: badges -->\n\n",
            "<!-- BEGIN GENERATED: release-status (source: CHANGELOG.md) -->\nold\n<!-- END GENERATED: release-status -->\n\n",
            "<!-- BEGIN GENERATED: crate-table (source: governance/crates.toml) -->\nold\n<!-- END GENERATED: crate-table -->\n\n",
            "<!-- BEGIN GENERATED: assurance (sources: ci/gates.toml) -->\nold\n<!-- END GENERATED: assurance -->\n\n",
            "<!-- BEGIN GENERATED: releases (source: CHANGELOG.md) -->\nold\n<!-- END GENERATED: releases -->\n",
        );
        assert!(fs::write(tmp.join("README.md"), seed_readme).is_ok());

        let norm_tmp = tmp.to_string_lossy().replace('\\', "/");
        let meta_json = format!(
            r#"{{"workspace_root":"{norm_tmp}","workspace_members":["demo-core 0.1.0"],"packages":[{{"id":"demo-core 0.1.0","name":"demo-core","manifest_path":"{norm_tmp}/crates/demo-core/Cargo.toml"}}]}}"#
        );
        // Check detects drift
        assert_eq!(
            validate_docs_status(&tmp, &meta_json, &empty_hygiene(), "1.100.1", 0, None, None,),
            Err("readme-generated-block-drift".to_owned())
        );
        // Reject mutually exclusive maturity_base + maturity_base_rev
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Check,
                Some("base-crates.toml"),
                Some("HEAD"),
                false,
            ),
            Err("conflicting-maturity-base-flags".to_owned())
        );
        // Reject --write with --require-release-evidence
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Write,
                None,
                None,
                true,
            ),
            Err("require-release-evidence-requires-check".to_owned())
        );
        // Write reconciles README.md atomically
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Write,
                None,
                None,
                false,
            ),
            Ok(())
        );
        // Check now passes with relative and absolute maturity_base documented in CHANGELOG
        let base_crates = tmp.join("base-crates.toml");
        assert!(
            fs::write(
                &base_crates,
                crates_toml.replace("maturity = \"preview\"", "maturity = \"experimental\"")
            )
            .is_ok()
        );
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Check,
                Some("base-crates.toml"),
                None,
                false,
            ),
            Ok(())
        );
        // Absolute maturity_base paths must fail closed (confined repository-relative paths only)
        let abs_base = base_crates.to_string_lossy().into_owned();
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Check,
                Some(&abs_base),
                None,
                false,
            ),
            Err(
                "maturity-base-unreadable: path must be a regular file inside repository"
                    .to_owned()
            )
        );
        // Escaping or missing maturity_base file fails
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Check,
                Some("../outside.toml"),
                None,
                false,
            ),
            Err(
                "maturity-base-unreadable: path must be a regular file inside repository"
                    .to_owned()
            )
        );
        assert_eq!(
            execute_docs_status_with_inputs(
                &tmp,
                &meta_json,
                &empty_hygiene(),
                "1.100.1",
                0,
                DocsStatusMode::Check,
                Some("nonexistent.toml"),
                None,
                false,
            ),
            Err(
                "maturity-base-unreadable: path must be a regular file inside repository"
                    .to_owned()
            )
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Symlinks must be rejected across optional docs, repo-state, links, ADRs, and maturity-base
            let outside_file = base.join(format!("munio-outside-{}.md", std::process::id()));
            let _ = fs::write(&outside_file, "# Outside\n");
            let sym_support = tmp.join("SUPPORT.md");
            let _ = fs::remove_file(&sym_support);
            if symlink(&outside_file, &sym_support).is_ok() {
                assert_eq!(
                    validate_community_doc_links(&tmp, "org/repo", None, default_state),
                    Err("doc-link-broken".to_owned())
                );
                let _ = fs::remove_file(&sym_support);
            }
            let sym_state = tmp.join("governance/repository-state.toml");
            let _ = fs::remove_file(&sym_state);
            if symlink(&outside_file, &sym_state).is_ok() {
                assert_eq!(
                    load_repo_state_snapshot(&tmp),
                    Err(format!("{REPO_STATE_ERR_PREFIX}unreadable"))
                );
                let _ = fs::remove_file(&sym_state);
            }
            let sym_link_target = tmp.join("linked.md");
            if symlink(&outside_file, &sym_link_target).is_ok() {
                assert_eq!(
                    validate_community_doc_links(
                        &tmp,
                        "org/repo",
                        Some("# Demo\n\n[Out](linked.md)\n"),
                        default_state,
                    ),
                    Err("doc-link-broken".to_owned())
                );
                let _ = fs::remove_file(&sym_link_target);
            }
            let sym_adr = decisions.join("0099-sym.md");
            if symlink(&outside_file, &sym_adr).is_ok() {
                assert_eq!(
                    validate_adr_inventory(&tmp, inv),
                    Err("adr-inventory-drift".to_owned())
                );
                let _ = fs::remove_file(&sym_adr);
            }
            let sym_base = tmp.join("sym-base.toml");
            if symlink(&base_crates, &sym_base).is_ok() {
                assert_eq!(
                    read_maturity_base_file(&tmp, "sym-base.toml"),
                    Err(
                        "maturity-base-unreadable: path must be a regular file inside repository"
                            .to_owned()
                    )
                );
                let sym_base_abs = sym_base.to_string_lossy().into_owned();
                assert_eq!(
                    read_maturity_base_file(&tmp, &sym_base_abs),
                    Err(
                        "maturity-base-unreadable: path must be a regular file inside repository"
                            .to_owned()
                    )
                );
                let _ = fs::remove_file(&sym_base);
            }
            let outside_dir = base.join(format!("munio-outside-dir-{}", std::process::id()));
            let _ = fs::create_dir_all(&outside_dir);
            let _ = fs::write(outside_dir.join("base.toml"), crates_toml);
            let sym_dir = tmp.join("sym-dir");
            if symlink(&outside_dir, &sym_dir).is_ok() {
                assert_eq!(
                    read_maturity_base_file(&tmp, "sym-dir/base.toml"),
                    Err(
                        "maturity-base-unreadable: path must be a regular file inside repository"
                            .to_owned()
                    )
                );
                let _ = fs::remove_file(&sym_dir);
            }
            let _ = fs::remove_dir_all(&outside_dir);
            let _ = fs::remove_file(&outside_file);
        }

        let _ = fs::remove_dir_all(&tmp);

        // 4. Exercise run_docs_status in-process against the live repository root (including HEAD
        //    rev when `.git` is present; stripped mutation-test scratch copies omit `.git` and must
        //    fail closed with `git-repository-not-found`).
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(repo_root) = manifest_dir.parent() {
            assert_eq!(
                run_docs_status(repo_root, DocsStatusMode::Check, None, None, false),
                Ok(())
            );
            assert_eq!(
                run_docs_status(repo_root, DocsStatusMode::Check, None, None, true),
                Err("release-evidence-missing".to_owned())
            );
            let head_expected = if repo_root.join(".git").exists() {
                Ok(())
            } else {
                Err("git-repository-not-found".to_owned())
            };
            assert_eq!(
                run_docs_status(repo_root, DocsStatusMode::Check, None, Some("HEAD"), false),
                head_expected
            );
        }
    }

    #[test]
    fn mutant_killing_boundary_assertions_cover_every_predicate_and_loop() {
        // 1. Complete [[crates]] with duplicate key or unknown key
        let complete_crate = concat!(
            "schema_version = 1\n",
            "[[crates]]\n",
            "package = \"demo-core\"\n",
            "path = \"crates/demo-core\"\n",
            "area = \"contracts\"\n",
            "role = \"library\"\n",
            "maturity = \"unassessed\"\n",
            "since = \"unreleased\"\n",
            "summary = \"Core types\"\n",
        );
        assert_eq!(
            parse_crate_registry(&format!("{complete_crate}package = \"dup\"\n")),
            Err("crate-registry-invalid: unknown or duplicate field".to_owned())
        );
        assert_eq!(
            parse_crate_registry(&format!("{complete_crate}extra = \"nope\"\n")),
            Err("crate-registry-invalid: unknown or duplicate field".to_owned())
        );

        // 2. Exact MAX_SUMMARY_CHARS (80) and MAX_LIMITATIONS_CHARS (120) pass
        let mut exact_bounds = match parse_crate_registry(complete_crate) {
            Ok(r) => r,
            Err(_) => return,
        };
        exact_bounds.crates[0].summary = "s".repeat(MAX_SUMMARY_CHARS);
        exact_bounds.crates[0].limitations = "l".repeat(MAX_LIMITATIONS_CHARS);
        let areas = sample_areas();
        let released: BTreeSet<String> = BTreeSet::new();
        assert_eq!(
            validate_crate_registry_entries(
                &exact_bounds,
                &areas,
                &released,
                &empty_hygiene(),
                "demo"
            ),
            Ok(())
        );

        // 3. validate_registry_matches_workspace length and uniqueness edges
        let two_entry_reg = match parse_crate_registry(sample_registry_toml()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let two_order = vec!["crates/demo-core".to_owned(), "xtask".to_owned()];
        let three_meta: BTreeMap<String, String> = [
            ("crates/demo-core".to_owned(), "demo-core".to_owned()),
            ("xtask".to_owned(), "xtask".to_owned()),
            ("crates/extra".to_owned(), "extra".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            validate_registry_matches_workspace(&two_entry_reg, &two_order, &three_meta),
            Err("crate-registry-drift".to_owned())
        );
        let two_meta: BTreeMap<String, String> = [
            ("crates/demo-core".to_owned(), "demo-core".to_owned()),
            ("xtask".to_owned(), "xtask".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            validate_registry_matches_workspace(&exact_bounds, &two_order, &two_meta),
            Err("crate-registry-drift".to_owned())
        );
        // Duplicate package where metadata also matches both paths
        let mut dup_pkg_reg = two_entry_reg.clone();
        dup_pkg_reg.crates[1].package = "demo-core".to_owned();
        let dup_pkg_meta: BTreeMap<String, String> = [
            ("crates/demo-core".to_owned(), "demo-core".to_owned()),
            ("xtask".to_owned(), "demo-core".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            validate_registry_matches_workspace(&dup_pkg_reg, &two_order, &dup_pkg_meta),
            Err("crate-registry-drift".to_owned())
        );
        // Duplicate path in registry + member_order with distinct package names
        let mut dup_path_reg = two_entry_reg;
        dup_path_reg.crates[1].path = "crates/demo-core".to_owned();
        let dup_path_order = vec!["crates/demo-core".to_owned(), "crates/demo-core".to_owned()];
        assert_eq!(
            validate_registry_matches_workspace(&dup_path_reg, &dup_path_order, &two_meta),
            Err("crate-registry-drift".to_owned())
        );

        // 4. is_numbered_adr_filename exact boundaries
        assert!(!is_numbered_adr_filename("0001-.md"));
        assert!(!is_numbered_adr_filename("0001_bad.md"));
        assert!(is_numbered_adr_filename("0001-a.md"));

        // 5. extract_repo_slug invalid org
        assert_eq!(
            extract_repo_slug(
                "[workspace.package]\nrepository = \"https://github.com/bad$org/repo\"\n"
            ),
            Err(REPO_SLUG_INVALID_ERR.to_owned())
        );

        // 6. extract_postgres_majors_from_ci empty, duplicate, and non-digit filtering
        let ci_pg = concat!(
            "jobs:\n",
            "  postgres-rls-conformance-matrix:\n",
            "    strategy:\n",
            "      matrix:\n",
            "        include:\n",
            "          - pg_version: \"\"\n",
            "          - pg_version: \"18\"\n",
            "          - pg_version: \"18\"\n",
            "          - pg_version: \"latest\"\n",
            "  postgres-rls-conformance:\n",
            "    name: PostgreSQL RLS Conformance\n",
            "    needs: [postgres-rls-conformance-matrix]\n",
            "    if: always()\n",
        );
        assert_eq!(
            extract_postgres_majors_from_ci(ci_pg),
            vec!["18".to_owned()]
        );

        // 7. ci_enforces_main_and_daily_mutation_sweeps with top-level comment inside on:
        let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
        let ci_comment_on = concat!(
            "on:\n",
            "  push:\n",
            "    branches: [main]\n",
            "# scheduled nightly\n",
            "  schedule:\n",
            "    - cron: '0 3 * * *'\n",
            "jobs:\n",
            "  mutation-plan:\n",
            "    runs-on: ubuntu-24.04\n",
            "  mutation-shards:\n",
            "    needs: [mutation-plan]\n",
            "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
            "  coverage-and-mutants:\n",
            "    name: Coverage & Mutation Gates\n",
            "    needs: [mutation-plan, mutation-shards]\n",
            "    if: always()\n",
        );
        assert!(ci_enforces_main_and_daily_mutation_sweeps(
            ci_comment_on,
            cov_mut_ruleset
        ));

        // 8. parse_markdown_destination and reference definition edge cases
        assert_eq!(
            parse_markdown_destination("<docs/a b.md> \"t\""),
            Some("docs/a b.md")
        );
        assert_eq!(parse_markdown_destination("<unclosed"), None);
        assert_eq!(parse_markdown_destination("<>"), None);
        assert_eq!(parse_markdown_destination("   "), None);
        assert_eq!(
            parse_markdown_reference_definition("[a[b]]: docs/a.md"),
            None
        );
        assert_eq!(parse_markdown_reference_definition("[ ]: docs/a.md"), None);
        assert_eq!(
            extract_markdown_links("Not autolink <http://bad space.example> or <ftp://x.example>"),
            Vec::<String>::new()
        );

        // 9. rewrite_generated_blocks CRLF-only and missing-trailing-newline-only rejections
        let blocks = RenderedBlocks {
            badges: "b".to_owned(),
            release_status: "rs".to_owned(),
            crate_table: "ct".to_owned(),
            assurance: "as".to_owned(),
            releases: "rel".to_owned(),
        };
        let valid_readme = concat!(
            "# Demo\n",
            "<!-- BEGIN GENERATED: badges (x) -->\nb\n<!-- END GENERATED: badges -->\n",
            "<!-- BEGIN GENERATED: release-status (x) -->\nrs\n<!-- END GENERATED: release-status -->\n",
            "<!-- BEGIN GENERATED: crate-table (x) -->\nct\n<!-- END GENERATED: crate-table -->\n",
            "<!-- BEGIN GENERATED: assurance (x) -->\nas\n<!-- END GENERATED: assurance -->\n",
            "<!-- BEGIN GENERATED: releases (x) -->\nrel\n<!-- END GENERATED: releases -->\n",
        );
        assert_eq!(
            rewrite_generated_blocks(&valid_readme.replace('\n', "\r\n"), &blocks),
            Err("readme-generated-block-drift".to_owned())
        );
        assert_eq!(
            rewrite_generated_blocks(valid_readme.trim_end_matches('\n'), &blocks),
            Err("readme-generated-block-drift".to_owned())
        );

        // 10. strip_markdown_link_targets direct assertions
        assert_eq!(
            strip_markdown_link_targets("[text](https://example.com/demo(1)(2)) after"),
            "[text]() after"
        );
        assert_eq!(strip_markdown_link_targets("plain ] text"), "plain ] text");
        assert_eq!(
            strip_markdown_link_targets("[a](x) and [b](y(z))"),
            "[a]() and [b]()"
        );

        // 11. Second H1 with product name must be rejected
        assert_eq!(
            validate_readme_name_isolation("# Demo\n\n# Demo\n", &empty_hygiene()),
            Err("readme-name-isolation".to_owned())
        );

        // 12. Heading level 6 is accepted
        assert!(extract_markdown_heading_slugs("###### Level Six\n").contains("level-six"));

        // 13. extract_markdown_links with nested parens, inline code, and plain ]
        assert_eq!(
            extract_markdown_links("[a](x) [b](y(z)) `[c](w)` plain ] text"),
            vec!["x".to_owned(), "y(z)".to_owned()]
        );

        // 14. normalize_relative_repo_target rejects empty link from nested doc
        assert_eq!(normalize_relative_repo_target("docs/a.md", ""), None);

        // 15-17. Filesystem tests for advisories/issues, readme_override vs disk, and build_rendered_blocks
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let tmp = base.join(format!("munio-docs-status-mut-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        if fs::create_dir_all(tmp.join(".github/rulesets")).is_err()
            || fs::create_dir_all(tmp.join(".github/workflows")).is_err()
            || fs::create_dir_all(tmp.join("ci")).is_err()
            || fs::create_dir_all(tmp.join("supply-chain")).is_err()
            || fs::create_dir_all(tmp.join("governance")).is_err()
        {
            return;
        }
        let no_pvr = RepoStateSnapshot {
            has_discussions: false,
            private_vulnerability_reporting: false,
        };
        assert_eq!(
            validate_single_doc_links(
                &tmp,
                "README.md",
                "[Issues](https://github.com/org/repo/issues)\n",
                "org/repo",
                no_pvr,
            ),
            Ok(())
        );
        assert_eq!(
            validate_single_doc_links(
                &tmp,
                "README.md",
                "[Adv](https://github.com/org/repo/security/advisories)\n",
                "org/repo",
                no_pvr,
            ),
            Err("doc-link-broken".to_owned())
        );

        // Disk README.md is broken while override is valid -> override must apply ONLY to README.md
        assert!(
            fs::write(
                tmp.join("LICENSE"),
                "a".repeat(CANONICAL_APACHE_2_LICENSE_LEN)
            )
            .is_ok()
        );
        assert!(fs::write(tmp.join("README.md"), "# Demo\n\n[Broken](nope.md)\n").is_ok());
        assert!(fs::write(tmp.join("SECURITY.md"), "# Security\n").is_ok());
        assert!(fs::write(tmp.join("CONTRIBUTING.md"), "# Contributing\n").is_ok());
        assert!(fs::write(tmp.join("GOVERNANCE.md"), "# Governance\n").is_ok());
        assert_eq!(
            validate_community_doc_links(
                &tmp,
                "org/repo",
                Some("# Demo\n\n[License](LICENSE)\n"),
                RepoStateSnapshot {
                    has_discussions: false,
                    private_vulnerability_reporting: true,
                },
            ),
            Ok(())
        );

        // build_rendered_blocks: fake 11357-byte LICENSE, 0% coverage floors, zero-survivor combinations, Kani check
        let cargo_toml = "[workspace.package]\nrepository = \"https://github.com/org/demo\"\n";
        let gates_zero_cov = concat!(
            "[coverage.xtask_decisions]\n",
            "paths = [\"xtask/src/cli.rs\"]\n",
            "minimum_line_percent_per_file = 0\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.core_decisions]\n",
            "paths = [\"crates/demo-core/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 0\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.cli_surface]\n",
            "paths = [\"crates/demo-core/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 0\n",
        );
        assert!(fs::write(tmp.join("ci/gates.toml"), gates_zero_cov).is_ok());
        assert!(
            fs::write(
                tmp.join(".github/rulesets/branches.json"),
                r#"{"rules":[]}"#
            )
            .is_ok()
        );
        assert!(fs::write(tmp.join("deny.toml"), "[licenses]\nallow = [\"MIT\"]\n").is_ok());
        assert!(fs::write(tmp.join("supply-chain/config.toml"), "").is_ok());
        assert!(fs::write(tmp.join("governance/exceptions.toml"), "").is_ok());

        let built_no_ci = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        );
        assert!(built_no_ci.is_ok());
        if let Ok((_, blocks)) = built_no_ci {
            assert!(!blocks.badges.contains("Apache--2.0"));
            assert!(!blocks.assurance.contains("line coverage"));
            assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
        }

        // Now add ci.yml with push + schedule + active mutation pair, but gates with 1 surviving mutant -> still omitted
        assert!(
            fs::write(
                tmp.join(".github/workflows/ci.yml"),
                concat!(
                    "on:\n",
                    "  push:\n",
                    "    branches: [main]\n",
                    "  schedule:\n",
                    "    - cron: '0 3 * * *'\n",
                    "jobs:\n",
                    "  mutation-plan:\n",
                    "    runs-on: ubuntu-24.04\n",
                    "  mutation-shards:\n",
                    "    needs: [mutation-plan]\n",
                    "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
                    "  coverage-and-mutants:\n",
                    "    name: Coverage & Mutation Gates\n",
                    "    needs: [mutation-plan, mutation-shards]\n",
                    "    if: always()\n",
                )
            )
            .is_ok()
        );
        let gates_non_zero_mut = gates_zero_cov
            .replace(
                "minimum_line_percent_per_file = 0",
                "minimum_line_percent_per_file = 95",
            )
            .replace(
                "maximum_surviving_viable_non_equivalent_mutants_per_file = 0",
                "maximum_surviving_viable_non_equivalent_mutants_per_file = 1",
            );
        assert!(fs::write(tmp.join("ci/gates.toml"), &gates_non_zero_mut).is_ok());
        let built_non_zero_mut = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        );
        assert!(built_non_zero_mut.is_ok());
        if let Ok((_, blocks)) = built_non_zero_mut {
            // Without active CI coverage-check + ruleset enforcement, coverage claims are omitted.
            assert!(!blocks.assurance.contains("line coverage"));
            assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
            assert!(!blocks.assurance.contains("cargo-deny"));
        }

        // Now add active coverage + supply-chain CI jobs and ruleset contexts -> both rendered.
        assert!(
            fs::write(
                tmp.join("deny.toml"),
                "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = []\n"
            )
            .is_ok()
        );
        assert!(
            fs::write(
                tmp.join(".github/rulesets/branches.json"),
                r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"},{"context":"Supply-Chain Gates"}]}}]}"#
            )
            .is_ok()
        );
        assert!(
            fs::write(
                tmp.join(".github/workflows/ci.yml"),
                concat!(
                    "on:\n",
                    "  push:\n",
                    "    branches: [main]\n",
                    "  schedule:\n",
                    "    - cron: '0 3 * * *'\n",
                    "jobs:\n",
                    "  coverage-check:\n",
                    "    runs-on: ubuntu-24.04\n",
                    "    steps:\n",
                    "      - name: Enforce coverage\n",
                    "        run: |\n",
                    "          set -euo pipefail\n",
                    "          cargo xtask verify-coverage\n",
                    "  mutation-plan:\n",
                    "    runs-on: ubuntu-24.04\n",
                    "  mutation-shards:\n",
                    "    needs: [mutation-plan]\n",
                    "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
                    "  coverage-and-mutants:\n",
                    "    name: Coverage & Mutation Gates\n",
                    "    needs: [coverage-check, mutation-plan, mutation-shards]\n",
                    "    if: always()\n",
                    "  supply-chain:\n",
                    "    name: Supply-Chain Gates\n",
                    "    runs-on: ubuntu-24.04\n",
                    "    steps:\n",
                    "      - run: cargo deny --locked --offline --all-features check\n",
                    "      - run: cargo vet --locked\n",
                )
            )
            .is_ok()
        );
        let built_enforced = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        );
        assert!(built_enforced.is_ok());
        if let Ok((_, blocks)) = built_enforced {
            assert!(
                blocks
                    .assurance
                    .contains("at least 95 % for declared decision files")
            );
            assert!(
                blocks
                    .assurance
                    .contains("at least 95 % for the CLI surface")
            );
            assert!(blocks.assurance.contains("cargo-deny"));
            assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
        }

        // Coverage floors of 0%, mismatched decision floors, and non-Apache deny.toml while
        // CI supply-chain gate is active must all omit their corresponding assurance claims.
        assert!(fs::write(tmp.join("ci/gates.toml"), gates_zero_cov).is_ok());
        assert!(fs::write(tmp.join("deny.toml"), "[licenses]\nallow = [\"MIT\"]\n").is_ok());
        if let Ok((_, blocks)) = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        ) {
            assert!(!blocks.assurance.contains("line coverage"));
            assert!(!blocks.assurance.contains("for declared decision files"));
            assert!(!blocks.assurance.contains("for the CLI surface"));
            assert!(!blocks.assurance.contains("cargo-deny"));
        }
        let mismatched_gates = gates_non_zero_mut.replacen(
            "minimum_line_percent_per_file = 95",
            "minimum_line_percent_per_file = 90",
            1,
        );
        assert!(fs::write(tmp.join("ci/gates.toml"), &mismatched_gates).is_ok());
        if let Ok((_, blocks)) = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        ) {
            assert!(!blocks.assurance.contains("for declared decision files"));
            assert!(
                blocks
                    .assurance
                    .contains("at least 95 % for the CLI surface")
            );
        }

        // Now use real ci/gates.toml with empty ruleset -> Kani and mutation claims omitted;
        // with Coverage & Mutation Gates ruleset -> mutation claim included; with Kani ruleset
        // + ci.yml Kani job -> Kani included.
        assert!(
            fs::write(
                tmp.join(".github/rulesets/branches.json"),
                r#"{"rules":[]}"#
            )
            .is_ok()
        );
        let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if let Ok(real_gates) = fs::read_to_string(real_root.join("ci/gates.toml")) {
            assert!(fs::write(tmp.join("ci/gates.toml"), &real_gates).is_ok());
            if let Ok((_, blocks)) = build_rendered_blocks(
                &tmp,
                cargo_toml,
                &exact_bounds,
                "# Changelog\n",
                "1.100.1",
                0,
                false,
            ) {
                assert!(!blocks.assurance.contains("bounded Kani harnesses"));
                assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
            }
            assert!(
                fs::write(
                    tmp.join(".github/rulesets/branches.json"),
                    r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"},{"context":"Bounded Kani Formal Verification"}]}}]}"#
                )
                .is_ok()
            );
            if let Ok((_, blocks)) = build_rendered_blocks(
                &tmp,
                cargo_toml,
                &exact_bounds,
                "# Changelog\n",
                "1.100.1",
                0,
                false,
            ) {
                assert!(!blocks.assurance.contains("bounded Kani harnesses"));
                assert!(blocks.assurance.contains("Zero surviving viable mutants"));
            }
            assert!(
                fs::write(
                    tmp.join(".github/workflows/ci.yml"),
                    concat!(
                        "on:\n",
                        "  pull_request:\n",
                        "  push:\n",
                        "    branches: [main]\n",
                        "  schedule:\n",
                        "    - cron: '0 3 * * *'\n",
                        "jobs:\n",
                        "  kani-proofs-matrix:\n",
                        "    runs-on: ubuntu-24.04\n",
                        "  kani-proofs:\n",
                        "    name: Bounded Kani Formal Verification\n",
                        "    needs: [kani-proofs-matrix]\n",
                        "    if: always()\n",
                    )
                )
                .is_ok()
            );
            if let Ok((_, blocks)) = build_rendered_blocks(
                &tmp,
                cargo_toml,
                &exact_bounds,
                "# Changelog\n",
                "1.100.1",
                0,
                false,
            ) {
                assert!(blocks.assurance.contains("bounded Kani harnesses"));
            }
        }

        // extract_repo_slug with underscore and dot segments
        assert_eq!(
            extract_repo_slug(
                "[workspace.package]\nrepository = \"https://github.com/anattix_org/munio.rs\"\n"
            )
            .as_deref(),
            Ok("anattix_org/munio.rs")
        );
        // ci_enforces_main_and_daily_mutation_sweeps must ignore 4-space nested keys under push:
        assert!(!ci_enforces_main_and_daily_mutation_sweeps(
            "on:\n  push:\n    schedule:\n",
            cov_mut_ruleset
        ));

        // Markdown reference definitions: single '[' or single ']' in label must fail closed
        assert_eq!(
            parse_markdown_reference_definition("[a[b]: https://example.com"),
            None
        );
        assert_eq!(
            parse_markdown_reference_definition("[a]b]: https://example.com"),
            None
        );

        // Autolink advance (+= rel_close + 2): a trailing backtick inside the autolink catches
        // under-advance (toggling inline code) and over-advance (skipping the following link).
        assert_eq!(
            extract_markdown_links("p <https://a.example/`>[b](c.md)"),
            vec!["https://a.example/`".to_owned(), "c.md".to_owned()]
        );

        // Reference link with multi-char label (>2 bytes) followed immediately by an inline link
        // or `(tail.md)` (which distinguishes full-reference matching from shortcut fallback),
        // plus backtick-containing reference label rejected despite matching ref_defs entry.
        assert_eq!(
            extract_markdown_links(
                "[text]: docs/wrong.md\n[longref]: docs/guide.md\n[text][longref][tail](tail.md)\n"
            ),
            vec!["docs/guide.md".to_owned(), "tail.md".to_owned()]
        );
        assert_eq!(
            extract_markdown_links("[longref]: docs/guide.md\n[text][longref](tail.md)\n"),
            vec!["docs/guide.md".to_owned()]
        );
        assert_eq!(
            extract_markdown_links("[a`b]: https://example.com\n[text][a`b]\n"),
            Vec::<String>::new()
        );

        // TempFileGuard: armed guard deletes on drop; disarmed guard preserves file on drop
        let armed_file = tmp.join("armed.tmp");
        assert!(fs::write(&armed_file, "x").is_ok());
        {
            let _guard = TempFileGuard::new(armed_file.clone());
        }
        assert!(!armed_file.exists());

        let disarmed_file = tmp.join("disarmed.tmp");
        assert!(fs::write(&disarmed_file, "x").is_ok());
        {
            let mut guard = TempFileGuard::new(disarmed_file.clone());
            guard.disarm();
        }
        assert!(disarmed_file.exists());
        let _ = fs::remove_file(&disarmed_file);

        // write_readme_atomically_with_seq retries past AlreadyExists collisions
        let collision_path = tmp.join(format!(".README.md.xtask-tmp-{}-0", std::process::id()));
        assert!(fs::write(&collision_path, "stale").is_ok());
        let local_seq = AtomicU64::new(0);
        assert_eq!(
            write_readme_atomically_with_seq(&tmp, "# Atomic\n", &local_seq),
            Ok(())
        );
        assert_eq!(
            fs::read_to_string(tmp.join("README.md")).ok().as_deref(),
            Some("# Atomic\n")
        );
        let _ = fs::remove_file(&collision_path);

        // On Unix, atomic README rewrites must preserve both tighter (0o600) and wider-than-umask
        // (0o666) file modes without widening permissions or dropping mode bits.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

            let readme_path = tmp.join("README.md");
            let _ = fs::remove_file(&readme_path);
            let tight = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&readme_path);
            assert!(tight.is_ok());
            drop(tight);
            assert_eq!(
                write_readme_atomically_with_seq(&tmp, "# Tight\n", &local_seq),
                Ok(())
            );
            let tight_mode = fs::metadata(&readme_path)
                .ok()
                .map(|m| m.permissions().mode() & 0o777);
            assert_eq!(tight_mode, Some(0o600));

            match fs::set_permissions(&readme_path, fs::Permissions::from_mode(0o666)) {
                Ok(()) => {
                    assert_eq!(
                        write_readme_atomically_with_seq(&tmp, "# Wide\n", &local_seq),
                        Ok(())
                    );
                    let wide_mode = fs::metadata(&readme_path)
                        .ok()
                        .map(|m| m.permissions().mode() & 0o777);
                    assert_eq!(wide_mode, Some(0o666));
                }
                Err(err) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                }
            }
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn commonmark_fences_links_routes_limitations_and_ci_pairs_cover_every_branch() {
        // 1. CommonMark fenced code block state machine
        assert_eq!(
            parse_code_fence_open("   ```rust"),
            Some(CodeFenceState { ch: b'`', len: 3 })
        );
        assert_eq!(parse_code_fence_open("    ```rust"), None);
        assert_eq!(parse_code_fence_open("``rust"), None);
        assert_eq!(parse_code_fence_open("```bad`info"), None);
        assert_eq!(
            parse_code_fence_open("~~~~info`ok"),
            Some(CodeFenceState { ch: b'~', len: 4 })
        );
        let fence = CodeFenceState { ch: b'`', len: 4 };
        assert!(!is_code_fence_close("```", fence));
        assert!(!is_code_fence_close("~~~~", fence));
        assert!(!is_code_fence_close("    ````", fence));
        assert!(!is_code_fence_close("```` trailing", fence));
        assert!(is_code_fence_close("   `````   ", fence));

        // Markers inside fenced code blocks in prose do not trigger generated-block rewrite
        let blocks = RenderedBlocks {
            badges: "b".to_owned(),
            release_status: "rs".to_owned(),
            crate_table: "ct".to_owned(),
            assurance: "as".to_owned(),
            releases: "rel".to_owned(),
        };
        let readme_with_fenced_marker = concat!(
            "# Demo\n",
            "````md\n",
            "```sh\n",
            "<!-- BEGIN GENERATED: badges (source: fake) -->\n",
            "<!-- END GENERATED: badges -->\n",
            "```\n",
            "````\n",
            "<!-- BEGIN GENERATED: badges (source: x) -->\nold\n<!-- END GENERATED: badges -->\n",
            "<!-- BEGIN GENERATED: release-status (source: x) -->\nold\n<!-- END GENERATED: release-status -->\n",
            "<!-- BEGIN GENERATED: crate-table (source: x) -->\nold\n<!-- END GENERATED: crate-table -->\n",
            "<!-- BEGIN GENERATED: assurance (source: x) -->\nold\n<!-- END GENERATED: assurance -->\n",
            "<!-- BEGIN GENERATED: releases (source: x) -->\nold\n<!-- END GENERATED: releases -->\n",
        );
        let rewritten = rewrite_generated_blocks(readme_with_fenced_marker, &blocks);
        assert!(rewritten.is_ok());
        if let Ok(out) = rewritten {
            assert!(out.contains("<!-- BEGIN GENERATED: badges (source: fake) -->"));
            assert!(out.contains("\nb\n"));
        }

        // 4-backtick outer fence containing a 3-backtick inner fence hides headings, links, and prose
        let nested_fence_md = concat!(
            "# Demo\n\n",
            "````md\n",
            "```sh\n",
            "Demo inside nested fence\n",
            "# Hidden Heading\n",
            "[hidden](missing.md)\n",
            "```\n",
            "Still inside outer fence: Demo and [still-hidden](missing2.md)\n",
            "````\n",
            "## Visible Heading\n",
            "[visible](ok.md)\n",
        );
        assert_eq!(
            validate_readme_name_isolation(nested_fence_md, &empty_hygiene()),
            Ok(())
        );
        let slugs = extract_markdown_heading_slugs(nested_fence_md);
        assert!(slugs.contains("visible-heading"));
        assert!(!slugs.contains("hidden-heading"));
        assert_eq!(
            extract_markdown_links(nested_fence_md),
            vec!["ok.md".to_owned()]
        );

        // 2. CommonMark inline links: backslash escapes, multi-backtick spans, unmatched backticks,
        //    multi-line links & ref links, optional titles, and blank-line resets.
        let complex_md = concat!(
            "Unmatched ` backtick before [real](docs/real.md)\n",
            "Multi-backtick ``[ignored](docs/ignored.md)`` and [esc\\]text](docs/esc\\)path.md \"tit\\\"le\")\n",
            "Single title [s](docs/s.md 'o\\'k') and paren title [p](docs/p.md (t\\)ok))\n",
            "Multi-line [split\nlabel](docs/multi.md\n  \"multiline title\")\n",
            "Blank line [not\n\na link](docs/blank.md)\n",
            "Multi-line ref [ref\nlabel][my ref]\n",
            "Newline in dest [bad](docs/\nnewline.md) and unclosed title [bad2](docs/x.md \"unclosed)\n",
            "Angle [ang](<docs/a\\>b.md> \"t\") and unclosed angle [bad3](<docs/a.md)\n",
            "\n[my ref]: docs/ref-target.md\n",
        );
        assert_eq!(
            extract_markdown_links(complex_md),
            vec![
                "docs/real.md".to_owned(),
                "docs/esc)path.md".to_owned(),
                "docs/s.md".to_owned(),
                "docs/p.md".to_owned(),
                "docs/multi.md".to_owned(),
                "docs/ref-target.md".to_owned(),
                "docs/a>b.md".to_owned(),
            ]
        );
        assert_eq!(skip_optional_markdown_ws(b"  \n\n  x", 0), None);
        assert_eq!(skip_optional_markdown_ws(b"  \n  x", 0), Some(5));
        assert_eq!(parse_inline_link_title(b"\"a\n\nb\"", 0), None);
        assert_eq!(parse_inline_link_title(b"\"a\nb\"", 0), Some(5));
        assert_eq!(parse_inline_link_title(b"\"a\\\"b\"x", 0), Some(6));
        assert_eq!(parse_inline_link_title(b"(a(b))", 0), None);
        assert_eq!(parse_inline_link_title(b"plain", 0), None);
        assert_eq!(parse_inline_link_tail("(<docs/a<b.md>)", 0), None);
        assert_eq!(parse_inline_link_tail("(<docs/a\nb.md>)", 0), None);
        assert_eq!(parse_inline_link_tail("(<docs/a\rb.md>)", 0), None);
        assert_eq!(parse_inline_link_tail("(docs/a(b.md)", 0), None);
        assert_eq!(parse_inline_link_tail("(\x01)", 0), None);
        assert_eq!(
            parse_inline_link_tail("(docs/a.md\n\"t\")", 0),
            Some((Some("docs/a.md".to_owned()), 15))
        );
        assert_eq!(find_matching_backtick_run(b"``code``", 2, 2), Some(8));
        assert_eq!(find_matching_backtick_run(b"``code```", 2, 2), None);
        assert_eq!(find_matching_backtick_run(b"``a\nb``", 2, 2), Some(7));
        assert_eq!(find_matching_backtick_run(b"``a\n\nb``", 2, 2), None);
        assert_eq!(parse_ref_label_tail("[my\nref]", 0), Some(("my\nref", 8)));
        assert_eq!(parse_ref_label_tail("[my\n\nref]", 0), None);

        // 3. Route normalization (query, fragment, trailing slash, ASCII case)
        assert_eq!(
            github_repo_route_path("Discussions/?q=1#top"),
            "discussions"
        );
        assert_eq!(
            github_repo_route_path("Security/Advisories/New#form"),
            "security/advisories/new"
        );
        assert_eq!(github_repo_route_path("issues?state=open"), "issues");

        // 4. Crate table renders declared limitations when present and omits section when empty
        let reg_with_lim = match parse_crate_registry(sample_registry_toml()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let rendered_with_lim = render_crate_table_block(&reg_with_lim);
        assert!(rendered_with_lim.contains("Declared crate limitations:"));
        assert!(rendered_with_lim.contains("- `xtask`: Offline checks only"));
        assert!(!rendered_with_lim.contains("- `demo-core`:"));
        let mut reg_no_lim = reg_with_lim;
        reg_no_lim.crates[1].limitations.clear();
        let rendered_no_lim = render_crate_table_block(&reg_no_lim);
        assert!(!rendered_no_lim.contains("Declared crate limitations:"));

        // 5. Token ordering and CI active job-pair edge cases
        assert!(contains_ordered_token_pair("from `a` to `b`", "a", "b"));
        assert!(!contains_ordered_token_pair("from `b` to `a`", "a", "b"));
        assert!(!contains_ordered_token_pair("from `a` only", "a", "b"));
        assert!(!contains_ordered_token_pair("from `ab` to `b`", "a", "b"));

        let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
        let valid_mutation_ci = concat!(
            "on:\n",
            "  push:\n",
            "    branches: [main]\n",
            "  schedule:\n",
            "    - cron: '17 3 * * *'\n",
            "jobs:\n",
            "  mutation-plan:\n",
            "    runs-on: ubuntu-24.04\n",
            "  mutation-shards:\n",
            "    needs: [mutation-plan]\n",
            "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
            "  coverage-and-mutants:\n",
            "    name: Coverage & Mutation Gates\n",
            "    needs: [mutation-plan, mutation-shards]\n",
            "    if: always()\n",
        );
        assert!(ci_enforces_main_and_daily_mutation_sweeps(
            valid_mutation_ci,
            cov_mut_ruleset
        ));
        assert!(!ci_enforces_main_and_daily_mutation_sweeps(
            valid_mutation_ci,
            r#"{"rules":[]}"#
        ));

        for (cron, expected) in [
            ("0 0 * * *", true),
            ("59 23 * * *", true),
            ("17 3 * * *", true),
            ("60 0 * * *", false),
            ("0 24 * * *", false),
            ("+1 3 * * *", false),
            ("1 +3 * * *", false),
            ("0 3 * * 1", false),
            ("0 3 1 * *", false),
            ("0 3 * 1 *", false),
            ("0 3 * *", false),
            ("0 3 * * * *", false),
            ("", false),
        ] {
            assert_eq!(
                is_daily_cron_expression(cron),
                expected,
                "unexpected daily cron classification for `{cron}`"
            );
        }

        for bad_mutation_ci in [
            // Missing schedule
            "on:\n  push:\n    branches: [main]\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // Missing push
            "on:\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // Push does not target main
            "on:\n  push:\n    branches: [develop]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // Push omits branches list
            "on:\n  push:\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // Weekly cron instead of daily
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '0 4 * * 1'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // Disabled mutation-plan
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    if: false\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // continue-on-error on mutation-plan
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    continue-on-error: true\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // mutation-shards wrong needs
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [other]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // mutation-shards disabled
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: false\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // Missing mutation-shards
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan]\n    if: always()\n",
            // Missing coverage-and-mutants aggregate gate
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
            // Wrong coverage-and-mutants name
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Wrong Gate\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
            // coverage-and-mutants missing mutation-plan dependency
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-shards]\n    if: always()\n",
            // coverage-and-mutants missing mutation-shards dependency
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan]\n    if: always()\n",
            // coverage-and-mutants missing if: always()
            "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n",
        ] {
            assert!(
                !ci_enforces_main_and_daily_mutation_sweeps(bad_mutation_ci, cov_mut_ruleset),
                "expected false for:\n{bad_mutation_ci}"
            );
        }
        for bad_pg_ci in [
            "jobs:\n  postgres-rls-conformance-matrix:\n    if: false\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    needs: [postgres-rls-conformance-matrix]\n    if: always()\n",
            "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: Wrong Name\n    needs: [postgres-rls-conformance-matrix]\n    if: always()\n",
            "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    needs: [other]\n    if: always()\n",
            "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    needs: [postgres-rls-conformance-matrix]\n    if: false\n",
            "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n",
        ] {
            assert!(
                extract_postgres_majors_from_ci(bad_pg_ci).is_empty(),
                "expected empty majors for:\n{bad_pg_ci}"
            );
        }

        // 6. parse_stable_train_patch boundaries
        assert_eq!(parse_stable_train_patch("0.1.0"), Some(0));
        assert_eq!(parse_stable_train_patch("0.1.10"), Some(10));
        assert_eq!(parse_stable_train_patch("0.1.01"), None);
        assert_eq!(parse_stable_train_patch("0.1.+1"), None);
        assert_eq!(parse_stable_train_patch("0.2.0"), None);
        assert_eq!(parse_stable_train_patch("0.1."), None);

        // 7. CommonMark indented code blocks, list continuations, blockquotes, front-matter,
        //    thematic breaks, setext/ATX headings, and inline visible heading text.
        let indented_and_containers = concat!(
            "---\n",
            "title: Front Matter\n",
            "link: [ignored-fm](missing-fm.md)\n",
            "---\n\n",
            "Top-level intro.\n\n",
            "    [top-4sp](missing-1.md)\n\n",
            "    [after-blank-4sp](missing-2.md)\n\n",
            "\t[tab-code](missing-3.md)\n\n",
            "Paragraph continues\n",
            "    [para-cont](docs/para-cont.md)\n\n",
            "- List item [list-inline](docs/list-inline.md)\n",
            "  continuation [list-cont](docs/list-cont.md)\n\n",
            "      [list-indented-code](missing-4.md)\n\n",
            "    [list-second-para](docs/list-second-para.md)\n",
            "  - Nested item [nested](docs/nested.md)\n",
            "  -     [nested-5sp-code](missing-5.md)\n",
            "1. Ordered item [ordered](docs/ordered.md)\n",
            "12) Ordered paren [ordered-paren](docs/ordered-paren.md)\n\n",
            "> Quoted intro [quoted](docs/quoted.md)\n",
            ">\n",
            ">     [quoted-indented-code](missing-6.md)\n",
            ">\t\t[quoted-tab-code](missing-7.md)\n",
            "> > Nested quote [nested-q](docs/nested-q.md)\n",
            "> ```sh\n",
            "> [fenced-in-quote](missing-8.md)\n",
            "After unclosed quoted fence [after-q](docs/after-q.md)\n",
            "***\n",
            "- - -\n",
            "___\n",
            "- \n",
            "    [after-empty-list-prose](docs/after-empty-list-prose.md)\n",
            "- \n",
            "      [after-empty-list-code](missing-9.md)\n",
        );
        assert_eq!(
            extract_markdown_links(indented_and_containers),
            vec![
                "docs/para-cont.md".to_owned(),
                "docs/list-inline.md".to_owned(),
                "docs/list-cont.md".to_owned(),
                "docs/list-second-para.md".to_owned(),
                "docs/nested.md".to_owned(),
                "docs/ordered.md".to_owned(),
                "docs/ordered-paren.md".to_owned(),
                "docs/quoted.md".to_owned(),
                "docs/nested-q.md".to_owned(),
                "docs/after-q.md".to_owned(),
                "docs/after-empty-list-prose.md".to_owned(),
            ]
        );

        // YAML front-matter closed with `...`, immediate close (`idx == 1`), vs unclosed `---`
        assert_eq!(
            extract_markdown_links("---\n[fm](missing.md)\n...\n[real](ok.md)\n"),
            vec!["ok.md".to_owned()]
        );
        assert_eq!(
            extract_markdown_links("---\n---\n[after-empty-fm](ok.md)\n"),
            vec!["ok.md".to_owned()]
        );
        assert_eq!(skip_yaml_front_matter(&["---", "---", "body"]), 2);
        assert_eq!(
            extract_markdown_links("---\n\n[after-hr](ok.md)\n"),
            vec!["ok.md".to_owned()]
        );
        // Column-aware tab expansion (4-column tab stops at various starting columns)
        assert_eq!(leading_indent_columns("\tfoo", 0), (4, "foo"));
        assert_eq!(leading_indent_columns("\tfoo", 1), (3, "foo"));
        assert_eq!(leading_indent_columns("\tfoo", 2), (2, "foo"));
        assert_eq!(leading_indent_columns("\tfoo", 3), (1, "foo"));
        assert_eq!(leading_indent_columns("  \tfoo", 0), (4, "foo"));
        assert_eq!(leading_indent_columns("   ", 1), (3, ""));

        // Setext headings, ATX headings (including C#, tab after #, closing #), and inline visible text
        let rich_headings_md = concat!(
            "---\n",
            "# Front Matter Heading\n",
            "---\n\n",
            "Setext Title\n",
            "============\n\n",
            "Multi-Line\n",
            "Setext Sub\n",
            "----------\n\n",
            "## [Audit Heading](https://www.rust-lang.org/)\n",
            "## [Audit Heading][audit-ref]\n",
            "## [Collapsed Heading][]\n",
            "## [Shortcut Heading]\n",
            "## ![Image Alt](https://example.com/a.png) Heading\n",
            "## [![Nested Badge](https://example.com/b.svg)](https://example.com/)\n",
            "## **Bold** _Italic_ __Double__ ~~Strike~~ ` code_span ` ``unclosed\n",
            "## C# and Keep_Me-1 and a__b and \\_Escaped\\_\n",
            "## HTML <span>Tag</span> <!-- hidden --> <https://example.com/auto> a < b\n",
            "##\tTab Heading ##\n",
            "## ###\n",
            "## [Unreleased]\n\n",
            "    ## Indented Code Heading\n\n",
            "    Not Setext\n",
            "    ----------\n\n",
            "---\n\n",
            "> Quoted Setext\n",
            "> -------------\n\n",
            "- List Setext\n",
            "  ===========\n\n",
            "[audit-ref]: https://www.rust-lang.org/\n",
            "[collapsed heading]: https://example.com/collapsed\n",
            "[shortcut heading]: https://example.com/shortcut\n",
            "====\n",
        );
        let rich_slugs = extract_markdown_heading_slugs(rich_headings_md);
        for expected in [
            "setext-title",
            "multi-line-setext-sub",
            "audit-heading",
            "audit-heading-1",
            "collapsed-heading",
            "shortcut-heading",
            "image-alt-heading",
            "nested-badge",
            "bold-italic-double-strike-code_span-unclosed",
            "c-and-keep_me-1-and-a__b-and-_escaped_",
            "html-tag--httpsexamplecomauto-a--b",
            "tab-heading",
            "unreleased",
            "quoted-setext",
            "list-setext",
        ] {
            assert!(
                rich_slugs.contains(expected),
                "missing expected slug `{expected}` in {rich_slugs:?}"
            );
        }
        for unexpected in [
            "front-matter-heading",
            "indented-code-heading",
            "not-setext",
            "audit-headinghttpswwwrust-langorg",
            "audit-headingaudit-ref",
            "hidden",
        ] {
            assert!(
                !rich_slugs.contains(unexpected),
                "unexpected slug `{unexpected}` in {rich_slugs:?}"
            );
        }

        // Direct unit assertions for markdown block/inline helpers
        assert!(is_thematic_break(" * * * "));
        assert!(!is_thematic_break("--"));
        assert!(!is_thematic_break("- * -"));
        assert!(!is_thematic_break("---x"));
        assert!(is_setext_underline("==="));
        assert!(is_setext_underline("---  "));
        assert!(!is_setext_underline("= ="));
        assert!(!is_setext_underline(""));
        assert_eq!(parse_atx_heading("## C#"), Some("C#"));
        assert_eq!(parse_atx_heading("## Title\t##"), Some("Title"));
        assert_eq!(parse_atx_heading("## ###"), Some(""));
        assert_eq!(parse_atx_heading("####### Seven"), None);
        assert_eq!(parse_atx_heading("#NoSpace"), None);
        assert_eq!(parse_list_marker("1234567890. too long", 0), None);
        assert_eq!(
            parse_list_marker("123456789. item", 0),
            Some((11, 0, "item"))
        );
        assert_eq!(parse_list_marker("1. item", 0), Some((3, 0, "item")));
        assert_eq!(parse_list_marker("12. item", 0), Some((4, 0, "item")));
        assert_eq!(parse_list_marker("12x item", 0), None);
        assert_eq!(parse_list_marker("1.nospace", 0), None);
        assert_eq!(parse_list_marker("-nospace", 0), None);
        assert_eq!(parse_list_marker("plain", 0), None);
        assert_eq!(parse_list_marker("-\titem", 2), Some((4, 0, "item")));
        assert_eq!(parse_list_marker("-    item", 0), Some((5, 0, "item")));
        assert_eq!(parse_list_marker("12.     item", 2), Some((6, 4, "item")));
        assert_eq!(parse_list_marker("12.   item", 2), Some((8, 0, "item")));
        assert_eq!(strip_blockquote_prefixes("   > foo"), (1, 0, "foo"));
        assert_eq!(strip_blockquote_prefixes("    > foo"), (0, 4, "> foo"));
        assert_eq!(strip_blockquote_prefixes("     > foo"), (0, 5, "> foo"));
        assert_eq!(strip_blockquote_prefixes(">\tfoo"), (1, 2, "foo"));
        assert_eq!(strip_blockquote_prefixes(" >\tfoo"), (1, 1, "foo"));
        assert_eq!(strip_blockquote_prefixes("  >\tfoo"), (1, 0, "foo"));
        assert_eq!(strip_blockquote_prefixes("   >\tfoo"), (1, 3, "foo"));
        assert_eq!(
            extract_markdown_links(
                "> ```\n> > [deep](m1.md)\n> [still-fenced](m2.md)\n> ```\n[after](ok.md)\n"
            ),
            vec!["ok.md".to_owned()]
        );
        assert!(
            extract_markdown_heading_slugs("Para\n    - still para\n---\n")
                .contains("para---still-para")
        );
        assert_eq!(
            extract_markdown_links("- outer\n   - nested\n\n        [prose](docs/p.md)\n"),
            vec!["docs/p.md".to_owned()]
        );
        assert_eq!(find_matching_bracket("ab[cd]", 2), Some(5));
        assert_eq!(find_matching_bracket("ab[\\]]", 2), Some(5));
        assert_eq!(find_matching_bracket("ab[``]`]``c]", 2), Some(11));
        assert_eq!(find_matching_bracket("ab[``]`]", 2), Some(5));
        assert_eq!(
            find_matching_bracket("[a \\[b\\] `]` [c]] rest", 0),
            Some(16)
        );
        assert_eq!(find_matching_bracket("[unclosed `a", 0), None);
        assert_eq!(parse_inline_html_tag_end("<!-- c -->x", 0), Some(10));
        assert_eq!(parse_inline_html_tag_end("<!-- unclosed", 0), None);
        assert_eq!(parse_inline_html_tag_end("</span>x", 0), Some(7));
        assert_eq!(parse_inline_html_tag_end("<1bad>", 0), None);
        assert_eq!(parse_inline_html_tag_end("<unclosed", 0), None);
        let inline_refs: BTreeMap<String, String> =
            [("s".to_owned(), "https://example.com/s".to_owned())]
                .into_iter()
                .collect();
        assert_eq!(
            markdown_inline_visible_text("`   ` and ` a `", &BTreeMap::new()),
            "    and a"
        );
        assert_eq!(
            markdown_inline_visible_text("ab\\c ab\\[cd a ``unclosed b", &BTreeMap::new()),
            "ab\\c ab[cd a ``unclosed b"
        );
        assert_eq!(
            markdown_inline_visible_text(
                "<https://example.com/a> <http://example.com/b> <https://example.com/a b>",
                &BTreeMap::new()
            ),
            "https://example.com/a http://example.com/b "
        );
        assert_eq!(
            markdown_inline_visible_text("x ![Alt](u) !a](u) !plain [Link](u) [S] y", &inline_refs),
            "x Alt !a](u) !plain Link S y"
        );
        assert_eq!(
            markdown_inline_visible_text("**Bold** ~~Strike~~ a__b __c__", &BTreeMap::new()),
            "Bold Strike a__b c"
        );

        // 8. ci_enforces_coverage & ci_enforces_supply_chain active-enforcement predicates
        let cov_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
        let sc_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Supply-Chain Gates"}]}}]}"#;
        let valid_cov_ci = concat!(
            "jobs:\n",
            "  coverage-check:\n",
            "    runs-on: ubuntu-24.04\n",
            "    steps:\n",
            "      - run: |\n",
            "          set -euo pipefail\n",
            "          cargo xtask verify-coverage\n",
            "  coverage-and-mutants:\n",
            "    name: Coverage & Mutation Gates\n",
            "    needs: [coverage-check]\n",
            "    if: always()\n",
        );
        assert!(ci_enforces_coverage(valid_cov_ci, cov_ruleset));
        assert!(!ci_enforces_coverage(valid_cov_ci, r#"{"rules":[]}"#));
        for bad_cov_ci in [
            // Commented-out command
            valid_cov_ci.replace(
                "cargo xtask verify-coverage",
                "# cargo xtask verify-coverage",
            ),
            // Error-suppressed shell command
            valid_cov_ci.replace(
                "cargo xtask verify-coverage",
                "cargo xtask verify-coverage || true",
            ),
            // Step skipped via if:
            valid_cov_ci.replace(
                "      - run: |",
                "      - if: false\n        run: |",
            ),
            // Step continue-on-error: true
            valid_cov_ci.replace(
                "      - run: |",
                "      - continue-on-error: true\n        run: |",
            ),
            // Job disabled
            valid_cov_ci.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    if: false\n",
            ),
            // Gate wrong name
            valid_cov_ci.replace("Coverage & Mutation Gates", "Other Gate"),
            // Gate wrong needs
            valid_cov_ci.replace("needs: [coverage-check]", "needs: [other]"),
            // Gate wrong if
            valid_cov_ci.replace("if: always()", "if: false"),
            // Missing coverage-check job
            "jobs:\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [coverage-check]\n    if: always()\n".to_owned(),
            // Missing gate job
            "jobs:\n  coverage-check:\n    steps:\n      - run: cargo xtask verify-coverage\n".to_owned(),
        ] {
            assert!(
                !ci_enforces_coverage(&bad_cov_ci, cov_ruleset),
                "expected ci_enforces_coverage=false for:\n{bad_cov_ci}"
            );
        }

        let valid_sc_ci = concat!(
            "jobs:\n",
            "  supply-chain:\n",
            "    name: Supply-Chain Gates\n",
            "    runs-on: ubuntu-24.04\n",
            "    steps:\n",
            "      - run: cargo deny --locked --offline --all-features check\n",
            "      - run: cargo vet --locked\n",
        );
        assert!(ci_enforces_supply_chain(valid_sc_ci, sc_ruleset));
        assert!(!ci_enforces_supply_chain(valid_sc_ci, r#"{"rules":[]}"#));
        for bad_sc_ci in [
            // Missing cargo vet
            valid_sc_ci.replace("cargo vet --locked", "echo skip"),
            // Missing cargo deny
            valid_sc_ci.replace(
                "cargo deny --locked --offline --all-features check",
                "echo skip",
            ),
            // Suppressed with || true
            valid_sc_ci.replace("cargo vet --locked", "cargo vet --locked || true"),
            // Job disabled
            valid_sc_ci.replace("  supply-chain:\n", "  supply-chain:\n    if: false\n"),
            // Wrong job name
            valid_sc_ci.replace("Supply-Chain Gates", "Other"),
            // Missing supply-chain job
            "jobs:\n  other:\n    runs-on: ubuntu-24.04\n".to_owned(),
        ] {
            assert!(
                !ci_enforces_supply_chain(&bad_sc_ci, sc_ruleset),
                "expected ci_enforces_supply_chain=false for:\n{bad_sc_ci}"
            );
        }
    }

    #[test]
    fn heading_slug_collisions_match_github_slugger_orderings() {
        let order_a = "# Item\n\n## Item-1\n\n## Item\n";
        let expected_a: BTreeSet<String> = ["item", "item-1", "item-2"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(extract_markdown_heading_slugs(order_a), expected_a);

        let order_b = "# Item\n\n## Item\n\n## Item-1\n";
        let expected_b: BTreeSet<String> = ["item", "item-1", "item-1-1"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(extract_markdown_heading_slugs(order_b), expected_b);

        let order_c = "# Item\n\n## Item\n\n## Item-1\n\n## Item-1\n";
        let expected_c: BTreeSet<String> = ["item", "item-1", "item-1-1", "item-1-2"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(extract_markdown_heading_slugs(order_c), expected_c);
    }

    #[test]
    fn release_provenance_and_evidence_gate_fail_closed_and_map_git_errors() {
        assert_eq!(
            map_maturity_base_git_error("invalid-git-rev".to_owned()),
            "invalid-maturity-base-rev"
        );
        assert_eq!(
            map_maturity_base_git_error("git-blob-not-utf8".to_owned()),
            "maturity-base-unreadable"
        );
        assert_eq!(
            map_maturity_base_git_error("git-repository-not-found".to_owned()),
            "git-repository-not-found"
        );

        let valid_sha = "0123456789abcdef0123456789abcdef01234567";
        let valid_job_perms = format!(
            concat!(
                "on:\n",
                "  push:\n",
                "    tags: ['v*']\n",
                "permissions:\n",
                "  contents: read\n",
                "jobs:\n",
                "  release:\n",
                "    runs-on: ubuntu-24.04\n",
                "    permissions:\n",
                "      id-token: write\n",
                "      attestations: write\n",
                "    steps:\n",
                "      - uses: actions/attest-build-provenance@{sha}\n",
            ),
            sha = valid_sha,
        );
        assert!(release_workflow_produces_provenance(&valid_job_perms));

        let valid_inherited_perms = format!(
            concat!(
                "on:\n",
                "  push:\n",
                "    tags: ['v*']\n",
                "permissions:\n",
                "  id-token: write\n",
                "  attestations: write\n",
                "jobs:\n",
                "  release:\n",
                "    runs-on: ubuntu-24.04\n",
                "    steps:\n",
                "      - uses: actions/attest-build-provenance@{sha}\n",
            ),
            sha = valid_sha,
        );
        assert!(release_workflow_produces_provenance(&valid_inherited_perms));

        for bad_wf in [
            // Job overrides top-level permissions without attestations: write
            valid_inherited_perms.replace(
                "    runs-on: ubuntu-24.04\n",
                "    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n",
            ),
            // Missing id-token: write
            valid_job_perms.replace("id-token: write", "id-token: read"),
            // Missing attestations: write
            valid_job_perms.replace("attestations: write", "attestations: read"),
            // Unpinned tag instead of 40-hex SHA
            valid_job_perms.replace(valid_sha, "v2"),
            // Short all-hex SHA (< 40 chars)
            valid_job_perms.replace(valid_sha, "0123456789abcdef"),
            // Oversized all-hex SHA (> 40 chars)
            valid_job_perms.replace(valid_sha, &format!("{valid_sha}aa")),
            // Non-hex 40-char SHA
            valid_job_perms.replace(valid_sha, &"g".repeat(40)),
            // Step continue-on-error: true
            valid_job_perms.replace(
                "      - uses:",
                "      - continue-on-error: true\n        uses:",
            ),
            // Step conditional if
            valid_job_perms.replace("      - uses:", "      - if: false\n        uses:"),
            // Job disabled
            valid_job_perms.replace("  release:\n", "  release:\n    if: false\n"),
            // Malformed YAML (tab indent)
            "\ton:\n  push:\n".to_owned(),
            // Top-level permissions: {} without job-level permissions
            valid_inherited_perms.replace(
                "permissions:\n  id-token: write\n  attestations: write\n",
                "permissions: {}\n",
            ),
            // Top-level permissions scalar (read-all / invalid anchor) without job permissions
            valid_inherited_perms.replace(
                "permissions:\n  id-token: write\n  attestations: write\n",
                "permissions: read-all\n",
            ),
            valid_job_perms.replace("permissions:\n  contents: read\n", "permissions: &anchor\n"),
            // Duplicate top-level permissions key
            format!("permissions:\n  contents: read\n{valid_job_perms}"),
            // Duplicate permission scope under top-level permissions
            valid_inherited_perms.replace(
                "  attestations: write\n",
                "  attestations: write\n  id-token: write\n",
            ),
            // Wrong indent under top-level permissions
            valid_inherited_perms.replace("  id-token: write\n", "    id-token: write\n"),
            // Empty permission value under top-level permissions
            valid_inherited_perms.replace("  id-token: write\n", "  id-token:\n"),
            // Non-KV line at top-level or under permissions
            format!("bare-top-level-token\n{valid_job_perms}"),
            valid_inherited_perms.replace("  id-token: write\n", "  bare-perm-line\n"),
            // Missing provenance action
            valid_job_perms.replace("actions/attest-build-provenance@", "actions/checkout@"),
        ] {
            assert!(
                !release_workflow_produces_provenance(&bad_wf),
                "expected release_workflow_produces_provenance=false for:\n{bad_wf}"
            );
        }

        // Top-level empty map / scalar permissions with valid job-level permissions still passes.
        assert!(release_workflow_produces_provenance(
            &valid_job_perms.replace("permissions:\n  contents: read\n", "permissions: {}\n")
        ));
        assert!(release_workflow_produces_provenance(
            &valid_job_perms.replace(
                "permissions:\n  contents: read\n",
                "permissions: read-all\n"
            )
        ));

        struct DirGuard(PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let unique = format!(
            "munio-release-evidence-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = DirGuard(base.join(unique));
        let root = dir.0.as_path();
        let _ = fs::remove_dir_all(root);
        assert!(fs::create_dir_all(root).is_ok());
        let write_ok = |rel: &str, body: &str| {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                assert!(fs::create_dir_all(parent).is_ok());
            }
            assert!(fs::write(path, body).is_ok());
        };
        write_ok("ci/gates.toml", "schema_version = 1\n");
        write_ok(".github/rulesets/branches.json", r#"{"rules":[]}"#);
        write_ok("deny.toml", "[licenses]\nallow = [\"Apache-2.0\"]\n");
        let root_cargo = "[workspace.package]\nrepository = \"https://github.com/org/repo\"\n";
        let registry = CrateRegistry { crates: Vec::new() };
        let released_changelog = "# Changelog\n\n## [0.1.0] - 2026-12-27\n";

        // 0. Pre-release changelog fails closed when --require-release-evidence is requested.
        assert_eq!(
            build_rendered_blocks_with_tag_verifier(
                root,
                root_cargo,
                &registry,
                "# Changelog\n\n## [Unreleased]\n",
                "1.100.1",
                0,
                true,
                |_, _| Ok(true),
            ),
            Err("release-evidence-missing".to_owned())
        );

        // 1. Missing `.github/workflows/release.yml` fails closed in both modes.
        assert_eq!(
            build_rendered_blocks_with_tag_verifier(
                root,
                root_cargo,
                &registry,
                released_changelog,
                "1.100.1",
                0,
                false,
                |_, _| Err("tag-verifier-must-not-be-called".to_owned()),
            ),
            Err("release-evidence-missing".to_owned())
        );
        assert_eq!(
            build_rendered_blocks_with_tag_verifier(
                root,
                root_cargo,
                &registry,
                released_changelog,
                "1.100.1",
                0,
                true,
                |_, tag| {
                    assert_eq!(tag, "v0.1.0");
                    Ok(true)
                },
            ),
            Err("release-evidence-missing".to_owned())
        );

        // 2. Valid `.github/workflows/release.yml`:
        //    - Default mode (`require_release_evidence = false`) renders deterministically from
        //      tracked files without invoking `.git` tag queries (pre-tag PR / shallow clone parity).
        //    - Strict mode (`require_release_evidence = true`) requires `Ok(true)` and propagates
        //      infrastructure errors verbatim instead of conflating them with missing tags.
        write_ok(".github/workflows/release.yml", &valid_job_perms);
        let pre_tag_rendered = match build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            false,
            |_, _| Err("tag-verifier-must-not-be-called".to_owned()),
        ) {
            Ok((_slug, blocks)) => blocks,
            Err(err) => {
                assert_eq!(err, "");
                return;
            }
        };
        assert_eq!(
            build_rendered_blocks_with_tag_verifier(
                root,
                root_cargo,
                &registry,
                released_changelog,
                "1.100.1",
                0,
                true,
                |_, _| Ok(false),
            ),
            Err("release-evidence-missing".to_owned())
        );
        assert_eq!(
            build_rendered_blocks_with_tag_verifier(
                root,
                root_cargo,
                &registry,
                released_changelog,
                "1.100.1",
                0,
                true,
                |_, _| Err("git-repository-not-found".to_owned()),
            ),
            Err("git-repository-not-found".to_owned())
        );

        // 3. Invalid `.github/workflows/release.yml` fails closed even with verified tag.
        write_ok(
            ".github/workflows/release.yml",
            &valid_job_perms.replace("attestations: write", "attestations: read"),
        );
        assert_eq!(
            build_rendered_blocks_with_tag_verifier(
                root,
                root_cargo,
                &registry,
                released_changelog,
                "1.100.1",
                0,
                true,
                |_, _| Ok(true),
            ),
            Err("release-evidence-missing".to_owned())
        );

        // 4. Valid `.github/workflows/release.yml` + verified published tag succeeds with exact
        //    byte-for-byte parity against pre-tag deterministic rendering.
        write_ok(".github/workflows/release.yml", &valid_job_perms);
        let rendered = match build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            true,
            |_, tag| {
                assert_eq!(tag, "v0.1.0");
                Ok(true)
            },
        ) {
            Ok((_slug, blocks)) => blocks,
            Err(err) => {
                assert_eq!(err, "");
                return;
            }
        };
        assert_eq!(pre_tag_rendered, rendered);
        assert_eq!(
            rendered.release_status,
            "**Status: released.** Latest version: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27)."
        );
        assert_eq!(
            rendered.releases,
            concat!(
                "Latest release: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27).\n",
                "\n",
                "Verify release archives against the signed workflow provenance:\n",
                "\n",
                "```sh\n",
                "gh attestation verify <archive> --repo org/repo \\\n",
                "  --signer-workflow org/repo/.github/workflows/release.yml\n",
                "```",
            )
        );
    }

    #[test]
    fn markdown_char_refs_and_percent_decoding_match_gfm_boundaries() {
        // Complete WHATWG HTML5 entity table (2,123 static entries + 2 bidi entities handled by codepoint)
        // is strictly sorted so binary search is deterministic.
        assert_eq!(NAMED_HTML_ENTITIES.len(), 2123);
        assert!(NAMED_HTML_ENTITIES.windows(2).all(|w| w[0].0 < w[1].0));

        // Named (including multi-codepoint and max-length), decimal, and hexadecimal boundaries.
        assert_eq!(
            decode_markdown_char_ref("&amp;tail"),
            Some((DecodedCharRef::Str("&"), 5))
        );
        assert_eq!(
            decode_markdown_char_ref("&AMP;"),
            Some((DecodedCharRef::Str("&"), 5))
        );
        assert_eq!(
            decode_markdown_char_ref("&eacute;"),
            Some((DecodedCharRef::Str("\u{00E9}"), 8))
        );
        assert_eq!(
            decode_markdown_char_ref("&Eacute;"),
            Some((DecodedCharRef::Str("\u{00C9}"), 8))
        );
        assert_eq!(
            decode_markdown_char_ref("&copy;"),
            Some((DecodedCharRef::Str("\u{00A9}"), 6))
        );
        assert_eq!(
            decode_markdown_char_ref("&alpha;"),
            Some((DecodedCharRef::Str("\u{03B1}"), 7))
        );
        assert_eq!(
            decode_markdown_char_ref("&NotEqualTilde;"),
            Some((DecodedCharRef::Str("\u{2242}\u{0338}"), 15))
        );
        assert_eq!(
            decode_markdown_char_ref("&fjlig;"),
            Some((DecodedCharRef::Str("fj"), 7))
        );
        assert_eq!(
            decode_markdown_char_ref("&CounterClockwiseContourIntegral;"),
            Some((DecodedCharRef::Str("\u{2233}"), 33))
        );
        assert_eq!(
            decode_markdown_char_ref("&#233;"),
            Some((DecodedCharRef::Char('\u{00E9}'), 6))
        );
        assert_eq!(
            decode_markdown_char_ref("&#xE9;"),
            Some((DecodedCharRef::Char('\u{00E9}'), 6))
        );
        assert_eq!(
            decode_markdown_char_ref("&#Xe9;"),
            Some((DecodedCharRef::Char('\u{00E9}'), 6))
        );
        assert_eq!(
            decode_markdown_char_ref("&#0;"),
            Some((DecodedCharRef::Char('\u{FFFD}'), 4))
        );
        assert_eq!(
            decode_markdown_char_ref("&#x0;"),
            Some((DecodedCharRef::Char('\u{FFFD}'), 5))
        );
        assert_eq!(
            decode_markdown_char_ref("&#xD800;"),
            Some((DecodedCharRef::Char('\u{FFFD}'), 8))
        );
        assert_eq!(
            decode_markdown_char_ref("&#1114111;"),
            Some((DecodedCharRef::Char('\u{10FFFF}'), 10))
        );
        assert_eq!(
            decode_markdown_char_ref("&#1114112;"),
            Some((DecodedCharRef::Char('\u{FFFD}'), 10))
        );
        assert_eq!(
            decode_markdown_char_ref("&#x10FFFF;"),
            Some((DecodedCharRef::Char('\u{10FFFF}'), 10))
        );
        assert_eq!(
            decode_markdown_char_ref("&#x110000;"),
            Some((DecodedCharRef::Char('\u{FFFD}'), 10))
        );
        assert_eq!(decode_markdown_char_ref("&#12345678;"), None);
        assert_eq!(decode_markdown_char_ref("&#x010FFFF;"), None);
        assert_eq!(decode_markdown_char_ref("&#;"), None);
        assert_eq!(decode_markdown_char_ref("&#x;"), None);
        assert_eq!(decode_markdown_char_ref("&#12a;"), None);
        assert_eq!(decode_markdown_char_ref("&#x12g;"), None);
        assert_eq!(decode_markdown_char_ref("&a;"), None);
        assert_eq!(decode_markdown_char_ref("&not_valid;"), None);
        assert_eq!(decode_markdown_char_ref("&unknownentity;"), None);
        assert_eq!(decode_markdown_char_ref("&amp"), None);
        assert_eq!(decode_markdown_char_ref("plain"), None);

        // Heading slug parity between character references (including HTML5 named & multi-codepoint
        // entities) and literal characters, while preserving escaped ampersands, code spans, and
        // unrecognized syntax literally.
        let md = concat!(
            "## Install &amp; Configure\n\n",
            "## Caf&#233;\n\n",
            "## Caf&#xE9;\n\n",
            "## Greek &alpha; and &fjlig;ord\n\n",
            "## Escaped \\&amp; and `&amp;` and &unknown;\n",
        );
        let slugs = extract_markdown_heading_slugs(md);
        assert!(slugs.contains("install--configure"), "slugs={slugs:?}");
        assert!(slugs.contains("café"), "slugs={slugs:?}");
        assert!(slugs.contains("café-1"), "slugs={slugs:?}");
        assert!(slugs.contains("greek-α-and-fjord"), "slugs={slugs:?}");
        assert!(
            slugs.contains("escaped-amp-and-amp-and-unknown"),
            "slugs={slugs:?}"
        );

        // Inline and reference-definition destinations decode character references and escapes.
        let links_md = concat!(
            "[a](docs/entity&amp;note.md)\n",
            "[b][ref-ent]\n",
            "[c](docs/escaped\\&amp;note.md)\n",
            "[d][ref-angle]\n",
            "[e](docs/&fjlig;ord-&alpha;.md)\n\n",
            "[ref-ent]: docs/entity&#x26;note.md\n",
            "[ref-angle]: <docs/my\\>file&amp;1.md>\n",
            "[bad-angle]: <docs/bad<file.md>\n",
        );
        let links = extract_markdown_links(links_md);
        assert_eq!(
            links,
            vec![
                "docs/entity&note.md".to_owned(),
                "docs/entity&note.md".to_owned(),
                "docs/escaped&amp;note.md".to_owned(),
                "docs/my>file&1.md".to_owned(),
                "docs/fjord-α.md".to_owned(),
            ]
        );
        assert!(parse_markdown_destination("<unclosed").is_none());
        assert_eq!(unescape_markdown_destination("docs/a\\b"), "docs/a\\b");
        assert_eq!(unescape_markdown_destination("docs/a\\"), "docs/a\\");

        // Single-pass percent decoding & URI component splitting.
        assert_eq!(
            split_local_uri_components("docs/my%20guide.md?plain=1#caf%C3%A9"),
            ("docs/my%20guide.md", Some("caf%C3%A9"))
        );
        assert_eq!(
            split_local_uri_components("docs/what%3F.md"),
            ("docs/what%3F.md", None)
        );
        assert_eq!(
            percent_decode_utf8_once("docs/my%20guide.md"),
            Some("docs/my guide.md".to_owned())
        );
        assert_eq!(
            percent_decode_utf8_once("caf%C3%A9"),
            Some("café".to_owned())
        );
        assert_eq!(
            percent_decode_utf8_once("caf%c3%a9"),
            Some("café".to_owned())
        );
        assert_eq!(
            percent_decode_utf8_once("100%2520"),
            Some("100%20".to_owned())
        );
        assert_eq!(percent_decode_utf8_once("bad%2"), None);
        assert_eq!(percent_decode_utf8_once("bad%ZZ"), None);
        assert_eq!(percent_decode_utf8_once("bad%FF"), None);
        assert_eq!(percent_decode_utf8_once("bad%00"), Some("bad\0".to_owned()));

        // End-to-end validation in a confined temp repository: encoded paths, Unicode,
        // literal %, parent-relative within repo, malformed/escaped/control rejections.
        struct DirGuard(PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let unique = format!(
            "munio-doc-links-gfm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let tmp = DirGuard(base.join(unique));
        let root = tmp.0.as_path();
        let _ = fs::remove_dir_all(root);
        assert!(fs::create_dir_all(root.join("docs/sub")).is_ok());
        assert!(fs::write(root.join("docs/my guide.md"), "# Guide\n\n## Café\n").is_ok());
        assert!(fs::write(root.join("docs/café.md"), "# Café\n").is_ok());
        assert!(fs::write(root.join("docs/100%.md"), "# Percent\n").is_ok());
        assert!(fs::write(root.join("docs/entity&note.md"), "# Entity\n").is_ok());
        let state = RepoStateSnapshot {
            has_discussions: false,
            private_vulnerability_reporting: true,
        };
        let valid_doc = concat!(
            "# Root\n\n",
            "## Install &amp; Configure\n\n",
            "## Caf&#233;\n\n",
            "- [self-amp](#install--configure)\n",
            "- [self-cafe-pct](#caf%C3%A9)\n",
            "- [space](docs/my%20guide.md#caf%C3%A9)\n",
            "- [space-lit](<docs/my guide.md#café>)\n",
            "- [unicode](docs/caf%C3%A9.md)\n",
            "- [unicode-lit](docs/café.md)\n",
            "- [pct](docs/100%25.md)\n",
            "- [entity](docs/entity&amp;note.md)\n",
            "- [entity-ref][ent]\n",
            "- [parent-in-repo](docs/sub/../my%20guide.md)\n\n",
            "[ent]: docs/entity&#x26;note.md\n",
        );
        assert_eq!(
            validate_single_doc_links(root, "README.md", valid_doc, "org/repo", state),
            Ok(())
        );
        for broken in [
            "[empty-frag](docs/café.md#)",
            "[bare-pct](docs/100%.md)",
            "[bad-pct](docs/my%2guide.md)",
            "[bad-utf8](docs/caf%FF.md)",
            "[bad-frag-pct](#caf%ZZ)",
            "[bad-target-frag-pct](docs/my%20guide.md#caf%ZZ)",
            "[double-encoded](docs/my%2520guide.md)",
            "[encoded-nul](docs/caf%00.md)",
            "[encoded-escape](docs/%2e%2e/%2e%2e/etc/passwd)",
            "[encoded-abs](%2Fetc/passwd)",
            "[encoded-bsol](docs%5Ccafé.md)",
            "[encoded-c1](docs/a%C2%85b.md)",
        ] {
            assert_eq!(
                validate_single_doc_links(root, "README.md", broken, "org/repo", state),
                Err("doc-link-broken".to_owned()),
                "expected failure for {broken}"
            );
        }
    }

    #[test]
    fn case_insensitive_urls_multiline_ref_defs_and_underscore_emphasis() {
        // 1. Case-insensitive URI schemes, hostnames, repo slugs, and leading/trailing slashes.
        assert!(is_http_or_https_url("HTTPS://EXAMPLE.COM/a"));
        assert!(is_http_or_https_url("Http://example.com/a"));
        assert!(!is_http_or_https_url("ftp://example.com/a"));
        assert_eq!(
            extract_github_repo_subpath("HTTP://GITHUB.COM/ORG/REPO/discussions", "org/repo"),
            Some("discussions")
        );
        assert_eq!(
            extract_github_repo_subpath(
                "https://WWW.GITHUB.COM/Org/Repo//Security/Advisories/new?x=1",
                "org/repo"
            ),
            Some("/Security/Advisories/new?x=1")
        );
        assert_eq!(
            extract_github_repo_subpath(
                "https://github.com/org/repo-other/discussions",
                "org/repo"
            ),
            None
        );
        assert_eq!(
            github_repo_route_path("//Discussions/?q=1#top"),
            "discussions"
        );

        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let tmp_dir = base.join(format!("munio-docs-url-case-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        assert!(fs::create_dir_all(&tmp_dir).is_ok());
        let disabled_all = RepoStateSnapshot {
            has_discussions: false,
            private_vulnerability_reporting: false,
        };
        assert_eq!(
            validate_single_doc_links(
                &tmp_dir,
                "README.md",
                "[Mail](MAILTO:security@example.com) and [Other](https://github.com/org/repo-other/discussions)\n",
                "org/repo",
                disabled_all,
            ),
            Ok(())
        );
        for blocked in [
            "[D1](http://github.com/org/repo/discussions)",
            "[D2](HTTPS://GITHUB.COM/ORG/REPO/discussions)",
            "[D3](https://www.github.com/org/repo/discussions/12)",
            "[D4](https://github.com/org/repo//discussions/)",
            "<HTTPS://WWW.GITHUB.COM/ORG/REPO/discussions>",
            "[A1](HTTP://WWW.GITHUB.COM/Org/Repo/Security/Advisories/new)",
            "[A2](https://github.com/org/repo///security/advisories)",
        ] {
            assert_eq!(
                validate_single_doc_links(&tmp_dir, "README.md", blocked, "org/repo", disabled_all),
                Err("doc-link-broken".to_owned()),
                "expected blocked repository feature URL: {blocked}"
            );
        }
        let _ = fs::remove_dir_all(&tmp_dir);

        // 2. GFM §4.7 multiline link reference definitions (next-line destination & multiline titles).
        let multi_ref_md = concat!(
            "[a][next-line-dest]\n",
            "[b][multi-title]\n",
            "[c][single-quoted]\n",
            "[d][paren-title]\n",
            "[e][unclosed-next]\n",
            "[f][bad-trailing]\n",
            "[g][no-space-title]\n\n",
            "[next-line-dest]:\n",
            "  docs/guide.md\n",
            "  \"Guide Title\"\n\n",
            "[multi-title]:\n",
            "  <docs/multi guide.md>\n",
            "  \"Line \\\"1\\\"\n",
            "  Line 2\"\n\n",
            "[single-quoted]: docs/single.md 'Line 1\n",
            "Line 2'\n\n",
            "[paren-title]: docs/paren.md\n",
            "  (Paren Title)\n\n",
            "[unclosed-next]: docs/kept.md\n",
            "\"Not a closed title\n\n",
            "[bad-trailing]: docs/ignored.md trailing-junk\n\n",
            "[no-space-title]: <docs/nospace.md>\"t\"\n\n",
            "[chained]: docs/first.md\n",
            "[Next](docs/second.md)\n",
            "[h][chained]\n",
        );
        let extracted = extract_markdown_links(multi_ref_md);
        assert_eq!(
            extracted,
            vec![
                "docs/guide.md".to_owned(),
                "docs/multi guide.md".to_owned(),
                "docs/single.md".to_owned(),
                "docs/paren.md".to_owned(),
                "docs/kept.md".to_owned(),
                "docs/second.md".to_owned(),
                "docs/first.md".to_owned(),
            ]
        );
        // Nested '(' inside parenthesized title or unbalanced bare destination parens fail closed.
        assert_eq!(
            parse_markdown_reference_definition("[bad]: docs/a.md (bad (nested))"),
            None
        );
        assert_eq!(
            parse_markdown_reference_definition("[bad]: docs/a(b.md"),
            None
        );
        assert_eq!(
            parse_markdown_reference_definition("[bad]: docs/a)b.md"),
            None
        );
        assert_eq!(
            parse_markdown_reference_definition("[bad]: docs/a.md \"t\" trailing"),
            None
        );
        assert_eq!(
            parse_markdown_reference_definition("[ok]: docs/a(1).md \"t\"   "),
            Some(("ok".to_owned(), "docs/a(1).md".to_owned()))
        );
        assert_eq!(
            parse_markdown_reference_definition("[paren]: docs/p.md (Paren Title)"),
            Some(("paren".to_owned(), "docs/p.md".to_owned()))
        );
        assert_eq!(
            parse_markdown_reference_definition("[quoted]: docs/q.md \"Title (with parens)\""),
            Some(("quoted".to_owned(), "docs/q.md".to_owned()))
        );
        // Direct multiline reference definition boundary checks (bq_depth, indent, blank lines, consumed lines).
        let same_indent_dest = ["[s]:", "docs/same.md"];
        assert_eq!(
            try_parse_reference_definition(&same_indent_dest, 0, "[s]:", 0, 0),
            Some(("s".to_owned(), "docs/same.md".to_owned(), 2))
        );
        let dedented_dest = ["  [s]:", "docs/dedent.md"];
        assert_eq!(
            try_parse_reference_definition(&dedented_dest, 0, "[s]:", 0, 2),
            None
        );
        let blank_before_dest = ["[s]:", "", "docs/blank.md"];
        assert_eq!(
            try_parse_reference_definition(&blank_before_dest, 0, "[s]:", 0, 0),
            None
        );
        let next_line_title_same_bq = ["[t]: docs/t.md", "  \"Title\""];
        assert_eq!(
            try_parse_reference_definition(&next_line_title_same_bq, 0, "[t]: docs/t.md", 0, 0),
            Some(("t".to_owned(), "docs/t.md".to_owned(), 2))
        );
        let next_line_title_equal_indent = ["[t]: docs/t.md", "\"Title\""];
        assert_eq!(
            try_parse_reference_definition(
                &next_line_title_equal_indent,
                0,
                "[t]: docs/t.md",
                0,
                0
            ),
            Some(("t".to_owned(), "docs/t.md".to_owned(), 2))
        );
        let next_line_title_diff_bq = ["> [t]: docs/t.md", "\"Not BQ\""];
        assert_eq!(
            try_parse_reference_definition(&next_line_title_diff_bq, 0, "[t]: docs/t.md", 1, 0),
            Some(("t".to_owned(), "docs/t.md".to_owned(), 1))
        );
        let next_line_title_dedented = ["  [t]: docs/t.md", "\"Dedented\""];
        assert_eq!(
            try_parse_reference_definition(&next_line_title_dedented, 0, "[t]: docs/t.md", 0, 2),
            Some(("t".to_owned(), "docs/t.md".to_owned(), 1))
        );
        let next_line_title_blank = ["[t]: docs/t.md", ""];
        assert_eq!(
            try_parse_reference_definition(&next_line_title_blank, 0, "[t]: docs/t.md", 0, 0),
            Some(("t".to_owned(), "docs/t.md".to_owned(), 1))
        );
        // Multiline title continuation boundaries: indented continuation succeeds; bq break, dedent,
        // or blank line inside an open multiline title fails closed.
        let indented_multi_title = ["[m]: docs/m.md \"Line 1", "  Line 2\""];
        assert_eq!(
            try_parse_reference_definition(
                &indented_multi_title,
                0,
                "[m]: docs/m.md \"Line 1",
                0,
                0
            ),
            Some(("m".to_owned(), "docs/m.md".to_owned(), 2))
        );
        let bq_break_multi_title = ["> [m]: docs/m.md \"Line 1", "Line 2\""];
        assert_eq!(
            try_parse_reference_definition(
                &bq_break_multi_title,
                0,
                "[m]: docs/m.md \"Line 1",
                1,
                0
            ),
            None
        );
        let dedent_multi_title = ["  [m]: docs/m.md \"Line 1", "Line 2\""];
        assert_eq!(
            try_parse_reference_definition(&dedent_multi_title, 0, "[m]: docs/m.md \"Line 1", 0, 2),
            None
        );
        let blank_multi_title = ["[m]: docs/m.md \"Line 1", "", "Line 2\""];
        assert_eq!(
            try_parse_reference_definition(&blank_multi_title, 0, "[m]: docs/m.md \"Line 1", 0, 0),
            None
        );
        // Blockquoted multiline reference definition stays confined to same blockquote depth.
        let bq_ref_md = concat!(
            "> [q][bq-ref]\n",
            ">\n",
            "> [bq-ref]:\n",
            ">   docs/bq.md\n",
            ">   \"BQ Title\"\n",
        );
        assert_eq!(
            extract_markdown_links(bq_ref_md),
            vec!["docs/bq.md".to_owned()]
        );
        // Destination after blank line or broken blockquote depth must not match.
        let broken_bq_md = "[m][miss]\n\n> [miss]:\ndocs/wrong.md\n";
        assert!(extract_markdown_links(broken_bq_md).is_empty());

        // 3. CommonMark §6.2 matched-delimiter underscore emphasis in heading slugs.
        let empty_refs = BTreeMap::new();
        for (heading_raw, expected_visible, expected_slug) in [
            ("_Title", "_Title", "_title"),
            ("Title_", "Title_", "title_"),
            ("foo_bar_baz", "foo_bar_baz", "foo_bar_baz"),
            ("foo__bar", "foo__bar", "foo__bar"),
            ("_Title_", "Title", "title"),
            ("__Title__", "Title", "title"),
            ("___Title___", "Title", "title"),
            ("__Title_", "_Title", "_title"),
            ("___Title__", "_Title", "_title"),
            ("(_Title_)", "(Title)", "title"),
            ("_(a)_", "(a)", "a"),
            ("foo_bar _baz_", "foo_bar baz", "foo_bar-baz"),
            ("_a_b_", "a_b", "a_b"),
            ("_a _b_", "_a b", "_a-b"),
            ("_a_ _b_", "a b", "a-b"),
            ("foo_bar_", "foo_bar_", "foo_bar_"),
            ("\\_Title\\_", "_Title_", "_title_"),
            ("`_Title_`", "_Title_", "_title_"),
            ("(_a__)_", "(a_)_", "a__"),
            ("(_)__", "(_)__", "___"),
            ("(___a___)", "(a)", "a"),
        ] {
            let visible = markdown_inline_visible_text(heading_raw, &empty_refs);
            assert_eq!(
                visible, expected_visible,
                "visible text mismatch for `{heading_raw}`"
            );
            let slugs = extract_markdown_heading_slugs(&format!("## {heading_raw}\n"));
            assert!(
                slugs.contains(expected_slug),
                "expected slug `{expected_slug}` for `{heading_raw}`, got {slugs:?}"
            );
        }

        // Bidi named HTML5 entities decode via codepoint values without raw bidi escapes.
        let lrm_ref = format!("&{};", "lrm");
        let rlm_ref = format!("&{};", "rlm");
        assert_eq!(
            decode_markdown_char_ref(&lrm_ref),
            char::from_u32(0x200E).map(|ch| (DecodedCharRef::Char(ch), 5))
        );
        assert_eq!(
            decode_markdown_char_ref(&rlm_ref),
            char::from_u32(0x200F).map(|ch| (DecodedCharRef::Char(ch), 5))
        );
    }
}

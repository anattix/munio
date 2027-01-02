//! Crate status registry, ADR inventory, and structured changelog transition validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::evidence::{JsonValue, parse_json_strict, strip_toml_comment};
use crate::hygiene::{TextHygienePolicy, validate_text_neutrality_with_policy};
use crate::policy::{extract_toml_array, parse_iso_date_ymd, resolve_confined_existing_path};

use super::render::{CodeFenceState, update_code_fence_state};

pub(super) const MAX_SUMMARY_CHARS: usize = 80;
pub(super) const MAX_LIMITATIONS_CHARS: usize = 120;
const ALLOWED_ROLES: [&str; 4] = ["library", "binary", "tooling", "test-support"];
const ALLOWED_MATURITIES: [&str; 4] = ["unassessed", "experimental", "preview", "stable"];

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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CrateTransition {
    MaturityChanged {
        package: String,
        from: String,
        to: String,
    },
    SinceChanged {
        package: String,
        from: String,
        to: String,
    },
    AddedElevatedMaturity {
        package: String,
        to: String,
    },
    AddedReleasedSince {
        package: String,
        to: String,
    },
    Removed {
        package: String,
    },
}

pub(crate) fn parse_toml_basic_string(raw: &str, err_code: &str) -> Result<String, String> {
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

pub(crate) fn parse_strict_toml_string_array(
    array_body: &str,
    err_code: &str,
) -> Result<Vec<String>, String> {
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

pub(crate) fn is_safe_relative_path(raw: &str) -> bool {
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

pub(crate) fn is_canonical_semver_triplet(raw: &str) -> bool {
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

pub(crate) fn parse_stable_train_patch(version: &str) -> Option<u64> {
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

fn is_valid_package_name(package: &str) -> bool {
    !package.is_empty()
        && package
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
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
        if !is_valid_package_name(&entry.package) {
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

pub(super) fn normalize_member_rel_path(
    workspace_root: &str,
    manifest_path: &str,
) -> Result<String, String> {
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

pub(super) fn extract_unreleased_bullets(unreleased: &str) -> Vec<String> {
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

/// Split a single changelog bullet on top-level `;` separators (ignoring `;` inside backtick code
/// spans or balanced parenthetical rationales).
pub(crate) fn split_bullet_transition_segments(bullet: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_backticks = false;
    let mut paren_depth = 0usize;

    for (idx, ch) in bullet.char_indices() {
        match ch {
            '`' => in_backticks = !in_backticks,
            '(' if !in_backticks => paren_depth = paren_depth.saturating_add(1),
            ')' if !in_backticks => paren_depth = paren_depth.saturating_sub(1),
            ';' if !in_backticks && paren_depth == 0 => {
                segments.push(&bullet[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    segments.push(&bullet[start..]);
    segments
}

fn strip_optional_trailing_rationale(segment: &str) -> Option<&str> {
    let trimmed = segment.trim();
    if !trimmed.ends_with(')') {
        return Some(trimmed);
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut open_idx = None;
    for (idx, &b) in bytes.iter().enumerate().rev() {
        if b == b')' {
            depth = depth.saturating_add(1);
        } else if b == b'(' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                open_idx = Some(idx);
                break;
            }
        }
    }
    let open = open_idx?;
    let prev = open.checked_sub(1).and_then(|i| bytes.get(i).copied())?;
    if !prev.is_ascii_whitespace() {
        return None;
    }
    Some(trimmed[..open].trim_end())
}

pub(super) fn take_backtick_token(input: &str) -> Option<(&str, &str)> {
    let after_open = input.strip_prefix('`')?;
    let close = after_open.find('`')?;
    let token = &after_open[..close];
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some((token, &after_open[close + 1..]))
}

fn strip_required_ws(input: &str) -> Option<&str> {
    let trimmed = input.trim_start_matches([' ', '\t']);
    (trimmed.len() < input.len()).then_some(trimmed)
}

fn parse_arrow_transition_pair(input: &str) -> Option<(&str, &str)> {
    let (from, after_from) = take_backtick_token(input)?;
    let after_ws1 = strip_required_ws(after_from)?;
    let after_arrow = after_ws1.strip_prefix("->")?;
    let after_ws2 = strip_required_ws(after_arrow)?;
    let (to, tail) = take_backtick_token(after_ws2)?;
    tail.is_empty().then_some((from, to))
}

fn is_valid_since_value(value: &str) -> bool {
    value == "unreleased" || is_canonical_semver_triplet(value)
}

/// Parse one unambiguous structured crate-registry transition record.
///
/// Supported forms (each with an optional trailing `(...)` rationale):
/// - `` `<package>` maturity: `<from>` -> `<to>` ``
/// - `` `<package>` since: `<from>` -> `<to>` ``
/// - `` `<package>` added maturity: `<to>` ``
/// - `` `<package>` added since: `<to>` ``
/// - `` `<package>` removed ``
pub(crate) fn parse_changelog_transition_record(segment: &str) -> Option<CrateTransition> {
    let core = strip_optional_trailing_rationale(segment)?;
    let (package, after_pkg) = take_backtick_token(core)?;
    if !is_valid_package_name(package) {
        return None;
    }
    let rest = strip_required_ws(after_pkg)?;

    if rest == "removed" {
        return Some(CrateTransition::Removed {
            package: package.to_owned(),
        });
    }
    if let Some(after_kw) = rest.strip_prefix("maturity:") {
        let after_ws = strip_required_ws(after_kw)?;
        let (from, to) = parse_arrow_transition_pair(after_ws)?;
        if ALLOWED_MATURITIES.contains(&from) && ALLOWED_MATURITIES.contains(&to) {
            return Some(CrateTransition::MaturityChanged {
                package: package.to_owned(),
                from: from.to_owned(),
                to: to.to_owned(),
            });
        }
        return None;
    }
    if let Some(after_kw) = rest.strip_prefix("since:") {
        let after_ws = strip_required_ws(after_kw)?;
        let (from, to) = parse_arrow_transition_pair(after_ws)?;
        if is_valid_since_value(from) && is_valid_since_value(to) {
            return Some(CrateTransition::SinceChanged {
                package: package.to_owned(),
                from: from.to_owned(),
                to: to.to_owned(),
            });
        }
        return None;
    }
    if let Some(after_added) = rest.strip_prefix("added") {
        let after_added_ws = strip_required_ws(after_added)?;
        if let Some(after_kw) = after_added_ws.strip_prefix("maturity:") {
            let after_ws = strip_required_ws(after_kw)?;
            let (to, tail) = take_backtick_token(after_ws)?;
            if tail.is_empty() && matches!(to, "preview" | "stable") {
                return Some(CrateTransition::AddedElevatedMaturity {
                    package: package.to_owned(),
                    to: to.to_owned(),
                });
            }
            return None;
        }
        if let Some(after_kw) = after_added_ws.strip_prefix("since:") {
            let after_ws = strip_required_ws(after_kw)?;
            let (to, tail) = take_backtick_token(after_ws)?;
            if tail.is_empty() && is_canonical_semver_triplet(to) {
                return Some(CrateTransition::AddedReleasedSince {
                    package: package.to_owned(),
                    to: to.to_owned(),
                });
            }
            return None;
        }
    }
    None
}

/// Consume one distinct structured record from `available` for each required transition.
pub(crate) fn consume_required_transitions(
    required: &[CrateTransition],
    available: &mut BTreeMap<CrateTransition, usize>,
) -> Result<(), String> {
    for transition in required {
        match available.get_mut(transition) {
            Some(count) if *count > 0 => {
                *count -= 1;
            }
            _ => return Err("changelog-transition-missing".to_owned()),
        }
    }
    Ok(())
}

/// Verify that every crate maturity transition, release-baseline (`since`) change, elevated-maturity
/// or released-baseline crate addition, or crate removal relative to `base_registry` is documented
/// by a distinct structured transition record under `## [Unreleased]` in `CHANGELOG.md`.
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
    let mut transitions: Vec<CrateTransition> = Vec::new();
    for entry in &current_registry.crates {
        current_packages.insert(entry.package.as_str());
        match base_map.get(entry.package.as_str()) {
            Some(&(prev_maturity, prev_since)) => {
                if prev_maturity != entry.maturity.as_str() {
                    transitions.push(CrateTransition::MaturityChanged {
                        package: entry.package.clone(),
                        from: prev_maturity.to_owned(),
                        to: entry.maturity.clone(),
                    });
                }
                if prev_since != entry.since.as_str() {
                    transitions.push(CrateTransition::SinceChanged {
                        package: entry.package.clone(),
                        from: prev_since.to_owned(),
                        to: entry.since.clone(),
                    });
                }
            }
            None => {
                if matches!(entry.maturity.as_str(), "preview" | "stable") {
                    transitions.push(CrateTransition::AddedElevatedMaturity {
                        package: entry.package.clone(),
                        to: entry.maturity.clone(),
                    });
                }
                if entry.since != "unreleased" {
                    transitions.push(CrateTransition::AddedReleasedSince {
                        package: entry.package.clone(),
                        to: entry.since.clone(),
                    });
                }
            }
        }
    }
    for &package in base_map.keys() {
        if !current_packages.contains(package) {
            transitions.push(CrateTransition::Removed {
                package: package.to_owned(),
            });
        }
    }
    if transitions.is_empty() {
        return Ok(());
    }
    let Some(unreleased) = extract_unreleased_changelog_section(changelog) else {
        return Err("changelog-transition-missing".to_owned());
    };
    let mut available: BTreeMap<CrateTransition, usize> = BTreeMap::new();
    for bullet in extract_unreleased_bullets(&unreleased) {
        for segment in split_bullet_transition_segments(&bullet) {
            if let Some(record) = parse_changelog_transition_record(segment) {
                *available.entry(record).or_insert(0) += 1;
            }
        }
    }
    consume_required_transitions(&transitions, &mut available)
}

pub(crate) fn is_numbered_adr_filename(name: &str) -> bool {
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

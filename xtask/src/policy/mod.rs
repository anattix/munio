//! Repository governance policy validation decisions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::hygiene::{unquote_toml_string, validate_cooldown_projection};

mod cargo_config;
mod custody_seal;
mod dependency_firewalls;
mod io_boundary;
mod labels;
mod legal;
mod matrix;
mod rust_lexer;
mod unsafe_boundary;
mod workflow;

pub(crate) use cargo_config::{
    resolve_ambient_cargo_home_abs, resolve_cargo_executable, validate_ambient_cargo_env_os,
    validate_ambient_cargo_home_dir, validate_cargo_baseline_consistency,
    validate_custody_seal_cargo_config_rustflags, validate_neutral_cwd_ancestors,
    validate_no_nested_cargo_configs, validate_rust_toolchain_configs,
};
pub(crate) use custody_seal::{
    validate_custody_protected_backend_seal, validate_custody_seal_external_macro_providers,
    validate_custody_seal_gate_allowlist, validate_custody_seal_gate_allowlist_all_features,
    validate_custody_seal_source_usage,
};
pub(crate) use dependency_firewalls::{
    validate_anchor_witness_gate_source_usage, validate_contracts_anchor_type_ownership,
    validate_production_feature_firewalls, validate_workspace_dependency_firewalls,
};
pub(crate) use io_boundary::validate_workspace_io_free_boundary;
pub(crate) use labels::{validate_repo_labels_contract, validate_sync_labels_script_digest};
pub(crate) use legal::{run_notice, validate_license_text, validate_notice};
pub(crate) use matrix::{validate_ci_matrix_bindings, validate_provision_cargo_tool_script_digest};
pub(crate) use unsafe_boundary::validate_workspace_unsafe_boundary;
use workflow::strip_comment_outside_quotes;
pub(crate) use workflow::{
    validate_ci_workflow_bindings, validate_gatekeeper_ci_admission,
    validate_scheduled_workflow_bindings, validate_security_workflow_bindings,
};

const DEV_ONLY_REFERENCE_CRATES: [&str; 1] = ["munio-authz-ref"];
const DEV_ONLY_CRATE_FEATURES: [(&str, &str); 6] = [
    ("munio-custody", "scrub-observer"),
    ("munio-patch", "test-support"),
    ("munio-selfservice", "compile-fail-fingerprint"),
    ("munio-selfservice", "test-support"),
    ("munio-tenancy", "compile-fail-fingerprint"),
    ("munio-trust-anchor", "test-support"),
];
const APPROVER_BOUNDARY_CRATE: &str = "munio-approver";
const APPROVER_VERIFY_CRATE: &str = "munio-approver-verify";
const REQUIRED_VERIFIER_FORBIDDEN_CRATES: [&str; 2] = ["munio-approver", "munio-custody"];
const GITHUB_ACTIONS_INTEGRATION_ID: u64 = 15_368;

fn parse_crate_name_array(
    gates_toml: &str,
    section: &str,
    key: &str,
    missing_err: &str,
    invalid_err: &str,
) -> Result<BTreeSet<String>, String> {
    let array_body = extract_toml_array(gates_toml, section, key)
        .map_err(|_| invalid_err.to_owned())?
        .ok_or_else(|| missing_err.to_owned())?;
    let trimmed = array_body.trim();
    if trimmed.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut raw_items: Vec<&str> = trimmed.split(',').collect();
    if raw_items.last().is_some_and(|tail| tail.trim().is_empty()) {
        raw_items.pop();
    }
    let mut names = BTreeSet::new();
    for item in raw_items {
        let name = unquote_toml_string(item.trim()).ok_or_else(|| invalid_err.to_owned())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !names.insert(name.to_owned())
        {
            return Err(invalid_err.to_owned());
        }
    }
    Ok(names)
}

fn parse_approver_boundary_policy(
    gates_toml: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let allowed = parse_crate_name_array(
        gates_toml,
        "gates.approver_boundary",
        "allowed_crates",
        "missing-approver-boundary-policy",
        "invalid-approver-boundary-allowlist",
    )?;
    if allowed.contains(APPROVER_BOUNDARY_CRATE) || allowed.contains(APPROVER_VERIFY_CRATE) {
        return Err("invalid-approver-boundary-allowlist".to_owned());
    }
    let verifier_forbidden = parse_crate_name_array(
        gates_toml,
        "gates.approver_boundary",
        "verifier_forbidden_crates",
        "missing-approver-verifier-forbidden-policy",
        "invalid-approver-verifier-forbidden-list",
    )?;
    if verifier_forbidden.contains(APPROVER_VERIFY_CRATE)
        || !REQUIRED_VERIFIER_FORBIDDEN_CRATES
            .iter()
            .all(|required| verifier_forbidden.contains(*required))
    {
        return Err("invalid-approver-verifier-forbidden-list".to_owned());
    }
    Ok((allowed, verifier_forbidden))
}

/// Enforce `[gates.approver_boundary]` across a `cargo metadata` graph:
/// - no crate outside `allowed_crates` (and `munio-approver` itself) may depend on
///   `munio-approver` directly (normal, dev, build, optional, or renamed) or transitively through
///   resolved dependency edges;
/// - `munio-approver-verify` may never depend on any crate in `verifier_forbidden_crates`
///   (including `munio-approver` and `munio-custody`) directly or transitively through resolved
///   dependency edges.
pub(crate) fn validate_approver_boundary(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    use crate::evidence::JsonValue;

    let (allowed, verifier_forbidden) = parse_approver_boundary_policy(gates_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(packages)) = root.get("packages") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };

    let mut pkg_id_to_name: BTreeMap<&str, &str> = BTreeMap::new();
    let mut approver_ids: BTreeSet<&str> = BTreeSet::new();
    let mut verifier_ids: BTreeSet<&str> = BTreeSet::new();
    let mut verifier_forbidden_ids: BTreeSet<&str> = BTreeSet::new();
    for raw_pkg in packages {
        let JsonValue::Object(pkg) = raw_pkg else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(pkg_id)) = pkg.get("id") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(pkg_name)) = pkg.get("name") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if pkg_id.is_empty()
            || pkg_name.is_empty()
            || pkg_id_to_name
                .insert(pkg_id.as_str(), pkg_name.as_str())
                .is_some()
        {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        if pkg_name == APPROVER_BOUNDARY_CRATE {
            approver_ids.insert(pkg_id.as_str());
        }
        if pkg_name == APPROVER_VERIFY_CRATE {
            verifier_ids.insert(pkg_id.as_str());
        }
        if verifier_forbidden.contains(pkg_name.as_str()) {
            verifier_forbidden_ids.insert(pkg_id.as_str());
        }
        let Some(JsonValue::Array(deps)) = pkg.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let pkg_is_allowed =
            pkg_name == APPROVER_BOUNDARY_CRATE || allowed.contains(pkg_name.as_str());
        let pkg_is_verifier = pkg_name == APPROVER_VERIFY_CRATE;
        for raw_dep in deps {
            let JsonValue::Object(dep) = raw_dep else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let Some(JsonValue::String(dep_name)) = dep.get("name") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            if dep_name == APPROVER_BOUNDARY_CRATE && !pkg_is_allowed {
                return Err("approver-boundary-violation".to_owned());
            }
            if pkg_is_verifier && verifier_forbidden.contains(dep_name.as_str()) {
                return Err("approver-verifier-custody-boundary-violation".to_owned());
            }
        }
    }

    let Some(JsonValue::Object(resolve)) = root.get("resolve") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(nodes)) = resolve.get("nodes") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for raw_node in nodes {
        let JsonValue::Object(node) = raw_node else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(node_id)) = node.get("id") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if !pkg_id_to_name.contains_key(node_id.as_str()) {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let Some(JsonValue::Array(node_deps)) = node.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let mut dep_ids = Vec::with_capacity(node_deps.len());
        for raw_dep_id in node_deps {
            let JsonValue::String(dep_id) = raw_dep_id else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            if !pkg_id_to_name.contains_key(dep_id.as_str()) {
                return Err("invalid-cargo-metadata-json".to_owned());
            }
            dep_ids.push(dep_id.as_str());
        }
        if adjacency.insert(node_id.as_str(), dep_ids).is_some() {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
    }

    if !approver_ids.is_empty() {
        for (&pkg_id, &pkg_name) in &pkg_id_to_name {
            if pkg_name == APPROVER_BOUNDARY_CRATE || allowed.contains(pkg_name) {
                continue;
            }
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            let mut stack: Vec<&str> = Vec::new();
            if let Some(direct) = adjacency.get(pkg_id) {
                stack.extend(direct.iter().copied());
            }
            while let Some(next_id) = stack.pop() {
                if !visited.insert(next_id) {
                    continue;
                }
                if approver_ids.contains(next_id) {
                    return Err("approver-boundary-violation".to_owned());
                }
                if let Some(children) = adjacency.get(next_id) {
                    stack.extend(children.iter().copied());
                }
            }
        }
    }

    for &verifier_id in &verifier_ids {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut stack: Vec<&str> = Vec::new();
        if let Some(direct) = adjacency.get(verifier_id) {
            stack.extend(direct.iter().copied());
        }
        while let Some(next_id) = stack.pop() {
            if !visited.insert(next_id) {
                continue;
            }
            if verifier_forbidden_ids.contains(next_id) {
                return Err("approver-verifier-custody-boundary-violation".to_owned());
            }
            if let Some(children) = adjacency.get(next_id) {
                stack.extend(children.iter().copied());
            }
        }
    }
    Ok(())
}

/// Verify that test-only reference crates remain unpublishable (`publish = false`) and appear
/// exclusively under `[dev-dependencies]` across the Cargo metadata graph.
pub(crate) fn validate_dev_only_reference_crates(cargo_metadata_json: &str) -> Result<(), String> {
    use crate::evidence::JsonValue;

    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(packages)) = root.get("packages") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    for raw_pkg in packages {
        let JsonValue::Object(pkg) = raw_pkg else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(pkg_name)) = pkg.get("name") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if DEV_ONLY_REFERENCE_CRATES.contains(&pkg_name.as_str()) {
            let Some(JsonValue::Array(publish)) = pkg.get("publish") else {
                return Err("dev-only-reference-crate-publishable".to_owned());
            };
            if !publish.is_empty() {
                return Err("dev-only-reference-crate-publishable".to_owned());
            }
        }
        let Some(JsonValue::Array(deps)) = pkg.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        for raw_dep in deps {
            let JsonValue::Object(dep) = raw_dep else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let Some(JsonValue::String(dep_name)) = dep.get("name") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            if DEV_ONLY_REFERENCE_CRATES.contains(&dep_name.as_str()) {
                let is_dev = matches!(
                    dep.get("kind"),
                    Some(JsonValue::String(kind)) if kind == "dev"
                );
                if !is_dev {
                    return Err("dev-only-reference-crate-in-non-dev-dependencies".to_owned());
                }
            }
        }
    }
    Ok(())
}

/// Verify that test-only crate features (such as `munio-custody/scrub-observer`,
/// `munio-patch/test-support`, `munio-selfservice/compile-fail-fingerprint`,
/// `munio-selfservice/test-support`, `munio-tenancy/compile-fail-fingerprint`, and
/// `munio-trust-anchor/test-support`) are never enabled through normal or build dependencies,
/// never enabled by a crate's `default` or other features, and never forwarded by another crate's
/// `[features]` table across the Cargo metadata graph.
pub(crate) fn validate_dev_only_crate_features(cargo_metadata_json: &str) -> Result<(), String> {
    use crate::evidence::JsonValue;

    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(packages)) = root.get("packages") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    for raw_pkg in packages {
        let JsonValue::Object(pkg) = raw_pkg else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(pkg_name)) = pkg.get("name") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::Array(deps)) = pkg.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };

        let mut alias_to_target: BTreeMap<&str, &str> = BTreeMap::new();
        for raw_dep in deps {
            let JsonValue::Object(dep) = raw_dep else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let Some(JsonValue::String(dep_name)) = dep.get("name") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let key_in_manifest = match dep.get("rename") {
                Some(JsonValue::String(renamed)) => renamed.as_str(),
                Some(JsonValue::Null) | None => dep_name.as_str(),
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            alias_to_target.insert(key_in_manifest, dep_name.as_str());

            let Some(JsonValue::Array(dep_features)) = dep.get("features") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let is_dev = match dep.get("kind") {
                Some(JsonValue::String(kind)) if kind == "dev" => true,
                Some(JsonValue::String(kind)) if kind == "build" => false,
                Some(JsonValue::Null) | None => false,
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            for raw_feat in dep_features {
                let JsonValue::String(feat_name) = raw_feat else {
                    return Err("invalid-cargo-metadata-json".to_owned());
                };
                if DEV_ONLY_CRATE_FEATURES.contains(&(dep_name.as_str(), feat_name.as_str()))
                    && !is_dev
                {
                    return Err("dev-only-feature-in-non-dev-dependencies".to_owned());
                }
            }
        }

        if let Some(raw_features) = pkg.get("features") {
            let JsonValue::Object(features_map) = raw_features else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            for (feat_key, raw_targets) in features_map {
                let JsonValue::Array(targets) = raw_targets else {
                    return Err("invalid-cargo-metadata-json".to_owned());
                };
                for raw_target in targets {
                    let JsonValue::String(target) = raw_target else {
                        return Err("invalid-cargo-metadata-json".to_owned());
                    };
                    if let Some((dep_prefix, target_feat)) = target.split_once('/') {
                        let dep_alias = dep_prefix.strip_suffix('?').unwrap_or(dep_prefix);
                        let dep_alias = dep_alias.strip_prefix("dep:").unwrap_or(dep_alias);
                        let resolved_crate =
                            alias_to_target.get(dep_alias).copied().unwrap_or(dep_alias);
                        if DEV_ONLY_CRATE_FEATURES.contains(&(resolved_crate, target_feat)) {
                            return Err("dev-only-feature-forwarded-in-manifest".to_owned());
                        }
                    } else if DEV_ONLY_CRATE_FEATURES
                        .contains(&(pkg_name.as_str(), target.as_str()))
                        && feat_key != target
                    {
                        return Err("dev-only-feature-enabled-by-crate-feature".to_owned());
                    }
                }
            }
        }
    }
    Ok(())
}

const REQUIRED_ADRS: [&str; 6] = [
    "docs/decisions/0001-topology.md",
    "docs/decisions/0002-gatekeeper.md",
    "docs/decisions/0003-compatibility.md",
    "docs/decisions/0004-rust.md",
    "docs/decisions/0005-supply-chain.md",
    "docs/decisions/0006-quality-proofs.md",
];

/// Locate the first `]` outside TOML double-quoted (`"..."` with escapes) and
/// single-quoted (`'...'`) strings.
pub(super) fn find_unquoted_close_bracket(text: &str) -> Option<usize> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ']' => return Some(idx),
                _ => {}
            }
        }
    }
    None
}

/// Incremental quote-aware collector for single-line and multiline TOML array bodies
/// (`[ ... ]`).
///
/// Rejects non-array values, trailing non-whitespace tokens after the closing `]`,
/// section headers (`[...]`) encountered inside an unclosed array, and unclosed arrays.
#[derive(Default)]
pub(super) struct TomlArrayCollector {
    active: bool,
    buffer: String,
}

impl TomlArrayCollector {
    pub(super) fn is_active(&self) -> bool {
        self.active
    }

    /// Begin parsing a TOML array value starting from the right-hand side of `key = rhs`
    /// (with comments already stripped).
    ///
    /// Returns `Ok(Some(body))` for a complete single-line array, `Ok(None)` when the array
    /// spans subsequent lines, and `Err(())` on non-array values or trailing tokens after `]`.
    pub(super) fn start(&mut self, rhs: &str) -> Result<Option<String>, ()> {
        let Some(after_open) = rhs.trim().strip_prefix('[') else {
            return Err(());
        };
        if let Some(close_idx) = find_unquoted_close_bracket(after_open) {
            if !after_open[close_idx + 1..].is_empty() {
                return Err(());
            }
            return Ok(Some(after_open[..close_idx].to_owned()));
        }
        self.buffer.push_str(after_open);
        self.buffer.push('\n');
        self.active = true;
        Ok(None)
    }

    /// Feed the next non-empty, comment-stripped line into an active multiline array.
    ///
    /// Returns `Ok(Some(body))` when the closing `]` is reached cleanly, `Ok(None)` while
    /// still collecting, and `Err(())` if a TOML section header is encountered before closing
    /// or trailing non-whitespace tokens follow the closing `]`.
    pub(super) fn push_line(&mut self, line: &str) -> Result<Option<String>, ()> {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            return Err(());
        }
        if let Some(close_idx) = find_unquoted_close_bracket(trimmed) {
            if !trimmed[close_idx + 1..].is_empty() {
                return Err(());
            }
            self.buffer.push_str(&trimmed[..close_idx]);
            self.active = false;
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }
        self.buffer.push_str(trimmed);
        self.buffer.push('\n');
        Ok(None)
    }
}

/// Extract the raw `[ ... ]` array body assigned to `key` inside `[section]` using
/// quote-aware `#` comment stripping and quote-aware closing-bracket matching.
///
/// Returns `Ok(None)` when `key` is absent, `Ok(Some(body))` when valid, and
/// `Err("invalid-toml-array")` when `key` is present with a non-array value, an
/// unclosed array, trailing non-whitespace tokens after the closing `]`, or when
/// `[section]` or `key` is duplicated.
pub(crate) fn extract_toml_array(
    toml_text: &str,
    section: &str,
    key: &str,
) -> Result<Option<String>, String> {
    let mut current_section = "";
    let mut saw_target_section = false;
    let mut collector = TomlArrayCollector::default();
    let mut found: Option<String> = None;

    for raw_line in toml_text.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if collector.is_active() {
            if let Some(body) = collector
                .push_line(line)
                .map_err(|()| "invalid-toml-array".to_owned())?
            {
                found = Some(body);
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if current_section == section {
                if saw_target_section {
                    return Err("invalid-toml-array".to_owned());
                }
                saw_target_section = true;
            }
            continue;
        }
        if current_section == section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            if found.is_some() {
                return Err("invalid-toml-array".to_owned());
            }
            if let Some(body) = collector
                .start(rhs)
                .map_err(|()| "invalid-toml-array".to_owned())?
            {
                found = Some(body);
            }
        }
    }
    if collector.is_active() {
        return Err("invalid-toml-array".to_owned());
    }
    Ok(found)
}

/// Extract a single quoted string assigned to `key` inside `[section]` using
/// quote-aware `#` comment stripping.
///
/// Returns `Ok(None)` when `key` is absent, `Ok(Some(val))` when valid, and
/// `Err(...)` when `key` is present with a non-string value or when `[section]`
/// or `key` is duplicated.
pub(super) fn extract_toml_string(
    toml_text: &str,
    section: &str,
    key: &str,
) -> Result<Option<String>, String> {
    let mut current_section = "";
    let mut saw_target_section = false;
    let mut found: Option<String> = None;
    for raw_line in toml_text.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if current_section == section {
                if saw_target_section {
                    return Err("duplicate-toml-section".to_owned());
                }
                saw_target_section = true;
            }
            continue;
        }
        if current_section == section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            let value = unquote_toml_string(rhs.trim())
                .map(str::to_owned)
                .ok_or_else(|| "invalid-toml-string".to_owned())?;
            if found.replace(value).is_some() {
                return Err("duplicate-toml-key".to_owned());
            }
        }
    }
    Ok(found)
}

/// Decode an exact-width ASCII hexadecimal Unicode scalar escape (`\xHH`, `\uHHHH`, `\UHHHHHHHH`).
pub(super) fn decode_hex_scalar(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<char> {
    let rest = chars.as_str();
    let prefix = rest.get(..digits)?;
    if !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for _ in 0..digits {
        chars.next();
    }
    u32::from_str_radix(prefix, 16)
        .ok()
        .and_then(char::from_u32)
}

fn decode_toml_basic_escape(chars: &mut std::str::Chars<'_>) -> Option<char> {
    match chars.next()? {
        '"' => Some('"'),
        '\\' => Some('\\'),
        'b' => Some('\x08'),
        'f' => Some('\x0c'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'u' => decode_hex_scalar(chars, 4),
        'U' => decode_hex_scalar(chars, 8),
        _ => None,
    }
}

/// Strictly parse a flat TOML string array body containing basic (`"..."`) or literal (`'...'`)
/// string items separated by commas, decoding TOML v1.0 escape sequences and rejecting malformed
/// escapes, unescaped control characters, unclosed quotes, missing/duplicate commas, or
/// non-string tokens.
pub(crate) fn parse_string_list(array_body: &str) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    let mut rest = array_body;
    let mut expect_comma = false;

    loop {
        loop {
            rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
            if let Some(after_hash) = rest.strip_prefix('#') {
                rest = after_hash.split_once('\n').map_or("", |(_, tail)| tail);
            } else {
                break;
            }
        }
        if rest.is_empty() {
            return Ok(items);
        }
        if expect_comma {
            let Some(after_comma) = rest.strip_prefix(',') else {
                return Err("invalid-toml-string-list".to_owned());
            };
            rest = after_comma;
            expect_comma = false;
            continue;
        }
        if let Some(after_open) = rest.strip_prefix('"') {
            let mut chars = after_open.chars();
            let mut current = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '"' {
                    closed = true;
                    break;
                }
                if c == '\\' {
                    let decoded = decode_toml_basic_escape(&mut chars)
                        .ok_or_else(|| "invalid-toml-string-list".to_owned())?;
                    current.push(decoded);
                } else if c.is_control() && c != '\t' {
                    return Err("invalid-toml-string-list".to_owned());
                } else {
                    current.push(c);
                }
            }
            if !closed {
                return Err("invalid-toml-string-list".to_owned());
            }
            rest = chars.as_str();
            items.push(current);
            expect_comma = true;
        } else if let Some(after_open) = rest.strip_prefix('\'') {
            let Some((inner, tail)) = after_open.split_once('\'') else {
                return Err("invalid-toml-string-list".to_owned());
            };
            if inner.chars().any(|c| c.is_control() && c != '\t') {
                return Err("invalid-toml-string-list".to_owned());
            }
            items.push(inner.to_owned());
            rest = tail;
            expect_comma = true;
        } else {
            return Err("invalid-toml-string-list".to_owned());
        }
    }
}

/// Validate that every `[bans].deny` entry in `deny.toml` uses modern `PackageSpec` (`crate` + non-empty `reason`).
pub(crate) fn validate_deny_bans(deny_toml: &str) -> Result<(), String> {
    let Some(array_body) = extract_toml_array(deny_toml, "bans", "deny")
        .map_err(|_| "deprecated-ban-package-spec".to_owned())?
    else {
        return Err("deprecated-ban-package-spec".to_owned());
    };
    let trimmed = array_body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let mut tables = Vec::new();
    let mut in_table = false;
    let mut current = String::new();
    for ch in trimmed.chars() {
        if ch == '{' {
            if in_table {
                return Err("deprecated-ban-package-spec".to_owned());
            }
            in_table = true;
            current.clear();
        } else if ch == '}' {
            if !in_table {
                return Err("deprecated-ban-package-spec".to_owned());
            }
            tables.push(std::mem::take(&mut current));
            in_table = false;
        } else if in_table {
            current.push(ch);
        }
    }
    if in_table || tables.is_empty() {
        return Err("deprecated-ban-package-spec".to_owned());
    }

    for table in tables {
        let mut has_crate = false;
        let mut has_reason = false;
        for field in split_inline_table_fields(&table) {
            let Some((raw_k, raw_v)) = field.split_once('=') else {
                return Err("deprecated-ban-package-spec".to_owned());
            };
            let k = raw_k.trim();
            let v = unquote_toml_string(raw_v.trim())
                .ok_or_else(|| "deprecated-ban-package-spec".to_owned())?;
            match k {
                "name" | "version" => return Err("deprecated-ban-package-spec".to_owned()),
                "crate" => {
                    if v.trim().is_empty() {
                        return Err("deprecated-ban-package-spec".to_owned());
                    }
                    has_crate = true;
                }
                "reason" => {
                    if v.trim().is_empty() {
                        return Err("deprecated-ban-package-spec".to_owned());
                    }
                    has_reason = true;
                }
                _ => {}
            }
        }
        if !has_crate || !has_reason {
            return Err("deprecated-ban-package-spec".to_owned());
        }
    }
    Ok(())
}

/// Split comma-separated key=value pairs inside a TOML inline table while respecting quotes.
fn split_inline_table_fields(table: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (idx, ch) in table.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == ',' && !in_quotes {
            let part = table[start..idx].trim();
            if !part.is_empty() {
                fields.push(part);
            }
            start = idx + 1;
        }
    }
    let tail = table[start..].trim();
    if !tail.is_empty() {
        fields.push(tail);
    }
    fields
}

fn parse_registered_roles(identities_toml: &str) -> Result<Option<Vec<String>>, String> {
    let Some(roles_body) = extract_toml_array(identities_toml, "roles", "registered")
        .map_err(|err| format!("invalid-registered-roles: {err}"))?
    else {
        return Ok(None);
    };
    parse_string_list(&roles_body)
        .map(Some)
        .map_err(|err| format!("invalid-registered-roles: {err}"))
}

/// Validate that `[release_provenance].verifier_args` never combines `--signer-repo` and `--signer-workflow`.
pub(crate) fn validate_release_provenance(gatekeeper_toml: &str) -> Result<(), String> {
    let Some(array_body) =
        extract_toml_array(gatekeeper_toml, "release_provenance", "verifier_args")
            .map_err(|err| format!("invalid-release-provenance-verifier-args: {err}"))?
    else {
        return Ok(());
    };
    let args = parse_string_list(&array_body)
        .map_err(|err| format!("invalid-release-provenance-verifier-args: {err}"))?;
    let has_signer_repo = args.iter().any(|a| a == "--signer-repo");
    let has_signer_workflow = args.iter().any(|a| a == "--signer-workflow");
    if has_signer_repo && has_signer_workflow {
        Err("mutually-exclusive-signer-flags".to_owned())
    } else {
        Ok(())
    }
}

/// Validate that every `owner = "..."` in `ci/gates.toml` maps to a role in `governance/identities.toml`.
pub(crate) fn validate_registered_roles(
    gates_toml: &str,
    identities_toml: &str,
) -> Result<(), String> {
    let registered = parse_registered_roles(identities_toml)?
        .ok_or_else(|| "unmapped-governance-role".to_owned())?;

    for raw_line in gates_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == "owner"
        {
            let owner = unquote_toml_string(rhs.trim())
                .ok_or_else(|| "unmapped-governance-role".to_owned())?;
            if !registered.iter().any(|r| r == owner) {
                return Err("unmapped-governance-role".to_owned());
            }
        }
    }
    Ok(())
}

const METADATA_PUBLISHER_ALLOWED_PERMISSIONS: &[&str] = &[
    "metadata:read",
    "issues:write",
    "pull_requests:read",
    "contents:read",
];

fn is_valid_github_app_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && !slug.contains("--")
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Enforce identity separation for the `[apps.metadata_publisher]` GitHub App declared in
/// `governance/identities.toml`.
pub(crate) fn validate_identity_separation(
    identities: &crate::evidence::IdentityRegistry,
) -> Result<(), String> {
    let Some(publisher) = &identities.metadata_publisher else {
        return Err("missing-metadata-publisher-identity".to_owned());
    };
    if publisher.has_required_check_context {
        return Err("publisher-required-context".to_owned());
    }
    let Some(slug) = publisher.slug.as_deref() else {
        return Err("missing-metadata-publisher-slug".to_owned());
    };
    if !is_valid_github_app_slug(slug) {
        return Err("invalid-metadata-publisher-slug".to_owned());
    }
    let Some(gatekeeper_slug) = identities.gatekeeper_slug.as_deref() else {
        return Err("missing-gatekeeper-slug".to_owned());
    };
    if slug.eq_ignore_ascii_case(gatekeeper_slug) {
        return Err("publisher-shares-gatekeeper-slug".to_owned());
    }
    for declared in identities.other_apps.values() {
        if let Some(other_slug) = declared.slug.as_deref()
            && slug.eq_ignore_ascii_case(other_slug)
        {
            return Err("publisher-shares-app-slug".to_owned());
        }
    }
    let Some(provisioned) = publisher.provisioned else {
        return Err("missing-metadata-publisher-provisioned".to_owned());
    };
    if provisioned && publisher.app_id.is_none() {
        return Err("missing-metadata-publisher-app-id".to_owned());
    }
    if !provisioned && publisher.app_id.is_some() {
        return Err("unprovisioned-metadata-publisher-app-id".to_owned());
    }
    if let Some(publisher_app_id) = publisher.app_id {
        let Some(gatekeeper_app_id) = identities.gatekeeper_app_id else {
            return Err("missing-gatekeeper-app-id".to_owned());
        };
        if publisher_app_id == gatekeeper_app_id {
            return Err("publisher-shares-gatekeeper-id".to_owned());
        }
        if publisher_app_id == GITHUB_ACTIONS_INTEGRATION_ID {
            return Err("publisher-shares-github-actions-id".to_owned());
        }
        for declared in identities.other_apps.values() {
            if declared.app_id == Some(publisher_app_id) {
                return Err("publisher-shares-app-id".to_owned());
            }
        }
    }
    let Some(permissions) = publisher.permissions.as_deref() else {
        return Err("missing-metadata-publisher-permissions".to_owned());
    };
    if permissions.is_empty() {
        return Err("empty-metadata-publisher-permissions".to_owned());
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for permission in permissions {
        let normalized = permission.trim().to_ascii_lowercase();
        if normalized == "checks"
            || normalized.starts_with("checks:")
            || normalized == "statuses"
            || normalized.starts_with("statuses:")
        {
            return Err("publisher-check-permission".to_owned());
        }
        if !METADATA_PUBLISHER_ALLOWED_PERMISSIONS.contains(&permission.as_str()) {
            return Err("publisher-permission-not-allowed".to_owned());
        }
        if !seen.insert(permission.as_str()) {
            return Err("duplicate-metadata-publisher-permission".to_owned());
        }
    }
    Ok(())
}

/// Validate that all six core governance ADRs exist and are non-empty.
pub(crate) fn validate_adr_presence(repo_root: &Path) -> Result<(), String> {
    for rel in REQUIRED_ADRS {
        let content = fs::read_to_string(repo_root.join(rel))
            .map_err(|_| format!("missing-required-adr: {rel}"))?;
        if content.trim().is_empty() {
            return Err(format!("empty-required-adr: {rel}"));
        }
    }
    Ok(())
}

/// Validate structural invariants of a parsed GitHub branch ruleset JSON object.
pub(super) fn validate_ruleset_invariants<'a>(
    parsed: &'a crate::evidence::JsonValue,
    expected_source_type: &str,
    expected_context: &str,
    expected_app_id: u64,
) -> Result<&'a [crate::evidence::JsonValue], String> {
    use crate::evidence::{JsonNumber, JsonValue};

    let JsonValue::Object(root) = parsed else {
        return Err("invalid-ruleset-json".to_owned());
    };
    if !matches!(
        root.get("target"),
        Some(JsonValue::String(t)) if t == "branch"
    ) {
        return Err("ruleset-target-not-branch".to_owned());
    }
    if !matches!(
        root.get("source_type"),
        Some(JsonValue::String(st)) if st == expected_source_type
    ) {
        return Err("ruleset-source-type-mismatch".to_owned());
    }
    if !matches!(
        root.get("enforcement"),
        Some(JsonValue::String(e)) if e == "active"
    ) {
        return Err("ruleset-not-active".to_owned());
    }
    if !matches!(
        root.get("bypass_actors"),
        Some(JsonValue::Array(actors)) if actors.is_empty()
    ) {
        return Err("ruleset-bypass-actors-not-empty".to_owned());
    }
    let Some(JsonValue::Object(conds)) = root.get("conditions") else {
        return Err("ruleset-missing-main-target".to_owned());
    };
    let Some(JsonValue::Object(ref_name)) = conds.get("ref_name") else {
        return Err("ruleset-missing-main-target".to_owned());
    };
    let targets_main = matches!(
        ref_name.get("include"),
        Some(JsonValue::Array(includes))
            if includes.iter().any(|v| matches!(v, JsonValue::String(s) if s == "refs/heads/main"))
    );
    if !targets_main {
        return Err("ruleset-missing-main-target".to_owned());
    }
    if !matches!(
        ref_name.get("exclude"),
        Some(JsonValue::Array(excludes)) if excludes.is_empty()
    ) {
        return Err("ruleset-main-exclusion-forbidden".to_owned());
    }
    let Some(JsonValue::Array(rules)) = root.get("rules") else {
        return Err("invalid-ruleset-json".to_owned());
    };
    let mut seen_rule_types = BTreeSet::new();
    let mut pr_rule = None;
    let mut status_rule = None;
    for rule in rules {
        let JsonValue::Object(map) = rule else {
            return Err("invalid-ruleset-json".to_owned());
        };
        let Some(JsonValue::String(rule_type)) = map.get("type") else {
            return Err("invalid-ruleset-json".to_owned());
        };
        match rule_type.as_str() {
            "deletion" | "non_fast_forward" | "required_signatures" | "required_linear_history" => {
                if !seen_rule_types.insert(rule_type.as_str()) {
                    return Err("duplicate-ruleset-rule-type".to_owned());
                }
            }
            "pull_request" => {
                if !seen_rule_types.insert(rule_type.as_str()) {
                    return Err("duplicate-pull-request-rule".to_owned());
                }
                pr_rule = Some(map);
            }
            "required_status_checks" => {
                if !seen_rule_types.insert(rule_type.as_str()) {
                    return Err("duplicate-required-status-checks-rule".to_owned());
                }
                status_rule = Some(map);
            }
            _ => return Err("unsupported-ruleset-rule-type".to_owned()),
        }
    }
    if !seen_rule_types.contains("deletion") {
        return Err("ruleset-missing-deletion-protection".to_owned());
    }
    if !seen_rule_types.contains("non_fast_forward") {
        return Err("ruleset-missing-non-fast-forward-protection".to_owned());
    }
    if !seen_rule_types.contains("required_signatures") {
        return Err("ruleset-missing-required-signatures".to_owned());
    }
    if !seen_rule_types.contains("required_linear_history") {
        return Err("ruleset-missing-linear-history".to_owned());
    }
    let Some(pr_rule) = pr_rule else {
        return Err("ruleset-missing-pull-request-rule".to_owned());
    };
    let Some(JsonValue::Object(pr_params)) = pr_rule.get("parameters") else {
        return Err("ruleset-missing-pull-request-rule".to_owned());
    };
    if !matches!(
        pr_params.get("require_code_owner_review"),
        Some(JsonValue::Bool(true))
    ) {
        return Err("ruleset-missing-code-owner-review".to_owned());
    }
    if !matches!(
        pr_params.get("dismiss_stale_reviews_on_push"),
        Some(JsonValue::Bool(true))
    ) {
        return Err("ruleset-missing-dismiss-stale-reviews".to_owned());
    }
    if !matches!(
        pr_params.get("required_review_thread_resolution"),
        Some(JsonValue::Bool(true))
    ) {
        return Err("ruleset-missing-review-thread-resolution".to_owned());
    }
    let Some(status_rule) = status_rule else {
        return Err("missing-required-pr-hygiene-status-check".to_owned());
    };
    let Some(JsonValue::Object(params)) = status_rule.get("parameters") else {
        return Err("missing-required-pr-hygiene-status-check".to_owned());
    };
    if !matches!(
        params.get("strict_required_status_checks_policy"),
        Some(JsonValue::Bool(true))
    ) {
        return Err("ruleset-non-strict-status-checks".to_owned());
    }
    let Some(JsonValue::Array(checks)) = params.get("required_status_checks") else {
        return Err("missing-required-pr-hygiene-status-check".to_owned());
    };
    let mut seen_contexts = BTreeSet::new();
    let mut found_gatekeeper = false;
    for item in checks {
        let JsonValue::Object(entry_map) = item else {
            return Err("invalid-required-status-check-entry".to_owned());
        };
        let Some(JsonValue::String(ctx)) = entry_map.get("context") else {
            return Err("invalid-required-status-check-entry".to_owned());
        };
        if ctx.trim().is_empty() {
            return Err("invalid-required-status-check-entry".to_owned());
        }
        if !seen_contexts.insert(ctx.as_str()) {
            return Err("duplicate-required-status-check-context".to_owned());
        }
        let Some(JsonValue::Number(JsonNumber::Uint(integration_id))) =
            entry_map.get("integration_id")
        else {
            return Err("ruleset-integration-id-mismatch".to_owned());
        };
        if *integration_id == 0 {
            return Err("ruleset-integration-id-mismatch".to_owned());
        }
        if ctx == expected_context {
            if *integration_id != expected_app_id {
                return Err("ruleset-integration-id-mismatch".to_owned());
            }
            found_gatekeeper = true;
        }
    }
    if !found_gatekeeper {
        return Err("ruleset-context-mismatch".to_owned());
    }
    Ok(checks.as_slice())
}

/// Documented server-generated metadata fields returned by GitHub's ruleset REST API
/// that are not part of the repository-owned configuration.
const GITHUB_RULESET_SERVER_METADATA_KEYS: &[&str] = &[
    "id",
    "node_id",
    "source",
    "created_at",
    "updated_at",
    "current_user_can_bypass",
    "_links",
];

fn strip_github_ruleset_server_metadata(
    mut observed: crate::evidence::JsonValue,
) -> Result<crate::evidence::JsonValue, String> {
    let crate::evidence::JsonValue::Object(ref mut map) = observed else {
        return Err("invalid-ruleset-json".to_owned());
    };
    for key in GITHUB_RULESET_SERVER_METADATA_KEYS {
        map.remove(*key);
    }
    Ok(observed)
}

/// Compare an observed GitHub ruleset snapshot against the expected repository-owned ruleset
/// using strict JSON AST equality (independent of object key order, after removing documented
/// GitHub API server metadata from the observed root) and invariants derived from
/// `governance/gatekeeper.toml`.
pub(crate) fn compare_ruleset_snapshot_for_policy(
    expected_json: &str,
    observed_json: &str,
    gatekeeper_policy: &crate::evidence::GatekeeperPolicy,
) -> Result<(), String> {
    let parsed_expected = crate::evidence::parse_json_strict(expected_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let parsed_observed = crate::evidence::parse_json_strict(observed_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let normalized_observed = strip_github_ruleset_server_metadata(parsed_observed)?;
    let _ = validate_ruleset_invariants(
        &normalized_observed,
        &gatekeeper_policy.allowed_ruleset_source_type,
        &gatekeeper_policy.required_check_context,
        gatekeeper_policy.expected_app_id,
    )?;
    if parsed_expected != normalized_observed {
        return Err("ruleset-drift".to_owned());
    }
    Ok(())
}

/// Compare an observed GitHub tag-protection ruleset snapshot against the expected
/// repository-owned tag ruleset using strict JSON AST equality (independent of object key
/// order, after removing documented GitHub API server metadata from the observed root) and
/// tag-protection invariants derived from `governance/gatekeeper.toml`.
pub(crate) fn compare_tag_ruleset_snapshot_for_policy(
    expected_json: &str,
    observed_json: &str,
    gatekeeper_policy: &crate::evidence::GatekeeperPolicy,
) -> Result<(), String> {
    let parsed_expected = crate::evidence::parse_json_strict(expected_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let parsed_observed = crate::evidence::parse_json_strict(observed_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let normalized_observed = strip_github_ruleset_server_metadata(parsed_observed)?;
    validate_tag_protection_ruleset_value(
        &normalized_observed,
        &gatekeeper_policy.allowed_ruleset_source_type,
    )?;
    if parsed_expected != normalized_observed {
        return Err("ruleset-drift".to_owned());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn compare_ruleset_snapshot(
    expected_json: &str,
    observed_json: &str,
) -> Result<(), String> {
    compare_ruleset_snapshot_for_policy(
        expected_json,
        observed_json,
        &tests::sample_gatekeeper_policy(),
    )
}

pub(super) fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("io-error: {e}"))
}

pub(super) fn require_ruleset_status_check(
    required_checks: &[crate::evidence::JsonValue],
    context: &str,
    expected_integration_id: u64,
    missing_err: &str,
    bad_id_err: &str,
) -> Result<(), String> {
    let Some(entry) = required_checks.iter().find(|item| {
        matches!(
            item,
            crate::evidence::JsonValue::Object(map)
                if matches!(
                    map.get("context"),
                    Some(crate::evidence::JsonValue::String(ctx)) if ctx == context
                )
        )
    }) else {
        return Err(missing_err.to_owned());
    };
    let has_expected_id = matches!(
        entry,
        crate::evidence::JsonValue::Object(map)
            if matches!(
                map.get("integration_id"),
                Some(crate::evidence::JsonValue::Number(
                    crate::evidence::JsonNumber::Uint(id)
                )) if *id == expected_integration_id
            )
    );
    if !has_expected_id {
        return Err(bad_id_err.to_owned());
    }
    Ok(())
}

const PR_HYGIENE_BASE_REVISION_SOURCE: &str = "github.event.pull_request.base.sha";
const PR_HYGIENE_RULES_PATH_MODE: &str = "absolute-base-path";
const PR_HYGIENE_BINARY_PLACEHOLDER: &str = "${xtask_bin}";
const PR_HYGIENE_WORKSPACE_PLACEHOLDER: &str = "${GITHUB_WORKSPACE}";
const PR_HYGIENE_RULES_PLACEHOLDER: &str = "${base_rules}";

struct PrHygieneGateSpec {
    section: &'static str,
    expected_checkout_mode: &'static str,
    expected_tree_cmd: Option<&'static [&'static str]>,
    expected_cmd: &'static [&'static str],
    input_key: &'static str,
    expected_input: &'static str,
    context: &'static str,
}

const PR_TREE_NEUTRALITY_GATE_SPEC: PrHygieneGateSpec = PrHygieneGateSpec {
    section: "gates.pr_tree_and_commits_neutrality",
    expected_checkout_mode: "base-first-then-candidate-data",
    expected_tree_cmd: Some(&[
        PR_HYGIENE_BINARY_PLACEHOLDER,
        "hygiene",
        "--root",
        PR_HYGIENE_WORKSPACE_PLACEHOLDER,
        "--rules-file",
        PR_HYGIENE_RULES_PLACEHOLDER,
    ]),
    expected_cmd: &[
        PR_HYGIENE_BINARY_PLACEHOLDER,
        "hygiene",
        "--root",
        PR_HYGIENE_WORKSPACE_PLACEHOLDER,
        "--rules-file",
        PR_HYGIENE_RULES_PLACEHOLDER,
        "--check-git-range",
    ],
    input_key: "operand_source",
    expected_input: "github.event.pull_request.base.sha..github.event.pull_request.head.sha",
    context: "Pull Request Neutrality",
};

const PR_METADATA_NEUTRALITY_GATE_SPEC: PrHygieneGateSpec = PrHygieneGateSpec {
    section: "gates.pr_metadata_neutrality",
    expected_checkout_mode: "base-only-no-credentials",
    expected_tree_cmd: None,
    expected_cmd: &[
        PR_HYGIENE_BINARY_PLACEHOLDER,
        "hygiene",
        "--rules-file",
        PR_HYGIENE_RULES_PLACEHOLDER,
        "--check-text-stdin",
    ],
    input_key: "stdin_source",
    expected_input: "github.event.pull_request.title+body",
    context: "Pull Request Metadata Neutrality",
};

/// Validate that both pull-request neutrality gates are registered in `ci/gates.toml`
/// with `required_at` including `"every-change"` and required as status checks inside
/// `.github/rulesets/branches.json` under `rules[type=required_status_checks]` alongside
/// the authoritative out-of-band gatekeeper controller configured in `governance/gatekeeper.toml`
/// and `governance/identities.toml`.
fn validate_pr_hygiene_gates_for_policy(
    gates_toml: &str,
    ruleset_json: &str,
    gatekeeper_policy: &crate::evidence::GatekeeperPolicy,
    identities: &crate::evidence::IdentityRegistry,
) -> Result<(), String> {
    if identities.gatekeeper_app_id != Some(gatekeeper_policy.expected_app_id)
        || identities.gatekeeper_check_context.as_deref()
            != Some(gatekeeper_policy.required_check_context.as_str())
    {
        return Err("gatekeeper-identity-mismatch".to_owned());
    }
    let required_gates = [
        &PR_TREE_NEUTRALITY_GATE_SPEC,
        &PR_METADATA_NEUTRALITY_GATE_SPEC,
    ];

    let parsed = crate::evidence::parse_json_strict(ruleset_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let required_checks = validate_ruleset_invariants(
        &parsed,
        &gatekeeper_policy.allowed_ruleset_source_type,
        &gatekeeper_policy.required_check_context,
        gatekeeper_policy.expected_app_id,
    )?;

    for &PrHygieneGateSpec {
        section,
        expected_checkout_mode,
        expected_tree_cmd,
        expected_cmd,
        input_key,
        expected_input,
        context,
    } in required_gates
    {
        let base_rev = extract_toml_string(gates_toml, section, "base_revision_source")
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-base-contract".to_owned())?;
        if base_rev != PR_HYGIENE_BASE_REVISION_SOURCE {
            return Err("invalid-pr-hygiene-base-contract".to_owned());
        }
        let checkout_mode = extract_toml_string(gates_toml, section, "checkout_mode")
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-base-contract".to_owned())?;
        if checkout_mode != expected_checkout_mode {
            return Err("invalid-pr-hygiene-base-contract".to_owned());
        }
        let rules_path_mode = extract_toml_string(gates_toml, section, "rules_path_mode")
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-base-contract".to_owned())?;
        if rules_path_mode != PR_HYGIENE_RULES_PATH_MODE {
            return Err("invalid-pr-hygiene-base-contract".to_owned());
        }
        if let Some(expected_tree) = expected_tree_cmd {
            let tree_cmd_body = extract_toml_array(gates_toml, section, "tree_command")
                .map_err(|_| "invalid-pr-hygiene-gate-command".to_owned())?
                .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
            let tree_cmd = parse_string_list(&tree_cmd_body)
                .map_err(|_| "invalid-pr-hygiene-gate-command".to_owned())?;
            if tree_cmd != expected_tree {
                return Err("invalid-pr-hygiene-gate-command".to_owned());
            }
        }
        let cmd_body = extract_toml_array(gates_toml, section, "command")
            .map_err(|_| "invalid-pr-hygiene-gate-command".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
        let cmd = parse_string_list(&cmd_body)
            .map_err(|_| "invalid-pr-hygiene-gate-command".to_owned())?;
        if cmd != expected_cmd {
            return Err("invalid-pr-hygiene-gate-command".to_owned());
        }
        let input_val = extract_toml_string(gates_toml, section, input_key)
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-input-contract".to_owned())?;
        if input_val != expected_input {
            return Err("invalid-pr-hygiene-input-contract".to_owned());
        }
        let req_body = extract_toml_array(gates_toml, section, "required_at")
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
        let req = parse_string_list(&req_body)
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?;
        if !req.iter().any(|s| s == "every-change") {
            return Err("pr-hygiene-gate-not-required".to_owned());
        }
        require_ruleset_status_check(
            required_checks,
            context,
            GITHUB_ACTIONS_INTEGRATION_ID,
            "missing-required-pr-hygiene-status-check",
            "invalid-pr-hygiene-status-check-integration-id",
        )?;
    }
    Ok(())
}

/// Validate that every `[gates.*]` section in `ci/gates.toml` declares a recognized `network`
/// policy (`"none"` or `"declared-mirror"`) and, when present, a recognized
/// `provisioning_network` policy (`"none"` or `"declared-mirror"`).
pub(crate) fn validate_gate_network_declarations(gates_toml: &str) -> Result<(), String> {
    let mut current_gate: Option<String> = None;
    let mut saw_network = false;
    let mut gate_count = 0usize;

    let check_policy_val = |val: &str| -> Result<(), String> {
        let parsed =
            unquote_toml_string(val).ok_or_else(|| "invalid-gate-network-policy".to_owned())?;
        if matches!(parsed, "none" | "declared-mirror") {
            Ok(())
        } else {
            Err("invalid-gate-network-policy".to_owned())
        }
    };

    for raw_line in gates_toml.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if current_gate.take().is_some() && !saw_network {
                return Err("missing-gate-network-policy".to_owned());
            }
            saw_network = false;
            if header.starts_with("gates.") {
                current_gate = Some(header.to_owned());
                gate_count = gate_count.saturating_add(1);
            }
            continue;
        }
        if current_gate.is_none() {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            match lhs.trim() {
                "network" => {
                    check_policy_val(rhs.trim())?;
                    saw_network = true;
                }
                "provisioning_network" => {
                    check_policy_val(rhs.trim())?;
                }
                _ => {}
            }
        }
    }
    if current_gate.is_some() && !saw_network {
        return Err("missing-gate-network-policy".to_owned());
    }
    if gate_count == 0 {
        return Err("missing-gate-network-policy".to_owned());
    }
    Ok(())
}

pub(crate) fn civil_from_unix_days(days_since_epoch: i64) -> (u32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        u32::try_from(year).unwrap_or(1970),
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn utc_date_from_unix_secs(secs: u64) -> Result<(u32, u32, u32), String> {
    let days = i64::try_from(secs / 86_400).map_err(|_| "system-clock-overflow".to_owned())?;
    Ok(civil_from_unix_days(days))
}

fn current_utc_date() -> Result<(u32, u32, u32), String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system-clock-before-unix-epoch".to_owned())?
        .as_secs();
    utc_date_from_unix_secs(secs)
}

pub(crate) fn parse_iso_date_ymd(raw: &str) -> Result<(u32, u32, u32), String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err("invalid-governance-exception-date".to_owned());
    }
    let year = raw[0..4]
        .parse::<u32>()
        .map_err(|_| "invalid-governance-exception-date".to_owned())?;
    let month = raw[5..7]
        .parse::<u32>()
        .map_err(|_| "invalid-governance-exception-date".to_owned())?;
    let day = raw[8..10]
        .parse::<u32>()
        .map_err(|_| "invalid-governance-exception-date".to_owned())?;
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err("invalid-governance-exception-date".to_owned()),
    };
    if year < 2020 || day == 0 || day > max_day {
        return Err("invalid-governance-exception-date".to_owned());
    }
    Ok((year, month, day))
}

#[derive(Default)]
struct GovernanceExceptionDraft {
    id: Option<String>,
    status: Option<String>,
    owner: Option<String>,
    scope: Option<Vec<String>>,
    vet_exemptions: Option<Vec<String>>,
    risk: Option<String>,
    compensating_controls: Option<Vec<String>>,
    review_by: Option<String>,
    kind: Option<String>,
    package: Option<String>,
    version: Option<String>,
    advisory: Option<String>,
    approved_by: Option<String>,
    issued_at: Option<String>,
    expires: Option<String>,
    renewed_from: Option<String>,
    renewal_approved_by: Option<String>,
}

/// Validated temporary `kind = "dependency-age"` exception bypassing the minimum publish-age gate
/// for one exact `(package, version)` pair under an active security advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedDependencyAgeException {
    pub(crate) id: String,
    pub(crate) package: String,
    pub(crate) version: String,
    pub(crate) advisory: String,
    pub(crate) approved_by: String,
    pub(crate) issued_at: (u32, u32, u32),
    pub(crate) expires: (u32, u32, u32),
    pub(crate) renewed_from: Option<String>,
    pub(crate) renewal_approved_by: Option<String>,
}

/// Validated governance exception record parsed once by [`validate_governance_exceptions`] and
/// reused directly by downstream checks such as [`validate_supply_chain_vet_exemptions`] and
/// `xtask deps-age`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedGovernanceException {
    pub(crate) id: String,
    pub(crate) status: String,
    pub(crate) scope: Vec<String>,
    pub(crate) vet_exemptions: Vec<(String, String)>,
    pub(crate) dependency_age: Option<ValidatedDependencyAgeException>,
}

const MAX_DEPENDENCY_AGE_EXCEPTION_DAYS: u64 = 30;

fn is_valid_rustsec_advisory(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("RUSTSEC-") else {
        return false;
    };
    let Some((year_str, seq_str)) = rest.split_once('-') else {
        return false;
    };
    if year_str.len() != 4
        || !year_str.bytes().all(|b| b.is_ascii_digit())
        || seq_str.len() < 4
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    year_str.parse::<u32>().is_ok_and(|year| year >= 2017)
}

fn resolve_security_authorizer(
    raw: &str,
    identity_registry: &crate::evidence::IdentityRegistry,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    let lowered = trimmed.to_ascii_lowercase();
    if identity_registry
        .non_reviewer_contributors
        .contains(&lowered)
    {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    let canonical = identity_registry
        .registered_security_authorizers
        .iter()
        .find(|id| id.eq_ignore_ascii_case(trimmed))
        .cloned()
        .or_else(|| {
            identity_registry
                .registered_security_authorizers
                .iter()
                .find(|id| {
                    identity_registry
                        .identity_aliases
                        .get(*id)
                        .is_some_and(|aliases| aliases.contains(&lowered))
                })
                .cloned()
        })
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let canonical_is_excluded = identity_registry
        .non_reviewer_contributors
        .contains(&canonical.to_ascii_lowercase())
        || identity_registry
            .identity_aliases
            .get(&canonical)
            .is_some_and(|aliases| {
                aliases
                    .iter()
                    .any(|alias| identity_registry.non_reviewer_contributors.contains(alias))
            });
    if canonical_is_excluded {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    Ok(canonical)
}

fn finalize_dependency_age_exception(
    draft: GovernanceExceptionDraft,
    identity_registry: &crate::evidence::IdentityRegistry,
    seen_ids: &mut BTreeSet<String>,
    seen_dep_age: &mut BTreeSet<(String, String)>,
    today_utc: (u32, u32, u32),
) -> Result<ValidatedGovernanceException, String> {
    if draft.status.is_some()
        || draft.owner.is_some()
        || draft.scope.is_some()
        || draft.vet_exemptions.is_some()
        || draft.risk.is_some()
        || draft.compensating_controls.is_some()
        || draft.review_by.is_some()
    {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    let id = draft
        .id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    if !seen_ids.insert(id.clone()) {
        return Err("duplicate-governance-exception-id".to_owned());
    }
    let package = draft
        .package
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let version = draft
        .version
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        })
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let advisory = draft
        .advisory
        .filter(|s| is_valid_rustsec_advisory(s))
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let approved_by_raw = draft
        .approved_by
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let approved_by = resolve_security_authorizer(&approved_by_raw, identity_registry)?;
    let issued_at_raw = draft
        .issued_at
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let issued_at = parse_iso_date_ymd(&issued_at_raw)
        .map_err(|_| "dependency-age-exception-invalid".to_owned())?;
    if issued_at > today_utc {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    let expires_raw = draft
        .expires
        .ok_or_else(|| "dependency-age-exception-invalid".to_owned())?;
    let expires = parse_iso_date_ymd(&expires_raw)
        .map_err(|_| "dependency-age-exception-invalid".to_owned())?;
    if expires < issued_at {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    if expires < today_utc {
        return Err("overdue-governance-exception".to_owned());
    }
    let issued_days = crate::deps_age::days_from_civil_utc(issued_at.0, issued_at.1, issued_at.2)
        .map_err(|_| "dependency-age-exception-invalid".to_owned())?;
    let expires_days = crate::deps_age::days_from_civil_utc(expires.0, expires.1, expires.2)
        .map_err(|_| "dependency-age-exception-invalid".to_owned())?;
    if expires_days.saturating_sub(issued_days) > MAX_DEPENDENCY_AGE_EXCEPTION_DAYS {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    let (renewed_from, renewal_approved_by) = match (draft.renewed_from, draft.renewal_approved_by)
    {
        (None, None) => (None, None),
        (Some(prev_id), Some(renewer_raw)) => {
            if prev_id.trim().is_empty() || prev_id == id {
                return Err("dependency-age-exception-invalid".to_owned());
            }
            let renewer = resolve_security_authorizer(&renewer_raw, identity_registry)?;
            if renewer == approved_by {
                return Err("dependency-age-exception-invalid".to_owned());
            }
            (Some(prev_id), Some(renewer))
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("dependency-age-exception-invalid".to_owned());
        }
    };
    if !seen_dep_age.insert((package.clone(), version.clone())) {
        return Err("dependency-age-exception-invalid".to_owned());
    }
    Ok(ValidatedGovernanceException {
        id: id.clone(),
        status: String::new(),
        scope: Vec::new(),
        vet_exemptions: Vec::new(),
        dependency_age: Some(ValidatedDependencyAgeException {
            id,
            package,
            version,
            advisory,
            approved_by,
            issued_at,
            expires,
            renewed_from,
            renewal_approved_by,
        }),
    })
}

fn parse_vet_exemption_spec(raw: &str) -> Result<(String, String), String> {
    let Some((crate_name, version)) = raw.trim().split_once(' ') else {
        return Err("malformed-governance-exception".to_owned());
    };
    if version.contains(char::is_whitespace)
        || !crate_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("malformed-governance-exception".to_owned());
    }
    Ok((crate_name.to_owned(), version.to_owned()))
}

fn finalize_governance_exception(
    draft: GovernanceExceptionDraft,
    repo_root: &Path,
    registered_roles: &BTreeSet<String>,
    identity_registry: &crate::evidence::IdentityRegistry,
    seen_ids: &mut BTreeSet<String>,
    seen_dep_age: &mut BTreeSet<(String, String)>,
    today_utc: (u32, u32, u32),
) -> Result<ValidatedGovernanceException, String> {
    if let Some(kind) = draft.kind.as_deref() {
        if kind == "dependency-age" {
            return finalize_dependency_age_exception(
                draft,
                identity_registry,
                seen_ids,
                seen_dep_age,
                today_utc,
            );
        }
        return Err("dependency-age-exception-invalid".to_owned());
    }
    if draft.package.is_some()
        || draft.version.is_some()
        || draft.advisory.is_some()
        || draft.approved_by.is_some()
        || draft.issued_at.is_some()
        || draft.expires.is_some()
        || draft.renewed_from.is_some()
        || draft.renewal_approved_by.is_some()
    {
        return Err("malformed-governance-exception".to_owned());
    }
    let id = draft
        .id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    if !seen_ids.insert(id.clone()) {
        return Err("duplicate-governance-exception-id".to_owned());
    }
    let status = draft
        .status
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    if !matches!(status.as_str(), "accepted" | "mitigated" | "closed") {
        return Err("invalid-governance-exception-status".to_owned());
    }
    let owner = draft
        .owner
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    if !registered_roles.contains(&owner) {
        return Err("unregistered-governance-exception-owner".to_owned());
    }
    let scope = draft
        .scope
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    if scope.is_empty() {
        return Err("empty-governance-exception-scope".to_owned());
    }
    for rel in &scope {
        let trimmed = rel.trim();
        let path = Path::new(trimmed);
        let mut components = path.components().peekable();
        let is_valid_relative = !trimmed.contains('\\')
            && components.peek().is_some()
            && components.all(|c| matches!(c, std::path::Component::Normal(_)));
        if !is_valid_relative || !repo_root.join(path).exists() {
            return Err("missing-governance-exception-scope-path".to_owned());
        }
    }
    let mut parsed_vet_exemptions = Vec::new();
    if let Some(vet_items) = draft.vet_exemptions {
        if vet_items.is_empty() {
            return Err("empty-governance-exception-vet-exemptions".to_owned());
        }
        let mut seen_vet = BTreeSet::new();
        for item in &vet_items {
            let parsed = parse_vet_exemption_spec(item)?;
            if !seen_vet.insert(parsed.clone()) {
                return Err("duplicate-governance-exception-vet-exemption".to_owned());
            }
            parsed_vet_exemptions.push(parsed);
        }
    }
    let _risk = draft
        .risk
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    let controls = draft
        .compensating_controls
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    if controls.is_empty() || controls.iter().any(|c| c.trim().is_empty()) {
        return Err("empty-governance-exception-controls".to_owned());
    }
    let review_by_raw = draft
        .review_by
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    let review_by = parse_iso_date_ymd(&review_by_raw)?;
    if status != "closed" && review_by < today_utc {
        return Err("overdue-governance-exception".to_owned());
    }
    Ok(ValidatedGovernanceException {
        id,
        status,
        scope,
        vet_exemptions: parsed_vet_exemptions,
        dependency_age: None,
    })
}

#[derive(Clone, Copy)]
enum ExceptionArrayField {
    Scope,
    VetExemptions,
    CompensatingControls,
}

/// Validate `governance/exceptions.toml` schema, unique IDs, recognized status, registered
/// owner role, existing scope paths, non-empty compensating controls, and non-overdue review dates,
/// returning the typed validated exception records.
pub(crate) fn validate_governance_exceptions(
    repo_root: &Path,
    exceptions_toml: &str,
    identities_toml: &str,
    today_utc: (u32, u32, u32),
) -> Result<Vec<ValidatedGovernanceException>, String> {
    let registered_roles: BTreeSet<String> = parse_registered_roles(identities_toml)?
        .unwrap_or_default()
        .into_iter()
        .collect();
    let identity_registry = crate::evidence::parse_identity_registry(identities_toml)?;
    let mut schema_version_ok = false;
    let mut current: Option<GovernanceExceptionDraft> = None;
    let mut seen_ids = BTreeSet::new();
    let mut seen_dep_age = BTreeSet::new();
    let mut validated = Vec::new();
    let mut active_array_field: Option<ExceptionArrayField> = None;
    let mut array_collector = TomlArrayCollector::default();

    for raw_line in exceptions_toml.lines() {
        let trimmed = crate::evidence::strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(field) = active_array_field {
            if let Some(body) = array_collector
                .push_line(trimmed)
                .map_err(|()| "malformed-governance-exception".to_owned())?
            {
                let items = parse_string_list(&body)
                    .map_err(|_| "malformed-governance-exception".to_owned())?;
                let Some(draft) = current.as_mut() else {
                    return Err("malformed-governance-exception".to_owned());
                };
                match field {
                    ExceptionArrayField::Scope => draft.scope = Some(items),
                    ExceptionArrayField::VetExemptions => draft.vet_exemptions = Some(items),
                    ExceptionArrayField::CompensatingControls => {
                        draft.compensating_controls = Some(items);
                    }
                }
                active_array_field = None;
            }
            continue;
        }
        if trimmed == "[[exceptions]]" {
            if let Some(prev) = current.take() {
                validated.push(finalize_governance_exception(
                    prev,
                    repo_root,
                    &registered_roles,
                    &identity_registry,
                    &mut seen_ids,
                    &mut seen_dep_age,
                    today_utc,
                )?);
            }
            current = Some(GovernanceExceptionDraft::default());
            continue;
        }
        if trimmed.starts_with('[') {
            return Err("malformed-governance-exception".to_owned());
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err("malformed-governance-exception".to_owned());
        };
        let key = k.trim();
        let val = v.trim();
        if current.is_none() {
            if key == "schema_version" && val == "1" {
                schema_version_ok = true;
                continue;
            }
            return Err("malformed-governance-exception".to_owned());
        }
        let Some(draft) = current.as_mut() else {
            return Err("malformed-governance-exception".to_owned());
        };
        match key {
            "id"
            | "status"
            | "owner"
            | "risk"
            | "review_by"
            | "kind"
            | "package"
            | "version"
            | "advisory"
            | "approved_by"
            | "issued_at"
            | "expires"
            | "renewed_from"
            | "renewal_approved_by" => {
                let Some(unquoted) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                    return Err("malformed-governance-exception".to_owned());
                };
                let slot = match key {
                    "id" => &mut draft.id,
                    "status" => &mut draft.status,
                    "owner" => &mut draft.owner,
                    "risk" => &mut draft.risk,
                    "review_by" => &mut draft.review_by,
                    "kind" => &mut draft.kind,
                    "package" => &mut draft.package,
                    "version" => &mut draft.version,
                    "advisory" => &mut draft.advisory,
                    "approved_by" => &mut draft.approved_by,
                    "issued_at" => &mut draft.issued_at,
                    "expires" => &mut draft.expires,
                    "renewed_from" => &mut draft.renewed_from,
                    "renewal_approved_by" => &mut draft.renewal_approved_by,
                    _ => return Err("malformed-governance-exception".to_owned()),
                };
                if slot.is_some() {
                    return Err("malformed-governance-exception".to_owned());
                }
                *slot = Some(unquoted.to_owned());
            }
            "scope" | "vet_exemptions" | "compensating_controls" => {
                let field = match key {
                    "scope" => ExceptionArrayField::Scope,
                    "vet_exemptions" => ExceptionArrayField::VetExemptions,
                    _ => ExceptionArrayField::CompensatingControls,
                };
                let slot = match field {
                    ExceptionArrayField::Scope => &mut draft.scope,
                    ExceptionArrayField::VetExemptions => &mut draft.vet_exemptions,
                    ExceptionArrayField::CompensatingControls => &mut draft.compensating_controls,
                };
                if slot.is_some() {
                    return Err("malformed-governance-exception".to_owned());
                }
                match array_collector
                    .start(val)
                    .map_err(|()| "malformed-governance-exception".to_owned())?
                {
                    Some(body) => {
                        let items = parse_string_list(&body)
                            .map_err(|_| "malformed-governance-exception".to_owned())?;
                        *slot = Some(items);
                    }
                    None => active_array_field = Some(field),
                }
            }
            _ => return Err("malformed-governance-exception".to_owned()),
        }
    }
    if array_collector.is_active() || !schema_version_ok {
        return Err("malformed-governance-exception".to_owned());
    }
    if let Some(last) = current {
        validated.push(finalize_governance_exception(
            last,
            repo_root,
            &registered_roles,
            &identity_registry,
            &mut seen_ids,
            &mut seen_dep_age,
            today_utc,
        )?);
    }
    Ok(validated)
}

fn unquote_dependabot_scalar(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid-dependabot-config".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        return rest
            .strip_suffix('"')
            .filter(|s| !s.is_empty() && !s.contains('"'))
            .ok_or_else(|| "invalid-dependabot-config".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return rest
            .strip_suffix('\'')
            .filter(|s| !s.is_empty() && !s.contains('\''))
            .ok_or_else(|| "invalid-dependabot-config".to_owned());
    }
    if trimmed.starts_with(['{', '[', '|', '>', '&', '*', '!'])
        || trimmed.contains(['{', '}', '[', ']'])
    {
        return Err("invalid-dependabot-config".to_owned());
    }
    Ok(trimmed)
}

/// Reject `.github/dependabot.yaml` (any entry type including symlinks) so only the
/// canonical `.github/dependabot.yml` configuration can exist in the repository.
pub(crate) fn validate_no_alternate_dependabot_path(repo_root: &Path) -> Result<(), String> {
    let alt = repo_root.join(".github/dependabot.yaml");
    match fs::symlink_metadata(&alt) {
        Ok(_) => Err("forbidden-dependabot-config-path: .github/dependabot.yaml".to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("read {}: {err}", alt.display())),
    }
}

/// Validate `.github/dependabot.yml` against `ci/gates.toml` using a strict closed schema:
/// - requires `version: 2` and at least one `updates` entry;
/// - admits only allowlisted entry keys (`package-ecosystem`, `directory`, `schedule`,
///   `cooldown`, `open-pull-requests-limit`, `labels`, `groups`);
/// - forbids any `package-ecosystem` other than `"github-actions"` (for example `"cargo"`);
/// - requires `directory: "/"`, `open-pull-requests-limit >= 1`, and a closed `cooldown`
///   mapping containing exclusively `default-days` matching
///   `[dependency_updates].minimum_publish_age_days` (rejecting `include`, `exclude`,
///   SemVer overrides, or unknown keys).
pub(crate) fn validate_dependabot_policy(
    dependabot_yml: &str,
    gates_toml: &str,
) -> Result<(), String> {
    let expected_cooldown = crate::deps_age::parse_minimum_publish_age_days(gates_toml)?;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SubSection {
        None,
        Cooldown,
        Schedule,
        Labels,
        Groups,
    }

    #[derive(Default)]
    struct UpdateEntry {
        seen_keys: BTreeSet<String>,
        ecosystem: Option<String>,
        directory: Option<String>,
        cooldown_days: Option<u64>,
        pr_limit: Option<u64>,
        schedule_keys: BTreeSet<String>,
        schedule_interval: Option<String>,
        saw_labels: bool,
        label_count: usize,
        saw_groups: bool,
        seen_groups: BTreeSet<String>,
        active_group: Option<String>,
        active_group_in_patterns: bool,
        active_group_pattern_count: usize,
    }

    let finish_active_group = |entry: &mut UpdateEntry| -> Result<(), String> {
        if entry.active_group.take().is_some() {
            if !entry.active_group_in_patterns || entry.active_group_pattern_count == 0 {
                return Err("invalid-dependabot-config".to_owned());
            }
            entry.active_group_in_patterns = false;
            entry.active_group_pattern_count = 0;
        }
        Ok(())
    };

    let apply_entry_field = |entry: &mut UpdateEntry,
                             key: &str,
                             val: &str,
                             sub_section: &mut SubSection|
     -> Result<(), String> {
        let key = key.trim();
        if !entry.seen_keys.insert(key.to_owned()) {
            return Err("invalid-dependabot-config".to_owned());
        }
        *sub_section = SubSection::None;
        match key {
            "package-ecosystem" => {
                entry.ecosystem = Some(unquote_dependabot_scalar(val)?.to_owned());
            }
            "directory" => {
                entry.directory = Some(unquote_dependabot_scalar(val)?.to_owned());
            }
            "open-pull-requests-limit" => {
                let parsed = unquote_dependabot_scalar(val)?
                    .parse::<u64>()
                    .map_err(|_| "invalid-dependabot-config".to_owned())?;
                entry.pr_limit = Some(parsed);
            }
            "cooldown" => {
                if !val.trim().is_empty() {
                    return Err("invalid-dependabot-config".to_owned());
                }
                *sub_section = SubSection::Cooldown;
            }
            "schedule" => {
                if !val.trim().is_empty() {
                    return Err("invalid-dependabot-config".to_owned());
                }
                *sub_section = SubSection::Schedule;
            }
            "labels" => {
                if !val.trim().is_empty() {
                    return Err("invalid-dependabot-config".to_owned());
                }
                entry.saw_labels = true;
                *sub_section = SubSection::Labels;
            }
            "groups" => {
                if !val.trim().is_empty() {
                    return Err("invalid-dependabot-config".to_owned());
                }
                entry.saw_groups = true;
                *sub_section = SubSection::Groups;
            }
            _ => return Err("invalid-dependabot-config".to_owned()),
        }
        Ok(())
    };

    let finalize_entry = |mut entry: UpdateEntry| -> Result<(), String> {
        finish_active_group(&mut entry)?;
        let eco = entry
            .ecosystem
            .ok_or_else(|| "invalid-dependabot-config".to_owned())?;
        if eco != "github-actions" {
            return Err("forbidden-dependabot-ecosystem".to_owned());
        }
        if entry.directory.as_deref() != Some("/") {
            return Err("invalid-dependabot-config".to_owned());
        }
        if !entry.pr_limit.is_some_and(|n| n >= 1) {
            return Err("invalid-dependabot-config".to_owned());
        }
        if entry.schedule_interval.is_none() {
            return Err("invalid-dependabot-config".to_owned());
        }
        if entry.saw_labels && entry.label_count == 0 {
            return Err("invalid-dependabot-config".to_owned());
        }
        if entry.saw_groups && entry.seen_groups.is_empty() {
            return Err("invalid-dependabot-config".to_owned());
        }
        if entry.cooldown_days != Some(expected_cooldown) {
            return Err("dependabot-cooldown-mismatch".to_owned());
        }
        Ok(())
    };

    let mut saw_version_2 = false;
    let mut saw_updates = false;
    let mut in_updates = false;
    let mut sub_section = SubSection::None;
    let mut current: Option<UpdateEntry> = None;
    let mut entry_count = 0usize;

    for raw_line in dependabot_yml.lines() {
        if raw_line.contains('\r') || raw_line.contains('\u{2028}') || raw_line.contains('\u{2029}')
        {
            return Err("invalid-dependabot-config".to_owned());
        }
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        if raw_line[indent..].starts_with('\t') {
            return Err("invalid-dependabot-config".to_owned());
        }
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if indent == 0 {
            sub_section = SubSection::None;
            if let Some(prev) = current.take() {
                finalize_entry(prev)?;
                entry_count = entry_count.saturating_add(1);
            }
            in_updates = false;
            let Some((key, val)) = trimmed.split_once(':') else {
                return Err("invalid-dependabot-config".to_owned());
            };
            match key.trim() {
                "version" => {
                    if saw_version_2 || unquote_dependabot_scalar(val)? != "2" {
                        return Err("invalid-dependabot-config".to_owned());
                    }
                    saw_version_2 = true;
                }
                "updates" => {
                    if saw_updates || !val.trim().is_empty() {
                        return Err("invalid-dependabot-config".to_owned());
                    }
                    saw_updates = true;
                    in_updates = true;
                }
                _ => return Err("invalid-dependabot-config".to_owned()),
            }
            continue;
        }
        if !in_updates {
            return Err("invalid-dependabot-config".to_owned());
        }
        if indent == 2 {
            let Some(rest) = trimmed.strip_prefix("- ") else {
                return Err("invalid-dependabot-config".to_owned());
            };
            sub_section = SubSection::None;
            if let Some(prev) = current.take() {
                finalize_entry(prev)?;
                entry_count = entry_count.saturating_add(1);
            }
            let mut entry = UpdateEntry::default();
            let Some((key, val)) = rest.trim().split_once(':') else {
                return Err("invalid-dependabot-config".to_owned());
            };
            apply_entry_field(&mut entry, key, val, &mut sub_section)?;
            current = Some(entry);
            continue;
        }
        let Some(entry) = current.as_mut() else {
            return Err("invalid-dependabot-config".to_owned());
        };
        if indent == 4 {
            finish_active_group(entry)?;
            let Some((key, val)) = trimmed.split_once(':') else {
                return Err("invalid-dependabot-config".to_owned());
            };
            apply_entry_field(entry, key, val, &mut sub_section)?;
            continue;
        }
        match sub_section {
            SubSection::None => return Err("invalid-dependabot-config".to_owned()),
            SubSection::Cooldown => {
                if indent != 6 {
                    return Err("dependabot-cooldown-mismatch".to_owned());
                }
                let Some((key, val)) = trimmed.split_once(':') else {
                    return Err("dependabot-cooldown-mismatch".to_owned());
                };
                if key.trim() != "default-days" {
                    return Err("dependabot-cooldown-mismatch".to_owned());
                }
                if entry.cooldown_days.is_some() {
                    return Err("invalid-dependabot-config".to_owned());
                }
                let parsed = unquote_dependabot_scalar(val)?
                    .parse::<u64>()
                    .map_err(|_| "dependabot-cooldown-mismatch".to_owned())?;
                entry.cooldown_days = Some(parsed);
            }
            SubSection::Schedule => {
                if indent != 6 {
                    return Err("invalid-dependabot-config".to_owned());
                }
                let Some((key, val)) = trimmed.split_once(':') else {
                    return Err("invalid-dependabot-config".to_owned());
                };
                let key = key.trim();
                if !entry.schedule_keys.insert(key.to_owned()) {
                    return Err("invalid-dependabot-config".to_owned());
                }
                match key {
                    "interval" => {
                        let interval = unquote_dependabot_scalar(val)?;
                        if !matches!(interval, "daily" | "weekly" | "monthly") {
                            return Err("invalid-dependabot-config".to_owned());
                        }
                        entry.schedule_interval = Some(interval.to_owned());
                    }
                    "day" | "time" | "timezone" => {
                        let _ = unquote_dependabot_scalar(val)?;
                    }
                    _ => return Err("invalid-dependabot-config".to_owned()),
                }
            }
            SubSection::Labels => {
                if indent != 6 {
                    return Err("invalid-dependabot-config".to_owned());
                }
                let Some(item) = trimmed.strip_prefix("- ") else {
                    return Err("invalid-dependabot-config".to_owned());
                };
                let _ = unquote_dependabot_scalar(item)?;
                entry.label_count = entry.label_count.saturating_add(1);
            }
            SubSection::Groups => match indent {
                6 => {
                    finish_active_group(entry)?;
                    let Some((group_name, val)) = trimmed.split_once(':') else {
                        return Err("invalid-dependabot-config".to_owned());
                    };
                    let group_name = group_name.trim();
                    if !val.trim().is_empty()
                        || group_name.is_empty()
                        || !group_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                        || !entry.seen_groups.insert(group_name.to_owned())
                    {
                        return Err("invalid-dependabot-config".to_owned());
                    }
                    entry.active_group = Some(group_name.to_owned());
                }
                8 => {
                    if entry.active_group.is_none() || entry.active_group_in_patterns {
                        return Err("invalid-dependabot-config".to_owned());
                    }
                    let Some((key, val)) = trimmed.split_once(':') else {
                        return Err("invalid-dependabot-config".to_owned());
                    };
                    if key.trim() != "patterns" || !val.trim().is_empty() {
                        return Err("invalid-dependabot-config".to_owned());
                    }
                    entry.active_group_in_patterns = true;
                }
                10 => {
                    if !entry.active_group_in_patterns {
                        return Err("invalid-dependabot-config".to_owned());
                    }
                    let Some(item) = trimmed.strip_prefix("- ") else {
                        return Err("invalid-dependabot-config".to_owned());
                    };
                    let _ = unquote_dependabot_scalar(item)?;
                    entry.active_group_pattern_count =
                        entry.active_group_pattern_count.saturating_add(1);
                }
                _ => return Err("invalid-dependabot-config".to_owned()),
            },
        }
    }
    if let Some(last) = current.take() {
        finalize_entry(last)?;
        entry_count = entry_count.saturating_add(1);
    }
    if !saw_version_2 || entry_count == 0 {
        return Err("invalid-dependabot-config".to_owned());
    }
    Ok(())
}

/// Verify that every Windows or non-Unix portable source module under
/// `crates/munio-store-local/src/` (whether matched by filename convention `windows_*.rs`,
/// `portable_*.rs`, `*_portable.rs`, or declared as a non-test external module under
/// `#[cfg(...)]` referencing `windows` or `not(unix)`) is explicitly listed in the `scope` of the
/// accepted `windows-pure-std-local-store-durability-and-identity` governance exception.
pub(crate) fn validate_windows_local_store_exception_scope(
    repo_root: &Path,
    exceptions: &[ValidatedGovernanceException],
) -> Result<(), String> {
    let store_src = repo_root.join("crates/munio-store-local/src");
    if !store_src.is_dir() {
        return Ok(());
    }
    let mut rs_files = BTreeSet::new();
    collect_rs_files_recursively(&store_src, &mut rs_files)?;
    let mut windows_modules = BTreeSet::new();
    for file_path in &rs_files {
        let rel = repo_relative_slash_path(repo_root, file_path)
            .ok_or_else(|| "unreadable-local-store-src-dir".to_owned())?;
        if let Some(name_str) = file_path.file_name().and_then(|n| n.to_str())
            && is_windows_or_portable_filename(name_str)
        {
            windows_modules.insert(rel);
        }
        let source = fs::read_to_string(file_path)
            .map_err(|_| "unreadable-local-store-src-dir".to_owned())?;
        for resolved in collect_cfg_windows_or_non_unix_external_modules(file_path, &source)? {
            let resolved_rel = repo_relative_slash_path(repo_root, &resolved)
                .ok_or_else(|| "unreadable-local-store-src-dir".to_owned())?;
            windows_modules.insert(resolved_rel);
        }
    }
    if windows_modules.is_empty() {
        return Ok(());
    }
    let Some(exception) = exceptions.iter().find(|exc| {
        exc.id == "windows-pure-std-local-store-durability-and-identity" && exc.status == "accepted"
    }) else {
        return Err("missing-windows-local-store-exception-scope".to_owned());
    };
    let declared_scope: BTreeSet<&str> = exception.scope.iter().map(String::as_str).collect();
    for rel_path in &windows_modules {
        if !declared_scope.contains(rel_path.as_str()) {
            return Err("missing-windows-local-store-exception-scope".to_owned());
        }
    }
    Ok(())
}

fn collect_rs_files_recursively(dir: &Path, out: &mut BTreeSet<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-local-store-src-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-local-store-src-dir".to_owned())?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_recursively(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.insert(path);
        }
    }
    Ok(())
}

fn repo_relative_slash_path(repo_root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(repo_root).ok()?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            std::path::Component::Normal(seg) => parts.push(seg.to_str()?.to_owned()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn is_windows_or_portable_filename(name: &str) -> bool {
    name.ends_with(".rs")
        && (name.starts_with("windows_")
            || name.starts_with("portable_")
            || name.ends_with("_portable.rs"))
}

fn collect_cfg_windows_or_non_unix_external_modules(
    declaring_file: &Path,
    source: &str,
) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut active_attr: Option<String> = None;
    let mut bracket_depth: usize = 0;

    for raw_line in source.lines() {
        let code = raw_line.split("//").next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if let Some(mut buf) = active_attr.take() {
            buf.push(' ');
            buf.push_str(code);
            bracket_depth = update_bracket_depth(bracket_depth, code);
            if bracket_depth == 0 {
                pending_attrs.push(buf);
            } else {
                active_attr = Some(buf);
            }
            continue;
        }
        if code.starts_with("#[") {
            let depth = update_bracket_depth(0, code);
            if depth == 0 {
                pending_attrs.push(code.to_owned());
            } else {
                bracket_depth = depth;
                active_attr = Some(code.to_owned());
            }
            continue;
        }
        if let Some(mod_ident) = parse_external_mod_declaration(code)
            && mod_ident != "tests"
            && !pending_attrs.iter().any(|attr| cfg_attr_is_test_only(attr))
        {
            let mut targets_windows_or_non_unix = false;
            for attr in &pending_attrs {
                if cfg_attr_targets_windows_or_non_unix(attr)? {
                    targets_windows_or_non_unix = true;
                }
            }
            if targets_windows_or_non_unix {
                let explicit_path = pending_attrs.iter().find_map(|attr| parse_path_attr(attr));
                out.push(resolve_external_mod_file(
                    declaring_file,
                    mod_ident,
                    explicit_path.as_deref(),
                ));
            }
        }
        pending_attrs.clear();
    }
    Ok(out)
}

fn update_bracket_depth(mut depth: usize, fragment: &str) -> usize {
    for ch in fragment.chars() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

fn parse_external_mod_declaration(line: &str) -> Option<&str> {
    let without_semi = line.strip_suffix(';')?.trim_end();
    let rest = if let Some(after_pub) = without_semi.strip_prefix("pub") {
        let trimmed = after_pub.trim_start();
        if let Some(after_lparen) = trimmed.strip_prefix('(') {
            let (_, after_rparen) = after_lparen.split_once(')')?;
            after_rparen.trim_start()
        } else if after_pub.starts_with(|c: char| c.is_ascii_whitespace()) {
            trimmed
        } else {
            return None;
        }
    } else {
        without_semi
    };
    let ident = rest.strip_prefix("mod")?.trim_start();
    if ident.is_empty()
        || !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some(ident)
}

fn strip_cfg_attr_inner(attr: &str) -> Option<&str> {
    let inner = attr.trim().strip_prefix("#[")?.strip_suffix(']')?.trim();
    let args = inner.strip_prefix("cfg")?.trim();
    args.strip_prefix('(')?.strip_suffix(')')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

enum CfgExpr {
    All(Vec<CfgExpr>),
    Any(Vec<CfgExpr>),
    Not(Box<CfgExpr>),
    Atom { key: String, value: Option<String> },
}

impl CfgExpr {
    fn eval(&self, env: &dyn Fn(&str, Option<&str>) -> TriBool) -> TriBool {
        match self {
            Self::All(items) => {
                let mut saw_unknown = false;
                for item in items {
                    match item.eval(env) {
                        TriBool::False => return TriBool::False,
                        TriBool::Unknown => saw_unknown = true,
                        TriBool::True => {}
                    }
                }
                if saw_unknown {
                    TriBool::Unknown
                } else {
                    TriBool::True
                }
            }
            Self::Any(items) => {
                let mut saw_unknown = false;
                for item in items {
                    match item.eval(env) {
                        TriBool::True => return TriBool::True,
                        TriBool::Unknown => saw_unknown = true,
                        TriBool::False => {}
                    }
                }
                if saw_unknown {
                    TriBool::Unknown
                } else {
                    TriBool::False
                }
            }
            Self::Not(inner) => match inner.eval(env) {
                TriBool::True => TriBool::False,
                TriBool::False => TriBool::True,
                TriBool::Unknown => TriBool::Unknown,
            },
            Self::Atom { key, value } => env(key, value.as_deref()),
        }
    }
}

/// Supported Windows `(target_env, target_vendor)` configurations evaluated when checking whether
/// an external `#[cfg(...)]` module declaration may compile on Windows.
const SUPPORTED_WINDOWS_TARGETS: &[(&str, &str)] = &[
    ("msvc", "pc"),
    ("msvc", "uwp"),
    ("gnu", "pc"),
    ("gnu", "uwp"),
    ("gnullvm", "pc"),
    ("gnullvm", "uwp"),
];

struct CfgParser<'a> {
    rest: &'a str,
}

impl<'a> CfgParser<'a> {
    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start();
    }

    fn parse_ident(&mut self) -> Option<&'a str> {
        self.skip_ws();
        let end = self
            .rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.rest.len());
        if end == 0 {
            return None;
        }
        let ident = &self.rest[..end];
        self.rest = &self.rest[end..];
        Some(ident)
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        let after_q = self.rest.strip_prefix('"')?;
        let (val, tail) = after_q.split_once('"')?;
        self.rest = tail;
        Some(val.to_owned())
    }

    fn parse_list(&mut self) -> Option<Vec<CfgExpr>> {
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if let Some(tail) = self.rest.strip_prefix(')') {
                self.rest = tail;
                return Some(items);
            }
            items.push(self.parse_expr()?);
            self.skip_ws();
            if let Some(tail) = self.rest.strip_prefix(',') {
                self.rest = tail;
            } else {
                let tail = self.rest.strip_prefix(')')?;
                self.rest = tail;
                return Some(items);
            }
        }
    }

    fn parse_expr(&mut self) -> Option<CfgExpr> {
        let ident = self.parse_ident()?;
        self.skip_ws();
        if let Some(tail) = self.rest.strip_prefix('(') {
            self.rest = tail;
            return match ident {
                "all" => Some(CfgExpr::All(self.parse_list()?)),
                "any" => Some(CfgExpr::Any(self.parse_list()?)),
                "not" => {
                    let inner = self.parse_expr()?;
                    self.skip_ws();
                    self.rest = self.rest.strip_prefix(')')?;
                    Some(CfgExpr::Not(Box::new(inner)))
                }
                _ => None,
            };
        }
        let value = if let Some(tail) = self.rest.strip_prefix('=') {
            self.rest = tail;
            Some(self.parse_string()?)
        } else {
            None
        };
        Some(CfgExpr::Atom {
            key: ident.to_owned(),
            value,
        })
    }
}

fn parse_cfg_expr(input: &str) -> Option<CfgExpr> {
    let mut parser = CfgParser { rest: input };
    let expr = parser.parse_expr()?;
    parser.skip_ws();
    parser.rest.is_empty().then_some(expr)
}

fn cfg_attr_is_test_only(attr: &str) -> bool {
    let Some(raw) = strip_cfg_attr_inner(attr) else {
        return false;
    };
    let Some(expr) = parse_cfg_expr(raw) else {
        return false;
    };
    expr.eval(&|key, value| {
        if key == "test" && value.is_none() {
            TriBool::False
        } else {
            TriBool::Unknown
        }
    }) == TriBool::False
}

fn cfg_attr_targets_windows_or_non_unix(attr: &str) -> Result<bool, String> {
    let Some(raw) = strip_cfg_attr_inner(attr) else {
        return Ok(false);
    };
    let Some(expr) = parse_cfg_expr(raw) else {
        return Err("unparseable-cfg-attribute".to_owned());
    };
    Ok(SUPPORTED_WINDOWS_TARGETS.iter().any(|&(env, vendor)| {
        expr.eval(&|key, value| match (key, value) {
            ("windows", None)
            | ("target_os", Some("windows"))
            | ("target_family", Some("windows")) => TriBool::True,
            ("unix", None)
            | ("test", None)
            | ("target_os", Some(_))
            | ("target_family", Some(_)) => TriBool::False,
            ("target_env", Some(v)) => {
                if v == env {
                    TriBool::True
                } else {
                    TriBool::False
                }
            }
            ("target_vendor", Some(v)) => {
                if v == vendor {
                    TriBool::True
                } else {
                    TriBool::False
                }
            }
            _ => TriBool::Unknown,
        }) != TriBool::False
    }))
}

fn parse_path_attr(attr: &str) -> Option<String> {
    let inner = attr.trim().strip_prefix("#[")?.strip_suffix(']')?.trim();
    let rhs = inner.strip_prefix("path")?.trim().strip_prefix('=')?.trim();
    let quoted = rhs.strip_prefix('"')?.strip_suffix('"')?;
    Some(quoted.to_owned())
}

fn resolve_external_mod_file(
    declaring_file: &Path,
    mod_ident: &str,
    explicit_path: Option<&str>,
) -> PathBuf {
    let parent = declaring_file.parent().unwrap_or_else(|| Path::new(""));
    let stem = declaring_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let mod_base = if matches!(stem, "lib" | "main" | "mod") {
        parent.to_path_buf()
    } else {
        parent.join(stem)
    };
    if let Some(rel_path) = explicit_path {
        let candidate = mod_base.join(rel_path);
        if candidate.is_file() {
            return candidate;
        }
        let parent_candidate = parent.join(rel_path);
        if parent_candidate.is_file() {
            return parent_candidate;
        }
        return candidate;
    }
    let file_candidate = mod_base.join(format!("{mod_ident}.rs"));
    if file_candidate.is_file() {
        return file_candidate;
    }
    let dir_candidate = mod_base.join(mod_ident).join("mod.rs");
    if dir_candidate.is_file() {
        return dir_candidate;
    }
    file_candidate
}

fn split_toml_key_segments(raw: &str) -> Result<Vec<(String, bool)>, String> {
    let err = || "malformed-supply-chain-vet-exemption".to_owned();
    let mut rest = raw.trim_matches([' ', '\t']);
    if rest.is_empty() {
        return Err(err());
    }
    let mut out = Vec::new();
    loop {
        let (seg, quoted, after) = if let Some(after_q) = rest.strip_prefix('"') {
            let (inner, after) = after_q.split_once('"').ok_or_else(err)?;
            if inner.contains('\\') {
                return Err(err());
            }
            (inner.to_owned(), true, after)
        } else if let Some(after_q) = rest.strip_prefix('\'') {
            let (inner, after) = after_q.split_once('\'').ok_or_else(err)?;
            (inner.to_owned(), true, after)
        } else {
            let end = rest.find(['.', ' ', '\t']).unwrap_or(rest.len());
            let bare = &rest[..end];
            if bare.is_empty()
                || !bare
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(err());
            }
            (bare.to_owned(), false, &rest[end..])
        };
        out.push((seg, quoted));
        let next = after.trim_start_matches([' ', '\t']);
        if next.is_empty() {
            return Ok(out);
        }
        let Some(after_dot) = next.strip_prefix('.') else {
            return Err(err());
        };
        rest = after_dot.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Err(err());
        }
    }
}

fn has_balanced_toml_delimiters_outside_quotes(line: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut square_depth: i32 = 0;
    let mut brace_depth: i32 = 0;
    for ch in line.chars() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' => square_depth += 1,
            ']' => {
                square_depth -= 1;
                if square_depth < 0 {
                    return false;
                }
            }
            '{' => brace_depth += 1,
            '}' => {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    !in_double && !in_single && square_depth == 0 && brace_depth == 0
}

fn split_toml_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '=' => return Some((&line[..idx], &line[idx + 1..])),
            _ => {}
        }
    }
    None
}

fn is_valid_supply_chain_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_supply_chain_exact_version_token(raw_val: &str) -> Option<&str> {
    let ver = raw_val.trim().strip_prefix('"')?.strip_suffix('"')?;
    if ver.is_empty()
        || ver.contains(char::is_whitespace)
        || ver.contains('"')
        || ver.contains('\\')
        || ver.contains('*')
    {
        return None;
    }
    Some(ver)
}

fn parse_supply_chain_non_empty_toml_string(raw_val: &str) -> Option<&str> {
    let inner = raw_val.trim().strip_prefix('"')?.strip_suffix('"')?;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return None;
        }
    }
    if escaped || inner.trim().is_empty() {
        return None;
    }
    Some(inner)
}

fn parse_supply_chain_exact_delta(raw_val: &str) -> Option<(&str, &str)> {
    let inner = raw_val.trim().strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') || inner.contains('\\') || inner.contains('*') {
        return None;
    }
    let (from_raw, to_raw) = inner.split_once("->")?;
    let from = from_raw.trim();
    let to = to_raw.trim();
    if from.is_empty()
        || to.is_empty()
        || from.contains(char::is_whitespace)
        || to.contains(char::is_whitespace)
        || to.contains("->")
    {
        return None;
    }
    Some((from, to))
}

/// Extract all `[[exemptions.<crate>]]` `(crate, version)` entries from `supply-chain/config.toml`
/// while enforcing a strict allowlist over the entire file.
///
/// Fails closed on any alternative TOML encoding of `exemptions` (`[exemptions]`,
/// `[exemptions.<crate>]`, dotted/quoted keys, inline tables, multiline strings, or unrecognized
/// keys inside an exemption block, including `dependency-criteria`), requires an explicit
/// `criteria = "safe-to-deploy"` on every exemption block, AND rejects any ungoverned top-level
/// sections or keys (such as `[imports.*]`, `[policy.*]`, `[[policy.*]]`, `[trusted.*]`,
/// `[[trusted.*]]`, `[wildcard-audits.*]`, or bare top-level keys outside `[cargo-vet]` /
/// `[[exemptions.<crate>]]`).
fn parse_supply_chain_vet_exemptions(
    vet_config_toml: &str,
) -> Result<BTreeSet<(String, String)>, String> {
    const ALLOWED_EXEMPTION_KEYS: [&str; 4] = ["version", "criteria", "notes", "suggest"];
    const REQUIRED_EXEMPTION_CRITERIA: &str = "safe-to-deploy";

    enum ConfigSection {
        Root,
        CargoVet,
        Exemption(String),
    }

    let mut entries = BTreeSet::new();
    let mut section = ConfigSection::Root;
    let mut active_version: Option<String> = None;
    let mut active_criteria: Option<String> = None;
    let mut seen_cargo_vet = false;
    let mut seen_cargo_vet_version = false;

    let flush = |sec: &mut ConfigSection,
                 version_opt: &mut Option<String>,
                 criteria_opt: &mut Option<String>,
                 out: &mut BTreeSet<(String, String)>|
     -> Result<(), String> {
        let prev = std::mem::replace(sec, ConfigSection::Root);
        if let ConfigSection::Exemption(crate_name) = prev {
            let Some(version) = version_opt.take() else {
                return Err(format!(
                    "malformed-supply-chain-vet-exemption: {crate_name}"
                ));
            };
            let Some(criteria) = criteria_opt.take() else {
                return Err(format!(
                    "missing-supply-chain-vet-exemption-criteria: {crate_name}"
                ));
            };
            if criteria != REQUIRED_EXEMPTION_CRITERIA {
                return Err(format!(
                    "unsupported-supply-chain-vet-exemption-criteria: {crate_name} {criteria}"
                ));
            }
            if !out.insert((crate_name.clone(), version.clone())) {
                return Err(format!(
                    "duplicate-supply-chain-vet-exemption: {crate_name} {version}"
                ));
            }
        }
        Ok(())
    };

    for raw_line in vet_config_toml.lines() {
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("\"\"\"") || trimmed.contains("'''") {
            return Err("malformed-supply-chain-vet-exemption".to_owned());
        }
        if !has_balanced_toml_delimiters_outside_quotes(trimmed) {
            return Err("malformed-supply-chain-vet-exemption".to_owned());
        }
        if let Some(inner_raw) = trimmed
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
        {
            flush(
                &mut section,
                &mut active_version,
                &mut active_criteria,
                &mut entries,
            )?;
            let segments = split_toml_key_segments(inner_raw.trim())?;
            if segments[0].0 == "exemptions" {
                if segments.len() != 2 || segments[0].1 {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                let crate_name = &segments[1].0;
                if !is_valid_supply_chain_crate_name(crate_name) {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                section = ConfigSection::Exemption(crate_name.clone());
                continue;
            }
            return Err(format!(
                "unsupported-supply-chain-vet-config: {}",
                segments[0].0
            ));
        }
        if let Some(inner_raw) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush(
                &mut section,
                &mut active_version,
                &mut active_criteria,
                &mut entries,
            )?;
            let segments = split_toml_key_segments(inner_raw.trim())?;
            if segments[0].0 == "exemptions" {
                return Err("malformed-supply-chain-vet-exemption".to_owned());
            }
            if segments.len() == 1 && !segments[0].1 && segments[0].0 == "cargo-vet" {
                if seen_cargo_vet {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                seen_cargo_vet = true;
                section = ConfigSection::CargoVet;
                continue;
            }
            return Err(format!(
                "unsupported-supply-chain-vet-config: {}",
                segments[0].0
            ));
        }
        if trimmed.starts_with('[') {
            return Err("malformed-supply-chain-vet-exemption".to_owned());
        }
        let Some((raw_key, raw_val)) = split_toml_key_value(trimmed) else {
            return Err("malformed-supply-chain-vet-exemption".to_owned());
        };
        let key_segments = split_toml_key_segments(raw_key.trim())?;
        match &section {
            ConfigSection::Exemption(crate_name) => {
                if key_segments.len() != 1 || key_segments[0].1 {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                let key = key_segments[0].0.as_str();
                if !ALLOWED_EXEMPTION_KEYS.contains(&key) {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                if key == "version" {
                    let Some(ver) = parse_supply_chain_exact_version_token(raw_val) else {
                        return Err("malformed-supply-chain-vet-exemption".to_owned());
                    };
                    if active_version.is_some() {
                        return Err("malformed-supply-chain-vet-exemption".to_owned());
                    }
                    active_version = Some(ver.to_owned());
                } else if key == "criteria" {
                    let Some(crit) = parse_supply_chain_exact_version_token(raw_val) else {
                        return Err("malformed-supply-chain-vet-exemption".to_owned());
                    };
                    if active_criteria.is_some() {
                        return Err("malformed-supply-chain-vet-exemption".to_owned());
                    }
                    if crit != REQUIRED_EXEMPTION_CRITERIA {
                        return Err(format!(
                            "unsupported-supply-chain-vet-exemption-criteria: {crate_name} {crit}"
                        ));
                    }
                    active_criteria = Some(crit.to_owned());
                }
            }
            ConfigSection::CargoVet => {
                if key_segments.len() != 1 || key_segments[0].1 {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                let key = key_segments[0].0.as_str();
                if key != "version" {
                    return Err(format!(
                        "unsupported-supply-chain-vet-config: cargo-vet.{key}"
                    ));
                }
                if seen_cargo_vet_version
                    || parse_supply_chain_exact_version_token(raw_val).is_none()
                {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                seen_cargo_vet_version = true;
            }
            ConfigSection::Root => {
                if key_segments[0].0 == "exemptions" {
                    return Err("malformed-supply-chain-vet-exemption".to_owned());
                }
                return Err(format!(
                    "unsupported-supply-chain-vet-config: {}",
                    key_segments[0].0
                ));
            }
        }
    }
    flush(
        &mut section,
        &mut active_version,
        &mut active_criteria,
        &mut entries,
    )?;
    Ok(entries)
}

/// Validate `supply-chain/audits.toml` so only empty `[audits]` or exact-version/exact-delta
/// `[[audits.<crate>]]` audit records with explicit `criteria = "safe-to-deploy"`, non-empty
/// `who`, and non-empty `notes` are accepted, failing closed on wildcard audits
/// (`[[wildcard-audits.*]]`), publisher trust (`[[trusted.*]]`), custom criteria,
/// `dependency-criteria` overrides, `aggregated-from`, `violation`, or smuggled inline TOML
/// tables.
pub(crate) fn validate_supply_chain_vet_audits(audits_toml: &str) -> Result<(), String> {
    const ALLOWED_AUDIT_KEYS: [&str; 5] = ["who", "criteria", "version", "delta", "notes"];
    const REQUIRED_AUDIT_CRITERIA: &str = "safe-to-deploy";

    enum AuditsSection {
        Root,
        AuditsTable,
        AuditCrate(String),
    }

    #[derive(Default)]
    struct AuditBlockState {
        has_exact_target: bool,
        has_criteria: bool,
        has_who: bool,
        has_notes: bool,
    }

    let mut section = AuditsSection::Root;
    let mut block_state = AuditBlockState::default();

    let flush = |sec: &mut AuditsSection, state: &mut AuditBlockState| -> Result<(), String> {
        let prev = std::mem::replace(sec, AuditsSection::Root);
        if let AuditsSection::AuditCrate(crate_name) = prev {
            if !state.has_exact_target || !state.has_who || !state.has_notes {
                return Err(format!("malformed-supply-chain-vet-audit: {crate_name}"));
            }
            if !state.has_criteria {
                return Err(format!(
                    "missing-supply-chain-vet-audit-criteria: {crate_name}"
                ));
            }
            *state = AuditBlockState::default();
        }
        Ok(())
    };

    for raw_line in audits_toml.lines() {
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !has_balanced_toml_delimiters_outside_quotes(trimmed) {
            return Err("malformed-supply-chain-vet-audits".to_owned());
        }
        if let Some(inner_raw) = trimmed
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
        {
            flush(&mut section, &mut block_state)?;
            let segments = split_toml_key_segments(inner_raw.trim())
                .map_err(|_| "malformed-supply-chain-vet-audits".to_owned())?;
            if segments[0].0 == "audits" {
                if segments.len() != 2
                    || segments[0].1
                    || !is_valid_supply_chain_crate_name(&segments[1].0)
                {
                    return Err("malformed-supply-chain-vet-audits".to_owned());
                }
                section = AuditsSection::AuditCrate(segments[1].0.clone());
                continue;
            }
            return Err(format!(
                "unsupported-supply-chain-vet-audits: {}",
                segments[0].0
            ));
        }
        if let Some(inner_raw) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush(&mut section, &mut block_state)?;
            let segments = split_toml_key_segments(inner_raw.trim())
                .map_err(|_| "malformed-supply-chain-vet-audits".to_owned())?;
            if segments.len() == 1 && !segments[0].1 && segments[0].0 == "audits" {
                section = AuditsSection::AuditsTable;
                continue;
            }
            return Err(format!(
                "unsupported-supply-chain-vet-audits: {}",
                segments[0].0
            ));
        }
        if trimmed.starts_with('[') {
            return Err("malformed-supply-chain-vet-audits".to_owned());
        }
        let Some((raw_key, raw_val)) = split_toml_key_value(trimmed) else {
            return Err("malformed-supply-chain-vet-audits".to_owned());
        };
        let key_segments = split_toml_key_segments(raw_key.trim())
            .map_err(|_| "malformed-supply-chain-vet-audits".to_owned())?;
        match &section {
            AuditsSection::AuditCrate(crate_name) => {
                if key_segments.len() != 1 || key_segments[0].1 {
                    return Err("malformed-supply-chain-vet-audits".to_owned());
                }
                let key = key_segments[0].0.as_str();
                if !ALLOWED_AUDIT_KEYS.contains(&key) {
                    return Err(format!("unsupported-supply-chain-vet-audits: audits.{key}"));
                }
                match key {
                    "version" => {
                        if block_state.has_exact_target
                            || parse_supply_chain_exact_version_token(raw_val).is_none()
                        {
                            return Err("malformed-supply-chain-vet-audits".to_owned());
                        }
                        block_state.has_exact_target = true;
                    }
                    "delta" => {
                        if block_state.has_exact_target
                            || parse_supply_chain_exact_delta(raw_val).is_none()
                        {
                            return Err("malformed-supply-chain-vet-audits".to_owned());
                        }
                        block_state.has_exact_target = true;
                    }
                    "criteria" => {
                        let Some(crit) = parse_supply_chain_exact_version_token(raw_val) else {
                            return Err("malformed-supply-chain-vet-audits".to_owned());
                        };
                        if block_state.has_criteria {
                            return Err("malformed-supply-chain-vet-audits".to_owned());
                        }
                        if crit != REQUIRED_AUDIT_CRITERIA {
                            return Err(format!(
                                "unsupported-supply-chain-vet-audit-criteria: {crate_name} {crit}"
                            ));
                        }
                        block_state.has_criteria = true;
                    }
                    "who" => {
                        if block_state.has_who
                            || parse_supply_chain_non_empty_toml_string(raw_val).is_none()
                        {
                            return Err("malformed-supply-chain-vet-audits".to_owned());
                        }
                        block_state.has_who = true;
                    }
                    "notes" => {
                        if block_state.has_notes
                            || parse_supply_chain_non_empty_toml_string(raw_val).is_none()
                        {
                            return Err("malformed-supply-chain-vet-audits".to_owned());
                        }
                        block_state.has_notes = true;
                    }
                    _ => {}
                }
            }
            AuditsSection::Root | AuditsSection::AuditsTable => {
                return Err(format!(
                    "unsupported-supply-chain-vet-audits: {}",
                    key_segments[0].0
                ));
            }
        }
    }
    flush(&mut section, &mut block_state)?;
    Ok(())
}

/// Validate `supply-chain/imports.lock` stays empty (comments and whitespace only) while
/// `[imports.*]` is not admitted in `supply-chain/config.toml`.
pub(crate) fn validate_supply_chain_vet_imports_lock(
    imports_lock_toml: &str,
) -> Result<(), String> {
    for raw_line in imports_lock_toml.lines() {
        let clean = strip_comment_outside_quotes(raw_line);
        if !clean.trim().is_empty() {
            return Err("unsupported-supply-chain-vet-imports-lock".to_owned());
        }
    }
    Ok(())
}

/// Derive all `(crate, version)` pairs declared in `vet_exemptions` of `accepted` validated
/// exceptions whose `scope` includes `"supply-chain/config.toml"`.
fn collect_accepted_governance_vet_exemptions(
    exceptions: &[ValidatedGovernanceException],
) -> BTreeSet<(String, String)> {
    let mut covered = BTreeSet::new();
    for exc in exceptions {
        let is_accepted = exc.status == "accepted";
        let scopes_vet_config = exc
            .scope
            .iter()
            .any(|p| p.trim() == "supply-chain/config.toml");
        if is_accepted && scopes_vet_config {
            for pair in &exc.vet_exemptions {
                let _ = covered.insert(pair.clone());
            }
        }
    }
    covered
}

/// Verify that every `[[exemptions.<crate>]]` entry in `supply-chain/config.toml` is referenced by
/// an accepted validated exception (with `supply-chain/config.toml` in its `scope`), and that no
/// accepted `vet_exemptions` entry is stale.
pub(crate) fn validate_supply_chain_vet_exemptions(
    vet_config_toml: &str,
    validated_exceptions: &[ValidatedGovernanceException],
) -> Result<(), String> {
    let config_exemptions = parse_supply_chain_vet_exemptions(vet_config_toml)?;
    let governed_exemptions = collect_accepted_governance_vet_exemptions(validated_exceptions);
    for (crate_name, version) in &config_exemptions {
        if !governed_exemptions.contains(&(crate_name.clone(), version.clone())) {
            return Err(format!(
                "uncovered-supply-chain-vet-exemption: {crate_name} {version}"
            ));
        }
    }
    for (crate_name, version) in &governed_exemptions {
        if !config_exemptions.contains(&(crate_name.clone(), version.clone())) {
            return Err(format!(
                "stale-governance-vet-exemption: {crate_name} {version}"
            ));
        }
    }
    Ok(())
}

/// Validate `[gates.kani_proofs]` schema and its retired zero cover-witness exemption policy.
pub(crate) fn validate_kani_gate_policy(gates_toml: &str) -> Result<(), String> {
    let _ = crate::evidence::parse_kani_gate_config(gates_toml)?;
    Ok(())
}

/// Validate `.github/rulesets/tags.json` release-tag protection invariants.
///
/// Release tags (`refs/tags/v*`, `refs/tags/sdk-*`) must remain actively protected against
/// deletion, non-fast-forward force pushes, updates, and unsigned tags with zero bypass
/// actors and no tag-creation rule in this ruleset.
pub(crate) fn validate_tag_protection_ruleset(
    tags_ruleset_json: &str,
    expected_source_type: &str,
) -> Result<(), String> {
    let parsed = crate::evidence::parse_json_strict(tags_ruleset_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    validate_tag_protection_ruleset_value(&parsed, expected_source_type)
}

fn validate_tag_protection_ruleset_value(
    parsed: &crate::evidence::JsonValue,
    expected_source_type: &str,
) -> Result<(), String> {
    use crate::evidence::JsonValue;

    let JsonValue::Object(root) = parsed else {
        return Err("invalid-ruleset-json".to_owned());
    };
    let allowed_root_keys = BTreeSet::from([
        "name",
        "target",
        "source_type",
        "enforcement",
        "conditions",
        "bypass_actors",
        "rules",
    ]);
    if root
        .keys()
        .any(|key| !allowed_root_keys.contains(key.as_str()))
    {
        return Err("tag-ruleset-drift".to_owned());
    }
    if !matches!(root.get("name"), Some(JsonValue::String(s)) if !s.trim().is_empty()) {
        return Err("tag-ruleset-drift".to_owned());
    }
    if !matches!(root.get("target"), Some(JsonValue::String(s)) if s == "tag") {
        return Err("tag-ruleset-drift".to_owned());
    }
    if !matches!(
        root.get("source_type"),
        Some(JsonValue::String(s)) if s == expected_source_type
    ) {
        return Err("tag-ruleset-drift".to_owned());
    }
    if !matches!(root.get("enforcement"), Some(JsonValue::String(s)) if s == "active") {
        return Err("tag-ruleset-drift".to_owned());
    }
    if !matches!(root.get("bypass_actors"), Some(JsonValue::Array(actors)) if actors.is_empty()) {
        return Err("tag-ruleset-drift".to_owned());
    }
    let Some(JsonValue::Object(conds)) = root.get("conditions") else {
        return Err("tag-ruleset-drift".to_owned());
    };
    if conds.len() != 1 {
        return Err("tag-ruleset-drift".to_owned());
    }
    let Some(JsonValue::Object(ref_name)) = conds.get("ref_name") else {
        return Err("tag-ruleset-drift".to_owned());
    };
    if ref_name.len() != 2 {
        return Err("tag-ruleset-drift".to_owned());
    }
    let Some(JsonValue::Array(includes)) = ref_name.get("include") else {
        return Err("tag-ruleset-drift".to_owned());
    };
    let mut include_set = BTreeSet::new();
    for item in includes {
        let JsonValue::String(pattern) = item else {
            return Err("tag-ruleset-drift".to_owned());
        };
        if !include_set.insert(pattern.as_str()) {
            return Err("tag-ruleset-drift".to_owned());
        }
    }
    let expected_includes = BTreeSet::from(["refs/tags/v*", "refs/tags/sdk-*"]);
    if include_set != expected_includes {
        return Err("tag-ruleset-drift".to_owned());
    }
    if !matches!(
        ref_name.get("exclude"),
        Some(JsonValue::Array(excludes)) if excludes.is_empty()
    ) {
        return Err("tag-ruleset-drift".to_owned());
    }
    let Some(JsonValue::Array(rules)) = root.get("rules") else {
        return Err("tag-ruleset-drift".to_owned());
    };
    let mut rule_types = BTreeSet::new();
    for rule in rules {
        let JsonValue::Object(map) = rule else {
            return Err("tag-ruleset-drift".to_owned());
        };
        if map.len() != 1 {
            return Err("tag-ruleset-drift".to_owned());
        }
        let Some(JsonValue::String(rule_type)) = map.get("type") else {
            return Err("tag-ruleset-drift".to_owned());
        };
        if !rule_types.insert(rule_type.as_str()) {
            return Err("tag-ruleset-drift".to_owned());
        }
    }
    let expected_rules = BTreeSet::from([
        "deletion",
        "non_fast_forward",
        "update",
        "required_signatures",
    ]);
    if rule_types != expected_rules {
        return Err("tag-ruleset-drift".to_owned());
    }
    Ok(())
}

/// Enforce pinning, trigger, permission, and required-context uniqueness invariants across every
/// workflow file in `.github/workflows/`.
fn validate_all_workflow_hygiene(repo_root: &Path, gatekeeper_toml: &str) -> Result<(), String> {
    let workflows_dir = repo_root.join(".github/workflows");
    let entries = fs::read_dir(&workflows_dir)
        .map_err(|err| format!("read {}: {err}", workflows_dir.display()))?;
    let mut workflow_paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("read workflow entry: {err}"))?;
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| matches!(ext, "yml" | "yaml"));
        if is_yaml {
            workflow_paths.push(path);
        }
    }
    workflow_paths.sort();
    let required_contexts = workflow::parse_gatekeeper_required_contexts(gatekeeper_toml)?;
    let mut loaded: Vec<(String, String)> = Vec::with_capacity(workflow_paths.len());
    for path in workflow_paths {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("non-utf8 workflow filename: {}", path.display()))?
            .to_owned();
        let content =
            fs::read_to_string(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        loaded.push((file_name, content));
    }
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|(name, content)| (name.as_str(), content.as_str()))
        .collect();
    workflow::validate_all_workflow_documents(&borrowed, &required_contexts)
}

/// Execute all governance policy checks against `repo_root`.
pub(crate) fn run_policy_check(repo_root: &Path) -> Result<(), String> {
    let root_cargo_toml = read_text(repo_root, "Cargo.toml")?;
    let deny_toml = read_text(repo_root, "deny.toml")?;
    let cargo_config = read_text(repo_root, ".cargo/config.toml")?;
    let rust_toolchain_toml = read_text(repo_root, "rust-toolchain.toml")?;
    let cargo_baseline_toml = read_text(repo_root, "ci/cargo-baseline.toml")?;
    let pre_cargo_script_py = read_text(repo_root, "ci/scripts/verify-cargo-config.py")?;
    let pre_cargo_action_yml =
        read_text(repo_root, ".github/actions/verify-cargo-config/action.yml")?;
    let provision_cargo_tool_script_py =
        read_text(repo_root, "ci/scripts/provision-cargo-tool.py")?;
    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let matrix_toml = read_text(repo_root, "ci/matrix.toml")?;
    let tools_lock_toml = read_text(repo_root, "ci/tools.lock.toml")?;
    let ownership_toml = read_text(repo_root, "governance/ownership.toml")?;
    let inventory_toml = read_text(repo_root, "governance/inventory.toml")?;
    let identities_toml = read_text(repo_root, "governance/identities.toml")?;
    let gatekeeper_toml = read_text(repo_root, "governance/gatekeeper.toml")?;
    let exceptions_toml = read_text(repo_root, "governance/exceptions.toml")?;
    let vet_config_toml = read_text(repo_root, "supply-chain/config.toml")?;
    let vet_audits_toml = read_text(repo_root, "supply-chain/audits.toml")?;
    let vet_imports_lock_toml = read_text(repo_root, "supply-chain/imports.lock")?;
    let ruleset_json = read_text(repo_root, ".github/rulesets/branches.json")?;
    let tags_ruleset_json = read_text(repo_root, ".github/rulesets/tags.json")?;
    let ci_yml = read_text(repo_root, ".github/workflows/ci.yml")?;
    let pr_metadata_yml = read_text(repo_root, ".github/workflows/pr-metadata.yml")?;
    let scheduled_yml = read_text(repo_root, ".github/workflows/scheduled.yml")?;
    let security_scan_yml = read_text(repo_root, ".github/workflows/security-scan.yml")?;
    let dependency_review_yml = read_text(repo_root, ".github/workflows/dependency-review.yml")?;
    let scorecard_yml = read_text(repo_root, ".github/workflows/scorecard.yml")?;
    validate_no_alternate_dependabot_path(repo_root)?;
    let dependabot_yml = read_text(repo_root, ".github/dependabot.yml")?;

    validate_deny_bans(&deny_toml)?;
    validate_cooldown_projection(&cargo_config, &gates_toml)?;
    validate_dependabot_policy(&dependabot_yml, &gates_toml)?;
    validate_release_provenance(&gatekeeper_toml)?;
    let gatekeeper_policy = crate::evidence::parse_gatekeeper_policy(&gatekeeper_toml)?;
    let identity_registry = crate::evidence::parse_identity_registry(&identities_toml)?;
    let today_utc = current_utc_date()?;
    validate_registered_roles(&gates_toml, &identities_toml)?;
    validate_identity_separation(&identity_registry)?;
    validate_kani_gate_policy(&gates_toml)?;
    validate_pr_hygiene_gates_for_policy(
        &gates_toml,
        &ruleset_json,
        &gatekeeper_policy,
        &identity_registry,
    )?;
    validate_tag_protection_ruleset(
        &tags_ruleset_json,
        &gatekeeper_policy.allowed_ruleset_source_type,
    )?;
    validate_ci_workflow_bindings(&gates_toml, &ci_yml, &pr_metadata_yml)?;
    validate_scheduled_workflow_bindings(&gates_toml, &scheduled_yml)?;
    validate_all_workflow_hygiene(repo_root, &gatekeeper_toml)?;
    validate_gatekeeper_ci_admission(
        &gatekeeper_toml,
        &ci_yml,
        &pr_metadata_yml,
        &ruleset_json,
        &gatekeeper_policy,
    )?;
    validate_gate_network_declarations(&gates_toml)?;
    validate_no_nested_cargo_configs(repo_root)?;
    validate_custody_seal_cargo_config_rustflags(&cargo_config)?;
    let toolchain_channel = validate_rust_toolchain_configs(repo_root)?;
    validate_ci_matrix_bindings(
        &gates_toml,
        &matrix_toml,
        &tools_lock_toml,
        &ci_yml,
        &toolchain_channel,
    )?;
    validate_security_workflow_bindings(
        &gates_toml,
        &matrix_toml,
        &tools_lock_toml,
        &security_scan_yml,
        &dependency_review_yml,
        &scorecard_yml,
        &ruleset_json,
    )?;
    validate_provision_cargo_tool_script_digest(&provision_cargo_tool_script_py)?;
    validate_cargo_baseline_consistency(
        &cargo_baseline_toml,
        &cargo_config,
        &rust_toolchain_toml,
        &pre_cargo_script_py,
        &pre_cargo_action_yml,
    )?;
    let cargo_metadata_json =
        crate::quality::read_workspace_cargo_metadata(repo_root, &toolchain_channel)?;
    let cargo_metadata_all_features_json =
        crate::quality::read_workspace_cargo_metadata_all_features(repo_root, &toolchain_channel)?;
    validate_custody_seal_gate_allowlist(&gates_toml, &cargo_metadata_json)?;
    validate_custody_seal_gate_allowlist_all_features(
        &gates_toml,
        &cargo_metadata_all_features_json,
    )?;
    validate_anchor_witness_gate_source_usage(&cargo_metadata_json)?;
    validate_custody_seal_source_usage(&gates_toml, &cargo_metadata_json)?;
    validate_custody_seal_external_macro_providers(&gates_toml, &cargo_metadata_all_features_json)?;
    validate_dev_only_reference_crates(&cargo_metadata_json)?;
    validate_dev_only_reference_crates(&cargo_metadata_all_features_json)?;
    validate_dev_only_crate_features(&cargo_metadata_json)?;
    validate_dev_only_crate_features(&cargo_metadata_all_features_json)?;
    validate_approver_boundary(&gates_toml, &cargo_metadata_json)?;
    validate_approver_boundary(&gates_toml, &cargo_metadata_all_features_json)?;
    validate_custody_protected_backend_seal(&cargo_metadata_json)?;
    validate_workspace_dependency_firewalls(&cargo_metadata_json)?;
    validate_contracts_anchor_type_ownership(&cargo_metadata_json)?;
    validate_production_feature_firewalls(&cargo_metadata_json)?;
    validate_workspace_dependency_firewalls(&cargo_metadata_all_features_json)?;
    validate_workspace_unsafe_boundary(
        &root_cargo_toml,
        &ownership_toml,
        &inventory_toml,
        &cargo_metadata_json,
    )?;
    validate_workspace_io_free_boundary(&ownership_toml, &cargo_metadata_json)?;
    let validated_exceptions =
        validate_governance_exceptions(repo_root, &exceptions_toml, &identities_toml, today_utc)?;
    validate_windows_local_store_exception_scope(repo_root, &validated_exceptions)?;
    validate_supply_chain_vet_exemptions(&vet_config_toml, &validated_exceptions)?;
    validate_supply_chain_vet_audits(&vet_audits_toml)?;
    validate_supply_chain_vet_imports_lock(&vet_imports_lock_toml)?;
    validate_license_text(repo_root, &root_cargo_toml, &cargo_metadata_json)?;
    validate_notice(repo_root, &cargo_metadata_all_features_json)?;
    let hygiene_policy = crate::hygiene::load_pinned_text_hygiene_rules(repo_root)?;
    validate_repo_labels_contract(repo_root, &hygiene_policy)?;
    validate_sync_labels_script_digest(repo_root)?;
    validate_adr_presence(repo_root)?;
    Ok(())
}

#[cfg(test)]
pub(super) mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(super) const MINIMAL_VALID_PROTECTION_RS: &str = "\
#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
pub struct AssertedCustodySeal { _private: () }\n\
impl AssertedCustodySeal {\n\
    #[cfg(feature = \"custody-seal-gate\")]\n\
    pub const ASSERTED_SEAL: Self = Self { _private: () };\n\
}\n\
pub struct Sealed;\n\
impl Sealed {\n\
    pub fn seal_with_assertion(_a: &AssertedCustodySeal) -> Self { Self }\n\
}\n";

    static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    pub(super) struct TempTestDir(PathBuf);

    impl TempTestDir {
        pub(super) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(super) fn create_private_temp_dir(prefix: &str) -> Result<TempTestDir, String> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&candidate) {
                Ok(()) => return Ok(TempTestDir(candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("create-private-temp-dir-failed: {err}")),
            }
        }
        Err("create-private-temp-dir-exhausted".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::create_private_temp_dir;
    use super::*;

    #[test]
    fn deny_bans_accepts_modern_package_spec_and_rejects_legacy_forms() {
        let valid =
            "[bans]\ndeny = [\n  { crate = \"openssl-sys\", reason = \"no C, native\" },\n]\n";
        assert_eq!(validate_deny_bans(valid), Ok(()));
        assert_eq!(validate_deny_bans("[bans]\ndeny = []\n"), Ok(()));

        let name_keyed = "[bans]\ndeny = [{ name = \"openssl-sys\", reason = \"legacy\" }]\n";
        assert_eq!(
            validate_deny_bans(name_keyed),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let mixed = "[bans]\ndeny = [{ name = \"openssl-sys\", crate = \"openssl-sys\", reason = \"x\" }]\n";
        assert_eq!(
            validate_deny_bans(mixed),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let version_keyed =
            "[bans]\ndeny = [{ crate = \"ring\", version = \"0.17\", reason = \"legacy\" }]\n";
        assert_eq!(
            validate_deny_bans(version_keyed),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let blank_reason = "[bans]\ndeny = [{ crate = \"ring\", reason = \"\" }]\n";
        assert_eq!(
            validate_deny_bans(blank_reason),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let blank_crate = "[bans]\ndeny = [{ crate = \"\", reason = \"x\" }]\n";
        assert_eq!(
            validate_deny_bans(blank_crate),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let missing_reason = "[bans]\ndeny = [{ crate = \"ring\" }]\n";
        assert_eq!(
            validate_deny_bans(missing_reason),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let missing_bans = "[licenses]\nallow = [\"Apache-2.0\"]\n";
        assert_eq!(
            validate_deny_bans(missing_bans),
            Err("deprecated-ban-package-spec".to_owned())
        );

        let malformed_bare = "[bans]\ndeny = [\"ring\"]\n";
        assert_eq!(
            validate_deny_bans(malformed_bare),
            Err("deprecated-ban-package-spec".to_owned())
        );

        assert_eq!(
            validate_deny_bans("[bans]\ndeny = [{ { crate = \"a\", reason = \"b\" } }]\n"),
            Err("deprecated-ban-package-spec".to_owned())
        );
        assert_eq!(
            validate_deny_bans("[bans]\ndeny = [} crate = \"a\" }]\n"),
            Err("deprecated-ban-package-spec".to_owned())
        );
        assert_eq!(
            validate_deny_bans("[bans]\ndeny = [{ crate = \"a\", reason = \"b\" ]\n"),
            Err("deprecated-ban-package-spec".to_owned())
        );
        assert_eq!(
            validate_deny_bans("[bans]\ndeny = [{ crate }]\n"),
            Err("deprecated-ban-package-spec".to_owned())
        );
        assert_eq!(
            validate_deny_bans(
                "[bans]\ndeny = [{ crate = \"a\", reason = \"b\", extra = \"c\" }]\n"
            ),
            Ok(())
        );
    }

    #[test]
    fn adr_presence_rejects_missing_and_empty_files() -> Result<(), String> {
        let base_guard = create_private_temp_dir("munio-policy-adr")?;
        let base = base_guard.path();
        fs::create_dir_all(base.join("docs/decisions")).map_err(|e| e.to_string())?;
        assert!(validate_adr_presence(base).is_err());

        for rel in REQUIRED_ADRS {
            fs::write(base.join(rel), "# ADR\n").map_err(|e| e.to_string())?;
        }
        assert_eq!(validate_adr_presence(base), Ok(()));

        fs::write(base.join(REQUIRED_ADRS[0]), "   \n").map_err(|e| e.to_string())?;
        assert!(validate_adr_presence(base).is_err());
        Ok(())
    }

    #[test]
    fn release_provenance_rejects_mutually_exclusive_signer_flags() {
        assert_eq!(validate_release_provenance("schema_version = 1\n"), Ok(()));
        let ok_single =
            "[release_provenance]\nverifier_args = [\"--signer-repo\", \"anattix/munio\"]\n";
        assert_eq!(validate_release_provenance(ok_single), Ok(()));
        let ok_workflow = "[release_provenance]\nverifier_args = [\"--signer-workflow\", \"github.com/anattix/munio/.github/workflows/release.yml\"]\n";
        assert_eq!(validate_release_provenance(ok_workflow), Ok(()));
        let bad_both = "[release_provenance]\nverifier_args = [\"--signer-repo\", \"a/b\", \"--signer-workflow\", \"github.com/a/b/.github/workflows/s.yml\"]\n";
        assert_eq!(
            validate_release_provenance(bad_both),
            Err("mutually-exclusive-signer-flags".to_owned())
        );
    }

    #[test]
    fn registered_roles_rejects_unmapped_owner() {
        let identities = "[roles]\nregistered = [\n  \"lead\",\n  \"security\",\n]\n";
        let gates_ok = "[coverage.xtask_decisions]\nowner = \"lead\"\n";
        let gates_bad = "[coverage.xtask_decisions]\nowner = \"second-human-safety-approver\"\n";

        assert_eq!(validate_registered_roles(gates_ok, identities), Ok(()));
        assert_eq!(
            validate_registered_roles(gates_bad, identities),
            Err("unmapped-governance-role".to_owned())
        );
        assert_eq!(
            validate_registered_roles(gates_ok, "[principals]\n"),
            Err("unmapped-governance-role".to_owned())
        );
    }

    #[test]
    fn ruleset_snapshot_comparison_detects_each_mismatch() {
        let valid = r#"{
  "target": "branch",
  "source_type": "Repository",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": { "ref_name": { "include": ["refs/heads/main"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "required_signatures" },
    { "type": "required_linear_history" },
    {
      "type": "pull_request",
      "parameters": {
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true,
        "require_last_push_approval": false,
        "required_approving_review_count": 0,
        "required_review_thread_resolution": true
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [
          { "context": "munio/gatekeeper", "integration_id": 5978459 }
        ]
      }
    }
  ]
}"#;
        // Reordered keys and compact whitespace are semantically equal.
        let reordered = r#"{"enforcement":"active","target":"branch","source_type":"Repository","bypass_actors":[],"conditions":{"ref_name":{"exclude":[],"include":["refs/heads/main"]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_linear_history"},{"parameters":{"required_review_thread_resolution":true,"required_approving_review_count":0,"require_last_push_approval":false,"require_code_owner_review":true,"dismiss_stale_reviews_on_push":true},"type":"pull_request"},{"parameters":{"required_status_checks":[{"integration_id":5978459,"context":"munio/gatekeeper"}],"strict_required_status_checks_policy":true},"type":"required_status_checks"}]}"#;
        assert_eq!(compare_ruleset_snapshot(valid, reordered), Ok(()));

        let wrong_source = valid.replace("\"Repository\"", "\"Organization\"");
        assert_eq!(
            compare_ruleset_snapshot(valid, &wrong_source),
            Err("ruleset-source-type-mismatch".to_owned())
        );

        let disabled = valid.replace("\"active\"", "\"disabled\"");
        assert_eq!(
            compare_ruleset_snapshot(valid, &disabled),
            Err("ruleset-not-active".to_owned())
        );

        let wrong_app = valid.replace("5978459", "123");
        assert_eq!(
            compare_ruleset_snapshot(valid, &wrong_app),
            Err("ruleset-integration-id-mismatch".to_owned())
        );

        let wrong_ctx = valid.replace("\"munio/gatekeeper\"", "\"other/check\"");
        assert_eq!(
            compare_ruleset_snapshot(valid, &wrong_ctx),
            Err("ruleset-context-mismatch".to_owned())
        );

        let extra_field = valid.replacen('{', "{\"extra\":true,", 1);
        assert_eq!(
            compare_ruleset_snapshot(valid, &extra_field),
            Err("ruleset-drift".to_owned())
        );

        let mut changed_app_policy = sample_gatekeeper_policy();
        changed_app_policy.expected_app_id = 7_777_777;
        assert_eq!(
            compare_ruleset_snapshot_for_policy(valid, valid, &changed_app_policy),
            Err("ruleset-integration-id-mismatch".to_owned())
        );
    }

    pub(super) fn sample_gatekeeper_policy() -> crate::evidence::GatekeeperPolicy {
        crate::evidence::GatekeeperPolicy {
            activation_enabled: false,
            authority: "munio-gatekeeper".to_owned(),
            expected_app_id: 5_978_459,
            required_check_context: "munio/gatekeeper".to_owned(),
            allowed_ruleset_source_type: "Repository".to_owned(),
            minimum_independent_reviews: 2,
            emergency_pre_merge_reviews: 1,
            emergency_sec_deadline_hours: 72,
            max_evidence_validity_hours: 24,
        }
    }

    fn sample_identity_registry() -> crate::evidence::IdentityRegistry {
        crate::evidence::IdentityRegistry {
            gatekeeper_app_id: Some(5_978_459),
            gatekeeper_check_context: Some("munio/gatekeeper".to_owned()),
            ..crate::evidence::IdentityRegistry::default()
        }
    }

    fn validate_pr_hygiene_gates(gates_toml: &str, ruleset_json: &str) -> Result<(), String> {
        validate_pr_hygiene_gates_for_policy(
            gates_toml,
            ruleset_json,
            &sample_gatekeeper_policy(),
            &sample_identity_registry(),
        )
    }

    #[test]
    fn pr_hygiene_gates_validation_enforces_registrations_and_ruleset_contexts() {
        let valid_gates = "\
[gates.pr_tree_and_commits_neutrality]
base_revision_source = \"github.event.pull_request.base.sha\"
checkout_mode = \"base-first-then-candidate-data\"
rules_path_mode = \"absolute-base-path\"
tree_command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\"]
command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]
operand_source = \"github.event.pull_request.base.sha..github.event.pull_request.head.sha\"
required_at = [\"every-change\"]

[gates.pr_metadata_neutrality]
base_revision_source = \"github.event.pull_request.base.sha\"
checkout_mode = \"base-only-no-credentials\"
rules_path_mode = \"absolute-base-path\"
command = [\"${xtask_bin}\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]
stdin_source = \"github.event.pull_request.title+body\"
required_at = [\"every-change\"]
";
        let valid_ruleset = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_linear_history"},{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"require_last_push_approval":false,"required_approving_review_count":0,"required_review_thread_resolution":true}},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"munio/gatekeeper","integration_id":5978459},{"context":"Pull Request Neutrality","integration_id":15368},{"context":"Pull Request Metadata Neutrality","integration_id":15368}]}}]}"#;
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, valid_ruleset),
            Ok(())
        );
        // Reordered keys in compare_ruleset_snapshot pass structural AST equality.
        let reordered_ruleset = r#"{"enforcement":"active","target":"branch","source_type":"Repository","conditions":{"ref_name":{"exclude":[],"include":["refs/heads/main"]}},"bypass_actors":[],"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_linear_history"},{"parameters":{"required_review_thread_resolution":true,"required_approving_review_count":0,"require_last_push_approval":false,"require_code_owner_review":true,"dismiss_stale_reviews_on_push":true},"type":"pull_request"},{"parameters":{"required_status_checks":[{"integration_id":5978459,"context":"munio/gatekeeper"},{"integration_id":15368,"context":"Pull Request Neutrality"},{"integration_id":15368,"context":"Pull Request Metadata Neutrality"}],"strict_required_status_checks_policy":true},"type":"required_status_checks"}]}"#;
        assert_eq!(
            compare_ruleset_snapshot(valid_ruleset, reordered_ruleset),
            Ok(())
        );

        // Ruleset security invariants fail closed when weakened.
        assert_eq!(
            validate_pr_hygiene_gates(
                valid_gates,
                &valid_ruleset.replace("\"active\"", "\"disabled\"")
            ),
            Err("ruleset-not-active".to_owned())
        );
        assert_eq!(
            validate_pr_hygiene_gates(
                valid_gates,
                &valid_ruleset.replace(
                    "\"bypass_actors\":[]",
                    "\"bypass_actors\":[{\"actor_id\":1}]"
                )
            ),
            Err("ruleset-bypass-actors-not-empty".to_owned())
        );
        assert_eq!(
            validate_pr_hygiene_gates(
                valid_gates,
                &valid_ruleset.replace("refs/heads/main", "refs/heads/dev")
            ),
            Err("ruleset-missing-main-target".to_owned())
        );
        assert_eq!(
            validate_pr_hygiene_gates(
                valid_gates,
                &valid_ruleset.replace("{\"type\":\"required_signatures\"},", "")
            ),
            Err("ruleset-missing-required-signatures".to_owned())
        );
        assert_eq!(
            validate_pr_hygiene_gates(
                valid_gates,
                &valid_ruleset.replace(
                    "\"strict_required_status_checks_policy\":true",
                    "\"strict_required_status_checks_policy\":false"
                )
            ),
            Err("ruleset-non-strict-status-checks".to_owned())
        );
        let mut wrong_identity = sample_identity_registry();
        wrong_identity.gatekeeper_app_id = Some(999);
        assert_eq!(
            validate_pr_hygiene_gates_for_policy(
                valid_gates,
                valid_ruleset,
                &sample_gatekeeper_policy(),
                &wrong_identity,
            ),
            Err("gatekeeper-identity-mismatch".to_owned())
        );

        // Base-revision contract declarations fail closed when missing, malformed, or altered.
        for (mutated, expected) in [
            (
                valid_gates.replacen(
                    "base_revision_source = \"github.event.pull_request.base.sha\"\n",
                    "",
                    1,
                ),
                "missing-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen(
                    "base_revision_source = \"github.event.pull_request.base.sha\"",
                    "base_revision_source = 42",
                    1,
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                valid_gates.replacen(
                    "base_revision_source = \"github.event.pull_request.base.sha\"",
                    "base_revision_source = \"github.event.pull_request.head.sha\"",
                    1,
                ),
                "invalid-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen("checkout_mode = \"base-first-then-candidate-data\"\n", "", 1),
                "missing-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen(
                    "checkout_mode = \"base-first-then-candidate-data\"",
                    "checkout_mode = 42",
                    1,
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                valid_gates.replacen(
                    "checkout_mode = \"base-first-then-candidate-data\"",
                    "checkout_mode = \"candidate-only\"",
                    1,
                ),
                "invalid-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen(
                    "checkout_mode = \"base-only-no-credentials\"",
                    "checkout_mode = \"base-first-then-candidate-data\"",
                    1,
                ),
                "invalid-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen("rules_path_mode = \"absolute-base-path\"\n", "", 1),
                "missing-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen(
                    "rules_path_mode = \"absolute-base-path\"",
                    "rules_path_mode = 42",
                    1,
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                valid_gates.replacen(
                    "rules_path_mode = \"absolute-base-path\"",
                    "rules_path_mode = \"relative-candidate-path\"",
                    1,
                ),
                "invalid-pr-hygiene-base-contract",
            ),
            (
                valid_gates.replacen(
                    "tree_command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\"]\n",
                    "",
                    1,
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                valid_gates.replacen(
                    "tree_command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\"]",
                    "tree_command = [\"cargo\", \"xtask\", \"hygiene\"]",
                    1,
                ),
                "invalid-pr-hygiene-gate-command",
            ),
        ] {
            assert_eq!(
                validate_pr_hygiene_gates(&mutated, valid_ruleset),
                Err(expected.to_owned()),
                "expected `{expected}` for:\n{mutated}"
            );
        }

        let missing_input = valid_gates.replace("operand_source =", "other_key =");
        assert_eq!(
            validate_pr_hygiene_gates(&missing_input, valid_ruleset),
            Err("missing-pr-hygiene-input-contract".to_owned())
        );
        let bad_input = valid_gates.replace("title+body", "title-only");
        assert_eq!(
            validate_pr_hygiene_gates(&bad_input, valid_ruleset),
            Err("invalid-pr-hygiene-input-contract".to_owned())
        );

        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, "not-json"),
            Err("invalid-ruleset-json".to_owned())
        );
        assert_eq!(
            validate_pr_hygiene_gates("[gates.other]\ncommand = [\"x\"]\n", valid_ruleset),
            Err("missing-pr-hygiene-base-contract".to_owned())
        );
        let bad_cmd = valid_gates.replace("--check-git-range", "--wrong-flag");
        assert_eq!(
            validate_pr_hygiene_gates(&bad_cmd, valid_ruleset),
            Err("invalid-pr-hygiene-gate-command".to_owned())
        );
        let bad_rules_path = valid_gates.replace("${base_rules}", "ci/hygiene-rules.toml");
        assert_eq!(
            validate_pr_hygiene_gates(&bad_rules_path, valid_ruleset),
            Err("invalid-pr-hygiene-gate-command".to_owned())
        );
        let bad_req = valid_gates.replace("every-change", "release");
        assert_eq!(
            validate_pr_hygiene_gates(&bad_req, valid_ruleset),
            Err("pr-hygiene-gate-not-required".to_owned())
        );
        let missing_gatekeeper = valid_ruleset.replace(
            r#"{"context":"munio/gatekeeper","integration_id":5978459},"#,
            "",
        );
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, &missing_gatekeeper),
            Err("ruleset-context-mismatch".to_owned())
        );
        let wrong_gatekeeper_id = valid_ruleset.replace("5978459", "99999");
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, &wrong_gatekeeper_id),
            Err("ruleset-integration-id-mismatch".to_owned())
        );
        let missing_ctx = valid_ruleset.replace(
            r#",{"context":"Pull Request Metadata Neutrality","integration_id":15368}"#,
            "",
        );
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, &missing_ctx),
            Err("missing-required-pr-hygiene-status-check".to_owned())
        );
        let misplaced_ctx = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"description":"{\"context\":\"Pull Request Neutrality\"}","rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_linear_history"},{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}}]}"#;
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, misplaced_ctx),
            Err("missing-required-pr-hygiene-status-check".to_owned())
        );
        let wrong_integration = valid_ruleset.replace(
            r#"{"context":"Pull Request Neutrality","integration_id":15368}"#,
            r#"{"context":"Pull Request Neutrality","integration_id":99999}"#,
        );
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, &wrong_integration),
            Err("invalid-pr-hygiene-status-check-integration-id".to_owned())
        );
        let missing_integration = valid_ruleset.replace(
            r#"{"context":"Pull Request Neutrality","integration_id":15368}"#,
            r#"{"context":"Pull Request Neutrality"}"#,
        );
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, &missing_integration),
            Err("ruleset-integration-id-mismatch".to_owned())
        );

        // Quote-aware `#` handling in extract_toml_string and distinct invalid vs missing errors.
        let hash_val = extract_toml_string(
            "[gates.sample]\nkey = \"prefix#suffix\" # trailing comment\n",
            "gates.sample",
            "key",
        );
        assert_eq!(hash_val, Ok(Some("prefix#suffix".to_owned())));
        assert_eq!(
            extract_toml_string(
                "[gates.sample]\nkey = \"a\"\nkey = \"b\"\n",
                "gates.sample",
                "key",
            ),
            Err("duplicate-toml-key".to_owned())
        );
        assert_eq!(
            extract_toml_string(
                "[gates.sample]\nkey = \"a\"\n[gates.sample]\nother = \"b\"\n",
                "gates.sample",
                "key",
            ),
            Err("duplicate-toml-section".to_owned())
        );
        let hash_bad_input = valid_gates.replace(
            "\"github.event.pull_request.title+body\"",
            "\"github.event.pull_request.title#body\"",
        );
        assert_eq!(
            validate_pr_hygiene_gates(&hash_bad_input, valid_ruleset),
            Err("invalid-pr-hygiene-input-contract".to_owned())
        );
        let unquoted_input = valid_gates.replace("\"github.event.pull_request.title+body\"", "42");
        assert_eq!(
            validate_pr_hygiene_gates(&unquoted_input, valid_ruleset),
            Err("invalid-pr-hygiene-input-contract".to_owned())
        );
    }
    #[test]
    fn governance_exceptions_validator_enforces_schema_owners_scopes_and_review_dates()
    -> Result<(), String> {
        let fixture_dir = super::test_support::create_private_temp_dir("munio-gov-exceptions")?;
        let root = fixture_dir.path().to_path_buf();
        fs::create_dir_all(root.join(".github/workflows"))
            .map_err(|err| format!("create fixture workflows dir: {err}"))?;
        fs::write(root.join(".github/workflows/ci.yml"), "name: CI\n")
            .map_err(|err| format!("write fixture ci.yml: {err}"))?;
        let identities = r#"
[roles]
registered = ["lead", "maintainer"]
"#;
        let valid = r#"
schema_version = 1

[[exceptions]]
id = "ex-1"
status = "accepted"
owner = "lead"
scope = [".github/workflows/ci.yml"]
risk = "Temporary fast-feedback scope."
compensating_controls = [
  "Fail-closed gatekeeper enforcement."
]
review_by = "2026-12-20"
"#;
        assert!(validate_governance_exceptions(&root, valid, identities, (2026, 12, 7)).is_ok());
        // On exact review_by date is still allowed; one day past fails closed.
        assert!(validate_governance_exceptions(&root, valid, identities, (2026, 12, 20)).is_ok());
        assert_eq!(
            validate_governance_exceptions(&root, valid, identities, (2026, 12, 21)),
            Err("overdue-governance-exception".to_owned())
        );
        // Closed exceptions may have historical review_by dates.
        let closed = valid.replace(r#"status = "accepted""#, r#"status = "closed""#);
        assert!(validate_governance_exceptions(&root, &closed, identities, (2027, 1, 1)).is_ok());
        // Bad date, leap-year check, invalid status, unregistered owner, missing scope, traversal,
        // empty controls, duplicate id.
        assert_eq!(parse_iso_date_ymd("2020-01-01"), Ok((2020, 1, 1)));
        assert_eq!(parse_iso_date_ymd("2024-02-29"), Ok((2024, 2, 29)));
        assert_eq!(parse_iso_date_ymd("2400-02-29"), Ok((2400, 2, 29)));
        assert_eq!(parse_iso_date_ymd("2026-02-28"), Ok((2026, 2, 28)));
        assert_eq!(parse_iso_date_ymd("2026-04-30"), Ok((2026, 4, 30)));
        for invalid_date in [
            "2026-02-29",
            "2100-02-29",
            "2026-04-31",
            "2019-12-31",
            "2018-12-31",
            "2026-01-00",
            "2026-01-32",
            "2026/12-20",
            "2026-12/20",
            "2026-12-200",
        ] {
            assert_eq!(
                parse_iso_date_ymd(invalid_date),
                Err("invalid-governance-exception-date".to_owned()),
                "expected invalid date for {invalid_date}"
            );
        }
        assert_eq!(civil_from_unix_days(0), (1970, 1, 1));
        assert_eq!(civil_from_unix_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_unix_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_unix_days(11_017), (2000, 3, 1));
        assert_eq!(civil_from_unix_days(20_794), (2026, 12, 7));
        assert_eq!(civil_from_unix_days(47_541), (2100, 3, 1));
        assert_eq!(civil_from_unix_days(157_054), (2400, 1, 1));
        let bad_date = valid.replace("2026-12-20", "2026-13-01");
        assert_eq!(
            validate_governance_exceptions(&root, &bad_date, identities, (2026, 12, 7)),
            Err("invalid-governance-exception-date".to_owned())
        );
        let bad_status = valid.replace(r#"status = "accepted""#, r#"status = "waived""#);
        assert_eq!(
            validate_governance_exceptions(&root, &bad_status, identities, (2026, 12, 7)),
            Err("invalid-governance-exception-status".to_owned())
        );
        let bad_owner = valid.replace(r#"owner = "lead""#, r#"owner = "ghost""#);
        assert_eq!(
            validate_governance_exceptions(&root, &bad_owner, identities, (2026, 12, 7)),
            Err("unregistered-governance-exception-owner".to_owned())
        );
        for bad_scope_path in [
            "does/not/exist.toml",
            "../Cargo.toml",
            "./.github/workflows/ci.yml",
            "",
            "/",
            ".github\\\\workflows\\\\ci.yml",
        ] {
            let bad_scope = valid.replace(".github/workflows/ci.yml", bad_scope_path);
            assert_eq!(
                validate_governance_exceptions(&root, &bad_scope, identities, (2026, 12, 7)),
                Err("missing-governance-exception-scope-path".to_owned()),
                "expected missing-governance-exception-scope-path for {bad_scope_path:?}"
            );
        }
        #[cfg(unix)]
        {
            // Even if a literal filename containing a backslash exists on Unix, scope paths
            // must use POSIX `/` separators so they remain portable and unambiguous on Windows.
            let backslash_file = root.join("back\\slash.toml");
            fs::write(&backslash_file, "")
                .map_err(|err| format!("write fixture backslash file: {err}"))?;
            let bad_bs = valid.replace(".github/workflows/ci.yml", "back\\\\slash.toml");
            assert_eq!(
                validate_governance_exceptions(&root, &bad_bs, identities, (2026, 12, 7)),
                Err("missing-governance-exception-scope-path".to_owned())
            );
            // Verify the real repository checkout was never touched by this regression test.
            let checkout_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .map(std::path::Path::to_path_buf)
                .ok_or_else(|| "missing-manifest-parent".to_owned())?;
            assert!(!checkout_root.join("back\\slash.toml").exists());
        }
        let empty_controls = valid.replace(
            "compensating_controls = [\n  \"Fail-closed gatekeeper enforcement.\"\n]",
            "compensating_controls = []",
        );
        assert_eq!(
            validate_governance_exceptions(&root, &empty_controls, identities, (2026, 12, 7)),
            Err("empty-governance-exception-controls".to_owned())
        );
        let dup_id = format!(
            "{valid}\n[[exceptions]]\nid = \"ex-1\"\nstatus = \"mitigated\"\nowner = \"lead\"\nscope = [\".github/workflows/ci.yml\"]\nrisk = \"Dup.\"\ncompensating_controls = [\"Ctrl\"]\nreview_by = \"2026-12-20\"\n"
        );
        assert_eq!(
            validate_governance_exceptions(&root, &dup_id, identities, (2026, 12, 7)),
            Err("duplicate-governance-exception-id".to_owned())
        );

        let empty_scope = valid.replace(r#"scope = [".github/workflows/ci.yml"]"#, "scope = []");
        assert_eq!(
            validate_governance_exceptions(&root, &empty_scope, identities, (2026, 12, 7)),
            Err("empty-governance-exception-scope".to_owned())
        );

        // Multi-line scope and vet_exemptions arrays are supported, and vet_exemptions
        // validation enforces non-empty, unique, well-formed `<crate> <version>` entries.
        let multiline_scope = valid.replace(
            r#"scope = [".github/workflows/ci.yml"]"#,
            "scope = [\n  \".github/workflows/ci.yml\"\n]\nvet_exemptions = [\n  \"foo-bar 1.0.0\",\n  \"foo_baz 2.0.0\"\n]",
        );
        let parsed_multiline =
            validate_governance_exceptions(&root, &multiline_scope, identities, (2026, 12, 7))?;
        assert_eq!(parsed_multiline.len(), 1);
        assert_eq!(
            parsed_multiline[0].vet_exemptions,
            vec![
                ("foo-bar".to_owned(), "1.0.0".to_owned()),
                ("foo_baz".to_owned(), "2.0.0".to_owned()),
            ]
        );
        let dup_vet_item = valid.replace(
            r#"scope = [".github/workflows/ci.yml"]"#,
            "scope = [\".github/workflows/ci.yml\"]\nvet_exemptions = [\"foo-bar 1.0.0\", \"foo-bar 1.0.0\"]",
        );
        assert_eq!(
            validate_governance_exceptions(&root, &dup_vet_item, identities, (2026, 12, 7)),
            Err("duplicate-governance-exception-vet-exemption".to_owned())
        );
        let empty_vet = valid.replace(
            r#"scope = [".github/workflows/ci.yml"]"#,
            "scope = [\".github/workflows/ci.yml\"]\nvet_exemptions = []",
        );
        assert_eq!(
            validate_governance_exceptions(&root, &empty_vet, identities, (2026, 12, 7)),
            Err("empty-governance-exception-vet-exemptions".to_owned())
        );
        for bad_vet in [
            "vet_exemptions = [\"foo\"]",
            "vet_exemptions = [\"foo 1.0 2.0\"]",
            "vet_exemptions = [\"foo! 1.0\"]",
            "vet_exemptions = [\"foo 1.0\"]\nvet_exemptions = [\"bar 2.0\"]",
        ] {
            let candidate = valid.replace(
                r#"scope = [".github/workflows/ci.yml"]"#,
                &format!("scope = [\".github/workflows/ci.yml\"]\n{bad_vet}"),
            );
            assert_eq!(
                validate_governance_exceptions(&root, &candidate, identities, (2026, 12, 7)),
                Err("malformed-governance-exception".to_owned()),
                "expected malformed-governance-exception for {bad_vet}"
            );
        }

        // Malformed schema variants all fail closed.
        for bad in [
            "schema_version = 2\n".to_owned(),
            "[unexpected]\n".to_owned(),
            "not_a_kv_line\n".to_owned(),
            valid.replace("schema_version = 1", ""),
            valid.replace(r#"id = "ex-1""#, "id = ex-1"),
            valid.replace(r#"id = "ex-1""#, "id = \"ex-1\"\nid = \"ex-2\""),
            valid.replace(r#"scope = [".github/workflows/ci.yml"]"#, "scope = \"ci.yml\""),
            valid.replace(
                r#"scope = [".github/workflows/ci.yml"]"#,
                "scope = [\".github/workflows/ci.yml\"]\nscope = [\".github/workflows/ci.yml\"]",
            ),
            valid.replace(
                r#"review_by = "2026-12-20""#,
                "review_by = \"2026-12-20\"\nunknown_key = \"x\"",
            ),
            "schema_version = 1\n[[exceptions]]\nid = \"ex-unclosed\"\nscope = [\n  \".github/workflows/ci.yml\"\n".to_owned(),
        ] {
            assert_eq!(
                validate_governance_exceptions(&root, &bad, identities, (2026, 12, 7)),
                Err("malformed-governance-exception".to_owned()),
                "expected malformed-governance-exception for {bad:?}"
            );
        }
        assert_eq!(utc_date_from_unix_secs(0), Ok((1970, 1, 1)));
        assert_eq!(utc_date_from_unix_secs(86_399), Ok((1970, 1, 1)));
        assert_eq!(utc_date_from_unix_secs(86_400), Ok((1970, 1, 2)));
        // Intraday timestamps where `secs % 86_400` would map to a different year.
        assert_eq!(utc_date_from_unix_secs(1_767_225_600), Ok((2026, 1, 1)));
        assert_eq!(
            utc_date_from_unix_secs(1_767_225_600 + 25_000),
            Ok((2026, 1, 1))
        );
        let (utc_y, utc_m, utc_d) = current_utc_date().unwrap_or_default();
        assert!((2026..=2100).contains(&utc_y));
        assert!((1..=12).contains(&utc_m));
        assert!((1..=31).contains(&utc_d));
        Ok(())
    }

    #[test]
    fn supply_chain_vet_exemptions_require_accepted_governance_coverage() -> Result<(), String> {
        let dir = super::test_support::create_private_temp_dir("supply-chain-vet-exc")?;
        let root = dir.path().to_path_buf();
        let sc_dir = root.join("supply-chain");
        let gh_dir = root.join(".github").join("workflows");
        fs::create_dir_all(&sc_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&gh_dir).map_err(|e| e.to_string())?;
        fs::write(sc_dir.join("config.toml"), "").map_err(|e| e.to_string())?;
        fs::write(gh_dir.join("ci.yml"), "").map_err(|e| e.to_string())?;
        let identities = "[roles]\nregistered = [\"supply-chain\"]\n";

        let vet_cfg = "\
[cargo-vet]\n\
version = \"0.10\"\n\
\n\
[[exemptions.getrandom]]\n\
version = \"0.4.4\"\n\
criteria = \"safe-to-deploy\"\n\
\n\
[[exemptions.rustix]]\n\
version = \"1.1.6\"\n\
criteria = \"safe-to-deploy\"\n";

        let covered_exc = "\
schema_version = 1\n\
[[exceptions]]\n\
id = \"vet-1\"\n\
status = \"accepted\"\n\
owner = \"supply-chain\"\n\
scope = [\"supply-chain/config.toml\"]\n\
vet_exemptions = [\n\
  \"getrandom 0.4.4\",\n\
  \"rustix 1.1.6\",\n\
]\n\
risk = \"Tracked.\"\n\
compensating_controls = [\"Ctrl\"]\n\
review_by = \"2027-03-07\"\n";
        let covered =
            validate_governance_exceptions(&root, covered_exc, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_supply_chain_vet_exemptions(vet_cfg, &covered),
            Ok(())
        );

        let missing_one_toml = covered_exc.replace("\"getrandom 0.4.4\",\n", "");
        let missing_one =
            validate_governance_exceptions(&root, &missing_one_toml, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_supply_chain_vet_exemptions(vet_cfg, &missing_one),
            Err("uncovered-supply-chain-vet-exemption: getrandom 0.4.4".to_owned())
        );

        let closed_exc_toml = covered_exc.replace("status = \"accepted\"", "status = \"closed\"");
        let closed_exc =
            validate_governance_exceptions(&root, &closed_exc_toml, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_supply_chain_vet_exemptions(vet_cfg, &closed_exc),
            Err("uncovered-supply-chain-vet-exemption: getrandom 0.4.4".to_owned())
        );

        let wrong_scope_toml =
            covered_exc.replace("supply-chain/config.toml", ".github/workflows/ci.yml");
        let wrong_scope =
            validate_governance_exceptions(&root, &wrong_scope_toml, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_supply_chain_vet_exemptions(vet_cfg, &wrong_scope),
            Err("uncovered-supply-chain-vet-exemption: getrandom 0.4.4".to_owned())
        );

        let stale_entry_toml = covered_exc.replace(
            "\"rustix 1.1.6\",\n",
            "\"rustix 1.1.6\",\n\"r-efi 7.2.0\",\n",
        );
        let stale_entry =
            validate_governance_exceptions(&root, &stale_entry_toml, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_supply_chain_vet_exemptions(vet_cfg, &stale_entry),
            Err("stale-governance-vet-exemption: r-efi 7.2.0".to_owned())
        );

        // Single-line vet_exemptions, multiline scope, hyphenated and underscored crate names.
        let hyphen_underscore_vet = "\
[cargo-vet]\n\
version = \"0.10\"\n\
\n\
[[exemptions.foo-bar]]\n\
version = \"1.2.3\"\n\
criteria = \"safe-to-deploy\"\n\
\n\
[[exemptions.foo_baz]]\n\
version = \"4.5.6\"\n\
criteria = \"safe-to-deploy\"\n";
        let single_line_vet_exc_toml = "\
schema_version = 1\n\
[[exceptions]]\n\
id = \"vet-2\"\n\
status = \"accepted\"\n\
owner = \"supply-chain\"\n\
scope = [\n\
  \"supply-chain/config.toml\",\n\
]\n\
vet_exemptions = [\"foo-bar 1.2.3\", \"foo_baz 4.5.6\"]\n\
risk = \"Tracked.\"\n\
compensating_controls = [\"Ctrl\"]\n\
review_by = \"2027-03-07\"\n";
        let single_line_vet_exc = validate_governance_exceptions(
            &root,
            single_line_vet_exc_toml,
            identities,
            (2026, 12, 7),
        )?;
        assert_eq!(
            validate_supply_chain_vet_exemptions(hyphen_underscore_vet, &single_line_vet_exc),
            Ok(())
        );

        // Non-array scope line is rejected upstream by `validate_governance_exceptions`.
        let non_array_scope = single_line_vet_exc_toml.replace(
            "scope = [\n\"supply-chain/config.toml\",\n]",
            "scope = \"supply-chain/config.toml\"",
        );
        assert_ne!(non_array_scope, single_line_vet_exc_toml);
        assert_eq!(
            validate_governance_exceptions(&root, &non_array_scope, identities, (2026, 12, 7)),
            Err("malformed-governance-exception".to_owned())
        );

        // Windows and non-Unix portable local-store modules (`windows_*.rs`, `*_portable.rs`,
        // nested `portable_*.rs`, and non-test external modules gated by `#[cfg(windows)]` or
        // `#[cfg(not(unix))]`) must all be declared in the accepted
        // `windows-pure-std-local-store-durability-and-identity` governance exception scope.
        fs::create_dir_all(root.join("crates/munio-store-local/src/receipt_journal"))
            .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/lib.rs"),
            "#[cfg(not(unix))]\nmod staging_portable;\n#[cfg(windows)]\nmod windows_probe;\n#[cfg(not(unix))]\nmod fallback_ops;\n#[cfg(all(test, windows))]\nmod win_test_only;\n#[cfg(test)]\nmod tests;\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/windows_probe.rs"),
            "// probe\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/staging_portable.rs"),
            "// portable staging\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/fallback_ops.rs"),
            "// cfg(not(unix)) fallback\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/win_test_only.rs"),
            "// test-only module must not require governance exception scope\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/tests.rs"),
            "// tests\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/receipt_journal/mod.rs"),
            "#[cfg(not(unix))]\nmod portable_state;\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/receipt_journal/portable_state.rs"),
            "// nested portable state\n",
        )
        .map_err(|err| err.to_string())?;
        let win_exc_ok = "\
schema_version = 1\n\
[[exceptions]]\n\
id = \"windows-pure-std-local-store-durability-and-identity\"\n\
status = \"accepted\"\n\
owner = \"supply-chain\"\n\
scope = [\n\
  \"crates/munio-store-local/src/windows_probe.rs\",\n\
  \"crates/munio-store-local/src/staging_portable.rs\",\n\
  \"crates/munio-store-local/src/fallback_ops.rs\",\n\
  \"crates/munio-store-local/src/receipt_journal/portable_state.rs\",\n\
]\n\
risk = \"Tracked.\"\n\
compensating_controls = [\"Ctrl\"]\n\
review_by = \"2027-03-07\"\n";
        let win_validated =
            validate_governance_exceptions(&root, win_exc_ok, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_windows_local_store_exception_scope(&root, &win_validated),
            Ok(())
        );
        for omitted in [
            "crates/munio-store-local/src/windows_probe.rs",
            "crates/munio-store-local/src/staging_portable.rs",
            "crates/munio-store-local/src/fallback_ops.rs",
            "crates/munio-store-local/src/receipt_journal/portable_state.rs",
        ] {
            let win_exc_missing = win_exc_ok.replace(omitted, "supply-chain/config.toml");
            let win_missing_validated =
                validate_governance_exceptions(&root, &win_exc_missing, identities, (2026, 12, 7))?;
            assert_eq!(
                validate_windows_local_store_exception_scope(&root, &win_missing_validated),
                Err("missing-windows-local-store-exception-scope".to_owned()),
                "omitting {omitted} must fail closed"
            );
        }
        assert_eq!(
            validate_windows_local_store_exception_scope(&root, &[]),
            Err("missing-windows-local-store-exception-scope".to_owned())
        );

        // Multi-line cfg attributes, `pub(crate) mod`, directory modules (`<ident>/mod.rs`),
        // `#[path = "..."]` redirections, and undeclared filename matches are all enforced.
        fs::create_dir_all(root.join("crates/munio-store-local/src/win_dir_mod"))
            .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/win_dir_mod/mod.rs"),
            "// directory-backed windows module\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/custom_non_unix_impl.rs"),
            "// redirected non-unix module\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/win_multiline.rs"),
            "// neutral-named module declared behind multi-line cfg\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/windows_orphan.rs"),
            "// undeclared windows_* file caught by filename scan\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/windows_notes.txt"),
            "non-rust file ignored\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/unix_only.rs"),
            "// not windows-gated\n",
        )
        .map_err(|err| err.to_string())?;
        fs::write(
            root.join("crates/munio-store-local/src/lib.rs"),
            "#[cfg(not(unix))]\nmod staging_portable;\n#[cfg(\n    all(\n        windows\n    )\n)]\npub(crate) mod win_multiline;\n#[cfg(windows)]\npub(crate) mod windows_probe;\n#[cfg(not(unix))]\npub mod fallback_ops;\n#[cfg(windows)]\nmod win_dir_mod;\n#[cfg(not(unix))]\n#[path = \"custom_non_unix_impl.rs\"]\nmod redirected_ops;\n#[cfg(windows)]\nfn helper_clears_attrs() {}\nmod unix_only;\n// #[cfg(windows)]\nmod commented_out;\n#[cfg(all(test, windows))]\nmod win_test_only;\n#[cfg(windows)]\nmod tests;\n",
        )
        .map_err(|err| err.to_string())?;
        assert_eq!(
            validate_windows_local_store_exception_scope(&root, &win_validated),
            Err("missing-windows-local-store-exception-scope".to_owned())
        );
        let win_exc_extended = "\
schema_version = 1\n\
[[exceptions]]\n\
id = \"windows-pure-std-local-store-durability-and-identity\"\n\
status = \"accepted\"\n\
owner = \"supply-chain\"\n\
scope = [\n\
  \"crates/munio-store-local/src/windows_probe.rs\",\n\
  \"crates/munio-store-local/src/staging_portable.rs\",\n\
  \"crates/munio-store-local/src/fallback_ops.rs\",\n\
  \"crates/munio-store-local/src/receipt_journal/portable_state.rs\",\n\
  \"crates/munio-store-local/src/win_dir_mod/mod.rs\",\n\
  \"crates/munio-store-local/src/custom_non_unix_impl.rs\",\n\
  \"crates/munio-store-local/src/win_multiline.rs\",\n\
  \"crates/munio-store-local/src/windows_orphan.rs\",\n\
]\n\
risk = \"Tracked.\"\n\
compensating_controls = [\"Ctrl\"]\n\
review_by = \"2027-03-07\"\n";
        let win_ext_validated =
            validate_governance_exceptions(&root, win_exc_extended, identities, (2026, 12, 7))?;
        assert_eq!(
            validate_windows_local_store_exception_scope(&root, &win_ext_validated),
            Ok(())
        );
        for required_ext in [
            "crates/munio-store-local/src/win_dir_mod/mod.rs",
            "crates/munio-store-local/src/custom_non_unix_impl.rs",
            "crates/munio-store-local/src/win_multiline.rs",
            "crates/munio-store-local/src/windows_orphan.rs",
        ] {
            let trimmed = win_exc_extended.replace(required_ext, "supply-chain/config.toml");
            let trimmed_validated =
                validate_governance_exceptions(&root, &trimmed, identities, (2026, 12, 7))?;
            assert_eq!(
                validate_windows_local_store_exception_scope(&root, &trimmed_validated),
                Err("missing-windows-local-store-exception-scope".to_owned()),
                "omitting {required_ext} must fail closed"
            );
        }

        // Direct unit coverage for helper predicates and path resolution.
        assert!(is_windows_or_portable_filename("windows_probe.rs"));
        assert!(is_windows_or_portable_filename("portable_state.rs"));
        assert!(is_windows_or_portable_filename("staging_portable.rs"));
        assert!(!is_windows_or_portable_filename("windows_probe.txt"));
        assert!(!is_windows_or_portable_filename("portable_state.txt"));
        assert!(!is_windows_or_portable_filename("staging_portable.txt"));
        assert!(!is_windows_or_portable_filename("regular.rs"));

        assert_eq!(update_bracket_depth(0, "#[cfg("), 1);
        assert_eq!(update_bracket_depth(1, "windows)]"), 0);
        assert_eq!(update_bracket_depth(0, "#[cfg(windows)]"), 0);
        assert_eq!(update_bracket_depth(1, "[nested]]"), 0);
        assert_eq!(update_bracket_depth(0, "]"), 0);

        assert_eq!(
            parse_external_mod_declaration("pub(crate) mod foo_1;"),
            Some("foo_1")
        );
        assert_eq!(parse_external_mod_declaration("pub mod bar;"), Some("bar"));
        assert_eq!(parse_external_mod_declaration("mod plain;"), Some("plain"));
        assert_eq!(parse_external_mod_declaration("pubmod baz;"), None);
        assert_eq!(parse_external_mod_declaration("mod inline {}"), None);
        assert_eq!(parse_external_mod_declaration("mod bad-name;"), None);
        assert_eq!(parse_external_mod_declaration("mod ;"), None);
        assert_eq!(parse_external_mod_declaration("pub(crate) fn f();"), None);

        assert!(cfg_attr_is_test_only("#[cfg(test)]"));
        assert!(cfg_attr_is_test_only("#[cfg(all(test, windows))]"));
        assert!(cfg_attr_is_test_only("#[cfg(not(not(test)))]"));
        assert!(!cfg_attr_is_test_only("#[cfg(not(test))]"));
        assert!(!cfg_attr_is_test_only("#[cfg(all(windows, not(test)))]"));
        assert!(!cfg_attr_is_test_only("#[cfg(any(windows, test))]"));
        assert!(!cfg_attr_is_test_only("#[cfg(not_test)]"));
        assert!(!cfg_attr_is_test_only("#[cfg(windows)]"));
        assert!(!cfg_attr_is_test_only("#[cfg(all(windows)]"));
        assert!(!cfg_attr_is_test_only("#[allow(dead_code)]"));
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(unix))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not( unix ))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(windows)]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_os = \"windows\")]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_family = \"windows\")]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(target_family = \"unix\"))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(windows, not(test)))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(any(windows, test))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(any(unix, windows))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(windows, feature = \"extra\",))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(not(unix), feature = \"extra\"))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(windows))]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(target_family = \"windows\"))]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(target_family = \"wasm\"))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(feature = \"windows\")]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(unix, windows))]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(target_family = \"unix\", windows))]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(target_os = \"linux\", windows))]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(all(target_family = \"wasm\", target_family = \"windows\"))]"
            ),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_os = \"linux\")]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(target_os = \"linux\"))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_env = \"msvc\")]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(target_env = \"msvc\"))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(all(target_env = \"msvc\", target_env = \"gnu\"))]"
            ),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(target_vendor = \"apple\"))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_vendor = \"apple\")]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(all(target_vendor = \"pc\", target_vendor = \"uwp\"))]"
            ),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(all(target_env = \"msvc\", not(target_vendor = \"pc\"), not(target_vendor = \"uwp\")))]"
            ),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(all(target_os = \"windows\", target_env = \"gnu\", target_vendor = \"pc\"))]"
            ),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_family = \"unix\")]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(all(target_family = \"unix\", feature = \"x\"))]"
            ),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix(
                "#[cfg(any(target_os = \"linux\", feature = \"extra\"))]"
            ),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not(foo))]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(not_windows)]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(unix)]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(windows)]"),
            Err("unparseable-cfg-attribute".to_owned())
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(unknown_op(windows))]"),
            Err("unparseable-cfg-attribute".to_owned())
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all(windows test))]"),
            Err("unparseable-cfg-attribute".to_owned())
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(all())]"),
            Ok(true)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(any())]"),
            Ok(false)
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[cfg(target_os = \"windows\" extra)]"),
            Err("unparseable-cfg-attribute".to_owned())
        );
        assert_eq!(
            cfg_attr_targets_windows_or_non_unix("#[allow(dead_code)]"),
            Ok(false)
        );
        let scanned_mods = collect_cfg_windows_or_non_unix_external_modules(
            Path::new("/repo/crates/munio-store-local/src/lib.rs"),
            r#"
#[cfg(windows)]
#[cfg(test)]
mod skipped_stacked;
#[cfg(all(windows, test))]
mod skipped_all_test;
#[cfg(all(windows, not(test)))]
mod kept_not_test;
#[cfg(any(windows, test))]
mod kept_any_test;
#[cfg(windows)]
#[cfg(not(test))]
mod kept_stacked;
#[cfg(target_family = "windows")]
mod kept_family_windows;
#[cfg(not(target_family = "unix"))]
mod kept_not_family_unix;
#[allow(dead_code)]
#[cfg(target_family = "unix")]
mod skipped_family_unix;
"#,
        )?;
        let kept_names: Vec<&str> = scanned_mods
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
            .collect();
        assert_eq!(
            kept_names,
            vec![
                "kept_not_test.rs",
                "kept_any_test.rs",
                "kept_stacked.rs",
                "kept_family_windows.rs",
                "kept_not_family_unix.rs",
            ]
        );
        assert_eq!(
            collect_cfg_windows_or_non_unix_external_modules(
                Path::new("/repo/crates/munio-store-local/src/lib.rs"),
                r#"
#[cfg(windows)]
#[cfg(all(windows)]
mod broken_cfg;
"#,
            ),
            Err("unparseable-cfg-attribute".to_owned())
        );

        assert_eq!(
            parse_path_attr("#[path = \"alt/impl.rs\"]"),
            Some("alt/impl.rs".to_owned())
        );
        assert_eq!(parse_path_attr("#[cfg(windows)]"), None);

        assert_eq!(
            repo_relative_slash_path(Path::new("/repo"), Path::new("/repo/a/./b/../c/file.rs")),
            Some("a/c/file.rs".to_owned())
        );
        assert_eq!(
            repo_relative_slash_path(Path::new(""), Path::new("./a/file.rs")),
            Some("a/file.rs".to_owned())
        );
        assert_eq!(
            repo_relative_slash_path(Path::new("/repo"), Path::new("/repo/../escape.rs")),
            None
        );
        assert_eq!(
            repo_relative_slash_path(Path::new("/repo"), Path::new("/other/file.rs")),
            None
        );

        // Exercise resolve_external_mod_file for non-root submodule, parent fallback, and missing file.
        let sub_dir = root.join("crates/munio-store-local/src/submod");
        fs::create_dir_all(&sub_dir).map_err(|err| err.to_string())?;
        let sub_child = sub_dir.join("child.rs");
        fs::write(&sub_child, "// child\n").map_err(|err| err.to_string())?;
        let sibling_file = root.join("crates/munio-store-local/src/sibling.rs");
        fs::write(&sibling_file, "// sibling\n").map_err(|err| err.to_string())?;
        let sub_decl = root.join("crates/munio-store-local/src/submod.rs");
        assert_eq!(
            resolve_external_mod_file(&sub_decl, "child", None),
            sub_child
        );
        assert_eq!(
            resolve_external_mod_file(&sub_decl, "redir", Some("sibling.rs")),
            sibling_file
        );
        assert_eq!(
            resolve_external_mod_file(&sub_decl, "redir", Some("missing_redir.rs")),
            sub_dir.join("missing_redir.rs")
        );
        assert_eq!(
            resolve_external_mod_file(&sub_decl, "missing_mod", None),
            sub_dir.join("missing_mod.rs")
        );
        let main_decl = root.join("crates/munio-store-local/src/main.rs");
        assert_eq!(
            resolve_external_mod_file(&main_decl, "sibling", None),
            sibling_file
        );
        let mod_decl = root.join("crates/munio-store-local/src/win_dir_mod/mod.rs");
        assert_eq!(
            resolve_external_mod_file(&mod_decl, "leaf", None),
            root.join("crates/munio-store-local/src/win_dir_mod/leaf.rs")
        );

        // Malformed supply-chain/config.toml exemption entries (including missing/wrong/duplicate
        // `criteria` and disallowed `dependency-criteria`) fail closed.
        for bad_vet_cfg in [
            "[[exemptions.]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.\"bad!crate\"]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.foo]]\nversion = \"\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.foo]]\nversion = \"1.0 2.0\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.foo]]\nversion = \"1.0\"\nversion = \"1.0\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.foo]]\nversion = 1.0\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.foo]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-deploy\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.foo]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-deploy\"\ndependency-criteria = { bar = \"safe-to-run\" }\n",
        ] {
            assert_eq!(
                validate_supply_chain_vet_exemptions(bad_vet_cfg, &single_line_vet_exc),
                Err("malformed-supply-chain-vet-exemption".to_owned()),
                "expected malformed-supply-chain-vet-exemption for {bad_vet_cfg:?}"
            );
        }
        assert_eq!(
            validate_supply_chain_vet_exemptions(
                "[[exemptions.foo]]\nversion = \"1.0.0\"\n",
                &single_line_vet_exc,
            ),
            Err("missing-supply-chain-vet-exemption-criteria: foo".to_owned())
        );
        assert_eq!(
            validate_supply_chain_vet_exemptions(
                "[[exemptions.foo]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-run\"\n",
                &single_line_vet_exc,
            ),
            Err("unsupported-supply-chain-vet-exemption-criteria: foo safe-to-run".to_owned())
        );
        Ok(())
    }

    #[test]
    fn ruleset_invariants_reject_duplicate_rules_contexts_and_unbound_entries() -> Result<(), String>
    {
        let base_ruleset = r#"{
            "name": "munio-main-protection",
            "target": "branch",
            "source_type": "Repository",
            "enforcement": "active",
            "conditions": { "ref_name": { "include": ["refs/heads/main"], "exclude": [] } },
            "bypass_actors": [],
            "rules": [
                { "type": "deletion" },
                { "type": "non_fast_forward" },
                { "type": "required_signatures" },
                { "type": "required_linear_history" },
                {
                    "type": "pull_request",
                    "parameters": {
                        "dismiss_stale_reviews_on_push": true,
                        "require_code_owner_review": true,
                        "required_review_thread_resolution": true
                    }
                },
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks_policy": true,
                        "required_status_checks": [
                            { "context": "munio/gatekeeper", "integration_id": 5978459 },
                            { "context": "Pull Request Neutrality", "integration_id": 15368 }
                        ]
                    }
                }
            ]
        }"#;
        let parsed = crate::evidence::parse_json_strict(base_ruleset)?;
        assert!(
            validate_ruleset_invariants(&parsed, "Repository", "munio/gatekeeper", 5_978_459)
                .is_ok()
        );

        // Duplicate required_status_checks rule must be rejected.
        let dup_rule = base_ruleset.replace(
            r#"{ "type": "required_signatures" },"#,
            r#"{ "type": "required_signatures" }, { "type": "required_status_checks", "parameters": { "strict_required_status_checks_policy": true, "required_status_checks": [{ "context": "munio/gatekeeper", "integration_id": 5978459 }] } },"#,
        );
        let parsed_dup_rule = crate::evidence::parse_json_strict(&dup_rule)?;
        assert_eq!(
            validate_ruleset_invariants(
                &parsed_dup_rule,
                "Repository",
                "munio/gatekeeper",
                5_978_459
            ),
            Err("duplicate-required-status-checks-rule".to_owned())
        );

        // Duplicate context within required_status_checks must be rejected.
        let dup_ctx = base_ruleset.replace(
            r#"{ "context": "Pull Request Neutrality", "integration_id": 15368 }"#,
            r#"{ "context": "munio/gatekeeper", "integration_id": 5978459 }"#,
        );
        let parsed_dup_ctx = crate::evidence::parse_json_strict(&dup_ctx)?;
        assert_eq!(
            validate_ruleset_invariants(
                &parsed_dup_ctx,
                "Repository",
                "munio/gatekeeper",
                5_978_459
            ),
            Err("duplicate-required-status-check-context".to_owned())
        );

        // Non-object entry, missing context, or blank context must be rejected.
        for bad_entry in [
            r#""not-an-object""#,
            r#"{ "integration_id": 15368 }"#,
            r#"{ "context": "   ", "integration_id": 15368 }"#,
        ] {
            let mutated = base_ruleset.replace(
                r#"{ "context": "Pull Request Neutrality", "integration_id": 15368 }"#,
                bad_entry,
            );
            let parsed_mut = crate::evidence::parse_json_strict(&mutated)?;
            assert_eq!(
                validate_ruleset_invariants(
                    &parsed_mut,
                    "Repository",
                    "munio/gatekeeper",
                    5_978_459
                ),
                Err("invalid-required-status-check-entry".to_owned())
            );
        }

        // Missing, null, zero, or negative integration_id on ANY entry must be rejected.
        for bad_id in [
            r#"{ "context": "Pull Request Neutrality" }"#,
            r#"{ "context": "Pull Request Neutrality", "integration_id": null }"#,
            r#"{ "context": "Pull Request Neutrality", "integration_id": 0 }"#,
            r#"{ "context": "Pull Request Neutrality", "integration_id": -1 }"#,
        ] {
            let mutated = base_ruleset.replace(
                r#"{ "context": "Pull Request Neutrality", "integration_id": 15368 }"#,
                bad_id,
            );
            let parsed_mut = crate::evidence::parse_json_strict(&mutated)?;
            assert_eq!(
                validate_ruleset_invariants(
                    &parsed_mut,
                    "Repository",
                    "munio/gatekeeper",
                    5_978_459
                ),
                Err("ruleset-integration-id-mismatch".to_owned())
            );
        }
        Ok(())
    }
    #[test]
    fn extract_toml_array_is_quote_aware_for_hashes_and_closing_brackets() {
        let single_line =
            "[sec]\nitems = [\"a#1\", \"b\\\" ] c\", \"d\\\\\", 'e]f#2'] # trailing ] comment\n";
        assert_eq!(
            extract_toml_array(single_line, "sec", "items"),
            Ok(Some(
                "\"a#1\", \"b\\\" ] c\", \"d\\\\\", 'e]f#2'".to_owned()
            ))
        );
        assert_eq!(
            extract_toml_array("[sec]\nitems = [\"a\"]#compact comment\n", "sec", "items"),
            Ok(Some("\"a\"".to_owned()))
        );
        assert_eq!(
            extract_toml_array("[sec]\nother = [\"a\"]\n", "sec", "items"),
            Ok(None)
        );

        let multi_line = concat!(
            "[sec]\n",
            "items = [\n",
            "  \"first#hash\",\n",
            "  \"with ] bracket\",\n",
            "  \"escaped \\\"] inside\",\n",
            "  \"escaped slash \\\\\",\n",
            "  'single ] # quote',\n",
            "] # trailing comment\n",
        );
        let extracted = extract_toml_array(multi_line, "sec", "items");
        assert!(extracted.as_ref().is_ok_and(Option::is_some));
        let parsed = parse_string_list(extracted.ok().flatten().as_deref().unwrap_or_default());
        assert_eq!(
            parsed,
            Ok(vec![
                "first#hash".to_owned(),
                "with ] bracket".to_owned(),
                "escaped \"] inside".to_owned(),
                "escaped slash \\".to_owned(),
                "single ] # quote".to_owned(),
            ])
        );

        // Trailing non-whitespace tokens after closing `]` (single-line and multiline),
        // non-array values, unclosed multiline arrays, section headers inside unclosed arrays,
        // and duplicate section or key assignments all fail closed.
        for invalid in [
            "[sec]\nitems = [\"a\"] trailing\n",
            "[sec]\nitems = [\"a\"] trailing # comment\n",
            "[sec]\nitems = [\"a\"]]\n",
            "[sec]\nitems = [\n  \"a\",\n] trailing\n",
            "[sec]\nitems = [\n  \"a\",\n] \"extra\" # comment\n",
            "[sec]\nitems = [\n  \"a\",\n",
            "[sec]\nitems = [\n  \"a\",\n[other]\nitems = [\"b\"]\n",
            "[sec]\nitems = \"not-an-array\"\n",
            "[sec]\nitems = [\"a\"]\nitems = [\"b\"]\n",
            "[sec]\nitems = [\n  \"a\",\n]\nitems = [\"b\"]\n",
            "[sec]\nitems = [\"a\"]\nitems = [\n  \"b\",\n]\n",
            "[sec]\nitems = [\"a\"]\n[sec]\nother = [\"b\"]\n",
        ] {
            assert_eq!(
                extract_toml_array(invalid, "sec", "items"),
                Err("invalid-toml-array".to_owned()),
                "expected invalid-toml-array for: {invalid}"
            );
        }

        // Direct unit coverage for `TomlArrayCollector` whitespace trimming and section-header guards.
        let mut collector = TomlArrayCollector::default();
        assert!(!collector.is_active());
        assert_eq!(collector.start(" [\"x\"] "), Ok(Some("\"x\"".to_owned())));
        assert!(!collector.is_active());
        assert_eq!(collector.start("[\n"), Ok(None));
        assert!(collector.is_active());
        assert_eq!(collector.push_line("  \"y\",  "), Ok(None));
        assert_eq!(collector.push_line("  [next_section]  "), Err(()));
        assert_eq!(
            collector.push_line("  ]  "),
            Ok(Some("\n\"y\",\n".to_owned()))
        );
        assert!(!collector.is_active());

        // Downstream consumers propagate malformed arrays with domain-specific context.
        assert_eq!(
            validate_release_provenance("[release_provenance]\nverifier_args = [\"--ok\"] extra\n"),
            Err("invalid-release-provenance-verifier-args: invalid-toml-array".to_owned())
        );
        assert_eq!(
            validate_registered_roles(
                "[gates.sample]\nowner = \"lead\"\n",
                "[roles]\nregistered = [\"lead\"] extra\n"
            ),
            Err("invalid-registered-roles: invalid-toml-array".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n",
                "[roles]\nregistered = [\"lead\"] extra\n",
                (2026, 12, 28)
            ),
            Err("invalid-registered-roles: invalid-toml-array".to_owned())
        );
    }
    #[test]
    fn ruleset_invariants_enforce_deletion_non_fast_forward_uniqueness_and_allowlist() {
        let base = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_linear_history"},{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"munio/gatekeeper","integration_id":5978459}]}}]}"#;
        let gk = sample_gatekeeper_policy();
        assert_eq!(compare_ruleset_snapshot_for_policy(base, base, &gk), Ok(()));

        // Missing, duplicate, or weakened pull_request code-owner protection fails closed.
        let missing_pr = base.replace(
            r#"{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}},"#,
            "",
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&missing_pr, &missing_pr, &gk),
            Err("ruleset-missing-pull-request-rule".to_owned())
        );
        let missing_pr_params = base.replace(
            r#"{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}}"#,
            r#"{"type":"pull_request"}"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&missing_pr_params, &missing_pr_params, &gk),
            Err("ruleset-missing-pull-request-rule".to_owned())
        );
        let dup_pr = base.replace(
            r#"{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}},"#,
            r#"{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}},{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"required_review_thread_resolution":true}},"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&dup_pr, &dup_pr, &gk),
            Err("duplicate-pull-request-rule".to_owned())
        );
        let no_codeowner = base.replace(
            r#""require_code_owner_review":true"#,
            r#""require_code_owner_review":false"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&no_codeowner, &no_codeowner, &gk),
            Err("ruleset-missing-code-owner-review".to_owned())
        );
        let no_dismiss = base.replace(
            r#""dismiss_stale_reviews_on_push":true"#,
            r#""dismiss_stale_reviews_on_push":false"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&no_dismiss, &no_dismiss, &gk),
            Err("ruleset-missing-dismiss-stale-reviews".to_owned())
        );
        let no_thread_resolution = base.replace(
            r#""required_review_thread_resolution":true"#,
            r#""required_review_thread_resolution":false"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&no_thread_resolution, &no_thread_resolution, &gk),
            Err("ruleset-missing-review-thread-resolution".to_owned())
        );
        let omitted_thread_resolution =
            base.replace(r#","required_review_thread_resolution":true"#, "");
        assert_eq!(
            compare_ruleset_snapshot_for_policy(
                &omitted_thread_resolution,
                &omitted_thread_resolution,
                &gk
            ),
            Err("ruleset-missing-review-thread-resolution".to_owned())
        );

        // Removing deletion, non_fast_forward, or required_linear_history fails closed.
        let missing_deletion = base.replace(r#"{"type":"deletion"},"#, "");
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&missing_deletion, &missing_deletion, &gk),
            Err("ruleset-missing-deletion-protection".to_owned())
        );
        let missing_nff = base.replace(r#"{"type":"non_fast_forward"},"#, "");
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&missing_nff, &missing_nff, &gk),
            Err("ruleset-missing-non-fast-forward-protection".to_owned())
        );
        let missing_linear = base.replace(r#"{"type":"required_linear_history"},"#, "");
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&missing_linear, &missing_linear, &gk),
            Err("ruleset-missing-linear-history".to_owned())
        );

        // Tag ruleset drift comparison strips server metadata, validates invariants, and detects drift.
        let valid_tag = r#"{
  "name": "munio-release-tags",
  "target": "tag",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/tags/v*", "refs/tags/sdk-*"], "exclude": [] } },
  "bypass_actors": [],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "update" },
    { "type": "required_signatures" }
  ]
}"#;
        let observed_tag_api = valid_tag.replacen(
            "{",
            r#"{ "id": 99, "node_id": "RRS_tag", "source": "anattix/munio", "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-06T00:00:00Z", "current_user_can_bypass": "never", "_links": { "self": { "href": "https://api.github.com/repos/anattix/munio/rulesets/99" } },"#,
            1,
        );
        assert_eq!(
            compare_tag_ruleset_snapshot_for_policy(valid_tag, &observed_tag_api, &gk),
            Ok(())
        );
        let renamed_tag = valid_tag.replace("munio-release-tags", "other-release-tags");
        assert_eq!(
            compare_tag_ruleset_snapshot_for_policy(valid_tag, &renamed_tag, &gk),
            Err("ruleset-drift".to_owned())
        );
        let weak_tag = valid_tag.replace("\"active\"", "\"disabled\"");
        assert_eq!(
            compare_tag_ruleset_snapshot_for_policy(valid_tag, &weak_tag, &gk),
            Err("tag-ruleset-drift".to_owned())
        );
        assert_eq!(
            compare_tag_ruleset_snapshot_for_policy("{bad", valid_tag, &gk),
            Err("invalid-ruleset-json".to_owned())
        );
        assert_eq!(
            compare_tag_ruleset_snapshot_for_policy(valid_tag, "{bad", &gk),
            Err("invalid-ruleset-json".to_owned())
        );
        assert_eq!(
            compare_tag_ruleset_snapshot_for_policy(valid_tag, "[]", &gk),
            Err("invalid-ruleset-json".to_owned())
        );

        // Strict TOML string list parsing decodes escapes, supports literal strings, and fails closed.
        assert_eq!(
            parse_string_list(
                r#"
                # leading comment
                "Supply-\u0043hain Gates",
                'Literal "quoted" \n',
                "Escapes: \" \\ \b \f \n \r \t \U00000041", # inline comment
                "Tab	allowed", 'Tab	literal', # trailing comment without newline"#,
            ),
            Ok(vec![
                "Supply-Chain Gates".to_owned(),
                "Literal \"quoted\" \\n".to_owned(),
                "Escapes: \" \\ \x08 \x0c \n \r \t A".to_owned(),
                "Tab\tallowed".to_owned(),
                "Tab\tliteral".to_owned(),
            ])
        );
        assert_eq!(parse_string_list("  # only comment"), Ok(vec![]));
        for invalid in [
            r#""a" "b""#,
            r#", "a""#,
            r#""a",, "b""#,
            r#"bare_ident"#,
            r#""unclosed"#,
            r#"'unclosed"#,
            "\"bad\ncontrol\"",
            "'bad\ncontrol'",
            r#""bad\x41""#,
            r#""bad\q""#,
            r#""bad\u12""#,
            r#""bad\u+041""#,
            r#""bad\uD800""#,
            r#""bad\U00110000""#,
            r#""trailing\"#,
        ] {
            assert_eq!(
                parse_string_list(invalid),
                Err("invalid-toml-string-list".to_owned()),
                "expected strict TOML string list rejection for {invalid:?}"
            );
        }
        // Every `parse_string_list` consumer in `policy::mod` fails closed with domain context.
        assert_eq!(
            validate_release_provenance(
                "[release_provenance]\nverifier_args = [\"--signer-repo\", \"bad\\q\"]\n"
            ),
            Err("invalid-release-provenance-verifier-args: invalid-toml-string-list".to_owned())
        );
        assert_eq!(
            validate_registered_roles(
                "[gates.sample]\nowner = \"lead\"\n",
                "[roles]\nregistered = [\"lead\", \"bad\\q\"]\n"
            ),
            Err("invalid-registered-roles: invalid-toml-string-list".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n",
                "[roles]\nregistered = [\"bad\\q\"]\n",
                (2026, 12, 28)
            ),
            Err("invalid-registered-roles: invalid-toml-string-list".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n[[exceptions]]\nid = \"EXC-1\"\nstatus = \"accepted\"\nowner = \"lead\"\nscope = [\n  \"Cargo.toml\",\n[[exceptions]]\nid = \"EXC-2\"\n",
                "[roles]\nregistered = [\"lead\"]\n",
                (2026, 12, 28)
            ),
            Err("malformed-governance-exception".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n[[exceptions]]\nid = \"EXC-1\"\nstatus = \"accepted\"\nowner = \"lead\"\nscope = [\"Cargo.toml\\q\"]\nrisk = \"r\"\ncompensating_controls = [\"c\"]\nreview_by = \"2027-01-01\"\n",
                "[roles]\nregistered = [\"lead\"]\n",
                (2026, 12, 28)
            ),
            Err("malformed-governance-exception".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n[[exceptions]]\nid = \"EXC-1\"\nstatus = \"accepted\"\nowner = \"lead\"\nscope = [\"Cargo.toml\"] trailing\nrisk = \"r\"\ncompensating_controls = [\"c\"]\nreview_by = \"2027-01-01\"\n",
                "[roles]\nregistered = [\"lead\"]\n",
                (2026, 12, 28)
            ),
            Err("malformed-governance-exception".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n[[exceptions]]\nid = \"EXC-1\"\nstatus = \"accepted\"\nowner = \"lead\"\nscope = [\n  \"Cargo.toml\\q\",\n]\nrisk = \"r\"\ncompensating_controls = [\"c\"]\nreview_by = \"2027-01-01\"\n",
                "[roles]\nregistered = [\"lead\"]\n",
                (2026, 12, 28)
            ),
            Err("malformed-governance-exception".to_owned())
        );
        assert_eq!(
            validate_governance_exceptions(
                Path::new("."),
                "schema_version = 1\n[[exceptions]]\nid = \"EXC-1\"\nstatus = \"accepted\"\nowner = \"lead\"\nscope = [\n  \"Cargo.toml\",\n] trailing\nrisk = \"r\"\ncompensating_controls = [\"c\"]\nreview_by = \"2027-01-01\"\n",
                "[roles]\nregistered = [\"lead\"]\n",
                (2026, 12, 28)
            ),
            Err("malformed-governance-exception".to_owned())
        );

        // Duplicate rules of any type are rejected.
        let dup_deletion = base.replace(
            r#"{"type":"deletion"},"#,
            r#"{"type":"deletion"},{"type":"deletion"},"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&dup_deletion, &dup_deletion, &gk),
            Err("duplicate-ruleset-rule-type".to_owned())
        );
        let dup_nff = base.replace(
            r#"{"type":"non_fast_forward"},"#,
            r#"{"type":"non_fast_forward"},{"type":"non_fast_forward"},"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&dup_nff, &dup_nff, &gk),
            Err("duplicate-ruleset-rule-type".to_owned())
        );
        let dup_sigs = base.replace(
            r#"{"type":"required_signatures"},"#,
            r#"{"type":"required_signatures"},{"type":"required_signatures"},"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&dup_sigs, &dup_sigs, &gk),
            Err("duplicate-ruleset-rule-type".to_owned())
        );
        let dup_status = base.replace(
            r#"{"type":"required_signatures"},"#,
            r#"{"type":"required_signatures"},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"munio/gatekeeper","integration_id":5978459}]}},"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&dup_status, &dup_status, &gk),
            Err("duplicate-required-status-checks-rule".to_owned())
        );

        // Unsupported rule types and malformed rule entries fail closed.
        let unsupported = base.replace(
            r#"{"type":"deletion"},"#,
            r#"{"type":"deletion"},{"type":"creation"},"#,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&unsupported, &unsupported, &gk),
            Err("unsupported-ruleset-rule-type".to_owned())
        );
        let non_object_rule = base.replace(r#"{"type":"deletion"},"#, r#""deletion","#);
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&non_object_rule, &non_object_rule, &gk),
            Err("invalid-ruleset-json".to_owned())
        );
        let missing_type_rule = base.replace(r#"{"type":"deletion"},"#, r#"{},"#);
        assert_eq!(
            compare_ruleset_snapshot_for_policy(&missing_type_rule, &missing_type_rule, &gk),
            Err("invalid-ruleset-json".to_owned())
        );
    }
    #[test]
    fn kani_gate_policy_enforces_retired_zero_exemption_ceiling() {
        let no_exemptions = "\
[gates.kani_proofs]
command = [\"cargo\", \"xtask\", \"verify-kani\"]
network = \"none\"
provisioning_network = \"declared-mirror\"
precondition = \"locked-toolchain-and-kani-verifier-provisioned\"
required_at = [\"every-change\", \"release\"]
expected_exit = 0
missing_input_result = \"blocked\"
solver = \"cadical\"
harness_timeout_seconds = 120
setup_teardown_headroom_seconds = 60
harness_memory_limit_bytes = 1048576
harnesses = [\"munio_contracts::digest::kani_proofs::a\"]
";
        assert_eq!(validate_kani_gate_policy(no_exemptions), Ok(()));

        let retired_zero_ceiling =
            format!("{no_exemptions}cover_exempt_max_count = 0\ncover_exempt_harnesses = []\n");
        assert_eq!(validate_kani_gate_policy(&retired_zero_ceiling), Ok(()));

        let retired_triple = format!(
            "{no_exemptions}\
cover_exempt_max_count = 0
cover_exempt_owner = \"safety\"
cover_exempt_tracking_issue = \"#14\"
cover_exempt_review_date = \"2027-03-01\"
cover_exempt_harnesses = []
"
        );
        for (bad, expected_err) in [
            (retired_triple.as_str(), "retired key `cover_exempt_owner`"),
            (
                &format!("{retired_zero_ceiling}cover_exempt_owner = \"\"\n"),
                "retired key `cover_exempt_owner`",
            ),
            (
                &format!("{retired_zero_ceiling}cover_exempt_tracking_issue = \"\"\n"),
                "retired key `cover_exempt_tracking_issue`",
            ),
            (
                &format!("{retired_zero_ceiling}cover_exempt_review_date = \"\"\n"),
                "retired key `cover_exempt_review_date`",
            ),
            (
                &format!("{no_exemptions}cover_exempt_owner = \"safety\"\n"),
                "retired key `cover_exempt_owner`",
            ),
            (
                &format!("{no_exemptions}cover_exempt_tracking_issue = \"#14\"\n"),
                "retired key `cover_exempt_tracking_issue`",
            ),
            (
                &format!("{no_exemptions}cover_exempt_review_date = \"2027-03-01\"\n"),
                "retired key `cover_exempt_review_date`",
            ),
            (
                &format!(
                    "{no_exemptions}cover_exempt_max_count = 1\ncover_exempt_harnesses = []\n"
                ),
                "exceeds ceiling",
            ),
            (
                &format!(
                    "{no_exemptions}cover_exempt_max_count = 0\ncover_exempt_harnesses = [\"munio_contracts::digest::kani_proofs::a\"]\n"
                ),
                "cover-witness exemptions are retired",
            ),
            (
                &format!("{retired_zero_ceiling}\"cover_exempt_owner\" = \"\"\n"),
                "quoted key `\"cover_exempt_owner\"` is forbidden",
            ),
            (
                &format!("{retired_zero_ceiling}'cover_exempt_owner' = ''\n"),
                "quoted key `'cover_exempt_owner'` is forbidden",
            ),
            (
                &format!("{no_exemptions}\"cover_exempt_max_count\" = 1\n"),
                "quoted key `\"cover_exempt_max_count\"` is forbidden",
            ),
            (
                &format!(
                    "{no_exemptions}\"cover_exempt_harnesses\" = [\"munio_contracts::digest::kani_proofs::a\"]\n"
                ),
                "quoted key `\"cover_exempt_harnesses\"` is forbidden",
            ),
            (
                &format!("{no_exemptions}cover_exempt.owner = \"\"\n"),
                "dotted key `cover_exempt.owner` is forbidden",
            ),
            (
                &format!("{no_exemptions}unknown_key = true\n"),
                "unknown key `unknown_key` is forbidden",
            ),
            (
                &format!("{no_exemptions}[gates.\"kani_proofs\"]\ncover_exempt_max_count = 0\n"),
                "non-canonical table header",
            ),
            (
                &format!(
                    "{no_exemptions}[gates.kani_proofs.cover_exempt_owner]\nnetwork = \"none\"\nvalue = \"safety\"\n"
                ),
                "child table `[gates.kani_proofs.cover_exempt_owner]` is forbidden",
            ),
            (
                &format!(
                    "{no_exemptions}[[gates.kani_proofs.cover_exempt_owner]]\nnetwork = \"none\"\nvalue = \"safety\"\n"
                ),
                "child table `[[gates.kani_proofs.cover_exempt_owner]]` is forbidden",
            ),
            (
                &format!(
                    "{no_exemptions}[gates.kani_proofs.\"unknown_child\"]\nnetwork = \"none\"\n"
                ),
                "child table `[gates.kani_proofs.\"unknown_child\"]` is forbidden",
            ),
            (
                &format!("{no_exemptions}[gates]\nkani_proofs.unknown = true\n"),
                "dotted or inline table definition `kani_proofs.unknown` is forbidden",
            ),
            (
                &format!("gates = {{ kani_proofs = {{ solver = \"x\" }} }}\n{no_exemptions}"),
                "dotted or inline table definition `gates` is forbidden",
            ),
            (
                &format!("note = \"\"\"\n[\n\"\"\"\n{no_exemptions}"),
                "multiline TOML strings are unsupported",
            ),
            (
                &no_exemptions.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [[\"cargo\"], [\"xtask\", \"verify-kani\"]]",
                ),
                "nested array is forbidden",
            ),
            (
                &no_exemptions.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\" \"xtask\",,, \"verify-kani\"]",
                ),
                "missing comma between elements",
            ),
            (
                &no_exemptions.replace(
                    "required_at = [\"every-change\", \"release\"]",
                    "required_at = [[\"every-change\"], [\"release\"]]",
                ),
                "nested array is forbidden",
            ),
            (
                &no_exemptions.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\", \"xtask\", \"noop\"]",
                ),
                "`command` must be",
            ),
            (
                &no_exemptions.replace("expected_exit = 0", "expected_exit = 1"),
                "`expected_exit` must be `0`",
            ),
            (
                &no_exemptions.replace("network = \"none\"", "network = \"online\""),
                "`network` must be `\"none\"`",
            ),
            (
                &no_exemptions.replace(
                    "required_at = [\"every-change\", \"release\"]",
                    "required_at = [\"release\"]",
                ),
                "`required_at` must include `\"every-change\"`",
            ),
        ] {
            let result = validate_kani_gate_policy(bad);
            assert!(
                matches!(result, Err(ref err) if err.contains(expected_err)),
                "expected error containing `{expected_err}`, got `{result:?}` for:\n{bad}"
            );
        }
    }

    #[test]
    fn dev_only_reference_crates_reject_production_build_and_publishable() {
        let valid = r#"{
            "packages": [
                {"name": "munio-authz-ref", "publish": [], "dependencies": []},
                {"name": "munio-kernel", "publish": null, "dependencies": [
                    {"name": "munio-contracts", "kind": null},
                    {"name": "munio-authz-ref", "kind": "dev"}
                ]}
            ]
        }"#;
        assert_eq!(validate_dev_only_reference_crates(valid), Ok(()));

        let normal_dep = r#"{
            "packages": [
                {"name": "munio-authz-ref", "publish": [], "dependencies": []},
                {"name": "munio-cli", "publish": null, "dependencies": [
                    {"name": "munio-authz-ref", "kind": null}
                ]}
            ]
        }"#;
        assert_eq!(
            validate_dev_only_reference_crates(normal_dep),
            Err("dev-only-reference-crate-in-non-dev-dependencies".to_owned())
        );

        let build_dep = r#"{
            "packages": [
                {"name": "munio-authz-ref", "publish": [], "dependencies": []},
                {"name": "munio-cli", "publish": null, "dependencies": [
                    {"name": "munio-authz-ref", "kind": "build"}
                ]}
            ]
        }"#;
        assert_eq!(
            validate_dev_only_reference_crates(build_dep),
            Err("dev-only-reference-crate-in-non-dev-dependencies".to_owned())
        );

        let missing_kind = r#"{
            "packages": [
                {"name": "munio-authz-ref", "publish": [], "dependencies": []},
                {"name": "munio-cli", "publish": null, "dependencies": [
                    {"name": "munio-authz-ref"}
                ]}
            ]
        }"#;
        assert_eq!(
            validate_dev_only_reference_crates(missing_kind),
            Err("dev-only-reference-crate-in-non-dev-dependencies".to_owned())
        );

        let publish_null = r#"{
            "packages": [
                {"name": "munio-authz-ref", "publish": null, "dependencies": []}
            ]
        }"#;
        assert_eq!(
            validate_dev_only_reference_crates(publish_null),
            Err("dev-only-reference-crate-publishable".to_owned())
        );

        let publish_non_empty = r#"{
            "packages": [
                {"name": "munio-authz-ref", "publish": ["crates-io"], "dependencies": []}
            ]
        }"#;
        assert_eq!(
            validate_dev_only_reference_crates(publish_non_empty),
            Err("dev-only-reference-crate-publishable".to_owned())
        );

        for malformed in [
            "not-json",
            "[]",
            "{}",
            r#"{"packages": [1]}"#,
            r#"{"packages": [{}]}"#,
            r#"{"packages": [{"name": "a"}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [1]}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [{}]}]}"#,
        ] {
            assert_eq!(
                validate_dev_only_reference_crates(malformed),
                Err("invalid-cargo-metadata-json".to_owned())
            );
        }
    }

    #[test]
    fn dev_only_crate_features_are_confined_to_dev_dependencies() {
        let valid = r#"{
            "packages": [
                {
                    "name": "munio-custody",
                    "dependencies": [],
                    "features": {"default": [], "scrub-observer": []}
                },
                {
                    "name": "munio-secrets",
                    "dependencies": [
                        {"name": "munio-custody", "kind": null, "features": []},
                        {"name": "munio-custody", "kind": "dev", "features": ["scrub-observer"]}
                    ],
                    "features": {"default": ["std"], "std": []}
                }
            ]
        }"#;
        assert_eq!(validate_dev_only_crate_features(valid), Ok(()));

        let normal_dep = r#"{
            "packages": [
                {
                    "name": "munio-secrets",
                    "dependencies": [
                        {"name": "munio-custody", "kind": null, "features": ["scrub-observer"]}
                    ],
                    "features": {}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(normal_dep),
            Err("dev-only-feature-in-non-dev-dependencies".to_owned())
        );

        let build_dep = r#"{
            "packages": [
                {
                    "name": "munio-secrets",
                    "dependencies": [
                        {"name": "munio-custody", "kind": "build", "features": ["scrub-observer"]}
                    ],
                    "features": {}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(build_dep),
            Err("dev-only-feature-in-non-dev-dependencies".to_owned())
        );

        let forwarded_feature = r#"{
            "packages": [
                {
                    "name": "munio-secrets",
                    "dependencies": [
                        {"name": "munio-custody", "rename": "cust", "kind": null, "features": []}
                    ],
                    "features": {"obs": ["cust?/scrub-observer"]}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(forwarded_feature),
            Err("dev-only-feature-forwarded-in-manifest".to_owned())
        );

        let default_enabled = r#"{
            "packages": [
                {
                    "name": "munio-custody",
                    "dependencies": [],
                    "features": {"default": ["scrub-observer"], "scrub-observer": []}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(default_enabled),
            Err("dev-only-feature-enabled-by-crate-feature".to_owned())
        );

        let patch_valid_dev = r#"{
            "packages": [
                {
                    "name": "munio-patch",
                    "dependencies": [],
                    "features": {"default": [], "test-support": []}
                },
                {
                    "name": "munio-app",
                    "dependencies": [
                        {"name": "munio-patch", "kind": null, "features": []},
                        {"name": "munio-patch", "kind": "dev", "features": ["test-support"]}
                    ],
                    "features": {"default": []}
                }
            ]
        }"#;
        assert_eq!(validate_dev_only_crate_features(patch_valid_dev), Ok(()));

        let patch_normal_dep = r#"{
            "packages": [
                {
                    "name": "munio-app",
                    "dependencies": [
                        {"name": "munio-patch", "kind": null, "features": ["test-support"]}
                    ],
                    "features": {}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(patch_normal_dep),
            Err("dev-only-feature-in-non-dev-dependencies".to_owned())
        );

        let patch_forwarded = r#"{
            "packages": [
                {
                    "name": "munio-app",
                    "dependencies": [
                        {"name": "munio-patch", "rename": "patcher", "kind": null, "features": []}
                    ],
                    "features": {"in-mem": ["patcher/test-support"]}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(patch_forwarded),
            Err("dev-only-feature-forwarded-in-manifest".to_owned())
        );

        let patch_default_enabled = r#"{
            "packages": [
                {
                    "name": "munio-patch",
                    "dependencies": [],
                    "features": {"default": ["test-support"], "test-support": []}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(patch_default_enabled),
            Err("dev-only-feature-enabled-by-crate-feature".to_owned())
        );

        let anchor_valid_dev = r#"{
            "packages": [
                {
                    "name": "munio-trust-anchor",
                    "dependencies": [
                        {"name": "munio-trust-anchor", "kind": "dev", "features": ["test-support"]}
                    ],
                    "features": {"default": [], "test-support": []}
                },
                {
                    "name": "munio-approver-app",
                    "dependencies": [
                        {"name": "munio-trust-anchor", "kind": null, "features": []},
                        {"name": "munio-trust-anchor", "kind": "dev", "features": ["test-support"]}
                    ],
                    "features": {"default": []}
                }
            ]
        }"#;
        assert_eq!(validate_dev_only_crate_features(anchor_valid_dev), Ok(()));

        let anchor_normal_dep = r#"{
            "packages": [
                {
                    "name": "munio-approver-app",
                    "dependencies": [
                        {"name": "munio-trust-anchor", "kind": null, "features": ["test-support"]}
                    ],
                    "features": {}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(anchor_normal_dep),
            Err("dev-only-feature-in-non-dev-dependencies".to_owned())
        );

        let anchor_build_dep = r#"{
            "packages": [
                {
                    "name": "munio-approver-app",
                    "dependencies": [
                        {"name": "munio-trust-anchor", "kind": "build", "features": ["test-support"]}
                    ],
                    "features": {}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(anchor_build_dep),
            Err("dev-only-feature-in-non-dev-dependencies".to_owned())
        );

        let anchor_forwarded = r#"{
            "packages": [
                {
                    "name": "munio-approver-app",
                    "dependencies": [
                        {"name": "munio-trust-anchor", "rename": "anchor", "kind": null, "features": []}
                    ],
                    "features": {"custom": ["anchor?/test-support"]}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(anchor_forwarded),
            Err("dev-only-feature-forwarded-in-manifest".to_owned())
        );

        let anchor_default_enabled = r#"{
            "packages": [
                {
                    "name": "munio-trust-anchor",
                    "dependencies": [],
                    "features": {"default": ["test-support"], "test-support": []}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(anchor_default_enabled),
            Err("dev-only-feature-enabled-by-crate-feature".to_owned())
        );

        let anchor_alias_enabled = r#"{
            "packages": [
                {
                    "name": "munio-trust-anchor",
                    "dependencies": [],
                    "features": {"default": [], "extra": ["test-support"], "test-support": []}
                }
            ]
        }"#;
        assert_eq!(
            validate_dev_only_crate_features(anchor_alias_enabled),
            Err("dev-only-feature-enabled-by-crate-feature".to_owned())
        );

        for malformed in [
            "not-json",
            "[]",
            "{}",
            r#"{"packages": [1]}"#,
            r#"{"packages": [{}]}"#,
            r#"{"packages": [{"name": "a"}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [1]}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [{"name": "b", "features": [1]}]}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [{"name": "b", "rename": 1, "features": []}]}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [{"name": "b", "kind": "unknown", "features": []}]}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [{"name": "b", "kind": 42, "features": []}]}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [], "features": []}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [], "features": {"x": 1}}]}"#,
            r#"{"packages": [{"name": "a", "dependencies": [], "features": {"x": [1]}}]}"#,
        ] {
            assert_eq!(
                validate_dev_only_crate_features(malformed),
                Err("invalid-cargo-metadata-json".to_owned())
            );
        }
    }

    #[test]
    fn approver_boundary_enforces_direct_and_transitive_isolation() {
        let gates_allow = "[gates.approver_boundary]\nallowed_crates = [\"munio-approver-app\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n";
        let gates_trailing = "[gates.approver_boundary]\nallowed_crates = [\"munio-approver-app\",]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\",]\n";
        let gates_empty = "[gates.approver_boundary]\nallowed_crates = []\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n";

        let valid_graph = r#"{
            "packages": [
                {"id": "pkg-custody", "name": "munio-custody", "dependencies": []},
                {"id": "pkg-verify", "name": "munio-approver-verify", "dependencies": [
                    {"name": "munio-helper", "kind": null}
                ]},
                {"id": "pkg-approver", "name": "munio-approver", "dependencies": [
                    {"name": "munio-approver-verify", "kind": null},
                    {"name": "munio-custody", "kind": null}
                ]},
                {"id": "pkg-approve", "name": "munio-approver-app", "dependencies": [
                    {"name": "munio-approver", "kind": null}
                ]},
                {"id": "pkg-helper", "name": "munio-helper", "dependencies": []},
                {"id": "pkg-cli", "name": "munio-cli", "dependencies": [
                    {"name": "munio-approver-verify", "kind": null},
                    {"name": "munio-helper", "kind": null}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-custody", "dependencies": []},
                    {"id": "pkg-verify", "dependencies": ["pkg-helper"]},
                    {"id": "pkg-approver", "dependencies": ["pkg-verify", "pkg-custody"]},
                    {"id": "pkg-approve", "dependencies": ["pkg-approver"]},
                    {"id": "pkg-helper", "dependencies": []},
                    {"id": "pkg-cli", "dependencies": ["pkg-verify", "pkg-helper"]}
                ]
            }
        }"#;
        assert_eq!(validate_approver_boundary(gates_allow, valid_graph), Ok(()));
        assert_eq!(
            validate_approver_boundary(gates_trailing, valid_graph),
            Ok(())
        );
        assert_eq!(
            validate_approver_boundary(gates_empty, valid_graph),
            Err("approver-boundary-violation".to_owned())
        );

        let no_approver_graph = r#"{
            "packages": [
                {"id": "pkg-cli", "name": "munio-cli", "dependencies": []}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-cli", "dependencies": []}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, no_approver_graph),
            Ok(())
        );

        // Direct normal, dev, and build dependencies by non-allowlisted crates fail closed.
        for kind in ["null", "\"dev\"", "\"build\""] {
            let direct_bad = format!(
                r#"{{
                    "packages": [
                        {{"id": "pkg-approver", "name": "munio-approver", "dependencies": []}},
                        {{"id": "pkg-server", "name": "munio-server", "dependencies": [
                            {{"name": "munio-approver", "kind": {kind}}}
                        ]}}
                    ],
                    "resolve": {{
                        "nodes": [
                            {{"id": "pkg-approver", "dependencies": []}},
                            {{"id": "pkg-server", "dependencies": ["pkg-approver"]}}
                        ]
                    }}
                }}"#
            );
            assert_eq!(
                validate_approver_boundary(gates_allow, &direct_bad),
                Err("approver-boundary-violation".to_owned())
            );
        }

        // Unresolved manifest-only dependency (e.g. inactive optional/dev edge absent from
        // `resolve.nodes`) still fails closed for disallowed crates, while `munio-approver` itself
        // may declare a self dev-dependency without tripping the boundary.
        let manifest_only_bad = r#"{
            "packages": [
                {"id": "pkg-approver", "name": "munio-approver", "dependencies": []},
                {"id": "pkg-server", "name": "munio-server", "dependencies": [
                    {"name": "munio-approver", "kind": "dev"}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-approver", "dependencies": []},
                    {"id": "pkg-server", "dependencies": []}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, manifest_only_bad),
            Err("approver-boundary-violation".to_owned())
        );

        let approver_self_dev_ok = r#"{
            "packages": [
                {"id": "pkg-approver", "name": "munio-approver", "dependencies": [
                    {"name": "munio-approver", "kind": "dev"}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-approver", "dependencies": []}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, approver_self_dev_ok),
            Ok(())
        );

        // Transitive reachability through an allowlisted crate still fails closed for callers.
        let transitive_bad = r#"{
            "packages": [
                {"id": "pkg-approver", "name": "munio-approver", "dependencies": []},
                {"id": "pkg-approve", "name": "munio-approver-app", "dependencies": [
                    {"name": "munio-approver", "kind": null}
                ]},
                {"id": "pkg-helper", "name": "munio-helper", "dependencies": []},
                {"id": "pkg-server", "name": "munio-server", "dependencies": [
                    {"name": "munio-helper", "kind": null}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-approver", "dependencies": []},
                    {"id": "pkg-approve", "dependencies": ["pkg-approver"]},
                    {"id": "pkg-helper", "dependencies": ["pkg-approve", "pkg-helper"]},
                    {"id": "pkg-server", "dependencies": ["pkg-helper"]}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, transitive_bad),
            Err("approver-boundary-violation".to_owned())
        );

        // Verifier custody-free closure: direct (normal, dev, build, manifest-only) and transitive
        // edges from `munio-approver-verify` to `munio-custody` (or `munio-approver`) fail closed.
        for kind in ["null", "\"dev\"", "\"build\""] {
            let direct_custody_bad = format!(
                r#"{{
                    "packages": [
                        {{"id": "pkg-custody", "name": "munio-custody", "dependencies": []}},
                        {{"id": "pkg-verify", "name": "munio-approver-verify", "dependencies": [
                            {{"name": "munio-custody", "kind": {kind}}}
                        ]}}
                    ],
                    "resolve": {{
                        "nodes": [
                            {{"id": "pkg-custody", "dependencies": []}},
                            {{"id": "pkg-verify", "dependencies": ["pkg-custody"]}}
                        ]
                    }}
                }}"#
            );
            assert_eq!(
                validate_approver_boundary(gates_allow, &direct_custody_bad),
                Err("approver-verifier-custody-boundary-violation".to_owned())
            );
        }

        let manifest_only_custody_bad = r#"{
            "packages": [
                {"id": "pkg-custody", "name": "munio-custody", "dependencies": []},
                {"id": "pkg-verify", "name": "munio-approver-verify", "dependencies": [
                    {"name": "munio-custody", "kind": "dev"}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-custody", "dependencies": []},
                    {"id": "pkg-verify", "dependencies": []}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, manifest_only_custody_bad),
            Err("approver-verifier-custody-boundary-violation".to_owned())
        );

        let transitive_custody_bad = r#"{
            "packages": [
                {"id": "pkg-custody", "name": "munio-custody", "dependencies": []},
                {"id": "pkg-helper", "name": "munio-helper", "dependencies": [
                    {"name": "munio-custody", "kind": null}
                ]},
                {"id": "pkg-verify", "name": "munio-approver-verify", "dependencies": [
                    {"name": "munio-helper", "kind": null}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-custody", "dependencies": []},
                    {"id": "pkg-helper", "dependencies": ["pkg-custody", "pkg-helper"]},
                    {"id": "pkg-verify", "dependencies": ["pkg-helper"]}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, transitive_custody_bad),
            Err("approver-verifier-custody-boundary-violation".to_owned())
        );

        // Transitive verifier -> munio-approver edge also fails closed even without a direct edge.
        let transitive_verifier_approver_bad = r#"{
            "packages": [
                {"id": "pkg-approver", "name": "munio-approver", "dependencies": []},
                {"id": "pkg-approve", "name": "munio-approver-app", "dependencies": [
                    {"name": "munio-approver", "kind": null}
                ]},
                {"id": "pkg-verify", "name": "munio-approver-verify", "dependencies": [
                    {"name": "munio-approver-app", "kind": null}
                ]}
            ],
            "resolve": {
                "nodes": [
                    {"id": "pkg-approver", "dependencies": []},
                    {"id": "pkg-approve", "dependencies": ["pkg-approver"]},
                    {"id": "pkg-verify", "dependencies": ["pkg-approve"]}
                ]
            }
        }"#;
        assert_eq!(
            validate_approver_boundary(gates_allow, transitive_verifier_approver_bad),
            Err("approver-boundary-violation".to_owned())
        );

        // Policy config validation failures.
        assert_eq!(
            validate_approver_boundary("[gates.other]\nallowed_crates = []\n", valid_graph),
            Err("missing-approver-boundary-policy".to_owned())
        );
        assert_eq!(
            validate_approver_boundary(
                "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\n",
                valid_graph
            ),
            Err("missing-approver-verifier-forbidden-policy".to_owned())
        );
        for bad_policy in [
            "[gates.approver_boundary]\nallowed_crates = [\"\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"bad crate\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approver\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approver-verify\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\", \"munio-approve\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [unquoted]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\"]\n",
        ] {
            assert_eq!(
                validate_approver_boundary(bad_policy, valid_graph),
                Err("invalid-approver-boundary-allowlist".to_owned())
            );
        }
        for bad_forbidden in [
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\nverifier_forbidden_crates = []\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\nverifier_forbidden_crates = [\"munio-approver\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\nverifier_forbidden_crates = [\"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\", \"munio-approver-verify\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\nverifier_forbidden_crates = [\"munio-approver\", \"munio-custody\", \"munio-custody\"]\n",
            "[gates.approver_boundary]\nallowed_crates = [\"munio-approve\"]\nverifier_forbidden_crates = [unquoted]\n",
        ] {
            assert_eq!(
                validate_approver_boundary(bad_forbidden, valid_graph),
                Err("invalid-approver-verifier-forbidden-list".to_owned())
            );
        }

        // Malformed metadata fails closed.
        for malformed in [
            "not-json",
            "[]",
            "{}",
            r#"{"packages": [1], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a"}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "", "name": "a", "dependencies": []}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "", "dependencies": []}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": []}, {"id": "a", "name": "y", "dependencies": []}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "x"}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": [1]}], "resolve": {"nodes": []}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": [{}]}], "resolve": {"nodes": []}}"#,
            r#"{"packages": []}"#,
            r#"{"packages": [], "resolve": {}}"#,
            r#"{"packages": [], "resolve": {"nodes": [1]}}"#,
            r#"{"packages": [], "resolve": {"nodes": [{}]}}"#,
            r#"{"packages": [], "resolve": {"nodes": [{"id": "missing", "dependencies": []}]}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": []}], "resolve": {"nodes": [{"id": "a"}]}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": []}], "resolve": {"nodes": [{"id": "a", "dependencies": [1]}]}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": []}], "resolve": {"nodes": [{"id": "a", "dependencies": ["missing"]}]}}"#,
            r#"{"packages": [{"id": "a", "name": "x", "dependencies": []}], "resolve": {"nodes": [{"id": "a", "dependencies": []}, {"id": "a", "dependencies": []}]}}"#,
        ] {
            assert_eq!(
                validate_approver_boundary(gates_allow, malformed),
                Err("invalid-cargo-metadata-json".to_owned())
            );
        }
    }

    #[test]
    fn parse_supply_chain_vet_exemptions_rejects_smuggled_toml_forms() {
        let valid = r#"
[cargo-vet]
version = "0.10"

[[exemptions.rustix]]
version = "1.1.6"
criteria = "safe-to-deploy"
notes = "audited"
"#;
        let parsed = parse_supply_chain_vet_exemptions(valid);
        assert_eq!(
            parsed,
            Ok(BTreeSet::from([("rustix".to_owned(), "1.1.6".to_owned())]))
        );

        let cargo_vet_formatted = r#"
# cargo-vet config file

[cargo-vet]
version = "0.10"

[[exemptions.libc]]
version = "0.2.191"
criteria = "safe-to-deploy"
suggest = false
notes = "tracked exception"

[[exemptions.rustix]]
version = "1.1.6"
criteria = "safe-to-deploy"
notes = "tracked exception"
"#;
        assert_eq!(
            parse_supply_chain_vet_exemptions(cargo_vet_formatted),
            Ok(BTreeSet::from([
                ("libc".to_owned(), "0.2.191".to_owned()),
                ("rustix".to_owned(), "1.1.6".to_owned()),
            ]))
        );

        for smuggled in [
            "[exemptions]\nrustix = [{ version = \"1.1.6\" }]\n",
            "[exemptions.rustix]\nversion = \"1.1.6\"\n",
            "[\"exemptions\"]\nrustix = [{ version = \"1.1.6\" }]\n",
            "['exemptions'.rustix]\nversion = \"1.1.6\"\n",
            "[[\"exemptions\".rustix]]\nversion = \"1.1.6\"\n",
            "[['exemptions'.rustix]]\nversion = \"1.1.6\"\n",
            "[[exemptions]]\nversion = \"1.1.6\"\n",
            "[[exemptions.rustix.extra]]\nversion = \"1.1.6\"\n",
            "exemptions.rustix = [{ version = \"1.1.6\" }]\n",
            "\"exemptions\".rustix = [{ version = \"1.1.6\" }]\n",
            "exemptions = { rustix = [{ version = \"1.1.6\" }] }\n",
            "[[exemptions.rustix]]\nversion = '1.1.6'\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\n\"version\" = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\nnotes.extra = \"x\"\n",
            "[[exemptions.rustix]]\nversion = \"\"\"1.1.6\"\"\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\nunknown_key = \"x\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = [\n\"safe-to-deploy\"\n]\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\" \"extra\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nnotes = \"missing version\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.\"\"]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.\"bad/crate\"]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.bad/crate]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1 6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1\\\\6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1\"6\"\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = '''1.1.6'''\ncriteria = \"safe-to-deploy\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\nnotes = \"\"\"multiline\"\"\"\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\nnotes = '''multiline'''\n",
            "[[exemptions.rustix]]\nversion = \"1.1.6\"\ncriteria = \"safe-to-deploy\"\n\"\"\"multiline\"\"\"\n",
            "other_key = \"\"\"multiline\"\"\"\n",
            "other_key = '''multiline'''\n",
            "bare_line_without_equals\n",
            "[unclosed\n",
        ] {
            let res = parse_supply_chain_vet_exemptions(smuggled);
            assert!(
                res.is_err(),
                "expected fail-closed error for smuggled vet config: {smuggled:?}, got {res:?}"
            );
        }

        // Direct boundary checks on exact version and delta token parsers so every disallowed
        // character branch is exercised in isolation.
        assert_eq!(
            parse_supply_chain_exact_version_token(" \"1.1.6\" "),
            Some("1.1.6")
        );
        for bad_ver in [
            "\"\"",
            "\"1.1 6\"",
            "\"1.1\"6\"",
            "\"1.1\\6\"",
            "\"1.1*6\"",
            "1.1.6",
            "'1.1.6'",
        ] {
            assert_eq!(
                parse_supply_chain_exact_version_token(bad_ver),
                None,
                "expected None for bad version token {bad_ver:?}"
            );
        }
        assert_eq!(
            parse_supply_chain_exact_delta(" \"0.4.3 -> 0.4.4\" "),
            Some(("0.4.3", "0.4.4"))
        );
        for bad_delta in [
            "\"0.4.3\"",
            "\" -> 0.4.4\"",
            "\"0.4.3 -> \"",
            "\"0.4 3 -> 0.4.4\"",
            "\"0.4.3 -> 0.4 4\"",
            "\"0.4.3 -> 0.4.4 -> 0.4.5\"",
            "\"0.4\"3 -> 0.4.4\"",
            "\"0.4\\3 -> 0.4.4\"",
            "\"0.4.* -> 0.4.4\"",
        ] {
            assert_eq!(
                parse_supply_chain_exact_delta(bad_delta),
                None,
                "expected None for bad delta token {bad_delta:?}"
            );
        }

        // Any ungoverned top-level table, array-of-tables, or bare key in supply-chain/config.toml
        // (such as imports, policy overrides, publisher trust, or wildcard audits) fails closed.
        for (unsupported, expected_err) in [
            (
                "[[policy.other]]\naudit-as-crates-io = true\n",
                "unsupported-supply-chain-vet-config: policy",
            ),
            (
                "[policy.rustix]\naudit-as-crates-io = false\n",
                "unsupported-supply-chain-vet-config: policy",
            ),
            (
                "[imports]\nfoo = \"bar\"\n",
                "unsupported-supply-chain-vet-config: imports",
            ),
            (
                "[cargo-vet.extra]\nversion = \"0.10\"\n",
                "unsupported-supply-chain-vet-config: cargo-vet",
            ),
            (
                "[imports.google]\nurl = \"https://example.invalid/audits.toml\"\n",
                "unsupported-supply-chain-vet-config: imports",
            ),
            (
                "[[trusted.rustix]]\ncriteria = \"safe-to-deploy\"\nuser-id = 1\n",
                "unsupported-supply-chain-vet-config: trusted",
            ),
            (
                "[trusted.rustix]\ncriteria = \"safe-to-deploy\"\n",
                "unsupported-supply-chain-vet-config: trusted",
            ),
            (
                "[[wildcard-audits.rustix]]\ncriteria = \"safe-to-deploy\"\n",
                "unsupported-supply-chain-vet-config: wildcard-audits",
            ),
            (
                "default-criteria = \"safe-to-deploy\"\n",
                "unsupported-supply-chain-vet-config: default-criteria",
            ),
            (
                "[cargo-vet]\nversion = \"0.10\"\ndefault-criteria = \"safe-to-deploy\"\n",
                "unsupported-supply-chain-vet-config: cargo-vet.default-criteria",
            ),
            (
                "[cargo-vet]\nversion = \"0.10\"\n[cargo-vet]\nversion = \"0.10\"\n",
                "malformed-supply-chain-vet-exemption",
            ),
            (
                "[cargo-vet]\nversion = \"0.10\"\nversion = \"0.10\"\n",
                "malformed-supply-chain-vet-exemption",
            ),
            (
                "[cargo-vet]\n\"version\" = \"0.10\"\n",
                "malformed-supply-chain-vet-exemption",
            ),
            (
                "[cargo-vet]\nversion = \"*\"\n",
                "malformed-supply-chain-vet-exemption",
            ),
            (
                "[[exemptions.rustix]]\nversion = \"1.*\"\n",
                "malformed-supply-chain-vet-exemption",
            ),
        ] {
            assert_eq!(
                parse_supply_chain_vet_exemptions(unsupported),
                Err(expected_err.to_owned()),
                "expected {expected_err} for {unsupported:?}"
            );
        }
    }

    #[test]
    fn supply_chain_vet_audits_and_imports_lock_reject_ungoverned_trust_config() {
        // Allowed exact-audit forms in supply-chain/audits.toml.
        assert_eq!(
            validate_supply_chain_vet_audits("# comment\n[audits]\n"),
            Ok(())
        );
        let valid_audits = r#"
[audits]

[[audits.rustix]]
who = "Lead Maintainer <lead@example.com>"
criteria = "safe-to-deploy"
version = "1.1.6"
notes = "Line-by-line review completed."

[[audits.getrandom]]
who = "Lead Maintainer <lead@example.com>"
criteria = "safe-to-deploy"
delta = "0.4.3 -> 0.4.4"
notes = "Delta review completed."
"#;
        assert_eq!(validate_supply_chain_vet_audits(valid_audits), Ok(()));

        // Wildcard audits, publisher trust, custom criteria, inline tables, or malformed targets
        // fail closed.
        for (bad_audits, expected_err) in [
            (
                "[[wildcard-audits.rustix]]\ncriteria = \"safe-to-deploy\"\nuser-id = 1\n",
                "unsupported-supply-chain-vet-audits: wildcard-audits",
            ),
            (
                "[wildcard-audits.rustix]\ncriteria = \"safe-to-deploy\"\n",
                "unsupported-supply-chain-vet-audits: wildcard-audits",
            ),
            (
                "[[trusted.rustix]]\ncriteria = \"safe-to-deploy\"\nuser-id = 1\n",
                "unsupported-supply-chain-vet-audits: trusted",
            ),
            (
                "[trusted.rustix]\ncriteria = \"safe-to-deploy\"\n",
                "unsupported-supply-chain-vet-audits: trusted",
            ),
            (
                "[criteria.custom]\ndescription = \"custom\"\n",
                "unsupported-supply-chain-vet-audits: criteria",
            ),
            (
                "[audits.rustix]\nversion = \"1.1.6\"\n",
                "unsupported-supply-chain-vet-audits: audits",
            ),
            (
                "[audits]\nrustix = [{ version = \"1.1.6\" }]\n",
                "unsupported-supply-chain-vet-audits: rustix",
            ),
            (
                "trusted = { rustix = [] }\n",
                "unsupported-supply-chain-vet-audits: trusted",
            ),
            (
                "[[audits.rustix]]\ncriteria = \"safe-to-deploy\"\n",
                "malformed-supply-chain-vet-audit: rustix",
            ),
            (
                "[[audits.rustix]]\nversion = \"1.1.6\"\ndelta = \"1.1.5 -> 1.1.6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nversion = \"1.*\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \"1.1.5 -> *\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \"1.1.5\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \" -> 1.1.6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \"1.1.5 -> 1.1.6 -> 1.1.7\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \"1.1 5 -> 1.1.6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \"1.1.5 -> 1.1 6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ndelta = \"1.1.5 -> 1.1\\\\6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nversion = \"1.1.6\"\nunknown_field = \"x\"\n",
                "unsupported-supply-chain-vet-audits: audits.unknown_field",
            ),
            (
                "[[audits.rustix]]\n\"version\" = \"1.1.6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.\"bad/crate\"]]\nversion = \"1.1.6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits]]\nversion = \"1.1.6\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nversion = \"1.1.6\"\nnotes = \"\"\"multiline\"\"\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nversion = \"1.1.6\"\nnotes = '''multiline'''\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nversion = \"\"\"1.1.6\"\"\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nversion = '''1.1.6'''\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ncriteria = [\n\"safe-to-deploy\"\n]\n",
                "malformed-supply-chain-vet-audits",
            ),
            ("[unclosed\n", "malformed-supply-chain-vet-audits"),
            (
                "bare_line_without_equals\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "missing-supply-chain-vet-audit-criteria: rustix",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-run\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "unsupported-supply-chain-vet-audit-criteria: rustix safe-to-run",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = [\"safe-to-deploy\"]\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "malformed-supply-chain-vet-audit: rustix",
            ),
            (
                "[[audits.rustix]]\nwho = \"   \"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\nwho = \"Other <o@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\n",
                "malformed-supply-chain-vet-audit: rustix",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\nnotes = \"Again.\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"bad\" \"extra\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"trailing\\\\\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"\"\"multiline\"\"\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"\"\"\nmultiline\n\"\"\"\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = '''multiline'''\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = '''\nmultiline\n'''\n",
                "malformed-supply-chain-vet-audits",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\ndependency-criteria = { linux-raw-sys = [] }\n",
                "unsupported-supply-chain-vet-audits: audits.dependency-criteria",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\naggregated-from = \"https://example.com/audits.toml\"\n",
                "unsupported-supply-chain-vet-audits: audits.aggregated-from",
            ),
            (
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Reviewed.\"\nviolation = \"^1.0\"\n",
                "unsupported-supply-chain-vet-audits: audits.violation",
            ),
        ] {
            assert_eq!(
                validate_supply_chain_vet_audits(bad_audits),
                Err(expected_err.to_owned()),
                "expected {expected_err} for {bad_audits:?}"
            );
        }
        // Escaped quotes inside notes remain valid.
        assert_eq!(
            validate_supply_chain_vet_audits(
                "[[audits.rustix]]\nwho = \"Lead Maintainer <lead@example.com>\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.1.6\"\nnotes = \"Checked \\\"safe\\\" path and \\\\ escape.\"\n"
            ),
            Ok(())
        );
        // Trailing unescaped backslash inside string is rejected directly by helper.
        assert_eq!(parse_supply_chain_non_empty_toml_string("\"abc\\\""), None);
        assert_eq!(
            parse_supply_chain_non_empty_toml_string("\"abc\\\\\""),
            Some("abc\\\\")
        );

        // supply-chain/imports.lock must remain empty while imports are disallowed.
        assert_eq!(
            validate_supply_chain_vet_imports_lock("\n# cargo-vet imports lock\n   \n"),
            Ok(())
        );
        for non_empty in [
            "[[trusted.rustix]]\ncriteria = \"safe-to-deploy\"\n",
            "[[wildcard-audits.rustix]]\ncriteria = \"safe-to-deploy\"\n",
            "[audits.rustix]\n",
            "foo = \"bar\"\n",
        ] {
            assert_eq!(
                validate_supply_chain_vet_imports_lock(non_empty),
                Err("unsupported-supply-chain-vet-imports-lock".to_owned()),
                "expected unsupported-supply-chain-vet-imports-lock for {non_empty:?}"
            );
        }
    }

    #[test]
    fn toml_parser_helpers_cover_quotes_delimiters_and_edge_cases() {
        assert_eq!(
            split_toml_key_segments(" \texemptions . \"foo-bar\" . 'baz_1' \t"),
            Ok(vec![
                ("exemptions".to_owned(), false),
                ("foo-bar".to_owned(), true),
                ("baz_1".to_owned(), true),
            ])
        );
        for bad_key in [
            "",
            "   \t ",
            "\"a\\\\b\"",
            "\"unterminated",
            "'unterminated",
            "a.",
            "a . ",
            ".a",
            "a b",
            "\"a\" b",
            "bad/char",
        ] {
            assert!(
                split_toml_key_segments(bad_key).is_err(),
                "expected error for malformed TOML key {bad_key:?}"
            );
        }

        assert!(has_balanced_toml_delimiters_outside_quotes(
            r#"a = ["[not-nested", "esc\"[quote", '{also-quoted}'] # ok"#
        ));
        assert!(has_balanced_toml_delimiters_outside_quotes(
            r#"a = { k = [1, 2], s = ']' }"#
        ));
        assert!(has_balanced_toml_delimiters_outside_quotes(
            r#"a = { inner = { x = [[1, 2]] } }"#
        ));
        for unbalanced in [
            r#"a = ["unclosed"#,
            r#"a = 'unclosed"#,
            r#"a = [1, 2"#,
            r#"a = 1, 2]"#,
            r#"a = { k = 1"#,
            r#"a = k = 1}"#,
            r#"a = "esc\""#,
        ] {
            assert!(
                !has_balanced_toml_delimiters_outside_quotes(unbalanced),
                "expected unbalanced delimiters for {unbalanced:?}"
            );
        }

        assert_eq!(
            split_toml_key_value(r#""k=1" = "v=2""#),
            Some((r#""k=1" "#, r#" "v=2""#))
        );
        assert_eq!(
            split_toml_key_value(r#""k\"=1" = 'a=b'"#),
            Some((r#""k\"=1" "#, r#" 'a=b'"#))
        );
        assert_eq!(
            split_toml_key_value(r#"'k=1' = 42"#),
            Some((r#"'k=1' "#, " 42"))
        );
        assert_eq!(split_toml_key_value("no_equals_here"), None);
    }

    #[test]
    fn ruleset_invariants_accept_linear_history_reject_merge_queue_and_validate_tag_ruleset() {
        let branch_with_linear_history = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_linear_history"},{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"require_last_push_approval":false,"required_approving_review_count":0,"required_review_thread_resolution":true}},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"munio/gatekeeper","integration_id":5978459}]}}]}"#;
        assert_eq!(
            compare_ruleset_snapshot(branch_with_linear_history, branch_with_linear_history),
            Ok(())
        );
        let duplicate_linear = branch_with_linear_history.replace(
            r#"{"type":"required_linear_history"}"#,
            r#"{"type":"required_linear_history"},{"type":"required_linear_history"}"#,
        );
        assert_eq!(
            compare_ruleset_snapshot(&duplicate_linear, &duplicate_linear),
            Err("duplicate-ruleset-rule-type".to_owned())
        );
        let with_merge_queue = branch_with_linear_history.replace(
            r#"{"type":"required_linear_history"}"#,
            r#"{"type":"merge_queue"}"#,
        );
        assert_eq!(
            compare_ruleset_snapshot(&with_merge_queue, &with_merge_queue),
            Err("unsupported-ruleset-rule-type".to_owned())
        );

        let valid_tags = r#"{
  "name": "munio-release-tag-protection",
  "target": "tag",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/v*", "refs/tags/sdk-*"],
      "exclude": []
    }
  },
  "bypass_actors": [],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "update" },
    { "type": "required_signatures" }
  ]
}"#;
        assert_eq!(
            validate_tag_protection_ruleset(valid_tags, "Repository"),
            Ok(())
        );
        assert_eq!(
            validate_tag_protection_ruleset("not-json", "Repository"),
            Err("invalid-ruleset-json".to_owned())
        );
        assert_eq!(
            validate_tag_protection_ruleset("[]", "Repository"),
            Err("invalid-ruleset-json".to_owned())
        );
        for drifted in [
            valid_tags.replace("munio-release-tag-protection", "   "),
            valid_tags.replace(r#""target": "tag""#, r#""target": "branch""#),
            valid_tags.replace(
                r#""source_type": "Repository""#,
                r#""source_type": "Organization""#,
            ),
            valid_tags.replace(r#""enforcement": "active""#, r#""enforcement": "evaluate""#),
            valid_tags.replace(
                r#""bypass_actors": []"#,
                r#""bypass_actors": [{"actor_id": 1}]"#,
            ),
            valid_tags.replace(r#""conditions": {"#, r#""conditions_x": {"#),
            valid_tags.replace(r#""ref_name": {"#, r#""ref_name_x": {"#),
            valid_tags.replace(
                r#"["refs/tags/v*", "refs/tags/sdk-*"]"#,
                r#"["refs/tags/v*", "refs/tags/v*"]"#,
            ),
            valid_tags.replace(
                r#"["refs/tags/v*", "refs/tags/sdk-*"]"#,
                r#"["refs/tags/v*"]"#,
            ),
            valid_tags.replace(
                r#"["refs/tags/v*", "refs/tags/sdk-*"]"#,
                r#"[123, "refs/tags/sdk-*"]"#,
            ),
            valid_tags.replace(
                r#""include": ["refs/tags/v*", "refs/tags/sdk-*"]"#,
                r#""include": "refs/tags/v*""#,
            ),
            valid_tags.replace(r#""exclude": []"#, r#""exclude": ["refs/tags/v0"]"#),
            valid_tags.replace(r#""rules": ["#, r#""rules_x": ["#),
            valid_tags.replace(r#"{ "type": "update" },"#, r#"{ "type": "deletion" },"#),
            valid_tags.replace(r#"{ "type": "update" },"#, r#"{ "type": "creation" },"#),
            valid_tags.replace(r#"{ "type": "update" },"#, r#""update","#),
            valid_tags.replace(r#"{ "type": "update" },"#, r#"{ "kind": "update" },"#),
            valid_tags.replacen("{", r#"{ "extra_root": true,"#, 1),
            valid_tags.replace(r#""conditions": {"#, r#""conditions": { "extra_cond": {},"#),
            valid_tags.replace(r#""ref_name": {"#, r#""ref_name": { "extra_ref": [],"#),
            valid_tags.replace(
                r#"{ "type": "update" },"#,
                r#"{ "type": "update", "parameters": {} },"#,
            ),
        ] {
            assert_eq!(
                validate_tag_protection_ruleset(&drifted, "Repository"),
                Err("tag-ruleset-drift".to_owned()),
                "expected tag-ruleset-drift for:\n{drifted}"
            );
        }

        // `validate_all_workflow_hygiene` fails closed directly on missing/empty/non-literal
        // `[ci_admission].required_contexts` without relying on downstream call order.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap_or_else(|| Path::new("."));
        assert_eq!(
            validate_all_workflow_hygiene(repo_root, ""),
            Err("missing-gatekeeper-ci-admission-contexts".to_owned())
        );
        assert_eq!(
            validate_all_workflow_hygiene(repo_root, "[ci_admission]\nrequired_contexts = []\n"),
            Err("missing-gatekeeper-ci-admission-contexts".to_owned())
        );
        assert_eq!(
            validate_all_workflow_hygiene(
                repo_root,
                "[ci_admission]\nrequired_contexts = [\"${{ matrix.os }}\"]\n"
            ),
            Err("invalid-gatekeeper-ci-admission-context".to_owned())
        );
    }

    #[test]
    fn identity_separation_enforces_distinct_metadata_publisher_contract() {
        use crate::evidence::{DeclaredAppIdentity, IdentityRegistry, MetadataPublisherIdentity};

        let valid_publisher = || MetadataPublisherIdentity {
            slug: Some("anattix-munio-metadata-publisher".to_owned()),
            provisioned: Some(false),
            app_id: None,
            has_required_check_context: false,
            permissions: Some(vec![
                "metadata:read".to_owned(),
                "issues:write".to_owned(),
                "pull_requests:read".to_owned(),
                "contents:read".to_owned(),
            ]),
        };
        let valid_registry = || {
            let mut other_apps = BTreeMap::new();
            other_apps.insert(
                "observer".to_owned(),
                DeclaredAppIdentity {
                    slug: Some("Anattix-Munio-Observer".to_owned()),
                    app_id: Some(8_111_222),
                },
            );
            IdentityRegistry {
                gatekeeper_slug: Some("Anattix-Munio-Gatekeeper".to_owned()),
                gatekeeper_app_id: Some(5_978_459),
                gatekeeper_check_context: Some("munio/gatekeeper".to_owned()),
                metadata_publisher: Some(valid_publisher()),
                other_apps,
                ..IdentityRegistry::default()
            }
        };

        assert_eq!(validate_identity_separation(&valid_registry()), Ok(()));

        // Provisioned publisher with distinct app_id and permission subset is valid.
        let mut provisioned = valid_registry();
        if let Some(p) = provisioned.metadata_publisher.as_mut() {
            p.provisioned = Some(true);
            p.app_id = Some(9_123_456);
            p.permissions = Some(vec!["metadata:read".to_owned(), "issues:write".to_owned()]);
            p.slug = Some("a1-".repeat(21) + "z"); // exact 64 chars with digits and hyphens
        }
        assert_eq!(validate_identity_separation(&provisioned), Ok(()));

        // Missing section fails closed.
        let mut missing = valid_registry();
        missing.metadata_publisher = None;
        assert_eq!(
            validate_identity_separation(&missing),
            Err("missing-metadata-publisher-identity".to_owned())
        );

        // Required check context on publisher is forbidden.
        let mut with_ctx = valid_registry();
        if let Some(p) = with_ctx.metadata_publisher.as_mut() {
            p.has_required_check_context = true;
        }
        assert_eq!(
            validate_identity_separation(&with_ctx),
            Err("publisher-required-context".to_owned())
        );

        // Missing or malformed slugs fail closed.
        let mut no_slug = valid_registry();
        if let Some(p) = no_slug.metadata_publisher.as_mut() {
            p.slug = None;
        }
        assert_eq!(
            validate_identity_separation(&no_slug),
            Err("missing-metadata-publisher-slug".to_owned())
        );
        for bad_slug in [
            "".to_owned(),
            "-leading".to_owned(),
            "trailing-".to_owned(),
            "double--hyphen".to_owned(),
            "UpperCase".to_owned(),
            "under_score".to_owned(),
            "a".repeat(65),
        ] {
            let mut reg = valid_registry();
            if let Some(p) = reg.metadata_publisher.as_mut() {
                p.slug = Some(bad_slug.clone());
            }
            assert_eq!(
                validate_identity_separation(&reg),
                Err("invalid-metadata-publisher-slug".to_owned()),
                "expected invalid slug for {bad_slug:?}"
            );
        }

        // Missing gatekeeper slug and shared App slug collisions fail closed in both
        // provisioning states (case-insensitively).
        let mut no_gk_slug = valid_registry();
        no_gk_slug.gatekeeper_slug = None;
        assert_eq!(
            validate_identity_separation(&no_gk_slug),
            Err("missing-gatekeeper-slug".to_owned())
        );

        let mut shared_gk_slug_unprov = valid_registry();
        if let Some(p) = shared_gk_slug_unprov.metadata_publisher.as_mut() {
            p.slug = Some("anattix-munio-gatekeeper".to_owned());
            p.provisioned = Some(false);
            p.app_id = None;
        }
        assert_eq!(
            validate_identity_separation(&shared_gk_slug_unprov),
            Err("publisher-shares-gatekeeper-slug".to_owned())
        );

        let mut shared_gk_slug_prov = valid_registry();
        if let Some(p) = shared_gk_slug_prov.metadata_publisher.as_mut() {
            p.slug = Some("anattix-munio-gatekeeper".to_owned());
            p.provisioned = Some(true);
            p.app_id = Some(9_123_456);
        }
        assert_eq!(
            validate_identity_separation(&shared_gk_slug_prov),
            Err("publisher-shares-gatekeeper-slug".to_owned())
        );

        let mut shared_other_slug = valid_registry();
        if let Some(p) = shared_other_slug.metadata_publisher.as_mut() {
            p.slug = Some("anattix-munio-observer".to_owned());
        }
        assert_eq!(
            validate_identity_separation(&shared_other_slug),
            Err("publisher-shares-app-slug".to_owned())
        );

        // Provisioned flag and app_id separation checks.
        let mut no_prov = valid_registry();
        if let Some(p) = no_prov.metadata_publisher.as_mut() {
            p.provisioned = None;
        }
        assert_eq!(
            validate_identity_separation(&no_prov),
            Err("missing-metadata-publisher-provisioned".to_owned())
        );

        let mut prov_no_id = valid_registry();
        if let Some(p) = prov_no_id.metadata_publisher.as_mut() {
            p.provisioned = Some(true);
            p.app_id = None;
        }
        assert_eq!(
            validate_identity_separation(&prov_no_id),
            Err("missing-metadata-publisher-app-id".to_owned())
        );

        let mut unprov_with_id = valid_registry();
        if let Some(p) = unprov_with_id.metadata_publisher.as_mut() {
            p.provisioned = Some(false);
            p.app_id = Some(9_123_456);
        }
        assert_eq!(
            validate_identity_separation(&unprov_with_id),
            Err("unprovisioned-metadata-publisher-app-id".to_owned())
        );

        let mut no_gk_id = valid_registry();
        no_gk_id.gatekeeper_app_id = None;
        if let Some(p) = no_gk_id.metadata_publisher.as_mut() {
            p.provisioned = Some(true);
            p.app_id = Some(9_123_456);
        }
        assert_eq!(
            validate_identity_separation(&no_gk_id),
            Err("missing-gatekeeper-app-id".to_owned())
        );

        let mut shared_gk_id = valid_registry();
        if let Some(p) = shared_gk_id.metadata_publisher.as_mut() {
            p.provisioned = Some(true);
            p.app_id = Some(5_978_459);
        }
        assert_eq!(
            validate_identity_separation(&shared_gk_id),
            Err("publisher-shares-gatekeeper-id".to_owned())
        );

        let mut shared_gha_id = valid_registry();
        if let Some(p) = shared_gha_id.metadata_publisher.as_mut() {
            p.provisioned = Some(true);
            p.app_id = Some(GITHUB_ACTIONS_INTEGRATION_ID);
        }
        assert_eq!(
            validate_identity_separation(&shared_gha_id),
            Err("publisher-shares-github-actions-id".to_owned())
        );

        let mut shared_other_id = valid_registry();
        if let Some(p) = shared_other_id.metadata_publisher.as_mut() {
            p.provisioned = Some(true);
            p.app_id = Some(8_111_222);
        }
        assert_eq!(
            validate_identity_separation(&shared_other_id),
            Err("publisher-shares-app-id".to_owned())
        );

        // Permissions presence, check/status denylist, allowlist, and duplicate checks.
        let mut no_perms = valid_registry();
        if let Some(p) = no_perms.metadata_publisher.as_mut() {
            p.permissions = None;
        }
        assert_eq!(
            validate_identity_separation(&no_perms),
            Err("missing-metadata-publisher-permissions".to_owned())
        );

        let mut empty_perms = valid_registry();
        if let Some(p) = empty_perms.metadata_publisher.as_mut() {
            p.permissions = Some(Vec::new());
        }
        assert_eq!(
            validate_identity_separation(&empty_perms),
            Err("empty-metadata-publisher-permissions".to_owned())
        );

        for bad_check in [
            "checks:write",
            "checks:read",
            " CHECKS:WRITE ",
            "checks",
            "statuses:write",
            "statuses:read",
            "Statuses:Write",
            "statuses",
        ] {
            let mut reg = valid_registry();
            if let Some(p) = reg.metadata_publisher.as_mut() {
                p.permissions = Some(vec!["metadata:read".to_owned(), bad_check.to_owned()]);
            }
            assert_eq!(
                validate_identity_separation(&reg),
                Err("publisher-check-permission".to_owned()),
                "expected publisher-check-permission for {bad_check:?}"
            );
        }

        for disallowed in [
            "contents:write",
            "pull_requests:write",
            "workflows:write",
            "administration:read",
            " metadata:read",
            "Metadata:Read",
        ] {
            let mut reg = valid_registry();
            if let Some(p) = reg.metadata_publisher.as_mut() {
                p.permissions = Some(vec!["metadata:read".to_owned(), disallowed.to_owned()]);
            }
            assert_eq!(
                validate_identity_separation(&reg),
                Err("publisher-permission-not-allowed".to_owned()),
                "expected publisher-permission-not-allowed for {disallowed:?}"
            );
        }

        let mut dup_perms = valid_registry();
        if let Some(p) = dup_perms.metadata_publisher.as_mut() {
            p.permissions = Some(vec!["metadata:read".to_owned(), "metadata:read".to_owned()]);
        }
        assert_eq!(
            validate_identity_separation(&dup_perms),
            Err("duplicate-metadata-publisher-permission".to_owned())
        );
    }

    #[test]
    fn validate_governance_exceptions_enforces_dependency_age_schema_horizon_and_uniqueness()
    -> Result<(), String> {
        let dir = create_private_temp_dir("munio-dep-age-exc")?;
        let identities = "\
[roles]
registered = [\"lead\", \"security\"]

[reviewers]
registered = [\"rev_01\"]

[reviewers.aliases]
rev_01 = [\"rev1@example.org\"]

[security_authorizers]
registered = [\"sec_01\", \"sec_02\"]

[security_authorizers.aliases]
sec_01 = [\"sec1@example.org\"]
sec_02 = [\"sec2@example.org\"]

[contributors]
non_reviewers = [\"contrib@example.org\"]
";
        let valid = "schema_version = 1\n\n\
            [[exceptions]]\n\
            id = \"dep-age-ring-safe-1\"\n\
            kind = \"dependency-age\"\n\
            package = \"ring-safe\"\n\
            version = \"1.2.3-rc.1+build\"\n\
            advisory = \"RUSTSEC-2026-0042\"\n\
            approved_by = \"sec1@example.org\"\n\
            issued_at = \"2026-12-27\"\n\
            expires = \"2027-01-26\"\n";
        let parsed = validate_governance_exceptions(dir.path(), valid, identities, (2026, 12, 27))?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "dep-age-ring-safe-1");
        assert_eq!(
            parsed[0].dependency_age,
            Some(ValidatedDependencyAgeException {
                id: "dep-age-ring-safe-1".to_owned(),
                package: "ring-safe".to_owned(),
                version: "1.2.3-rc.1+build".to_owned(),
                advisory: "RUSTSEC-2026-0042".to_owned(),
                approved_by: "sec_01".to_owned(),
                issued_at: (2026, 12, 27),
                expires: (2027, 1, 26),
                renewed_from: None,
                renewal_approved_by: None,
            })
        );
        // Exact same-day expiry is accepted.
        assert!(
            validate_governance_exceptions(dir.path(), valid, identities, (2027, 1, 26)).is_ok()
        );
        // Same-day `expires == issued_at` window is accepted.
        let same_day_window = valid.replace("expires = \"2027-01-26\"", "expires = \"2026-12-27\"");
        assert!(
            validate_governance_exceptions(
                dir.path(),
                &same_day_window,
                identities,
                (2026, 12, 27),
            )
            .is_ok()
        );
        // Past expiry is overdue.
        assert_eq!(
            validate_governance_exceptions(dir.path(), valid, identities, (2027, 1, 27)),
            Err("overdue-governance-exception".to_owned())
        );
        // Future `issued_at` relative to `today_utc` is rejected.
        assert_eq!(
            validate_governance_exceptions(dir.path(), valid, identities, (2026, 12, 26)),
            Err("dependency-age-exception-invalid".to_owned())
        );
        // Valid two-person renewal with distinct canonical security authorizers passes.
        let valid_renewal = format!(
            "{valid}renewed_from = \"dep-age-ring-safe-0\"\nrenewal_approved_by = \"sec2@example.org\"\n"
        );
        let parsed_renewal =
            validate_governance_exceptions(dir.path(), &valid_renewal, identities, (2026, 12, 27))?;
        assert_eq!(
            parsed_renewal[0]
                .dependency_age
                .as_ref()
                .and_then(|e| e.renewal_approved_by.as_deref()),
            Some("sec_02")
        );

        let no_security_authorizers = "[roles]\nregistered = [\"lead\", \"security\"]\n";
        assert_eq!(
            validate_governance_exceptions(
                dir.path(),
                valid,
                no_security_authorizers,
                (2026, 12, 27)
            ),
            Err("dependency-age-exception-invalid".to_owned())
        );

        // Duplicate `id` fails closed with `duplicate-governance-exception-id`.
        let dup_id = format!(
            "{valid}\n[[exceptions]]\nid = \"dep-age-ring-safe-1\"\nkind = \"dependency-age\"\npackage = \"other\"\nversion = \"1.0.0\"\nadvisory = \"RUSTSEC-2026-0099\"\napproved_by = \"sec_02\"\nissued_at = \"2026-12-27\"\nexpires = \"2027-01-10\"\n"
        );
        assert_eq!(
            validate_governance_exceptions(dir.path(), &dup_id, identities, (2026, 12, 27)),
            Err("duplicate-governance-exception-id".to_owned())
        );

        for bad in [
            valid.replace("id = \"dep-age-ring-safe-1\"\n", ""),
            valid.replace("id = \"dep-age-ring-safe-1\"", "id = \"   \""),
            valid.replace("dependency-age", "other-kind"),
            valid.replace("ring-safe", "bad crate!"),
            valid.replace("1.2.3-rc.1+build", "1.2.3 bad"),
            valid.replace("RUSTSEC-2026-0042", "CVE-2026-0042"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-2016-0042"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-202-0042"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-02026-0042"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-202a-0042"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-2026-042"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-2026-004a"),
            valid.replace("RUSTSEC-2026-0042", "RUSTSEC-2026"),
            valid.replace(
                "approved_by = \"sec1@example.org\"",
                "approved_by = \"security\"",
            ),
            valid.replace(
                "approved_by = \"sec1@example.org\"",
                "approved_by = \"rev_01\"",
            ),
            valid.replace(
                "approved_by = \"sec1@example.org\"",
                "approved_by = \"contrib@example.org\"",
            ),
            valid.replace("approved_by = \"sec1@example.org\"", "approved_by = \"\""),
            valid.replace("approved_by = \"sec1@example.org\"\n", ""),
            valid.replace("issued_at = \"2026-12-27\"\n", ""),
            valid.replace("issued_at = \"2026-12-27\"", "issued_at = \"2026-02-30\""),
            valid.replace("expires = \"2027-01-26\"", "expires = \"2027-01-27\""),
            valid.replace("expires = \"2027-01-26\"", "expires = \"2026-12-26\""),
            valid.replace("expires = \"2027-01-26\"", "expires = \"2027-02-30\""),
            valid.replace("expires = \"2027-01-26\"\n", ""),
            format!("{valid}renewed_from = \"dep-age-ring-safe-0\"\n"),
            format!("{valid}renewal_approved_by = \"sec_02\"\n"),
            format!(
                "{valid}renewed_from = \"dep-age-ring-safe-1\"\nrenewal_approved_by = \"sec_02\"\n"
            ),
            format!(
                "{valid}renewed_from = \"dep-age-ring-safe-0\"\nrenewal_approved_by = \"sec_01\"\n"
            ),
            format!(
                "{valid}renewed_from = \"dep-age-ring-safe-0\"\nrenewal_approved_by = \"sec1@example.org\"\n"
            ),
            format!("{valid}renewed_from = \"   \"\nrenewal_approved_by = \"sec_02\"\n"),
            format!("{valid}status = \"accepted\"\n"),
            format!("{valid}owner = \"lead\"\n"),
            format!("{valid}scope = [\"Cargo.toml\"]\n"),
            format!("{valid}vet_exemptions = [\"bitflags 2.13.2\"]\n"),
            format!("{valid}risk = \"low\"\n"),
            format!("{valid}compensating_controls = [\"reviewed\"]\n"),
            format!("{valid}review_by = \"2027-01-10\"\n"),
            format!(
                "{valid}\n[[exceptions]]\nid = \"dep-age-ring-safe-2\"\nkind = \"dependency-age\"\npackage = \"ring-safe\"\nversion = \"1.2.3-rc.1+build\"\nadvisory = \"RUSTSEC-2026-0099\"\napproved_by = \"sec_02\"\nissued_at = \"2026-12-27\"\nexpires = \"2027-01-10\"\n"
            ),
        ] {
            assert_eq!(
                validate_governance_exceptions(dir.path(), &bad, identities, (2026, 12, 27)),
                Err("dependency-age-exception-invalid".to_owned()),
                "expected dependency-age-exception-invalid for:\n{bad}"
            );
        }

        // Standard exception with any stray dependency-age key fails closed.
        let std_base = "schema_version = 1\n\n\
            [[exceptions]]\n\
            id = \"exc-1\"\n\
            status = \"closed\"\n\
            owner = \"lead\"\n\
            scope = [\"Cargo.toml\"]\n\
            risk = \"low\"\n\
            compensating_controls = [\"reviewed\"]\n\
            review_by = \"2027-01-10\"\n";
        for stray_field in [
            "package = \"stray\"\n",
            "version = \"1.0.0\"\n",
            "advisory = \"RUSTSEC-2026-0001\"\n",
            "approved_by = \"sec_01\"\n",
            "issued_at = \"2026-12-27\"\n",
            "expires = \"2027-01-10\"\n",
            "renewed_from = \"exc-0\"\n",
            "renewal_approved_by = \"sec_02\"\n",
        ] {
            let stray_dep_key = format!("{std_base}{stray_field}");
            assert_eq!(
                validate_governance_exceptions(
                    dir.path(),
                    &stray_dep_key,
                    identities,
                    (2026, 12, 27)
                ),
                Err("malformed-governance-exception".to_owned()),
                "expected malformed-governance-exception for stray field: {stray_field}"
            );
        }
        // Direct defense-in-depth check on `resolve_security_authorizer` when a registry contains
        // a contributor overlap (even though `parse_identity_registry` also fails closed on it).
        let overlap_identities = identities.replace(
            "non_reviewers = [\"contrib@example.org\"]",
            "non_reviewers = [\"contrib@example.org\", \"sec_01\"]",
        );
        assert_eq!(
            crate::evidence::parse_identity_registry(&overlap_identities),
            Err("duplicate-identity-alias".to_owned())
        );
        let mut synthetic = crate::evidence::IdentityRegistry::default();
        synthetic
            .registered_security_authorizers
            .insert("sec_canon".to_owned());
        synthetic
            .registered_security_authorizers
            .insert("sec_alias_bad".to_owned());
        synthetic.identity_aliases.insert(
            "sec_canon".to_owned(),
            BTreeSet::from(["sec-canon@example.org".to_owned()]),
        );
        synthetic.identity_aliases.insert(
            "sec_alias_bad".to_owned(),
            BTreeSet::from(["bad-alias@example.org".to_owned()]),
        );
        synthetic
            .non_reviewer_contributors
            .insert("sec_canon".to_owned());
        synthetic
            .non_reviewer_contributors
            .insert("bad-alias@example.org".to_owned());
        assert_eq!(
            resolve_security_authorizer("sec_canon", &synthetic),
            Err("dependency-age-exception-invalid".to_owned())
        );
        assert_eq!(
            resolve_security_authorizer("sec-canon@example.org", &synthetic),
            Err("dependency-age-exception-invalid".to_owned())
        );
        assert_eq!(
            resolve_security_authorizer("sec_alias_bad", &synthetic),
            Err("dependency-age-exception-invalid".to_owned())
        );
        Ok(())
    }

    #[test]
    fn unquote_dependabot_scalar_and_alternate_path_enforce_closed_rules() -> Result<(), String> {
        assert_eq!(unquote_dependabot_scalar("plain"), Ok("plain"));
        assert_eq!(unquote_dependabot_scalar("\"quoted\""), Ok("quoted"));
        assert_eq!(unquote_dependabot_scalar("'single'"), Ok("single"));
        for bad in [
            "",
            "   ",
            "\"\"",
            "\"a\"b\"",
            "''",
            "'a'b'",
            "|block",
            ">fold",
            "&anchor",
            "*alias",
            "!tag",
            "{inline: 1}",
            "[item]",
            "foo[0]",
            "foo{bar}",
        ] {
            assert_eq!(
                unquote_dependabot_scalar(bad),
                Err("invalid-dependabot-config".to_owned()),
                "expected invalid-dependabot-config for {bad:?}"
            );
        }

        let dir = create_private_temp_dir("munio-alt-dependabot")?;
        assert_eq!(validate_no_alternate_dependabot_path(dir.path()), Ok(()));

        let gh_dir = dir.path().join(".github");
        fs::create_dir_all(&gh_dir).map_err(|err| format!("mkdir: {err}"))?;
        let alt_file = gh_dir.join("dependabot.yaml");
        fs::write(&alt_file, "version: 2\n").map_err(|err| format!("write: {err}"))?;
        assert_eq!(
            validate_no_alternate_dependabot_path(dir.path()),
            Err("forbidden-dependabot-config-path: .github/dependabot.yaml".to_owned())
        );

        #[cfg(unix)]
        {
            let not_dir_root = create_private_temp_dir("munio-alt-dependabot-notdir")?;
            fs::write(not_dir_root.path().join(".github"), "not-a-dir\n")
                .map_err(|err| format!("write: {err}"))?;
            let non_not_found = validate_no_alternate_dependabot_path(not_dir_root.path());
            assert!(
                non_not_found
                    .as_ref()
                    .is_err_and(|msg| msg.starts_with("read ")),
                "expected non-NotFound I/O error, got {non_not_found:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn validate_dependabot_policy_enforces_actions_only_and_cooldown_parity() {
        let gates = "[dependency_updates]\nminimum_publish_age_days = 7\n";
        let valid = "\
version: 2
updates:
  - package-ecosystem: \"github-actions\"
    directory: \"/\"
    schedule:
      interval: \"monthly\"
    cooldown:
      default-days: 7
    open-pull-requests-limit: 1
    labels:
      - \"kind/dependency\"
    groups:
      gh-actions_1:
        patterns:
          - \"*\"
";
        assert_eq!(validate_dependabot_policy(valid, gates), Ok(()));
        // Single-quoted scalars and alternative first keys in `- ` list items remain valid.
        let single_quoted = "\
version: 2
updates:
  - directory: '/'
    package-ecosystem: 'github-actions'
    schedule:
      interval: 'weekly'
      day: 'monday'
      time: '04:00'
      timezone: 'UTC'
    open-pull-requests-limit: 1
    cooldown:
      default-days: 7
";
        assert_eq!(validate_dependabot_policy(single_quoted, gates), Ok(()));
        let limit_first = "\
version: 2
updates:
  - open-pull-requests-limit: 1
    package-ecosystem: \"github-actions\"
    directory: \"/\"
    schedule:
      interval: \"weekly\"
    cooldown:
      default-days: 7
";
        assert_eq!(validate_dependabot_policy(limit_first, gates), Ok(()));
        let cooldown_first = "\
version: 2
updates:
  - cooldown:
      default-days: 7
    package-ecosystem: \"github-actions\"
    directory: \"/\"
    schedule:
      interval: \"weekly\"
    open-pull-requests-limit: 1
";
        assert_eq!(validate_dependabot_policy(cooldown_first, gates), Ok(()));
        // Omitting `schedule` fails closed.
        assert_eq!(
            validate_dependabot_policy(
                &limit_first.replace("    schedule:\n      interval: \"weekly\"\n", ""),
                gates
            ),
            Err("invalid-dependabot-config".to_owned())
        );
        assert_eq!(
            validate_dependabot_policy(
                &cooldown_first.replace("  - cooldown:\n", "  - cooldown: inline\n"),
                gates
            ),
            Err("invalid-dependabot-config".to_owned())
        );
        assert_eq!(
            validate_dependabot_policy(&valid.replace("\"github-actions\"", "\"cargo\""), gates),
            Err("forbidden-dependabot-ecosystem".to_owned())
        );
        for cooldown_bypass in [
            valid.replace("default-days: 7", "default-days: 3"),
            valid.replace("default-days: 7", "default-days: abc"),
            valid.replace("    cooldown:\n      default-days: 7\n", ""),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      exclude:\n        - \"actions/*\"\n",
            ),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      include:\n        - \"actions/*\"\n",
            ),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      semver-major-days: 0\n",
            ),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      semver-minor-days: 0\n",
            ),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      semver-patch-days: 0\n",
            ),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      extra-cooldown-key: 1\n",
            ),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n        nested: 1\n",
            ),
            valid.replace("      default-days: 7\n", "      - 7\n"),
        ] {
            assert_eq!(
                validate_dependabot_policy(&cooldown_bypass, gates),
                Err("dependabot-cooldown-mismatch".to_owned()),
                "expected dependabot-cooldown-mismatch for:\n{cooldown_bypass}"
            );
        }
        for bad in [
            valid.replace("version: 2", "version: 1"),
            valid.replace("version: 2", "version: \r2"),
            valid.replace("version: 2", &format!("version: {}2", '\u{2028}')),
            valid.replace("version: 2", &format!("version: {}2", '\u{2029}')),
            valid.replace("updates:\n", "updates: inline\n"),
            format!("{valid}updates:\n"),
            valid.replace("directory: \"/\"", "directory: \"/sub\""),
            valid.replace("directory: \"/\"", "directory: ''"),
            valid.replace("open-pull-requests-limit: 1", "open-pull-requests-limit: 0"),
            valid.replace("open-pull-requests-limit: 1", "open-pull-requests-limit: x"),
            valid.replace("    cooldown:\n", "    cooldown: inline\n"),
            valid.replace(
                "      default-days: 7\n",
                "      default-days: 7\n      default-days: 7\n",
            ),
            valid.replace(
                "    open-pull-requests-limit: 1\n",
                "    open-pull-requests-limit: 1\n    ignore:\n      - dependency-name: \"*\"\n",
            ),
            valid.replace(
                "    open-pull-requests-limit: 1\n",
                "    open-pull-requests-limit: 1\n    unknown-entry-key: \"x\"\n",
            ),
            valid.replace("interval: \"monthly\"", "interval: \"hourly\""),
            valid.replace(
                "    schedule:\n      interval: \"monthly\"\n",
                "    schedule:\n",
            ),
            valid.replace(
                "      interval: \"monthly\"\n",
                "      interval: \"monthly\"\n      unknown-sched: 1\n",
            ),
            valid.replace(
                "    labels:\n      - \"kind/dependency\"\n",
                "    labels:\n",
            ),
            valid.replace("      - \"kind/dependency\"\n", "      key: value\n"),
            valid.replace(
                "    groups:\n      gh-actions_1:\n        patterns:\n          - \"*\"\n",
                "    groups:\n",
            ),
            valid.replace(
                "        patterns:\n          - \"*\"\n",
                "        patterns:\n",
            ),
            valid.replace(
                "        patterns:\n          - \"*\"\n",
                "        other:\n          - \"*\"\n",
            ),
            valid.replace(
                "          - \"*\"\n",
                "          - \"*\"\n            deeper: 1\n",
            ),
            valid.replace("      gh-actions_1:\n", "      gh-actions_1: inline\n"),
            valid.replace("      gh-actions_1:\n", "      :\n"),
            valid.replace("      gh-actions_1:\n", "      bad.group:\n"),
            format!("{valid}      gh-actions_1:\n        patterns:\n          - \"*\"\n"),
            valid.replace("      gh-actions_1:\n", ""),
            valid.replace(
                "          - \"*\"\n",
                "          - \"*\"\n        patterns:\n          - \"actions/*\"\n",
            ),
            valid.replace(
                "    labels:\n      - \"kind/dependency\"\n",
                "    labels: [\"kind/dependency\"]\n",
            ),
            "version: 2\nupdates:\n".to_owned(),
            "version: 2\nupdates:\nupdates:\n".to_owned(),
            "---\nversion: 2\nupdates:\n".to_owned(),
            format!("{valid}...\n"),
            format!("{valid}      ---\n"),
            format!("{valid}      ...\n"),
            "version: 2\n\tupdates:\n".to_owned(),
            format!("{valid}    directory: \"/\"\n"),
            format!("{valid}    package-ecosystem: \"github-actions\"\n"),
            format!("{valid}    open-pull-requests-limit: 2\n"),
            format!("{valid}    cooldown:\n      default-days: 7\n"),
            "version: 2\nunknown: 1\n".to_owned(),
            "version: 2\nupdates:\n  unexpected: 1\n".to_owned(),
            "version: 2\nupdates:\n  - unknown-first: 1\n".to_owned(),
        ] {
            assert_eq!(
                validate_dependabot_policy(&bad, gates),
                Err("invalid-dependabot-config".to_owned()),
                "expected invalid-dependabot-config for:\n{bad}"
            );
        }
    }
}

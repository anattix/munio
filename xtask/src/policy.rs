//! Repository governance policy validation decisions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::hygiene::{unquote_toml_string, validate_cooldown_projection};

/// Required governance architecture decision records present in the repository.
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
fn find_unquoted_close_bracket(text: &str) -> Option<usize> {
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

/// Extract the raw `[ ... ]` array body assigned to `key` inside `[section]` using
/// quote-aware `#` comment stripping and quote-aware closing-bracket matching.
pub(crate) fn extract_toml_array(toml_text: &str, section: &str, key: &str) -> Option<String> {
    let mut current_section = "";
    let mut collecting = false;
    let mut buffer = String::new();

    for raw_line in toml_text.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !collecting && line.starts_with('[') && line.ends_with(']') {
            current_section = line.trim_matches(|c| c == '[' || c == ']').trim();
            continue;
        }
        if !collecting && current_section == section {
            if let Some((lhs, rhs)) = line.split_once('=')
                && lhs.trim() == key
                && let Some(after_open) = rhs.trim().strip_prefix('[')
            {
                if let Some(close_idx) = find_unquoted_close_bracket(after_open) {
                    return Some(after_open[..close_idx].to_owned());
                }
                collecting = true;
                buffer.push_str(after_open);
                buffer.push('\n');
            }
        } else if collecting {
            if let Some(close_idx) = find_unquoted_close_bracket(line) {
                buffer.push_str(&line[..close_idx]);
                return Some(buffer);
            }
            buffer.push_str(line);
            buffer.push('\n');
        }
    }
    None
}

/// Extract a single quoted string assigned to `key` inside `[section]` using
/// quote-aware `#` comment stripping.
///
/// Returns `Ok(None)` when `key` is absent, `Ok(Some(val))` when valid, and
/// `Err("invalid-toml-string")` when `key` is present with a non-string value.
fn extract_toml_string(
    toml_text: &str,
    section: &str,
    key: &str,
) -> Result<Option<String>, String> {
    let mut current_section = "";
    for raw_line in toml_text.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line.trim_matches(|c| c == '[' || c == ']').trim();
            continue;
        }
        if current_section == section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            return unquote_toml_string(rhs.trim())
                .map(|val| Some(val.to_owned()))
                .ok_or_else(|| "invalid-toml-string".to_owned());
        }
    }
    Ok(None)
}

/// Parse double-quoted string items from a flat TOML string array body.
pub(crate) fn parse_string_list(array_body: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut current = String::new();

    for ch in array_body.chars() {
        if in_string {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                items.push(std::mem::take(&mut current));
                in_string = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_string = true;
        }
    }
    items
}

/// Validate that every `[bans].deny` entry in `deny.toml` uses modern `PackageSpec` (`crate` + non-empty `reason`).
pub(crate) fn validate_deny_bans(deny_toml: &str) -> Result<(), String> {
    let Some(array_body) = extract_toml_array(deny_toml, "bans", "deny") else {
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

/// Validate that `[release_provenance].verifier_args` never combines `--signer-repo` and `--signer-workflow`.
pub(crate) fn validate_release_provenance(gatekeeper_toml: &str) -> Result<(), String> {
    let Some(array_body) =
        extract_toml_array(gatekeeper_toml, "release_provenance", "verifier_args")
    else {
        return Ok(());
    };
    let args = parse_string_list(&array_body);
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
    let roles_body = extract_toml_array(identities_toml, "roles", "registered")
        .ok_or_else(|| "unmapped-governance-role".to_owned())?;
    let registered = parse_string_list(&roles_body);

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
fn validate_ruleset_invariants<'a>(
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
    let mut status_rule = None;
    for rule in rules {
        let JsonValue::Object(map) = rule else {
            return Err("invalid-ruleset-json".to_owned());
        };
        let Some(JsonValue::String(rule_type)) = map.get("type") else {
            return Err("invalid-ruleset-json".to_owned());
        };
        match rule_type.as_str() {
            "deletion" | "non_fast_forward" | "required_signatures" => {
                if !seen_rule_types.insert(rule_type.as_str()) {
                    return Err("duplicate-ruleset-rule-type".to_owned());
                }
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

fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("io-error: {e}"))
}

fn require_ruleset_status_check(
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

/// Validate that both pull-request neutrality gates are registered in `ci/gates.toml`
/// with `required_at` including `"every-change"` and required as status checks inside
/// `.github/rulesets/branches.json` under `rules[type=required_status_checks]` alongside
/// the authoritative out-of-band gatekeeper controller configured in `governance/gatekeeper.toml`
/// and `governance/identities.toml`.
pub(crate) fn validate_pr_hygiene_gates_for_policy(
    gates_toml: &str,
    ruleset_json: &str,
    gatekeeper_policy: &crate::evidence::GatekeeperPolicy,
    identities: &crate::evidence::IdentityRegistry,
) -> Result<(), String> {
    const GITHUB_ACTIONS_INTEGRATION_ID: u64 = 15_368;
    if identities.gatekeeper_app_id != Some(gatekeeper_policy.expected_app_id)
        || identities.gatekeeper_check_context.as_deref()
            != Some(gatekeeper_policy.required_check_context.as_str())
    {
        return Err("gatekeeper-identity-mismatch".to_owned());
    }
    let required_gates: [(&str, &[&str], &str, &str, &str); 2] = [
        (
            "gates.pr_tree_and_commits_neutrality",
            &[
                "cargo",
                "xtask",
                "hygiene",
                "--rules-file",
                "ci/hygiene-rules.toml",
                "--check-git-range",
            ],
            "operand_source",
            "github.event.pull_request.base.sha..github.event.pull_request.head.sha",
            "Pull Request Neutrality",
        ),
        (
            "gates.pr_metadata_neutrality",
            &[
                "cargo",
                "xtask",
                "hygiene",
                "--rules-file",
                "ci/hygiene-rules.toml",
                "--check-text-stdin",
            ],
            "stdin_source",
            "github.event.pull_request.title+body",
            "Pull Request Metadata Neutrality",
        ),
    ];

    let parsed = crate::evidence::parse_json_strict(ruleset_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let required_checks = validate_ruleset_invariants(
        &parsed,
        &gatekeeper_policy.allowed_ruleset_source_type,
        &gatekeeper_policy.required_check_context,
        gatekeeper_policy.expected_app_id,
    )?;

    for (section, expected_cmd, input_key, expected_input, context) in required_gates {
        let cmd_body = extract_toml_array(gates_toml, section, "command")
            .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
        let cmd = parse_string_list(&cmd_body);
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
            .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
        let req = parse_string_list(&req_body);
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

#[derive(Debug, Default, PartialEq, Eq)]
struct PullRequestTrigger {
    branches: Option<Vec<String>>,
    types: Option<Vec<String>>,
}

#[derive(Clone, Copy)]
enum PrSeqField {
    Branches,
    Types,
}

fn reject_yaml_line_hazards(raw_line: &str) -> Result<(), String> {
    let leading_ws = &raw_line[..raw_line.len() - raw_line.trim_start().len()];
    if leading_ws.contains('\t') {
        return Err("unsupported-workflow-yaml".to_owned());
    }
    let trimmed = strip_comment_outside_quotes(raw_line).trim();
    if trimmed == "---" || trimmed == "..." {
        return Err("unsupported-workflow-yaml".to_owned());
    }
    Ok(())
}

fn canonicalize_yaml_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("malformed-workflow-yaml".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        if inner.is_empty() || inner.contains('\\') || inner.contains('"') {
            return Err("unsupported-workflow-yaml".to_owned());
        }
        return Ok(inner.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        if inner.is_empty() || inner.contains('\'') {
            return Err("unsupported-workflow-yaml".to_owned());
        }
        return Ok(inner.to_owned());
    }
    if trimmed == "<<"
        || trimmed.starts_with(['&', '*', '!', '?', '{', '['])
        || trimmed.contains(['"', '\''])
    {
        return Err("unsupported-workflow-yaml".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn unquote_yaml_scalar_strict(val: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if trimmed.starts_with(['&', '*', '!', '{', '|', '>']) {
        return Err("unsupported-workflow-yaml".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        return Ok(inner.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        return Ok(inner.to_owned());
    }
    Ok(trimmed.to_owned())
}

fn parse_yaml_kv_strict(text: &str) -> Result<Option<(String, &str)>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let colon_idx = if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let quote = trimmed.as_bytes()[0];
        let bytes = trimmed.as_bytes();
        let mut close_idx = None;
        for (idx, &b) in bytes.iter().enumerate().skip(1) {
            if b == quote {
                close_idx = Some(idx);
                break;
            }
        }
        let Some(end_quote) = close_idx else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        let after = &trimmed[end_quote + 1..];
        let ws_len = after.len() - after.trim_start_matches(' ').len();
        let after_ws = &after[ws_len..];
        if !after_ws.starts_with(':') {
            return Ok(None);
        }
        let colon = end_quote + 1 + ws_len;
        if colon + 1 < bytes.len() && !bytes[colon + 1].is_ascii_whitespace() {
            return Err("malformed-workflow-yaml".to_owned());
        }
        colon
    } else {
        let bytes = trimmed.as_bytes();
        let mut found = None;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b':' && (idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace()) {
                found = Some(idx);
                break;
            }
        }
        let Some(colon) = found else {
            return Ok(None);
        };
        colon
    };
    let key = canonicalize_yaml_key(&trimmed[..colon_idx])?;
    let val = trimmed[colon_idx + 1..].trim();
    if val.starts_with(['&', '*', '!', '{']) {
        return Err("unsupported-workflow-yaml".to_owned());
    }
    Ok(Some((key, val)))
}

fn parse_yaml_flow_string_list(val: &str) -> Result<Vec<String>, String> {
    let Some(inner) = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return Err("malformed-workflow-yaml".to_owned());
    };
    let inner_trimmed = inner.trim();
    if inner_trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for raw_item in inner_trimmed.split(',') {
        let item_trimmed = raw_item.trim();
        if item_trimmed.is_empty() || item_trimmed.contains(['[', ']', '{', '}']) {
            return Err("malformed-workflow-yaml".to_owned());
        }
        let scalar = unquote_yaml_scalar_strict(item_trimmed)?;
        if scalar.is_empty() {
            return Err("malformed-workflow-yaml".to_owned());
        }
        items.push(scalar);
    }
    Ok(items)
}

fn parse_workflow_top_level_and_pull_request(yaml: &str) -> Result<PullRequestTrigger, String> {
    let mut seen_top_keys = BTreeSet::new();
    let mut seen_on_keys = BTreeSet::new();
    let mut seen_pr_keys = BTreeSet::new();
    let mut in_on = false;
    let mut in_pr = false;
    let mut pr_indent = 0usize;
    let mut active_pr_seq: Option<PrSeqField> = None;
    let mut seq_indent = 0usize;
    let mut trigger = PullRequestTrigger::default();

    for raw_line in yaml.lines() {
        reject_yaml_line_hazards(raw_line)?;
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if indent == 0 {
            in_on = false;
            in_pr = false;
            active_pr_seq = None;
            let Some((key, val)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if !seen_top_keys.insert(key.clone()) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            if !matches!(
                key.as_str(),
                "name" | "on" | "permissions" | "concurrency" | "jobs"
            ) {
                return Err("unsupported-workflow-property".to_owned());
            }
            if key == "on" {
                if !val.is_empty() {
                    return Err("invalid-workflow-trigger".to_owned());
                }
                in_on = true;
            } else if key == "jobs" && !val.is_empty() {
                return Err("malformed-workflow-yaml".to_owned());
            }
            continue;
        }
        if !in_on {
            continue;
        }
        if let Some(field) = active_pr_seq {
            if indent > seq_indent {
                let Some(rest) = trimmed
                    .strip_prefix("- ")
                    .or_else(|| trimmed.strip_prefix('-').filter(|r| r.is_empty()))
                else {
                    return Err("malformed-workflow-yaml".to_owned());
                };
                let scalar = unquote_yaml_scalar_strict(rest)?;
                if scalar.is_empty() || scalar.contains(['[', ']', '{', '}']) {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                let target = match field {
                    PrSeqField::Branches => trigger.branches.get_or_insert_with(Vec::new),
                    PrSeqField::Types => trigger.types.get_or_insert_with(Vec::new),
                };
                target.push(scalar);
                continue;
            }
            active_pr_seq = None;
        }
        if in_pr && indent <= pr_indent {
            in_pr = false;
        }
        if !in_pr {
            if indent == 2 {
                let Some((ev_key, ev_val)) = parse_yaml_kv_strict(trimmed)? else {
                    return Err("malformed-workflow-yaml".to_owned());
                };
                if !seen_on_keys.insert(ev_key.clone()) {
                    return Err("duplicate-workflow-yaml-key".to_owned());
                }
                if ev_key == "pull_request" {
                    if !ev_val.is_empty() {
                        return Err("invalid-workflow-trigger".to_owned());
                    }
                    in_pr = true;
                    pr_indent = indent;
                }
            }
            continue;
        }
        let Some((pr_key, pr_val)) = parse_yaml_kv_strict(trimmed)? else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        if !seen_pr_keys.insert(pr_key.clone()) {
            return Err("duplicate-workflow-yaml-key".to_owned());
        }
        match pr_key.as_str() {
            "branches" => {
                if pr_val.is_empty() {
                    trigger.branches = Some(Vec::new());
                    active_pr_seq = Some(PrSeqField::Branches);
                    seq_indent = indent;
                } else {
                    trigger.branches = Some(parse_yaml_flow_string_list(pr_val)?);
                }
            }
            "types" => {
                if pr_val.is_empty() {
                    trigger.types = Some(Vec::new());
                    active_pr_seq = Some(PrSeqField::Types);
                    seq_indent = indent;
                } else {
                    trigger.types = Some(parse_yaml_flow_string_list(pr_val)?);
                }
            }
            _ => return Err("unsupported-pr-trigger-property".to_owned()),
        }
    }
    if !seen_on_keys.contains("pull_request") {
        return Err("missing-pr-trigger".to_owned());
    }
    Ok(trigger)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct WorkflowStep {
    if_expr: Option<String>,
    continue_on_error: Option<String>,
    uses: Option<String>,
    has_with: bool,
    env: BTreeMap<String, String>,
    run: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WorkflowJob {
    if_expr: Option<String>,
    continue_on_error: Option<String>,
    steps: Vec<WorkflowStep>,
}

fn strip_comment_outside_quotes(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double && prev_space => return &line[..idx],
            _ => {}
        }
        prev_space = ch.is_ascii_whitespace();
    }
    line
}

fn is_yaml_literal_block_scalar(val: &str) -> bool {
    matches!(val, "|" | "|-" | "|+")
}

fn is_yaml_folded_block_scalar(val: &str) -> bool {
    val.starts_with('>')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StepNestedSection {
    None,
    Env,
    With,
}

fn parse_workflow_job(yaml: &str, expected_name: &str) -> Result<Option<WorkflowJob>, String> {
    let mut in_jobs = false;
    let mut seen_job_ids = BTreeSet::new();
    let mut seen_job_keys = BTreeSet::new();
    let mut seen_step_keys = BTreeSet::new();
    let mut seen_with_keys = BTreeSet::new();
    let mut in_job = false;
    let mut in_steps = false;
    let mut in_job_permissions = false;
    let mut step_section = StepNestedSection::None;
    let mut in_step_run_block = false;
    let mut run_block_base_indent: Option<usize> = None;
    let mut current_matches = false;
    let mut current_job = WorkflowJob::default();
    let mut current_job_err: Option<String> = None;
    let mut matched_job: Option<WorkflowJob> = None;

    let record_err = |slot: &mut Option<String>, err: &str| {
        if slot.is_none() {
            *slot = Some(err.to_owned());
        }
    };

    let finalize_job = |matches: bool,
                        job: WorkflowJob,
                        job_err: Option<String>,
                        out: &mut Option<WorkflowJob>|
     -> Result<(), String> {
        if !matches {
            return Ok(());
        }
        if let Some(err) = job_err {
            return Err(err);
        }
        for step in &job.steps {
            if (step.uses.is_some() && step.run.is_some()) || (step.has_with && step.uses.is_none())
            {
                return Err("unsupported-hygiene-step-property".to_owned());
            }
        }
        if out.is_some() {
            return Err("duplicate-hygiene-job".to_owned());
        }
        *out = Some(job);
        Ok(())
    };

    for raw_line in yaml.lines() {
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        let trimmed_raw = raw_line.trim();
        if in_step_run_block {
            if trimmed_raw.is_empty() || indent > 8 {
                if let Some(step) = current_job.steps.last_mut() {
                    let buf = step.run.get_or_insert_with(String::new);
                    if !trimmed_raw.is_empty() {
                        let base = *run_block_base_indent.get_or_insert(indent);
                        let strip = indent.min(base);
                        buf.push_str(&raw_line[strip..]);
                    }
                    buf.push('\n');
                }
                continue;
            }
            in_step_run_block = false;
            run_block_base_indent = None;
        }

        reject_yaml_line_hazards(raw_line)?;

        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_jobs {
            if indent == 0
                && let Ok(Some((key, _))) = parse_yaml_kv_strict(trimmed)
                && key == "jobs"
            {
                in_jobs = true;
            }
            continue;
        }
        if indent == 0 {
            break;
        }
        if indent == 2 {
            finalize_job(
                current_matches,
                std::mem::take(&mut current_job),
                current_job_err.take(),
                &mut matched_job,
            )?;
            current_matches = false;
            in_steps = false;
            in_job_permissions = false;
            step_section = StepNestedSection::None;
            seen_job_keys.clear();
            seen_step_keys.clear();
            seen_with_keys.clear();
            let Some((job_id, job_val)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if !job_val.is_empty() {
                return Err("malformed-workflow-yaml".to_owned());
            }
            if !seen_job_ids.insert(job_id) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            in_job = true;
            continue;
        }
        if !in_job {
            continue;
        }
        if indent == 4 {
            in_steps = false;
            in_job_permissions = false;
            step_section = StepNestedSection::None;
            let parsed = match parse_yaml_kv_strict(trimmed) {
                Ok(Some(kv)) => kv,
                Ok(None) => {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                    continue;
                }
                Err(err) => {
                    record_err(&mut current_job_err, &err);
                    continue;
                }
            };
            let (key, val) = parsed;
            if !seen_job_keys.insert(key.clone()) {
                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                continue;
            }
            match key.as_str() {
                "name" => match unquote_yaml_scalar_strict(val) {
                    Ok(name) => {
                        if name == expected_name {
                            current_matches = true;
                        }
                    }
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "if" => match unquote_yaml_scalar_strict(val) {
                    Ok(expr) => current_job.if_expr = Some(expr),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "continue-on-error" => match unquote_yaml_scalar_strict(val) {
                    Ok(flag) => current_job.continue_on_error = Some(flag),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "runs-on" | "timeout-minutes" => {
                    if let Err(err) = unquote_yaml_scalar_strict(val) {
                        record_err(&mut current_job_err, &err);
                    }
                }
                "permissions" => {
                    if !val.is_empty() {
                        if let Err(err) = unquote_yaml_scalar_strict(val) {
                            record_err(&mut current_job_err, &err);
                        }
                    } else {
                        in_job_permissions = true;
                    }
                }
                "steps" => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        in_steps = true;
                    }
                }
                _ => record_err(&mut current_job_err, "unsupported-hygiene-job-property"),
            }
            continue;
        }
        if in_job_permissions && indent == 6 {
            if let Err(err) = parse_yaml_kv_strict(trimmed) {
                record_err(&mut current_job_err, &err);
            }
            continue;
        }
        if !in_steps {
            continue;
        }
        let (eff_indent, body) = if indent == 6 && trimmed == "-" {
            current_job.steps.push(WorkflowStep::default());
            seen_step_keys.clear();
            seen_with_keys.clear();
            step_section = StepNestedSection::None;
            continue;
        } else if indent == 6
            && let Some(rest) = trimmed.strip_prefix("- ")
        {
            current_job.steps.push(WorkflowStep::default());
            seen_step_keys.clear();
            seen_with_keys.clear();
            step_section = StepNestedSection::None;
            (8, rest.trim())
        } else {
            (indent, trimmed)
        };
        let Some(step) = current_job.steps.last_mut() else {
            record_err(&mut current_job_err, "malformed-workflow-yaml");
            continue;
        };
        if eff_indent == 8 {
            step_section = StepNestedSection::None;
            let parsed = match parse_yaml_kv_strict(body) {
                Ok(Some(kv)) => kv,
                Ok(None) => {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                    continue;
                }
                Err(err) => {
                    record_err(&mut current_job_err, &err);
                    continue;
                }
            };
            let (key, val) = parsed;
            if !seen_step_keys.insert(key.clone()) {
                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                continue;
            }
            match key.as_str() {
                "name" => {
                    if let Err(err) = unquote_yaml_scalar_strict(val) {
                        record_err(&mut current_job_err, &err);
                    }
                }
                "uses" => match unquote_yaml_scalar_strict(val) {
                    Ok(action) => step.uses = Some(action),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "with" => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        step.has_with = true;
                        step_section = StepNestedSection::With;
                    }
                }
                "if" => match unquote_yaml_scalar_strict(val) {
                    Ok(expr) => step.if_expr = Some(expr),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "continue-on-error" => match unquote_yaml_scalar_strict(val) {
                    Ok(flag) => step.continue_on_error = Some(flag),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "env" => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        step_section = StepNestedSection::Env;
                    }
                }
                "run" => {
                    if is_yaml_folded_block_scalar(val) {
                        record_err(&mut current_job_err, "unsupported-folded-yaml-run-scalar");
                    } else if is_yaml_literal_block_scalar(val) {
                        step.run = Some(String::new());
                        in_step_run_block = true;
                        run_block_base_indent = None;
                    } else if val.starts_with('|') {
                        record_err(&mut current_job_err, "unsupported-workflow-yaml");
                    } else {
                        match unquote_yaml_scalar_strict(val) {
                            Ok(cmd) => step.run = Some(cmd),
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    }
                }
                _ => record_err(&mut current_job_err, "unsupported-hygiene-step-property"),
            }
        } else if eff_indent == 10 && step_section == StepNestedSection::Env {
            match parse_yaml_kv_strict(body) {
                Ok(Some((k, v))) => match unquote_yaml_scalar_strict(v) {
                    Ok(val) => {
                        if step.env.insert(k, val).is_some() {
                            record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                        }
                    }
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                Err(err) => record_err(&mut current_job_err, &err),
            }
        } else if eff_indent == 10 && step_section == StepNestedSection::With {
            match parse_yaml_kv_strict(body) {
                Ok(Some((k, v))) => {
                    if !seen_with_keys.insert(k) {
                        record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                    } else if let Err(err) = unquote_yaml_scalar_strict(v) {
                        record_err(&mut current_job_err, &err);
                    }
                }
                Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                Err(err) => record_err(&mut current_job_err, &err),
            }
        } else {
            record_err(&mut current_job_err, "malformed-workflow-yaml");
        }
    }
    finalize_job(
        current_matches,
        current_job,
        current_job_err,
        &mut matched_job,
    )?;
    Ok(matched_job)
}

fn is_failure_suppressed_flag(val: Option<&str>) -> bool {
    val.is_some_and(|v| !v.eq_ignore_ascii_case("false"))
}

fn is_allowed_pr_job_condition(val: Option<&str>) -> bool {
    val.is_none_or(|v| v == "github.event_name == 'pull_request'")
}

fn parse_shell_statements(script: &str) -> Result<Vec<String>, ()> {
    let mut logical_lines = Vec::new();
    let mut current = String::new();
    for raw_line in script.lines() {
        let no_comment = strip_comment_outside_quotes(raw_line).trim();
        if no_comment.is_empty() {
            continue;
        }
        if let Some(prefix) = no_comment.strip_suffix('\\') {
            current.push_str(prefix.trim_end());
            current.push(' ');
        } else {
            current.push_str(no_comment);
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        return Err(());
    }

    let mut statements = Vec::new();
    for line in logical_lines {
        if line.contains("||") {
            return Err(());
        }
        let mut buf = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' && !in_double {
                in_single = !in_single;
                buf.push(ch);
            } else if ch == '"' && !in_single {
                in_double = !in_double;
                buf.push(ch);
            } else if !in_single && !in_double && ch == ';' {
                let stmt = buf.trim().to_owned();
                if !stmt.is_empty() {
                    statements.push(stmt);
                }
                buf.clear();
            } else if !in_single && !in_double && ch == '&' && chars.peek() == Some(&'&') {
                let _ = chars.next();
                let stmt = buf.trim().to_owned();
                if !stmt.is_empty() {
                    statements.push(stmt);
                }
                buf.clear();
            } else {
                buf.push(ch);
            }
        }
        if in_single || in_double {
            return Err(());
        }
        let stmt = buf.trim().to_owned();
        if !stmt.is_empty() {
            statements.push(stmt);
        }
    }

    for stmt in &statements {
        if stmt.starts_with('!')
            || stmt == "true"
            || stmt == ":"
            || stmt == "exit 0"
            || stmt.contains("set +e")
            || stmt.contains("set +o pipefail")
        {
            return Err(());
        }
    }
    Ok(statements)
}

fn find_env_var_for_expr<'a>(env: &'a BTreeMap<String, String>, expr: &str) -> Option<&'a str> {
    let expected = format!("${{{{ {expr} }}}}");
    env.iter()
        .find(|(_, v)| v.as_str() == expected)
        .map(|(k, _)| k.as_str())
}

fn is_valid_shell_ident(ident: &str) -> bool {
    let mut bytes = ident.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_shell_var_expr(expr: &str, var: &str) -> bool {
    expr.strip_prefix('$').is_some_and(|rest| {
        rest == var || rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')) == Some(var)
    })
}

fn is_double_quoted_shell_var(token: &str, var: &str) -> bool {
    token
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some_and(|inner| is_shell_var_expr(inner, var))
}

fn is_canonical_git_range_arg(arg: &str, base_var: &str, head_var: &str) -> bool {
    arg.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .and_then(|inner| inner.split_once(".."))
        .is_some_and(|(lhs, rhs)| {
            is_shell_var_expr(lhs, base_var) && is_shell_var_expr(rhs, head_var)
        })
}

fn step_enforces_tree_and_range_gate(step: &WorkflowStep, range_cmd_prefix: &str) -> bool {
    if step.uses.is_some()
        || step.if_expr.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.env.len() != 2
    {
        return false;
    }
    let Some(base_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.base.sha")
    else {
        return false;
    };
    let Some(head_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.head.sha")
    else {
        return false;
    };
    if !is_valid_shell_ident(base_var) || !is_valid_shell_ident(head_var) {
        return false;
    }
    let Some(script) = step.run.as_deref() else {
        return false;
    };
    let Ok(statements) = parse_shell_statements(script) else {
        return false;
    };
    let Some(tree_cmd) = range_cmd_prefix.strip_suffix(" --check-git-range") else {
        return false;
    };
    let range_prefix = format!("{range_cmd_prefix} ");
    let mut has_tree_scan = false;
    let mut has_range_scan = false;
    for stmt in &statements {
        if stmt == "set -euo pipefail" || stmt == "set -o pipefail" {
            continue;
        }
        if stmt == tree_cmd {
            has_tree_scan = true;
            continue;
        }
        if let Some(arg) = stmt.strip_prefix(&range_prefix)
            && is_canonical_git_range_arg(arg, base_var, head_var)
        {
            has_range_scan = true;
            continue;
        }
        return false;
    }
    has_tree_scan && has_range_scan
}

fn step_enforces_metadata_gate(step: &WorkflowStep, meta_cmd: &str) -> bool {
    if step.uses.is_some()
        || step.if_expr.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.env.len() != 2
    {
        return false;
    }
    let Some(title_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.title")
    else {
        return false;
    };
    let Some(body_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.body") else {
        return false;
    };
    if !is_valid_shell_ident(title_var) || !is_valid_shell_ident(body_var) {
        return false;
    }
    let Some(script) = step.run.as_deref() else {
        return false;
    };
    let Ok(statements) = parse_shell_statements(script) else {
        return false;
    };
    let mut pipefail_active = false;
    let mut has_meta_pipe = false;
    for stmt in &statements {
        if stmt == "set -euo pipefail" || stmt == "set -o pipefail" {
            pipefail_active = true;
            continue;
        }
        if !pipefail_active {
            return false;
        }
        let mut parts = stmt.split('|');
        let (Some(producer), Some(consumer), None) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if consumer.trim() != meta_cmd {
            return false;
        }
        let tokens: Vec<&str> = producer
            .split([' ', '\t'])
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.len() != 4
            || tokens[0] != "printf"
            || !matches!(
                tokens[1],
                "'%s\\n%s\\n'" | "'%s\\n\\n%s\\n'" | "\"%s\\n%s\\n\"" | "\"%s\\n\\n%s\\n\""
            )
            || !is_double_quoted_shell_var(tokens[2], title_var)
            || !is_double_quoted_shell_var(tokens[3], body_var)
        {
            return false;
        }
        has_meta_pipe = true;
    }
    has_meta_pipe
}

/// Bind declared PR hygiene gates in `ci/gates.toml` to executable GitHub Actions
/// workflow definitions (`.github/workflows/ci.yml` and `.github/workflows/pr-metadata.yml`).
///
/// This local drift check strictly parses canonicalized workflow YAML (rejecting quoted-key
/// bypasses, duplicate keys, anchors/aliases, execution overrides, and trigger filter drift)
/// to verify pull-request branch/event triggers, active enforcement across every job step,
/// executable gate invocation, and consumption of PR inputs; authoritative merge enforcement
/// remains outside candidate-controlled CI in `munio/gatekeeper`.
pub(crate) fn validate_ci_workflow_bindings(
    gates_toml: &str,
    ci_yml: &str,
    pr_metadata_yml: &str,
) -> Result<(), String> {
    let tree_ctx = extract_toml_string(
        gates_toml,
        "gates.pr_tree_and_commits_neutrality",
        "status_context",
    )
    .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
    .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
    let tree_cmd = extract_toml_array(
        gates_toml,
        "gates.pr_tree_and_commits_neutrality",
        "command",
    )
    .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
    let tree_cmd_joined = parse_string_list(&tree_cmd).join(" ");

    let meta_ctx =
        extract_toml_string(gates_toml, "gates.pr_metadata_neutrality", "status_context")
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
    let meta_cmd = extract_toml_array(gates_toml, "gates.pr_metadata_neutrality", "command")
        .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
    let meta_cmd_joined = parse_string_list(&meta_cmd).join(" ");

    let ci_trigger = parse_workflow_top_level_and_pull_request(ci_yml)?;
    if ci_trigger.branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-ci-pr-branch-filter".to_owned());
    }
    let ci_events = ci_trigger.types.unwrap_or_default();
    for required_event in ["opened", "synchronize", "reopened"] {
        if !ci_events.iter().any(|ev| ev == required_event) {
            return Err("missing-ci-pr-trigger-events".to_owned());
        }
    }
    let tree_job = parse_workflow_job(ci_yml, &tree_ctx)?
        .ok_or_else(|| "missing-ci-hygiene-job".to_owned())?;
    let all_tree_steps_active = tree_job.steps.iter().all(|step| {
        step.if_expr.is_none() && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
    });
    if !is_allowed_pr_job_condition(tree_job.if_expr.as_deref())
        || is_failure_suppressed_flag(tree_job.continue_on_error.as_deref())
        || !all_tree_steps_active
        || !tree_job
            .steps
            .iter()
            .any(|step| step_enforces_tree_and_range_gate(step, &tree_cmd_joined))
    {
        return Err("ci-hygiene-job-drift".to_owned());
    }

    let meta_trigger = parse_workflow_top_level_and_pull_request(pr_metadata_yml)?;
    if meta_trigger.branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-pr-metadata-branch-filter".to_owned());
    }
    let meta_events = meta_trigger.types.unwrap_or_default();
    for required_event in ["opened", "edited", "synchronize", "reopened"] {
        if !meta_events.iter().any(|ev| ev == required_event) {
            return Err("missing-pr-metadata-edited-trigger".to_owned());
        }
    }
    let meta_job = parse_workflow_job(pr_metadata_yml, &meta_ctx)?
        .ok_or_else(|| "missing-pr-metadata-hygiene-job".to_owned())?;
    let all_meta_steps_active = meta_job.steps.iter().all(|step| {
        step.if_expr.is_none() && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
    });
    if !is_allowed_pr_job_condition(meta_job.if_expr.as_deref())
        || is_failure_suppressed_flag(meta_job.continue_on_error.as_deref())
        || !all_meta_steps_active
        || !meta_job
            .steps
            .iter()
            .any(|step| step_enforces_metadata_gate(step, &meta_cmd_joined))
    {
        return Err("pr-metadata-hygiene-job-drift".to_owned());
    }
    Ok(())
}

/// Extract all top-level job `name:` display contexts declared under `jobs:` in a GitHub Actions
/// workflow YAML document using canonicalized YAML keys.
fn extract_workflow_job_names(yaml: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_jobs = false;
    let mut in_job = false;
    for raw_line in yaml.lines() {
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        let cleaned = strip_comment_outside_quotes(raw_line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if indent == 0 {
            in_jobs = matches!(
                parse_yaml_kv_strict(cleaned),
                Ok(Some((ref k, _))) if k == "jobs"
            );
            in_job = false;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if indent == 2 {
            in_job = matches!(parse_yaml_kv_strict(cleaned), Ok(Some((_, ""))));
            continue;
        }
        if in_job
            && indent == 4
            && let Ok(Some((key, val))) = parse_yaml_kv_strict(cleaned)
            && key == "name"
            && let Ok(name) = unquote_yaml_scalar_strict(val)
            && !name.is_empty()
        {
            names.insert(name);
        }
    }
    names
}

/// Validate that `governance/gatekeeper.toml`'s `[ci_admission].required_contexts` matches the
/// exact set of GitHub Actions job contexts declared across `ci.yml` and `pr-metadata.yml`
/// and that every context is enforced in `.github/rulesets/branches.json` with integration ID
/// `15368` (GitHub Actions).
pub(crate) fn validate_gatekeeper_ci_admission(
    gatekeeper_toml: &str,
    ci_yml: &str,
    pr_metadata_yml: &str,
    ruleset_json: &str,
    gatekeeper_policy: &crate::evidence::GatekeeperPolicy,
) -> Result<(), String> {
    const GITHUB_ACTIONS_INTEGRATION_ID: u64 = 15_368;
    let Some(array_body) = extract_toml_array(gatekeeper_toml, "ci_admission", "required_contexts")
    else {
        return Err("missing-gatekeeper-ci-admission-contexts".to_owned());
    };
    let configured = parse_string_list(&array_body);
    if configured.is_empty() {
        return Err("missing-gatekeeper-ci-admission-contexts".to_owned());
    }
    let mut configured_set = BTreeSet::new();
    for ctx in configured {
        let trimmed = ctx.trim();
        if trimmed.is_empty() || !configured_set.insert(trimmed.to_owned()) {
            return Err("invalid-gatekeeper-ci-admission-context".to_owned());
        }
    }
    let mut expected_set = extract_workflow_job_names(ci_yml);
    expected_set.extend(extract_workflow_job_names(pr_metadata_yml));
    if configured_set != expected_set {
        return Err("gatekeeper-ci-admission-drift".to_owned());
    }
    let parsed = crate::evidence::parse_json_strict(ruleset_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let required_checks = validate_ruleset_invariants(
        &parsed,
        &gatekeeper_policy.allowed_ruleset_source_type,
        &gatekeeper_policy.required_check_context,
        gatekeeper_policy.expected_app_id,
    )?;
    for context in &configured_set {
        require_ruleset_status_check(
            required_checks,
            context,
            GITHUB_ACTIONS_INTEGRATION_ID,
            "missing-required-ci-admission-status-check",
            "invalid-ci-admission-status-check-integration-id",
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

fn civil_from_unix_days(days_since_epoch: i64) -> (u32, u32, u32) {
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

fn current_utc_date() -> Result<(u32, u32, u32), String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system-clock-before-unix-epoch".to_owned())?
        .as_secs();
    let days = i64::try_from(secs / 86_400).map_err(|_| "system-clock-overflow".to_owned())?;
    Ok(civil_from_unix_days(days))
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
    risk: Option<String>,
    compensating_controls: Option<Vec<String>>,
    review_by: Option<String>,
}

fn finalize_governance_exception(
    draft: GovernanceExceptionDraft,
    repo_root: &Path,
    registered_roles: &BTreeSet<String>,
    seen_ids: &mut BTreeSet<String>,
    today_utc: (u32, u32, u32),
) -> Result<(), String> {
    let id = draft
        .id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-governance-exception".to_owned())?;
    if !seen_ids.insert(id) {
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
        if trimmed.is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || !repo_root.join(path).exists()
        {
            return Err("missing-governance-exception-scope-path".to_owned());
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
    Ok(())
}

/// Validate `governance/exceptions.toml` schema, unique IDs, recognized status, registered
/// owner role, existing scope paths, non-empty compensating controls, and non-overdue review dates.
pub(crate) fn validate_governance_exceptions(
    repo_root: &Path,
    exceptions_toml: &str,
    identities_toml: &str,
    today_utc: (u32, u32, u32),
) -> Result<(), String> {
    let registered_roles: BTreeSet<String> =
        extract_toml_array(identities_toml, "roles", "registered")
            .map(|arr| parse_string_list(&arr))
            .unwrap_or_default()
            .into_iter()
            .collect();
    let mut schema_version_ok = false;
    let mut current: Option<GovernanceExceptionDraft> = None;
    let mut seen_ids = BTreeSet::new();
    let mut active_array_key: Option<String> = None;
    let mut active_array_buf = String::new();

    for raw_line in exceptions_toml.lines() {
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(arr_key) = active_array_key.clone() {
            active_array_buf.push(' ');
            active_array_buf.push_str(trimmed);
            if trimmed.ends_with(']') {
                let items = parse_string_list(&active_array_buf);
                let Some(draft) = current.as_mut() else {
                    return Err("malformed-governance-exception".to_owned());
                };
                match arr_key.as_str() {
                    "scope" => draft.scope = Some(items),
                    "compensating_controls" => draft.compensating_controls = Some(items),
                    _ => return Err("malformed-governance-exception".to_owned()),
                }
                active_array_key = None;
                active_array_buf.clear();
            }
            continue;
        }
        if trimmed == "[[exceptions]]" {
            if let Some(prev) = current.take() {
                finalize_governance_exception(
                    prev,
                    repo_root,
                    &registered_roles,
                    &mut seen_ids,
                    today_utc,
                )?;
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
            "id" | "status" | "owner" | "risk" | "review_by" => {
                let Some(unquoted) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                    return Err("malformed-governance-exception".to_owned());
                };
                let slot = match key {
                    "id" => &mut draft.id,
                    "status" => &mut draft.status,
                    "owner" => &mut draft.owner,
                    "risk" => &mut draft.risk,
                    "review_by" => &mut draft.review_by,
                    _ => return Err("malformed-governance-exception".to_owned()),
                };
                if slot.is_some() {
                    return Err("malformed-governance-exception".to_owned());
                }
                *slot = Some(unquoted.to_owned());
            }
            "scope" | "compensating_controls" => {
                if !val.starts_with('[') {
                    return Err("malformed-governance-exception".to_owned());
                }
                let already_set = match key {
                    "scope" => draft.scope.is_some(),
                    _ => draft.compensating_controls.is_some(),
                };
                if already_set {
                    return Err("malformed-governance-exception".to_owned());
                }
                if val.ends_with(']') {
                    let items = parse_string_list(val);
                    if key == "scope" {
                        draft.scope = Some(items);
                    } else {
                        draft.compensating_controls = Some(items);
                    }
                } else {
                    active_array_key = Some(key.to_owned());
                    active_array_buf.clear();
                    active_array_buf.push_str(val);
                }
            }
            _ => return Err("malformed-governance-exception".to_owned()),
        }
    }
    if active_array_key.is_some() || !schema_version_ok {
        return Err("malformed-governance-exception".to_owned());
    }
    if let Some(last) = current {
        finalize_governance_exception(
            last,
            repo_root,
            &registered_roles,
            &mut seen_ids,
            today_utc,
        )?;
    }
    Ok(())
}

const CUSTODY_SEAL_GATE_CRATE: &str = "munio-contracts";
const CUSTODY_SEAL_GATE_FEATURE: &str = "custody-seal-gate";

fn parse_custody_seal_gate_allowlist(gates_toml: &str) -> Result<BTreeSet<String>, String> {
    let array_body = extract_toml_array(gates_toml, "gates.custody_seal_gate", "allowed_crates")
        .ok_or_else(|| "missing-custody-seal-gate-policy".to_owned())?;
    let trimmed = array_body.trim();
    if trimmed.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut raw_items: Vec<&str> = trimmed.split(',').collect();
    if raw_items.last().is_some_and(|tail| tail.trim().is_empty()) {
        raw_items.pop();
    }
    let mut allowed = BTreeSet::new();
    for item in raw_items {
        let name = unquote_toml_string(item.trim())
            .ok_or_else(|| "invalid-custody-seal-gate-allowlist".to_owned())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || name == CUSTODY_SEAL_GATE_CRATE
            || !allowed.insert(name.to_owned())
        {
            return Err("invalid-custody-seal-gate-allowlist".to_owned());
        }
    }
    Ok(allowed)
}

struct MetadataDependency<'a> {
    name: &'a str,
    rename: Option<&'a str>,
    features: Vec<&'a str>,
    uses_default_features: bool,
    optional: bool,
}

struct MetadataPackage<'a> {
    name: &'a str,
    manifest_path: Option<&'a str>,
    features: BTreeMap<&'a str, Vec<&'a str>>,
    dependencies: Vec<MetadataDependency<'a>>,
}

fn parse_json_string_array(val: &crate::evidence::JsonValue) -> Result<Vec<&str>, String> {
    let crate::evidence::JsonValue::Array(items) = val else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let crate::evidence::JsonValue::String(s) = item else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        out.push(s.as_str());
    }
    Ok(out)
}

fn parse_cargo_metadata_packages(
    parsed: &crate::evidence::JsonValue,
) -> Result<Vec<MetadataPackage<'_>>, String> {
    use crate::evidence::JsonValue;

    let JsonValue::Object(root) = parsed else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let Some(JsonValue::Array(raw_packages)) = root.get("packages") else {
        return Err("invalid-cargo-metadata-json".to_owned());
    };
    let mut packages = Vec::with_capacity(raw_packages.len());
    for raw_pkg in raw_packages {
        let JsonValue::Object(pkg_obj) = raw_pkg else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let Some(JsonValue::String(name)) = pkg_obj.get("name") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        if name.is_empty() {
            return Err("invalid-cargo-metadata-json".to_owned());
        }
        let manifest_path = match pkg_obj.get("manifest_path") {
            None => None,
            Some(JsonValue::String(path)) if !path.is_empty() => Some(path.as_str()),
            _ => return Err("invalid-cargo-metadata-json".to_owned()),
        };
        let Some(JsonValue::Object(raw_features)) = pkg_obj.get("features") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let mut features = BTreeMap::new();
        for (feat_name, feat_targets) in raw_features {
            features.insert(feat_name.as_str(), parse_json_string_array(feat_targets)?);
        }
        let Some(JsonValue::Array(raw_deps)) = pkg_obj.get("dependencies") else {
            return Err("invalid-cargo-metadata-json".to_owned());
        };
        let mut dependencies = Vec::with_capacity(raw_deps.len());
        for raw_dep in raw_deps {
            let JsonValue::Object(dep_obj) = raw_dep else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let Some(JsonValue::String(dep_name)) = dep_obj.get("name") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let rename = match dep_obj.get("rename") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(r)) if !r.is_empty() => Some(r.as_str()),
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let Some(raw_dep_features) = dep_obj.get("features") else {
                return Err("invalid-cargo-metadata-json".to_owned());
            };
            let uses_default_features = match dep_obj.get("uses_default_features") {
                None => true,
                Some(JsonValue::Bool(enabled)) => *enabled,
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            let optional = match dep_obj.get("optional") {
                None => false,
                Some(JsonValue::Bool(is_opt)) => *is_opt,
                _ => return Err("invalid-cargo-metadata-json".to_owned()),
            };
            dependencies.push(MetadataDependency {
                name: dep_name.as_str(),
                rename,
                features: parse_json_string_array(raw_dep_features)?,
                uses_default_features,
                optional,
            });
        }
        packages.push(MetadataPackage {
            name: name.as_str(),
            manifest_path,
            features,
            dependencies,
        });
    }
    Ok(packages)
}

fn dep_enables_gate(dep: &MetadataDependency<'_>, gate_features: &BTreeSet<(&str, &str)>) -> bool {
    dep.features
        .iter()
        .any(|feat| gate_features.contains(&(dep.name, *feat)))
        || (dep.uses_default_features && gate_features.contains(&(dep.name, "default")))
}

fn feature_target_enables_gate(
    pkg: &MetadataPackage<'_>,
    target: &str,
    gate_features: &BTreeSet<(&str, &str)>,
) -> bool {
    if let Some((lhs, rhs)) = target.split_once('/') {
        let conditional = lhs.ends_with('?');
        let dep_key = lhs.strip_suffix('?').unwrap_or(lhs);
        return pkg.dependencies.iter().any(|dep| {
            dep.rename.unwrap_or(dep.name) == dep_key
                && (gate_features.contains(&(dep.name, rhs))
                    || (!conditional && dep.optional && dep_enables_gate(dep, gate_features)))
        });
    }
    if let Some(dep_key) = target.strip_prefix("dep:") {
        return pkg.dependencies.iter().any(|dep| {
            dep.rename.unwrap_or(dep.name) == dep_key && dep_enables_gate(dep, gate_features)
        });
    }
    if gate_features.contains(&(pkg.name, target)) {
        return true;
    }
    pkg.dependencies.iter().any(|dep| {
        dep.optional
            && dep.rename.unwrap_or(dep.name) == target
            && dep_enables_gate(dep, gate_features)
    })
}

/// Enforce `[gates.custody_seal_gate].allowed_crates` against the workspace Cargo metadata graph.
///
/// Computes gate-enabling features to a fixed point across the entire workspace package graph
/// (including local feature aliases, dependency feature lists, enabled default features, optional
/// dependency activation via `dep:` or implicit optional-dep features, renamed dependencies, and
/// explicit or conditional feature forwards `dep/feat` and `dep?/feat`).
///
/// Fails closed if `munio-contracts` enables `custody-seal-gate` in `default` (directly or via
/// aliases) or if any workspace crate not explicitly listed in `allowed_crates` activates any
/// gate-enabling feature directly or through an allowlisted intermediary.
pub(crate) fn validate_custody_seal_gate_allowlist(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let allowed_crates = parse_custody_seal_gate_allowlist(gates_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let packages = parse_cargo_metadata_packages(&parsed)?;
    let contracts_pkg = packages
        .iter()
        .find(|pkg| pkg.name == CUSTODY_SEAL_GATE_CRATE)
        .ok_or_else(|| "missing-munio-contracts-package".to_owned())?;
    if !contracts_pkg
        .features
        .contains_key(CUSTODY_SEAL_GATE_FEATURE)
    {
        return Err("missing-custody-seal-gate-feature".to_owned());
    }

    let mut gate_features: BTreeSet<(&str, &str)> = BTreeSet::new();
    gate_features.insert((CUSTODY_SEAL_GATE_CRATE, CUSTODY_SEAL_GATE_FEATURE));
    let max_passes: usize = packages.iter().map(|pkg| pkg.features.len()).sum();
    for _ in 0..max_passes {
        for pkg in &packages {
            for (&feat_name, targets) in &pkg.features {
                if targets
                    .iter()
                    .any(|target| feature_target_enables_gate(pkg, target, &gate_features))
                {
                    gate_features.insert((pkg.name, feat_name));
                }
            }
        }
    }
    if gate_features.contains(&(CUSTODY_SEAL_GATE_CRATE, "default")) {
        return Err("custody-seal-gate-enabled-by-default".to_owned());
    }

    for pkg in &packages {
        if pkg.name == CUSTODY_SEAL_GATE_CRATE {
            continue;
        }
        let enables_gate = pkg
            .dependencies
            .iter()
            .any(|dep| dep_enables_gate(dep, &gate_features))
            || pkg
                .features
                .keys()
                .any(|feat_name| gate_features.contains(&(pkg.name, *feat_name)));
        if enables_gate && !allowed_crates.contains(pkg.name) {
            return Err("unauthorized-custody-seal-gate-enabler".to_owned());
        }
    }
    Ok(())
}

fn is_rust_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn strip_rust_block_comment(rest: &str) -> Option<&str> {
    let mut tail = rest.strip_prefix("/*")?;
    let mut depth: usize = 1;
    while depth > 0 {
        if let Some(after_open) = tail.strip_prefix("/*") {
            depth = depth.saturating_add(1);
            tail = after_open;
        } else if let Some(after_close) = tail.strip_prefix("*/") {
            depth -= 1;
            tail = after_close;
        } else {
            let mut chars = tail.chars();
            if chars.next().is_none() {
                return Some("");
            }
            tail = chars.as_str();
        }
    }
    Some(tail)
}

fn strip_rust_raw_string(rest: &str) -> Option<&str> {
    let after_prefix = rest
        .strip_prefix("br")
        .or_else(|| rest.strip_prefix("cr"))
        .or_else(|| rest.strip_prefix('r'))?;
    let hashes = after_prefix.bytes().take_while(|&b| b == b'#').count();
    let after_open = after_prefix[hashes..].strip_prefix('"')?;
    let mut closing = String::with_capacity(hashes + 1);
    closing.push('"');
    for _ in 0..hashes {
        closing.push('#');
    }
    Some(after_open.split_once(&closing).map_or("", |(_, tail)| tail))
}

fn strip_rust_quoted_string(rest: &str) -> Option<&str> {
    let mut tail = rest
        .strip_prefix("b\"")
        .or_else(|| rest.strip_prefix("c\""))
        .or_else(|| rest.strip_prefix('"'))?;
    loop {
        let Some(pos) = tail.find(['\\', '"']) else {
            return Some("");
        };
        let from = &tail[pos..];
        if let Some(after_quote) = from.strip_prefix('"') {
            return Some(after_quote);
        }
        let mut chars = from[1..].chars();
        let _ = chars.next();
        tail = chars.as_str();
    }
}

fn strip_rust_char_literal(rest: &str) -> Option<&str> {
    let after_quote = rest
        .strip_prefix("b'")
        .or_else(|| rest.strip_prefix('\''))?;
    if let Some(after_slash) = after_quote.strip_prefix('\\') {
        let mut chars = after_slash.chars();
        let _ = chars.next()?;
        let (_, tail) = chars.as_str().split_once('\'')?;
        return Some(tail);
    }
    let mut chars = after_quote.chars();
    let _ = chars.next()?;
    chars.as_str().strip_prefix('\'')
}

/// Returns `true` if Rust source code contains an unquoted, uncommented identifier reference to
/// `ASSERTED_SEAL` or `seal_with_assertion` (including `r#` raw identifiers).
pub(crate) fn rust_source_uses_custody_seal_construction(source: &str) -> bool {
    let mut rest = source;
    while !rest.is_empty() {
        if let Some(after_slashes) = rest.strip_prefix("//") {
            rest = after_slashes.split_once('\n').map_or("", |(_, tail)| tail);
            continue;
        }
        if let Some(after_comment) = strip_rust_block_comment(rest) {
            rest = after_comment;
            continue;
        }
        if let Some(after_raw) = strip_rust_raw_string(rest) {
            rest = after_raw;
            continue;
        }
        if let Some(after_str) = strip_rust_quoted_string(rest) {
            rest = after_str;
            continue;
        }
        if let Some(after_char) = strip_rust_char_literal(rest) {
            rest = after_char;
            continue;
        }
        if let Some(after_raw_ident) = rest.strip_prefix("r#") {
            let ident_len = after_raw_ident
                .bytes()
                .take_while(|&b| is_rust_ident_byte(b))
                .count();
            if matches!(
                &after_raw_ident[..ident_len],
                "ASSERTED_SEAL" | "seal_with_assertion"
            ) {
                return true;
            }
            rest = &after_raw_ident[ident_len..];
            continue;
        }
        if rest
            .as_bytes()
            .first()
            .is_some_and(|&b| is_rust_ident_byte(b))
        {
            let ident_len = rest.bytes().take_while(|&b| is_rust_ident_byte(b)).count();
            if matches!(&rest[..ident_len], "ASSERTED_SEAL" | "seal_with_assertion") {
                return true;
            }
            rest = &rest[ident_len..];
            continue;
        }
        let mut chars = rest.chars();
        let _ = chars.next();
        rest = chars.as_str();
    }
    false
}

fn scan_crate_dir_for_custody_seal_usage(dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-custody-seal-source-dir".to_owned())?;
        let path = entry.path();
        if file_type.is_symlink() {
            return Err("symlink-in-custody-seal-source-scan".to_owned());
        }
        if file_type.is_dir() {
            if entry.file_name() == "target" {
                continue;
            }
            scan_crate_dir_for_custody_seal_usage(&path)?;
        } else if file_type.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
        {
            let content = fs::read_to_string(&path)
                .map_err(|_| "unreadable-custody-seal-source-file".to_owned())?;
            if rust_source_uses_custody_seal_construction(&content) {
                return Err("unauthorized-custody-seal-source-usage".to_owned());
            }
        }
    }
    Ok(())
}

/// Enforce workspace source-usage restriction for custody seal construction alongside
/// [`validate_custody_seal_gate_allowlist`].
///
/// Because Cargo unifies enabled features across a workspace build, a non-allowlisted workspace
/// crate could otherwise observe `AssertedCustodySeal::ASSERTED_SEAL` whenever an allowlisted
/// crate activates `custody-seal-gate`. This check scans all Rust source files belonging to
/// workspace crates outside `munio-contracts` and `[gates.custody_seal_gate].allowed_crates` and
/// fails closed on any unquoted, uncommented reference to `ASSERTED_SEAL` or
/// `seal_with_assertion`.
pub(crate) fn validate_custody_seal_source_usage(
    gates_toml: &str,
    cargo_metadata_json: &str,
) -> Result<(), String> {
    let allowed_crates = parse_custody_seal_gate_allowlist(gates_toml)?;
    let parsed = crate::evidence::parse_json_strict(cargo_metadata_json)
        .map_err(|_| "invalid-cargo-metadata-json".to_owned())?;
    let packages = parse_cargo_metadata_packages(&parsed)?;
    for pkg in &packages {
        if pkg.name == CUSTODY_SEAL_GATE_CRATE || allowed_crates.contains(pkg.name) {
            continue;
        }
        let Some(manifest_path) = pkg.manifest_path else {
            return Err("missing-package-manifest-path".to_owned());
        };
        let Some(pkg_dir) = Path::new(manifest_path).parent() else {
            return Err("invalid-package-manifest-path".to_owned());
        };
        if pkg_dir.as_os_str().is_empty() {
            return Err("invalid-package-manifest-path".to_owned());
        }
        scan_crate_dir_for_custody_seal_usage(pkg_dir)?;
    }
    Ok(())
}

/// Validate `[gates.kani_proofs]` schema and its retired zero cover-witness exemption policy.
pub(crate) fn validate_kani_gate_policy(gates_toml: &str) -> Result<(), String> {
    let _ = crate::evidence::parse_kani_gate_config(gates_toml)?;
    Ok(())
}

/// Execute all governance policy checks against `repo_root`.
pub(crate) fn run_policy_check(repo_root: &Path) -> Result<(), String> {
    let deny_toml = read_text(repo_root, "deny.toml")?;
    let cargo_config = read_text(repo_root, ".cargo/config.toml")?;
    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let identities_toml = read_text(repo_root, "governance/identities.toml")?;
    let gatekeeper_toml = read_text(repo_root, "governance/gatekeeper.toml")?;
    let exceptions_toml = read_text(repo_root, "governance/exceptions.toml")?;
    let ruleset_json = read_text(repo_root, ".github/rulesets/branches.json")?;
    let ci_yml = read_text(repo_root, ".github/workflows/ci.yml")?;
    let pr_metadata_yml = read_text(repo_root, ".github/workflows/pr-metadata.yml")?;

    validate_deny_bans(&deny_toml)?;
    validate_cooldown_projection(&cargo_config, &gates_toml)?;
    validate_release_provenance(&gatekeeper_toml)?;
    let gatekeeper_policy = crate::evidence::parse_gatekeeper_policy(&gatekeeper_toml)?;
    let identity_registry = crate::evidence::parse_identity_registry(&identities_toml)?;
    let today_utc = current_utc_date()?;
    validate_registered_roles(&gates_toml, &identities_toml)?;
    validate_kani_gate_policy(&gates_toml)?;
    validate_pr_hygiene_gates_for_policy(
        &gates_toml,
        &ruleset_json,
        &gatekeeper_policy,
        &identity_registry,
    )?;
    validate_ci_workflow_bindings(&gates_toml, &ci_yml, &pr_metadata_yml)?;
    validate_gatekeeper_ci_admission(
        &gatekeeper_toml,
        &ci_yml,
        &pr_metadata_yml,
        &ruleset_json,
        &gatekeeper_policy,
    )?;
    validate_gate_network_declarations(&gates_toml)?;
    let cargo_metadata_json = crate::quality::read_workspace_cargo_metadata(repo_root)?;
    validate_custody_seal_gate_allowlist(&gates_toml, &cargo_metadata_json)?;
    validate_custody_seal_source_usage(&gates_toml, &cargo_metadata_json)?;
    validate_governance_exceptions(repo_root, &exceptions_toml, &identities_toml, today_utc)?;
    validate_adr_presence(repo_root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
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
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!("munio-policy-adr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _guard = TempDirGuard(base.clone());
        fs::create_dir_all(base.join("docs/decisions")).map_err(|e| e.to_string())?;
        assert!(validate_adr_presence(&base).is_err());

        for rel in REQUIRED_ADRS {
            fs::write(base.join(rel), "# ADR\n").map_err(|e| e.to_string())?;
        }
        assert_eq!(validate_adr_presence(&base), Ok(()));

        fs::write(base.join(REQUIRED_ADRS[0]), "   \n").map_err(|e| e.to_string())?;
        assert!(validate_adr_presence(&base).is_err());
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
        let reordered = r#"{"enforcement":"active","target":"branch","source_type":"Repository","bypass_actors":[],"conditions":{"ref_name":{"exclude":[],"include":["refs/heads/main"]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"parameters":{"required_status_checks":[{"integration_id":5978459,"context":"munio/gatekeeper"}],"strict_required_status_checks_policy":true},"type":"required_status_checks"}]}"#;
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
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-git-range\"]
operand_source = \"github.event.pull_request.base.sha..github.event.pull_request.head.sha\"
required_at = [\"every-change\"]

[gates.pr_metadata_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-text-stdin\"]
stdin_source = \"github.event.pull_request.title+body\"
required_at = [\"every-change\"]
";
        let valid_ruleset = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"munio/gatekeeper","integration_id":5978459},{"context":"Pull Request Neutrality","integration_id":15368},{"context":"Pull Request Metadata Neutrality","integration_id":15368}]}}]}"#;
        assert_eq!(
            validate_pr_hygiene_gates(valid_gates, valid_ruleset),
            Ok(())
        );
        // Reordered keys in compare_ruleset_snapshot pass structural AST equality.
        let reordered_ruleset = r#"{"enforcement":"active","target":"branch","source_type":"Repository","conditions":{"ref_name":{"exclude":[],"include":["refs/heads/main"]}},"bypass_actors":[],"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"parameters":{"required_status_checks":[{"integration_id":5978459,"context":"munio/gatekeeper"},{"integration_id":15368,"context":"Pull Request Neutrality"},{"integration_id":15368,"context":"Pull Request Metadata Neutrality"}],"strict_required_status_checks_policy":true},"type":"required_status_checks"}]}"#;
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
            Err("missing-pr-hygiene-gate".to_owned())
        );
        let bad_cmd = valid_gates.replace("--check-git-range", "--wrong-flag");
        assert_eq!(
            validate_pr_hygiene_gates(&bad_cmd, valid_ruleset),
            Err("invalid-pr-hygiene-gate-command".to_owned())
        );
        let bad_rules_path = valid_gates.replace("ci/hygiene-rules.toml", "other.toml");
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
        let misplaced_ctx = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"description":"{\"context\":\"Pull Request Neutrality\"}","rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"}]}"#;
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
    fn ci_workflow_bindings_detect_renamed_jobs_weakened_commands_and_missing_events() {
        let valid_gates = "\
[gates.pr_tree_and_commits_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-git-range\"]
status_context = \"Pull Request Neutrality\"
[gates.pr_metadata_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-text-stdin\"]
status_context = \"Pull Request Metadata Neutrality\"
";
        let valid_ci = "\
name: CI
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, synchronize, reopened]
  push:
    branches: [\"main\"]
jobs:

  pr-neutrality:
    name: Pull Request Neutrality
    if: github.event_name == 'pull_request'
    continue-on-error: false
    steps:
      - name: Check neutrality
        continue-on-error: false
        env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          set -euo pipefail
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"
  other:
    name: Other Job
    steps:
      - run: echo ok
";
        let valid_meta = "\
name: PR Metadata Hygiene
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, edited, synchronize, reopened]
jobs:
  pr-metadata-neutrality:
    name: Pull Request Metadata Neutrality
    steps:
      - env:
          PR_TITLE: ${{ github.event.pull_request.title }}
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          set -euo pipefail
          printf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" \\
            | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin
";
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, valid_meta),
            Ok(())
        );
        // Single-line `run:` with `&&` also works when pipefail is active.
        let single_line_meta = valid_meta.replace(
            "        run: |\n          set -euo pipefail\n          printf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" \\\n            | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin\n",
            "        run: set -o pipefail && printf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin\n",
        );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &single_line_meta),
            Ok(())
        );
        // Renamed job in ci.yml fails closed.
        let renamed_ci = valid_ci.replace("Pull Request Neutrality", "Renamed Hygiene");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &renamed_ci, valid_meta),
            Err("missing-ci-hygiene-job".to_owned())
        );
        // Weakened command or missing SHA binding in ci.yml fails closed.
        let weakened_ci = valid_ci.replace("--check-git-range", "--check-text");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &weakened_ci, valid_meta),
            Err("ci-hygiene-job-drift".to_owned())
        );
        let missing_sha_ci = valid_ci.replace("github.event.pull_request.head.sha", "github.sha");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &missing_sha_ci, valid_meta),
            Err("ci-hygiene-job-drift".to_owned())
        );
        // Commented-out command, inert echo text, unused SHA bindings, disabling conditions,
        // and failure suppression in ci.yml all fail closed.
        for bad_ci in [
            valid_ci.replace(
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range",
                "          # cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range",
            ),
            valid_ci.replace(
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range",
                "          echo \"cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range\"",
            ),
            valid_ci.replace("\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"", "\"HEAD~1..HEAD\""),
            valid_ci.replace("\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"", "\"${PR_BASE_SHA}..HEAD\""),
            valid_ci.replace(
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
                "",
            ),
            valid_ci.replace("github.event.pull_request.base.sha", "github.sha"),
            valid_ci.replace("if: github.event_name == 'pull_request'", "if: false"),
            valid_ci.replace("    continue-on-error: false", "    continue-on-error: true"),
            valid_ci.replace(
                "        continue-on-error: false",
                "        continue-on-error: true",
            ),
            valid_ci.replace(
                "        continue-on-error: false",
                "        if: false",
            ),
            valid_ci.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\" || true",
            ),
            valid_ci.replace(
                "set -euo pipefail",
                "set +e",
            ),
            valid_ci.replace(
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
                "          ! cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
            ),
            valid_ci.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"; true",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, &bad_ci, valid_meta),
                Err("ci-hygiene-job-drift".to_owned()),
                "expected ci-hygiene-job-drift for:\n{bad_ci}"
            );
        }
        // Missing pull_request event in ci.yml fails closed.
        let missing_ci_ev = valid_ci.replace(
            "types: [opened, synchronize, reopened]",
            "types: [opened, reopened]",
        );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &missing_ci_ev, valid_meta),
            Err("missing-ci-pr-trigger-events".to_owned())
        );
        // Renamed job in pr-metadata.yml fails closed.
        let renamed_meta = valid_meta.replace("Pull Request Metadata Neutrality", "Metadata Check");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &renamed_meta),
            Err("missing-pr-metadata-hygiene-job".to_owned())
        );
        // Weakened command, unused env bindings, inert text, missing pipefail, disabling
        // conditions, and failure suppression in pr-metadata.yml all fail closed.
        for bad_meta in [
            valid_meta.replace("--check-text-stdin", ""),
            valid_meta.replace("github.event.pull_request.body", "unused"),
            valid_meta.replace("\"$PR_TITLE\" \"$PR_BODY\"", "\"static\" \"text\""),
            valid_meta.replace("          set -euo pipefail\n", ""),
            valid_meta.replace("set -euo pipefail", "set +o pipefail"),
            valid_meta.replace(
                "    steps:",
                "    if: false\n    steps:",
            ),
            valid_meta.replace(
                "    steps:",
                "    continue-on-error: true\n    steps:",
            ),
            valid_meta.replace(
                "      - env:",
                "      - if: false\n        env:",
            ),
            valid_meta.replace(
                "      - env:",
                "      - continue-on-error: true\n        env:",
            ),
            valid_meta.replace(
                "--check-text-stdin",
                "--check-text-stdin || true",
            ),
            valid_meta.replace(
                "            | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
                "            # | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            ),
            valid_meta.replace(
                "printf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" \\\n            | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
                "echo \"cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin\"",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, valid_ci, &bad_meta),
                Err("pr-metadata-hygiene-job-drift".to_owned()),
                "expected pr-metadata-hygiene-job-drift for:\n{bad_meta}"
            );
        }
        // Missing `edited` trigger in pr-metadata.yml fails closed.
        let missing_edited = valid_meta.replace(
            "types: [opened, edited, synchronize, reopened]",
            "types: [opened, synchronize, reopened]",
        );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &missing_edited),
            Err("missing-pr-metadata-edited-trigger".to_owned())
        );

        // A step key at indent 8 after a `run: |` block terminates the block scalar.
        let key_after_run_block = format!("{valid_meta}        if: false\n");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &key_after_run_block),
            Err("pr-metadata-hygiene-job-drift".to_owned())
        );

        // Direct checks for comment stripping and shell statement parsing edge cases.
        assert_eq!(
            strip_comment_outside_quotes("echo 'a \" # kept' # dropped"),
            "echo 'a \" # kept' "
        );
        assert_eq!(
            strip_comment_outside_quotes("echo \"a ' # kept\" # dropped"),
            "echo \"a ' # kept\" "
        );
        assert_eq!(
            strip_comment_outside_quotes("foo#bar # dropped"),
            "foo#bar "
        );
        assert_eq!(strip_comment_outside_quotes("# full comment"), "");
        assert_eq!(
            parse_shell_statements("printf 'a\"b;c&&d' && echo \"x'y;z\""),
            Ok(vec![
                "printf 'a\"b;c&&d'".to_owned(),
                "echo \"x'y;z\"".to_owned(),
            ])
        );
        assert_eq!(
            parse_shell_statements("echo a; echo b"),
            Ok(vec!["echo a".to_owned(), "echo b".to_owned()])
        );
        assert_eq!(parse_shell_statements("echo ok \\"), Err(()));
        assert_eq!(parse_shell_statements("! echo ok"), Err(()));
        assert_eq!(parse_shell_statements("echo ok; true"), Err(()));
        assert_eq!(parse_shell_statements("echo ok; :"), Err(()));
        assert_eq!(parse_shell_statements("echo ok; exit 0"), Err(()));
        assert_eq!(parse_shell_statements("set +e; echo ok"), Err(()));
        assert_eq!(parse_shell_statements("set +o pipefail; echo ok"), Err(()));
        assert_eq!(parse_shell_statements("echo ok; set +e"), Err(()));
        assert_eq!(parse_shell_statements("echo ok; set +o pipefail"), Err(()));
        assert_eq!(
            parse_yaml_kv_strict(": missing-key"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("'single'"),
            Ok("single".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("\"double\""),
            Ok("double".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("'unclosed"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("\"unclosed"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("&anchor"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("\"if\": false"),
            Ok(Some(("if".to_owned(), "false")))
        );
        assert_eq!(
            parse_yaml_kv_strict("'continue-on-error': true"),
            Ok(Some(("continue-on-error".to_owned(), "true")))
        );
        assert_eq!(
            parse_yaml_kv_strict("\"bad\\nkey\": true"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("<<: *base"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("key: &anchor"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("key: { a: 1 }"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("key: ${{ github.event.pull_request.title }}"),
            Ok(Some((
                "key".to_owned(),
                "${{ github.event.pull_request.title }}"
            )))
        );

        // YAML block-sequence `pull_request.types` and `branches` are parsed equivalently to inline flow syntax.
        let block_seq_meta = valid_meta
            .replace("branches: [\"main\"]", "branches:\n      - main")
            .replace(
                "types: [opened, edited, synchronize, reopened]",
                "types:\n      - opened\n      - edited\n      - synchronize\n      - reopened",
            );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &block_seq_meta),
            Ok(())
        );
        let block_seq_yaml = "on:\n  pull_request:\n    branches:\n      - \"main\"\n    types:\n      - opened\n      - \"synchronize\"\n  push:\n    branches: [main]\n";
        let parsed_pr = parse_workflow_top_level_and_pull_request(block_seq_yaml);
        assert_eq!(
            parsed_pr,
            Ok(PullRequestTrigger {
                branches: Some(vec!["main".to_owned()]),
                types: Some(vec!["opened".to_owned(), "synchronize".to_owned()]),
            })
        );

        // Bare `-` step item line followed by indented step properties is parsed equivalently.
        let bare_dash_meta = valid_meta.replace("      - env:\n", "      -\n        env:\n");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &bare_dash_meta),
            Ok(())
        );

        // Quoted YAML keys, execution modifiers, trigger filters, duplicate keys, tabs, and
        // multi-document/anchor constructs must fail closed on both CI and PR metadata workflows.
        for (bad_ci, expected_err) in [
            (
                valid_ci.replace(
                    "    continue-on-error: false\n",
                    "    \"continue-on-error\": true\n",
                ),
                "ci-hygiene-job-drift",
            ),
            (
                valid_ci.replace(
                    "    if: github.event_name == 'pull_request'\n",
                    "    'if': false\n",
                ),
                "ci-hygiene-job-drift",
            ),
            (
                valid_ci.replace(
                    "        continue-on-error: false\n",
                    "        \"continue-on-error\": true\n",
                ),
                "ci-hygiene-job-drift",
            ),
            (
                valid_ci.replace(
                    "      - name: Check neutrality\n",
                    "      - name: Checkout\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        if: false\n      - name: Check neutrality\n",
                ),
                "ci-hygiene-job-drift",
            ),
            (
                valid_ci.replace(
                    "        env:\n",
                    "        shell: sh\n        env:\n",
                ),
                "unsupported-hygiene-step-property",
            ),
            (
                valid_ci.replace(
                    "        env:\n",
                    "        working-directory: /tmp\n        env:\n",
                ),
                "unsupported-hygiene-step-property",
            ),
            (
                valid_ci.replace(
                    "        env:\n",
                    "        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        env:\n",
                ),
                "unsupported-hygiene-step-property",
            ),
            (
                valid_ci.replace(
                    "        env:\n",
                    "        with:\n          fetch-depth: 0\n        env:\n",
                ),
                "unsupported-hygiene-step-property",
            ),
            (
                valid_ci.replace(
                    "          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n",
                    "          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n          PATH: /tmp/evil\n",
                ),
                "ci-hygiene-job-drift",
            ),
            (
                valid_ci.replace(
                    "    steps:\n",
                    "    defaults:\n      run:\n        shell: sh\n    steps:\n",
                ),
                "unsupported-hygiene-job-property",
            ),
            (
                valid_ci.replace(
                    "    steps:\n",
                    "    container: alpine:3.20\n    steps:\n",
                ),
                "unsupported-hygiene-job-property",
            ),
            (
                valid_ci.replace(
                    "    steps:\n",
                    "    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n    steps:\n",
                ),
                "unsupported-hygiene-job-property",
            ),
            (
                valid_ci.replace(
                    "    steps:\n",
                    "    env:\n      RUSTFLAGS: --version\n    steps:\n",
                ),
                "unsupported-hygiene-job-property",
            ),
            (
                format!("defaults:\n  run:\n    shell: sh\n{valid_ci}"),
                "unsupported-workflow-property",
            ),
            (
                format!("env:\n  PATH: /tmp\n{valid_ci}"),
                "unsupported-workflow-property",
            ),
            (
                valid_ci.replace("branches: [\"main\"]", "branches: [\"release\"]"),
                "invalid-ci-pr-branch-filter",
            ),
            (
                valid_ci.replace(
                    "    branches: [\"main\"]\n",
                    "    branches: [\"main\"]\n    paths:\n      - \"src/**\"\n",
                ),
                "unsupported-pr-trigger-property",
            ),
            (
                valid_ci.replace(
                    "    branches: [\"main\"]\n",
                    "    branches: [\"main\"]\n    \"paths-ignore\": [\"docs/**\"]\n",
                ),
                "unsupported-pr-trigger-property",
            ),
            (
                valid_ci.replace(
                    "    branches: [\"main\"]\n",
                    "    branches-ignore: [\"main\"]\n",
                ),
                "unsupported-pr-trigger-property",
            ),
            (
                valid_ci.replace(
                    "    types: [opened, synchronize, reopened]\n",
                    "    types: [opened, reopened]\n",
                ),
                "missing-ci-pr-trigger-events",
            ),
            (
                format!("---\n{valid_ci}"),
                "unsupported-workflow-yaml",
            ),
            (
                valid_ci.replace("  pr-neutrality:", "\tpr-neutrality:"),
                "unsupported-workflow-yaml",
            ),
            (
                valid_ci.replace(
                    "        run: |\n",
                    "        run: |2\n",
                ),
                "unsupported-workflow-yaml",
            ),
            (
                valid_ci.replace(
                    "  other:\n    name: Other Job\n",
                    "  other:\n    name: Pull Request Neutrality\n",
                ),
                "duplicate-hygiene-job",
            ),
            (
                valid_ci.replace(
                    "  other:\n",
                    "  pr-neutrality:\n",
                ),
                "duplicate-workflow-yaml-key",
            ),
            (
                valid_ci.replace(
                    "          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n",
                    "          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n",
                ),
                "duplicate-workflow-yaml-key",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, &bad_ci, valid_meta),
                Err(expected_err.to_owned()),
                "expected {expected_err} for:\n{bad_ci}"
            );
        }
        let bad_meta_branch = valid_meta.replace("branches: [\"main\"]", "branches: [\"dev\"]");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &bad_meta_branch),
            Err("invalid-pr-metadata-branch-filter".to_owned())
        );
        let bad_meta_extra_env = valid_meta.replace(
            "          PR_BODY: ${{ github.event.pull_request.body }}\n",
            "          PR_BODY: ${{ github.event.pull_request.body }}\n          BASH_ENV: /tmp/bypass\n",
        );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, &bad_meta_extra_env),
            Err("pr-metadata-hygiene-job-drift".to_owned())
        );

        // Gatekeeper CI admission context parity and gate network declarations.
        assert_eq!(
            extract_workflow_job_names(
                "jobs:\n  not-a-job\n    name: Ghost\n  real:\n    name: Real Job\n"
            ),
            BTreeSet::from(["Real Job".to_owned()])
        );
        let gk_policy = sample_gatekeeper_policy();
        let valid_ruleset = r#"{
  "name": "main-protection",
  "target": "branch",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/heads/main"], "exclude": [] } },
  "bypass_actors": [],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "required_signatures" },
    { "type": "required_status_checks", "parameters": { "strict_required_status_checks_policy": true, "required_status_checks": [
      { "context": "munio/gatekeeper", "integration_id": 5978459 },
      { "context": "Pull Request Neutrality", "integration_id": 15368 },
      { "context": "Other Job", "integration_id": 15368 },
      { "context": "Pull Request Metadata Neutrality", "integration_id": 15368 }
    ] } }
  ]
}"#;
        let valid_gk = "[ci_admission]\nrequired_contexts = [\n  \"Pull Request Neutrality\",\n  \"Other Job\",\n  \"Pull Request Metadata Neutrality\",\n]\n";
        assert_eq!(
            validate_gatekeeper_ci_admission(
                valid_gk,
                valid_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_gatekeeper_ci_admission("", valid_ci, valid_meta, valid_ruleset, &gk_policy),
            Err("missing-gatekeeper-ci-admission-contexts".to_owned())
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                "[ci_admission]\nrequired_contexts = []\n",
                valid_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Err("missing-gatekeeper-ci-admission-contexts".to_owned())
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                "[ci_admission]\nrequired_contexts = [\"Pull Request Neutrality\", \"Pull Request Neutrality\"]\n",
                valid_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Err("invalid-gatekeeper-ci-admission-context".to_owned())
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                "[ci_admission]\nrequired_contexts = [\"   \"]\n",
                valid_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Err("invalid-gatekeeper-ci-admission-context".to_owned())
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                "[ci_admission]\nrequired_contexts = [\"Pull Request Neutrality\"]\n",
                valid_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Err("gatekeeper-ci-admission-drift".to_owned())
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                valid_gk,
                valid_ci,
                valid_meta,
                "{bad json",
                &gk_policy
            ),
            Err("invalid-ruleset-json".to_owned())
        );
        let ruleset_missing_other = valid_ruleset.replace(
            "{ \"context\": \"Other Job\", \"integration_id\": 15368 },\n",
            "",
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                valid_gk,
                valid_ci,
                valid_meta,
                &ruleset_missing_other,
                &gk_policy
            ),
            Err("missing-required-ci-admission-status-check".to_owned())
        );
        let ruleset_wrong_id = valid_ruleset.replace(
            "{ \"context\": \"Other Job\", \"integration_id\": 15368 }",
            "{ \"context\": \"Other Job\", \"integration_id\": 99999 }",
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                valid_gk,
                valid_ci,
                valid_meta,
                &ruleset_wrong_id,
                &gk_policy
            ),
            Err("invalid-ci-admission-status-check-integration-id".to_owned())
        );

        assert_eq!(
            validate_gate_network_declarations(
                "[gates.a]\nnetwork = \"none\"\nprovisioning_network = \"declared-mirror\"\n[gates.b]\nnetwork = \"declared-mirror\"\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_gate_network_declarations("[coverage.a]\npaths = []\n"),
            Err("missing-gate-network-policy".to_owned())
        );
        assert_eq!(
            validate_gate_network_declarations(
                "[gates.a]\nexpected_exit = 0\n[gates.b]\nnetwork = \"none\"\n"
            ),
            Err("missing-gate-network-policy".to_owned())
        );
        assert_eq!(
            validate_gate_network_declarations(
                "[gates.a]\nnetwork = \"none\"\n[gates.b]\nexpected_exit = 0\n"
            ),
            Err("missing-gate-network-policy".to_owned())
        );
        assert_eq!(
            validate_gate_network_declarations("[gates.a]\nnetwork = \"open\"\n"),
            Err("invalid-gate-network-policy".to_owned())
        );
        assert_eq!(
            validate_gate_network_declarations(
                "[gates.a]\nnetwork = \"none\"\nprovisioning_network = \"open\"\n"
            ),
            Err("invalid-gate-network-policy".to_owned())
        );
        assert_eq!(
            validate_gate_network_declarations("[gates.a]\nnetwork = 123\n"),
            Err("invalid-gate-network-policy".to_owned())
        );

        // Ruleset applicability invariants (target=branch + present empty exclude array)
        // and GitHub API server metadata normalization.
        let valid_ruleset_with_target = r#"{
  "name": "munio-main-protection",
  "target": "branch",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["refs/heads/main"],
      "exclude": []
    }
  },
  "bypass_actors": [],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "required_signatures" },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [
          { "context": "munio/gatekeeper", "integration_id": 5978459 },
          { "context": "Pull Request Neutrality", "integration_id": 15368 },
          { "context": "Pull Request Metadata Neutrality", "integration_id": 15368 }
        ]
      }
    }
  ]
}"#;
        let gk = sample_gatekeeper_policy();
        assert_eq!(
            compare_ruleset_snapshot_for_policy(
                valid_ruleset_with_target,
                valid_ruleset_with_target,
                &gk
            ),
            Ok(())
        );
        let api_observed = valid_ruleset_with_target.replacen(
            "{",
            r#"{
  "id": 42,
  "node_id": "RRS_lACg",
  "source": "anattix/munio",
  "created_at": "2026-12-01T00:00:00Z",
  "updated_at": "2026-12-06T00:00:00Z",
  "current_user_can_bypass": "never",
  "_links": { "self": { "href": "https://api.github.com/repos/anattix/munio/rulesets/42" } },"#,
            1,
        );
        assert_eq!(
            compare_ruleset_snapshot_for_policy(valid_ruleset_with_target, &api_observed, &gk),
            Ok(())
        );
        let unexpected_extra =
            valid_ruleset_with_target.replacen("{", r#"{ "unexpected_field": true,"#, 1);
        assert_eq!(
            compare_ruleset_snapshot_for_policy(valid_ruleset_with_target, &unexpected_extra, &gk),
            Err("ruleset-drift".to_owned())
        );
        assert_eq!(
            strip_github_ruleset_server_metadata(crate::evidence::JsonValue::Array(vec![])),
            Err("invalid-ruleset-json".to_owned())
        );

        let tag_target =
            valid_ruleset_with_target.replace(r#""target": "branch""#, r#""target": "tag""#);
        let exclude_main = valid_ruleset_with_target
            .replace(r#""exclude": []"#, r#""exclude": ["refs/heads/main"]"#);
        let exclude_wild =
            valid_ruleset_with_target.replace(r#""exclude": []"#, r#""exclude": ["refs/heads/*"]"#);
        let exclude_all =
            valid_ruleset_with_target.replace(r#""exclude": []"#, r#""exclude": ["~ALL"]"#);
        let missing_exclude = valid_ruleset_with_target.replace(",\n      \"exclude\": []", "");
        let string_exclude =
            valid_ruleset_with_target.replace(r#""exclude": []"#, r#""exclude": """#);
        for (bad_ruleset, expected_err) in [
            (&tag_target, "ruleset-target-not-branch"),
            (&exclude_main, "ruleset-main-exclusion-forbidden"),
            (&exclude_wild, "ruleset-main-exclusion-forbidden"),
            (&exclude_all, "ruleset-main-exclusion-forbidden"),
            (&missing_exclude, "ruleset-main-exclusion-forbidden"),
            (&string_exclude, "ruleset-main-exclusion-forbidden"),
        ] {
            assert_eq!(
                compare_ruleset_snapshot_for_policy(bad_ruleset, bad_ruleset, &gk),
                Err(expected_err.to_owned())
            );
            let parsed_bad = crate::evidence::parse_json_strict(bad_ruleset)
                .unwrap_or(crate::evidence::JsonValue::Null);
            assert_eq!(
                validate_ruleset_invariants(
                    &parsed_bad,
                    &gk.allowed_ruleset_source_type,
                    &gk.required_check_context,
                    gk.expected_app_id,
                ),
                Err(expected_err.to_owned())
            );
        }
    }

    #[test]
    fn workflow_parser_rejects_folded_yaml_run_scalars_and_preserves_literal_indent() {
        let folded_yml = r#"
on:
  pull_request:
jobs:
  neutrality:
    name: Pull Request Neutrality
    steps:
      - name: Run neutrality
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: >
          cargo xtask hygiene
          --rules-file ci/hygiene-rules.toml
"#;
        assert_eq!(
            parse_workflow_job(folded_yml, "Pull Request Neutrality"),
            Err("unsupported-folded-yaml-run-scalar".to_owned())
        );

        let folded_strip = folded_yml.replace("run: >", "run: >-");
        assert_eq!(
            parse_workflow_job(&folded_strip, "Pull Request Neutrality"),
            Err("unsupported-folded-yaml-run-scalar".to_owned())
        );

        let literal_yml = r#"
on:
  pull_request:
jobs:
  neutrality:
    name: Pull Request Neutrality
    steps:
      - name: Run neutrality
        run: |
          if true; then
            echo ok
          fi
"#;
        let job = parse_workflow_job(literal_yml, "Pull Request Neutrality")
            .ok()
            .flatten();
        assert!(job.is_some());
        let run_script = job
            .and_then(|j| j.steps.into_iter().next())
            .and_then(|s| s.run)
            .unwrap_or_default();
        assert_eq!(run_script, "if true; then\n  echo ok\nfi\n");
    }

    #[test]
    fn governance_exceptions_validator_enforces_schema_owners_scopes_and_review_dates() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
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
        assert_eq!(
            validate_governance_exceptions(&root, valid, identities, (2026, 12, 7)),
            Ok(())
        );
        // On exact review_by date is still allowed; one day past fails closed.
        assert_eq!(
            validate_governance_exceptions(&root, valid, identities, (2026, 12, 20)),
            Ok(())
        );
        assert_eq!(
            validate_governance_exceptions(&root, valid, identities, (2026, 12, 21)),
            Err("overdue-governance-exception".to_owned())
        );
        // Closed exceptions may have historical review_by dates.
        let closed = valid.replace(r#"status = "accepted""#, r#"status = "closed""#);
        assert_eq!(
            validate_governance_exceptions(&root, &closed, identities, (2027, 1, 1)),
            Ok(())
        );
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
        for bad_scope_path in ["does/not/exist.toml", "../Cargo.toml", "", "/"] {
            let bad_scope = valid.replace(".github/workflows/ci.yml", bad_scope_path);
            assert_eq!(
                validate_governance_exceptions(&root, &bad_scope, identities, (2026, 12, 7)),
                Err("missing-governance-exception-scope-path".to_owned()),
                "expected missing-governance-exception-scope-path for {bad_scope_path:?}"
            );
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

        // Multi-line scope array is supported.
        let multiline_scope = valid.replace(
            r#"scope = [".github/workflows/ci.yml"]"#,
            "scope = [\n  \".github/workflows/ci.yml\"\n]",
        );
        assert_eq!(
            validate_governance_exceptions(&root, &multiline_scope, identities, (2026, 12, 7)),
            Ok(())
        );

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
        let (utc_y, utc_m, utc_d) = current_utc_date().unwrap_or_default();
        assert!((2026..=2100).contains(&utc_y));
        assert!((1..=12).contains(&utc_m));
        assert!((1..=31).contains(&utc_d));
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
    fn strict_workflow_yaml_helpers_and_step_predicates_fail_closed() {
        // canonicalize_yaml_key edge cases: empty, unclosed quotes, inner quotes, merge/anchors.
        for (raw, expected) in [
            ("", "malformed-workflow-yaml"),
            ("\"unclosed", "malformed-workflow-yaml"),
            ("'unclosed", "malformed-workflow-yaml"),
            ("''", "unsupported-workflow-yaml"),
            ("'a'b'", "unsupported-workflow-yaml"),
            ("<<", "unsupported-workflow-yaml"),
            ("&anchor", "unsupported-workflow-yaml"),
            ("a\"b", "unsupported-workflow-yaml"),
            ("a'b", "unsupported-workflow-yaml"),
        ] {
            assert_eq!(
                canonicalize_yaml_key(raw),
                Err(expected.to_owned()),
                "canonicalize_yaml_key({raw:?})"
            );
        }

        // parse_yaml_kv_strict quoted-key, spacing, and colon boundary cases.
        assert_eq!(parse_yaml_kv_strict(""), Ok(None));
        assert_eq!(
            parse_yaml_kv_strict("\"a: b\": val"),
            Ok(Some(("a: b".to_owned(), "val")))
        );
        assert_eq!(
            parse_yaml_kv_strict("'a: b': val"),
            Ok(Some(("a: b".to_owned(), "val")))
        );
        assert_eq!(
            parse_yaml_kv_strict("\"key\"  : val"),
            Ok(Some(("key".to_owned(), "val")))
        );
        assert_eq!(
            parse_yaml_kv_strict("\"key\":"),
            Ok(Some(("key".to_owned(), "")))
        );
        assert_eq!(parse_yaml_kv_strict("\"key\" nope"), Ok(None));
        assert_eq!(
            parse_yaml_kv_strict("\"unclosed"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("\"key\":x"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_yaml_kv_strict("\"key\":val"),
            Err("malformed-workflow-yaml".to_owned())
        );

        // parse_yaml_flow_string_list boundary cases.
        assert_eq!(parse_yaml_flow_string_list("[]"), Ok(Vec::new()));
        for bad_list in ["not-a-list", "[main, ]", "[[main]]", "[\"\"]"] {
            assert_eq!(
                parse_yaml_flow_string_list(bad_list),
                Err("malformed-workflow-yaml".to_owned()),
                "parse_yaml_flow_string_list({bad_list:?})"
            );
        }

        // parse_workflow_top_level_and_pull_request edge cases.
        let valid_flow_pr = concat!(
            "name: CI\n",
            "on:\n",
            "  pull_request:\n",
            "    branches: [\"main\"]\n",
            "    types: [opened, synchronize, reopened]\n",
            "jobs:\n",
        );
        let parsed_flow = parse_workflow_top_level_and_pull_request(valid_flow_pr);
        assert!(parsed_flow.is_ok());
        for (bad_doc, expected) in [
            ("just-a-scalar\n", "malformed-workflow-yaml"),
            ("name: A\nname: B\n", "duplicate-workflow-yaml-key"),
            ("on: push\n", "invalid-workflow-trigger"),
            (
                "on:\n  pull_request:\n    branches: [main]\njobs: []\n",
                "malformed-workflow-yaml",
            ),
            (
                "on:\n  pull_request:\n    branches:\n      -\n",
                "malformed-workflow-yaml",
            ),
            (
                "on:\n  pull_request:\n    branches:\n      - [main]\n",
                "malformed-workflow-yaml",
            ),
            (
                "on:\n  pull_request:\n    branches:\n      main\n",
                "malformed-workflow-yaml",
            ),
            ("on:\n  not-a-kv\n", "malformed-workflow-yaml"),
            (
                "on:\n  pull_request:\n  pull_request:\n",
                "duplicate-workflow-yaml-key",
            ),
            ("on:\n  pull_request: true\n", "invalid-workflow-trigger"),
            (
                "on:\n  pull_request:\n    not-a-kv\n",
                "malformed-workflow-yaml",
            ),
            (
                "on:\n  pull_request:\n    branches: [main]\n    branches: [main]\n",
                "duplicate-workflow-yaml-key",
            ),
            ("on:\n  push:\n    branches: [main]\n", "missing-pr-trigger"),
        ] {
            assert_eq!(
                parse_workflow_top_level_and_pull_request(bad_doc),
                Err(expected.to_owned()),
                "parse_workflow_top_level_and_pull_request({bad_doc:?})"
            );
        }

        // Job-level permissions (inline and block) and nested env/with indentation checks.
        let inline_perm_job = concat!(
            "jobs:\n",
            "  g:\n",
            "    name: Gate\n",
            "    permissions: read-all\n",
            "    steps:\n",
            "      - run: echo ok\n",
        );
        assert!(parse_workflow_job(inline_perm_job, "Gate").is_ok());

        let bad_inline_perm_job = concat!(
            "jobs:\n",
            "  g:\n",
            "    name: Gate\n",
            "    permissions: *bad\n",
            "    steps:\n",
            "      - run: echo ok\n",
        );
        assert_eq!(
            parse_workflow_job(bad_inline_perm_job, "Gate"),
            Err("unsupported-workflow-yaml".to_owned())
        );

        let block_perm_job = concat!(
            "jobs:\n",
            "  g:\n",
            "    name: Gate\n",
            "    permissions:\n",
            "      contents: read\n",
            "    steps:\n",
            "      - run: echo ok\n",
        );
        assert!(parse_workflow_job(block_perm_job, "Gate").is_ok());

        let bad_block_perm_job = concat!(
            "jobs:\n",
            "  g:\n",
            "    name: Gate\n",
            "    permissions:\n",
            "      *bad: read\n",
            "    steps:\n",
            "      - run: echo ok\n",
        );
        assert_eq!(
            parse_workflow_job(bad_block_perm_job, "Gate"),
            Err("unsupported-workflow-yaml".to_owned())
        );

        for (bad_job_yml, expected) in [
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - run: echo ok\n",
                    "        env:\n",
                    "            KEY: val\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - uses: actions/checkout@abc\n",
                    "        with:\n",
                    "            fetch-depth: 0\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - uses: actions/checkout@abc\n",
                    "        with:\n",
                    "          fetch-depth: 0\n",
                    "          fetch-depth: 1\n",
                ),
                "duplicate-workflow-yaml-key",
            ),
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - uses: actions/checkout@abc\n",
                    "        with:\n",
                    "          not-a-kv\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - run: echo ok\n",
                    "        env:\n",
                    "          not-a-kv\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                concat!("jobs:\n", "  g:\n", "    name: Gate\n", "    steps: []\n",),
                "malformed-workflow-yaml",
            ),
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - run: echo ok\n",
                    "        env: inline\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                concat!(
                    "jobs:\n",
                    "  g:\n",
                    "    name: Gate\n",
                    "    steps:\n",
                    "      - uses: actions/checkout@abc\n",
                    "        with: inline\n",
                ),
                "malformed-workflow-yaml",
            ),
        ] {
            assert_eq!(
                parse_workflow_job(bad_job_yml, "Gate"),
                Err(expected.to_owned()),
                "parse_workflow_job({bad_job_yml:?})"
            );
        }

        // Direct step predicate checks for if_expr, continue_on_error, uses, env, and run.
        let mut tree_env = BTreeMap::new();
        tree_env.insert(
            "PR_BASE_SHA".to_owned(),
            "${{ github.event.pull_request.base.sha }}".to_owned(),
        );
        tree_env.insert(
            "PR_HEAD_SHA".to_owned(),
            "${{ github.event.pull_request.head.sha }}".to_owned(),
        );
        let valid_tree_step = WorkflowStep {
            if_expr: None,
            continue_on_error: None,
            uses: None,
            has_with: false,
            env: tree_env,
            run: Some(
                "cargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\""
                    .to_owned(),
            ),
        };
        let tree_prefix =
            "cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range";
        assert!(step_enforces_tree_and_range_gate(
            &valid_tree_step,
            tree_prefix
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_tree_step.clone()
            },
            tree_prefix
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_tree_step.clone()
            },
            tree_prefix
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                uses: Some("actions/checkout@abc".to_owned()),
                ..valid_tree_step.clone()
            },
            tree_prefix
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                run: None,
                ..valid_tree_step.clone()
            },
            tree_prefix
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &valid_tree_step,
            "cargo xtask hygiene"
        ));

        let mut meta_env = BTreeMap::new();
        meta_env.insert(
            "PR_TITLE".to_owned(),
            "${{ github.event.pull_request.title }}".to_owned(),
        );
        meta_env.insert(
            "PR_BODY".to_owned(),
            "${{ github.event.pull_request.body }}".to_owned(),
        );
        let valid_meta_step = WorkflowStep {
            if_expr: None,
            continue_on_error: None,
            uses: None,
            has_with: false,
            env: meta_env,
            run: Some(
                "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-stdin"
                    .to_owned(),
            ),
        };
        let meta_cmd = "cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-stdin";
        assert!(step_enforces_metadata_gate(&valid_meta_step, meta_cmd));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_meta_step.clone()
            },
            meta_cmd
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_meta_step.clone()
            },
            meta_cmd
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                uses: Some("actions/checkout@abc".to_owned()),
                ..valid_meta_step.clone()
            },
            meta_cmd
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                run: None,
                ..valid_meta_step.clone()
            },
            meta_cmd
        ));

        // Metadata workflow checkout step with if or continue-on-error must fail closed.
        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let gates = std::fs::read_to_string(repo_root.join("ci/gates.toml")).unwrap_or_default();
        let ci =
            std::fs::read_to_string(repo_root.join(".github/workflows/ci.yml")).unwrap_or_default();
        let pr_meta = std::fs::read_to_string(repo_root.join(".github/workflows/pr-metadata.yml"))
            .unwrap_or_default();
        let meta_step_if = pr_meta.replacen(
            "      - name: Checkout immutable revision\n",
            "      - name: Checkout immutable revision\n        if: always()\n",
            1,
        );
        assert_eq!(
            validate_ci_workflow_bindings(&gates, &ci, &meta_step_if),
            Err("pr-metadata-hygiene-job-drift".to_owned())
        );
        let meta_step_coe = pr_meta.replacen(
            "      - name: Checkout immutable revision\n",
            "      - name: Checkout immutable revision\n        continue-on-error: true\n",
            1,
        );
        assert_eq!(
            validate_ci_workflow_bindings(&gates, &ci, &meta_step_coe),
            Err("pr-metadata-hygiene-job-drift".to_owned())
        );
    }

    #[test]
    fn extract_toml_array_is_quote_aware_for_hashes_and_closing_brackets() {
        let single_line =
            "[sec]\nitems = [\"a#1\", \"b\\\" ] c\", \"d\\\\\", 'e]f#2'] # trailing ] comment\n";
        assert_eq!(
            extract_toml_array(single_line, "sec", "items").as_deref(),
            Some("\"a#1\", \"b\\\" ] c\", \"d\\\\\", 'e]f#2'")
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
        assert!(extracted.is_some());
        let parsed = parse_string_list(&extracted.unwrap_or_default());
        assert_eq!(
            parsed,
            vec![
                "first#hash".to_owned(),
                "with ] bracket".to_owned(),
                "escaped \"] inside".to_owned(),
                "escaped slash \\".to_owned(),
            ]
        );
    }

    #[test]
    fn shell_forwarding_validators_enforce_strict_allowlist_and_reject_bypasses() {
        let tree_prefix =
            "cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range";
        let meta_cmd = "cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin";

        // Unclosed quotes fail closed in parse_shell_statements.
        assert_eq!(parse_shell_statements("printf '%s"), Err(()));
        assert_eq!(parse_shell_statements("printf \"%s"), Err(()));

        // Shell identifier validation covers valid and invalid forms.
        assert!(is_valid_shell_ident("PR_BASE_SHA"));
        assert!(is_valid_shell_ident("_var_2"));
        assert!(!is_valid_shell_ident(""));
        assert!(!is_valid_shell_ident("1BAD"));
        assert!(!is_valid_shell_ident("BAD-VAR"));

        let mut tree_env = BTreeMap::new();
        tree_env.insert(
            "PR_BASE_SHA".to_owned(),
            "${{ github.event.pull_request.base.sha }}".to_owned(),
        );
        tree_env.insert(
            "PR_HEAD_SHA".to_owned(),
            "${{ github.event.pull_request.head.sha }}".to_owned(),
        );

        // Positive forms: plain $VAR and ${VAR}, with set -euo pipefail or set -o pipefail.
        for valid_script in [
            "set -euo pipefail\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"$PR_BASE_SHA..$PR_HEAD_SHA\"",
            "set -o pipefail\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
        ] {
            let step = WorkflowStep {
                env: tree_env.clone(),
                run: Some(valid_script.to_owned()),
                ..WorkflowStep::default()
            };
            assert!(
                step_enforces_tree_and_range_gate(&step, tree_prefix),
                "expected valid tree/range script: {valid_script}"
            );
        }

        // Negative tree/range bypasses: reassignment, unset, single quotes, extra args, redirections.
        for bad_script in [
            "PR_BASE_SHA=HEAD\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
            "unset PR_HEAD_SHA\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
            "cargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range '${PR_BASE_SHA}..${PR_HEAD_SHA}'",
            "cargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\" --extra",
            "cargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\" >/dev/null",
            "cargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_BASE_SHA}\"",
        ] {
            let step = WorkflowStep {
                env: tree_env.clone(),
                run: Some(bad_script.to_owned()),
                ..WorkflowStep::default()
            };
            assert!(
                !step_enforces_tree_and_range_gate(&step, tree_prefix),
                "expected tree/range bypass rejection: {bad_script}"
            );
        }

        // Invalid shell identifier in env key must fail closed.
        let mut bad_ident_tree_env = BTreeMap::new();
        bad_ident_tree_env.insert(
            "BAD-BASE".to_owned(),
            "${{ github.event.pull_request.base.sha }}".to_owned(),
        );
        bad_ident_tree_env.insert(
            "PR_HEAD_SHA".to_owned(),
            "${{ github.event.pull_request.head.sha }}".to_owned(),
        );
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                env: bad_ident_tree_env,
                run: Some("cargo xtask hygiene --rules-file ci/hygiene-rules.toml\ncargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${BAD-BASE}..${PR_HEAD_SHA}\"".to_owned()),
                ..WorkflowStep::default()
            },
            tree_prefix
        ));

        let mut meta_env = BTreeMap::new();
        meta_env.insert(
            "PR_TITLE".to_owned(),
            "${{ github.event.pull_request.title }}".to_owned(),
        );
        meta_env.insert(
            "PR_BODY".to_owned(),
            "${{ github.event.pull_request.body }}".to_owned(),
        );

        // Positive metadata forms: single/double quoted formats and $VAR/${VAR}.
        for valid_script in [
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -o pipefail\nprintf '%s\\n\\n%s\\n' \"${PR_TITLE}\" \"${PR_BODY}\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf \"%s\\n%s\\n\" \"$PR_TITLE\" \"${PR_BODY}\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf \"%s\\n\\n%s\\n\" \"${PR_TITLE}\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
        ] {
            let step = WorkflowStep {
                env: meta_env.clone(),
                run: Some(valid_script.to_owned()),
                ..WorkflowStep::default()
            };
            assert!(
                step_enforces_metadata_gate(&step, meta_cmd),
                "expected valid metadata script: {valid_script}"
            );
        }

        // Negative metadata bypasses: wrong producer, truncating format, single quotes,
        // redirections, extra pipes, variable clobbering, missing pipefail, trailing command.
        for bad_script in [
            "set -euo pipefail\ntrue \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf '%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf '%s\\n%s\\n' '$PR_TITLE' \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" '$PR_BODY' | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" </dev/null | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cat | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin >/dev/null",
            "PR_TITLE=clean\nset -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail\nunset PR_BODY\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "printf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
            "set -euo pipefail",
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin\necho done",
            "set -euo pipefail\nprintf '%s\\n%s\\n' \"$PR_TITLE\" \"$PR_TITLE\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin",
        ] {
            let step = WorkflowStep {
                env: meta_env.clone(),
                run: Some(bad_script.to_owned()),
                ..WorkflowStep::default()
            };
            assert!(
                !step_enforces_metadata_gate(&step, meta_cmd),
                "expected metadata bypass rejection: {bad_script}"
            );
        }

        let mut bad_ident_meta_env = BTreeMap::new();
        bad_ident_meta_env.insert(
            "BAD-TITLE".to_owned(),
            "${{ github.event.pull_request.title }}".to_owned(),
        );
        bad_ident_meta_env.insert(
            "PR_BODY".to_owned(),
            "${{ github.event.pull_request.body }}".to_owned(),
        );
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                env: bad_ident_meta_env,
                run: Some("set -euo pipefail\nprintf '%s\\n%s\\n' \"$BAD-TITLE\" \"$PR_BODY\" | cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-text-stdin".to_owned()),
                ..WorkflowStep::default()
            },
            meta_cmd
        ));
    }

    #[test]
    fn ruleset_invariants_enforce_deletion_non_fast_forward_uniqueness_and_allowlist() {
        let base = r#"{"target":"branch","source_type":"Repository","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"munio/gatekeeper","integration_id":5978459}]}}]}"#;
        let gk = sample_gatekeeper_policy();
        assert_eq!(compare_ruleset_snapshot_for_policy(base, base, &gk), Ok(()));

        // Removing deletion or non_fast_forward fails even when expected and observed match.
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
    fn parse_workflow_job_terminates_run_block_before_indent_8_sibling_property() {
        let yaml = "\
name: CI
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, synchronize, reopened]
jobs:
  pr-neutrality:
    name: Pull Request Neutrality
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-24.04
    steps:
      - name: Check
        run: |
          set -euo pipefail
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
        if: false
";
        let job = parse_workflow_job(yaml, "Pull Request Neutrality");
        assert!(
            matches!(job, Ok(Some(_))),
            "expected job to parse cleanly: {job:?}"
        );
        if let Ok(Some(parsed)) = job {
            assert_eq!(parsed.steps.len(), 1);
            if let Some(entry) = parsed.steps.first() {
                assert_eq!(
                    entry.if_expr.as_deref(),
                    Some("false"),
                    "indent-8 `if:` after `run: |` must close the block and be parsed as a step property"
                );
                assert!(
                    entry
                        .run
                        .as_deref()
                        .is_some_and(|r| !r.contains("if: false")),
                    "indent-8 sibling property must not be absorbed into the run block"
                );
            }
        }
    }
    #[test]
    fn parse_shell_statements_rejects_every_exit_masking_or_errexit_bypass_form() {
        assert!(parse_shell_statements("set -euo pipefail\ncargo xtask policy-check").is_ok());
        for bypass in [
            "! cargo xtask policy-check",
            "true",
            ":",
            "exit 0",
            "set +e\ncargo xtask policy-check",
            "set +o pipefail\ncargo xtask policy-check",
        ] {
            assert_eq!(
                parse_shell_statements(bypass),
                Err(()),
                "expected shell statement bypass to be rejected: {bypass:?}"
            );
        }
    }

    #[test]
    fn custody_seal_gate_allowlist_enforces_direct_optional_renamed_and_transitive_paths() {
        let empty_policy = "[gates.custody_seal_gate]\nallowed_crates = []\n";
        let allow_custody =
            "[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\", \"munio_seal_2\",]\n";

        let clean_meta = r#"{
            "packages": [
                {
                    "name": "munio-contracts",
                    "features": { "default": [], "custody-seal-gate": [], "other": [] },
                    "dependencies": []
                },
                {
                    "name": "munio-kernel",
                    "features": { "default": [], "extra": ["munio-contracts/other", "other-dep/custody-seal-gate"] },
                    "dependencies": [
                        { "name": "munio-contracts", "rename": null, "features": ["other"] },
                        { "name": "other-dep", "features": ["custody-seal-gate"] }
                    ]
                }
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, clean_meta),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, clean_meta),
            Ok(())
        );

        // Policy config validation failures.
        assert_eq!(
            validate_custody_seal_gate_allowlist("[gates.other]\n", clean_meta),
            Err("missing-custody-seal-gate-policy".to_owned())
        );
        for bad_allowlist in [
            "[gates.custody_seal_gate]\nallowed_crates = [123]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [,]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"\"]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"bad crate\"]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"munio-contracts\"]\n",
            "[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\", \"munio-custody\"]\n",
        ] {
            assert_eq!(
                validate_custody_seal_gate_allowlist(bad_allowlist, clean_meta),
                Err("invalid-custody-seal-gate-allowlist".to_owned()),
                "expected invalid allowlist for {bad_allowlist}"
            );
        }

        // Strict cargo metadata JSON schema failures.
        for bad_meta in [
            "not json",
            "[]",
            "{}",
            r#"{"packages":[1]}"#,
            r#"{"packages":[{}]}"#,
            r#"{"packages":[{"name":"","features":{},"dependencies":[]}]}"#,
            r#"{"packages":[{"name":"a","features":[],"dependencies":[]}]}"#,
            r#"{"packages":[{"name":"a","features":{"f":1},"dependencies":[]}]}"#,
            r#"{"packages":[{"name":"a","features":{"f":[1]},"dependencies":[]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":{}}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[1]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{}]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{"name":"b","rename":1,"features":[]}]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{"name":"b","rename":"","features":[]}]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{"name":"b"}]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{"name":"b","features":[1]}]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{"name":"b","features":[],"uses_default_features":"yes"}]}]}"#,
            r#"{"packages":[{"name":"a","features":{},"dependencies":[{"name":"b","features":[],"optional":1}]}]}"#,
        ] {
            assert_eq!(
                validate_custody_seal_gate_allowlist(empty_policy, bad_meta),
                Err("invalid-cargo-metadata-json".to_owned()),
                "expected invalid-cargo-metadata-json for {bad_meta}"
            );
        }

        // Missing munio-contracts package or missing custody-seal-gate feature.
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                empty_policy,
                r#"{"packages":[{"name":"munio-kernel","features":{},"dependencies":[]}]}"#,
            ),
            Err("missing-munio-contracts-package".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(
                empty_policy,
                r#"{"packages":[{"name":"munio-contracts","features":{"default":[]},"dependencies":[]}]}"#,
            ),
            Err("missing-custody-seal-gate-feature".to_owned())
        );

        // Direct or transitive default enabling inside munio-contracts fails closed.
        let default_direct = r#"{"packages":[{"name":"munio-contracts","features":{"default":["custody-seal-gate"],"custody-seal-gate":[]},"dependencies":[]}]}"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, default_direct),
            Err("custody-seal-gate-enabled-by-default".to_owned())
        );
        let default_transitive = r#"{"packages":[{"name":"munio-contracts","features":{"default":["outer"],"outer":["inner"],"inner":["custody-seal-gate"],"custody-seal-gate":[]},"dependencies":[]}]}"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, default_transitive),
            Err("custody-seal-gate-enabled-by-default".to_owned())
        );

        // Direct dependency feature, dep/feat, dep?/feat, renamed dep/feat, renamed dep?/feat,
        // and transitive munio-contracts alias feature all reject unallowlisted crates and pass
        // when the crate is explicitly allowlisted.
        let direct_dep_enabler = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{},"dependencies":[{"name":"munio-contracts","rename":null,"features":["custody-seal-gate"]}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, direct_dep_enabler),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, direct_dep_enabler),
            Ok(())
        );

        let feature_forward_enabler = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"seal":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[]}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, feature_forward_enabler),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, feature_forward_enabler),
            Ok(())
        );

        let optional_renamed_transitive = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[],"inner":["custody-seal-gate"],"alias":["inner"]},"dependencies":[]},
                {"name":"munio-custody","features":{"seal":["mc?/alias"]},"dependencies":[{"name":"munio-contracts","rename":"mc","features":[]}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(empty_policy, optional_renamed_transitive),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, optional_renamed_transitive),
            Ok(())
        );

        // Graph-wide propagation through allowlisted intermediaries:
        // 1. Non-allowlisted package enabling a gate-enabling feature on an allowlisted intermediary
        //    via dependency `features` list is rejected.
        let intermediary_dep_feature = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"default":[],"seal":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[]}]},
                {"name":"munio-cli","features":{},"dependencies":[{"name":"munio-custody","features":["seal"],"uses_default_features":false}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, intermediary_dep_feature),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );

        // 2. Non-allowlisted package depending on an allowlisted intermediary WITHOUT enabling its
        //    gate feature passes.
        let intermediary_clean_consumer = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"default":[],"seal":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[]}]},
                {"name":"munio-cli","features":{},"dependencies":[{"name":"munio-custody","features":[],"uses_default_features":true}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, intermediary_clean_consumer),
            Ok(())
        );

        // 3. Non-allowlisted package enabling an allowlisted intermediary's `default` feature when
        //    that intermediary's `default` enables the gate is rejected (unless `uses_default_features: false`).
        let intermediary_default_enabler = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"default":["seal"],"seal":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[]}]},
                {"name":"munio-cli","features":{},"dependencies":[{"name":"munio-custody","features":[],"uses_default_features":true}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, intermediary_default_enabler),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );
        let intermediary_default_disabled = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"default":["seal"],"seal":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[]}]},
                {"name":"munio-cli","features":{},"dependencies":[{"name":"munio-custody","features":[],"uses_default_features":false}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, intermediary_default_disabled),
            Ok(())
        );

        // 4. Multi-hop renamed conditional forward (`mid?/reexport`) through two allowlisted
        //    intermediaries rejects a non-allowlisted consumer.
        let multihop_renamed_conditional = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"seal":["munio-contracts/custody-seal-gate"]},"dependencies":[{"name":"munio-contracts","features":[]}]},
                {"name":"munio_seal_2","features":{"outer":["inner"],"inner":["cust?/seal"]},"dependencies":[{"name":"munio-custody","rename":"cust","features":[],"optional":true}]},
                {"name":"munio-cli","features":{"bridge":["s2?/outer"]},"dependencies":[{"name":"munio_seal_2","rename":"s2","features":[],"optional":true}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, multihop_renamed_conditional),
            Err("unauthorized-custody-seal-gate-enabler".to_owned())
        );

        // 5. Optional dependency activation via `dep:key`, implicit optional feature name, and
        //    non-conditional `key/other` forward when the optional dep itself carries the gate
        //    feature propagates to callers and rejects non-allowlisted consumers.
        for forwarded_feat in ["via_dep", "via_implicit", "via_noncond"] {
            let optional_dep_syntax = format!(
                r#"{{
                    "packages": [
                        {{"name":"munio-contracts","features":{{"default":[],"custody-seal-gate":[],"other":[]}},"dependencies":[]}},
                        {{"name":"munio-custody","features":{{"via_dep":["dep:mc"],"via_implicit":["mc"],"via_noncond":["mc/other"],"via_cond_only":["mc?/other"]}},"dependencies":[{{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":true}}]}},
                        {{"name":"munio-cli","features":{{"t1":["munio-custody/{forwarded_feat}"]}},"dependencies":[{{"name":"munio-custody","features":[]}}]}}
                    ]
                }}"#
            );
            assert_eq!(
                validate_custody_seal_gate_allowlist(allow_custody, &optional_dep_syntax),
                Err("unauthorized-custody-seal-gate-enabler".to_owned()),
                "expected unauthorized enabler when forwarding {forwarded_feat}"
            );
        }
        // Conditional `mc?/other` alone does NOT activate optional dep `mc`, so forwarding only
        // `via_cond_only` does not enable the gate.
        let optional_cond_only_safe = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[],"other":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"via_cond_only":["mc?/other"]},"dependencies":[{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":true}]},
                {"name":"munio-cli","features":{"t1":["munio-custody/via_cond_only"]},"dependencies":[{"name":"munio-custody","features":[]}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, optional_cond_only_safe),
            Ok(())
        );
        // Non-optional dep `mc` already unconditionally enabled by allowlisted `munio-custody`:
        // forwarding an unrelated feature `mc/other` or referencing a non-optional dep name does
        // not make those features gate-enabling.
        let non_optional_other_forward_safe = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[],"other":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"via_other":["mc/other"],"via_name":["mc"]},"dependencies":[{"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":false}]},
                {"name":"munio-cli","features":{"t1":["munio-custody/via_other","munio-custody/via_name"]},"dependencies":[{"name":"munio-custody","features":[]}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, non_optional_other_forward_safe),
            Ok(())
        );
        // `dep:<other>` targeting an optional dep that does NOT enable the gate must not match
        // a sibling optional dep that does enable the gate.
        let optional_dep_benign_safe = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[],"other":[]},"dependencies":[]},
                {"name":"munio-custody","features":{"via_benign":["dep:benign"]},"dependencies":[
                    {"name":"munio-contracts","rename":"mc","features":["custody-seal-gate"],"optional":true},
                    {"name":"munio-contracts","rename":"benign","features":["other"],"optional":true}
                ]},
                {"name":"munio-cli","features":{"t1":["munio-custody/via_benign"]},"dependencies":[{"name":"munio-custody","features":[]}]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, optional_dep_benign_safe),
            Ok(())
        );
    }

    #[test]
    fn custody_seal_source_usage_blocks_non_allowlisted_consumer_under_unified_feature_graph()
    -> Result<(), String> {
        let base_root = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = base_root.join(format!(
            "munio-policy-custody-source-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let contracts_dir = root.join("crates/munio-contracts");
        let custody_dir = root.join("crates/munio-custody");
        let consumer_dir = root.join("crates/munio-consumer");
        fs::create_dir_all(contracts_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(custody_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(consumer_dir.join("src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(consumer_dir.join("target")).map_err(|e| e.to_string())?;

        // Allowlisted custody crate legitimately activates custody-seal-gate and uses both symbols.
        fs::write(
            custody_dir.join("src/lib.rs"),
            "pub fn seal() { let _ = AssertedCustodySeal::ASSERTED_SEAL; Sealed::seal_with_assertion(); }\n",
        )
        .map_err(|e| e.to_string())?;
        // Build artifacts under target/ are ignored.
        fs::write(
            consumer_dir.join("target/generated.rs"),
            "let _ = AssertedCustodySeal::ASSERTED_SEAL;\n",
        )
        .map_err(|e| e.to_string())?;
        // Non-allowlisted consumer mentions the names only in comments, strings, raw strings, and
        // unrelated compound identifiers.
        let benign_consumer = r###"
// Mention ASSERTED_SEAL and seal_with_assertion in a line comment.
/* Outer /* nested ASSERTED_SEAL and seal_with_assertion */ comment */
pub fn describe<'a>(_s: &'a str) -> (&'static str, &'static [u8], &'static str, char, u8) {
    let _a = "ASSERTED_SEAL \"escaped\" seal_with_assertion";
    let _b = b"ASSERTED_SEAL";
    let _c = c"seal_with_assertion";
    let _d = r#"ASSERTED_SEAL and "quotes" and seal_with_assertion"#;
    let _e = br##"ASSERTED_SEAL"# still inside"##;
    let _f = cr#"seal_with_assertion"#;
    let _g = MY_ASSERTED_SEAL;
    let _h = my_seal_with_assertion_helper();
    ("ok", b"ok", r"raw", '\'', b'x')
}
"###;
        fs::write(consumer_dir.join("src/lib.rs"), benign_consumer).map_err(|e| e.to_string())?;

        let allow_custody = "[gates.custody_seal_gate]\nallowed_crates = [\"munio-custody\"]\n";
        let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
        let unified_graph_meta = format!(
            r#"{{
                "packages": [
                    {{"name":"munio-contracts","manifest_path":"{}","features":{{"default":[],"custody-seal-gate":[]}},"dependencies":[]}},
                    {{"name":"munio-custody","manifest_path":"{}","features":{{}},"dependencies":[{{"name":"munio-contracts","features":["custody-seal-gate"]}}]}},
                    {{"name":"munio-consumer","manifest_path":"{}","features":{{}},"dependencies":[{{"name":"munio-contracts","features":[]}}]}}
                ]
            }}"#,
            esc(&contracts_dir.join("Cargo.toml")),
            esc(&custody_dir.join("Cargo.toml")),
            esc(&consumer_dir.join("Cargo.toml")),
        );

        // Feature-activation gate passes because only allowlisted munio-custody activates the
        // feature, and source-usage gate passes while consumer only mentions the names in literals.
        assert_eq!(
            validate_custody_seal_gate_allowlist(allow_custody, &unified_graph_meta),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Ok(())
        );

        // Even though feature-activation still passes under the shared workspace feature graph
        // (Cargo unifies munio-custody's feature onto munio-contracts), every attempt by
        // non-allowlisted munio-consumer to construct or invoke the seal is rejected fail-closed.
        for forbidden_consumer in [
            "pub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = AssertedCustodySeal::r#ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = Sealed::seal_with_assertion(env, tok); }\n",
            "pub fn f() { let _ = Sealed::r#seal_with_assertion(env, tok); }\n",
            "pub fn f() { let _q = '\"'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = b'\"'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = '\\\"'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = '\\''; let _ = Sealed::seal_with_assertion(env, tok); }\n",
            "pub fn f() { let _q = '\\x22'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _q = 'é'; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f<'a>(_x: &'a str) { let _s = \"/*\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "// \"\npub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "/* /* */ */ pub fn f() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = r\"ok\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = r#\"ok\"#; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = br##\"ok\"##; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = cr#\"ok\"#; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = \"a\\\"b\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = b\"ok\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
            "pub fn f() { let _ = c\"ok\"; let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        ] {
            fs::write(consumer_dir.join("src/lib.rs"), forbidden_consumer)
                .map_err(|e| e.to_string())?;
            assert_eq!(
                validate_custody_seal_gate_allowlist(allow_custody, &unified_graph_meta),
                Ok(()),
                "feature allowlist alone passes when only allowlisted crate enables feature"
            );
            assert_eq!(
                validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "source usage gate must reject {forbidden_consumer:?}"
            );
        }

        // Direct scanner edge-case controls (nested comments, raw/escaped strings, lifetimes,
        // unterminated literals, non-ASCII identifiers, target/ exclusion).
        assert!(!rust_source_uses_custody_seal_construction(
            "/* outer /* inner ASSERTED_SEAL */ still comment ASSERTED_SEAL */"
        ));
        assert!(!rust_source_uses_custody_seal_construction(
            "/* unterminated ASSERTED_SEAL"
        ));
        assert!(!rust_source_uses_custody_seal_construction(
            "let _ = \"unterminated ASSERTED_SEAL"
        ));
        assert!(!rust_source_uses_custody_seal_construction(
            "let _ = r#\"unterminated ASSERTED_SEAL"
        ));
        assert!(!rust_source_uses_custody_seal_construction(
            "let _ = r##\"a\"# ASSERTED_SEAL \"##; let _ = b\"ASSERTED_SEAL\"; let _ = c\"seal_with_assertion\";"
        ));
        assert!(!rust_source_uses_custody_seal_construction(
            "let _ = 'a'; let _ = '\\''; let _ = '\\x22'; let _ = r#type; let _ = éASSERTED_SEAL;"
        ));
        assert!(rust_source_uses_custody_seal_construction(
            "let _ = '\\\n'; let _ = ASSERTED_SEAL;"
        ));
        assert!(rust_source_uses_custody_seal_construction(
            "let _ = '\\x\n'; let _ = ASSERTED_SEAL;"
        ));
        assert!(rust_source_uses_custody_seal_construction(
            "let _ = '\n'; let _ = ASSERTED_SEAL;"
        ));
        assert!(rust_source_uses_custody_seal_construction(
            "let _ = ''; let _ = ASSERTED_SEAL;"
        ));
        assert!(rust_source_uses_custody_seal_construction(
            "let _ = r#\"ok\"#; let _ = r#type; let _ = ASSERTED_SEAL;"
        ));

        // Non-Rust files and files inside `target/` are ignored, while nested `src/` files are scanned.
        fs::write(consumer_dir.join("src/lib.rs"), benign_consumer).map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("README.md"),
            "Documentation referencing ASSERTED_SEAL.\n",
        )
        .map_err(|e| e.to_string())?;
        fs::create_dir_all(consumer_dir.join("target/generated")).map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("target/generated/out.rs"),
            "pub fn generated() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Ok(())
        );
        fs::create_dir_all(consumer_dir.join("src/nested")).map_err(|e| e.to_string())?;
        fs::write(
            consumer_dir.join("src/nested/evil.rs"),
            "pub fn evil() { let _ = AssertedCustodySeal::ASSERTED_SEAL; }\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, &unified_graph_meta),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        fs::remove_file(consumer_dir.join("src/nested/evil.rs")).map_err(|e| e.to_string())?;

        // Empty manifest_path, missing manifest_path, and bare manifest_path all fail closed.
        let empty_manifest = r#"{
            "packages": [
                {"name":"munio-contracts","manifest_path":"","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, empty_manifest),
            Err("invalid-cargo-metadata-json".to_owned())
        );
        let missing_manifest = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-consumer","features":{},"dependencies":[]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, missing_manifest),
            Err("missing-package-manifest-path".to_owned())
        );
        let bare_manifest = r#"{
            "packages": [
                {"name":"munio-contracts","features":{"default":[],"custody-seal-gate":[]},"dependencies":[]},
                {"name":"munio-consumer","manifest_path":"Cargo.toml","features":{},"dependencies":[]}
            ]
        }"#;
        assert_eq!(
            validate_custody_seal_source_usage(allow_custody, bare_manifest),
            Err("invalid-package-manifest-path".to_owned())
        );

        let _ = fs::remove_dir_all(&root);
        Ok(())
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
}

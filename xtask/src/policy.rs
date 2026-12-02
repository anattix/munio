//! Repository governance policy validation decisions.

use std::fs;
use std::path::Path;

use crate::hygiene::{unquote_toml_string, validate_cooldown_projection};

/// Required Stage-0 architecture decision records present in the Commit-1 seed.
const REQUIRED_ADRS: [&str; 6] = [
    "docs/decisions/0001-topology.md",
    "docs/decisions/0002-gatekeeper.md",
    "docs/decisions/0003-compatibility.md",
    "docs/decisions/0004-rust.md",
    "docs/decisions/0005-supply-chain.md",
    "docs/decisions/0006-quality-proofs.md",
];

/// Extract the raw `[ ... ]` array body assigned to `key` inside `[section]`.
fn extract_toml_array(toml_text: &str, section: &str, key: &str) -> Option<String> {
    let mut current_section = "";
    let mut collecting = false;
    let mut buffer = String::new();

    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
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
                if let Some((before_close, _)) = after_open.split_once(']') {
                    return Some(before_close.to_owned());
                }
                collecting = true;
                buffer.push_str(after_open);
                buffer.push('\n');
            }
        } else if collecting {
            if let Some((before_close, _)) = line.split_once(']') {
                buffer.push_str(before_close);
                return Some(buffer);
            }
            buffer.push_str(line);
            buffer.push('\n');
        }
    }
    None
}

/// Parse double-quoted string items from a flat TOML string array body.
fn parse_string_list(array_body: &str) -> Vec<String> {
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

/// Validate that all six Stage-0 ADRs exist and are non-empty.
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

/// Normalize JSON text by stripping ASCII whitespace outside string literals for drift comparison.
fn normalize_json_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in input.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if !ch.is_ascii_whitespace() {
            out.push(ch);
        }
    }
    out
}

/// Compare an observed GitHub ruleset snapshot against the expected repository-owned ruleset.
pub(crate) fn compare_ruleset_snapshot(
    expected_json: &str,
    observed_json: &str,
) -> Result<(), String> {
    let norm_expected = normalize_json_whitespace(expected_json);
    let norm_observed = normalize_json_whitespace(observed_json);
    if !norm_observed.contains("\"source_type\":\"Repository\"") {
        return Err("ruleset-source-type-mismatch".to_owned());
    }
    if !norm_observed.contains("\"integration_id\":5978459") {
        return Err("ruleset-integration-id-mismatch".to_owned());
    }
    if !norm_observed.contains("\"context\":\"munio/gatekeeper\"") {
        return Err("ruleset-context-mismatch".to_owned());
    }
    if norm_expected != norm_observed {
        return Err("ruleset-drift".to_owned());
    }
    Ok(())
}

fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("io-error: {e}"))
}

/// Execute all governance policy checks against `repo_root`.
pub(crate) fn run_policy_check(repo_root: &Path) -> Result<(), String> {
    let deny_toml = read_text(repo_root, "deny.toml")?;
    let cargo_config = read_text(repo_root, ".cargo/config.toml")?;
    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let identities_toml = read_text(repo_root, "governance/identities.toml")?;
    let gatekeeper_toml = read_text(repo_root, "governance/gatekeeper.toml")?;

    validate_deny_bans(&deny_toml)?;
    validate_cooldown_projection(&cargo_config, &gates_toml)?;
    validate_release_provenance(&gatekeeper_toml)?;
    validate_registered_roles(&gates_toml, &identities_toml)?;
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
        let base = std::env::temp_dir().join(format!("munio-policy-adr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("docs/decisions")).map_err(|e| e.to_string())?;
        assert!(validate_adr_presence(&base).is_err());

        for rel in REQUIRED_ADRS {
            fs::write(base.join(rel), "# ADR\n").map_err(|e| e.to_string())?;
        }
        assert_eq!(validate_adr_presence(&base), Ok(()));

        fs::write(base.join(REQUIRED_ADRS[0]), "   \n").map_err(|e| e.to_string())?;
        assert!(validate_adr_presence(&base).is_err());

        let _ = fs::remove_dir_all(&base);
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
  "source_type": "Repository",
  "integration_id": 5978459,
  "context": "munio/gatekeeper"
}"#;
        let compact =
            r#"{"source_type":"Repository","integration_id":5978459,"context":"munio/gatekeeper"}"#;
        assert_eq!(compare_ruleset_snapshot(valid, compact), Ok(()));

        let wrong_source = r#"{"source_type":"Organization","integration_id":5978459,"context":"munio/gatekeeper"}"#;
        assert_eq!(
            compare_ruleset_snapshot(valid, wrong_source),
            Err("ruleset-source-type-mismatch".to_owned())
        );

        let wrong_app =
            r#"{"source_type":"Repository","integration_id":123,"context":"munio/gatekeeper"}"#;
        assert_eq!(
            compare_ruleset_snapshot(valid, wrong_app),
            Err("ruleset-integration-id-mismatch".to_owned())
        );

        let wrong_ctx =
            r#"{"source_type":"Repository","integration_id":5978459,"context":"other/check"}"#;
        assert_eq!(
            compare_ruleset_snapshot(valid, wrong_ctx),
            Err("ruleset-context-mismatch".to_owned())
        );

        let extra_field = r#"{"source_type":"Repository","integration_id":5978459,"context":"munio/gatekeeper","extra":true}"#;
        assert_eq!(
            compare_ruleset_snapshot(valid, extra_field),
            Err("ruleset-drift".to_owned())
        );
    }
}

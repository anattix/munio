//! Repository hygiene and projection consistency checks.

use std::fs;
use std::path::Path;

/// Forbidden internal domain marker assembled without embedding the literal in source.
fn forbidden_internal_domain() -> String {
    ["tx", "anattix", "internal"].join(".")
}

/// Canonical Cargo cooldown string for a positive number of days.
pub(crate) fn canonical_cooldown_duration(days: u64) -> Option<String> {
    match days {
        0 => None,
        1 => Some("1 day".to_owned()),
        n => Some(format!("{n} days")),
    }
}

/// Extract a TOML value for `key` within a specific `[section]` header.
pub(crate) fn find_toml_value<'a>(toml_text: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut current_section = "";
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = inner.trim();
            continue;
        }
        if current_section == section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            return Some(rhs.trim());
        }
    }
    None
}

/// Strip matching double quotes from a TOML string literal.
pub(crate) fn unquote_toml_string(raw: &str) -> Option<&str> {
    raw.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
}

/// Validate that `.cargo/config.toml` projects `ci/gates.toml`'s cooldown canonically.
pub(crate) fn validate_cooldown_projection(
    cargo_config_toml: &str,
    gates_toml: &str,
) -> Result<(), String> {
    let days_raw = find_toml_value(gates_toml, "dependency_updates", "minimum_publish_age_days")
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    let days = days_raw
        .parse::<u64>()
        .map_err(|_| "dependency-cooldown-projection-mismatch".to_owned())?;
    let expected = canonical_cooldown_duration(days)
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    let actual_raw = find_toml_value(cargo_config_toml, "registry", "global-min-publish-age")
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    let actual = unquote_toml_string(actual_raw)
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    if actual == expected {
        Ok(())
    } else {
        Err("dependency-cooldown-projection-mismatch".to_owned())
    }
}

/// Deterministically render `.github/CODEOWNERS` from `governance/ownership.toml`.
pub(crate) fn render_codeowners(ownership_toml: &str) -> Result<String, String> {
    let default_handle_raw = find_toml_value(ownership_toml, "default", "github_handle")
        .ok_or_else(|| "codeowners-missing-default-handle".to_owned())?;
    let default_handle = unquote_toml_string(default_handle_raw)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "codeowners-invalid-default-handle".to_owned())?;

    let mut lines = vec![
        "# GENERATED from governance/ownership.toml — do not edit manually.".to_owned(),
        format!("* {default_handle}"),
    ];

    let mut in_path = false;
    let mut current_pattern: Option<String> = None;
    let mut current_handle: Option<String> = None;

    for raw_line in ownership_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[paths]]" {
            flush_path_entry(
                &mut lines,
                in_path,
                current_pattern.take(),
                current_handle.take(),
            )?;
            in_path = true;
            continue;
        }
        if line
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some()
        {
            flush_path_entry(
                &mut lines,
                in_path,
                current_pattern.take(),
                current_handle.take(),
            )?;
            in_path = false;
            continue;
        }
        if in_path && let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim();
            let val = unquote_toml_string(rhs.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "codeowners-invalid-path-value".to_owned())?;
            if key == "pattern" {
                current_pattern = Some(val.to_owned());
            } else if key == "github_handle" {
                current_handle = Some(val.to_owned());
            }
        }
    }
    flush_path_entry(&mut lines, in_path, current_pattern, current_handle)?;
    Ok(lines.join("\n"))
}

fn flush_path_entry(
    lines: &mut Vec<String>,
    in_path: bool,
    pattern: Option<String>,
    handle: Option<String>,
) -> Result<(), String> {
    if !in_path {
        return Ok(());
    }
    match (pattern, handle) {
        (Some(p), Some(h)) => {
            lines.push(format!("{p} {h}"));
            Ok(())
        }
        _ => Err("codeowners-incomplete-path-entry".to_owned()),
    }
}

/// Verify `.github/CODEOWNERS` matches the deterministic projection of `governance/ownership.toml`.
pub(crate) fn validate_codeowners_drift(
    ownership_toml: &str,
    codeowners: &str,
) -> Result<(), String> {
    let expected = render_codeowners(ownership_toml)?;
    if codeowners.trim_end_matches('\n') == expected {
        Ok(())
    } else {
        Err("codeowners-drift".to_owned())
    }
}

/// Reject any internal private-network endpoint in repository files.
pub(crate) fn validate_no_internal_endpoints(content: &str) -> Result<(), String> {
    if content.contains(&forbidden_internal_domain()) {
        Err("forbidden-internal-endpoint".to_owned())
    } else {
        Ok(())
    }
}

/// Enforce ADR-0006 glue ownership: `quality.rs` must not own policy decision reason codes.
pub(crate) fn validate_glue_ownership(quality_rs: &str) -> Result<(), String> {
    const FORBIDDEN_DECISION_TOKENS: [&str; 4] = [
        "deprecated-ban-package-spec",
        "dependency-cooldown-projection-mismatch",
        "mutually-exclusive-signer-flags",
        "unmapped-governance-role",
    ];
    for token in FORBIDDEN_DECISION_TOKENS {
        if quality_rs.contains(token) {
            return Err("hygiene-glue-ownership-violation".to_owned());
        }
    }
    Ok(())
}

/// Validate an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) and emit a deterministic update plan.
pub(crate) fn plan_dependency_updates(
    as_of_rfc3339: &str,
    min_age_days: u64,
) -> Result<String, String> {
    let cooldown = canonical_cooldown_duration(min_age_days)
        .ok_or_else(|| "invalid-minimum-publish-age".to_owned())?;
    let bytes = as_of_rfc3339.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err("invalid-as-of-timestamp".to_owned());
    }
    let parse_part = |range: std::ops::Range<usize>| -> Result<u32, String> {
        as_of_rfc3339
            .get(range)
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| "invalid-as-of-timestamp".to_owned())
    };
    let year = parse_part(0..4)?;
    let month = parse_part(5..7)?;
    let day = parse_part(8..10)?;
    let hour = parse_part(11..13)?;
    let minute = parse_part(14..16)?;
    let second = parse_part(17..19)?;
    if year < 2020
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err("invalid-as-of-timestamp".to_owned());
    }
    Ok(format!(
        "dependency-update-plan: as_of={as_of_rfc3339} cooldown=\"{cooldown}\" pending_vet_stubs=deny"
    ))
}

fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("io-error: {e}"))
}

/// Recursively scan repository text files for forbidden internal endpoints.
fn scan_tree_for_internal_endpoints(dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("io-error: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("io-error: {e}"))?;
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" {
            continue;
        }
        if path.is_dir() {
            scan_tree_for_internal_endpoints(&path)?;
        } else if let Ok(content) = fs::read_to_string(&path) {
            validate_no_internal_endpoints(&content)?;
        }
    }
    Ok(())
}

/// Execute all hygiene checks against `repo_root`.
pub(crate) fn run_hygiene(repo_root: &Path) -> Result<(), String> {
    let cargo_config = read_text(repo_root, ".cargo/config.toml")?;
    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let ownership_toml = read_text(repo_root, "governance/ownership.toml")?;
    let codeowners = read_text(repo_root, ".github/CODEOWNERS")?;
    let quality_rs = read_text(repo_root, "xtask/src/quality.rs")?;

    validate_cooldown_projection(&cargo_config, &gates_toml)?;
    validate_codeowners_drift(&ownership_toml, &codeowners)?;
    validate_glue_ownership(&quality_rs)?;
    scan_tree_for_internal_endpoints(repo_root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_cooldown_formats_singular_and_plural() {
        assert_eq!(canonical_cooldown_duration(0), None);
        assert_eq!(canonical_cooldown_duration(1).as_deref(), Some("1 day"));
        assert_eq!(canonical_cooldown_duration(7).as_deref(), Some("7 days"));
    }

    #[test]
    fn cooldown_projection_accepts_valid_and_rejects_mismatches() {
        let gates_7 = "[dependency_updates]\nminimum_publish_age_days = 7\n";
        let gates_1 = "[dependency_updates]\nminimum_publish_age_days = 1\n";
        let cfg_7 = "[registry]\nglobal-min-publish-age = \"7 days\"\n";
        let cfg_1 = "[registry]\nglobal-min-publish-age = \"1 day\"\n";

        assert_eq!(validate_cooldown_projection(cfg_7, gates_7), Ok(()));
        assert_eq!(validate_cooldown_projection(cfg_1, gates_1), Ok(()));
        assert_eq!(
            validate_cooldown_projection(
                "[registry]\nglobal-min-publish-age = \"14 days\"\n",
                gates_7
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                "[registry]\nglobal-min-publish-age = \"1 days\"\n",
                gates_1
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                "[registry]\nglobal-min-publish-age = \"7 day\"\n",
                gates_7
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                "[resolver]\nincompatible-publish-age = \"deny\"\n",
                gates_7
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection("[registry]\nglobal-min-publish-age = 7\n", gates_7),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                cfg_7,
                "[dependency_updates]\nminimum_publish_age_days = 0\n"
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(cfg_7, "[dependency_updates]\nschedule = \"weekly\"\n"),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                cfg_7,
                "[dependency_updates]\nminimum_publish_age_days = \"seven\"\n"
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
    }

    #[test]
    fn codeowners_projection_detects_drift_and_malformed_ownership() {
        let ownership = "\
schema_version = 1

[default]
owner = \"lead\"
github_handle = \"@romainwager\"

[[paths]]
pattern = \"/ci/\"
owner = \"lead\"
github_handle = \"@romainwager\"

[[paths]]
pattern = \"/xtask/\"
owner = \"lead\"
github_handle = \"@romainwager\"

[unsafe_boundary]
admitted_crates = []
";
        let expected = "\
# GENERATED from governance/ownership.toml — do not edit manually.
* @romainwager
/ci/ @romainwager
/xtask/ @romainwager
";
        assert_eq!(validate_codeowners_drift(ownership, expected), Ok(()));
        assert_eq!(
            validate_codeowners_drift(ownership, "* @someone-else\n"),
            Err("codeowners-drift".to_owned())
        );
        assert_eq!(
            render_codeowners("[default]\nowner = \"lead\"\n"),
            Err("codeowners-missing-default-handle".to_owned())
        );
        assert_eq!(
            render_codeowners("[default]\ngithub_handle = \"\"\n"),
            Err("codeowners-invalid-default-handle".to_owned())
        );
        assert_eq!(
            render_codeowners("[default]\ngithub_handle = \"@a\"\n[[paths]]\npattern = \"/ci/\"\n"),
            Err("codeowners-incomplete-path-entry".to_owned())
        );
        assert_eq!(
            render_codeowners(
                "[default]\ngithub_handle = \"@a\"\n[[paths]]\npattern = \"\"\ngithub_handle = \"@a\"\n"
            ),
            Err("codeowners-invalid-path-value".to_owned())
        );
    }

    #[test]
    fn internal_endpoint_and_glue_ownership_guards_enforce_boundaries() {
        assert_eq!(
            validate_no_internal_endpoints("https://github.com/anattix/munio"),
            Ok(())
        );
        let bad = format!("https://ak.{}", forbidden_internal_domain());
        assert_eq!(
            validate_no_internal_endpoints(&bad),
            Err("forbidden-internal-endpoint".to_owned())
        );

        assert_eq!(validate_glue_ownership("pub fn run_ci() {}"), Ok(()));
        assert_eq!(
            validate_glue_ownership("let _ = \"deprecated-ban-package-spec\";"),
            Err("hygiene-glue-ownership-violation".to_owned())
        );
    }

    #[test]
    fn dependency_update_planner_validates_timestamp_and_age() {
        let plan = plan_dependency_updates("2026-12-02T00:00:00Z", 7);
        assert_eq!(
            plan,
            Ok("dependency-update-plan: as_of=2026-12-02T00:00:00Z cooldown=\"7 days\" pending_vet_stubs=deny".to_owned())
        );
        assert!(plan_dependency_updates("2020-01-01T00:00:00Z", 1).is_ok());
        assert!(plan_dependency_updates("2026-12-31T23:59:59Z", 2).is_ok());
        assert_eq!(
            plan_dependency_updates("2026-12-02T00:00:00Z", 0),
            Err("invalid-minimum-publish-age".to_owned())
        );
        for bad in [
            "2026-12-02",
            "2026/12-02T00:00:00Z",
            "2026-12/02T00:00:00Z",
            "2026-12-02 00:00:00Z",
            "2026-12-02T00-00:00Z",
            "2026-12-02T00:00-00Z",
            "2026-12-02T00:00:00+",
            "2019-12-02T00:00:00Z",
            "2026-00-02T00:00:00Z",
            "2026-13-02T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "2026-12-02T24:00:00Z",
            "2026-12-02T00:60:00Z",
            "2026-12-02T00:00:60Z",
            "2026-ab-02T00:00:00Z",
        ] {
            assert_eq!(
                plan_dependency_updates(bad, 7),
                Err("invalid-as-of-timestamp".to_owned()),
                "expected invalid timestamp for {bad}"
            );
        }
    }

    #[test]
    fn tree_scan_skips_git_and_target_and_catches_real_leaks() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("munio-hygiene-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".git")).map_err(|e| e.to_string())?;
        fs::create_dir_all(base.join("target")).map_err(|e| e.to_string())?;
        let leak = format!("https://ak.{}", forbidden_internal_domain());
        fs::write(base.join(".git/ignored.txt"), &leak).map_err(|e| e.to_string())?;
        fs::write(base.join("target/ignored.txt"), &leak).map_err(|e| e.to_string())?;
        fs::write(base.join("clean.txt"), "https://github.com/anattix/munio")
            .map_err(|e| e.to_string())?;

        assert_eq!(scan_tree_for_internal_endpoints(&base), Ok(()));

        fs::write(base.join("leaked.txt"), &leak).map_err(|e| e.to_string())?;
        assert_eq!(
            scan_tree_for_internal_endpoints(&base),
            Err("forbidden-internal-endpoint".to_owned())
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}

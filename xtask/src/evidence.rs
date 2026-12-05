//! Cryptographic evidence, bootstrap tree-digest, and quality-gate verification decisions.

use std::collections::{BTreeMap, BTreeSet};

/// A per-file coverage and mutation policy entry parsed from `ci/gates.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoverageRule {
    pub(crate) section: String,
    pub(crate) path: String,
    pub(crate) min_line_percent: u64,
    pub(crate) requires_zero_mutants: bool,
}

fn parse_quoted_strings(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find('"') {
        let after_start = &rest[start + 1..];
        let Some(end) = after_start.find('"') else {
            break;
        };
        out.push(after_start[..end].to_owned());
        rest = &after_start[end + 1..];
    }
    out
}

/// Parse all `[coverage.*]` sections from `ci/gates.toml`, skipping sections that explicitly
/// declare `numeric_floor = "none"`.
pub(crate) fn parse_coverage_rules(gates_toml: &str) -> Result<Vec<CoverageRule>, String> {
    let mut rules = Vec::new();
    let mut current_section: Option<String> = None;
    let mut current_paths: Vec<String> = Vec::new();
    let mut current_min: Option<u64> = None;
    let mut current_no_floor = false;
    let mut current_zero_mutants = false;
    let mut in_paths_array = false;

    let flush_section = |section: &mut Option<String>,
                         paths: &mut Vec<String>,
                         min: &mut Option<u64>,
                         no_floor: &mut bool,
                         zero_mutants: &mut bool,
                         out: &mut Vec<CoverageRule>|
     -> Result<(), String> {
        if let Some(sec) = section.take() {
            let exempt = *no_floor;
            let req_zero = *zero_mutants;
            *no_floor = false;
            *zero_mutants = false;
            if exempt {
                paths.clear();
                *min = None;
                return Ok(());
            }
            if paths.is_empty() {
                return Err(format!("coverage section [{sec}] declares no paths"));
            }
            let min_pct = min.take().ok_or_else(|| {
                format!("coverage section [{sec}] missing minimum_line_percent_per_file")
            })?;
            for path in paths.drain(..) {
                out.push(CoverageRule {
                    section: sec.clone(),
                    path,
                    min_line_percent: min_pct,
                    requires_zero_mutants: req_zero,
                });
            }
        }
        Ok(())
    };

    for raw_line in gates_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_paths_array = false;
            flush_section(
                &mut current_section,
                &mut current_paths,
                &mut current_min,
                &mut current_no_floor,
                &mut current_zero_mutants,
                &mut rules,
            )?;
            if header.starts_with("coverage.") {
                current_section = Some(header.to_owned());
            }
            continue;
        }
        if current_section.is_none() {
            continue;
        }
        if in_paths_array {
            current_paths.extend(parse_quoted_strings(line));
            if line.contains(']') {
                in_paths_array = false;
            }
            continue;
        }
        if let Some(rhs) = line.strip_prefix("paths")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let val = val.trim();
            current_paths.extend(parse_quoted_strings(val));
            if !val.contains(']') {
                in_paths_array = true;
            }
        } else if let Some(rhs) = line.strip_prefix("minimum_line_percent_per_file")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let parsed = val
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("invalid minimum_line_percent_per_file `{val}`: {e}"))?;
            current_min = Some(parsed);
        } else if let Some(rhs) = line.strip_prefix("numeric_floor")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
            && val.trim() == "\"none\""
        {
            current_no_floor = true;
        } else if let Some(rhs) =
            line.strip_prefix("maximum_surviving_viable_non_equivalent_mutants_per_file")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
            && val.trim() == "0"
        {
            current_zero_mutants = true;
        }
    }
    flush_section(
        &mut current_section,
        &mut current_paths,
        &mut current_min,
        &mut current_no_floor,
        &mut current_zero_mutants,
        &mut rules,
    )?;

    if rules.is_empty() {
        return Err("ci/gates.toml declared zero [coverage.*] rules".to_owned());
    }
    Ok(rules)
}

/// Derive the deduplicated ordered list of source files that require zero surviving viable
/// non-equivalent mutants across every `[coverage.*]` section in `ci/gates.toml`.
pub(crate) fn mutation_target_paths(gates_toml: &str) -> Result<Vec<String>, String> {
    let rules = parse_coverage_rules(gates_toml)?;
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        if rule.requires_zero_mutants && seen.insert(rule.path.clone()) {
            targets.push(rule.path);
        }
    }
    if targets.is_empty() {
        return Err("ci/gates.toml declared zero mutation-gated paths".to_owned());
    }
    Ok(targets)
}

fn extract_json_u64_field(slice: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let pos = slice.find(&needle)?;
    let after_key = &slice[pos + needle.len()..];
    let colon = after_key.find(':')?;
    let digits = after_key[colon + 1..].trim_start();
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    digits[..end].parse::<u64>().ok()
}

/// Extract per-file `(count, covered)` line totals from `cargo llvm-cov --json --summary-only`.
fn parse_llvm_cov_file_lines(json_report: &str) -> Result<BTreeMap<String, (u64, u64)>, String> {
    let mut results = BTreeMap::new();
    let mut cursor = json_report;
    let marker = "\"filename\"";

    while let Some((_, after_marker)) = cursor.split_once(marker) {
        let Some((_, after_colon_raw)) = after_marker.split_once(':') else {
            return Err("malformed llvm-cov json: missing colon after filename".to_owned());
        };
        let after_colon = after_colon_raw.trim_start();
        let Some(name_rest) = after_colon.strip_prefix('"') else {
            cursor = after_colon;
            continue;
        };
        let Some((raw_filename, after_name)) = name_rest.split_once('"') else {
            return Err("malformed llvm-cov json: unterminated filename string".to_owned());
        };
        let filename = raw_filename.replace('\\', "/");

        // Bound search to this file entry (up to the next `"filename"` entry, if any).
        let entry_end = after_name.find(marker).unwrap_or(after_name.len());
        let entry_slice = &after_name[..entry_end];

        let Some((_, lines_slice)) = entry_slice.split_once("\"lines\"") else {
            return Err(format!(
                "malformed llvm-cov json: missing `lines` summary for `{filename}`"
            ));
        };
        let Some((_, lines_body)) = lines_slice.split_once('{') else {
            return Err(format!(
                "malformed llvm-cov json: missing `lines` object for `{filename}`"
            ));
        };
        let Some((obj, _)) = lines_body.split_once('}') else {
            return Err(format!(
                "malformed llvm-cov json: unterminated `lines` object for `{filename}`"
            ));
        };
        let count = extract_json_u64_field(obj, "count").ok_or_else(|| {
            format!("malformed llvm-cov json: missing `lines.count` for `{filename}`")
        })?;
        let covered = extract_json_u64_field(obj, "covered").ok_or_else(|| {
            format!("malformed llvm-cov json: missing `lines.covered` for `{filename}`")
        })?;

        results.insert(filename, (count, covered));
        cursor = &after_name[entry_end..];
    }

    if results.is_empty() {
        return Err("llvm-cov json contained zero file coverage entries".to_owned());
    }
    Ok(results)
}

/// Verify per-file line coverage floors declared in `ci/gates.toml` against a
/// `cargo llvm-cov --workspace --locked --json --summary-only` report.
pub(crate) fn verify_llvm_cov_json(gates_toml: &str, json_report: &str) -> Result<(), String> {
    let rules = parse_coverage_rules(gates_toml)?;
    let measured = parse_llvm_cov_file_lines(json_report)?;
    let mut violations = Vec::new();

    for rule in &rules {
        let suffix = format!("/{}", rule.path);
        let matched = measured
            .iter()
            .find(|(path, _)| path.as_str() == rule.path || path.ends_with(&suffix));
        let Some((_, &(count, covered))) = matched else {
            violations.push(format!(
                "[{}] `{}` missing from llvm-cov report (required >= {}%)",
                rule.section, rule.path, rule.min_line_percent
            ));
            continue;
        };
        let passes = count > 0
            && covered.checked_mul(100).is_some_and(|lhs| {
                count
                    .checked_mul(rule.min_line_percent)
                    .is_some_and(|rhs| lhs >= rhs)
            });
        if !passes {
            let pct_tenths = covered.saturating_mul(1000).checked_div(count).unwrap_or(0);
            violations.push(format!(
                "[{}] `{}` line coverage {}.{}% ({covered}/{count}) is below {}%",
                rule.section,
                rule.path,
                pct_tenths / 10,
                pct_tenths % 10,
                rule.min_line_percent
            ));
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "per-file coverage floor violation(s):\n- {}",
            violations.join("\n- ")
        ))
    }
}

/// Validate that a bootstrap tree digest is exactly 64 lowercase hexadecimal characters.
pub(crate) fn validate_bootstrap_tree_digest(digest: &str) -> Result<(), String> {
    if digest.len() == 64 && digest.bytes().all(is_lower_hex) {
        Ok(())
    } else {
        Err("invalid-bootstrap-tree-digest".to_owned())
    }
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Extract a flat JSON string field value `"key": "value"`.
fn extract_json_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?.trim_start();
    let after_open = after_colon.strip_prefix('"')?;
    let end = after_open.find('"')?;
    Some(&after_open[..end])
}

/// Extract a flat JSON bare token value `"key": <token>` (integer or boolean).
fn extract_json_bare<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = after_colon
        .find(|c: char| c == ',' || c == '}' || c.is_ascii_whitespace())
        .unwrap_or(after_colon.len());
    let token = &after_colon[..end];
    if token.is_empty() { None } else { Some(token) }
}

/// Validate a dual-lane maintainer evidence payload against Stage-0 ADR-0002 invariants.
pub(crate) fn validate_evidence_payload(json: &str) -> Result<(), String> {
    let lane =
        extract_json_string(json, "lane").ok_or_else(|| "untrusted-provider-lane".to_owned())?;
    if lane != "claudecode" && lane != "codex" {
        return Err("untrusted-provider-lane".to_owned());
    }

    let verdict = extract_json_string(json, "verdict")
        .ok_or_else(|| "evidence-verdict-not-pass".to_owned())?;
    if verdict != "PASS" {
        return Err("evidence-verdict-not-pass".to_owned());
    }

    let score_raw = extract_json_bare(json, "score")
        .ok_or_else(|| "evidence-score-below-threshold".to_owned())?;
    let score = score_raw
        .parse::<u8>()
        .map_err(|_| "evidence-score-below-threshold".to_owned())?;
    if !(95..=100).contains(&score) {
        return Err("evidence-score-below-threshold".to_owned());
    }

    let sha = extract_json_string(json, "commit_sha")
        .ok_or_else(|| "invalid-evidence-commit-sha".to_owned())?;
    if sha.len() != 40 || !sha.bytes().all(is_lower_hex) {
        return Err("invalid-evidence-commit-sha".to_owned());
    }

    let expired =
        extract_json_bare(json, "expired").ok_or_else(|| "evidence-expired".to_owned())?;
    if expired != "false" {
        return Err("evidence-expired".to_owned());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_tree_digest_requires_64_lowercase_hex_chars() {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(validate_bootstrap_tree_digest(valid), Ok(()));
        assert_eq!(
            validate_bootstrap_tree_digest("0123456789abcdef"),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
        let uppercase = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bootstrap_tree_digest(uppercase),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
        let non_hex = "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bootstrap_tree_digest(non_hex),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
    }

    #[test]
    fn evidence_payload_enforces_lane_verdict_score_sha_and_expiry() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let claude_ok = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":95,"commit_sha":"{sha}","expired":false}}"#
        );
        let codex_ok = format!(
            r#"{{"lane":"codex","verdict":"PASS","score":100,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(validate_evidence_payload(&claude_ok), Ok(()));
        assert_eq!(validate_evidence_payload(&codex_ok), Ok(()));

        let bad_lane = format!(
            r#"{{"lane":"unknown","verdict":"PASS","score":96,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&bad_lane),
            Err("untrusted-provider-lane".to_owned())
        );

        let bad_verdict = format!(
            r#"{{"lane":"claudecode","verdict":"FAIL","score":96,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&bad_verdict),
            Err("evidence-verdict-not-pass".to_owned())
        );

        let low_score = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":94,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&low_score),
            Err("evidence-score-below-threshold".to_owned())
        );

        let high_score = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":101,"commit_sha":"{sha}","expired":false}}"#
        );
        assert_eq!(
            validate_evidence_payload(&high_score),
            Err("evidence-score-below-threshold".to_owned())
        );

        let bad_sha = r#"{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"short","expired":false}"#;
        assert_eq!(
            validate_evidence_payload(bad_sha),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        let bad_sha_chars = r#"{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"g123456789abcdef0123456789abcdef01234567","expired":false}"#;
        assert_eq!(
            validate_evidence_payload(bad_sha_chars),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        let expired = format!(
            r#"{{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"{sha}","expired":true}}"#
        );
        assert_eq!(
            validate_evidence_payload(&expired),
            Err("evidence-expired".to_owned())
        );

        assert_eq!(
            validate_evidence_payload("{}"),
            Err("untrusted-provider-lane".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode"}"#),
            Err("evidence-verdict-not-pass".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode","verdict":"PASS","score":}"#),
            Err("evidence-score-below-threshold".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode","verdict":"PASS","score":"nan"}"#),
            Err("evidence-score-below-threshold".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(r#"{"lane":"claudecode","verdict":"PASS","score":96}"#),
            Err("invalid-evidence-commit-sha".to_owned())
        );
        assert_eq!(
            validate_evidence_payload(&format!(
                r#"{{"lane":"claudecode","verdict":"PASS","score":96,"commit_sha":"{sha}"}}"#
            )),
            Err("evidence-expired".to_owned())
        );
    }

    const SAMPLE_GATES: &str = r#"
[coverage.xtask_decisions]
paths = ["xtask/src/policy.rs", "xtask/src/evidence.rs"]
minimum_line_percent_per_file = 95
maximum_surviving_viable_non_equivalent_mutants_per_file = 0

[coverage.xtask_glue]
paths = ["xtask/src/quality.rs"]
numeric_floor = "none"
mutation_requirement = "none"

[coverage.core_decisions]
paths = [
    "crates/munio-contracts/src/ids.rs",
    "crates/munio-kernel/src/trust.rs",
    "xtask/src/evidence.rs",
]
minimum_line_percent_per_file = 95
maximum_surviving_viable_non_equivalent_mutants_per_file = 0

[coverage.cli_surface]
paths = ["crates/munio-cli/src/lib.rs"]
minimum_line_percent_per_file = 90
mutation_requirement = "none"
"#;

    fn make_report(entries: &[(&str, u64, u64)]) -> String {
        let files: Vec<String> = entries
            .iter()
            .map(|(path, count, covered)| {
                format!(
                    r#"{{"filename":"/repo/{path}","summary":{{"lines":{{"count":{count},"covered":{covered},"percent":0.0}}}}}}"#
                )
            })
            .collect();
        format!(r#"{{"data":[{{"files":[{}]}}]}}"#, files.join(","))
    }

    #[test]
    fn per_file_coverage_and_mutation_scope_decisions_fail_closed() {
        let targets = mutation_target_paths(SAMPLE_GATES);
        assert_eq!(
            targets,
            Ok(vec![
                "xtask/src/policy.rs".to_owned(),
                "xtask/src/evidence.rs".to_owned(),
                "crates/munio-contracts/src/ids.rs".to_owned(),
                "crates/munio-kernel/src/trust.rs".to_owned(),
            ])
        );
        let no_mutants_gates =
            "[coverage.cli_surface]\npaths = [\"a.rs\"]\nminimum_line_percent_per_file = 90\n";
        assert!(mutation_target_paths(no_mutants_gates).is_err());
        assert!(parse_coverage_rules("[gates.other]\nfoo = 1\n").is_err());
        assert!(
            parse_coverage_rules("[coverage.bad]\nminimum_line_percent_per_file = 95\n").is_err()
        );
        assert!(parse_coverage_rules("[coverage.bad]\npaths = [\"a.rs\"]\n").is_err());
        assert!(
            parse_coverage_rules(
                "[coverage.bad]\npaths = [\"a.rs\"]\nminimum_line_percent_per_file = nope\n"
            )
            .is_err()
        );

        let passing = make_report(&[
            ("xtask/src/policy.rs", 100, 95),
            ("xtask/src/evidence.rs", 100, 96),
            ("crates/munio-contracts/src/ids.rs", 200, 195),
            ("crates/munio-kernel/src/trust.rs", 100, 95),
            ("crates/munio-cli/src/lib.rs", 100, 90),
        ]);
        assert_eq!(verify_llvm_cov_json(SAMPLE_GATES, &passing), Ok(()));

        // Aggregate core coverage > 95%, yet trust.rs is 94% (< 95%): must fail.
        let hidden_core_regression = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 900, 900),
            ("crates/munio-kernel/src/trust.rs", 100, 94),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        let core_err = verify_llvm_cov_json(SAMPLE_GATES, &hidden_core_regression);
        assert!(core_err.is_err());
        if let Err(msg) = core_err {
            assert!(msg.contains("crates/munio-kernel/src/trust.rs"));
            assert!(msg.contains("94.0%"));
        }

        // Core files are 100%, yet CLI is 89% (< 90%): must fail.
        let cli_regression = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
            ("crates/munio-cli/src/lib.rs", 100, 89),
        ]);
        let cli_err = verify_llvm_cov_json(SAMPLE_GATES, &cli_regression);
        assert!(cli_err.is_err());
        if let Err(msg) = cli_err {
            assert!(msg.contains("crates/munio-cli/src/lib.rs"));
            assert!(msg.contains("89.0%"));
        }

        // Zero-line file or missing file or malformed JSON must fail closed.
        let zero_lines = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 0, 0),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        assert!(verify_llvm_cov_json(SAMPLE_GATES, &zero_lines).is_err());

        let missing_cli = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
        ]);
        assert!(verify_llvm_cov_json(SAMPLE_GATES, &missing_cli).is_err());

        for bad_json in [
            "{}",
            r#"{"filename"}"#,
            r#"{"filename":"unterminated"#,
            r#"{"filename":"a.rs"}"#,
            r#"{"filename":"a.rs","lines":123}"#,
            r#"{"filename":"a.rs","lines":{"count":10}"#,
            r#"{"filename":"a.rs","lines":{"covered":10}}"#,
            r#"{"filename":"a.rs","lines":{"count":10}}"#,
            r#"{"filename":"a.rs","lines":{"count":"x","covered":1}}"#,
        ] {
            assert!(verify_llvm_cov_json(SAMPLE_GATES, bad_json).is_err());
        }
    }
}

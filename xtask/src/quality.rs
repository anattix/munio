//! Thin process-spawning quality gate runner (`ADR-0006`: glue only, no decision logic).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::evidence::validate_bootstrap_tree_digest;
use crate::hygiene::run_hygiene;
use crate::policy::run_policy_check;

fn run_step(repo_root: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "command `{program} {}` failed with {status}",
            args.join(" ")
        ))
    }
}

fn run_step_capture_stdout(
    repo_root: &Path,
    program: &str,
    args: &[&str],
) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "command `{program} {}` failed with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|e| format!("non-utf8 stdout from `{program} {}`: {e}", args.join(" ")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CoverageRule {
    section: String,
    path: String,
    min_line_percent: u64,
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

fn parse_coverage_rules(gates_toml: &str) -> Result<Vec<CoverageRule>, String> {
    let mut rules = Vec::new();
    let mut current_section: Option<String> = None;
    let mut current_paths: Vec<String> = Vec::new();
    let mut current_min: Option<u64> = None;
    let mut current_no_floor = false;
    let mut in_paths_array = false;

    let flush_section = |section: &mut Option<String>,
                         paths: &mut Vec<String>,
                         min: &mut Option<u64>,
                         no_floor: &mut bool,
                         out: &mut Vec<CoverageRule>|
     -> Result<(), String> {
        if let Some(sec) = section.take() {
            let exempt = *no_floor;
            *no_floor = false;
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
        if line.starts_with('[') && line.ends_with(']') {
            in_paths_array = false;
            flush_section(
                &mut current_section,
                &mut current_paths,
                &mut current_min,
                &mut current_no_floor,
                &mut rules,
            )?;
            let header = &line[1..line.len() - 1];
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
        }
    }
    flush_section(
        &mut current_section,
        &mut current_paths,
        &mut current_min,
        &mut current_no_floor,
        &mut rules,
    )?;

    if rules.is_empty() {
        return Err("ci/gates.toml declared zero [coverage.*] rules".to_owned());
    }
    Ok(rules)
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

    while let Some(pos) = cursor.find(marker) {
        let after_marker = &cursor[pos + marker.len()..];
        let Some(colon) = after_marker.find(':') else {
            return Err("malformed llvm-cov json: missing colon after filename".to_owned());
        };
        let after_colon = after_marker[colon + 1..].trim_start();
        if !after_colon.starts_with('"') {
            cursor = after_colon;
            continue;
        }
        let name_rest = &after_colon[1..];
        let Some(name_end) = name_rest.find('"') else {
            return Err("malformed llvm-cov json: unterminated filename string".to_owned());
        };
        let filename = name_rest[..name_end].replace('\\', "/");
        let after_name = &name_rest[name_end + 1..];

        // Bound search to this file entry (up to the next `"filename"` entry, if any).
        let entry_end = after_name.find(marker).unwrap_or(after_name.len());
        let entry_slice = &after_name[..entry_end];

        let Some(lines_pos) = entry_slice.find("\"lines\"") else {
            return Err(format!(
                "malformed llvm-cov json: missing `lines` summary for `{filename}`"
            ));
        };
        let lines_slice = &entry_slice[lines_pos..];
        let Some(brace_open) = lines_slice.find('{') else {
            return Err(format!(
                "malformed llvm-cov json: missing `lines` object for `{filename}`"
            ));
        };
        let lines_body = &lines_slice[brace_open + 1..];
        let Some(brace_close) = lines_body.find('}') else {
            return Err(format!(
                "malformed llvm-cov json: unterminated `lines` object for `{filename}`"
            ));
        };
        let obj = &lines_body[..brace_close];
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

/// Execute the requested CI tier (`fast`, `full`, or `release`) against `repo_root`.
pub(crate) fn run_ci(
    repo_root: &Path,
    tier: &str,
    bootstrap_tree_digest: Option<&str>,
) -> Result<(), String> {
    if let Some(digest) = bootstrap_tree_digest {
        validate_bootstrap_tree_digest(digest)?;
    }

    run_policy_check(repo_root)?;
    run_hygiene(repo_root)?;

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    match tier {
        "fast" => {
            run_step(repo_root, &cargo, &["fmt", "--all", "--", "--check"])?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
            )?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "nextest",
                    "run",
                    "--workspace",
                    "--locked",
                    "--profile",
                    "ci",
                ],
            )?;
            Ok(())
        }
        "full" | "release" => {
            let gates_toml = fs::read_to_string(repo_root.join("ci/gates.toml"))
                .map_err(|e| format!("failed to read ci/gates.toml: {e}"))?;
            let core_paths: Vec<String> = parse_coverage_rules(&gates_toml)?
                .into_iter()
                .filter(|r| r.section == "coverage.core_decisions")
                .map(|r| r.path)
                .collect();

            run_step(repo_root, &cargo, &["fmt", "--all", "--", "--check"])?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
            )?;
            run_step(
                repo_root,
                &cargo,
                &[
                    "nextest",
                    "run",
                    "--workspace",
                    "--locked",
                    "--profile",
                    "ci",
                ],
            )?;
            run_step(
                repo_root,
                &cargo,
                &["test", "--workspace", "--doc", "--locked"],
            )?;
            run_step(repo_root, &cargo, &["deny", "--all-features", "check"])?;
            run_step(repo_root, &cargo, &["vet", "--locked"])?;

            let cov_json = run_step_capture_stdout(
                repo_root,
                &cargo,
                &[
                    "llvm-cov",
                    "--workspace",
                    "--locked",
                    "--json",
                    "--summary-only",
                ],
            )?;
            verify_llvm_cov_json(&gates_toml, &cov_json)?;

            let mut mutants_args: Vec<&str> = vec!["mutants", "--no-times", "--timeout", "60"];
            for path in &core_paths {
                mutants_args.push("-f");
                mutants_args.push(path.as_str());
            }
            run_step(repo_root, &cargo, &mutants_args)?;
            run_step(repo_root, &cargo, &["kani", "--workspace"])?;
            Ok(())
        }
        other => Err(format!("unknown-ci-tier: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_GATES: &str = r#"
[coverage.core_decisions]
paths = [
    "crates/munio-contracts/src/ids.rs",
    "crates/munio-kernel/src/trust.rs",
]
minimum_line_percent_per_file = 95

[coverage.cli_surface]
paths = ["crates/munio-cli/src/lib.rs"]
minimum_line_percent_per_file = 90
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
    fn per_file_coverage_enforces_core_and_cli_floors_independently_of_aggregate() {
        let passing = make_report(&[
            ("crates/munio-contracts/src/ids.rs", 200, 195),
            ("crates/munio-kernel/src/trust.rs", 100, 95),
            ("crates/munio-cli/src/lib.rs", 100, 90),
        ]);
        assert_eq!(verify_llvm_cov_json(SAMPLE_GATES, &passing), Ok(()));

        // Aggregate core coverage is 99.4% (994/1000), yet trust.rs is 94% (< 95%): must fail.
        let hidden_core_regression = make_report(&[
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

        // Missing required file must fail closed.
        let missing_cli = make_report(&[
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
        ]);
        assert!(verify_llvm_cov_json(SAMPLE_GATES, &missing_cli).is_err());
    }
}

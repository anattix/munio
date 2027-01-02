//! Validation and CI workflow binding checks for `ci/matrix.toml`.

use std::collections::{BTreeMap, BTreeSet};

use super::extract_toml_string;
use super::workflow::{
    CustodySealGateContract, JobParseMode, LOCAL_TREE_HYGIENE_CMD, WorkflowJob, WorkflowStep,
    find_env_var_for_expr, is_failure_suppressed_flag, is_valid_shell_ident,
    job_has_read_only_permissions, parse_canonical_mutation_max_parallel,
    parse_custody_seal_gate_contract, parse_exact_logical_shell_lines, parse_workflow_jobs_raw,
    render_pinned_mutation_shards_max_parallel_expr, step_enforces_custody_seal_gate,
    step_is_exact_pre_cargo_action, step_is_pinned_cache_restore, step_is_pinned_cache_save,
    step_is_pinned_checkout, strip_comment_outside_quotes,
};
use crate::hygiene::{try_sha256_hex, unquote_toml_string};

const PRIMARY_LINUX_TARGET: &str = "x86_64-unknown-linux-gnu";
const PRIMARY_LINUX_RUNNER: &str = "ubuntu-24.04";
const SUPPLY_CHAIN_JOB: &str = "supply-chain";
const SUPPLY_CHAIN_JOB_NAME: &str = "Supply-Chain Gates";
const TOOL_CACHE_SCRIPT_PATH: &str = "ci/scripts/provision-cargo-tool.py";
const PINNED_TOOL_CACHE_FORMAT: &str = "pinned-release-archive-v1";
const REGISTRY_CACHE_STEP_ID: &str = "cache-registry";
const REGISTRY_CACHE_PATH: &str = "~/.cargo/registry/index";
const REGISTRY_CACHE_KEY: &str =
    "cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}";
const KANI_CACHE_STEP_ID: &str = "cache-kani";
const KANI_CACHE_PATH: &str = "~/.munio-tool-cache/kani-verifier\n~/.kani";
const PYTHON_311_CHECK_CMD: &str =
    "python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'";
/// Pinned LF-normalized SHA-256 digest of `ci/scripts/provision-cargo-tool.py`.
pub(crate) const PINNED_PROVISION_CARGO_TOOL_SCRIPT_SHA256: &str =
    "3966d949f6168d8fc6a035083dd305c56a68ec64f6678b75ee82ff5c6d2afcfa";
const COVERAGE_CHECK_JOB: &str = "coverage-check";
const KANI_PROOFS_MATRIX_JOB: &str = "kani-proofs-matrix";
const KANI_PROOFS_AGGREGATE_JOB: &str = "kani-proofs";
const KANI_PROOFS_AGGREGATE_NAME: &str = "Bounded Kani Formal Verification";
const MAX_KANI_PROOFS_TIMEOUT_MINUTES: u32 = 120;
const MAX_KANI_PROOFS_AGGREGATE_TIMEOUT_MINUTES: u32 = 15;
const MUTATION_PLAN_JOB: &str = "mutation-plan";
const MAX_PRIMARY_MUTATION_PLAN_TIMEOUT_MINUTES: u32 = 15;
const MUTATION_SHARDS_JOB: &str = "mutation-shards";
const MUTATION_SHARDS_IF_EXPR: &str = "needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''";
const MUTATION_SHARDS_MATRIX_EXPR: &str = "${{ fromJson(needs.mutation-plan.outputs.shards) }}";
const MAX_PRIMARY_MUTATION_SHARD_TIMEOUT_MINUTES: u32 = 120;
const POSTGRES_RLS_MATRIX_JOB: &str = "postgres-rls-conformance-matrix";
const POSTGRES_RLS_AGGREGATE_JOB: &str = "postgres-rls-conformance";
const POSTGRES_RLS_AGGREGATE_NAME: &str = "PostgreSQL RLS Conformance";
const MAX_POSTGRES_RLS_MATRIX_TIMEOUT_MINUTES: u32 = 30;
const MAX_POSTGRES_RLS_AGGREGATE_TIMEOUT_MINUTES: u32 = 15;
const REQUIRED_POSTGRES_RLS_MAJORS: [&str; 5] = ["15", "16", "17", "18", "19"];

const REQUIRED_NATIVE_MATRIX_TARGETS: [(&str, &str); 3] = [
    ("aarch64-unknown-linux-gnu", "ubuntu-24.04-arm"),
    ("x86_64-pc-windows-msvc", "windows-2022"),
    ("aarch64-apple-darwin", "macos-15"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CiMatrixTarget {
    pub(super) target: String,
    pub(super) rust_tier: String,
    pub(super) host_runner: String,
    pub(super) execution_mode: String,
    pub(super) tools: Vec<String>,
    pub(super) feature_profile: String,
    pub(super) activation_consumer: String,
    pub(super) active: bool,
    pub(super) coverage_scope: String,
}

#[derive(Default)]
struct CiMatrixTargetDraft {
    target: Option<String>,
    rust_tier: Option<String>,
    host_runner: Option<String>,
    execution_mode: Option<String>,
    tools: Option<Vec<String>>,
    feature_profile: Option<String>,
    activation_consumer: Option<String>,
    active: Option<bool>,
    coverage_scope: Option<String>,
}

fn parse_strict_toml_string_list(raw: &str) -> Result<Vec<String>, String> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('"') else {
            return Err("malformed-ci-matrix".to_owned());
        };
        let mut item = String::new();
        let mut chars = after_open.char_indices();
        let mut end_idx = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '"' {
                end_idx = Some(idx);
                break;
            }
            if ch == '\\' {
                let Some((_, esc)) = chars.next() else {
                    return Err("malformed-ci-matrix".to_owned());
                };
                match esc {
                    '"' => item.push('"'),
                    '\\' => item.push('\\'),
                    _ => return Err("malformed-ci-matrix".to_owned()),
                }
            } else if ch.is_control() {
                return Err("malformed-ci-matrix".to_owned());
            } else {
                item.push(ch);
            }
        }
        let Some(close_idx) = end_idx else {
            return Err("malformed-ci-matrix".to_owned());
        };
        if !seen.insert(item.clone()) {
            return Err("malformed-ci-matrix".to_owned());
        }
        items.push(item);
        rest = after_open[close_idx + 1..].trim_start();
        if rest.is_empty() {
            break;
        }
        let Some(after_comma) = rest.strip_prefix(',') else {
            return Err("malformed-ci-matrix".to_owned());
        };
        rest = after_comma.trim_start();
    }
    Ok(items)
}

fn is_valid_crate_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.last() != Some(&b'-')
        && !name.contains("--")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn collect_governed_packages(gates_toml: &str) -> Result<BTreeSet<String>, String> {
    let mut packages = BTreeSet::new();
    let mut in_coverage_section = false;
    let mut saw_paths_in_section = false;
    let mut collector = super::TomlArrayCollector::default();

    let mut record_paths = |array_body: &str| -> Result<(), String> {
        for rel in super::parse_string_list(array_body)
            .map_err(|err| format!("invalid-coverage-paths: {err}"))?
        {
            if rel.starts_with("xtask/") {
                packages.insert("xtask".to_owned());
            } else if let Some(rest) = rel.strip_prefix("crates/")
                && let Some((pkg, _)) = rest.split_once('/')
                && is_valid_crate_name(pkg)
            {
                packages.insert(pkg.to_owned());
            }
        }
        Ok(())
    };

    for raw_line in gates_toml.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if collector.is_active() {
            if let Some(body) = collector
                .push_line(line)
                .map_err(|()| "invalid-coverage-paths: invalid-toml-array".to_owned())?
            {
                record_paths(&body)?;
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line.trim_matches(|c| c == '[' || c == ']').trim();
            in_coverage_section = section.starts_with("coverage.");
            saw_paths_in_section = false;
            continue;
        }
        if in_coverage_section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == "paths"
        {
            if saw_paths_in_section {
                return Err("invalid-coverage-paths: invalid-toml-array".to_owned());
            }
            saw_paths_in_section = true;
            if let Some(body) = collector
                .start(rhs)
                .map_err(|()| "invalid-coverage-paths: invalid-toml-array".to_owned())?
            {
                record_paths(&body)?;
            }
        }
    }
    if collector.is_active() {
        return Err("invalid-coverage-paths: invalid-toml-array".to_owned());
    }
    Ok(packages)
}

fn toml_first_segment_is_ci_capacity(raw: &str) -> bool {
    let head = raw.trim().split('.').next().unwrap_or("").trim();
    matches!(head, "ci_capacity" | "\"ci_capacity\"" | "'ci_capacity'")
}

fn parse_ci_capacity_pr_mutation_max_parallel(gates_toml: &str) -> Result<u32, String> {
    let mut in_any_table = false;
    let mut in_ci_capacity = false;
    let mut seen_ci_capacity = false;
    let mut pr_mutation_max_parallel: Option<u32> = None;

    for raw_line in gates_toml.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_any_table = true;
            let inner = line.trim_matches(|c| c == '[' || c == ']').trim();
            if line == "[ci_capacity]" {
                if seen_ci_capacity {
                    return Err("invalid-ci-capacity".to_owned());
                }
                seen_ci_capacity = true;
                in_ci_capacity = true;
            } else if toml_first_segment_is_ci_capacity(inner) {
                return Err("invalid-ci-capacity".to_owned());
            } else {
                in_ci_capacity = false;
            }
            continue;
        }
        if in_ci_capacity {
            let Some((lhs, rhs)) = line.split_once('=') else {
                return Err("invalid-ci-capacity".to_owned());
            };
            if lhs.trim() != "pr_mutation_max_parallel" || pr_mutation_max_parallel.is_some() {
                return Err("invalid-ci-capacity".to_owned());
            }
            let cap = parse_canonical_mutation_max_parallel(rhs.trim())
                .ok_or_else(|| "invalid-ci-capacity".to_owned())?;
            pr_mutation_max_parallel = Some(cap);
        } else if !in_any_table
            && let Some((lhs, _)) = line.split_once('=')
            && toml_first_segment_is_ci_capacity(lhs)
        {
            return Err("invalid-ci-capacity".to_owned());
        }
    }

    pr_mutation_max_parallel.ok_or_else(|| "missing-ci-capacity".to_owned())
}

fn finalize_ci_matrix_target(
    draft: CiMatrixTargetDraft,
    seen_targets: &mut BTreeSet<String>,
) -> Result<CiMatrixTarget, String> {
    let target = draft
        .target
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    if !seen_targets.insert(target.clone()) {
        return Err("duplicate-ci-matrix-target".to_owned());
    }
    let rust_tier = draft
        .rust_tier
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    if !matches!(
        rust_tier.as_str(),
        "tier-1-host" | "tier-1-no-host" | "tier-2-host" | "tier-2-no-host"
    ) {
        return Err("invalid-ci-matrix-target".to_owned());
    }
    let host_runner = draft
        .host_runner
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    let execution_mode = draft
        .execution_mode
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    if !matches!(
        execution_mode.as_str(),
        "native" | "cross-wow64" | "cross-best-effort" | "browser-wasm"
    ) {
        return Err("invalid-ci-matrix-target".to_owned());
    }
    let tools = draft
        .tools
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    if tools.is_empty() || tools.iter().any(|t| t.trim().is_empty()) {
        return Err("invalid-ci-matrix-target".to_owned());
    }
    let feature_profile = draft
        .feature_profile
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    if !matches!(
        feature_profile.as_str(),
        "default" | "agent" | "agent-i686" | "wasm"
    ) {
        return Err("invalid-ci-matrix-target".to_owned());
    }
    let activation_consumer = draft
        .activation_consumer
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    if !is_valid_crate_name(&activation_consumer) {
        return Err("invalid-ci-matrix-target".to_owned());
    }
    let active = draft
        .active
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;
    let coverage_scope = draft
        .coverage_scope
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "malformed-ci-matrix".to_owned())?;

    Ok(CiMatrixTarget {
        target,
        rust_tier,
        host_runner,
        execution_mode,
        tools,
        feature_profile,
        activation_consumer,
        active,
        coverage_scope,
    })
}

/// Strictly parse `ci/matrix.toml`, enforcing `schema_version = 1`, complete required fields,
/// recognized tiers/modes, non-empty tool declarations, and unique target triples.
pub(super) fn parse_ci_matrix(matrix_toml: &str) -> Result<Vec<CiMatrixTarget>, String> {
    let mut schema_version_ok = false;
    let mut current: Option<CiMatrixTargetDraft> = None;
    let mut seen_targets = BTreeSet::new();
    let mut targets = Vec::new();

    for raw_line in matrix_toml.lines() {
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[targets]]" {
            if let Some(prev) = current.take() {
                targets.push(finalize_ci_matrix_target(prev, &mut seen_targets)?);
            }
            current = Some(CiMatrixTargetDraft::default());
            continue;
        }
        if trimmed.starts_with('[') {
            return Err("malformed-ci-matrix".to_owned());
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err("malformed-ci-matrix".to_owned());
        };
        let key = k.trim();
        let val = v.trim();
        if current.is_none() {
            if key == "schema_version" && val == "1" && !schema_version_ok {
                schema_version_ok = true;
                continue;
            }
            return Err("malformed-ci-matrix".to_owned());
        }
        let Some(draft) = current.as_mut() else {
            return Err("malformed-ci-matrix".to_owned());
        };
        match key {
            "target"
            | "rust_tier"
            | "host_runner"
            | "execution_mode"
            | "feature_profile"
            | "activation_consumer"
            | "coverage_scope" => {
                let unquoted =
                    unquote_toml_string(val).ok_or_else(|| "malformed-ci-matrix".to_owned())?;
                let slot = match key {
                    "target" => &mut draft.target,
                    "rust_tier" => &mut draft.rust_tier,
                    "host_runner" => &mut draft.host_runner,
                    "execution_mode" => &mut draft.execution_mode,
                    "feature_profile" => &mut draft.feature_profile,
                    "activation_consumer" => &mut draft.activation_consumer,
                    _ => &mut draft.coverage_scope,
                };
                if slot.replace(unquoted.to_owned()).is_some() {
                    return Err("malformed-ci-matrix".to_owned());
                }
            }
            "tools" => {
                let parsed = parse_strict_toml_string_list(val)?;
                if draft.tools.replace(parsed).is_some() {
                    return Err("malformed-ci-matrix".to_owned());
                }
            }
            "active" => {
                let parsed = match val {
                    "true" => true,
                    "false" => false,
                    _ => return Err("malformed-ci-matrix".to_owned()),
                };
                if draft.active.replace(parsed).is_some() {
                    return Err("malformed-ci-matrix".to_owned());
                }
            }
            _ => return Err("malformed-ci-matrix".to_owned()),
        }
    }

    if !schema_version_ok {
        return Err("malformed-ci-matrix".to_owned());
    }
    if let Some(last) = current {
        targets.push(finalize_ci_matrix_target(last, &mut seen_targets)?);
    }
    if targets.is_empty() {
        return Err("malformed-ci-matrix".to_owned());
    }
    Ok(targets)
}

fn extract_toml_bool(toml_text: &str, section: &str, key: &str) -> Result<Option<bool>, String> {
    let mut current_section = "";
    let mut saw_target_section = false;
    let mut found: Option<bool> = None;
    for raw_line in toml_text.lines() {
        let line = crate::evidence::strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line.trim_matches(|c| c == '[' || c == ']').trim();
            if current_section == section {
                if saw_target_section {
                    return Err("invalid-ci-matrix-tool-pin".to_owned());
                }
                saw_target_section = true;
            }
            continue;
        }
        if current_section == section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            let value = match rhs.trim() {
                "true" => true,
                "false" => false,
                _ => return Err("invalid-ci-matrix-tool-pin".to_owned()),
            };
            if found.replace(value).is_some() {
                return Err("invalid-ci-matrix-tool-pin".to_owned());
            }
        }
    }
    Ok(found)
}

fn extract_pinned_toolchain_channel(tools_lock_toml: &str) -> Result<String, String> {
    let channel = extract_toml_string(tools_lock_toml, "toolchain", "channel")
        .map_err(|_| "invalid-ci-matrix-toolchain-pin".to_owned())?
        .ok_or_else(|| "missing-ci-matrix-toolchain-pin".to_owned())?;
    if channel.is_empty()
        || !channel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("invalid-ci-matrix-toolchain-pin".to_owned());
    }
    Ok(channel)
}

fn extract_pinned_active_tool_version(
    tools_lock_toml: &str,
    section: &str,
) -> Result<String, String> {
    let version = extract_toml_string(tools_lock_toml, section, "version")
        .map_err(|_| "invalid-ci-matrix-tool-pin".to_owned())?
        .ok_or_else(|| "missing-ci-matrix-tool-pin".to_owned())?;
    if version.is_empty()
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("invalid-ci-matrix-tool-pin".to_owned());
    }
    if extract_toml_bool(tools_lock_toml, section, "active")? != Some(true) {
        return Err("invalid-ci-matrix-tool-pin".to_owned());
    }
    Ok(version)
}

fn extract_pinned_tool_cache_format(tools_lock_toml: &str) -> Result<String, String> {
    let format = extract_toml_string(tools_lock_toml, "tool_cache", "install_format")
        .map_err(|_| "invalid-ci-tool-cache-format".to_owned())?
        .ok_or_else(|| "missing-ci-tool-cache-format".to_owned())?;
    if format != PINNED_TOOL_CACHE_FORMAT {
        return Err("invalid-ci-tool-cache-format".to_owned());
    }
    Ok(format)
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_pinned_archive_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    let lower = rest.to_ascii_lowercase();
    lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.xz")
        || lower.ends_with(".zip")
}

fn is_valid_pinned_archive_member(member: &str, expected_bin_name: &str) -> bool {
    if member.contains('\\') {
        return false;
    }
    let mut cleaned = member;
    while let Some(stripped) = cleaned.strip_prefix("./") {
        cleaned = stripped;
    }
    let mut last_part = "";
    for part in cleaned.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
        last_part = part;
    }
    last_part == expected_bin_name
}

fn validate_pinned_tool_artifact(
    tools_lock_toml: &str,
    tool: &str,
    target: &str,
) -> Result<(), String> {
    let section = format!("tools.{tool}.artifacts.{target}");
    let url = extract_toml_string(tools_lock_toml, &section, "url")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let archive_sha256 = extract_toml_string(tools_lock_toml, &section, "archive_sha256")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let archive_member = extract_toml_string(tools_lock_toml, &section, "archive_member")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let binary_sha256 = extract_toml_string(tools_lock_toml, &section, "binary_sha256")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;

    let expected_bin_name = if target.contains("windows") {
        format!("{tool}.exe")
    } else {
        tool.to_owned()
    };
    if !is_valid_pinned_archive_url(&url)
        || !is_lowercase_sha256_hex(&archive_sha256)
        || !is_lowercase_sha256_hex(&binary_sha256)
        || !is_valid_pinned_archive_member(&archive_member, &expected_bin_name)
    {
        return Err("invalid-ci-tool-artifact-pin".to_owned());
    }
    Ok(())
}

fn is_valid_pinned_kani_archive_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    is_valid_pinned_archive_url(url) && (lower.ends_with(".tar.gz") || lower.ends_with(".tgz"))
}

const REQUIRED_KANI_SETUP_COMPONENTS: [&str; 4] =
    ["rustc-dev", "rust-src", "llvm-tools", "rustfmt"];

fn is_valid_setup_toolchain(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_valid_rustup_component_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn canonical_rustup_component_name(value: &str) -> &str {
    match value {
        "llvm-tools-preview" => "llvm-tools",
        "rustfmt-preview" => "rustfmt",
        "clippy-preview" => "clippy",
        "miri-preview" => "miri",
        "rls-preview" => "rls",
        "rust-analyzer-preview" => "rust-analyzer",
        other => other,
    }
}

fn validate_pinned_kani_artifact(tools_lock_toml: &str, target: &str) -> Result<(), String> {
    let section = format!("tools.kani-verifier.artifacts.{target}");
    let url = extract_toml_string(tools_lock_toml, &section, "url")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let archive_sha256 = extract_toml_string(tools_lock_toml, &section, "archive_sha256")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let bundle_tree_sha256 = extract_toml_string(tools_lock_toml, &section, "bundle_tree_sha256")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let cargo_kani_sha256 = extract_toml_string(tools_lock_toml, &section, "cargo_kani_sha256")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let kani_sha256 = extract_toml_string(tools_lock_toml, &section, "kani_sha256")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let setup_toolchain = extract_toml_string(tools_lock_toml, &section, "setup_toolchain")
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
        .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let setup_toolchain_components_raw =
        super::extract_toml_array(tools_lock_toml, &section, "setup_toolchain_components")
            .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?
            .ok_or_else(|| "missing-ci-tool-artifact-pin".to_owned())?;
    let setup_toolchain_components = super::parse_string_list(&setup_toolchain_components_raw)
        .map_err(|_| "invalid-ci-tool-artifact-pin".to_owned())?;
    if !is_valid_pinned_kani_archive_url(&url)
        || !is_lowercase_sha256_hex(&archive_sha256)
        || !is_lowercase_sha256_hex(&bundle_tree_sha256)
        || !is_lowercase_sha256_hex(&cargo_kani_sha256)
        || !is_lowercase_sha256_hex(&kani_sha256)
        || !is_valid_setup_toolchain(&setup_toolchain)
        || setup_toolchain_components.is_empty()
    {
        return Err("invalid-ci-tool-artifact-pin".to_owned());
    }
    let mut normalized_components = BTreeSet::new();
    for component in &setup_toolchain_components {
        if !is_valid_rustup_component_name(component)
            || !normalized_components.insert(canonical_rustup_component_name(component))
        {
            return Err("invalid-ci-tool-artifact-pin".to_owned());
        }
    }
    if REQUIRED_KANI_SETUP_COMPONENTS
        .iter()
        .any(|req| !normalized_components.contains(req))
    {
        return Err("invalid-ci-tool-artifact-pin".to_owned());
    }
    Ok(())
}

/// Verify that `ci/scripts/provision-cargo-tool.py` matches its reviewed pinned LF-normalized
/// SHA-256 digest.
pub(crate) fn validate_provision_cargo_tool_script_digest(script_py: &str) -> Result<(), String> {
    let lf = script_py.replace("\r\n", "\n");
    let digest = try_sha256_hex(lf.as_bytes())
        .map_err(|_| "ci-tool-cache-script-digest-failed".to_owned())?;
    if digest != PINNED_PROVISION_CARGO_TOOL_SCRIPT_SHA256 {
        return Err("ci-tool-cache-script-digest-mismatch".to_owned());
    }
    Ok(())
}

struct ToolCacheSpec<'a> {
    tool: &'a str,
    subcommand: &'a str,
    version: &'a str,
    toolchain: &'a str,
    runner: &'a str,
    target: &'a str,
    install_format: &'a str,
}

impl ToolCacheSpec<'_> {
    fn restore_step_id(&self) -> String {
        format!("cache-{}", self.tool)
    }

    fn cache_path(&self) -> String {
        format!("~/.munio-tool-cache/{}", self.tool)
    }

    fn cache_key(&self) -> String {
        format!(
            "munio-tool-{}-{}-{}-{}-{}-{}-${{{{ hashFiles('ci/tools.lock.toml', '{TOOL_CACHE_SCRIPT_PATH}') }}}}",
            self.install_format, self.tool, self.version, self.toolchain, self.runner, self.target
        )
    }

    fn linux_provision_cmd(&self) -> String {
        format!(
            "python3 {TOOL_CACHE_SCRIPT_PATH} --tool {} --subcommand {} --version {} --toolchain {} --runner {} --target {} --install-format {}",
            self.tool,
            self.subcommand,
            self.version,
            self.toolchain,
            self.runner,
            self.target,
            self.install_format
        )
    }
}

fn step_restores_pinned_tool(step: &WorkflowStep, spec: &ToolCacheSpec<'_>) -> bool {
    step_is_pinned_cache_restore(
        step,
        &spec.restore_step_id(),
        &spec.cache_path(),
        &spec.cache_key(),
    )
}

fn step_saves_pinned_tool(step: &WorkflowStep, spec: &ToolCacheSpec<'_>) -> bool {
    step_is_pinned_cache_save(
        step,
        &spec.restore_step_id(),
        &spec.cache_path(),
        &spec.cache_key(),
    )
}

fn step_restores_locked_registry_cache(step: &WorkflowStep) -> bool {
    step_is_pinned_cache_restore(
        step,
        REGISTRY_CACHE_STEP_ID,
        REGISTRY_CACHE_PATH,
        REGISTRY_CACHE_KEY,
    )
}

fn step_saves_locked_registry_cache(step: &WorkflowStep) -> bool {
    step_is_pinned_cache_save(
        step,
        REGISTRY_CACHE_STEP_ID,
        REGISTRY_CACHE_PATH,
        REGISTRY_CACHE_KEY,
    )
}

fn step_restores_pinned_kani(step: &WorkflowStep, spec: &ToolCacheSpec<'_>) -> bool {
    step_is_pinned_cache_restore(step, KANI_CACHE_STEP_ID, KANI_CACHE_PATH, &spec.cache_key())
}

fn step_saves_pinned_kani(step: &WorkflowStep, spec: &ToolCacheSpec<'_>) -> bool {
    step_is_pinned_cache_save(step, KANI_CACHE_STEP_ID, KANI_CACHE_PATH, &spec.cache_key())
}

fn step_provisions_pinned_linux_tool(step: &WorkflowStep, spec: &ToolCacheSpec<'_>) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail".to_owned(),
            PYTHON_311_CHECK_CMD.to_owned(),
            spec.linux_provision_cmd(),
        ]
}

fn step_provisions_pinned_native_nextest(
    step: &WorkflowStep,
    nextest_version: &str,
    toolchain_channel: &str,
    install_format: &str,
) -> bool {
    if step.env.len() != 2 {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, true) else {
        return false;
    };
    let Some(runner_var) = find_env_var_for_expr(&step.env, "matrix.runner") else {
        return false;
    };
    let Some(target_var) = find_env_var_for_expr(&step.env, "matrix.target") else {
        return false;
    };
    if !is_valid_shell_ident(runner_var) || !is_valid_shell_ident(target_var) {
        return false;
    }
    let expected = [
        "set -euo pipefail".to_owned(),
        "python_bin=\"\"".to_owned(),
        "for candidate in python3 python; do".to_owned(),
        "if command -v \"${candidate}\" >/dev/null 2>&1 && \"${candidate}\" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then".to_owned(),
        "python_bin=\"${candidate}\"".to_owned(),
        "break".to_owned(),
        "fi".to_owned(),
        "done".to_owned(),
        "if [ -z \"${python_bin}\" ]; then".to_owned(),
        "echo \"provision-cargo-tool: python >= 3.11 is required\" >&2".to_owned(),
        "exit 1".to_owned(),
        "fi".to_owned(),
        format!(
            "\"${{python_bin}}\" {TOOL_CACHE_SCRIPT_PATH} --tool cargo-nextest --subcommand nextest --version {nextest_version} --toolchain {toolchain_channel} --runner \"${{{runner_var}}}\" --target \"${{{target_var}}}\" --install-format {install_format}"
        ),
    ];
    lines == expected
}

fn step_clean_shell_lines(step: &WorkflowStep, require_explicit_bash: bool) -> Option<Vec<String>> {
    step_clean_shell_lines_with_id(step, None, require_explicit_bash)
}

fn step_clean_shell_lines_with_id(
    step: &WorkflowStep,
    expected_id: Option<&str>,
    require_explicit_bash: bool,
) -> Option<Vec<String>> {
    let shell_ok = if require_explicit_bash {
        step.shell.as_deref() == Some("bash")
    } else {
        step.shell.is_none() || step.shell.as_deref() == Some("bash")
    };
    if step.id.as_deref() != expected_id
        || step.uses.is_some()
        || step.if_expr.is_some()
        || !shell_ok
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
    {
        return None;
    }
    let script = step.run.as_deref()?;
    parse_exact_logical_shell_lines(script).ok()
}

fn step_verifies_native_host_target(step: &WorkflowStep, toolchain_channel: &str) -> bool {
    if step.env.len() != 1 {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, true) else {
        return false;
    };
    let Some(target_var) = find_env_var_for_expr(&step.env, "matrix.target") else {
        return false;
    };
    if !is_valid_shell_ident(target_var) {
        return false;
    }
    let expected = [
        "set -euo pipefail".to_owned(),
        "rustc --version && cargo --version".to_owned(),
        "actual_release=\"$(rustc -vV | tr -d '\\r' | awk '/^release: / { print $2 }')\""
            .to_owned(),
        format!("if [ \"${{actual_release}}\" != \"{toolchain_channel}\" ]; then"),
        format!(
            "echo \"native-platform-tests: expected rustc release {toolchain_channel}, got ${{actual_release}}\" >&2"
        ),
        "exit 1".to_owned(),
        "fi".to_owned(),
        "actual_host=\"$(rustc -vV | tr -d '\\r' | awk '/^host: / { print $2 }')\"".to_owned(),
        format!("if [ \"${{actual_host}}\" != \"${{{target_var}}}\" ]; then"),
        format!(
            "echo \"native-platform-tests: expected host ${{{target_var}}}, got ${{actual_host}}\" >&2"
        ),
        "exit 1".to_owned(),
        "fi".to_owned(),
    ];
    lines == expected
}

fn step_runs_native_nextest_suite(step: &WorkflowStep) -> bool {
    let expected_env = BTreeMap::from([(
        "MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE".to_owned(),
        "1".to_owned(),
    )]);
    if step.env != expected_env {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, true) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail",
            "cargo fetch --locked",
            "cargo nextest run --workspace --locked --profile ci",
            "cargo nextest run --workspace --all-features --locked --profile ci",
        ]
}

fn step_runs_native_doctests(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, true) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail",
            "cargo test --workspace --doc --locked",
            "cargo test --workspace --doc --locked --all-features",
            "cargo xtask verify-contracts-doctests",
        ]
}

fn step_runs_primary_nextest_suite(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "cargo nextest run --workspace --locked --profile ci",
            "cargo nextest run --workspace --all-features --locked --profile ci",
        ]
}

fn step_runs_primary_doctests(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "cargo test --workspace --doc --locked",
            "cargo test --workspace --doc --locked --all-features",
            "cargo xtask verify-contracts-doctests",
        ]
}

fn step_installs_pinned_llvm_cov(step: &WorkflowStep, cov_spec: &ToolCacheSpec<'_>) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail".to_owned(),
            "rustup component add llvm-tools-preview".to_owned(),
            PYTHON_311_CHECK_CMD.to_owned(),
            cov_spec.linux_provision_cmd(),
        ]
}

fn step_provisions_pinned_supply_chain_tools(
    step: &WorkflowStep,
    deny_spec: &ToolCacheSpec<'_>,
    vet_spec: &ToolCacheSpec<'_>,
) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail".to_owned(),
            PYTHON_311_CHECK_CMD.to_owned(),
            deny_spec.linux_provision_cmd(),
            vet_spec.linux_provision_cmd(),
        ]
}

fn step_provisions_supply_chain_deps_and_db(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "cargo fetch --locked",
            "cargo deny --locked --all-features fetch db",
        ]
}

fn step_runs_supply_chain_deny_check(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines == ["cargo deny --locked --offline --all-features check"]
}

fn step_runs_supply_chain_vet_check(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines == ["cargo vet --locked"]
}

fn step_runs_primary_kani_shard(step: &WorkflowStep) -> bool {
    if step.env.len() != 1 {
        return false;
    }
    let Some(shard_var) = find_env_var_for_expr(&step.env, "matrix.shard") else {
        return false;
    };
    if !is_valid_shell_ident(shard_var) {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [format!(
            "cargo xtask verify-kani --shard \"${{{shard_var}}}\""
        )]
}

fn step_verifies_kani_aggregate_result(step: &WorkflowStep) -> bool {
    if step.env.len() != 1 {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    let Some(result_var) = find_env_var_for_expr(&step.env, "needs.kani-proofs-matrix.result")
    else {
        return false;
    };
    if !is_valid_shell_ident(result_var) {
        return false;
    }
    let expected = [
        "set -euo pipefail".to_owned(),
        format!("if [ \"${{{result_var}}}\" != \"success\" ]; then"),
        format!("echo \"Bounded Kani formal verification matrix failed (${{{result_var}}})\" >&2"),
        "exit 1".to_owned(),
        "fi".to_owned(),
    ];
    lines == expected
}

fn step_runs_primary_coverage_gate(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines == ["set -euo pipefail", "cargo xtask verify-coverage"]
}

fn step_runs_primary_mutation_plan(step: &WorkflowStep) -> bool {
    if step.env.len() != 2
        || step.env.get("EVENT_NAME").map(String::as_str) != Some("${{ github.event_name }}")
        || step.env.get("PR_BASE_SHA").map(String::as_str)
            != Some("${{ github.event.pull_request.base.sha }}")
    {
        return false;
    }
    let Some(lines) = step_clean_shell_lines_with_id(step, Some("plan"), false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail",
            "diag_file=\"${RUNNER_TEMP}/mutation-plan-diagnostics.json\"",
            "if [ \"${EVENT_NAME}\" = \"pull_request\" ] && [ -n \"${PR_BASE_SHA}\" ]; then",
            "plan_raw=\"$(cargo xtask verify-mutants --plan --diff-base \"${PR_BASE_SHA}\" --diagnostics-file \"${diag_file}\")\"",
            "else",
            "plan_raw=\"$(cargo xtask verify-mutants --plan --diagnostics-file \"${diag_file}\")\"",
            "fi",
            "plan_compact=\"$(printf '%s' \"${plan_raw}\" | jq -ec '.')\"",
            "mode=\"$(printf '%s' \"${plan_compact}\" | jq -er '.mode')\"",
            "reason=\"$(printf '%s' \"${plan_compact}\" | jq -er '.reason')\"",
            "shards=\"$(printf '%s' \"${plan_compact}\" | jq -ec '.shards')\"",
            "plan_digest=\"$(printf '%s' \"${plan_compact}\" | jq -er '.plan_digest')\"",
            "target_count=\"$(printf '%s' \"${plan_compact}\" | jq -er '.targets | length')\"",
            "case \"${mode}\" in",
            "full|scoped)",
            "if [ \"${shards}\" = \"[]\" ] || [ \"${target_count}\" -le 0 ]; then",
            "echo \"invalid non-skip mutation plan: targets=${target_count} shards=${shards}\" >&2",
            "exit 1",
            "fi",
            ";;",
            "skip)",
            "if [ \"${EVENT_NAME}\" != \"pull_request\" ] || [ \"${reason}\" != \"inert-files-only\" ] || [ \"${shards}\" != \"[]\" ] || [ \"${target_count}\" -ne 0 ]; then",
            "echo \"invalid skip mutation plan: event=${EVENT_NAME} reason=${reason} targets=${target_count} shards=${shards}\" >&2",
            "exit 1",
            "fi",
            ";;",
            "*)",
            "echo \"unexpected mutation mode: ${mode}\" >&2",
            "exit 1",
            ";;",
            "esac",
            "echo \"mode=${mode}\" >> \"${GITHUB_OUTPUT}\"",
            "echo \"reason=${reason}\" >> \"${GITHUB_OUTPUT}\"",
            "echo \"shards=${shards}\" >> \"${GITHUB_OUTPUT}\"",
            "echo \"plan_digest=${plan_digest}\" >> \"${GITHUB_OUTPUT}\"",
            "echo \"plan_json=${plan_compact}\" >> \"${GITHUB_OUTPUT}\"",
            "echo \"Mutation plan: mode=${mode} reason=${reason} targets=${target_count} shards=${shards} digest=${plan_digest}\"",
            "if [ ! -f \"${diag_file}\" ]; then",
            "echo \"missing mutation plan diagnostics file: ${diag_file}\" >&2",
            "exit 1",
            "fi",
            "if [ -n \"${GITHUB_STEP_SUMMARY:-}\" ]; then",
            "jq -r '\"### Mutation Plan\\n\\n- Mode: `\\(.mode)`\\n- Reason: `\\(.reason)`\\n- Plan digest: `\\(.plan_digest)`\\n- Changed paths: \\(.changed_paths_total) (inert: \\(.inert_paths | length), scoped Rust: \\(.scoped_rust_paths | length), other: \\(.non_inert_non_scoped_paths | length))\\n- Affected packages: \\(.affected_packages | length) (closure: \\(.reverse_dependency_closure | length))\\n- Targets: \\(.selected_target_count)/\\(.declared_target_count) (closure targets: \\(.closure_target_count), shards: \\(.shard_count))\\n- Preparation failure class: `\\(.preparation_failure_class // \"none\")`\"' \"${diag_file}\" >> \"${GITHUB_STEP_SUMMARY}\"",
            "fi",
        ]
}

const REQUIRED_PRIMARY_MUTATION_PLAN_OUTPUTS: [(&str, &str); 5] = [
    ("mode", "${{ steps.plan.outputs.mode }}"),
    ("reason", "${{ steps.plan.outputs.reason }}"),
    ("shards", "${{ steps.plan.outputs.shards }}"),
    ("plan_digest", "${{ steps.plan.outputs.plan_digest }}"),
    ("plan_json", "${{ steps.plan.outputs.plan_json }}"),
];

fn job_exports_primary_mutation_plan_outputs(job: &WorkflowJob) -> bool {
    job.outputs.len() == REQUIRED_PRIMARY_MUTATION_PLAN_OUTPUTS.len()
        && REQUIRED_PRIMARY_MUTATION_PLAN_OUTPUTS
            .iter()
            .all(|(key, expected)| job.outputs.get(*key).map(String::as_str) == Some(*expected))
}

fn validate_primary_mutation_plan_job(
    job: &WorkflowJob,
    primary_runner: &str,
    pre_cargo_action: &str,
) -> bool {
    if job.name.is_some()
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job
            .timeout_minutes
            .is_some_and(|mins| mins <= MAX_PRIMARY_MUTATION_PLAN_TIMEOUT_MINUTES)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || !job_exports_primary_mutation_plan_outputs(job)
        || job.runs_on.as_deref() != Some(primary_runner)
        || job.strategy_fail_fast.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
    {
        return false;
    }
    let [checkout, pre_cargo, run_plan] = job.steps.as_slice() else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_runs_primary_mutation_plan(run_plan)
}

fn step_runs_primary_mutation_shard(step: &WorkflowStep) -> bool {
    if step.env.len() != 4
        || step.env.get("MUTANT_SHARD").map(String::as_str) != Some("${{ matrix.shard }}")
        || step.env.get("PLAN_DIGEST").map(String::as_str)
            != Some("${{ needs.mutation-plan.outputs.plan_digest }}")
        || step.env.get("PLAN_JSON").map(String::as_str)
            != Some("${{ needs.mutation-plan.outputs.plan_json }}")
        || !step
            .env
            .get("CARGO_MUTANTS_JOBS")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|n| n > 0)
    {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail",
            "plan_file=\"${RUNNER_TEMP}/mutation-plan.json\"",
            "printf '%s\\n' \"${PLAN_JSON}\" > \"${plan_file}\"",
            "cargo xtask verify-mutants --plan-file \"${plan_file}\" --expected-plan-digest \"${PLAN_DIGEST}\" --shard \"${MUTANT_SHARD}\"",
        ]
}

fn step_fetches_all_locked_dependencies(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines == ["cargo fetch --locked"]
}

fn step_runs_umask_nextest_suite(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "umask 0002",
            "cargo nextest run --workspace --locked --profile ci",
        ]
}

fn step_runs_unix_cross_target_check(step: &WorkflowStep) -> bool {
    if step.env.len() != 1 || step.env.get("RUSTFLAGS").map(String::as_str) != Some("-D warnings") {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd",
            "cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu",
            "cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu",
            "cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd",
            "cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd",
        ]
}

fn step_runs_no_std_cross_target_check(step: &WorkflowStep) -> bool {
    if step.env.len() != 1 || step.env.get("RUSTFLAGS").map(String::as_str) != Some("-D warnings") {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "rustup target add wasm32v1-none",
            "cargo check -p munio-agent-proto --locked --target wasm32v1-none",
            "cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none",
        ]
}

fn step_verifies_approver_release_feature_provenance(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail",
            "approver_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-approver-release.XXXXXX\")\"",
            "trap 'rm -rf \"${approver_target_dir}\"' EXIT",
            "cargo build --locked --profile release --target-dir \"${approver_target_dir}\" --package munio-approver-app --bin munio-approve",
            "approver_bin=\"$(realpath \"${approver_target_dir}/release/munio-approve\")\"",
            "version_text=\"$(\"${approver_bin}\" version)\"",
            "printf '%s\\n' \"${version_text}\" | grep -Eq '^munio-approve [0-9]+\\.[0-9]+\\.[0-9]+([+-][0-9A-Za-z.-]+)? features=none$'",
            "\"${approver_bin}\" version -o json | jq -e '.binary == \"munio-approve\" and (.version | type == \"string\" and length > 0) and (.compiled_features | type == \"array\" and length == 0)' >/dev/null",
        ]
}

fn step_is_toolchain_version_check(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines == ["rustc --version && cargo --version"]
}

fn step_runs_fmt_check(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines == ["cargo fmt --all -- --check"]
}

fn step_runs_clippy_check(step: &WorkflowStep) -> bool {
    if !step.env.is_empty() {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "cargo clippy --workspace --all-targets --locked -- -D warnings",
            "cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
        ]
}

fn step_runs_windows_cross_target_check(step: &WorkflowStep) -> bool {
    if step.env.len() != 1 || step.env.get("RUSTFLAGS").map(String::as_str) != Some("-D warnings") {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "rustup target add x86_64-pc-windows-msvc",
            "cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc",
            "cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings",
            "cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings",
        ]
}

fn step_runs_rustdoc_warnings_check(step: &WorkflowStep) -> bool {
    if step.env.len() != 1
        || step.env.get("RUSTDOCFLAGS").map(String::as_str) != Some("-D warnings")
    {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "cargo doc --workspace --no-deps --locked",
            "cargo doc --workspace --no-deps --all-features --locked",
        ]
}

fn step_runs_primary_custody_seal_gate(
    step: &WorkflowStep,
    contract: &CustodySealGateContract,
) -> bool {
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines.len() == 7
        && step_enforces_custody_seal_gate(
            step,
            &contract.build_joined,
            &contract.shell_invoke,
            &contract.neutral_dir,
            LOCAL_TREE_HYGIENE_CMD,
        )
}

fn validate_primary_linux_executor_job(
    job: &WorkflowJob,
    primary_runner: &str,
    contract: &CustodySealGateContract,
    nextest_spec: &ToolCacheSpec<'_>,
) -> bool {
    if job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job.timeout_minutes.is_some_and(|mins| mins <= 60)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || job.strategy_fail_fast.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
        || job.runs_on.as_deref() != Some(primary_runner)
    {
        return false;
    }
    let [
        checkout,
        pre_cargo,
        toolchain_version,
        restore_nextest,
        provision_nextest,
        save_nextest,
        restore_registry,
        fetch_deps,
        save_registry,
        fmt_check,
        clippy_check,
        windows_cross_check,
        unix_cross_check,
        no_std_cross_check,
        nextest_suite,
        umask_nextest_suite,
        doctests,
        rustdoc_check,
        approver_release_provenance,
        custody_seal_gate,
    ] = job.steps.as_slice()
    else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, &contract.pre_cargo_action)
        && step_is_toolchain_version_check(toolchain_version)
        && step_restores_pinned_tool(restore_nextest, nextest_spec)
        && step_provisions_pinned_linux_tool(provision_nextest, nextest_spec)
        && step_saves_pinned_tool(save_nextest, nextest_spec)
        && step_restores_locked_registry_cache(restore_registry)
        && step_fetches_all_locked_dependencies(fetch_deps)
        && step_saves_locked_registry_cache(save_registry)
        && step_runs_fmt_check(fmt_check)
        && step_runs_clippy_check(clippy_check)
        && step_runs_windows_cross_target_check(windows_cross_check)
        && step_runs_unix_cross_target_check(unix_cross_check)
        && step_runs_no_std_cross_target_check(no_std_cross_check)
        && step_runs_primary_nextest_suite(nextest_suite)
        && step_runs_umask_nextest_suite(umask_nextest_suite)
        && step_runs_primary_doctests(doctests)
        && step_runs_rustdoc_warnings_check(rustdoc_check)
        && step_verifies_approver_release_feature_provenance(approver_release_provenance)
        && step_runs_primary_custody_seal_gate(custody_seal_gate, contract)
}

fn validate_primary_supply_chain_job(
    job: &WorkflowJob,
    primary_runner: &str,
    pre_cargo_action: &str,
    deny_spec: &ToolCacheSpec<'_>,
    vet_spec: &ToolCacheSpec<'_>,
) -> bool {
    if job.name.as_deref() != Some(SUPPLY_CHAIN_JOB_NAME)
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job.timeout_minutes.is_some_and(|mins| mins <= 60)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || job.strategy_fail_fast.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
        || job.runs_on.as_deref() != Some(primary_runner)
    {
        return false;
    }
    let [
        checkout,
        pre_cargo,
        restore_deny,
        restore_vet,
        provision_tools,
        save_deny,
        save_vet,
        restore_registry,
        fetch_and_db,
        save_registry,
        deny_check,
        vet_check,
    ] = job.steps.as_slice()
    else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_restores_pinned_tool(restore_deny, deny_spec)
        && step_restores_pinned_tool(restore_vet, vet_spec)
        && step_provisions_pinned_supply_chain_tools(provision_tools, deny_spec, vet_spec)
        && step_saves_pinned_tool(save_deny, deny_spec)
        && step_saves_pinned_tool(save_vet, vet_spec)
        && step_restores_locked_registry_cache(restore_registry)
        && step_provisions_supply_chain_deps_and_db(fetch_and_db)
        && step_saves_locked_registry_cache(save_registry)
        && step_runs_supply_chain_deny_check(deny_check)
        && step_runs_supply_chain_vet_check(vet_check)
}

fn validate_primary_coverage_job(
    job: &WorkflowJob,
    primary_runner: &str,
    pre_cargo_action: &str,
    cov_spec: &ToolCacheSpec<'_>,
) -> bool {
    if job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job.timeout_minutes.is_some_and(|mins| mins <= 60)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || job.strategy_fail_fast.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
        || job.runs_on.as_deref() != Some(primary_runner)
    {
        return false;
    }
    let [
        checkout,
        pre_cargo,
        restore_cov,
        install_cov,
        save_cov,
        restore_registry,
        fetch_deps,
        save_registry,
        run_cov,
    ] = job.steps.as_slice()
    else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_restores_pinned_tool(restore_cov, cov_spec)
        && step_installs_pinned_llvm_cov(install_cov, cov_spec)
        && step_saves_pinned_tool(save_cov, cov_spec)
        && step_restores_locked_registry_cache(restore_registry)
        && step_fetches_all_locked_dependencies(fetch_deps)
        && step_saves_locked_registry_cache(save_registry)
        && step_runs_primary_coverage_gate(run_cov)
}

fn validate_primary_kani_proofs_matrix_job(
    job: &WorkflowJob,
    primary_runner: &str,
    pre_cargo_action: &str,
    kani_spec: &ToolCacheSpec<'_>,
    kani_cfg: &crate::evidence::KaniGateConfig,
) -> Result<(), String> {
    if job.name.is_some()
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || job.runs_on.as_deref() != Some(primary_runner)
        || job.strategy_fail_fast.as_deref() != Some("false")
        || !job.matrix_axes.is_empty()
    {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let Some(timeout_minutes) = job
        .timeout_minutes
        .filter(|&mins| mins <= MAX_KANI_PROOFS_TIMEOUT_MINUTES)
    else {
        return Err("ci-matrix-job-drift".to_owned());
    };
    let Some((first_entry, rest_entries)) = job.matrix_include.split_first() else {
        return Err("ci-matrix-job-drift".to_owned());
    };
    let parse_entry = |entry: &BTreeMap<String, String>| -> Result<(u32, u32), String> {
        if entry.len() != 1 {
            return Err("ci-matrix-job-drift".to_owned());
        }
        let Some(raw_shard) = entry.get("shard") else {
            return Err("ci-matrix-job-drift".to_owned());
        };
        crate::cli::parse_kani_shard(raw_shard).map_err(|_| "ci-matrix-job-drift".to_owned())
    };
    let (first_idx, shard_count) = parse_entry(first_entry)?;
    let mut seen_indices = BTreeSet::from([first_idx]);
    for entry in rest_entries {
        let (idx, total) = parse_entry(entry)?;
        if total != shard_count || !seen_indices.insert(idx) {
            return Err("ci-matrix-job-drift".to_owned());
        }
    }
    if seen_indices.len() != shard_count as usize {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let [
        checkout,
        pre_cargo,
        restore_registry,
        fetch_deps,
        save_registry,
        restore_kani,
        provision_kani,
        save_kani,
        run_kani,
    ] = job.steps.as_slice()
    else {
        return Err("ci-matrix-job-drift".to_owned());
    };
    if !(step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_restores_locked_registry_cache(restore_registry)
        && step_fetches_all_locked_dependencies(fetch_deps)
        && step_saves_locked_registry_cache(save_registry)
        && step_restores_pinned_kani(restore_kani, kani_spec)
        && step_provisions_pinned_linux_tool(provision_kani, kani_spec)
        && step_saves_pinned_kani(save_kani, kani_spec)
        && step_runs_primary_kani_shard(run_kani))
    {
        return Err("ci-matrix-job-drift".to_owned());
    }
    for shard_index in 0..shard_count {
        crate::evidence::validate_kani_shard_time_budget(
            kani_cfg,
            shard_index,
            shard_count,
            timeout_minutes,
        )?;
    }
    Ok(())
}

fn validate_primary_kani_proofs_aggregate_job(job: &WorkflowJob, primary_runner: &str) -> bool {
    if job.name.as_deref() != Some(KANI_PROOFS_AGGREGATE_NAME)
        || job.if_expr.as_deref() != Some("always()")
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job
            .timeout_minutes
            .is_some_and(|mins| mins <= MAX_KANI_PROOFS_AGGREGATE_TIMEOUT_MINUTES)
        || !job.env.is_empty()
        || job.needs != [KANI_PROOFS_MATRIX_JOB]
        || job.runs_on.as_deref() != Some(primary_runner)
        || job.strategy_fail_fast.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
    {
        return false;
    }
    let [verify_step] = job.steps.as_slice() else {
        return false;
    };
    step_verifies_kani_aggregate_result(verify_step)
}

fn validate_primary_mutation_shards_job(
    job: &WorkflowJob,
    primary_runner: &str,
    pre_cargo_action: &str,
    mutants_spec: &ToolCacheSpec<'_>,
    expected_max_parallel: &str,
) -> bool {
    if job.if_expr.as_deref() != Some(MUTATION_SHARDS_IF_EXPR)
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job
            .timeout_minutes
            .is_some_and(|mins| mins <= MAX_PRIMARY_MUTATION_SHARD_TIMEOUT_MINUTES)
        || !job.env.is_empty()
        || job.needs != [MUTATION_PLAN_JOB]
        || job.runs_on.as_deref() != Some(primary_runner)
        || job.strategy_fail_fast.as_deref() != Some("false")
        || job.strategy_max_parallel.as_deref() != Some(expected_max_parallel)
        || job.has_matrix_include
        || job.matrix_axes.len() != 1
        || job.matrix_axes.get("shard").map(String::as_str) != Some(MUTATION_SHARDS_MATRIX_EXPR)
    {
        return false;
    }
    let [
        checkout,
        pre_cargo,
        restore_mutants,
        provision_mutants,
        save_mutants,
        restore_registry,
        fetch_deps,
        save_registry,
        run_mutants,
    ] = job.steps.as_slice()
    else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_restores_pinned_tool(restore_mutants, mutants_spec)
        && step_provisions_pinned_linux_tool(provision_mutants, mutants_spec)
        && step_saves_pinned_tool(save_mutants, mutants_spec)
        && step_restores_locked_registry_cache(restore_registry)
        && step_fetches_all_locked_dependencies(fetch_deps)
        && step_saves_locked_registry_cache(save_registry)
        && step_runs_primary_mutation_shard(run_mutants)
}

fn validate_native_matrix_job(
    job: &WorkflowJob,
    expected_pairs: &BTreeSet<(String, String)>,
    pre_cargo_action: &str,
    toolchain_channel: &str,
    nextest_version: &str,
    install_format: &str,
) -> bool {
    if job.name.is_some()
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job.timeout_minutes.is_some_and(|mins| mins <= 60)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || job.runs_on.as_deref() != Some("${{ matrix.runner }}")
        || job.strategy_fail_fast.as_deref() != Some("false")
        || !job.matrix_axes.is_empty()
        || job.matrix_include.len() != expected_pairs.len()
    {
        return false;
    }
    let mut actual_pairs = BTreeSet::new();
    for entry in &job.matrix_include {
        if entry.len() != 2 {
            return false;
        }
        let (Some(target), Some(runner)) = (entry.get("target"), entry.get("runner")) else {
            return false;
        };
        if !actual_pairs.insert((target.clone(), runner.clone())) {
            return false;
        }
    }
    if &actual_pairs != expected_pairs {
        return false;
    }
    let native_nextest_cache_spec = ToolCacheSpec {
        tool: "cargo-nextest",
        subcommand: "nextest",
        version: nextest_version,
        toolchain: toolchain_channel,
        runner: "${{ matrix.runner }}",
        target: "${{ matrix.target }}",
        install_format,
    };
    let [
        checkout,
        pre_cargo,
        host_check,
        restore_nextest,
        provision_nextest,
        save_nextest,
        nextest,
        doctest,
    ] = job.steps.as_slice()
    else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_verifies_native_host_target(host_check, toolchain_channel)
        && step_restores_pinned_tool(restore_nextest, &native_nextest_cache_spec)
        && step_provisions_pinned_native_nextest(
            provision_nextest,
            nextest_version,
            toolchain_channel,
            install_format,
        )
        && step_saves_pinned_tool(save_nextest, &native_nextest_cache_spec)
        && step_runs_native_nextest_suite(nextest)
        && step_runs_native_doctests(doctest)
}

fn is_pinned_postgres_alpine_image(pg_version: &str, pg_image: &str) -> bool {
    let prefix = format!("mirror.gcr.io/library/postgres:{pg_version}-alpine@sha256:");
    let Some(digest) = pg_image.strip_prefix(&prefix) else {
        return false;
    };
    is_lowercase_sha256_hex(digest)
}

fn step_runs_postgres_rls_conformance(step: &WorkflowStep) -> bool {
    let expected_env = BTreeMap::from([
        (
            "PG_VERSION".to_owned(),
            "${{ matrix.pg_version }}".to_owned(),
        ),
        ("PG_IMAGE".to_owned(), "${{ matrix.pg_image }}".to_owned()),
        ("MUNIO_TEST_PG_ADDR".to_owned(), "127.0.0.1:5432".to_owned()),
        ("MUNIO_TEST_PG_USER".to_owned(), "postgres".to_owned()),
        ("MUNIO_TEST_PG_DB".to_owned(), "munio_rls_test".to_owned()),
        ("MUNIO_REQUIRE_LIVE_PG".to_owned(), "1".to_owned()),
        ("MUNIO_ALLOW_DESTRUCTIVE_PG_TEST".to_owned(), "1".to_owned()),
    ]);
    if step.env != expected_env {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    lines
        == [
            "set -euo pipefail",
            "container_name=\"munio-pg-rls-${PG_VERSION}\"",
            "pg_run_dir=\"$(mktemp -d)\"",
            "mkdir -p \"${pg_run_dir}/log\" \"${pg_run_dir}/tls\" \"${pg_run_dir}/tls-pub\"",
            "cleanup() {",
            "docker rm -f \"${container_name}\" >/dev/null 2>&1 || true",
            "sudo rm -rf \"${pg_run_dir}\" >/dev/null 2>&1 || true",
            "}",
            "trap cleanup EXIT",
            "pulled=0",
            "for attempt in 1 2 3; do",
            "if docker pull \"${PG_IMAGE}\"; then",
            "pulled=1",
            "break",
            "fi",
            "if [ \"${attempt}\" -lt 3 ]; then",
            "sleep 5",
            "fi",
            "done",
            "if [ \"${pulled}\" -ne 1 ]; then",
            "echo \"Failed to pull pinned PostgreSQL ${PG_VERSION} image after 3 attempts\" >&2",
            "exit 1",
            "fi",
            "openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj \"/CN=munio-test-ca\" -addext \"basicConstraints=critical,CA:TRUE\" -addext \"keyUsage=critical,keyCertSign,cRLSign\" -keyout \"${pg_run_dir}/tls/ca.key\" -out \"${pg_run_dir}/tls-pub/ca.crt\"",
            "openssl req -new -newkey rsa:2048 -nodes -subj \"/CN=localhost\" -keyout \"${pg_run_dir}/tls/server.key\" -out \"${pg_run_dir}/tls/server.csr\"",
            "printf \"subjectAltName=DNS:localhost,IP:127.0.0.1\\nbasicConstraints=critical,CA:FALSE\\nkeyUsage=critical,digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\n\" > \"${pg_run_dir}/tls/server.ext\"",
            "openssl x509 -req -in \"${pg_run_dir}/tls/server.csr\" -CA \"${pg_run_dir}/tls-pub/ca.crt\" -CAkey \"${pg_run_dir}/tls/ca.key\" -CAcreateserial -CAserial \"${pg_run_dir}/tls/ca.srl\" -out \"${pg_run_dir}/tls-pub/server.crt\" -days 1 -sha256 -extfile \"${pg_run_dir}/tls/server.ext\"",
            "openssl x509 -in \"${pg_run_dir}/tls-pub/server.crt\" -outform DER -out \"${pg_run_dir}/tls-pub/server.der\"",
            "rm -f \"${pg_run_dir}/tls/ca.key\" \"${pg_run_dir}/tls/server.csr\" \"${pg_run_dir}/tls/server.ext\" \"${pg_run_dir}/tls/ca.srl\"",
            "chmod 0755 \"${pg_run_dir}\" \"${pg_run_dir}/log\" \"${pg_run_dir}/tls-pub\"",
            "chmod 0700 \"${pg_run_dir}/tls\"",
            "chmod 0644 \"${pg_run_dir}/tls-pub/ca.crt\" \"${pg_run_dir}/tls-pub/server.crt\" \"${pg_run_dir}/tls-pub/server.der\"",
            "chmod 0600 \"${pg_run_dir}/tls/server.key\"",
            "docker run --rm --entrypoint id \"${PG_IMAGE}\" -u postgres > \"${pg_run_dir}/pg_uid\"",
            "docker run --rm --entrypoint id \"${PG_IMAGE}\" -g postgres > \"${pg_run_dir}/pg_gid\"",
            "pg_uid=\"$(cat \"${pg_run_dir}/pg_uid\")\"",
            "pg_gid=\"$(cat \"${pg_run_dir}/pg_gid\")\"",
            "rm -f \"${pg_run_dir}/pg_uid\" \"${pg_run_dir}/pg_gid\"",
            "sudo chown -R \"${pg_uid}:${pg_gid}\" \"${pg_run_dir}\"",
            "docker run --rm -d --name \"${container_name}\" -p 127.0.0.1:5432:5432 -v \"${pg_run_dir}:/var/run/postgresql\" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=\"${MUNIO_TEST_PG_USER}\" -e POSTGRES_DB=\"${MUNIO_TEST_PG_DB}\" \"${PG_IMAGE}\" postgres -c logging_collector=on -c log_destination=jsonlog -c log_directory=/var/run/postgresql/log -c log_filename=pg.log -c log_file_mode=0644 -c password_encryption=scram-sha-256 -c ssl=on -c ssl_cert_file=/var/run/postgresql/tls-pub/server.crt -c ssl_key_file=/var/run/postgresql/tls/server.key -c ssl_min_protocol_version=TLSv1.3",
            "ready=0",
            "for _ in $(seq 1 60); do",
            "if docker exec \"${container_name}\" psql -h 127.0.0.1 -U \"${MUNIO_TEST_PG_USER}\" -d \"${MUNIO_TEST_PG_DB}\" -At -c \"SELECT 1;\" >/dev/null 2>&1; then",
            "ready=1",
            "break",
            "fi",
            "sleep 1",
            "done",
            "if [ \"${ready}\" -ne 1 ]; then",
            "echo \"PostgreSQL ${PG_VERSION} failed to become ready in time\" >&2",
            "docker logs \"${container_name}\" >&2 || true",
            "exit 1",
            "fi",
            "cargo test -p munio-tenancy --test pg_rls_conformance --locked -- --nocapture",
            "cargo test -p munio-tenancy --test pg_rls_conformance --locked -- --ignored --nocapture",
            "docker exec \"${container_name}\" sh -eu -c '",
            "hba=\"$(psql -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" -At -c \"SHOW hba_file;\")\"",
            "tmp=\"$(mktemp)\"",
            "{",
            "printf \"local all postgres trust\\n\"",
            "printf \"local %s all scram-sha-256\\n\" \"$POSTGRES_DB\"",
            "printf \"hostssl %s all all scram-sha-256\\n\" \"$POSTGRES_DB\"",
            "printf \"hostnossl all all all reject\\n\"",
            "} > \"$tmp\"",
            "cat \"$tmp\" > \"$hba\"",
            "rm -f \"$tmp\"",
            "psql -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" -c \"SELECT pg_reload_conf();\" >/dev/null",
            "'",
            "sudo chmod 0755 \"${pg_run_dir}\"",
            "MUNIO_TEST_PG_SOCKET=\"${pg_run_dir}/.s.PGSQL.5432\" MUNIO_TEST_PG_EXPECTED_UID=\"${pg_uid}\" MUNIO_TEST_PG_LOG_PATH=\"${pg_run_dir}/log/pg.json\" MUNIO_TEST_PG_TLS_ADDR=\"127.0.0.1:5432\" MUNIO_TEST_PG_TLS_CA_PATH=\"${pg_run_dir}/tls-pub/ca.crt\" MUNIO_TEST_PG_TLS_SERVER_DER_PATH=\"${pg_run_dir}/tls-pub/server.der\" cargo test -p munio-store-pg --test pg_store_lifecycle --locked -- --ignored --nocapture",
        ]
}

fn validate_postgres_rls_matrix_job(
    job: &WorkflowJob,
    primary_runner: &str,
    pre_cargo_action: &str,
) -> bool {
    if job.name.is_some()
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job
            .timeout_minutes
            .is_some_and(|mins| mins <= MAX_POSTGRES_RLS_MATRIX_TIMEOUT_MINUTES)
        || !job.env.is_empty()
        || !job.needs.is_empty()
        || job.runs_on.as_deref() != Some(primary_runner)
        || job.strategy_fail_fast.as_deref() != Some("false")
        || !job.matrix_axes.is_empty()
        || job.matrix_include.len() != REQUIRED_POSTGRES_RLS_MAJORS.len()
    {
        return false;
    }
    let expected_majors: BTreeSet<&str> = REQUIRED_POSTGRES_RLS_MAJORS.into_iter().collect();
    let mut actual_majors = BTreeSet::new();
    for entry in &job.matrix_include {
        if entry.len() != 2 {
            return false;
        }
        let (Some(pg_version), Some(pg_image)) = (entry.get("pg_version"), entry.get("pg_image"))
        else {
            return false;
        };
        if !is_pinned_postgres_alpine_image(pg_version, pg_image) {
            return false;
        }
        if !actual_majors.insert(pg_version.as_str()) {
            return false;
        }
    }
    if actual_majors != expected_majors {
        return false;
    }
    let [checkout, pre_cargo, run_pg_rls] = job.steps.as_slice() else {
        return false;
    };
    step_is_pinned_checkout(checkout, None)
        && step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
        && step_runs_postgres_rls_conformance(run_pg_rls)
}

fn step_verifies_postgres_rls_aggregate_result(step: &WorkflowStep) -> bool {
    if step.env.len() != 1 {
        return false;
    }
    let Some(lines) = step_clean_shell_lines(step, false) else {
        return false;
    };
    let Some(result_var) =
        find_env_var_for_expr(&step.env, "needs.postgres-rls-conformance-matrix.result")
    else {
        return false;
    };
    if !is_valid_shell_ident(result_var) {
        return false;
    }
    let expected = [
        "set -euo pipefail".to_owned(),
        format!("if [ \"${{{result_var}}}\" != \"success\" ]; then"),
        format!("echo \"PostgreSQL RLS conformance matrix failed (${{{result_var}}})\" >&2"),
        "exit 1".to_owned(),
        "fi".to_owned(),
    ];
    lines == expected
}

fn validate_postgres_rls_aggregate_job(job: &WorkflowJob, primary_runner: &str) -> bool {
    if job.name.as_deref() != Some(POSTGRES_RLS_AGGREGATE_NAME)
        || job.if_expr.as_deref() != Some("always()")
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job
            .timeout_minutes
            .is_some_and(|mins| mins <= MAX_POSTGRES_RLS_AGGREGATE_TIMEOUT_MINUTES)
        || !job.env.is_empty()
        || job.needs != [POSTGRES_RLS_MATRIX_JOB]
        || job.runs_on.as_deref() != Some(primary_runner)
        || job.strategy_fail_fast.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
    {
        return false;
    }
    let [verify_step] = job.steps.as_slice() else {
        return false;
    };
    step_verifies_postgres_rls_aggregate_result(verify_step)
}

/// Bind `ci/matrix.toml` active native targets, metadata semantics (`feature_profile` and
/// `activation_consumer`), `rust-toolchain.toml`, and `ci/tools.lock.toml` pins to
/// `.github/workflows/ci.yml` (`rust-governance-linux`, `coverage-check`, `mutation-shards`,
/// `kani-proofs-matrix`, `kani-proofs`, `native-platform-tests`,
/// `postgres-rls-conformance-matrix`, `postgres-rls-conformance`, and the
/// `Governance & Rust Checks` aggregate job).
pub(crate) fn validate_ci_matrix_bindings(
    gates_toml: &str,
    matrix_toml: &str,
    tools_lock_toml: &str,
    ci_yml: &str,
    toolchain_channel: &str,
) -> Result<(), String> {
    let contract = parse_custody_seal_gate_contract(gates_toml)?;
    let kani_cfg = crate::evidence::parse_kani_gate_config(gates_toml)?;
    let pr_mutation_max_parallel = parse_ci_capacity_pr_mutation_max_parallel(gates_toml)?;
    let expected_mutation_max_parallel =
        render_pinned_mutation_shards_max_parallel_expr(pr_mutation_max_parallel);
    let locked_toolchain_channel = extract_pinned_toolchain_channel(tools_lock_toml)?;
    if locked_toolchain_channel != toolchain_channel {
        return Err("ci-matrix-toolchain-drift".to_owned());
    }
    let tool_cache_format = extract_pinned_tool_cache_format(tools_lock_toml)?;
    let deny_version = extract_pinned_active_tool_version(tools_lock_toml, "tools.cargo-deny")?;
    let vet_version = extract_pinned_active_tool_version(tools_lock_toml, "tools.cargo-vet")?;
    let nextest_version =
        extract_pinned_active_tool_version(tools_lock_toml, "tools.cargo-nextest")?;
    let llvm_cov_version =
        extract_pinned_active_tool_version(tools_lock_toml, "tools.cargo-llvm-cov")?;
    let mutants_version =
        extract_pinned_active_tool_version(tools_lock_toml, "tools.cargo-mutants")?;
    let kani_version = extract_pinned_active_tool_version(tools_lock_toml, "tools.kani-verifier")?;
    let targets = parse_ci_matrix(matrix_toml)?;
    let governed_packages = collect_governed_packages(gates_toml)?;

    let primary = targets
        .iter()
        .find(|t| t.target == PRIMARY_LINUX_TARGET)
        .ok_or_else(|| "missing-ci-matrix-primary-target".to_owned())?;
    if !primary.active
        || primary.execution_mode != "native"
        || primary.host_runner != PRIMARY_LINUX_RUNNER
        || primary.feature_profile != "default"
        || !primary.tools.iter().any(|t| t == "nextest")
        || !primary.tools.iter().any(|t| t == "doctest")
        || !primary.tools.iter().any(|t| t == "llvm-cov")
        || !primary.tools.iter().any(|t| t == "mutants")
    {
        return Err("invalid-ci-matrix-primary-target".to_owned());
    }
    if !governed_packages.contains(&primary.activation_consumer) {
        return Err("unknown-ci-matrix-activation-consumer".to_owned());
    }

    let mut expected_native_pairs = BTreeSet::new();
    for entry in targets
        .iter()
        .filter(|t| t.active && t.target != PRIMARY_LINUX_TARGET)
    {
        if entry.execution_mode != "native"
            || entry.feature_profile != "default"
            || !entry.tools.iter().any(|t| t == "nextest")
            || !entry.tools.iter().any(|t| t == "doctest")
        {
            return Err("invalid-ci-matrix-active-target".to_owned());
        }
        if !governed_packages.contains(&entry.activation_consumer) {
            return Err("unknown-ci-matrix-activation-consumer".to_owned());
        }
        expected_native_pairs.insert((entry.target.clone(), entry.host_runner.clone()));
    }
    for (req_target, req_runner) in REQUIRED_NATIVE_MATRIX_TARGETS {
        if !expected_native_pairs.contains(&(req_target.to_owned(), req_runner.to_owned())) {
            return Err("missing-required-native-ci-target".to_owned());
        }
    }

    for (tool, target) in [
        ("cargo-deny", PRIMARY_LINUX_TARGET),
        ("cargo-vet", PRIMARY_LINUX_TARGET),
        ("cargo-llvm-cov", PRIMARY_LINUX_TARGET),
        ("cargo-mutants", PRIMARY_LINUX_TARGET),
        ("cargo-nextest", PRIMARY_LINUX_TARGET),
    ] {
        validate_pinned_tool_artifact(tools_lock_toml, tool, target)?;
    }
    for (native_target, _) in &expected_native_pairs {
        validate_pinned_tool_artifact(tools_lock_toml, "cargo-nextest", native_target)?;
    }
    validate_pinned_kani_artifact(tools_lock_toml, PRIMARY_LINUX_TARGET)?;

    let mut executor_job: Option<WorkflowJob> = None;
    let mut matrix_job: Option<WorkflowJob> = None;
    let mut aggregate_job: Option<WorkflowJob> = None;
    let mut supply_chain_job: Option<WorkflowJob> = None;
    let mut coverage_job: Option<WorkflowJob> = None;
    let mut mutation_plan_job: Option<WorkflowJob> = None;
    let mut mutation_shards_job: Option<WorkflowJob> = None;
    let mut kani_proofs_matrix_job: Option<WorkflowJob> = None;
    let mut kani_proofs_aggregate_job: Option<WorkflowJob> = None;
    let mut postgres_rls_matrix_job: Option<WorkflowJob> = None;
    let mut postgres_rls_aggregate_job: Option<WorkflowJob> = None;
    for (job_id, job, job_err) in parse_workflow_jobs_raw(ci_yml, JobParseMode::AllJobsEnvAudit)? {
        if job_id == contract.executor_job {
            if let Some(err) = job_err {
                return Err(err);
            }
            executor_job = Some(job);
        } else if job_id == contract.native_matrix_job {
            if let Some(err) = job_err {
                return Err(err);
            }
            matrix_job = Some(job);
        } else if job.name.as_deref() == Some(contract.status_context.as_str()) {
            if let Some(err) = job_err {
                return Err(err);
            }
            aggregate_job = Some(job);
        } else if job_id == SUPPLY_CHAIN_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            supply_chain_job = Some(job);
        } else if job_id == COVERAGE_CHECK_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            coverage_job = Some(job);
        } else if job_id == MUTATION_PLAN_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            mutation_plan_job = Some(job);
        } else if job_id == MUTATION_SHARDS_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            mutation_shards_job = Some(job);
        } else if job_id == KANI_PROOFS_MATRIX_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            kani_proofs_matrix_job = Some(job);
        } else if job_id == KANI_PROOFS_AGGREGATE_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            kani_proofs_aggregate_job = Some(job);
        } else if job_id == POSTGRES_RLS_MATRIX_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            postgres_rls_matrix_job = Some(job);
        } else if job_id == POSTGRES_RLS_AGGREGATE_JOB {
            if let Some(err) = job_err {
                return Err(err);
            }
            postgres_rls_aggregate_job = Some(job);
        }
    }

    let primary_nextest_spec = ToolCacheSpec {
        tool: "cargo-nextest",
        subcommand: "nextest",
        version: &nextest_version,
        toolchain: &locked_toolchain_channel,
        runner: &primary.host_runner,
        target: PRIMARY_LINUX_TARGET,
        install_format: &tool_cache_format,
    };
    let primary_deny_spec = ToolCacheSpec {
        tool: "cargo-deny",
        subcommand: "deny",
        version: &deny_version,
        toolchain: &locked_toolchain_channel,
        runner: &primary.host_runner,
        target: PRIMARY_LINUX_TARGET,
        install_format: &tool_cache_format,
    };
    let primary_vet_spec = ToolCacheSpec {
        tool: "cargo-vet",
        subcommand: "vet",
        version: &vet_version,
        toolchain: &locked_toolchain_channel,
        runner: &primary.host_runner,
        target: PRIMARY_LINUX_TARGET,
        install_format: &tool_cache_format,
    };
    let primary_cov_spec = ToolCacheSpec {
        tool: "cargo-llvm-cov",
        subcommand: "llvm-cov",
        version: &llvm_cov_version,
        toolchain: &locked_toolchain_channel,
        runner: &primary.host_runner,
        target: PRIMARY_LINUX_TARGET,
        install_format: &tool_cache_format,
    };
    let primary_mutants_spec = ToolCacheSpec {
        tool: "cargo-mutants",
        subcommand: "mutants",
        version: &mutants_version,
        toolchain: &locked_toolchain_channel,
        runner: &primary.host_runner,
        target: PRIMARY_LINUX_TARGET,
        install_format: &tool_cache_format,
    };
    let primary_kani_spec = ToolCacheSpec {
        tool: "kani-verifier",
        subcommand: "kani",
        version: &kani_version,
        toolchain: &locked_toolchain_channel,
        runner: &primary.host_runner,
        target: PRIMARY_LINUX_TARGET,
        install_format: &tool_cache_format,
    };

    let executor_job = executor_job.ok_or_else(|| "missing-ci-custody-seal-job".to_owned())?;
    if !validate_primary_linux_executor_job(
        &executor_job,
        &primary.host_runner,
        &contract,
        &primary_nextest_spec,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let aggregate_job = aggregate_job.ok_or_else(|| "missing-ci-aggregate-job".to_owned())?;
    if aggregate_job.runs_on.as_deref() != Some(primary.host_runner.as_str()) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let supply_chain_job =
        supply_chain_job.ok_or_else(|| "missing-ci-matrix-primary-tool-job".to_owned())?;
    if !validate_primary_supply_chain_job(
        &supply_chain_job,
        &primary.host_runner,
        &contract.pre_cargo_action,
        &primary_deny_spec,
        &primary_vet_spec,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let coverage_job =
        coverage_job.ok_or_else(|| "missing-ci-matrix-primary-tool-job".to_owned())?;
    if !validate_primary_coverage_job(
        &coverage_job,
        &primary.host_runner,
        &contract.pre_cargo_action,
        &primary_cov_spec,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let mutation_plan_job =
        mutation_plan_job.ok_or_else(|| "missing-ci-matrix-primary-tool-job".to_owned())?;
    if !validate_primary_mutation_plan_job(
        &mutation_plan_job,
        &primary.host_runner,
        &contract.pre_cargo_action,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let mutation_shards_job =
        mutation_shards_job.ok_or_else(|| "missing-ci-matrix-primary-tool-job".to_owned())?;
    if !validate_primary_mutation_shards_job(
        &mutation_shards_job,
        &primary.host_runner,
        &contract.pre_cargo_action,
        &primary_mutants_spec,
        &expected_mutation_max_parallel,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let kani_proofs_matrix_job =
        kani_proofs_matrix_job.ok_or_else(|| "missing-ci-kani-proofs-matrix-job".to_owned())?;
    validate_primary_kani_proofs_matrix_job(
        &kani_proofs_matrix_job,
        &primary.host_runner,
        &contract.pre_cargo_action,
        &primary_kani_spec,
        &kani_cfg,
    )?;
    let kani_proofs_aggregate_job = kani_proofs_aggregate_job
        .ok_or_else(|| "missing-ci-kani-proofs-aggregate-job".to_owned())?;
    if !validate_primary_kani_proofs_aggregate_job(&kani_proofs_aggregate_job, &primary.host_runner)
    {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let matrix_job = matrix_job.ok_or_else(|| "missing-ci-matrix-job".to_owned())?;
    if !validate_native_matrix_job(
        &matrix_job,
        &expected_native_pairs,
        &contract.pre_cargo_action,
        &locked_toolchain_channel,
        &nextest_version,
        &tool_cache_format,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let postgres_rls_matrix_job =
        postgres_rls_matrix_job.ok_or_else(|| "missing-ci-postgres-rls-matrix-job".to_owned())?;
    if !validate_postgres_rls_matrix_job(
        &postgres_rls_matrix_job,
        &primary.host_runner,
        &contract.pre_cargo_action,
    ) {
        return Err("ci-matrix-job-drift".to_owned());
    }
    let postgres_rls_aggregate_job = postgres_rls_aggregate_job
        .ok_or_else(|| "missing-ci-postgres-rls-aggregate-job".to_owned())?;
    if !validate_postgres_rls_aggregate_job(&postgres_rls_aggregate_job, &primary.host_runner) {
        return Err("ci-matrix-job-drift".to_owned());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_GATES: &str = "\
[gates.custody_seal_gate]
status_context = \"Governance & Rust Checks\"
executor_job = \"rust-governance-linux\"
native_matrix_job = \"native-platform-tests\"
pre_cargo_action = \"./.github/actions/verify-cargo-config\"
target_dir_placeholder = \"${xtask_target_dir}\"
build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]
binary_placeholder = \"${xtask_bin}\"
workspace_placeholder = \"${GITHUB_WORKSPACE}\"
command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]
neutral_working_directory = \"/tmp\"
precondition = \"locked-toolchain-and-offline-metadata-cache\"

[coverage.xtask_decisions]
min_percent = 95.0
paths = [\"xtask/src/cli.rs\"]

[coverage.core_decisions]
min_percent = 95.0
paths = [
  \"crates/munio-contracts/src/ids.rs\",
  \"crates/munio-store-local/src/staging.rs\",
]

[coverage.other_notes]
ignored = \"value\"

[non_coverage]
paths = [\"crates/ignored-crate/src/lib.rs\"]

[gates.kani_proofs]
command = [\"cargo\", \"xtask\", \"verify-kani\"]
expected_exit = 0
network = \"none\"
provisioning_network = \"declared-mirror\"
required_at = [\"every-change\", \"release\"]
precondition = \"locked-toolchain-and-kani-verifier-provisioned\"
missing_input_result = \"blocked\"
solver = \"cadical\"
harness_timeout_seconds = 180
setup_teardown_headroom_seconds = 1200
harness_memory_limit_bytes = 4294967296
cover_exempt_max_count = 0
cover_exempt_harnesses = []
harnesses = [
  \"munio_contracts::digest::kani_proofs::h0\",
  \"munio_contracts::digest::kani_proofs::h1\",
  \"munio_contracts::digest::kani_proofs::h2\",
  \"munio_contracts::digest::kani_proofs::h3\",
  \"munio_contracts::digest::kani_proofs::h4\",
  \"munio_contracts::digest::kani_proofs::h5\",
  \"munio_contracts::digest::kani_proofs::h6\",
  \"munio_contracts::digest::kani_proofs::h7\",
  \"munio_contracts::digest::kani_proofs::h8\",
]

[ci_capacity]
pr_mutation_max_parallel = 36
";

    const SAMPLE_TOOLS_LOCK: &str = "\
schema_version = 1

[toolchain]
channel = \"1.100.1\"

[tool_cache]
install_format = \"pinned-release-archive-v1\"

[tools.cargo-deny]
version = \"0.22.2\"
active = true

[tools.cargo-deny.artifacts.x86_64-unknown-linux-gnu]
url = \"https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz\"
archive_sha256 = \"9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf\"
archive_member = \"cargo-deny-0.22.2-x86_64-unknown-linux-musl/cargo-deny\"
binary_sha256 = \"da62dad53fba572b3757248afee158e1d9e235f87d4e4956bf6d197ee9d6abc2\"

[tools.cargo-vet]
version = \"0.10.3\"
active = true

[tools.cargo-vet.artifacts.x86_64-unknown-linux-gnu]
url = \"https://github.com/mozilla/cargo-vet/releases/download/v0.10.3/cargo-vet-x86_64-unknown-linux-gnu.tar.xz\"
archive_sha256 = \"e83878b80913fbe43629c28768e14ab51f4e86a4ba8f9dd08cc25b8dbc503c19\"
archive_member = \"cargo-vet-x86_64-unknown-linux-gnu/cargo-vet\"
binary_sha256 = \"a268514d8d4bb62cfe6e11a26686d92fdf2ff5c9e320414afa01cda05e2417cb\"

[tools.cargo-nextest]
version = \"0.9.152\"
active = true

[tools.cargo-nextest.artifacts.x86_64-unknown-linux-gnu]
url = \"https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-x86_64-unknown-linux-gnu.tar.gz\"
archive_sha256 = \"d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a\"
archive_member = \"cargo-nextest\"
binary_sha256 = \"eae075c1f810a15aa3ffa31d774d2a9e3dbbbab3d0a1b8c3abad4f2cdb64c2b3\"

[tools.cargo-nextest.artifacts.aarch64-unknown-linux-gnu]
url = \"https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-aarch64-unknown-linux-gnu.tar.gz\"
archive_sha256 = \"ca1f81a5b86533eb45ab97e0064aa88e925e53aab9a698ca6331a7cad1f85f07\"
archive_member = \"cargo-nextest\"
binary_sha256 = \"5c0dff45b1da8d252bc1316e521e2277acb6779f19a586103ea64756c7783b51\"

[tools.cargo-nextest.artifacts.x86_64-pc-windows-msvc]
url = \"https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-x86_64-pc-windows-msvc.zip\"
archive_sha256 = \"cc6bf4b6a7ac18e462cd6c9bae67e26921b888249c2988c6acabf3df387ed9d6\"
archive_member = \"cargo-nextest.exe\"
binary_sha256 = \"233efae1b8ba015e52cb9972a77c5ad56ba8dc2b0c5673938491309ed792d9d7\"

[tools.cargo-nextest.artifacts.aarch64-apple-darwin]
url = \"https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-universal-apple-darwin.tar.gz\"
archive_sha256 = \"2fadf57df4243e691f088ee3bff4f4ab9af16da0c95a1db84b5cb1685e098a76\"
archive_member = \"cargo-nextest\"
binary_sha256 = \"d570be1e78c20e13b1bcd697e07b032c1e1f79781388193239f63c6779731423\"

[tools.cargo-llvm-cov]
version = \"0.9.2\"
active = true

[tools.cargo-llvm-cov.artifacts.x86_64-unknown-linux-gnu]
url = \"https://github.com/taiki-e/cargo-llvm-cov/releases/download/v0.9.2/cargo-llvm-cov-x86_64-unknown-linux-gnu.tar.gz\"
archive_sha256 = \"1e0ed5c64f11e9217f7b9d7c776b3125eab26f27d49313919c909881a2fc7cff\"
archive_member = \"cargo-llvm-cov\"
binary_sha256 = \"f4cab33830d5cd1a90cde830765a11c3eb8711cf189015602b7070b02f9c9f0a\"

[tools.cargo-mutants]
version = \"27.1.0\"
active = true

[tools.cargo-mutants.artifacts.x86_64-unknown-linux-gnu]
url = \"https://github.com/sourcefrog/cargo-mutants/releases/download/v27.1.0/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz\"
archive_sha256 = \"dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e\"
archive_member = \"cargo-mutants\"
binary_sha256 = \"f985f265ee3ea3e453aa98b04c52134953911f692f8ce8abf137f3873202a2d0\"

[tools.kani-verifier]
version = \"0.68.0\"
active = true

[tools.kani-verifier.artifacts.x86_64-unknown-linux-gnu]
url = \"https://github.com/model-checking/kani/releases/download/kani-0.68.0/kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz\"
archive_sha256 = \"32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3\"
bundle_tree_sha256 = \"5d1bdb0e8595c50b17cd54f904cd163d3d73650f8c000c29799475279466fc7b\"
cargo_kani_sha256 = \"6d27339e45ab2c52320872de051e4e63ad2d90fc7f8e8c99cd5dd6f7feb2d856\"
kani_sha256 = \"a1de3e3315447fb596557fded6f9f1e1f6e3004ec88f2bd8db99383fa3e7b8ff\"
setup_toolchain = \"nightly-2026-08-21-x86_64-unknown-linux-gnu\"
setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]
";

    const SAMPLE_MATRIX: &str = "\
schema_version = 1

[[targets]]
target = \"x86_64-unknown-linux-gnu\"
rust_tier = \"tier-1-host\"
host_runner = \"ubuntu-24.04\"
execution_mode = \"native\"
tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]
feature_profile = \"default\"
activation_consumer = \"xtask\"
active = true
coverage_scope = \"xtask_decisions\"

[[targets]]
target = \"aarch64-unknown-linux-gnu\"
rust_tier = \"tier-1-host\"
host_runner = \"ubuntu-24.04-arm\"
execution_mode = \"native\"
tools = [\"nextest\", \"doctest\"]
feature_profile = \"default\"
activation_consumer = \"munio-contracts\"
active = true
coverage_scope = \"native_tests_and_doctests\"

[[targets]]
target = \"x86_64-pc-windows-msvc\"
rust_tier = \"tier-1-host\"
host_runner = \"windows-2022\"
execution_mode = \"native\"
tools = [\"nextest\", \"doctest\"]
feature_profile = \"default\"
activation_consumer = \"munio-contracts\"
active = true
coverage_scope = \"native_tests_and_doctests\"

[[targets]]
target = \"aarch64-apple-darwin\"
rust_tier = \"tier-1-host\"
host_runner = \"macos-15\"
execution_mode = \"native\"
tools = [\"nextest\", \"doctest\"]
feature_profile = \"default\"
activation_consumer = \"munio-store-local\"
active = true
coverage_scope = \"native_tests_and_doctests\"

[[targets]]
target = \"wasm32-unknown-unknown\"
rust_tier = \"tier-2-no-host\"
host_runner = \"ubuntu-24.04-browser\"
execution_mode = \"browser-wasm\"
tools = [\"wasm-bindgen-test\"]
feature_profile = \"wasm\"
activation_consumer = \"munio-ui\"
active = false
coverage_scope = \"wasm-browser-only\"
";

    const SAMPLE_CI: &str = "\
name: CI
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, synchronize, reopened]
  push:
    branches: [\"main\"]
jobs:
  rust-governance-linux:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Verify pinned toolchain
        run: rustc --version && cargo --version
      - name: Restore cached cargo-nextest binary
        id: cache-cargo-nextest
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-nextest
          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Verify or install pinned cargo-nextest
        run: |
          set -euo pipefail
          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
      - name: Save verified cargo-nextest binary cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-nextest
          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Restore locked registry cache
        id: cache-registry
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Fetch locked dependencies for all targets
        run: cargo fetch --locked
      - name: Save locked registry cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Format check
        run: cargo fmt --all -- --check
      - name: Clippy check
        run: |
          cargo clippy --workspace --all-targets --locked -- -D warnings
          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
      - name: Windows cross-target check
        env:
          RUSTFLAGS: \"-D warnings\"
        run: |
          rustup target add x86_64-pc-windows-msvc
          cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc
          cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings
          cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings
      - name: Unix cross-target check
        env:
          RUSTFLAGS: \"-D warnings\"
        run: |
          rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd
          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu
          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu
          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd
          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd
      - name: No-std cross-target check
        env:
          RUSTFLAGS: \"-D warnings\"
        run: |
          rustup target add wasm32v1-none
          cargo check -p munio-agent-proto --locked --target wasm32v1-none
          cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none
      - name: Nextest suite (CI profile)
        run: |
          cargo nextest run --workspace --locked --profile ci
          cargo nextest run --workspace --all-features --locked --profile ci
      - name: Nextest suite under umask 0002 (CI profile)
        run: |
          umask 0002
          cargo nextest run --workspace --locked --profile ci
      - name: Doc tests
        run: |
          cargo test --workspace --doc --locked
          cargo test --workspace --doc --locked --all-features
          cargo xtask verify-contracts-doctests
      - name: Rustdoc warnings check
        env:
          RUSTDOCFLAGS: \"-D warnings\"
        run: |
          cargo doc --workspace --no-deps --locked
          cargo doc --workspace --no-deps --all-features --locked
      - name: Approver release feature provenance check
        run: |
          set -euo pipefail
          approver_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-approver-release.XXXXXX\")\"
          trap 'rm -rf \"${approver_target_dir}\"' EXIT
          cargo build --locked --profile release --target-dir \"${approver_target_dir}\" --package munio-approver-app --bin munio-approve
          approver_bin=\"$(realpath \"${approver_target_dir}/release/munio-approve\")\"
          version_text=\"$(\"${approver_bin}\" version)\"
          printf '%s\\n' \"${version_text}\" | grep -Eq '^munio-approve [0-9]+\\.[0-9]+\\.[0-9]+([+-][0-9A-Za-z.-]+)? features=none$'
          \"${approver_bin}\" version -o json | jq -e '.binary == \"munio-approve\" and (.version | type == \"string\" and length > 0) and (.compiled_features | type == \"array\" and length == 0)' >/dev/null
      - name: Policy and hygiene gates
        run: |
          set -euo pipefail
          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"
          trap 'rm -rf \"${xtask_target_dir}\"' EXIT
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
  supply-chain:
    name: Supply-Chain Gates
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Restore cached cargo-deny binary
        id: cache-cargo-deny
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-deny
          key: munio-tool-pinned-release-archive-v1-cargo-deny-0.22.2-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Restore cached cargo-vet binary
        id: cache-cargo-vet
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-vet
          key: munio-tool-pinned-release-archive-v1-cargo-vet-0.10.3-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Verify or install pinned cargo-deny and cargo-vet
        run: |
          set -euo pipefail
          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
          python3 ci/scripts/provision-cargo-tool.py --tool cargo-deny --subcommand deny --version 0.22.2 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
          python3 ci/scripts/provision-cargo-tool.py --tool cargo-vet --subcommand vet --version 0.10.3 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
      - name: Save verified cargo-deny binary cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-deny.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-deny
          key: munio-tool-pinned-release-archive-v1-cargo-deny-0.22.2-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Save verified cargo-vet binary cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-vet.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-vet
          key: munio-tool-pinned-release-archive-v1-cargo-vet-0.10.3-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Restore locked registry cache
        id: cache-registry
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Provision locked dependencies and advisory database
        run: |
          cargo fetch --locked
          cargo deny --locked --all-features fetch db
      - name: Save locked registry cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Cargo deny check (offline)
        run: cargo deny --locked --offline --all-features check
      - name: Cargo vet check
        run: cargo vet --locked
  coverage-check:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Restore cached cargo-llvm-cov binary
        id: cache-cargo-llvm-cov
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-llvm-cov
          key: munio-tool-pinned-release-archive-v1-cargo-llvm-cov-0.9.2-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Install LLVM tools and verify or install pinned coverage runner
        run: |
          set -euo pipefail
          rustup component add llvm-tools-preview
          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
          python3 ci/scripts/provision-cargo-tool.py --tool cargo-llvm-cov --subcommand llvm-cov --version 0.9.2 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
      - name: Save verified cargo-llvm-cov binary cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-llvm-cov.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-llvm-cov
          key: munio-tool-pinned-release-archive-v1-cargo-llvm-cov-0.9.2-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Restore locked registry cache
        id: cache-registry
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Fetch locked dependencies
        run: cargo fetch --locked
      - name: Save locked registry cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Enforce per-file coverage floors
        run: |
          set -euo pipefail
          cargo xtask verify-coverage
  mutation-plan:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    outputs:
      mode: ${{ steps.plan.outputs.mode }}
      reason: ${{ steps.plan.outputs.reason }}
      shards: ${{ steps.plan.outputs.shards }}
      plan_digest: ${{ steps.plan.outputs.plan_digest }}
      plan_json: ${{ steps.plan.outputs.plan_json }}
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Compute digest-bound fail-closed mutation plan
        id: plan
        env:
          EVENT_NAME: ${{ github.event_name }}
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          set -euo pipefail
          diag_file=\"${RUNNER_TEMP}/mutation-plan-diagnostics.json\"
          if [ \"${EVENT_NAME}\" = \"pull_request\" ] && [ -n \"${PR_BASE_SHA}\" ]; then
            plan_raw=\"$(cargo xtask verify-mutants --plan --diff-base \"${PR_BASE_SHA}\" --diagnostics-file \"${diag_file}\")\"
          else
            plan_raw=\"$(cargo xtask verify-mutants --plan --diagnostics-file \"${diag_file}\")\"
          fi
          plan_compact=\"$(printf '%s' \"${plan_raw}\" | jq -ec '.')\"
          mode=\"$(printf '%s' \"${plan_compact}\" | jq -er '.mode')\"
          reason=\"$(printf '%s' \"${plan_compact}\" | jq -er '.reason')\"
          shards=\"$(printf '%s' \"${plan_compact}\" | jq -ec '.shards')\"
          plan_digest=\"$(printf '%s' \"${plan_compact}\" | jq -er '.plan_digest')\"
          target_count=\"$(printf '%s' \"${plan_compact}\" | jq -er '.targets | length')\"
          case \"${mode}\" in
            full|scoped)
              if [ \"${shards}\" = \"[]\" ] || [ \"${target_count}\" -le 0 ]; then
                echo \"invalid non-skip mutation plan: targets=${target_count} shards=${shards}\" >&2
                exit 1
              fi
              ;;
            skip)
              if [ \"${EVENT_NAME}\" != \"pull_request\" ] || [ \"${reason}\" != \"inert-files-only\" ] || [ \"${shards}\" != \"[]\" ] || [ \"${target_count}\" -ne 0 ]; then
                echo \"invalid skip mutation plan: event=${EVENT_NAME} reason=${reason} targets=${target_count} shards=${shards}\" >&2
                exit 1
              fi
              ;;
            *)
              echo \"unexpected mutation mode: ${mode}\" >&2
              exit 1
              ;;
          esac
          echo \"mode=${mode}\" >> \"${GITHUB_OUTPUT}\"
          echo \"reason=${reason}\" >> \"${GITHUB_OUTPUT}\"
          echo \"shards=${shards}\" >> \"${GITHUB_OUTPUT}\"
          echo \"plan_digest=${plan_digest}\" >> \"${GITHUB_OUTPUT}\"
          echo \"plan_json=${plan_compact}\" >> \"${GITHUB_OUTPUT}\"
          echo \"Mutation plan: mode=${mode} reason=${reason} targets=${target_count} shards=${shards} digest=${plan_digest}\"
          if [ ! -f \"${diag_file}\" ]; then
            echo \"missing mutation plan diagnostics file: ${diag_file}\" >&2
            exit 1
          fi
          if [ -n \"${GITHUB_STEP_SUMMARY:-}\" ]; then
            jq -r '\"### Mutation Plan\\n\\n- Mode: `\\(.mode)`\\n- Reason: `\\(.reason)`\\n- Plan digest: `\\(.plan_digest)`\\n- Changed paths: \\(.changed_paths_total) (inert: \\(.inert_paths | length), scoped Rust: \\(.scoped_rust_paths | length), other: \\(.non_inert_non_scoped_paths | length))\\n- Affected packages: \\(.affected_packages | length) (closure: \\(.reverse_dependency_closure | length))\\n- Targets: \\(.selected_target_count)/\\(.declared_target_count) (closure targets: \\(.closure_target_count), shards: \\(.shard_count))\\n- Preparation failure class: `\\(.preparation_failure_class // \"none\")`\"' \"${diag_file}\" >> \"${GITHUB_STEP_SUMMARY}\"
          fi
  mutation-shards:
    needs: [mutation-plan]
    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''
    runs-on: ubuntu-24.04
    timeout-minutes: 120
    strategy:
      fail-fast: false
      max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}
      matrix:
        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Restore cached cargo-mutants binary
        id: cache-cargo-mutants
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-mutants
          key: munio-tool-pinned-release-archive-v1-cargo-mutants-27.1.0-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Verify or install pinned mutation runner
        run: |
          set -euo pipefail
          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
          python3 ci/scripts/provision-cargo-tool.py --tool cargo-mutants --subcommand mutants --version 27.1.0 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
      - name: Save verified cargo-mutants binary cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-mutants.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-mutants
          key: munio-tool-pinned-release-archive-v1-cargo-mutants-27.1.0-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Restore locked registry cache
        id: cache-registry
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Fetch locked dependencies
        run: cargo fetch --locked
      - name: Save locked registry cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Enforce zero surviving mutants (shard ${{ matrix.shard }})
        env:
          CARGO_MUTANTS_JOBS: \"4\"
          MUTANT_SHARD: ${{ matrix.shard }}
          PLAN_DIGEST: ${{ needs.mutation-plan.outputs.plan_digest }}
          PLAN_JSON: ${{ needs.mutation-plan.outputs.plan_json }}
        run: |
          set -euo pipefail
          plan_file=\"${RUNNER_TEMP}/mutation-plan.json\"
          printf '%s\\n' \"${PLAN_JSON}\" > \"${plan_file}\"
          cargo xtask verify-mutants \\
            --plan-file \"${plan_file}\" \\
            --expected-plan-digest \"${PLAN_DIGEST}\" \\
            --shard \"${MUTANT_SHARD}\"
  kani-proofs-matrix:
    runs-on: ubuntu-24.04
    timeout-minutes: 120
    strategy:
      fail-fast: false
      matrix:
        include:
          - shard: \"0/8\"
          - shard: \"1/8\"
          - shard: \"2/8\"
          - shard: \"3/8\"
          - shard: \"4/8\"
          - shard: \"5/8\"
          - shard: \"6/8\"
          - shard: \"7/8\"
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Restore locked registry cache
        id: cache-registry
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Fetch locked dependencies
        run: cargo fetch --locked
      - name: Save locked registry cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cargo/registry/index
          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}
      - name: Restore pinned kani-verifier cache
        id: cache-kani
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: |
            ~/.munio-tool-cache/kani-verifier
            ~/.kani
          key: munio-tool-pinned-release-archive-v1-kani-verifier-0.68.0-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Verify or install pinned kani-verifier
        run: |
          set -euo pipefail
          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
          python3 ci/scripts/provision-cargo-tool.py --tool kani-verifier --subcommand kani --version 0.68.0 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
      - name: Save pinned kani-verifier cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-kani.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: |
            ~/.munio-tool-cache/kani-verifier
            ~/.kani
          key: munio-tool-pinned-release-archive-v1-kani-verifier-0.68.0-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Execute bounded Kani proof shard ${{ matrix.shard }}
        env:
          KANI_SHARD: ${{ matrix.shard }}
        run: cargo xtask verify-kani --shard \"${KANI_SHARD}\"
  kani-proofs:
    name: Bounded Kani Formal Verification
    if: always()
    needs: [kani-proofs-matrix]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Verify bounded Kani formal verification shard results
        env:
          KANI_MATRIX_RESULT: ${{ needs.kani-proofs-matrix.result }}
        run: |
          set -euo pipefail
          if [ \"${KANI_MATRIX_RESULT}\" != \"success\" ]; then
            echo \"Bounded Kani formal verification matrix failed (${KANI_MATRIX_RESULT})\" >&2
            exit 1
          fi
  native-platform-tests:
    runs-on: ${{ matrix.runner }}
    timeout-minutes: 35
    strategy:
      fail-fast: false
      matrix:
        include:
          - target: aarch64-unknown-linux-gnu
            runner: ubuntu-24.04-arm
          - target: x86_64-pc-windows-msvc
            runner: windows-2022
          - target: aarch64-apple-darwin
            runner: macos-15
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Verify pinned toolchain and native host target
        shell: bash
        env:
          EXPECTED_TARGET: ${{ matrix.target }}
        run: |
          set -euo pipefail
          rustc --version && cargo --version
          actual_release=\"$(rustc -vV | tr -d '\\r' | awk '/^release: / { print $2 }')\"
          if [ \"${actual_release}\" != \"1.100.1\" ]; then
            echo \"native-platform-tests: expected rustc release 1.100.1, got ${actual_release}\" >&2
            exit 1
          fi
          actual_host=\"$(rustc -vV | tr -d '\\r' | awk '/^host: / { print $2 }')\"
          if [ \"${actual_host}\" != \"${EXPECTED_TARGET}\" ]; then
            echo \"native-platform-tests: expected host ${EXPECTED_TARGET}, got ${actual_host}\" >&2
            exit 1
          fi
      - name: Restore cached cargo-nextest binary
        id: cache-cargo-nextest
        if: github.event_name != 'schedule'
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-nextest
          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-${{ matrix.runner }}-${{ matrix.target }}-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Verify or install pinned cargo-nextest
        shell: bash
        env:
          EXPECTED_RUNNER: ${{ matrix.runner }}
          EXPECTED_TARGET: ${{ matrix.target }}
        run: |
          set -euo pipefail
          python_bin=\"\"
          for candidate in python3 python; do
            if command -v \"${candidate}\" >/dev/null 2>&1 && \"${candidate}\" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
              python_bin=\"${candidate}\"
              break
            fi
          done
          if [ -z \"${python_bin}\" ]; then
            echo \"provision-cargo-tool: python >= 3.11 is required\" >&2
            exit 1
          fi
          \"${python_bin}\" ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner \"${EXPECTED_RUNNER}\" --target \"${EXPECTED_TARGET}\" --install-format pinned-release-archive-v1
      - name: Save verified cargo-nextest binary cache
        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.munio-tool-cache/cargo-nextest
          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-${{ matrix.runner }}-${{ matrix.target }}-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}
      - name: Nextest suite (CI profile)
        shell: bash
        env:
          MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE: \"1\"
        run: |
          set -euo pipefail
          cargo fetch --locked
          cargo nextest run --workspace --locked --profile ci
          cargo nextest run --workspace --all-features --locked --profile ci
      - name: Doc tests
        shell: bash
        run: |
          set -euo pipefail
          cargo test --workspace --doc --locked
          cargo test --workspace --doc --locked --all-features
          cargo xtask verify-contracts-doctests
  rust-governance:
    name: Governance & Rust Checks
    if: always()
    needs: [rust-governance-linux, native-platform-tests]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Verify all governance and native platform checks succeeded
        run: echo ok
  postgres-rls-conformance-matrix:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    strategy:
      fail-fast: false
      matrix:
        include:
          - pg_version: \"15\"
            pg_image: \"mirror.gcr.io/library/postgres:15-alpine@sha256:9b8a3e9df409af98166c2faa940273f65a7a09fe4d5639c12027106aaaf3f8c1\"
          - pg_version: \"16\"
            pg_image: \"mirror.gcr.io/library/postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93\"
          - pg_version: \"17\"
            pg_image: \"mirror.gcr.io/library/postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325\"
          - pg_version: \"18\"
            pg_image: \"mirror.gcr.io/library/postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5\"
          - pg_version: \"19\"
            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite
        env:
          PG_VERSION: ${{ matrix.pg_version }}
          PG_IMAGE: ${{ matrix.pg_image }}
          MUNIO_TEST_PG_ADDR: \"127.0.0.1:5432\"
          MUNIO_TEST_PG_USER: \"postgres\"
          MUNIO_TEST_PG_DB: \"munio_rls_test\"
          MUNIO_REQUIRE_LIVE_PG: \"1\"
          MUNIO_ALLOW_DESTRUCTIVE_PG_TEST: \"1\"
        run: |
          set -euo pipefail
          container_name=\"munio-pg-rls-${PG_VERSION}\"
          pg_run_dir=\"$(mktemp -d)\"
          mkdir -p \"${pg_run_dir}/log\" \"${pg_run_dir}/tls\" \"${pg_run_dir}/tls-pub\"
          cleanup() {
            docker rm -f \"${container_name}\" >/dev/null 2>&1 || true
            sudo rm -rf \"${pg_run_dir}\" >/dev/null 2>&1 || true
          }
          trap cleanup EXIT
          pulled=0
          for attempt in 1 2 3; do
            if docker pull \"${PG_IMAGE}\"; then
              pulled=1
              break
            fi
            if [ \"${attempt}\" -lt 3 ]; then
              sleep 5
            fi
          done
          if [ \"${pulled}\" -ne 1 ]; then
            echo \"Failed to pull pinned PostgreSQL ${PG_VERSION} image after 3 attempts\" >&2
            exit 1
          fi
          openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj \"/CN=munio-test-ca\" -addext \"basicConstraints=critical,CA:TRUE\" -addext \"keyUsage=critical,keyCertSign,cRLSign\" -keyout \"${pg_run_dir}/tls/ca.key\" -out \"${pg_run_dir}/tls-pub/ca.crt\"
          openssl req -new -newkey rsa:2048 -nodes -subj \"/CN=localhost\" -keyout \"${pg_run_dir}/tls/server.key\" -out \"${pg_run_dir}/tls/server.csr\"
          printf \"subjectAltName=DNS:localhost,IP:127.0.0.1\\nbasicConstraints=critical,CA:FALSE\\nkeyUsage=critical,digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\n\" > \"${pg_run_dir}/tls/server.ext\"
          openssl x509 -req -in \"${pg_run_dir}/tls/server.csr\" -CA \"${pg_run_dir}/tls-pub/ca.crt\" -CAkey \"${pg_run_dir}/tls/ca.key\" -CAcreateserial -CAserial \"${pg_run_dir}/tls/ca.srl\" -out \"${pg_run_dir}/tls-pub/server.crt\" -days 1 -sha256 -extfile \"${pg_run_dir}/tls/server.ext\"
          openssl x509 -in \"${pg_run_dir}/tls-pub/server.crt\" -outform DER -out \"${pg_run_dir}/tls-pub/server.der\"
          rm -f \"${pg_run_dir}/tls/ca.key\" \"${pg_run_dir}/tls/server.csr\" \"${pg_run_dir}/tls/server.ext\" \"${pg_run_dir}/tls/ca.srl\"
          chmod 0755 \"${pg_run_dir}\" \"${pg_run_dir}/log\" \"${pg_run_dir}/tls-pub\"
          chmod 0700 \"${pg_run_dir}/tls\"
          chmod 0644 \"${pg_run_dir}/tls-pub/ca.crt\" \"${pg_run_dir}/tls-pub/server.crt\" \"${pg_run_dir}/tls-pub/server.der\"
          chmod 0600 \"${pg_run_dir}/tls/server.key\"
          docker run --rm --entrypoint id \"${PG_IMAGE}\" -u postgres > \"${pg_run_dir}/pg_uid\"
          docker run --rm --entrypoint id \"${PG_IMAGE}\" -g postgres > \"${pg_run_dir}/pg_gid\"
          pg_uid=\"$(cat \"${pg_run_dir}/pg_uid\")\"
          pg_gid=\"$(cat \"${pg_run_dir}/pg_gid\")\"
          rm -f \"${pg_run_dir}/pg_uid\" \"${pg_run_dir}/pg_gid\"
          sudo chown -R \"${pg_uid}:${pg_gid}\" \"${pg_run_dir}\"
          docker run --rm -d \\
            --name \"${container_name}\" \\
            -p 127.0.0.1:5432:5432 \\
            -v \"${pg_run_dir}:/var/run/postgresql\" \\
            -e POSTGRES_HOST_AUTH_METHOD=trust \\
            -e POSTGRES_USER=\"${MUNIO_TEST_PG_USER}\" \\
            -e POSTGRES_DB=\"${MUNIO_TEST_PG_DB}\" \\
            \"${PG_IMAGE}\" \\
            postgres \\
              -c logging_collector=on \\
              -c log_destination=jsonlog \\
              -c log_directory=/var/run/postgresql/log \\
              -c log_filename=pg.log \\
              -c log_file_mode=0644 \\
              -c password_encryption=scram-sha-256 \\
              -c ssl=on \\
              -c ssl_cert_file=/var/run/postgresql/tls-pub/server.crt \\
              -c ssl_key_file=/var/run/postgresql/tls/server.key \\
              -c ssl_min_protocol_version=TLSv1.3
          ready=0
          for _ in $(seq 1 60); do
            if docker exec \"${container_name}\" psql -h 127.0.0.1 -U \"${MUNIO_TEST_PG_USER}\" -d \"${MUNIO_TEST_PG_DB}\" -At -c \"SELECT 1;\" >/dev/null 2>&1; then
              ready=1
              break
            fi
            sleep 1
          done
          if [ \"${ready}\" -ne 1 ]; then
            echo \"PostgreSQL ${PG_VERSION} failed to become ready in time\" >&2
            docker logs \"${container_name}\" >&2 || true
            exit 1
          fi
          cargo test -p munio-tenancy --test pg_rls_conformance --locked -- --nocapture
          cargo test -p munio-tenancy --test pg_rls_conformance --locked -- --ignored --nocapture
          docker exec \"${container_name}\" sh -eu -c '
            hba=\"$(psql -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" -At -c \"SHOW hba_file;\")\"
            tmp=\"$(mktemp)\"
            {
              printf \"local all postgres trust\\n\"
              printf \"local %s all scram-sha-256\\n\" \"$POSTGRES_DB\"
              printf \"hostssl %s all all scram-sha-256\\n\" \"$POSTGRES_DB\"
              printf \"hostnossl all all all reject\\n\"
            } > \"$tmp\"
            cat \"$tmp\" > \"$hba\"
            rm -f \"$tmp\"
            psql -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" -c \"SELECT pg_reload_conf();\" >/dev/null
          '
          sudo chmod 0755 \"${pg_run_dir}\"
          MUNIO_TEST_PG_SOCKET=\"${pg_run_dir}/.s.PGSQL.5432\" \\
          MUNIO_TEST_PG_EXPECTED_UID=\"${pg_uid}\" \\
          MUNIO_TEST_PG_LOG_PATH=\"${pg_run_dir}/log/pg.json\" \\
          MUNIO_TEST_PG_TLS_ADDR=\"127.0.0.1:5432\" \\
          MUNIO_TEST_PG_TLS_CA_PATH=\"${pg_run_dir}/tls-pub/ca.crt\" \\
          MUNIO_TEST_PG_TLS_SERVER_DER_PATH=\"${pg_run_dir}/tls-pub/server.der\" \\
          cargo test -p munio-store-pg --test pg_store_lifecycle --locked -- --ignored --nocapture
  postgres-rls-conformance:
    name: PostgreSQL RLS Conformance
    if: always()
    needs: [postgres-rls-conformance-matrix]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Verify PostgreSQL RLS conformance matrix results
        env:
          PG_MATRIX_RESULT: ${{ needs.postgres-rls-conformance-matrix.result }}
        run: |
          set -euo pipefail
          if [ \"${PG_MATRIX_RESULT}\" != \"success\" ]; then
            echo \"PostgreSQL RLS conformance matrix failed (${PG_MATRIX_RESULT})\" >&2
            exit 1
          fi
";

    #[test]
    fn valid_ci_matrix_bindings_pass() {
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                SAMPLE_CI,
                "1.100.1",
            ),
            Ok(())
        );
    }

    #[test]
    fn ci_matrix_parser_rejects_malformed_duplicate_and_invalid_entries() {
        for (bad_matrix, expected) in [
            (
                SAMPLE_MATRIX.replace("schema_version = 1\n", ""),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replace("schema_version = 1\n", "schema_version = 2\n"),
                "malformed-ci-matrix",
            ),
            (
                format!("schema_version = 1\n{SAMPLE_MATRIX}"),
                "malformed-ci-matrix",
            ),
            ("schema_version = 1\n".to_owned(), "malformed-ci-matrix"),
            (
                SAMPLE_MATRIX.replace("[[targets]]", "[targets]"),
                "malformed-ci-matrix",
            ),
            (
                format!("{SAMPLE_MATRIX}\nbare_line_without_equals\n"),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("target = \"x86_64-unknown-linux-gnu\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("target = \"x86_64-unknown-linux-gnu\"", "target = \"\"", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "target = \"x86_64-unknown-linux-gnu\"",
                    "target = \"x86_64-unknown-linux-gnu\"\ntarget = \"x86_64-unknown-linux-gnu\"",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("rust_tier = \"tier-1-host\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("rust_tier = \"tier-1-host\"", "rust_tier = \"tier-9\"", 1),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen("host_runner = \"ubuntu-24.04\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("host_runner = \"ubuntu-24.04\"", "host_runner = \"\"", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("execution_mode = \"native\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "execution_mode = \"native\"",
                    "execution_mode = \"emulated\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]\n",
                    "",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = \"nextest\"",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = [\"nextest\"]\ntools = [\"doctest\"]",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = []",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = [\"\"]",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen("feature_profile = \"default\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "feature_profile = \"default\"",
                    "feature_profile = \"\"",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "feature_profile = \"default\"",
                    "feature_profile = \"custom\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen("activation_consumer = \"xtask\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"\"",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"1bad\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"munio-\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"munio--agent\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"munio_agent\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"Munio\"",
                    1,
                ),
                "invalid-ci-matrix-target",
            ),
            (
                SAMPLE_MATRIX.replacen("active = true\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("active = true", "active = \"yes\"", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("active = true", "active = true\nactive = false", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen("coverage_scope = \"xtask_decisions\"\n", "", 1),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "coverage_scope = \"xtask_decisions\"",
                    "coverage_scope = \"\"",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "coverage_scope = \"xtask_decisions\"",
                    "coverage_scope = \"xtask_decisions\"\nunknown_field = \"x\"",
                    1,
                ),
                "malformed-ci-matrix",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "target = \"aarch64-unknown-linux-gnu\"",
                    "target = \"x86_64-unknown-linux-gnu\"",
                    1,
                ),
                "duplicate-ci-matrix-target",
            ),
        ] {
            assert_eq!(
                parse_ci_matrix(&bad_matrix),
                Err(expected.to_owned()),
                "expected `{expected}` for matrix:\n{bad_matrix}"
            );
        }
    }

    #[test]
    fn ci_matrix_bindings_reject_tool_pin_matrix_and_workflow_drift() {
        // Tool and toolchain pin validation (toolchain channel, nextest, llvm-cov, mutants + active = true).
        for (bad_tools, expected) in [
            (
                "schema_version = 1\n".to_owned(),
                "missing-ci-matrix-toolchain-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[toolchain]\nchannel = \"1.100.1\"\n", ""),
                "missing-ci-matrix-toolchain-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("channel = \"1.100.1\"", "channel = 42"),
                "invalid-ci-matrix-toolchain-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("channel = \"1.100.1\"", "channel = \"\""),
                "invalid-ci-matrix-toolchain-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("channel = \"1.100.1\"", "channel = \"1.100.1;id\""),
                "invalid-ci-matrix-toolchain-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "channel = \"1.100.1\"\n",
                    "channel = \"1.100.1\"\nchannel = \"1.100.2\"\n",
                ),
                "invalid-ci-matrix-toolchain-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("channel = \"1.100.1\"", "channel = \"1.99.0\""),
                "ci-matrix-toolchain-drift",
            ),
            (
                "schema_version = 1\n[toolchain]\nchannel = \"1.100.1\"\n".to_owned(),
                "missing-ci-tool-cache-format",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "[tool_cache]\ninstall_format = \"pinned-release-archive-v1\"\n",
                    "",
                ),
                "missing-ci-tool-cache-format",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "install_format = \"pinned-release-archive-v1\"",
                    "install_format = \"\"",
                ),
                "invalid-ci-tool-cache-format",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "install_format = \"pinned-release-archive-v1\"",
                    "install_format = \"cargo-install-locked-v1\"",
                ),
                "invalid-ci-tool-cache-format",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "install_format = \"pinned-release-archive-v1\"",
                    "install_format = \"v1;id\"",
                ),
                "invalid-ci-tool-cache-format",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "install_format = \"pinned-release-archive-v1\"",
                    "install_format = 1",
                ),
                "invalid-ci-tool-cache-format",
            ),
            (
                "schema_version = 1\n[toolchain]\nchannel = \"1.100.1\"\n[tool_cache]\ninstall_format = \"pinned-release-archive-v1\"\n".to_owned(),
                "missing-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "[tools.cargo-deny]\nversion = \"0.22.2\"\nactive = true\n",
                    "",
                ),
                "missing-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "[tools.cargo-vet]\nversion = \"0.10.3\"\nactive = true\n",
                    "",
                ),
                "missing-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("version = \"0.9.152\"", "version = 42"),
                "invalid-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("version = \"0.9.152\"", "version = \"\""),
                "invalid-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("version = \"0.9.152\"", "version = \"0.9.152;id\""),
                "invalid-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen("active = true", "active = false", 1),
                "invalid-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen("active = true\n", "", 1),
                "invalid-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen("active = true", "active = \"yes\"", 1),
                "invalid-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "[tools.cargo-llvm-cov]\nversion = \"0.9.2\"\nactive = true\n",
                    "",
                ),
                "missing-ci-matrix-tool-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "[tools.cargo-mutants]\nversion = \"27.1.0\"\nactive = true\n",
                    "",
                ),
                "missing-ci-matrix-tool-pin",
            ),
            // Pinned release artifact tables (all 8 active tool/target pairs + field validation).
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-deny.artifacts.x86_64-unknown-linux-gnu]", "[tools.cargo-deny.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-vet.artifacts.x86_64-unknown-linux-gnu]", "[tools.cargo-vet.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-nextest.artifacts.x86_64-unknown-linux-gnu]", "[tools.cargo-nextest.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-nextest.artifacts.aarch64-unknown-linux-gnu]", "[tools.cargo-nextest.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-nextest.artifacts.x86_64-pc-windows-msvc]", "[tools.cargo-nextest.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-nextest.artifacts.aarch64-apple-darwin]", "[tools.cargo-nextest.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-llvm-cov.artifacts.x86_64-unknown-linux-gnu]", "[tools.cargo-llvm-cov.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace("[tools.cargo-mutants.artifacts.x86_64-unknown-linux-gnu]", "[tools.cargo-mutants.artifacts.other]"),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "url = \"https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz\"\n",
                    "",
                    1,
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_sha256 = \"9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf\"\n",
                    "",
                    1,
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_member = \"cargo-deny-0.22.2-x86_64-unknown-linux-musl/cargo-deny\"\n",
                    "",
                    1,
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "binary_sha256 = \"da62dad53fba572b3757248afee158e1d9e235f87d4e4956bf6d197ee9d6abc2\"\n",
                    "",
                    1,
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "url = \"https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz\"",
                    "url = 42",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_sha256 = \"9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf\"",
                    "archive_sha256 = 42",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_member = \"cargo-deny-0.22.2-x86_64-unknown-linux-musl/cargo-deny\"",
                    "archive_member = 42",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "binary_sha256 = \"da62dad53fba572b3757248afee158e1d9e235f87d4e4956bf6d197ee9d6abc2\"",
                    "binary_sha256 = 42",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "url = \"https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz\"",
                    "url = \"http://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny.tar.gz\"",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_sha256 = \"9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf\"",
                    "archive_sha256 = \"9F831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf\"",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "binary_sha256 = \"da62dad53fba572b3757248afee158e1d9e235f87d4e4956bf6d197ee9d6abc2\"",
                    "binary_sha256 = \"short\"",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_member = \"cargo-nextest.exe\"",
                    "archive_member = \"cargo-nextest\"",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replacen(
                    "archive_member = \"cargo-deny-0.22.2-x86_64-unknown-linux-musl/cargo-deny\"",
                    "archive_member = \"../cargo-deny\"",
                    1,
                ),
                "invalid-ci-tool-artifact-pin",
            ),
        ] {
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    &bad_tools,
                    SAMPLE_CI,
                    "1.100.1",
                ),
                Err(expected.to_owned()),
                "expected `{expected}` for tools.lock:\n{bad_tools}"
            );
        }

        // Primary and required active matrix targets validation.
        for (bad_matrix, expected) in [
            (
                SAMPLE_MATRIX.replacen(
                    "target = \"x86_64-unknown-linux-gnu\"",
                    "target = \"riscv64gc-unknown-linux-gnu\"",
                    1,
                ),
                "missing-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen("active = true", "active = false", 1),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "execution_mode = \"native\"",
                    "execution_mode = \"cross-best-effort\"",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "host_runner = \"ubuntu-24.04\"",
                    "host_runner = \"ubuntu-22.04\"",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = [\"doctest\", \"llvm-cov\", \"mutants\"]",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = [\"nextest\", \"llvm-cov\", \"mutants\"]",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = [\"nextest\", \"doctest\", \"mutants\"]",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\", \"mutants\"]",
                    "tools = [\"nextest\", \"doctest\", \"llvm-cov\"]",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replace(
                    "execution_mode = \"browser-wasm\"\ntools = [\"wasm-bindgen-test\"]\nfeature_profile = \"wasm\"\nactivation_consumer = \"munio-ui\"\nactive = false",
                    "execution_mode = \"browser-wasm\"\ntools = [\"wasm-bindgen-test\"]\nfeature_profile = \"wasm\"\nactivation_consumer = \"munio-ui\"\nactive = true",
                ),
                "invalid-ci-matrix-active-target",
            ),
            (
                SAMPLE_MATRIX.replace(
                    "target = \"aarch64-apple-darwin\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"macos-15\"\nexecution_mode = \"native\"\ntools = [\"nextest\", \"doctest\"]",
                    "target = \"aarch64-apple-darwin\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"macos-15\"\nexecution_mode = \"native\"\ntools = [\"nextest\"]",
                ),
                "invalid-ci-matrix-active-target",
            ),
            (
                SAMPLE_MATRIX.replace(
                    "target = \"aarch64-apple-darwin\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"macos-15\"\nexecution_mode = \"native\"\ntools = [\"nextest\", \"doctest\"]",
                    "target = \"aarch64-apple-darwin\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"macos-15\"\nexecution_mode = \"native\"\ntools = [\"doctest\"]",
                ),
                "invalid-ci-matrix-active-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "feature_profile = \"default\"",
                    "feature_profile = \"agent\"",
                    1,
                ),
                "invalid-ci-matrix-primary-target",
            ),
            (
                SAMPLE_MATRIX.replacen(
                    "activation_consumer = \"xtask\"",
                    "activation_consumer = \"ignored-crate\"",
                    1,
                ),
                "unknown-ci-matrix-activation-consumer",
            ),
            (
                SAMPLE_MATRIX.replace(
                    "target = \"aarch64-apple-darwin\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"macos-15\"\nexecution_mode = \"native\"\ntools = [\"nextest\", \"doctest\"]\nfeature_profile = \"default\"",
                    "target = \"aarch64-apple-darwin\"\nrust_tier = \"tier-1-host\"\nhost_runner = \"macos-15\"\nexecution_mode = \"native\"\ntools = [\"nextest\", \"doctest\"]\nfeature_profile = \"agent\"",
                ),
                "invalid-ci-matrix-active-target",
            ),
            (
                SAMPLE_MATRIX.replace(
                    "activation_consumer = \"munio-store-local\"\nactive = true",
                    "activation_consumer = \"munio-agent-v2\"\nactive = true",
                ),
                "unknown-ci-matrix-activation-consumer",
            ),
            (
                SAMPLE_MATRIX.replace(
                    "activation_consumer = \"munio-store-local\"\nactive = true",
                    "activation_consumer = \"munio-store-local\"\nactive = false",
                ),
                "missing-required-native-ci-target",
            ),
        ] {
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    &bad_matrix,
                    SAMPLE_TOOLS_LOCK,
                    SAMPLE_CI,
                    "1.100.1",
                ),
                Err(expected.to_owned()),
                "expected `{expected}` for matrix:\n{bad_matrix}"
            );
        }

        // Missing or malformed executor / aggregate / primary-tool / matrix jobs in CI YAML.
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  rust-governance-linux:\n", "  other-linux:\n"),
                "1.100.1",
            ),
            Err("missing-ci-custody-seal-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("    name: Governance & Rust Checks\n", ""),
                "1.100.1",
            ),
            Err("missing-ci-aggregate-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  supply-chain:\n", "  other-supply-chain:\n"),
                "1.100.1",
            ),
            Err("missing-ci-matrix-primary-tool-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  coverage-check:\n", "  other-coverage:\n"),
                "1.100.1",
            ),
            Err("missing-ci-matrix-primary-tool-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  mutation-plan:\n", "  other-mutation-plan:\n"),
                "1.100.1",
            ),
            Err("missing-ci-matrix-primary-tool-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  mutation-shards:\n", "  other-mutants:\n"),
                "1.100.1",
            ),
            Err("missing-ci-matrix-primary-tool-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  kani-proofs-matrix:\n", "  other-kani-matrix:\n"),
                "1.100.1",
            ),
            Err("missing-ci-kani-proofs-matrix-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  kani-proofs:\n", "  other-kani:\n"),
                "1.100.1",
            ),
            Err("missing-ci-kani-proofs-aggregate-job".to_owned())
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace("  native-platform-tests:\n", "  other-matrix:\n"),
                "1.100.1",
            ),
            Err("missing-ci-matrix-job".to_owned())
        );
        for malformed_job_ci in [
            SAMPLE_CI.replacen(
                "  rust-governance-linux:\n    runs-on: ubuntu-24.04\n",
                "  rust-governance-linux:\n    runs-on: ubuntu-24.04\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  rust-governance:\n    name: Governance & Rust Checks\n",
                "  rust-governance:\n    name: Governance & Rust Checks\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  supply-chain:\n    name: Supply-Chain Gates\n",
                "  supply-chain:\n    name: Supply-Chain Gates\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  coverage-check:\n    runs-on: ubuntu-24.04\n",
                "  coverage-check:\n    runs-on: ubuntu-24.04\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n",
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  mutation-shards:\n    needs: [mutation-plan]\n",
                "  mutation-shards:\n    needs: [mutation-plan]\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n",
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    bogus: 1\n",
                1,
            ),
            SAMPLE_CI.replace(
                "    runs-on: ${{ matrix.runner }}\n",
                "    runs-on: ${{ matrix.runner }}\n    bogus: 1\n",
            ),
        ] {
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &malformed_job_ci,
                    "1.100.1",
                ),
                Err("unsupported-hygiene-job-property".to_owned())
            );
        }

        // Drift in primary Linux executor, coverage-check, mutation-shards, or native-platform-tests.
        for bad_ci in [
            // Primary Linux executor (`rust-governance-linux`) job & step drift.
            SAMPLE_CI.replacen("runs-on: ubuntu-24.04", "runs-on: ubuntu-22.04", 1),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    if: github.event_name == 'push'\n",
            ),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replacen("    timeout-minutes: 20\n", "", 1),
            SAMPLE_CI.replacen("    timeout-minutes: 20\n", "    timeout-minutes: 61\n", 1),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    needs: [coverage-check]\n",
            ),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    strategy:\n      fail-fast: false\n",
            ),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    strategy:\n      matrix:\n        include:\n          - target: a\n",
            ),
            SAMPLE_CI.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n",
            ),
            SAMPLE_CI.replacen(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Restore cached cargo-nextest binary\n",
                "      - name: Tamper GITHUB_ENV\n        run: echo \"CARGO_TERM_COLOR=never\" >> \"$GITHUB_ENV\"\n      - name: Restore cached cargo-nextest binary\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Restore cached cargo-nextest binary\n",
                "      - name: Tamper GITHUB_PATH\n        run: echo \"/tmp/evil\" >> \"$GITHUB_PATH\"\n      - name: Restore cached cargo-nextest binary\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Restore cached cargo-nextest binary\n",
                "      - name: Unvalidated action\n        uses: actions/cache@v4\n      - name: Restore cached cargo-nextest binary\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                "          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.999 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                "          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n          restore-keys: munio-tool-\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                "          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml') }}\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Save verified cargo-nextest binary cache\n        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n",
                "        if: always()\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n",
                "        if: steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Restore cached cargo-nextest binary\n        id: cache-cargo-nextest\n        if: github.event_name != 'schedule'\n",
                "      - name: Restore cached cargo-nextest binary\n        id: cache-cargo-nextest\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Restore locked registry cache\n        id: cache-registry\n        if: github.event_name != 'schedule'\n",
                "      - name: Restore locked registry cache\n        id: cache-registry\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'\n",
                "        if: steps.cache-registry.outputs.cache-hit != 'true'\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Save locked registry cache\n        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'\n        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.cargo/registry/index\n          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "          path: ~/.cargo/registry/index\n",
                "          path: |\n            ~/.cargo/registry/index\n            ~/.cargo/registry/cache\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "          key: cargo-registry-index-v2-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}\n",
                "          key: cargo-registry-v1-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('Cargo.lock') }}\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Verify or install pinned cargo-nextest\n        run: |\n",
                "      - name: Verify or install pinned cargo-nextest\n        shell: sh\n        run: |\n",
                1,
            ),
            SAMPLE_CI
                .replacen(
                    "      - name: Fetch locked dependencies for all targets\n        run: cargo fetch --locked\n",
                    "",
                    1,
                )
                .replacen(
                    "      - name: Restore cached cargo-nextest binary\n",
                    "      - name: Fetch locked dependencies for all targets\n        run: cargo fetch --locked\n      - name: Restore cached cargo-nextest binary\n",
                    1,
                ),
            SAMPLE_CI
                .replacen(
                    "      - name: Nextest suite (CI profile)\n        run: |\n          cargo nextest run --workspace --locked --profile ci\n          cargo nextest run --workspace --all-features --locked --profile ci\n",
                    "",
                    1,
                )
                .replacen(
                    "      - name: Restore cached cargo-nextest binary\n",
                    "      - name: Nextest suite (CI profile)\n        run: |\n          cargo nextest run --workspace --locked --profile ci\n          cargo nextest run --workspace --all-features --locked --profile ci\n      - name: Restore cached cargo-nextest binary\n",
                    1,
                ),
            SAMPLE_CI.replacen(
                "          cargo nextest run --workspace --locked --profile ci\n",
                "          cargo nextest run --workspace --locked --profile ci || true\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Nextest suite (CI profile)\n        run: |\n",
                "      - name: Nextest suite (CI profile)\n        env:\n          EXTRA: \"1\"\n        run: |\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Nextest suite (CI profile)\n        run: |\n",
                "      - name: Nextest suite (CI profile)\n        continue-on-error: true\n        run: |\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "          cargo test --workspace --doc --locked --all-features\n",
                "          true\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "          cargo xtask verify-contracts-doctests\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Doc tests\n        run: |\n",
                "      - name: Doc tests\n        env:\n          EXTRA: \"1\"\n        run: |\n",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Verify pinned toolchain\n        run: rustc --version && cargo --version\n",
                "",
                1,
            ),
            SAMPLE_CI
                .replacen(
                    "      - name: Doc tests\n        run: |\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
                    "",
                    1,
                )
                .replacen(
                    "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                    "      - name: Doc tests\n        run: |\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                    1,
                ),
            SAMPLE_CI.replacen(
                "      - name: Nextest suite (CI profile)\n        run: |\n          cargo nextest run --workspace --locked --profile ci\n          cargo nextest run --workspace --all-features --locked --profile ci\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "      - name: Doc tests\n        run: |\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
                "",
                1,
            ),
            // Primary `supply-chain` job & step drift.
            SAMPLE_CI.replace(
                "  supply-chain:\n    name: Supply-Chain Gates\n",
                "  supply-chain:\n    name: Other Supply Chain\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n    name: Supply-Chain Gates\n    runs-on: ubuntu-24.04\n",
                "  supply-chain:\n    name: Supply-Chain Gates\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    if: github.event_name == 'push'\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n    name: Supply-Chain Gates\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n",
                "  supply-chain:\n    name: Supply-Chain Gates\n    runs-on: ubuntu-24.04\n    timeout-minutes: 61\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    strategy:\n      fail-fast: false\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    strategy:\n      matrix:\n        include:\n          - target: a\n",
            ),
            SAMPLE_CI.replace(
                "  supply-chain:\n",
                "  supply-chain:\n    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n",
            ),
            SAMPLE_CI.replace(
                "          path: ~/.munio-tool-cache/cargo-deny\n",
                "          path: ~/.cargo/bin/cargo-deny\n",
            ),
            SAMPLE_CI.replace(
                "          path: ~/.munio-tool-cache/cargo-vet\n",
                "          path: ~/.cargo/bin/cargo-vet\n",
            ),
            SAMPLE_CI.replace(
                "          python3 ci/scripts/provision-cargo-tool.py --tool cargo-deny --subcommand deny --version 0.22.2 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                "          python3 ci/scripts/provision-cargo-tool.py --tool cargo-deny --subcommand deny --version 0.99.0 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
            ),
            SAMPLE_CI.replace(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-deny.outputs.cache-hit != 'true'\n",
                "        if: always()\n",
            ),
            SAMPLE_CI.replace(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-vet.outputs.cache-hit != 'true'\n",
                "        if: always()\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify or install pinned cargo-deny and cargo-vet\n        run: |\n",
                "      - name: Verify or install pinned cargo-deny and cargo-vet\n        env:\n          EXTRA: \"1\"\n        run: |\n",
            ),
            SAMPLE_CI.replace(
                "          cargo deny --locked --all-features fetch db\n",
                "          cargo deny --locked fetch db\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Provision locked dependencies and advisory database\n        run: |\n",
                "      - name: Provision locked dependencies and advisory database\n        env:\n          EXTRA: \"1\"\n        run: |\n",
            ),
            SAMPLE_CI.replace(
                "        run: cargo deny --locked --offline --all-features check\n",
                "        run: cargo deny --locked --offline check\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Cargo deny check (offline)\n        run: cargo deny --locked --offline --all-features check\n",
                "      - name: Cargo deny check (offline)\n        env:\n          EXTRA: \"1\"\n        run: cargo deny --locked --offline --all-features check\n",
            ),
            SAMPLE_CI.replace(
                "        run: cargo vet --locked\n",
                "        run: cargo vet\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Cargo vet check\n        run: cargo vet --locked\n",
                "      - name: Cargo vet check\n        env:\n          EXTRA: \"1\"\n        run: cargo vet --locked\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Cargo vet check\n        run: cargo vet --locked\n",
                "",
            ),
            // Primary `coverage-check` job & step drift.
            SAMPLE_CI.replace(
                "  coverage-check:\n    runs-on: ubuntu-24.04\n",
                "  coverage-check:\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    if: github.event_name == 'push'\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n",
                "  coverage-check:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 61\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace(
                "          path: ~/.munio-tool-cache/cargo-llvm-cov\n",
                "          path: ~/.cargo/bin/cargo-llvm-cov\n",
            ),
            SAMPLE_CI.replace(
                "          python3 ci/scripts/provision-cargo-tool.py --tool cargo-llvm-cov --subcommand llvm-cov --version 0.9.2 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                "          python3 ci/scripts/provision-cargo-tool.py --tool cargo-llvm-cov --subcommand llvm-cov --version 0.9.9 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
            ),
            SAMPLE_CI.replace(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-llvm-cov.outputs.cache-hit != 'true'\n",
                "        if: always()\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Install LLVM tools and verify or install pinned coverage runner\n        run: |\n",
                "      - name: Install LLVM tools and verify or install pinned coverage runner\n        env:\n          EXTRA: \"1\"\n        run: |\n",
            ),
            SAMPLE_CI.replace(
                "          cargo xtask verify-coverage\n",
                "          cargo xtask verify-coverage || true\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Enforce per-file coverage floors\n        run: |\n",
                "      - name: Enforce per-file coverage floors\n        env:\n          EXTRA: \"1\"\n        run: |\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Enforce per-file coverage floors\n        run: |\n          set -euo pipefail\n          cargo xtask verify-coverage\n",
                "",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    strategy:\n      fail-fast: false\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    strategy:\n      matrix:\n        include:\n          - target: a\n",
            ),
            SAMPLE_CI.replace(
                "  coverage-check:\n",
                "  coverage-check:\n    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n",
            ),
            // Primary `mutation-plan` job & step drift.
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    name: Custom Plan\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    if: false\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n",
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n",
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 16\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    needs: [coverage-check]\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n",
                "  mutation-plan:\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    strategy:\n      fail-fast: false\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    strategy:\n      matrix:\n        include:\n          - target: a\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n",
                "  mutation-plan:\n    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n",
            ),
            SAMPLE_CI.replace("        id: plan\n", "        id: other\n"),
            SAMPLE_CI.replace(
                "          EVENT_NAME: ${{ github.event_name }}\n",
                "          EVENT_NAME: push\n",
            ),
            SAMPLE_CI.replace(
                "          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n",
                "          PR_BASE_SHA: deadbeef\n",
            ),
            SAMPLE_CI.replace(
                "          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n",
                "          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "diag_file=\"${RUNNER_TEMP}/mutation-plan-diagnostics.json\"",
                "diag_file=\"mutation-plan-diagnostics.json\"",
            ),
            SAMPLE_CI.replace(
                "      - name: Compute digest-bound fail-closed mutation plan\n        id: plan\n        env:\n",
                "      - name: Compute digest-bound fail-closed mutation plan\n        id: plan\n        shell: sh\n        env:\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@v4\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "  mutation-plan:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/other\n",
            ),
            // Primary `mutation-shards` job & step drift.
            SAMPLE_CI.replace(
                "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
                "    if: false\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-shards:\n",
                "  mutation-shards:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-shards:\n",
                "  mutation-shards:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replacen(
                "    timeout-minutes: 120\n",
                "",
                1,
            ),
            SAMPLE_CI.replacen(
                "    timeout-minutes: 120\n",
                "    timeout-minutes: 121\n",
                1,
            ),
            SAMPLE_CI.replace(
                "  mutation-shards:\n",
                "  mutation-shards:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [mutation-plan]\n",
                "    needs: [other-plan]\n",
            ),
            SAMPLE_CI.replace(
                "  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n    runs-on: ubuntu-24.04\n",
                "  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replacen("fail-fast: false", "fail-fast: true", 1),
            SAMPLE_CI.replace(
                "      matrix:\n        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "",
            ),
            SAMPLE_CI.replace(
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "        shard: [\"1/1\"]\n",
            ),
            SAMPLE_CI.replace(
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "        bucket: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
            ),
            SAMPLE_CI.replace(
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n        extra: [\"a\"]\n",
            ),
            SAMPLE_CI.replace(
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n        exclude: [\"1/1\"]\n",
            ),
            SAMPLE_CI.replace(
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n        include:\n          - shard: \"1/1\"\n",
            ),
            SAMPLE_CI.replace(
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n        include:\n",
            ),
            SAMPLE_CI.replace(
                "          path: ~/.munio-tool-cache/cargo-mutants\n",
                "          path: ~/.cargo/bin/cargo-mutants\n",
            ),
            SAMPLE_CI.replace("--version 27.1.0", "--version 27.9.9"),
            SAMPLE_CI.replace(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-mutants.outputs.cache-hit != 'true'\n",
                "        if: always()\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify or install pinned mutation runner\n        run: |\n",
                "      - name: Verify or install pinned mutation runner\n        env:\n          EXTRA: \"1\"\n        run: |\n",
            ),
            SAMPLE_CI.replace("CARGO_MUTANTS_JOBS: \"4\"", "CARGO_MUTANTS_JOBS: \"0\""),
            SAMPLE_CI.replace("MUTANT_SHARD: ${{ matrix.shard }}", "MUTANT_SHARD: \"1/1\""),
            SAMPLE_CI.replace(
                "PLAN_DIGEST: ${{ needs.mutation-plan.outputs.plan_digest }}",
                "PLAN_DIGEST: \"bad\"",
            ),
            SAMPLE_CI.replace(
                "PLAN_JSON: ${{ needs.mutation-plan.outputs.plan_json }}",
                "PLAN_JSON: \"{}\"",
            ),
            SAMPLE_CI.replace(
                "          CARGO_MUTANTS_JOBS: \"4\"\n",
                "          CARGO_MUTANTS_JOBS: \"4\"\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "            --shard \"${MUTANT_SHARD}\"\n",
                "            --shard \"${MUTANT_SHARD}\" || true\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify or install pinned mutation runner\n        run: |\n          set -euo pipefail\n          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'\n          python3 ci/scripts/provision-cargo-tool.py --tool cargo-mutants --subcommand mutants --version 27.1.0 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                "",
            ),
            // Primary `kani-proofs-matrix` and `kani-proofs` job & step drift.
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n",
                "  kani-proofs-matrix:\n    name: Custom Kani Matrix\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n",
                "  kani-proofs-matrix:\n    if: false\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n",
                "  kani-proofs-matrix:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n",
                "  kani-proofs-matrix:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n",
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n",
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 121\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n",
                "  kani-proofs-matrix:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n",
                "  kani-proofs-matrix:\n    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n",
                "  kani-proofs-matrix:\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n    strategy:\n      fail-fast: false\n",
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n    strategy:\n      fail-fast: true\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n",
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n    strategy:\n      fail-fast: false\n      matrix:\n        extra_axis: [\"a\"]\n        include:\n",
            ),
            SAMPLE_CI.replace(
                "        include:\n          - shard: \"0/8\"\n          - shard: \"1/8\"\n          - shard: \"2/8\"\n          - shard: \"3/8\"\n          - shard: \"4/8\"\n          - shard: \"5/8\"\n          - shard: \"6/8\"\n          - shard: \"7/8\"\n",
                "        include:\n",
            ),
            SAMPLE_CI.replace(
                "          - shard: \"7/8\"\n",
                "",
            ),
            SAMPLE_CI.replace(
                "          - shard: \"7/8\"\n",
                "          - shard: \"0/8\"\n",
            ),
            SAMPLE_CI.replace(
                "          - shard: \"7/8\"\n",
                "          - shard: \"7/9\"\n",
            ),
            SAMPLE_CI.replace(
                "          - shard: \"7/8\"\n",
                "          - shard: \"07/8\"\n",
            ),
            SAMPLE_CI.replace(
                "          - shard: \"7/8\"\n",
                "          - shard: \"7/8\"\n            extra: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "          - shard: \"7/8\"\n",
                "          - bucket: \"7/8\"\n",
            ),
            SAMPLE_CI.replace(
                "            ~/.munio-tool-cache/kani-verifier\n            ~/.kani\n",
                "            ~/.munio-tool-cache/kani-verifier\n",
            ),
            SAMPLE_CI.replace(
                "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-kani.outputs.cache-hit != 'true'\n",
                "        if: always()\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Restore pinned kani-verifier cache\n        id: cache-kani\n        if: github.event_name != 'schedule'\n",
                "      - name: Restore pinned kani-verifier cache\n        id: cache-kani\n",
            ),
            SAMPLE_CI.replace(
                "          python3 ci/scripts/provision-cargo-tool.py --tool kani-verifier --subcommand kani --version 0.68.0 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                "          python3 ci/scripts/provision-cargo-tool.py --tool kani-verifier --subcommand kani --version 0.99.0 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify or install pinned kani-verifier\n        run: |\n",
                "      - name: Verify or install pinned kani-verifier\n        env:\n          EXTRA: \"1\"\n        run: |\n",
            ),
            SAMPLE_CI.replace(
                "        run: cargo xtask verify-kani --shard \"${KANI_SHARD}\"\n",
                "        run: cargo xtask verify-kani --shard \"${KANI_SHARD}\" || true\n",
            ),
            SAMPLE_CI.replace(
                "          KANI_SHARD: ${{ matrix.shard }}\n",
                "          KANI_SHARD: ${{ matrix.shard }}\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "          KANI_SHARD: ${{ matrix.shard }}\n",
                "          KANI_SHARD: \"0/8\"\n",
            ),
            SAMPLE_CI.replace(
                "          KANI_SHARD: ${{ matrix.shard }}\n",
                "          1BAD_SHARD: ${{ matrix.shard }}\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Execute bounded Kani proof shard ${{ matrix.shard }}\n        env:\n          KANI_SHARD: ${{ matrix.shard }}\n        run: cargo xtask verify-kani --shard \"${KANI_SHARD}\"\n",
                "",
            ),
            SAMPLE_CI.replace(
                "    name: Bounded Kani Formal Verification\n",
                "    name: Kani Proofs\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    if: always()\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    if: success()\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    permissions:\n      contents: write\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n",
                "    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 16\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n",
                "    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [kani-proofs-matrix]\n",
                "    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n",
                "    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    strategy:\n      fail-fast: false\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    strategy:\n      matrix:\n        include:\n          - k: \"v\"\n",
            ),
            SAMPLE_CI.replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    strategy:\n      matrix:\n        axis: [\"a\"]\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify bounded Kani formal verification shard results\n",
                "      - name: Extra step\n        run: echo ok\n      - name: Verify bounded Kani formal verification shard results\n",
            ),
            SAMPLE_CI.replace(
                "          KANI_MATRIX_RESULT: ${{ needs.kani-proofs-matrix.result }}\n",
                "          KANI_MATRIX_RESULT: ${{ needs.kani-proofs-matrix.result }}\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "          KANI_MATRIX_RESULT: ${{ needs.kani-proofs-matrix.result }}\n",
                "          KANI_MATRIX_RESULT: ${{ needs.other.result }}\n",
            ),
            SAMPLE_CI.replace(
                "          KANI_MATRIX_RESULT: ${{ needs.kani-proofs-matrix.result }}\n",
                "          1BAD_VAR: ${{ needs.kani-proofs-matrix.result }}\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify bounded Kani formal verification shard results\n",
                "      - name: Verify bounded Kani formal verification shard results\n        continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "          if [ \"${KANI_MATRIX_RESULT}\" != \"success\" ]; then\n",
                "          if [ \"${KANI_MATRIX_RESULT}\" == \"failure\" ]; then\n",
            ),
            // Native matrix job & step drift.
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    name: Native Platform Tests\n",
            ),
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    if: github.event_name == 'push'\n",
            ),
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    permissions: write-all\n",
            ),
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    permissions:\n      contents: write\n",
            ),
            SAMPLE_CI.replace("    timeout-minutes: 35\n", ""),
            SAMPLE_CI.replace("    timeout-minutes: 35\n", "    timeout-minutes: 61\n"),
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  native-platform-tests:\n",
                "  native-platform-tests:\n    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace("runs-on: ${{ matrix.runner }}", "runs-on: ubuntu-24.04"),
            SAMPLE_CI.replace(
                "    timeout-minutes: 35\n    strategy:\n      fail-fast: false\n",
                "    timeout-minutes: 35\n    strategy:\n      fail-fast: true\n",
            ),
            SAMPLE_CI.replace(
                "    timeout-minutes: 35\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n",
                "    timeout-minutes: 35\n    strategy:\n      fail-fast: false\n      matrix:\n        extra: [a]\n        include:\n",
            ),
            SAMPLE_CI.replace(
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n",
                "",
            ),
            SAMPLE_CI.replace(
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n",
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n            extra: ok\n",
            ),
            SAMPLE_CI.replace(
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n",
                "          - target: aarch64-apple-darwin\n            os: macos-15\n",
            ),
            SAMPLE_CI.replace(
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n",
                "          - target: x86_64-pc-windows-msvc\n            runner: windows-2022\n",
            ),
            SAMPLE_CI.replace(
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n",
                "          - target: aarch64-apple-darwin\n            runner: macos-14\n",
            ),
            SAMPLE_CI.replace(
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n",
                "          - target: aarch64-apple-darwin\n            runner: macos-15\n    steps:\n      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 1\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Verify pinned toolchain and native host target\n",
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/other\n      - name: Verify pinned toolchain and native host target\n",
            ),
            SAMPLE_CI.replacen("        shell: bash\n", "        shell: pwsh\n", 1),
            SAMPLE_CI.replace("EXPECTED_TARGET: ${{ matrix.target }}", "EXPECTED_TARGET: other"),
            SAMPLE_CI.replace(
                "EXPECTED_TARGET: ${{ matrix.target }}",
                "1BAD: ${{ matrix.target }}",
            ),
            SAMPLE_CI.replace(
                "          actual_release=\"$(rustc -vV | tr -d '\\r' | awk '/^release: / { print $2 }')\"\n",
                "          actual_release=\"$(rustc -vV | awk '/^release: / { print $2 }')\"\n",
            ),
            SAMPLE_CI.replace(
                "          if [ \"${actual_release}\" != \"1.100.1\" ]; then\n",
                "          if [ \"${actual_release}\" != \"1.99.0\" ]; then\n",
            ),
            SAMPLE_CI.replace(
                "          actual_host=\"$(rustc -vV | tr -d '\\r' | awk '/^host: / { print $2 }')\"\n",
                "          actual_host=\"$(rustc -vV | awk '/^host: / { print $2 }')\"\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [rust-governance-linux, native-platform-tests]\n    runs-on: ubuntu-24.04\n",
                "    needs: [rust-governance-linux, native-platform-tests]\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-${{ matrix.runner }}-${{ matrix.target }}-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                "          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-${{ matrix.runner }}\n",
            ),
            SAMPLE_CI.replace(
                "          \"${python_bin}\" ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner \"${EXPECTED_RUNNER}\" --target \"${EXPECTED_TARGET}\" --install-format pinned-release-archive-v1\n",
                "          \"${python_bin}\" ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.999 --toolchain 1.100.1 --runner \"${EXPECTED_RUNNER}\" --target \"${EXPECTED_TARGET}\" --install-format pinned-release-archive-v1\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Save verified cargo-nextest binary cache\n        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-${{ matrix.runner }}-${{ matrix.target }}-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                "",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify or install pinned cargo-nextest\n        shell: bash\n",
                "      - name: Verify or install pinned cargo-nextest\n        shell: sh\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify or install pinned cargo-nextest\n        shell: bash\n        env:\n          EXPECTED_RUNNER: ${{ matrix.runner }}\n",
                "      - name: Verify or install pinned cargo-nextest\n        shell: bash\n        env:\n          EXPECTED_RUNNER: ${{ matrix.runner }}\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "          EXPECTED_RUNNER: ${{ matrix.runner }}\n",
                "          1BAD_RUNNER: ${{ matrix.runner }}\n",
            ),
            SAMPLE_CI.replace(
                "          MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE: \"1\"\n",
                "          MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE: \"0\"\n",
            ),
            SAMPLE_CI.replace(
                "          MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE: \"1\"\n        run: |\n          set -euo pipefail\n          cargo fetch --locked\n          cargo nextest run --workspace --locked --profile ci\n          cargo nextest run --workspace --all-features --locked --profile ci\n",
                "          MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE: \"1\"\n        run: |\n          set -euo pipefail\n          cargo fetch --locked\n          cargo nextest run --workspace --locked --profile ci\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Nextest suite (CI profile)\n        shell: bash\n",
                "      - name: Nextest suite (CI profile)\n        shell: sh\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Doc tests\n        shell: bash\n        run: |\n          set -euo pipefail\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
                "      - name: Doc tests\n        shell: bash\n        run: |\n          set -euo pipefail\n          cargo test --workspace --doc --locked\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Doc tests\n        shell: bash\n        run: |\n          set -euo pipefail\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
                "      - name: Doc tests\n        shell: bash\n        run: |\n          set -euo pipefail\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Doc tests\n        shell: bash\n",
                "      - name: Doc tests\n        shell: sh\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Doc tests\n        shell: bash\n",
                "      - name: Doc tests\n        shell: bash\n        env:\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Doc tests\n        shell: bash\n        run: |\n          set -euo pipefail\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
                "",
            ),
        ] {
            assert_ne!(
                bad_ci, SAMPLE_CI,
                "negative CI fixture mutation unexpectedly matched SAMPLE_CI unchanged"
            );
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &bad_ci,
                    "1.100.1",
                ),
                Err("ci-matrix-job-drift".to_owned()),
                "expected ci-matrix-job-drift for:\n{bad_ci}"
            );
        }

        // Direct crate-name and governed-package extractor checks (single-line, multi-line,
        // non-coverage section isolation, invalid crate paths, and digits/hyphens).
        assert!(is_valid_crate_name("munio-v2"));
        assert!(is_valid_crate_name("x"));
        assert!(!is_valid_crate_name(""));
        assert!(!is_valid_crate_name("2bad"));
        assert!(!is_valid_crate_name("bad-"));
        assert!(!is_valid_crate_name("bad--name"));
        assert!(!is_valid_crate_name("bad_name"));
        assert_eq!(
            collect_governed_packages(
                "[coverage.one]\n\
                 min_percent = 95.0\n\
                 paths = [\"xtask/src/cli.rs\", \"docs/readme.md\", \"crates/no-slash\", \"crates/Bad_Crate/src/lib.rs\"]\n\
                 [coverage.two]\n\
                 paths = [\n\
                   \"crates/munio-contracts/src/ids.rs\",\n\
                   \"crates/munio-tool-2/src/lib.rs\",\n\
                 ]\n\
                 not_paths = [\"crates/ignored-key/src/lib.rs\"]\n\
                 [other]\n\
                 paths = [\"crates/ignored-section/src/lib.rs\"]\n"
            ),
            Ok(BTreeSet::from([
                "xtask".to_owned(),
                "munio-contracts".to_owned(),
                "munio-tool-2".to_owned(),
            ]))
        );
        for (bad_coverage_paths, expected) in [
            (
                "[coverage.bad]\npaths = \"not-a-list\"\n",
                "invalid-coverage-paths: invalid-toml-array",
            ),
            (
                "[coverage.bad]\npaths = [\"xtask/src/quality.rs\\q\"]\n",
                "invalid-coverage-paths: invalid-toml-string-list",
            ),
            (
                "[coverage.bad]\npaths = [\"xtask/src/quality.rs\"] trailing\n",
                "invalid-coverage-paths: invalid-toml-array",
            ),
            (
                "[coverage.bad]\npaths = [\n  \"xtask/src/quality.rs\",\n] trailing\n",
                "invalid-coverage-paths: invalid-toml-array",
            ),
            (
                "[coverage.bad]\npaths = [\n  \"xtask/src/quality.rs\",\n",
                "invalid-coverage-paths: invalid-toml-array",
            ),
            (
                "[coverage.bad]\npaths = [\n  \"xtask/src/quality.rs\",\n[coverage.next]\npaths = [\"xtask/src/main.rs\"]\n",
                "invalid-coverage-paths: invalid-toml-array",
            ),
            (
                "[coverage.bad]\npaths = [\"xtask/src/quality.rs\"]\npaths = [\"xtask/src/main.rs\"]\n",
                "invalid-coverage-paths: invalid-toml-array",
            ),
        ] {
            assert_eq!(
                collect_governed_packages(bad_coverage_paths),
                Err(expected.to_owned()),
                "expected {expected} for {bad_coverage_paths:?}"
            );
        }

        // Direct step predicate guards for non-run / id / uses / if / continue-on-error / dangling line.
        let base_host_entry = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: Some("bash".to_owned()),
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::from([("EXPECTED_TARGET".to_owned(), "${{ matrix.target }}".to_owned())]),
            run: Some(
                "set -euo pipefail\n\
                 rustc --version && cargo --version\n\
                 actual_release=\"$(rustc -vV | tr -d '\\r' | awk '/^release: / { print $2 }')\"\n\
                 if [ \"${actual_release}\" != \"1.100.1\" ]; then\n\
                 echo \"native-platform-tests: expected rustc release 1.100.1, got ${actual_release}\" >&2\n\
                 exit 1\n\
                 fi\n\
                 actual_host=\"$(rustc -vV | tr -d '\\r' | awk '/^host: / { print $2 }')\"\n\
                 if [ \"${actual_host}\" != \"${EXPECTED_TARGET}\" ]; then\n\
                 echo \"native-platform-tests: expected host ${EXPECTED_TARGET}, got ${actual_host}\" >&2\n\
                 exit 1\n\
                 fi\n"
                    .to_owned(),
            ),
        };
        assert!(step_verifies_native_host_target(
            &base_host_entry,
            "1.100.1"
        ));
        assert!(!step_verifies_native_host_target(
            &base_host_entry,
            "1.99.0"
        ));
        for invalid_entry in [
            WorkflowStep {
                id: Some("h".to_owned()),
                ..base_host_entry.clone()
            },
            WorkflowStep {
                uses: Some("a/b@c".to_owned()),
                ..base_host_entry.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..base_host_entry.clone()
            },
            WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..base_host_entry.clone()
            },
            WorkflowStep {
                env: BTreeMap::new(),
                ..base_host_entry.clone()
            },
            WorkflowStep {
                run: None,
                ..base_host_entry.clone()
            },
            WorkflowStep {
                run: Some("set -euo pipefail \\\n".to_owned()),
                ..base_host_entry
            },
        ] {
            assert!(!step_verifies_native_host_target(&invalid_entry, "1.100.1"));
        }

        let nextest_spec = ToolCacheSpec {
            tool: "cargo-nextest",
            subcommand: "nextest",
            version: "0.9.152",
            toolchain: "1.100.1",
            runner: PRIMARY_LINUX_RUNNER,
            target: PRIMARY_LINUX_TARGET,
            install_format: PINNED_TOOL_CACHE_FORMAT,
        };
        let base_provision = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: Some("bash".to_owned()),
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::new(),
            run: Some(format!(
                "set -euo pipefail\n{PYTHON_311_CHECK_CMD}\n{}\n",
                nextest_spec.linux_provision_cmd()
            )),
        };
        assert!(step_provisions_pinned_linux_tool(
            &base_provision,
            &nextest_spec
        ));
        assert!(step_provisions_pinned_linux_tool(
            &WorkflowStep {
                shell: None,
                ..base_provision.clone()
            },
            &nextest_spec,
        ));
        for invalid_entry in [
            WorkflowStep {
                id: Some("i".to_owned()),
                ..base_provision.clone()
            },
            WorkflowStep {
                uses: Some("a/b@c".to_owned()),
                ..base_provision.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..base_provision.clone()
            },
            WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..base_provision.clone()
            },
            WorkflowStep {
                shell: Some("sh".to_owned()),
                ..base_provision.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([("EXTRA".to_owned(), "1".to_owned())]),
                ..base_provision.clone()
            },
            WorkflowStep {
                run: None,
                ..base_provision.clone()
            },
            WorkflowStep {
                run: Some("python3 ci/scripts/provision-cargo-tool.py \\\n".to_owned()),
                ..base_provision
            },
        ] {
            assert!(!step_provisions_pinned_linux_tool(
                &invalid_entry,
                &nextest_spec
            ));
        }

        let base_native_provision = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: Some("bash".to_owned()),
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::from([
                ("EXPECTED_RUNNER".to_owned(), "${{ matrix.runner }}".to_owned()),
                ("EXPECTED_TARGET".to_owned(), "${{ matrix.target }}".to_owned()),
            ]),
            run: Some(
                "set -euo pipefail\n\
                 python_bin=\"\"\n\
                 for candidate in python3 python; do\n\
                 if command -v \"${candidate}\" >/dev/null 2>&1 && \"${candidate}\" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then\n\
                 python_bin=\"${candidate}\"\n\
                 break\n\
                 fi\n\
                 done\n\
                 if [ -z \"${python_bin}\" ]; then\n\
                 echo \"provision-cargo-tool: python >= 3.11 is required\" >&2\n\
                 exit 1\n\
                 fi\n\
                 \"${python_bin}\" ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner \"${EXPECTED_RUNNER}\" --target \"${EXPECTED_TARGET}\" --install-format pinned-release-archive-v1\n"
                    .to_owned(),
            ),
        };
        assert!(step_provisions_pinned_native_nextest(
            &base_native_provision,
            "0.9.152",
            "1.100.1",
            PINNED_TOOL_CACHE_FORMAT
        ));
        for invalid_entry in [
            WorkflowStep {
                shell: None,
                ..base_native_provision.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([(
                    "EXPECTED_RUNNER".to_owned(),
                    "${{ matrix.runner }}".to_owned(),
                )]),
                ..base_native_provision.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([
                    ("EXPECTED_RUNNER".to_owned(), "other".to_owned()),
                    (
                        "EXPECTED_TARGET".to_owned(),
                        "${{ matrix.target }}".to_owned(),
                    ),
                ]),
                ..base_native_provision.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([
                    (
                        "EXPECTED_RUNNER".to_owned(),
                        "${{ matrix.runner }}".to_owned(),
                    ),
                    ("EXPECTED_TARGET".to_owned(), "other".to_owned()),
                ]),
                ..base_native_provision.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([
                    ("1BAD".to_owned(), "${{ matrix.runner }}".to_owned()),
                    (
                        "EXPECTED_TARGET".to_owned(),
                        "${{ matrix.target }}".to_owned(),
                    ),
                ]),
                run: base_native_provision
                    .run
                    .as_ref()
                    .map(|s| s.replace("${EXPECTED_RUNNER}", "${1BAD}")),
                ..base_native_provision.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([
                    (
                        "EXPECTED_RUNNER".to_owned(),
                        "${{ matrix.runner }}".to_owned(),
                    ),
                    ("1BAD".to_owned(), "${{ matrix.target }}".to_owned()),
                ]),
                run: base_native_provision
                    .run
                    .as_ref()
                    .map(|s| s.replace("${EXPECTED_TARGET}", "${1BAD}")),
                ..base_native_provision.clone()
            },
            WorkflowStep {
                run: None,
                ..base_native_provision
            },
        ] {
            assert!(!step_provisions_pinned_native_nextest(
                &invalid_entry,
                "0.9.152",
                "1.100.1",
                PINNED_TOOL_CACHE_FORMAT
            ));
        }

        // Direct unit tests for pinned archive artifact predicates so every branch is exercised.
        assert!(is_lowercase_sha256_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        for bad_hex in [
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdeg0123456789abcdef0123456789abcdef0123456789abcdef",
            "/123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ":123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "`123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(!is_lowercase_sha256_hex(bad_hex));
        }

        for good_url in [
            "https://example.org/tool.tar.gz",
            "https://example.org/tool.tgz",
            "https://example.org/tool.tar.xz",
            "https://example.org/tool.ZIP",
        ] {
            assert!(is_valid_pinned_archive_url(good_url));
        }
        for bad_url in [
            "http://example.org/tool.tar.gz",
            "https://",
            "https:///tool.tar.gz",
            "https://example.org/tool with space.tar.gz",
            "https://example.org/tool\x07.tar.gz",
            "https://example.org/tool.bin",
        ] {
            assert!(!is_valid_pinned_archive_url(bad_url));
        }

        for good_kani_url in [
            "https://example.org/kani.tar.gz",
            "https://example.org/kani.TGZ",
        ] {
            assert!(is_valid_pinned_kani_archive_url(good_kani_url));
        }
        for bad_kani_url in [
            "http://example.org/kani.tar.gz",
            "https://example.org/kani.tar.xz",
            "https://example.org/kani.zip",
        ] {
            assert!(!is_valid_pinned_kani_archive_url(bad_kani_url));
        }

        for good_tc in ["nightly-2026-04-01", "1.100.1", "a_b.c-0"] {
            assert!(is_valid_setup_toolchain(good_tc));
        }
        for bad_tc in ["", "-nightly", ".nightly", "nightly/2026", "nightly 2026"] {
            assert!(!is_valid_setup_toolchain(bad_tc));
        }

        for good_comp in ["rustc-dev", "rust-src", "0comp_1-a", "llvm-tools-preview"] {
            assert!(is_valid_rustup_component_name(good_comp));
        }
        for bad_comp in [
            "",
            "-rustc",
            "_rustc",
            "Rustc-dev",
            "rustc.dev",
            "rustc/dev",
            "rustc dev",
        ] {
            assert!(!is_valid_rustup_component_name(bad_comp));
        }
        for (raw, canonical) in [
            ("llvm-tools-preview", "llvm-tools"),
            ("rustfmt-preview", "rustfmt"),
            ("clippy-preview", "clippy"),
            ("miri-preview", "miri"),
            ("rls-preview", "rls"),
            ("rust-analyzer-preview", "rust-analyzer"),
            ("rustc-dev", "rustc-dev"),
        ] {
            assert_eq!(canonical_rustup_component_name(raw), canonical);
        }

        assert_eq!(
            validate_pinned_kani_artifact(SAMPLE_TOOLS_LOCK, PRIMARY_LINUX_TARGET),
            Ok(())
        );
        let preview_alias_kani_lock = SAMPLE_TOOLS_LOCK.replace(
            "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
            "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools-preview\", \"rustfmt-preview\"]",
        );
        assert_eq!(
            validate_pinned_kani_artifact(&preview_alias_kani_lock, PRIMARY_LINUX_TARGET),
            Ok(())
        );
        for (bad_kani_lock, expected_err) in [
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain = \"nightly-2026-08-21-x86_64-unknown-linux-gnu\"\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = \"rustc-dev\"",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [123]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = []",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\", \"BadComponent\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\", \"rustc-dev\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"llvm-tools-preview\", \"rustfmt\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rustc-dev\", \"llvm-tools\", \"rustfmt\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"rustfmt\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]",
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\"]",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]\n",
                    "setup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]\nsetup_toolchain_components = [\"rustc-dev\", \"rust-src\", \"llvm-tools\", \"rustfmt\"]\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "url = \"https://github.com/model-checking/kani/releases/download/kani-0.68.0/kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz\"\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "archive_sha256 = \"32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3\"\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "bundle_tree_sha256 = \"5d1bdb0e8595c50b17cd54f904cd163d3d73650f8c000c29799475279466fc7b\"\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "cargo_kani_sha256 = \"6d27339e45ab2c52320872de051e4e63ad2d90fc7f8e8c99cd5dd6f7feb2d856\"\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "kani_sha256 = \"a1de3e3315447fb596557fded6f9f1e1f6e3004ec88f2bd8db99383fa3e7b8ff\"\n",
                    "",
                ),
                "missing-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz",
                    "kani-0.68.0-x86_64-unknown-linux-gnu.zip",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain = \"nightly-2026-08-21-x86_64-unknown-linux-gnu\"",
                    "setup_toolchain = \"../bad\"",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "setup_toolchain = \"nightly-2026-08-21-x86_64-unknown-linux-gnu\"\n",
                    "setup_toolchain = \"nightly-2026-08-21-x86_64-unknown-linux-gnu\"\nsetup_toolchain = \"nightly-2026-08-22-x86_64-unknown-linux-gnu\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "archive_sha256 = \"32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3\"\n",
                    "archive_sha256 = \"not-hex\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "bundle_tree_sha256 = \"5d1bdb0e8595c50b17cd54f904cd163d3d73650f8c000c29799475279466fc7b\"\n",
                    "bundle_tree_sha256 = \"not-hex\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "bundle_tree_sha256 = \"5d1bdb0e8595c50b17cd54f904cd163d3d73650f8c000c29799475279466fc7b\"\n",
                    "bundle_tree_sha256 = \"5d1bdb0e8595c50b17cd54f904cd163d3d73650f8c000c29799475279466fc7b\"\nbundle_tree_sha256 = \"5d1bdb0e8595c50b17cd54f904cd163d3d73650f8c000c29799475279466fc7b\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "cargo_kani_sha256 = \"6d27339e45ab2c52320872de051e4e63ad2d90fc7f8e8c99cd5dd6f7feb2d856\"\n",
                    "cargo_kani_sha256 = \"not-hex\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "cargo_kani_sha256 = \"6d27339e45ab2c52320872de051e4e63ad2d90fc7f8e8c99cd5dd6f7feb2d856\"\n",
                    "cargo_kani_sha256 = \"6d27339e45ab2c52320872de051e4e63ad2d90fc7f8e8c99cd5dd6f7feb2d856\"\ncargo_kani_sha256 = \"6d27339e45ab2c52320872de051e4e63ad2d90fc7f8e8c99cd5dd6f7feb2d856\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "kani_sha256 = \"a1de3e3315447fb596557fded6f9f1e1f6e3004ec88f2bd8db99383fa3e7b8ff\"\n",
                    "kani_sha256 = \"not-hex\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
            (
                SAMPLE_TOOLS_LOCK.replace(
                    "kani_sha256 = \"a1de3e3315447fb596557fded6f9f1e1f6e3004ec88f2bd8db99383fa3e7b8ff\"\n",
                    "kani_sha256 = \"a1de3e3315447fb596557fded6f9f1e1f6e3004ec88f2bd8db99383fa3e7b8ff\"\nkani_sha256 = \"a1de3e3315447fb596557fded6f9f1e1f6e3004ec88f2bd8db99383fa3e7b8ff\"\n",
                ),
                "invalid-ci-tool-artifact-pin",
            ),
        ] {
            assert_ne!(bad_kani_lock, SAMPLE_TOOLS_LOCK);
            assert_eq!(
                validate_pinned_kani_artifact(&bad_kani_lock, PRIMARY_LINUX_TARGET),
                Err(expected_err.to_owned())
            );
        }

        // Direct unit tests for registry and Kani cache restore/save step helpers.
        let reg_restore_step = WorkflowStep {
            id: Some(REGISTRY_CACHE_STEP_ID.to_owned()),
            if_expr: Some("github.event_name != 'schedule'".to_owned()),
            continue_on_error: None,
            shell: None,
            uses: Some("actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9".to_owned()),
            has_with: true,
            with: BTreeMap::from([
                ("path".to_owned(), REGISTRY_CACHE_PATH.to_owned()),
                ("key".to_owned(), REGISTRY_CACHE_KEY.to_owned()),
            ]),
            env: BTreeMap::new(),
            run: None,
        };
        assert!(step_restores_locked_registry_cache(&reg_restore_step));
        assert!(!step_restores_locked_registry_cache(&WorkflowStep {
            if_expr: None,
            ..reg_restore_step.clone()
        }));

        let reg_save_step = WorkflowStep {
            id: None,
            if_expr: Some(
                "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-registry.outputs.cache-hit != 'true'"
                    .to_owned(),
            ),
            continue_on_error: None,
            shell: None,
            uses: Some("actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9".to_owned()),
            has_with: true,
            with: BTreeMap::from([
                ("path".to_owned(), REGISTRY_CACHE_PATH.to_owned()),
                ("key".to_owned(), REGISTRY_CACHE_KEY.to_owned()),
            ]),
            env: BTreeMap::new(),
            run: None,
        };
        assert!(step_saves_locked_registry_cache(&reg_save_step));
        assert!(!step_saves_locked_registry_cache(&WorkflowStep {
            if_expr: Some("steps.cache-registry.outputs.cache-hit != 'true'".to_owned()),
            ..reg_save_step
        }));

        let kani_spec = ToolCacheSpec {
            tool: "kani-verifier",
            subcommand: "kani",
            version: "0.68.0",
            toolchain: "1.100.1",
            runner: PRIMARY_LINUX_RUNNER,
            target: PRIMARY_LINUX_TARGET,
            install_format: PINNED_TOOL_CACHE_FORMAT,
        };
        let kani_restore_step = WorkflowStep {
            id: Some(KANI_CACHE_STEP_ID.to_owned()),
            if_expr: Some("github.event_name != 'schedule'".to_owned()),
            continue_on_error: None,
            shell: None,
            uses: Some("actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9".to_owned()),
            has_with: true,
            with: BTreeMap::from([
                ("path".to_owned(), KANI_CACHE_PATH.to_owned()),
                ("key".to_owned(), kani_spec.cache_key()),
            ]),
            env: BTreeMap::new(),
            run: None,
        };
        assert!(step_restores_pinned_kani(&kani_restore_step, &kani_spec));
        assert!(!step_restores_pinned_kani(
            &WorkflowStep {
                id: Some("cache-kani-verifier".to_owned()),
                ..kani_restore_step
            },
            &kani_spec
        ));

        let kani_save_step = WorkflowStep {
            id: None,
            if_expr: Some(
                "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-kani.outputs.cache-hit != 'true'"
                    .to_owned(),
            ),
            continue_on_error: None,
            shell: None,
            uses: Some("actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9".to_owned()),
            has_with: true,
            with: BTreeMap::from([
                ("path".to_owned(), KANI_CACHE_PATH.to_owned()),
                ("key".to_owned(), kani_spec.cache_key()),
            ]),
            env: BTreeMap::new(),
            run: None,
        };
        assert!(step_saves_pinned_kani(&kani_save_step, &kani_spec));
        assert!(!step_saves_pinned_kani(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..kani_save_step
            },
            &kani_spec
        ));

        assert!(is_valid_pinned_archive_member(
            "cargo-nextest",
            "cargo-nextest"
        ));
        assert!(is_valid_pinned_archive_member(
            "./cargo-nextest",
            "cargo-nextest"
        ));
        assert!(is_valid_pinned_archive_member(
            "././dir/cargo-nextest.exe",
            "cargo-nextest.exe"
        ));
        for bad_member in [
            "",
            "./",
            "dir\\cargo-nextest",
            "dir\\/cargo-nextest",
            "/cargo-nextest",
            "cargo-nextest/",
            "a//cargo-nextest",
            "a/./cargo-nextest",
            "a/../cargo-nextest",
            "other-bin",
        ] {
            assert!(!is_valid_pinned_archive_member(bad_member, "cargo-nextest"));
        }

        // Direct unit tests for `step_is_toolchain_version_check` and pre-build toolchain step.
        let version_step = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: None,
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::new(),
            run: Some("rustc --version && cargo --version".to_owned()),
        };
        assert!(step_is_toolchain_version_check(&version_step));
        assert!(!step_is_toolchain_version_check(&WorkflowStep {
            env: BTreeMap::from([("EXTRA".to_owned(), "1".to_owned())]),
            ..version_step.clone()
        }));
        assert!(!step_is_toolchain_version_check(&WorkflowStep {
            run: None,
            ..version_step.clone()
        }));
        assert!(!step_is_toolchain_version_check(&WorkflowStep {
            run: Some("rustc --version".to_owned()),
            ..version_step
        }));
        // `SAMPLE_CI` already places `Verify pinned toolchain` immediately before tool restore;
        // duplicating it fails closed.
        let ci_with_duplicate_version = SAMPLE_CI.replacen(
            "      - name: Restore cached cargo-nextest binary\n",
            "      - name: Verify pinned toolchain\n        run: rustc --version && cargo --version\n      - name: Restore cached cargo-nextest binary\n",
            1,
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &ci_with_duplicate_version,
                "1.100.1",
            ),
            Err("ci-matrix-job-drift".to_owned())
        );

        // Script digest verifier enforces LF-normalized SHA-256 against the pinned constant.
        let real_script = include_str!("../../../ci/scripts/provision-cargo-tool.py");
        assert_eq!(
            validate_provision_cargo_tool_script_digest(real_script),
            Ok(())
        );
        let crlf_script = real_script.replace('\n', "\r\n");
        assert_eq!(
            validate_provision_cargo_tool_script_digest(&crlf_script),
            Ok(())
        );
        assert_eq!(
            validate_provision_cargo_tool_script_digest(&format!("{real_script}# tampered\n")),
            Err("ci-tool-cache-script-digest-mismatch".to_owned())
        );

        let base_nextest = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: Some("bash".to_owned()),
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::from([(
                "MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE".to_owned(),
                "1".to_owned(),
            )]),
            run: Some(
                "set -euo pipefail\n\
                 cargo fetch --locked\n\
                 cargo nextest run --workspace --locked --profile ci\n\
                 cargo nextest run --workspace --all-features --locked --profile ci\n"
                    .to_owned(),
            ),
        };
        assert!(step_runs_native_nextest_suite(&base_nextest));
        for invalid_entry in [
            WorkflowStep {
                id: Some("n".to_owned()),
                ..base_nextest.clone()
            },
            WorkflowStep {
                uses: Some("a/b@c".to_owned()),
                ..base_nextest.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..base_nextest.clone()
            },
            WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..base_nextest.clone()
            },
            WorkflowStep {
                run: None,
                ..base_nextest.clone()
            },
            WorkflowStep {
                run: Some("set -euo pipefail \\\n".to_owned()),
                ..base_nextest
            },
        ] {
            assert!(!step_runs_native_nextest_suite(&invalid_entry));
        }

        let base_doctest = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: Some("bash".to_owned()),
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::new(),
            run: Some(
                "set -euo pipefail\n\
                 cargo test --workspace --doc --locked\n\
                 cargo test --workspace --doc --locked --all-features\n\
                 cargo xtask verify-contracts-doctests\n"
                    .to_owned(),
            ),
        };
        assert!(step_runs_native_doctests(&base_doctest));
        for invalid_entry in [
            WorkflowStep {
                id: Some("d".to_owned()),
                ..base_doctest.clone()
            },
            WorkflowStep {
                uses: Some("a/b@c".to_owned()),
                ..base_doctest.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..base_doctest.clone()
            },
            WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..base_doctest.clone()
            },
            WorkflowStep {
                run: None,
                ..base_doctest.clone()
            },
            WorkflowStep {
                run: Some("set -euo pipefail \\\n".to_owned()),
                ..base_doctest
            },
        ] {
            assert!(!step_runs_native_doctests(&invalid_entry));
        }

        // Strict TOML string-array parser for `tools` rejects malformed syntax and duplicates.
        assert_eq!(parse_strict_toml_string_list("[]"), Ok(Vec::new()));
        assert_eq!(
            parse_strict_toml_string_list(r#"["nextest", "doctest",]"#),
            Ok(vec!["nextest".to_owned(), "doctest".to_owned()])
        );
        assert_eq!(
            parse_strict_toml_string_list(r#"["a\"b", "c\\d"]"#),
            Ok(vec!["a\"b".to_owned(), "c\\d".to_owned()])
        );
        for bad_list in [
            r#""nextest""#,
            r#"["nextest""#,
            r#"[nextest]"#,
            r#"[, "nextest"]"#,
            r#"["nextest",, "doctest"]"#,
            r#"["nextest" "doctest"]"#,
            r#"["nextest"#,
            r#"["nextest\"]"#,
            r#"["nextest\]"#,
            r#"["nextest\n"]"#,
            "[\"next\test\"]",
            r#"["nextest", "nextest"]"#,
        ] {
            assert_eq!(
                parse_strict_toml_string_list(bad_list),
                Err("malformed-ci-matrix".to_owned()),
                "expected malformed-ci-matrix for `{bad_list}`"
            );
        }

        // Strict TOML boolean extractor distinguishes true, false, missing, invalid, and
        // non-section array lines ending with `]`.
        assert_eq!(
            extract_toml_bool(
                "[tools.sample]\nitems = [\"a\"]\nactive = true\ndisabled = false\n",
                "tools.sample",
                "active"
            ),
            Ok(Some(true))
        );
        assert_eq!(
            extract_toml_bool(
                "[tools.sample]\nitems = [\"a\"]\nactive = true\ndisabled = false\n",
                "tools.sample",
                "disabled"
            ),
            Ok(Some(false))
        );
        assert_eq!(
            extract_toml_bool("[tools.sample]\nactive = true\n", "tools.sample", "missing"),
            Ok(None)
        );
        assert_eq!(
            extract_toml_bool(
                "[tools.sample]\nactive = \"true\"\n",
                "tools.sample",
                "active"
            ),
            Err("invalid-ci-matrix-tool-pin".to_owned())
        );
        assert_eq!(
            extract_toml_bool(
                "[tools.sample]\nactive = true\nactive = false\n",
                "tools.sample",
                "active"
            ),
            Err("invalid-ci-matrix-tool-pin".to_owned())
        );
        assert_eq!(
            extract_toml_bool(
                "[tools.sample]\nactive = true\n[tools.sample]\nversion = \"1.0.0\"\n",
                "tools.sample",
                "active"
            ),
            Err("invalid-ci-matrix-tool-pin".to_owned())
        );

        // Duplicate tool-pin keys and repeated tool sections in `ci/tools.lock.toml` fail closed.
        for bad_tools_lock in [
            format!("{SAMPLE_TOOLS_LOCK}[tools.cargo-nextest]\nversion = \"0.9.999\"\n"),
            SAMPLE_TOOLS_LOCK.replace(
                "version = \"0.9.152\"\n",
                "version = \"0.9.152\"\nversion = \"0.9.999\"\n",
            ),
            SAMPLE_TOOLS_LOCK.replace("active = true\n", "active = true\nactive = false\n"),
        ] {
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    &bad_tools_lock,
                    SAMPLE_CI,
                    "1.100.1",
                ),
                Err("invalid-ci-matrix-tool-pin".to_owned()),
                "expected invalid-ci-matrix-tool-pin for:\n{bad_tools_lock}"
            );
        }

        // Multiline `exclude:` under `mutation-shards` matrix fails closed at YAML parse time.
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI.replace(
                    "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n",
                    "        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}\n        exclude:\n          - shard: \"1/1\"\n",
                ),
                "1.100.1",
            ),
            Err("malformed-workflow-yaml".to_owned())
        );

        // Mandatory primary-Linux step validators accept exact configured commands and reject
        // extra env, disallowed shells, missing lines, or drifted commands.
        let contract = parse_custody_seal_gate_contract(SAMPLE_GATES);
        assert!(contract.is_ok());
        if let Ok(contract) = contract {
            let make_shell_step = |run: &str, env: &[(&str, &str)]| WorkflowStep {
                id: None,
                if_expr: None,
                continue_on_error: None,
                shell: None,
                uses: None,
                has_with: false,
                with: BTreeMap::new(),
                env: env
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                run: Some(run.to_owned()),
            };
            let custody_step = make_shell_step(
                "set -euo pipefail\n\
                 xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"\n\
                 trap 'rm -rf \"${xtask_target_dir}\"' EXIT\n\
                 cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n\
                 xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n\
                 (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")\n\
                 cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
                &[],
            );
            assert!(step_runs_primary_custody_seal_gate(
                &custody_step,
                &contract
            ));
            let mut custody_bash = custody_step.clone();
            custody_bash.shell = Some("bash".to_owned());
            assert!(step_runs_primary_custody_seal_gate(
                &custody_bash,
                &contract
            ));
            let mut custody_sh = custody_step.clone();
            custody_sh.shell = Some("sh".to_owned());
            assert!(!step_runs_primary_custody_seal_gate(&custody_sh, &contract));
            let custody_missing_hygiene = make_shell_step(
                "set -euo pipefail\n\
                 xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"\n\
                 trap 'rm -rf \"${xtask_target_dir}\"' EXIT\n\
                 cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n\
                 xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n\
                 (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")\n",
                &[],
            );
            assert!(!step_runs_primary_custody_seal_gate(
                &custody_missing_hygiene,
                &contract
            ));
            let mut custody_extra_env = custody_step;
            custody_extra_env
                .env
                .insert("EXTRA".to_owned(), "1".to_owned());
            assert!(!step_runs_primary_custody_seal_gate(
                &custody_extra_env,
                &contract
            ));

            assert!(step_is_toolchain_version_check(&make_shell_step(
                "rustc --version && cargo --version",
                &[]
            )));
            assert!(!step_is_toolchain_version_check(&make_shell_step(
                "rustc --version && cargo --version",
                &[("EXTRA", "1")]
            )));
            assert!(!step_is_toolchain_version_check(&WorkflowStep {
                shell: Some("sh".to_owned()),
                ..make_shell_step("rustc --version && cargo --version", &[])
            }));
            assert!(!step_is_toolchain_version_check(&make_shell_step(
                "rustc --version",
                &[]
            )));

            assert!(step_runs_fmt_check(&make_shell_step(
                "cargo fmt --all -- --check",
                &[]
            )));
            assert!(!step_runs_fmt_check(&make_shell_step(
                "cargo fmt --all -- --check",
                &[("EXTRA", "1")]
            )));
            assert!(!step_runs_fmt_check(&WorkflowStep {
                shell: Some("sh".to_owned()),
                ..make_shell_step("cargo fmt --all -- --check", &[])
            }));
            assert!(!step_runs_fmt_check(&make_shell_step(
                "cargo fmt --check",
                &[]
            )));

            assert!(step_runs_clippy_check(&make_shell_step(
                "cargo clippy --workspace --all-targets --locked -- -D warnings\n\
                 cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
                &[]
            )));
            assert!(!step_runs_clippy_check(&make_shell_step(
                "cargo clippy --workspace --all-targets --locked -- -D warnings\n\
                 cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
                &[("EXTRA", "1")]
            )));
            assert!(!step_runs_clippy_check(&WorkflowStep {
                shell: Some("sh".to_owned()),
                ..make_shell_step(
                    "cargo clippy --workspace --all-targets --locked -- -D warnings\n\
                     cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
                    &[]
                )
            }));
            assert!(!step_runs_clippy_check(&make_shell_step(
                "cargo clippy --workspace --all-targets --locked -- -D warnings",
                &[]
            )));

            assert!(step_runs_windows_cross_target_check(&make_shell_step(
                "rustup target add x86_64-pc-windows-msvc\n\
                 cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc\n\
                 cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings\n\
                 cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings",
                &[("RUSTFLAGS", "-D warnings")]
            )));
            assert!(!step_runs_windows_cross_target_check(&make_shell_step(
                "rustup target add x86_64-pc-windows-msvc\n\
                 cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc\n\
                 cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings\n\
                 cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings",
                &[("RUSTFLAGS", "-D warnings"), ("EXTRA", "1")]
            )));
            assert!(!step_runs_windows_cross_target_check(&make_shell_step(
                "rustup target add x86_64-pc-windows-msvc\n\
                 cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc\n\
                 cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings\n\
                 cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings",
                &[("RUSTFLAGS", "-A warnings")]
            )));
            assert!(!step_runs_windows_cross_target_check(&WorkflowStep {
                shell: Some("sh".to_owned()),
                ..make_shell_step(
                    "rustup target add x86_64-pc-windows-msvc\n\
                     cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc\n\
                     cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings\n\
                     cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings",
                    &[("RUSTFLAGS", "-D warnings")]
                )
            }));
            assert!(!step_runs_windows_cross_target_check(&make_shell_step(
                "cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc",
                &[("RUSTFLAGS", "-D warnings")]
            )));

            assert!(step_runs_rustdoc_warnings_check(&make_shell_step(
                "cargo doc --workspace --no-deps --locked\n\
                 cargo doc --workspace --no-deps --all-features --locked",
                &[("RUSTDOCFLAGS", "-D warnings")]
            )));
            assert!(!step_runs_rustdoc_warnings_check(&make_shell_step(
                "cargo doc --workspace --no-deps --locked\n\
                 cargo doc --workspace --no-deps --all-features --locked",
                &[("RUSTDOCFLAGS", "-D warnings"), ("EXTRA", "1")]
            )));
            assert!(!step_runs_rustdoc_warnings_check(&make_shell_step(
                "cargo doc --workspace --no-deps --locked\n\
                 cargo doc --workspace --no-deps --all-features --locked",
                &[("RUSTDOCFLAGS", "-A warnings")]
            )));
            assert!(!step_runs_rustdoc_warnings_check(&WorkflowStep {
                shell: Some("sh".to_owned()),
                ..make_shell_step(
                    "cargo doc --workspace --no-deps --locked\n\
                     cargo doc --workspace --no-deps --all-features --locked",
                    &[("RUSTDOCFLAGS", "-D warnings")]
                )
            }));
            assert!(!step_runs_rustdoc_warnings_check(&make_shell_step(
                "cargo doc --workspace --no-deps --locked",
                &[("RUSTDOCFLAGS", "-D warnings")]
            )));

            // Required dedicated primary-Linux steps (all-target locked fetch, umask 0002 nextest,
            // and aarch64/FreeBSD cross-target checks) match their dedicated validators exactly.
            assert!(step_fetches_all_locked_dependencies(&make_shell_step(
                "cargo fetch --locked",
                &[]
            )));
            assert!(!step_fetches_all_locked_dependencies(&make_shell_step(
                "cargo fetch --locked --target x86_64-unknown-linux-gnu",
                &[]
            )));
            assert!(!step_fetches_all_locked_dependencies(&make_shell_step(
                "cargo fetch --locked",
                &[("EXTRA", "1")]
            )));
            assert!(step_runs_umask_nextest_suite(&make_shell_step(
                "umask 0002\n\
                 cargo nextest run --workspace --locked --profile ci",
                &[]
            )));
            assert!(!step_runs_umask_nextest_suite(&make_shell_step(
                "umask 0022\n\
                 cargo nextest run --workspace --locked --profile ci",
                &[]
            )));
            assert!(!step_runs_umask_nextest_suite(&make_shell_step(
                "umask 0002\n\
                 cargo nextest run --workspace --locked --profile ci",
                &[("EXTRA", "1")]
            )));
            assert!(step_runs_unix_cross_target_check(&make_shell_step(
                "rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd",
                &[("RUSTFLAGS", "-D warnings")]
            )));
            assert!(!step_runs_unix_cross_target_check(&make_shell_step(
                "rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd",
                &[("RUSTFLAGS", "-D warnings")]
            )));
            assert!(!step_runs_unix_cross_target_check(&make_shell_step(
                "rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd",
                &[]
            )));
            assert!(!step_runs_unix_cross_target_check(&make_shell_step(
                "rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd",
                &[("RUSTFLAGS", "-D warnings"), ("EXTRA", "1")]
            )));
            assert!(!step_runs_unix_cross_target_check(&make_shell_step(
                "rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd\n\
                 cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd",
                &[("RUSTFLAGS", "-A warnings")]
            )));
            assert!(step_runs_no_std_cross_target_check(&make_shell_step(
                "rustup target add wasm32v1-none\n\
                 cargo check -p munio-agent-proto --locked --target wasm32v1-none\n\
                 cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none",
                &[("RUSTFLAGS", "-D warnings")]
            )));
            assert!(!step_runs_no_std_cross_target_check(&make_shell_step(
                "rustup target add wasm32v1-none\n\
                 cargo check -p munio-agent-proto --locked --target wasm32v1-none",
                &[("RUSTFLAGS", "-D warnings")]
            )));
            assert!(!step_runs_no_std_cross_target_check(&make_shell_step(
                "rustup target add wasm32v1-none\n\
                 cargo check -p munio-agent-proto --locked --target wasm32v1-none\n\
                 cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none",
                &[]
            )));
            assert!(!step_runs_no_std_cross_target_check(&make_shell_step(
                "rustup target add wasm32v1-none\n\
                 cargo check -p munio-agent-proto --locked --target wasm32v1-none\n\
                 cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none",
                &[("RUSTFLAGS", "-D warnings"), ("EXTRA", "1")]
            )));
            assert!(!step_runs_no_std_cross_target_check(&make_shell_step(
                "rustup target add wasm32v1-none\n\
                 cargo check -p munio-agent-proto --locked --target wasm32v1-none\n\
                 cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none",
                &[("RUSTFLAGS", "-A warnings")]
            )));
            assert!(!step_runs_no_std_cross_target_check(&WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..make_shell_step(
                    "rustup target add wasm32v1-none\n\
                     cargo check -p munio-agent-proto --locked --target wasm32v1-none\n\
                     cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none",
                    &[("RUSTFLAGS", "-D warnings")]
                )
            }));
            let valid_provenance_script = "\
set -euo pipefail\n\
approver_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-approver-release.XXXXXX\")\"\n\
trap 'rm -rf \"${approver_target_dir}\"' EXIT\n\
cargo build --locked --profile release --target-dir \"${approver_target_dir}\" --package munio-approver-app --bin munio-approve\n\
approver_bin=\"$(realpath \"${approver_target_dir}/release/munio-approve\")\"\n\
version_text=\"$(\"${approver_bin}\" version)\"\n\
printf '%s\\n' \"${version_text}\" | grep -Eq '^munio-approve [0-9]+\\.[0-9]+\\.[0-9]+([+-][0-9A-Za-z.-]+)? features=none$'\n\
\"${approver_bin}\" version -o json | jq -e '.binary == \"munio-approve\" and (.version | type == \"string\" and length > 0) and (.compiled_features | type == \"array\" and length == 0)' >/dev/null";
            assert!(step_verifies_approver_release_feature_provenance(
                &make_shell_step(valid_provenance_script, &[])
            ));
            assert!(!step_verifies_approver_release_feature_provenance(
                &make_shell_step(valid_provenance_script, &[("EXTRA", "1")])
            ));
            assert!(!step_verifies_approver_release_feature_provenance(
                &make_shell_step(
                    &valid_provenance_script
                        .replace("--bin munio-approve", "--all-features --bin munio-approve"),
                    &[]
                )
            ));
            assert!(!step_verifies_approver_release_feature_provenance(
                &make_shell_step(
                    &valid_provenance_script.replace("features=none", "features="),
                    &[]
                )
            ));
            assert!(!step_verifies_approver_release_feature_provenance(
                &make_shell_step(
                    &valid_provenance_script.replace("length == 0", "length >= 0"),
                    &[]
                )
            ));
            assert!(!step_verifies_approver_release_feature_provenance(
                &WorkflowStep {
                    continue_on_error: Some("true".to_owned()),
                    ..make_shell_step(valid_provenance_script, &[])
                }
            ));

            // Dropping, duplicating, or reordering ANY mandatory primary-Linux step fails closed.
            let mandatory_primary_steps = [
                "      - name: Verify pinned toolchain\n        run: rustc --version && cargo --version\n",
                "      - name: Fetch locked dependencies for all targets\n        run: cargo fetch --locked\n",
                "      - name: Format check\n        run: cargo fmt --all -- --check\n",
                "      - name: Clippy check\n        run: |\n          cargo clippy --workspace --all-targets --locked -- -D warnings\n          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings\n",
                "      - name: Windows cross-target check\n        env:\n          RUSTFLAGS: \"-D warnings\"\n        run: |\n          rustup target add x86_64-pc-windows-msvc\n          cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc\n          cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings\n          cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings\n",
                "      - name: Unix cross-target check\n        env:\n          RUSTFLAGS: \"-D warnings\"\n        run: |\n          rustup target add aarch64-unknown-linux-gnu x86_64-unknown-freebsd\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target aarch64-unknown-linux-gnu\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target aarch64-unknown-linux-gnu\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --locked --target x86_64-unknown-freebsd\n          cargo check -p munio-store-local -p munio-trust-anchor -p munio-approver-app --all-targets --all-features --locked --target x86_64-unknown-freebsd\n",
                "      - name: No-std cross-target check\n        env:\n          RUSTFLAGS: \"-D warnings\"\n        run: |\n          rustup target add wasm32v1-none\n          cargo check -p munio-agent-proto --locked --target wasm32v1-none\n          cargo check -p munio-agent-proto --all-features --locked --target wasm32v1-none\n",
                "      - name: Nextest suite (CI profile)\n        run: |\n          cargo nextest run --workspace --locked --profile ci\n          cargo nextest run --workspace --all-features --locked --profile ci\n",
                "      - name: Nextest suite under umask 0002 (CI profile)\n        run: |\n          umask 0002\n          cargo nextest run --workspace --locked --profile ci\n",
                "      - name: Doc tests\n        run: |\n          cargo test --workspace --doc --locked\n          cargo test --workspace --doc --locked --all-features\n          cargo xtask verify-contracts-doctests\n",
                "      - name: Rustdoc warnings check\n        env:\n          RUSTDOCFLAGS: \"-D warnings\"\n        run: |\n          cargo doc --workspace --no-deps --locked\n          cargo doc --workspace --no-deps --all-features --locked\n",
                "      - name: Approver release feature provenance check\n        run: |\n          set -euo pipefail\n          approver_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-approver-release.XXXXXX\")\"\n          trap 'rm -rf \"${approver_target_dir}\"' EXIT\n          cargo build --locked --profile release --target-dir \"${approver_target_dir}\" --package munio-approver-app --bin munio-approve\n          approver_bin=\"$(realpath \"${approver_target_dir}/release/munio-approve\")\"\n          version_text=\"$(\"${approver_bin}\" version)\"\n          printf '%s\\n' \"${version_text}\" | grep -Eq '^munio-approve [0-9]+\\.[0-9]+\\.[0-9]+([+-][0-9A-Za-z.-]+)? features=none$'\n          \"${approver_bin}\" version -o json | jq -e '.binary == \"munio-approve\" and (.version | type == \"string\" and length > 0) and (.compiled_features | type == \"array\" and length == 0)' >/dev/null\n",
                "      - name: Policy and hygiene gates\n        run: |\n          set -euo pipefail\n          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"\n          trap 'rm -rf \"${xtask_target_dir}\"' EXIT\n          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n          (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")\n          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
            ];
            for step_block in mandatory_primary_steps {
                let dropped = SAMPLE_CI.replacen(step_block, "", 1);
                assert_ne!(dropped, SAMPLE_CI);
                assert_eq!(
                    validate_ci_matrix_bindings(
                        SAMPLE_GATES,
                        SAMPLE_MATRIX,
                        SAMPLE_TOOLS_LOCK,
                        &dropped,
                        "1.100.1",
                    ),
                    Err("ci-matrix-job-drift".to_owned())
                );
                let duplicated =
                    SAMPLE_CI.replacen(step_block, &format!("{step_block}{step_block}"), 1);
                assert_ne!(duplicated, SAMPLE_CI);
                assert_eq!(
                    validate_ci_matrix_bindings(
                        SAMPLE_GATES,
                        SAMPLE_MATRIX,
                        SAMPLE_TOOLS_LOCK,
                        &duplicated,
                        "1.100.1",
                    ),
                    Err("ci-matrix-job-drift".to_owned())
                );
            }
            for drifted_ci in [
                SAMPLE_CI
                    .replace(
                        "      - name: Fetch locked dependencies for all targets\n        run: cargo fetch --locked\n",
                        "",
                    )
                    .replace(
                        "      - name: Doc tests\n",
                        "      - name: Fetch late\n        run: cargo fetch --locked\n      - name: Doc tests\n",
                    ),
                SAMPLE_CI.replace(
                    "      - name: Format check\n        run: cargo fmt --all -- --check\n      - name: Clippy check\n        run: |\n          cargo clippy --workspace --all-targets --locked -- -D warnings\n          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings\n",
                    "      - name: Clippy check\n        run: |\n          cargo clippy --workspace --all-targets --locked -- -D warnings\n          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings\n      - name: Format check\n        run: cargo fmt --all -- --check\n",
                ),
                SAMPLE_CI.replace(
                    "--package munio-approver-app --bin munio-approve",
                    "--package munio-approver-app --all-features --bin munio-approve",
                ),
                SAMPLE_CI.replace(
                    "        run: cargo fmt --all -- --check\n",
                    "        run: cargo fmt --check\n",
                ),
                SAMPLE_CI.replace(
                    "      - name: Verify pinned toolchain\n        run: rustc --version && cargo --version\n",
                    "      - name: Verify pinned toolchain\n        run: rustc --version\n",
                ),
                SAMPLE_CI.replace(
                    "          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings\n",
                    "",
                ),
                SAMPLE_CI.replace(
                    "          cargo clippy --workspace --all-targets --all-features --locked --target x86_64-pc-windows-msvc -- -D warnings\n",
                    "",
                ),
                SAMPLE_CI.replace(
                    "          cargo doc --workspace --no-deps --all-features --locked\n",
                    "",
                ),
                SAMPLE_CI.replace(
                    "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
                    "",
                ),
            ] {
                assert_ne!(drifted_ci, SAMPLE_CI);
                assert_eq!(
                    validate_ci_matrix_bindings(
                        SAMPLE_GATES,
                        SAMPLE_MATRIX,
                        SAMPLE_TOOLS_LOCK,
                        &drifted_ci,
                        "1.100.1",
                    ),
                    Err("ci-matrix-job-drift".to_owned())
                );
            }

            // Empty steps or single-step `rust-governance-linux` jobs fail closed.
            let empty_job = WorkflowJob {
                runs_on: Some(PRIMARY_LINUX_RUNNER.to_owned()),
                timeout_minutes: Some(20),
                ..WorkflowJob::default()
            };
            assert!(!validate_primary_linux_executor_job(
                &empty_job,
                PRIMARY_LINUX_RUNNER,
                &contract,
                &nextest_spec
            ));
            // Trailing restore step with no following provision/save step fails closed.
            let restore_without_provision = SAMPLE_CI.replacen(
                "      - name: Verify or install pinned cargo-nextest\n        run: |\n          set -euo pipefail\n          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'\n          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n",
                "",
                1,
            );
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &restore_without_provision,
                    "1.100.1",
                ),
                Err("ci-matrix-job-drift".to_owned())
            );
            // Restore step placed as the final step of `rust-governance-linux` fails closed.
            let restore_at_tail = SAMPLE_CI
                .replacen(
                    "      - name: Restore cached cargo-nextest binary\n        id: cache-cargo-nextest\n        if: github.event_name != 'schedule'\n        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n      - name: Verify or install pinned cargo-nextest\n        run: |\n          set -euo pipefail\n          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'\n          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n      - name: Save verified cargo-nextest binary cache\n        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                    "",
                    1,
                )
                .replacen(
                    "  supply-chain:\n",
                    "      - name: Restore cached cargo-nextest binary\n        id: cache-cargo-nextest\n        if: github.event_name != 'schedule'\n        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n  supply-chain:\n",
                    1,
                );
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &restore_at_tail,
                    "1.100.1",
                ),
                Err("ci-matrix-job-drift".to_owned())
            );
            // Restore+provision placed as the final two steps (no save step) fails closed.
            let restore_and_provision_at_tail = SAMPLE_CI
                .replacen(
                    "      - name: Restore cached cargo-nextest binary\n        id: cache-cargo-nextest\n        if: github.event_name != 'schedule'\n        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n      - name: Verify or install pinned cargo-nextest\n        run: |\n          set -euo pipefail\n          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'\n          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n      - name: Save verified cargo-nextest binary cache\n        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'\n        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n",
                    "",
                    1,
                )
                .replacen(
                    "  supply-chain:\n",
                    "      - name: Restore cached cargo-nextest binary\n        id: cache-cargo-nextest\n        if: github.event_name != 'schedule'\n        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n        with:\n          path: ~/.munio-tool-cache/cargo-nextest\n          key: munio-tool-pinned-release-archive-v1-cargo-nextest-0.9.152-1.100.1-ubuntu-24.04-x86_64-unknown-linux-gnu-${{ hashFiles('ci/tools.lock.toml', 'ci/scripts/provision-cargo-tool.py') }}\n      - name: Verify or install pinned cargo-nextest\n        run: |\n          set -euo pipefail\n          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'\n          python3 ci/scripts/provision-cargo-tool.py --tool cargo-nextest --subcommand nextest --version 0.9.152 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1\n  supply-chain:\n",
                    1,
                );
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &restore_and_provision_at_tail,
                    "1.100.1",
                ),
                Err("ci-matrix-job-drift".to_owned())
            );
        }

        // Boundary timeout (60m) and explicit read-only permissions remain valid on native matrix.
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &SAMPLE_CI
                    .replace("    timeout-minutes: 35\n", "    timeout-minutes: 60\n")
                    .replace(
                        "  native-platform-tests:\n",
                        "  native-platform-tests:\n    permissions:\n      contents: read\n",
                    ),
                "1.100.1",
            ),
            Ok(())
        );
    }

    #[test]
    fn postgres_rls_conformance_matrix_and_aggregate_reject_drift() -> Result<(), String> {
        let valid_15 = "mirror.gcr.io/library/postgres:15-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(is_pinned_postgres_alpine_image("15", valid_15));
        assert!(is_pinned_postgres_alpine_image(
            "19",
            "mirror.gcr.io/library/postgres:19-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000009"
        ));
        assert!(is_pinned_postgres_alpine_image(
            "19",
            "mirror.gcr.io/library/postgres:19-alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaf"
        ));
        for bad_img in [
            "postgres:15-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:16-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:15-bookworm@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:15-alpine",
            "mirror.gcr.io/library/postgres:15-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            "mirror.gcr.io/library/postgres:15-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
            "mirror.gcr.io/library/postgres:15-alpine@sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:15-alpine@sha256:0123456789abcdeg0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:15-alpine@sha256:/123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:15-alpine@sha256::123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "mirror.gcr.io/library/postgres:15-alpine@sha256:`123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                !is_pinned_postgres_alpine_image("15", bad_img),
                "expected invalid postgres alpine image: {bad_img}"
            );
        }

        // Missing matrix or aggregate job fails closed with dedicated error codes.
        let Some((before_pg, _pg_tail)) =
            SAMPLE_CI.split_once("  postgres-rls-conformance-matrix:\n")
        else {
            return Err("SAMPLE_CI missing postgres-rls-conformance-matrix".to_owned());
        };
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                before_pg,
                "1.100.1",
            ),
            Err("missing-ci-postgres-rls-matrix-job".to_owned())
        );
        let Some((before_pg_agg, _pg_agg_tail)) =
            SAMPLE_CI.split_once("  postgres-rls-conformance:\n")
        else {
            return Err("SAMPLE_CI missing postgres-rls-conformance".to_owned());
        };
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                before_pg_agg,
                "1.100.1",
            ),
            Err("missing-ci-postgres-rls-aggregate-job".to_owned())
        );

        // YAML parse errors on either PostgreSQL job propagate cleanly.
        let bad_yaml_pg_matrix = SAMPLE_CI.replace(
            "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n",
            "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    runs-on: ubuntu-24.04\n",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &bad_yaml_pg_matrix,
                "1.100.1",
            ),
            Err("duplicate-workflow-yaml-key".to_owned())
        );
        let bad_yaml_pg_agg = SAMPLE_CI.replace(
            "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
            "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    name: PostgreSQL RLS Conformance\n",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &bad_yaml_pg_agg,
                "1.100.1",
            ),
            Err("duplicate-workflow-yaml-key".to_owned())
        );

        // Boundary timeouts (30m matrix, 15m aggregate), explicit read-only permissions, and
        // alternative valid shell variable name on the aggregate job remain valid.
        let boundary_valid = SAMPLE_CI
            .replace(
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n",
                "  postgres-rls-conformance-matrix:\n    permissions:\n      contents: read\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n",
            )
            .replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    if: always()\n    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    permissions:\n      contents: read\n    if: always()\n    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n",
            )
            .replace("PG_MATRIX_RESULT", "MATRIX_STATUS");
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &boundary_valid,
                "1.100.1",
            ),
            Ok(())
        );

        // Drift mutations on `postgres-rls-conformance-matrix` and `postgres-rls-conformance`.
        for drifted in [
            // Matrix job metadata / guard drift
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n",
                "  postgres-rls-conformance-matrix:\n    name: Custom PG Matrix\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n",
                "  postgres-rls-conformance-matrix:\n    if: always()\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n",
                "  postgres-rls-conformance-matrix:\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n",
                "  postgres-rls-conformance-matrix:\n    permissions:\n      contents: write\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n",
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 31\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n",
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n",
                "  postgres-rls-conformance-matrix:\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n",
                "  postgres-rls-conformance-matrix:\n    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n",
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    strategy:\n      fail-fast: false\n",
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    strategy:\n      fail-fast: true\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n",
                "  postgres-rls-conformance-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    strategy:\n      fail-fast: false\n      matrix:\n        extra_axis: [\"a\"]\n        include:\n",
            ),
            // Dropping PG 19 (wrong length)
            SAMPLE_CI.replace(
                "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
                "",
            ),
            // Duplicate major (15 twice instead of 19)
            SAMPLE_CI.replace(
                "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
                "          - pg_version: \"15\"\n            pg_image: \"mirror.gcr.io/library/postgres:15-alpine@sha256:9b8a3e9df409af98166c2faa940273f65a7a09fe4d5639c12027106aaaf3f8c1\"\n",
            ),
            // Wrong major (14 instead of 19, still pinned valid 14-alpine digest)
            SAMPLE_CI.replace(
                "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
                "          - pg_version: \"14\"\n            pg_image: \"mirror.gcr.io/library/postgres:14-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
            ),
            // Extra key in matrix include entry
            SAMPLE_CI.replace(
                "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
                "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n            extra: \"1\"\n",
            ),
            // Wrong key name in matrix include entry
            SAMPLE_CI.replace(
                "          - pg_version: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
                "          - pg_major: \"19\"\n            pg_image: \"mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8\"\n",
            ),
            // Mismatched image major vs pg_version
            SAMPLE_CI.replace(
                "mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8",
                "mirror.gcr.io/library/postgres:18-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8",
            ),
            // Unpinned image
            SAMPLE_CI.replace(
                "mirror.gcr.io/library/postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8",
                "mirror.gcr.io/library/postgres:19-alpine",
            ),
            // Missing pre-cargo step on PG matrix
            SAMPLE_CI.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
                "      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
            ),
            // Tampered checkout / pre-cargo step on PG matrix
            SAMPLE_CI.replace(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
                "      - name: Checkout mutable\n        uses: actions/checkout@v4\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/other-action\n      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
            ),
            // Tampered env var / shell script / continue-on-error in PG conformance step
            SAMPLE_CI.replace(
                "          MUNIO_REQUIRE_LIVE_PG: \"1\"\n",
                "          MUNIO_REQUIRE_LIVE_PG: \"0\"\n",
            ),
            SAMPLE_CI.replace(
                "          MUNIO_ALLOW_DESTRUCTIVE_PG_TEST: \"1\"\n",
                "",
            ),
            SAMPLE_CI.replace(
                "      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n",
                "      - name: Run live PostgreSQL ${{ matrix.pg_version }} RLS conformance suite\n        continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "          cargo test -p munio-tenancy --test pg_rls_conformance --locked -- --ignored --nocapture\n",
                "",
            ),
            // Aggregate job drift
            SAMPLE_CI.replace(
                "    name: PostgreSQL RLS Conformance\n",
                "    name: PG RLS\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    if: always()\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    if: success()\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    permissions:\n      contents: write\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n",
                "    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 16\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n",
                "    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    env:\n      EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [postgres-rls-conformance-matrix]\n",
                "    needs: [rust-governance-linux]\n",
            ),
            SAMPLE_CI.replace(
                "    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-24.04\n",
                "    needs: [postgres-rls-conformance-matrix]\n    runs-on: ubuntu-22.04\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    strategy:\n      fail-fast: false\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    strategy:\n      matrix:\n        include:\n          - k: \"v\"\n",
            ),
            SAMPLE_CI.replace(
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n",
                "  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    strategy:\n      matrix:\n        axis: [\"a\"]\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify PostgreSQL RLS conformance matrix results\n",
                "      - name: Extra step\n        run: echo ok\n      - name: Verify PostgreSQL RLS conformance matrix results\n",
            ),
            SAMPLE_CI.replace(
                "          PG_MATRIX_RESULT: ${{ needs.postgres-rls-conformance-matrix.result }}\n",
                "          PG_MATRIX_RESULT: ${{ needs.postgres-rls-conformance-matrix.result }}\n          EXTRA: \"1\"\n",
            ),
            SAMPLE_CI.replace(
                "          PG_MATRIX_RESULT: ${{ needs.postgres-rls-conformance-matrix.result }}\n",
                "          PG_MATRIX_RESULT: ${{ needs.other.result }}\n",
            ),
            SAMPLE_CI.replace(
                "          PG_MATRIX_RESULT: ${{ needs.postgres-rls-conformance-matrix.result }}\n",
                "          1BAD_VAR: ${{ needs.postgres-rls-conformance-matrix.result }}\n",
            ),
            SAMPLE_CI.replace(
                "      - name: Verify PostgreSQL RLS conformance matrix results\n",
                "      - name: Verify PostgreSQL RLS conformance matrix results\n        continue-on-error: true\n",
            ),
            SAMPLE_CI.replace(
                "          if [ \"${PG_MATRIX_RESULT}\" != \"success\" ]; then\n",
                "          if [ \"${PG_MATRIX_RESULT}\" == \"failure\" ]; then\n",
            ),
        ] {
            assert_ne!(drifted, SAMPLE_CI);
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &drifted,
                    "1.100.1",
                ),
                Err("ci-matrix-job-drift".to_owned()),
                "expected ci-matrix-job-drift for drifted workflow"
            );
        }
        Ok(())
    }

    #[test]
    fn kani_sharded_matrix_enforces_exact_budget_and_non_empty_shards() {
        // SAMPLE_GATES has 9 harnesses -> shard 0 has 2 harnesses (2*180 + 1200 = 1560s = 26m),
        // shards 1..7 have 1 harness (1*180 + 1200 = 1380s = 23m).
        // Exact boundary 26m passes; 25m fails specifically because shard 0 overflows (1560s > 1500s).
        let exact_26m = SAMPLE_CI.replace(
            "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n",
            "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 26\n",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &exact_26m,
                "1.100.1",
            ),
            Ok(())
        );
        let tight_25m = SAMPLE_CI.replace(
            "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n",
            "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 25\n",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &tight_25m,
                "1.100.1",
            ),
            Err("kani-shard-timeout-budget-exceeded".to_owned())
        );

        // Alternative valid shell variable names and explicit read-only permissions + boundary
        // aggregate timeout (15m) remain valid.
        let alt_valid = SAMPLE_CI
            .replace(
                "  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n",
                "  kani-proofs-matrix:\n    permissions:\n      contents: read\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n",
            )
            .replace("KANI_SHARD", "SHARD_SPEC")
            .replace(
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    if: always()\n    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n",
                "  kani-proofs:\n    name: Bounded Kani Formal Verification\n    permissions:\n      contents: read\n    if: always()\n    needs: [kani-proofs-matrix]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n",
            )
            .replace("KANI_MATRIX_RESULT", "KANI_STATUS");
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &alt_valid,
                "1.100.1",
            ),
            Ok(())
        );

        // If the gate has fewer harnesses than shards (7 harnesses across 8 shards), shard 7 is
        // empty and fails closed.
        let seven_harnesses = SAMPLE_GATES
            .replace("  \"munio_contracts::digest::kani_proofs::h7\",\n", "")
            .replace("  \"munio_contracts::digest::kani_proofs::h8\",\n", "");
        assert_eq!(
            validate_ci_matrix_bindings(
                &seven_harnesses,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                SAMPLE_CI,
                "1.100.1",
            ),
            Err("empty-kani-shard".to_owned())
        );
    }

    #[test]
    fn ci_capacity_binds_mutation_shards_pr_max_parallel_fail_closed() {
        // Direct parser boundary checks: valid caps, trailing section isolation, and rejections.
        assert_eq!(
            parse_ci_capacity_pr_mutation_max_parallel(
                "schema_version = 1\n[other]\nci_capacity = 99\n[ci_capacity]\npr_mutation_max_parallel = 12 # comment\n[trailing]\nkey = 999\n"
            ),
            Ok(12)
        );
        assert_eq!(
            parse_ci_capacity_pr_mutation_max_parallel(
                "[ci_capacity]\npr_mutation_max_parallel = 1\n"
            ),
            Ok(1)
        );
        assert_eq!(
            parse_ci_capacity_pr_mutation_max_parallel(
                "[ci_capacity]\npr_mutation_max_parallel = 64\n"
            ),
            Ok(64)
        );
        assert_eq!(
            parse_ci_capacity_pr_mutation_max_parallel("[other]\npr_mutation_max_parallel = 36\n"),
            Err("missing-ci-capacity".to_owned())
        );
        assert_eq!(
            parse_ci_capacity_pr_mutation_max_parallel("[ci_capacity]\n[other]\n"),
            Err("missing-ci-capacity".to_owned())
        );
        for bad_toml in [
            "[[ci_capacity]]\npr_mutation_max_parallel = 36\n",
            "[ ci_capacity ]\npr_mutation_max_parallel = 36\n",
            "[\"ci_capacity\"]\npr_mutation_max_parallel = 36\n",
            "['ci_capacity']\npr_mutation_max_parallel = 36\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\n[ci_capacity]\npr_mutation_max_parallel = 36\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\n[\"ci_capacity\"]\npr_mutation_max_parallel = 12\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\n['ci_capacity']\npr_mutation_max_parallel = 12\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\n[ci_capacity.nested]\nfoo = 1\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\n[\"ci_capacity\".nested]\nfoo = 1\n",
            "ci_capacity.pr_mutation_max_parallel = 36\n",
            "ci_capacity.pr_mutation_max_parallel = 12\n[ci_capacity]\npr_mutation_max_parallel = 36\n",
            "\"ci_capacity\".pr_mutation_max_parallel = 12\n[ci_capacity]\npr_mutation_max_parallel = 36\n",
            "'ci_capacity'.pr_mutation_max_parallel = 12\n[ci_capacity]\npr_mutation_max_parallel = 36\n",
            "ci_capacity = { pr_mutation_max_parallel = 12 }\n[ci_capacity]\npr_mutation_max_parallel = 36\n",
            "[ci_capacity]\nnot_a_kv_line\n",
            "[ci_capacity]\nunknown_key = 36\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\npr_mutation_max_parallel = 36\n",
            "[ci_capacity]\npr_mutation_max_parallel = 0\n",
            "[ci_capacity]\npr_mutation_max_parallel = 65\n",
            "[ci_capacity]\npr_mutation_max_parallel = 036\n",
            "[ci_capacity]\npr_mutation_max_parallel = \"36\"\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\nextra = [1]\n",
            "[ci_capacity]\npr_mutation_max_parallel = 36\n[unterminated\n",
        ] {
            assert_eq!(
                parse_ci_capacity_pr_mutation_max_parallel(bad_toml),
                Err("invalid-ci-capacity".to_owned()),
                "expected invalid-ci-capacity for:\n{bad_toml}"
            );
        }

        // End-to-end binding rejects missing/invalid `[ci_capacity]`, missing `max-parallel`,
        // or mismatched cap between `ci/gates.toml` and `.github/workflows/ci.yml`.
        let missing_capacity =
            SAMPLE_GATES.replace("[ci_capacity]\npr_mutation_max_parallel = 36\n", "");
        assert_eq!(
            validate_ci_matrix_bindings(
                &missing_capacity,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                SAMPLE_CI,
                "1.100.1",
            ),
            Err("missing-ci-capacity".to_owned())
        );

        let mismatched_cap = SAMPLE_GATES.replace(
            "pr_mutation_max_parallel = 36",
            "pr_mutation_max_parallel = 12",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                &mismatched_cap,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                SAMPLE_CI,
                "1.100.1",
            ),
            Err("ci-matrix-job-drift".to_owned())
        );

        let matching_12_ci = SAMPLE_CI.replace(
            "max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}",
            "max-parallel: ${{ github.event_name == 'pull_request' && 12 || 64 }}",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                &mismatched_cap,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &matching_12_ci,
                "1.100.1",
            ),
            Ok(())
        );

        let missing_max_parallel_ci = SAMPLE_CI.replace(
            "      max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}\n",
            "",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &missing_max_parallel_ci,
                "1.100.1",
            ),
            Err("ci-matrix-job-drift".to_owned())
        );

        let bare_literal_ci = SAMPLE_CI.replace(
            "max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}",
            "max-parallel: 36",
        );
        assert_eq!(
            validate_ci_matrix_bindings(
                SAMPLE_GATES,
                SAMPLE_MATRIX,
                SAMPLE_TOOLS_LOCK,
                &bare_literal_ci,
                "1.100.1",
            ),
            Err("unsupported-workflow-yaml".to_owned())
        );

        // Regression tests for mutation-plan job exported output map bindings:
        // constant value, missing key, extra key, renamed key, wrong producer step id,
        // swapped mapping, and omitted outputs block must all be rejected.
        for bad_outputs_ci in [
            SAMPLE_CI.replace(
                "      mode: ${{ steps.plan.outputs.mode }}\n",
                "      mode: skip\n",
            ),
            SAMPLE_CI.replace(
                "      shards: ${{ steps.plan.outputs.shards }}\n",
                "      shards: \"[]\"\n",
            ),
            SAMPLE_CI.replace("      reason: ${{ steps.plan.outputs.reason }}\n", ""),
            SAMPLE_CI.replace(
                "      plan_json: ${{ steps.plan.outputs.plan_json }}\n",
                "      plan_json: ${{ steps.plan.outputs.plan_json }}\n      extra: ${{ steps.plan.outputs.extra }}\n",
            ),
            SAMPLE_CI.replace(
                "      mode: ${{ steps.plan.outputs.mode }}\n",
                "      plan_mode: ${{ steps.plan.outputs.mode }}\n",
            ),
            SAMPLE_CI.replace(
                "      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n",
                "      plan_digest: ${{ steps.other.outputs.plan_digest }}\n",
            ),
            SAMPLE_CI.replace(
                "      mode: ${{ steps.plan.outputs.mode }}\n",
                "      mode: ${{ steps.plan.outputs.reason }}\n",
            ),
            SAMPLE_CI.replace(
                "    outputs:\n      mode: ${{ steps.plan.outputs.mode }}\n      reason: ${{ steps.plan.outputs.reason }}\n      shards: ${{ steps.plan.outputs.shards }}\n      plan_digest: ${{ steps.plan.outputs.plan_digest }}\n      plan_json: ${{ steps.plan.outputs.plan_json }}\n",
                "",
            ),
        ] {
            assert_eq!(
                validate_ci_matrix_bindings(
                    SAMPLE_GATES,
                    SAMPLE_MATRIX,
                    SAMPLE_TOOLS_LOCK,
                    &bad_outputs_ci,
                    "1.100.1",
                ),
                Err("ci-matrix-job-drift".to_owned()),
                "expected ci-matrix-job-drift for mutated mutation-plan outputs:\n{bad_outputs_ci}"
            );
        }
    }
}

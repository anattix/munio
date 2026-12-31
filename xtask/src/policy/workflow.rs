//! GitHub Actions workflow YAML/shell parsing and CI gate binding checks.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    PR_HYGIENE_BASE_REVISION_SOURCE, PR_HYGIENE_BINARY_PLACEHOLDER, PR_HYGIENE_RULES_PATH_MODE,
    PR_HYGIENE_RULES_PLACEHOLDER, PR_HYGIENE_WORKSPACE_PLACEHOLDER,
    PR_METADATA_NEUTRALITY_GATE_SPEC, PR_TREE_NEUTRALITY_GATE_SPEC, decode_hex_scalar,
    extract_toml_array, extract_toml_string, parse_string_list, require_ruleset_status_check,
    validate_ruleset_invariants,
};

/// Workflow trigger events unconditionally forbidden across all repository workflows.
const FORBIDDEN_WORKFLOW_TRIGGERS: &[&str] = &[
    "pull_request_target",
    "workflow_run",
    "issue_comment",
    "issues",
    "discussion",
    "discussion_comment",
    "pull_request_review",
    "pull_request_review_comment",
    "repository_dispatch",
    "fork",
    "watch",
    "release",
    "workflow_call",
];

/// Workflow trigger events forbidden on any workflow owning a required status check context.
const REQUIRED_CONTEXT_FORBIDDEN_TRIGGERS: &[&str] = &["workflow_dispatch"];

/// Allowed trigger events for `.github/workflows/ci.yml`.
const CI_ALLOWED_TRIGGERS: &[&str] = &["pull_request", "push", "schedule"];

/// Allowed trigger events for `.github/workflows/pr-metadata.yml`.
const PR_METADATA_ALLOWED_TRIGGERS: &[&str] = &["pull_request"];

/// Allowed trigger events for `.github/workflows/scheduled.yml`.
const SCHEDULED_ALLOWED_TRIGGERS: &[&str] = &["schedule", "workflow_dispatch"];

/// Allowed trigger events for `.github/workflows/dependency-review.yml`.
const DEPENDENCY_REVIEW_ALLOWED_TRIGGERS: &[&str] = &["pull_request"];

/// Allowed trigger events for `.github/workflows/scorecard.yml`.
const SCORECARD_ALLOWED_TRIGGERS: &[&str] = &["push", "schedule"];

/// Allowed trigger events for `.github/workflows/security-scan.yml`.
const SECURITY_SCAN_ALLOWED_TRIGGERS: &[&str] =
    &["push", "pull_request", "schedule", "workflow_dispatch"];

/// Closed table of admitted repository workflow files and their permitted trigger events.
/// Any `.github/workflows/*.yml` or `*.yaml` file absent from this table fails closed.
const ADMITTED_WORKFLOW_TRIGGERS: &[(&str, &[&str])] = &[
    ("ci.yml", CI_ALLOWED_TRIGGERS),
    ("pr-metadata.yml", PR_METADATA_ALLOWED_TRIGGERS),
    ("scheduled.yml", SCHEDULED_ALLOWED_TRIGGERS),
    ("dependency-review.yml", DEPENDENCY_REVIEW_ALLOWED_TRIGGERS),
    ("scorecard.yml", SCORECARD_ALLOWED_TRIGGERS),
    ("security-scan.yml", SECURITY_SCAN_ALLOWED_TRIGGERS),
];

/// Closed per-workflow allowlist of job-level `write` permission keys.
/// Top-level `permissions` remain strictly read-only for every workflow; any workflow absent from
/// this table permits zero job-level `write` scopes.
const ADMITTED_JOB_WRITE_PERMISSIONS: &[(&str, &[&str])] = &[
    ("scorecard.yml", &["security-events", "id-token"]),
    ("security-scan.yml", &["security-events"]),
];

/// Pinned `ci.yml` concurrency group expression: groups pull requests by PR number so superseded
/// PR runs cancel while isolating every `main` push and scheduled run by commit SHA so pending
/// `main` runs are never dropped.
const CI_CONCURRENCY_GROUP: &str = "ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.event.pull_request.number || github.sha }}";

/// Required `cancel-in-progress` expression for `ci.yml` (cancels PRs only, never `main`).
const CI_CONCURRENCY_CANCEL_IN_PROGRESS: &str = "${{ github.event_name == 'pull_request' }}";

#[derive(Debug, Default, PartialEq, Eq)]
struct WorkflowTriggers {
    pr_branches: Option<Vec<String>>,
    pr_types: Option<Vec<String>>,
    has_push: bool,
    push_branches: Option<Vec<String>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WorkflowTopLevel {
    triggers: WorkflowTriggers,
    events: BTreeSet<String>,
    has_permissions: bool,
    permissions_empty_map: bool,
    permissions_scalar: Option<String>,
    permissions: BTreeMap<String, String>,
    cache_mode: Option<String>,
    has_concurrency: bool,
    concurrency_scalar: Option<String>,
    concurrency: BTreeMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopLevelSection {
    None,
    On,
    Permissions,
    Concurrency,
    Jobs,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TriggerSection {
    PullRequest,
    Push,
}

#[derive(Clone, Copy)]
enum TriggerSeqField {
    PrBranches,
    PrTypes,
    PushBranches,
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
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '"' {
                return Err("malformed-workflow-yaml".to_owned());
            }
            if ch == '\\' {
                let decoded = match chars.next() {
                    Some('"') => '"',
                    Some('\\') => '\\',
                    Some('/') => '/',
                    Some('0') => '\0',
                    Some('b') => '\x08',
                    Some('t') => '\t',
                    Some('n') => '\n',
                    Some('f') => '\x0c',
                    Some('r') => '\r',
                    Some(' ') => ' ',
                    Some('x') => decode_hex_scalar(&mut chars, 2)
                        .ok_or_else(|| "malformed-workflow-yaml".to_owned())?,
                    Some('u') => decode_hex_scalar(&mut chars, 4)
                        .ok_or_else(|| "malformed-workflow-yaml".to_owned())?,
                    Some('U') => decode_hex_scalar(&mut chars, 8)
                        .ok_or_else(|| "malformed-workflow-yaml".to_owned())?,
                    _ => return Err("malformed-workflow-yaml".to_owned()),
                };
                out.push(decoded);
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.next() != Some('\'') {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                out.push('\'');
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    Ok(trimmed.to_owned())
}

fn is_empty_yaml_flow_mapping(val: &str) -> bool {
    val.strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .is_some_and(|inner| inner.trim().is_empty())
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
    if val.starts_with(['&', '*', '!'])
        || (val.starts_with('{') && !(key == "permissions" && is_empty_yaml_flow_mapping(val)))
    {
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

fn inline_trigger_contains_forbidden_event(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.starts_with('[')
        && let Ok(items) = parse_yaml_flow_string_list(trimmed)
    {
        return items
            .iter()
            .any(|ev| FORBIDDEN_WORKFLOW_TRIGGERS.contains(&ev.as_str()));
    }
    unquote_yaml_scalar_strict(trimmed)
        .is_ok_and(|ev| FORBIDDEN_WORKFLOW_TRIGGERS.contains(&ev.as_str()))
}

fn parse_workflow_top_level(yaml: &str) -> Result<WorkflowTopLevel, String> {
    let mut seen_top_keys = BTreeSet::new();
    let mut seen_pr_keys = BTreeSet::new();
    let mut seen_push_keys = BTreeSet::new();
    let mut top_section = TopLevelSection::None;
    let mut active_section: Option<(TriggerSection, usize)> = None;
    let mut active_seq: Option<(TriggerSeqField, usize)> = None;
    let mut top = WorkflowTopLevel::default();

    for raw_line in yaml.lines() {
        reject_yaml_line_hazards(raw_line)?;
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if indent == 0 {
            top_section = TopLevelSection::None;
            active_section = None;
            active_seq = None;
            let Some((key, val)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if !seen_top_keys.insert(key.clone()) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            if !matches!(
                key.as_str(),
                "name" | "on" | "permissions" | "cache-mode" | "concurrency" | "jobs"
            ) {
                return Err("unsupported-workflow-property".to_owned());
            }
            if key == "name" {
                let name = unquote_yaml_scalar_strict(val)?;
                if name.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
            } else if key == "on" {
                if !val.is_empty() {
                    if inline_trigger_contains_forbidden_event(val) {
                        return Err("forbidden-workflow-trigger".to_owned());
                    }
                    return Err("invalid-workflow-trigger".to_owned());
                }
                top_section = TopLevelSection::On;
            } else if key == "permissions" {
                top.has_permissions = true;
                if is_empty_yaml_flow_mapping(val) {
                    top.permissions_empty_map = true;
                } else if !val.is_empty() {
                    top.permissions_scalar = Some(unquote_yaml_scalar_strict(val)?);
                } else {
                    top_section = TopLevelSection::Permissions;
                }
            } else if key == "cache-mode" {
                if val.is_empty() {
                    return Err("cache-mode-contract".to_owned());
                }
                top.cache_mode = Some(unquote_yaml_scalar_strict(val)?);
            } else if key == "concurrency" {
                top.has_concurrency = true;
                if !val.is_empty() {
                    top.concurrency_scalar = Some(unquote_yaml_scalar_strict(val)?);
                } else {
                    top_section = TopLevelSection::Concurrency;
                }
            } else if key == "jobs" {
                if !val.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                top_section = TopLevelSection::Jobs;
            }
            continue;
        }
        match top_section {
            TopLevelSection::None => return Err("malformed-workflow-yaml".to_owned()),
            TopLevelSection::Jobs => continue,
            TopLevelSection::Permissions => {
                if indent != 2 {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                let Some((perm_key, perm_val)) = parse_yaml_kv_strict(trimmed)? else {
                    return Err("malformed-workflow-yaml".to_owned());
                };
                let perm_level = unquote_yaml_scalar_strict(perm_val)?;
                if perm_level.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                if top.permissions.insert(perm_key, perm_level).is_some() {
                    return Err("duplicate-workflow-yaml-key".to_owned());
                }
                continue;
            }
            TopLevelSection::Concurrency => {
                if indent != 2 {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                let Some((conc_key, conc_val)) = parse_yaml_kv_strict(trimmed)? else {
                    return Err("malformed-workflow-yaml".to_owned());
                };
                let conc_value = unquote_yaml_scalar_strict(conc_val)?;
                if conc_value.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                if top.concurrency.insert(conc_key, conc_value).is_some() {
                    return Err("duplicate-workflow-yaml-key".to_owned());
                }
                continue;
            }
            TopLevelSection::On => {}
        }
        if let Some((field, seq_indent)) = active_seq {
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
                    TriggerSeqField::PrBranches => {
                        top.triggers.pr_branches.get_or_insert_with(Vec::new)
                    }
                    TriggerSeqField::PrTypes => top.triggers.pr_types.get_or_insert_with(Vec::new),
                    TriggerSeqField::PushBranches => {
                        top.triggers.push_branches.get_or_insert_with(Vec::new)
                    }
                };
                target.push(scalar);
                continue;
            }
            active_seq = None;
        }
        if let Some((_, section_indent)) = active_section
            && indent <= section_indent
        {
            active_section = None;
        }
        let Some((section, _)) = active_section else {
            if indent == 2 {
                if let Some(rest) = trimmed.strip_prefix("- ") {
                    if let Ok(ev) = unquote_yaml_scalar_strict(rest)
                        && FORBIDDEN_WORKFLOW_TRIGGERS.contains(&ev.as_str())
                    {
                        return Err("forbidden-workflow-trigger".to_owned());
                    }
                    return Err("malformed-workflow-yaml".to_owned());
                }
                let Some((ev_key, ev_val)) = parse_yaml_kv_strict(trimmed)? else {
                    return Err("malformed-workflow-yaml".to_owned());
                };
                if !top.events.insert(ev_key.clone()) {
                    return Err("duplicate-workflow-yaml-key".to_owned());
                }
                if ev_key == "pull_request" {
                    if !ev_val.is_empty() {
                        return Err("invalid-workflow-trigger".to_owned());
                    }
                    active_section = Some((TriggerSection::PullRequest, indent));
                } else if ev_key == "push" {
                    if !ev_val.is_empty() {
                        return Err("invalid-workflow-trigger".to_owned());
                    }
                    top.triggers.has_push = true;
                    active_section = Some((TriggerSection::Push, indent));
                }
            } else if top.events.is_empty() || indent == 1 {
                return Err("malformed-workflow-yaml".to_owned());
            }
            continue;
        };
        let Some((field_key, field_val)) = parse_yaml_kv_strict(trimmed)? else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        match section {
            TriggerSection::PullRequest => {
                if !seen_pr_keys.insert(field_key.clone()) {
                    return Err("duplicate-workflow-yaml-key".to_owned());
                }
                match field_key.as_str() {
                    "branches" => {
                        if field_val.is_empty() {
                            top.triggers.pr_branches = Some(Vec::new());
                            active_seq = Some((TriggerSeqField::PrBranches, indent));
                        } else {
                            top.triggers.pr_branches =
                                Some(parse_yaml_flow_string_list(field_val)?);
                        }
                    }
                    "types" => {
                        if field_val.is_empty() {
                            top.triggers.pr_types = Some(Vec::new());
                            active_seq = Some((TriggerSeqField::PrTypes, indent));
                        } else {
                            top.triggers.pr_types = Some(parse_yaml_flow_string_list(field_val)?);
                        }
                    }
                    _ => return Err("unsupported-pr-trigger-property".to_owned()),
                }
            }
            TriggerSection::Push => {
                if !seen_push_keys.insert(field_key.clone()) {
                    return Err("duplicate-workflow-yaml-key".to_owned());
                }
                match field_key.as_str() {
                    "branches" => {
                        if field_val.is_empty() {
                            top.triggers.push_branches = Some(Vec::new());
                            active_seq = Some((TriggerSeqField::PushBranches, indent));
                        } else {
                            top.triggers.push_branches =
                                Some(parse_yaml_flow_string_list(field_val)?);
                        }
                    }
                    _ => return Err("unsupported-push-trigger-property".to_owned()),
                }
            }
        }
    }
    Ok(top)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct WorkflowStep {
    pub(super) id: Option<String>,
    pub(super) if_expr: Option<String>,
    pub(super) continue_on_error: Option<String>,
    pub(super) shell: Option<String>,
    pub(super) uses: Option<String>,
    pub(super) has_with: bool,
    pub(super) with: BTreeMap<String, String>,
    pub(super) env: BTreeMap<String, String>,
    pub(super) run: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct WorkflowJob {
    pub(super) name: Option<String>,
    pub(super) runs_on: Option<String>,
    pub(super) timeout_minutes: Option<u32>,
    pub(super) has_permissions: bool,
    pub(super) permissions_empty_map: bool,
    pub(super) permissions_scalar: Option<String>,
    pub(super) permissions: BTreeMap<String, String>,
    pub(super) cache_mode: Option<String>,
    pub(super) if_expr: Option<String>,
    pub(super) continue_on_error: Option<String>,
    pub(super) needs: Vec<String>,
    pub(super) strategy_fail_fast: Option<String>,
    pub(super) strategy_max_parallel: Option<String>,
    pub(super) has_matrix_include: bool,
    pub(super) matrix_include: Vec<BTreeMap<String, String>>,
    pub(super) matrix_axes: BTreeMap<String, String>,
    pub(super) outputs: BTreeMap<String, String>,
    pub(super) env: BTreeMap<String, String>,
    pub(super) container_images: Vec<String>,
    pub(super) steps: Vec<WorkflowStep>,
}

const MUTATION_SHARDS_MAX_PARALLEL_JOB_ID: &str = "mutation-shards";
const MUTATION_SHARDS_MAX_PARALLEL_PREFIX: &str = "${{ github.event_name == 'pull_request' && ";
const MUTATION_SHARDS_MAX_PARALLEL_FALLBACK_SEP: &str = " || ";
const MUTATION_SHARDS_MAX_PARALLEL_CLOSE: &str = " }}";

pub(super) fn parse_canonical_mutation_max_parallel(raw: &str) -> Option<u32> {
    if raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = raw.parse::<u32>().ok()?;
    (val <= crate::cli::DEFAULT_FULL_MUTANT_SHARDS).then_some(val)
}

pub(super) fn parse_pinned_mutation_shards_max_parallel_expr(expr: &str) -> Option<u32> {
    let body = expr
        .strip_prefix(MUTATION_SHARDS_MAX_PARALLEL_PREFIX)?
        .strip_suffix(MUTATION_SHARDS_MAX_PARALLEL_CLOSE)?;
    let (cap_str, fallback_str) = body.split_once(MUTATION_SHARDS_MAX_PARALLEL_FALLBACK_SEP)?;
    if parse_canonical_mutation_max_parallel(fallback_str)?
        != crate::cli::DEFAULT_FULL_MUTANT_SHARDS
    {
        return None;
    }
    parse_canonical_mutation_max_parallel(cap_str)
}

pub(super) fn render_pinned_mutation_shards_max_parallel_expr(cap: u32) -> String {
    format!(
        "{MUTATION_SHARDS_MAX_PARALLEL_PREFIX}{cap}{MUTATION_SHARDS_MAX_PARALLEL_FALLBACK_SEP}{}{MUTATION_SHARDS_MAX_PARALLEL_CLOSE}",
        crate::cli::DEFAULT_FULL_MUTANT_SHARDS
    )
}

fn job_has_allowed_permissions(job: &WorkflowJob, allowed_write_keys: &[&str]) -> bool {
    if job.permissions_empty_map {
        return true;
    }
    if job.has_permissions && job.permissions_scalar.is_none() && job.permissions.is_empty() {
        return false;
    }
    if let Some(scalar) = job.permissions_scalar.as_deref()
        && scalar != "read-all"
    {
        return false;
    }
    job.permissions.iter().all(|(key, level)| {
        matches!(level.as_str(), "read" | "none")
            || (level == "write" && allowed_write_keys.contains(&key.as_str()))
    })
}

pub(super) fn job_has_read_only_permissions(job: &WorkflowJob) -> bool {
    job_has_allowed_permissions(job, &[])
}

pub(super) fn strip_comment_outside_quotes(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            prev_space = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobNestedSection {
    None,
    Permissions,
    Env,
    Needs,
    Outputs,
    Strategy,
    StrategyMatrix,
    StrategyMatrixInclude,
    Container,
    Services,
    Steps,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerSubSection {
    None,
    Credentials,
    Env,
    List,
}

fn parse_container_object_line(
    indent: usize,
    field_indent: usize,
    trimmed: &str,
    sub_section: &mut ContainerSubSection,
    seen_fields: &mut BTreeSet<String>,
    seen_sub_keys: &mut BTreeSet<String>,
    container_images: &mut Vec<String>,
) -> Result<(), String> {
    if indent == field_indent {
        *sub_section = ContainerSubSection::None;
        seen_sub_keys.clear();
        let Some((k, v)) = parse_yaml_kv_strict(trimmed)? else {
            return Err("malformed-workflow-yaml".to_owned());
        };
        if !seen_fields.insert(k.clone()) {
            return Err("duplicate-workflow-yaml-key".to_owned());
        }
        match k.as_str() {
            "image" => {
                let image = unquote_yaml_scalar_strict(v)?;
                if image.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                container_images.push(image);
            }
            "options" => {
                let opts = unquote_yaml_scalar_strict(v)?;
                if opts.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
            }
            "credentials" => {
                if !v.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                *sub_section = ContainerSubSection::Credentials;
            }
            "env" => {
                if !v.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                *sub_section = ContainerSubSection::Env;
            }
            "ports" | "volumes" => {
                if !v.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                *sub_section = ContainerSubSection::List;
            }
            _ => return Err("unsupported-workflow-yaml".to_owned()),
        }
        return Ok(());
    }
    if indent != field_indent + 2 {
        return Err("malformed-workflow-yaml".to_owned());
    }
    match *sub_section {
        ContainerSubSection::None => Err("malformed-workflow-yaml".to_owned()),
        ContainerSubSection::Credentials => {
            let Some((k, v)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if !matches!(k.as_str(), "username" | "password") {
                return Err("unsupported-workflow-yaml".to_owned());
            }
            if !seen_sub_keys.insert(k) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            let val = unquote_yaml_scalar_strict(v)?;
            if val.is_empty() {
                return Err("malformed-workflow-yaml".to_owned());
            }
            Ok(())
        }
        ContainerSubSection::Env => {
            let Some((k, v)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if !seen_sub_keys.insert(k) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            unquote_yaml_scalar_strict(v)?;
            Ok(())
        }
        ContainerSubSection::List => {
            let Some(rest) = trimmed.strip_prefix("- ") else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            let item = unquote_yaml_scalar_strict(rest)?;
            if item.is_empty() {
                return Err("malformed-workflow-yaml".to_owned());
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum JobParseMode {
    HygieneStrict,
    ScheduledStrict,
    AllJobsEnvAudit,
}

fn parse_workflow_job(yaml: &str, expected_name: &str) -> Result<Option<WorkflowJob>, String> {
    let mut matched_job: Option<WorkflowJob> = None;
    for (_, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::HygieneStrict)? {
        if job.name.as_deref() != Some(expected_name) {
            continue;
        }
        if let Some(err) = job_err {
            return Err(err);
        }
        if matched_job.is_some() {
            return Err("duplicate-hygiene-job".to_owned());
        }
        matched_job = Some(job);
    }
    Ok(matched_job)
}

fn parse_workflow_job_by_id(yaml: &str, expected_id: &str) -> Result<Option<WorkflowJob>, String> {
    for (job_id, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::HygieneStrict)? {
        if job_id != expected_id {
            continue;
        }
        if let Some(err) = job_err {
            return Err(err);
        }
        return Ok(Some(job));
    }
    Ok(None)
}

pub(super) fn parse_workflow_jobs_raw(
    yaml: &str,
    mode: JobParseMode,
) -> Result<Vec<(String, WorkflowJob, Option<String>)>, String> {
    let allow_job_env = mode != JobParseMode::HygieneStrict;
    let mut in_jobs = false;
    let mut seen_job_ids = BTreeSet::new();
    let mut seen_job_keys = BTreeSet::new();
    let mut seen_matrix_keys = BTreeSet::new();
    let mut seen_service_ids = BTreeSet::new();
    let mut seen_container_keys = BTreeSet::new();
    let mut seen_container_sub_keys = BTreeSet::new();
    let mut seen_step_keys = BTreeSet::new();
    let mut in_job = false;
    let mut in_service = false;
    let mut job_section = JobNestedSection::None;
    let mut container_sub = ContainerSubSection::None;
    let mut step_section = StepNestedSection::None;
    let mut in_step_run_block = false;
    let mut run_block_base_indent: Option<usize> = None;
    let mut in_step_with_block: Option<String> = None;
    let mut with_block_base_indent: Option<usize> = None;
    let mut current_job_id = String::new();
    let mut current_job = WorkflowJob::default();
    let mut current_job_err: Option<String> = None;
    let mut jobs_out: Vec<(String, WorkflowJob, Option<String>)> = Vec::new();

    let record_err = |slot: &mut Option<String>, err: &str| {
        if slot.is_none() {
            *slot = Some(err.to_owned());
        }
    };

    let finalize_job =
        |in_job_flag: bool,
         job_id: String,
         job: WorkflowJob,
         mut job_err: Option<String>,
         out: &mut Vec<(String, WorkflowJob, Option<String>)>| {
            if !in_job_flag {
                return;
            }
            if job_err.is_none() {
                for step in &job.steps {
                    if (step.uses.is_some() && step.run.is_some())
                        || (step.has_with && step.uses.is_none())
                    {
                        job_err = Some("unsupported-hygiene-step-property".to_owned());
                        break;
                    }
                }
            }
            out.push((job_id, job, job_err));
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
        if let Some(with_key) = in_step_with_block.as_deref() {
            if trimmed_raw.is_empty() || indent > 10 {
                if raw_line
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .any(|c| c == '\t')
                {
                    record_err(&mut current_job_err, "unsupported-workflow-yaml");
                    continue;
                }
                if !trimmed_raw.is_empty()
                    && let Some(step) = current_job.steps.last_mut()
                    && let Some(buf) = step.with.get_mut(with_key)
                {
                    let base = *with_block_base_indent.get_or_insert(indent);
                    let strip = indent.min(base);
                    if !buf.is_empty() {
                        buf.push('\n');
                    }
                    buf.push_str(&raw_line[strip..]);
                }
                continue;
            }
            in_step_with_block = None;
            with_block_base_indent = None;
        }

        reject_yaml_line_hazards(raw_line)?;

        let clean = strip_comment_outside_quotes(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_jobs {
            if indent == 0
                && let Some((key, val)) = parse_yaml_kv_strict(trimmed)?
                && key == "jobs"
            {
                if !val.is_empty() {
                    return Err("malformed-workflow-yaml".to_owned());
                }
                in_jobs = true;
            }
            continue;
        }
        if indent == 0 {
            break;
        }
        if indent == 2 {
            finalize_job(
                in_job,
                std::mem::take(&mut current_job_id),
                std::mem::take(&mut current_job),
                current_job_err.take(),
                &mut jobs_out,
            );
            job_section = JobNestedSection::None;
            container_sub = ContainerSubSection::None;
            step_section = StepNestedSection::None;
            in_service = false;
            seen_job_keys.clear();
            seen_matrix_keys.clear();
            seen_service_ids.clear();
            seen_container_keys.clear();
            seen_container_sub_keys.clear();
            seen_step_keys.clear();
            let Some((job_id, job_val)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if !job_val.is_empty() {
                return Err("malformed-workflow-yaml".to_owned());
            }
            if !seen_job_ids.insert(job_id.clone()) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            current_job_id = job_id;
            in_job = true;
            continue;
        }
        if !in_job {
            return Err("malformed-workflow-yaml".to_owned());
        }
        if indent == 4 {
            job_section = JobNestedSection::None;
            container_sub = ContainerSubSection::None;
            step_section = StepNestedSection::None;
            in_service = false;
            seen_container_keys.clear();
            seen_container_sub_keys.clear();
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
                    Ok(name) => current_job.name = Some(name),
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
                "runs-on" => match unquote_yaml_scalar_strict(val) {
                    Ok(runner) => current_job.runs_on = Some(runner),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "timeout-minutes" => match unquote_yaml_scalar_strict(val) {
                    Ok(raw) => match raw.parse::<u32>() {
                        Ok(mins) if mins > 0 => current_job.timeout_minutes = Some(mins),
                        _ => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                    },
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "permissions" => {
                    current_job.has_permissions = true;
                    if is_empty_yaml_flow_mapping(val) {
                        current_job.permissions_empty_map = true;
                    } else if !val.is_empty() {
                        match unquote_yaml_scalar_strict(val) {
                            Ok(scalar) => current_job.permissions_scalar = Some(scalar),
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    } else {
                        job_section = JobNestedSection::Permissions;
                    }
                }
                "cache-mode" => {
                    if val.is_empty() {
                        record_err(&mut current_job_err, "cache-mode-contract");
                    } else {
                        match unquote_yaml_scalar_strict(val) {
                            Ok(cache_mode) => current_job.cache_mode = Some(cache_mode),
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    }
                }
                "env" if allow_job_env => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        job_section = JobNestedSection::Env;
                    }
                }
                "needs" if mode == JobParseMode::AllJobsEnvAudit => {
                    if val.is_empty() {
                        job_section = JobNestedSection::Needs;
                    } else if val.starts_with('[') {
                        match parse_yaml_flow_string_list(val) {
                            Ok(list) => current_job.needs = list,
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    } else {
                        match unquote_yaml_scalar_strict(val) {
                            Ok(single) => current_job.needs.push(single),
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    }
                }
                "outputs" if mode == JobParseMode::AllJobsEnvAudit => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        job_section = JobNestedSection::Outputs;
                    }
                }
                "strategy" if mode == JobParseMode::AllJobsEnvAudit => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        job_section = JobNestedSection::Strategy;
                    }
                }
                "container" if mode == JobParseMode::AllJobsEnvAudit => {
                    if !val.is_empty() {
                        match unquote_yaml_scalar_strict(val) {
                            Ok(image) => current_job.container_images.push(image),
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    } else {
                        job_section = JobNestedSection::Container;
                    }
                }
                "services" if mode == JobParseMode::AllJobsEnvAudit => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        job_section = JobNestedSection::Services;
                    }
                }
                "steps" => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        job_section = JobNestedSection::Steps;
                    }
                }
                _ => record_err(&mut current_job_err, "unsupported-hygiene-job-property"),
            }
            continue;
        }
        match job_section {
            JobNestedSection::Permissions => {
                if indent != 6 {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                    continue;
                }
                match parse_yaml_kv_strict(trimmed) {
                    Ok(Some((k, v))) => match unquote_yaml_scalar_strict(v) {
                        Ok(val) => {
                            if current_job.permissions.insert(k, val).is_some() {
                                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                            }
                        }
                        Err(err) => record_err(&mut current_job_err, &err),
                    },
                    Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                    Err(err) => record_err(&mut current_job_err, &err),
                }
                continue;
            }
            JobNestedSection::None => {
                record_err(&mut current_job_err, "malformed-workflow-yaml");
                continue;
            }
            JobNestedSection::Outputs => {
                if indent != 6 {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                    continue;
                }
                match parse_yaml_kv_strict(trimmed) {
                    Ok(Some((k, v))) => match unquote_yaml_scalar_strict(v) {
                        Ok(val) if !val.is_empty() => {
                            if current_job.outputs.insert(k, val).is_some() {
                                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                            }
                        }
                        Ok(_) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                        Err(err) => record_err(&mut current_job_err, &err),
                    },
                    Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                    Err(err) => record_err(&mut current_job_err, &err),
                }
                continue;
            }
            JobNestedSection::Env => {
                if indent != 6 {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                    continue;
                }
                match parse_yaml_kv_strict(trimmed) {
                    Ok(Some((k, v))) => match unquote_yaml_scalar_strict(v) {
                        Ok(val) => {
                            if current_job.env.insert(k, val).is_some() {
                                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                            }
                        }
                        Err(err) => record_err(&mut current_job_err, &err),
                    },
                    Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                    Err(err) => record_err(&mut current_job_err, &err),
                }
                continue;
            }
            JobNestedSection::Needs => {
                if indent != 6 {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                } else if let Some(rest) = trimmed.strip_prefix("- ") {
                    match unquote_yaml_scalar_strict(rest) {
                        Ok(dep) if !dep.is_empty() => current_job.needs.push(dep),
                        Ok(_) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                        Err(err) => record_err(&mut current_job_err, &err),
                    }
                } else {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                }
                continue;
            }
            JobNestedSection::Strategy
            | JobNestedSection::StrategyMatrix
            | JobNestedSection::StrategyMatrixInclude => {
                if indent == 6 {
                    job_section = JobNestedSection::Strategy;
                    match parse_yaml_kv_strict(trimmed) {
                        Ok(Some((k, v))) => match k.as_str() {
                            "fail-fast" => match unquote_yaml_scalar_strict(v) {
                                Ok(flag) => {
                                    if current_job.strategy_fail_fast.replace(flag).is_some() {
                                        record_err(
                                            &mut current_job_err,
                                            "duplicate-workflow-yaml-key",
                                        );
                                    }
                                }
                                Err(err) => record_err(&mut current_job_err, &err),
                            },
                            "max-parallel"
                                if current_job_id == MUTATION_SHARDS_MAX_PARALLEL_JOB_ID =>
                            {
                                match unquote_yaml_scalar_strict(v) {
                                    Ok(expr) => {
                                        if parse_pinned_mutation_shards_max_parallel_expr(&expr)
                                            .is_none()
                                        {
                                            record_err(
                                                &mut current_job_err,
                                                "unsupported-workflow-yaml",
                                            );
                                        } else if current_job
                                            .strategy_max_parallel
                                            .replace(expr)
                                            .is_some()
                                        {
                                            record_err(
                                                &mut current_job_err,
                                                "duplicate-workflow-yaml-key",
                                            );
                                        }
                                    }
                                    Err(err) => record_err(&mut current_job_err, &err),
                                }
                            }
                            "matrix" => {
                                if !v.is_empty() {
                                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                                } else {
                                    job_section = JobNestedSection::StrategyMatrix;
                                }
                            }
                            _ => record_err(&mut current_job_err, "unsupported-workflow-yaml"),
                        },
                        Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                        Err(err) => record_err(&mut current_job_err, &err),
                    }
                } else if indent == 8
                    && matches!(
                        job_section,
                        JobNestedSection::StrategyMatrix | JobNestedSection::StrategyMatrixInclude
                    )
                {
                    job_section = JobNestedSection::StrategyMatrix;
                    match parse_yaml_kv_strict(trimmed) {
                        Ok(Some((k, v))) => {
                            if !seen_matrix_keys.insert(k.clone()) {
                                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                            } else if k == "include" {
                                if !v.is_empty() {
                                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                                } else {
                                    current_job.has_matrix_include = true;
                                    job_section = JobNestedSection::StrategyMatrixInclude;
                                }
                            } else if v.is_empty() {
                                record_err(&mut current_job_err, "malformed-workflow-yaml");
                            } else {
                                match unquote_yaml_scalar_strict(v) {
                                    Ok(val) => {
                                        current_job.matrix_axes.insert(k, val);
                                    }
                                    Err(err) => record_err(&mut current_job_err, &err),
                                }
                            }
                        }
                        Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                        Err(err) => record_err(&mut current_job_err, &err),
                    }
                } else if job_section == JobNestedSection::StrategyMatrixInclude && indent == 10 {
                    if let Some(rest) = trimmed.strip_prefix("- ") {
                        current_job.matrix_include.push(BTreeMap::new());
                        match parse_yaml_kv_strict(rest) {
                            Ok(Some((k, v))) => match unquote_yaml_scalar_strict(v) {
                                Ok(val) => {
                                    if let Some(entry) = current_job.matrix_include.last_mut() {
                                        entry.insert(k, val);
                                    }
                                }
                                Err(err) => record_err(&mut current_job_err, &err),
                            },
                            Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
                    } else {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    }
                } else if job_section == JobNestedSection::StrategyMatrixInclude && indent == 12 {
                    match parse_yaml_kv_strict(trimmed) {
                        Ok(Some((k, v))) => match unquote_yaml_scalar_strict(v) {
                            Ok(val) => {
                                if let Some(entry) = current_job.matrix_include.last_mut() {
                                    if entry.insert(k, val).is_some() {
                                        record_err(
                                            &mut current_job_err,
                                            "duplicate-workflow-yaml-key",
                                        );
                                    }
                                } else {
                                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                                }
                            }
                            Err(err) => record_err(&mut current_job_err, &err),
                        },
                        Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                        Err(err) => record_err(&mut current_job_err, &err),
                    }
                } else {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                }
                continue;
            }
            JobNestedSection::Container => {
                if let Err(err) = parse_container_object_line(
                    indent,
                    6,
                    trimmed,
                    &mut container_sub,
                    &mut seen_container_keys,
                    &mut seen_container_sub_keys,
                    &mut current_job.container_images,
                ) {
                    record_err(&mut current_job_err, &err);
                }
                continue;
            }
            JobNestedSection::Services => {
                if indent == 6 {
                    in_service = false;
                    container_sub = ContainerSubSection::None;
                    seen_container_keys.clear();
                    seen_container_sub_keys.clear();
                    match parse_yaml_kv_strict(trimmed) {
                        Ok(Some((svc_id, val))) => {
                            if !val.is_empty() {
                                record_err(&mut current_job_err, "malformed-workflow-yaml");
                            } else if !seen_service_ids.insert(svc_id) {
                                record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                            } else {
                                in_service = true;
                            }
                        }
                        Ok(None) => record_err(&mut current_job_err, "malformed-workflow-yaml"),
                        Err(err) => record_err(&mut current_job_err, &err),
                    }
                } else if !in_service {
                    record_err(&mut current_job_err, "malformed-workflow-yaml");
                } else if let Err(err) = parse_container_object_line(
                    indent,
                    8,
                    trimmed,
                    &mut container_sub,
                    &mut seen_container_keys,
                    &mut seen_container_sub_keys,
                    &mut current_job.container_images,
                ) {
                    record_err(&mut current_job_err, &err);
                }
                continue;
            }
            JobNestedSection::Steps => {}
        }
        let (eff_indent, body) = if indent == 6 && trimmed == "-" {
            current_job.steps.push(WorkflowStep::default());
            seen_step_keys.clear();
            step_section = StepNestedSection::None;
            continue;
        } else if indent == 6
            && let Some(rest) = trimmed.strip_prefix("- ")
        {
            current_job.steps.push(WorkflowStep::default());
            seen_step_keys.clear();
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
                "id" => match unquote_yaml_scalar_strict(val) {
                    Ok(id) => step.id = Some(id),
                    Err(err) => record_err(&mut current_job_err, &err),
                },
                "shell" if mode == JobParseMode::AllJobsEnvAudit => {
                    match unquote_yaml_scalar_strict(val) {
                        Ok(sh) => step.shell = Some(sh),
                        Err(err) => record_err(&mut current_job_err, &err),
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
                    if is_yaml_folded_block_scalar(v) {
                        record_err(&mut current_job_err, "unsupported-workflow-yaml");
                    } else if is_yaml_literal_block_scalar(v) {
                        if step.with.insert(k.clone(), String::new()).is_some() {
                            record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                        } else {
                            in_step_with_block = Some(k);
                            with_block_base_indent = None;
                        }
                    } else if v.starts_with('|') {
                        record_err(&mut current_job_err, "unsupported-workflow-yaml");
                    } else {
                        match unquote_yaml_scalar_strict(v) {
                            Ok(val) => {
                                if step.with.insert(k, val).is_some() {
                                    record_err(&mut current_job_err, "duplicate-workflow-yaml-key");
                                }
                            }
                            Err(err) => record_err(&mut current_job_err, &err),
                        }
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
        in_job,
        current_job_id,
        current_job,
        current_job_err,
        &mut jobs_out,
    );
    Ok(jobs_out)
}

pub(super) fn is_failure_suppressed_flag(val: Option<&str>) -> bool {
    val.is_some_and(|v| !v.eq_ignore_ascii_case("false"))
}

fn is_allowed_pr_job_condition(val: Option<&str>) -> bool {
    val.is_none_or(|v| v == "github.event_name == 'pull_request'")
}

const PINNED_CHECKOUT_ACTION: &str = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683";
pub(super) const PINNED_CACHE_RESTORE_ACTION: &str =
    "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9";
pub(super) const PINNED_CACHE_SAVE_ACTION: &str =
    "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9";
pub(super) const PINNED_CACHE_RESTORE_IF: &str = "github.event_name != 'schedule'";
const PINNED_CACHE_SAVE_IF_PREFIX: &str =
    "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.";
const PINNED_CACHE_SAVE_IF_SUFFIX: &str = ".outputs.cache-hit != 'true'";
pub(super) const LOCAL_TREE_HYGIENE_CMD: &str =
    "cargo xtask hygiene --rules-file ci/hygiene-rules.toml";

pub(super) fn find_env_var_for_expr<'a>(
    env: &'a BTreeMap<String, String>,
    expr: &str,
) -> Option<&'a str> {
    let expected = format!("${{{{ {expr} }}}}");
    env.iter()
        .find(|(_, v)| v.as_str() == expected)
        .map(|(k, _)| k.as_str())
}

pub(super) fn is_valid_shell_ident(ident: &str) -> bool {
    let mut bytes = ident.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_step_id(ident: &str) -> bool {
    let mut bytes = ident.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(super) fn step_is_pinned_checkout(step: &WorkflowStep, required_ref: Option<&str>) -> bool {
    if step.id.is_some()
        || step.uses.as_deref() != Some(PINNED_CHECKOUT_ACTION)
        || step.if_expr.is_some()
        || step.shell.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.run.is_some()
        || !step.env.is_empty()
        || step.with.get("persist-credentials").map(String::as_str) != Some("false")
        || step.with.get("fetch-depth").map(String::as_str) != Some("0")
    {
        return false;
    }
    match required_ref {
        Some(expected_ref) => {
            step.with.len() == 3 && step.with.get("ref").map(String::as_str) == Some(expected_ref)
        }
        None => step.with.len() == 2,
    }
}

pub(super) fn step_is_pinned_cache_restore(
    step: &WorkflowStep,
    expected_id: &str,
    expected_path: &str,
    expected_key: &str,
) -> bool {
    step.id.as_deref() == Some(expected_id)
        && step.uses.as_deref() == Some(PINNED_CACHE_RESTORE_ACTION)
        && step.if_expr.as_deref() == Some(PINNED_CACHE_RESTORE_IF)
        && step.shell.is_none()
        && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.run.is_none()
        && step.env.is_empty()
        && step.has_with
        && step.with.len() == 2
        && step.with.get("path").map(String::as_str) == Some(expected_path)
        && step.with.get("key").map(String::as_str) == Some(expected_key)
}

pub(super) fn step_is_pinned_cache_save(
    step: &WorkflowStep,
    restore_step_id: &str,
    expected_path: &str,
    expected_key: &str,
) -> bool {
    let expected_if =
        format!("{PINNED_CACHE_SAVE_IF_PREFIX}{restore_step_id}{PINNED_CACHE_SAVE_IF_SUFFIX}");
    step.id.is_none()
        && step.uses.as_deref() == Some(PINNED_CACHE_SAVE_ACTION)
        && step.if_expr.as_deref() == Some(expected_if.as_str())
        && step.shell.is_none()
        && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.run.is_none()
        && step.env.is_empty()
        && step.has_with
        && step.with.len() == 2
        && step.with.get("path").map(String::as_str) == Some(expected_path)
        && step.with.get("key").map(String::as_str) == Some(expected_key)
}

fn step_is_allowed_cache_restore_condition(step: &WorkflowStep) -> bool {
    // Exact 40-hex commit SHA pinning for every `actions/cache/restore@*` step is enforced by
    // `validate_workflow_action_pinning` (and exact pinned SHA by `step_is_pinned_cache_restore`),
    // so this predicate validates the restore-step identity and `if:` condition contract.
    step.id.as_deref().is_some_and(is_valid_step_id)
        && step
            .uses
            .as_deref()
            .is_some_and(|uses| uses.starts_with("actions/cache/restore@"))
        && step.if_expr.as_deref() == Some(PINNED_CACHE_RESTORE_IF)
        && step.shell.is_none()
        && step.run.is_none()
        && step.env.is_empty()
}

fn step_is_allowed_cache_miss_save_condition(step: &WorkflowStep) -> bool {
    let Some(if_expr) = step.if_expr.as_deref() else {
        return false;
    };
    let Some(rest) = if_expr.strip_prefix(PINNED_CACHE_SAVE_IF_PREFIX) else {
        return false;
    };
    let Some(step_id) = rest.strip_suffix(PINNED_CACHE_SAVE_IF_SUFFIX) else {
        return false;
    };
    step.id.is_none()
        && step.uses.as_deref() == Some(PINNED_CACHE_SAVE_ACTION)
        && step.shell.is_none()
        && step.run.is_none()
        && step.env.is_empty()
        && !step_id.is_empty()
        && step_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(super) fn step_is_exact_pre_cargo_action(step: &WorkflowStep, pre_cargo_action: &str) -> bool {
    step.id.is_none()
        && step.uses.as_deref() == Some(pre_cargo_action)
        && step.if_expr.is_none()
        && step.shell.is_none()
        && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.run.is_none()
        && !step.has_with
        && step.with.is_empty()
        && step.env.is_empty()
}

fn job_enforces_pr_tree_neutrality(
    job: &WorkflowJob,
    pre_cargo_action: &str,
    tree_contract: &PrTreeNeutralityContract,
) -> bool {
    let [
        base_checkout,
        verify_cargo,
        build_scanner,
        candidate_checkout,
        run_hygiene,
    ] = job.steps.as_slice()
    else {
        return false;
    };
    let expected_base_ref = format!("${{{{ {} }}}}", tree_contract.base_revision_source);
    if !step_is_pinned_checkout(base_checkout, Some(&expected_base_ref))
        || !step_is_exact_pre_cargo_action(verify_cargo, pre_cargo_action)
    {
        return false;
    }
    let Some(build_step_id) = step_builds_base_tree_scanner(build_scanner, tree_contract) else {
        return false;
    };
    step_is_pinned_checkout(candidate_checkout, None)
        && step_enforces_tree_and_range_gate(run_hygiene, tree_contract, build_step_id)
}

fn job_enforces_pr_metadata_neutrality(
    job: &WorkflowJob,
    pre_cargo_action: &str,
    meta_contract: &PrMetadataNeutralityContract,
) -> bool {
    let [base_checkout, verify_cargo, run_metadata] = job.steps.as_slice() else {
        return false;
    };
    let expected_base_ref = format!("${{{{ {} }}}}", meta_contract.base_revision_source);
    step_is_pinned_checkout(base_checkout, Some(&expected_base_ref))
        && step_is_exact_pre_cargo_action(verify_cargo, pre_cargo_action)
        && step_enforces_metadata_gate(run_metadata, meta_contract)
}

#[derive(Debug, PartialEq, Eq)]
struct PrTreeNeutralityContract {
    status_context: String,
    base_revision_source: String,
    build_joined: String,
    tree_shell_invoke: String,
    range_shell_invoke: String,
    neutral_dir: String,
}

#[derive(Debug, PartialEq, Eq)]
struct PrMetadataNeutralityContract {
    status_context: String,
    base_revision_source: String,
    build_joined: String,
    shell_invoke: String,
    neutral_dir: String,
}

fn step_builds_base_tree_scanner<'a>(
    step: &'a WorkflowStep,
    contract: &PrTreeNeutralityContract,
) -> Option<&'a str> {
    if step.uses.is_some()
        || step.if_expr.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.env.len() != 1
    {
        return None;
    }
    let step_id = step.id.as_deref()?;
    if !is_valid_step_id(step_id) {
        return None;
    }
    let base_var = find_env_var_for_expr(&step.env, &contract.base_revision_source)?;
    if !is_valid_shell_ident(base_var) {
        return None;
    }
    let script = step.run.as_deref()?;
    let lines = parse_exact_logical_shell_lines(script).ok()?;
    let expected = [
        "set -euo pipefail".to_owned(),
        format!("printf '%s' \"${{{base_var}}}\" | grep -Eq '^[0-9a-f]{{40}}$'"),
        "git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")".to_owned(),
        "test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"".to_owned(),
        format!("test \"$(\"${{git_safe[@]}}\" rev-parse HEAD)\" = \"${{{base_var}}}\""),
        "test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"".to_owned(),
        "test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"".to_owned(),
        "base_work=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-base-neutrality.XXXXXX\")\""
            .to_owned(),
        "xtask_target_dir=\"${base_work}/target\"".to_owned(),
        "cp -- \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\" \"${base_work}/hygiene-rules.toml\""
            .to_owned(),
        "base_rules=\"$(realpath \"${base_work}/hygiene-rules.toml\")\"".to_owned(),
        contract.build_joined.clone(),
        "xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"".to_owned(),
        "printf 'base_work=%s\\n' \"${base_work}\" >> \"${GITHUB_OUTPUT}\"".to_owned(),
        "printf 'base_rules=%s\\n' \"${base_rules}\" >> \"${GITHUB_OUTPUT}\"".to_owned(),
        "printf 'xtask_bin=%s\\n' \"${xtask_bin}\" >> \"${GITHUB_OUTPUT}\"".to_owned(),
    ];
    (lines == expected).then_some(step_id)
}

fn step_enforces_tree_and_range_gate(
    step: &WorkflowStep,
    contract: &PrTreeNeutralityContract,
    build_step_id: &str,
) -> bool {
    if step.id.is_some()
        || step.uses.is_some()
        || step.if_expr.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.env.len() != 5
    {
        return false;
    }
    let work_expr = format!("steps.{build_step_id}.outputs.base_work");
    let rules_expr = format!("steps.{build_step_id}.outputs.base_rules");
    let bin_expr = format!("steps.{build_step_id}.outputs.xtask_bin");
    let Some(base_var) = find_env_var_for_expr(&step.env, &contract.base_revision_source) else {
        return false;
    };
    let Some(head_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.head.sha")
    else {
        return false;
    };
    let Some(work_var) = find_env_var_for_expr(&step.env, &work_expr) else {
        return false;
    };
    let Some(rules_var) = find_env_var_for_expr(&step.env, &rules_expr) else {
        return false;
    };
    let Some(bin_var) = find_env_var_for_expr(&step.env, &bin_expr) else {
        return false;
    };
    if !is_valid_shell_ident(base_var)
        || !is_valid_shell_ident(head_var)
        || !is_valid_shell_ident(work_var)
        || !is_valid_shell_ident(rules_var)
        || !is_valid_shell_ident(bin_var)
    {
        return false;
    }
    let Some(script) = step.run.as_deref() else {
        return false;
    };
    let Ok(lines) = parse_exact_logical_shell_lines(script) else {
        return false;
    };
    let expected = [
        "set -euo pipefail".to_owned(),
        format!("trap 'rm -rf \"${{{work_var}}}\"' EXIT"),
        format!("printf '%s' \"${{{base_var}}}\" | grep -Eq '^[0-9a-f]{{40}}$'"),
        format!("printf '%s' \"${{{head_var}}}\" | grep -Eq '^[0-9a-f]{{40}}$'"),
        format!("test -n \"${{{work_var}}}\""),
        format!("xtask_bin=\"${{{bin_var}}}\""),
        format!("base_rules=\"${{{rules_var}}}\""),
        "test -x \"${xtask_bin}\"".to_owned(),
        "test ! -L \"${base_rules}\"".to_owned(),
        "test -f \"${base_rules}\"".to_owned(),
        "git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")".to_owned(),
        "test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"".to_owned(),
        format!("\"${{git_safe[@]}}\" rev-parse --verify \"${{{base_var}}}^{{commit}}\" >/dev/null"),
        format!("\"${{git_safe[@]}}\" rev-parse --verify \"${{{head_var}}}^{{commit}}\" >/dev/null"),
        format!("(cd {} && {})", contract.neutral_dir, contract.tree_shell_invoke),
        format!(
            "(cd {} && {} \"${{{base_var}}}..${{{head_var}}}\")",
            contract.neutral_dir, contract.range_shell_invoke
        ),
    ];
    lines == expected
}

fn step_enforces_metadata_gate(
    step: &WorkflowStep,
    contract: &PrMetadataNeutralityContract,
) -> bool {
    if step.id.is_some()
        || step.uses.is_some()
        || step.if_expr.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.env.len() != 3
    {
        return false;
    }
    let Some(base_var) = find_env_var_for_expr(&step.env, &contract.base_revision_source) else {
        return false;
    };
    let Some(title_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.title")
    else {
        return false;
    };
    let Some(body_var) = find_env_var_for_expr(&step.env, "github.event.pull_request.body") else {
        return false;
    };
    if !is_valid_shell_ident(base_var)
        || !is_valid_shell_ident(title_var)
        || !is_valid_shell_ident(body_var)
    {
        return false;
    }
    let Some(script) = step.run.as_deref() else {
        return false;
    };
    let Ok(lines) = parse_exact_logical_shell_lines(script) else {
        return false;
    };
    let expected = [
        "set -euo pipefail".to_owned(),
        format!("printf '%s' \"${{{base_var}}}\" | grep -Eq '^[0-9a-f]{{40}}$'"),
        format!(
            "test \"$(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${{GITHUB_WORKSPACE}}\" rev-parse HEAD)\" = \"${{{base_var}}}\""
        ),
        "test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"".to_owned(),
        "test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"".to_owned(),
        "base_rules=\"$(realpath \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\")\"".to_owned(),
        "xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-metadata.XXXXXX\")\""
            .to_owned(),
        "trap 'rm -rf \"${xtask_target_dir}\"' EXIT".to_owned(),
        contract.build_joined.clone(),
        "xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"".to_owned(),
        format!(
            "printf '%s\\n%s\\n' \"${{{title_var}}}\" \"${{{body_var}}}\" | (cd {} && {})",
            contract.neutral_dir, contract.shell_invoke
        ),
    ];
    lines == expected
}

pub(super) fn parse_exact_logical_shell_lines(script: &str) -> Result<Vec<String>, ()> {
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
    Ok(logical_lines)
}

/// Validate and materialize the declared `[gates.custody_seal_gate].command` argv template by
/// substituting the declared `binary_placeholder` and `workspace_placeholder`.
pub(crate) fn materialize_custody_seal_command(
    command_template: &[String],
    binary_placeholder: &str,
    workspace_placeholder: &str,
    binary_value: &str,
    workspace_value: &str,
) -> Result<Vec<String>, String> {
    if binary_placeholder != "${xtask_bin}"
        || workspace_placeholder != "${GITHUB_WORKSPACE}"
        || command_template.len() != 4
        || command_template[0] != binary_placeholder
        || command_template[1] != "policy-check"
        || command_template[2] != "--root"
        || command_template[3] != workspace_placeholder
    {
        return Err("invalid-custody-seal-gate-contract".to_owned());
    }
    Ok(vec![
        binary_value.to_owned(),
        command_template[1].clone(),
        command_template[2].clone(),
        workspace_value.to_owned(),
    ])
}

fn render_xtask_build_command(
    build_template: &[String],
    target_dir_placeholder: &str,
    invalid_err: &str,
) -> Result<String, String> {
    if target_dir_placeholder != "${xtask_target_dir}"
        || build_template
            != [
                "cargo",
                "build",
                "--locked",
                "--profile",
                "dev",
                "--target-dir",
                target_dir_placeholder,
                "--package",
                "xtask",
                "--bin",
                "xtask",
            ]
    {
        return Err(invalid_err.to_owned());
    }
    Ok(format!(
        "cargo build --locked --profile dev --target-dir \"{target_dir_placeholder}\" --package xtask --bin xtask"
    ))
}

fn validate_neutral_working_directory(neutral_dir: &str, invalid_err: &str) -> Result<(), String> {
    if !neutral_dir.starts_with('/')
        || neutral_dir.ends_with('/')
        || !neutral_dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        || neutral_dir
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(invalid_err.to_owned());
    }
    Ok(())
}

fn validate_workflow_env_map(env: &BTreeMap<String, String>) -> Result<(), String> {
    for (key, val) in env {
        let upper = key.to_ascii_uppercase();
        if super::cargo_config::is_rustc_override_env_var(&upper) {
            return Err("uninspected-workflow-rustc-override".to_owned());
        }
        if matches!(
            upper.as_str(),
            "CARGO_HOME"
                | "RUSTUP_HOME"
                | "RUSTUP_TOOLCHAIN"
                | "CARGO_TARGET_DIR"
                | "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
                | "DYLD_LIBRARY_PATH"
                | "BASH_ENV"
                | "PATH"
        ) {
            return Err(format!("forbidden-workflow-env: {key}"));
        }
        super::cargo_config::validate_ambient_cargo_env_os([(
            std::ffi::OsStr::new(key),
            std::ffi::OsStr::new(val),
        )])?;
    }
    Ok(())
}

fn validate_workflow_jobs_env(yaml: &str) -> Result<(), String> {
    for (_, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit)? {
        if let Some(err) = job_err {
            return Err(err);
        }
        validate_workflow_env_map(&job.env)?;
        for step in &job.steps {
            validate_workflow_env_map(&step.env)?;
        }
    }
    Ok(())
}

/// Returns `true` when `raw` is a literal OCI container image reference pinned to a 64-character
/// lowercase `sha256` digest with no shell or GitHub Actions expression interpolations.
fn is_digest_pinned_image_ref(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((name, digest_part)) = trimmed.rsplit_once('@') else {
        return false;
    };
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.starts_with(':')
        || name.ends_with(':')
        || !name.bytes().any(|b| b.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
    {
        return false;
    }
    let Some(hex) = digest_part.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_workflow_top_level_env(yaml: &str) -> Result<BTreeMap<String, String>, String> {
    let mut env = BTreeMap::new();
    let mut in_env = false;
    for raw_line in yaml.lines() {
        reject_yaml_line_hazards(raw_line)?;
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        let trimmed = strip_comment_outside_quotes(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if indent == 0 {
            in_env = matches!(
                parse_yaml_kv_strict(trimmed)?,
                Some((ref key, val)) if key == "env" && val.is_empty()
            );
            continue;
        }
        if in_env && indent == 2 {
            let Some((k, v)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            let val = unquote_yaml_scalar_strict(v)?;
            env.insert(k, val);
        }
    }
    Ok(env)
}

fn strip_matching_shell_quotes(token: &str) -> &str {
    if let Some(inner) = token.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner
    } else if let Some(inner) = token.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner
    } else {
        token
    }
}

fn extract_pure_shell_var_name(token: &str) -> Option<&str> {
    let unquoted = strip_matching_shell_quotes(token.trim());
    let name = if let Some(rest) = unquoted.strip_prefix("${") {
        rest.strip_suffix('}')?
    } else {
        unquoted.strip_prefix('$')?
    };
    let mut bytes = name.bytes();
    let first = bytes.next()?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    if bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some(name)
    } else {
        None
    }
}

fn extract_matrix_expression_key(expr: &str) -> Option<&str> {
    let inner = expr.trim().strip_prefix("${{")?.strip_suffix("}}")?.trim();
    let key = inner.strip_prefix("matrix.")?;
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(key)
    } else {
        None
    }
}

fn validate_matrix_or_literal_image_ref(raw: &str, job: &WorkflowJob) -> Result<(), String> {
    let trimmed = raw.trim();
    if let Some(matrix_key) = extract_matrix_expression_key(trimmed) {
        let mut saw_any = false;
        if job.has_matrix_include {
            if job.matrix_include.is_empty() {
                return Err("unpinned-workflow-container-image".to_owned());
            }
            for entry in &job.matrix_include {
                let Some(val) = entry.get(matrix_key) else {
                    return Err("unpinned-workflow-container-image".to_owned());
                };
                if !is_digest_pinned_image_ref(val) {
                    return Err("unpinned-workflow-container-image".to_owned());
                }
                saw_any = true;
            }
        }
        if let Some(axis_raw) = job.matrix_axes.get(matrix_key) {
            let values = parse_yaml_flow_string_list(axis_raw)
                .map_err(|_| "unpinned-workflow-container-image".to_owned())?;
            if values.is_empty() {
                return Err("unpinned-workflow-container-image".to_owned());
            }
            for val in values {
                if !is_digest_pinned_image_ref(&val) {
                    return Err("unpinned-workflow-container-image".to_owned());
                }
                saw_any = true;
            }
        }
        if saw_any {
            return Ok(());
        }
        return Err("unpinned-workflow-container-image".to_owned());
    }
    if is_digest_pinned_image_ref(trimmed) {
        Ok(())
    } else {
        Err("unpinned-workflow-container-image".to_owned())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ShellVarMutationSummary {
    has_opaque_var_mutator: bool,
    mutated_vars: BTreeSet<String>,
}

fn is_valid_shell_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn extract_shell_assignment_var_name(word: &str) -> Option<&str> {
    let (raw_lhs, _) = word.split_once('=')?;
    let lhs = raw_lhs.strip_suffix('+').unwrap_or(raw_lhs);
    let base = if let Some((name, rest)) = lhs.split_once('[') {
        if !rest.ends_with(']') {
            return None;
        }
        name
    } else {
        lhs
    };
    is_valid_shell_var_name(base).then_some(base)
}

fn record_shell_var_target(raw: &str, summary: &mut ShellVarMutationSummary) {
    let trimmed = strip_matching_shell_quotes(raw.trim());
    if let Some(var) = extract_shell_assignment_var_name(trimmed) {
        summary.mutated_vars.insert(var.to_owned());
        return;
    }
    let base = if let Some((name, rest)) = trimmed.split_once('[') {
        if rest.ends_with(']') { name } else { trimmed }
    } else {
        trimmed
    };
    if is_valid_shell_var_name(base) {
        summary.mutated_vars.insert(base.to_owned());
    } else if trimmed.contains('$') {
        summary.has_opaque_var_mutator = true;
    }
}

fn scan_raw_script_var_mutations(script: &str, summary: &mut ShellVarMutationSummary) {
    // Detect `${VAR=...}` and `${VAR:=...}` parameter-expansion assignments.
    for segment in script.split("${").skip(1) {
        let name_len = segment
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let (candidate, rest) = segment.split_at(name_len);
        if (rest.starts_with('=') || rest.starts_with(":=")) && is_valid_shell_var_name(candidate) {
            summary.mutated_vars.insert(candidate.to_owned());
        }
    }

    // Conservatively mark any shell variable referenced inside `(( ... ))` arithmetic contexts
    // (including `$(( ... ))`) as mutated: container image references are never arithmetic values.
    for segment in script.split("((").skip(1) {
        let expr = segment.split("))").next().unwrap_or(segment);
        for token in expr.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if is_valid_shell_var_name(token) {
                summary.mutated_vars.insert(token.to_owned());
            }
        }
    }
}

fn collect_shell_script_var_mutations(
    script: &str,
    commands: &[Vec<String>],
) -> ShellVarMutationSummary {
    let mut summary = ShellVarMutationSummary::default();
    scan_raw_script_var_mutations(script, &mut summary);

    for words in commands {
        let mut iter = words.iter().peekable();
        while let Some(&word) = iter.peek() {
            let w = word.as_str();
            if let Some(var) = extract_shell_assignment_var_name(w) {
                summary.mutated_vars.insert(var.to_owned());
                let _ = iter.next();
                continue;
            }
            if matches!(
                w,
                "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "!" | "time"
            ) {
                let _ = iter.next();
                continue;
            }
            break;
        }
        let Some(head_raw) = iter.next() else {
            continue;
        };
        let head = strip_matching_shell_quotes(head_raw.as_str())
            .rsplit('/')
            .next()
            .unwrap_or("");
        match head {
            "eval" | "source" | "." => {
                summary.has_opaque_var_mutator = true;
            }
            "export" | "readonly" | "local" | "declare" | "typeset" | "unset" => {
                let check_nameref = matches!(head, "declare" | "typeset" | "local");
                let mut end_opts = false;
                for arg in iter {
                    let a = arg.as_str();
                    if a == "--" {
                        end_opts = true;
                        continue;
                    }
                    if !end_opts && (a.starts_with('-') || a.starts_with('+')) {
                        if check_nameref && a.contains('n') {
                            summary.has_opaque_var_mutator = true;
                        }
                        continue;
                    }
                    record_shell_var_target(a, &mut summary);
                }
            }
            "read" | "mapfile" | "readarray" => {
                let is_read = head == "read";
                let value_flags: &[&str] = if is_read {
                    &["-d", "-i", "-n", "-N", "-p", "-t", "-u"]
                } else {
                    &["-d", "-n", "-O", "-s", "-u", "-C", "-c"]
                };
                let mut end_opts = false;
                let mut saw_var = false;
                while let Some(arg) = iter.next() {
                    let a = arg.as_str();
                    if a == "--" {
                        end_opts = true;
                        continue;
                    }
                    if !end_opts && a.starts_with('-') {
                        if value_flags.contains(&a) {
                            let _ = iter.next();
                        }
                        continue;
                    }
                    record_shell_var_target(a, &mut summary);
                    saw_var = true;
                }
                if !saw_var {
                    summary
                        .mutated_vars
                        .insert(if is_read { "REPLY" } else { "MAPFILE" }.to_owned());
                }
            }
            "printf" => {
                while let Some(arg) = iter.next() {
                    let a = arg.as_str();
                    if a == "--" {
                        break;
                    }
                    if a == "-v" {
                        if let Some(target) = iter.next() {
                            record_shell_var_target(target, &mut summary);
                        }
                    } else if let Some(target) = a.strip_prefix("-v") {
                        record_shell_var_target(target, &mut summary);
                    } else if !a.starts_with('-') {
                        break;
                    }
                }
            }
            "for" | "select" => {
                if let Some(loop_var) = iter.next() {
                    record_shell_var_target(loop_var, &mut summary);
                }
            }
            "getopts" => {
                let _ = iter.next(); // optstring
                if let Some(opt_var) = iter.next() {
                    record_shell_var_target(opt_var, &mut summary);
                }
            }
            "env" => {
                while let Some(arg) = iter.next() {
                    let a = arg.as_str();
                    if a == "--" {
                        break;
                    }
                    if a == "-i" || a == "--ignore-environment" {
                        summary.has_opaque_var_mutator = true;
                        continue;
                    }
                    if a == "-u" || a == "--unset" {
                        if let Some(target) = iter.next() {
                            record_shell_var_target(target, &mut summary);
                        }
                        continue;
                    }
                    if let Some(target) = a.strip_prefix("--unset=") {
                        record_shell_var_target(target, &mut summary);
                        continue;
                    }
                    if ["-C", "--chdir", "-P"].contains(&a) {
                        let _ = iter.next();
                        continue;
                    }
                    if let Some(var) = extract_shell_assignment_var_name(a) {
                        summary.mutated_vars.insert(var.to_owned());
                        continue;
                    }
                    if !a.starts_with('-') {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    summary
}

fn resolve_and_validate_shell_image_token(
    token: &str,
    workflow_env: &BTreeMap<String, String>,
    job: &WorkflowJob,
    step_env: &BTreeMap<String, String>,
    mutations: &ShellVarMutationSummary,
    prior_step_writes_github_env: bool,
) -> Result<(), String> {
    if let Some(var_name) = extract_pure_shell_var_name(token) {
        if mutations.has_opaque_var_mutator
            || mutations.mutated_vars.contains(var_name)
            || (prior_step_writes_github_env && !step_env.contains_key(var_name))
        {
            return Err("unpinned-workflow-container-image".to_owned());
        }
        let resolved = step_env
            .get(var_name)
            .or_else(|| job.env.get(var_name))
            .or_else(|| workflow_env.get(var_name))
            .ok_or_else(|| "unpinned-workflow-container-image".to_owned())?;
        return validate_matrix_or_literal_image_ref(resolved, job);
    }
    let unquoted = strip_matching_shell_quotes(token.trim());
    validate_matrix_or_literal_image_ref(unquoted, job)
}

/// Split a shell script into individual command word vectors, honoring backslash line
/// continuations, single/double quotes, comments outside quotes, and shell command separators.
fn split_shell_commands(script: &str) -> Vec<Vec<String>> {
    let mut joined = String::with_capacity(script.len());
    let chars: Vec<char> = script.chars().collect();
    let mut rest = chars.as_slice();
    while let Some((first, tail)) = rest.split_first() {
        if *first == '\\' {
            if let Some(after) = tail.strip_prefix(&['\n']) {
                rest = after;
                continue;
            }
            if let Some(after) = tail.strip_prefix(&['\r', '\n']) {
                rest = after;
                continue;
            }
        }
        joined.push(*first);
        rest = tail;
    }

    let mut commands: Vec<Vec<String>> = Vec::new();
    let mut current_cmd: Vec<String> = Vec::new();
    let mut current_word = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_comment = false;

    let push_word = |word: &mut String, cmd: &mut Vec<String>| {
        if !word.is_empty() {
            cmd.push(std::mem::take(word));
        }
    };
    let push_cmd = |word: &mut String, cmd: &mut Vec<String>, out: &mut Vec<Vec<String>>| {
        push_word(word, cmd);
        if !cmd.is_empty() {
            out.push(std::mem::take(cmd));
        }
    };

    let mut chars = joined.chars();
    while let Some(ch) = chars.next() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                push_cmd(&mut current_word, &mut current_cmd, &mut commands);
            }
            continue;
        }
        if in_single {
            current_word.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            current_word.push(ch);
            if ch == '\\' {
                if let Some(next_ch) = chars.next() {
                    current_word.push(next_ch);
                }
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '#' if current_word.is_empty() => {
                in_comment = true;
            }
            '\'' => {
                in_single = true;
                current_word.push(ch);
            }
            '"' => {
                in_double = true;
                current_word.push(ch);
            }
            '\\' => {
                if let Some(next_ch) = chars.next() {
                    current_word.push(next_ch);
                } else {
                    current_word.push(ch);
                }
            }
            ' ' | '\t' | '\r' => {
                push_word(&mut current_word, &mut current_cmd);
            }
            '\n' | ';' | '|' | '&' | '(' | ')' | '{' | '}' | '`' => {
                // Keep `${{ ... }}` intact inside a word when `{{` or `}}` follows `$`.
                if ch == '{' && current_word.ends_with('$') {
                    current_word.push(ch);
                    let mut depth = 1usize;
                    for inner in chars.by_ref() {
                        if inner == '{' {
                            depth += 1;
                        } else if inner == '}' {
                            depth -= 1;
                        }
                        current_word.push(inner);
                        if depth == 0 {
                            break;
                        }
                    }
                    continue;
                }
                push_cmd(&mut current_word, &mut current_cmd, &mut commands);
            }
            _ => {
                current_word.push(ch);
            }
        }
    }
    push_cmd(&mut current_word, &mut current_cmd, &mut commands);
    commands
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContainerFlagSpec {
    Bool,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContainerImageSubcommand {
    RunOrCreate,
    Pull,
}

fn is_shell_env_assignment(word: &str) -> bool {
    extract_shell_assignment_var_name(word).is_some()
}

fn is_container_tool_name(raw: &str) -> bool {
    let base = strip_matching_shell_quotes(raw.trim())
        .rsplit('/')
        .next()
        .unwrap_or("");
    matches!(
        base,
        "docker" | "podman" | "nerdctl" | "docker-compose" | "podman-compose"
    )
}

fn words_reference_container_tool(words: &[String], inspect_quoted_payloads: bool) -> bool {
    for word in words {
        let unquoted = strip_matching_shell_quotes(word.trim());
        if is_container_tool_name(unquoted) {
            return true;
        }
        if let Some((_, rhs)) = unquoted.split_once('=')
            && is_container_tool_name(rhs)
        {
            return true;
        }
        if inspect_quoted_payloads
            && unquoted
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '/' | '.'))
                .any(is_container_tool_name)
        {
            return true;
        }
    }
    false
}

fn script_has_double_quoted_container_cmd_subst(script: &str) -> bool {
    let mut chars = script.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_comment = false;
    let mut prev_sep = true;
    while let Some(ch) = chars.next() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                prev_sep = true;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev_sep = false;
            continue;
        }
        if ch == '\\' {
            let _ = chars.next();
            prev_sep = false;
            continue;
        }
        if !in_double {
            if ch == '#' && prev_sep {
                in_comment = true;
            } else if ch == '\'' {
                in_single = true;
            } else if ch == '"' {
                in_double = true;
            }
            prev_sep = matches!(ch, ' ' | '\t' | '\n' | ';');
            continue;
        }
        if ch == '"' {
            in_double = false;
            prev_sep = false;
            continue;
        }
        let inner = if ch == '$' && chars.peek() == Some(&'(') {
            let _ = chars.next();
            let mut buf = String::new();
            let mut depth = 1usize;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        buf.push(esc);
                    }
                    continue;
                }
                if c == '(' {
                    depth = depth.saturating_add(1);
                } else if c == ')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                buf.push(c);
            }
            Some(buf)
        } else if ch == '`' {
            let mut buf = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        buf.push(esc);
                    }
                    continue;
                }
                if c == '`' {
                    break;
                }
                buf.push(c);
            }
            Some(buf)
        } else {
            None
        };
        if let Some(subst) = inner
            && split_shell_commands(&subst)
                .iter()
                .any(|nested| words_reference_container_tool(nested, true))
        {
            return true;
        }
    }
    false
}

fn classify_container_global_long_flag(flag: &str) -> Option<ContainerFlagSpec> {
    match flag {
        "--debug" | "--tls" | "--tlsverify" => Some(ContainerFlagSpec::Bool),
        "--host" | "--context" | "--config" | "--log-level" | "--tlscacert" | "--tlscert"
        | "--tlskey" | "--namespace" | "--address" | "--cgroup-manager" | "--connection"
        | "--events-backend" | "--hooks-dir" | "--identity" | "--network-cmd-path" | "--root"
        | "--runroot" | "--runtime" | "--storage-driver" | "--storage-opt" | "--tmpdir"
        | "--url" => Some(ContainerFlagSpec::Value),
        _ => None,
    }
}

fn classify_container_global_short_flag(ch: char) -> Option<ContainerFlagSpec> {
    match ch {
        'D' => Some(ContainerFlagSpec::Bool),
        'H' | 'c' | 'l' | 'n' | 'r' => Some(ContainerFlagSpec::Value),
        _ => None,
    }
}

fn classify_container_run_long_flag(flag: &str) -> Option<ContainerFlagSpec> {
    match flag {
        "--detach"
        | "--disable-content-trust"
        | "--init"
        | "--interactive"
        | "--no-healthcheck"
        | "--oom-kill-disable"
        | "--privileged"
        | "--publish-all"
        | "--quiet"
        | "--read-only"
        | "--replace"
        | "--rm"
        | "--sig-proxy"
        | "--tty" => Some(ContainerFlagSpec::Bool),
        "--attach"
        | "--add-host"
        | "--annotation"
        | "--blkio-weight"
        | "--blkio-weight-device"
        | "--cap-add"
        | "--cap-drop"
        | "--cgroup-parent"
        | "--cgroupns"
        | "--cidfile"
        | "--cpu-period"
        | "--cpu-quota"
        | "--cpu-rt-period"
        | "--cpu-rt-runtime"
        | "--cpu-shares"
        | "--cpus"
        | "--cpuset-cpus"
        | "--cpuset-mems"
        | "--detach-keys"
        | "--device"
        | "--device-cgroup-rule"
        | "--device-read-bps"
        | "--device-read-iops"
        | "--device-write-bps"
        | "--device-write-iops"
        | "--dns"
        | "--dns-option"
        | "--dns-opt"
        | "--dns-search"
        | "--domainname"
        | "--entrypoint"
        | "--env"
        | "--env-file"
        | "--expose"
        | "--gpus"
        | "--group-add"
        | "--health-cmd"
        | "--health-interval"
        | "--health-retries"
        | "--health-start-interval"
        | "--health-start-period"
        | "--health-timeout"
        | "--hostname"
        | "--ip"
        | "--ip6"
        | "--ipc"
        | "--isolation"
        | "--kernel-memory"
        | "--label"
        | "--label-file"
        | "--link"
        | "--link-local-ip"
        | "--log-driver"
        | "--log-opt"
        | "--mac-address"
        | "--memory"
        | "--memory-reservation"
        | "--memory-swap"
        | "--memory-swappiness"
        | "--mount"
        | "--name"
        | "--net"
        | "--net-alias"
        | "--network"
        | "--network-alias"
        | "--oom-score-adj"
        | "--pid"
        | "--pids-limit"
        | "--platform"
        | "--publish"
        | "--pull"
        | "--restart"
        | "--runtime"
        | "--security-opt"
        | "--shm-size"
        | "--stop-signal"
        | "--stop-timeout"
        | "--storage-opt"
        | "--sysctl"
        | "--tmpfs"
        | "--ulimit"
        | "--user"
        | "--userns"
        | "--uts"
        | "--volume"
        | "--volume-driver"
        | "--volumes-from"
        | "--workdir" => Some(ContainerFlagSpec::Value),
        _ => None,
    }
}

fn classify_container_run_short_flag(ch: char) -> Option<ContainerFlagSpec> {
    match ch {
        'd' | 'i' | 'P' | 'q' | 't' => Some(ContainerFlagSpec::Bool),
        'a' | 'e' | 'h' | 'l' | 'm' | 'p' | 'u' | 'v' | 'w' => Some(ContainerFlagSpec::Value),
        _ => None,
    }
}

fn classify_container_pull_long_flag(flag: &str) -> Option<ContainerFlagSpec> {
    match flag {
        "--all-tags" | "--disable-content-trust" | "--quiet" | "--tls-verify" => {
            Some(ContainerFlagSpec::Bool)
        }
        "--platform" | "--arch" | "--authfile" | "--cert-dir" | "--creds" | "--decryption-key"
        | "--os" | "--policy" | "--variant" => Some(ContainerFlagSpec::Value),
        _ => None,
    }
}

fn classify_container_pull_short_flag(ch: char) -> Option<ContainerFlagSpec> {
    match ch {
        'a' | 'q' => Some(ContainerFlagSpec::Bool),
        _ => None,
    }
}

fn parse_container_option<'a>(
    raw_word: &str,
    iter: &mut std::iter::Peekable<std::slice::Iter<'a, String>>,
    classify_long: fn(&str) -> Option<ContainerFlagSpec>,
    classify_short: fn(char) -> Option<ContainerFlagSpec>,
) -> Result<(), String> {
    let w = strip_matching_shell_quotes(raw_word);
    if w.starts_with("--") {
        if let Some((flag_name, inline_val)) = w.split_once('=') {
            return match classify_long(flag_name) {
                Some(ContainerFlagSpec::Value) => Ok(()),
                Some(ContainerFlagSpec::Bool)
                    if matches!(inline_val, "true" | "false" | "1" | "0") =>
                {
                    Ok(())
                }
                _ => Err("unsupported-workflow-container-image-command".to_owned()),
            };
        }
        return match classify_long(w) {
            Some(ContainerFlagSpec::Bool) => Ok(()),
            Some(ContainerFlagSpec::Value) => iter
                .next()
                .map(|_| ())
                .ok_or_else(|| "unpinned-workflow-container-image".to_owned()),
            None => Err("unsupported-workflow-container-image-command".to_owned()),
        };
    }
    let shorts = w
        .strip_prefix('-')
        .ok_or_else(|| "unsupported-workflow-container-image-command".to_owned())?;
    let mut chars = shorts.chars();
    let first = chars
        .next()
        .ok_or_else(|| "unsupported-workflow-container-image-command".to_owned())?;
    if chars.as_str().is_empty() {
        return match classify_short(first) {
            Some(ContainerFlagSpec::Bool) => Ok(()),
            Some(ContainerFlagSpec::Value) => iter
                .next()
                .map(|_| ())
                .ok_or_else(|| "unpinned-workflow-container-image".to_owned()),
            None => Err("unsupported-workflow-container-image-command".to_owned()),
        };
    }
    // Grouped short flags (e.g., `-it`, `-dit`) are accepted ONLY when every member is a known
    // boolean flag; mixed or inline-argument clusters (`-de`, `-dv`, `-eFOO=1`, `-rm`) fail closed.
    if shorts
        .chars()
        .all(|c| matches!(classify_short(c), Some(ContainerFlagSpec::Bool)))
    {
        Ok(())
    } else {
        Err("unsupported-workflow-container-image-command".to_owned())
    }
}

enum WrapperStepOutcome {
    Consumed,
    QueryOnlyNoExec,
    UnsupportedWrapper,
    NotAWrapper,
}

struct WrapperOptionSpec {
    bool_flags: &'static [&'static str],
    value_flags: &'static [&'static str],
    inline_prefixes: &'static [&'static str],
    query_only_flags: &'static [&'static str],
    allow_env_assignments: bool,
    allow_numeric_dash: bool,
    positional_args: usize,
}

fn wrapper_option_spec(wrapper_base: &str) -> Option<WrapperOptionSpec> {
    Some(match wrapper_base {
        "command" => WrapperOptionSpec {
            bool_flags: &["-p"],
            value_flags: &[],
            inline_prefixes: &[],
            query_only_flags: &["-v", "-V"],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "exec" => WrapperOptionSpec {
            bool_flags: &["-c", "-l"],
            value_flags: &["-a"],
            inline_prefixes: &[],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "time" => WrapperOptionSpec {
            bool_flags: &["-p"],
            value_flags: &[],
            inline_prefixes: &[],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "nohup" => WrapperOptionSpec {
            bool_flags: &[],
            value_flags: &[],
            inline_prefixes: &[],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "env" => WrapperOptionSpec {
            bool_flags: &["-i", "--ignore-environment", "-0", "--null"],
            value_flags: &["-u", "--unset", "-C", "--chdir", "-P"],
            inline_prefixes: &["--unset=", "--chdir="],
            query_only_flags: &[],
            allow_env_assignments: true,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "sudo" => WrapperOptionSpec {
            bool_flags: &[
                "-A",
                "-b",
                "-E",
                "-H",
                "-k",
                "-K",
                "-n",
                "-P",
                "-S",
                "--askpass",
                "--background",
                "--preserve-env",
                "--set-home",
                "--reset-timestamp",
                "--remove-timestamp",
                "--non-interactive",
                "--preserve-groups",
                "--stdin",
            ],
            value_flags: &[
                "-u",
                "--user",
                "-g",
                "--group",
                "-C",
                "--close-from",
                "-D",
                "--chdir",
                "-h",
                "--host",
                "-p",
                "--prompt",
                "-r",
                "--role",
                "-t",
                "--type",
                "-T",
                "--command-timeout",
                "-U",
                "--other-user",
            ],
            inline_prefixes: &[
                "--preserve-env=",
                "--user=",
                "--group=",
                "--chdir=",
                "--host=",
                "--prompt=",
                "--role=",
                "--type=",
                "--command-timeout=",
                "--other-user=",
            ],
            query_only_flags: &[],
            allow_env_assignments: true,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "timeout" => WrapperOptionSpec {
            bool_flags: &["--foreground", "--preserve-status", "-v", "--verbose"],
            value_flags: &["-k", "--kill-after", "-s", "--signal"],
            inline_prefixes: &["--kill-after=", "--signal="],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 1,
        },
        "nice" => WrapperOptionSpec {
            bool_flags: &[],
            value_flags: &["-n", "--adjustment"],
            inline_prefixes: &["--adjustment="],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: true,
            positional_args: 0,
        },
        "setsid" => WrapperOptionSpec {
            bool_flags: &["-c", "--ctty", "-f", "--fork", "-w", "--wait"],
            value_flags: &[],
            inline_prefixes: &[],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "ionice" => WrapperOptionSpec {
            bool_flags: &["-t", "--ignore"],
            value_flags: &["-c", "--class", "-n", "--classdata"],
            inline_prefixes: &["--class=", "--classdata="],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        "stdbuf" => WrapperOptionSpec {
            bool_flags: &[],
            value_flags: &["-i", "--input", "-o", "--output", "-e", "--error"],
            inline_prefixes: &["--input=", "--output=", "--error="],
            query_only_flags: &[],
            allow_env_assignments: false,
            allow_numeric_dash: false,
            positional_args: 0,
        },
        _ => return None,
    })
}

fn consume_command_wrapper<'a>(
    wrapper_base: &str,
    iter: &mut std::iter::Peekable<std::slice::Iter<'a, String>>,
) -> WrapperStepOutcome {
    let Some(spec) = wrapper_option_spec(wrapper_base) else {
        return WrapperStepOutcome::NotAWrapper;
    };
    let _ = iter.next();
    while let Some(&arg) = iter.peek() {
        let a = strip_matching_shell_quotes(arg.as_str());
        if a == "--" {
            let _ = iter.next();
            break;
        }
        if spec.query_only_flags.contains(&a) {
            return WrapperStepOutcome::QueryOnlyNoExec;
        }
        if (spec.allow_env_assignments && is_shell_env_assignment(arg.as_str()))
            || spec.bool_flags.contains(&a)
            || spec.inline_prefixes.iter().any(|p| a.starts_with(p))
            || (spec.allow_numeric_dash
                && a.strip_prefix('-').is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                }))
        {
            let _ = iter.next();
            continue;
        }
        if spec.value_flags.contains(&a) {
            let _ = iter.next();
            if iter.next().is_none() {
                return WrapperStepOutcome::UnsupportedWrapper;
            }
            continue;
        }
        if a.starts_with('-') {
            return WrapperStepOutcome::UnsupportedWrapper;
        }
        break;
    }
    for _ in 0..spec.positional_args {
        if iter.next().is_none() {
            return WrapperStepOutcome::UnsupportedWrapper;
        }
    }
    WrapperStepOutcome::Consumed
}

fn is_shell_or_exec_interpreter(cmd_base: &str) -> bool {
    matches!(
        cmd_base,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "ash"
            | "fish"
            | "eval"
            | "xargs"
            | "parallel"
            | "find"
            | "su"
            | "runuser"
            | "chroot"
            | "unshare"
            | "nsenter"
            | "strace"
            | "ltrace"
            | "watch"
            | "script"
            | "expect"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "awk"
            | "gawk"
            | "busybox"
            | "toybox"
    )
}

fn is_non_executing_text_utility(cmd_base: &str) -> bool {
    matches!(
        cmd_base,
        "echo"
            | "printf"
            | "which"
            | "type"
            | "hash"
            | "true"
            | "false"
            | ":"
            | "test"
            | "["
            | "[["
            | "grep"
            | "rg"
            | "sed"
            | "cat"
            | "head"
            | "tail"
            | "wc"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "basename"
            | "dirname"
            | "realpath"
            | "readlink"
            | "ls"
            | "stat"
            | "file"
            | "git"
            | "cargo"
    )
}

fn extract_container_image_from_cmd(words: &[String]) -> Option<Result<&str, String>> {
    let mut iter = words.iter().peekable();
    while let Some(&word) = iter.peek() {
        let w = word.as_str();
        if is_shell_env_assignment(w)
            || matches!(
                w,
                "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "!"
            )
        {
            let _ = iter.next();
            continue;
        }
        let base = strip_matching_shell_quotes(w)
            .rsplit('/')
            .next()
            .unwrap_or("");
        match consume_command_wrapper(base, &mut iter) {
            WrapperStepOutcome::Consumed => continue,
            WrapperStepOutcome::QueryOnlyNoExec => return None,
            WrapperStepOutcome::UnsupportedWrapper => {
                if words_reference_container_tool(words, true) {
                    return Some(Err(
                        "unsupported-workflow-container-image-command".to_owned()
                    ));
                }
                return None;
            }
            WrapperStepOutcome::NotAWrapper => break,
        }
    }
    let cmd_word = iter.next()?.as_str();
    let cmd_base = strip_matching_shell_quotes(cmd_word)
        .rsplit('/')
        .next()
        .unwrap_or("");
    if matches!(cmd_base, "docker-compose" | "podman-compose") {
        return Some(Err(
            "unsupported-workflow-container-image-command".to_owned()
        ));
    }
    if !matches!(cmd_base, "docker" | "podman" | "nerdctl") {
        let rest: Vec<String> = iter.cloned().collect();
        if is_shell_or_exec_interpreter(cmd_base) {
            if words_reference_container_tool(&rest, true) {
                return Some(Err(
                    "unsupported-workflow-container-image-command".to_owned()
                ));
            }
            return None;
        }
        if !is_non_executing_text_utility(cmd_base) && words_reference_container_tool(&rest, false)
        {
            return Some(Err(
                "unsupported-workflow-container-image-command".to_owned()
            ));
        }
        return None;
    }

    // Parse global CLI flags before subcommand strictly against the global flag allowlist.
    while let Some(&word) = iter.peek() {
        let w = strip_matching_shell_quotes(word.as_str());
        if w == "--" {
            let _ = iter.next();
            break;
        }
        if !w.starts_with('-') || w == "-" {
            break;
        }
        let raw = iter.next()?;
        if let Err(err) = parse_container_option(
            raw.as_str(),
            &mut iter,
            classify_container_global_long_flag,
            classify_container_global_short_flag,
        ) {
            return Some(Err(err));
        }
    }
    let subcmd = strip_matching_shell_quotes(iter.next()?.as_str());
    let subcmd_kind = match subcmd {
        "run" | "create" => ContainerImageSubcommand::RunOrCreate,
        "pull" => ContainerImageSubcommand::Pull,
        "container" => {
            let Some(nested) = iter.next().map(|w| strip_matching_shell_quotes(w.as_str())) else {
                return Some(Err(
                    "unsupported-workflow-container-image-command".to_owned()
                ));
            };
            match nested {
                "run" | "create" => ContainerImageSubcommand::RunOrCreate,
                "exec" | "logs" | "rm" | "start" | "stop" | "kill" | "restart" | "wait"
                | "inspect" | "ls" | "ps" | "list" | "stats" | "top" | "port" | "diff"
                | "pause" | "unpause" | "attach" | "cp" | "rename" | "prune" | "exists"
                | "cleanup" => return None,
                _ => {
                    return Some(Err(
                        "unsupported-workflow-container-image-command".to_owned()
                    ));
                }
            }
        }
        "image" => {
            let Some(nested) = iter.next().map(|w| strip_matching_shell_quotes(w.as_str())) else {
                return Some(Err(
                    "unsupported-workflow-container-image-command".to_owned()
                ));
            };
            match nested {
                "pull" => ContainerImageSubcommand::Pull,
                "ls" | "list" | "rm" | "rmi" | "inspect" | "history" | "prune" | "exists"
                | "tag" => return None,
                _ => {
                    return Some(Err(
                        "unsupported-workflow-container-image-command".to_owned()
                    ));
                }
            }
        }
        "exec" | "logs" | "rm" | "rmi" | "ps" | "images" | "inspect" | "start" | "stop"
        | "kill" | "restart" | "wait" | "stats" | "top" | "port" | "diff" | "pause" | "unpause"
        | "attach" | "cp" | "rename" | "prune" | "info" | "version" | "login" | "logout"
        | "network" | "volume" | "system" | "tag" | "push" | "save" | "history" | "events"
        | "search" | "manifest" | "trust" | "context" | "update" | "commit" | "export" => {
            return None;
        }
        _ => {
            return Some(Err(
                "unsupported-workflow-container-image-command".to_owned()
            ));
        }
    };

    type LongFlagClassifier = fn(&str) -> Option<ContainerFlagSpec>;
    type ShortFlagClassifier = fn(char) -> Option<ContainerFlagSpec>;
    let (classify_long, classify_short): (LongFlagClassifier, ShortFlagClassifier) =
        match subcmd_kind {
            ContainerImageSubcommand::RunOrCreate => (
                classify_container_run_long_flag,
                classify_container_run_short_flag,
            ),
            ContainerImageSubcommand::Pull => (
                classify_container_pull_long_flag,
                classify_container_pull_short_flag,
            ),
        };

    while let Some(word) = iter.next() {
        let w = strip_matching_shell_quotes(word.as_str());
        if w == "--" {
            break;
        }
        if !w.starts_with('-') || w == "-" {
            return Some(Ok(word.as_str()));
        }
        if let Err(err) =
            parse_container_option(word.as_str(), &mut iter, classify_long, classify_short)
        {
            return Some(Err(err));
        }
    }
    match iter.next() {
        Some(image) => Some(Ok(image.as_str())),
        None => Some(Err("unpinned-workflow-container-image".to_owned())),
    }
}

fn is_pinned_action_uses_ref(uses: &str) -> bool {
    if let Some(local_path) = uses.strip_prefix("./") {
        return !local_path.is_empty()
            && !local_path.contains('@')
            && !local_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    }
    if uses.starts_with("docker://") {
        return true;
    }
    let Some((action_ref, commit_sha)) = uses.split_once('@') else {
        return false;
    };
    if commit_sha.len() != 40
        || !commit_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let mut segment_count: usize = 0;
    for seg in action_ref.split('/') {
        segment_count = segment_count.saturating_add(1);
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return false;
        }
    }
    segment_count >= 2
}

/// Enforce that every third-party GitHub Action referenced via `uses:` in a workflow file is
/// pinned to a full 40-character lowercase hexadecimal commit SHA (local `./` actions and
/// digest-pinned `docker://` references are validated separately).
pub(crate) fn validate_workflow_action_pinning(yaml: &str) -> Result<(), String> {
    for (_, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit)? {
        if let Some(err) = job_err {
            return Err(err);
        }
        for step in &job.steps {
            if let Some(uses) = step.uses.as_deref()
                && !is_pinned_action_uses_ref(uses)
            {
                return Err("unpinned-workflow-action".to_owned());
            }
        }
    }
    Ok(())
}

/// Enforce that every container image referenced in a GitHub Actions workflow (`container:`,
/// `services:`, `uses: docker://...`, or `docker`/`podman`/`nerdctl` `run`/`create`/`pull` shell
/// commands) resolves exclusively to immutable `@sha256:<64 lowercase hex>` digest-pinned image
/// references.
pub(crate) fn validate_workflow_container_image_pinning(yaml: &str) -> Result<(), String> {
    let workflow_env = parse_workflow_top_level_env(yaml)?;
    for (_, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit)? {
        if let Some(err) = job_err {
            return Err(err);
        }
        for image in &job.container_images {
            validate_matrix_or_literal_image_ref(image, &job)?;
        }
        let mut prior_step_writes_github_env = false;
        for step in &job.steps {
            if let Some(uses) = step.uses.as_deref()
                && let Some(docker_ref) = uses.strip_prefix("docker://")
            {
                validate_matrix_or_literal_image_ref(docker_ref, &job)?;
            }
            if let Some(script) = step.run.as_deref() {
                if script_has_double_quoted_container_cmd_subst(script) {
                    return Err("unsupported-workflow-container-image-command".to_owned());
                }
                let commands = split_shell_commands(script);
                let mutations = collect_shell_script_var_mutations(script, &commands);
                for cmd in &commands {
                    if let Some(extracted) = extract_container_image_from_cmd(cmd) {
                        let image_token = extracted?;
                        resolve_and_validate_shell_image_token(
                            image_token,
                            &workflow_env,
                            &job,
                            &step.env,
                            &mutations,
                            prior_step_writes_github_env,
                        )?;
                    }
                }
                if script.contains("GITHUB_ENV") {
                    prior_step_writes_github_env = true;
                }
            }
        }
    }
    Ok(())
}

fn validate_forbidden_workflow_triggers(events: &BTreeSet<String>) -> Result<(), String> {
    if events
        .iter()
        .any(|ev| FORBIDDEN_WORKFLOW_TRIGGERS.contains(&ev.as_str()))
    {
        return Err("forbidden-workflow-trigger".to_owned());
    }
    Ok(())
}

fn validate_trigger_allowlist(
    events: &BTreeSet<String>,
    allowed: &[&str],
    owns_required_context: bool,
) -> Result<(), String> {
    if events.is_empty() {
        return Err("unsupported-workflow-trigger".to_owned());
    }
    validate_forbidden_workflow_triggers(events)?;
    if owns_required_context
        && events
            .iter()
            .any(|ev| REQUIRED_CONTEXT_FORBIDDEN_TRIGGERS.contains(&ev.as_str()))
    {
        return Err("required-context-workflow-trigger".to_owned());
    }
    if events.iter().any(|ev| !allowed.contains(&ev.as_str())) {
        return Err("unsupported-workflow-trigger".to_owned());
    }
    Ok(())
}

fn validate_ci_concurrency_contract(top: &WorkflowTopLevel) -> Result<(), String> {
    if !top.has_concurrency || top.concurrency_scalar.is_some() || top.concurrency.len() != 2 {
        return Err("ci-concurrency-contract".to_owned());
    }
    let Some(group) = top.concurrency.get("group").map(String::as_str) else {
        return Err("ci-concurrency-contract".to_owned());
    };
    let Some(cancel) = top
        .concurrency
        .get("cancel-in-progress")
        .map(String::as_str)
    else {
        return Err("ci-concurrency-contract".to_owned());
    };
    if group != CI_CONCURRENCY_GROUP || cancel != CI_CONCURRENCY_CANCEL_IN_PROGRESS {
        return Err("ci-concurrency-contract".to_owned());
    }
    Ok(())
}

fn validate_top_level_readonly_permissions(top: &WorkflowTopLevel) -> Result<(), String> {
    if !top.has_permissions {
        return Err("missing-readonly-permissions".to_owned());
    }
    if top.permissions_empty_map {
        return Ok(());
    }
    if let Some(scalar) = top.permissions_scalar.as_deref() {
        if scalar != "read-all" {
            return Err("missing-readonly-permissions".to_owned());
        }
        return Ok(());
    }
    if top.permissions.is_empty()
        || !top
            .permissions
            .values()
            .all(|level| matches!(level.as_str(), "read" | "none"))
    {
        return Err("missing-readonly-permissions".to_owned());
    }
    Ok(())
}

fn allowed_job_write_permissions(file_name: &str) -> &'static [&'static str] {
    ADMITTED_JOB_WRITE_PERMISSIONS
        .iter()
        .find(|&&(name, _)| name == file_name)
        .map_or(&[], |&(_, keys)| keys)
}

fn validate_workflow_job_permissions_for_file(file_name: &str, yaml: &str) -> Result<(), String> {
    let allowed_write_keys = allowed_job_write_permissions(file_name);
    for (_, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit)? {
        if let Some(err) = job_err {
            return Err(err);
        }
        if !job_has_allowed_permissions(&job, allowed_write_keys) {
            return Err("forbidden-job-permission".to_owned());
        }
    }
    Ok(())
}

/// Reject empty, blank, whitespace-padded, control-character, non-single-space, or dynamic
/// expression (`${{ ... }}`) job/check context names so ownership and uniqueness comparisons
/// operate exclusively on statically literal context identities.
fn validate_static_literal_context_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.trim() != name
        || name.contains("${{")
        || name.contains("}}")
        || name
            .chars()
            .any(|ch| ch.is_control() || (ch.is_whitespace() && ch != ' '))
        || name.contains("  ")
    {
        return Err("non-literal-workflow-job-name".to_owned());
    }
    Ok(())
}

/// Parse and strictly validate `[ci_admission].required_contexts` from `governance/gatekeeper.toml`.
pub(crate) fn parse_gatekeeper_required_contexts(
    gatekeeper_toml: &str,
) -> Result<BTreeSet<String>, String> {
    let array_body = extract_toml_array(gatekeeper_toml, "ci_admission", "required_contexts")
        .map_err(|_| "invalid-gatekeeper-ci-admission-context".to_owned())?
        .ok_or_else(|| "missing-gatekeeper-ci-admission-contexts".to_owned())?;
    let configured = parse_string_list(&array_body)
        .map_err(|_| "invalid-gatekeeper-ci-admission-context".to_owned())?;
    if configured.is_empty() {
        return Err("missing-gatekeeper-ci-admission-contexts".to_owned());
    }
    let mut configured_set = BTreeSet::new();
    for ctx in configured {
        if validate_static_literal_context_name(&ctx).is_err() || !configured_set.insert(ctx) {
            return Err("invalid-gatekeeper-ci-admission-context".to_owned());
        }
    }
    Ok(configured_set)
}

fn step_uses_actions_cache(step: &WorkflowStep) -> bool {
    step.uses.as_deref().is_some_and(|uses| {
        uses == "actions/cache"
            || uses.starts_with("actions/cache@")
            || uses.starts_with("actions/cache/")
    })
}

fn validate_workflow_cache_contract(
    file_name: &str,
    top: &WorkflowTopLevel,
    yaml: &str,
) -> Result<(), String> {
    let is_ci = file_name == "ci.yml";
    if is_ci {
        if top.cache_mode.is_some() {
            return Err("cache-mode-contract".to_owned());
        }
    } else {
        match top.cache_mode.as_deref() {
            Some("none") => {}
            Some(_) => return Err("cache-mode-contract".to_owned()),
            None => return Err("cache-mode-missing".to_owned()),
        }
    }

    for (_, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit)? {
        if let Some(err) = job_err {
            return Err(err);
        }
        let has_cache_step = job.steps.iter().any(step_uses_actions_cache);
        if job
            .steps
            .iter()
            .any(|step| step_uses_actions_cache(step) && step.with.contains_key("restore-keys"))
        {
            return Err("cache-mode-contract".to_owned());
        }
        if is_ci {
            if has_cache_step {
                if job.cache_mode.is_some() {
                    return Err("cache-mode-contract".to_owned());
                }
            } else {
                match job.cache_mode.as_deref() {
                    Some("none") => {}
                    Some(_) => return Err("cache-mode-contract".to_owned()),
                    None => return Err("cache-mode-missing".to_owned()),
                }
            }
        } else if has_cache_step || job.cache_mode.as_deref().is_some_and(|mode| mode != "none") {
            return Err("cache-mode-contract".to_owned());
        }
    }
    Ok(())
}

fn extract_workflow_job_contexts(yaml: &str, include_unnamed: bool) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for (job_id, job, job_err) in parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit)? {
        if let Some(err) = job_err {
            return Err(err);
        }
        match job.name {
            Some(name) => {
                validate_static_literal_context_name(&name)?;
                names.push(name);
            }
            None if include_unnamed => {
                validate_static_literal_context_name(&job_id)?;
                names.push(job_id);
            }
            None => {}
        }
    }
    Ok(names)
}

/// Enforce repository-wide hygiene invariants across every workflow file in `.github/workflows/`:
/// closed admitted workflow allowlist, pinned third-party actions, digest-pinned container images,
/// closed per-workflow trigger allowlists and forbidden trigger denylists, read-only top-level
/// permissions, read-only job-level permissions, required-context trigger bans, and global
/// uniqueness of statically literal required status-check context names.
pub(crate) fn validate_all_workflow_documents(
    workflows: &[(&str, &str)],
    required_contexts: &BTreeSet<String>,
) -> Result<(), String> {
    if required_contexts.is_empty() {
        return Err("missing-gatekeeper-ci-admission-contexts".to_owned());
    }
    for ctx in required_contexts {
        if validate_static_literal_context_name(ctx).is_err() {
            return Err("invalid-gatekeeper-ci-admission-context".to_owned());
        }
    }
    let mut seen_required_contexts: BTreeSet<String> = BTreeSet::new();
    for &(file_name, content) in workflows {
        validate_workflow_action_pinning(content).map_err(|err| format!("{file_name}: {err}"))?;
        validate_workflow_container_image_pinning(content)
            .map_err(|err| format!("{file_name}: {err}"))?;
        let top = parse_workflow_top_level(content).map_err(|err| format!("{file_name}: {err}"))?;
        validate_top_level_readonly_permissions(&top)
            .map_err(|err| format!("{file_name}: {err}"))?;
        validate_workflow_cache_contract(file_name, &top, content)
            .map_err(|err| format!("{file_name}: {err}"))?;
        validate_workflow_job_permissions_for_file(file_name, content)
            .map_err(|err| format!("{file_name}: {err}"))?;
        let job_names = extract_workflow_job_contexts(content, true)
            .map_err(|err| format!("{file_name}: {err}"))?;
        let Some(&(_, allowed_triggers)) = ADMITTED_WORKFLOW_TRIGGERS
            .iter()
            .find(|&&(name, _)| name == file_name)
        else {
            return Err(format!("{file_name}: unadmitted-workflow-file"));
        };
        let owns_required_context = matches!(file_name, "ci.yml" | "pr-metadata.yml")
            || job_names
                .iter()
                .any(|name| required_contexts.contains(name));
        validate_trigger_allowlist(&top.events, allowed_triggers, owns_required_context)
            .map_err(|err| format!("{file_name}: {err}"))?;
        for name in job_names {
            if required_contexts.contains(&name) && !seen_required_contexts.insert(name) {
                return Err(format!("{file_name}: required-context-name-duplicate"));
            }
        }
    }
    Ok(())
}

fn render_custody_seal_shell_invoke(
    command_template: &[String],
    binary_placeholder: &str,
    workspace_placeholder: &str,
) -> Result<String, String> {
    let argv = materialize_custody_seal_command(
        command_template,
        binary_placeholder,
        workspace_placeholder,
        &format!("\"{binary_placeholder}\""),
        &format!("\"{workspace_placeholder}\""),
    )?;
    Ok(argv.join(" "))
}

fn job_enforces_pre_cargo_action(
    job: &WorkflowJob,
    pre_cargo_action: &str,
    gate_step_pos: Option<usize>,
) -> bool {
    let Some(gate_idx) = gate_step_pos else {
        return false;
    };
    let Some(pre_idx) = job.steps.iter().position(|step| {
        step.uses.as_deref() == Some(pre_cargo_action)
            && step.if_expr.is_none()
            && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
            && step.run.is_none()
    }) else {
        return false;
    };
    pre_idx < gate_idx && job.steps[..pre_idx].iter().all(|step| step.run.is_none())
}

pub(super) fn step_enforces_custody_seal_gate(
    step: &WorkflowStep,
    build_cmd: &str,
    expected_shell_invoke: &str,
    neutral_dir: &str,
    optional_tree_hygiene_cmd: &str,
) -> bool {
    if step.id.is_some()
        || step.uses.is_some()
        || step.if_expr.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || !step.env.is_empty()
    {
        return false;
    }
    let Some(script) = step.run.as_deref() else {
        return false;
    };
    let Ok(lines) = parse_exact_logical_shell_lines(script) else {
        return false;
    };
    let expected_mktemp =
        "xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"";
    let expected_trap = "trap 'rm -rf \"${xtask_target_dir}\"' EXIT";
    let expected_bin = "xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"";
    let expected_subshell = format!("(cd {neutral_dir} && {expected_shell_invoke})");
    if lines.len() != 6 && lines.len() != 7 {
        return false;
    }
    if lines[0] != "set -euo pipefail"
        || lines[1] != expected_mktemp
        || lines[2] != expected_trap
        || lines[3] != build_cmd
        || lines[4] != expected_bin
        || lines[5] != expected_subshell
    {
        return false;
    }
    if lines.len() == 7 && lines[6] != optional_tree_hygiene_cmd {
        return false;
    }
    true
}

pub(super) struct CustodySealGateContract {
    pub(super) status_context: String,
    pub(super) executor_job: String,
    pub(super) native_matrix_job: String,
    pub(super) pre_cargo_action: String,
    pub(super) build_joined: String,
    pub(super) shell_invoke: String,
    pub(super) neutral_dir: String,
}

fn parse_pr_tree_neutrality_contract(gates_toml: &str) -> Result<PrTreeNeutralityContract, String> {
    const SPEC: &super::PrHygieneGateSpec = &PR_TREE_NEUTRALITY_GATE_SPEC;
    const MISSING: &str = "missing-pr-hygiene-gate";
    const INVALID: &str = "invalid-pr-hygiene-input-contract";

    let status_context = extract_toml_string(gates_toml, SPEC.section, "status_context")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let base_revision_source =
        extract_toml_string(gates_toml, SPEC.section, "base_revision_source")
            .map_err(|_| INVALID.to_owned())?
            .ok_or_else(|| MISSING.to_owned())?;
    if base_revision_source != PR_HYGIENE_BASE_REVISION_SOURCE {
        return Err(INVALID.to_owned());
    }
    let checkout_mode = extract_toml_string(gates_toml, SPEC.section, "checkout_mode")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    if checkout_mode != SPEC.expected_checkout_mode {
        return Err(INVALID.to_owned());
    }
    let rules_path_mode = extract_toml_string(gates_toml, SPEC.section, "rules_path_mode")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    if rules_path_mode != PR_HYGIENE_RULES_PATH_MODE {
        return Err(INVALID.to_owned());
    }
    let target_dir_placeholder =
        extract_toml_string(gates_toml, SPEC.section, "target_dir_placeholder")
            .map_err(|_| INVALID.to_owned())?
            .ok_or_else(|| MISSING.to_owned())?;
    let build_cmd = extract_toml_array(gates_toml, SPEC.section, "build_command")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let build_tokens = parse_string_list(&build_cmd).map_err(|_| INVALID.to_owned())?;
    let build_joined = render_xtask_build_command(&build_tokens, &target_dir_placeholder, INVALID)?;
    let binary_placeholder = extract_toml_string(gates_toml, SPEC.section, "binary_placeholder")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let workspace_placeholder =
        extract_toml_string(gates_toml, SPEC.section, "workspace_placeholder")
            .map_err(|_| INVALID.to_owned())?
            .ok_or_else(|| MISSING.to_owned())?;
    let rules_placeholder = extract_toml_string(gates_toml, SPEC.section, "rules_placeholder")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    if binary_placeholder != PR_HYGIENE_BINARY_PLACEHOLDER
        || workspace_placeholder != PR_HYGIENE_WORKSPACE_PLACEHOLDER
        || rules_placeholder != PR_HYGIENE_RULES_PLACEHOLDER
    {
        return Err(INVALID.to_owned());
    }
    let tree_cmd = extract_toml_array(gates_toml, SPEC.section, "tree_command")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let tree_tokens = parse_string_list(&tree_cmd).map_err(|_| INVALID.to_owned())?;
    if SPEC
        .expected_tree_cmd
        .is_none_or(|expected| tree_tokens != expected)
    {
        return Err(INVALID.to_owned());
    }
    let range_cmd = extract_toml_array(gates_toml, SPEC.section, "command")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let range_tokens = parse_string_list(&range_cmd).map_err(|_| INVALID.to_owned())?;
    if range_tokens != SPEC.expected_cmd {
        return Err(INVALID.to_owned());
    }
    let neutral_dir = extract_toml_string(gates_toml, SPEC.section, "neutral_working_directory")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    validate_neutral_working_directory(&neutral_dir, INVALID)?;
    let tree_shell_invoke = format!(
        "\"{binary_placeholder}\" hygiene --root \"{workspace_placeholder}\" --rules-file \"{rules_placeholder}\""
    );
    let range_shell_invoke = format!("{tree_shell_invoke} --check-git-range");
    Ok(PrTreeNeutralityContract {
        status_context,
        base_revision_source,
        build_joined,
        tree_shell_invoke,
        range_shell_invoke,
        neutral_dir,
    })
}

fn parse_pr_metadata_neutrality_contract(
    gates_toml: &str,
) -> Result<PrMetadataNeutralityContract, String> {
    const SPEC: &super::PrHygieneGateSpec = &PR_METADATA_NEUTRALITY_GATE_SPEC;
    const MISSING: &str = "missing-pr-hygiene-gate";
    const INVALID: &str = "invalid-pr-hygiene-input-contract";

    let status_context = extract_toml_string(gates_toml, SPEC.section, "status_context")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let base_revision_source =
        extract_toml_string(gates_toml, SPEC.section, "base_revision_source")
            .map_err(|_| INVALID.to_owned())?
            .ok_or_else(|| MISSING.to_owned())?;
    if base_revision_source != PR_HYGIENE_BASE_REVISION_SOURCE {
        return Err(INVALID.to_owned());
    }
    let checkout_mode = extract_toml_string(gates_toml, SPEC.section, "checkout_mode")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    if checkout_mode != SPEC.expected_checkout_mode {
        return Err(INVALID.to_owned());
    }
    let rules_path_mode = extract_toml_string(gates_toml, SPEC.section, "rules_path_mode")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    if rules_path_mode != PR_HYGIENE_RULES_PATH_MODE {
        return Err(INVALID.to_owned());
    }
    let target_dir_placeholder =
        extract_toml_string(gates_toml, SPEC.section, "target_dir_placeholder")
            .map_err(|_| INVALID.to_owned())?
            .ok_or_else(|| MISSING.to_owned())?;
    let build_cmd = extract_toml_array(gates_toml, SPEC.section, "build_command")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let build_tokens = parse_string_list(&build_cmd).map_err(|_| INVALID.to_owned())?;
    let build_joined = render_xtask_build_command(&build_tokens, &target_dir_placeholder, INVALID)?;
    let binary_placeholder = extract_toml_string(gates_toml, SPEC.section, "binary_placeholder")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let rules_placeholder = extract_toml_string(gates_toml, SPEC.section, "rules_placeholder")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    if binary_placeholder != PR_HYGIENE_BINARY_PLACEHOLDER
        || rules_placeholder != PR_HYGIENE_RULES_PLACEHOLDER
    {
        return Err(INVALID.to_owned());
    }
    let meta_cmd = extract_toml_array(gates_toml, SPEC.section, "command")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    let meta_tokens = parse_string_list(&meta_cmd).map_err(|_| INVALID.to_owned())?;
    if meta_tokens != SPEC.expected_cmd {
        return Err(INVALID.to_owned());
    }
    let neutral_dir = extract_toml_string(gates_toml, SPEC.section, "neutral_working_directory")
        .map_err(|_| INVALID.to_owned())?
        .ok_or_else(|| MISSING.to_owned())?;
    validate_neutral_working_directory(&neutral_dir, INVALID)?;
    let shell_invoke = format!(
        "\"{binary_placeholder}\" hygiene --rules-file \"{rules_placeholder}\" --check-text-stdin"
    );
    Ok(PrMetadataNeutralityContract {
        status_context,
        base_revision_source,
        build_joined,
        shell_invoke,
        neutral_dir,
    })
}

const CUSTODY_SEAL_GATE_PRECONDITION: &str = "locked-toolchain-and-offline-metadata-cache";

pub(super) fn parse_custody_seal_gate_contract(
    gates_toml: &str,
) -> Result<CustodySealGateContract, String> {
    let status_context =
        extract_toml_string(gates_toml, "gates.custody_seal_gate", "status_context")
            .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let executor_job = extract_toml_string(gates_toml, "gates.custody_seal_gate", "executor_job")
        .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
        .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let native_matrix_job =
        extract_toml_string(gates_toml, "gates.custody_seal_gate", "native_matrix_job")
            .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    if !is_valid_step_id(&executor_job)
        || !is_valid_step_id(&native_matrix_job)
        || executor_job == native_matrix_job
    {
        return Err("invalid-custody-seal-gate-contract".to_owned());
    }
    let pre_cargo_action =
        extract_toml_string(gates_toml, "gates.custody_seal_gate", "pre_cargo_action")
            .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let target_dir_placeholder = extract_toml_string(
        gates_toml,
        "gates.custody_seal_gate",
        "target_dir_placeholder",
    )
    .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
    .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let custody_build_cmd =
        extract_toml_array(gates_toml, "gates.custody_seal_gate", "build_command")
            .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let build_tokens = parse_string_list(&custody_build_cmd)
        .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?;
    let build_joined = render_xtask_build_command(
        &build_tokens,
        &target_dir_placeholder,
        "invalid-custody-seal-gate-contract",
    )?;
    let binary_placeholder =
        extract_toml_string(gates_toml, "gates.custody_seal_gate", "binary_placeholder")
            .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let workspace_placeholder = extract_toml_string(
        gates_toml,
        "gates.custody_seal_gate",
        "workspace_placeholder",
    )
    .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
    .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let custody_cmd = extract_toml_array(gates_toml, "gates.custody_seal_gate", "command")
        .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
        .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let custody_cmd_tokens = parse_string_list(&custody_cmd)
        .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?;
    let shell_invoke = render_custody_seal_shell_invoke(
        &custody_cmd_tokens,
        &binary_placeholder,
        &workspace_placeholder,
    )?;
    let neutral_dir = extract_toml_string(
        gates_toml,
        "gates.custody_seal_gate",
        "neutral_working_directory",
    )
    .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
    .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    validate_neutral_working_directory(&neutral_dir, "invalid-custody-seal-gate-contract")?;
    let precondition = extract_toml_string(gates_toml, "gates.custody_seal_gate", "precondition")
        .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
        .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    if precondition != CUSTODY_SEAL_GATE_PRECONDITION {
        return Err("invalid-custody-seal-gate-contract".to_owned());
    }
    Ok(CustodySealGateContract {
        status_context,
        executor_job,
        native_matrix_job,
        pre_cargo_action,
        build_joined,
        shell_invoke,
        neutral_dir,
    })
}

fn validate_governance_aggregate_job(
    job: &WorkflowJob,
    executor_job: &str,
    native_matrix_job: &str,
) -> bool {
    if job.if_expr.as_deref() != Some("always()")
        || job.runs_on.as_deref() != Some("ubuntu-24.04")
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job_has_read_only_permissions(job)
        || !job.timeout_minutes.is_some_and(|mins| mins <= 15)
        || !job.env.is_empty()
        || job.strategy_fail_fast.is_some()
        || job.strategy_max_parallel.is_some()
        || job.has_matrix_include
        || !job.matrix_axes.is_empty()
        || job.needs.len() != 2
    {
        return false;
    }
    let expected_needs: BTreeSet<&str> = [executor_job, native_matrix_job].into_iter().collect();
    let actual_needs: BTreeSet<&str> = job.needs.iter().map(String::as_str).collect();
    if actual_needs != expected_needs {
        return false;
    }
    let [step] = job.steps.as_slice() else {
        return false;
    };
    if step.id.is_some()
        || step.uses.is_some()
        || step.if_expr.is_some()
        || step.shell.is_some()
        || is_failure_suppressed_flag(step.continue_on_error.as_deref())
        || step.env.len() != 2
    {
        return false;
    }
    let exec_expr = format!("needs.{executor_job}.result");
    let matrix_expr = format!("needs.{native_matrix_job}.result");
    let Some(exec_var) = find_env_var_for_expr(&step.env, &exec_expr) else {
        return false;
    };
    let Some(matrix_var) = find_env_var_for_expr(&step.env, &matrix_expr) else {
        return false;
    };
    if !is_valid_shell_ident(exec_var) || !is_valid_shell_ident(matrix_var) {
        return false;
    }
    let Some(script) = step.run.as_deref() else {
        return false;
    };
    let Ok(lines) = parse_exact_logical_shell_lines(script) else {
        return false;
    };
    let expected = [
        "set -euo pipefail".to_owned(),
        format!(
            "if [ \"${{{exec_var}}}\" != \"success\" ] || [ \"${{{matrix_var}}}\" != \"success\" ]; then"
        ),
        format!(
            "echo \"Governance (${{{exec_var}}}) or native platform tests (${{{matrix_var}}}) failed\" >&2"
        ),
        "exit 1".to_owned(),
        "fi".to_owned(),
    ];
    lines == expected
}

/// Bind declared PR hygiene and custody-seal gates in `ci/gates.toml` to executable GitHub
/// Actions workflow definitions (`.github/workflows/ci.yml` and
/// `.github/workflows/pr-metadata.yml`).
///
/// This local drift check strictly parses canonicalized workflow YAML (rejecting quoted-key
/// bypasses, duplicate keys, anchors/aliases, execution overrides, and trigger filter drift)
/// to verify `pull_request` and `push` branch/event triggers, pinned non-credentialed checkouts
/// (including base-only checkout for PR metadata), active enforcement across every job step,
/// unconditional pre-Cargo verification ahead of any `run:` step in all bound Cargo jobs,
/// base-revision neutrality execution, neutral-directory policy invocation, and consumption of
/// PR inputs; authoritative merge enforcement remains outside candidate-controlled CI in
/// `munio/gatekeeper`.
pub(crate) fn validate_ci_workflow_bindings(
    gates_toml: &str,
    ci_yml: &str,
    pr_metadata_yml: &str,
) -> Result<(), String> {
    let tree_contract = parse_pr_tree_neutrality_contract(gates_toml)?;
    let meta_contract = parse_pr_metadata_neutrality_contract(gates_toml)?;
    let contract = parse_custody_seal_gate_contract(gates_toml)?;

    let ci_top = parse_workflow_top_level(ci_yml)?;
    validate_trigger_allowlist(&ci_top.events, CI_ALLOWED_TRIGGERS, true)?;
    if !ci_top.events.contains("pull_request") {
        return Err("missing-pr-trigger".to_owned());
    }
    validate_top_level_readonly_permissions(&ci_top)?;
    validate_ci_concurrency_contract(&ci_top)?;
    let ci_trigger = &ci_top.triggers;
    if ci_trigger.pr_branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-ci-pr-branch-filter".to_owned());
    }
    let ci_events = ci_trigger.pr_types.as_deref().unwrap_or(&[]);
    for required_event in ["opened", "synchronize", "reopened"] {
        if !ci_events.iter().any(|ev| ev == required_event) {
            return Err("missing-ci-pr-trigger-events".to_owned());
        }
    }
    if !ci_trigger.has_push {
        return Err("missing-ci-push-trigger".to_owned());
    }
    if ci_trigger.push_branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-ci-push-branch-filter".to_owned());
    }

    let tree_job = parse_workflow_job(ci_yml, &tree_contract.status_context)?
        .ok_or_else(|| "missing-ci-hygiene-job".to_owned())?;
    // `job_enforces_pr_tree_neutrality` binds an exact 5-step sequence and requires every step to
    // have no `if` condition and no `continue-on-error` failure suppression.
    if !is_allowed_pr_job_condition(tree_job.if_expr.as_deref())
        || is_failure_suppressed_flag(tree_job.continue_on_error.as_deref())
        || !job_enforces_pr_tree_neutrality(&tree_job, &contract.pre_cargo_action, &tree_contract)
    {
        return Err("ci-hygiene-job-drift".to_owned());
    }

    let custody_job = parse_workflow_job_by_id(ci_yml, &contract.executor_job)?
        .ok_or_else(|| "missing-ci-custody-seal-job".to_owned())?;
    let all_custody_steps_active = custody_job.steps.iter().all(|step| {
        (step.if_expr.is_none()
            || step_is_allowed_cache_restore_condition(step)
            || step_is_allowed_cache_miss_save_condition(step))
            && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
    });
    let custody_step_pos = custody_job.steps.iter().position(|step| {
        step_enforces_custody_seal_gate(
            step,
            &contract.build_joined,
            &contract.shell_invoke,
            &contract.neutral_dir,
            LOCAL_TREE_HYGIENE_CMD,
        )
    });
    if custody_job.name.is_some()
        || custody_job.if_expr.is_some()
        || is_failure_suppressed_flag(custody_job.continue_on_error.as_deref())
        || !all_custody_steps_active
        || !job_enforces_pre_cargo_action(
            &custody_job,
            &contract.pre_cargo_action,
            custody_step_pos,
        )
    {
        return Err("ci-custody-seal-job-drift".to_owned());
    }

    let mut aggregate_job: Option<WorkflowJob> = None;
    for (_, job, job_err) in parse_workflow_jobs_raw(ci_yml, JobParseMode::AllJobsEnvAudit)? {
        if job.name.as_deref() != Some(contract.status_context.as_str()) {
            continue;
        }
        if let Some(err) = job_err {
            return Err(err);
        }
        if aggregate_job.is_some() {
            return Err("duplicate-hygiene-job".to_owned());
        }
        aggregate_job = Some(job);
    }
    let aggregate_job = aggregate_job.ok_or_else(|| "missing-ci-custody-seal-job".to_owned())?;
    if !validate_governance_aggregate_job(
        &aggregate_job,
        &contract.executor_job,
        &contract.native_matrix_job,
    ) {
        return Err("ci-custody-seal-job-drift".to_owned());
    }

    let meta_top = parse_workflow_top_level(pr_metadata_yml)?;
    validate_trigger_allowlist(&meta_top.events, PR_METADATA_ALLOWED_TRIGGERS, true)?;
    if !meta_top.events.contains("pull_request") {
        return Err("missing-pr-trigger".to_owned());
    }
    validate_top_level_readonly_permissions(&meta_top)?;
    let meta_trigger = &meta_top.triggers;
    if meta_trigger.pr_branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-pr-metadata-branch-filter".to_owned());
    }
    let meta_events = meta_trigger.pr_types.as_deref().unwrap_or(&[]);
    for required_event in ["opened", "edited", "synchronize", "reopened"] {
        if !meta_events.iter().any(|ev| ev == required_event) {
            return Err("missing-pr-metadata-edited-trigger".to_owned());
        }
    }
    let meta_job = parse_workflow_job(pr_metadata_yml, &meta_contract.status_context)?
        .ok_or_else(|| "missing-pr-metadata-hygiene-job".to_owned())?;
    // `job_enforces_pr_metadata_neutrality` binds an exact 3-step sequence and requires every step
    // to have no `if` condition and no `continue-on-error` failure suppression.
    if !is_allowed_pr_job_condition(meta_job.if_expr.as_deref())
        || is_failure_suppressed_flag(meta_job.continue_on_error.as_deref())
        || !job_enforces_pr_metadata_neutrality(
            &meta_job,
            &contract.pre_cargo_action,
            &meta_contract,
        )
    {
        return Err("pr-metadata-hygiene-job-drift".to_owned());
    }
    validate_workflow_jobs_env(ci_yml)?;
    validate_workflow_jobs_env(pr_metadata_yml)?;
    validate_workflow_cache_contract("ci.yml", &ci_top, ci_yml)?;
    validate_workflow_cache_contract("pr-metadata.yml", &meta_top, pr_metadata_yml)?;
    validate_workflow_job_permissions_for_file("ci.yml", ci_yml)?;
    validate_workflow_job_permissions_for_file("pr-metadata.yml", pr_metadata_yml)?;
    Ok(())
}

/// Bind `.github/workflows/scheduled.yml` to the same pre-Cargo verification and neutral-directory
/// policy-check contract declared in `ci/gates.toml`, ensuring every scheduled job validates
/// repository Cargo/toolchain config before invoking Cargo and never injects `CARGO`/`RUST*`
/// job-level or step-level overrides.
pub(crate) fn validate_scheduled_workflow_bindings(
    gates_toml: &str,
    scheduled_yml: &str,
) -> Result<(), String> {
    let contract = parse_custody_seal_gate_contract(gates_toml)?;

    let sched_top = parse_workflow_top_level(scheduled_yml)?;
    validate_trigger_allowlist(&sched_top.events, SCHEDULED_ALLOWED_TRIGGERS, false)?;
    if !sched_top.events.contains("schedule") {
        return Err("missing-scheduled-trigger".to_owned());
    }
    validate_top_level_readonly_permissions(&sched_top)?;

    let jobs = parse_workflow_jobs_raw(scheduled_yml, JobParseMode::ScheduledStrict)?;
    let mut saw_governance_job = false;
    for (job_id, job, job_err) in jobs {
        if let Some(err) = job_err {
            return Err(err);
        }
        let all_steps_active = job.steps.iter().all(|step| {
            step.if_expr.is_none() && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        });
        let has_cargo_or_rust_env = job
            .env
            .keys()
            .chain(job.steps.iter().flat_map(|s| s.env.keys()))
            .any(|k| {
                super::cargo_config::is_relevant_cargo_or_rust_env_key(&k.to_ascii_uppercase())
            });
        if job.if_expr.is_some()
            || is_failure_suppressed_flag(job.continue_on_error.as_deref())
            || !all_steps_active
            || has_cargo_or_rust_env
        {
            return Err("scheduled-workflow-job-drift".to_owned());
        }
        if job_id == "scheduled-governance" {
            saw_governance_job = true;
            if !job.env.is_empty() {
                return Err("scheduled-workflow-job-drift".to_owned());
            }
            let custody_step_pos = job.steps.iter().position(|step| {
                step_enforces_custody_seal_gate(
                    step,
                    &contract.build_joined,
                    &contract.shell_invoke,
                    &contract.neutral_dir,
                    LOCAL_TREE_HYGIENE_CMD,
                )
            });
            if !job_enforces_pre_cargo_action(&job, &contract.pre_cargo_action, custody_step_pos) {
                return Err("scheduled-workflow-job-drift".to_owned());
            }
        } else {
            let first_run_pos = job.steps.iter().position(|step| step.run.is_some());
            if !job_enforces_pre_cargo_action(&job, &contract.pre_cargo_action, first_run_pos) {
                return Err("scheduled-workflow-job-drift".to_owned());
            }
        }
    }
    if !saw_governance_job {
        return Err("missing-scheduled-governance-job".to_owned());
    }
    validate_workflow_cache_contract("scheduled.yml", &sched_top, scheduled_yml)?;
    validate_workflow_job_permissions_for_file("scheduled.yml", scheduled_yml)?;
    Ok(())
}

fn parse_pinned_github_action(
    tools_lock_toml: &str,
    key: &str,
    expected_repo: &str,
) -> Result<String, String> {
    let section = format!("github_actions.{key}");
    let err = || format!("invalid-github-action-pin: {key}");
    let repo = extract_toml_string(tools_lock_toml, &section, "repository")
        .map_err(|_| err())?
        .ok_or_else(err)?;
    let version = extract_toml_string(tools_lock_toml, &section, "version")
        .map_err(|_| err())?
        .ok_or_else(err)?;
    let commit = extract_toml_string(tools_lock_toml, &section, "commit")
        .map_err(|_| err())?
        .ok_or_else(err)?;
    let valid_version = version.starts_with('v')
        && version.len() >= 2
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let valid_commit = commit.len() == 40
        && commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if repo != expected_repo || !valid_version || !valid_commit {
        return Err(err());
    }
    Ok(format!("{repo}@{commit}"))
}

fn step_is_active_plain_uses(step: &WorkflowStep, expected_uses: &str) -> bool {
    step.id.is_none()
        && step.uses.as_deref() == Some(expected_uses)
        && step.if_expr.is_none()
        && step.shell.is_none()
        && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.run.is_none()
        && step.env.is_empty()
}

fn step_is_active_run(step: &WorkflowStep, expected_id: Option<&str>) -> bool {
    step.id.as_deref() == expected_id
        && step.uses.is_none()
        && step.if_expr.is_none()
        && step.shell.is_none()
        && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.run.is_some()
}

#[expect(
    clippy::too_many_arguments,
    reason = "Validates security-scan workflow against pinned action refs, toolchain, and runner contracts."
)]
fn validate_security_scan_workflow(
    security_scan_yml: &str,
    primary_linux_runner: &str,
    pre_cargo_action: &str,
    cargo_deny_version: &str,
    toolchain_channel: &str,
    install_format: &str,
    checkout_ref: &str,
    upload_sarif_ref: &str,
) -> Result<(), String> {
    let top = parse_workflow_top_level(security_scan_yml)?;
    validate_trigger_allowlist(&top.events, SECURITY_SCAN_ALLOWED_TRIGGERS, false)?;
    for required_event in ["push", "pull_request", "schedule", "workflow_dispatch"] {
        if !top.events.contains(required_event) {
            return Err("security-scan-workflow-drift".to_owned());
        }
    }
    if top.triggers.push_branches.as_deref() != Some(&["main".to_owned()][..])
        || top.triggers.pr_branches.as_deref() != Some(&["main".to_owned()][..])
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    validate_top_level_readonly_permissions(&top)?;
    validate_workflow_cache_contract("security-scan.yml", &top, security_scan_yml)?;
    validate_workflow_job_permissions_for_file("security-scan.yml", security_scan_yml)?;

    let jobs = parse_workflow_jobs_raw(security_scan_yml, JobParseMode::ScheduledStrict)?;
    let [(job_id, job, job_err)] = jobs.as_slice() else {
        return Err("security-scan-workflow-drift".to_owned());
    };
    if let Some(err) = job_err {
        return Err(err.clone());
    }
    if job_id != "cargo-deny-sarif"
        || job.name.as_deref() != Some("Cargo Deny SARIF")
        || job.runs_on.as_deref() != Some(primary_linux_runner)
        || !job.timeout_minutes.is_some_and(|m| m <= 20)
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job.env.is_empty()
        || job.permissions.len() != 2
        || job.permissions.get("contents").map(String::as_str) != Some("read")
        || job.permissions.get("security-events").map(String::as_str) != Some("write")
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    let [checkout, pre_cargo, provision, run_deny, upload, enforce] = job.steps.as_slice() else {
        return Err("security-scan-workflow-drift".to_owned());
    };
    if !step_is_active_plain_uses(checkout, checkout_ref)
        || checkout.with.len() != 2
        || checkout.with.get("persist-credentials").map(String::as_str) != Some("false")
        || checkout.with.get("fetch-depth").map(String::as_str) != Some("0")
        || !step_is_exact_pre_cargo_action(pre_cargo, pre_cargo_action)
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    let expected_provision = [
        "set -euo pipefail".to_owned(),
        "python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'"
            .to_owned(),
        format!(
            "python3 ci/scripts/provision-cargo-tool.py --tool cargo-deny --subcommand deny --version {cargo_deny_version} --toolchain {toolchain_channel} --runner {primary_linux_runner} --target x86_64-unknown-linux-gnu --install-format {install_format}"
        ),
    ];
    let provision_lines: Vec<String> = provision
        .run
        .as_deref()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if !step_is_active_run(provision, None)
        || !provision.env.is_empty()
        || provision_lines != expected_provision
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    let run_deny_lines: Vec<&str> = run_deny
        .run
        .as_deref()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let required_deny_lines = [
        "set -euo pipefail",
        "cargo fetch --locked",
        "cargo deny --locked --all-features fetch db",
        "sarif_file=\"${RUNNER_TEMP}/cargo-deny.sarif\"",
        "deny_rc=0",
        "cargo deny --locked --offline --all-features --format sarif check > \"${sarif_file}\" || deny_rc=$?",
        "if not isinstance(doc, dict) or doc.get(\"version\") != \"2.1.0\":",
        "printf 'deny_rc=%s\\n' \"${deny_rc}\" >> \"${GITHUB_OUTPUT}\"",
    ];
    if !step_is_active_run(run_deny, Some("cargo-deny-sarif"))
        || !run_deny.env.is_empty()
        || !required_deny_lines
            .iter()
            .all(|line| run_deny_lines.contains(line))
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    if !step_is_active_plain_uses(upload, upload_sarif_ref)
        || upload.with.len() != 2
        || upload.with.get("sarif_file").map(String::as_str)
            != Some("${{ runner.temp }}/cargo-deny.sarif")
        || upload.with.get("category").map(String::as_str) != Some("cargo-deny")
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    let enforce_lines: Vec<&str> = enforce
        .run
        .as_deref()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let expected_enforce = [
        "set -euo pipefail",
        "if [ \"${DENY_RC}\" != \"0\" ]; then",
        "exit \"${DENY_RC}\"",
        "fi",
    ];
    if !step_is_active_run(enforce, None)
        || enforce.env.len() != 1
        || enforce.env.get("DENY_RC").map(String::as_str)
            != Some("${{ steps.cargo-deny-sarif.outputs.deny_rc }}")
        || enforce_lines != expected_enforce
    {
        return Err("security-scan-workflow-drift".to_owned());
    }
    Ok(())
}

fn validate_dependency_review_workflow(
    dependency_review_yml: &str,
    primary_linux_runner: &str,
    checkout_ref: &str,
    dep_review_ref: &str,
) -> Result<(), String> {
    let top = parse_workflow_top_level(dependency_review_yml)?;
    validate_trigger_allowlist(&top.events, DEPENDENCY_REVIEW_ALLOWED_TRIGGERS, false)?;
    if !top.events.contains("pull_request")
        || top.triggers.pr_branches.as_deref() != Some(&["main".to_owned()][..])
    {
        return Err("dependency-review-workflow-drift".to_owned());
    }
    validate_top_level_readonly_permissions(&top)?;
    validate_workflow_cache_contract("dependency-review.yml", &top, dependency_review_yml)?;
    validate_workflow_job_permissions_for_file("dependency-review.yml", dependency_review_yml)?;

    let jobs = parse_workflow_jobs_raw(dependency_review_yml, JobParseMode::ScheduledStrict)?;
    let [(job_id, job, job_err)] = jobs.as_slice() else {
        return Err("dependency-review-workflow-drift".to_owned());
    };
    if let Some(err) = job_err {
        return Err(err.clone());
    }
    if job_id != "dependency-review"
        || job.name.as_deref() != Some("Dependency Review")
        || job.runs_on.as_deref() != Some(primary_linux_runner)
        || !job.timeout_minutes.is_some_and(|m| m <= 10)
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job.env.is_empty()
    {
        return Err("dependency-review-workflow-drift".to_owned());
    }
    let [checkout, review] = job.steps.as_slice() else {
        return Err("dependency-review-workflow-drift".to_owned());
    };
    if !step_is_active_plain_uses(checkout, checkout_ref)
        || checkout.with.len() != 1
        || checkout.with.get("persist-credentials").map(String::as_str) != Some("false")
        || !step_is_active_plain_uses(review, dep_review_ref)
        || review.with.len() != 2
        || review.with.get("fail-on-severity").map(String::as_str) != Some("high")
        || review.with.get("comment-summary-in-pr").map(String::as_str) != Some("never")
    {
        return Err("dependency-review-workflow-drift".to_owned());
    }
    Ok(())
}

fn validate_scorecard_workflow(
    scorecard_yml: &str,
    primary_linux_runner: &str,
    checkout_ref: &str,
    scorecard_ref: &str,
    upload_sarif_ref: &str,
) -> Result<(), String> {
    let top = parse_workflow_top_level(scorecard_yml)?;
    validate_trigger_allowlist(&top.events, SCORECARD_ALLOWED_TRIGGERS, false)?;
    if !top.events.contains("push")
        || !top.events.contains("schedule")
        || top.triggers.push_branches.as_deref() != Some(&["main".to_owned()][..])
    {
        return Err("scorecard-workflow-drift".to_owned());
    }
    validate_top_level_readonly_permissions(&top)?;
    validate_workflow_cache_contract("scorecard.yml", &top, scorecard_yml)?;
    validate_workflow_job_permissions_for_file("scorecard.yml", scorecard_yml)?;

    let jobs = parse_workflow_jobs_raw(scorecard_yml, JobParseMode::ScheduledStrict)?;
    let [(job_id, job, job_err)] = jobs.as_slice() else {
        return Err("scorecard-workflow-drift".to_owned());
    };
    if let Some(err) = job_err {
        return Err(err.clone());
    }
    if job_id != "analysis"
        || job.name.as_deref() != Some("Scorecard analysis")
        || job.runs_on.as_deref() != Some(primary_linux_runner)
        || !job.timeout_minutes.is_some_and(|m| m <= 15)
        || job.if_expr.is_some()
        || is_failure_suppressed_flag(job.continue_on_error.as_deref())
        || !job.env.is_empty()
        || job.permissions.len() != 3
        || job.permissions.get("contents").map(String::as_str) != Some("read")
        || job.permissions.get("security-events").map(String::as_str) != Some("write")
        || job.permissions.get("id-token").map(String::as_str) != Some("write")
    {
        return Err("scorecard-workflow-drift".to_owned());
    }
    let [checkout, scorecard, upload] = job.steps.as_slice() else {
        return Err("scorecard-workflow-drift".to_owned());
    };
    if !step_is_active_plain_uses(checkout, checkout_ref)
        || checkout.with.len() != 1
        || checkout.with.get("persist-credentials").map(String::as_str) != Some("false")
        || !step_is_active_plain_uses(scorecard, scorecard_ref)
        || scorecard.with.len() != 3
        || scorecard.with.get("results_file").map(String::as_str) != Some("results.sarif")
        || scorecard.with.get("results_format").map(String::as_str) != Some("sarif")
        || scorecard.with.get("publish_results").map(String::as_str) != Some("true")
        || !step_is_active_plain_uses(upload, upload_sarif_ref)
        || upload.with.len() != 2
        || upload.with.get("sarif_file").map(String::as_str) != Some("results.sarif")
        || upload.with.get("category").map(String::as_str) != Some("scorecard")
    {
        return Err("scorecard-workflow-drift".to_owned());
    }
    Ok(())
}

/// Bind `.github/workflows/security-scan.yml`, `.github/workflows/dependency-review.yml`, and
/// `.github/workflows/scorecard.yml` to `ci/tools.lock.toml`, `ci/matrix.toml`, `ci/gates.toml`,
/// and `.github/rulesets/branches.json` so action SHAs, runner labels, least-privilege scopes,
/// SARIF validation, and required `Supply-Chain Gates` enforcement cannot drift silently.
pub(crate) fn validate_security_workflow_bindings(
    gates_toml: &str,
    matrix_toml: &str,
    tools_lock_toml: &str,
    security_scan_yml: &str,
    dependency_review_yml: &str,
    scorecard_yml: &str,
    ruleset_json: &str,
) -> Result<(), String> {
    const GITHUB_ACTIONS_INTEGRATION_ID: u64 = 15_368;

    let contract = parse_custody_seal_gate_contract(gates_toml)?;
    let matrix_targets = super::matrix::parse_ci_matrix(matrix_toml)?;
    let primary_linux_runner = matrix_targets
        .iter()
        .find(|t| t.target == "x86_64-unknown-linux-gnu" && t.active)
        .map(|t| t.host_runner.as_str())
        .ok_or_else(|| "missing-primary-linux-runner".to_owned())?;

    let toolchain_channel = extract_toml_string(tools_lock_toml, "toolchain", "channel")
        .map_err(|_| "invalid-tools-lock-toolchain".to_owned())?
        .ok_or_else(|| "invalid-tools-lock-toolchain".to_owned())?;
    let install_format = extract_toml_string(tools_lock_toml, "tool_cache", "install_format")
        .map_err(|_| "invalid-tools-lock-install-format".to_owned())?
        .ok_or_else(|| "invalid-tools-lock-install-format".to_owned())?;
    let cargo_deny_version = extract_toml_string(tools_lock_toml, "tools.cargo-deny", "version")
        .map_err(|_| "invalid-tools-lock-cargo-deny".to_owned())?
        .ok_or_else(|| "invalid-tools-lock-cargo-deny".to_owned())?;

    let checkout_ref = parse_pinned_github_action(tools_lock_toml, "checkout", "actions/checkout")?;
    if checkout_ref != PINNED_CHECKOUT_ACTION {
        return Err("invalid-github-action-pin: checkout".to_owned());
    }
    let dep_review_ref = parse_pinned_github_action(
        tools_lock_toml,
        "dependency-review-action",
        "actions/dependency-review-action",
    )?;
    let upload_sarif_ref = parse_pinned_github_action(
        tools_lock_toml,
        "codeql-upload-sarif",
        "github/codeql-action/upload-sarif",
    )?;
    let scorecard_ref =
        parse_pinned_github_action(tools_lock_toml, "scorecard-action", "ossf/scorecard-action")?;

    let parsed_ruleset = crate::evidence::parse_json_strict(ruleset_json)
        .map_err(|_| "invalid-ruleset-json".to_owned())?;
    let required_checks = match &parsed_ruleset {
        crate::evidence::JsonValue::Object(root) => match root.get("rules") {
            Some(crate::evidence::JsonValue::Array(rules)) => rules
                .iter()
                .find_map(|rule| match rule {
                    crate::evidence::JsonValue::Object(map)
                        if matches!(
                            map.get("type"),
                            Some(crate::evidence::JsonValue::String(t))
                                if t == "required_status_checks"
                        ) =>
                    {
                        match map.get("parameters") {
                            Some(crate::evidence::JsonValue::Object(params)) => {
                                match params.get("required_status_checks") {
                                    Some(crate::evidence::JsonValue::Array(checks)) => {
                                        Some(checks.as_slice())
                                    }
                                    _ => None,
                                }
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .ok_or_else(|| "missing-supply-chain-status-check".to_owned())?,
            _ => return Err("invalid-ruleset-json".to_owned()),
        },
        _ => return Err("invalid-ruleset-json".to_owned()),
    };
    require_ruleset_status_check(
        required_checks,
        "Supply-Chain Gates",
        GITHUB_ACTIONS_INTEGRATION_ID,
        "missing-supply-chain-status-check",
        "invalid-supply-chain-status-check-integration-id",
    )?;

    validate_security_scan_workflow(
        security_scan_yml,
        primary_linux_runner,
        &contract.pre_cargo_action,
        &cargo_deny_version,
        &toolchain_channel,
        &install_format,
        &checkout_ref,
        &upload_sarif_ref,
    )?;
    validate_dependency_review_workflow(
        dependency_review_yml,
        primary_linux_runner,
        &checkout_ref,
        &dep_review_ref,
    )?;
    validate_scorecard_workflow(
        scorecard_yml,
        primary_linux_runner,
        &checkout_ref,
        &scorecard_ref,
        &upload_sarif_ref,
    )?;
    Ok(())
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
    let configured_set = parse_gatekeeper_required_contexts(gatekeeper_toml)?;
    let mut expected_set = BTreeSet::new();
    for name in extract_workflow_job_contexts(ci_yml, false)? {
        if !expected_set.insert(name) {
            return Err("required-context-name-duplicate".to_owned());
        }
    }
    for name in extract_workflow_job_contexts(pr_metadata_yml, false)? {
        if !expected_set.insert(name) {
            return Err("required-context-name-duplicate".to_owned());
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_gatekeeper_policy;
    use crate::policy::{
        compare_ruleset_snapshot_for_policy, strip_github_ruleset_server_metadata,
        validate_gate_network_declarations,
    };

    const SAMPLE_VALID_GATES: &str = "\
[gates.pr_tree_and_commits_neutrality]
base_revision_source = \"github.event.pull_request.base.sha\"
checkout_mode = \"base-first-then-candidate-data\"
target_dir_placeholder = \"${xtask_target_dir}\"
build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]
binary_placeholder = \"${xtask_bin}\"
workspace_placeholder = \"${GITHUB_WORKSPACE}\"
rules_placeholder = \"${base_rules}\"
rules_path_mode = \"absolute-base-path\"
neutral_working_directory = \"/tmp\"
tree_command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\"]
command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]
status_context = \"Pull Request Neutrality\"
[gates.pr_metadata_neutrality]
base_revision_source = \"github.event.pull_request.base.sha\"
checkout_mode = \"base-only-no-credentials\"
target_dir_placeholder = \"${xtask_target_dir}\"
build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]
binary_placeholder = \"${xtask_bin}\"
rules_placeholder = \"${base_rules}\"
rules_path_mode = \"absolute-base-path\"
neutral_working_directory = \"/tmp\"
command = [\"${xtask_bin}\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]
status_context = \"Pull Request Metadata Neutrality\"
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
";

    const SAMPLE_VALID_TREE_BUILD_SCRIPT: &str = "\
set -euo pipefail
printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")
test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"
test \"$(\"${git_safe[@]}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"
test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
base_work=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-base-neutrality.XXXXXX\")\"
xtask_target_dir=\"${base_work}/target\"
cp -- \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\" \"${base_work}/hygiene-rules.toml\"
base_rules=\"$(realpath \"${base_work}/hygiene-rules.toml\")\"
cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
printf 'base_work=%s\\n' \"${base_work}\" >> \"${GITHUB_OUTPUT}\"
printf 'base_rules=%s\\n' \"${base_rules}\" >> \"${GITHUB_OUTPUT}\"
printf 'xtask_bin=%s\\n' \"${xtask_bin}\" >> \"${GITHUB_OUTPUT}\"
";

    const SAMPLE_VALID_TREE_SCRIPT: &str = "\
set -euo pipefail
trap 'rm -rf \"${BASE_WORK}\"' EXIT
printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
printf '%s' \"${PR_HEAD_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
test -n \"${BASE_WORK}\"
xtask_bin=\"${XTASK_BIN}\"
base_rules=\"${BASE_RULES}\"
test -x \"${xtask_bin}\"
test ! -L \"${base_rules}\"
test -f \"${base_rules}\"
git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")
test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"
\"${git_safe[@]}\" rev-parse --verify \"${PR_BASE_SHA}^{commit}\" >/dev/null
\"${git_safe[@]}\" rev-parse --verify \"${PR_HEAD_SHA}^{commit}\" >/dev/null
(cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")
(cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\")
";

    const SAMPLE_VALID_META_SCRIPT: &str = "\
set -euo pipefail
printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
test \"$(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"
test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
base_rules=\"$(realpath \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\")\"
xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-metadata.XXXXXX\")\"
trap 'rm -rf \"${xtask_target_dir}\"' EXIT
cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
printf '%s\\n%s\\n' \"${PR_TITLE}\" \"${PR_BODY}\" \\
  | (cd /tmp && \"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin)
";

    fn sample_tree_contract() -> PrTreeNeutralityContract {
        PrTreeNeutralityContract {
            status_context: "Pull Request Neutrality".to_owned(),
            base_revision_source: "github.event.pull_request.base.sha".to_owned(),
            build_joined: "cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask".to_owned(),
            tree_shell_invoke: "\"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\"".to_owned(),
            range_shell_invoke: "\"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range".to_owned(),
            neutral_dir: "/tmp".to_owned(),
        }
    }

    fn sample_meta_contract() -> PrMetadataNeutralityContract {
        PrMetadataNeutralityContract {
            status_context: "Pull Request Metadata Neutrality".to_owned(),
            base_revision_source: "github.event.pull_request.base.sha".to_owned(),
            build_joined: "cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask".to_owned(),
            shell_invoke: "\"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin".to_owned(),
            neutral_dir: "/tmp".to_owned(),
        }
    }

    #[test]
    fn ci_workflow_bindings_detect_renamed_jobs_weakened_commands_and_missing_events() {
        let valid_gates = SAMPLE_VALID_GATES;
        let valid_ci = "\
name: CI
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, synchronize, reopened]
  push:
    branches: [\"main\"]
permissions:
  contents: read
concurrency:
  group: ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.event.pull_request.number || github.sha }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:

  rust-governance-linux:
    runs-on: ubuntu-24.04
    cache-mode: none
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Policy and hygiene gates
        run: |
          set -euo pipefail
          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"
          trap 'rm -rf \"${xtask_target_dir}\"' EXIT
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
  rust-governance:
    name: Governance & Rust Checks
    if: always()
    needs: [rust-governance-linux, native-platform-tests]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    cache-mode: none
    steps:
      - name: Verify governance and native platform matrix results
        env:
          LINUX_RESULT: ${{ needs.rust-governance-linux.result }}
          NATIVE_MATRIX_RESULT: ${{ needs.native-platform-tests.result }}
        run: |
          set -euo pipefail
          if [ \"${LINUX_RESULT}\" != \"success\" ] || [ \"${NATIVE_MATRIX_RESULT}\" != \"success\" ]; then
            echo \"Governance (${LINUX_RESULT}) or native platform tests (${NATIVE_MATRIX_RESULT}) failed\" >&2
            exit 1
          fi
  pr-neutrality:
    name: Pull Request Neutrality
    if: github.event_name == 'pull_request'
    continue-on-error: false
    cache-mode: none
    steps:
      - name: Checkout immutable base revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Build base revision neutrality scanner
        id: base-scanner
        env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          set -euo pipefail
          printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")
          test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"
          test \"$(\"${git_safe[@]}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"
          test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          base_work=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-base-neutrality.XXXXXX\")\"
          xtask_target_dir=\"${base_work}/target\"
          cp -- \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\" \"${base_work}/hygiene-rules.toml\"
          base_rules=\"$(realpath \"${base_work}/hygiene-rules.toml\")\"
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          printf 'base_work=%s\\n' \"${base_work}\" >> \"${GITHUB_OUTPUT}\"
          printf 'base_rules=%s\\n' \"${base_rules}\" >> \"${GITHUB_OUTPUT}\"
          printf 'xtask_bin=%s\\n' \"${xtask_bin}\" >> \"${GITHUB_OUTPUT}\"
      - name: Checkout candidate pull request revision as data
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Check neutrality
        continue-on-error: false
        env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          BASE_WORK: ${{ steps.base-scanner.outputs.base_work }}
          BASE_RULES: ${{ steps.base-scanner.outputs.base_rules }}
          XTASK_BIN: ${{ steps.base-scanner.outputs.xtask_bin }}
        run: |
          set -euo pipefail
          trap 'rm -rf \"${BASE_WORK}\"' EXIT
          printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          printf '%s' \"${PR_HEAD_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          test -n \"${BASE_WORK}\"
          xtask_bin=\"${XTASK_BIN}\"
          base_rules=\"${BASE_RULES}\"
          test -x \"${xtask_bin}\"
          test ! -L \"${base_rules}\"
          test -f \"${base_rules}\"
          git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")
          test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"
          \"${git_safe[@]}\" rev-parse --verify \"${PR_BASE_SHA}^{commit}\" >/dev/null
          \"${git_safe[@]}\" rev-parse --verify \"${PR_HEAD_SHA}^{commit}\" >/dev/null
          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")
          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\")
  other:
    name: Other Job
    cache-mode: none
    steps:
      - run: echo ok
";
        let valid_meta = "\
name: PR Metadata Hygiene
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, edited, synchronize, reopened]
permissions:
  contents: read
cache-mode: none
jobs:
  pr-metadata-neutrality:
    name: Pull Request Metadata Neutrality
    steps:
      - name: Checkout immutable base revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_TITLE: ${{ github.event.pull_request.title }}
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          set -euo pipefail
          printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          test \"$(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"
          test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          base_rules=\"$(realpath \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\")\"
          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-metadata.XXXXXX\")\"
          trap 'rm -rf \"${xtask_target_dir}\"' EXIT
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          printf '%s\\n%s\\n' \"${PR_TITLE}\" \"${PR_BODY}\" \\
            | (cd /tmp && \"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin)
";
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, valid_meta),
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
        // Commented-out command, inert echo text, unused SHA bindings, checkout drift, disabling
        // conditions, and failure suppression in ci.yml all fail closed.
        for bad_ci in [
            valid_ci.replace(
                "          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range",
                "          # (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range",
            ),
            valid_ci.replace(
                "          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range",
                "          echo \"${xtask_bin} hygiene --check-git-range",
            ),
            valid_ci.replace("\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"", "\"HEAD~1..HEAD\""),
            valid_ci.replace("\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"", "\"${PR_BASE_SHA}..HEAD\""),
            valid_ci.replace(
                "          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")\n",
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
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\")",
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\" || true)",
            ),
            valid_ci.replace(
                "set -euo pipefail",
                "set +e",
            ),
            valid_ci.replace(
                "          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")\n",
                "          ! (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")\n",
            ),
            valid_ci.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\")",
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"; true)",
            ),
            valid_ci.replace("persist-credentials: false", "persist-credentials: true"),
            valid_ci.replace("fetch-depth: 0", "fetch-depth: 1"),
            valid_ci.replace(
                "          ref: ${{ github.event.pull_request.base.sha }}\n",
                "",
            ),
            valid_ci.replace(
                "          ref: ${{ github.event.pull_request.base.sha }}",
                "          ref: ${{ github.event.pull_request.head.sha }}",
            ),
            valid_ci.replace(
                "      - name: Checkout candidate pull request revision as data\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n",
                "      - name: Checkout candidate pull request revision as data\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n          ref: main\n",
            ),
            valid_ci.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Build base revision neutrality scanner",
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Sneaky local action\n        uses: ./.github/actions/other\n      - name: Build base revision neutrality scanner",
            ),
            valid_ci.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Build base revision neutrality scanner",
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        with:\n          extra: true\n      - name: Build base revision neutrality scanner",
            ),
            valid_ci.replace(
                "test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"",
                "test -e \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"",
            ),
            valid_ci.replace(
                "steps.base-scanner.outputs.xtask_bin",
                "steps.other-scanner.outputs.xtask_bin",
            ),
            valid_ci.replace(
                "        id: base-scanner\n",
                "        id: 1bad-id\n",
            ),
            valid_ci.replace(
                "        id: base-scanner\n",
                "",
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
        // Weakened command, base checkout drift, unused env bindings, inert text, missing
        // pipefail, disabling conditions, and failure suppression in pr-metadata.yml fail closed.
        for bad_meta in [
            valid_meta.replace("--check-text-stdin", ""),
            valid_meta.replace("github.event.pull_request.body", "unused"),
            valid_meta.replace("\"${PR_TITLE}\" \"${PR_BODY}\"", "\"static\" \"text\""),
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
                "--check-text-stdin)",
                "--check-text-stdin || true)",
            ),
            valid_meta.replace(
                "            | (cd /tmp && \"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin)",
                "            # | (cd /tmp && \"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin)",
            ),
            valid_meta.replace(
                "printf '%s\\n%s\\n' \"${PR_TITLE}\" \"${PR_BODY}\" \\\n            | (cd /tmp && \"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin)",
                "echo \"${xtask_bin} hygiene --check-text-stdin\"",
            ),
            valid_meta.replace("          ref: ${{ github.event.pull_request.base.sha }}\n", ""),
            valid_meta.replace(
                "ref: ${{ github.event.pull_request.base.sha }}",
                "ref: ${{ github.event.pull_request.head.sha }}",
            ),
            valid_meta.replace("persist-credentials: false", "persist-credentials: true"),
            valid_meta.replace("fetch-depth: 0", "fetch-depth: 1"),
            valid_meta.replace(
                "          fetch-depth: 0\n",
                "          fetch-depth: 0\n          submodules: false\n",
            ),
            valid_meta.replace(
                "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
                "actions/checkout@v4",
            ),
            valid_meta.replace(
                "test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"",
                "test -e \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"",
            ),
            valid_meta.replace(
                "      - env:\n",
                "      - name: Second checkout\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - env:\n",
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

        // Direct checks for comment stripping and logical shell line parsing edge cases.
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
            parse_exact_logical_shell_lines("printf 'a' \\\n  | cat\n# comment\necho ok\n"),
            Ok(vec!["printf 'a' | cat".to_owned(), "echo ok".to_owned()])
        );
        assert_eq!(parse_exact_logical_shell_lines("echo ok \\"), Err(()));
        assert_eq!(
            parse_yaml_kv_strict(": missing-key"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("'single'"),
            Ok("single".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("'it''s ok'"),
            Ok("it's ok".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict("\"double\""),
            Ok("double".to_owned())
        );
        assert_eq!(
            unquote_yaml_scalar_strict(r#""\" \\ \/ \0 \b \t \n \f \r \  \x41 \u0043 \U00000044""#),
            Ok("\" \\ / \0 \x08 \t \n \x0c \r   A C D".to_owned())
        );
        assert_eq!(
            strip_comment_outside_quotes(r#"name: "foo \" # not comment" # trailing"#),
            r#"name: "foo \" # not comment" "#
        );
        assert_eq!(
            strip_comment_outside_quotes(r#"name: "foo \\" # trailing"#),
            r#"name: "foo \\" "#
        );
        assert_eq!(
            strip_comment_outside_quotes(r#"name: 'foo\' # trailing"#),
            r#"name: 'foo\' "#
        );
        assert_eq!(
            strip_comment_outside_quotes(r#"name: a\ "" # trailing"#),
            r#"name: a\ "" "#
        );
        for bad_scalar in [
            "'unclosed",
            "\"unclosed",
            "'bad' 'split'",
            "\"bad\" \"split\"",
            r#""bad\q""#,
            r#""trailing\"#,
            r#""bad\x4""#,
            r#""bad\u004""#,
            r#""bad\u+041""#,
            r#""bad\uD800""#,
            r#""bad\U00110000""#,
        ] {
            assert_eq!(
                unquote_yaml_scalar_strict(bad_scalar),
                Err("malformed-workflow-yaml".to_owned()),
                "expected malformed-workflow-yaml for {bad_scalar:?}"
            );
        }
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
        let parsed_pr = parse_workflow_top_level(block_seq_yaml).map(|top| top.triggers);
        assert_eq!(
            parsed_pr,
            Ok(WorkflowTriggers {
                pr_branches: Some(vec!["main".to_owned()]),
                pr_types: Some(vec!["opened".to_owned(), "synchronize".to_owned()]),
                has_push: true,
                push_branches: Some(vec!["main".to_owned()]),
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
                    "    services:\n      db:\n        image: alpine:3.20\n    steps:\n",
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

        // Gatekeeper CI admission context parity and strict job-name extraction.
        let sample_jobs_yaml = "jobs:\n  unnamed:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n  real:\n    name: \"Real \\u004Aob\"\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n";
        assert_eq!(
            extract_workflow_job_contexts(sample_jobs_yaml, true),
            Ok(vec!["unnamed".to_owned(), "Real Job".to_owned()])
        );
        assert_eq!(
            extract_workflow_job_contexts(sample_jobs_yaml, false),
            Ok(vec!["Real Job".to_owned()])
        );
        assert!(
            extract_workflow_job_contexts("jobs:\n  not-a-job\n    name: Ghost\n", false).is_err()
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
    { "type": "required_linear_history" },
    { "type": "pull_request", "parameters": { "dismiss_stale_reviews_on_push": true, "require_code_owner_review": true, "required_review_thread_resolution": true } },
    { "type": "required_status_checks", "parameters": { "strict_required_status_checks_policy": true, "required_status_checks": [
      { "context": "munio/gatekeeper", "integration_id": 5978459 },
      { "context": "Governance & Rust Checks", "integration_id": 15368 },
      { "context": "Pull Request Neutrality", "integration_id": 15368 },
      { "context": "Other Job", "integration_id": 15368 },
      { "context": "Pull Request Metadata Neutrality", "integration_id": 15368 }
    ] } }
  ]
}"#;
        let valid_gk = "[ci_admission]\nrequired_contexts = [\n  \"Governance & Rust Checks\",\n  \"Pull Request Neutrality\",\n  \"Other Job\",\n  \"Pull Request Metadata Neutrality\",\n]\n";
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
        // Semantic equivalence across YAML/TOML quoting and Unicode escapes.
        let escaped_gk = "[ci_admission]\nrequired_contexts = [\n  'Governance & Rust Checks',\n  \"Pull Request \\u004Eeutrality\",\n  \"Other Job\",\n  \"Pull Request Metadata Neutrality\",\n]\n";
        let escaped_ci = valid_ci.replace(
            "name: Pull Request Neutrality",
            "name: \"Pull Request \\u004Eeutrality\"",
        );
        assert_eq!(
            validate_gatekeeper_ci_admission(
                escaped_gk,
                &escaped_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Ok(())
        );
        // Duplicate context across ci.yml and pr-metadata.yml fails closed.
        let dup_meta =
            valid_meta.replace("name: Pull Request Metadata Neutrality", "name: Other Job");
        assert_eq!(
            validate_gatekeeper_ci_admission(
                valid_gk,
                valid_ci,
                &dup_meta,
                valid_ruleset,
                &gk_policy
            ),
            Err("required-context-name-duplicate".to_owned())
        );
        let dup_ci = valid_ci.replace("name: Other Job", "name: Pull Request Neutrality");
        assert_eq!(
            validate_gatekeeper_ci_admission(
                valid_gk,
                &dup_ci,
                valid_meta,
                valid_ruleset,
                &gk_policy
            ),
            Err("required-context-name-duplicate".to_owned())
        );
        // Encoded prohibited characters or malformed escapes in YAML job names or TOML contexts fail closed.
        for bad_toml_ctx in [
            r#""Pull Request\nNeutrality""#,
            r#""Pull Request\tNeutrality""#,
            r#""Pull Request\u0000Neutrality""#,
            r#""Pull Request \u0024{{ x }}""#,
            r#""Pull Request\qNeutrality""#,
        ] {
            let bad_gk = valid_gk.replace("\"Pull Request Neutrality\"", bad_toml_ctx);
            assert_eq!(
                validate_gatekeeper_ci_admission(
                    &bad_gk,
                    valid_ci,
                    valid_meta,
                    valid_ruleset,
                    &gk_policy
                ),
                Err("invalid-gatekeeper-ci-admission-context".to_owned()),
                "expected invalid-gatekeeper-ci-admission-context for {bad_toml_ctx}"
            );
        }
        for (bad_yaml_name, expected_err) in [
            (r#""Other\nJob""#, "non-literal-workflow-job-name"),
            (r#""Other\tJob""#, "non-literal-workflow-job-name"),
            (r#""Other\0Job""#, "non-literal-workflow-job-name"),
            (r#""Other \u0024{{ x }}""#, "non-literal-workflow-job-name"),
            (r#""Other\qJob""#, "malformed-workflow-yaml"),
        ] {
            let bad_ci = valid_ci.replace("name: Other Job", &format!("name: {bad_yaml_name}"));
            assert_eq!(
                validate_gatekeeper_ci_admission(
                    valid_gk,
                    &bad_ci,
                    valid_meta,
                    valid_ruleset,
                    &gk_policy
                ),
                Err(expected_err.to_owned()),
                "expected {expected_err} for {bad_yaml_name}"
            );
        }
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

        // parse_workflow_top_level edge cases.
        let valid_flow_pr = concat!(
            "name: CI\n",
            "on:\n",
            "  pull_request:\n",
            "    branches: [\"main\"]\n",
            "    types: [opened, synchronize, reopened]\n",
            "jobs:\n",
        );
        let parsed_flow = parse_workflow_top_level(valid_flow_pr);
        assert!(
            parsed_flow
                .as_ref()
                .is_ok_and(|top| top.events.contains("pull_request"))
        );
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
        ] {
            assert_eq!(
                parse_workflow_top_level(bad_doc),
                Err(expected.to_owned()),
                "parse_workflow_top_level({bad_doc:?})"
            );
        }
        let push_only = parse_workflow_top_level("on:\n  push:\n    branches: [main]\n");
        assert!(
            push_only
                .as_ref()
                .is_ok_and(|top| !top.events.contains("pull_request"))
        );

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

        // Direct step predicate checks for checkout, if_expr, continue_on_error, uses, env, and run.
        let valid_checkout = WorkflowStep {
            uses: Some(PINNED_CHECKOUT_ACTION.to_owned()),
            has_with: true,
            with: BTreeMap::from([
                ("persist-credentials".to_owned(), "false".to_owned()),
                ("fetch-depth".to_owned(), "0".to_owned()),
            ]),
            ..WorkflowStep::default()
        };
        assert!(step_is_pinned_checkout(&valid_checkout, None));
        assert!(!step_is_pinned_checkout(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_checkout.clone()
            },
            None
        ));
        assert!(!step_is_pinned_checkout(
            &WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_checkout.clone()
            },
            None
        ));
        assert!(!step_is_pinned_checkout(
            &WorkflowStep {
                run: Some("echo hi".to_owned()),
                ..valid_checkout.clone()
            },
            None
        ));
        assert!(!step_is_pinned_checkout(
            &WorkflowStep {
                env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
                ..valid_checkout.clone()
            },
            None
        ));
        let pre_action = "./.github/actions/verify-cargo-config";
        let base_checkout = WorkflowStep {
            with: BTreeMap::from([
                (
                    "ref".to_owned(),
                    "${{ github.event.pull_request.base.sha }}".to_owned(),
                ),
                ("persist-credentials".to_owned(), "false".to_owned()),
                ("fetch-depth".to_owned(), "0".to_owned()),
            ]),
            ..valid_checkout.clone()
        };
        assert!(!step_is_pinned_checkout(
            &WorkflowStep {
                id: Some("chk".to_owned()),
                ..valid_checkout.clone()
            },
            None
        ));
        let valid_pre_step = WorkflowStep {
            uses: Some(pre_action.to_owned()),
            ..WorkflowStep::default()
        };
        assert!(step_is_exact_pre_cargo_action(&valid_pre_step, pre_action));
        assert!(!step_is_exact_pre_cargo_action(
            &WorkflowStep {
                id: Some("pre".to_owned()),
                ..valid_pre_step.clone()
            },
            pre_action
        ));
        assert!(!step_is_exact_pre_cargo_action(
            &WorkflowStep {
                has_with: true,
                ..valid_pre_step.clone()
            },
            pre_action
        ));
        assert!(!step_is_exact_pre_cargo_action(
            &WorkflowStep {
                env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
                ..valid_pre_step.clone()
            },
            pre_action
        ));

        let tree_contract = sample_tree_contract();
        let build_env = BTreeMap::from([(
            "PR_BASE_SHA".to_owned(),
            "${{ github.event.pull_request.base.sha }}".to_owned(),
        )]);
        let valid_build_step = WorkflowStep {
            id: Some("base-scanner".to_owned()),
            if_expr: None,
            continue_on_error: None,
            shell: None,
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: build_env,
            run: Some(SAMPLE_VALID_TREE_BUILD_SCRIPT.to_owned()),
        };
        assert_eq!(
            step_builds_base_tree_scanner(&valid_build_step, &tree_contract),
            Some("base-scanner")
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    id: None,
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    id: Some("bad$id".to_owned()),
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    if_expr: Some("always()".to_owned()),
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    continue_on_error: Some("true".to_owned()),
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    uses: Some("actions/checkout@abc".to_owned()),
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    env: BTreeMap::from([(
                        "1BAD".to_owned(),
                        "${{ github.event.pull_request.base.sha }}".to_owned(),
                    )]),
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    run: None,
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );
        assert_eq!(
            step_builds_base_tree_scanner(
                &WorkflowStep {
                    run: Some("set -euo pipefail \\".to_owned()),
                    ..valid_build_step.clone()
                },
                &tree_contract
            ),
            None
        );

        let tree_env = BTreeMap::from([
            (
                "PR_BASE_SHA".to_owned(),
                "${{ github.event.pull_request.base.sha }}".to_owned(),
            ),
            (
                "PR_HEAD_SHA".to_owned(),
                "${{ github.event.pull_request.head.sha }}".to_owned(),
            ),
            (
                "BASE_WORK".to_owned(),
                "${{ steps.base-scanner.outputs.base_work }}".to_owned(),
            ),
            (
                "BASE_RULES".to_owned(),
                "${{ steps.base-scanner.outputs.base_rules }}".to_owned(),
            ),
            (
                "XTASK_BIN".to_owned(),
                "${{ steps.base-scanner.outputs.xtask_bin }}".to_owned(),
            ),
        ]);
        let valid_tree_step = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: None,
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: tree_env,
            run: Some(SAMPLE_VALID_TREE_SCRIPT.to_owned()),
        };
        assert!(step_enforces_tree_and_range_gate(
            &valid_tree_step,
            &tree_contract,
            "base-scanner",
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                id: Some("scan".to_owned()),
                ..valid_tree_step.clone()
            },
            &tree_contract,
            "base-scanner",
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_tree_step.clone()
            },
            &tree_contract,
            "base-scanner",
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_tree_step.clone()
            },
            &tree_contract,
            "base-scanner",
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                uses: Some("actions/checkout@abc".to_owned()),
                ..valid_tree_step.clone()
            },
            &tree_contract,
            "base-scanner",
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                run: None,
                ..valid_tree_step.clone()
            },
            &tree_contract,
            "base-scanner",
        ));
        assert!(!step_enforces_tree_and_range_gate(
            &WorkflowStep {
                run: Some("set -euo pipefail \\".to_owned()),
                ..valid_tree_step.clone()
            },
            &tree_contract,
            "base-scanner",
        ));
        // Base-first ordering guard rejects candidate checkout before verify-cargo-config and
        // wrong step counts or step ordering.
        assert!(job_enforces_pr_tree_neutrality(
            &WorkflowJob {
                steps: vec![
                    base_checkout.clone(),
                    valid_pre_step.clone(),
                    valid_build_step.clone(),
                    valid_checkout.clone(),
                    valid_tree_step.clone(),
                ],
                ..WorkflowJob::default()
            },
            pre_action,
            &tree_contract,
        ));
        assert!(!job_enforces_pr_tree_neutrality(
            &WorkflowJob {
                steps: vec![
                    valid_checkout.clone(),
                    valid_pre_step.clone(),
                    valid_build_step.clone(),
                    valid_checkout.clone(),
                    valid_tree_step.clone(),
                ],
                ..WorkflowJob::default()
            },
            pre_action,
            &tree_contract,
        ));
        assert!(!job_enforces_pr_tree_neutrality(
            &WorkflowJob {
                steps: vec![base_checkout.clone(), valid_pre_step.clone()],
                ..WorkflowJob::default()
            },
            pre_action,
            &tree_contract,
        ));

        let meta_contract = sample_meta_contract();
        let mut meta_env = BTreeMap::new();
        meta_env.insert(
            "PR_BASE_SHA".to_owned(),
            "${{ github.event.pull_request.base.sha }}".to_owned(),
        );
        meta_env.insert(
            "PR_TITLE".to_owned(),
            "${{ github.event.pull_request.title }}".to_owned(),
        );
        meta_env.insert(
            "PR_BODY".to_owned(),
            "${{ github.event.pull_request.body }}".to_owned(),
        );
        let valid_meta_step = WorkflowStep {
            id: None,
            if_expr: None,
            continue_on_error: None,
            shell: None,
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: meta_env,
            run: Some(SAMPLE_VALID_META_SCRIPT.to_owned()),
        };
        assert!(job_enforces_pr_metadata_neutrality(
            &WorkflowJob {
                steps: vec![
                    base_checkout.clone(),
                    valid_pre_step.clone(),
                    valid_meta_step.clone(),
                ],
                ..WorkflowJob::default()
            },
            pre_action,
            &meta_contract,
        ));
        assert!(!job_enforces_pr_metadata_neutrality(
            &WorkflowJob {
                steps: vec![valid_checkout, valid_pre_step, valid_meta_step.clone()],
                ..WorkflowJob::default()
            },
            pre_action,
            &meta_contract,
        ));
        assert!(step_enforces_metadata_gate(
            &valid_meta_step,
            &meta_contract
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_meta_step.clone()
            },
            &meta_contract
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_meta_step.clone()
            },
            &meta_contract
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                uses: Some("actions/checkout@abc".to_owned()),
                ..valid_meta_step.clone()
            },
            &meta_contract
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                run: None,
                ..valid_meta_step.clone()
            },
            &meta_contract
        ));
        assert!(!step_enforces_metadata_gate(
            &WorkflowStep {
                run: Some("set -euo pipefail \\".to_owned()),
                ..valid_meta_step.clone()
            },
            &meta_contract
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
        assert_eq!(validate_ci_workflow_bindings(&gates, &ci, &pr_meta), Ok(()));
        let meta_step_if = pr_meta.replacen(
            "      - name: Checkout immutable base revision\n",
            "      - name: Checkout immutable base revision\n        if: always()\n",
            1,
        );
        assert_eq!(
            validate_ci_workflow_bindings(&gates, &ci, &meta_step_if),
            Err("pr-metadata-hygiene-job-drift".to_owned())
        );
        let meta_step_coe = pr_meta.replacen(
            "      - name: Checkout immutable base revision\n",
            "      - name: Checkout immutable base revision\n        continue-on-error: true\n",
            1,
        );
        assert_eq!(
            validate_ci_workflow_bindings(&gates, &ci, &meta_step_coe),
            Err("pr-metadata-hygiene-job-drift".to_owned())
        );
    }
    #[test]
    fn shell_forwarding_validators_enforce_strict_allowlist_and_reject_bypasses() {
        let tree_contract = sample_tree_contract();
        let meta_contract = sample_meta_contract();

        // Shell identifier validation covers valid and invalid forms.
        assert!(is_valid_shell_ident("PR_BASE_SHA"));
        assert!(is_valid_shell_ident("_var_2"));
        assert!(!is_valid_shell_ident(""));
        assert!(!is_valid_shell_ident("1BAD"));
        assert!(!is_valid_shell_ident("BAD-VAR"));

        let tree_env = BTreeMap::from([
            (
                "PR_BASE_SHA".to_owned(),
                "${{ github.event.pull_request.base.sha }}".to_owned(),
            ),
            (
                "PR_HEAD_SHA".to_owned(),
                "${{ github.event.pull_request.head.sha }}".to_owned(),
            ),
            (
                "BASE_WORK".to_owned(),
                "${{ steps.base-scanner.outputs.base_work }}".to_owned(),
            ),
            (
                "BASE_RULES".to_owned(),
                "${{ steps.base-scanner.outputs.base_rules }}".to_owned(),
            ),
            (
                "XTASK_BIN".to_owned(),
                "${{ steps.base-scanner.outputs.xtask_bin }}".to_owned(),
            ),
        ]);

        // Negative tree/range bypasses: reassignment, unset, single quotes, extra args, redirections.
        for bad_script in [
            format!("PR_BASE_SHA=HEAD\n{SAMPLE_VALID_TREE_SCRIPT}"),
            format!("unset PR_HEAD_SHA\n{SAMPLE_VALID_TREE_SCRIPT}"),
            SAMPLE_VALID_TREE_SCRIPT.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
                "'${PR_BASE_SHA}..${PR_HEAD_SHA}'",
            ),
            SAMPLE_VALID_TREE_SCRIPT.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\")",
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\" --extra)",
            ),
            SAMPLE_VALID_TREE_SCRIPT.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\")",
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\" >/dev/null)",
            ),
            SAMPLE_VALID_TREE_SCRIPT.replace(
                "\"${PR_BASE_SHA}..${PR_HEAD_SHA}\"",
                "\"${PR_BASE_SHA}..${PR_BASE_SHA}\"",
            ),
        ] {
            let step = WorkflowStep {
                env: tree_env.clone(),
                run: Some(bad_script.clone()),
                ..WorkflowStep::default()
            };
            assert!(
                !step_enforces_tree_and_range_gate(&step, &tree_contract, "base-scanner"),
                "expected tree/range bypass rejection: {bad_script}"
            );
        }

        // Invalid shell identifier in any tree-step env key must fail closed.
        for (k1, k2, k3, k4, k5) in [
            (
                "BAD-BASE",
                "PR_HEAD_SHA",
                "BASE_WORK",
                "BASE_RULES",
                "XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "BAD-HEAD",
                "BASE_WORK",
                "BASE_RULES",
                "XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "BAD-WORK",
                "BASE_RULES",
                "XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "BASE_WORK",
                "BAD-RULES",
                "XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "BASE_WORK",
                "BASE_RULES",
                "BAD-BIN",
            ),
        ] {
            let bad_ident_tree_env = BTreeMap::from([
                (
                    k1.to_owned(),
                    "${{ github.event.pull_request.base.sha }}".to_owned(),
                ),
                (
                    k2.to_owned(),
                    "${{ github.event.pull_request.head.sha }}".to_owned(),
                ),
                (
                    k3.to_owned(),
                    "${{ steps.base-scanner.outputs.base_work }}".to_owned(),
                ),
                (
                    k4.to_owned(),
                    "${{ steps.base-scanner.outputs.base_rules }}".to_owned(),
                ),
                (
                    k5.to_owned(),
                    "${{ steps.base-scanner.outputs.xtask_bin }}".to_owned(),
                ),
            ]);
            assert!(!step_enforces_tree_and_range_gate(
                &WorkflowStep {
                    env: bad_ident_tree_env,
                    run: Some(SAMPLE_VALID_TREE_SCRIPT.to_owned()),
                    ..WorkflowStep::default()
                },
                &tree_contract,
                "base-scanner",
            ));
        }

        let mut meta_env = BTreeMap::new();
        meta_env.insert(
            "PR_BASE_SHA".to_owned(),
            "${{ github.event.pull_request.base.sha }}".to_owned(),
        );
        meta_env.insert(
            "PR_TITLE".to_owned(),
            "${{ github.event.pull_request.title }}".to_owned(),
        );
        meta_env.insert(
            "PR_BODY".to_owned(),
            "${{ github.event.pull_request.body }}".to_owned(),
        );

        // Negative metadata bypasses: wrong producer, truncating format, single quotes,
        // redirections, extra pipes, variable clobbering, missing pipefail, trailing command.
        for bad_script in [
            SAMPLE_VALID_META_SCRIPT.replace("printf '%s\\n%s\\n'", "true"),
            SAMPLE_VALID_META_SCRIPT.replace("printf '%s\\n%s\\n'", "printf '%s\\n'"),
            SAMPLE_VALID_META_SCRIPT.replace("\"${PR_TITLE}\"", "'${PR_TITLE}'"),
            SAMPLE_VALID_META_SCRIPT.replace("\"${PR_BODY}\"", "'${PR_BODY}'"),
            SAMPLE_VALID_META_SCRIPT.replace("\"${PR_BODY}\"", "\"${PR_BODY}\" </dev/null"),
            SAMPLE_VALID_META_SCRIPT.replace("| (cd /tmp", "| cat | (cd /tmp"),
            SAMPLE_VALID_META_SCRIPT
                .replace("--check-text-stdin)", "--check-text-stdin) >/dev/null"),
            format!("PR_TITLE=clean\n{SAMPLE_VALID_META_SCRIPT}"),
            format!("unset PR_BODY\n{SAMPLE_VALID_META_SCRIPT}"),
            SAMPLE_VALID_META_SCRIPT.replace("set -euo pipefail\n", ""),
            "set -euo pipefail".to_owned(),
            format!("{SAMPLE_VALID_META_SCRIPT}echo done\n"),
            SAMPLE_VALID_META_SCRIPT.replace("\"${PR_BODY}\"", "\"${PR_TITLE}\""),
        ] {
            let step = WorkflowStep {
                env: meta_env.clone(),
                run: Some(bad_script.clone()),
                ..WorkflowStep::default()
            };
            assert!(
                !step_enforces_metadata_gate(&step, &meta_contract),
                "expected metadata bypass rejection: {bad_script}"
            );
        }

        // Missing or invalid shell identifiers in metadata env keys fail closed.
        for (k_base, k_title, k_body) in [
            ("BAD-BASE", "PR_TITLE", "PR_BODY"),
            ("PR_BASE_SHA", "BAD-TITLE", "PR_BODY"),
            ("PR_BASE_SHA", "PR_TITLE", "BAD-BODY"),
        ] {
            let mut bad_ident_meta_env = BTreeMap::new();
            bad_ident_meta_env.insert(
                k_base.to_owned(),
                "${{ github.event.pull_request.base.sha }}".to_owned(),
            );
            bad_ident_meta_env.insert(
                k_title.to_owned(),
                "${{ github.event.pull_request.title }}".to_owned(),
            );
            bad_ident_meta_env.insert(
                k_body.to_owned(),
                "${{ github.event.pull_request.body }}".to_owned(),
            );
            assert!(!step_enforces_metadata_gate(
                &WorkflowStep {
                    env: bad_ident_meta_env,
                    run: Some(SAMPLE_VALID_META_SCRIPT.to_owned()),
                    ..WorkflowStep::default()
                },
                &meta_contract
            ));
        }
        // Missing each required metadata env expression fails closed.
        for drop_key in ["PR_BASE_SHA", "PR_TITLE", "PR_BODY"] {
            let mut missing_env = meta_env.clone();
            missing_env.remove(drop_key);
            missing_env.insert("OTHER".to_owned(), "x".to_owned());
            assert!(!step_enforces_metadata_gate(
                &WorkflowStep {
                    env: missing_env,
                    run: Some(SAMPLE_VALID_META_SCRIPT.to_owned()),
                    ..WorkflowStep::default()
                },
                &meta_contract
            ));
        }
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
    fn custody_seal_ci_workflow_binding_enforces_pre_cargo_build_and_neutral_dir() {
        let valid_gates = SAMPLE_VALID_GATES;
        let valid_ci = "\
name: CI
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, synchronize, reopened]
  push:
    branches: [\"main\"]
permissions:
  contents: read
concurrency:
  group: ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.event.pull_request.number || github.sha }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rust-governance-linux:
    runs-on: ubuntu-24.04
    cache-mode: none
    steps:
      - name: Checkout immutable revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Windows cross-target check
        env:
          RUSTFLAGS: \"-D warnings\"
        run: cargo check --workspace --all-targets --locked --target x86_64-pc-windows-msvc
      - name: Rustdoc warnings check
        env:
          RUSTDOCFLAGS: \"-D warnings\"
        run: cargo doc --workspace --no-deps --locked
      - name: Policy and hygiene gates
        run: |
          set -euo pipefail
          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"
          trap 'rm -rf \"${xtask_target_dir}\"' EXIT
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
  rust-governance:
    name: Governance & Rust Checks
    if: always()
    needs: [rust-governance-linux, native-platform-tests]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    cache-mode: none
    steps:
      - name: Verify governance and native platform matrix results
        env:
          LINUX_RESULT: ${{ needs.rust-governance-linux.result }}
          NATIVE_MATRIX_RESULT: ${{ needs.native-platform-tests.result }}
        run: |
          set -euo pipefail
          if [ \"${LINUX_RESULT}\" != \"success\" ] || [ \"${NATIVE_MATRIX_RESULT}\" != \"success\" ]; then
            echo \"Governance (${LINUX_RESULT}) or native platform tests (${NATIVE_MATRIX_RESULT}) failed\" >&2
            exit 1
          fi
  pr-neutrality:
    name: Pull Request Neutrality
    if: github.event_name == 'pull_request'
    cache-mode: none
    steps:
      - name: Checkout immutable base revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Build base revision neutrality scanner
        id: base-scanner
        env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          set -euo pipefail
          printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")
          test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"
          test \"$(\"${git_safe[@]}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"
          test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          base_work=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-base-neutrality.XXXXXX\")\"
          xtask_target_dir=\"${base_work}/target\"
          cp -- \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\" \"${base_work}/hygiene-rules.toml\"
          base_rules=\"$(realpath \"${base_work}/hygiene-rules.toml\")\"
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          printf 'base_work=%s\\n' \"${base_work}\" >> \"${GITHUB_OUTPUT}\"
          printf 'base_rules=%s\\n' \"${base_rules}\" >> \"${GITHUB_OUTPUT}\"
          printf 'xtask_bin=%s\\n' \"${xtask_bin}\" >> \"${GITHUB_OUTPUT}\"
      - name: Checkout candidate pull request revision as data
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Check pull request tree and commit neutrality
        env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          BASE_WORK: ${{ steps.base-scanner.outputs.base_work }}
          BASE_RULES: ${{ steps.base-scanner.outputs.base_rules }}
          XTASK_BIN: ${{ steps.base-scanner.outputs.xtask_bin }}
        run: |
          set -euo pipefail
          trap 'rm -rf \"${BASE_WORK}\"' EXIT
          printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          printf '%s' \"${PR_HEAD_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          test -n \"${BASE_WORK}\"
          xtask_bin=\"${XTASK_BIN}\"
          base_rules=\"${BASE_RULES}\"
          test -x \"${xtask_bin}\"
          test ! -L \"${base_rules}\"
          test -f \"${base_rules}\"
          git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\")
          test \"$(\"${git_safe[@]}\" rev-parse --is-shallow-repository)\" = \"false\"
          \"${git_safe[@]}\" rev-parse --verify \"${PR_BASE_SHA}^{commit}\" >/dev/null
          \"${git_safe[@]}\" rev-parse --verify \"${PR_HEAD_SHA}^{commit}\" >/dev/null
          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\")
          (cd /tmp && \"${xtask_bin}\" hygiene --root \"${GITHUB_WORKSPACE}\" --rules-file \"${base_rules}\" --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\")
";
        let valid_meta = "\
name: PR Metadata Hygiene
on:
  pull_request:
    branches: [\"main\"]
    types: [opened, edited, synchronize, reopened]
permissions:
  contents: read
cache-mode: none
jobs:
  pr-metadata-neutrality:
    name: Pull Request Metadata Neutrality
    steps:
      - name: Checkout immutable base revision
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
          fetch-depth: 0
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_TITLE: ${{ github.event.pull_request.title }}
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          set -euo pipefail
          printf '%s' \"${PR_BASE_SHA}\" | grep -Eq '^[0-9a-f]{40}$'
          test \"$(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${GITHUB_WORKSPACE}\" rev-parse HEAD)\" = \"${PR_BASE_SHA}\"
          test ! -L \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          test -f \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\"
          base_rules=\"$(realpath \"${GITHUB_WORKSPACE}/ci/hygiene-rules.toml\")\"
          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-metadata.XXXXXX\")\"
          trap 'rm -rf \"${xtask_target_dir}\"' EXIT
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          printf '%s\\n%s\\n' \"${PR_TITLE}\" \"${PR_BODY}\" \\
            | (cd /tmp && \"${xtask_bin}\" hygiene --rules-file \"${base_rules}\" --check-text-stdin)
";
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, valid_ci, valid_meta),
            Ok(())
        );
        // Block-sequence `push.branches` is also accepted.
        let block_push_ci = valid_ci.replace(
            "  push:\n    branches: [\"main\"]\n",
            "  push:\n    branches:\n      - main\n",
        );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &block_push_ci, valid_meta),
            Ok(())
        );

        // `push:` trigger drift, removal, altered branches, or suppressing filters fail closed.
        for (bad_push_ci, expected) in [
            (
                valid_ci.replace("  push:\n    branches: [\"main\"]\n", ""),
                "missing-ci-push-trigger",
            ),
            (
                valid_ci.replace("  push:\n    branches: [\"main\"]\n", "  push: [main]\n"),
                "invalid-workflow-trigger",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"release\"]\n",
                ),
                "invalid-ci-push-branch-filter",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\", \"dev\"]\n",
                ),
                "invalid-ci-push-branch-filter",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: []\n",
                ),
                "invalid-ci-push-branch-filter",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\"]\n    paths: [\"crates/**\"]\n",
                ),
                "unsupported-push-trigger-property",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\"]\n    paths-ignore: [\"docs/**\"]\n",
                ),
                "unsupported-push-trigger-property",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\"]\n    branches-ignore: [\"tmp\"]\n",
                ),
                "unsupported-push-trigger-property",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\"]\n    tags: [\"v*\"]\n",
                ),
                "unsupported-push-trigger-property",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\"]\n    tags-ignore: [\"v*\"]\n",
                ),
                "unsupported-push-trigger-property",
            ),
            (
                valid_ci.replace(
                    "  push:\n    branches: [\"main\"]\n",
                    "  push:\n    branches: [\"main\"]\n    branches: [\"main\"]\n",
                ),
                "duplicate-workflow-yaml-key",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, &bad_push_ci, valid_meta),
                Err(expected.to_owned()),
                "expected `{expected}` for push trigger mutation:\n{bad_push_ci}"
            );
        }

        // Pre-Cargo action removal, reordering, early `run:`, or conditional execution fails
        // closed in `Pull Request Neutrality` and `Pull Request Metadata Neutrality` as well.
        let pr_neutrality_pre = "          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Build base revision neutrality scanner\n";
        for bad_tree_ci in [
            valid_ci.replace(
                pr_neutrality_pre,
                "          fetch-depth: 0\n      - name: Build base revision neutrality scanner\n",
            ),
            valid_ci.replace(
                pr_neutrality_pre,
                "          fetch-depth: 0\n      - run: echo early\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Build base revision neutrality scanner\n",
            ),
            valid_ci.replace(
                pr_neutrality_pre,
                "          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        if: always()\n      - name: Build base revision neutrality scanner\n",
            ),
            valid_ci.replace(
                pr_neutrality_pre,
                "          fetch-depth: 0\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        continue-on-error: true\n      - name: Build base revision neutrality scanner\n",
            ),
            format!(
                "{}      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                valid_ci.replace(
                    pr_neutrality_pre,
                    "          fetch-depth: 0\n      - name: Build base revision neutrality scanner\n",
                ),
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, &bad_tree_ci, valid_meta),
                Err("ci-hygiene-job-drift".to_owned()),
                "expected tree hygiene pre-Cargo drift rejection for:\n{bad_tree_ci}"
            );
        }
        for bad_meta_pre in [
            valid_meta.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "",
            ),
            valid_meta.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - run: echo early\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
            ),
            valid_meta.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        if: always()\n",
            ),
            valid_meta.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        continue-on-error: true\n",
            ),
            format!(
                "{}      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                valid_meta.replace(
                    "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                    "",
                )
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, valid_ci, &bad_meta_pre),
                Err("pr-metadata-hygiene-job-drift".to_owned()),
                "expected metadata pre-Cargo drift rejection for:\n{bad_meta_pre}"
            );
        }

        // Pure command-template materialization validation.
        let declared_cmd = vec![
            "${xtask_bin}".to_owned(),
            "policy-check".to_owned(),
            "--root".to_owned(),
            "${GITHUB_WORKSPACE}".to_owned(),
        ];
        assert_eq!(
            materialize_custody_seal_command(
                &declared_cmd,
                "${xtask_bin}",
                "${GITHUB_WORKSPACE}",
                "/opt/xtask",
                "/work/repo",
            ),
            Ok(vec![
                "/opt/xtask".to_owned(),
                "policy-check".to_owned(),
                "--root".to_owned(),
                "/work/repo".to_owned(),
            ])
        );
        for (bad_cmd, bin_ph, ws_ph) in [
            (
                vec![
                    "${xtask_bin}".to_owned(),
                    "policy-check".to_owned(),
                    "--root".to_owned(),
                ],
                "${xtask_bin}",
                "${GITHUB_WORKSPACE}",
            ),
            (
                vec![
                    "xtask".to_owned(),
                    "policy-check".to_owned(),
                    "--root".to_owned(),
                    "${GITHUB_WORKSPACE}".to_owned(),
                ],
                "${xtask_bin}",
                "${GITHUB_WORKSPACE}",
            ),
            (
                vec![
                    "${xtask_bin}".to_owned(),
                    "hygiene".to_owned(),
                    "--root".to_owned(),
                    "${GITHUB_WORKSPACE}".to_owned(),
                ],
                "${xtask_bin}",
                "${GITHUB_WORKSPACE}",
            ),
            (
                vec![
                    "${xtask_bin}".to_owned(),
                    "policy-check".to_owned(),
                    "--dir".to_owned(),
                    "${GITHUB_WORKSPACE}".to_owned(),
                ],
                "${xtask_bin}",
                "${GITHUB_WORKSPACE}",
            ),
            (
                vec![
                    "${xtask_bin}".to_owned(),
                    "policy-check".to_owned(),
                    "--root".to_owned(),
                    "/tmp".to_owned(),
                ],
                "${xtask_bin}",
                "${GITHUB_WORKSPACE}",
            ),
            (declared_cmd.clone(), "${other_bin}", "${GITHUB_WORKSPACE}"),
            (declared_cmd, "${xtask_bin}", "${OTHER_WS}"),
        ] {
            assert_eq!(
                materialize_custody_seal_command(
                    &bad_cmd,
                    bin_ph,
                    ws_ph,
                    "/opt/xtask",
                    "/work/repo",
                ),
                Err("invalid-custody-seal-gate-contract".to_owned())
            );
        }

        // Missing or invalid `[gates.custody_seal_gate]` binding declarations fail closed.
        let custody_section_pos = valid_gates.find("[gates.custody_seal_gate]").unwrap_or(0);
        assert!(custody_section_pos > 0);
        let mutate_custody = |needle: &str, replacement: &str| -> String {
            let (prefix, suffix) = valid_gates.split_at(custody_section_pos);
            format!("{prefix}{}", suffix.replacen(needle, replacement, 1))
        };
        for (mutated, expected) in [
            (
                mutate_custody("status_context = \"Governance & Rust Checks\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "pre_cargo_action = \"./.github/actions/verify-cargo-config\"\n",
                    "",
                ),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody("target_dir_placeholder = \"${xtask_target_dir}\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]\n",
                    "",
                ),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "target_dir_placeholder = \"${xtask_target_dir}\"",
                    "target_dir_placeholder = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "target_dir_placeholder = \"${xtask_target_dir}\"",
                    "target_dir_placeholder = \"${other_target_dir}\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody("\"--target-dir\", \"${xtask_target_dir}\", ", ""),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody("binary_placeholder = \"${xtask_bin}\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody("workspace_placeholder = \"${GITHUB_WORKSPACE}\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]\n",
                    "",
                ),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody("neutral_working_directory = \"/tmp\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "status_context = \"Governance & Rust Checks\"",
                    "status_context = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "pre_cargo_action = \"./.github/actions/verify-cargo-config\"",
                    "pre_cargo_action = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "binary_placeholder = \"${xtask_bin}\"",
                    "binary_placeholder = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "workspace_placeholder = \"${GITHUB_WORKSPACE}\"",
                    "workspace_placeholder = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]",
                    "command = [\"cargo\", \"xtask\", \"policy-check\"]",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"tmp\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"/tmp dir\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"/tmp;id\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"/tmp&id\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"/tmp|id\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "precondition = \"locked-toolchain-and-offline-metadata-cache\"\n",
                    "",
                ),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "precondition = \"locked-toolchain-and-offline-metadata-cache\"",
                    "precondition = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "precondition = \"locked-toolchain-and-offline-metadata-cache\"",
                    "precondition = \"none\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "precondition = \"locked-toolchain-and-offline-metadata-cache\"",
                    "precondition = \"locked-toolchain-and-kani-verifier-provisioned\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(&mutated, valid_ci, valid_meta),
                Err(expected.to_owned()),
                "expected `{expected}` for gates mutation:\n{mutated}"
            );
        }

        // Renamed/missing CI custody-seal executor or aggregate job fails closed.
        let renamed_job = valid_ci.replace("Governance & Rust Checks", "Other Governance");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &renamed_job, valid_meta),
            Err("missing-ci-custody-seal-job".to_owned())
        );
        let renamed_executor =
            valid_ci.replacen("  rust-governance-linux:\n", "  other-linux:\n", 1);
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &renamed_executor, valid_meta),
            Err("missing-ci-custody-seal-job".to_owned())
        );
        let duplicate_aggregate = format!(
            "{valid_ci}  rust-governance-dup:\n    name: Governance & Rust Checks\n    steps:\n      - run: echo dup\n"
        );
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &duplicate_aggregate, valid_meta),
            Err("duplicate-hygiene-job".to_owned())
        );
        for (mutated_id, expected) in [
            (
                mutate_custody("executor_job = \"rust-governance-linux\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody("native_matrix_job = \"native-platform-tests\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                mutate_custody(
                    "executor_job = \"rust-governance-linux\"",
                    "executor_job = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "native_matrix_job = \"native-platform-tests\"",
                    "native_matrix_job = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "executor_job = \"rust-governance-linux\"",
                    "executor_job = \"bad$job\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "native_matrix_job = \"native-platform-tests\"",
                    "native_matrix_job = \"bad$job\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                mutate_custody(
                    "native_matrix_job = \"native-platform-tests\"",
                    "native_matrix_job = \"rust-governance-linux\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(&mutated_id, valid_ci, valid_meta),
                Err(expected.to_owned()),
                "expected `{expected}` for job-id contract mutation:\n{mutated_id}"
            );
        }

        // Weakened CI job conditions, pre-Cargo ordering, build/realpath/neutral-dir drift,
        // aggregate job drift, missing pipefail, `;` separator, variable reassignment, control
        // flow, early exit, traps, aliases, functions, or extra commands all fail closed.
        for bad_ci in [
            valid_ci.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    name: Unexpected Display Name\n",
            ),
            valid_ci.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    if: github.event_name == 'push'\n",
            ),
            valid_ci.replace(
                "  rust-governance-linux:\n",
                "  rust-governance-linux:\n    continue-on-error: true\n",
            ),
            valid_ci.replace("    if: always()\n", "    if: success()\n"),
            valid_ci.replace(
                "    name: Governance & Rust Checks\n",
                "    name: Governance & Rust Checks\n    continue-on-error: true\n",
            ),
            valid_ci.replace(
                "    name: Governance & Rust Checks\n",
                "    name: Governance & Rust Checks\n    env:\n      EXTRA: \"1\"\n",
            ),
            valid_ci.replace(
                "    needs: [rust-governance-linux, native-platform-tests]\n",
                "    needs: [rust-governance-linux]\n",
            ),
            valid_ci.replace(
                "    needs: [rust-governance-linux, native-platform-tests]\n",
                "    needs: [rust-governance-linux, other-job]\n",
            ),
            valid_ci.replace(
                "    needs: [rust-governance-linux, native-platform-tests]\n",
                "    needs: [rust-governance-linux, native-platform-tests]\n    strategy:\n      fail-fast: false\n",
            ),
            valid_ci.replace(
                "      - name: Verify governance and native platform matrix results\n",
                "      - id: agg\n        name: Verify governance and native platform matrix results\n",
            ),
            valid_ci.replace(
                "      - name: Verify governance and native platform matrix results\n",
                "      - name: Verify governance and native platform matrix results\n        if: always()\n",
            ),
            valid_ci.replace(
                "      - name: Verify governance and native platform matrix results\n",
                "      - name: Verify governance and native platform matrix results\n        continue-on-error: true\n",
            ),
            valid_ci.replace(
                "      - name: Verify governance and native platform matrix results\n",
                "      - name: Verify governance and native platform matrix results\n        shell: bash\n",
            ),
            valid_ci.replace(
                "          NATIVE_MATRIX_RESULT: ${{ needs.native-platform-tests.result }}\n",
                "          NATIVE_MATRIX_RESULT: success\n",
            ),
            valid_ci.replace(
                "          LINUX_RESULT: ${{ needs.rust-governance-linux.result }}\n",
                "          1BAD: ${{ needs.rust-governance-linux.result }}\n",
            ),
            valid_ci.replace(
                "          if [ \"${LINUX_RESULT}\" != \"success\" ] || [ \"${NATIVE_MATRIX_RESULT}\" != \"success\" ]; then\n",
                "          if [ \"${LINUX_RESULT}\" != \"success\" ]; then\n",
            ),
            valid_ci.replacen(
                "      - name: Checkout immutable revision\n",
                "      - name: Checkout immutable revision\n        if: always()\n",
                1,
            ),
            valid_ci.replacen(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n",
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        continue-on-error: true\n",
                1,
            ),
            valid_ci.replacen(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Early shell step\n        run: echo before-precheck\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                1,
            ),
            valid_ci.replacen(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/other-action\n",
                1,
            ),
            valid_ci.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Windows cross-target check\n",
                "      - name: Windows cross-target check\n",
            ),
            valid_ci.replacen("          set -euo pipefail\n", "", 1),
            valid_ci.replace(
                "          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"\n",
                "          xtask_target_dir=\"/tmp/static\"\n",
            ),
            valid_ci.replace(
                "          trap 'rm -rf \"${xtask_target_dir}\"' EXIT\n",
                "",
            ),
            valid_ci.replacen(
                "cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask",
                "cargo build --package xtask --bin xtask",
                1,
            ),
            valid_ci.replacen(
                "xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"",
                "xtask_bin=\"$(realpath \"${CARGO_TARGET_DIR:-${GITHUB_WORKSPACE}/target}/debug/xtask\")\"",
                1,
            ),
            valid_ci.replacen("(cd /tmp &&", "(cd /var/tmp &&", 1),
            valid_ci.replacen("(cd /tmp &&", "(cd /tmp;", 1),
            valid_ci.replace(
                "\"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")",
                "\"${xtask_bin}\" policy-check)",
            ),
            valid_ci.replacen(
                "          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n",
                "          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n",
                1,
            ),
            valid_ci.replacen(
                "          (cd /tmp &&",
                "          xtask_bin=/bin/true\n          (cd /tmp &&",
                1,
            ),
            valid_ci.replacen(
                "          (cd /tmp &&",
                "          GITHUB_WORKSPACE=/tmp\n          (cd /tmp &&",
                1,
            ),
            valid_ci.replacen(
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          exit 0\n",
                1,
            ),
            valid_ci.replacen(
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          if false; then\n",
                1,
            ),
            valid_ci.replacen(
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          trap 'exit 0' ERR\n",
                1,
            ),
            valid_ci.replacen(
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          alias realpath='echo /bin/true'\n",
                1,
            ),
            valid_ci.replacen(
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          realpath() { echo /bin/true; }\n",
                1,
            ),
            valid_ci.replacen(
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n          echo extra\n",
                1,
            ),
            valid_ci.replacen(
                "          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n",
                "          echo unexpected-fifth-line\n",
                1,
            ),
            valid_ci.replace(
                "      - name: Policy and hygiene gates\n        run: |\n",
                "      - name: Policy and hygiene gates\n        env:\n          GITHUB_WORKSPACE: /tmp\n        run: |\n",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, &bad_ci, valid_meta),
                Err("ci-custody-seal-job-drift".to_owned()),
                "expected custody-seal job drift rejection for:\n{bad_ci}"
            );
        }

        // Workflow-level and step-level RUSTFLAGS / RUSTDOCFLAGS / Cargo override env injection
        // across all CI jobs (including non-hygiene jobs and step-level build envs) fails closed.
        for (bad_env_ci, expected) in [
            (
                valid_ci.replace(
                    "RUSTFLAGS: \"-D warnings\"",
                    "RUSTFLAGS: '--cfg feature=\"custody-seal-gate\"'",
                ),
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                valid_ci.replace(
                    "RUSTFLAGS: \"-D warnings\"",
                    "RUSTFLAGS: \"-C linker=/tmp/evil\"",
                ),
                "uninspected-custody-seal-rustflag",
            ),
            (
                valid_ci.replace(
                    "RUSTFLAGS: \"-D warnings\"",
                    "CARGO_BUILD_RUSTFLAGS: \"--cap-lints=allow\"",
                ),
                "unauthorized-unsafe-lint-override",
            ),
            (
                valid_ci.replace(
                    "RUSTFLAGS: \"-D warnings\"",
                    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS: \"-C link-arg=-Wl,--evil\"",
                ),
                "uninspected-custody-seal-rustflag",
            ),
            (
                valid_ci.replace(
                    "RUSTFLAGS: \"-D warnings\"",
                    "CARGO_ENCODED_RUSTFLAGS: '--cfg\x1ffeature=\"custody-seal-gate\"'",
                ),
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                valid_ci.replace(
                    "RUSTDOCFLAGS: \"-D warnings\"",
                    "RUSTDOCFLAGS: \"-C linker=/tmp/evil\"",
                ),
                "uninspected-custody-seal-rustflag",
            ),
            (
                valid_ci.replace("RUSTFLAGS: \"-D warnings\"", "RUSTC_WRAPPER: \"/tmp/evil\""),
                "uninspected-workflow-rustc-override",
            ),
            (
                valid_ci.replace("RUSTFLAGS: \"-D warnings\"", "CARGO_HOME: \"/tmp/evil\""),
                "forbidden-workflow-env: CARGO_HOME",
            ),
            (
                valid_ci.replace(
                    "RUSTFLAGS: \"-D warnings\"",
                    "CARGO_PROFILE_DEV_RUSTFLAGS: \"-A unsafe_code\"",
                ),
                "uninspected-workflow-rustc-override",
            ),
            (
                format!(
                    "{valid_ci}  sibling:\n    needs: [rust-governance]\n    env:\n      RUSTFLAGS: '--cfg feature=\"custody-seal-gate\"'\n    steps:\n      - id: s1\n        run: cargo test\n"
                ),
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                format!(
                    "{valid_ci}  sibling:\n    needs: [rust-governance]\n    steps:\n      - id: s1\n        env:\n          CARGO_PATCH_CRATES_IO_FOO_PATH: \"/tmp/pwn\"\n        run: cargo test\n"
                ),
                "forbidden-ambient-cargo-env: CARGO_PATCH_CRATES_IO_FOO_PATH",
            ),
            (
                format!(
                    "{valid_ci}  sibling:\n    needs: [rust-governance]\n    steps:\n      - id: \"unclosed\n        run: cargo test\n"
                ),
                "malformed-workflow-yaml",
            ),
            (
                valid_ci.replace(
                    "      - name: Policy and hygiene gates\n        run: |\n",
                    "      - id: policy_gate\n        name: Policy and hygiene gates\n        run: |\n",
                ),
                "ci-custody-seal-job-drift",
            ),
            (
                valid_ci.replace(
                    "      - name: Policy and hygiene gates\n        run: |\n",
                    "      - shell: bash\n        name: Policy and hygiene gates\n        run: |\n",
                ),
                "unsupported-hygiene-step-property",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(valid_gates, &bad_env_ci, valid_meta),
                Err(expected.to_owned()),
                "expected `{expected}` for workflow env mutation:\n{bad_env_ci}"
            );
        }

        // Direct step predicate guards (`uses`, `if`, `continue-on-error`, `env`, missing `run`,
        // dangling continuation, bad shell, exact 6-line and 7-line forms).
        let build_cmd = "cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask";
        let expected_invoke = "\"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\"";
        let tree_hygiene_cmd = "cargo xtask hygiene --rules-file ci/hygiene-rules.toml";
        let valid_step = WorkflowStep {
            id: None,
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            if_expr: None,
            continue_on_error: None,
            shell: None,
            env: BTreeMap::new(),
            run: Some(
                "set -euo pipefail\n\
                 xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"\n\
                 trap 'rm -rf \"${xtask_target_dir}\"' EXIT\n\
                 cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n\
                 xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n\
                 (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")\n"
                    .to_owned(),
            ),
        };
        assert!(step_enforces_custody_seal_gate(
            &valid_step,
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(step_enforces_custody_seal_gate(
            &WorkflowStep {
                run: Some(format!(
                    "{}{tree_hygiene_cmd}\n",
                    valid_step.run.as_deref().unwrap_or("")
                )),
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                uses: Some("./.github/actions/verify-cargo-config".to_owned()),
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                env: BTreeMap::from([("EXTRA".to_owned(), "1".to_owned())]),
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                run: None,
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                run: Some("set -euo pipefail \\\n".to_owned()),
                ..valid_step.clone()
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));
        assert!(!step_enforces_custody_seal_gate(
            &WorkflowStep {
                run: Some(
                    "set -euo pipefail\n\
                     cargo build --locked --profile dev --package xtask --bin xtask || true\n"
                        .to_owned(),
                ),
                ..valid_step
            },
            build_cmd,
            expected_invoke,
            "/tmp",
            tree_hygiene_cmd,
        ));

        // Direct checks for placeholder mismatch and strict pre-cargo step ordering (`pre_idx < gate_idx`).
        assert_eq!(
            materialize_custody_seal_command(
                &[
                    "${other_bin}".to_owned(),
                    "policy-check".to_owned(),
                    "--root".to_owned(),
                    "${GITHUB_WORKSPACE}".to_owned(),
                ],
                "${other_bin}",
                "${GITHUB_WORKSPACE}",
                "/bin/xtask",
                "/ws",
            ),
            Err("invalid-custody-seal-gate-contract".to_owned())
        );
        assert_eq!(
            materialize_custody_seal_command(
                &[
                    "${xtask_bin}".to_owned(),
                    "policy-check".to_owned(),
                    "--root".to_owned(),
                    "${OTHER_WS}".to_owned(),
                ],
                "${xtask_bin}",
                "${OTHER_WS}",
                "/bin/xtask",
                "/ws",
            ),
            Err("invalid-custody-seal-gate-contract".to_owned())
        );
        let pre_action = "./.github/actions/verify-cargo-config";
        let single_pre_job = WorkflowJob {
            steps: vec![WorkflowStep {
                id: None,
                uses: Some(pre_action.to_owned()),
                has_with: false,
                with: BTreeMap::new(),
                if_expr: None,
                continue_on_error: None,
                shell: None,
                env: BTreeMap::new(),
                run: None,
            }],
            ..WorkflowJob::default()
        };
        assert!(!job_enforces_pre_cargo_action(
            &single_pre_job,
            pre_action,
            Some(0),
        ));
    }

    #[test]
    fn pr_neutrality_gate_contracts_reject_missing_and_invalid_fields() {
        let tree_section_end = SAMPLE_VALID_GATES
            .find("[gates.pr_metadata_neutrality]")
            .unwrap_or(0);
        assert!(tree_section_end > 0);
        let meta_section_end = SAMPLE_VALID_GATES
            .find("[gates.custody_seal_gate]")
            .unwrap_or(0);
        assert!(meta_section_end > tree_section_end);

        let mutate_tree = |needle: &str, replacement: &str| -> String {
            let (tree_part, rest) = SAMPLE_VALID_GATES.split_at(tree_section_end);
            format!("{}{rest}", tree_part.replacen(needle, replacement, 1))
        };
        let mutate_tree_all = |needle: &str, replacement: &str| -> String {
            let (tree_part, rest) = SAMPLE_VALID_GATES.split_at(tree_section_end);
            format!("{}{rest}", tree_part.replace(needle, replacement))
        };
        let mutate_meta = |needle: &str, replacement: &str| -> String {
            let prefix = &SAMPLE_VALID_GATES[..tree_section_end];
            let meta_part = &SAMPLE_VALID_GATES[tree_section_end..meta_section_end];
            let suffix = &SAMPLE_VALID_GATES[meta_section_end..];
            format!(
                "{prefix}{}{suffix}",
                meta_part.replacen(needle, replacement, 1)
            )
        };
        let mutate_meta_all = |needle: &str, replacement: &str| -> String {
            let prefix = &SAMPLE_VALID_GATES[..tree_section_end];
            let meta_part = &SAMPLE_VALID_GATES[tree_section_end..meta_section_end];
            let suffix = &SAMPLE_VALID_GATES[meta_section_end..];
            format!("{prefix}{}{suffix}", meta_part.replace(needle, replacement))
        };

        assert_eq!(
            parse_pr_tree_neutrality_contract(SAMPLE_VALID_GATES),
            Ok(sample_tree_contract())
        );
        assert_eq!(
            parse_pr_metadata_neutrality_contract(SAMPLE_VALID_GATES),
            Ok(sample_meta_contract())
        );

        for (mutated, expected) in [
            (
                mutate_tree("status_context = \"Pull Request Neutrality\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "status_context = \"Pull Request Neutrality\"",
                    "status_context = 42",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "base_revision_source = \"github.event.pull_request.base.sha\"\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "base_revision_source = \"github.event.pull_request.base.sha\"",
                    "base_revision_source = \"github.sha\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("checkout_mode = \"base-first-then-candidate-data\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "checkout_mode = \"base-first-then-candidate-data\"",
                    "checkout_mode = \"candidate-only\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("rules_path_mode = \"absolute-base-path\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "rules_path_mode = \"absolute-base-path\"",
                    "rules_path_mode = \"relative\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("target_dir_placeholder = \"${xtask_target_dir}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "target_dir_placeholder = \"${xtask_target_dir}\"",
                    "target_dir_placeholder = \"${other}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree("\"--target-dir\", \"${xtask_target_dir}\", ", ""),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("binary_placeholder = \"${xtask_bin}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree_all("${xtask_bin}", "${other_bin}"),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "binary_placeholder = \"${xtask_bin}\"",
                    "binary_placeholder = \"${other_bin}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("workspace_placeholder = \"${GITHUB_WORKSPACE}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree_all("${GITHUB_WORKSPACE}", "${OTHER_WS}"),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "workspace_placeholder = \"${GITHUB_WORKSPACE}\"",
                    "workspace_placeholder = \"${OTHER_WS}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("rules_placeholder = \"${base_rules}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree_all("${base_rules}", "${other_rules}"),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "rules_placeholder = \"${base_rules}\"",
                    "rules_placeholder = \"${other_rules}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "tree_command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\"]\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "tree_command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\"]",
                    "tree_command = [\"cargo\", \"xtask\", \"hygiene\"]",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree(
                    "command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]",
                    "command = [\"cargo\", \"xtask\", \"hygiene\", \"--check-git-range\"]",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_tree("neutral_working_directory = \"/tmp\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_tree(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"tmp\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
        ] {
            assert_eq!(
                parse_pr_tree_neutrality_contract(&mutated),
                Err(expected.to_owned()),
                "expected `{expected}` for tree neutrality contract mutation:\n{mutated}"
            );
        }

        for (mutated, expected) in [
            (
                mutate_meta(
                    "status_context = \"Pull Request Metadata Neutrality\"\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "status_context = \"Pull Request Metadata Neutrality\"",
                    "status_context = 42",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta(
                    "base_revision_source = \"github.event.pull_request.base.sha\"\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "base_revision_source = \"github.event.pull_request.base.sha\"",
                    "base_revision_source = \"github.sha\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta("checkout_mode = \"base-only-no-credentials\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "checkout_mode = \"base-only-no-credentials\"",
                    "checkout_mode = \"candidate\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta("rules_path_mode = \"absolute-base-path\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "rules_path_mode = \"absolute-base-path\"",
                    "rules_path_mode = \"relative\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta("target_dir_placeholder = \"${xtask_target_dir}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "target_dir_placeholder = \"${xtask_target_dir}\"",
                    "target_dir_placeholder = \"${other}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta(
                    "build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta("\"--target-dir\", \"${xtask_target_dir}\", ", ""),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta("binary_placeholder = \"${xtask_bin}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta_all("${xtask_bin}", "${other_bin}"),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta(
                    "binary_placeholder = \"${xtask_bin}\"",
                    "binary_placeholder = \"${other_bin}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta("rules_placeholder = \"${base_rules}\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta_all("${base_rules}", "${other_rules}"),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta(
                    "rules_placeholder = \"${base_rules}\"",
                    "rules_placeholder = \"${other_rules}\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta(
                    "command = [\"${xtask_bin}\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]\n",
                    "",
                ),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "command = [\"${xtask_bin}\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]",
                    "command = [\"cargo\", \"xtask\", \"hygiene\", \"--check-text-stdin\"]",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
            (
                mutate_meta("neutral_working_directory = \"/tmp\"\n", ""),
                "missing-pr-hygiene-gate",
            ),
            (
                mutate_meta(
                    "neutral_working_directory = \"/tmp\"",
                    "neutral_working_directory = \"/tmp;id\"",
                ),
                "invalid-pr-hygiene-input-contract",
            ),
        ] {
            assert_eq!(
                parse_pr_metadata_neutrality_contract(&mutated),
                Err(expected.to_owned()),
                "expected `{expected}` for metadata neutrality contract mutation:\n{mutated}"
            );
        }

        // Duplicate `with:` keys in a workflow step fail closed.
        let dup_with = "\
jobs:
  g:
    name: Gate
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 0
          fetch-depth: 1
";
        assert_eq!(
            parse_workflow_job(dup_with, "Gate"),
            Err("duplicate-workflow-yaml-key".to_owned())
        );

        // Strict safe-path allowlist for neutral_working_directory rejects root, trailing slash,
        // empty/dot/parent segments, and shell metacharacters.
        for valid_dir in ["/a", "/tmp", "/var/tmp", "/tmp/munio_work-1.0"] {
            assert_eq!(
                validate_neutral_working_directory(valid_dir, "bad-dir"),
                Ok(()),
                "expected valid neutral working directory: {valid_dir}"
            );
        }
        for invalid_dir in [
            "",
            "/",
            "tmp",
            "/tmp/",
            "/tmp//sub",
            "/tmp/.",
            "/tmp/..",
            "/tmp/$(id)",
            "/tmp/`id`",
            "/tmp/'a'",
            "/tmp/\"a\"",
            "/tmp/(a)",
            "/tmp/a>b",
            "/tmp/a<b",
            "/tmp/a\\b",
            "/tmp/a*b",
            "/tmp/a?b",
            "/tmp/a;b",
            "/tmp/a&b",
            "/tmp/a|b",
            "/tmp/a b",
        ] {
            assert_eq!(
                validate_neutral_working_directory(invalid_dir, "bad-dir"),
                Err("bad-dir".to_owned()),
                "expected neutral working directory rejection: {invalid_dir}"
            );
        }

        // Invalid shell identifiers for any single metadata env binding must fail closed.
        let meta_contract = sample_meta_contract();
        for (base_name, title_name, body_name) in [
            ("1BAD_BASE", "PR_TITLE", "PR_BODY"),
            ("PR_BASE_SHA", "1BAD_TITLE", "PR_BODY"),
            ("PR_BASE_SHA", "PR_TITLE", "1BAD_BODY"),
        ] {
            let mut env = BTreeMap::new();
            env.insert(
                base_name.to_owned(),
                "${{ github.event.pull_request.base.sha }}".to_owned(),
            );
            env.insert(
                title_name.to_owned(),
                "${{ github.event.pull_request.title }}".to_owned(),
            );
            env.insert(
                body_name.to_owned(),
                "${{ github.event.pull_request.body }}".to_owned(),
            );
            let bad_step = WorkflowStep {
                id: None,
                uses: None,
                has_with: false,
                with: BTreeMap::new(),
                if_expr: None,
                continue_on_error: None,
                shell: None,
                env,
                run: Some(format!(
                    "set -euo pipefail\n\
                     printf '%s' \"${{{base_name}}}\" | grep -Eq '^[0-9a-f]{{40}}$'\n\
                     test \"$(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${{GITHUB_WORKSPACE}}\" rev-parse HEAD)\" = \"${{{base_name}}}\"\n\
                     test ! -L \"${{GITHUB_WORKSPACE}}/ci/hygiene-rules.toml\"\n\
                     test -f \"${{GITHUB_WORKSPACE}}/ci/hygiene-rules.toml\"\n\
                     base_rules=\"$(realpath \"${{GITHUB_WORKSPACE}}/ci/hygiene-rules.toml\")\"\n\
                     xtask_target_dir=\"$(mktemp -d \"${{RUNNER_TEMP:-/tmp}}/munio-xtask-metadata.XXXXXX\")\"\n\
                     trap 'rm -rf \"${{xtask_target_dir}}\"' EXIT\n\
                     cargo build --locked --profile dev --target-dir \"${{xtask_target_dir}}\" --package xtask --bin xtask\n\
                     xtask_bin=\"$(realpath \"${{xtask_target_dir}}/debug/xtask\")\"\n\
                     printf '%s\\n%s\\n' \"${{{title_name}}}\" \"${{{body_name}}}\" | (cd /tmp && \"${{xtask_bin}}\" hygiene --rules-file \"${{base_rules}}\" --check-text-stdin)\n"
                )),
            };
            assert!(
                !step_enforces_metadata_gate(&bad_step, &meta_contract),
                "expected invalid env identifier ({base_name}, {title_name}, {body_name}) to fail closed"
            );
        }

        // Invalid shell identifiers for any single tree+range env binding must fail closed.
        let tree_contract = sample_tree_contract();
        let make_tree_step = |base_name: &str,
                              head_name: &str,
                              work_name: &str,
                              rules_name: &str,
                              bin_name: &str|
         -> WorkflowStep {
            let mut env = BTreeMap::new();
            env.insert(
                base_name.to_owned(),
                "${{ github.event.pull_request.base.sha }}".to_owned(),
            );
            env.insert(
                head_name.to_owned(),
                "${{ github.event.pull_request.head.sha }}".to_owned(),
            );
            env.insert(
                work_name.to_owned(),
                "${{ steps.base-scanner.outputs.base_work }}".to_owned(),
            );
            env.insert(
                rules_name.to_owned(),
                "${{ steps.base-scanner.outputs.base_rules }}".to_owned(),
            );
            env.insert(
                bin_name.to_owned(),
                "${{ steps.base-scanner.outputs.xtask_bin }}".to_owned(),
            );
            WorkflowStep {
                id: None,
                uses: None,
                has_with: false,
                with: BTreeMap::new(),
                if_expr: None,
                continue_on_error: None,
                shell: None,
                env,
                run: Some(format!(
                    "set -euo pipefail\n\
                     trap 'rm -rf \"${{{work_name}}}\"' EXIT\n\
                     printf '%s' \"${{{base_name}}}\" | grep -Eq '^[0-9a-f]{{40}}$'\n\
                     printf '%s' \"${{{head_name}}}\" | grep -Eq '^[0-9a-f]{{40}}$'\n\
                     test -n \"${{{work_name}}}\"\n\
                     xtask_bin=\"${{{bin_name}}}\"\n\
                     base_rules=\"${{{rules_name}}}\"\n\
                     test -x \"${{xtask_bin}}\"\n\
                     test ! -L \"${{base_rules}}\"\n\
                     test -f \"${{base_rules}}\"\n\
                     git_safe=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_LAZY_FETCH=1 git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat -c protocol.ext.allow=never --no-replace-objects -C \"${{GITHUB_WORKSPACE}}\")\n\
                     test \"$(\"${{git_safe[@]}}\" rev-parse --is-shallow-repository)\" = \"false\"\n\
                     \"${{git_safe[@]}}\" rev-parse --verify \"${{{base_name}}}^{{commit}}\" >/dev/null\n\
                     \"${{git_safe[@]}}\" rev-parse --verify \"${{{head_name}}}^{{commit}}\" >/dev/null\n\
                     (cd /tmp && \"${{xtask_bin}}\" hygiene --root \"${{GITHUB_WORKSPACE}}\" --rules-file \"${{base_rules}}\")\n\
                     (cd /tmp && \"${{xtask_bin}}\" hygiene --root \"${{GITHUB_WORKSPACE}}\" --rules-file \"${{base_rules}}\" --check-git-range \"${{{base_name}}}..${{{head_name}}}\")\n"
                )),
            }
        };
        assert!(step_enforces_tree_and_range_gate(
            &make_tree_step(
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "BASE_SCANNER_WORK",
                "BASE_RULES",
                "BASE_XTASK_BIN",
            ),
            &tree_contract,
            "base-scanner",
        ));
        for (base_name, head_name, work_name, rules_name, bin_name) in [
            (
                "1BAD_BASE",
                "PR_HEAD_SHA",
                "BASE_SCANNER_WORK",
                "BASE_RULES",
                "BASE_XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "1BAD_HEAD",
                "BASE_SCANNER_WORK",
                "BASE_RULES",
                "BASE_XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "1BAD_WORK",
                "BASE_RULES",
                "BASE_XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "BASE_SCANNER_WORK",
                "1BAD_RULES",
                "BASE_XTASK_BIN",
            ),
            (
                "PR_BASE_SHA",
                "PR_HEAD_SHA",
                "BASE_SCANNER_WORK",
                "BASE_RULES",
                "1BAD_BIN",
            ),
        ] {
            let bad_step = make_tree_step(base_name, head_name, work_name, rules_name, bin_name);
            assert!(
                !step_enforces_tree_and_range_gate(&bad_step, &tree_contract, "base-scanner"),
                "expected invalid tree env identifier ({base_name}, {head_name}, {work_name}, {rules_name}, {bin_name}) to fail closed"
            );
        }
    }

    #[test]
    fn scheduled_workflow_bindings_enforce_pre_cargo_and_neutral_policy_check() {
        let valid_gates = "\
[gates.pr_tree_and_commits_neutrality]
status_context = \"Pull Request Neutrality\"
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-git-range\"]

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
";
        let valid_scheduled = "\
name: Scheduled Advisory Checks
on:
  schedule:
    - cron: \"0 4 * * 1\"
  workflow_dispatch:
permissions:
  contents: read
cache-mode: none
jobs:
  scheduled-governance:
    name: Weekly Advisory Governance Check
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - name: Checkout main
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Policy and hygiene gates
        run: |
          set -euo pipefail
          xtask_target_dir=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/munio-xtask-policy.XXXXXX\")\"
          trap 'rm -rf \"${xtask_target_dir}\"' EXIT
          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask
          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"
          (cd /tmp && \"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
  parser-property-targets:
    name: Bounded Parser Property Targets
    runs-on: ubuntu-24.04
    timeout-minutes: 25
    env:
      MUNIO_FUZZ_ITERATIONS: \"16384\"
      MUNIO_FUZZ_SEED: \"${{ github.run_id }}\"
    steps:
      - name: Checkout main
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - name: Run targets
        run: cargo test --workspace --locked
";
        assert_eq!(
            validate_scheduled_workflow_bindings(valid_gates, valid_scheduled),
            Ok(())
        );

        // Top-level YAML hazards, missing triggers, duplicate/unsupported properties fail closed.
        for (bad, expected) in [
            (
                valid_scheduled.replace("  schedule:\n    - cron: \"0 4 * * 1\"\n", ""),
                "missing-scheduled-trigger",
            ),
            (
                valid_scheduled.replace("on:\n", "on: workflow_dispatch\n"),
                "invalid-workflow-trigger",
            ),
            (
                valid_scheduled.replace("jobs:\n", "jobs: {}\n"),
                "unsupported-workflow-yaml",
            ),
            (
                valid_scheduled.replace("jobs:\n", "jobs: invalid\n"),
                "malformed-workflow-yaml",
            ),
            (
                format!("env:\n  FOO: bar\n{valid_scheduled}"),
                "unsupported-workflow-property",
            ),
            (
                format!("name: Dup\n{valid_scheduled}"),
                "duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled.replace("  scheduled-governance:", "  other-governance:"),
                "missing-scheduled-governance-job",
            ),
            (
                valid_scheduled.replace("    env:\n", "    env: inline\n"),
                "malformed-workflow-yaml",
            ),
            (
                valid_scheduled.replace(
                    "      MUNIO_FUZZ_SEED: \"${{ github.run_id }}\"\n",
                    "      MUNIO_FUZZ_ITERATIONS: \"999\"\n",
                ),
                "duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled.replace(
                    "      MUNIO_FUZZ_SEED: \"${{ github.run_id }}\"\n",
                    "      bad-env-line-without-colon\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                valid_scheduled.replace(
                    "      MUNIO_FUZZ_SEED: \"${{ github.run_id }}\"\n",
                    "      MUNIO_FUZZ_SEED: \"unterminated\n",
                ),
                "malformed-workflow-yaml",
            ),
            (
                valid_scheduled
                    .replace("  schedule:\n    - cron: \"0 4 * * 1\"\n", "")
                    .replace("  scheduled-governance:\n", "  schedule:\n"),
                "missing-scheduled-trigger",
            ),
            (
                valid_scheduled.replace("  schedule:\n", "  bad-trigger-without-colon\n"),
                "malformed-workflow-yaml",
            ),
            (
                format!("bare-top-line\n{valid_scheduled}"),
                "malformed-workflow-yaml",
            ),
        ] {
            assert_eq!(
                validate_scheduled_workflow_bindings(valid_gates, &bad),
                Err(expected.to_owned()),
                "expected `{expected}` for scheduled workflow:\n{bad}"
            );
        }

        // Drift in governance job, pre-Cargo ordering, Cargo/Rust env overrides, or step disabling.
        for drift in [
            valid_scheduled.replace(
                "    name: Weekly Advisory Governance Check\n",
                "    name: Weekly Advisory Governance Check\n    if: github.ref == 'refs/heads/main'\n",
            ),
            valid_scheduled.replace(
                "    name: Weekly Advisory Governance Check\n",
                "    name: Weekly Advisory Governance Check\n    continue-on-error: true\n",
            ),
            valid_scheduled.replace(
                "    name: Weekly Advisory Governance Check\n",
                "    name: Weekly Advisory Governance Check\n    env:\n      BENIGN: \"1\"\n",
            ),
            valid_scheduled.replace(
                "      MUNIO_FUZZ_ITERATIONS: \"16384\"\n",
                "      RUSTFLAGS: \"-D warnings\"\n",
            ),
            valid_scheduled.replace(
                "      - name: Run targets\n        run: cargo test --workspace --locked\n",
                "      - name: Run targets\n        env:\n          CARGO_BUILD_JOBS: \"2\"\n        run: cargo test --workspace --locked\n",
            ),
            valid_scheduled.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Policy and hygiene gates\n",
                "      - name: Policy and hygiene gates\n",
            ),
            valid_scheduled.replace(
                "      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - name: Run targets\n",
                "      - name: Run targets\n",
            ),
            valid_scheduled.replace(
                "      - name: Run targets\n        run: cargo test --workspace --locked\n",
                "      - name: Run targets\n        if: always()\n        run: cargo test --workspace --locked\n",
            ),
            valid_scheduled.replace(
                "      - name: Run targets\n        run: cargo test --workspace --locked\n",
                "      - name: Run targets\n        continue-on-error: true\n        run: cargo test --workspace --locked\n",
            ),
            valid_scheduled.replace("(cd /tmp &&", "(cd /var/tmp &&"),
        ] {
            assert_eq!(
                validate_scheduled_workflow_bindings(valid_gates, &drift),
                Err("scheduled-workflow-job-drift".to_owned()),
                "expected scheduled-workflow-job-drift for:\n{drift}"
            );
        }
    }

    #[test]
    fn workflow_parser_handles_needs_outputs_strategy_and_shell_strictly() {
        let yaml = "\
jobs:
  block-needs:
    runs-on: ubuntu-24.04
    needs:
      - dep-a
      - dep-b
    outputs:
      out_a: ${{ steps.s1.outputs.a }}
    strategy:
      fail-fast: false
      matrix:
        include:
          - target: x86_64-pc-windows-msvc
            runner: windows-2022
    steps:
      - shell: bash
        run: echo ok
  scalar-needs:
    runs-on: ubuntu-24.04
    needs: dep-c
    strategy:
      matrix:
        shard: ${{ fromJson(needs.plan.outputs.shards) }}
    steps:
      - run: echo ok
";
        let jobs = parse_workflow_jobs_raw(yaml, JobParseMode::AllJobsEnvAudit);
        assert!(jobs.is_ok());
        if let Ok(parsed) = jobs {
            assert_eq!(parsed.len(), 2);
            assert!(parsed[0].2.is_none());
            assert_eq!(parsed[0].1.needs, vec!["dep-a", "dep-b"]);
            assert_eq!(parsed[0].1.strategy_fail_fast.as_deref(), Some("false"));
            assert!(parsed[0].1.has_matrix_include);
            assert!(parsed[0].1.matrix_axes.is_empty());
            assert_eq!(parsed[0].1.matrix_include.len(), 1);
            assert_eq!(
                parsed[0].1.steps.first().and_then(|s| s.shell.as_deref()),
                Some("bash")
            );
            assert!(parsed[1].2.is_none());
            assert_eq!(parsed[1].1.needs, vec!["dep-c"]);
            assert!(!parsed[1].1.has_matrix_include);
            assert_eq!(
                parsed[1].1.matrix_axes.get("shard").map(String::as_str),
                Some("${{ fromJson(needs.plan.outputs.shards) }}")
            );
        }

        // Strict hygiene mode rejects each of `needs`, `outputs`, `strategy`, and `shell`
        // individually.
        for strict_only_yaml in [
            "jobs:\n  j:\n    runs-on: ubuntu-24.04\n    needs: dep-a\n    steps:\n      - run: echo ok\n",
            "jobs:\n  j:\n    runs-on: ubuntu-24.04\n    outputs:\n      k: v\n    steps:\n      - run: echo ok\n",
            "jobs:\n  j:\n    runs-on: ubuntu-24.04\n    strategy:\n      fail-fast: false\n    steps:\n      - run: echo ok\n",
        ] {
            let strict = parse_workflow_jobs_raw(strict_only_yaml, JobParseMode::HygieneStrict);
            assert!(strict.is_ok());
            if let Ok(parsed) = strict {
                assert_eq!(
                    parsed[0].2.as_deref(),
                    Some("unsupported-hygiene-job-property"),
                    "expected strict rejection for:\n{strict_only_yaml}"
                );
            }
        }

        // Malformed or duplicate strategy/matrix/needs/outputs/shell and bad nested indents fail closed.
        for (bad_yaml, expected) in [
            (
                "jobs:\n  j:\n    outputs: inline\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    permissions:\n        contents: read\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    outputs:\n        out: val\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    env:\n        FOO: bar\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    needs:\n        - dep-a\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy: inline\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    needs:\n      not-a-list\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    needs:\n      - \"\"\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      fail-fast: false\n      fail-fast: true\n    steps:\n      - run: ok\n",
                "duplicate-workflow-yaml-key",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      max-parallel: 2\n    steps:\n      - run: ok\n",
                "unsupported-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix: inline\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        include: inline\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        include:\n          - target: a\n        include:\n          - target: b\n    steps:\n      - run: ok\n",
                "duplicate-workflow-yaml-key",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        include:\n          - target: a\n            target: b\n    steps:\n      - run: ok\n",
                "duplicate-workflow-yaml-key",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        include:\n          not-dash: a\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        os: ubuntu-24.04\n            stray: bad\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        include:\n          - target: a\n              deep: bad\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        exclude:\n          - shard: 0\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        shard: \"unterminated\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    strategy:\n      matrix:\n        shard: &anchor bad\n    steps:\n      - run: ok\n",
                "unsupported-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    steps:\n      - shell: \"unterminated\n        run: ok\n",
                "malformed-workflow-yaml",
            ),
        ] {
            let parsed = parse_workflow_jobs_raw(bad_yaml, JobParseMode::AllJobsEnvAudit);
            assert!(parsed.is_ok());
            if let Ok(jobs) = parsed {
                assert_eq!(
                    jobs[0].2.as_deref(),
                    Some(expected),
                    "expected `{expected}` for:\n{bad_yaml}"
                );
            }
        }
    }

    #[test]
    fn governance_aggregate_job_rejects_matrix_duplicate_needs_and_bad_shell_idents() {
        let make_valid_job = |exec_var: &str, matrix_var: &str| -> WorkflowJob {
            let mut env = BTreeMap::new();
            env.insert(
                exec_var.to_owned(),
                "${{ needs.rust-governance-linux.result }}".to_owned(),
            );
            env.insert(
                matrix_var.to_owned(),
                "${{ needs.native-platform-tests.result }}".to_owned(),
            );
            WorkflowJob {
                if_expr: Some("always()".to_owned()),
                runs_on: Some("ubuntu-24.04".to_owned()),
                timeout_minutes: Some(5),
                needs: vec![
                    "rust-governance-linux".to_owned(),
                    "native-platform-tests".to_owned(),
                ],
                steps: vec![WorkflowStep {
                    env,
                    run: Some(format!(
                        "set -euo pipefail\nif [ \"${{{exec_var}}}\" != \"success\" ] || [ \"${{{matrix_var}}}\" != \"success\" ]; then\n  echo \"Governance (${{{exec_var}}}) or native platform tests (${{{matrix_var}}}) failed\" >&2\n  exit 1\nfi\n"
                    )),
                    ..WorkflowStep::default()
                }],
                ..WorkflowJob::default()
            }
        };

        let valid = make_valid_job("GOV_RES", "MATRIX_RES");
        assert!(validate_governance_aggregate_job(
            &valid,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut with_read_only_perms = make_valid_job("GOV_RES", "MATRIX_RES");
        with_read_only_perms.permissions_scalar = Some("read-all".to_owned());
        with_read_only_perms
            .permissions
            .insert("contents".to_owned(), "read".to_owned());
        with_read_only_perms
            .permissions
            .insert("issues".to_owned(), "none".to_owned());
        with_read_only_perms.timeout_minutes = Some(15);
        assert!(validate_governance_aggregate_job(
            &with_read_only_perms,
            "rust-governance-linux",
            "native-platform-tests"
        ));
        let mut with_empty_perms_map = make_valid_job("GOV_RES", "MATRIX_RES");
        with_empty_perms_map.permissions_empty_map = true;
        assert!(validate_governance_aggregate_job(
            &with_empty_perms_map,
            "rust-governance-linux",
            "native-platform-tests"
        ));
        let mut with_quoted_empty_perms_scalar = make_valid_job("GOV_RES", "MATRIX_RES");
        with_quoted_empty_perms_scalar.permissions_scalar = Some("{}".to_owned());
        assert!(!validate_governance_aggregate_job(
            &with_quoted_empty_perms_scalar,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut with_write_all = make_valid_job("GOV_RES", "MATRIX_RES");
        with_write_all.permissions_scalar = Some("write-all".to_owned());
        assert!(!validate_governance_aggregate_job(
            &with_write_all,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut with_write_contents = make_valid_job("GOV_RES", "MATRIX_RES");
        with_write_contents
            .permissions
            .insert("contents".to_owned(), "write".to_owned());
        assert!(!validate_governance_aggregate_job(
            &with_write_contents,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut without_timeout = make_valid_job("GOV_RES", "MATRIX_RES");
        without_timeout.timeout_minutes = None;
        assert!(!validate_governance_aggregate_job(
            &without_timeout,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut excessive_timeout = make_valid_job("GOV_RES", "MATRIX_RES");
        excessive_timeout.timeout_minutes = Some(16);
        assert!(!validate_governance_aggregate_job(
            &excessive_timeout,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        for (bad_meta_yaml, expected_err) in [
            (
                "jobs:\n  j:\n    timeout-minutes: 0\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    timeout-minutes: abc\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    permissions: \"unterminated\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    permissions:\n      contents: read\n      contents: write\n    steps:\n      - run: ok\n",
                "duplicate-workflow-yaml-key",
            ),
            (
                "jobs:\n  j:\n    permissions:\n      not-kv\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
            (
                "jobs:\n  j:\n    permissions:\n      contents: \"unterminated\n    steps:\n      - run: ok\n",
                "malformed-workflow-yaml",
            ),
        ] {
            let parsed = parse_workflow_jobs_raw(bad_meta_yaml, JobParseMode::AllJobsEnvAudit);
            assert!(parsed.is_ok());
            if let Ok(jobs) = parsed {
                assert_eq!(
                    jobs[0].2.as_deref(),
                    Some(expected_err),
                    "expected `{expected_err}` for:\n{bad_meta_yaml}"
                );
            }
        }

        let mut with_matrix_include = make_valid_job("GOV_RES", "MATRIX_RES");
        with_matrix_include.has_matrix_include = true;
        assert!(!validate_governance_aggregate_job(
            &with_matrix_include,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut with_matrix_axis = make_valid_job("GOV_RES", "MATRIX_RES");
        with_matrix_axis
            .matrix_axes
            .insert("shard".to_owned(), "[0]".to_owned());
        assert!(!validate_governance_aggregate_job(
            &with_matrix_axis,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut with_duplicate_needs = make_valid_job("GOV_RES", "MATRIX_RES");
        with_duplicate_needs
            .needs
            .push("rust-governance-linux".to_owned());
        assert!(!validate_governance_aggregate_job(
            &with_duplicate_needs,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let bad_exec_ident = make_valid_job("BAD-EXEC", "MATRIX_RES");
        assert!(!validate_governance_aggregate_job(
            &bad_exec_ident,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let bad_matrix_ident = make_valid_job("GOV_RES", "1BAD_MATRIX");
        assert!(!validate_governance_aggregate_job(
            &bad_matrix_ident,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut without_runner = make_valid_job("GOV_RES", "MATRIX_RES");
        without_runner.runs_on = None;
        assert!(!validate_governance_aggregate_job(
            &without_runner,
            "rust-governance-linux",
            "native-platform-tests"
        ));

        let mut drifted_runner = make_valid_job("GOV_RES", "MATRIX_RES");
        drifted_runner.runs_on = Some("ubuntu-22.04".to_owned());
        assert!(!validate_governance_aggregate_job(
            &drifted_runner,
            "rust-governance-linux",
            "native-platform-tests"
        ));
    }

    #[test]
    fn workflow_container_image_pinning_accepts_digest_pinned_and_rejects_mutable_refs() {
        let digest = "38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6";
        let pinned_ref = format!("postgres:16-alpine@sha256:{digest}");

        let valid_matrix_docker = format!(
            "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"16\"\n            pg_image: \"{pinned_ref}\"\n    steps:\n      - name: Run container\n        env:\n          PG_IMAGE: ${{{{ matrix.pg_image }}}}\n        run: |\n          set -euo pipefail\n          docker run --rm -d \\\n            --name munio-pg \\\n            -p 127.0.0.1:5432:5432 \\\n            -e POSTGRES_USER=postgres \\\n            \"${{PG_IMAGE}}\"\n          docker exec munio-pg pg_isready\n          docker logs munio-pg\n          docker rm -f munio-pg\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&valid_matrix_docker),
            Ok(())
        );

        let valid_services_and_uses = format!(
            "name: CI\non:\n  push:\njobs:\n  svc:\n    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_ref}\n    services:\n      db:\n        image: {pinned_ref}\n    steps:\n      - uses: docker://{pinned_ref}\n      - run: podman pull {pinned_ref}\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&valid_services_and_uses),
            Ok(())
        );

        // Mutable tag directly in docker run.
        let mutable_tag = "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: docker run --rm -d postgres:16-alpine\n";
        assert_eq!(
            validate_workflow_container_image_pinning(mutable_tag),
            Err("unpinned-workflow-container-image".to_owned())
        );

        // Dynamic shell interpolation with tag.
        let interpolated = "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - env:\n          PG_VERSION: \"16\"\n        run: docker run --rm -d \"postgres:${PG_VERSION}-alpine\"\n";
        assert_eq!(
            validate_workflow_container_image_pinning(interpolated),
            Err("unpinned-workflow-container-image".to_owned())
        );

        // One unpinned entry inside matrix include.
        let partial_matrix = format!(
            "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    strategy:\n      matrix:\n        include:\n          - pg_image: \"{pinned_ref}\"\n          - pg_image: \"postgres:17-alpine\"\n    steps:\n      - env:\n          PG_IMAGE: ${{{{ matrix.pg_image }}}}\n        run: docker run -d \"${{PG_IMAGE}}\"\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&partial_matrix),
            Err("unpinned-workflow-container-image".to_owned())
        );

        // Unpinned service image, container shorthand, docker:// action, and podman pull.
        for bad_yaml in [
            "name: CI\non:\n  push:\njobs:\n  s:\n    runs-on: ubuntu-24.04\n    container: node:22-alpine\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  s:\n    runs-on: ubuntu-24.04\n    services:\n      db:\n        image: postgres:16-alpine\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  s:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: docker://alpine:3.20\n",
            "name: CI\non:\n  push:\njobs:\n  s:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: docker image pull alpine:3.20\n",
            "name: CI\non:\n  push:\njobs:\n  s:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: docker run -d \"postgres:16-alpine@sha256:ABCDEF0123456789012345678901234567890123456789012345678901234567\"\n",
            "name: CI\non:\n  push:\njobs:\n  s:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: docker run -d \"postgres:16-alpine@sha256:deadbeef\"\n",
        ] {
            assert_eq!(
                validate_workflow_container_image_pinning(bad_yaml),
                Err("unpinned-workflow-container-image".to_owned()),
                "expected rejection for workflow:\n{bad_yaml}"
            );
        }
    }

    #[test]
    fn container_image_pinning_helpers_cover_digest_env_matrix_and_shell_edge_cases() {
        let digest_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let digest_b = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let pinned_a = format!("ghcr.io/example-org/app_1.2:v1@sha256:{digest_a}");
        let pinned_b = format!("postgres:17-alpine@sha256:{digest_b}");

        // is_digest_pinned_image_ref: valid and invalid boundary cases.
        assert!(is_digest_pinned_image_ref(&pinned_a));
        assert!(is_digest_pinned_image_ref(&format!("  {pinned_b}  ")));
        for bad_ref in [
            "",
            "   ",
            &format!("repo/\x07img@sha256:{digest_a}"),
            &format!("repo/img\nfoo@sha256:{digest_a}"),
            &format!("repo img@sha256:{digest_a}"),
            &format!("repo/$IMG@sha256:{digest_a}"),
            &format!("repo/`id`@sha256:{digest_a}"),
            &format!("repo/{{x}}@sha256:{digest_a}"),
            &format!("repo/'x'@sha256:{digest_a}"),
            &format!("repo/\"x\"@sha256:{digest_a}"),
            "postgres:16-alpine",
            &format!("@sha256:{digest_a}"),
            &format!("a@b@sha256:{digest_a}"),
            &format!("/repo/img@sha256:{digest_a}"),
            &format!("repo/img/@sha256:{digest_a}"),
            &format!(":repo/img@sha256:{digest_a}"),
            &format!("repo/img:@sha256:{digest_a}"),
            &format!("...---___@sha256:{digest_a}"),
            &format!("repo!img@sha256:{digest_a}"),
            &format!("repo/img@sha512:{digest_a}"),
            &format!("repo/img@sha256:{}", &digest_a[..63]),
            &format!("repo/img@sha256:{digest_a}0"),
            &format!("repo/img@sha256:{}A", &digest_a[..63]),
            &format!("repo/img@sha256:{}g", &digest_a[..63]),
        ] {
            assert!(
                !is_digest_pinned_image_ref(bad_ref),
                "expected rejection for image ref: {bad_ref:?}"
            );
        }

        // strip_matching_shell_quotes, extract_pure_shell_var_name, extract_matrix_expression_key.
        assert_eq!(strip_matching_shell_quotes("\"abc\""), "abc");
        assert_eq!(strip_matching_shell_quotes("'abc'"), "abc");
        assert_eq!(strip_matching_shell_quotes("\"abc'"), "\"abc'");
        assert_eq!(strip_matching_shell_quotes("abc"), "abc");

        assert_eq!(extract_pure_shell_var_name("$PG_IMAGE"), Some("PG_IMAGE"));
        assert_eq!(extract_pure_shell_var_name("\"${_IMG_2}\""), Some("_IMG_2"));
        assert_eq!(extract_pure_shell_var_name("'$IMG'"), Some("IMG"));
        for bad_var in [
            "",
            "IMG",
            "$",
            "${}",
            "$1IMG",
            "${IMG",
            "$IMG-1",
            "${IMG:-x}",
        ] {
            assert_eq!(extract_pure_shell_var_name(bad_var), None, "{bad_var:?}");
        }

        assert_eq!(
            extract_matrix_expression_key("${{ matrix.pg_image }}"),
            Some("pg_image")
        );
        assert_eq!(
            extract_matrix_expression_key("${{matrix.img-1}}"),
            Some("img-1")
        );
        for bad_expr in [
            "matrix.pg_image",
            "${{ env.pg_image }}",
            "${{ matrix. }}",
            "${{ matrix.a.b }}",
            "${{ matrix.pg_image",
        ] {
            assert_eq!(
                extract_matrix_expression_key(bad_expr),
                None,
                "{bad_expr:?}"
            );
        }

        // parse_workflow_top_level_env: valid, comments, non-env sections, and errors.
        let top_env_yaml = format!(
            "name: CI\n\n# comment\nenv:\n  IMG_A: \"{pinned_a}\"\n  IMG_B: '{pinned_b}'\n  nested:\n    ignored: true\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
        );
        let parsed_env = parse_workflow_top_level_env(&top_env_yaml);
        assert_eq!(
            parsed_env,
            Ok(BTreeMap::from([
                ("IMG_A".to_owned(), pinned_a.clone()),
                ("IMG_B".to_owned(), pinned_b.clone()),
                ("nested".to_owned(), String::new()),
            ]))
        );
        assert_eq!(
            parse_workflow_top_level_env("env: scalar-not-map\n  KEY: val\n"),
            Ok(BTreeMap::new())
        );
        assert_eq!(
            parse_workflow_top_level_env("env:\n  - not-a-kv\n"),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert!(parse_workflow_top_level_env("env:\n  KEY: \"unclosed\n").is_err());
        assert!(parse_workflow_top_level_env("env:\n\tKEY: val\n").is_err());

        // validate_matrix_or_literal_image_ref: matrix_include, matrix_axes, and failure paths.
        let mut job_empty_include = WorkflowJob {
            has_matrix_include: true,
            ..WorkflowJob::default()
        };
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_empty_include),
            Err("unpinned-workflow-container-image".to_owned())
        );
        job_empty_include
            .matrix_include
            .push(BTreeMap::from([("other".to_owned(), pinned_a.clone())]));
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_empty_include),
            Err("unpinned-workflow-container-image".to_owned())
        );

        let mut job_axes = WorkflowJob::default();
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_axes),
            Err("unpinned-workflow-container-image".to_owned())
        );
        job_axes
            .matrix_axes
            .insert("img".to_owned(), "not-a-flow-list".to_owned());
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_axes),
            Err("unpinned-workflow-container-image".to_owned())
        );
        job_axes
            .matrix_axes
            .insert("img".to_owned(), "[]".to_owned());
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_axes),
            Err("unpinned-workflow-container-image".to_owned())
        );
        job_axes.matrix_axes.insert(
            "img".to_owned(),
            format!("[\"{pinned_a}\", \"postgres:16-alpine\"]"),
        );
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_axes),
            Err("unpinned-workflow-container-image".to_owned())
        );
        job_axes.matrix_axes.insert(
            "img".to_owned(),
            format!("[\"{pinned_a}\", \"{pinned_b}\"]"),
        );
        assert_eq!(
            validate_matrix_or_literal_image_ref("${{ matrix.img }}", &job_axes),
            Ok(())
        );

        // resolve_and_validate_shell_image_token: step > job > workflow precedence & missing var.
        let wf_env = BTreeMap::from([
            ("WF_IMG".to_owned(), pinned_a.clone()),
            ("OVERRIDE_IMG".to_owned(), "unpinned:latest".to_owned()),
        ]);
        let mut job_with_env = WorkflowJob::default();
        job_with_env
            .env
            .insert("JOB_IMG".to_owned(), pinned_b.clone());
        job_with_env
            .env
            .insert("OVERRIDE_IMG".to_owned(), "also-unpinned:1".to_owned());
        let step_env = BTreeMap::from([("OVERRIDE_IMG".to_owned(), pinned_a.clone())]);

        let clean_mutations = ShellVarMutationSummary::default();
        assert_eq!(
            resolve_and_validate_shell_image_token(
                "$WF_IMG",
                &wf_env,
                &job_with_env,
                &step_env,
                &clean_mutations,
                false
            ),
            Ok(())
        );
        assert_eq!(
            resolve_and_validate_shell_image_token(
                "$JOB_IMG",
                &wf_env,
                &job_with_env,
                &step_env,
                &clean_mutations,
                false
            ),
            Ok(())
        );
        assert_eq!(
            resolve_and_validate_shell_image_token(
                "\"${OVERRIDE_IMG}\"",
                &wf_env,
                &job_with_env,
                &step_env,
                &clean_mutations,
                false
            ),
            Ok(())
        );
        assert_eq!(
            resolve_and_validate_shell_image_token(
                "$MISSING_IMG",
                &wf_env,
                &job_with_env,
                &step_env,
                &clean_mutations,
                false
            ),
            Err("unpinned-workflow-container-image".to_owned())
        );
        assert_eq!(
            resolve_and_validate_shell_image_token(
                &format!("'{pinned_b}'"),
                &wf_env,
                &job_with_env,
                &step_env,
                &clean_mutations,
                false
            ),
            Ok(())
        );

        // split_shell_commands: continuations (LF + CRLF), quotes, escapes, comments, separators,
        // and `${{ ... }}` preservation.
        let cmds = split_shell_commands(
            "echo a\\\nb \\\r\nc\n# full comment line\nFOO=1 docker run --name \"my \\\"box\\\"\" 'arg;with|sep' foo#bar a\\ b ${{ matrix.img }} ; { podman pull x; }\n",
        );
        assert_eq!(
            cmds,
            vec![
                vec!["echo".to_owned(), "ab".to_owned(), "c".to_owned()],
                vec![
                    "FOO=1".to_owned(),
                    "docker".to_owned(),
                    "run".to_owned(),
                    "--name".to_owned(),
                    "\"my \\\"box\\\"\"".to_owned(),
                    "'arg;with|sep'".to_owned(),
                    "foo#bar".to_owned(),
                    "a b".to_owned(),
                    "${{ matrix.img }}".to_owned(),
                ],
                vec!["podman".to_owned(), "pull".to_owned(), "x".to_owned()],
            ]
        );

        // is_shell_env_assignment and flag classifiers.
        assert!(is_shell_env_assignment("FOO=bar"));
        assert!(is_shell_env_assignment("_A1="));
        assert!(!is_shell_env_assignment("=bar"));
        assert!(!is_shell_env_assignment("1A=bar"));
        assert!(!is_shell_env_assignment("A-B=bar"));
        assert!(!is_shell_env_assignment("NO_EQUALS"));

        assert_eq!(
            classify_container_global_short_flag('H'),
            Some(ContainerFlagSpec::Value)
        );
        assert_eq!(
            classify_container_global_long_flag("--context"),
            Some(ContainerFlagSpec::Value)
        );
        assert_eq!(
            classify_container_global_long_flag("--debug"),
            Some(ContainerFlagSpec::Bool)
        );
        assert_eq!(
            classify_container_run_long_flag("--name"),
            Some(ContainerFlagSpec::Value)
        );
        assert_eq!(
            classify_container_run_short_flag('v'),
            Some(ContainerFlagSpec::Value)
        );
        assert_eq!(
            classify_container_run_long_flag("--rm"),
            Some(ContainerFlagSpec::Bool)
        );
        assert_eq!(
            classify_container_pull_long_flag("--platform"),
            Some(ContainerFlagSpec::Value)
        );
        assert_eq!(
            classify_container_pull_short_flag('q'),
            Some(ContainerFlagSpec::Bool)
        );

        // extract_container_image_from_cmd: prefixes, paths, global/run flags, `--`, errors.
        let to_vec = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["FOO=1", "if"])),
            None
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["echo", "hi"])),
            None
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&[
                "A=1",
                "if",
                "time",
                "sudo",
                "-E",
                "B=2",
                "env",
                "-i",
                "C=3",
                "\"/usr/local/bin/nerdctl\"",
                "--debug",
                "--host=unix:///run/containerd.sock",
                "-H",
                "unix:///run/containerd.sock",
                "--",
                "create",
                "--rm",
                "--name=box",
                "-v",
                "/tmp:/tmp",
                "--",
                &pinned_a,
            ])),
            Some(Ok(pinned_a.as_str()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["docker", "image", "pull", &pinned_b])),
            Some(Ok(pinned_b.as_str()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["docker", "image", "ls"])),
            None
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&[
                "docker",
                "container",
                "run",
                "--rm",
                "-d",
                &pinned_a,
            ])),
            Some(Ok(pinned_a.as_str()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&[
                "docker",
                "\"container\"",
                "\"create\"",
                "--name",
                "pg",
                &pinned_b,
            ])),
            Some(Ok(pinned_b.as_str()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&[
                "podman",
                "container",
                "run",
                "--rm",
                &pinned_a,
            ])),
            Some(Ok(pinned_a.as_str()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&[
                "podman",
                "container",
                "create",
                &pinned_b,
            ])),
            Some(Ok(pinned_b.as_str()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["docker", "container", "ls"])),
            None
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["podman", "container", "rm", "-f", "pg"])),
            None
        );
        for unsupported in [
            &["docker", "container"][..],
            &["docker", "container", "runlabel", "postgres:16"][..],
            &["podman", "container", "runlabel", "postgres:16"][..],
            &["docker", "image"][..],
            &["docker", "image", "build", "."][..],
            &["docker", "build", "."][..],
            &["docker", "buildx", "build", "."][..],
            &["docker", "compose", "up", "-d"][..],
            &["docker-compose", "up", "-d"][..],
            &["podman-compose", "up", "-d"][..],
            &["docker", "service", "create", "postgres:16"][..],
            &["podman", "kube", "play", "pod.yaml"][..],
            &["podman", "pod", "create"][..],
        ] {
            assert_eq!(
                extract_container_image_from_cmd(&to_vec(unsupported)),
                Some(Err(
                    "unsupported-workflow-container-image-command".to_owned()
                )),
                "expected fail-closed rejection for {unsupported:?}"
            );
        }
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["docker", "-H", "unix:///tmp/d.sock"])),
            None
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["docker", "run", "--rm", "--name", "box"])),
            Some(Err("unpinned-workflow-container-image".to_owned()))
        );
        assert_eq!(
            extract_container_image_from_cmd(&to_vec(&["docker", "run", "--rm", "--"])),
            Some(Err("unpinned-workflow-container-image".to_owned()))
        );

        // Management aliases for Docker and Podman run/create must reject mutable tags and accept
        // digest-pinned images while preserving top-level controls.
        for alias_cmd in [
            format!("docker container run --rm -d {pinned_a}"),
            format!("docker container create --name db {pinned_b}"),
            format!("podman container run --rm -d {pinned_a}"),
            format!("podman container create --name db {pinned_b}"),
            format!("nerdctl container run --rm -d {pinned_a}"),
            format!("nerdctl container create --name db {pinned_b}"),
        ] {
            let ok_yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: {alias_cmd}\n"
            );
            assert_eq!(
                validate_workflow_container_image_pinning(&ok_yaml),
                Ok(()),
                "expected digest-pinned management alias to pass: {alias_cmd}"
            );
        }
        for unpinned_alias_cmd in [
            "docker container run --rm -d postgres:16-alpine",
            "docker container create --name db postgres:16-alpine",
            "podman container run --rm -d postgres:16-alpine",
            "podman container create --name db postgres:16-alpine",
            "nerdctl container run --rm -d postgres:16-alpine",
            "nerdctl container create --name db postgres:16-alpine",
            "docker compose up -d",
            "podman kube play manifest.yml",
        ] {
            let bad_yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: {unpinned_alias_cmd}\n"
            );
            assert!(
                validate_workflow_container_image_pinning(&bad_yaml).is_err(),
                "expected unpinned/unsupported alias command to fail closed: {unpinned_alias_cmd}"
            );
        }

        // Full workflow validation covering container/services YAML parsing branches & errors.
        let valid_complex_yaml = format!(
            "name: CI\non:\n  push:\nenv:\n  WF_IMG: \"{pinned_a}\"\njobs:\n  svc:\n    runs-on: ubuntu-24.04\n    env:\n      JOB_IMG: \"{pinned_b}\"\n    strategy:\n      matrix:\n        pg_img: [\"{pinned_a}\", \"{pinned_b}\"]\n    container:\n      image: {pinned_a}\n      options: --cpus 1\n      env:\n        NESTED: ok\n    services:\n      db:\n        image: {pinned_b}\n        ports:\n          - 5432:5432\n    steps:\n      - run: |\n          sudo -E docker -H unix:///var/run/docker.sock run --rm --name db -- \"$WF_IMG\"\n          nerdctl create -- \"$JOB_IMG\"\n          podman pull ${{{{ matrix.pg_img }}}}\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&valid_complex_yaml),
            Ok(())
        );

        let valid_container_shorthand = format!(
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    container: \"{pinned_a}\"\n    steps:\n      - run: echo ok\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&valid_container_shorthand),
            Ok(())
        );

        // Malformed container/services YAML must fail closed.
        for malformed in [
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    container: \"unclosed\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    container:\n      image: \"unclosed\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    container:\n      - not-a-kv\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    container:\n      \"unclosed_key: value\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    services: scalar-not-map\n    steps:\n      - run: echo ok\n",
            "name: CI\non:\n  push:\njobs:\n  c:\n    runs-on: ubuntu-24.04\n    services:\n      db:\n        image: \"unclosed\n    steps:\n      - run: echo ok\n",
        ] {
            assert!(
                validate_workflow_container_image_pinning(malformed).is_err(),
                "expected malformed YAML error for:\n{malformed}"
            );
        }

        // Line-continuation edge cases in `split_shell_commands` (CRLF and trailing backslash).
        assert_eq!(
            split_shell_commands("docker \\\r\n  pull alpine \\\n  && echo ok\\"),
            vec![
                vec!["docker".to_owned(), "pull".to_owned(), "alpine".to_owned()],
                vec!["echo".to_owned(), "ok\\".to_owned()],
            ]
        );

        // Regression tests: shell variable rebinding/mutation tainting (`PG_IMAGE=...`, `export`,
        // `declare`, `unset`, `read`, `printf -v`, `for`, `getopts`, `${VAR:=...}`, `((...))`,
        // `eval`, `source`, `env -i`/`-u`, and prior-step `GITHUB_ENV`).
        for mutated_script in [
            "PG_IMAGE=postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "PG_IMAGE+=:latest\ndocker run --rm \"$PG_IMAGE\"",
            "export PG_IMAGE=postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "declare PG_IMAGE=postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "declare -n REF=PG_IMAGE\ndocker run --rm \"$PG_IMAGE\"",
            "unset PG_IMAGE\ndocker run --rm \"$PG_IMAGE\"",
            "read -r PG_IMAGE <<< postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "read -a PG_IMAGE <<< postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "mapfile -t PG_IMAGE <<< postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "printf -v PG_IMAGE '%s' postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "printf -vPG_IMAGE '%s' postgres:16-alpine\ndocker run --rm \"$PG_IMAGE\"",
            "for PG_IMAGE in postgres:16-alpine; do docker run --rm \"$PG_IMAGE\"; done",
            "getopts ab PG_IMAGE\ndocker run --rm \"$PG_IMAGE\"",
            "echo \"${PG_IMAGE:=postgres:16-alpine}\"\ndocker run --rm \"$PG_IMAGE\"",
            "echo \"${PG_IMAGE=postgres:16-alpine}\"\ndocker run --rm \"$PG_IMAGE\"",
            "(( PG_IMAGE = 1 ))\ndocker run --rm \"$PG_IMAGE\"",
            "(( ++PG_IMAGE ))\ndocker run --rm \"$PG_IMAGE\"",
            "eval 'PG_IMAGE=postgres:16-alpine'\ndocker run --rm \"$PG_IMAGE\"",
            "source ./override.sh\ndocker run --rm \"$PG_IMAGE\"",
            ". ./override.sh\ndocker run --rm \"$PG_IMAGE\"",
            "env -u PG_IMAGE docker run --rm \"$PG_IMAGE\"",
            "env --unset=PG_IMAGE docker run --rm \"$PG_IMAGE\"",
            "env -i docker run --rm \"$PG_IMAGE\"",
            "PG_IMAGE=postgres:16-alpine docker run --rm \"$PG_IMAGE\"",
        ] {
            let indented = mutated_script.replace('\n', "\n          ");
            let yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    env:\n      PG_IMAGE: \"{pinned_a}\"\n    steps:\n      - env:\n          PG_IMAGE: \"{pinned_a}\"\n        run: |\n          {indented}\n"
            );
            assert_eq!(
                validate_workflow_container_image_pinning(&yaml),
                Err("unpinned-workflow-container-image".to_owned()),
                "expected shell variable mutation to fail closed:\n{mutated_script}"
            );
        }

        // Cross-step `$GITHUB_ENV` mutation rejects job/workflow env vars not pinned in `step.env`,
        // while still accepting vars explicitly bound in `step.env`.
        let github_env_bypass_yaml = format!(
            "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    env:\n      PG_IMAGE: \"{pinned_a}\"\n    steps:\n      - run: echo \"PG_IMAGE=postgres:16-alpine\" >> \"$GITHUB_ENV\"\n      - run: docker run --rm \"$PG_IMAGE\"\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&github_env_bypass_yaml),
            Err("unpinned-workflow-container-image".to_owned())
        );
        let github_env_step_override_yaml = format!(
            "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"OTHER=1\" >> \"$GITHUB_ENV\"\n      - env:\n          PG_IMAGE: \"{pinned_a}\"\n        run: docker run --rm \"$PG_IMAGE\"\n"
        );
        assert_eq!(
            validate_workflow_container_image_pinning(&github_env_step_override_yaml),
            Ok(())
        );

        // Regression tests: strict option grammar rejects grouped non-boolean short flags,
        // inline short-flag arguments, unknown flags, and invalid boolean assignments, while
        // allowing valid grouped boolean flags (`-it`, `-dit`) and allowlisted options.
        for ok_opt_cmd in [
            format!("docker run -it --rm {pinned_a}"),
            format!("docker -D run -dit --rm=true --name=pg -p 5432:5432 -e A=1 {pinned_a}"),
            format!("docker pull --quiet --platform linux/amd64 {pinned_b}"),
            format!("exec -a myproc docker run --rm {pinned_a}"),
            format!("sudo -u root docker run --rm {pinned_a}"),
            format!("timeout 30 docker run --rm {pinned_a}"),
            format!("nice -10 docker run --rm {pinned_a}"),
            format!("nice -n 5 docker run --rm {pinned_a}"),
            format!("nohup docker run --rm {pinned_a}"),
            format!("setsid -w docker run --rm {pinned_a}"),
            format!("ionice -c 2 -n 4 docker run --rm {pinned_a}"),
            format!("stdbuf -o L docker run --rm {pinned_a}"),
            format!("env -u UNRELATED docker run --rm {pinned_a}"),
            "command -v docker".to_owned(),
            "echo \"docker logs look clean\"".to_owned(),
        ] {
            let yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: {ok_opt_cmd}\n"
            );
            assert_eq!(
                validate_workflow_container_image_pinning(&yaml),
                Ok(()),
                "expected valid command to pass: {ok_opt_cmd}"
            );
        }

        for bad_opt_or_wrapper_cmd in [
            // Option-parsing bypasses (grouped non-bool short flags, inline short values, unknown flags).
            "docker run -de FOO=1 postgres:16-alpine",
            "docker run -dv /tmp:/tmp postgres:16-alpine",
            "docker run -eFOO=1 postgres:16-alpine",
            "docker run -v/tmp:/tmp postgres:16-alpine",
            "docker run -rm postgres:16-alpine",
            "docker run --unknown-flag val postgres:16-alpine",
            "docker run --rm=maybe postgres:16-alpine",
            "docker --unknown-global run postgres:16-alpine",
            "docker pull --unknown-pull-flag postgres:16-alpine",
            "docker run \"--unknown-flag\" val postgres:16-alpine",
            // Wrapper bypasses with unpinned images.
            "sudo -u root docker run --rm postgres:16-alpine",
            "timeout 30 docker run --rm postgres:16-alpine",
            "nice -n 10 docker run --rm postgres:16-alpine",
            "nohup docker run --rm postgres:16-alpine",
            "env -u FOO docker run --rm postgres:16-alpine",
            "setsid docker run --rm postgres:16-alpine",
            "ionice -c 3 docker run --rm postgres:16-alpine",
            "stdbuf -o L docker run --rm postgres:16-alpine",
            // Indirect / nested shell / interpreter / unknown wrapper fail-closed backstop.
            "env -S \"docker run postgres:16-alpine\"",
            "sudo --unknown-opt docker run postgres:16-alpine",
            "sh -c \"docker run postgres:16-alpine\"",
            "bash -lc 'podman pull postgres:16-alpine'",
            "eval 'docker run postgres:16-alpine'",
            "eval 'd=docker; \"$d\" run postgres:16-alpine'",
            "xargs docker run postgres:16-alpine",
            "python3 -c 'import os; os.system(\"docker run postgres:16-alpine\")'",
            "docker -D run postgres:16-alpine",
            "docker pull --quiet postgres:16-alpine",
            "exec -a myproc docker run postgres:16-alpine",
            "nice - docker run postgres@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "custom_wrapper docker run postgres:16-alpine",
            "echo \"$(docker run postgres:16-alpine)\"",
            "echo \"`podman pull postgres:16-alpine`\"",
        ] {
            let yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  pg:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: {bad_opt_or_wrapper_cmd}\n"
            );
            assert!(
                validate_workflow_container_image_pinning(&yaml).is_err(),
                "expected fail-closed rejection for: {bad_opt_or_wrapper_cmd}"
            );
        }

        // Direct unit coverage for shell variable mutation parsing and double-quoted command
        // substitution edge cases.
        assert_eq!(extract_shell_assignment_var_name("FOO[0=bar"), None);
        assert_eq!(extract_shell_assignment_var_name("FOO[0]=bar"), Some("FOO"));

        let summarize = |script: &str| {
            let cmds = split_shell_commands(script);
            collect_shell_script_var_mutations(script, &cmds)
        };
        assert!(summarize("declare -n PG_IMAGE").has_opaque_var_mutator);
        assert!(summarize("declare +n PG_IMAGE").has_opaque_var_mutator);
        let export_dash_n = summarize("export -n PG_IMAGE");
        assert!(!export_dash_n.has_opaque_var_mutator);
        assert!(export_dash_n.mutated_vars.contains("PG_IMAGE"));
        let declare_end_opts = summarize("declare -- -n PG_IMAGE");
        assert!(!declare_end_opts.has_opaque_var_mutator);
        assert!(declare_end_opts.mutated_vars.contains("PG_IMAGE"));

        let read_end_opts = summarize("read -- -n PG_IMAGE");
        assert!(read_end_opts.mutated_vars.contains("PG_IMAGE"));
        assert!(!read_end_opts.mutated_vars.contains("REPLY"));
        let read_default = summarize("echo foo | read -r");
        assert!(read_default.mutated_vars.contains("REPLY"));
        let mapfile_default = summarize("echo foo | mapfile -t");
        assert!(mapfile_default.mutated_vars.contains("MAPFILE"));
        let mapfile_named = summarize("mapfile PG_IMAGE <<< foo");
        assert!(mapfile_named.mutated_vars.contains("PG_IMAGE"));
        assert!(!mapfile_named.mutated_vars.contains("MAPFILE"));

        assert!(
            !summarize("printf '%s' -v PG_IMAGE")
                .mutated_vars
                .contains("PG_IMAGE")
        );
        assert!(
            summarize("printf -x -v PG_IMAGE '%s' foo")
                .mutated_vars
                .contains("PG_IMAGE")
        );

        assert!(summarize("env -i true").has_opaque_var_mutator);
        assert!(summarize("env --ignore-environment true").has_opaque_var_mutator);
        assert!(!summarize("env FOO=1 true").has_opaque_var_mutator);
        for non_mutating_env in [
            "env -C PG_IMAGE=foo true",
            "env --chdir PG_IMAGE=foo true",
            "env -P PG_IMAGE=foo true",
            "env echo PG_IMAGE=foo",
        ] {
            assert!(
                !summarize(non_mutating_env)
                    .mutated_vars
                    .contains("PG_IMAGE"),
                "expected {non_mutating_env} not to mark PG_IMAGE mutated"
            );
        }
        assert!(
            summarize("env -C /tmp PG_IMAGE=foo true")
                .mutated_vars
                .contains("PG_IMAGE")
        );
        assert!(
            summarize("env -0 PG_IMAGE=foo true")
                .mutated_vars
                .contains("PG_IMAGE")
        );

        assert!(script_has_double_quoted_container_cmd_subst(
            "# comment\n\"$(docker run alpine)\""
        ));
        assert!(!script_has_double_quoted_container_cmd_subst(
            "# \"$(docker run alpine)\""
        ));
        assert!(script_has_double_quoted_container_cmd_subst(
            "'single' \"$(docker run alpine)\""
        ));
        assert!(!script_has_double_quoted_container_cmd_subst(
            "'\"$(docker run alpine)\"'"
        ));
        assert!(!script_has_double_quoted_container_cmd_subst(
            "'x\"$(docker run alpine)\"'"
        ));
        assert!(!script_has_double_quoted_container_cmd_subst(
            "echo $(docker run alpine)"
        ));
        assert!(script_has_double_quoted_container_cmd_subst(
            "echo \"$(echo (nested); docker run alpine)\""
        ));
        assert!(!script_has_double_quoted_container_cmd_subst(
            "echo \"$(echo ok)\" && echo \"docker\""
        ));
    }

    #[test]
    fn workflow_action_pinning_and_cache_step_reject_drift() {
        for valid_uses in [
            PINNED_CHECKOUT_ACTION,
            PINNED_CACHE_RESTORE_ACTION,
            PINNED_CACHE_SAVE_ACTION,
            "owner/repo/subdir@0123456789abcdef0123456789abcdef01234567",
            "./.github/actions/verify-cargo-config",
            "docker://mirror.gcr.io/library/alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                is_pinned_action_uses_ref(valid_uses),
                "expected valid pinned uses ref: {valid_uses}"
            );
            let yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: {valid_uses}\n"
            );
            assert_eq!(validate_workflow_action_pinning(&yaml), Ok(()));
        }

        for invalid_uses in [
            "actions/cache@v6",
            "actions/cache/restore@v6",
            "actions/cache/save@v6",
            "actions/checkout@main",
            "actions/cache",
            "actions/cache@0123456789abcdef0123456789abcdef0123456",
            "actions/cache@0123456789abcdef0123456789abcdef012345678",
            "actions/cache@0123456789ABCDEF0123456789abcdef01234567",
            "actions/cache@0123456789abcdeg0123456789abcdef01234567",
            "single@0123456789abcdef0123456789abcdef01234567",
            "/repo@0123456789abcdef0123456789abcdef01234567",
            "owner/@0123456789abcdef0123456789abcdef01234567",
            "owner/..@0123456789abcdef0123456789abcdef01234567",
            "owner/.@0123456789abcdef0123456789abcdef01234567",
            "owner/bad$name@0123456789abcdef0123456789abcdef01234567",
            "./",
            "./.github/../escape",
            "./.github/./action",
            "./.github//action",
            "./.github/action@v1",
        ] {
            assert!(
                !is_pinned_action_uses_ref(invalid_uses),
                "expected invalid uses ref to be rejected: {invalid_uses}"
            );
            let yaml = format!(
                "name: CI\non:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: {invalid_uses}\n"
            );
            assert_eq!(
                validate_workflow_action_pinning(&yaml),
                Err("unpinned-workflow-action".to_owned()),
                "expected unpinned-workflow-action for {invalid_uses}"
            );
        }

        let malformed_job_yaml = "\
name: CI
on:
  push:
jobs:
  a:
    runs-on: ubuntu-24.04
    bogus: 1
    steps:
      - run: echo ok
";
        assert!(validate_workflow_action_pinning(malformed_job_yaml).is_err());

        let valid_restore = WorkflowStep {
            id: Some("cache-cargo-nextest".to_owned()),
            if_expr: Some(PINNED_CACHE_RESTORE_IF.to_owned()),
            continue_on_error: None,
            shell: None,
            uses: Some(PINNED_CACHE_RESTORE_ACTION.to_owned()),
            has_with: true,
            with: BTreeMap::from([
                (
                    "path".to_owned(),
                    "~/.munio-tool-cache/cargo-nextest".to_owned(),
                ),
                ("key".to_owned(), "munio-tool-key".to_owned()),
            ]),
            env: BTreeMap::new(),
            run: None,
        };
        assert!(step_is_pinned_cache_restore(
            &valid_restore,
            "cache-cargo-nextest",
            "~/.munio-tool-cache/cargo-nextest",
            "munio-tool-key"
        ));
        assert!(step_is_allowed_cache_restore_condition(&valid_restore));
        for bad_restore in [
            WorkflowStep {
                id: None,
                ..valid_restore.clone()
            },
            WorkflowStep {
                id: Some("other-id".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                uses: Some("actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                if_expr: None,
                ..valid_restore.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                shell: Some("bash".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                run: Some("echo bad".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
                ..valid_restore.clone()
            },
            WorkflowStep {
                has_with: false,
                ..valid_restore.clone()
            },
            WorkflowStep {
                with: BTreeMap::from([
                    (
                        "path".to_owned(),
                        "~/.munio-tool-cache/cargo-nextest".to_owned(),
                    ),
                    ("key".to_owned(), "munio-tool-key".to_owned()),
                    ("restore-keys".to_owned(), "munio-tool-".to_owned()),
                ]),
                ..valid_restore.clone()
            },
            WorkflowStep {
                with: BTreeMap::from([
                    ("path".to_owned(), "~/.cargo/bin".to_owned()),
                    ("key".to_owned(), "munio-tool-key".to_owned()),
                ]),
                ..valid_restore.clone()
            },
            WorkflowStep {
                with: BTreeMap::from([
                    (
                        "path".to_owned(),
                        "~/.munio-tool-cache/cargo-nextest".to_owned(),
                    ),
                    ("key".to_owned(), "other-key".to_owned()),
                ]),
                ..valid_restore.clone()
            },
        ] {
            assert!(!step_is_pinned_cache_restore(
                &bad_restore,
                "cache-cargo-nextest",
                "~/.munio-tool-cache/cargo-nextest",
                "munio-tool-key"
            ));
        }
        for bad_restore_cond in [
            WorkflowStep {
                id: None,
                ..valid_restore.clone()
            },
            WorkflowStep {
                id: Some("1bad".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                uses: Some(PINNED_CACHE_SAVE_ACTION.to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                uses: Some("actions/cache/restore".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                if_expr: None,
                ..valid_restore.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                shell: Some("bash".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                run: Some("echo bad".to_owned()),
                ..valid_restore.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
                ..valid_restore
            },
        ] {
            assert!(!step_is_allowed_cache_restore_condition(&bad_restore_cond));
        }

        let valid_save = WorkflowStep {
            id: None,
            if_expr: Some(
                "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit != 'true'"
                    .to_owned(),
            ),
            continue_on_error: None,
            shell: None,
            uses: Some(PINNED_CACHE_SAVE_ACTION.to_owned()),
            has_with: true,
            with: BTreeMap::from([
                (
                    "path".to_owned(),
                    "~/.munio-tool-cache/cargo-nextest".to_owned(),
                ),
                ("key".to_owned(), "munio-tool-key".to_owned()),
            ]),
            env: BTreeMap::new(),
            run: None,
        };
        assert!(step_is_pinned_cache_save(
            &valid_save,
            "cache-cargo-nextest",
            "~/.munio-tool-cache/cargo-nextest",
            "munio-tool-key"
        ));
        for bad_save in [
            WorkflowStep {
                id: Some("save-id".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                uses: Some(PINNED_CACHE_RESTORE_ACTION.to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: None,
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some("steps.cache-cargo-nextest.outputs.cache-hit != 'true'".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                shell: Some("bash".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                continue_on_error: Some("true".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                run: Some("echo bad".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
                ..valid_save.clone()
            },
            WorkflowStep {
                has_with: false,
                ..valid_save.clone()
            },
            WorkflowStep {
                with: BTreeMap::from([
                    (
                        "path".to_owned(),
                        "~/.munio-tool-cache/cargo-nextest".to_owned(),
                    ),
                    ("key".to_owned(), "munio-tool-key".to_owned()),
                    ("enableCrossOsArchive".to_owned(), "true".to_owned()),
                ]),
                ..valid_save.clone()
            },
            WorkflowStep {
                with: BTreeMap::from([
                    ("path".to_owned(), "~/.cargo/bin".to_owned()),
                    ("key".to_owned(), "munio-tool-key".to_owned()),
                ]),
                ..valid_save.clone()
            },
            WorkflowStep {
                with: BTreeMap::from([
                    (
                        "path".to_owned(),
                        "~/.munio-tool-cache/cargo-nextest".to_owned(),
                    ),
                    ("key".to_owned(), "other-key".to_owned()),
                ]),
                ..valid_save.clone()
            },
        ] {
            assert!(!step_is_pinned_cache_save(
                &bad_save,
                "cache-cargo-nextest",
                "~/.munio-tool-cache/cargo-nextest",
                "munio-tool-key"
            ));
        }

        // Only pinned `actions/cache/save` steps with a strict main-only cache-hit miss guard
        // may carry an `if` condition inside the primary custody-seal executor job.
        assert!(step_is_allowed_cache_miss_save_condition(&valid_save));
        assert!(step_is_allowed_cache_miss_save_condition(&WorkflowStep {
            if_expr: Some(
                "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache_nextest_1.outputs.cache-hit != 'true'"
                    .to_owned(),
            ),
            ..valid_save.clone()
        }));
        for bad_cond in [
            WorkflowStep {
                if_expr: None,
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some("always()".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some("steps.cache-cargo-nextest.outputs.cache-hit != 'true'".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some(
                    "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache-cargo-nextest.outputs.cache-hit == 'false'"
                        .to_owned(),
                ),
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some(
                    "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps..outputs.cache-hit != 'true'"
                        .to_owned(),
                ),
                ..valid_save.clone()
            },
            WorkflowStep {
                if_expr: Some(
                    "github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache.nextest.outputs.cache-hit != 'true'"
                        .to_owned(),
                ),
                ..valid_save.clone()
            },
            WorkflowStep {
                id: Some("save-step".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                uses: Some(PINNED_CACHE_RESTORE_ACTION.to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                shell: Some("bash".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                run: Some("echo bad".to_owned()),
                ..valid_save.clone()
            },
            WorkflowStep {
                env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
                ..valid_save
            },
        ] {
            assert!(!step_is_allowed_cache_miss_save_condition(&bad_cond));
        }
    }

    #[test]
    fn workflow_triggers_concurrency_permissions_and_context_uniqueness_fail_closed() {
        // Inline forbidden trigger forms fail closed as `forbidden-workflow-trigger`.
        assert!(inline_trigger_contains_forbidden_event(
            "pull_request_target"
        ));
        assert!(inline_trigger_contains_forbidden_event("'workflow_run'"));
        assert!(inline_trigger_contains_forbidden_event(
            "[push, issue_comment]"
        ));
        assert!(!inline_trigger_contains_forbidden_event("push"));
        assert!(!inline_trigger_contains_forbidden_event("[push, schedule]"));
        assert!(!inline_trigger_contains_forbidden_event("[unclosed"));

        for inline_forbidden in [
            "name: Bad\non: pull_request_target\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo x\n",
            "name: Bad\non: [push, workflow_run]\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo x\n",
            "name: Bad\non:\n  - issue_comment\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo x\n",
        ] {
            assert_eq!(
                parse_workflow_top_level(inline_forbidden),
                Err("forbidden-workflow-trigger".to_owned())
            );
        }
        assert_eq!(
            parse_workflow_top_level(
                "name: Bad\non:\n  - push\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo x\n"
            ),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_workflow_top_level(
                "name: Bad\non:\n   pull_request:\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo x\n"
            ),
            Err("malformed-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_workflow_top_level(
                "name: Bad\non:\n  push:\n    branches: [main]\n  pull_request:\n permissions:\n  contents: read\n"
            ),
            Err("malformed-workflow-yaml".to_owned())
        );

        // Top-level permissions & concurrency YAML parsing error branches.
        for bad_top in [
            "name: P\npermissions:\n    contents: read\n",
            "name: P\npermissions:\n  - contents\n",
            "name: P\npermissions:\n  contents:\n",
            "name: P\npermissions:\n  contents: read\n  contents: none\n",
            "name: C\nconcurrency:\n    group: g\n",
            "name: C\nconcurrency:\n  - group\n",
            "name: C\nconcurrency:\n  group:\n",
            "name: C\nconcurrency:\n  group: a\n  group: b\n",
        ] {
            assert!(
                parse_workflow_top_level(bad_top).is_err(),
                "expected top-level parse error for:\n{bad_top}"
            );
        }

        // Trigger allowlist, denylist, and required-context trigger ban.
        let mk_events = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_owned()).collect()
        };
        assert_eq!(
            validate_trigger_allowlist(
                &mk_events(&["pull_request", "push", "schedule"]),
                CI_ALLOWED_TRIGGERS,
                true
            ),
            Ok(())
        );
        assert_eq!(
            validate_trigger_allowlist(
                &mk_events(&["schedule", "workflow_dispatch"]),
                SCHEDULED_ALLOWED_TRIGGERS,
                false
            ),
            Ok(())
        );
        for forbidden in FORBIDDEN_WORKFLOW_TRIGGERS {
            assert_eq!(
                validate_trigger_allowlist(
                    &mk_events(&["pull_request", forbidden]),
                    CI_ALLOWED_TRIGGERS,
                    true
                ),
                Err("forbidden-workflow-trigger".to_owned())
            );
        }
        for req_forbidden in REQUIRED_CONTEXT_FORBIDDEN_TRIGGERS {
            assert_eq!(
                validate_trigger_allowlist(
                    &mk_events(&["pull_request", req_forbidden]),
                    CI_ALLOWED_TRIGGERS,
                    true
                ),
                Err("required-context-workflow-trigger".to_owned())
            );
        }
        assert_eq!(
            validate_trigger_allowlist(
                &mk_events(&["pull_request", "push"]),
                PR_METADATA_ALLOWED_TRIGGERS,
                true
            ),
            Err("unsupported-workflow-trigger".to_owned())
        );
        assert_eq!(
            validate_trigger_allowlist(&BTreeSet::new(), CI_ALLOWED_TRIGGERS, true),
            Err("unsupported-workflow-trigger".to_owned())
        );
        assert_eq!(
            validate_trigger_allowlist(
                &mk_events(&["schedule", "push"]),
                SCHEDULED_ALLOWED_TRIGGERS,
                false
            ),
            Err("unsupported-workflow-trigger".to_owned())
        );

        // Concurrency contract accepts the single pinned expression only (PR number || SHA).
        let valid_conc_top = WorkflowTopLevel {
            has_concurrency: true,
            concurrency: BTreeMap::from([
                ("group".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                (
                    "cancel-in-progress".to_owned(),
                    CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                ),
            ]),
            ..WorkflowTopLevel::default()
        };
        assert_eq!(validate_ci_concurrency_contract(&valid_conc_top), Ok(()));
        for bad_top in [
            WorkflowTopLevel::default(),
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency_scalar: Some("ci-group".to_owned()),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency: BTreeMap::from([
                    ("group".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                    ("cancel-in-progress".to_owned(), "true".to_owned()),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency: BTreeMap::from([
                    (
                        "group".to_owned(),
                        "ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}"
                            .to_owned(),
                    ),
                    (
                        "cancel-in-progress".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency: BTreeMap::from([
                    (
                        "group".to_owned(),
                        "ci-${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}-${{ github.sha }}"
                            .to_owned(),
                    ),
                    (
                        "cancel-in-progress".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency: BTreeMap::from([
                    ("group".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                    (
                        "cancel-in-progress".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                    ("extra".to_owned(), "1".to_owned()),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency: BTreeMap::from([
                    ("other".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                    (
                        "cancel-in-progress".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: false,
                concurrency: BTreeMap::from([
                    ("group".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                    (
                        "cancel-in-progress".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency_scalar: Some("ci".to_owned()),
                concurrency: BTreeMap::from([
                    ("group".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                    (
                        "cancel-in-progress".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                ]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_concurrency: true,
                concurrency: BTreeMap::from([
                    ("group".to_owned(), CI_CONCURRENCY_GROUP.to_owned()),
                    (
                        "other".to_owned(),
                        CI_CONCURRENCY_CANCEL_IN_PROGRESS.to_owned(),
                    ),
                ]),
                ..WorkflowTopLevel::default()
            },
        ] {
            assert_eq!(
                validate_ci_concurrency_contract(&bad_top),
                Err("ci-concurrency-contract".to_owned())
            );
        }
        // Single-space indentation under `on:` after an event is malformed YAML.
        assert_eq!(
            parse_workflow_top_level(
                "name: Bad\non:\n  schedule:\n - cron: '0 4 * * 1'\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n"
            ),
            Err("malformed-workflow-yaml".to_owned())
        );

        // Top-level read-only permissions contract (including explicit empty mapping `{}`).
        assert_eq!(
            validate_top_level_readonly_permissions(&WorkflowTopLevel {
                has_permissions: true,
                permissions_empty_map: true,
                ..WorkflowTopLevel::default()
            }),
            Ok(())
        );
        assert_eq!(
            validate_top_level_readonly_permissions(&WorkflowTopLevel {
                has_permissions: true,
                permissions_scalar: Some("read-all".to_owned()),
                ..WorkflowTopLevel::default()
            }),
            Ok(())
        );
        for valid_empty_map in ["permissions: {}\n", "permissions: { }\n"] {
            let doc = format!(
                "name: E\non:\n  schedule:\n    - cron: '0 4 * * 1'\n{valid_empty_map}jobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n"
            );
            let parsed_top = parse_workflow_top_level(&doc);
            assert!(
                parsed_top
                    .as_ref()
                    .is_ok_and(|top| top.permissions_empty_map
                        && validate_top_level_readonly_permissions(top).is_ok()),
                "expected top-level `{valid_empty_map}` to be accepted"
            );
        }
        // Quoted `"{}"` is a string scalar, not an empty YAML mapping, and must fail closed.
        let quoted_empty_top = parse_workflow_top_level(
            "name: E\non:\n  schedule:\n    - cron: '0 4 * * 1'\npermissions: \"{}\"\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n",
        );
        assert!(
            quoted_empty_top
                .as_ref()
                .is_ok_and(|top| !top.permissions_empty_map
                    && validate_top_level_readonly_permissions(top)
                        == Err("missing-readonly-permissions".to_owned()))
        );
        // Non-empty flow mapping and `{}` on non-permissions keys still fail closed.
        assert_eq!(
            parse_workflow_top_level("name: E\npermissions: { contents: read }\n"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_workflow_top_level("name: {}\npermissions: {}\n"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            parse_workflow_top_level("name: E\nconcurrency: {}\npermissions: {}\n"),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert_eq!(
            validate_top_level_readonly_permissions(&WorkflowTopLevel {
                has_permissions: true,
                permissions: BTreeMap::from([
                    ("contents".to_owned(), "read".to_owned()),
                    ("packages".to_owned(), "none".to_owned()),
                ]),
                ..WorkflowTopLevel::default()
            }),
            Ok(())
        );
        for bad_perm in [
            WorkflowTopLevel::default(),
            WorkflowTopLevel {
                has_permissions: true,
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_permissions: true,
                permissions_scalar: Some("write-all".to_owned()),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_permissions: true,
                permissions: BTreeMap::from([("contents".to_owned(), "write".to_owned())]),
                ..WorkflowTopLevel::default()
            },
            WorkflowTopLevel {
                has_permissions: true,
                permissions: BTreeMap::from([("contents".to_owned(), "admin".to_owned())]),
                ..WorkflowTopLevel::default()
            },
        ] {
            assert_eq!(
                validate_top_level_readonly_permissions(&bad_perm),
                Err("missing-readonly-permissions".to_owned())
            );
        }

        // Inherited permissions, explicit read/none mappings, `read-all`, and `{}` are accepted
        // identically by `job_has_read_only_permissions` and
        // `validate_workflow_job_permissions_for_file` across read-only workflows.
        let readonly_workflows = ["ci.yml", "pr-metadata.yml", "scheduled.yml"];
        for valid_job_doc in [
            "name: S\non:\n  schedule:\n    - cron: '0 4 * * 1'\npermissions:\n  contents: read\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n",
            "name: S\non:\n  schedule:\n    - cron: '0 4 * * 1'\npermissions:\n  contents: read\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      actions: none\n    steps:\n      - run: echo ok\n",
            "name: S\non:\n  schedule:\n    - cron: '0 4 * * 1'\npermissions:\n  contents: read\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions: read-all\n    steps:\n      - run: echo ok\n",
        ] {
            for wf in readonly_workflows {
                assert_eq!(
                    validate_workflow_job_permissions_for_file(wf, valid_job_doc),
                    Ok(())
                );
            }
            let parsed_jobs = parse_workflow_jobs_raw(valid_job_doc, JobParseMode::AllJobsEnvAudit);
            assert!(
                parsed_jobs
                    .as_ref()
                    .is_ok_and(|jobs| jobs.len() == 1 && job_has_read_only_permissions(&jobs[0].1))
            );
        }
        for empty_job_perm in ["permissions: {}", "permissions: { }"] {
            let doc = format!(
                "name: S\non:\n  schedule:\n    - cron: '0 4 * * 1'\npermissions: {{}}\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    {empty_job_perm}\n    steps:\n      - run: echo ok\n"
            );
            for wf in readonly_workflows {
                assert_eq!(validate_workflow_job_permissions_for_file(wf, &doc), Ok(()));
            }
            let parsed_jobs = parse_workflow_jobs_raw(&doc, JobParseMode::AllJobsEnvAudit);
            assert!(parsed_jobs.as_ref().is_ok_and(|jobs| jobs.len() == 1
                && jobs[0].1.permissions_empty_map
                && job_has_read_only_permissions(&jobs[0].1)));
        }
        for bad_job_perm in [
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions: write-all\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions: \"{}\"\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n      security-events: write\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n      checks: write\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n    steps:\n      - run: echo ok\n",
            "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: unknown\n    steps:\n      - run: echo ok\n",
        ] {
            for wf in readonly_workflows {
                assert_eq!(
                    validate_workflow_job_permissions_for_file(wf, bad_job_perm),
                    Err("forbidden-job-permission".to_owned())
                );
            }
            let parsed_jobs = parse_workflow_jobs_raw(bad_job_perm, JobParseMode::AllJobsEnvAudit);
            assert!(
                parsed_jobs
                    .as_ref()
                    .is_ok_and(|jobs| jobs.len() == 1 && !job_has_read_only_permissions(&jobs[0].1))
            );
        }
        assert_eq!(
            validate_workflow_job_permissions_for_file(
                "ci.yml",
                "name: S\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    permissions: { contents: read }\n    steps:\n      - run: echo ok\n"
            ),
            Err("unsupported-workflow-yaml".to_owned())
        );
        assert!(
            validate_workflow_job_permissions_for_file(
                "ci.yml",
                "name: S\njobs:\n  scan:\n    bad-prop: 1\n    steps:\n      - run: echo ok\n"
            )
            .is_err()
        );

        // `validate_all_workflow_documents` checks admitted workflow list, pinning, closed triggers,
        // permissions, and context uniqueness.
        let required = BTreeSet::from(["Supply-Chain Gates".to_owned()]);
        let valid_ci_doc = "\
name: CI
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  supply-chain:
    name: Supply-Chain Gates
    runs-on: ubuntu-24.04
    cache-mode: none
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        let valid_scheduled_doc = "\
name: Scheduled
on:
  workflow_dispatch:
permissions:
  contents: read
cache-mode: none
jobs:
  helper:
    name: Helper Audit
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        let valid_pr_meta_doc = "\
name: PR Metadata
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
cache-mode: none
jobs:
  pr-meta:
    name: Pull Request Metadata Neutrality
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        let valid_dep_review_doc = "\
name: Dependency Review
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
cache-mode: none
jobs:
  dependency-review:
    name: Dependency Review
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        let valid_scorecard_doc = "\
name: OpenSSF Scorecard
on:
  push:
    branches: [main]
  schedule:
    - cron: '23 4 * * 2'
permissions:
  contents: read
cache-mode: none
jobs:
  analysis:
    name: Scorecard analysis
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
      id-token: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        let valid_security_scan_doc = "\
name: Security Scan
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '41 5 * * *'
  workflow_dispatch:
permissions:
  contents: read
cache-mode: none
jobs:
  cargo-deny-sarif:
    name: Cargo Deny SARIF
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        assert_eq!(
            validate_all_workflow_documents(
                &[
                    ("ci.yml", valid_ci_doc),
                    ("pr-metadata.yml", valid_pr_meta_doc),
                    ("scheduled.yml", valid_scheduled_doc),
                    ("dependency-review.yml", valid_dep_review_doc),
                    ("scorecard.yml", valid_scorecard_doc),
                    ("security-scan.yml", valid_security_scan_doc),
                ],
                &required
            ),
            Ok(())
        );
        // Per-workflow job-level write allowlist remains strictly scoped and fail-closed.
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "dependency-review.yml",
                    &valid_dep_review_doc.replace(
                        "runs-on: ubuntu-24.04\n",
                        "runs-on: ubuntu-24.04\n    permissions:\n      security-events: write\n"
                    )
                )],
                &required
            ),
            Err("dependency-review.yml: forbidden-job-permission".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "security-scan.yml",
                    &valid_security_scan_doc.replace(
                        "      security-events: write\n",
                        "      security-events: write\n      id-token: write\n"
                    )
                )],
                &required
            ),
            Err("security-scan.yml: forbidden-job-permission".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "security-scan.yml",
                    &valid_security_scan_doc
                        .replace("security-events: write", "security-events: unknown")
                )],
                &required
            ),
            Err("security-scan.yml: forbidden-job-permission".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "security-scan.yml",
                    &valid_security_scan_doc.replace(
                        "    permissions:\n      contents: read\n      security-events: write\n",
                        "    permissions: write-all\n"
                    )
                )],
                &required
            ),
            Err("security-scan.yml: forbidden-job-permission".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "scorecard.yml",
                    &valid_scorecard_doc.replace(
                        "contents: read\n      security-events: write",
                        "contents: write\n      security-events: write"
                    )
                )],
                &required
            ),
            Err("scorecard.yml: forbidden-job-permission".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "scorecard.yml",
                    &valid_scorecard_doc.replacen(
                        "permissions:\n  contents: read\n",
                        "permissions:\n  contents: read\n  security-events: write\n",
                        1
                    )
                )],
                &required
            ),
            Err("scorecard.yml: missing-readonly-permissions".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "scorecard.yml",
                    &valid_scorecard_doc.replace("  push:", "  workflow_dispatch:\n  push:")
                )],
                &required
            ),
            Err("scorecard.yml: unsupported-workflow-trigger".to_owned())
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[(
                    "dependency-review.yml",
                    &valid_dep_review_doc
                        .replace("  pull_request:", "  workflow_dispatch:\n  pull_request:")
                )],
                &required
            ),
            Err("dependency-review.yml: unsupported-workflow-trigger".to_owned())
        );

        // Unadmitted workflow files fail closed even when otherwise well-formed.
        assert_eq!(
            validate_all_workflow_documents(
                &[("ci.yml", valid_ci_doc), ("extra.yml", valid_scheduled_doc)],
                &required
            ),
            Err("extra.yml: unadmitted-workflow-file".to_owned())
        );

        // Unallowed trigger on an admitted workflow fails closed.
        let scheduled_with_push =
            valid_scheduled_doc.replace("workflow_dispatch:", "push:\n    branches: [main]");
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &scheduled_with_push)], &required),
            Err("scheduled.yml: unsupported-workflow-trigger".to_owned())
        );

        // Duplicate required context across two admitted files (including job-id fallback) fails closed.
        let dup_scheduled = valid_scheduled_doc.replace("Helper Audit", "Supply-Chain Gates");
        assert_eq!(
            validate_all_workflow_documents(
                &[("ci.yml", valid_ci_doc), ("scheduled.yml", &dup_scheduled)],
                &required
            ),
            Err("scheduled.yml: required-context-workflow-trigger".to_owned())
        );
        let dup_scheduled_cron =
            dup_scheduled.replace("workflow_dispatch:", "schedule:\n    - cron: '0 4 * * 1'");
        assert_eq!(
            validate_all_workflow_documents(
                &[
                    ("ci.yml", valid_ci_doc),
                    ("scheduled.yml", &dup_scheduled_cron)
                ],
                &required
            ),
            Err("scheduled.yml: required-context-name-duplicate".to_owned())
        );
        let dup_by_job_id = "\
name: Scheduled
on:
  schedule:
    - cron: '0 4 * * 1'
permissions:
  contents: read
cache-mode: none
jobs:
  \"Supply-Chain Gates\":
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        assert_eq!(
            validate_all_workflow_documents(
                &[("ci.yml", valid_ci_doc), ("scheduled.yml", dup_by_job_id)],
                &required
            ),
            Err("scheduled.yml: required-context-name-duplicate".to_owned())
        );

        // Intra-file duplicate required context fails closed.
        let intra_dup = format!(
            "{valid_ci_doc}  supply-chain-dup:\n    name: Supply-Chain Gates\n    runs-on: ubuntu-24.04\n    cache-mode: none\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
        );
        assert_eq!(
            validate_all_workflow_documents(&[("ci.yml", &intra_dup)], &required),
            Err("ci.yml: required-context-name-duplicate".to_owned())
        );

        // `ci.yml` and `pr-metadata.yml` with `workflow_dispatch` fail closed even when `required`
        // contains an unrelated context.
        let ci_dispatch = valid_ci_doc.replace("  push:", "  workflow_dispatch:\n  push:");
        assert_eq!(
            validate_all_workflow_documents(
                &[("ci.yml", &ci_dispatch)],
                &BTreeSet::from(["Unrelated Context".to_owned()])
            ),
            Err("ci.yml: required-context-workflow-trigger".to_owned())
        );
        let pr_meta_dispatch =
            valid_pr_meta_doc.replace("  pull_request:", "  workflow_dispatch:\n  pull_request:");
        assert_eq!(
            validate_all_workflow_documents(
                &[("pr-metadata.yml", &pr_meta_dispatch)],
                &BTreeSet::from(["Unrelated Context".to_owned()])
            ),
            Err("pr-metadata.yml: required-context-workflow-trigger".to_owned())
        );

        // Missing or non-literal required contexts fail closed at point of use.
        assert_eq!(
            validate_all_workflow_documents(&[("ci.yml", valid_ci_doc)], &BTreeSet::new()),
            Err("missing-gatekeeper-ci-admission-contexts".to_owned())
        );
        for bad_req in [
            " Supply-Chain Gates",
            "Supply-Chain Gates ",
            "Supply-Chain  Gates",
            "Supply-Chain\tGates",
            "Supply-Chain\x07Gates",
            "Supply-Chain\u{00A0}Gates",
            "${{ inputs.ctx }}",
            "Check }}",
        ] {
            assert_eq!(
                validate_all_workflow_documents(
                    &[("ci.yml", valid_ci_doc)],
                    &BTreeSet::from([bad_req.to_owned()])
                ),
                Err("invalid-gatekeeper-ci-admission-context".to_owned()),
                "expected invalid-gatekeeper-ci-admission-context for {bad_req:?}"
            );
            assert_eq!(
                parse_gatekeeper_required_contexts(&format!(
                    "[ci_admission]\nrequired_contexts = [\"{bad_req}\"]\n"
                )),
                Err("invalid-gatekeeper-ci-admission-context".to_owned())
            );
        }

        // Dynamic, empty, whitespace-padded, or non-literal job names and job IDs fail closed.
        for bad_job_name in [
            "\"\"",
            "\"   \"",
            "\" Supply-Chain Gates\"",
            "\"Supply-Chain Gates \"",
            "\"Supply-Chain  Gates\"",
            "\"Supply-Chain\tGates\"",
            "\"Build (${{ matrix.os }})\"",
            "\"${{ inputs.context }}\"",
            "\"Check }}\"",
        ] {
            let dyn_doc =
                valid_scheduled_doc.replace("name: Helper Audit", &format!("name: {bad_job_name}"));
            assert_eq!(
                validate_all_workflow_documents(
                    &[("ci.yml", valid_ci_doc), ("scheduled.yml", &dyn_doc)],
                    &required
                ),
                Err("scheduled.yml: non-literal-workflow-job-name".to_owned()),
                "expected non-literal-workflow-job-name for {bad_job_name}"
            );
        }
        let dyn_job_id_doc = "\
name: Scheduled
on:
  schedule:
    - cron: '0 4 * * 1'
permissions: {}
cache-mode: none
jobs:
  \"${{ matrix.job }}\":
    runs-on: ubuntu-24.04
    permissions: {}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
";
        assert_eq!(
            validate_all_workflow_documents(
                &[("ci.yml", valid_ci_doc), ("scheduled.yml", dyn_job_id_doc)],
                &required
            ),
            Err("scheduled.yml: non-literal-workflow-job-name".to_owned())
        );

        // Workflow with `permissions: {}` at top-level and job-level passes full document validation.
        let empty_perm_scheduled = valid_scheduled_doc
            .replace("permissions:\n  contents: read", "permissions: {}")
            .replace(
                "runs-on: ubuntu-24.04\n",
                "runs-on: ubuntu-24.04\n    permissions: {}\n",
            );
        assert_eq!(
            validate_all_workflow_documents(
                &[
                    ("ci.yml", valid_ci_doc),
                    ("scheduled.yml", &empty_perm_scheduled)
                ],
                &required
            ),
            Ok(())
        );

        // Unpinned container image, forbidden triggers, missing permissions, and forbidden job permission.
        let unpinned_container = valid_scheduled_doc.replace(
            "runs-on: ubuntu-24.04\n",
            "runs-on: ubuntu-24.04\n    container: alpine:latest\n",
        );
        assert!(
            validate_all_workflow_documents(&[("scheduled.yml", &unpinned_container)], &required)
                .is_err_and(|e| e.contains("unpinned-workflow-container-image"))
        );
        for forbidden in FORBIDDEN_WORKFLOW_TRIGGERS {
            let forbidden_trigger_doc =
                valid_scheduled_doc.replace("workflow_dispatch:", &format!("{forbidden}:"));
            assert_eq!(
                validate_all_workflow_documents(
                    &[("scheduled.yml", &forbidden_trigger_doc)],
                    &required
                ),
                Err("scheduled.yml: forbidden-workflow-trigger".to_owned()),
                "expected forbidden-workflow-trigger for {forbidden}"
            );
        }
        let missing_perm_doc = valid_scheduled_doc.replace("permissions:\n  contents: read\n", "");
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &missing_perm_doc)], &required),
            Err("scheduled.yml: missing-readonly-permissions".to_owned())
        );
        let job_write_doc = valid_scheduled_doc.replace(
            "runs-on: ubuntu-24.04\n",
            "runs-on: ubuntu-24.04\n    permissions:\n      checks: write\n",
        );
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &job_write_doc)], &required),
            Err("scheduled.yml: forbidden-job-permission".to_owned())
        );
        // Escaped YAML context names decode identically to required contexts and trigger both
        // required-context trigger bans and duplicate-context rejection.
        let escaped_dispatch_doc =
            valid_scheduled_doc.replace("name: Helper Audit", "name: \"Supply-\\u0043hain Gates\"");
        assert_eq!(
            validate_all_workflow_documents(
                &[
                    ("ci.yml", valid_ci_doc),
                    ("scheduled.yml", &escaped_dispatch_doc)
                ],
                &required
            ),
            Err("scheduled.yml: required-context-workflow-trigger".to_owned())
        );
        let escaped_dup_doc = escaped_dispatch_doc.replace(
            "  workflow_dispatch:\n",
            "  schedule:\n    - cron: '0 4 * * 1'\n",
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[
                    ("ci.yml", valid_ci_doc),
                    ("scheduled.yml", &escaped_dup_doc)
                ],
                &required
            ),
            Err("scheduled.yml: required-context-name-duplicate".to_owned())
        );
        let encoded_nl_doc =
            valid_scheduled_doc.replace("name: Helper Audit", "name: \"Helper\\nAudit\"");
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &encoded_nl_doc)], &required),
            Err("scheduled.yml: non-literal-workflow-job-name".to_owned())
        );

        // Unsupported/malformed YAML structure (stray lines before first job, nested blocks under
        // scalar fields like `name:` / `runs-on:` / top-level `name:`, malformed `outputs:` /
        // `container:` / `services:`) fails closed BEFORE required-context ownership is evaluated.
        let pinned_img =
            "postgres@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for (bad_doc, expected) in [
            (
                valid_scheduled_doc.replace("name: Scheduled\n", "name:\n  Continuation\n"),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace("name: Scheduled\n", "name: Scheduled\n  extra\n"),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace("jobs:\n", "jobs:\n    stray: value\n"),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace("jobs:\n", "jobs: inline\n"),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    name: Helper Audit\n",
                    "    name: Helper Audit\n      continued\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on:\n      - ubuntu-24.04\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    outputs:\n      - bare-list-item\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    outputs:\n      k:\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    outputs:\n      k: \"bad\\q\"\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    outputs:\n      k: v1\n      k: v2\n",
                ),
                "scheduled.yml: duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      unknown_field: x\n"),
                ),
                "scheduled.yml: unsupported-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      image: {pinned_img}\n"),
                ),
                "scheduled.yml: duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    container:\n      image:\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      options:\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      options: \"bad\\q\"\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      credentials: inline\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      env: inline\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      ports: inline\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      volumes: inline\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n        nested: stray\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n          too_deep: stray\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      credentials:\n        - not-a-kv\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      credentials:\n        token: nope\n"),
                ),
                "scheduled.yml: unsupported-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      credentials:\n        username: u1\n        username: u2\n"),
                ),
                "scheduled.yml: duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      credentials:\n        username:\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      env:\n        - not-a-kv\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      env:\n        A: 1\n        A: 2\n"),
                ),
                "scheduled.yml: duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      env:\n        A: \"bad\\q\"\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      ports:\n        not-a-list\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    container:\n      image: {pinned_img}\n      ports:\n        - \"\"\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    services:\n      - not-a-service\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    services:\n      \"unclosed_svc:\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    "    runs-on: ubuntu-24.04\n    services:\n      db: inline\n",
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    services:\n        image: {pinned_img}\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    services:\n      db:\n        image: {pinned_img}\n      db:\n        image: {pinned_img}\n"),
                ),
                "scheduled.yml: duplicate-workflow-yaml-key",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    services:\n      db:\n        image: {pinned_img}\n        bogus: 1\n"),
                ),
                "scheduled.yml: unsupported-workflow-yaml",
            ),
            (
                valid_scheduled_doc.replace(
                    "    runs-on: ubuntu-24.04\n",
                    &format!("    runs-on: ubuntu-24.04\n    services:\n      db:\n        image: {pinned_img}\n        volumes:\n          not-a-list\n"),
                ),
                "scheduled.yml: malformed-workflow-yaml",
            ),
        ] {
            assert_eq!(
                validate_all_workflow_documents(&[("scheduled.yml", &bad_doc)], &required),
                Err(expected.to_owned()),
                "expected `{expected}` for:\n{bad_doc}"
            );
        }

        // Valid multi-job workflow exercising full `outputs`, `container`, and `services` schemas
        // (including `credentials`, `env`, `ports`, `volumes`, `options`, and repeated keys across
        // sibling services and jobs) passes cleanly.
        let valid_full_container_doc = format!(
            "name: Scheduled\n\
             on:\n  workflow_dispatch:\n\
             permissions:\n  contents: read\n\
             cache-mode: none\n\
             jobs:\n  job_a:\n    name: Helper A\n    runs-on: ubuntu-24.04\n    outputs:\n      res: ${{{{ steps.s.outputs.res }}}}\n    container:\n      image: {pinned_img}\n      options: --cpus 1\n      credentials:\n        username: user_a\n        password: secret_a\n      env:\n        K1: V1\n      ports:\n        - 8080:80\n      volumes:\n        - /tmp:/data\n    services:\n      db:\n        image: {pinned_img}\n        credentials:\n          username: db_user\n          password: db_pass\n        env:\n          K1: V2\n        ports:\n          - 5432:5432\n        volumes:\n          - /tmp:/var/lib/pg\n      cache:\n        image: {pinned_img}\n        env:\n          K1: V3\n    steps:\n      - id: s\n        run: echo ok\n  job_b:\n    name: Helper B\n    runs-on: ubuntu-24.04\n    outputs:\n      res: ${{{{ steps.s.outputs.res }}}}\n    services:\n      db:\n        image: {pinned_img}\n    steps:\n      - id: s\n        run: echo ok\n"
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[("scheduled.yml", &valid_full_container_doc)],
                &required
            ),
            Ok(())
        );

        // Malformed TOML escapes in gate command arrays fail closed across all contract parsers.
        for bad_gates in [
            SAMPLE_VALID_GATES.replacen(
                "build_command = [\"cargo\",",
                "build_command = [\"cargo\\q\",",
                1,
            ),
            SAMPLE_VALID_GATES.replacen(
                "tree_command = [\"${xtask_bin}\",",
                "tree_command = [\"${xtask_bin}\\q\",",
                1,
            ),
            SAMPLE_VALID_GATES.replacen(
                "command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]",
                "command = [\"${xtask_bin}\\q\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]",
                1,
            ),
        ] {
            assert_ne!(bad_gates, SAMPLE_VALID_GATES);
            assert_eq!(
                parse_pr_tree_neutrality_contract(&bad_gates),
                Err("invalid-pr-hygiene-input-contract".to_owned())
            );
        }
        for bad_meta in [
            SAMPLE_VALID_GATES.replacen(
                "[gates.pr_metadata_neutrality]\nbase_revision_source = \"github.event.pull_request.base.sha\"\ncheckout_mode = \"base-only-no-credentials\"\ntarget_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\",",
                "[gates.pr_metadata_neutrality]\nbase_revision_source = \"github.event.pull_request.base.sha\"\ncheckout_mode = \"base-only-no-credentials\"\ntarget_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\\q\",",
                1,
            ),
            SAMPLE_VALID_GATES.replacen(
                "command = [\"${xtask_bin}\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]",
                "command = [\"${xtask_bin}\\q\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]",
                1,
            ),
        ] {
            assert_ne!(bad_meta, SAMPLE_VALID_GATES);
            assert_eq!(
                parse_pr_metadata_neutrality_contract(&bad_meta),
                Err("invalid-pr-hygiene-input-contract".to_owned())
            );
        }
        for bad_custody in [
            SAMPLE_VALID_GATES.replacen(
                "target_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]\nbinary_placeholder = \"${xtask_bin}\"\nworkspace_placeholder = \"${GITHUB_WORKSPACE}\"\ncommand = [\"${xtask_bin}\", \"policy-check\",",
                "target_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\\q\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]\nbinary_placeholder = \"${xtask_bin}\"\nworkspace_placeholder = \"${GITHUB_WORKSPACE}\"\ncommand = [\"${xtask_bin}\", \"policy-check\",",
                1,
            ),
            SAMPLE_VALID_GATES.replacen(
                "command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]",
                "command = [\"${xtask_bin}\\q\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]",
                1,
            ),
        ] {
            assert_ne!(bad_custody, SAMPLE_VALID_GATES);
            assert_eq!(
                parse_custody_seal_gate_contract(&bad_custody).err(),
                Some("invalid-custody-seal-gate-contract".to_owned())
            );
        }

        // Single-line and multiline trailing-token rejection + valid trailing-comment controls
        // for `build_command` and `command` across all three gate contract parsers.
        let meta_build_line = "[gates.pr_metadata_neutrality]\nbase_revision_source = \"github.event.pull_request.base.sha\"\ncheckout_mode = \"base-only-no-credentials\"\ntarget_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]";
        let meta_cmd_line = "command = [\"${xtask_bin}\", \"hygiene\", \"--rules-file\", \"${base_rules}\", \"--check-text-stdin\"]";
        let tree_build_line = "[gates.pr_tree_and_commits_neutrality]\nbase_revision_source = \"github.event.pull_request.base.sha\"\ncheckout_mode = \"base-first-then-candidate-data\"\ntarget_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]";
        let tree_cmd_line = "command = [\"${xtask_bin}\", \"hygiene\", \"--root\", \"${GITHUB_WORKSPACE}\", \"--rules-file\", \"${base_rules}\", \"--check-git-range\"]";
        let custody_build_line = "pre_cargo_action = \"./.github/actions/verify-cargo-config\"\ntarget_dir_placeholder = \"${xtask_target_dir}\"\nbuild_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]";
        let custody_cmd_line =
            "command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]";

        for (good_meta, bad_metas) in [
            (
                SAMPLE_VALID_GATES.replacen(
                    meta_build_line,
                    &format!("{meta_build_line} # trailing comment"),
                    1,
                ),
                [
                    SAMPLE_VALID_GATES.replacen(
                        meta_build_line,
                        &format!("{meta_build_line} trailing"),
                        1,
                    ),
                    SAMPLE_VALID_GATES.replacen(
                        meta_build_line,
                        &format!(
                            "{}\n] trailing # comment",
                            meta_build_line.trim_end_matches(']')
                        ),
                        1,
                    ),
                ],
            ),
            (
                SAMPLE_VALID_GATES.replacen(
                    meta_cmd_line,
                    &format!(
                        "{}\n] # multiline trailing comment",
                        meta_cmd_line.trim_end_matches(']')
                    ),
                    1,
                ),
                [
                    SAMPLE_VALID_GATES.replacen(
                        meta_cmd_line,
                        &format!("{meta_cmd_line} trailing"),
                        1,
                    ),
                    SAMPLE_VALID_GATES.replacen(
                        meta_cmd_line,
                        &format!("{}\n] trailing", meta_cmd_line.trim_end_matches(']')),
                        1,
                    ),
                ],
            ),
        ] {
            assert_ne!(good_meta, SAMPLE_VALID_GATES);
            assert!(parse_pr_metadata_neutrality_contract(&good_meta).is_ok());
            for bad_meta in bad_metas {
                assert_ne!(bad_meta, SAMPLE_VALID_GATES);
                assert_eq!(
                    parse_pr_metadata_neutrality_contract(&bad_meta),
                    Err("invalid-pr-hygiene-input-contract".to_owned())
                );
            }
        }
        for (good_tree, bad_trees) in [
            (
                SAMPLE_VALID_GATES.replacen(
                    tree_build_line,
                    &format!("{tree_build_line} # trailing comment"),
                    1,
                ),
                [
                    SAMPLE_VALID_GATES.replacen(
                        tree_build_line,
                        &format!("{tree_build_line} trailing"),
                        1,
                    ),
                    SAMPLE_VALID_GATES.replacen(
                        tree_build_line,
                        &format!("{}\n] trailing", tree_build_line.trim_end_matches(']')),
                        1,
                    ),
                ],
            ),
            (
                SAMPLE_VALID_GATES.replacen(
                    tree_cmd_line,
                    &format!(
                        "{}\n] # multiline trailing comment",
                        tree_cmd_line.trim_end_matches(']')
                    ),
                    1,
                ),
                [
                    SAMPLE_VALID_GATES.replacen(
                        tree_cmd_line,
                        &format!("{tree_cmd_line} trailing"),
                        1,
                    ),
                    SAMPLE_VALID_GATES.replacen(
                        tree_cmd_line,
                        &format!("{}\n] trailing", tree_cmd_line.trim_end_matches(']')),
                        1,
                    ),
                ],
            ),
        ] {
            assert_ne!(good_tree, SAMPLE_VALID_GATES);
            assert!(parse_pr_tree_neutrality_contract(&good_tree).is_ok());
            for bad_tree in bad_trees {
                assert_ne!(bad_tree, SAMPLE_VALID_GATES);
                assert_eq!(
                    parse_pr_tree_neutrality_contract(&bad_tree),
                    Err("invalid-pr-hygiene-input-contract".to_owned())
                );
            }
        }
        for (good_custody, bad_custodies) in [
            (
                SAMPLE_VALID_GATES.replacen(
                    custody_build_line,
                    &format!("{custody_build_line} # trailing comment"),
                    1,
                ),
                [
                    SAMPLE_VALID_GATES.replacen(
                        custody_build_line,
                        &format!("{custody_build_line} trailing"),
                        1,
                    ),
                    SAMPLE_VALID_GATES.replacen(
                        custody_build_line,
                        &format!("{}\n] trailing", custody_build_line.trim_end_matches(']')),
                        1,
                    ),
                ],
            ),
            (
                SAMPLE_VALID_GATES.replacen(
                    custody_cmd_line,
                    &format!(
                        "{}\n] # multiline trailing comment",
                        custody_cmd_line.trim_end_matches(']')
                    ),
                    1,
                ),
                [
                    SAMPLE_VALID_GATES.replacen(
                        custody_cmd_line,
                        &format!("{custody_cmd_line} trailing"),
                        1,
                    ),
                    SAMPLE_VALID_GATES.replacen(
                        custody_cmd_line,
                        &format!("{}\n] trailing", custody_cmd_line.trim_end_matches(']')),
                        1,
                    ),
                ],
            ),
        ] {
            assert_ne!(good_custody, SAMPLE_VALID_GATES);
            assert!(parse_custody_seal_gate_contract(&good_custody).is_ok());
            for bad_custody in bad_custodies {
                assert_ne!(bad_custody, SAMPLE_VALID_GATES);
                assert_eq!(
                    parse_custody_seal_gate_contract(&bad_custody).err(),
                    Some("invalid-custody-seal-gate-contract".to_owned())
                );
            }
        }

        // `cache-mode-contract`, `cache-mode-missing`, and multi-line `with:` literal block scalars.
        let missing_sched_cache_mode = valid_scheduled_doc.replace("cache-mode: none\n", "");
        assert_eq!(
            validate_all_workflow_documents(
                &[("scheduled.yml", &missing_sched_cache_mode)],
                &required
            ),
            Err("scheduled.yml: cache-mode-missing".to_owned())
        );
        for bad_mode in ["write", "read", "write-only", "${{ vars.CACHE_MODE }}", ""] {
            let bad_sched = valid_scheduled_doc
                .replace("cache-mode: none\n", &format!("cache-mode: {bad_mode}\n"));
            assert_eq!(
                validate_all_workflow_documents(&[("scheduled.yml", &bad_sched)], &required),
                Err("scheduled.yml: cache-mode-contract".to_owned())
            );
        }
        let dup_cache_mode = valid_scheduled_doc
            .replace("cache-mode: none\n", "cache-mode: none\ncache-mode: none\n");
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &dup_cache_mode)], &required),
            Err("scheduled.yml: duplicate-workflow-yaml-key".to_owned())
        );
        let top_ci_cache_mode = valid_ci_doc.replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: read\ncache-mode: none\n",
        );
        assert_eq!(
            validate_all_workflow_documents(&[("ci.yml", &top_ci_cache_mode)], &required),
            Err("ci.yml: cache-mode-contract".to_owned())
        );
        let missing_ci_job_cache_mode = valid_ci_doc.replace("    cache-mode: none\n", "");
        assert_eq!(
            validate_all_workflow_documents(&[("ci.yml", &missing_ci_job_cache_mode)], &required),
            Err("ci.yml: cache-mode-missing".to_owned())
        );
        for bad_mode in ["write", "read", "write-only", "${{ vars.MODE }}", ""] {
            let bad_ci_job = valid_ci_doc.replace(
                "    cache-mode: none\n",
                &format!("    cache-mode: {bad_mode}\n"),
            );
            assert_eq!(
                validate_all_workflow_documents(&[("ci.yml", &bad_ci_job)], &required),
                Err("ci.yml: cache-mode-contract".to_owned())
            );
        }
        let sched_job_override = valid_scheduled_doc.replace(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    cache-mode: write\n",
        );
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &sched_job_override)], &required),
            Err("scheduled.yml: cache-mode-contract".to_owned())
        );
        let sched_job_none = valid_scheduled_doc.replace(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    cache-mode: none\n",
        );
        assert_eq!(
            validate_all_workflow_documents(&[("scheduled.yml", &sched_job_none)], &required),
            Ok(())
        );
        let sched_with_cache_step = format!(
            "{valid_scheduled_doc}      - uses: {PINNED_CACHE_RESTORE_ACTION}\n        with:\n          path: ~/.cargo\n          key: k\n"
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[("scheduled.yml", &sched_with_cache_step)],
                &required
            ),
            Err("scheduled.yml: cache-mode-contract".to_owned())
        );
        let ci_with_cache_and_block_path = format!(
            "\
name: CI
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  supply-chain:
    name: Supply-Chain Gates
    runs-on: ubuntu-24.04
    steps:
      - id: cache-kani
        if: {PINNED_CACHE_RESTORE_IF}
        uses: {PINNED_CACHE_RESTORE_ACTION}
        with:
          path: |
            ~/.munio-tool-cache/kani-verifier
            ~/.kani
          key: munio-tool-pinned-release-archive-v1-kani
"
        );
        assert_eq!(
            validate_all_workflow_documents(
                &[("ci.yml", &ci_with_cache_and_block_path)],
                &required
            ),
            Ok(())
        );
        let parsed_jobs =
            parse_workflow_jobs_raw(&ci_with_cache_and_block_path, JobParseMode::AllJobsEnvAudit);
        assert!(parsed_jobs.is_ok(), "parse block scalar job failed");
        let parsed_jobs = parsed_jobs.unwrap_or_default();
        let first_action = parsed_jobs
            .first()
            .and_then(|(_, job, _)| job.steps.first());
        assert_eq!(
            first_action
                .and_then(|s| s.with.get("path"))
                .map(String::as_str),
            Some("~/.munio-tool-cache/kani-verifier\n~/.kani")
        );
        assert_eq!(
            first_action
                .and_then(|s| s.with.get("key"))
                .map(String::as_str),
            Some("munio-tool-pinned-release-archive-v1-kani")
        );
        let ci_cache_with_explicit_mode = ci_with_cache_and_block_path.replace(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    cache-mode: none\n",
        );
        assert_eq!(
            validate_all_workflow_documents(&[("ci.yml", &ci_cache_with_explicit_mode)], &required),
            Err("ci.yml: cache-mode-contract".to_owned())
        );
        let ci_cache_with_restore_keys =
            format!("{ci_with_cache_and_block_path}          restore-keys: munio-tool-\n");
        assert_eq!(
            validate_all_workflow_documents(&[("ci.yml", &ci_cache_with_restore_keys)], &required),
            Err("ci.yml: cache-mode-contract".to_owned())
        );
        let ci_cache_with_folded_path =
            ci_with_cache_and_block_path.replace("          path: |\n", "          path: >\n");
        assert!(
            validate_all_workflow_documents(&[("ci.yml", &ci_cache_with_folded_path)], &required)
                .is_err_and(|e| e.contains("unsupported-workflow-yaml"))
        );
        let ci_cache_with_bad_block_header =
            ci_with_cache_and_block_path.replace("          path: |\n", "          path: |2\n");
        assert!(
            validate_all_workflow_documents(
                &[("ci.yml", &ci_cache_with_bad_block_header)],
                &required
            )
            .is_err_and(|e| e.contains("unsupported-workflow-yaml"))
        );
        let ci_cache_with_tab_in_block = ci_with_cache_and_block_path.replace(
            "            ~/.munio-tool-cache/kani-verifier\n",
            "\t~/.munio-tool-cache/kani-verifier\n",
        );
        assert!(
            validate_all_workflow_documents(&[("ci.yml", &ci_cache_with_tab_in_block)], &required)
                .is_err_and(|e| e.contains("unsupported-workflow-yaml"))
        );
        let ci_cache_with_indented_tab_in_block = ci_with_cache_and_block_path.replace(
            "            ~/.munio-tool-cache/kani-verifier\n",
            "            \t~/.munio-tool-cache/kani-verifier\n",
        );
        assert!(
            validate_all_workflow_documents(
                &[("ci.yml", &ci_cache_with_indented_tab_in_block)],
                &required
            )
            .is_err_and(|e| e.contains("unsupported-workflow-yaml"))
        );
        let ci_cache_with_dup_block_key =
            format!("{ci_with_cache_and_block_path}          path: |\n            ~/.kani\n");
        assert!(
            validate_all_workflow_documents(&[("ci.yml", &ci_cache_with_dup_block_key)], &required)
                .is_err_and(|e| e.contains("duplicate-workflow-yaml-key"))
        );
        // `step_uses_actions_cache` matches exact and pinned `actions/cache*` references only.
        assert!(step_uses_actions_cache(&WorkflowStep {
            uses: Some("actions/cache".to_owned()),
            ..WorkflowStep::default()
        }));
        assert!(step_uses_actions_cache(&WorkflowStep {
            uses: Some("actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9".to_owned()),
            ..WorkflowStep::default()
        }));
        assert!(step_uses_actions_cache(&WorkflowStep {
            uses: Some(PINNED_CACHE_RESTORE_ACTION.to_owned()),
            ..WorkflowStep::default()
        }));
        assert!(!step_uses_actions_cache(&WorkflowStep {
            uses: Some("actions/cache-helper@0123456789abcdef0123456789abcdef01234567".to_owned()),
            ..WorkflowStep::default()
        }));
    }

    #[test]
    fn mutation_shards_strategy_max_parallel_enforces_pinned_expression_and_job_scope() {
        assert_eq!(parse_canonical_mutation_max_parallel("1"), Some(1));
        assert_eq!(parse_canonical_mutation_max_parallel("36"), Some(36));
        assert_eq!(parse_canonical_mutation_max_parallel("64"), Some(64));
        for bad in [
            "",
            "0",
            "01",
            "012",
            "+12",
            "-1",
            "12 ",
            "65",
            "99999999999",
        ] {
            assert_eq!(
                parse_canonical_mutation_max_parallel(bad),
                None,
                "expected canonical cap rejection for `{bad}`"
            );
        }

        let valid_expr = render_pinned_mutation_shards_max_parallel_expr(36);
        assert_eq!(
            valid_expr,
            "${{ github.event_name == 'pull_request' && 36 || 64 }}"
        );
        assert_eq!(
            parse_pinned_mutation_shards_max_parallel_expr(&valid_expr),
            Some(36)
        );
        assert_eq!(
            parse_pinned_mutation_shards_max_parallel_expr(
                "${{ github.event_name == 'pull_request' && 1 || 64 }}"
            ),
            Some(1)
        );
        assert_eq!(
            parse_pinned_mutation_shards_max_parallel_expr(
                "${{ github.event_name == 'pull_request' && 64 || 64 }}"
            ),
            Some(64)
        );
        for bad_expr in [
            "12",
            "${{ github.event_name == 'pull_request' && 0 || 64 }}",
            "${{ github.event_name == 'pull_request' && 65 || 64 }}",
            "${{ github.event_name == 'pull_request' && 012 || 64 }}",
            "${{ github.event_name == 'pull_request' && 36 || 32 }}",
            "${{ github.event_name == 'pull_request' && 36 || 064 }}",
            "${{ github.event_name == 'push' && 36 || 64 }}",
        ] {
            assert_eq!(
                parse_pinned_mutation_shards_max_parallel_expr(bad_expr),
                None,
                "expected expression rejection for `{bad_expr}`"
            );
        }

        let good_yaml = "\
jobs:
  mutation-shards:
    runs-on: ubuntu-24.04
    strategy:
      fail-fast: false
      max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}
      matrix:
        shard: ${{ fromJson(needs.mutation-plan.outputs.shards) }}
    steps:
      - run: echo ok
";
        let parsed = parse_workflow_jobs_raw(good_yaml, JobParseMode::AllJobsEnvAudit);
        assert!(parsed.is_ok());
        if let Ok(jobs) = parsed {
            assert_eq!(jobs.len(), 1);
            assert!(jobs[0].2.is_none());
            assert_eq!(
                jobs[0].1.strategy_max_parallel.as_deref(),
                Some("${{ github.event_name == 'pull_request' && 36 || 64 }}")
            );
        }

        for (bad_yaml, expected_err) in [
            (
                "jobs:\n  other-job:\n    runs-on: ubuntu-24.04\n    strategy:\n      max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}\n    steps:\n      - run: echo ok\n",
                "unsupported-workflow-yaml",
            ),
            (
                "jobs:\n  mutation-shards:\n    runs-on: ubuntu-24.04\n    strategy:\n      max-parallel: 12\n    steps:\n      - run: echo ok\n",
                "unsupported-workflow-yaml",
            ),
            (
                "jobs:\n  mutation-shards:\n    runs-on: ubuntu-24.04\n    strategy:\n      max-parallel: ${{ github.event_name == 'pull_request' && 65 || 64 }}\n    steps:\n      - run: echo ok\n",
                "unsupported-workflow-yaml",
            ),
            (
                "jobs:\n  mutation-shards:\n    runs-on: ubuntu-24.04\n    strategy:\n      max-parallel: ${{ github.event_name == 'pull_request' && 36 || 64 }}\n      max-parallel: ${{ github.event_name == 'pull_request' && 12 || 64 }}\n    steps:\n      - run: echo ok\n",
                "duplicate-workflow-yaml-key",
            ),
            (
                "jobs:\n  mutation-shards:\n    runs-on: ubuntu-24.04\n    strategy:\n      max-parallel: \"unterminated\n    steps:\n      - run: echo ok\n",
                "malformed-workflow-yaml",
            ),
        ] {
            let res = parse_workflow_jobs_raw(bad_yaml, JobParseMode::AllJobsEnvAudit);
            assert!(res.is_ok());
            if let Ok(jobs) = res {
                assert_eq!(
                    jobs[0].2.as_deref(),
                    Some(expected_err),
                    "expected `{expected_err}` for:\n{bad_yaml}"
                );
            }
        }

        // Governance aggregate job rejects any `strategy_max_parallel`.
        let mut agg = WorkflowJob {
            if_expr: Some("always()".to_owned()),
            runs_on: Some("ubuntu-24.04".to_owned()),
            timeout_minutes: Some(5),
            needs: vec![
                "rust-governance-linux".to_owned(),
                "native-platform-tests".to_owned(),
            ],
            steps: vec![WorkflowStep {
                env: BTreeMap::from([
                    (
                        "EXEC_RESULT".to_owned(),
                        "${{ needs.rust-governance-linux.result }}".to_owned(),
                    ),
                    (
                        "MATRIX_RESULT".to_owned(),
                        "${{ needs.native-platform-tests.result }}".to_owned(),
                    ),
                ]),
                run: Some(
                    "set -euo pipefail\nif [ \"${EXEC_RESULT}\" != \"success\" ] || [ \"${MATRIX_RESULT}\" != \"success\" ]; then\n  echo \"Governance (${EXEC_RESULT}) or native platform tests (${MATRIX_RESULT}) failed\" >&2\n  exit 1\nfi\n"
                        .to_owned(),
                ),
                ..WorkflowStep::default()
            }],
            ..WorkflowJob::default()
        };
        assert!(validate_governance_aggregate_job(
            &agg,
            "rust-governance-linux",
            "native-platform-tests"
        ));
        agg.strategy_max_parallel =
            Some("${{ github.event_name == 'pull_request' && 36 || 64 }}".to_owned());
        assert!(!validate_governance_aggregate_job(
            &agg,
            "rust-governance-linux",
            "native-platform-tests"
        ));
    }

    #[test]
    fn security_workflow_bindings_enforce_pins_runners_inputs_and_ruleset() {
        let matrix_toml = "\
schema_version = 1

[[targets]]
target = \"x86_64-unknown-linux-gnu\"
rust_tier = \"tier-1-host\"
host_runner = \"ubuntu-24.04\"
execution_mode = \"native\"
tools = [\"nextest\"]
feature_profile = \"default\"
activation_consumer = \"xtask\"
active = true
coverage_scope = \"xtask_decisions\"
";
        let tools_lock = "\
schema_version = 1

[toolchain]
channel = \"1.100.1\"

[tool_cache]
install_format = \"pinned-release-archive-v1\"

[tools.cargo-deny]
version = \"0.22.2\"
active = true

[github_actions.checkout]
repository = \"actions/checkout\"
version = \"v4.2.2\"
commit = \"11bd71901bbe5b1630ceea73d27597364c9af683\"

[github_actions.dependency-review-action]
repository = \"actions/dependency-review-action\"
version = \"v5.0.1\"
commit = \"bbc44d14a204704ccc493733616cd1e93a0321ec\"

[github_actions.codeql-upload-sarif]
repository = \"github/codeql-action/upload-sarif\"
version = \"v4.39.7\"
commit = \"536ab0cf61cdc964bbc218ac93b5274e7c297b2c\"

[github_actions.scorecard-action]
repository = \"ossf/scorecard-action\"
version = \"v2.6.0\"
commit = \"23f22cd43608bae7a1f1fa2603d7314dee9538a5\"
";
        let ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Supply-Chain Gates","integration_id":15368}]}}]}"#;
        let sec_scan = "\
name: Security Scan
on:
  push:
    branches: [\"main\"]
  pull_request:
    branches: [\"main\"]
  schedule:
    - cron: \"41 5 * * *\"
  workflow_dispatch:
permissions:
  contents: read
cache-mode: none
jobs:
  cargo-deny-sarif:
    name: Cargo Deny SARIF
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - uses: ./.github/actions/verify-cargo-config
      - run: |
          set -euo pipefail
          python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
          python3 ci/scripts/provision-cargo-tool.py --tool cargo-deny --subcommand deny --version 0.22.2 --toolchain 1.100.1 --runner ubuntu-24.04 --target x86_64-unknown-linux-gnu --install-format pinned-release-archive-v1
      - id: cargo-deny-sarif
        run: |
          set -euo pipefail
          cargo fetch --locked
          cargo deny --locked --all-features fetch db
          sarif_file=\"${RUNNER_TEMP}/cargo-deny.sarif\"
          deny_rc=0
          cargo deny --locked --offline --all-features --format sarif check > \"${sarif_file}\" || deny_rc=$?
          if not isinstance(doc, dict) or doc.get(\"version\") != \"2.1.0\":
          printf 'deny_rc=%s\\n' \"${deny_rc}\" >> \"${GITHUB_OUTPUT}\"
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c
        with:
          sarif_file: ${{ runner.temp }}/cargo-deny.sarif
          category: cargo-deny
      - env:
          DENY_RC: ${{ steps.cargo-deny-sarif.outputs.deny_rc }}
        run: |
          set -euo pipefail
          if [ \"${DENY_RC}\" != \"0\" ]; then
            exit \"${DENY_RC}\"
          fi
";
        let dep_review = "\
name: Dependency Review
on:
  pull_request:
    branches: [\"main\"]
permissions:
  contents: read
cache-mode: none
jobs:
  dependency-review:
    name: Dependency Review
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - uses: actions/dependency-review-action@bbc44d14a204704ccc493733616cd1e93a0321ec
        with:
          fail-on-severity: high
          comment-summary-in-pr: never
";
        let scorecard = "\
name: OpenSSF Scorecard
on:
  push:
    branches: [\"main\"]
  schedule:
    - cron: \"23 4 * * 2\"
permissions:
  contents: read
cache-mode: none
jobs:
  analysis:
    name: Scorecard analysis
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      security-events: write
      id-token: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - uses: ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5
        with:
          results_file: results.sarif
          results_format: sarif
          publish_results: true
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c
        with:
          sarif_file: results.sarif
          category: scorecard
";

        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                tools_lock,
                sec_scan,
                dep_review,
                scorecard,
                ruleset,
            ),
            Ok(())
        );

        // Pin validation rejects malformed version, non-40-hex commit, wrong repo, or checkout mismatch.
        assert_eq!(
            parse_pinned_github_action(
                &tools_lock.replace("version = \"v4.2.2\"", "version = \"4.2.2\""),
                "checkout",
                "actions/checkout"
            ),
            Err("invalid-github-action-pin: checkout".to_owned())
        );
        assert_eq!(
            parse_pinned_github_action(
                &tools_lock.replace(
                    "11bd71901bbe5b1630ceea73d27597364c9af683",
                    "11bd71901bbe5b1630ceea73d27597364c9af68Z"
                ),
                "checkout",
                "actions/checkout"
            ),
            Err("invalid-github-action-pin: checkout".to_owned())
        );
        assert_eq!(
            parse_pinned_github_action(
                &tools_lock.replace(
                    "repository = \"actions/checkout\"",
                    "repository = \"evil/checkout\""
                ),
                "checkout",
                "actions/checkout"
            ),
            Err("invalid-github-action-pin: checkout".to_owned())
        );
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                &tools_lock.replace(
                    "11bd71901bbe5b1630ceea73d27597364c9af683",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                ),
                sec_scan,
                dep_review,
                scorecard,
                ruleset,
            ),
            Err("invalid-github-action-pin: checkout".to_owned())
        );

        // Missing active primary Linux runner or tools.lock fields fail closed.
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                &matrix_toml.replace("active = true", "active = false"),
                tools_lock,
                sec_scan,
                dep_review,
                scorecard,
                ruleset,
            ),
            Err("missing-primary-linux-runner".to_owned())
        );
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                &tools_lock.replace("channel = \"1.100.1\"", ""),
                sec_scan,
                dep_review,
                scorecard,
                ruleset,
            ),
            Err("invalid-tools-lock-toolchain".to_owned())
        );
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                &tools_lock.replace("install_format = \"pinned-release-archive-v1\"", ""),
                sec_scan,
                dep_review,
                scorecard,
                ruleset,
            ),
            Err("invalid-tools-lock-install-format".to_owned())
        );
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                &tools_lock.replace("version = \"0.22.2\"", ""),
                sec_scan,
                dep_review,
                scorecard,
                ruleset,
            ),
            Err("invalid-tools-lock-cargo-deny".to_owned())
        );

        // Ruleset must enforce `Supply-Chain Gates` with GitHub Actions integration ID 15368.
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                tools_lock,
                sec_scan,
                dep_review,
                scorecard,
                r#"{"rules":[]}"#,
            ),
            Err("missing-supply-chain-status-check".to_owned())
        );
        // Non-`required_status_checks` rules carrying a nested `required_status_checks` array must be ignored.
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                tools_lock,
                sec_scan,
                dep_review,
                scorecard,
                r#"{"rules":[{"type":"pull_request","parameters":{"required_status_checks":[{"context":"Supply-Chain Gates","integration_id":15368}]}}]}"#,
            ),
            Err("missing-supply-chain-status-check".to_owned())
        );
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                tools_lock,
                sec_scan,
                dep_review,
                scorecard,
                &ruleset.replace("15368", "99999"),
            ),
            Err("invalid-supply-chain-status-check-integration-id".to_owned())
        );
        assert_eq!(
            validate_security_workflow_bindings(
                SAMPLE_VALID_GATES,
                matrix_toml,
                tools_lock,
                sec_scan,
                dep_review,
                scorecard,
                "not-json",
            ),
            Err("invalid-ruleset-json".to_owned())
        );

        // Security-scan drift mutations fail closed.
        for bad_sec in [
            sec_scan.replace("  workflow_dispatch:\n", ""),
            sec_scan.replacen("branches: [\"main\"]", "branches: [\"dev\"]", 1),
            sec_scan.replace(
                "pull_request:\n    branches: [\"main\"]",
                "pull_request:\n    branches: [\"dev\"]",
            ),
            sec_scan.replace("cargo-deny-sarif:", "other-job:"),
            sec_scan.replace("Cargo Deny SARIF", "Other Name"),
            sec_scan.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-latest"),
            sec_scan.replace("timeout-minutes: 20", "timeout-minutes: 21"),
            sec_scan.replace(
                "timeout-minutes: 20\n",
                "timeout-minutes: 20\n    continue-on-error: true\n",
            ),
            sec_scan.replace(
                "timeout-minutes: 20\n",
                "timeout-minutes: 20\n    env:\n      EXTRA: \"1\"\n",
            ),
            sec_scan.replace(
                "      security-events: write\n",
                "      security-events: write\n      actions: read\n",
            ),
            sec_scan.replace(
                "      contents: read\n      security-events: write\n",
                "      actions: read\n      security-events: write\n",
            ),
            sec_scan.replace(
                "      security-events: write\n",
                "      security-events: read\n",
            ),
            sec_scan.replace("fetch-depth: 0", "fetch-depth: 1"),
            sec_scan.replace(
                "          fetch-depth: 0\n",
                "          fetch-depth: 0\n          submodules: false\n",
            ),
            sec_scan.replace(
                "          persist-credentials: false\n",
                "          persist-credentials: true\n",
            ),
            sec_scan.replace("--version 0.22.2", "--version 0.22.1"),
            sec_scan.replace(
                "      - run: |\n          set -euo pipefail\n          python3 -c",
                "      - env:\n          EXTRA: \"1\"\n        run: |\n          set -euo pipefail\n          python3 -c",
            ),
            sec_scan.replace(
                "      - id: cargo-deny-sarif\n        run: |",
                "      - id: cargo-deny-sarif\n        env:\n          EXTRA: \"1\"\n        run: |",
            ),
            sec_scan.replace("cargo fetch --locked", "echo skip"),
            sec_scan.replace("doc.get(\"version\") != \"2.1.0\"", "False"),
            sec_scan.replace("category: cargo-deny", "category: other"),
            sec_scan.replace(
                "          category: cargo-deny\n",
                "          category: cargo-deny\n          wait-for-processing: false\n",
            ),
            sec_scan.replace(
                "          sarif_file: ${{ runner.temp }}/cargo-deny.sarif\n",
                "          sarif_file: other.sarif\n",
            ),
            sec_scan.replace("exit \"${DENY_RC}\"", "echo ignored"),
            sec_scan.replace(
                "DENY_RC: ${{ steps.cargo-deny-sarif.outputs.deny_rc }}",
                "DENY_RC: 0",
            ),
            sec_scan.replace(
                "          DENY_RC: ${{ steps.cargo-deny-sarif.outputs.deny_rc }}\n",
                "          DENY_RC: ${{ steps.cargo-deny-sarif.outputs.deny_rc }}\n          EXTRA: \"1\"\n",
            ),
            sec_scan.replace("      - uses: ./.github/actions/verify-cargo-config\n", ""),
        ] {
            assert_eq!(
                validate_security_workflow_bindings(
                    SAMPLE_VALID_GATES,
                    matrix_toml,
                    tools_lock,
                    &bad_sec,
                    dep_review,
                    scorecard,
                    ruleset,
                ),
                Err("security-scan-workflow-drift".to_owned()),
                "expected security-scan-workflow-drift for:\n{bad_sec}"
            );
        }

        // Dependency-review drift mutations fail closed.
        for bad_dep in [
            dep_review.replace("branches: [\"main\"]", "branches: [\"dev\"]"),
            dep_review.replace("dependency-review:", "other-job:"),
            dep_review.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-latest"),
            dep_review.replace("timeout-minutes: 10", "timeout-minutes: 11"),
            dep_review.replace(
                "timeout-minutes: 10\n",
                "timeout-minutes: 10\n    continue-on-error: true\n",
            ),
            dep_review.replace(
                "timeout-minutes: 10\n",
                "timeout-minutes: 10\n    env:\n      EXTRA: \"1\"\n",
            ),
            dep_review.replace("persist-credentials: false", "persist-credentials: true"),
            dep_review.replace(
                "          persist-credentials: false\n",
                "          persist-credentials: false\n          fetch-depth: 0\n",
            ),
            dep_review.replace("fail-on-severity: high", "fail-on-severity: critical"),
            dep_review.replace(
                "comment-summary-in-pr: never",
                "comment-summary-in-pr: always",
            ),
            dep_review.replace(
                "bbc44d14a204704ccc493733616cd1e93a0321ec",
                "0000000000000000000000000000000000000000",
            ),
        ] {
            assert_eq!(
                validate_security_workflow_bindings(
                    SAMPLE_VALID_GATES,
                    matrix_toml,
                    tools_lock,
                    sec_scan,
                    &bad_dep,
                    scorecard,
                    ruleset,
                ),
                Err("dependency-review-workflow-drift".to_owned()),
                "expected dependency-review-workflow-drift for:\n{bad_dep}"
            );
        }

        // Scorecard drift mutations fail closed.
        for bad_sc in [
            scorecard.replace("  schedule:\n    - cron: \"23 4 * * 2\"\n", ""),
            scorecard.replace("branches: [\"main\"]", "branches: [\"dev\"]"),
            scorecard.replace("analysis:", "other:"),
            scorecard.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-latest"),
            scorecard.replace("timeout-minutes: 15", "timeout-minutes: 16"),
            scorecard.replace(
                "timeout-minutes: 15\n",
                "timeout-minutes: 15\n    continue-on-error: true\n",
            ),
            scorecard.replace(
                "timeout-minutes: 15\n",
                "timeout-minutes: 15\n    env:\n      EXTRA: \"1\"\n",
            ),
            scorecard.replace("      id-token: write\n", ""),
            scorecard.replace(
                "      id-token: write\n",
                "      id-token: write\n      actions: read\n",
            ),
            scorecard.replace(
                "      contents: read\n      security-events: write\n",
                "      actions: read\n      security-events: write\n",
            ),
            scorecard.replace(
                "      security-events: write\n",
                "      security-events: read\n",
            ),
            scorecard.replace("      id-token: write\n", "      id-token: read\n"),
            scorecard.replace(
                "          persist-credentials: false\n",
                "          persist-credentials: false\n          fetch-depth: 0\n",
            ),
            scorecard.replace(
                "          persist-credentials: false\n",
                "          persist-credentials: true\n",
            ),
            scorecard.replace(
                "          results_file: results.sarif\n",
                "          results_file: other.sarif\n",
            ),
            scorecard.replace("publish_results: true", "publish_results: false"),
            scorecard.replace("results_format: sarif", "results_format: json"),
            scorecard.replace("category: scorecard", "category: other"),
            scorecard.replace(
                "          category: scorecard\n",
                "          category: scorecard\n          wait-for-processing: false\n",
            ),
            scorecard.replace(
                "          sarif_file: results.sarif\n",
                "          sarif_file: other.sarif\n",
            ),
            scorecard.replace(
                "23f22cd43608bae7a1f1fa2603d7314dee9538a5",
                "0000000000000000000000000000000000000000",
            ),
        ] {
            assert_eq!(
                validate_security_workflow_bindings(
                    SAMPLE_VALID_GATES,
                    matrix_toml,
                    tools_lock,
                    sec_scan,
                    dep_review,
                    &bad_sc,
                    ruleset,
                ),
                Err("scorecard-workflow-drift".to_owned()),
                "expected scorecard-workflow-drift for:\n{bad_sc}"
            );
        }
    }

    #[test]
    fn step_is_active_run_enforces_every_guard_independently() {
        let base = WorkflowStep {
            id: Some("run-step".to_owned()),
            if_expr: None,
            continue_on_error: None,
            shell: None,
            uses: None,
            has_with: false,
            with: BTreeMap::new(),
            env: BTreeMap::new(),
            run: Some("echo ok".to_owned()),
        };
        assert!(step_is_active_run(&base, Some("run-step")));
        assert!(!step_is_active_run(&base, Some("other-step")));
        assert!(!step_is_active_run(&base, None));

        let with_uses = WorkflowStep {
            uses: Some("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683".to_owned()),
            ..base.clone()
        };
        assert!(!step_is_active_run(&with_uses, Some("run-step")));

        let with_if = WorkflowStep {
            if_expr: Some("always()".to_owned()),
            ..base.clone()
        };
        assert!(!step_is_active_run(&with_if, Some("run-step")));

        let with_shell = WorkflowStep {
            shell: Some("bash".to_owned()),
            ..base.clone()
        };
        assert!(!step_is_active_run(&with_shell, Some("run-step")));

        let with_continue = WorkflowStep {
            continue_on_error: Some("true".to_owned()),
            ..base.clone()
        };
        assert!(!step_is_active_run(&with_continue, Some("run-step")));

        let without_run = WorkflowStep { run: None, ..base };
        assert!(!step_is_active_run(&without_run, Some("run-step")));
    }
}

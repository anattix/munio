//! GitHub Actions workflow YAML/shell parsing and CI gate binding checks.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    extract_toml_array, extract_toml_string, parse_string_list, require_ruleset_status_check,
    validate_ruleset_invariants,
};

#[derive(Debug, Default, PartialEq, Eq)]
struct WorkflowTriggers {
    pr_branches: Option<Vec<String>>,
    pr_types: Option<Vec<String>>,
    has_push: bool,
    push_branches: Option<Vec<String>>,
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

fn parse_workflow_top_level_and_triggers(yaml: &str) -> Result<WorkflowTriggers, String> {
    let mut seen_top_keys = BTreeSet::new();
    let mut seen_on_keys = BTreeSet::new();
    let mut seen_pr_keys = BTreeSet::new();
    let mut seen_push_keys = BTreeSet::new();
    let mut in_on = false;
    let mut active_section: Option<(TriggerSection, usize)> = None;
    let mut active_seq: Option<(TriggerSeqField, usize)> = None;
    let mut trigger = WorkflowTriggers::default();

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
                    TriggerSeqField::PrBranches => trigger.pr_branches.get_or_insert_with(Vec::new),
                    TriggerSeqField::PrTypes => trigger.pr_types.get_or_insert_with(Vec::new),
                    TriggerSeqField::PushBranches => {
                        trigger.push_branches.get_or_insert_with(Vec::new)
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
                    active_section = Some((TriggerSection::PullRequest, indent));
                } else if ev_key == "push" {
                    if !ev_val.is_empty() {
                        return Err("invalid-workflow-trigger".to_owned());
                    }
                    trigger.has_push = true;
                    active_section = Some((TriggerSection::Push, indent));
                }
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
                            trigger.pr_branches = Some(Vec::new());
                            active_seq = Some((TriggerSeqField::PrBranches, indent));
                        } else {
                            trigger.pr_branches = Some(parse_yaml_flow_string_list(field_val)?);
                        }
                    }
                    "types" => {
                        if field_val.is_empty() {
                            trigger.pr_types = Some(Vec::new());
                            active_seq = Some((TriggerSeqField::PrTypes, indent));
                        } else {
                            trigger.pr_types = Some(parse_yaml_flow_string_list(field_val)?);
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
                            trigger.push_branches = Some(Vec::new());
                            active_seq = Some((TriggerSeqField::PushBranches, indent));
                        } else {
                            trigger.push_branches = Some(parse_yaml_flow_string_list(field_val)?);
                        }
                    }
                    _ => return Err("unsupported-push-trigger-property".to_owned()),
                }
            }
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
    name: Option<String>,
    if_expr: Option<String>,
    continue_on_error: Option<String>,
    env: BTreeMap<String, String>,
    steps: Vec<WorkflowStep>,
}

pub(super) fn strip_comment_outside_quotes(line: &str) -> &str {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobParseMode {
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

fn parse_workflow_jobs_raw(
    yaml: &str,
    mode: JobParseMode,
) -> Result<Vec<(String, WorkflowJob, Option<String>)>, String> {
    let allow_job_env = mode != JobParseMode::HygieneStrict;
    let mut in_jobs = false;
    let mut seen_job_ids = BTreeSet::new();
    let mut seen_job_keys = BTreeSet::new();
    let mut seen_step_keys = BTreeSet::new();
    let mut seen_with_keys = BTreeSet::new();
    let mut in_job = false;
    let mut in_steps = false;
    let mut in_job_permissions = false;
    let mut in_job_env = false;
    let mut step_section = StepNestedSection::None;
    let mut in_step_run_block = false;
    let mut run_block_base_indent: Option<usize> = None;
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
                in_job,
                std::mem::take(&mut current_job_id),
                std::mem::take(&mut current_job),
                current_job_err.take(),
                &mut jobs_out,
            );
            in_steps = false;
            in_job_permissions = false;
            in_job_env = false;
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
            if !seen_job_ids.insert(job_id.clone()) {
                return Err("duplicate-workflow-yaml-key".to_owned());
            }
            current_job_id = job_id;
            in_job = true;
            continue;
        }
        if !in_job {
            continue;
        }
        if indent == 4 {
            in_steps = false;
            in_job_permissions = false;
            in_job_env = false;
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
                "env" if allow_job_env => {
                    if !val.is_empty() {
                        record_err(&mut current_job_err, "malformed-workflow-yaml");
                    } else {
                        in_job_env = true;
                    }
                }
                "needs" | "outputs" | "strategy" if mode == JobParseMode::AllJobsEnvAudit => {}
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
        if in_job_env && indent == 6 {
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
                "id" if mode == JobParseMode::AllJobsEnvAudit => {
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
        in_job,
        current_job_id,
        current_job,
        current_job_err,
        &mut jobs_out,
    );
    Ok(jobs_out)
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

fn parse_exact_logical_shell_lines(script: &str) -> Result<Vec<String>, ()> {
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

fn render_custody_seal_build_command(
    build_template: &[String],
    target_dir_placeholder: &str,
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
        return Err("invalid-custody-seal-gate-contract".to_owned());
    }
    Ok(format!(
        "cargo build --locked --profile dev --target-dir \"{target_dir_placeholder}\" --package xtask --bin xtask"
    ))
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

fn step_enforces_custody_seal_gate(
    step: &WorkflowStep,
    build_cmd: &str,
    expected_shell_invoke: &str,
    neutral_dir: &str,
    optional_tree_hygiene_cmd: &str,
) -> bool {
    if step.uses.is_some()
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

struct CustodySealGateContract {
    status_context: String,
    pre_cargo_action: String,
    build_joined: String,
    shell_invoke: String,
    neutral_dir: String,
    tree_hygiene_only_cmd: String,
    tree_cmd_joined: String,
    tree_ctx: String,
}

fn parse_custody_seal_gate_contract(gates_toml: &str) -> Result<CustodySealGateContract, String> {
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
    let Some(tree_hygiene_only_cmd) = tree_cmd_joined.strip_suffix(" --check-git-range") else {
        return Err("invalid-pr-hygiene-input-contract".to_owned());
    };
    let tree_hygiene_only_cmd = tree_hygiene_only_cmd.to_owned();

    let status_context =
        extract_toml_string(gates_toml, "gates.custody_seal_gate", "status_context")
            .map_err(|_| "invalid-custody-seal-gate-contract".to_owned())?
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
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
            .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let build_tokens = parse_string_list(&custody_build_cmd);
    let build_joined = render_custody_seal_build_command(&build_tokens, &target_dir_placeholder)?;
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
        .ok_or_else(|| "missing-custody-seal-gate-binding".to_owned())?;
    let custody_cmd_tokens = parse_string_list(&custody_cmd);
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
    if !neutral_dir.starts_with('/')
        || neutral_dir
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b';' | b'&' | b'|'))
    {
        return Err("invalid-custody-seal-gate-contract".to_owned());
    }
    Ok(CustodySealGateContract {
        status_context,
        pre_cargo_action,
        build_joined,
        shell_invoke,
        neutral_dir,
        tree_hygiene_only_cmd,
        tree_cmd_joined,
        tree_ctx,
    })
}

/// Bind declared PR hygiene and custody-seal gates in `ci/gates.toml` to executable GitHub
/// Actions workflow definitions (`.github/workflows/ci.yml` and
/// `.github/workflows/pr-metadata.yml`).
///
/// This local drift check strictly parses canonicalized workflow YAML (rejecting quoted-key
/// bypasses, duplicate keys, anchors/aliases, execution overrides, and trigger filter drift)
/// to verify `pull_request` and `push` branch/event triggers, active enforcement across every job
/// step, unconditional pre-Cargo verification ahead of any `run:` step in all bound Cargo jobs,
/// neutral-directory policy invocation, and consumption of PR inputs; authoritative merge
/// enforcement remains outside candidate-controlled CI in `munio/gatekeeper`.
pub(crate) fn validate_ci_workflow_bindings(
    gates_toml: &str,
    ci_yml: &str,
    pr_metadata_yml: &str,
) -> Result<(), String> {
    let contract = parse_custody_seal_gate_contract(gates_toml)?;

    let meta_ctx =
        extract_toml_string(gates_toml, "gates.pr_metadata_neutrality", "status_context")
            .map_err(|_| "invalid-pr-hygiene-input-contract".to_owned())?
            .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
    let meta_cmd = extract_toml_array(gates_toml, "gates.pr_metadata_neutrality", "command")
        .ok_or_else(|| "missing-pr-hygiene-gate".to_owned())?;
    let meta_cmd_joined = parse_string_list(&meta_cmd).join(" ");

    let ci_trigger = parse_workflow_top_level_and_triggers(ci_yml)?;
    if ci_trigger.pr_branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-ci-pr-branch-filter".to_owned());
    }
    let ci_events = ci_trigger.pr_types.unwrap_or_default();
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

    let tree_job = parse_workflow_job(ci_yml, &contract.tree_ctx)?
        .ok_or_else(|| "missing-ci-hygiene-job".to_owned())?;
    let all_tree_steps_active = tree_job.steps.iter().all(|step| {
        step.if_expr.is_none() && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
    });
    let tree_step_pos = tree_job
        .steps
        .iter()
        .position(|step| step_enforces_tree_and_range_gate(step, &contract.tree_cmd_joined));
    if !is_allowed_pr_job_condition(tree_job.if_expr.as_deref())
        || is_failure_suppressed_flag(tree_job.continue_on_error.as_deref())
        || !all_tree_steps_active
        || !job_enforces_pre_cargo_action(&tree_job, &contract.pre_cargo_action, tree_step_pos)
    {
        return Err("ci-hygiene-job-drift".to_owned());
    }

    let custody_job = parse_workflow_job(ci_yml, &contract.status_context)?
        .ok_or_else(|| "missing-ci-custody-seal-job".to_owned())?;
    let all_custody_steps_active = custody_job.steps.iter().all(|step| {
        step.if_expr.is_none() && !is_failure_suppressed_flag(step.continue_on_error.as_deref())
    });
    let custody_step_pos = custody_job.steps.iter().position(|step| {
        step_enforces_custody_seal_gate(
            step,
            &contract.build_joined,
            &contract.shell_invoke,
            &contract.neutral_dir,
            &contract.tree_hygiene_only_cmd,
        )
    });
    if custody_job.if_expr.is_some()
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

    let meta_trigger = parse_workflow_top_level_and_triggers(pr_metadata_yml)?;
    if meta_trigger.pr_branches.as_deref() != Some(&["main".to_owned()][..]) {
        return Err("invalid-pr-metadata-branch-filter".to_owned());
    }
    let meta_events = meta_trigger.pr_types.unwrap_or_default();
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
    let meta_step_pos = meta_job
        .steps
        .iter()
        .position(|step| step_enforces_metadata_gate(step, &meta_cmd_joined));
    if !is_allowed_pr_job_condition(meta_job.if_expr.as_deref())
        || is_failure_suppressed_flag(meta_job.continue_on_error.as_deref())
        || !all_meta_steps_active
        || !job_enforces_pre_cargo_action(&meta_job, &contract.pre_cargo_action, meta_step_pos)
    {
        return Err("pr-metadata-hygiene-job-drift".to_owned());
    }
    validate_workflow_jobs_env(ci_yml)?;
    validate_workflow_jobs_env(pr_metadata_yml)?;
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

    let mut seen_top_keys = BTreeSet::new();
    let mut in_on = false;
    let mut has_schedule = false;
    for raw_line in scheduled_yml.lines() {
        reject_yaml_line_hazards(raw_line)?;
        let indent = raw_line.bytes().take_while(|b| *b == b' ').count();
        let trimmed = strip_comment_outside_quotes(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if indent == 0 {
            in_on = false;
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
        } else if in_on && indent == 2 {
            let Some((ev_key, _)) = parse_yaml_kv_strict(trimmed)? else {
                return Err("malformed-workflow-yaml".to_owned());
            };
            if ev_key == "schedule" {
                has_schedule = true;
            }
        }
    }
    if !has_schedule {
        return Err("missing-scheduled-trigger".to_owned());
    }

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
                    &contract.tree_hygiene_only_cmd,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_gatekeeper_policy;
    use crate::policy::{
        compare_ruleset_snapshot_for_policy, strip_github_ruleset_server_metadata,
        validate_gate_network_declarations,
    };

    #[test]
    fn ci_workflow_bindings_detect_renamed_jobs_weakened_commands_and_missing_events() {
        let valid_gates = "\
[gates.pr_tree_and_commits_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-git-range\"]
status_context = \"Pull Request Neutrality\"
[gates.pr_metadata_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-text-stdin\"]
status_context = \"Pull Request Metadata Neutrality\"
[gates.custody_seal_gate]
status_context = \"Governance & Rust Checks\"
pre_cargo_action = \"./.github/actions/verify-cargo-config\"
target_dir_placeholder = \"${xtask_target_dir}\"
build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]
binary_placeholder = \"${xtask_bin}\"
workspace_placeholder = \"${GITHUB_WORKSPACE}\"
command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]
neutral_working_directory = \"/tmp\"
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

  rust-governance:
    name: Governance & Rust Checks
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
  pr-neutrality:
    name: Pull Request Neutrality
    if: github.event_name == 'pull_request'
    continue-on-error: false
    steps:
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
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
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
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
        let parsed_pr = parse_workflow_top_level_and_triggers(block_seq_yaml);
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
    { "type": "pull_request", "parameters": { "dismiss_stale_reviews_on_push": true, "require_code_owner_review": true } },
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
      "type": "pull_request",
      "parameters": {
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true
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

        // parse_workflow_top_level_and_pull_request edge cases.
        let valid_flow_pr = concat!(
            "name: CI\n",
            "on:\n",
            "  pull_request:\n",
            "    branches: [\"main\"]\n",
            "    types: [opened, synchronize, reopened]\n",
            "jobs:\n",
        );
        let parsed_flow = parse_workflow_top_level_and_triggers(valid_flow_pr);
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
                parse_workflow_top_level_and_triggers(bad_doc),
                Err(expected.to_owned()),
                "parse_workflow_top_level_and_triggers({bad_doc:?})"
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
    fn custody_seal_ci_workflow_binding_enforces_pre_cargo_build_and_neutral_dir() {
        let valid_gates = "\
[gates.pr_tree_and_commits_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-git-range\"]
status_context = \"Pull Request Neutrality\"
[gates.pr_metadata_neutrality]
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-text-stdin\"]
status_context = \"Pull Request Metadata Neutrality\"
[gates.custody_seal_gate]
status_context = \"Governance & Rust Checks\"
pre_cargo_action = \"./.github/actions/verify-cargo-config\"
target_dir_placeholder = \"${xtask_target_dir}\"
build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]
binary_placeholder = \"${xtask_bin}\"
workspace_placeholder = \"${GITHUB_WORKSPACE}\"
command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]
neutral_working_directory = \"/tmp\"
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
  rust-governance:
    name: Governance & Rust Checks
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
  pr-neutrality:
    name: Pull Request Neutrality
    if: github.event_name == 'pull_request'
    steps:
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
      - env:
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          set -euo pipefail
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml
          cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"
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
      - name: Validate repository Cargo configuration before invoking Cargo
        uses: ./.github/actions/verify-cargo-config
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
        for bad_tree_ci in [
            valid_ci.replace(
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - env:\n",
                "    steps:\n      - env:\n",
            ),
            valid_ci.replace(
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - env:\n",
                "    steps:\n      - run: echo early\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - env:\n",
            ),
            valid_ci.replace(
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - env:\n",
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        if: always()\n      - env:\n",
            ),
            valid_ci.replace(
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - env:\n",
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n        continue-on-error: true\n      - env:\n",
            ),
            valid_ci.replace(
                "    steps:\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n      - env:\n          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n        run: |\n          set -euo pipefail\n          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n          cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"\n",
                "    steps:\n      - env:\n          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n        run: |\n          set -euo pipefail\n          cargo xtask hygiene --rules-file ci/hygiene-rules.toml\n          cargo xtask hygiene --rules-file ci/hygiene-rules.toml --check-git-range \"${PR_BASE_SHA}..${PR_HEAD_SHA}\"\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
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
        for (mutated, expected) in [
            (
                valid_gates.replace("status_context = \"Governance & Rust Checks\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace("pre_cargo_action = \"./.github/actions/verify-cargo-config\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace("target_dir_placeholder = \"${xtask_target_dir}\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace(
                    "build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]\n",
                    "",
                ),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace(
                    "target_dir_placeholder = \"${xtask_target_dir}\"",
                    "target_dir_placeholder = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace(
                    "target_dir_placeholder = \"${xtask_target_dir}\"",
                    "target_dir_placeholder = \"${other_target_dir}\"",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace(
                    "\"--target-dir\", \"${xtask_target_dir}\", ",
                    "",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("binary_placeholder = \"${xtask_bin}\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace("workspace_placeholder = \"${GITHUB_WORKSPACE}\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace("command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"\n", ""),
                "missing-custody-seal-gate-binding",
            ),
            (
                valid_gates.replace("status_context = \"Governance & Rust Checks\"", "status_context = 42"),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace(
                    "pre_cargo_action = \"./.github/actions/verify-cargo-config\"",
                    "pre_cargo_action = 42",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("binary_placeholder = \"${xtask_bin}\"", "binary_placeholder = 42"),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("workspace_placeholder = \"${GITHUB_WORKSPACE}\"", "workspace_placeholder = 42"),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"", "neutral_working_directory = 42"),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace(
                    "command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]",
                    "command = [\"cargo\", \"xtask\", \"policy-check\"]",
                ),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"", "neutral_working_directory = \"tmp\""),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"", "neutral_working_directory = \"/tmp dir\""),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"", "neutral_working_directory = \"/tmp;id\""),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"", "neutral_working_directory = \"/tmp&id\""),
                "invalid-custody-seal-gate-contract",
            ),
            (
                valid_gates.replace("neutral_working_directory = \"/tmp\"", "neutral_working_directory = \"/tmp|id\""),
                "invalid-custody-seal-gate-contract",
            ),
        ] {
            assert_eq!(
                validate_ci_workflow_bindings(&mutated, valid_ci, valid_meta),
                Err(expected.to_owned()),
                "expected `{expected}` for gates mutation:\n{mutated}"
            );
        }

        // Renamed/missing CI custody-seal job fails closed.
        let renamed_job = valid_ci.replace("Governance & Rust Checks", "Other Governance");
        assert_eq!(
            validate_ci_workflow_bindings(valid_gates, &renamed_job, valid_meta),
            Err("missing-ci-custody-seal-job".to_owned())
        );

        // Weakened CI job conditions, pre-Cargo ordering, build/realpath/neutral-dir drift,
        // missing pipefail, `;` separator, variable reassignment, control flow, early exit,
        // traps, aliases, functions, or extra commands all fail closed.
        for bad_ci in [
            valid_ci.replace(
                "    name: Governance & Rust Checks\n",
                "    name: Governance & Rust Checks\n    if: github.event_name == 'push'\n",
            ),
            valid_ci.replace(
                "    name: Governance & Rust Checks\n",
                "    name: Governance & Rust Checks\n    continue-on-error: true\n",
            ),
            valid_ci.replace(
                "      - name: Checkout immutable revision\n",
                "      - name: Checkout immutable revision\n        if: always()\n",
            ),
            valid_ci.replace(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n",
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        continue-on-error: true\n",
            ),
            valid_ci.replace(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Early shell step\n        run: echo before-precheck\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
            ),
            valid_ci.replace(
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/verify-cargo-config\n",
                "      - name: Checkout immutable revision\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Validate repository Cargo configuration before invoking Cargo\n        uses: ./.github/actions/other-action\n",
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
            valid_ci.replace(
                "cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask",
                "cargo build --package xtask --bin xtask",
            ),
            valid_ci.replace(
                "xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"",
                "xtask_bin=\"$(realpath \"${CARGO_TARGET_DIR:-${GITHUB_WORKSPACE}/target}/debug/xtask\")\"",
            ),
            valid_ci.replace("(cd /tmp &&", "(cd /var/tmp &&"),
            valid_ci.replace("(cd /tmp &&", "(cd /tmp;"),
            valid_ci.replace(
                "\"${xtask_bin}\" policy-check --root \"${GITHUB_WORKSPACE}\")",
                "\"${xtask_bin}\" policy-check)",
            ),
            valid_ci.replace(
                "          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n",
                "          xtask_bin=\"$(realpath \"${xtask_target_dir}/debug/xtask\")\"\n          cargo build --locked --profile dev --target-dir \"${xtask_target_dir}\" --package xtask --bin xtask\n",
            ),
            valid_ci.replace(
                "          (cd /tmp &&",
                "          xtask_bin=/bin/true\n          (cd /tmp &&",
            ),
            valid_ci.replace(
                "          (cd /tmp &&",
                "          GITHUB_WORKSPACE=/tmp\n          (cd /tmp &&",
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
            uses: None,
            has_with: false,
            if_expr: None,
            continue_on_error: None,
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
                uses: Some(pre_action.to_owned()),
                has_with: false,
                if_expr: None,
                continue_on_error: None,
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
    fn scheduled_workflow_bindings_enforce_pre_cargo_and_neutral_policy_check() {
        let valid_gates = "\
[gates.pr_tree_and_commits_neutrality]
status_context = \"Pull Request Neutrality\"
command = [\"cargo\", \"xtask\", \"hygiene\", \"--rules-file\", \"ci/hygiene-rules.toml\", \"--check-git-range\"]

[gates.custody_seal_gate]
status_context = \"Governance & Rust Checks\"
pre_cargo_action = \"./.github/actions/verify-cargo-config\"
target_dir_placeholder = \"${xtask_target_dir}\"
build_command = [\"cargo\", \"build\", \"--locked\", \"--profile\", \"dev\", \"--target-dir\", \"${xtask_target_dir}\", \"--package\", \"xtask\", \"--bin\", \"xtask\"]
binary_placeholder = \"${xtask_bin}\"
workspace_placeholder = \"${GITHUB_WORKSPACE}\"
command = [\"${xtask_bin}\", \"policy-check\", \"--root\", \"${GITHUB_WORKSPACE}\"]
neutral_working_directory = \"/tmp\"
";
        let valid_scheduled = "\
name: Scheduled Advisory Checks
on:
  schedule:
    - cron: \"0 4 * * 1\"
  workflow_dispatch:
permissions:
  contents: read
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
}

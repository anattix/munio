//! Repository evidence predicates for generated `README.md` assurance and release blocks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::evidence::{
    JsonValue, parse_coverage_rules, parse_json_strict, parse_kani_gate_config, strip_toml_comment,
};
use crate::hygiene::{try_sha256_hex, verify_git_annotated_tag_exists};
use crate::policy::{
    CANONICAL_APACHE_2_LICENSE_LEN, CANONICAL_APACHE_2_LICENSE_SHA256, JobParseMode, WorkflowJob,
    WorkflowStep, extract_toml_array, extract_toml_string, is_failure_suppressed_flag,
    parse_workflow_jobs_raw, parse_workflow_top_level, parse_workflow_top_level_permissions,
    read_confined_optional_bytes, read_text,
};

use super::registry::{
    CrateRegistry, latest_stable_train_release, parse_changelog_releases,
    parse_strict_toml_string_array,
};
use super::render::{
    RenderedBlocks, render_assurance_block, render_badges_block, render_crate_table_block,
    render_release_status_block, render_releases_block,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BadgeEvidence {
    pub(crate) repo_slug: String,
    pub(crate) has_ci_workflow: bool,
    pub(crate) license_canonical: bool,
    pub(crate) toolchain_channel: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AssuranceEvidence {
    pub(crate) kani_harness_count: Option<usize>,
    pub(crate) decision_coverage_floor: Option<u64>,
    pub(crate) cli_coverage_floor: Option<u64>,
    pub(crate) zero_survivor_mutation: bool,
    pub(crate) postgres_majors: Vec<String>,
    pub(crate) vet_exemption_count: Option<usize>,
}

pub(super) const REPO_SLUG_INVALID_ERR: &str =
    "crate-registry-invalid: Cargo.toml workspace.package.repository";
const MUTATION_SHARDS_REQUIRED_IF: &str = "needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''";

/// Extract `<org>/<repo>` slug from `[workspace.package].repository` in `Cargo.toml`.
pub(crate) fn extract_repo_slug(root_cargo_toml: &str) -> Result<String, String> {
    let url = extract_toml_string(root_cargo_toml, "workspace.package", "repository")
        .map_err(|_| REPO_SLUG_INVALID_ERR.to_owned())?
        .ok_or_else(|| REPO_SLUG_INVALID_ERR.to_owned())?;
    let rest = url
        .strip_prefix("https://github.com/")
        .ok_or_else(|| REPO_SLUG_INVALID_ERR.to_owned())?;
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let Some((org, repo)) = rest.split_once('/') else {
        return Err(REPO_SLUG_INVALID_ERR.to_owned());
    };
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    if !valid_seg(org) || !valid_seg(repo) {
        return Err(REPO_SLUG_INVALID_ERR.to_owned());
    }
    Ok(format!("{org}/{repo}"))
}

fn parse_ci_jobs_map(ci_yml: &str) -> Option<BTreeMap<String, WorkflowJob>> {
    let parsed = parse_workflow_jobs_raw(ci_yml, JobParseMode::AllJobsEnvAudit).ok()?;
    let mut map = BTreeMap::new();
    for (id, job, job_err) in parsed {
        if job_err.is_some() {
            return None;
        }
        map.insert(id, job);
    }
    Some(map)
}

fn job_is_actively_enforced(job: &WorkflowJob, allowed_if: Option<&str>) -> bool {
    !is_failure_suppressed_flag(job.continue_on_error.as_deref())
        && job.if_expr.as_deref() == allowed_if
}

/// Extract ordered unique PostgreSQL major versions from the active
/// `postgres-rls-conformance-matrix` + `postgres-rls-conformance` job pair in
/// `.github/workflows/ci.yml`.
pub(crate) fn extract_postgres_majors_from_ci(ci_yml: &str) -> Vec<String> {
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return Vec::new();
    };
    let Some(matrix_job) = jobs.get("postgres-rls-conformance-matrix") else {
        return Vec::new();
    };
    let Some(gate_job) = jobs.get("postgres-rls-conformance") else {
        return Vec::new();
    };
    if !job_is_actively_enforced(matrix_job, None)
        || !job_is_actively_enforced(gate_job, Some("always()"))
        || gate_job.name.as_deref() != Some("PostgreSQL RLS Conformance")
        || !gate_job
            .needs
            .iter()
            .any(|dep| dep == "postgres-rls-conformance-matrix")
    {
        return Vec::new();
    }
    let mut majors = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &matrix_job.matrix_include {
        if let Some(candidate) = entry.get("pg_version")
            && !candidate.is_empty()
            && candidate.bytes().all(|b| b.is_ascii_digit())
            && seen.insert(candidate.clone())
        {
            majors.push(candidate.clone());
        }
    }
    majors
}

pub(super) fn is_daily_cron_expression(expr: &str) -> bool {
    let fields: Vec<&str> = expr.split_ascii_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    let minute_ok = fields[0].bytes().all(|b| b.is_ascii_digit())
        && fields[0].parse::<u8>().is_ok_and(|m| m <= 59);
    let hour_ok = fields[1].bytes().all(|b| b.is_ascii_digit())
        && fields[1].parse::<u8>().is_ok_and(|h| h <= 23);
    minute_ok && hour_ok && fields[2] == "*" && fields[3] == "*" && fields[4] == "*"
}

/// Return true when `.github/workflows/ci.yml` declares `push` to `main` and a daily `schedule`
/// cron trigger, actively enforces `mutation-plan`, `mutation-shards`, and `coverage-and-mutants`
/// (`Coverage & Mutation Gates`), and `.github/rulesets/branches.json` requires that context.
pub(crate) fn ci_enforces_main_and_daily_mutation_sweeps(ci_yml: &str, ruleset_json: &str) -> bool {
    if !ruleset_has_required_context(ruleset_json, "Coverage & Mutation Gates") {
        return false;
    }
    let Ok(top) = parse_workflow_top_level(ci_yml) else {
        return false;
    };
    let pushes_main = top.triggers.has_push
        && top
            .triggers
            .push_branches
            .as_deref()
            .is_some_and(|branches| branches.iter().any(|b| b == "main"));
    let has_daily_schedule = top.events.contains("schedule")
        && top
            .triggers
            .schedule_crons
            .iter()
            .any(|cron| is_daily_cron_expression(cron));
    if !pushes_main || !has_daily_schedule {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(plan_job) = jobs.get("mutation-plan") else {
        return false;
    };
    let Some(shards_job) = jobs.get("mutation-shards") else {
        return false;
    };
    let Some(gate_job) = jobs.get("coverage-and-mutants") else {
        return false;
    };
    job_is_actively_enforced(plan_job, None)
        && job_is_actively_enforced(shards_job, Some(MUTATION_SHARDS_REQUIRED_IF))
        && shards_job.needs.iter().any(|dep| dep == "mutation-plan")
        && job_is_actively_enforced(gate_job, Some("always()"))
        && gate_job.name.as_deref() == Some("Coverage & Mutation Gates")
        && gate_job.needs.iter().any(|dep| dep == "mutation-plan")
        && gate_job.needs.iter().any(|dep| dep == "mutation-shards")
}

/// Return true when `.github/workflows/ci.yml` declares both `pull_request` and `push` to `main`
/// triggers and actively enforces `kani-proofs-matrix` + `kani-proofs`
/// (`Bounded Kani Formal Verification`).
pub(crate) fn ci_runs_kani_on_pr_and_main(ci_yml: &str) -> bool {
    let Ok(top) = parse_workflow_top_level(ci_yml) else {
        return false;
    };
    let pushes_main = top.triggers.has_push
        && top
            .triggers
            .push_branches
            .as_deref()
            .is_some_and(|branches| branches.iter().any(|b| b == "main"));
    if !top.events.contains("pull_request") || !pushes_main {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(matrix_job) = jobs.get("kani-proofs-matrix") else {
        return false;
    };
    let Some(gate_job) = jobs.get("kani-proofs") else {
        return false;
    };
    job_is_actively_enforced(matrix_job, None)
        && job_is_actively_enforced(gate_job, Some("always()"))
        && gate_job.name.as_deref() == Some("Bounded Kani Formal Verification")
        && gate_job.needs.iter().any(|dep| dep == "kani-proofs-matrix")
}

/// Return true when `.github/rulesets/branches.json` lists `context` as a required status check.
pub(crate) fn ruleset_has_required_context(ruleset_json: &str, context: &str) -> bool {
    let Ok(JsonValue::Object(root)) = parse_json_strict(ruleset_json) else {
        return false;
    };
    let Some(JsonValue::Array(rules)) = root.get("rules") else {
        return false;
    };
    for rule in rules {
        let JsonValue::Object(rule_obj) = rule else {
            continue;
        };
        if !matches!(
            rule_obj.get("type"),
            Some(JsonValue::String(kind)) if kind == "required_status_checks"
        ) {
            continue;
        }
        let Some(JsonValue::Object(params)) = rule_obj.get("parameters") else {
            continue;
        };
        let Some(JsonValue::Array(checks)) = params.get("required_status_checks") else {
            continue;
        };
        for check in checks {
            if let JsonValue::Object(check_obj) = check
                && matches!(
                    check_obj.get("context"),
                    Some(JsonValue::String(name)) if name == context
                )
            {
                return true;
            }
        }
    }
    false
}

fn step_runs_enforced_command(step: &WorkflowStep, expected_command: &str) -> bool {
    !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.if_expr.is_none()
        && step.run.as_deref().is_some_and(|script| {
            script
                .lines()
                .map(str::trim)
                .any(|line| line == expected_command)
        })
}

fn job_runs_enforced_command(job: &WorkflowJob, expected_command: &str) -> bool {
    job.steps
        .iter()
        .any(|step| step_runs_enforced_command(step, expected_command))
}

/// Return true when `.github/workflows/ci.yml` actively enforces `coverage-check`
/// (`cargo xtask verify-coverage`) aggregated by `coverage-and-mutants`
/// (`Coverage & Mutation Gates`) and `.github/rulesets/branches.json` requires that context.
pub(crate) fn ci_enforces_coverage(ci_yml: &str, ruleset_json: &str) -> bool {
    if !ruleset_has_required_context(ruleset_json, "Coverage & Mutation Gates") {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(cov_job) = jobs.get("coverage-check") else {
        return false;
    };
    let Some(gate_job) = jobs.get("coverage-and-mutants") else {
        return false;
    };
    job_is_actively_enforced(cov_job, None)
        && job_runs_enforced_command(cov_job, "cargo xtask verify-coverage")
        && job_is_actively_enforced(gate_job, Some("always()"))
        && gate_job.name.as_deref() == Some("Coverage & Mutation Gates")
        && gate_job.needs.iter().any(|dep| dep == "coverage-check")
}

/// Return true when `.github/workflows/ci.yml` actively enforces `supply-chain`
/// (`Supply-Chain Gates`) running both `cargo deny --locked --offline --all-features check` and
/// `cargo vet --locked`, and `.github/rulesets/branches.json` requires that context.
pub(crate) fn ci_enforces_supply_chain(ci_yml: &str, ruleset_json: &str) -> bool {
    if !ruleset_has_required_context(ruleset_json, "Supply-Chain Gates") {
        return false;
    }
    let Some(jobs) = parse_ci_jobs_map(ci_yml) else {
        return false;
    };
    let Some(sc_job) = jobs.get("supply-chain") else {
        return false;
    };
    job_is_actively_enforced(sc_job, None)
        && sc_job.name.as_deref() == Some("Supply-Chain Gates")
        && job_runs_enforced_command(sc_job, "cargo deny --locked --offline --all-features check")
        && job_runs_enforced_command(sc_job, "cargo vet --locked")
}

fn effective_job_permission<'a>(
    top_perms: &'a BTreeMap<String, String>,
    job: &'a WorkflowJob,
    scope: &str,
) -> Option<&'a str> {
    if job.has_permissions {
        job.permissions.get(scope).map(String::as_str)
    } else {
        top_perms.get(scope).map(String::as_str)
    }
}

fn is_pinned_attest_build_provenance_step(step: &WorkflowStep) -> bool {
    !is_failure_suppressed_flag(step.continue_on_error.as_deref())
        && step.if_expr.is_none()
        && step
            .uses
            .as_deref()
            .and_then(|u| u.strip_prefix("actions/attest-build-provenance@"))
            .is_some_and(|sha| {
                sha.len() == 40
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
}

/// Return true when `.github/workflows/release.yml` parses cleanly and contains an actively
/// enforced job granting `id-token: write` and `attestations: write` with a SHA-pinned
/// `actions/attest-build-provenance` step.
pub(crate) fn release_workflow_produces_provenance(release_yml: &str) -> bool {
    let Ok(top_perms) = parse_workflow_top_level_permissions(release_yml) else {
        return false;
    };
    let Some(jobs) = parse_ci_jobs_map(release_yml) else {
        return false;
    };
    jobs.values().any(|job| {
        job_is_actively_enforced(job, None)
            && effective_job_permission(&top_perms, job, "id-token") == Some("write")
            && effective_job_permission(&top_perms, job, "attestations") == Some("write")
            && job.steps.iter().any(is_pinned_attest_build_provenance_step)
    })
}

pub(crate) fn deny_enforces_apache_2_only(deny_toml: &str) -> bool {
    for raw_line in deny_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        let section = trimmed
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
            .map(str::trim);
        if section == Some("licenses.exceptions") {
            return false;
        }
    }
    let Ok(Some(allow_body)) = extract_toml_array(deny_toml, "licenses", "allow") else {
        return false;
    };
    let Ok(allow_items) = parse_strict_toml_string_array(&allow_body, "invalid") else {
        return false;
    };
    if allow_items.as_slice() != ["Apache-2.0"] {
        return false;
    }
    match extract_toml_array(deny_toml, "licenses", "exceptions") {
        Ok(None) => true,
        Ok(Some(exc_body)) => exc_body.trim().is_empty(),
        Err(_) => false,
    }
}

pub(crate) fn has_zero_survivor_mutation_policy(gates_toml: &str) -> bool {
    let mut in_xtask = false;
    let mut in_core = false;
    let mut xtask_zero = false;
    let mut core_zero = false;

    for raw_line in gates_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.starts_with('[') {
            in_xtask = trimmed == "[coverage.xtask_decisions]";
            in_core = trimmed == "[coverage.core_decisions]";
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "maximum_surviving_viable_non_equivalent_mutants_per_file"
            && v.trim() == "0"
        {
            if in_xtask {
                xtask_zero = true;
            } else if in_core {
                core_zero = true;
            }
        }
    }
    xtask_zero && core_zero
}

pub(crate) fn build_rendered_blocks(
    repo_root: &Path,
    root_cargo_toml: &str,
    registry: &CrateRegistry,
    changelog: &str,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    require_release_evidence: bool,
) -> Result<(String, RenderedBlocks), String> {
    build_rendered_blocks_with_tag_verifier(
        repo_root,
        root_cargo_toml,
        registry,
        changelog,
        toolchain_channel,
        vet_exemption_count,
        require_release_evidence,
        verify_git_annotated_tag_exists,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal builder accepts injected tag verifier and release-evidence mode for unit testing."
)]
pub(crate) fn build_rendered_blocks_with_tag_verifier<F>(
    repo_root: &Path,
    root_cargo_toml: &str,
    registry: &CrateRegistry,
    changelog: &str,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    require_release_evidence: bool,
    tag_verifier: F,
) -> Result<(String, RenderedBlocks), String>
where
    F: Fn(&Path, &str) -> Result<bool, String>,
{
    let repo_slug = extract_repo_slug(root_cargo_toml)?;
    let ci_yml_bytes =
        read_confined_optional_bytes(repo_root, Path::new(".github/workflows/ci.yml"))?;
    let has_ci_workflow = ci_yml_bytes.is_some();
    let ci_yml = match ci_yml_bytes {
        Some(bytes) => String::from_utf8(bytes).map_err(|e| format!("io-error: {e}"))?,
        None => String::new(),
    };

    let license_canonical = read_confined_optional_bytes(repo_root, Path::new("LICENSE"))?
        .is_some_and(|bytes| {
            bytes.len() == CANONICAL_APACHE_2_LICENSE_LEN
                && try_sha256_hex(&bytes)
                    .is_ok_and(|digest| digest == CANONICAL_APACHE_2_LICENSE_SHA256)
        });

    let badges = render_badges_block(&BadgeEvidence {
        repo_slug: repo_slug.clone(),
        has_ci_workflow,
        license_canonical,
        toolchain_channel: toolchain_channel.to_owned(),
    });

    let releases_list = parse_changelog_releases(changelog);
    let latest_release = latest_stable_train_release(&releases_list);
    if let Some(release) = latest_release {
        let has_provenance_workflow =
            read_confined_optional_bytes(repo_root, Path::new(".github/workflows/release.yml"))?
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .is_some_and(|yml| release_workflow_produces_provenance(&yml));
        if !has_provenance_workflow {
            return Err("release-evidence-missing".to_owned());
        }
        if require_release_evidence {
            let tag_name = format!("v{}", release.version);
            if !tag_verifier(repo_root, &tag_name)? {
                return Err("release-evidence-missing".to_owned());
            }
        }
    } else if require_release_evidence {
        return Err("release-evidence-missing".to_owned());
    }
    let release_status = render_release_status_block(&repo_slug, latest_release);
    let crate_table = render_crate_table_block(registry);
    let releases = render_releases_block(&repo_slug, latest_release);

    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let ruleset_json = read_text(repo_root, ".github/rulesets/branches.json")?;
    let deny_toml = read_text(repo_root, "deny.toml")?;

    let kani_harness_count = parse_kani_gate_config(&gates_toml).ok().and_then(|cfg| {
        (ruleset_has_required_context(&ruleset_json, "Bounded Kani Formal Verification")
            && ci_runs_kani_on_pr_and_main(&ci_yml))
        .then_some(cfg.harnesses.len())
    });

    let (decision_coverage_floor, cli_coverage_floor) =
        if ci_enforces_coverage(&ci_yml, &ruleset_json) {
            parse_coverage_rules(&gates_toml).map_or((None, None), |rules| {
                let mut xtask_floor = None;
                let mut core_floor = None;
                let mut cli_floor = None;
                for rule in rules {
                    if rule.section == "coverage.xtask_decisions" {
                        xtask_floor = Some(rule.min_line_percent);
                    } else if rule.section == "coverage.core_decisions" {
                        core_floor = Some(rule.min_line_percent);
                    } else if rule.section == "coverage.cli_surface" {
                        cli_floor = Some(rule.min_line_percent);
                    }
                }
                let decision = match (xtask_floor, core_floor) {
                    (Some(a), Some(b)) if a == b && a > 0 => Some(a),
                    _ => None,
                };
                let cli = cli_floor.filter(|&v| v > 0);
                (decision, cli)
            })
        } else {
            (None, None)
        };

    let zero_survivor_mutation = has_zero_survivor_mutation_policy(&gates_toml)
        && ci_enforces_main_and_daily_mutation_sweeps(&ci_yml, &ruleset_json);

    let postgres_majors =
        if ruleset_has_required_context(&ruleset_json, "PostgreSQL RLS Conformance") {
            extract_postgres_majors_from_ci(&ci_yml)
        } else {
            Vec::new()
        };

    let validated_vet_exemption_count = (deny_enforces_apache_2_only(&deny_toml)
        && ci_enforces_supply_chain(&ci_yml, &ruleset_json))
    .then_some(vet_exemption_count);

    let assurance = render_assurance_block(&AssuranceEvidence {
        kani_harness_count,
        decision_coverage_floor,
        cli_coverage_floor,
        zero_survivor_mutation,
        postgres_majors,
        vet_exemption_count: validated_vet_exemption_count,
    });

    Ok((
        repo_slug,
        RenderedBlocks {
            badges,
            release_status,
            crate_table,
            assurance,
            releases,
        },
    ))
}

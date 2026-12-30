//! Fail-closed reverse-dependency-scoped mutation planning and digest-bound worker verification
//! (`ADR-0006` decision scope).

use std::collections::{BTreeMap, BTreeSet};

use crate::cli::{
    MAX_MUTANT_SHARDS, validate_git_rev_arg, validate_mutant_shard, validate_plan_digest,
};
use crate::evidence::{JsonNumber, JsonValue, parse_json_strict};
use crate::hygiene::try_sha256_hex;

/// Schema version for canonical mutation plan JSON artifacts.
pub(crate) const MUTATION_PLAN_SCHEMA_VERSION: u64 = 1;
/// Per-command wall-clock timeout in seconds passed to `cargo mutants --timeout`.
///
/// `cargo-mutants` applies `--timeout` to the cold full-workspace `Unmutated baseline` `cargo test`
/// invocation (unit tests, integration tests, and doc-test compilation across all workspace crates
/// on 2-core CI runners) as well as to individual per-package mutant runs. `900` seconds (15
/// minutes) provides headroom for full-workspace baseline execution while keeping a deterministic,
/// fail-closed ceiling well inside the 120-minute mutation-shard job timeout for infinite-looping
/// mutants.
pub(crate) const DEFAULT_MUTANTS_TIMEOUT_SECONDS: u32 = 900;

/// Execution interface for invoking `git` during mutation planning and worker verification.
pub(crate) trait GitRunner {
    /// Execute `git` with `args` and return raw stdout bytes on exit status `0`.
    fn run_git(&self, args: &[&str]) -> Result<Vec<u8>, String>;
}

/// Execution mode selected for a mutation testing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MutationMode {
    /// Run `cargo mutants` across all declared workspace mutation targets.
    Full,
    /// Run `cargo mutants` across all declared targets in the transitive reverse-dependency
    /// closure of changed non-`xtask` packages.
    Scoped,
    /// Skip mutation shard execution when only explicitly allowlisted inert files changed.
    Skip,
}

impl MutationMode {
    /// Machine-readable mode identifier emitted in plan JSON and CI outputs.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Scoped => "scoped",
            Self::Skip => "skip",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "full" => Ok(Self::Full),
            "scoped" => Ok(Self::Scoped),
            "skip" => Ok(Self::Skip),
            _ => Err("invalid-mutation-mode".to_owned()),
        }
    }
}

/// Canonical digest-bound mutation execution plan shared between planner and workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MutationPlan {
    pub(crate) schema_version: u64,
    pub(crate) head_oid: String,
    pub(crate) base_oid: Option<String>,
    pub(crate) mode: MutationMode,
    pub(crate) reason: String,
    pub(crate) targets: Vec<String>,
    pub(crate) shards: Vec<String>,
    pub(crate) plan_digest: String,
}

/// Validate a 40-character lowercase hexadecimal Git commit object ID (trimming surrounding
/// whitespace from `git` stdout).
pub(crate) fn validate_git_oid_hex(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    validate_git_oid_hex_exact(trimmed)
}

fn validate_git_oid_hex_exact(raw: &str) -> Result<&str, String> {
    if raw.len() != 40 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("invalid-git-oid".to_owned());
    }
    Ok(raw)
}

/// Return `true` when `path` is a safe, normalized repository-relative path without quotes,
/// backslashes, control characters, or traversal components.
pub(crate) fn is_safe_repo_path(path: &str) -> bool {
    if path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'"')
    {
        return false;
    }
    !path
        .split('/')
        .any(|comp| comp.is_empty() || comp == "." || comp == "..")
}

/// Parse NUL-delimited repository-relative paths emitted by `git diff --name-only -z`.
pub(crate) fn parse_nul_delimited_paths(raw: &[u8]) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let body = raw.strip_suffix(&[0]).unwrap_or(raw);
    if body.is_empty() {
        return Err("empty-diff-path".to_owned());
    }
    let mut paths = Vec::new();
    for segment in body.split(|&b| b == 0) {
        if segment.is_empty() {
            return Err("empty-diff-path".to_owned());
        }
        let path = std::str::from_utf8(segment).map_err(|_| "non-utf8-diff-path".to_owned())?;
        if !is_safe_repo_path(path) {
            return Err("unsafe-diff-path".to_owned());
        }
        paths.push(path.to_owned());
    }
    Ok(paths)
}

fn matches_dir_prefix(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Return `true` only for explicitly allowlisted non-executable prose or editor metadata paths
/// that cannot affect any Rust crate, `xtask` policy/hygiene rule, or test suite.
///
/// Every other path fails closed to a full-workspace mutation sweep unless it is itself a
/// declared non-`xtask` mutation target.
pub(crate) fn is_inert_path(path: &str) -> bool {
    matches!(
        path,
        "CHANGELOG.md"
            | "CODE_OF_CONDUCT.md"
            | "CONTRIBUTING.md"
            | ".editorconfig"
            | ".github/PULL_REQUEST_TEMPLATE.md"
    ) || (path.starts_with(".github/ISSUE_TEMPLATE/")
        && (path.ends_with(".yml") || path.ends_with(".md")))
        || ((path.starts_with("docs/rfcs/")
            || path.starts_with("docs/guides/")
            || path.starts_with("docs/reference/"))
            && path.ends_with(".md"))
}

/// Parse and validate explicit repository-relative Cargo workspace member directories from the
/// root `Cargo.toml` `[workspace].members` array.
///
/// Missing sections, empty arrays, glob patterns (`*`, `?`, `[`, `]`), unsafe paths, and
/// duplicate entries fail closed.
pub(crate) fn parse_workspace_package_roots(
    workspace_cargo_toml: &str,
) -> Result<Vec<String>, String> {
    let array_body =
        crate::policy::extract_toml_array(workspace_cargo_toml, "workspace", "members")
            .map_err(|_| "invalid-workspace-members".to_owned())?
            .ok_or_else(|| "missing-workspace-members".to_owned())?;
    let members = crate::policy::parse_string_list(&array_body)
        .map_err(|_| "invalid-workspace-members".to_owned())?;
    validate_package_roots(&members)?;
    Ok(members)
}

fn validate_package_roots(package_roots: &[String]) -> Result<(), String> {
    if package_roots.is_empty() {
        return Err("empty-workspace-members".to_owned());
    }
    let mut seen = BTreeSet::new();
    for root in package_roots {
        if !is_safe_repo_path(root)
            || root.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b']'))
            || !seen.insert(root.as_str())
        {
            return Err("invalid-workspace-members".to_owned());
        }
    }
    Ok(())
}

fn owning_package_and_rel_path<'p, 'r>(
    path: &'p str,
    package_roots: &'r [String],
) -> Option<(&'r str, &'p str)> {
    package_roots
        .iter()
        .filter_map(|root| {
            let rel = path.strip_prefix(root.as_str())?.strip_prefix('/')?;
            Some((root.as_str(), rel))
        })
        .max_by_key(|(root, _)| root.len())
}

/// Resolve the owning Cargo workspace package root for a repository-relative file path by
/// selecting the longest component-delimited prefix match in `package_roots`.
pub(crate) fn owning_package_root<'a>(path: &str, package_roots: &'a [String]) -> Option<&'a str> {
    owning_package_and_rel_path(path, package_roots).map(|(root, _)| root)
}

/// Return `true` when `path` is a Rust source or integration test file (`src/**/*.rs` or
/// `tests/**/*.rs`) owned by a workspace package outside `xtask/`.
///
/// Edits to `xtask/`, manifests (`Cargo.toml`), build scripts (`build.rs`), non-`.rs` fixtures,
/// benchmarks, examples, or repository governance files always fail closed to a full-workspace
/// mutation sweep.
pub(crate) fn is_scoped_package_rust_path(path: &str, package_roots: &[String]) -> bool {
    owning_package_and_rel_path(path, package_roots).is_some_and(|(pkg_root, rel)| {
        !matches_dir_prefix(pkg_root, "xtask")
            && (rel.starts_with("src/") || rel.starts_with("tests/"))
            && rel.ends_with(".rs")
    })
}

fn normalize_metadata_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'"') {
        return Err("workspace-metadata-failed".to_owned());
    }
    let mut norm = raw.replace('\\', "/");
    while norm.len() > 1 && norm.ends_with('/') {
        norm.pop();
    }
    Ok(norm)
}

fn relativize_under_workspace_root(norm_root: &str, raw_abs: &str) -> Result<String, String> {
    let norm_abs = normalize_metadata_path(raw_abs)?;
    let rel = if norm_root == "/" {
        norm_abs.strip_prefix('/')
    } else {
        norm_abs
            .strip_prefix(norm_root)
            .and_then(|rest| rest.strip_prefix('/'))
    };
    let Some(rel) = rel else {
        return Err("workspace-metadata-failed".to_owned());
    };
    if !is_safe_repo_path(rel) {
        return Err("workspace-metadata-failed".to_owned());
    }
    Ok(rel.to_owned())
}

/// Parse offline `cargo metadata --format-version 1 --no-deps` JSON into a workspace
/// reverse-dependency adjacency map (`dependency_pkg_root -> {dependent_pkg_roots}`).
///
/// Enforces a strict one-to-one match against `package_roots` from root `Cargo.toml` and
/// records every workspace path dependency across normal, dev, build, and target-specific edges.
pub(crate) fn parse_workspace_reverse_dependencies(
    metadata_json: &str,
    package_roots: &[String],
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    validate_package_roots(package_roots)?;
    let parsed =
        parse_json_strict(metadata_json).map_err(|_| "workspace-metadata-failed".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("workspace-metadata-failed".to_owned());
    };
    if !matches!(
        root.get("version"),
        Some(JsonValue::Number(JsonNumber::Uint(1)))
    ) {
        return Err("workspace-metadata-failed".to_owned());
    }
    let Some(JsonValue::String(workspace_root_raw)) = root.get("workspace_root") else {
        return Err("workspace-metadata-failed".to_owned());
    };
    let norm_root = normalize_metadata_path(workspace_root_raw)?;
    let member_list = require_json_string_array(&root, "workspace_members")
        .map_err(|_| "workspace-metadata-failed".to_owned())?;
    if member_list.is_empty() {
        return Err("workspace-metadata-failed".to_owned());
    }
    let mut member_ids = BTreeSet::new();
    for member_id in &member_list {
        if member_id.is_empty() || !member_ids.insert(member_id.as_str()) {
            return Err("workspace-metadata-failed".to_owned());
        }
    }
    let Some(JsonValue::Array(raw_packages)) = root.get("packages") else {
        return Err("workspace-metadata-failed".to_owned());
    };

    let expected_roots: BTreeSet<&str> = package_roots.iter().map(String::as_str).collect();
    let mut rev_deps: BTreeMap<String, BTreeSet<String>> = package_roots
        .iter()
        .map(|root| (root.clone(), BTreeSet::new()))
        .collect();
    let mut seen_ids = BTreeSet::new();
    let mut seen_roots = BTreeSet::new();

    for raw_pkg in raw_packages {
        let JsonValue::Object(pkg_obj) = raw_pkg else {
            return Err("workspace-metadata-failed".to_owned());
        };
        let Some(JsonValue::String(pkg_id)) = pkg_obj.get("id") else {
            return Err("workspace-metadata-failed".to_owned());
        };
        if !member_ids.contains(pkg_id.as_str()) || !seen_ids.insert(pkg_id.as_str()) {
            return Err("workspace-metadata-failed".to_owned());
        }
        let Some(JsonValue::String(manifest_path)) = pkg_obj.get("manifest_path") else {
            return Err("workspace-metadata-failed".to_owned());
        };
        let rel_manifest = relativize_under_workspace_root(&norm_root, manifest_path)?;
        let Some(pkg_root) = rel_manifest.strip_suffix("/Cargo.toml") else {
            return Err("workspace-metadata-failed".to_owned());
        };
        if !expected_roots.contains(pkg_root) || !seen_roots.insert(pkg_root.to_owned()) {
            return Err("workspace-metadata-failed".to_owned());
        }
        let Some(JsonValue::Array(raw_deps)) = pkg_obj.get("dependencies") else {
            return Err("workspace-metadata-failed".to_owned());
        };
        for raw_dep in raw_deps {
            let JsonValue::Object(dep_obj) = raw_dep else {
                return Err("workspace-metadata-failed".to_owned());
            };
            let has_source = match dep_obj.get("source") {
                None | Some(JsonValue::Null) => false,
                Some(JsonValue::String(s)) if !s.is_empty() => true,
                _ => return Err("workspace-metadata-failed".to_owned()),
            };
            let dep_path = match dep_obj.get("path") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(p)) => Some(p.as_str()),
                _ => return Err("workspace-metadata-failed".to_owned()),
            };
            if let Some(raw_dep_path) = dep_path {
                let dep_root = relativize_under_workspace_root(&norm_root, raw_dep_path)?;
                let Some(dependents) = rev_deps.get_mut(&dep_root) else {
                    return Err("workspace-metadata-failed".to_owned());
                };
                dependents.insert(pkg_root.to_owned());
            } else if !has_source {
                return Err("workspace-metadata-failed".to_owned());
            }
        }
    }

    if seen_ids.len() != member_ids.len() || seen_roots.len() != expected_roots.len() {
        return Err("workspace-metadata-failed".to_owned());
    }
    Ok(rev_deps)
}

fn expand_reverse_dependency_closure(
    seed_packages: &BTreeSet<&str>,
    rev_deps: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut closure: BTreeSet<String> = seed_packages.iter().map(|s| (*s).to_owned()).collect();
    let mut worklist: Vec<String> = closure.iter().cloned().collect();
    while let Some(pkg) = worklist.pop() {
        if let Some(dependents) = rev_deps.get(&pkg) {
            for dep in dependents {
                if closure.insert(dep.clone()) {
                    worklist.push(dep.clone());
                }
            }
        }
    }
    closure
}

fn closure_contains_xtask(closure: &BTreeSet<String>) -> bool {
    closure.iter().any(|pkg| matches_dir_prefix(pkg, "xtask"))
}

fn exceeds_scoped_target_threshold(scoped_count: usize, total_count: usize) -> bool {
    scoped_count > total_count / 2
}

fn select_targets_for_packages(
    selected_packages: &BTreeSet<String>,
    declared_targets: &[String],
    package_roots: &[String],
) -> Vec<String> {
    declared_targets
        .iter()
        .filter(|target| {
            owning_package_root(target, package_roots)
                .is_some_and(|pkg_root| selected_packages.contains(pkg_root))
        })
        .cloned()
        .collect()
}

/// Build deterministic round-robin shard specifications (`0/N .. (N-1)/N`).
pub(crate) fn build_shard_specs(count: u32) -> Result<Vec<String>, String> {
    if count == 0 || count > MAX_MUTANT_SHARDS {
        return Err("invalid-shard-count".to_owned());
    }
    Ok((0..count).map(|idx| format!("{idx}/{count}")).collect())
}

fn validate_declared_targets(
    declared_targets: &[String],
    package_roots: &[String],
) -> Result<(), String> {
    if declared_targets.is_empty() {
        return Err("empty-mutation-targets".to_owned());
    }
    validate_package_roots(package_roots)?;
    let mut seen = BTreeSet::new();
    for path in declared_targets {
        if !is_safe_repo_path(path) || !seen.insert(path.as_str()) {
            return Err("invalid-mutation-targets".to_owned());
        }
        if owning_package_root(path, package_roots).is_none() {
            return Err("unmapped-mutation-target".to_owned());
        }
    }
    Ok(())
}

fn is_valid_mode_reason(mode: MutationMode, reason: &str) -> bool {
    match mode {
        MutationMode::Full => matches!(
            reason,
            "full-workspace-requested"
                | "dirty-working-tree"
                | "diff-computation-failed"
                | "empty-diff-range"
                | "non-inert-path-changed"
                | "workspace-metadata-failed"
                | "xtask-in-reverse-dependency-closure"
                | "no-declared-targets-for-changed-packages"
                | "reverse-dependency-closure-exceeds-threshold"
        ),
        MutationMode::Scoped => reason == "target-files-scoped",
        MutationMode::Skip => reason == "inert-files-only",
    }
}

fn format_json_string_array(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("\"{item}\"")).collect();
    quoted.join(",")
}

fn render_unsigned_plan_fields(
    schema_version: u64,
    head_oid: &str,
    base_oid: Option<&str>,
    mode: MutationMode,
    reason: &str,
    targets: &[String],
    shards: &[String],
) -> String {
    let base_json = match base_oid {
        Some(oid) => format!("\"{oid}\""),
        None => "null".to_owned(),
    };
    format!(
        r#""schema_version":{schema_version},"head_oid":"{head_oid}","base_oid":{base_json},"mode":"{}","reason":"{reason}","targets":[{}],"shards":[{}]"#,
        mode.as_str(),
        format_json_string_array(targets),
        format_json_string_array(shards),
    )
}

fn compute_plan_digest(
    schema_version: u64,
    head_oid: &str,
    base_oid: Option<&str>,
    mode: MutationMode,
    reason: &str,
    targets: &[String],
    shards: &[String],
) -> Result<String, String> {
    let unsigned = format!(
        "{{{}}}",
        render_unsigned_plan_fields(
            schema_version,
            head_oid,
            base_oid,
            mode,
            reason,
            targets,
            shards,
        )
    );
    try_sha256_hex(unsigned.as_bytes()).map_err(|_| "mutation-plan-digest-failed".to_owned())
}

/// Render a [`MutationPlan`] as compact canonical JSON containing its SHA-256 `plan_digest`.
pub(crate) fn render_mutation_plan_json(plan: &MutationPlan) -> String {
    let unsigned_fields = render_unsigned_plan_fields(
        plan.schema_version,
        &plan.head_oid,
        plan.base_oid.as_deref(),
        plan.mode,
        &plan.reason,
        &plan.targets,
        &plan.shards,
    );
    format!(
        r#"{{{unsigned_fields},"plan_digest":"{}"}}"#,
        plan.plan_digest
    )
}

fn git_resolve_commit_oid(git: &dyn GitRunner, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let raw = git.run_git(&["rev-parse", "--verify", "--end-of-options", &spec])?;
    let text = String::from_utf8(raw).map_err(|_| "invalid-git-oid".to_owned())?;
    Ok(validate_git_oid_hex(&text)?.to_owned())
}

fn git_is_working_tree_clean(git: &dyn GitRunner) -> Result<bool, String> {
    let raw = git.run_git(&["status", "--porcelain=v1", "-z"])?;
    Ok(raw.is_empty())
}

fn git_changed_paths_against_base(
    git: &dyn GitRunner,
    base_rev: &str,
    head_oid: &str,
) -> Result<(String, Vec<String>), String> {
    let base_oid = git_resolve_commit_oid(git, base_rev)?;
    let merge_raw = git.run_git(&["merge-base", &base_oid, head_oid])?;
    let merge_text = String::from_utf8(merge_raw).map_err(|_| "invalid-git-oid".to_owned())?;
    let merge_base = validate_git_oid_hex(&merge_text)?.to_owned();
    let diff_raw = git.run_git(&[
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.renames=false",
        "diff",
        "--name-only",
        "-z",
        &merge_base,
        head_oid,
    ])?;
    let changed_paths = parse_nul_delimited_paths(&diff_raw)?;
    Ok((merge_base, changed_paths))
}

fn build_signed_plan(
    head_oid: String,
    base_oid: Option<String>,
    mode: MutationMode,
    reason: &str,
    targets: Vec<String>,
    shards: Vec<String>,
) -> Result<MutationPlan, String> {
    let plan_digest = compute_plan_digest(
        MUTATION_PLAN_SCHEMA_VERSION,
        &head_oid,
        base_oid.as_deref(),
        mode,
        reason,
        &targets,
        &shards,
    )?;
    Ok(MutationPlan {
        schema_version: MUTATION_PLAN_SCHEMA_VERSION,
        head_oid,
        base_oid,
        mode,
        reason: reason.to_owned(),
        targets,
        shards,
        plan_digest,
    })
}

/// Compute a fail-closed, digest-bound [`MutationPlan`] using the provided [`GitRunner`] and
/// offline workspace metadata JSON.
///
/// - Resolving `HEAD` is mandatory so every plan is cryptographically bound to an immutable commit.
/// - When `diff_base` is `None`, selects a full-workspace sweep across `full_shards`.
/// - When `diff_base` is `Some(_)`, checks working tree cleanliness and computes changed paths
///   between `merge-base(diff_base, HEAD)` and `HEAD`.
/// - Any dirty tree, Git failure, empty diff, or changed path outside the explicit opt-in inert
///   allowlist and non-`xtask` workspace Rust files (`src/**/*.rs`, `tests/**/*.rs`) fails closed
///   to a full-workspace sweep.
/// - When only explicitly allowlisted inert files change, selects `Skip` mode with zero shards.
/// - When one or more non-`xtask` workspace Rust files change (plus optional inert files), expands
///   the changed packages across their full transitive reverse-dependency closure (normal, dev,
///   build, and target-specific workspace edges). Any metadata error, `xtask` inclusion in the
///   closure, empty target set for changed packages, or closure exceeding 50% of declared
///   workspace targets fails closed to a full-workspace sweep; otherwise selects `Scoped` mode in
///   canonical `declared_targets` order across `pr_shards`.
pub(crate) fn plan_mutations(
    git: &dyn GitRunner,
    diff_base: Option<&str>,
    declared_targets: &[String],
    package_roots: &[String],
    metadata_json: Result<&str, &str>,
    pr_shards: u32,
    full_shards: u32,
) -> Result<MutationPlan, String> {
    validate_declared_targets(declared_targets, package_roots)?;
    let pr_shard_specs = build_shard_specs(pr_shards)?;
    let full_shard_specs = build_shard_specs(full_shards)?;
    if pr_shards > full_shards {
        return Err("invalid-shard-count".to_owned());
    }
    if let Some(base_rev) = diff_base {
        validate_git_rev_arg(base_rev)?;
    }
    let head_oid =
        git_resolve_commit_oid(git, "HEAD").map_err(|_| "git-head-resolution-failed".to_owned())?;

    let Some(base_rev) = diff_base else {
        return build_signed_plan(
            head_oid,
            None,
            MutationMode::Full,
            "full-workspace-requested",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    };

    match git_is_working_tree_clean(git) {
        Ok(true) => {}
        Ok(false) => {
            return build_signed_plan(
                head_oid,
                None,
                MutationMode::Full,
                "dirty-working-tree",
                declared_targets.to_vec(),
                full_shard_specs,
            );
        }
        Err(_) => {
            return build_signed_plan(
                head_oid,
                None,
                MutationMode::Full,
                "diff-computation-failed",
                declared_targets.to_vec(),
                full_shard_specs,
            );
        }
    }

    let Ok((merge_base, changed_paths)) = git_changed_paths_against_base(git, base_rev, &head_oid)
    else {
        return build_signed_plan(
            head_oid,
            None,
            MutationMode::Full,
            "diff-computation-failed",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    };

    if changed_paths.is_empty() {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Full,
            "empty-diff-range",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    }

    let has_non_inert_non_scoped = changed_paths
        .iter()
        .any(|path| !is_scoped_package_rust_path(path, package_roots) && !is_inert_path(path));
    if has_non_inert_non_scoped {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Full,
            "non-inert-path-changed",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    }

    let changed_packages: BTreeSet<&str> = changed_paths
        .iter()
        .filter(|path| is_scoped_package_rust_path(path, package_roots))
        .filter_map(|path| owning_package_root(path, package_roots))
        .collect();
    if changed_packages.is_empty() {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Skip,
            "inert-files-only",
            Vec::new(),
            Vec::new(),
        );
    }

    let Ok(rev_deps) = metadata_json
        .map_err(|_| "workspace-metadata-failed".to_owned())
        .and_then(|json| parse_workspace_reverse_dependencies(json, package_roots))
    else {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Full,
            "workspace-metadata-failed",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    };

    let closure = expand_reverse_dependency_closure(&changed_packages, &rev_deps);
    if closure_contains_xtask(&closure) {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Full,
            "xtask-in-reverse-dependency-closure",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    }

    let scoped_targets = select_targets_for_packages(&closure, declared_targets, package_roots);
    if scoped_targets.is_empty() {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Full,
            "no-declared-targets-for-changed-packages",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    }
    if exceeds_scoped_target_threshold(scoped_targets.len(), declared_targets.len()) {
        return build_signed_plan(
            head_oid,
            Some(merge_base),
            MutationMode::Full,
            "reverse-dependency-closure-exceeds-threshold",
            declared_targets.to_vec(),
            full_shard_specs,
        );
    }

    build_signed_plan(
        head_oid,
        Some(merge_base),
        MutationMode::Scoped,
        "target-files-scoped",
        scoped_targets,
        pr_shard_specs,
    )
}

fn require_json_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, String> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err("invalid-mutation-plan-json".to_owned()),
    }
}

fn require_json_string_array(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(JsonValue::Array(items)) = map.get(key) else {
        return Err("invalid-mutation-plan-json".to_owned());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::String(s) = item else {
            return Err("invalid-mutation-plan-json".to_owned());
        };
        out.push(s.clone());
    }
    Ok(out)
}

/// Strictly parse and verify an immutable planner-produced [`MutationPlan`] inside a shard worker.
///
/// Workers never re-discover Git diffs and never fall back locally. Any schema, digest, shard,
/// target-list, reverse-dependency closure, working-tree, or `HEAD` mismatch fails closed with a
/// deterministic error.
pub(crate) fn parse_and_verify_worker_plan(
    git: &dyn GitRunner,
    plan_json: &str,
    expected_digest: &str,
    requested_shard: &str,
    declared_targets: &[String],
    package_roots: &[String],
    metadata_json: Result<&str, &str>,
) -> Result<MutationPlan, String> {
    validate_declared_targets(declared_targets, package_roots)?;
    validate_plan_digest(expected_digest)?;
    validate_mutant_shard(requested_shard)?;

    let parsed =
        parse_json_strict(plan_json).map_err(|_| "invalid-mutation-plan-json".to_owned())?;
    let JsonValue::Object(map) = parsed else {
        return Err("invalid-mutation-plan-json".to_owned());
    };
    if map.len() != 8 {
        return Err("invalid-mutation-plan-json".to_owned());
    }

    let schema_version = match map.get("schema_version") {
        Some(JsonValue::Number(JsonNumber::Uint(v))) => *v,
        _ => return Err("invalid-mutation-plan-json".to_owned()),
    };
    if schema_version != MUTATION_PLAN_SCHEMA_VERSION {
        return Err("unsupported-mutation-plan-schema".to_owned());
    }

    let head_oid = validate_git_oid_hex_exact(require_json_str(&map, "head_oid")?)?.to_owned();
    let base_oid = match map.get("base_oid") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(validate_git_oid_hex_exact(s)?.to_owned()),
        _ => return Err("invalid-mutation-plan-json".to_owned()),
    };
    let mode = MutationMode::parse(require_json_str(&map, "mode")?)?;
    let reason = require_json_str(&map, "reason")?.to_owned();
    if !is_valid_mode_reason(mode, &reason) {
        return Err("invalid-mutation-plan-reason".to_owned());
    }

    let targets = require_json_string_array(&map, "targets")?;
    let shards = require_json_string_array(&map, "shards")?;
    let plan_digest = require_json_str(&map, "plan_digest")?.to_owned();
    validate_plan_digest(&plan_digest)?;

    let recomputed = compute_plan_digest(
        schema_version,
        &head_oid,
        base_oid.as_deref(),
        mode,
        &reason,
        &targets,
        &shards,
    )?;
    if recomputed != plan_digest || recomputed != expected_digest {
        return Err("mutation-plan-digest-mismatch".to_owned());
    }

    enum ExecutableMutationMode {
        Full,
        Scoped,
    }
    let exec_mode = match mode {
        MutationMode::Full => ExecutableMutationMode::Full,
        MutationMode::Scoped => ExecutableMutationMode::Scoped,
        MutationMode::Skip => return Err("skip-plan-cannot-run-worker".to_owned()),
    };

    let shard_count =
        u32::try_from(shards.len()).map_err(|_| "invalid-mutation-plan-shards".to_owned())?;
    let canonical_shards =
        build_shard_specs(shard_count).map_err(|_| "invalid-mutation-plan-shards".to_owned())?;
    if shards != canonical_shards {
        return Err("invalid-mutation-plan-shards".to_owned());
    }
    if !shards.iter().any(|s| s == requested_shard) {
        return Err("unscheduled-mutation-shard".to_owned());
    }

    match exec_mode {
        ExecutableMutationMode::Full => {
            if targets != declared_targets {
                return Err("mutation-plan-targets-mismatch".to_owned());
            }
        }
        ExecutableMutationMode::Scoped => {
            if base_oid.is_none() {
                return Err("mutation-plan-base-oid-missing".to_owned());
            }
            let rev_deps = metadata_json
                .map_err(|_| "workspace-metadata-failed".to_owned())
                .and_then(|json| parse_workspace_reverse_dependencies(json, package_roots))?;
            let seed_packages: BTreeSet<&str> = targets
                .iter()
                .filter_map(|path| owning_package_root(path, package_roots))
                .collect();
            let closure = expand_reverse_dependency_closure(&seed_packages, &rev_deps);
            let expected_scoped =
                select_targets_for_packages(&closure, declared_targets, package_roots);
            if targets.is_empty()
                || closure_contains_xtask(&closure)
                || exceeds_scoped_target_threshold(expected_scoped.len(), declared_targets.len())
                || targets != expected_scoped
            {
                return Err("mutation-plan-targets-mismatch".to_owned());
            }
        }
    }

    match git_is_working_tree_clean(git) {
        Ok(true) => {}
        Ok(false) => return Err("dirty-working-tree".to_owned()),
        Err(_) => return Err("git-status-failed".to_owned()),
    }

    let current_head =
        git_resolve_commit_oid(git, "HEAD").map_err(|_| "git-head-resolution-failed".to_owned())?;
    if current_head != head_oid {
        return Err("mutation-plan-head-mismatch".to_owned());
    }

    Ok(MutationPlan {
        schema_version,
        head_oid,
        base_oid,
        mode,
        reason,
        targets,
        shards,
        plan_digest,
    })
}

/// A mutation group whose items are compiled exclusively under an opt-in Cargo feature.
///
/// The default-feature workspace `cargo mutants` pass still parses AST items inside
/// `#[cfg(feature = "...")]`, so without moving them to a dedicated feature-enabled pass,
/// `cargo-mutants` skips compiling the mutated body and falsely reports `MISSED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FeatureGatedMutationGroup {
    pub(crate) package: &'static str,
    pub(crate) features: &'static str,
    pub(crate) include_re: &'static str,
    pub(crate) files: &'static [&'static str],
}

pub(crate) const FEATURE_GATED_MUTATION_GROUPS: &[FeatureGatedMutationGroup] =
    &[FeatureGatedMutationGroup {
        package: "munio-trust-anchor",
        features: "bootstrap-first-use-discovery",
        include_re: "first_use_discovery",
        files: &[
            "crates/munio-trust-anchor/src/client/coordinator.rs",
            "crates/munio-trust-anchor/src/client/transport_client.rs",
            "crates/munio-trust-anchor/src/client/verify.rs",
        ],
    }];

/// Build the `cargo mutants` argument vector for full-workspace or target-file-scoped execution.
///
/// Items belonging to [`FEATURE_GATED_MUTATION_GROUPS`] are excluded from the default-feature pass
/// and executed in dedicated feature-enabled invocations via [`feature_gated_mutation_runs`].
pub(crate) fn build_cargo_mutants_args(
    mutants_out_str: &str,
    shard: Option<&str>,
    mutation_targets: &[String],
) -> Vec<String> {
    let mut args = vec![
        "mutants".to_owned(),
        "--no-times".to_owned(),
        "--timeout".to_owned(),
        DEFAULT_MUTANTS_TIMEOUT_SECONDS.to_string(),
        "-o".to_owned(),
        mutants_out_str.to_owned(),
    ];
    if let Some(shard_spec) = shard {
        args.push("--shard".to_owned());
        args.push(shard_spec.to_owned());
        args.push("--sharding".to_owned());
        args.push("round-robin".to_owned());
    }
    for group in FEATURE_GATED_MUTATION_GROUPS {
        args.push("--exclude-re".to_owned());
        args.push(group.include_re.to_owned());
    }
    for path in mutation_targets {
        args.push("-f".to_owned());
        args.push(path.clone());
    }
    args
}

/// Select the feature-gated mutation passes that should run for `shard` and `mutation_targets`.
///
/// When sharded, each pass runs exclusively on shard `0/N` so the group is verified once per
/// matrix without duplicating work across shards.
pub(crate) fn feature_gated_mutation_runs(
    shard: Option<&str>,
    mutation_targets: &[String],
) -> Vec<(&'static FeatureGatedMutationGroup, Vec<&'static str>)> {
    let run_on_this_shard = shard.is_none_or(|s| s.starts_with("0/"));
    if !run_on_this_shard {
        return Vec::new();
    }
    let mut runs = Vec::new();
    for group in FEATURE_GATED_MUTATION_GROUPS {
        let matched: Vec<&'static str> = group
            .files
            .iter()
            .copied()
            .filter(|f| mutation_targets.iter().any(|t| t == *f))
            .collect();
        if !matched.is_empty() {
            runs.push((group, matched));
        }
    }
    runs
}

/// Build the `cargo mutants` argument vector for a dedicated feature-gated mutation pass.
pub(crate) fn build_feature_gated_cargo_mutants_args(
    mutants_out_str: &str,
    group: &FeatureGatedMutationGroup,
    matched_targets: &[&str],
) -> Vec<String> {
    // Enable `--cap-lints true` solely for `cargo-mutants` scratch builds so workspace
    // `-D unused-variables` does not turn mutated helper bodies into unviable compile failures
    // instead of executing them against the test suite.
    let mut args = vec![
        "mutants".to_owned(),
        "--cap-lints".to_owned(),
        "true".to_owned(),
        "--no-times".to_owned(),
        "--timeout".to_owned(),
        DEFAULT_MUTANTS_TIMEOUT_SECONDS.to_string(),
        "-o".to_owned(),
        mutants_out_str.to_owned(),
        "--package".to_owned(),
        group.package.to_owned(),
        "--features".to_owned(),
        group.features.to_owned(),
        "--re".to_owned(),
        group.include_re.to_owned(),
    ];
    for path in matched_targets {
        args.push("-f".to_owned());
        args.push((*path).to_owned());
    }
    args
}

/// Summary counts parsed from a `cargo mutants` outcome directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MutantOutcomeSummary {
    pub(crate) caught: usize,
    pub(crate) missed: usize,
    pub(crate) timeout: usize,
    pub(crate) unviable: usize,
}

impl MutantOutcomeSummary {
    /// Total number of viable mutants evaluated (`caught + missed + timeout`).
    pub(crate) fn viable(self) -> usize {
        self.caught
            .saturating_add(self.missed)
            .saturating_add(self.timeout)
    }
}

/// Count non-empty, non-whitespace lines in a `cargo mutants` outcome text file.
pub(crate) fn count_nonempty_outcome_lines(text: &str) -> usize {
    text.lines().filter(|line| !line.trim().is_empty()).count()
}

/// Verify that a feature-gated `cargo mutants` outcome summary produced at least one viable
/// mutant with zero missed or timed-out mutants.
pub(crate) fn verify_feature_gated_mutant_summary(
    group_label: &str,
    summary: MutantOutcomeSummary,
) -> Result<(), String> {
    if summary.missed > 0 || summary.timeout > 0 {
        return Err(format!(
            "feature-gated mutation group [{group_label}] failed: caught={}, missed={}, timeout={}, unviable={}",
            summary.caught, summary.missed, summary.timeout, summary.unviable
        ));
    }
    if summary.viable() == 0 {
        return Err(format!(
            "feature-gated mutation group [{group_label}] produced zero viable mutants: caught={}, missed={}, timeout={}, unviable={}",
            summary.caught, summary.missed, summary.timeout, summary.unviable
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD_OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_HEAD_OID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const BASE_OID: &str = "1111111111111111111111111111111111111111";
    const MERGE_BASE_OID: &str = "2222222222222222222222222222222222222222";

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    struct MockGit {
        head: Result<Vec<u8>, String>,
        status: Result<Vec<u8>, String>,
        base: Result<Vec<u8>, String>,
        merge_base: Result<Vec<u8>, String>,
        diff: Result<Vec<u8>, String>,
    }

    impl MockGit {
        fn clean_with_diff(diff_bytes: &[u8]) -> Self {
            Self {
                head: Ok(format!("{HEAD_OID}\n").into_bytes()),
                status: Ok(Vec::new()),
                base: Ok(format!("{BASE_OID}\n").into_bytes()),
                merge_base: Ok(format!("{MERGE_BASE_OID}\n").into_bytes()),
                diff: Ok(diff_bytes.to_vec()),
            }
        }
    }

    impl GitRunner for MockGit {
        fn run_git(&self, args: &[&str]) -> Result<Vec<u8>, String> {
            match args {
                ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"] => self.head.clone(),
                ["rev-parse", "--verify", "--end-of-options", _] => self.base.clone(),
                ["status", "--porcelain=v1", "-z"] => self.status.clone(),
                ["merge-base", b, h] if *b == BASE_OID && *h == HEAD_OID => self.merge_base.clone(),
                [
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.renames=false",
                    "diff",
                    "--name-only",
                    "-z",
                    m,
                    h,
                ] if *m == MERGE_BASE_OID && *h == HEAD_OID => self.diff.clone(),
                other => Err(format!("unexpected-git-args: {}", other.join(" "))),
            }
        }
    }

    #[test]
    fn validate_git_oid_and_safe_paths_reject_malformed_inputs() {
        assert_eq!(validate_git_oid_hex(HEAD_OID), Ok(HEAD_OID));
        assert_eq!(
            validate_git_oid_hex(&format!("  {HEAD_OID}\n")),
            Ok(HEAD_OID)
        );
        for bad in [
            "",
            "0123456789abcdef0123456789abcdef0123456",
            "0123456789abcdef0123456789abcdef012345678",
            "0123456789ABCDEF0123456789abcdef01234567",
            "0123456789abcdef0123456789abcdef0123456g",
            "0123456789abcdef0123456789abcdef0123456/",
            "0123456789abcdef0123456789abcdef0123456:",
            "0123456789abcdef0123456789abcdef0123456`",
        ] {
            assert_eq!(
                validate_git_oid_hex(bad),
                Err("invalid-git-oid".to_owned()),
                "expected `{bad}` to fail"
            );
        }

        assert!(is_safe_repo_path("crates/munio-kernel/src/trust.rs"));
        for bad in [
            "",
            "/etc/passwd",
            "crates\\munio\\src\\lib.rs",
            "crates/munio\"quote.rs",
            "crates/munio\nfile.rs",
            "crates/munio\x1ffile.rs",
            "crates/munio\x7ffile.rs",
            "crates/../Cargo.toml",
            "./README.md",
            "crates//lib.rs",
            "crates/",
        ] {
            assert!(!is_safe_repo_path(bad), "expected `{bad:?}` to be unsafe");
        }
        assert!(is_safe_repo_path("crates/munio file.rs"));
        assert!(is_safe_repo_path("crates/munio~file.rs"));

        assert_eq!(parse_nul_delimited_paths(b""), Ok(Vec::new()));
        assert_eq!(
            parse_nul_delimited_paths(b"CHANGELOG.md\0crates/munio-kernel/src/trust.rs\0"),
            Ok(vec_s(&["CHANGELOG.md", "crates/munio-kernel/src/trust.rs"]))
        );
        assert_eq!(
            parse_nul_delimited_paths(b"CHANGELOG.md"),
            Ok(vec_s(&["CHANGELOG.md"]))
        );
        assert_eq!(
            parse_nul_delimited_paths(b"\0"),
            Err("empty-diff-path".to_owned())
        );
        assert_eq!(
            parse_nul_delimited_paths(b"CHANGELOG.md\0\0Cargo.toml\0"),
            Err("empty-diff-path".to_owned())
        );
        assert_eq!(
            parse_nul_delimited_paths(&[0xff, 0]),
            Err("non-utf8-diff-path".to_owned())
        );
        assert_eq!(
            parse_nul_delimited_paths(b"../escape.rs\0"),
            Err("unsafe-diff-path".to_owned())
        );
    }

    type MockDep<'a> = (&'a str, Option<&'a str>, Option<&'a str>);
    type MockPackage<'a> = (&'a str, &'a [MockDep<'a>]);

    fn mock_metadata_json(workspace_root: &str, packages: &[MockPackage<'_>]) -> String {
        let sep = if workspace_root.contains('\\') {
            "\\"
        } else {
            "/"
        };
        let root_trimmed = workspace_root.trim_end_matches(['/', '\\']);
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut member_ids = Vec::with_capacity(packages.len());
        let mut pkg_entries = Vec::with_capacity(packages.len());
        for (idx, (pkg_root, deps)) in packages.iter().enumerate() {
            let pkg_id = format!("pkg-{idx}");
            member_ids.push(format!("\"{pkg_id}\""));
            let rel_path = if sep == "\\" {
                pkg_root.replace('/', "\\")
            } else {
                (*pkg_root).to_owned()
            };
            let manifest = if workspace_root == "/" {
                format!("/{rel_path}/Cargo.toml")
            } else {
                format!("{root_trimmed}{sep}{rel_path}{sep}Cargo.toml")
            };
            let mut dep_entries = Vec::with_capacity(deps.len());
            for (dep_name, dep_source, dep_path) in *deps {
                let src_json = match dep_source {
                    Some(s) => format!("\"{}\"", esc(s)),
                    None => "null".to_owned(),
                };
                let path_json = match dep_path {
                    Some(p) => {
                        let p_sep = if sep == "\\" {
                            p.replace('/', "\\")
                        } else {
                            (*p).to_owned()
                        };
                        let abs_p = if workspace_root == "/" {
                            format!("/{p_sep}")
                        } else {
                            format!("{root_trimmed}{sep}{p_sep}")
                        };
                        format!("\"{}\"", esc(&abs_p))
                    }
                    None => "null".to_owned(),
                };
                dep_entries.push(format!(
                    r#"{{"name":"{}","source":{src_json},"path":{path_json}}}"#,
                    esc(dep_name)
                ));
            }
            pkg_entries.push(format!(
                r#"{{"id":"{pkg_id}","manifest_path":"{}","dependencies":[{}]}}"#,
                esc(&manifest),
                dep_entries.join(",")
            ));
        }
        format!(
            r#"{{"version":1,"workspace_root":"{}","workspace_members":[{}],"packages":[{}]}}"#,
            esc(workspace_root),
            member_ids.join(","),
            pkg_entries.join(",")
        )
    }

    fn fixture_workspace() -> (Vec<String>, Vec<String>, String) {
        let targets = vec_s(&[
            "xtask/src/cli.rs",
            "crates/core/src/a.rs",
            "crates/core/src/b.rs",
            "crates/mid/src/a.rs",
            "crates/mid/src/b.rs",
            "crates/leaf/src/a.rs",
            "crates/leaf/src/b.rs",
            "crates/other/src/a.rs",
        ]);
        let packages = vec_s(&[
            "xtask",
            "crates/core",
            "crates/mid",
            "crates/leaf",
            "crates/other",
            "crates/empty-leaf",
        ]);
        let metadata = mock_metadata_json(
            "/repo",
            &[
                ("xtask", &[("core", None, Some("crates/core"))]),
                ("crates/core", &[]),
                ("crates/mid", &[("core", None, Some("crates/core"))]),
                ("crates/leaf", &[("mid", None, Some("crates/mid"))]),
                (
                    "crates/other",
                    &[("serde", Some("registry+https://crates.io"), None)],
                ),
                ("crates/empty-leaf", &[]),
            ],
        );
        (targets, packages, metadata)
    }

    #[test]
    fn inert_allowlist_and_scoped_package_rust_paths_are_strictly_bounded() {
        for inert in [
            "CHANGELOG.md",
            "CODE_OF_CONDUCT.md",
            "CONTRIBUTING.md",
            ".editorconfig",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/ISSUE_TEMPLATE/bug.yml",
            ".github/ISSUE_TEMPLATE/note.md",
            "docs/rfcs/template.md",
            "docs/guides/quickstart.md",
            "docs/reference/cli.md",
        ] {
            assert!(is_inert_path(inert), "expected `{inert}` to be inert");
        }

        // Every executable, governance, supply-chain, CI, ADR, README, or gitattributes file
        // is non-inert and fails closed to full sweep unless it is a scoped package Rust path.
        for non_inert in [
            "README.md",
            "LICENSE",
            "NOTICE",
            "SECURITY.md",
            "GOVERNANCE.md",
            ".gitattributes",
            "deny.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "rustfmt.toml",
            "clippy.toml",
            "ci/gates.toml",
            "ci/hygiene-rules.toml",
            "ci/tools.lock.toml",
            "governance/ownership.toml",
            "governance/gatekeeper.toml",
            "supply-chain/audits.toml",
            ".cargo/config.toml",
            ".cargo/mutants.toml",
            ".config/nextest.toml",
            ".github/CODEOWNERS",
            ".github/workflows/ci.yml",
            ".github/rulesets/branches.json",
            ".github/ISSUE_TEMPLATE/script.sh",
            "docs/decisions/0006-quality-proofs.md",
            "docs/governance-charter.md",
            "docs/rfcs/diagram.svg",
            "docs/guides/helper.rs",
            "docs/reference/schema.json",
            "xtask/src/cli.rs",
            "crates/munio-kernel/src/lib.rs",
            "crates/munio-kernel/tests/integration.rs",
            "crates/munio-cli/src/lib.rs",
        ] {
            assert!(
                !is_inert_path(non_inert),
                "expected `{non_inert}` NOT to be inert"
            );
        }

        let packages = vec_s(&[
            "xtask",
            "xtask/sub",
            "crates/munio-kernel",
            "crates/munio-contracts",
            "xtask-extra",
        ]);
        for scoped in [
            "crates/munio-kernel/src/trust.rs",
            "crates/munio-kernel/src/lib.rs",
            "crates/munio-kernel/tests/integration.rs",
            "crates/munio-kernel/tests/common/mod.rs",
            "xtask-extra/src/lib.rs",
            "xtask-extra/tests/smoke.rs",
        ] {
            assert!(
                is_scoped_package_rust_path(scoped, &packages),
                "expected `{scoped}` to be a scoped package Rust path"
            );
        }
        for not_scoped in [
            "xtask/src/cli.rs",
            "xtask/tests/integration.rs",
            "xtask/sub/src/lib.rs",
            "xtask",
            "crates/munio-kernel/Cargo.toml",
            "crates/munio-kernel/build.rs",
            "crates/munio-kernel/benches/perf.rs",
            "crates/munio-kernel/examples/demo.rs",
            "crates/munio-kernel/src/fixture.bin",
            "crates/munio-kernel/tests/fixture.json",
            "crates/unlisted/src/lib.rs",
            "README.md",
        ] {
            assert!(
                !is_scoped_package_rust_path(not_scoped, &packages),
                "expected `{not_scoped}` NOT to be a scoped package Rust path"
            );
        }
    }

    #[test]
    fn parse_workspace_reverse_dependencies_validates_schema_paths_and_edges() -> Result<(), String>
    {
        let packages = vec_s(&["crates/a", "crates/b", "crates/c"]);

        // Valid Unix metadata with trailing slash on workspace_root, normal + dev + path+source
        // + self-dep + registry-only edges.
        let unix_meta = mock_metadata_json(
            "/repo/",
            &[
                (
                    "crates/a",
                    &[
                        ("ext", Some("registry+https://crates.io"), None),
                        ("a", None, Some("crates/a")),
                    ],
                ),
                (
                    "crates/b",
                    &[("a", Some("registry+https://crates.io"), Some("crates/a"))],
                ),
                ("crates/c", &[("b", None, Some("crates/b"))]),
            ],
        );
        let rev = parse_workspace_reverse_dependencies(&unix_meta, &packages)?;
        assert_eq!(
            rev.get("crates/a"),
            Some(&BTreeSet::from([
                "crates/a".to_owned(),
                "crates/b".to_owned()
            ]))
        );
        assert_eq!(
            rev.get("crates/b"),
            Some(&BTreeSet::from(["crates/c".to_owned()]))
        );
        assert_eq!(rev.get("crates/c"), Some(&BTreeSet::new()));

        // Transitive closure and cyclic dev-dependency termination.
        let closure_a = expand_reverse_dependency_closure(&BTreeSet::from(["crates/a"]), &rev);
        assert_eq!(
            closure_a,
            BTreeSet::from([
                "crates/a".to_owned(),
                "crates/b".to_owned(),
                "crates/c".to_owned(),
            ])
        );
        let cyclic_meta = mock_metadata_json(
            "/repo",
            &[
                ("crates/a", &[("b", None, Some("crates/b"))]),
                ("crates/b", &[("a", None, Some("crates/a"))]),
                ("crates/c", &[]),
            ],
        );
        let cyclic_rev = parse_workspace_reverse_dependencies(&cyclic_meta, &packages)?;
        assert_eq!(
            expand_reverse_dependency_closure(&BTreeSet::from(["crates/a"]), &cyclic_rev),
            BTreeSet::from(["crates/a".to_owned(), "crates/b".to_owned()])
        );

        // Windows backslash paths and root `/` workspace_root.
        let win_meta = mock_metadata_json(
            r"C:\work\munio\",
            &[
                ("crates/a", &[]),
                ("crates/b", &[("a", None, Some("crates/a"))]),
                ("crates/c", &[]),
            ],
        );
        let win_rev = parse_workspace_reverse_dependencies(&win_meta, &packages)?;
        assert_eq!(
            win_rev.get("crates/a"),
            Some(&BTreeSet::from(["crates/b".to_owned()]))
        );

        let root_slash_meta = mock_metadata_json(
            "/",
            &[
                ("crates/a", &[]),
                ("crates/b", &[("a", None, Some("crates/a"))]),
                ("crates/c", &[]),
            ],
        );
        let root_rev = parse_workspace_reverse_dependencies(&root_slash_meta, &packages)?;
        assert_eq!(
            root_rev.get("crates/a"),
            Some(&BTreeSet::from(["crates/b".to_owned()]))
        );

        // Threshold boundary checks.
        assert!(!exceeds_scoped_target_threshold(0, 0));
        assert!(exceeds_scoped_target_threshold(1, 1));
        assert!(!exceeds_scoped_target_threshold(2, 5));
        assert!(exceeds_scoped_target_threshold(3, 5));
        assert!(!exceeds_scoped_target_threshold(3, 6));
        assert!(exceeds_scoped_target_threshold(4, 6));
        assert!(exceeds_scoped_target_threshold(usize::MAX, usize::MAX));

        // Invalid package_roots fail closed.
        assert_eq!(
            parse_workspace_reverse_dependencies(&unix_meta, &[]),
            Err("empty-workspace-members".to_owned())
        );

        // Every malformed metadata structure fails closed with `workspace-metadata-failed`.
        for bad_json in [
            "not json",
            "[]",
            r#"{"version":2,"workspace_root":"/repo","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":"1","workspace_root":"/repo","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo\n","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo\u001f","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo\u007f","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo\"q","workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":123,"workspace_members":["p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":[],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":[""],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p","p"],"packages":[]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p"],"packages":"bad"}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p"],"packages":[42]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p"],"packages":[{"id":1}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p"],"packages":[{"id":"other","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0","p1"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[]},{"id":"p0","manifest_path":"/repo/crates/b/Cargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":42,"dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo-other/crates/a/Cargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/../escape/Cargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/NotCargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/unknown/Cargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0","p1","p2"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[]},{"id":"p1","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[]},{"id":"p2","manifest_path":"/repo/crates/c/Cargo.toml","dependencies":[]}]}"#,
            // Missing expected root (`crates/c`) and missing member (`p2`).
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0","p1","p2"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[]},{"id":"p1","manifest_path":"/repo/crates/b/Cargo.toml","dependencies":[]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0","p1"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[]},{"id":"p1","manifest_path":"/repo/crates/b/Cargo.toml","dependencies":[]}]}"#,
        ] {
            assert_eq!(
                parse_workspace_reverse_dependencies(bad_json, &packages),
                Err("workspace-metadata-failed".to_owned()),
                "expected failure for bad_json={bad_json}"
            );
        }

        // Single-package negative cases tested against `["crates/a"]` so membership completeness
        // cannot mask dependency-level validation checks.
        let single_pkg = vec_s(&["crates/a"]);
        for bad_dep_json in [
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":"bad"}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[1]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":"","path":null}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":1,"path":null}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":null,"path":""}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":"registry+https://example.invalid","path":""}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":null,"path":1}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":null,"path":null}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":null,"path":"/elsewhere/dep"}]}]}"#,
            r#"{"version":1,"workspace_root":"/repo","workspace_members":["p0"],"packages":[{"id":"p0","manifest_path":"/repo/crates/a/Cargo.toml","dependencies":[{"source":null,"path":"/repo/crates/unlisted"}]}]}"#,
        ] {
            assert_eq!(
                parse_workspace_reverse_dependencies(bad_dep_json, &single_pkg),
                Err("workspace-metadata-failed".to_owned()),
                "expected failure for bad_dep_json={bad_dep_json}"
            );
        }

        // Direct boundary checks on `normalize_metadata_path` so every control-char, quote, and
        // root-slash boundary is verified independently of JSON string escaping.
        assert_eq!(normalize_metadata_path("/"), Ok("/".to_owned()));
        assert_eq!(
            normalize_metadata_path("/my repo///"),
            Ok("/my repo".to_owned())
        );
        assert_eq!(
            normalize_metadata_path(r"C:\my repo\"),
            Ok("C:/my repo".to_owned())
        );
        for bad_path in ["", "/bad\x1fpath", "/bad\x7fpath", "/bad\"path"] {
            assert_eq!(
                normalize_metadata_path(bad_path),
                Err("workspace-metadata-failed".to_owned()),
                "bad_path={bad_path:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_workspace_package_roots_and_owning_package_root_enforce_boundaries() {
        let valid_toml = r#"
[workspace]
members = [
    "crates/munio",
    "crates/munio-contracts",
    "crates/munio-kernel",
    "xtask",
]
"#;
        assert_eq!(
            parse_workspace_package_roots(valid_toml),
            Ok(vec_s(&[
                "crates/munio",
                "crates/munio-contracts",
                "crates/munio-kernel",
                "xtask",
            ]))
        );
        assert_eq!(
            parse_workspace_package_roots("[package]\nname = \"x\"\n"),
            Err("missing-workspace-members".to_owned())
        );
        assert_eq!(
            parse_workspace_package_roots("[workspace]\nmembers = []\n"),
            Err("empty-workspace-members".to_owned())
        );
        for invalid in [
            "[workspace]\nmembers = [\"crates/*\"]\n",
            "[workspace]\nmembers = [\"crates/a?\"]\n",
            "[workspace]\nmembers = [\"crates/[ab]\"]\n",
            "[workspace]\nmembers = [\"crates/ab]\"]\n",
            "[workspace]\nmembers = [\"../escape\"]\n",
            "[workspace]\nmembers = [\"crates/a/\"]\n",
            "[workspace]\nmembers = [\"crates/a\", \"crates/a\"]\n",
            "[workspace]\nmembers = [\"crates/a\\q\"]\n",
        ] {
            assert_eq!(
                parse_workspace_package_roots(invalid),
                Err("invalid-workspace-members".to_owned()),
                "invalid={invalid}"
            );
        }

        let roots = vec_s(&[
            "crates/munio",
            "crates/munio-contracts",
            "crates/outer",
            "crates/outer/inner",
        ]);
        assert_eq!(
            owning_package_root("crates/munio-contracts/src/plan.rs", &roots),
            Some("crates/munio-contracts")
        );
        assert_eq!(
            owning_package_root("crates/munio/src/main.rs", &roots),
            Some("crates/munio")
        );
        assert_eq!(
            owning_package_root("crates/outer/inner/src/lib.rs", &roots),
            Some("crates/outer/inner")
        );
        assert_eq!(
            owning_package_root("crates/outer/src/lib.rs", &roots),
            Some("crates/outer")
        );
        assert_eq!(owning_package_root("crates/munio", &roots), None);
        assert_eq!(owning_package_root("README.md", &roots), None);
    }

    #[test]
    fn build_shard_specs_enforces_bounds() {
        assert_eq!(build_shard_specs(0), Err("invalid-shard-count".to_owned()));
        assert_eq!(build_shard_specs(1), Ok(vec_s(&["0/1"])));
        assert_eq!(
            build_shard_specs(4),
            Ok(vec_s(&["0/4", "1/4", "2/4", "3/4"]))
        );
        let max = build_shard_specs(MAX_MUTANT_SHARDS);
        assert!(max.is_ok());
        if let Ok(list) = max {
            assert_eq!(list.len(), MAX_MUTANT_SHARDS as usize);
            assert_eq!(
                list.first().map(String::as_str),
                Some(format!("0/{MAX_MUTANT_SHARDS}").as_str())
            );
            assert_eq!(
                list.last().map(String::as_str),
                Some(format!("{}/{MAX_MUTANT_SHARDS}", MAX_MUTANT_SHARDS - 1).as_str())
            );
        }
        assert_eq!(
            build_shard_specs(MAX_MUTANT_SHARDS + 1),
            Err("invalid-shard-count".to_owned())
        );
    }

    #[test]
    fn plan_mutations_covers_scoped_skip_full_fallbacks_and_errors() {
        let (targets, packages, metadata) = fixture_workspace();
        let meta = Ok(metadata.as_str());
        let git = MockGit::clean_with_diff(b"crates/leaf/src/a.rs\0");

        // Invalid targets, workspace member lists, or shard bounds fail closed.
        assert_eq!(
            plan_mutations(&git, None, &[], &packages, meta, 2, 4),
            Err("empty-mutation-targets".to_owned())
        );
        assert_eq!(
            plan_mutations(&git, None, &targets, &[], meta, 2, 4),
            Err("empty-workspace-members".to_owned())
        );
        assert_eq!(
            plan_mutations(&git, None, &targets, &vec_s(&["crates/*"]), meta, 2, 4),
            Err("invalid-workspace-members".to_owned())
        );
        assert_eq!(
            plan_mutations(&git, None, &vec_s(&["../bad.rs"]), &packages, meta, 2, 4),
            Err("invalid-mutation-targets".to_owned())
        );
        assert_eq!(
            plan_mutations(
                &git,
                None,
                &vec_s(&["crates/leaf/src/a.rs", "crates/leaf/src/a.rs"]),
                &packages,
                meta,
                2,
                4,
            ),
            Err("invalid-mutation-targets".to_owned())
        );
        assert_eq!(
            plan_mutations(
                &git,
                None,
                &vec_s(&["crates/unlisted/src/lib.rs"]),
                &packages,
                meta,
                2,
                4,
            ),
            Err("unmapped-mutation-target".to_owned())
        );
        for (pr, full) in [
            (0, 4),
            (4, 0),
            (4, MAX_MUTANT_SHARDS + 1),
            (5, 4),
            (MAX_MUTANT_SHARDS + 1, MAX_MUTANT_SHARDS),
        ] {
            for diff_base in [Some("origin/main"), None] {
                assert_eq!(
                    plan_mutations(&git, diff_base, &targets, &packages, meta, pr, full),
                    Err("invalid-shard-count".to_owned()),
                    "bounds ({pr}, {full}, {diff_base:?})"
                );
            }
        }
        assert_eq!(
            plan_mutations(&git, Some("-bad"), &targets, &packages, meta, 2, 4),
            Err("invalid-diff-base-argument".to_owned())
        );

        // Missing or invalid HEAD fails closed even when diff_base is None.
        let bad_head_git = MockGit {
            head: Err("not a git repo".to_owned()),
            ..MockGit::clean_with_diff(b"")
        };
        assert_eq!(
            plan_mutations(&bad_head_git, None, &targets, &packages, meta, 2, 4),
            Err("git-head-resolution-failed".to_owned())
        );
        let non_utf8_head_git = MockGit {
            head: Ok(vec![0xff, 0xfe]),
            ..MockGit::clean_with_diff(b"")
        };
        assert_eq!(
            plan_mutations(&non_utf8_head_git, None, &targets, &packages, meta, 2, 4),
            Err("git-head-resolution-failed".to_owned())
        );

        // Direct full-workspace request (push to main / nightly schedule) succeeds even when
        // offline metadata is unavailable, with pr == full == MAX.
        let full_max = plan_mutations(
            &git,
            None,
            &targets,
            &packages,
            Err("metadata-unavailable"),
            MAX_MUTANT_SHARDS,
            MAX_MUTANT_SHARDS,
        );
        assert!(full_max.is_ok());
        if let Ok(plan) = full_max {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "full-workspace-requested");
            assert_eq!(plan.head_oid, HEAD_OID);
            assert_eq!(plan.base_oid, None);
            assert_eq!(plan.targets, targets);
            assert_eq!(plan.shards.len(), MAX_MUTANT_SHARDS as usize);
        }

        // Dirty working tree fails closed to Full.
        let dirty_git = MockGit {
            status: Ok(b" M crates/leaf/src/a.rs\0".to_vec()),
            ..MockGit::clean_with_diff(b"crates/leaf/src/a.rs\0")
        };
        let dirty_plan = plan_mutations(
            &dirty_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            3,
        );
        assert!(dirty_plan.is_ok());
        if let Ok(plan) = dirty_plan {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "dirty-working-tree");
            assert_eq!(plan.base_oid, None);
            assert_eq!(plan.targets, targets);
            assert_eq!(plan.shards, vec_s(&["0/3", "1/3", "2/3"]));
        }

        // Git status error, base resolution error, merge-base error, non-utf8 merge-base,
        // diff error, or unsafe diff path all fail closed to Full.
        for bad_git in [
            MockGit {
                status: Err("git-status-err".to_owned()),
                ..MockGit::clean_with_diff(b"")
            },
            MockGit {
                base: Err("unknown-rev".to_owned()),
                ..MockGit::clean_with_diff(b"")
            },
            MockGit {
                merge_base: Err("no-merge-base".to_owned()),
                ..MockGit::clean_with_diff(b"")
            },
            MockGit {
                merge_base: Ok(vec![0xff]),
                ..MockGit::clean_with_diff(b"")
            },
            MockGit {
                diff: Err("diff-err".to_owned()),
                ..MockGit::clean_with_diff(b"")
            },
            MockGit::clean_with_diff(b"../escape.rs\0"),
        ] {
            let res = plan_mutations(
                &bad_git,
                Some("origin/main"),
                &targets,
                &packages,
                meta,
                2,
                3,
            );
            assert!(res.is_ok());
            if let Ok(plan) = res {
                assert_eq!(plan.mode, MutationMode::Full);
                assert_eq!(plan.reason, "diff-computation-failed");
                assert_eq!(plan.base_oid, None);
                assert_eq!(plan.targets, targets);
                assert_eq!(plan.shards, vec_s(&["0/3", "1/3", "2/3"]));
            }
        }

        // Empty diff fails closed to Full.
        let empty_git = MockGit::clean_with_diff(b"");
        let empty_plan = plan_mutations(
            &empty_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            3,
        );
        assert!(empty_plan.is_ok());
        if let Ok(plan) = empty_plan {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "empty-diff-range");
            assert_eq!(plan.base_oid.as_deref(), Some(MERGE_BASE_OID));
            assert_eq!(plan.targets, targets);
            assert_eq!(plan.shards, vec_s(&["0/3", "1/3", "2/3"]));
        }

        // Any non-inert, non-scoped path (including xtask, Cargo.toml, build.rs, non-.rs test
        // fixtures, CI, hygiene rules, README, ADR, unlisted crate) fails closed to Full.
        for path in [
            "xtask/src/cli.rs",
            "Cargo.toml",
            "crates/leaf/Cargo.toml",
            "crates/leaf/build.rs",
            "crates/leaf/tests/fixture.json",
            "crates/leaf/benches/perf.rs",
            "ci/hygiene-rules.toml",
            "governance/ownership.toml",
            ".github/workflows/ci.yml",
            "deny.toml",
            "README.md",
            "docs/decisions/0006-quality-proofs.md",
            ".gitattributes",
            "crates/unlisted/src/lib.rs",
        ] {
            let diff = format!("crates/leaf/src/a.rs\0{path}\0");
            let g = MockGit::clean_with_diff(diff.as_bytes());
            let res = plan_mutations(&g, Some("origin/main"), &targets, &packages, meta, 2, 3);
            assert!(res.is_ok(), "path={path}");
            if let Ok(plan) = res {
                assert_eq!(plan.mode, MutationMode::Full, "path={path}");
                assert_eq!(plan.reason, "non-inert-path-changed", "path={path}");
                assert_eq!(plan.base_oid.as_deref(), Some(MERGE_BASE_OID));
                assert_eq!(plan.targets, targets);
                assert_eq!(plan.shards, vec_s(&["0/3", "1/3", "2/3"]));
            }
        }

        // Metadata errors fail closed to Full when a scoped Rust path changed.
        for bad_meta in [Err("cargo metadata failed"), Ok("invalid json")] {
            let res = plan_mutations(
                &git,
                Some("origin/main"),
                &targets,
                &packages,
                bad_meta,
                2,
                3,
            );
            assert!(res.is_ok());
            if let Ok(plan) = res {
                assert_eq!(plan.mode, MutationMode::Full);
                assert_eq!(plan.reason, "workspace-metadata-failed");
                assert_eq!(plan.base_oid.as_deref(), Some(MERGE_BASE_OID));
                assert_eq!(plan.targets, targets);
                assert_eq!(plan.shards, vec_s(&["0/3", "1/3", "2/3"]));
            }
        }

        // Changing a crate whose reverse-dependency closure includes `xtask` fails closed to Full
        // even when `xtask` has zero declared mutation targets.
        let xtask_git = MockGit::clean_with_diff(b"crates/core/src/a.rs\0");
        let xtask_plan = plan_mutations(
            &xtask_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            4,
        );
        assert!(xtask_plan.is_ok());
        if let Ok(plan) = xtask_plan {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "xtask-in-reverse-dependency-closure");
            assert_eq!(plan.targets, targets);
            assert_eq!(plan.shards, vec_s(&["0/4", "1/4", "2/4", "3/4"]));
        }
        let no_xtask_targets = vec_s(&[
            "crates/core/src/a.rs",
            "crates/other/src/a.rs",
            "crates/leaf/src/a.rs",
            "crates/leaf/src/b.rs",
        ]);
        let xtask_zero_target_meta = mock_metadata_json(
            "/repo",
            &[
                ("xtask", &[("core", None, Some("crates/core"))]),
                ("crates/core", &[]),
                ("crates/mid", &[]),
                ("crates/leaf", &[]),
                ("crates/other", &[]),
                ("crates/empty-leaf", &[]),
            ],
        );
        let xtask_zero_plan = plan_mutations(
            &xtask_git,
            Some("origin/main"),
            &no_xtask_targets,
            &packages,
            Ok(xtask_zero_target_meta.as_str()),
            2,
            4,
        );
        assert!(xtask_zero_plan.is_ok());
        if let Ok(plan) = xtask_zero_plan {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "xtask-in-reverse-dependency-closure");
        }

        // Changing a non-inert `.rs` file in a crate with zero declared targets in its closure
        // fails closed to Full rather than downgrading to Skip.
        let empty_leaf_git = MockGit::clean_with_diff(b"crates/empty-leaf/src/lib.rs\0");
        let empty_leaf_plan = plan_mutations(
            &empty_leaf_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            4,
        );
        assert!(empty_leaf_plan.is_ok());
        if let Ok(plan) = empty_leaf_plan {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "no-declared-targets-for-changed-packages");
            assert_eq!(plan.targets, targets);
            assert_eq!(plan.shards, vec_s(&["0/4", "1/4", "2/4", "3/4"]));
        }

        // Changing `crates/mid` + `crates/other` expands closure to `{mid, leaf, other}` = 5/8
        // declared targets (> 50%), failing closed to Full.
        let over_threshold_git =
            MockGit::clean_with_diff(b"crates/mid/src/a.rs\0crates/other/src/a.rs\0");
        let over_threshold_plan = plan_mutations(
            &over_threshold_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            4,
        );
        assert!(over_threshold_plan.is_ok());
        if let Ok(plan) = over_threshold_plan {
            assert_eq!(plan.mode, MutationMode::Full);
            assert_eq!(plan.reason, "reverse-dependency-closure-exceeds-threshold");
            assert_eq!(plan.targets, targets);
            assert_eq!(plan.shards, vec_s(&["0/4", "1/4", "2/4", "3/4"]));
        }

        // Changing an integration test in `crates/mid` expands across reverse-dependency closure
        // `{mid, leaf}` = 4/8 declared targets (exact 50% boundary -> Scoped) in canonical order.
        let mid_test_git = MockGit::clean_with_diff(b"crates/mid/tests/integration.rs\0");
        let mid_test_plan = plan_mutations(
            &mid_test_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            4,
        );
        assert!(mid_test_plan.is_ok());
        if let Ok(plan) = mid_test_plan {
            assert_eq!(plan.mode, MutationMode::Scoped);
            assert_eq!(plan.reason, "target-files-scoped");
            assert_eq!(plan.head_oid, HEAD_OID);
            assert_eq!(plan.base_oid.as_deref(), Some(MERGE_BASE_OID));
            assert_eq!(
                plan.targets,
                vec_s(&[
                    "crates/mid/src/a.rs",
                    "crates/mid/src/b.rs",
                    "crates/leaf/src/a.rs",
                    "crates/leaf/src/b.rs",
                ])
            );
            assert_eq!(plan.shards, vec_s(&["0/2", "1/2"]));
            assert_eq!(validate_plan_digest(&plan.plan_digest), Ok(()));
        }

        // Leaf crate source + inert file stays scoped strictly to `crates/leaf`.
        let scoped_git = MockGit::clean_with_diff(b"crates/leaf/src/b.rs\0CHANGELOG.md\0");
        let scoped_plan = plan_mutations(
            &scoped_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            4,
        );
        assert!(scoped_plan.is_ok());
        if let Ok(plan) = scoped_plan {
            assert_eq!(plan.mode, MutationMode::Scoped);
            assert_eq!(plan.reason, "target-files-scoped");
            assert_eq!(plan.head_oid, HEAD_OID);
            assert_eq!(plan.base_oid.as_deref(), Some(MERGE_BASE_OID));
            assert_eq!(
                plan.targets,
                vec_s(&["crates/leaf/src/a.rs", "crates/leaf/src/b.rs"])
            );
            assert_eq!(plan.shards, vec_s(&["0/2", "1/2"]));
            assert_eq!(validate_plan_digest(&plan.plan_digest), Ok(()));
        }

        // Inert-only PR selects explicit Skip mode with zero targets and zero shards even when
        // metadata is unavailable.
        let inert_git = MockGit::clean_with_diff(b"CHANGELOG.md\0docs/rfcs/template.md\0");
        let inert_plan = plan_mutations(
            &inert_git,
            Some("origin/main"),
            &targets,
            &packages,
            Err("metadata-unavailable"),
            2,
            4,
        );
        assert!(inert_plan.is_ok());
        if let Ok(plan) = inert_plan {
            assert_eq!(plan.mode, MutationMode::Skip);
            assert_eq!(plan.reason, "inert-files-only");
            assert_eq!(plan.base_oid.as_deref(), Some(MERGE_BASE_OID));
            assert!(plan.targets.is_empty());
            assert!(plan.shards.is_empty());
            let json = render_mutation_plan_json(&plan);
            assert!(parse_json_strict(&json).is_ok());
        }
    }

    #[test]
    fn parse_and_verify_worker_plan_enforces_digest_schema_targets_shards_and_git_state()
    -> Result<(), String> {
        let (targets, packages, metadata) = fixture_workspace();
        let meta = Ok(metadata.as_str());
        let scoped_git = MockGit::clean_with_diff(b"crates/mid/tests/integration.rs\0");
        let scoped_plan = plan_mutations(
            &scoped_git,
            Some("origin/main"),
            &targets,
            &packages,
            meta,
            2,
            4,
        )?;
        let scoped_json = render_mutation_plan_json(&scoped_plan);

        // Happy path: Closure-complete Scoped worker plan verification succeeds.
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                &scoped_plan.plan_digest,
                "1/2",
                &targets,
                &packages,
                meta,
            ),
            Ok(scoped_plan.clone())
        );

        // Scoped worker fails closed when metadata is unavailable or malformed.
        for bad_meta in [Err("cargo metadata failed"), Ok("invalid json")] {
            assert_eq!(
                parse_and_verify_worker_plan(
                    &scoped_git,
                    &scoped_json,
                    &scoped_plan.plan_digest,
                    "0/2",
                    &targets,
                    &packages,
                    bad_meta,
                ),
                Err("workspace-metadata-failed".to_owned())
            );
        }

        // Happy path: Full worker plan verification succeeds across every valid Full reason even
        // when worker metadata is unavailable.
        for reason in [
            "full-workspace-requested",
            "dirty-working-tree",
            "diff-computation-failed",
            "empty-diff-range",
            "non-inert-path-changed",
            "workspace-metadata-failed",
            "xtask-in-reverse-dependency-closure",
            "no-declared-targets-for-changed-packages",
            "reverse-dependency-closure-exceeds-threshold",
        ] {
            let full_plan = build_signed_plan(
                HEAD_OID.to_owned(),
                None,
                MutationMode::Full,
                reason,
                targets.clone(),
                vec_s(&["0/3", "1/3", "2/3"]),
            )?;
            let full_json = render_mutation_plan_json(&full_plan);
            assert_eq!(
                parse_and_verify_worker_plan(
                    &scoped_git,
                    &full_json,
                    &full_plan.plan_digest,
                    "0/3",
                    &targets,
                    &packages,
                    Err("metadata-unavailable"),
                ),
                Ok(full_plan)
            );
        }

        // Input precondition errors.
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/2",
                &[],
                &packages,
                meta,
            ),
            Err("empty-mutation-targets".to_owned())
        );
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/2",
                &targets,
                &[],
                meta,
            ),
            Err("empty-workspace-members".to_owned())
        );
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                "bad-digest",
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("invalid-plan-digest".to_owned())
        );
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                &scoped_plan.plan_digest,
                "2/2",
                &targets,
                &packages,
                meta,
            ),
            Err("invalid-mutant-shard".to_owned())
        );

        // Malformed JSON, non-object root, extra key, missing key, bad types, wrong schema.
        let extra_key_json = scoped_json.replacen('}', r#","extra":1}"#, 1);
        let bad_schema_json =
            scoped_json.replacen(r#""schema_version":1"#, r#""schema_version":2"#, 1);
        let non_uint_schema =
            scoped_json.replacen(r#""schema_version":1"#, r#""schema_version":"1""#, 1);
        let bad_base_type = scoped_json.replacen(
            &format!(r#""base_oid":"{MERGE_BASE_OID}""#),
            r#""base_oid":123"#,
            1,
        );
        let bad_targets_type = scoped_json.replacen(r#""targets":["#, r#""targets":"x","x":["#, 1);
        let non_str_target = scoped_json.replacen(r#""crates/leaf/src/a.rs""#, "42", 1);
        let bad_mode_json = scoped_json.replacen(r#""mode":"scoped""#, r#""mode":"diff""#, 1);
        let bad_reason_json = scoped_json.replacen(
            r#""reason":"target-files-scoped""#,
            r#""reason":"full-workspace-requested""#,
            1,
        );
        let bad_digest_field = scoped_json.replacen(&scoped_plan.plan_digest, "not-hex", 1);
        let padded_head_json = scoped_json.replacen(HEAD_OID, &format!(" {HEAD_OID} "), 1);
        for (payload, expected_err) in [
            ("not json", "invalid-mutation-plan-json"),
            ("[]", "invalid-mutation-plan-json"),
            (&extra_key_json, "invalid-mutation-plan-json"),
            (&non_uint_schema, "invalid-mutation-plan-json"),
            (&bad_base_type, "invalid-mutation-plan-json"),
            (&bad_targets_type, "invalid-mutation-plan-json"),
            (&non_str_target, "invalid-mutation-plan-json"),
            (&bad_schema_json, "unsupported-mutation-plan-schema"),
            (&bad_mode_json, "invalid-mutation-mode"),
            (&bad_reason_json, "invalid-mutation-plan-reason"),
            (&bad_digest_field, "invalid-plan-digest"),
            (&padded_head_json, "invalid-git-oid"),
        ] {
            assert_eq!(
                parse_and_verify_worker_plan(
                    &scoped_git,
                    payload,
                    &scoped_plan.plan_digest,
                    "0/2",
                    &targets,
                    &packages,
                    meta,
                ),
                Err(expected_err.to_owned()),
                "payload={payload}"
            );
        }

        // Digest mismatch tests (both embedded digest tampered AND expected digest tampered).
        let other_digest = "0".repeat(64);
        let tampered_embedded = scoped_json.replacen(&scoped_plan.plan_digest, &other_digest, 1);
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &tampered_embedded,
                &scoped_plan.plan_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("mutation-plan-digest-mismatch".to_owned())
        );
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                &other_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("mutation-plan-digest-mismatch".to_owned())
        );

        // Skip plan cannot run in a shard worker even when digest is valid.
        let skip_plan = build_signed_plan(
            HEAD_OID.to_owned(),
            Some(MERGE_BASE_OID.to_owned()),
            MutationMode::Skip,
            "inert-files-only",
            Vec::new(),
            Vec::new(),
        )?;
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &render_mutation_plan_json(&skip_plan),
                &skip_plan.plan_digest,
                "0/1",
                &targets,
                &packages,
                meta,
            ),
            Err("skip-plan-cannot-run-worker".to_owned())
        );

        // Non-canonical shard list and unscheduled shard fail closed.
        let bad_shards_plan = build_signed_plan(
            HEAD_OID.to_owned(),
            None,
            MutationMode::Full,
            "full-workspace-requested",
            targets.clone(),
            vec_s(&["1/2", "0/2"]),
        )?;
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &render_mutation_plan_json(&bad_shards_plan),
                &bad_shards_plan.plan_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("invalid-mutation-plan-shards".to_owned())
        );
        let empty_shards_plan = build_signed_plan(
            HEAD_OID.to_owned(),
            None,
            MutationMode::Full,
            "full-workspace-requested",
            targets.clone(),
            Vec::new(),
        )?;
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &render_mutation_plan_json(&empty_shards_plan),
                &empty_shards_plan.plan_digest,
                "0/1",
                &targets,
                &packages,
                meta,
            ),
            Err("invalid-mutation-plan-shards".to_owned())
        );
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/4",
                &targets,
                &packages,
                meta,
            ),
            Err("unscheduled-mutation-shard".to_owned())
        );

        // Target tampering (even with freshly recomputed matching digest) fails closed.
        for bad_plan in [
            // Full plan missing a declared target.
            build_signed_plan(
                HEAD_OID.to_owned(),
                None,
                MutationMode::Full,
                "full-workspace-requested",
                vec_s(&["crates/leaf/src/a.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan with empty targets.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                Vec::new(),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan missing sibling target in the same package (`crates/leaf/src/b.rs`).
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&["crates/leaf/src/a.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan omitting reverse-dependent package (`crates/mid` without `crates/leaf`).
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&["crates/mid/src/a.rs", "crates/mid/src/b.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan exceeding the 50% target threshold (5/8) even when closure-complete.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&[
                    "crates/mid/src/a.rs",
                    "crates/mid/src/b.rs",
                    "crates/leaf/src/a.rs",
                    "crates/leaf/src/b.rs",
                    "crates/other/src/a.rs",
                ]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan including an xtask target.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&["xtask/src/cli.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan with a crate whose reverse-dependency closure includes `xtask`.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&["crates/core/src/a.rs", "crates/core/src/b.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan including duplicate target.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&[
                    "crates/leaf/src/a.rs",
                    "crates/leaf/src/b.rs",
                    "crates/leaf/src/b.rs",
                ]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan with out-of-order targets.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&["crates/leaf/src/b.rs", "crates/leaf/src/a.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
            // Scoped plan with undeclared target.
            build_signed_plan(
                HEAD_OID.to_owned(),
                Some(MERGE_BASE_OID.to_owned()),
                MutationMode::Scoped,
                "target-files-scoped",
                vec_s(&["crates/empty-leaf/src/lib.rs"]),
                vec_s(&["0/2", "1/2"]),
            )?,
        ] {
            assert_eq!(
                parse_and_verify_worker_plan(
                    &scoped_git,
                    &render_mutation_plan_json(&bad_plan),
                    &bad_plan.plan_digest,
                    "0/2",
                    &targets,
                    &packages,
                    meta,
                ),
                Err("mutation-plan-targets-mismatch".to_owned()),
                "bad targets plan={bad_plan:?}"
            );
        }

        // Scoped worker rejects a plan whose reverse-dependency closure includes `xtask` even
        // when `xtask` has zero declared mutation targets and the target list is otherwise
        // closure-complete and below the 50% threshold.
        let no_xtask_targets = vec_s(&[
            "crates/core/src/a.rs",
            "crates/other/src/a.rs",
            "crates/leaf/src/a.rs",
            "crates/leaf/src/b.rs",
        ]);
        let xtask_zero_target_meta = mock_metadata_json(
            "/repo",
            &[
                ("xtask", &[("core", None, Some("crates/core"))]),
                ("crates/core", &[]),
                ("crates/mid", &[]),
                ("crates/leaf", &[]),
                ("crates/other", &[]),
                ("crates/empty-leaf", &[]),
            ],
        );
        let xtask_closure_plan = build_signed_plan(
            HEAD_OID.to_owned(),
            Some(MERGE_BASE_OID.to_owned()),
            MutationMode::Scoped,
            "target-files-scoped",
            vec_s(&["crates/core/src/a.rs"]),
            vec_s(&["0/2", "1/2"]),
        )?;
        assert_eq!(
            parse_and_verify_worker_plan(
                &scoped_git,
                &render_mutation_plan_json(&xtask_closure_plan),
                &xtask_closure_plan.plan_digest,
                "0/2",
                &no_xtask_targets,
                &packages,
                Ok(xtask_zero_target_meta.as_str()),
            ),
            Err("mutation-plan-targets-mismatch".to_owned())
        );

        // Dirty tree, status error, head resolution error, and head mismatch fail closed.
        let dirty_worker = MockGit {
            status: Ok(b"?? stray.txt\0".to_vec()),
            ..MockGit::clean_with_diff(b"")
        };
        assert_eq!(
            parse_and_verify_worker_plan(
                &dirty_worker,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("dirty-working-tree".to_owned())
        );

        let status_err_worker = MockGit {
            status: Err("git-failed".to_owned()),
            ..MockGit::clean_with_diff(b"")
        };
        assert_eq!(
            parse_and_verify_worker_plan(
                &status_err_worker,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("git-status-failed".to_owned())
        );

        let head_err_worker = MockGit {
            head: Err("git-head-failed".to_owned()),
            ..MockGit::clean_with_diff(b"")
        };
        assert_eq!(
            parse_and_verify_worker_plan(
                &head_err_worker,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("git-head-resolution-failed".to_owned())
        );

        let drifted_head_worker = MockGit {
            head: Ok(format!("{OTHER_HEAD_OID}\n").into_bytes()),
            ..MockGit::clean_with_diff(b"")
        };
        assert_eq!(
            parse_and_verify_worker_plan(
                &drifted_head_worker,
                &scoped_json,
                &scoped_plan.plan_digest,
                "0/2",
                &targets,
                &packages,
                meta,
            ),
            Err("mutation-plan-head-mismatch".to_owned())
        );
        Ok(())
    }

    #[test]
    fn build_cargo_mutants_args_omits_in_diff_and_targets_requested_files() {
        assert_eq!(DEFAULT_MUTANTS_TIMEOUT_SECONDS, 900);
        let targets = vec_s(&["crates/munio-kernel/src/trust.rs"]);
        assert_eq!(
            build_cargo_mutants_args("/tmp/out", None, &targets),
            vec_s(&[
                "mutants",
                "--no-times",
                "--timeout",
                "900",
                "-o",
                "/tmp/out",
                "--exclude-re",
                "first_use_discovery",
                "-f",
                "crates/munio-kernel/src/trust.rs",
            ])
        );
        assert_eq!(
            build_cargo_mutants_args("/tmp/out", Some("1/4"), &targets),
            vec_s(&[
                "mutants",
                "--no-times",
                "--timeout",
                "900",
                "-o",
                "/tmp/out",
                "--shard",
                "1/4",
                "--sharding",
                "round-robin",
                "--exclude-re",
                "first_use_discovery",
                "-f",
                "crates/munio-kernel/src/trust.rs",
            ])
        );
    }

    #[test]
    fn feature_gated_mutation_runs_select_matching_targets_only_on_shard_zero_or_unsharded() {
        let trust_targets = vec_s(&[
            "crates/munio-kernel/src/trust.rs",
            "crates/munio-trust-anchor/src/client/verify.rs",
        ]);
        let unrelated_targets = vec_s(&["crates/munio-kernel/src/trust.rs"]);

        let unsharded = feature_gated_mutation_runs(None, &trust_targets);
        assert_eq!(unsharded.len(), 1);
        assert_eq!(unsharded[0].0.package, "munio-trust-anchor");
        assert_eq!(unsharded[0].0.features, "bootstrap-first-use-discovery");
        assert_eq!(
            unsharded[0].1,
            vec!["crates/munio-trust-anchor/src/client/verify.rs"]
        );

        assert_eq!(
            feature_gated_mutation_runs(Some("0/4"), &trust_targets),
            unsharded
        );
        assert!(feature_gated_mutation_runs(Some("1/4"), &trust_targets).is_empty());
        assert!(feature_gated_mutation_runs(None, &unrelated_targets).is_empty());

        let (group, matched) = &unsharded[0];
        assert_eq!(
            build_feature_gated_cargo_mutants_args("/tmp/fg", group, matched),
            vec_s(&[
                "mutants",
                "--cap-lints",
                "true",
                "--no-times",
                "--timeout",
                "900",
                "-o",
                "/tmp/fg",
                "--package",
                "munio-trust-anchor",
                "--features",
                "bootstrap-first-use-discovery",
                "--re",
                "first_use_discovery",
                "-f",
                "crates/munio-trust-anchor/src/client/verify.rs",
            ])
        );
    }

    #[test]
    fn worker_verification_rejects_scoped_plan_without_base_oid() -> Result<(), String> {
        let (targets, roots, metadata) = fixture_workspace();
        let git = MockGit::clean_with_diff(b"crates/leaf/src/a.rs\0");
        let mut plan = plan_mutations(
            &git,
            Some("origin/main"),
            &targets,
            &roots,
            Ok(&metadata),
            4,
            8,
        )?;
        assert_eq!(plan.mode, MutationMode::Scoped);
        plan.base_oid = None;
        plan.plan_digest = compute_plan_digest(
            plan.schema_version,
            &plan.head_oid,
            plan.base_oid.as_deref(),
            plan.mode,
            &plan.reason,
            &plan.targets,
            &plan.shards,
        )?;
        let json = render_mutation_plan_json(&plan);
        assert_eq!(
            parse_and_verify_worker_plan(
                &git,
                &json,
                &plan.plan_digest,
                "0/4",
                &targets,
                &roots,
                Ok(&metadata),
            ),
            Err("mutation-plan-base-oid-missing".to_owned())
        );
        Ok(())
    }

    #[test]
    fn feature_gated_mutant_summary_enforces_viable_and_zero_missed() -> Result<(), String> {
        assert_eq!(count_nonempty_outcome_lines(""), 0);
        assert_eq!(count_nonempty_outcome_lines("m1\n  \nm2\n"), 2);

        let zero_viable = verify_feature_gated_mutant_summary(
            "demo-fg",
            MutantOutcomeSummary {
                caught: 0,
                missed: 0,
                timeout: 0,
                unviable: 2,
            },
        )
        .err()
        .ok_or_else(|| "zero viable mutants must fail closed".to_owned())?;
        assert!(zero_viable.contains("produced zero viable mutants"));
        assert!(zero_viable.contains("unviable=2"));

        verify_feature_gated_mutant_summary(
            "demo-fg",
            MutantOutcomeSummary {
                caught: 1,
                missed: 0,
                timeout: 0,
                unviable: 2,
            },
        )?;

        let missed_err = verify_feature_gated_mutant_summary(
            "demo-fg",
            MutantOutcomeSummary {
                caught: 1,
                missed: 1,
                timeout: 0,
                unviable: 0,
            },
        )
        .err()
        .ok_or_else(|| "missed mutant must fail closed".to_owned())?;
        assert!(missed_err.contains("missed=1"));

        let timeout_err = verify_feature_gated_mutant_summary(
            "demo-fg",
            MutantOutcomeSummary {
                caught: 1,
                missed: 0,
                timeout: 1,
                unviable: 0,
            },
        )
        .err()
        .ok_or_else(|| "timeout mutant must fail closed".to_owned())?;
        assert!(timeout_err.contains("timeout=1"));
        Ok(())
    }
}

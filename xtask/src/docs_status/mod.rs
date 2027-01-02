//! Crate registry, evidence-gated `README.md` block rendering, and documentation drift checks.

mod evidence;
mod links;
mod markdown;
mod registry;
mod render;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cli::DocsStatusMode;
use crate::evidence::strip_toml_comment;
use crate::hygiene::{
    MAX_HYGIENE_FILE_BYTES, TextHygienePolicy, load_pinned_text_hygiene_rules,
    read_git_file_at_rev_optional,
};
use crate::policy::{
    current_utc_date, read_text, resolve_confined_existing_path, validate_governance_exceptions,
    validate_labels_catalog, validate_rust_toolchain_configs, validate_supply_chain_vet_exemptions,
};

use evidence::build_rendered_blocks;
use links::validate_community_doc_links;
use registry::{
    CrateRegistry, extract_declared_area_suffixes, parse_changelog_releases, parse_crate_registry,
    parse_metadata_workspace_members, parse_workspace_members_order, validate_adr_inventory,
    validate_crate_registry_entries, validate_maturity_transitions,
    validate_registry_matches_workspace,
};
use render::{
    extract_readme_product_token, rewrite_generated_blocks, validate_readme_name_isolation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RepoStateSnapshot {
    pub(crate) has_discussions: bool,
    pub(crate) private_vulnerability_reporting: bool,
}

const REPO_STATE_ERR_PREFIX: &str = "repository-state-invalid: governance/repository-state.toml: ";

/// Strictly parse `governance/repository-state.toml` feature flags (`has_discussions`,
/// `private_vulnerability_reporting`). Rejects missing, duplicate, or unknown keys, non-boolean
/// values, and section headers fail-closed.
pub(crate) fn parse_repo_state_snapshot(toml_text: &str) -> Result<RepoStateSnapshot, String> {
    let mut has_discussions: Option<bool> = None;
    let mut private_vulnerability_reporting: Option<bool> = None;
    for raw_line in toml_text.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            return Err(format!("{REPO_STATE_ERR_PREFIX}unexpected section header"));
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!("{REPO_STATE_ERR_PREFIX}malformed key-value line"));
        };
        let key = k.trim();
        let val = match v.trim() {
            "true" => true,
            "false" => false,
            _ => return Err(format!("{REPO_STATE_ERR_PREFIX}non-boolean value")),
        };
        match key {
            "has_discussions" => {
                if has_discussions.replace(val).is_some() {
                    return Err(format!("{REPO_STATE_ERR_PREFIX}duplicate key"));
                }
            }
            "private_vulnerability_reporting" => {
                if private_vulnerability_reporting.replace(val).is_some() {
                    return Err(format!("{REPO_STATE_ERR_PREFIX}duplicate key"));
                }
            }
            _ => return Err(format!("{REPO_STATE_ERR_PREFIX}unknown key")),
        }
    }
    let Some(has_discussions) = has_discussions else {
        return Err(format!("{REPO_STATE_ERR_PREFIX}missing required key"));
    };
    let Some(private_vulnerability_reporting) = private_vulnerability_reporting else {
        return Err(format!("{REPO_STATE_ERR_PREFIX}missing required key"));
    };
    Ok(RepoStateSnapshot {
        has_discussions,
        private_vulnerability_reporting,
    })
}

fn load_repo_state_snapshot(repo_root: &Path) -> Result<RepoStateSnapshot, String> {
    let text = read_text(repo_root, "governance/repository-state.toml")
        .map_err(|_| format!("{REPO_STATE_ERR_PREFIX}unreadable"))?;
    parse_repo_state_snapshot(&text)
}

fn map_maturity_base_git_error(err: String) -> String {
    match err.as_str() {
        "invalid-git-rev" => "invalid-maturity-base-rev".to_owned(),
        "git-blob-not-utf8" => "maturity-base-unreadable".to_owned(),
        _ => err,
    }
}

fn read_maturity_base_file(repo_root: &Path, raw_path: &str) -> Result<String, String> {
    let resolved = resolve_confined_existing_path(repo_root, Path::new(raw_path), true, false)
        .map_err(|_| {
            "maturity-base-unreadable: path must be a regular file inside repository".to_owned()
        })?;
    fs::read_to_string(&resolved)
        .map_err(|_| "maturity-base-unreadable: failed to read file".to_owned())
}

static README_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_readme_atomically(repo_root: &Path, content: &str) -> Result<(), String> {
    write_readme_atomically_with_seq(repo_root, content, &README_WRITE_SEQ)
}

fn write_readme_atomically_with_seq(
    repo_root: &Path,
    content: &str,
    seq_counter: &AtomicU64,
) -> Result<(), String> {
    let target = resolve_confined_existing_path(repo_root, Path::new("README.md"), true, false)
        .map_err(|e| format!("write-readme-failed: {e}"))?;
    #[cfg(unix)]
    let orig_perms = fs::metadata(&target)
        .map_err(|e| format!("write-readme-failed: {e}"))?
        .permissions();
    let parent = target
        .parent()
        .ok_or_else(|| "write-readme-failed: missing-parent".to_owned())?;
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".README.md.xtask-tmp-{pid}-{seq}"));
        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            open_opts.mode(orig_perms.mode());
        }
        match open_opts.open(&tmp_path) {
            Ok(mut file) => {
                let mut guard = TempFileGuard::new(tmp_path.clone());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let actual_mode = file
                        .metadata()
                        .map_err(|e| format!("write-readme-failed: {e}"))?
                        .permissions()
                        .mode();
                    if actual_mode != orig_perms.mode() {
                        file.set_permissions(orig_perms.clone())
                            .map_err(|e| format!("write-readme-failed: {e}"))?;
                    }
                }
                file.write_all(content.as_bytes())
                    .map_err(|e| format!("write-readme-failed: {e}"))?;
                file.sync_all()
                    .map_err(|e| format!("write-readme-failed: {e}"))?;
                drop(file);
                fs::rename(&tmp_path, &target).map_err(|e| format!("write-readme-failed: {e}"))?;
                #[cfg(unix)]
                {
                    fs::File::open(parent)
                        .and_then(|dir| dir.sync_all())
                        .map_err(|e| format!("write-readme-failed: {e}"))?;
                }
                guard.disarm();
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("write-readme-failed: {err}")),
        }
    }
    Err("write-readme-failed: temp-path-exhausted".to_owned())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal entry point accepts pre-validated policy inputs to avoid duplicate parsing and subprocess work."
)]
fn execute_docs_status_with_inputs(
    repo_root: &Path,
    cargo_metadata_json: &str,
    hygiene_policy: &TextHygienePolicy,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    mode: DocsStatusMode,
    maturity_base: Option<&str>,
    maturity_base_rev: Option<&str>,
    require_release_evidence: bool,
) -> Result<(), String> {
    if maturity_base.is_some() && maturity_base_rev.is_some() {
        return Err("conflicting-maturity-base-flags".to_owned());
    }
    if matches!(mode, DocsStatusMode::Write) && require_release_evidence {
        return Err("require-release-evidence-requires-check".to_owned());
    }
    let root_cargo_toml = read_text(repo_root, "Cargo.toml")?;
    let crates_toml = read_text(repo_root, "governance/crates.toml")
        .map_err(|_| "crate-registry-invalid: governance/crates.toml: unreadable".to_owned())?;
    let labels_json = read_text(repo_root, ".github/labels.json")?;
    let changelog = read_text(repo_root, "CHANGELOG.md")?;
    let inventory_toml = read_text(repo_root, "governance/inventory.toml")?;
    let readme = read_text(repo_root, "README.md")?;

    let declared_labels = validate_labels_catalog(&labels_json, hygiene_policy)?;
    let declared_areas = extract_declared_area_suffixes(&declared_labels);
    let releases = parse_changelog_releases(&changelog);
    let released_versions: BTreeSet<String> = releases.iter().map(|r| r.version.clone()).collect();
    let product_token = extract_readme_product_token(&readme)?;

    let registry = parse_crate_registry(&crates_toml)?;
    validate_crate_registry_entries(
        &registry,
        &declared_areas,
        &released_versions,
        hygiene_policy,
        &product_token,
    )?;

    let member_order = parse_workspace_members_order(&root_cargo_toml)?;
    let metadata_members = parse_metadata_workspace_members(cargo_metadata_json)?;
    validate_registry_matches_workspace(&registry, &member_order, &metadata_members)?;

    if let Some(base_raw) = maturity_base {
        let base_toml = read_maturity_base_file(repo_root, base_raw)?;
        let base_registry = parse_crate_registry(&base_toml)?;
        validate_maturity_transitions(&base_registry, &registry, &changelog)?;
    } else if let Some(base_rev) = maturity_base_rev {
        let base_registry = match read_git_file_at_rev_optional(
            repo_root,
            base_rev,
            "governance/crates.toml",
            MAX_HYGIENE_FILE_BYTES,
        )
        .map_err(map_maturity_base_git_error)?
        {
            Some(base_toml) => parse_crate_registry(&base_toml)?,
            None => CrateRegistry { crates: Vec::new() },
        };
        validate_maturity_transitions(&base_registry, &registry, &changelog)?;
    }

    validate_adr_inventory(repo_root, &inventory_toml)?;

    let (repo_slug, rendered) = build_rendered_blocks(
        repo_root,
        &root_cargo_toml,
        &registry,
        &changelog,
        toolchain_channel,
        vet_exemption_count,
        require_release_evidence,
    )?;

    let rewritten = rewrite_generated_blocks(&readme, &rendered)?;
    let repo_state = load_repo_state_snapshot(repo_root)?;

    match mode {
        DocsStatusMode::Check => {
            if readme != rewritten {
                return Err("readme-generated-block-drift".to_owned());
            }
            validate_readme_name_isolation(&readme, hygiene_policy)?;
            validate_community_doc_links(repo_root, &repo_slug, None, repo_state)?;
            Ok(())
        }
        DocsStatusMode::Write => {
            validate_readme_name_isolation(&rewritten, hygiene_policy)?;
            validate_community_doc_links(repo_root, &repo_slug, Some(&rewritten), repo_state)?;
            write_readme_atomically(repo_root, &rewritten)
        }
    }
}

/// Validate crate registry, ADR inventory, README generated blocks, links, and name isolation
/// inside `policy-check`.
pub(crate) fn validate_docs_status(
    repo_root: &Path,
    cargo_metadata_json: &str,
    hygiene_policy: &TextHygienePolicy,
    toolchain_channel: &str,
    vet_exemption_count: usize,
    maturity_base: Option<&str>,
    maturity_base_rev: Option<&str>,
) -> Result<(), String> {
    execute_docs_status_with_inputs(
        repo_root,
        cargo_metadata_json,
        hygiene_policy,
        toolchain_channel,
        vet_exemption_count,
        DocsStatusMode::Check,
        maturity_base,
        maturity_base_rev,
        false,
    )
}

/// CLI entrypoint for `cargo xtask docs-status --check|--write`.
pub(crate) fn run_docs_status(
    repo_root: &Path,
    mode: DocsStatusMode,
    maturity_base: Option<&str>,
    maturity_base_rev: Option<&str>,
    require_release_evidence: bool,
) -> Result<(), String> {
    let toolchain_channel = validate_rust_toolchain_configs(repo_root)?;
    let cargo_metadata_json =
        crate::quality::read_workspace_cargo_metadata(repo_root, &toolchain_channel)?;
    let hygiene_policy = load_pinned_text_hygiene_rules(repo_root)?;
    let today_utc = current_utc_date()?;
    let exceptions_toml = read_text(repo_root, "governance/exceptions.toml")?;
    let identities_toml = read_text(repo_root, "governance/identities.toml")?;
    let vet_config_toml = read_text(repo_root, "supply-chain/config.toml")?;
    let validated_exceptions =
        validate_governance_exceptions(repo_root, &exceptions_toml, &identities_toml, today_utc)?;
    let vet_exemption_count =
        validate_supply_chain_vet_exemptions(&vet_config_toml, &validated_exceptions)?;
    execute_docs_status_with_inputs(
        repo_root,
        &cargo_metadata_json,
        &hygiene_policy,
        &toolchain_channel,
        vet_exemption_count,
        mode,
        maturity_base,
        maturity_base_rev,
        require_release_evidence,
    )
}

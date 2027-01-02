//! Deterministic `README.md` generated-block rendering, rewriting, and product-name isolation.

use std::collections::BTreeSet;

use crate::hygiene::{TextHygienePolicy, validate_text_neutrality_with_policy};

use super::evidence::{AssuranceEvidence, BadgeEvidence};
use super::registry::{
    CrateEntry, CrateRegistry, ReleaseHeading, contains_ascii_word_case_insensitive,
};

const REQUIRED_GENERATED_BLOCKS: [&str; 5] = [
    "badges",
    "release-status",
    "crate-table",
    "assurance",
    "releases",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RenderedBlocks {
    pub(crate) badges: String,
    pub(crate) release_status: String,
    pub(crate) crate_table: String,
    pub(crate) assurance: String,
    pub(crate) releases: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodeFenceState {
    pub(super) ch: u8,
    pub(super) len: usize,
}

pub(crate) fn parse_code_fence_open(line: &str) -> Option<CodeFenceState> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &line[leading_spaces..];
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = rest.bytes().take_while(|&b| b == first).count();
    if len < 3 {
        return None;
    }
    let info = &rest[len..];
    if first == b'`' && info.contains('`') {
        return None;
    }
    Some(CodeFenceState { ch: first, len })
}

pub(crate) fn is_code_fence_close(line: &str, open: CodeFenceState) -> bool {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return false;
    }
    let rest = &line[leading_spaces..];
    let len = rest.bytes().take_while(|&b| b == open.ch).count();
    len >= open.len && rest[len..].bytes().all(|b| b == b' ' || b == b'\t')
}

/// Update CommonMark fenced code block state for `line`.
/// Returns `true` when `line` opens, continues, or closes a fenced code block.
pub(crate) fn update_code_fence_state(state: &mut Option<CodeFenceState>, line: &str) -> bool {
    if let Some(open) = *state {
        if is_code_fence_close(line, open) {
            *state = None;
        }
        return true;
    }
    if let Some(open) = parse_code_fence_open(line) {
        *state = Some(open);
        return true;
    }
    false
}

pub(crate) fn format_natural_list(items: &[String]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].clone(),
        _ => {
            let head = &items[..items.len() - 1];
            format!("{} and {}", head.join(", "), items[items.len() - 1])
        }
    }
}

/// Render the `badges` generated block strictly from verified predicates.
pub(crate) fn render_badges_block(evidence: &BadgeEvidence) -> String {
    let mut lines = Vec::new();
    if evidence.has_ci_workflow {
        lines.push(format!(
            "[![CI](https://github.com/{slug}/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/{slug}/actions/workflows/ci.yml?query=branch%3Amain)",
            slug = evidence.repo_slug
        ));
    }
    if evidence.license_canonical {
        lines.push(
            "[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)"
                .to_owned(),
        );
    }
    lines.push(format!(
        "[![Rust {ch}](https://img.shields.io/badge/rust-{ch}-orange.svg)](rust-toolchain.toml)",
        ch = evidence.toolchain_channel
    ));
    lines.join("\n")
}

/// Render the `release-status` generated block from `CHANGELOG.md` release headings.
pub(crate) fn render_release_status_block(
    repo_slug: &str,
    latest_release: Option<&ReleaseHeading>,
) -> String {
    match latest_release {
        None => "**Status: pre-release.** No version has been published yet.".to_owned(),
        Some(release) => format!(
            "**Status: released.** Latest version: [`v{ver}`](https://github.com/{repo_slug}/releases/tag/v{ver}) ({date}).",
            ver = release.version,
            date = release.date
        ),
    }
}

/// Render the `crate-table` generated block in `Cargo.toml` member order, followed by any
/// declared crate limitations.
pub(crate) fn render_crate_table_block(registry: &CrateRegistry) -> String {
    let mut lines = Vec::with_capacity(registry.crates.len() + 2);
    lines.push("| Crate | Area | Role | Maturity | Since | Summary |".to_owned());
    lines.push("|---|---|---|---|---|---|".to_owned());
    for entry in &registry.crates {
        lines.push(format!(
            "| `{}` | {} | {} | {} | {} | {} |",
            entry.package, entry.area, entry.role, entry.maturity, entry.since, entry.summary
        ));
    }
    let with_limitations: Vec<&CrateEntry> = registry
        .crates
        .iter()
        .filter(|entry| !entry.limitations.is_empty())
        .collect();
    if !with_limitations.is_empty() {
        lines.push(String::new());
        lines.push("Declared crate limitations:".to_owned());
        for entry in with_limitations {
            lines.push(format!("- `{}`: {}", entry.package, entry.limitations));
        }
    }
    lines.join("\n")
}

/// Render the `assurance` generated block strictly from verified evidence predicates.
pub(crate) fn render_assurance_block(evidence: &AssuranceEvidence) -> String {
    let mut lines = Vec::new();
    if let Some(count) = evidence.kani_harness_count {
        lines.push(format!(
            "- {count} bounded Kani harnesses, checked in CI on every pull request and on `main`."
        ));
    }
    if let Some(floor) = evidence.decision_coverage_floor {
        lines.push(format!(
            "- Per-file line coverage of at least {floor} % for declared decision files."
        ));
    }
    if let Some(floor) = evidence.cli_coverage_floor {
        lines.push(format!(
            "- Per-file line coverage of at least {floor} % for the CLI surface."
        ));
    }
    if evidence.zero_survivor_mutation {
        lines.push(
            "- Zero surviving viable mutants on declared decision files; full-workspace mutation sweeps run on `main` and nightly."
                .to_owned(),
        );
    }
    if !evidence.postgres_majors.is_empty() {
        let joined = format_natural_list(&evidence.postgres_majors);
        lines.push(format!(
            "- PostgreSQL row-level-security conformance on majors {joined}."
        ));
    }
    if let Some(exemptions) = evidence.vet_exemption_count {
        let clause = match exemptions {
            0 => "all dependencies are audited with cargo-vet with zero exemptions.".to_owned(),
            1 => "dependencies are audited with cargo-vet, with 1 time-limited exemption listed in `supply-chain/config.toml`.".to_owned(),
            n => format!(
                "dependencies are audited with cargo-vet, with {n} time-limited exemptions listed in `supply-chain/config.toml`."
            ),
        };
        lines.push(format!(
            "- Dependency licenses must be satisfiable under Apache-2.0 (cargo-deny); {clause}"
        ));
    }
    lines.join("\n")
}

/// Render the `releases` generated block from `CHANGELOG.md` release headings.
pub(crate) fn render_releases_block(
    repo_slug: &str,
    latest_release: Option<&ReleaseHeading>,
) -> String {
    match latest_release {
        None => "No releases yet.".to_owned(),
        Some(release) => format!(
            concat!(
                "Latest release: [`v{ver}`](https://github.com/{repo_slug}/releases/tag/v{ver}) ({date}).\n",
                "\n",
                "Verify release archives against the signed workflow provenance:\n",
                "\n",
                "```sh\n",
                "gh attestation verify <archive> --repo {repo_slug} \\\n",
                "  --signer-workflow {repo_slug}/.github/workflows/release.yml\n",
                "```",
            ),
            ver = release.version,
            date = release.date,
            repo_slug = repo_slug,
        ),
    }
}

fn block_content<'a>(blocks: &'a RenderedBlocks, name: &str) -> Option<&'a str> {
    match name {
        "badges" => Some(&blocks.badges),
        "release-status" => Some(&blocks.release_status),
        "crate-table" => Some(&blocks.crate_table),
        "assurance" => Some(&blocks.assurance),
        "releases" => Some(&blocks.releases),
        _ => None,
    }
}

pub(crate) fn parse_begin_marker(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("<!-- BEGIN GENERATED: ")?;
    let inner = rest.strip_suffix(" -->")?;
    let (name, _meta) = inner.split_once(" (")?;
    if !inner.ends_with(')') || name.is_empty() {
        return None;
    }
    Some(name)
}

pub(crate) fn parse_end_marker(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("<!-- END GENERATED: ")?;
    let name = rest.strip_suffix(" -->")?;
    if name.is_empty() {
        return None;
    }
    Some(name)
}

/// Rewrite every `BEGIN/END GENERATED` block in `readme` deterministically.
///
/// Fails closed if any required block is missing, duplicated, unknown, unclosed, or contains CRLF.
/// Markers inside prose fenced code blocks are preserved verbatim.
pub(crate) fn rewrite_generated_blocks(
    readme: &str,
    blocks: &RenderedBlocks,
) -> Result<String, String> {
    if readme.contains('\r') || !readme.ends_with('\n') {
        return Err("readme-generated-block-drift".to_owned());
    }
    let mut out_lines: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut active_block: Option<String> = None;
    let mut fence_state: Option<CodeFenceState> = None;

    for line in readme.strip_suffix('\n').unwrap_or(readme).split('\n') {
        if let Some(current) = active_block.as_deref() {
            if let Some(end_name) = parse_end_marker(line) {
                if end_name != current {
                    return Err("readme-generated-block-drift".to_owned());
                }
                let rendered = block_content(blocks, current)
                    .ok_or_else(|| "readme-generated-block-drift".to_owned())?;
                if !rendered.is_empty() {
                    for rendered_line in rendered.split('\n') {
                        if rendered_line.ends_with(' ') || rendered_line.ends_with('\t') {
                            return Err("readme-generated-block-drift".to_owned());
                        }
                        out_lines.push(rendered_line.to_owned());
                    }
                }
                out_lines.push(line.to_owned());
                active_block = None;
            } else if parse_begin_marker(line).is_some() {
                return Err("readme-generated-block-drift".to_owned());
            }
            continue;
        }

        if update_code_fence_state(&mut fence_state, line) {
            out_lines.push(line.to_owned());
            continue;
        }
        if let Some(begin_name) = parse_begin_marker(line) {
            if block_content(blocks, begin_name).is_none() || !seen.insert(begin_name.to_owned()) {
                return Err("readme-generated-block-drift".to_owned());
            }
            out_lines.push(line.to_owned());
            active_block = Some(begin_name.to_owned());
            continue;
        }
        if parse_end_marker(line).is_some() {
            return Err("readme-generated-block-drift".to_owned());
        }
        out_lines.push(line.to_owned());
    }

    if active_block.is_some() {
        return Err("readme-generated-block-drift".to_owned());
    }
    for required in REQUIRED_GENERATED_BLOCKS {
        if !seen.contains(required) {
            return Err("readme-generated-block-drift".to_owned());
        }
    }

    let mut result = out_lines.join("\n");
    result.push('\n');
    Ok(result)
}

/// Extract the single-word product name from the first H1 heading of `README.md`.
pub(crate) fn extract_readme_product_token(readme: &str) -> Result<String, String> {
    for raw_line in readme.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(title) = trimmed.strip_prefix("# ") else {
            return Err("readme-name-isolation".to_owned());
        };
        let token = title.trim();
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("readme-name-isolation".to_owned());
        }
        return Ok(token.to_ascii_lowercase());
    }
    Err("readme-name-isolation".to_owned())
}

pub(super) fn strip_markdown_link_targets(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut paren_depth: usize = 0;
    let mut prev_was_rbracket = false;
    for ch in line.chars() {
        if paren_depth > 0 {
            if ch == '(' {
                paren_depth = paren_depth.saturating_add(1);
            } else if ch == ')' {
                paren_depth = paren_depth.saturating_sub(1);
                if paren_depth == 0 {
                    out.push(')');
                }
            }
        } else if prev_was_rbracket && ch == '(' {
            prev_was_rbracket = false;
            paren_depth = 1;
            out.push('(');
        } else {
            prev_was_rbracket = ch == ']';
            out.push(ch);
        }
    }
    out
}

/// Enforce product-name isolation and repository text hygiene on `README.md`.
pub(crate) fn validate_readme_name_isolation(
    readme: &str,
    hygiene_policy: &TextHygienePolicy,
) -> Result<(), String> {
    if readme.contains('\r') {
        return Err("readme-name-isolation".to_owned());
    }
    let product_token = extract_readme_product_token(readme)?;
    let mut saw_h1 = false;
    let mut in_generated = false;
    let mut fence_state: Option<CodeFenceState> = None;

    for line in readme.split('\n') {
        if in_generated {
            if parse_end_marker(line).is_some() {
                in_generated = false;
            }
            continue;
        }
        if update_code_fence_state(&mut fence_state, line) {
            continue;
        }
        if parse_begin_marker(line).is_some() {
            in_generated = true;
            continue;
        }
        let trimmed = line.trim_start();
        if !saw_h1 && trimmed.starts_with("# ") {
            saw_h1 = true;
            continue;
        }
        let prose_only = strip_markdown_link_targets(line);
        if contains_ascii_word_case_insensitive(&prose_only, &product_token) {
            return Err("readme-name-isolation".to_owned());
        }
    }

    validate_text_neutrality_with_policy(readme, hygiene_policy)
        .map_err(|_| "readme-name-isolation".to_owned())
}

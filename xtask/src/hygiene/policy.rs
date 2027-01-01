//! Hygiene policy schema, pinned rules loading, CODEOWNERS, cooldown, and glue checks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::budget::{
    HashMemo, MAX_HYGIENE_FILE_BYTES, is_lower_sha256_hex, read_regular_file_utf8_bounded,
    try_sha256_hex,
};
#[cfg(test)]
use super::markup::{
    decode_obfuscated_encodings_checked, strip_html_markup, strip_markdown_formatting,
};
use super::normalize::{canonical_hygiene_term, is_word_char, normalize_for_hygiene};
#[cfg(test)]
use super::normalize::{normalize_decoded_for_hygiene, normalize_for_hygiene_checked};

/// Maximum canonical normalized byte length allowed for a single plaintext `term` or
/// `numbered_prefix` rule entry, preventing oversized policy rules from inflating probe work.
pub(super) const MAX_CANONICAL_TERM_BYTES: usize = 128;

/// Maximum canonical whitespace-separated segment count allowed for a single plaintext `term`
/// rule entry.
pub(super) const MAX_CANONICAL_TERM_SEGMENTS: usize = 8;

/// Configurable text hygiene policy for repository files, commit metadata, and PR text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TextHygienePolicy {
    /// Forbidden terms matched with Unicode word boundaries and `-`/`_`/space equivalence.
    pub(crate) forbidden_terms: Vec<String>,
    /// SHA-256 digests of normalized forbidden single tokens or space-joined bi-grams.
    pub(crate) forbidden_term_sha256: BTreeSet<String>,
    /// SHA-256 digests of normalized forbidden letter-suffixed prefixes (`<prefix><sep>[a-z]`).
    pub(crate) lettered_prefix_sha256: BTreeSet<String>,
    /// Forbidden `<prefix>[ -_]?<digits>` numbered prefixes mapped to minimum digit count.
    pub(crate) numbered_prefixes: Vec<(String, usize)>,
    /// SHA-256 digests of normalized forbidden numbered prefixes mapped to minimum digit count.
    pub(crate) numbered_prefix_sha256: BTreeMap<String, usize>,
    /// Optional denominators for `<num>/<denom>`, `<num> of <denom>`, and `<num> out of <denom>` ratio markers.
    pub(crate) ratio_denominators: BTreeSet<u32>,
    /// Optional forbidden domain suffixes (supplied out-of-band via `--extra-rules-file`).
    pub(crate) forbidden_domains: BTreeSet<String>,
    /// Exact lowercase PascalCase segment sequences parsed from
    /// `technical_compound_exemption = <single-letter>+<seg2>[+<seg3>...]` (where the leading
    /// segment is a single lowercase ASCII letter and every subsequent segment has length `>= 2`
    /// of lowercase ASCII letters) and exempted from single-letter qualifier matching (for example
    /// `["b", "tree", "set"]` for `BTreeSet`).
    ///
    /// Narrowing-only subset-checked by [`Self::enforces_baseline`] and never widened by
    /// [`Self::merge`]. Intentionally applies strictly to exact cross-token single-line code
    /// contexts (`<prefix>: CStr`, `<prefix>: BTreeSet<String>`, `<prefix> -> CStr`,
    /// `<prefix>, BTreeSet<String>`), while glued intra-token compounds (`<prefix>BTreeSet`),
    /// `::` path segments (`<prefix>::CStr`), bare prose (`<prefix> CStr`), partial stems
    /// (`<prefix> B`, `<prefix> BTree`), and longer continuations (`BTreeSetHelper`) remain
    /// rejected.
    pub(crate) technical_compound_exemptions: BTreeSet<Vec<String>>,
}

impl TextHygienePolicy {
    /// Returns `true` when no public-neutrality rules are configured.
    pub(crate) fn is_empty(&self) -> bool {
        self.forbidden_terms.is_empty()
            && self.forbidden_term_sha256.is_empty()
            && self.lettered_prefix_sha256.is_empty()
            && self.numbered_prefixes.is_empty()
            && self.numbered_prefix_sha256.is_empty()
            && self.ratio_denominators.is_empty()
            && self.forbidden_domains.is_empty()
    }

    /// Verify that this policy is at least as strict as `baseline`.
    pub(crate) fn enforces_baseline(&self, baseline: &Self) -> Result<(), String> {
        for base_term in &baseline.forbidden_terms {
            let (canon_base, base_segments) = canonical_hygiene_term(base_term);
            let covered_plain = self
                .forbidden_terms
                .iter()
                .any(|t| canonical_hygiene_term(t).0 == canon_base);
            let canon_digest = try_sha256_hex(canon_base.as_bytes())
                .map_err(|_| "hygiene-rules-digest-failed".to_owned())?;
            let covered_hashed =
                base_segments <= 2 && self.forbidden_term_sha256.contains(&canon_digest);
            if !covered_plain && !covered_hashed {
                return Err("hygiene-rules-weakened".to_owned());
            }
        }
        if !baseline
            .forbidden_term_sha256
            .is_subset(&self.forbidden_term_sha256)
        {
            return Err("hygiene-rules-weakened".to_owned());
        }
        if !baseline
            .lettered_prefix_sha256
            .is_subset(&self.lettered_prefix_sha256)
        {
            return Err("hygiene-rules-weakened".to_owned());
        }
        for (base_prefix, base_min_digits) in &baseline.numbered_prefixes {
            let norm_base = normalize_for_hygiene(base_prefix);
            let norm_base = norm_base.trim();
            let covered_plain = self.numbered_prefixes.iter().any(|(p, d)| {
                normalize_for_hygiene(p).trim() == norm_base && *d <= *base_min_digits
            });
            let norm_digest = try_sha256_hex(norm_base.as_bytes())
                .map_err(|_| "hygiene-rules-digest-failed".to_owned())?;
            let covered_hashed = self
                .numbered_prefix_sha256
                .get(&norm_digest)
                .is_some_and(|&d| d <= *base_min_digits);
            if !covered_plain && !covered_hashed {
                return Err("hygiene-rules-weakened".to_owned());
            }
        }
        for (digest, &base_min_digits) in &baseline.numbered_prefix_sha256 {
            let Some(&actual_min_digits) = self.numbered_prefix_sha256.get(digest) else {
                return Err("hygiene-rules-weakened".to_owned());
            };
            if actual_min_digits > base_min_digits {
                return Err("hygiene-rules-weakened".to_owned());
            }
        }
        if !baseline
            .ratio_denominators
            .is_subset(&self.ratio_denominators)
        {
            return Err("hygiene-rules-weakened".to_owned());
        }
        if !baseline
            .forbidden_domains
            .is_subset(&self.forbidden_domains)
        {
            return Err("hygiene-rules-weakened".to_owned());
        }
        // Exemptions can only be narrowed (or kept equal), never widened beyond baseline.
        if !self
            .technical_compound_exemptions
            .is_subset(&baseline.technical_compound_exemptions)
        {
            return Err("hygiene-rules-weakened".to_owned());
        }
        Ok(())
    }

    /// Merge additive rules from an out-of-band policy without weakening existing baseline rules.
    ///
    /// `technical_compound_exemptions` is intentionally not extended by `extra` so out-of-band
    /// additive policies can never widen exemptions beyond the pinned baseline.
    pub(crate) fn merge(&mut self, extra: Self) {
        self.forbidden_terms.extend(extra.forbidden_terms);
        self.forbidden_term_sha256
            .extend(extra.forbidden_term_sha256);
        self.lettered_prefix_sha256
            .extend(extra.lettered_prefix_sha256);
        self.numbered_prefixes.extend(extra.numbered_prefixes);
        for (digest, digits) in extra.numbered_prefix_sha256 {
            self.numbered_prefix_sha256
                .entry(digest)
                .and_modify(|existing| *existing = (*existing).min(digits))
                .or_insert(digits);
        }
        self.ratio_denominators.extend(extra.ratio_denominators);
        self.forbidden_domains.extend(extra.forbidden_domains);
    }
}

/// Parse an external or pinned line-oriented hygiene rules file.
///
/// Supported directives:
/// - `term = <non-empty text>`
/// - `term_sha256 = <64 lowercase hex>`
/// - `lettered_prefix_sha256 = <64 lowercase hex>`
/// - `numbered_prefix = <prefix>:<min_digits>` (1..=6)
/// - `numbered_prefix_sha256 = <64 lowercase hex>:<min_digits>` (1..=6)
/// - `ratio_denominator = <positive u32>`
/// - `forbidden_domain = <domain.suffix>` (out-of-band private domain suffixes)
/// - `technical_compound_exemption = <single-letter>+<seg2>[+<seg3>...]` (exact lowercase ASCII
///   complete-token PascalCase segment sequences where every segment after the first has length
///   `>= 2`, exempted from single-letter qualifier matching in exact single-line code contexts)
///
/// Fails closed if the resulting policy has no active rules.
pub(crate) fn parse_text_hygiene_rules(raw: &str) -> Result<TextHygienePolicy, String> {
    let mut policy = TextHygienePolicy::default();
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            return Err("invalid-hygiene-rules".to_owned());
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if val.is_empty() {
            return Err("invalid-hygiene-rules".to_owned());
        }
        match key {
            "term" => {
                let (canon, seg_count) = canonical_hygiene_term(val);
                if seg_count == 0
                    || seg_count > MAX_CANONICAL_TERM_SEGMENTS
                    || canon.len() > MAX_CANONICAL_TERM_BYTES
                {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy.forbidden_terms.push(val.to_owned());
            }
            "term_sha256" => {
                if !is_lower_sha256_hex(val) {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy.forbidden_term_sha256.insert(val.to_owned());
            }
            "lettered_prefix_sha256" => {
                if !is_lower_sha256_hex(val) {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy.lettered_prefix_sha256.insert(val.to_owned());
            }
            "numbered_prefix" => {
                let Some((prefix, digits_raw)) = val.split_once(':') else {
                    return Err("invalid-hygiene-rules".to_owned());
                };
                let prefix = prefix.trim();
                let norm_prefix = normalize_for_hygiene(prefix);
                let min_digits = digits_raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid-hygiene-rules".to_owned())?;
                if norm_prefix.trim().is_empty()
                    || norm_prefix.trim().len() > MAX_CANONICAL_TERM_BYTES
                    || !(1..=6).contains(&min_digits)
                {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy
                    .numbered_prefixes
                    .push((prefix.to_owned(), min_digits));
            }
            "numbered_prefix_sha256" => {
                let Some((digest, digits_raw)) = val.split_once(':') else {
                    return Err("invalid-hygiene-rules".to_owned());
                };
                let digest = digest.trim();
                let min_digits = digits_raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid-hygiene-rules".to_owned())?;
                if !is_lower_sha256_hex(digest) || !(1..=6).contains(&min_digits) {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy
                    .numbered_prefix_sha256
                    .entry(digest.to_owned())
                    .and_modify(|existing| *existing = (*existing).min(min_digits))
                    .or_insert(min_digits);
            }
            "ratio_denominator" => {
                let denom = val
                    .parse::<u32>()
                    .map_err(|_| "invalid-hygiene-rules".to_owned())?;
                if denom == 0 {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy.ratio_denominators.insert(denom);
            }
            "forbidden_domain" => {
                let norm = normalize_for_hygiene(val);
                let norm = norm.trim();
                if norm.is_empty()
                    || !norm.contains('.')
                    || norm.starts_with('.')
                    || norm.ends_with('.')
                    || !norm.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                    })
                {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy.forbidden_domains.insert(norm.to_owned());
            }
            "technical_compound_exemption" => {
                let segments: Vec<String> = val.split('+').map(str::to_owned).collect();
                if segments.len() < 2
                    || segments[0].len() != 1
                    || !segments[1..].iter().all(|seg| seg.len() >= 2)
                    || !segments
                        .iter()
                        .all(|seg| seg.bytes().all(|b| b.is_ascii_lowercase()))
                {
                    return Err("invalid-hygiene-rules".to_owned());
                }
                policy.technical_compound_exemptions.insert(segments);
            }
            _ => return Err("invalid-hygiene-rules".to_owned()),
        }
    }
    if policy.is_empty() {
        return Err("empty-hygiene-rules".to_owned());
    }
    Ok(policy)
}

/// Default pinned hygiene rules file relative to the repository root.
pub(crate) const DEFAULT_RULES_REL_PATH: &str = "ci/hygiene-rules.toml";

/// Expected SHA-256 digest of LF-normalized `ci/hygiene-rules.toml` (local drift check;
/// authoritative out-of-band PR enforcement is the target responsibility of `munio/gatekeeper`).
pub(crate) const PINNED_HYGIENE_RULES_SHA256: &str =
    "e9879b477552e601fead8560f2b1a3ffd1bb73a53702aa010efa4a31a12f8b03";

pub(super) const PINNED_HYGIENE_RULES_RAW: &str = include_str!("../../../ci/hygiene-rules.toml");

pub(super) fn normalized_rules_sha256(raw: &str) -> Result<String, String> {
    let lf = raw.replace("\r\n", "\n");
    try_sha256_hex(lf.as_bytes()).map_err(|_| "hygiene-rules-digest-failed".to_owned())
}

/// Parse and verify the compiled-in pinned baseline hygiene policy.
pub(crate) fn pinned_baseline_policy() -> Result<TextHygienePolicy, String> {
    if normalized_rules_sha256(PINNED_HYGIENE_RULES_RAW)? != PINNED_HYGIENE_RULES_SHA256 {
        return Err("hygiene-rules-digest-mismatch".to_owned());
    }
    parse_text_hygiene_rules(PINNED_HYGIENE_RULES_RAW)
}

/// Load a [`TextHygienePolicy`] from disk with bounded regular-file UTF-8 I/O.
pub(crate) fn load_text_hygiene_rules(path: &Path) -> Result<TextHygienePolicy, String> {
    let raw = read_regular_file_utf8_bounded(path, MAX_HYGIENE_FILE_BYTES)?;
    parse_text_hygiene_rules(&raw)
}

/// Load and verify the repository's pinned `ci/hygiene-rules.toml` against
/// [`PINNED_HYGIENE_RULES_SHA256`] using bounded regular-file UTF-8 I/O.
pub(crate) fn load_pinned_text_hygiene_rules(
    repo_root: &Path,
) -> Result<TextHygienePolicy, String> {
    let raw = read_regular_file_utf8_bounded(
        &repo_root.join(DEFAULT_RULES_REL_PATH),
        MAX_HYGIENE_FILE_BYTES,
    )?;
    if normalized_rules_sha256(&raw)? != PINNED_HYGIENE_RULES_SHA256 {
        return Err("hygiene-rules-digest-mismatch".to_owned());
    }
    let policy = parse_text_hygiene_rules(&raw)?;
    let baseline = pinned_baseline_policy()?;
    policy.enforces_baseline(&baseline)?;
    Ok(policy)
}

/// Load an explicit `--rules-file` policy and enforce that it does not weaken the pinned baseline.
pub(crate) fn load_enforced_text_hygiene_rules(path: &Path) -> Result<TextHygienePolicy, String> {
    let policy = load_text_hygiene_rules(path)?;
    let baseline = pinned_baseline_policy()?;
    policy.enforces_baseline(&baseline)?;
    Ok(policy)
}

/// Canonical Cargo cooldown string for a positive number of days.
pub(crate) fn canonical_cooldown_duration(days: u64) -> Option<String> {
    match days {
        0 => None,
        1 => Some("1 day".to_owned()),
        n => Some(format!("{n} days")),
    }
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
    use crate::toml_doc::{TomlValue, parse_toml_document};

    let gates_doc = parse_toml_document(gates_toml).map_err(|_| "invalid-gates-toml".to_owned())?;
    let Some(TomlValue::Table(dep_updates)) = gates_doc.get("dependency_updates") else {
        return Err("dependency-cooldown-projection-mismatch".to_owned());
    };
    let Some(TomlValue::Integer(raw_days)) = dep_updates.get("minimum_publish_age_days") else {
        return Err("dependency-cooldown-projection-mismatch".to_owned());
    };
    let days = u64::try_from(*raw_days)
        .map_err(|_| "dependency-cooldown-projection-mismatch".to_owned())?;
    let expected = canonical_cooldown_duration(days)
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;

    let cfg_doc = parse_toml_document(cargo_config_toml)
        .map_err(|_| "invalid-cargo-config-toml".to_owned())?;
    let Some(TomlValue::Table(registry)) = cfg_doc.get("registry") else {
        return Err("dependency-cooldown-projection-mismatch".to_owned());
    };
    let Some(TomlValue::String(actual)) = registry.get("global-min-publish-age") else {
        return Err("dependency-cooldown-projection-mismatch".to_owned());
    };
    if *actual == expected {
        Ok(())
    } else {
        Err("dependency-cooldown-projection-mismatch".to_owned())
    }
}

/// Parse `[coverage.xtask_glue].paths` from `ci/gates.toml` using the shared strict TOML parser.
pub(crate) fn parse_xtask_glue_paths(gates_toml: &str) -> Result<Vec<String>, String> {
    use crate::toml_doc::{TomlValue, parse_toml_document};

    let doc = parse_toml_document(gates_toml)
        .map_err(|err| format!("invalid-xtask-glue-paths: {err}"))?;
    let Some(TomlValue::Table(coverage)) = doc.get("coverage") else {
        return Err("missing-xtask-glue-paths".to_owned());
    };
    let Some(TomlValue::Table(xtask_glue)) = coverage.get("xtask_glue") else {
        return Err("missing-xtask-glue-paths".to_owned());
    };
    let Some(paths_val) = xtask_glue.get("paths") else {
        return Err("missing-xtask-glue-paths".to_owned());
    };
    let TomlValue::Array(items) = paths_val else {
        return Err("invalid-xtask-glue-paths: expected string array".to_owned());
    };
    let mut paths = Vec::with_capacity(items.len());
    for item in items {
        let TomlValue::String(s) = item else {
            return Err("invalid-xtask-glue-paths: non-string path entry".to_owned());
        };
        paths.push(s.clone());
    }
    if paths.is_empty() {
        return Err("missing-xtask-glue-paths".to_owned());
    }
    Ok(paths)
}

fn is_valid_codeowners_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.starts_with('!')
        && pattern
            .chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && c != '#')
}

fn is_valid_github_user_or_org(part: &str) -> bool {
    let bytes = part.as_bytes();
    bytes.len() <= 39
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !part.contains("--")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn is_valid_github_team_slug(part: &str) -> bool {
    let bytes = part.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
}

fn is_valid_codeowners_email(owner: &str) -> bool {
    let Some((local, domain)) = owner.split_once('@') else {
        return false;
    };
    if local.is_empty() {
        return false;
    }
    let local_ok = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'));
    let mut label_count = 0usize;
    let domain_ok = domain.split('.').all(|label| {
        label_count += 1;
        let bytes = label.as_bytes();
        bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    });
    local_ok && domain_ok && label_count >= 2
}

fn is_valid_codeowners_owner(owner: &str) -> bool {
    if let Some(rest) = owner.strip_prefix('@') {
        match rest.split_once('/') {
            Some((org, team)) => {
                is_valid_github_user_or_org(org) && is_valid_github_team_slug(team)
            }
            None => is_valid_github_user_or_org(rest),
        }
    } else {
        is_valid_codeowners_email(owner)
    }
}

/// Deterministically render `.github/CODEOWNERS` from `governance/ownership.toml`.
pub(crate) fn render_codeowners(ownership_toml: &str) -> Result<String, String> {
    use crate::toml_doc::{TomlValue, parse_toml_document};

    let doc = parse_toml_document(ownership_toml)
        .map_err(|_| "codeowners-invalid-default-handle".to_owned())?;
    let Some(TomlValue::Table(default_tbl)) = doc.get("default") else {
        return Err("codeowners-missing-default-handle".to_owned());
    };
    let default_handle = match default_tbl.get("github_handle") {
        None => return Err("codeowners-missing-default-handle".to_owned()),
        Some(TomlValue::String(h)) if is_valid_codeowners_owner(h) => h,
        Some(_) => return Err("codeowners-invalid-default-handle".to_owned()),
    };

    let mut lines = vec![
        "# GENERATED from governance/ownership.toml — do not edit manually.".to_owned(),
        format!("* {default_handle}"),
    ];

    if let Some(paths_val) = doc.get("paths") {
        let TomlValue::Array(paths) = paths_val else {
            return Err("codeowners-invalid-path-value".to_owned());
        };
        for entry_val in paths {
            let TomlValue::Table(entry) = entry_val else {
                return Err("codeowners-invalid-path-value".to_owned());
            };
            let pattern = match entry.get("pattern") {
                None => return Err("codeowners-incomplete-path-entry".to_owned()),
                Some(TomlValue::String(s)) if is_valid_codeowners_pattern(s) => s,
                Some(_) => return Err("codeowners-invalid-path-value".to_owned()),
            };
            let handle = match entry.get("github_handle") {
                None => return Err("codeowners-incomplete-path-entry".to_owned()),
                Some(TomlValue::String(s)) if is_valid_codeowners_owner(s) => s,
                Some(_) => return Err("codeowners-invalid-path-value".to_owned()),
            };
            lines.push(format!("{pattern} {handle}"));
        }
    }
    Ok(lines.join("\n"))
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

pub(super) fn is_hostname_right_boundary(tail: &str) -> bool {
    let mut chars = tail.chars();
    match chars.next() {
        None => true,
        Some('.') => chars.next().is_none_or(|c| !is_word_char(c) && c != '-'),
        Some(c) => !is_word_char(c) && c != '-',
    }
}

pub(super) fn contains_domain_suffix_checked(
    norm: &str,
    domain: &str,
    memo: &mut HashMemo,
) -> Result<bool, String> {
    if domain.is_empty() {
        return Ok(false);
    }
    memo.charge_cached_probes(1)?;
    let mut search_from = 0;
    for _ in 0..norm.len() {
        let Some(rel) = norm[search_from..].find(domain) else {
            break;
        };
        memo.charge_cached_probes(1)?;
        let start = search_from + rel;
        let end = start + domain.len();
        let before_ok = norm[..start]
            .chars()
            .next_back()
            .is_none_or(|c| c == '.' || !is_word_char(c));
        let after_ok = is_hostname_right_boundary(&norm[end..]);
        if before_ok && after_ok {
            return Ok(true);
        }
        search_from = start + 1;
    }
    Ok(false)
}

pub(super) fn contains_reserved_internal_hostname(norm: &str) -> bool {
    const RESERVED_SUFFIXES: [(&str, usize); 2] = [(".internal", 2), (".cluster.local", 1)];
    for (suffix, min_labels) in RESERVED_SUFFIXES {
        for (dot_pos, _) in norm.match_indices(suffix) {
            let end = dot_pos + suffix.len();
            let after = &norm[end..];
            if is_hostname_right_boundary(after) {
                let mut host_start = dot_pos;
                for (idx, ch) in norm[..dot_pos].char_indices().rev() {
                    if ch.is_alphanumeric() || ch == '-' || ch == '.' {
                        host_start = idx;
                    } else {
                        break;
                    }
                }
                let host_prefix = &norm[host_start..dot_pos];
                let labels: Vec<&str> = host_prefix
                    .split('.')
                    .filter(|label| !label.is_empty())
                    .collect();
                if !labels.is_empty() {
                    let before = &norm[..host_start];
                    let preceded_by_scheme = before.ends_with("://");
                    let preceded_by_scheme_rel = before.strip_suffix("//").is_some_and(|head| {
                        head.chars().next_back().is_none_or(|c| !is_word_char(c))
                    });
                    let preceded_by_userinfo = before.strip_suffix('@').is_some_and(|head| {
                        head.chars().next_back().is_some_and(|c| !c.is_whitespace())
                    });
                    let followed_by_port = after.strip_prefix(':').is_some_and(|rest| {
                        rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
                    });
                    if labels.len() >= min_labels
                        || preceded_by_scheme
                        || preceded_by_scheme_rel
                        || preceded_by_userinfo
                        || followed_by_port
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Reject any internal private-network endpoint in repository files (case-insensitive).
///
/// Matches ICANN-reserved `.internal` multi-label hostnames and authority/URL hosts generically
/// without embedding any private zone literal in public source. Additional private domain
/// suffixes may be supplied out-of-band via `forbidden_domain = ...` in `--extra-rules-file`.
#[cfg(test)]
pub(crate) fn validate_no_internal_endpoints(content: &str) -> Result<(), String> {
    let decoded = decode_obfuscated_encodings_checked(content)?;
    let norm = normalize_decoded_for_hygiene(&decoded);
    if contains_reserved_internal_hostname(&norm) {
        return Err("forbidden-internal-endpoint".to_owned());
    }
    let (stripped, html_changed) = strip_html_markup(&decoded)?;
    let md_source = if html_changed {
        let stripped_norm = normalize_for_hygiene_checked(&stripped)?;
        if contains_reserved_internal_hostname(&stripped_norm) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
        stripped.as_str()
    } else {
        decoded.as_str()
    };
    let (md_stripped, md_changed) = strip_markdown_formatting(md_source);
    if md_changed {
        let md_norm = normalize_for_hygiene_checked(&md_stripped)?;
        if contains_reserved_internal_hostname(&md_norm) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
    }
    Ok(())
}

/// Enforce ADR-0006 glue ownership: declared `[coverage.xtask_glue]` files must not own
/// policy, confinement, compatibility, or CLI parsing/validation decisions in production code.
pub(crate) fn validate_glue_ownership(glue_src: &str) -> Result<(), String> {
    const FORBIDDEN_DECISION_TOKENS: [&str; 17] = [
        "deprecated-ban-package-spec",
        "dependency-cooldown-projection-mismatch",
        "mutually-exclusive-signer-flags",
        "unmapped-governance-role",
        "invalid-mutant-shard",
        "conflicting-hygiene-modes",
        "as-of-unix-requires-schema-only",
        "invalid-as-of-unix",
        "missing-expected-commit",
        "conflicting-evidence-input",
        "deps-update-requires-plan-flag",
        "resolves outside repository root",
        "changed concurrently during open",
        "traverses symlink",
        "has non-directory parent",
        "is not a regular file",
        "unsupported llvm version",
    ];
    const FORBIDDEN_DECISION_FN_PREFIXES: [&str; 7] = [
        "fn parse_",
        "fn validate_",
        "fn verify_",
        "fn check_",
        "fn classify_",
        "fn eval_",
        "fn enforce_",
    ];
    let (_total_lines, test_only_lines) =
        crate::evidence::classify_test_only_rust_lines(glue_src, "<glue>")
            .map_err(|_| "hygiene-glue-ownership-violation".to_owned())?;
    for (idx, raw_line) in glue_src.lines().enumerate() {
        let line_no = (idx + 1) as u64;
        if test_only_lines.contains(&line_no) {
            continue;
        }
        if FORBIDDEN_DECISION_TOKENS
            .iter()
            .any(|token| raw_line.contains(token))
        {
            return Err("hygiene-glue-ownership-violation".to_owned());
        }
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if FORBIDDEN_DECISION_FN_PREFIXES
            .iter()
            .any(|prefix| trimmed.contains(prefix))
        {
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

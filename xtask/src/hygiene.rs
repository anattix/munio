//! Repository hygiene and projection consistency checks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Maximum stderr bytes collected from a single bounded Git subprocess (1 MiB).
const MAX_GIT_STDERR_BYTES: usize = 1024 * 1024;

/// Default wall-clock timeout for a single bounded Git subprocess.
const DEFAULT_GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum single file or stdin payload size scanned by hygiene checks (4 MiB).
pub(crate) const MAX_HYGIENE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum aggregate bytes scanned across a repository tree (64 MiB).
pub(crate) const MAX_HYGIENE_AGGREGATE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum distinct candidate digests retained in a single scan's hash memoization table.
const MAX_HASH_MEMO_ENTRIES: usize = 16_384;

/// Maximum uncached SHA-256 digest computations permitted in a single scan before failing closed.
const MAX_HASH_OPS_PER_SCAN: usize = 262_144;

/// Read at most `max_bytes` from `reader`, failing closed with `"oversized-hygiene-input"`
/// if more than `max_bytes` are available (immune to TOCTOU file growth).
pub(crate) fn read_bounded<R: std::io::Read>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("io-error: {e}"))?;
    if buf.len() > max_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    Ok(buf)
}

/// Open `path` and read at most `max_bytes`, failing closed on oversized files.
pub(crate) fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("io-error: {e}"))?;
    read_bounded(file, max_bytes)
}

struct HashMemo {
    cache: HashMap<String, [u8; 32]>,
    max_entries: usize,
    max_hash_ops: usize,
    hash_ops: usize,
    budget_exceeded: bool,
    hits: usize,
}

impl HashMemo {
    fn new() -> Self {
        Self::with_limits(MAX_HASH_MEMO_ENTRIES, MAX_HASH_OPS_PER_SCAN)
    }

    fn with_limits(max_entries: usize, max_hash_ops: usize) -> Self {
        Self {
            cache: HashMap::new(),
            max_entries,
            max_hash_ops,
            hash_ops: 0,
            budget_exceeded: false,
            hits: 0,
        }
    }

    fn lookup_or_hash(&mut self, term: &str) -> Option<[u8; 32]> {
        if self.budget_exceeded {
            return None;
        }
        if let Some(&digest) = self.cache.get(term) {
            self.hits += 1;
            return Some(digest);
        }
        if self.hash_ops >= self.max_hash_ops {
            self.budget_exceeded = true;
            return None;
        }
        self.hash_ops += 1;
        let digest = sha256_bytes(term.as_bytes());
        if self.cache.len() < self.max_entries {
            self.cache.insert(term.to_owned(), digest);
        }
        Some(digest)
    }

    fn contains_hash(&mut self, term: &str, hashes: &HashSet<[u8; 32]>) -> bool {
        self.lookup_or_hash(term)
            .is_some_and(|digest| hashes.contains(&digest))
    }

    fn get_prefix(&mut self, term: &str, prefixes: &HashMap<[u8; 32], usize>) -> Option<usize> {
        self.lookup_or_hash(term)
            .and_then(|digest| prefixes.get(&digest).copied())
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 32 raw digest bytes.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    *munio_crypto::digest::sha256(data).as_bytes()
}

fn hex_to_sha256_bytes(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        out[idx] = parse_hex_byte(chunk)?;
    }
    Some(out)
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 64 lowercase hexadecimal characters,
/// delegating to the shared workspace implementation in `munio-crypto`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    munio_crypto::digest::sha256(data).to_hex()
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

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
            let norm_base = normalize_for_hygiene(base_term);
            let norm_base = norm_base.trim();
            let covered_plain = self
                .forbidden_terms
                .iter()
                .any(|t| normalize_for_hygiene(t).trim() == norm_base);
            let covered_hashed = self
                .forbidden_term_sha256
                .contains(&sha256_hex(norm_base.as_bytes()));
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
            let covered_hashed = self
                .numbered_prefix_sha256
                .get(&sha256_hex(norm_base.as_bytes()))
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
        Ok(())
    }

    /// Merge additive rules from an out-of-band policy without weakening existing baseline rules.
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
            "term" => policy.forbidden_terms.push(val.to_owned()),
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
                let min_digits = digits_raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid-hygiene-rules".to_owned())?;
                if prefix.is_empty() || !(1..=6).contains(&min_digits) {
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
                    .insert(digest.to_owned(), min_digits);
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
    "88155293cc719046f407d9a5894331890cc451ff7f9d9eaf781b6bab9e99cf1b";

const PINNED_HYGIENE_RULES_RAW: &str = include_str!("../../ci/hygiene-rules.toml");

fn normalized_rules_sha256(raw: &str) -> String {
    let lf = raw.replace("\r\n", "\n");
    sha256_hex(lf.as_bytes())
}

/// Parse and verify the compiled-in pinned baseline hygiene policy.
pub(crate) fn pinned_baseline_policy() -> Result<TextHygienePolicy, String> {
    if normalized_rules_sha256(PINNED_HYGIENE_RULES_RAW) != PINNED_HYGIENE_RULES_SHA256 {
        return Err("hygiene-rules-digest-mismatch".to_owned());
    }
    parse_text_hygiene_rules(PINNED_HYGIENE_RULES_RAW)
}

/// Load a [`TextHygienePolicy`] from disk.
pub(crate) fn load_text_hygiene_rules(path: &Path) -> Result<TextHygienePolicy, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("io-error: {e}"))?;
    parse_text_hygiene_rules(&raw)
}

/// Load and verify the repository's pinned `ci/hygiene-rules.toml` against
/// [`PINNED_HYGIENE_RULES_SHA256`].
pub(crate) fn load_pinned_text_hygiene_rules(
    repo_root: &Path,
) -> Result<TextHygienePolicy, String> {
    let raw = fs::read_to_string(repo_root.join(DEFAULT_RULES_REL_PATH))
        .map_err(|e| format!("io-error: {e}"))?;
    if normalized_rules_sha256(&raw) != PINNED_HYGIENE_RULES_SHA256 {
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

/// Extract a TOML value for `key` within a specific `[section]` header.
pub(crate) fn find_toml_value<'a>(toml_text: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut current_section = "";
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = inner.trim();
            continue;
        }
        if current_section == section
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            return Some(rhs.trim());
        }
    }
    None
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
    let days_raw = find_toml_value(gates_toml, "dependency_updates", "minimum_publish_age_days")
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    let days = days_raw
        .parse::<u64>()
        .map_err(|_| "dependency-cooldown-projection-mismatch".to_owned())?;
    let expected = canonical_cooldown_duration(days)
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    let actual_raw = find_toml_value(cargo_config_toml, "registry", "global-min-publish-age")
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    let actual = unquote_toml_string(actual_raw)
        .ok_or_else(|| "dependency-cooldown-projection-mismatch".to_owned())?;
    if actual == expected {
        Ok(())
    } else {
        Err("dependency-cooldown-projection-mismatch".to_owned())
    }
}

/// Deterministically render `.github/CODEOWNERS` from `governance/ownership.toml`.
pub(crate) fn render_codeowners(ownership_toml: &str) -> Result<String, String> {
    let default_handle_raw = find_toml_value(ownership_toml, "default", "github_handle")
        .ok_or_else(|| "codeowners-missing-default-handle".to_owned())?;
    let default_handle = unquote_toml_string(default_handle_raw)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "codeowners-invalid-default-handle".to_owned())?;

    let mut lines = vec![
        "# GENERATED from governance/ownership.toml — do not edit manually.".to_owned(),
        format!("* {default_handle}"),
    ];

    let mut in_path = false;
    let mut current_pattern: Option<String> = None;
    let mut current_handle: Option<String> = None;

    for raw_line in ownership_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[paths]]" {
            flush_path_entry(
                &mut lines,
                in_path,
                current_pattern.take(),
                current_handle.take(),
            )?;
            in_path = true;
            continue;
        }
        if line
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some()
        {
            flush_path_entry(
                &mut lines,
                in_path,
                current_pattern.take(),
                current_handle.take(),
            )?;
            in_path = false;
            continue;
        }
        if in_path && let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim();
            let val = unquote_toml_string(rhs.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "codeowners-invalid-path-value".to_owned())?;
            if key == "pattern" {
                current_pattern = Some(val.to_owned());
            } else if key == "github_handle" {
                current_handle = Some(val.to_owned());
            }
        }
    }
    flush_path_entry(&mut lines, in_path, current_pattern, current_handle)?;
    Ok(lines.join("\n"))
}

fn flush_path_entry(
    lines: &mut Vec<String>,
    in_path: bool,
    pattern: Option<String>,
    handle: Option<String>,
) -> Result<(), String> {
    if !in_path {
        return Ok(());
    }
    match (pattern, handle) {
        (Some(p), Some(h)) => {
            lines.push(format!("{p} {h}"));
            Ok(())
        }
        _ => Err("codeowners-incomplete-path-entry".to_owned()),
    }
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

fn is_hostname_right_boundary(tail: &str) -> bool {
    let mut chars = tail.chars();
    match chars.next() {
        None => true,
        Some('.') => chars.next().is_none_or(|c| !is_word_char(c) && c != '-'),
        Some(c) => !is_word_char(c) && c != '-',
    }
}

fn contains_domain_suffix(norm: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    let mut search_from = 0;
    for _ in 0..norm.len() {
        let Some(rel) = norm[search_from..].find(domain) else {
            break;
        };
        let start = search_from + rel;
        let end = start + domain.len();
        let before_ok = norm[..start]
            .chars()
            .next_back()
            .is_none_or(|c| c == '.' || !is_word_char(c));
        let after_ok = is_hostname_right_boundary(&norm[end..]);
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

fn contains_reserved_internal_hostname(norm: &str) -> bool {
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

fn fold_confusable_latin(ch: char) -> char {
    match ch {
        // Cyrillic lowercase homoglyphs
        '\u{0430}' => 'a',
        '\u{0432}' => 'b',
        '\u{0441}' | '\u{04AB}' => 'c',
        '\u{0435}' | '\u{0451}' | '\u{0454}' | '\u{04BD}' | '\u{04BF}' => 'e',
        '\u{043D}' | '\u{04BB}' => 'h',
        '\u{0456}' | '\u{0457}' => 'i',
        '\u{0458}' => 'j',
        '\u{043A}' => 'k',
        '\u{04C0}' | '\u{04CF}' => 'l',
        '\u{043C}' => 'm',
        '\u{043E}' => 'o',
        '\u{0440}' => 'p',
        '\u{051B}' => 'q',
        '\u{0455}' => 's',
        '\u{0442}' => 't',
        '\u{051D}' => 'w',
        '\u{0445}' => 'x',
        '\u{0443}' | '\u{04AF}' => 'y',
        // Greek lowercase homoglyphs (including lunate sigma U+03F2 / U+03F9)
        '\u{03B1}' => 'a',
        '\u{03B2}' => 'b',
        '\u{03F2}' | '\u{03F9}' => 'c',
        '\u{03B5}' => 'e',
        '\u{03B6}' => 'z',
        '\u{03B7}' => 'h',
        '\u{03B9}' => 'i',
        '\u{03BA}' => 'k',
        '\u{03BC}' => 'm',
        '\u{03BD}' => 'n',
        '\u{03BF}' => 'o',
        '\u{03C1}' => 'p',
        '\u{03C4}' => 't',
        '\u{03C5}' => 'y',
        '\u{03C7}' => 'x',
        // Latin IPA, small-capital, modifier letters, Cherokee Supplement, and Armenian confusables
        '\u{0251}' | '\u{1D00}' | '\u{1D2C}' | '\u{1D43}' | '\u{AB7A}' => 'a',
        '\u{0299}' | '\u{13FC}' | '\u{1D2E}' | '\u{1D47}' => 'b',
        '\u{1D04}' | '\u{1D9C}' | '\u{ABAF}' => 'c',
        '\u{1D05}' | '\u{1D30}' | '\u{1D48}' | '\u{AB70}' => 'd',
        '\u{025B}' | '\u{1D07}' | '\u{1D31}' | '\u{1D49}' | '\u{AB7C}' => 'e',
        '\u{1DA0}' | '\u{A730}' => 'f',
        '\u{0261}' | '\u{0262}' | '\u{1D33}' | '\u{1D4D}' => 'g',
        '\u{029C}' | '\u{02B0}' | '\u{0570}' | '\u{1D34}' | '\u{AB8B}' => 'h',
        '\u{0269}' | '\u{026A}' | '\u{1D35}' | '\u{2071}' | '\u{AB96}' => 'i',
        '\u{0237}' | '\u{02B2}' | '\u{1D0A}' | '\u{1D36}' => 'j',
        '\u{1D0B}' | '\u{1D37}' | '\u{1D4F}' => 'k',
        '\u{029F}' | '\u{02E1}' | '\u{1D38}' => 'l',
        '\u{1D0D}' | '\u{1D39}' | '\u{1D50}' => 'm',
        '\u{0274}' | '\u{0578}' | '\u{1D3A}' | '\u{207F}' => 'n',
        '\u{0275}' | '\u{0585}' | '\u{1D0F}' | '\u{1D3C}' | '\u{1D52}' => 'o',
        '\u{1D18}' | '\u{1D3E}' | '\u{1D56}' => 'p',
        '\u{A7AF}' => 'q',
        '\u{027E}' | '\u{0280}' | '\u{02B3}' | '\u{1D3F}' => 'r',
        '\u{02E2}' | '\u{A731}' => 's',
        '\u{1D1B}' | '\u{1D40}' | '\u{1D57}' => 't',
        '\u{028A}' | '\u{057D}' | '\u{1D1C}' | '\u{1D41}' | '\u{1D58}' => 'u',
        '\u{028B}' | '\u{1D20}' | '\u{1D5B}' | '\u{ABA9}' => 'v',
        '\u{02B7}' | '\u{1D21}' | '\u{1D42}' | '\u{AB83}' => 'w',
        '\u{02E3}' => 'x',
        '\u{028F}' | '\u{02B8}' => 'y',
        '\u{1D22}' | '\u{1DBB}' | '\u{AB92}' => 'z',
        // Unicode full-stop variants used to obfuscate hostname label boundaries
        '\u{3002}' | '\u{FF61}' | '\u{FE52}' => '.',
        other => other,
    }
}

/// Per-byte source-casing provenance tracked during hygiene normalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceCharCase {
    /// Positive lowercase provenance: plain ASCII `'a'..='z'`, fullwidth Latin lowercase
    /// (`U+FF41..=U+FF5A`), or lowercase Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`
    /// odd blocks). Eligible for the ordinary lowercase `-d`/`-r`/`-s`/`-y` inflection exemption.
    KnownLower,
    /// Positive uppercase provenance: plain ASCII `'A'..='Z'`, fullwidth Latin uppercase
    /// (`U+FF21..=U+FF3A`), or uppercase Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`
    /// even blocks). Eligible for the all-caps bare `-S` plural exception when the entire stem is
    /// `KnownUpper`.
    KnownUpper,
    /// Ambiguous or non-letter provenance (punctuation, digits, small-capital and modifier
    /// letters, Cyrillic/Greek/Armenian/Cherokee/IPA confusables, Latin diacritics, enclosed,
    /// regional, letterlike, and Roman-numeral foldings). Fails closed for both exemptions.
    Ambiguous,
}

/// Fold Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`, `U+1D7CE..=U+1D7FF`),
/// Enclosed Alphanumerics (`U+249C..=U+24E9`, `U+1F130..=U+1F189`), Regional Indicators
/// (`U+1F1E6..=U+1F1FF`), and BMP Letterlike Symbols (`U+2100..=U+214F`) to lowercase ASCII,
/// preserving positive uppercase/lowercase provenance only for the alternating Mathematical
/// Alphanumeric letter blocks (`U+1D400..=U+1D6A3`) and failing closed (`Ambiguous`) elsewhere.
fn fold_math_alphanumeric_with_case(ch: char) -> Option<(char, SourceCharCase)> {
    let code = u32::from(ch);
    if (0x1D400..=0x1D6A3).contains(&code) {
        // 0x1D400 is an even multiple of 26 (4608 * 26); alternating 26-char blocks are
        // uppercase (even block index) then lowercase (odd block index).
        let offset = (code % 26) as u8;
        let case = if (code / 26).is_multiple_of(2) {
            SourceCharCase::KnownUpper
        } else {
            SourceCharCase::KnownLower
        };
        return Some((char::from(b'a' + offset), case));
    }
    if (0x1D7CE..=0x1D7FF).contains(&code) {
        let offset = ((code - 0x1D7CE) % 10) as u8;
        return Some((char::from(b'0' + offset), SourceCharCase::Ambiguous));
    }
    if (0x249C..=0x24B5).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x249C) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x24B6..=0x24CF).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x24B6) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x24D0..=0x24E9).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x24D0) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F130..=0x1F149).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F130) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F150..=0x1F169).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F150) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F170..=0x1F189).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F170) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F1E6..=0x1F1FF).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F1E6) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    let folded = match ch {
        '\u{212C}' => 'b',
        '\u{2102}' | '\u{212D}' => 'c',
        '\u{2145}' | '\u{2146}' => 'd',
        '\u{212E}' | '\u{212F}' | '\u{2130}' | '\u{2147}' => 'e',
        '\u{2131}' => 'f',
        '\u{210A}' => 'g',
        '\u{210B}' | '\u{210C}' | '\u{210D}' | '\u{210E}' => 'h',
        '\u{2110}' | '\u{2111}' | '\u{2139}' | '\u{2148}' => 'i',
        '\u{2149}' => 'j',
        '\u{2112}' | '\u{2113}' => 'l',
        '\u{2133}' => 'm',
        '\u{2115}' => 'n',
        '\u{2134}' => 'o',
        '\u{2119}' => 'p',
        '\u{211A}' => 'q',
        '\u{211B}' | '\u{211C}' | '\u{211D}' => 'r',
        '\u{2124}' | '\u{2128}' => 'z',
        _ => return None,
    };
    Some((folded, SourceCharCase::Ambiguous))
}

#[cfg(test)]
fn fold_math_alphanumeric(ch: char) -> Option<char> {
    fold_math_alphanumeric_with_case(ch).map(|(folded, _)| folded)
}

/// Expand Unicode Roman numerals (`U+2160..=U+217F`) into their lowercase ASCII letter shapes.
const fn expand_roman_numeral(ch: char) -> Option<&'static str> {
    const TABLE: [&str; 16] = [
        "i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x", "xi", "xii", "l", "c", "d",
        "m",
    ];
    let code = ch as u32;
    if code >= 0x2160 && code <= 0x216F {
        Some(TABLE[(code - 0x2160) as usize])
    } else if code >= 0x2170 && code <= 0x217F {
        Some(TABLE[(code - 0x2170) as usize])
    } else {
        None
    }
}

/// Fold precomposed Latin-1, Latin Extended-A, and Latin Extended Additional (`U+1E00..=U+1EFF`)
/// accented lowercase letters to base ASCII letters.
fn fold_latin_diacritic(ch: char) -> char {
    match ch {
        '\u{00E0}'..='\u{00E5}'
        | '\u{0101}'
        | '\u{0103}'
        | '\u{0105}'
        | '\u{1E01}'
        | '\u{1E9A}'
        | '\u{1EA1}'
        | '\u{1EA3}'
        | '\u{1EA5}'
        | '\u{1EA7}'
        | '\u{1EA9}'
        | '\u{1EAB}'
        | '\u{1EAD}'
        | '\u{1EAF}'
        | '\u{1EB1}'
        | '\u{1EB3}'
        | '\u{1EB5}'
        | '\u{1EB7}' => 'a',
        '\u{1E03}' | '\u{1E05}' | '\u{1E07}' => 'b',
        '\u{00E7}' | '\u{0107}' | '\u{0109}' | '\u{010B}' | '\u{010D}' | '\u{1E09}' => 'c',
        '\u{010F}' | '\u{0111}' | '\u{1E0B}' | '\u{1E0D}' | '\u{1E0F}' | '\u{1E11}'
        | '\u{1E13}' => 'd',
        '\u{00E8}'..='\u{00EB}'
        | '\u{0113}'
        | '\u{0115}'
        | '\u{0117}'
        | '\u{0119}'
        | '\u{011B}'
        | '\u{1E15}'
        | '\u{1E17}'
        | '\u{1E19}'
        | '\u{1E1B}'
        | '\u{1E1D}'
        | '\u{1EB9}'
        | '\u{1EBB}'
        | '\u{1EBD}'
        | '\u{1EBF}'
        | '\u{1EC1}'
        | '\u{1EC3}'
        | '\u{1EC5}'
        | '\u{1EC7}' => 'e',
        '\u{1E1F}' => 'f',
        '\u{011D}' | '\u{011F}' | '\u{0121}' | '\u{0123}' | '\u{1E21}' => 'g',
        '\u{0125}' | '\u{0127}' | '\u{1E23}' | '\u{1E25}' | '\u{1E27}' | '\u{1E29}'
        | '\u{1E2B}' | '\u{1E96}' => 'h',
        '\u{00EC}'..='\u{00EF}'
        | '\u{0129}'
        | '\u{012B}'
        | '\u{012D}'
        | '\u{012F}'
        | '\u{0131}'
        | '\u{1E2D}'
        | '\u{1E2F}'
        | '\u{1EC9}'
        | '\u{1ECB}' => 'i',
        '\u{0135}' => 'j',
        '\u{0137}' | '\u{1E31}' | '\u{1E33}' | '\u{1E35}' => 'k',
        '\u{013A}' | '\u{013C}' | '\u{013E}' | '\u{0140}' | '\u{0142}' | '\u{1E37}'
        | '\u{1E39}' | '\u{1E3B}' | '\u{1E3D}' => 'l',
        '\u{1E3F}' | '\u{1E41}' | '\u{1E43}' => 'm',
        '\u{00F1}' | '\u{0144}' | '\u{0146}' | '\u{0148}' | '\u{1E45}' | '\u{1E47}'
        | '\u{1E49}' | '\u{1E4B}' => 'n',
        '\u{00F2}'..='\u{00F6}'
        | '\u{014D}'
        | '\u{014F}'
        | '\u{0151}'
        | '\u{1E4D}'
        | '\u{1E4F}'
        | '\u{1E51}'
        | '\u{1E53}'
        | '\u{1ECD}'
        | '\u{1ECF}'
        | '\u{1ED1}'
        | '\u{1ED3}'
        | '\u{1ED5}'
        | '\u{1ED7}'
        | '\u{1ED9}'
        | '\u{1EDB}'
        | '\u{1EDD}'
        | '\u{1EDF}'
        | '\u{1EE1}'
        | '\u{1EE3}' => 'o',
        '\u{1E55}' | '\u{1E57}' => 'p',
        '\u{0155}' | '\u{0157}' | '\u{0159}' | '\u{1E59}' | '\u{1E5B}' | '\u{1E5D}'
        | '\u{1E5F}' => 'r',
        '\u{015B}' | '\u{015D}' | '\u{015F}' | '\u{0161}' | '\u{1E61}' | '\u{1E63}'
        | '\u{1E65}' | '\u{1E67}' | '\u{1E69}' => 's',
        '\u{0163}' | '\u{0165}' | '\u{0167}' | '\u{1E6B}' | '\u{1E6D}' | '\u{1E6F}'
        | '\u{1E71}' | '\u{1E97}' => 't',
        '\u{00F9}'..='\u{00FC}'
        | '\u{0169}'
        | '\u{016B}'
        | '\u{016D}'
        | '\u{016F}'
        | '\u{0171}'
        | '\u{0173}'
        | '\u{1E73}'
        | '\u{1E75}'
        | '\u{1E77}'
        | '\u{1E79}'
        | '\u{1E7B}'
        | '\u{1EE5}'
        | '\u{1EE7}'
        | '\u{1EE9}'
        | '\u{1EEB}'
        | '\u{1EED}'
        | '\u{1EEF}'
        | '\u{1EF1}' => 'u',
        '\u{1E7D}' | '\u{1E7F}' => 'v',
        '\u{0175}' | '\u{1E81}' | '\u{1E83}' | '\u{1E85}' | '\u{1E87}' | '\u{1E89}'
        | '\u{1E98}' => 'w',
        '\u{1E8B}' | '\u{1E8D}' => 'x',
        '\u{00FD}' | '\u{00FF}' | '\u{0177}' | '\u{1E8F}' | '\u{1E99}' | '\u{1EF3}'
        | '\u{1EF5}' | '\u{1EF7}' | '\u{1EF9}' => 'y',
        '\u{017A}' | '\u{017C}' | '\u{017E}' | '\u{1E91}' | '\u{1E93}' | '\u{1E95}' => 'z',
        other => other,
    }
}

/// Returns `true` for Unicode bidirectional formatting controls (Trojan Source / visual
/// spoofing code points: ALM, LRM, RLM, LRE..RLO, LRI..PDI) that must be rejected rather
/// than silently stripped.
const fn is_forbidden_bidi_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

/// Returns `true` for standard combining diacritical, soft-hyphen, zero-width,
/// variation-selector, shorthand format, and Unicode `Default_Ignorable_Code_Point` blocks
/// (excluding bidi controls, which are rejected by [`is_forbidden_bidi_control`]).
const fn is_ignorable_obfuscation_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x0300..=0x036F
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200D
            | 0x2060..=0x2065
            | 0x206A..=0x206F
            | 0x20D0..=0x20FF
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFFB
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

fn parse_hex_byte(bytes: &[u8]) -> Option<u8> {
    if bytes.len() < 2 || !bytes[0].is_ascii_hexdigit() || !bytes[1].is_ascii_hexdigit() {
        return None;
    }
    let hex = std::str::from_utf8(&bytes[..2]).ok()?;
    u8::from_str_radix(hex, 16).ok()
}

/// Decode a contiguous run of `%HH` triples (`raw_run`) into `out`.
/// Valid UTF-8 sub-slices are decoded; invalid UTF-8 byte sequences in a mixed run are
/// replaced with U+FFFD so they never fuse onto adjacent decoded words as hex digits.
/// If the entire run contains no valid UTF-8 bytes, `raw_run` is preserved verbatim and
/// `false` is returned.
fn decode_percent_run_into(raw_run: &str, mut decoded_bytes: &[u8], out: &mut String) -> bool {
    let mut run_out = String::with_capacity(decoded_bytes.len());
    let mut changed = false;
    while !decoded_bytes.is_empty() {
        match std::str::from_utf8(decoded_bytes) {
            Ok(valid) => {
                run_out.push_str(valid);
                changed = true;
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    let (valid_bytes, rest_bytes) = decoded_bytes.split_at(valid_len);
                    if let Ok(valid) = std::str::from_utf8(valid_bytes) {
                        run_out.push_str(valid);
                        changed = true;
                    }
                    decoded_bytes = rest_bytes;
                }
                run_out.push(char::REPLACEMENT_CHARACTER);
                let invalid_len = err.error_len().unwrap_or(decoded_bytes.len());
                decoded_bytes = &decoded_bytes[invalid_len..];
            }
        }
    }
    if changed {
        out.push_str(&run_out);
    } else {
        out.push_str(raw_run);
    }
    changed
}

const NAMED_HTML_ENTITIES: &[(&str, u32)] = &[
    ("nbsp", 0x20),
    ("ensp", 0x20),
    ("emsp", 0x20),
    ("thinsp", 0x20),
    ("hairsp", 0x20),
    ("thinspace", 0x20),
    ("verythinspace", 0x20),
    ("tab", 0x09),
    ("newline", 0x0A),
    ("shy", 0x00AD),
    ("zwj", 0x200D),
    ("zwnj", 0x200C),
    ("zerowidthspace", 0x200B),
    ("negativeverythinspace", 0x200B),
    ("negativethinspace", 0x200B),
    ("negativemediumspace", 0x200B),
    ("negativethickspace", 0x200B),
    ("nobreak", 0x2060),
    ("lrm", 0x200E),
    ("rlm", 0x200F),
    ("dash", b'-' as u32),
    ("ndash", b'-' as u32),
    ("mdash", b'-' as u32),
    ("hyphen", b'-' as u32),
    ("minus", b'-' as u32),
    ("period", b'.' as u32),
    ("colon", b':' as u32),
    ("semi", b';' as u32),
    ("sol", b'/' as u32),
    ("bsol", b'\\' as u32),
    ("commat", b'@' as u32),
    ("percnt", b'%' as u32),
    ("lowbar", b'_' as u32),
    ("plus", b'+' as u32),
    ("equals", b'=' as u32),
    ("num", b'#' as u32),
    ("dollar", b'$' as u32),
    ("excl", b'!' as u32),
    ("quest", b'?' as u32),
    ("ast", b'*' as u32),
    ("lpar", b'(' as u32),
    ("rpar", b')' as u32),
    ("lsqb", b'[' as u32),
    ("rsqb", b']' as u32),
    ("lcub", b'{' as u32),
    ("rcub", b'}' as u32),
    ("comma", b',' as u32),
    ("grave", b'`' as u32),
    ("tilde", b'~' as u32),
    ("verbar", b'|' as u32),
    ("hat", b'^' as u32),
    ("apos", b'\'' as u32),
    ("lsquo", b'\'' as u32),
    ("rsquo", b'\'' as u32),
    ("quot", b'"' as u32),
    ("ldquo", b'"' as u32),
    ("rdquo", b'"' as u32),
    ("middot", 0x00B7),
    ("bull", 0x2022),
    ("amp", b'&' as u32),
    ("lt", b'<' as u32),
    ("gt", b'>' as u32),
    ("aacute", b'a' as u32),
    ("agrave", b'a' as u32),
    ("acirc", b'a' as u32),
    ("atilde", b'a' as u32),
    ("auml", b'a' as u32),
    ("aring", b'a' as u32),
    ("ccedil", b'c' as u32),
    ("eacute", b'e' as u32),
    ("egrave", b'e' as u32),
    ("ecirc", b'e' as u32),
    ("euml", b'e' as u32),
    ("iacute", b'i' as u32),
    ("igrave", b'i' as u32),
    ("icirc", b'i' as u32),
    ("iuml", b'i' as u32),
    ("ntilde", b'n' as u32),
    ("oacute", b'o' as u32),
    ("ograve", b'o' as u32),
    ("ocirc", b'o' as u32),
    ("otilde", b'o' as u32),
    ("ouml", b'o' as u32),
    ("oslash", b'o' as u32),
    ("uacute", b'u' as u32),
    ("ugrave", b'u' as u32),
    ("ucirc", b'u' as u32),
    ("uuml", b'u' as u32),
    ("yacute", b'y' as u32),
    ("yuml", b'y' as u32),
];

fn decode_named_html_entity(name: &str) -> Option<char> {
    let lower = name.to_ascii_lowercase();
    NAMED_HTML_ENTITIES
        .iter()
        .find(|&&(key, _)| key == lower)
        .and_then(|&(_, scalar)| char::from_u32(scalar))
}

const MAX_HTML_TAG_BYTES: usize = 4096;

/// Strip HTML comments (`<!-- ... -->`) and quote-aware inline HTML tags (`<tag ...>` / `</tag>`)
/// in strictly linear time so markup-split tokens are exposed as a secondary view.
///
/// Fails closed with `"malformed-html-markup"` when a syntactically convincing attribute-bearing
/// opening tag exceeds [`MAX_HTML_TAG_BYTES`] without closing. Callers MUST validate the full
/// decoded source *before* calling this helper so content inside comments or tag attributes is
/// never discarded prior to inspection.
fn strip_html_markup_counted(input: &str) -> Result<(String, bool, usize), String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;
    let mut comment_terminator_exhausted = false;
    let mut comment_scans = 0usize;

    for _ in 0..bytes.len() {
        if i == bytes.len() {
            break;
        }
        if bytes[i] == b'<' {
            if !comment_terminator_exhausted && input[i..].starts_with("<!--") {
                comment_scans += 1;
                if let Some(rel_end) = input[i + 4..].find("-->") {
                    i = i + 4 + rel_end + 3;
                    changed = true;
                    continue;
                }
                comment_terminator_exhausted = true;
            }
            let name_start = match (bytes.get(i + 1), bytes.get(i + 2)) {
                (Some(b), _) if b.is_ascii_alphabetic() => Some(i + 1),
                (Some(b'/'), Some(b)) if b.is_ascii_alphabetic() => Some(i + 2),
                _ => None,
            };
            if let Some(mut pos) = name_start {
                let scan_end = (i + MAX_HTML_TAG_BYTES).min(bytes.len());
                for &b in &bytes[pos..scan_end] {
                    if b.is_ascii_alphanumeric() || b == b'-' || b == b':' {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                let boundary_ok = pos < scan_end
                    && matches!(bytes[pos], b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n');
                if boundary_ok {
                    let mut quote: Option<u8> = None;
                    let mut saw_attribute_space = false;
                    let mut saw_attr_equals = false;
                    let mut saw_quoted_attr = false;
                    let mut saw_unquoted_lt = false;
                    let mut close_idx: Option<usize> = None;
                    for (cur, &b) in bytes.iter().enumerate().take(scan_end).skip(pos) {
                        if let Some(q) = quote {
                            if b == q {
                                quote = None;
                            }
                        } else {
                            match b {
                                b'"' | b'\'' => {
                                    quote = Some(b);
                                    if saw_attribute_space {
                                        saw_quoted_attr = true;
                                    }
                                }
                                b'=' if saw_attribute_space
                                    && (bytes[cur - 1].is_ascii_alphanumeric()
                                        || bytes[cur - 1] == b'-'
                                        || bytes[cur - 1] == b'_'
                                        || bytes[cur - 1] == b':') =>
                                {
                                    saw_attr_equals = true;
                                }
                                b' ' | b'\t' | b'\r' | b'\n' => saw_attribute_space = true,
                                b'<' => {
                                    saw_unquoted_lt = true;
                                    break;
                                }
                                b'>' => {
                                    close_idx = Some(cur);
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(end) = close_idx {
                        i = end + 1;
                        changed = true;
                        continue;
                    }
                    if saw_attribute_space
                        && (saw_attr_equals || saw_quoted_attr)
                        && !saw_unquoted_lt
                        && scan_end - i >= MAX_HTML_TAG_BYTES
                    {
                        return Err("malformed-html-markup".to_owned());
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    Ok((out, changed, comment_scans))
}

fn strip_html_markup(input: &str) -> Result<(String, bool), String> {
    let (out, changed, _) = strip_html_markup_counted(input)?;
    Ok((out, changed))
}

/// Produce a Markdown-rendered text view by unwrapping inline links (`[text](url)`), images
/// (`![alt](url)`), backslash-escaped ASCII punctuation, inline code ticks (`` ` ``), and
/// inline emphasis/strikethrough delimiters (`*`, `~`) in bounded linear time.
///
/// Callers MUST validate the full decoded source and HTML-stripped view *before* calling this
/// helper so URL destinations and literal markup are inspected prior to unwrapping.
fn strip_markdown_formatting(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let has_link_mid = input.contains("](");
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;

    for _ in 0..bytes.len() {
        if i == bytes.len() {
            break;
        }
        let b = bytes[i];
        // Backslash-escaped ASCII punctuation (`\*`, `\_`, `\[`, `\.`, etc.)
        if b == b'\\' && bytes.get(i + 1).is_some_and(u8::is_ascii_punctuation) {
            out.push(char::from(bytes[i + 1]));
            i += 2;
            changed = true;
            continue;
        }
        // Inline Markdown link `[text](url)` or image `![alt](url)`
        let link_bracket = if !has_link_mid {
            None
        } else if b == b'!' && bytes.get(i + 1) == Some(&b'[') {
            Some(i + 1)
        } else if b == b'[' {
            Some(i)
        } else {
            None
        };
        if let Some(open_sq) = link_bracket {
            let scan_limit = (open_sq + MAX_HTML_TAG_BYTES).min(bytes.len());
            if let Some(rel_mid) = bytes[open_sq + 1..scan_limit]
                .windows(2)
                .position(|w| w == b"](")
            {
                let close_sq = open_sq + 1 + rel_mid;
                let url_start = close_sq + 2;
                let url_limit = (url_start + MAX_HTML_TAG_BYTES).min(bytes.len());
                if let Some(rel_end) = bytes[url_start..url_limit].iter().position(|&c| c == b')') {
                    let label = &input[open_sq + 1..close_sq];
                    let (inner, _) = strip_markdown_formatting(label);
                    out.push_str(&inner);
                    i = url_start + rel_end + 1;
                    changed = true;
                    continue;
                }
            }
        }
        // Inline code ticks, emphasis asterisks, and strikethrough tildes
        if matches!(b, b'`' | b'*' | b'~') {
            i += 1;
            changed = true;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, changed)
}

fn decode_obfuscated_encodings_once_counted(input: &str) -> (String, bool, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;
    let mut visits = 0usize;

    for _ in 0..bytes.len() {
        if i == bytes.len() {
            break;
        }
        visits += 1;
        // 1. HTML entities: numeric (`&#123;`, `&#x7B;`, including zero-padded forms) and named entities
        if bytes[i] == b'&' {
            if bytes.get(i + 1) == Some(&b'#') {
                let (is_hex, raw_num_start) = match bytes.get(i + 2) {
                    Some(b'x' | b'X') => (true, i + 3),
                    _ => (false, i + 2),
                };
                let mut num_start = raw_num_start;
                let max_leading_zeros = 64usize;
                for &b in bytes[raw_num_start..].iter().take(max_leading_zeros) {
                    if b == b'0' {
                        num_start += 1;
                    } else {
                        break;
                    }
                }
                let max_len = if is_hex { 6 } else { 7 };
                let mut j = num_start;
                for &b in bytes[num_start..].iter().take(max_len) {
                    let ok = if is_hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    };
                    if ok {
                        j += 1;
                    } else {
                        break;
                    }
                }
                let digits_slice = if j == num_start && num_start > raw_num_start {
                    "0"
                } else {
                    &input[num_start..j]
                };
                if bytes.get(j) == Some(&b';')
                    && !digits_slice.is_empty()
                    && let Ok(val) = u32::from_str_radix(digits_slice, if is_hex { 16 } else { 10 })
                    && let Some(ch) = char::from_u32(val)
                {
                    out.push(ch);
                    i = j + 1;
                    changed = true;
                    continue;
                }
            } else {
                let name_start = i + 1;
                let mut j = name_start;
                for &b in bytes[name_start..].iter().take(24) {
                    if b.is_ascii_alphabetic() {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if bytes.get(j) == Some(&b';')
                    && let Some(ch) = decode_named_html_entity(&input[name_start..j])
                {
                    out.push(ch);
                    i = j + 1;
                    changed = true;
                    continue;
                }
            }
        }

        // 2. Percent-encoding runs: `%HH` (single-pass linear UTF-8 decoding)
        if bytes[i] == b'%' && i + 2 < bytes.len() && parse_hex_byte(&bytes[i + 1..i + 3]).is_some()
        {
            let mut decoded_bytes = Vec::new();
            let mut j = i;
            for chunk in bytes[i..].as_chunks::<3>().0 {
                if chunk[0] == b'%'
                    && let Some(byte) = parse_hex_byte(&chunk[1..3])
                {
                    decoded_bytes.push(byte);
                    j += 3;
                    visits += 3;
                } else {
                    break;
                }
            }
            if decode_percent_run_into(&input[i..j], &decoded_bytes, &mut out) {
                changed = true;
            }
            i = j;
            continue;
        }

        // 3. Unicode and hex escapes: `\u{...}`, `\uXXXX` (with surrogate pair), `\UXXXXXXXX`, `\xHH`
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'u' if bytes.get(i + 2) == Some(&b'{') => {
                    let num_start = i + 3;
                    let mut j = num_start;
                    for &b in bytes[num_start..].iter().take(6) {
                        if b.is_ascii_hexdigit() {
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    if bytes.get(j) == Some(&b'}')
                        && let Ok(val) = u32::from_str_radix(&input[num_start..j], 16)
                        && let Some(ch) = char::from_u32(val)
                    {
                        out.push(ch);
                        i = j + 1;
                        changed = true;
                        continue;
                    }
                }
                b'u' if i + 6 <= bytes.len()
                    && bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) =>
                {
                    if let Ok(val) = u32::from_str_radix(&input[i + 2..i + 6], 16) {
                        if (0xD800..=0xDBFF).contains(&val)
                            && i + 12 <= bytes.len()
                            && bytes[i + 6] == b'\\'
                            && bytes[i + 7] == b'u'
                            && bytes[i + 8..i + 12].iter().all(u8::is_ascii_hexdigit)
                            && let Ok(low) = u32::from_str_radix(&input[i + 8..i + 12], 16)
                            && (0xDC00..=0xDFFF).contains(&low)
                        {
                            let scalar = 0x10000 + ((val - 0xD800) << 10) + (low - 0xDC00);
                            if let Some(ch) = char::from_u32(scalar) {
                                out.push(ch);
                                i += 12;
                                changed = true;
                                continue;
                            }
                        }
                        if let Some(ch) = char::from_u32(val) {
                            out.push(ch);
                            i += 6;
                            changed = true;
                            continue;
                        }
                    }
                }
                b'U' if i + 10 <= bytes.len()
                    && bytes[i + 2..i + 10].iter().all(u8::is_ascii_hexdigit) =>
                {
                    if let Ok(val) = u32::from_str_radix(&input[i + 2..i + 10], 16)
                        && let Some(ch) = char::from_u32(val)
                    {
                        out.push(ch);
                        i += 10;
                        changed = true;
                        continue;
                    }
                }
                b'x' if i + 4 <= bytes.len()
                    && bytes[i + 2..i + 4].iter().all(u8::is_ascii_hexdigit) =>
                {
                    if let Some(byte) = parse_hex_byte(&bytes[i + 2..i + 4]) {
                        out.push(char::from(byte));
                        i += 4;
                        changed = true;
                        continue;
                    }
                }
                _ => {}
            }
        }

        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, changed, visits)
}

fn decode_obfuscated_encodings_once(input: &str) -> (String, bool) {
    let (out, changed, _) = decode_obfuscated_encodings_once_counted(input);
    (out, changed)
}

/// Maximum nested obfuscation decoding passes before failing closed.
const MAX_DECODE_PASSES: usize = 8;

fn decode_obfuscated_encodings_checked(input: &str) -> Result<String, String> {
    let mut current = input.to_owned();
    for _ in 0..MAX_DECODE_PASSES {
        let (next, changed) = decode_obfuscated_encodings_once(&current);
        if !changed {
            return Ok(next);
        }
        current = next;
    }
    let (_, still_changing) = decode_obfuscated_encodings_once(&current);
    if still_changing {
        return Err("excessive-encoding-depth".to_owned());
    }
    Ok(current)
}

#[cfg(test)]
fn decode_obfuscated_encodings(input: &str) -> String {
    decode_obfuscated_encodings_checked(input).unwrap_or_else(|_| input.to_owned())
}

/// Normalized hygiene text paired with per-byte source-casing provenance (`byte_case[i]` records
/// whether the source character emitting byte `i` of `text` was proven lowercase, proven
/// uppercase, or ambiguous/folded).
struct NormalizedHygieneText {
    text: String,
    byte_case: Vec<SourceCharCase>,
}

/// Normalize encoded forms (HTML numeric entities, `%XX` percent-encoding, `\u`/`\x` escapes),
/// typographic punctuation, Unicode whitespace, combining marks, zero-width/format obfuscation
/// characters, fullwidth ASCII, Mathematical Alphanumeric Symbols, Latin diacritics, confusable
/// skeletons, and Unicode case, failing closed if nested encodings exceed [`MAX_DECODE_PASSES`].
fn normalize_for_hygiene_with_case_checked(input: &str) -> Result<NormalizedHygieneText, String> {
    let decoded = decode_obfuscated_encodings_checked(input)?;
    Ok(normalize_decoded_for_hygiene_with_case(&decoded))
}

fn normalize_for_hygiene_checked(input: &str) -> Result<String, String> {
    Ok(normalize_for_hygiene_with_case_checked(input)?.text)
}

fn normalize_for_hygiene(input: &str) -> String {
    let decoded = decode_obfuscated_encodings_checked(input).unwrap_or_else(|_| input.to_owned());
    normalize_decoded_for_hygiene(&decoded)
}

fn fold_unicode_digit(ch: char) -> Option<char> {
    let code = u32::from(ch);
    match ch {
        '\u{2070}' | '\u{24EA}' => Some('0'),
        '\u{00B9}' => Some('1'),
        '\u{00B2}' => Some('2'),
        '\u{00B3}' => Some('3'),
        '\u{2074}'..='\u{2079}' => char::from_u32(u32::from('0') + (code - 0x2070)),
        '\u{2080}'..='\u{2089}' => char::from_u32(u32::from('0') + (code - 0x2080)),
        '\u{2460}'..='\u{2468}' => char::from_u32(u32::from('1') + (code - 0x2460)),
        '\u{0660}'..='\u{0669}' => char::from_u32(u32::from('0') + (code - 0x0660)),
        '\u{06F0}'..='\u{06F9}' => char::from_u32(u32::from('0') + (code - 0x06F0)),
        '\u{0966}'..='\u{096F}' => char::from_u32(u32::from('0') + (code - 0x0966)),
        _ => None,
    }
}

fn push_normalized_char(
    out: &mut String,
    byte_case: &mut Vec<SourceCharCase>,
    ch: char,
    case: SourceCharCase,
) {
    out.push(ch);
    for _ in 0..ch.len_utf8() {
        byte_case.push(case);
    }
}

fn normalize_decoded_for_hygiene_with_case(decoded: &str) -> NormalizedHygieneText {
    let mut out = String::with_capacity(decoded.len());
    let mut byte_case = Vec::with_capacity(decoded.len());
    for ch in decoded.chars() {
        if is_ignorable_obfuscation_char(ch)
            || matches!(ch, '\u{00B7}' | '\u{2027}' | '\u{30FB}' | '\u{2022}')
        {
            continue;
        }
        if ch.is_whitespace() {
            push_normalized_char(&mut out, &mut byte_case, ' ', SourceCharCase::Ambiguous);
            continue;
        }
        match ch {
            '\u{2018}' | '\u{2019}' => {
                push_normalized_char(&mut out, &mut byte_case, '\'', SourceCharCase::Ambiguous);
            }
            '\u{201C}' | '\u{201D}' => {
                push_normalized_char(&mut out, &mut byte_case, '"', SourceCharCase::Ambiguous);
            }
            '\u{2010}'..='\u{2015}' | '\u{2212}' => {
                push_normalized_char(&mut out, &mut byte_case, '-', SourceCharCase::Ambiguous);
            }
            '\u{2044}' | '\u{2215}' => {
                push_normalized_char(&mut out, &mut byte_case, '/', SourceCharCase::Ambiguous);
            }
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(u32::from(ch) - 0xFEE0) {
                    let case = if ascii.is_ascii_uppercase() {
                        SourceCharCase::KnownUpper
                    } else if ascii.is_ascii_lowercase() {
                        SourceCharCase::KnownLower
                    } else {
                        SourceCharCase::Ambiguous
                    };
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        ascii.to_ascii_lowercase(),
                        case,
                    );
                }
            }
            other => {
                if let Some(roman) = expand_roman_numeral(other) {
                    out.push_str(roman);
                    byte_case.resize(out.len(), SourceCharCase::Ambiguous);
                } else if let Some(digit) = fold_unicode_digit(other) {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        digit,
                        SourceCharCase::Ambiguous,
                    );
                } else if let Some((folded, case)) = fold_math_alphanumeric_with_case(other) {
                    push_normalized_char(&mut out, &mut byte_case, folded, case);
                } else if other.is_ascii_lowercase() {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        other,
                        SourceCharCase::KnownLower,
                    );
                } else if other.is_ascii_uppercase() {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        other.to_ascii_lowercase(),
                        SourceCharCase::KnownUpper,
                    );
                } else {
                    for lower in other.to_lowercase() {
                        if is_ignorable_obfuscation_char(lower) {
                            continue;
                        }
                        let folded = fold_confusable_latin(fold_latin_diacritic(lower));
                        push_normalized_char(
                            &mut out,
                            &mut byte_case,
                            folded,
                            SourceCharCase::Ambiguous,
                        );
                    }
                }
            }
        }
    }
    NormalizedHygieneText {
        text: out,
        byte_case,
    }
}

fn normalize_decoded_for_hygiene(decoded: &str) -> String {
    normalize_decoded_for_hygiene_with_case(decoded).text
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric()
}

fn is_term_separator(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '-'
            | '_'
            | '.'
            | ':'
            | '/'
            | '#'
            | '~'
            | '|'
            | '+'
            | '\''
            | '@'
            | '*'
            | '`'
            | '"'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | ','
            | ';'
            | '!'
            | '?'
            | '='
    )
}

fn is_roman_or_spelled_cardinal(tok: &str) -> bool {
    matches!(
        tok,
        "i" | "ii"
            | "iii"
            | "iv"
            | "v"
            | "vi"
            | "vii"
            | "viii"
            | "ix"
            | "x"
            | "xi"
            | "xii"
            | "zero"
            | "one"
            | "two"
            | "three"
            | "four"
            | "five"
            | "six"
            | "seven"
            | "eight"
            | "nine"
            | "ten"
            | "eleven"
            | "twelve"
    )
}

fn fold_digit_homoglyphs(tok: &str) -> String {
    tok.chars()
        .map(|c| match c {
            'o' => '0',
            'l' | 'i' => '1',
            other => other,
        })
        .collect()
}

/// Generate leetspeak-folded candidate tokens for mixed alphanumeric tokens
/// (only invoked when a token contains at least one ASCII digit and one ASCII letter).
fn fold_leetspeak_candidates(tok: &str) -> Vec<String> {
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = tok.bytes().any(|b| b.is_ascii_lowercase());
    if !has_digit || !has_alpha {
        return Vec::new();
    }
    let map_with_one = |one_ch: char| -> String {
        tok.chars()
            .map(|c| match c {
                '0' => 'o',
                '1' => one_ch,
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                other => other,
            })
            .collect()
    };
    let mut out = vec![map_with_one('i')];
    if tok.contains('1') {
        out.push(map_with_one('l'));
    }
    out
}

fn left_boundary_ok(text: &str, byte_idx: usize) -> bool {
    text[..byte_idx]
        .chars()
        .next_back()
        .is_none_or(|c| !is_word_char(c))
}

fn right_boundary_ok(text: &str, byte_end: usize) -> bool {
    text[byte_end..]
        .chars()
        .next()
        .is_none_or(|c| !is_word_char(c))
}

/// Check whether normalized `text` contains `term` bounded by non-word Unicode characters,
/// treating spaces, hyphens, and underscores as equivalent separators between segments.
fn contains_bounded_term(norm: &str, term: &str) -> bool {
    let norm_term = normalize_for_hygiene(term);
    let segments: Vec<&str> = norm_term
        .split(is_term_separator)
        .filter(|s| !s.is_empty())
        .collect();
    let Some((first, rest)) = segments.split_first() else {
        return false;
    };
    for (idx, _) in norm.match_indices(first) {
        if !left_boundary_ok(norm, idx) {
            continue;
        }
        let mut cursor = idx + first.len();
        let mut matched = true;
        for seg in rest {
            let tail = &norm[cursor..];
            let sep_len: usize = tail
                .chars()
                .take_while(|&c| is_term_separator(c))
                .map(char::len_utf8)
                .sum();
            if sep_len == 0 {
                matched = false;
                break;
            }
            cursor += sep_len;
            if norm[cursor..].starts_with(seg) {
                cursor += seg.len();
            } else {
                matched = false;
                break;
            }
        }
        if matched && right_boundary_ok(norm, cursor) {
            return true;
        }
    }
    false
}

/// Check whether normalized `text` contains `<prefix>[s]?<sep>+<digits|roman|cardinal>`
/// or `<prefix><digits>[a-z]?` (with at least `min_digits` digits) bounded by non-word
/// Unicode characters, including leetspeak-folded mixed alphanumeric prefix spellings.
fn contains_numbered_prefix(norm: &str, prefix: &str, min_digits: usize) -> bool {
    let norm_prefix = normalize_for_hygiene(prefix);
    if norm_prefix.is_empty() {
        return false;
    }
    let tokens = extract_word_tokens(norm);
    let matches_prefix_word = |tok: &str| -> bool {
        let check_one = |cand: &str| -> bool {
            cand == norm_prefix
                || cand.strip_suffix("es").or_else(|| cand.strip_suffix('s'))
                    == Some(norm_prefix.as_str())
        };
        check_one(tok) || fold_leetspeak_candidates(tok).iter().any(|c| check_one(c))
    };
    for (idx, &(tok, _, end)) in tokens.iter().enumerate() {
        // Case A: concatenated `<prefix><digits>[a-z]?` within a single token.
        let tok_without_letter = tok
            .strip_suffix(|c: char| c.is_ascii_lowercase())
            .filter(|stem| stem.as_bytes().last().is_some_and(u8::is_ascii_digit))
            .unwrap_or(tok);
        let trailing_digits = tok_without_letter
            .as_bytes()
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let prefix_part = &tok_without_letter[..tok_without_letter.len() - trailing_digits];
        if trailing_digits >= min_digits
            && (prefix_part == norm_prefix
                || fold_leetspeak_candidates(prefix_part)
                    .iter()
                    .any(|c| c == &norm_prefix))
        {
            return true;
        }
        // Case B: `<prefix>[s|es]?<sep>+<digits[a-z]? | roman | spelled cardinal>`.
        if let Some(&(next_tok, next_start, _)) = tokens.get(idx + 1) {
            let between = &norm[end..next_start];
            if !between.is_empty()
                && between.chars().all(is_term_separator)
                && matches_prefix_word(tok)
            {
                if let Some(digit_len) = numeric_suffix_digit_count(next_tok)
                    && digit_len >= min_digits
                {
                    return true;
                }
                if is_roman_or_spelled_cardinal(next_tok) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_core_score_context_word(tok: &str) -> bool {
    matches!(
        tok,
        "score"
            | "scores"
            | "scored"
            | "scoring"
            | "rating"
            | "ratings"
            | "rated"
            | "grade"
            | "grades"
            | "graded"
            | "rubric"
            | "points"
            | "pts"
            | "verdict"
            | "verdicts"
    )
}

fn is_extended_ratio_score_context_word(tok: &str) -> bool {
    is_core_score_context_word(tok)
        || matches!(
            tok,
            "review"
                | "reviews"
                | "reviewed"
                | "reviewer"
                | "reviewers"
                | "audit"
                | "audits"
                | "audited"
                | "auditor"
                | "auditors"
                | "quality"
                | "health"
                | "approval"
                | "approve"
                | "approved"
                | "pass"
                | "passes"
                | "passed"
                | "passing"
                | "fail"
                | "fails"
                | "failed"
                | "failing"
                | "evaluation"
                | "evaluations"
                | "evaluated"
                | "assessment"
                | "assessments"
                | "assessed"
                | "readiness"
                | "consensus"
                | "confidence"
                | "overall"
                | "result"
                | "results"
                | "mark"
                | "marks"
                | "status"
        )
}

fn is_percentage_score_context_word(tok: &str) -> bool {
    is_core_score_context_word(tok)
        || matches!(
            tok,
            "review"
                | "reviews"
                | "reviewed"
                | "audit"
                | "audits"
                | "audited"
                | "quality"
                | "health"
                | "approval"
                | "approve"
                | "approved"
                | "evaluation"
                | "evaluations"
                | "evaluated"
                | "assessment"
                | "assessments"
                | "assessed"
                | "readiness"
                | "consensus"
                | "confidence"
        )
}

fn is_counted_tally_noun(tok: &str) -> bool {
    matches!(
        tok,
        "test"
            | "tests"
            | "check"
            | "checks"
            | "assertion"
            | "assertions"
            | "case"
            | "cases"
            | "file"
            | "files"
            | "line"
            | "lines"
            | "byte"
            | "bytes"
            | "crate"
            | "crates"
            | "item"
            | "items"
            | "entry"
            | "entries"
            | "record"
            | "records"
            | "row"
            | "rows"
            | "shard"
            | "shards"
            | "job"
            | "jobs"
            | "step"
            | "steps"
            | "rule"
            | "rules"
            | "harness"
            | "harnesses"
            | "proof"
            | "proofs"
            | "mutant"
            | "mutants"
            | "vector"
            | "vectors"
            | "fixture"
            | "fixtures"
            | "suite"
            | "suites"
            | "spec"
            | "specs"
            | "page"
            | "pages"
            | "part"
            | "parts"
            | "chunk"
            | "chunks"
            | "block"
            | "blocks"
            | "batch"
            | "batches"
            | "commit"
            | "commits"
            | "node"
            | "nodes"
            | "target"
            | "targets"
    )
}

fn is_tally_clause_boundary(ch: char) -> bool {
    matches!(ch, '|' | '[' | ']' | '(' | ')' | '.' | ';' | ',' | '\n')
}

fn has_adjacent_counted_noun(left_before_num: &str, right_after_den: &str) -> bool {
    let right_clause = right_after_den
        .split(is_tally_clause_boundary)
        .next()
        .unwrap_or("");
    if right_clause
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .take(2)
        .any(is_counted_tally_noun)
    {
        return true;
    }
    let left_clause = left_before_num
        .rsplit(is_tally_clause_boundary)
        .next()
        .unwrap_or("");
    left_clause
        .split(|c: char| !is_word_char(c))
        .rev()
        .filter(|t| !t.is_empty())
        .take(2)
        .any(is_counted_tally_noun)
}

fn is_standalone_bracketed_or_table_ratio(left_before_num: &str, right_after_den: &str) -> bool {
    let is_decor = |c: char| matches!(c, ' ' | '*' | '_' | '`' | '~');
    let left_trim = left_before_num.trim_end_matches(is_decor);
    let right_trim = right_after_den.trim_start_matches(is_decor);
    if !left_trim.chars().any(is_word_char) && !right_trim.chars().any(is_word_char) {
        return true;
    }
    if (left_trim.ends_with('[') && right_trim.starts_with(']'))
        || (left_trim.ends_with('(') && right_trim.starts_with(')'))
    {
        return true;
    }
    left_trim.ends_with('|') && right_trim.starts_with('|')
}

const MAX_RATIO_CONTEXT_BYTES: usize = 512;

fn has_nearby_context_match_counted(
    left_before_num: &str,
    right_after_den: &str,
    ops: &mut usize,
    predicate: fn(&str) -> bool,
) -> Result<bool, String> {
    let left_start = left_before_num.ceil_char_boundary(
        left_before_num
            .len()
            .saturating_sub(MAX_RATIO_CONTEXT_BYTES),
    );
    for tok in left_before_num[left_start..]
        .split(|c: char| !is_word_char(c))
        .rev()
        .filter(|t| !t.is_empty())
        .take(12)
    {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        if predicate(tok) {
            return Ok(true);
        }
    }

    let right_end =
        right_after_den.floor_char_boundary(MAX_RATIO_CONTEXT_BYTES.min(right_after_den.len()));
    for tok in right_after_den[..right_end]
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .take(8)
    {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        if predicate(tok) {
            return Ok(true);
        }
    }

    Ok(false)
}

#[cfg(test)]
fn has_nearby_score_context_counted(
    left_before_num: &str,
    right_after_den: &str,
    ops: &mut usize,
) -> Result<bool, String> {
    has_nearby_context_match_counted(
        left_before_num,
        right_after_den,
        ops,
        is_core_score_context_word,
    )
}

fn is_spelled_score_cardinal_word(word: &str) -> bool {
    matches!(
        word,
        "zero"
            | "one"
            | "two"
            | "three"
            | "four"
            | "five"
            | "six"
            | "seven"
            | "eight"
            | "nine"
            | "ten"
            | "eleven"
            | "twelve"
            | "thirteen"
            | "fourteen"
            | "fifteen"
            | "sixteen"
            | "seventeen"
            | "eighteen"
            | "nineteen"
            | "twenty"
            | "thirty"
            | "forty"
            | "fifty"
            | "sixty"
            | "seventy"
            | "eighty"
            | "ninety"
            | "hundred"
    )
}

fn is_spelled_score_numerator(lhs: &str) -> Option<usize> {
    let mut end = lhs.len();
    let mut matched = 0usize;
    let mut cursor = lhs;
    for _ in 0..3 {
        let trimmed = cursor.trim_end_matches([' ', '-']);
        let word_len: usize = trimmed
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        if word_len == 0 {
            break;
        }
        let start = trimmed.len() - word_len;
        let word = &trimmed[start..];
        if !is_spelled_score_cardinal_word(word) {
            break;
        }
        end = start;
        cursor = &trimmed[..start];
        matched += 1;
    }
    if matched > 0 { Some(end) } else { None }
}

/// Check whether normalized `text` contains a score-like `<1..=4 digits>/<denominator>`,
/// `<1..=4 digits> / <denominator>`, `<1..=4 digits> of <denominator>`,
/// `<1..=4 digits> out of <denominator>`, or spelled-out cardinal numerators, including common
/// digit-letter homoglyphs (`o` -> `0`, `l`/`i` -> `1`).
/// Matches core score/rating/grade/verdict vocabulary unconditionally, extended review/audit/
/// quality/health/approval/pass/fail vocabulary as well as standalone, bracketed, or
/// table-cell ratios when not immediately qualified by an explicit counted tally noun
/// (`tests`, `checks`, `files`, `assertions`, etc.), while excluding chained dates and timestamps.
fn contains_ratio_score_checked(
    norm: &str,
    denominator: u32,
    ops: &mut usize,
) -> Result<bool, String> {
    let denom = denominator.to_string();
    let mut check_pair = |lhs_raw: &str,
                          rhs_raw: &str,
                          chained_sep: Option<&str>|
     -> Result<bool, String> {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        let lhs = lhs_raw.trim_end_matches(' ');
        let rhs = rhs_raw.trim_start_matches(' ');
        let num_word_len: usize = lhs
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let den_word_len: usize = rhs
            .chars()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let num_start = lhs.len() - num_word_len;
        let num_tok = fold_digit_homoglyphs(&lhs[num_start..]);
        let den_tok = fold_digit_homoglyphs(&rhs[..den_word_len]);
        if den_tok != denom {
            return Ok(false);
        }
        let numeric_lhs_start =
            if (1..=4).contains(&num_tok.len()) && num_tok.bytes().all(|b| b.is_ascii_digit()) {
                Some(num_start)
            } else {
                is_spelled_score_numerator(lhs)
            };
        let Some(ctx_lhs_end) = numeric_lhs_start else {
            return Ok(false);
        };
        let left_ctx = &lhs[..ctx_lhs_end];
        let right_ctx = &rhs[den_word_len..];
        if let Some(sep) = chained_sep
            && (left_ctx.trim_end_matches(' ').ends_with(sep)
                || right_ctx.trim_start_matches(' ').starts_with(sep))
        {
            return Ok(false);
        }
        if has_nearby_context_match_counted(left_ctx, right_ctx, ops, is_core_score_context_word)? {
            return Ok(true);
        }
        if has_adjacent_counted_noun(left_ctx, right_ctx) {
            return Ok(false);
        }
        if has_nearby_context_match_counted(
            left_ctx,
            right_ctx,
            ops,
            is_extended_ratio_score_context_word,
        )? {
            return Ok(true);
        }
        Ok(is_standalone_bracketed_or_table_ratio(left_ctx, right_ctx))
    };
    for sep in ["/", ":", "\u{00F7}"] {
        let chained = (sep == "/" || sep == ":").then_some(sep);
        for (sep_idx, _) in norm.match_indices(sep) {
            if check_pair(&norm[..sep_idx], &norm[sep_idx + sep.len()..], chained)? {
                return Ok(true);
            }
        }
    }
    for (of_idx, _) in norm.match_indices("of") {
        let before = &norm[..of_idx];
        let after = &norm[of_idx + "of".len()..];
        if before.ends_with(' ') && after.starts_with(' ') {
            let trimmed = before.trim_end_matches(' ');
            let lhs = trimmed
                .strip_suffix("out")
                .filter(|s| s.is_empty() || s.ends_with(' '))
                .unwrap_or(trimmed);
            if check_pair(lhs, after, None)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Check whether normalized `norm` contains a contextual percentage rating label
/// (`<1..=3 digits>%`, `<1..=3 digits> %`, or `<1..=3 digits> percent`), requiring nearby
/// rating/review/audit/quality/verdict vocabulary so ordinary prose about coverage or speedups
/// never triggers false positives.
fn contains_percentage_score_checked(norm: &str, ops: &mut usize) -> Result<bool, String> {
    let mut check_lhs = |lhs_raw: &str, rhs_raw: &str| -> Result<bool, String> {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        let lhs = lhs_raw.trim_end_matches(' ');
        let num_word_len: usize = lhs
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let num_start = lhs.len() - num_word_len;
        let num_tok = fold_digit_homoglyphs(&lhs[num_start..]);
        let numeric_lhs_start =
            if (1..=3).contains(&num_tok.len()) && num_tok.bytes().all(|b| b.is_ascii_digit()) {
                Some(num_start)
            } else {
                is_spelled_score_numerator(lhs)
            };
        if let Some(ctx_lhs_end) = numeric_lhs_start {
            has_nearby_context_match_counted(
                &lhs[..ctx_lhs_end],
                rhs_raw,
                ops,
                is_percentage_score_context_word,
            )
        } else {
            Ok(false)
        }
    };
    for (pct_idx, _) in norm.match_indices('%') {
        let after = norm[pct_idx..].strip_prefix('%').unwrap_or("");
        if check_lhs(&norm[..pct_idx], after)? {
            return Ok(true);
        }
    }
    for (word_idx, _) in norm.match_indices("percent") {
        let before = &norm[..word_idx];
        let after = &norm[word_idx + "percent".len()..];
        let left_ok = before.chars().next_back().is_none_or(|c| !is_word_char(c));
        let right_ok = after.chars().next().is_none_or(|c| !is_word_char(c));
        if left_ok && right_ok && check_lhs(before, after)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
fn contains_ratio_score(norm: &str, denominator: u32) -> Result<bool, String> {
    let mut ops = 0usize;
    contains_ratio_score_checked(norm, denominator, &mut ops)
}

/// Extract contiguous Unicode word tokens with their byte spans from normalized text.
fn extract_word_tokens(norm: &str) -> Vec<(&str, usize, usize)> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in norm.char_indices() {
        if is_word_char(ch) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            tokens.push((&norm[s..idx], s, idx));
        }
    }
    if let Some(s) = start {
        tokens.push((&norm[s..], s, norm.len()));
    }
    tokens
}

/// Extract an alphabetic stem (`>= 3` ASCII lowercase letters) when `tok` ends with
/// `[v]?<1+ ASCII digits><optional single ASCII lowercase letter>` (e.g. `stem4`, `stem4o`, `stemv2`).
fn strip_numeric_affix_stem(tok: &str) -> Option<&str> {
    let without_tail_letter = tok
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .unwrap_or(tok);
    let before_digits = without_tail_letter.trim_end_matches(|c: char| c.is_ascii_digit());
    if before_digits.len() == without_tail_letter.len() {
        return None;
    }
    let stem = before_digits
        .strip_suffix('v')
        .filter(|s| s.len() >= 3)
        .unwrap_or(before_digits);
    if stem.len() >= 3 && stem.bytes().all(|b| b.is_ascii_lowercase()) {
        Some(stem)
    } else {
        None
    }
}

/// Narrow set of authorship/tooling compound suffixes stripped during hashed-term checks
/// when the remaining stem is at least 3 ASCII lowercase letters.
const AUTHORSHIP_COMPOUND_SUFFIXES: [&str; 10] = [
    "bot",
    "code",
    "cli",
    "ai",
    "agent",
    "assistant",
    "generated",
    "authored",
    "model",
    "llm",
];

fn strip_authorship_suffix(tok: &str) -> Option<&str> {
    for suffix in AUTHORSHIP_COMPOUND_SUFFIXES {
        if let Some(stem) = tok.strip_suffix(suffix)
            && stem.len() >= 3
            && stem.bytes().all(|b| b.is_ascii_lowercase())
        {
            return Some(stem);
        }
    }
    None
}

fn lookup_hashed_term_direct(tok: &str, hashes: &HashSet<[u8; 32]>, memo: &mut HashMemo) -> bool {
    if memo.contains_hash(tok, hashes) {
        return true;
    }
    strip_authorship_suffix(tok).is_some_and(|stem| memo.contains_hash(stem, hashes))
}

fn lookup_hashed_term_or_plural(
    tok: &str,
    hashes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    if lookup_hashed_term_direct(tok, hashes, memo) {
        return true;
    }
    for suffix in ["es", "s"] {
        if let Some(singular) = tok.strip_suffix(suffix)
            && !singular.is_empty()
            && lookup_hashed_term_direct(singular, hashes, memo)
        {
            return true;
        }
    }
    false
}

/// Match SHA-256 hashed terms against normalized whole tokens (including `s`/`es` plurals
/// and narrowly defined authorship suffixes), separator-joined adjacent bi-grams,
/// version/numeric-affixed stems (`<stem>[v]?<digits>[<ascii-letter>]`), and leetspeak-folded
/// mixed alphanumeric tokens. Single-character token runs are evaluated in a shared pass by
/// [`scan_single_char_runs`].
///
/// Intentional boundary: arbitrary alphabetic compound words (outside the explicit
/// authorship suffix list, separator boundaries, or numeric affixes) are not
/// substring-matched to avoid false positives on ordinary technical vocabulary.
fn contains_hashed_term(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    hashes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    if hashes.is_empty() {
        return false;
    }
    for (idx, &(tok, _, end)) in tokens.iter().enumerate() {
        if memo.budget_exceeded {
            return false;
        }
        if lookup_hashed_term_or_plural(tok, hashes, memo) {
            return true;
        }
        if let Some(stem) = strip_numeric_affix_stem(tok)
            && memo.contains_hash(stem, hashes)
        {
            return true;
        }
        for folded in fold_leetspeak_candidates(tok) {
            if lookup_hashed_term_or_plural(&folded, hashes, memo) {
                return true;
            }
            if let Some(stem) = strip_numeric_affix_stem(&folded)
                && memo.contains_hash(stem, hashes)
            {
                return true;
            }
        }
        if let Some(&(next_tok, next_start, next_end)) = tokens.get(idx + 1) {
            let between = &norm[end..next_start];
            if !between.is_empty() && between.chars().all(is_term_separator) {
                let bigram = format!("{tok} {next_tok}");
                if lookup_hashed_term_or_plural(&bigram, hashes, memo) {
                    return true;
                }
                // Bounded 2-fragment separator-collapsed concatenation catches partial splits
                // across punctuation and whitespace as well as two-word spellings of joined
                // forbidden terms.
                let joined = format!("{tok}{next_tok}");
                if lookup_hashed_term_or_plural(&joined, hashes, memo) {
                    return true;
                }
                if let Some(stem) = strip_numeric_affix_stem(&joined)
                    && memo.contains_hash(stem, hashes)
                {
                    return true;
                }
                // Bounded 3-fragment separator-collapsed concatenation catches tri-split terms
                // without blowing up hash work on long normal prose/identifier triples.
                if let Some(&(third_tok, third_start, _)) = tokens.get(idx + 2)
                    && joined.len() + third_tok.len() <= 24
                {
                    let between2 = &norm[next_end..third_start];
                    if !between2.is_empty() && between2.chars().all(is_term_separator) {
                        let joined3 = format!("{joined}{third_tok}");
                        if lookup_hashed_term_or_plural(&joined3, hashes, memo) {
                            return true;
                        }
                        if let Some(stem) = strip_numeric_affix_stem(&joined3)
                            && memo.contains_hash(stem, hashes)
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn numeric_suffix_digit_count(token: &str) -> Option<usize> {
    if token.is_empty() {
        return None;
    }
    // Apply digit-letter homoglyph folding (`o` -> `0`, `l`/`i` -> `1`) to single-letter
    // homoglyphs (`o`, `l`) and mixed-digit operands (`1o`, `o0`) while leaving ordinary
    // alphabetic words (`oil`, `alpha`) and Roman numerals untouched.
    let normalized = if matches!(token, "o" | "l") || token.bytes().any(|b| b.is_ascii_digit()) {
        fold_digit_homoglyphs(token)
    } else {
        token.to_owned()
    };
    let bytes = normalized.as_bytes();
    let digits_slice = if bytes.last().is_some_and(u8::is_ascii_lowercase) {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    if !digits_slice.is_empty() && digits_slice.iter().all(u8::is_ascii_digit) {
        Some(digits_slice.len())
    } else {
        None
    }
}

fn lookup_hashed_prefix_direct(
    tok: &str,
    prefixes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> Option<usize> {
    if let Some(min_digits) = memo.get_prefix(tok, prefixes) {
        return Some(min_digits);
    }
    for suffix in ["es", "s"] {
        if let Some(singular) = tok.strip_suffix(suffix)
            && !singular.is_empty()
            && let Some(min_digits) = memo.get_prefix(singular, prefixes)
        {
            return Some(min_digits);
        }
    }
    None
}

fn lookup_hashed_prefix_or_plural(
    tok: &str,
    prefixes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> Option<usize> {
    if let Some(min_digits) = lookup_hashed_prefix_direct(tok, prefixes, memo) {
        return Some(min_digits);
    }
    for folded in fold_leetspeak_candidates(tok) {
        if let Some(min_digits) = lookup_hashed_prefix_direct(&folded, prefixes, memo) {
            return Some(min_digits);
        }
    }
    None
}

fn matches_concatenated_lettered_prefix(
    tok: &str,
    last_case: SourceCharCase,
    stem_all_upper: bool,
    prefixes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    let mut chars = tok.chars();
    let Some(last) = chars.next_back() else {
        return false;
    };
    if !last.is_ascii_lowercase() {
        return false;
    }
    let stem = chars.as_str();
    if stem.is_empty() {
        return false;
    }
    let exempt_ordinary_inflection = (last_case == SourceCharCase::KnownLower
        && matches!(last, 'd' | 'r' | 's' | 'y'))
        || (last_case == SourceCharCase::KnownUpper && stem_all_upper && last == 's');
    if exempt_ordinary_inflection {
        // Grant the ordinary lowercase inflection exemption (`<prefix>d`, `<prefix>r`, `<prefix>s`,
        // `<prefix>y`) only on positive lowercase provenance (ASCII, fullwidth, or mathematical
        // lowercase), and preserve all-caps bare plurals (`<PREFIX>S`, e.g. `CHANNELS`, `LANES`).
        // Mixed-case uppercase suffixes (`<prefix>D`/`R`/`S`/`Y`), non-plural all-caps suffixes
        // (`<PREFIX>D`/`R`/`Y`), and ambiguous/confusable/small-capital/modifier-capital foldings
        // fail closed, while plural-stem glued labels (`<prefix>s<l>` / `<prefix>es<l>`) are still
        // caught through the shared direct-lookup helper.
        return ["es", "s"].into_iter().any(|suffix| {
            stem.strip_suffix(suffix).is_some_and(|singular| {
                !singular.is_empty() && lookup_hashed_term_direct(singular, prefixes, memo)
            })
        });
    }
    lookup_hashed_term_or_plural(stem, prefixes, memo)
}

fn contains_hashed_lettered_prefix(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    byte_case: &[SourceCharCase],
    prefixes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    for (idx, &(tok, start, end)) in tokens.iter().enumerate() {
        if memo.budget_exceeded {
            return false;
        }
        // Case A: concatenated `<prefix><letter>` or `<prefix>(s|es)<letter>` within a single token.
        let last_case = end
            .checked_sub(1)
            .and_then(|pos| byte_case.get(pos).copied())
            .unwrap_or(SourceCharCase::Ambiguous);
        let stem_all_upper = end
            .checked_sub(1)
            .and_then(|stem_end| byte_case.get(start..stem_end))
            .is_some_and(|slice| slice.iter().all(|&case| case == SourceCharCase::KnownUpper));
        if matches_concatenated_lettered_prefix(tok, last_case, stem_all_upper, prefixes, memo) {
            return true;
        }
        // Case B: `<prefix>[s|es]?<sep>+<single ASCII lowercase letter>` across two adjacent tokens.
        if let Some(&(next_tok, next_start, _)) = tokens.get(idx + 1)
            && next_tok.len() == 1
            && next_tok.as_bytes()[0].is_ascii_lowercase()
        {
            let between = &norm[end..next_start];
            if !between.is_empty()
                && between.chars().all(is_term_separator)
                && lookup_hashed_term_or_plural(tok, prefixes, memo)
            {
                return true;
            }
        }
    }
    false
}

fn matches_concatenated_numbered_prefix(
    tok: &str,
    prefixes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> bool {
    let tok_without_letter = tok
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .filter(|stem| stem.as_bytes().last().is_some_and(u8::is_ascii_digit))
        .unwrap_or(tok);
    let trailing_digits = tok_without_letter
        .as_bytes()
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let prefix_part = &tok_without_letter[..tok_without_letter.len() - trailing_digits];
    memo.get_prefix(prefix_part, prefixes)
        .or_else(|| {
            fold_leetspeak_candidates(prefix_part)
                .into_iter()
                .find_map(|c| memo.get_prefix(&c, prefixes))
        })
        .is_some_and(|min_digits| trailing_digits >= min_digits)
}

fn is_algorithm_step_vocabulary(tok: &str) -> bool {
    let without_letter = tok
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .filter(|stem| stem.as_bytes().last().is_some_and(u8::is_ascii_digit))
        .unwrap_or(tok);
    let stem = without_letter.trim_end_matches(|c: char| c.is_ascii_digit());
    matches!(stem, "step" | "steps" | "round" | "rounds")
}

/// Narrow citation-context exception: allow numbered algorithm step/round descriptions
/// immediately preceded by a well-formed standards citation
/// (`FIPS 180-4`, `FIPS 202`, `NIST SP 800-185`, `RFC 8032`, etc.) with at most six optional
/// structural citation tokens (`section`/`sec`/`clause`/`appendix`/`algorithm`/`table` and
/// numeric section components) between the standard number and the label. Unrelated planning
/// prefixes are never exempted by citations.
///
/// Design note: matching by standard-body token + numeric-shape identifier is intentional so
/// newly published standards do not require an allowlist update; the exemption is strictly
/// bounded to algorithm step/round vocabulary immediately adjacent to the citation.
fn is_standards_citation_context(tokens: &[(&str, usize, usize)], idx: usize) -> bool {
    let Some(&(current_tok, _, _)) = tokens.get(idx) else {
        return false;
    };
    if !is_algorithm_step_vocabulary(current_tok) {
        return false;
    }
    let start = idx.saturating_sub(7);
    let window = &tokens[start..idx];
    for (pos, &(tok, _, _)) in window.iter().enumerate() {
        if !matches!(tok, "fips" | "rfc" | "nist" | "ieee" | "iso" | "iec") {
            continue;
        }
        let after_body = &window[pos + 1..];
        let rest = match after_body {
            [("sp", _, _), (num, _, _), tail @ ..] if num.bytes().all(|b| b.is_ascii_digit()) => {
                tail
            }
            [(num, _, _), tail @ ..] if num.bytes().all(|b| b.is_ascii_digit()) => tail,
            _ => continue,
        };
        if rest.iter().all(|&(t, _, _)| {
            t.bytes().all(|b| b.is_ascii_digit())
                || matches!(
                    t,
                    "section" | "sec" | "clause" | "appendix" | "algorithm" | "table"
                )
        }) {
            return true;
        }
    }
    false
}

fn contains_hashed_numbered_prefix(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    prefixes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    for (idx, &(tok, _, end)) in tokens.iter().enumerate() {
        if memo.budget_exceeded {
            return false;
        }
        if is_standards_citation_context(tokens, idx) {
            continue;
        }
        // Case A: concatenated `<prefix><digits>[a-z]?` within a single token.
        if matches_concatenated_numbered_prefix(tok, prefixes, memo) {
            return true;
        }
        // Case B: `<prefix>[s]?<sep>+<digits[a-z]? | roman | spelled cardinal>` across two adjacent tokens.
        if let Some(&(next_tok, next_start, _)) = tokens.get(idx + 1) {
            let between = &norm[end..next_start];
            if !between.is_empty()
                && between.chars().all(is_term_separator)
                && let Some(min_digits) = lookup_hashed_prefix_or_plural(tok, prefixes, memo)
            {
                if let Some(digit_len) = numeric_suffix_digit_count(next_tok)
                    && digit_len >= min_digits
                {
                    return true;
                }
                if is_roman_or_spelled_cardinal(next_tok) {
                    return true;
                }
            }
        }
    }
    false
}

/// Shared single-character token-run pass across hashed terms, lettered prefixes, and numbered
/// prefixes so each bounded run (`3..=16` single-char tokens) is constructed once per position.
fn scan_single_char_runs(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    term_hashes: &HashSet<[u8; 32]>,
    lettered_hashes: &HashSet<[u8; 32]>,
    numbered_hashes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> Result<(), String> {
    let check_terms = !term_hashes.is_empty();
    let check_lettered = !lettered_hashes.is_empty();
    let check_numbered = !numbered_hashes.is_empty();
    let mut joined = String::with_capacity(16);
    for (idx, &(tok, _, end)) in tokens.iter().enumerate() {
        if memo.budget_exceeded {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        if tok.len() != 1 {
            continue;
        }
        joined.clear();
        joined.push_str(tok);
        let mut prev_end = end;
        for &(next_tok, next_start, next_end) in tokens[idx + 1..].iter().take(15) {
            if memo.budget_exceeded {
                return Err("hygiene-work-budget-exceeded".to_owned());
            }
            let between = &norm[prev_end..next_start];
            if between.is_empty() || !between.chars().all(is_term_separator) {
                break;
            }
            if check_lettered
                && next_tok.len() == 1
                && next_tok.as_bytes()[0].is_ascii_lowercase()
                && lookup_hashed_term_or_plural(&joined, lettered_hashes, memo)
            {
                return Err("forbidden-public-neutrality-marker".to_owned());
            }
            if check_numbered
                && let Some(min_digits) =
                    lookup_hashed_prefix_or_plural(&joined, numbered_hashes, memo)
            {
                if let Some(digit_len) = numeric_suffix_digit_count(next_tok)
                    && digit_len >= min_digits
                {
                    return Err("forbidden-transient-planning-label".to_owned());
                }
                if is_roman_or_spelled_cardinal(next_tok) {
                    return Err("forbidden-transient-planning-label".to_owned());
                }
            }
            if next_tok.len() != 1 {
                break;
            }
            joined.push_str(next_tok);
            prev_end = next_end;
            if check_terms
                && joined.len() >= 3
                && lookup_hashed_term_or_plural(&joined, term_hashes, memo)
            {
                return Err("forbidden-public-neutrality-marker".to_owned());
            }
            if check_numbered
                && matches_concatenated_numbered_prefix(&joined, numbered_hashes, memo)
            {
                return Err("forbidden-transient-planning-label".to_owned());
            }
        }
    }
    if memo.budget_exceeded {
        return Err("hygiene-work-budget-exceeded".to_owned());
    }
    Ok(())
}

fn validate_normalized_public_neutrality(
    normalized: &NormalizedHygieneText,
    policy: &TextHygienePolicy,
    memo: &mut HashMemo,
) -> Result<(), String> {
    let norm = normalized.text.as_str();
    let byte_case = normalized.byte_case.as_slice();
    for domain in &policy.forbidden_domains {
        if contains_domain_suffix(norm, domain) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
    }
    for term in &policy.forbidden_terms {
        if contains_bounded_term(norm, term) {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
    }
    let mut ratio_ops = 0usize;
    for &denom in &policy.ratio_denominators {
        if contains_ratio_score_checked(norm, denom, &mut ratio_ops)? {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
    }
    if !policy.ratio_denominators.is_empty()
        && contains_percentage_score_checked(norm, &mut ratio_ops)?
    {
        return Err("forbidden-public-neutrality-marker".to_owned());
    }
    for (prefix, min_digits) in &policy.numbered_prefixes {
        if contains_numbered_prefix(norm, prefix, *min_digits) {
            return Err("forbidden-transient-planning-label".to_owned());
        }
    }
    if !policy.forbidden_term_sha256.is_empty()
        || !policy.lettered_prefix_sha256.is_empty()
        || !policy.numbered_prefix_sha256.is_empty()
    {
        let term_hashes: HashSet<[u8; 32]> = policy
            .forbidden_term_sha256
            .iter()
            .filter_map(|h| hex_to_sha256_bytes(h))
            .collect();
        let lettered_hashes: HashSet<[u8; 32]> = policy
            .lettered_prefix_sha256
            .iter()
            .filter_map(|h| hex_to_sha256_bytes(h))
            .collect();
        let numbered_hashes: HashMap<[u8; 32], usize> = policy
            .numbered_prefix_sha256
            .iter()
            .filter_map(|(h, &d)| hex_to_sha256_bytes(h).map(|b| (b, d)))
            .collect();
        let tokens = extract_word_tokens(norm);
        if contains_hashed_term(&tokens, norm, &term_hashes, memo)
            || contains_hashed_lettered_prefix(&tokens, norm, byte_case, &lettered_hashes, memo)
        {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
        if memo.budget_exceeded {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        if contains_hashed_numbered_prefix(&tokens, norm, &numbered_hashes, memo) {
            return Err("forbidden-transient-planning-label".to_owned());
        }
        if memo.budget_exceeded {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        scan_single_char_runs(
            &tokens,
            norm,
            &term_hashes,
            &lettered_hashes,
            &numbered_hashes,
            memo,
        )?;
    }
    Ok(())
}

/// Validate public text against a configurable [`TextHygienePolicy`].
///
/// Validates the full decoded source first (so HTML comments and tag attributes are never
/// discarded prior to inspection), then also validates the markup-stripped view to catch
/// markers split across inline HTML tags or comments.
/// Validate public neutrality using a caller-supplied [`TextHygienePolicy`].
pub(crate) fn validate_public_neutrality_with_policy(
    content: &str,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if content.chars().any(is_forbidden_bidi_control) {
        return Err("forbidden-bidi-control".to_owned());
    }
    let decoded = decode_obfuscated_encodings_checked(content)?;
    if decoded.chars().any(is_forbidden_bidi_control) {
        return Err("forbidden-bidi-control".to_owned());
    }
    let mut memo = HashMemo::new();
    let norm = normalize_decoded_for_hygiene_with_case(&decoded);
    validate_normalized_public_neutrality(&norm, policy, &mut memo)?;
    let (stripped, html_changed) = strip_html_markup(&decoded)?;
    let md_source = if html_changed {
        let stripped_norm = normalize_for_hygiene_with_case_checked(&stripped)?;
        memo.hash_ops = 0;
        validate_normalized_public_neutrality(&stripped_norm, policy, &mut memo)?;
        stripped.as_str()
    } else {
        decoded.as_str()
    };
    let (md_stripped, md_changed) = strip_markdown_formatting(md_source);
    if md_changed {
        let md_norm = normalize_for_hygiene_with_case_checked(&md_stripped)?;
        memo.hash_ops = 0;
        validate_normalized_public_neutrality(&md_norm, policy, &mut memo)?;
    }
    Ok(())
}

/// Validate arbitrary public text for internal endpoints and configured hygiene rules.
pub(crate) fn validate_text_neutrality_with_policy(
    content: &str,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    validate_no_internal_endpoints(content)?;
    validate_public_neutrality_with_policy(content, policy)
}

fn parse_dco_signoff_line<'a>(
    line: &'a str,
    author: &str,
    committer: &str,
) -> Option<(&'a str, &'a str)> {
    let rest = line.strip_prefix("Signed-off-by: ")?;
    let (name_part, email_part) = rest.rsplit_once(" <")?;
    let email = email_part.strip_suffix('>')?;
    let name = name_part.trim();
    if !name.is_empty()
        && !email.is_empty()
        && !email.chars().any(char::is_whitespace)
        && email.contains('@')
        && (email.eq_ignore_ascii_case(author) || email.eq_ignore_ascii_case(committer))
    {
        Some((name, email))
    } else {
        None
    }
}

fn is_matching_dco_signoff_line(line: &str, author: &str, committer: &str) -> bool {
    parse_dco_signoff_line(line, author, committer).is_some()
}

/// Validate that the final trailer paragraph of a commit message contains a well-formed
/// DCO `Signed-off-by:` trailer whose email matches `author_email` or `committer_email`.
pub(crate) fn has_valid_dco_signoff(
    message: &str,
    author_email: &str,
    committer_email: &str,
) -> bool {
    let lines: Vec<&str> = message.lines().map(|l| l.trim_end_matches('\r')).collect();
    let Some(last_non_empty) = lines.iter().rposition(|l| !l.trim().is_empty()) else {
        return false;
    };
    let author = author_email.trim();
    let committer = committer_email.trim();
    lines[..=last_non_empty]
        .iter()
        .rev()
        .take_while(|l| !l.trim().is_empty())
        .any(|line| is_matching_dco_signoff_line(line, author, committer))
}

/// Split a commit body into prose lines (subject to full neutrality checks) and matching
/// final-paragraph DCO `Signed-off-by:` trailer lines (subject to full neutrality checks).
fn split_dco_trailer_lines<'a>(
    message: &'a str,
    author_email: &str,
    committer_email: &str,
) -> (String, Vec<&'a str>) {
    let lines: Vec<&str> = message.lines().map(|l| l.trim_end_matches('\r')).collect();
    let Some(last_non_empty) = lines.iter().rposition(|l| !l.trim().is_empty()) else {
        return (String::new(), Vec::new());
    };
    let trailer_start = lines[..=last_non_empty]
        .iter()
        .rposition(|l| l.trim().is_empty())
        .unwrap_or(0);
    let author = author_email.trim();
    let committer = committer_email.trim();
    let mut prose = String::with_capacity(message.len());
    let mut dco_lines = Vec::new();
    for (idx, &line) in lines.iter().enumerate() {
        if idx >= trailer_start && is_matching_dco_signoff_line(line, author, committer) {
            dco_lines.push(line);
        } else {
            prose.push_str(line);
            prose.push('\n');
        }
    }
    (prose, dco_lines)
}

/// Validate `base..head` revision-range syntax before passing anything to `git`.
pub(crate) fn validate_git_range_syntax(range: &str) -> Result<(&str, &str), String> {
    if range.is_empty()
        || range.chars().any(char::is_whitespace)
        || range.contains('\0')
        || range.starts_with('-')
    {
        return Err("invalid-git-range".to_owned());
    }
    let Some((base, head)) = range.split_once("..") else {
        return Err("invalid-git-range".to_owned());
    };
    if base.is_empty()
        || head.is_empty()
        || base.starts_with('-')
        || head.starts_with('-')
        || head.contains("..")
    {
        return Err("invalid-git-range".to_owned());
    }
    Ok((base, head))
}

fn is_valid_identity_email(email: &str) -> bool {
    if email.is_empty() || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
}

/// Validate NUL-delimited `git log --format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00` records
/// for identity/message hygiene and optional DCO sign-off.
pub(crate) fn validate_git_log_records(
    raw: &str,
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    let mut record_count = 0usize;
    for chunk in raw.split('\0') {
        let record = chunk.trim_start_matches('\n');
        if record.is_empty() {
            continue;
        }
        record_count += 1;
        let mut fields = record.splitn(5, '\x1f');
        let (
            Some(author_name),
            Some(author_email),
            Some(committer_name),
            Some(committer_email),
            Some(body),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err("malformed-git-log-record".to_owned());
        };
        if author_name.trim().is_empty()
            || committer_name.trim().is_empty()
            || author_name.chars().any(char::is_control)
            || committer_name.chars().any(char::is_control)
            || !is_valid_identity_email(author_email)
            || !is_valid_identity_email(committer_email)
            || body.contains('\x1f')
        {
            return Err("malformed-git-log-record".to_owned());
        }
        for identity_field in [author_name, author_email, committer_name, committer_email] {
            validate_text_neutrality_with_policy(identity_field, policy)?;
        }
        let (prose_body, dco_lines) = split_dco_trailer_lines(body, author_email, committer_email);
        for dco_line in dco_lines {
            if let Some((dco_name, dco_email)) =
                parse_dco_signoff_line(dco_line, author_email.trim(), committer_email.trim())
            {
                validate_text_neutrality_with_policy(dco_name, policy)?;
                validate_text_neutrality_with_policy(dco_email, policy)?;
            }
        }
        validate_text_neutrality_with_policy(&prose_body, policy)?;
        if require_dco && !has_valid_dco_signoff(body, author_email, committer_email) {
            return Err("missing-dco-signoff".to_owned());
        }
    }
    if record_count == 0 {
        return Err("empty-git-commit-range".to_owned());
    }
    Ok(())
}

/// Build a hardened `git` subprocess command targeting `repo_root` without inheriting
/// any ambient `GIT_*` environment overrides or invoking hooks/signature output.
fn git_command(repo_root: &Path) -> Command {
    git_command_with_bin("git", repo_root)
}

fn git_command_with_bin(git_bin: &str, repo_root: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(repo_root)
        .args([
            "--no-replace-objects",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "log.showSignature=false",
            "-c",
            "color.ui=never",
        ]);
    cmd
}

fn kill_child_shared(child: &Mutex<Child>) {
    if let Ok(mut guard) = child.lock() {
        let _ = guard.kill();
    }
}

/// Spawn `cmd` with piped stdout/stderr and stream both concurrently with hard byte caps
/// and the default wall-clock deadline, killing and reaping the child immediately on stream
/// overflow or timeout.
fn run_git_command_bounded(
    cmd: &mut Command,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<(bool, Vec<u8>), String> {
    run_git_command_bounded_with_timeout(
        cmd,
        max_stdout_bytes,
        max_stderr_bytes,
        DEFAULT_GIT_COMMAND_TIMEOUT,
    )
}

fn run_git_command_bounded_with_timeout(
    cmd: &mut Command,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    timeout: Duration,
) -> Result<(bool, Vec<u8>), String> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("io-error: {e}"))?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("io-error: missing-child-stdout".to_owned());
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("io-error: missing-child-stderr".to_owned());
    };

    let shared_child = Mutex::new(child);
    let child_ref = &shared_child;
    let running = (Mutex::new(true), Condvar::new());
    let running_ref = &running;
    let timed_out = AtomicBool::new(false);
    let timed_out_ref = &timed_out;

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let watchdog = scope.spawn(move || {
            let (lock, cvar) = running_ref;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (guard, _) = cvar
                .wait_timeout_while(guard, timeout, |still_running| *still_running)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *guard {
                timed_out_ref.store(true, Ordering::SeqCst);
                kill_child_shared(child_ref);
            }
        });
        let stderr_handle = scope.spawn(move || {
            let res = read_bounded(stderr_pipe, max_stderr_bytes);
            if res.is_err() {
                kill_child_shared(child_ref);
            }
            res
        });
        let stdout_res = read_bounded(stdout_pipe, max_stdout_bytes);
        if stdout_res.is_err() {
            kill_child_shared(child_ref);
        }
        let stderr_res = match stderr_handle.join() {
            Ok(res) => res,
            Err(_) => {
                kill_child_shared(child_ref);
                Err("io-error: stderr-reader-panicked".to_owned())
            }
        };
        {
            let (lock, cvar) = running_ref;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = false;
            cvar.notify_all();
        }
        let _ = watchdog.join();
        (stdout_res, stderr_res)
    });

    let mut child = shared_child
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if timed_out.load(Ordering::SeqCst) {
        let _ = child.kill();
        let _ = child.wait();
        return Err("git-command-timed-out".to_owned());
    }
    let stdout = match (stdout_res, stderr_res) {
        (Ok(stdout), Ok(_stderr)) => stdout,
        (Err(err), _) | (_, Err(err)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((status.success(), stdout)),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("git-command-timed-out".to_owned());
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("io-error: {e}"));
            }
        }
    }
}

fn verify_git_commit_rev(repo_root: &Path, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let mut cmd = git_command(repo_root);
    cmd.args(["rev-parse", "--verify", "--end-of-options", &spec]);
    let (ok, stdout) =
        run_git_command_bounded(&mut cmd, MAX_GIT_STDERR_BYTES, MAX_GIT_STDERR_BYTES)?;
    if ok {
        Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
    } else {
        Err("invalid-git-range".to_owned())
    }
}

/// Build the effective commit range `<merge_base>..<head_oid>` from `git merge-base` output.
///
/// Scoping inspection to the merge-base rather than `base_oid..head_oid` keeps verification
/// anchored to commits introduced by `head_oid` even when the target branch has advanced
/// independently, while still failing closed on unrelated or empty/reversed histories.
fn select_effective_git_range(
    head_oid: &str,
    merge_base_ok: bool,
    merge_base_stdout: &[u8],
) -> Result<String, String> {
    if !merge_base_ok {
        return Err("unrelated-git-commit-range".to_owned());
    }
    let merge_base = String::from_utf8_lossy(merge_base_stdout).trim().to_owned();
    if merge_base.is_empty() || merge_base == head_oid {
        return Err("empty-git-commit-range".to_owned());
    }
    Ok(format!("{merge_base}..{head_oid}"))
}

fn resolve_git_merge_base_range(
    repo_root: &Path,
    base_oid: &str,
    head_oid: &str,
) -> Result<String, String> {
    if base_oid == head_oid {
        return Err("empty-git-commit-range".to_owned());
    }
    let mut cmd = git_command(repo_root);
    cmd.args(["merge-base", "--end-of-options", base_oid, head_oid]);
    let (ok, stdout) =
        run_git_command_bounded(&mut cmd, MAX_GIT_STDERR_BYTES, MAX_GIT_STDERR_BYTES)?;
    select_effective_git_range(head_oid, ok, &stdout)
}

fn handle_git_log_output(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    if !status_ok {
        return Err("git-log-failed".to_owned());
    }
    let text = String::from_utf8(stdout.to_vec()).map_err(|_| "non-utf8-git-log".to_owned())?;
    validate_git_log_records(&text, policy, require_dco)
}

/// Parse a unified diff hunk header (`@@ -old_start[,old_count] +new_start[,new_count] @@...`)
/// and return `new_line_count` after validating both range specifiers.
fn parse_hunk_new_line_count(line: &str) -> Option<usize> {
    let body = line.strip_prefix("@@ ")?;
    let (ranges, _) = body.split_once(" @@")?;
    let mut parts = ranges.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let parse_count = |spec: &str| -> Option<usize> {
        match spec.split_once(',') {
            Some((_, count)) => count.parse::<usize>().ok(),
            None => Some(1),
        }
    };
    let _ = parse_count(old_part)?;
    parse_count(new_part)
}

fn is_gitattributes_path(path: &str) -> bool {
    path == ".gitattributes" || path.ends_with("/.gitattributes")
}

fn line_disables_git_diff(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    trimmed
        .split_whitespace()
        .skip(1)
        .any(|attr| matches!(attr, "-diff" | "!diff" | "diff=false" | "binary"))
}

/// Structurally parse a unified Git patch stream (`diff --git`, `---`/`+++` headers, `@@` hunks)
/// and validate added lines per file so header-like content (`++ ...`) inside hunks is never
/// dropped, `.gitattributes` cannot disable diff scanning, and each file receives its own
/// neutrality work budget.
fn validate_git_patch_added_content_with_limit(
    patch: &str,
    policy: &TextHygienePolicy,
    max_added_bytes: usize,
) -> Result<(), String> {
    let mut current_path = String::new();
    let mut current_added = String::new();
    let mut total_added_bytes: usize = 0;
    let mut new_rem: usize = 0;

    let flush_file = |added: &mut String| -> Result<(), String> {
        if !added.is_empty() {
            validate_text_neutrality_with_policy(added, policy)?;
            added.clear();
        }
        Ok(())
    };

    for line in patch.lines() {
        if new_rem != 0 {
            if let Some(rest) = line.strip_prefix('+') {
                new_rem = new_rem.saturating_sub(1);
                if is_gitattributes_path(&current_path) && line_disables_git_diff(rest) {
                    return Err("forbidden-gitattributes-diff-override".to_owned());
                }
                let next_total = total_added_bytes
                    .saturating_add(rest.len())
                    .saturating_add(1);
                if next_total > max_added_bytes {
                    return Err("oversized-hygiene-input".to_owned());
                }
                total_added_bytes = next_total;
                current_added.push_str(rest);
                current_added.push('\n');
                continue;
            } else if matches!(line.as_bytes().first(), Some(b'-' | b'\\')) {
                // Deletion or `\ No newline at end of file` line inside an active hunk.
                continue;
            } else if line.starts_with(' ') {
                new_rem = new_rem.saturating_sub(1);
                continue;
            }
            // Defensive resync if a malformed stream ends a hunk early: re-evaluate as header.
            new_rem = 0;
        }

        if line.starts_with("diff --git ") {
            flush_file(&mut current_added)?;
            current_path.clear();
            if let Some(b_part) = line.rsplit(" b/").next()
                && line.contains(" b/")
            {
                current_path = b_part.to_owned();
            }
        } else if let Some(b_path) = line.strip_prefix("+++ b/") {
            current_path = b_path.to_owned();
        } else if line.starts_with("Binary files ") {
            return Err("binary-diff-not-allowed".to_owned());
        } else if let Some(n) = parse_hunk_new_line_count(line) {
            new_rem = n;
        }
    }
    flush_file(&mut current_added)
}

fn handle_git_patch_output_with_limits(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
    max_stdout_bytes: usize,
    max_added_bytes: usize,
) -> Result<(), String> {
    if !status_ok {
        return Err("git-log-failed".to_owned());
    }
    if stdout.len() > max_stdout_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    let text =
        std::str::from_utf8(stdout).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
    validate_git_patch_added_content_with_limit(text, policy, max_added_bytes)
}

fn handle_git_patch_output(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    handle_git_patch_output_with_limits(
        status_ok,
        stdout,
        policy,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_HYGIENE_FILE_BYTES,
    )
}

fn handle_git_name_only_output(
    status_ok: bool,
    stdout: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if !status_ok {
        return Err("git-log-failed".to_owned());
    }
    for raw_path in stdout.split(|&b| b == 0) {
        if raw_path.is_empty() {
            continue;
        }
        let path_str =
            std::str::from_utf8(raw_path).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
        validate_text_neutrality_with_policy(path_str, policy)?;
    }
    Ok(())
}

fn insert_trailer_identity(out: &mut BTreeSet<String>, raw_value: &str) {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(lt) = trimmed.find('<')
        && let Some(rel_gt) = trimmed[lt + 1..].find('>')
    {
        let name = trimmed[..lt].trim();
        let email = trimmed[lt + 1..lt + 1 + rel_gt].trim();
        if !name.is_empty() {
            out.insert(name.to_ascii_lowercase());
        }
        if !email.is_empty() {
            out.insert(email.to_ascii_lowercase());
        }
        return;
    }
    out.insert(trimmed.to_ascii_lowercase());
}

fn is_contributor_trailer_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "co-authored-by" | "signed-off-by" | "authored-by" | "committed-by"
    )
}

fn parse_commit_identities(raw: &str) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut record_count = 0usize;
    for chunk in raw.split('\0') {
        let record = chunk.trim_start_matches('\n');
        if record.is_empty() {
            continue;
        }
        record_count += 1;
        let mut fields = record.splitn(5, '\x1f');
        let (
            Some(author_name),
            Some(author_email),
            Some(committer_name),
            Some(committer_email),
            Some(body),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err("commit-identity-unavailable".to_owned());
        };
        if author_name.trim().is_empty()
            || committer_name.trim().is_empty()
            || author_name.chars().any(char::is_control)
            || committer_name.chars().any(char::is_control)
            || !is_valid_identity_email(author_email)
            || !is_valid_identity_email(committer_email)
            || body.contains('\x1f')
        {
            return Err("commit-identity-unavailable".to_owned());
        }
        for field in [author_name, author_email, committer_name, committer_email] {
            out.insert(field.trim().to_ascii_lowercase());
        }
        for line in body.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if is_contributor_trailer_key(key) {
                insert_trailer_identity(&mut out, value);
            }
        }
    }
    if record_count == 0 {
        return Err("commit-identity-unavailable".to_owned());
    }
    Ok(out)
}

/// Extract case-folded author, committer, and contributor trailer (`Co-authored-by`,
/// `Signed-off-by`, `Authored-by`, `Committed-by`) identities (names and emails) across
/// `base..head` (resolved via `git merge-base`).
/// Fails closed with `"commit-identity-unavailable"` if Git metadata cannot be verified.
pub(crate) fn collect_commit_range_identities(
    repo_root: &Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<BTreeSet<String>, String> {
    if !repo_root.join(".git").exists() {
        return Err("commit-identity-unavailable".to_owned());
    }
    let head_oid = verify_git_commit_rev(repo_root, head_rev)
        .map_err(|_| "commit-identity-unavailable".to_owned())?;
    let base_oid = verify_git_commit_rev(repo_root, base_rev)
        .map_err(|_| "commit-identity-unavailable".to_owned())?;
    let effective_range = resolve_git_merge_base_range(repo_root, &base_oid, &head_oid)
        .map_err(|_| "commit-identity-unavailable".to_owned())?;
    let mut cmd = git_command(repo_root);
    cmd.args([
        "log",
        "--no-color",
        "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00",
        "--end-of-options",
        &effective_range,
    ]);
    let (ok, stdout) =
        run_git_command_bounded(&mut cmd, MAX_HYGIENE_FILE_BYTES, MAX_GIT_STDERR_BYTES)
            .map_err(|_| "commit-identity-unavailable".to_owned())?;
    if !ok {
        return Err("commit-identity-unavailable".to_owned());
    }
    let stdout_text =
        std::str::from_utf8(&stdout).map_err(|_| "commit-identity-unavailable".to_owned())?;
    parse_commit_identities(stdout_text)
}

/// Validate every commit (author/committer identities, message body, DCO trailer, historical
/// paths, and added patch content including merge-resolution additions) introduced on `head`
/// since its common ancestor (`git merge-base`) with `base`.
pub(crate) fn validate_git_commit_range_with_policy(
    repo_root: &Path,
    range: &str,
    policy: &TextHygienePolicy,
    require_dco: bool,
) -> Result<(), String> {
    let (base, head) = validate_git_range_syntax(range)?;
    let base_oid = verify_git_commit_rev(repo_root, base)?;
    let head_oid = verify_git_commit_rev(repo_root, head)?;
    let effective_range = resolve_git_merge_base_range(repo_root, &base_oid, &head_oid)?;

    let mut log_cmd = git_command(repo_root);
    log_cmd.args([
        "log",
        "--no-color",
        "--format=%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x00",
        "--end-of-options",
        &effective_range,
    ]);
    let (log_ok, log_stdout) = run_git_command_bounded(
        &mut log_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_log_output(log_ok, &log_stdout, policy, require_dco)?;

    let mut paths_cmd = git_command(repo_root);
    paths_cmd.args([
        "log",
        "--name-only",
        "-z",
        "--format=",
        "--diff-merges=first-parent",
        "--no-color",
        "--end-of-options",
        &effective_range,
    ]);
    let (paths_ok, paths_stdout) = run_git_command_bounded(
        &mut paths_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_name_only_output(paths_ok, &paths_stdout, policy)?;

    let mut raw_cmd = git_command(repo_root);
    raw_cmd.args([
        "log",
        "--no-color",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "--diff-filter=AMT",
        "--diff-merges=first-parent",
        "-z",
        "--format=",
        "--end-of-options",
        &effective_range,
    ]);
    let (raw_ok, raw_stdout) = run_git_command_bounded(
        &mut raw_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !raw_ok {
        return Err("git-log-failed".to_owned());
    }
    let historical_blobs = parse_git_raw_added_blobs(&raw_stdout)?;
    validate_git_historical_blobs(repo_root, &historical_blobs, policy)?;

    let mut patch_cmd = git_command(repo_root);
    patch_cmd.args([
        "log",
        "-p",
        "--unified=0",
        "--diff-merges=first-parent",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--format=",
        "--end-of-options",
        &effective_range,
    ]);
    let (patch_ok, patch_stdout) = run_git_command_bounded(
        &mut patch_cmd,
        MAX_HYGIENE_AGGREGATE_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    handle_git_patch_output(patch_ok, &patch_stdout, policy)
}

/// Parse NUL-delimited `git log --raw --no-abbrev --no-renames --diff-filter=AMT -z --format=`
/// records into `(new_mode, new_oid, path)` triples.
fn parse_git_raw_added_blobs(stdout: &[u8]) -> Result<Vec<(String, String, String)>, String> {
    let mut entries = Vec::new();
    let mut parts = stdout.split(|&b| b == 0).peekable();
    while let Some(meta_raw) = parts.next() {
        let trimmed = meta_raw
            .iter()
            .position(|&b| b != b'\n' && b != b'\r')
            .map_or(&[][..], |idx| &meta_raw[idx..]);
        if trimmed.is_empty() {
            continue;
        }
        let meta =
            std::str::from_utf8(trimmed).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
        let Some(rest) = meta.strip_prefix(':') else {
            return Err("git-log-failed".to_owned());
        };
        let mut cols = rest.split_whitespace();
        let _old_mode = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let new_mode = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let _old_oid = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let new_oid = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let _status = cols.next().ok_or_else(|| "git-log-failed".to_owned())?;
        let Some(path_raw) = parts.next() else {
            return Err("git-log-failed".to_owned());
        };
        let path =
            std::str::from_utf8(path_raw).map_err(|_| "invalid-utf8-repository-file".to_owned())?;
        entries.push((new_mode.to_owned(), new_oid.to_owned(), path.to_owned()));
    }
    Ok(entries)
}

/// Validate every historical added/modified blob in `entries` using the same file policy
/// (size limits, binary rejection, strict UTF-8, control chars, bidi controls, neutrality)
/// applied to working-tree files.
fn validate_git_historical_blobs(
    repo_root: &Path,
    entries: &[(String, String, String)],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    validate_git_historical_blobs_with_budget(
        repo_root,
        entries,
        policy,
        MAX_HYGIENE_FILE_BYTES,
        MAX_HYGIENE_AGGREGATE_BYTES,
    )
}

fn validate_git_historical_blobs_with_budget(
    repo_root: &Path,
    entries: &[(String, String, String)],
    policy: &TextHygienePolicy,
    max_file_bytes: usize,
    max_aggregate_bytes: usize,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let mut total_bytes = 0usize;
    for (new_mode, new_oid, path) in entries {
        if new_mode == "160000" {
            return Err("unsupported-gitlink-entry".to_owned());
        }
        if new_oid.bytes().all(|b| b == b'0') {
            continue;
        }
        if !seen.insert((new_oid.as_str(), path.as_str())) {
            continue;
        }
        let mut cat_cmd = git_command(repo_root);
        cat_cmd.args(["cat-file", "blob", new_oid]);
        let (ok, blob_bytes) =
            run_git_command_bounded(&mut cat_cmd, max_file_bytes, MAX_GIT_STDERR_BYTES)?;
        if !ok {
            return Err("git-log-failed".to_owned());
        }
        total_bytes = total_bytes.saturating_add(blob_bytes.len());
        if total_bytes > max_aggregate_bytes {
            return Err("oversized-hygiene-input".to_owned());
        }
        if new_mode == "120000" {
            let target = std::str::from_utf8(&blob_bytes)
                .map_err(|_| "invalid-utf8-repository-file".to_owned())?;
            validate_text_neutrality_with_policy(target, policy)?;
        } else {
            validate_file_bytes_content(Path::new(path), &blob_bytes, policy)?;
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

fn read_text(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("io-error: {e}"))
}

fn is_known_binary_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "png" | "ico" | "jpg" | "jpeg" | "webp" | "woff" | "woff2" | "pdf" | "wasm"
            )
        })
}

fn has_valid_binary_magic(path: &Path, bytes: &[u8]) -> bool {
    let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    match ext.to_ascii_lowercase().as_str() {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "ico" => bytes.starts_with(b"\x00\x00\x01\x00"),
        "jpg" | "jpeg" => bytes.starts_with(b"\xFF\xD8\xFF"),
        "webp" => bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP",
        "woff" => bytes.starts_with(b"wOFF"),
        "woff2" => bytes.starts_with(b"wOF2"),
        "pdf" => bytes.starts_with(b"%PDF-"),
        "wasm" => bytes.starts_with(b"\x00asm"),
        _ => false,
    }
}

/// Extract printable ASCII runs (`>= 3` bytes) from raw binary bytes and validate them
/// against the public-text hygiene policy before failing closed on unverifiable binary formats.
fn scan_printable_ascii_runs(bytes: &[u8], policy: &TextHygienePolicy) -> Result<(), String> {
    let mut run = String::new();
    for &b in bytes {
        if b.is_ascii_graphic() || b.is_ascii_whitespace() {
            run.push(char::from(b));
        } else {
            if run.len() >= 3 {
                validate_text_neutrality_with_policy(&run, policy)?;
            }
            run.clear();
        }
    }
    if run.len() >= 3 {
        validate_text_neutrality_with_policy(&run, policy)?;
    }
    Ok(())
}

/// Validate raw file bytes against the full repository file policy: text neutrality,
/// bidi controls, binary file rejection, strict UTF-8, and control-character rejection.
fn validate_file_bytes_content(
    path: &Path,
    bytes: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if let Ok(content) = std::str::from_utf8(bytes) {
        validate_text_neutrality_with_policy(content, policy)?;
        if is_known_binary_extension(path) {
            if has_valid_binary_magic(path, bytes) {
                return Err("unverifiable-binary-file".to_owned());
            }
            return Err("mislabeled-binary-file".to_owned());
        }
        if content
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'))
        {
            return Err("control-char-repository-file".to_owned());
        }
        return Ok(());
    }
    scan_printable_ascii_runs(bytes, policy)?;
    if is_known_binary_extension(path) && has_valid_binary_magic(path, bytes) {
        return Err("unverifiable-binary-file".to_owned());
    }
    Err("invalid-utf8-repository-file".to_owned())
}

/// Scan a repository file against the text hygiene policy, failing closed on oversized
/// files, binary files, non-UTF-8 files, and control characters (other than TAB, LF, and CR).
fn scan_file_bytes_with_budget(
    path: &Path,
    policy: &TextHygienePolicy,
    total_bytes: &mut usize,
    max_file_bytes: usize,
    max_aggregate_bytes: usize,
) -> Result<(), String> {
    let bytes = read_file_bounded(path, max_file_bytes)?;
    *total_bytes = total_bytes.saturating_add(bytes.len());
    if *total_bytes > max_aggregate_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    validate_file_bytes_content(path, &bytes, policy)
}

#[cfg(test)]
fn scan_file_bytes(path: &Path, policy: &TextHygienePolicy) -> Result<(), String> {
    let mut total = 0;
    scan_file_bytes_with_budget(
        path,
        policy,
        &mut total,
        MAX_HYGIENE_FILE_BYTES,
        MAX_HYGIENE_AGGREGATE_BYTES,
    )
}

/// Scan NUL-delimited tracked relative paths from `git ls-files -z`, validating relative paths,
/// symlink targets, and regular file contents under bounded per-file and aggregate byte limits.
fn scan_git_ls_files_output(
    dir: &Path,
    raw_nul_paths: &[u8],
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    let mut total_bytes = 0usize;
    for raw_rel in raw_nul_paths.split(|&b| b == 0) {
        if raw_rel.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(raw_rel).map_err(|_| "non-utf8-tracked-path".to_owned())?;
        validate_text_neutrality_with_policy(rel, policy)?;
        let full = dir.join(rel);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err("missing-tracked-file".to_owned());
            }
            Err(err) => return Err(format!("io-error: {err}")),
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full).map_err(|e| format!("io-error: {e}"))?;
            validate_text_neutrality_with_policy(&target.to_string_lossy(), policy)?;
        } else if meta.file_type().is_file() {
            scan_file_bytes_with_budget(
                &full,
                policy,
                &mut total_bytes,
                MAX_HYGIENE_FILE_BYTES,
                MAX_HYGIENE_AGGREGATE_BYTES,
            )?;
        } else if meta.file_type().is_dir() {
            return Err("unsupported-gitlink-entry".to_owned());
        }
    }
    Ok(())
}

/// Scan repository text files for forbidden internal endpoints and configured hygiene leaks.
///
/// Uses `git ls-files -z` when inside a Git repository so untracked/ignored local files
/// never cause machine-vs-CI drift, and fails closed if Git enumeration fails when `.git`
/// is present. Reserves the directory walker strictly for non-Git trees (never following
/// symlinks while still checking their names and link targets).
fn scan_tree_for_internal_endpoints(dir: &Path, policy: &TextHygienePolicy) -> Result<(), String> {
    scan_tree_for_internal_endpoints_with_git(dir, "git", policy)
}

fn scan_tree_for_internal_endpoints_with_git(
    dir: &Path,
    git_bin: &str,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    if dir.join(".git").exists() {
        let mut cmd = git_command_with_bin(git_bin, dir);
        cmd.args(["ls-files", "-z"]);
        let (ok, stdout) =
            run_git_command_bounded(&mut cmd, MAX_HYGIENE_FILE_BYTES, MAX_GIT_STDERR_BYTES)
                .map_err(|e| {
                    if let Some(rest) = e.strip_prefix("io-error: ") {
                        format!("git-ls-files-spawn-failed: {rest}")
                    } else {
                        e
                    }
                })?;
        if !ok {
            return Err("git-ls-files-failed".to_owned());
        }
        return scan_git_ls_files_output(dir, &stdout, policy);
    }
    let mut total_bytes = 0usize;
    scan_dir_no_symlinks_with_budget(dir, policy, true, &mut total_bytes)
}

#[cfg(test)]
fn scan_dir_no_symlinks(
    dir: &Path,
    policy: &TextHygienePolicy,
    is_root: bool,
) -> Result<(), String> {
    let mut total_bytes = 0usize;
    scan_dir_no_symlinks_with_budget(dir, policy, is_root, &mut total_bytes)
}

fn scan_dir_no_symlinks_with_budget(
    dir: &Path,
    policy: &TextHygienePolicy,
    is_root: bool,
    total_bytes: &mut usize,
) -> Result<(), String> {
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("io-error: {e}"))? {
        entries.push(entry.map_err(|e| format!("io-error: {e}"))?);
    }
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        if is_root && (name == ".git" || name == "target") {
            continue;
        }
        validate_text_neutrality_with_policy(&name.to_string_lossy(), policy)?;
        let file_type = entry.file_type().map_err(|e| format!("io-error: {e}"))?;
        let path = entry.path();
        if file_type.is_symlink() {
            let target = fs::read_link(&path).map_err(|e| format!("io-error: {e}"))?;
            validate_text_neutrality_with_policy(&target.to_string_lossy(), policy)?;
            continue;
        }
        if file_type.is_dir() {
            scan_dir_no_symlinks_with_budget(&path, policy, false, total_bytes)?;
        } else if file_type.is_file() {
            scan_file_bytes_with_budget(
                &path,
                policy,
                total_bytes,
                MAX_HYGIENE_FILE_BYTES,
                MAX_HYGIENE_AGGREGATE_BYTES,
            )?;
        }
    }
    Ok(())
}

/// Execute all hygiene checks against `repo_root` using the pinned repository ruleset.
pub(crate) fn run_hygiene(repo_root: &Path) -> Result<(), String> {
    let policy = load_pinned_text_hygiene_rules(repo_root)?;
    run_hygiene_with_policy(repo_root, &policy)
}

/// Execute all hygiene checks against `repo_root`.
pub(crate) fn run_hygiene_with_policy(
    repo_root: &Path,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    let cargo_config = read_text(repo_root, ".cargo/config.toml")?;
    let gates_toml = read_text(repo_root, "ci/gates.toml")?;
    let ownership_toml = read_text(repo_root, "governance/ownership.toml")?;
    let codeowners = read_text(repo_root, ".github/CODEOWNERS")?;

    validate_cooldown_projection(&cargo_config, &gates_toml)?;
    validate_codeowners_drift(&ownership_toml, &codeowners)?;
    let glue_array = crate::policy::extract_toml_array(&gates_toml, "coverage.xtask_glue", "paths")
        .ok_or_else(|| "missing-xtask-glue-paths".to_owned())?;
    let glue_paths = crate::policy::parse_string_list(&glue_array);
    if glue_paths.is_empty() {
        return Err("missing-xtask-glue-paths".to_owned());
    }
    for rel_path in &glue_paths {
        let glue_src = read_text(repo_root, rel_path)?;
        validate_glue_ownership(&glue_src)?;
    }
    scan_tree_for_internal_endpoints(repo_root, policy)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_cooldown_formats_singular_and_plural() {
        assert_eq!(canonical_cooldown_duration(0), None);
        assert_eq!(canonical_cooldown_duration(1).as_deref(), Some("1 day"));
        assert_eq!(canonical_cooldown_duration(7).as_deref(), Some("7 days"));
    }

    #[test]
    fn cooldown_projection_accepts_valid_and_rejects_mismatches() {
        let gates_7 = "[dependency_updates]\nminimum_publish_age_days = 7\n";
        let gates_1 = "[dependency_updates]\nminimum_publish_age_days = 1\n";
        let cfg_7 = "[registry]\nglobal-min-publish-age = \"7 days\"\n";
        let cfg_1 = "[registry]\nglobal-min-publish-age = \"1 day\"\n";

        assert_eq!(validate_cooldown_projection(cfg_7, gates_7), Ok(()));
        assert_eq!(validate_cooldown_projection(cfg_1, gates_1), Ok(()));
        assert_eq!(
            validate_cooldown_projection(
                "[registry]\nglobal-min-publish-age = \"14 days\"\n",
                gates_7
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                "[registry]\nglobal-min-publish-age = \"1 days\"\n",
                gates_1
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                "[registry]\nglobal-min-publish-age = \"7 day\"\n",
                gates_7
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                "[resolver]\nincompatible-publish-age = \"deny\"\n",
                gates_7
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection("[registry]\nglobal-min-publish-age = 7\n", gates_7),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                cfg_7,
                "[dependency_updates]\nminimum_publish_age_days = 0\n"
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(cfg_7, "[dependency_updates]\nschedule = \"weekly\"\n"),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
        assert_eq!(
            validate_cooldown_projection(
                cfg_7,
                "[dependency_updates]\nminimum_publish_age_days = \"seven\"\n"
            ),
            Err("dependency-cooldown-projection-mismatch".to_owned())
        );
    }

    #[test]
    fn codeowners_projection_detects_drift_and_malformed_ownership() {
        let ownership = "\
schema_version = 1

[default]
owner = \"lead\"
github_handle = \"@romainwager\"

[[paths]]
pattern = \"/ci/\"
owner = \"lead\"
github_handle = \"@romainwager\"

[[paths]]
pattern = \"/xtask/\"
owner = \"lead\"
github_handle = \"@romainwager\"

[unsafe_boundary]
admitted_crates = []
";
        let expected = "\
# GENERATED from governance/ownership.toml — do not edit manually.
* @romainwager
/ci/ @romainwager
/xtask/ @romainwager
";
        assert_eq!(validate_codeowners_drift(ownership, expected), Ok(()));
        assert_eq!(
            validate_codeowners_drift(ownership, "* @someone-else\n"),
            Err("codeowners-drift".to_owned())
        );
        assert_eq!(
            render_codeowners("[default]\nowner = \"lead\"\n"),
            Err("codeowners-missing-default-handle".to_owned())
        );
        assert_eq!(
            render_codeowners("[default]\ngithub_handle = \"\"\n"),
            Err("codeowners-invalid-default-handle".to_owned())
        );
        assert_eq!(
            render_codeowners("[default]\ngithub_handle = \"@a\"\n[[paths]]\npattern = \"/ci/\"\n"),
            Err("codeowners-incomplete-path-entry".to_owned())
        );
        assert_eq!(
            render_codeowners(
                "[default]\ngithub_handle = \"@a\"\n[[paths]]\npattern = \"\"\ngithub_handle = \"@a\"\n"
            ),
            Err("codeowners-invalid-path-value".to_owned())
        );
    }

    struct TempDirGuard(std::path::PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_private_temp_dir(prefix: &str) -> Result<TempDirGuard, String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for _ in 0..16 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = root.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&candidate) {
                Ok(()) => return Ok(TempDirGuard(candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("create private temp dir: {err}")),
            }
        }
        Err("exhausted-private-temp-dir-attempts".to_owned())
    }

    fn synthetic_policy() -> TextHygienePolicy {
        TextHygienePolicy {
            forbidden_terms: vec!["quux-agent".to_owned(), "bramble".to_owned()],
            forbidden_term_sha256: BTreeSet::new(),
            lettered_prefix_sha256: BTreeSet::new(),
            numbered_prefixes: vec![("lot".to_owned(), 1), ("batch".to_owned(), 1)],
            numbered_prefix_sha256: BTreeMap::new(),
            ratio_denominators: BTreeSet::from([50]),
            forbidden_domains: BTreeSet::new(),
        }
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // NIST 448-bit (56-byte) and 896-bit (112-byte, multi-block) KAT vectors.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // Padding boundary lengths (55, 56, 63, 64, 65 bytes).
        assert_eq!(
            sha256_hex(&[b'a'; 55]),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 56]),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 63]),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        assert_eq!(
            sha256_hex(&[b'a'; 65]),
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
        );
    }

    #[test]
    fn rules_parser_handles_valid_and_malformed_directives() {
        let raw = "\
# Synthetic hygiene rules
term = quux-agent
term = bramble
numbered_prefix = lot:3
ratio_denominator = 50
";
        let parsed = parse_text_hygiene_rules(raw);
        assert_eq!(
            parsed,
            Ok(TextHygienePolicy {
                forbidden_terms: vec!["quux-agent".to_owned(), "bramble".to_owned()],
                forbidden_term_sha256: BTreeSet::new(),
                lettered_prefix_sha256: BTreeSet::new(),
                numbered_prefixes: vec![("lot".to_owned(), 3)],
                numbered_prefix_sha256: BTreeMap::new(),
                ratio_denominators: BTreeSet::from([50]),
                forbidden_domains: BTreeSet::new(),
            })
        );
        assert_eq!(
            parse_text_hygiene_rules("# empty\n"),
            Err("empty-hygiene-rules".to_owned())
        );
        for bad in [
            "missing_equals",
            "term =   ",
            "term_sha256 = nothex",
            "numbered_prefix = lot",
            "numbered_prefix = :2",
            "numbered_prefix = lot:0",
            "numbered_prefix = lot:7",
            "numbered_prefix = lot:abc",
            "numbered_prefix_sha256 = deadbeef:2",
            "ratio_denominator = 0",
            "ratio_denominator = nope",
            "unknown_key = value",
        ] {
            assert_eq!(
                parse_text_hygiene_rules(bad),
                Err("invalid-hygiene-rules".to_owned()),
                "expected error for `{bad}`"
            );
        }
    }

    #[test]
    fn internal_endpoint_and_glue_ownership_guards_enforce_boundaries() -> Result<(), String> {
        assert_eq!(
            validate_no_internal_endpoints("https://github.com/anattix/munio"),
            Ok(())
        );
        // Ordinary single-identifier Rust field access must not false-positive.
        assert_eq!(validate_no_internal_endpoints("self.internal"), Ok(()));
        let synth_zone = ["corp", "example", "internal"].join(".");
        let bad = format!("https://registry.{synth_zone}");
        assert_eq!(
            validate_no_internal_endpoints(&bad),
            Err("forbidden-internal-endpoint".to_owned())
        );
        let single_label_url = format!("https://{}/api", ["host", "internal"].join("."));
        assert_eq!(
            validate_no_internal_endpoints(&single_label_url),
            Err("forbidden-internal-endpoint".to_owned())
        );

        assert_eq!(validate_glue_ownership("pub fn run_ci() {}"), Ok(()));
        assert_eq!(
            validate_glue_ownership("let _ = \"deprecated-ban-package-spec\";"),
            Err("hygiene-glue-ownership-violation".to_owned())
        );

        // Default built-in policy produces zero false positives on ordinary technical prose.
        let default_policy = TextHygienePolicy::default();
        for benign in [
            "First, install rustup",
            "Initial handshake protocol",
            "Primary bootloader image",
            "Reverts commit 7452f9f on main.",
            "commit 9a8b7c6d",
            "Compiled with (-O3) and -O1 optimization.",
            "ratio 3/4 and 100/1000",
            "Independent maintainer verification on main.",
            "100% complete and 50% faster with &#x2605; marker",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign, &default_policy),
                Ok(()),
                "unexpected default rejection for `{benign}`"
            );
        }
        assert_eq!(
            validate_text_neutrality_with_policy(&bad, &default_policy),
            Err("forbidden-internal-endpoint".to_owned())
        );
        // Case-insensitive and invisible-character internal endpoint checks using synthetic ICANN `.internal`.
        let bad_upper = bad.to_ascii_uppercase();
        let bad_mixed = format!(
            "https://Registry.{}",
            ["Corp", "Example", "INTERNAL"].join(".")
        );
        let bad_zwsp = format!(
            "https://registry.{}",
            ["corp\u{200B}", "example", "internal"].join(".")
        );
        for variant in [&bad_upper, &bad_mixed, &bad_zwsp] {
            assert_eq!(
                validate_no_internal_endpoints(variant),
                Err("forbidden-internal-endpoint".to_owned()),
                "expected rejection for `{variant}`"
            );
        }

        // Out-of-band `forbidden_domain` rule using synthetic RFC 2606 `.invalid` domain.
        let domain_policy = parse_text_hygiene_rules("forbidden_domain = corp.example.invalid\n")?;
        assert_eq!(
            validate_text_neutrality_with_policy(
                "https://registry.corp.example.invalid/v2",
                &domain_policy
            ),
            Err("forbidden-internal-endpoint".to_owned())
        );
        assert_eq!(
            validate_text_neutrality_with_policy(
                "https://corp.example.invalid.org/public",
                &domain_policy
            ),
            Ok(())
        );

        // Synthetic policy tests Unicode boundaries, typographic punctuation, separators, and ratios.
        let policy = synthetic_policy();
        assert!(!contains_bounded_term("abc", "---"));
        assert!(!contains_bounded_term("quuxagent", "quux-agent"));
        assert!(!contains_numbered_prefix("abc", "", 2));
        for benign in [
            "caf\u{00e9}bramble",
            "brambleus",
            "quux-agency",
            "prelot 1 and subbatch-2",
            "lot alpha and lot 1alpha",
            "ratio 50/500 and a45/50 and 3/4",
            "45out of 50 and 45 out of50",
            "score 45of 50 and score 45 of50 and score 45 out of50",
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(benign, &policy),
                Ok(()),
                "unexpected synthetic rejection for `{benign}`"
            );
        }

        // Curly quotes, typographic dashes, NBSP, tabs, underscores, and Unicode case.
        for bad_marker in [
            "\u{201C}bramble\u{201D}",
            "\u{2018}BRAMBLE\u{2019}",
            "quux\u{2013}agent",
            "quux\u{2014}agent",
            "quux_agent",
            "quux\u{00A0}agent",
            "QUUX\tAGENT",
            "score 45/50",
            "score 45 / 50",
            "score 45 out of 50",
            "score 45\u{00A0}out\u{00A0}of\u{00A0}50",
            "verdict (50/50)",
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(bad_marker, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected marker rejection for `{bad_marker}`"
            );
        }

        for bad_prefix in ["lot 1", "lot-12", "lot_123", "lot1", "batch 9", "batch-42"] {
            assert_eq!(
                validate_public_neutrality_with_policy(bad_prefix, &policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected prefix rejection for `{bad_prefix}`"
            );
        }
        Ok(())
    }

    #[test]
    fn git_range_syntax_dco_and_identity_records_fail_closed() -> Result<(), String> {
        assert_eq!(
            validate_git_range_syntax("origin/main..HEAD"),
            Ok(("origin/main", "HEAD"))
        );
        for bad_range in [
            "",
            "   ",
            "--output=/tmp/x",
            "HEAD",
            "..HEAD",
            "HEAD..",
            "-a..HEAD",
            "HEAD..-b",
            "a..b..c",
            "a ..b",
            "a\0..b",
        ] {
            assert_eq!(
                validate_git_range_syntax(bad_range),
                Err("invalid-git-range".to_owned()),
                "expected invalid-git-range for `{bad_range}`"
            );
        }

        let policy = synthetic_policy();
        let good_record = "Romain Wager\x1fromain@example.org\x1fRomain Wager\x1fromain@example.org\x1ffeat: clean\n\nSigned-off-by: Romain Wager <romain@example.org>\n\0";
        assert_eq!(validate_git_log_records(good_record, &policy, true), Ok(()));

        // Missing DCO sign-off must fail when require_dco is true.
        let no_dco = "Romain Wager\x1fromain@example.org\x1fRomain Wager\x1fromain@example.org\x1ffeat: no trailer\n\0";
        assert_eq!(
            validate_git_log_records(no_dco, &policy, true),
            Err("missing-dco-signoff".to_owned())
        );
        assert_eq!(validate_git_log_records(no_dco, &policy, false), Ok(()));
        assert!(!has_valid_dco_signoff(
            "Signed-off-by: missing-angle",
            "romain@example.org",
            "romain@example.org"
        ));
        assert!(!has_valid_dco_signoff(
            "Signed-off-by: <missing-name@example.org>",
            "missing-name@example.org",
            "missing-name@example.org"
        ));
        assert!(!has_valid_dco_signoff(
            "Signed-off-by: Name <not-an-email>",
            "not-an-email",
            "not-an-email"
        ));
        assert!(!has_valid_dco_signoff(
            "Signed-off-by: Name <bad email@example.org>",
            "bad email@example.org",
            "bad email@example.org"
        ));
        // Mid-body sign-off (not in final trailer paragraph) must fail.
        assert!(!has_valid_dco_signoff(
            "feat: title\n\nSigned-off-by: Romain Wager <romain@example.org>\n\nTrailing prose paragraph.\n",
            "romain@example.org",
            "romain@example.org"
        ));
        // Third-party sign-off whose email matches neither author nor committer must fail.
        assert!(!has_valid_dco_signoff(
            "feat: title\n\nSigned-off-by: Someone Else <other@example.org>\n",
            "romain@example.org",
            "romain@example.org"
        ));
        // Sign-off matching committer email (case-insensitive) in final trailer paragraph passes.
        assert!(has_valid_dco_signoff(
            "feat: title\n\nSigned-off-by: Maintainer <COMMITTER@example.org>\n",
            "author@example.org",
            "committer@example.org"
        ));

        // Commit author, committer, and DCO sign-off names are subject to full vocabulary
        // checks (numbered/lettered prefixes, score ratios, prohibited terms, and endpoints).
        let mut identity_policy = TextHygienePolicy::default();
        identity_policy
            .forbidden_term_sha256
            .insert(sha256_hex(b"cobalt"));
        identity_policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 1);
        identity_policy
            .lettered_prefix_sha256
            .insert(sha256_hex(b"channel"));
        identity_policy.ratio_denominators.insert(50);

        for (bad_record, expected_err) in [
            (
                "Cobalt Smith\x1fcobalt@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0",
                "forbidden-public-neutrality-marker",
            ),
            (
                "Epoch 1 Author\x1fauthor@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0",
                "forbidden-transient-planning-label",
            ),
            (
                "Jane Doe\x1fjane@example.org\x1fChannel A Bot\x1fbot@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0",
                "forbidden-public-neutrality-marker",
            ),
            (
                "Jane Doe\x1fjane@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Score 48/50 <jane@example.org>\n\0",
                "forbidden-public-neutrality-marker",
            ),
            (
                "Jane Doe\x1fjane@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Epoch 2 Signer <jane@example.org>\n\0",
                "forbidden-transient-planning-label",
            ),
        ] {
            assert_eq!(
                validate_git_log_records(bad_record, &identity_policy, true),
                Err(expected_err.to_owned()),
                "expected rejection for `{bad_record:?}`"
            );
        }

        let legitimate_record = "Jane Doe\x1fjane@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0";
        assert_eq!(
            validate_git_log_records(legitimate_record, &identity_policy, true),
            Ok(())
        );

        let mut domain_policy = policy.clone();
        domain_policy
            .forbidden_domains
            .insert("corp.example.invalid".to_owned());
        let bad_author_domain = "Romain\x1fromain@corp.example.invalid\x1fRomain\x1fromain@example.org\x1ffeat: clean\n\nSigned-off-by: Romain <romain@example.org>\n\0";
        assert_eq!(
            validate_git_log_records(bad_author_domain, &domain_policy, true),
            Err("forbidden-internal-endpoint".to_owned())
        );
        let bad_dco_domain = "Romain\x1fromain@example.org\x1fRomain\x1fromain@corp.example.invalid\x1ffeat: clean\n\nSigned-off-by: Romain <romain@corp.example.invalid>\n\0";
        assert_eq!(
            validate_git_log_records(bad_dco_domain, &domain_policy, true),
            Err("forbidden-internal-endpoint".to_owned())
        );
        // Empty body helper coverage.
        assert_eq!(
            split_dco_trailer_lines("   \n", "a@example.org", "a@example.org"),
            (String::new(), Vec::new())
        );

        // Malformed records (missing fields or any empty identity field) must fail closed.
        for bad_record in [
            "only-one-field\0",
            "\x1fa@b\x1fc\x1fd@e\x1fbody\0",
            "a\x1f\x1fc\x1fd@e\x1fbody\0",
            "a\x1fa@b\x1f\x1fd@e\x1fbody\0",
            "a\x1fa@b\x1fc\x1f\x1fbody\0",
        ] {
            assert_eq!(
                validate_git_log_records(bad_record, &policy, true),
                Err("malformed-git-log-record".to_owned()),
                "expected malformed-git-log-record for `{bad_record:?}`"
            );
        }

        assert_eq!(
            handle_git_log_output(false, b"", &policy, true),
            Err("git-log-failed".to_owned())
        );
        assert_eq!(
            handle_git_log_output(true, good_record.as_bytes(), &policy, true),
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn git_commit_range_fixture_validates_dco_and_ignores_show_signature() -> Result<(), String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

        let policy = synthetic_policy();
        // Hermetic temp-dir Git fixture exercising rev-parse + git log on a non-empty range
        // (supports configurable MUNIO_TEST_TMPDIR, creates an unpredictable owner-only
        // directory atomically without pre-emptive deletion, and uses sanitized git_command).
        let temp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let git_tmp = temp_root.join(format!(
            "munio-hygiene-git-range-{}-{nonce:x}-{seq}",
            std::process::id()
        ));
        #[cfg(unix)]
        let dir_builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let dir_builder = fs::DirBuilder::new();
        dir_builder.create(&git_tmp).map_err(|e| {
            format!(
                "atomic fixture dir create failed for {}: {e}",
                git_tmp.display()
            )
        })?;
        let _git_guard = TempDirGuard(git_tmp.clone());

        // Construct a real Git repository on disk using plain directory/file writes
        // (no `git init` / `git commit` chmod syscalls) so the end-to-end `git rev-parse`
        // and `git log` integration assertions execute hermetically even in chmod-restricted
        // sandboxes.
        fn test_sha1_hex(data: &[u8]) -> String {
            let mut h: [u32; 5] = [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ];
            let bit_len = (data.len() as u64).wrapping_mul(8);
            let mut msg = data.to_vec();
            msg.push(0x80);
            while msg.len() % 64 != 56 {
                msg.push(0);
            }
            msg.extend_from_slice(&bit_len.to_be_bytes());
            for chunk in msg.as_chunks::<64>().0 {
                let mut w = [0u32; 80];
                for i in 0..16 {
                    w[i] = u32::from_be_bytes([
                        chunk[i * 4],
                        chunk[i * 4 + 1],
                        chunk[i * 4 + 2],
                        chunk[i * 4 + 3],
                    ]);
                }
                for i in 16..80 {
                    w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
                }
                let [mut a, mut b, mut c, mut d, mut e] = h;
                for (i, &word) in w.iter().enumerate() {
                    let (f, k) = match i {
                        0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                        20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                        _ => (b ^ c ^ d, 0xCA62_C1D6),
                    };
                    let temp = a
                        .rotate_left(5)
                        .wrapping_add(f)
                        .wrapping_add(e)
                        .wrapping_add(k)
                        .wrapping_add(word);
                    e = d;
                    d = c;
                    c = b.rotate_left(30);
                    b = a;
                    a = temp;
                }
                h[0] = h[0].wrapping_add(a);
                h[1] = h[1].wrapping_add(b);
                h[2] = h[2].wrapping_add(c);
                h[3] = h[3].wrapping_add(d);
                h[4] = h[4].wrapping_add(e);
            }
            let mut hex = String::with_capacity(40);
            for word in h {
                use std::fmt::Write;
                let _ = write!(&mut hex, "{word:08x}");
            }
            hex
        }

        fn test_zlib_stored(raw: &[u8]) -> Result<Vec<u8>, String> {
            let len = u16::try_from(raw.len()).map_err(|_| "git-object-too-large".to_owned())?;
            let nlen = !len;
            let mut out = Vec::with_capacity(2 + 5 + raw.len() + 4);
            out.extend_from_slice(&[0x78, 0x01, 0x01]);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(raw);
            let mut s1: u32 = 1;
            let mut s2: u32 = 0;
            for &b in raw {
                s1 = (s1 + u32::from(b)) % 65_521;
                s2 = (s2 + s1) % 65_521;
            }
            out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
            Ok(out)
        }

        let git_dir = git_tmp.join(".git");
        fs::create_dir_all(git_dir.join("objects")).map_err(|e| e.to_string())?;
        fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
        fs::write(
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = false\n[log]\n\tshowSignature = true\n",
        )
        .map_err(|e| e.to_string())?;

        let write_git_object = |kind: &str, body: &[u8]| -> Result<String, String> {
            let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
            raw.extend_from_slice(body);
            let oid = test_sha1_hex(&raw);
            let obj_dir = git_dir.join("objects").join(&oid[..2]);
            fs::create_dir_all(&obj_dir).map_err(|e| e.to_string())?;
            let compressed = test_zlib_stored(&raw)?;
            fs::write(obj_dir.join(&oid[2..]), compressed).map_err(|e| e.to_string())?;
            Ok(oid)
        };
        let empty_tree = write_git_object("tree", b"")?;
        let write_commit_with_identities = |parents: &[&str],
                                            author_name: &str,
                                            author_email: &str,
                                            committer_name: &str,
                                            committer_email: &str,
                                            message: &str|
         -> Result<String, String> {
            let mut payload = format!("tree {empty_tree}\n");
            for parent in parents {
                payload.push_str(&format!("parent {parent}\n"));
            }
            payload.push_str(&format!(
                "author {author_name} <{author_email}> 1796083200 +0000\n\
                 committer {committer_name} <{committer_email}> 1796083200 +0000\n\n"
            ));
            payload.push_str(message);
            payload.push('\n');
            let oid = write_git_object("commit", payload.as_bytes())?;
            fs::write(git_dir.join("refs/heads/main"), format!("{oid}\n"))
                .map_err(|e| e.to_string())?;
            Ok(oid)
        };
        let write_commit = |parents: &[&str], message: &str| -> Result<String, String> {
            write_commit_with_identities(
                parents,
                "Test Author",
                "author@example.org",
                "Test Committer",
                "author@example.org",
                message,
            )
        };

        fs::write(git_tmp.join("a.txt"), "initial\n").map_err(|e| e.to_string())?;
        let c1 = write_commit(
            &[],
            "chore: initial\n\nSigned-off-by: Test Author <author@example.org>",
        )?;
        let c2 = write_commit(
            &[&c1],
            "feat: signed commit\n\nSigned-off-by: Test Author <author@example.org>",
        )?;
        assert_eq!(
            validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
            Ok(())
        );
        let _c3 = write_commit(&[&c2], "feat: missing dco trailer")?;
        assert_eq!(
            validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
            Err("missing-dco-signoff".to_owned())
        );

        // Merge commits in a range must also carry a valid DCO trailer.
        let c_side = write_commit(
            &[&c2],
            "feat: side commit\n\nSigned-off-by: Test Author <author@example.org>",
        )?;
        let c_base = write_commit(
            &[&c2],
            "feat: base commit\n\nSigned-off-by: Test Author <author@example.org>",
        )?;
        let _c_merge_unsigned = write_commit(&[&c_base, &c_side], "merge: unsigned merge commit")?;
        assert_eq!(
            validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
            Err("missing-dco-signoff".to_owned())
        );
        let _c_merge_signed = write_commit(
            &[&c_base, &c_side],
            "merge: signed merge commit\n\nSigned-off-by: Test Author <author@example.org>",
        )?;
        assert_eq!(
            validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
            Ok(())
        );
        // Hermetic end-to-end git-range checks for legitimate identity, labelled author,
        // labelled committer, and labelled DCO sign-off names (zero chmod syscalls).
        let mut id_policy = policy.clone();
        id_policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 1);
        id_policy
            .lettered_prefix_sha256
            .insert(sha256_hex(b"channel"));
        let c_legit = write_commit_with_identities(
            &[&c2],
            "Jane Doe",
            "jane@example.org",
            "Jane Doe",
            "jane@example.org",
            "feat(core): add parser\n\nSigned-off-by: Jane Doe <jane@example.org>",
        )?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &git_tmp,
                &format!("{c2}..{c_legit}"),
                &id_policy,
                true
            ),
            Ok(())
        );
        let c_second_author = write_commit_with_identities(
            &[&c_legit],
            "Bob Maintainer",
            "bob@example.org",
            "Bob Maintainer",
            "bob@example.org",
            "feat(core): follow-up\n\nSigned-off-by: Bob Maintainer <bob@example.org>",
        )?;
        let multi_commit_ids = collect_commit_range_identities(&git_tmp, &c2, &c_second_author)?;
        assert_eq!(
            multi_commit_ids,
            BTreeSet::from([
                "bob maintainer".to_owned(),
                "bob@example.org".to_owned(),
                "jane doe".to_owned(),
                "jane@example.org".to_owned(),
            ])
        );
        let two_author_policy = crate::evidence::GatekeeperPolicy {
            activation_enabled: true,
            authority: "munio-gatekeeper".to_owned(),
            expected_app_id: 5_978_459,
            required_check_context: "munio/gatekeeper".to_owned(),
            allowed_ruleset_source_type: "Repository".to_owned(),
            minimum_independent_reviews: 2,
            emergency_pre_merge_reviews: 1,
            emergency_sec_deadline_hours: 72,
            max_evidence_validity_hours: 24,
        };
        let two_author_reviewers = BTreeSet::from(["jane-doe".to_owned(), "carol-rev".to_owned()]);
        let two_author_sec = BTreeSet::from(["sec-lead".to_owned()]);
        let two_author_aliases = BTreeMap::from([(
            "jane-doe".to_owned(),
            BTreeSet::from(["jane@example.org".to_owned()]),
        )]);
        let two_author_non_reviewers = BTreeSet::new();
        let two_author_ctx = crate::evidence::ContributionIdentityContext {
            registered_reviewers: &two_author_reviewers,
            registered_security_authorizers: &two_author_sec,
            identity_aliases: &two_author_aliases,
            non_reviewer_contributors: &two_author_non_reviewers,
            excluded_identities: &multi_commit_ids,
        };
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let sig_hex = format!("sig:v1:{}", "c".repeat(64));
        let two_author_payload = format!(
            r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"jane-doe","verdict":"PASS","commit_sha":"{c_second_author}","attestation_digest":"{digest_a}"}},{{"reviewer_id":"carol-rev","verdict":"PASS","commit_sha":"{c_second_author}","attestation_digest":"{digest_b}"}}],"commit_sha":"{c_second_author}","issued_at_unix":1700000000,"expires_at_unix":1700003600,"signature":"{sig_hex}"}}"#
        );
        assert_eq!(
            crate::evidence::verify_authenticated_evidence(
                &two_author_payload,
                &two_author_policy,
                &c_second_author,
                1_700_000_100,
                &two_author_ctx,
            ),
            Err("non-independent-reviewer-identity".to_owned())
        );
        let c_bad_author = write_commit_with_identities(
            &[&c2],
            "Epoch 1 Contributor",
            "author@example.org",
            "Jane Doe",
            "jane@example.org",
            "feat(core): add parser\n\nSigned-off-by: Jane Doe <jane@example.org>",
        )?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &git_tmp,
                &format!("{c2}..{c_bad_author}"),
                &id_policy,
                true
            ),
            Err("forbidden-transient-planning-label".to_owned())
        );
        let c_bad_committer = write_commit_with_identities(
            &[&c2],
            "Jane Doe",
            "jane@example.org",
            "Channel A Maintainer",
            "jane@example.org",
            "feat(core): add parser\n\nSigned-off-by: Jane Doe <jane@example.org>",
        )?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &git_tmp,
                &format!("{c2}..{c_bad_committer}"),
                &id_policy,
                true
            ),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let c_bad_dco = write_commit_with_identities(
            &[&c2],
            "Jane Doe",
            "jane@example.org",
            "Jane Doe",
            "jane@example.org",
            "feat(core): add parser\n\nSigned-off-by: Epoch 2 Reviewer <jane@example.org>",
        )?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &git_tmp,
                &format!("{c2}..{c_bad_dco}"),
                &id_policy,
                true
            ),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(scan_tree_for_internal_endpoints(&git_tmp, &policy), Ok(()));

        assert_eq!(
            handle_git_log_output(true, b"bad\xffutf8", &policy, false),
            Err("non-utf8-git-log".to_owned())
        );

        // Option injection and nonexistent revisions must fail closed before/during rev-parse.
        assert_eq!(
            validate_git_commit_range_with_policy(
                Path::new("."),
                "--output=/tmp/pwn",
                &policy,
                true
            ),
            Err("invalid-git-range".to_owned())
        );
        assert_eq!(
            validate_git_commit_range_with_policy(
                Path::new("."),
                "nonexistent-rev-abc..nonexistent-rev-def",
                &policy,
                true
            ),
            Err("invalid-git-range".to_owned())
        );
        Ok(())
    }

    #[test]
    fn dependency_update_planner_validates_timestamp_and_age() {
        let plan = plan_dependency_updates("2026-12-02T00:00:00Z", 7);
        assert_eq!(
            plan,
            Ok("dependency-update-plan: as_of=2026-12-02T00:00:00Z cooldown=\"7 days\" pending_vet_stubs=deny".to_owned())
        );
        assert!(plan_dependency_updates("2020-01-01T00:00:00Z", 1).is_ok());
        assert!(plan_dependency_updates("2026-12-31T23:59:59Z", 2).is_ok());
        assert_eq!(
            plan_dependency_updates("2026-12-02T00:00:00Z", 0),
            Err("invalid-minimum-publish-age".to_owned())
        );
        for bad in [
            "2026-12-02",
            "2026/12-02T00:00:00Z",
            "2026-12/02T00:00:00Z",
            "2026-12-02 00:00:00Z",
            "2026-12-02T00-00:00Z",
            "2026-12-02T00:00-00Z",
            "2026-12-02T00:00:00+",
            "2019-12-02T00:00:00Z",
            "2026-00-02T00:00:00Z",
            "2026-13-02T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "2026-12-02T24:00:00Z",
            "2026-12-02T00:60:00Z",
            "2026-12-02T00:00:60Z",
            "2026-ab-02T00:00:00Z",
        ] {
            assert_eq!(
                plan_dependency_updates(bad, 7),
                Err("invalid-as-of-timestamp".to_owned()),
                "expected invalid timestamp for {bad}"
            );
        }
    }

    #[test]
    fn tree_scan_skips_git_and_target_and_catches_real_leaks() -> Result<(), String> {
        let guard = create_private_temp_dir("munio-hygiene-scan")?;
        let base = guard.0.clone();
        let policy = synthetic_policy();

        fs::create_dir_all(base.join(".git")).map_err(|e| e.to_string())?;
        fs::create_dir_all(base.join("target")).map_err(|e| e.to_string())?;
        fs::create_dir_all(base.join("sub")).map_err(|e| e.to_string())?;
        let leak = format!(
            "https://registry.{}",
            ["corp", "example", "internal"].join(".")
        );
        fs::write(base.join(".git/ignored.txt"), &leak).map_err(|e| e.to_string())?;
        fs::write(base.join("target/ignored.txt"), &leak).map_err(|e| e.to_string())?;
        fs::write(base.join("sub/nested.txt"), "clean nested file").map_err(|e| e.to_string())?;
        fs::write(base.join("clean.txt"), "https://github.com/anattix/munio")
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&base, base.join("loop_link")).map_err(|e| e.to_string())?;
        }

        // A broken `.git` directory fails closed under `scan_tree_for_internal_endpoints`.
        assert_eq!(
            scan_tree_for_internal_endpoints(&base, &policy),
            Err("git-ls-files-failed".to_owned())
        );

        // The non-Git directory walker itself skips `.git` and root `target/`.
        assert_eq!(scan_dir_no_symlinks(&base, &policy, true), Ok(()));

        fs::write(base.join("leaked.txt"), &leak).map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&base, &policy, true),
            Err("forbidden-internal-endpoint".to_owned())
        );
        let _ = fs::remove_file(base.join("leaked.txt"));

        fs::write(base.join("neutrality.txt"), "Review by bramble").map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&base, &policy, true),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        Ok(())
    }

    #[test]
    fn git_tracked_scan_ignores_untracked_skips_symlinks_and_catches_tracked_leaks()
    -> Result<(), String> {
        let guard = create_private_temp_dir("munio-hygiene-git")?;
        let repo = guard.0.clone();
        let policy = synthetic_policy();
        fs::write(
            repo.join("clean.txt"),
            "Independent maintainer verification",
        )
        .map_err(|e| e.to_string())?;
        fs::write(repo.join("untracked_leak.txt"), "Review by bramble")
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(repo.join("untracked_leak.txt"), repo.join("link_leak.txt"))
                .map_err(|e| e.to_string())?;
        }

        let tracked_clean = b"clean.txt\0link_leak.txt\0";
        assert_eq!(
            scan_git_ls_files_output(&repo, tracked_clean, &policy),
            Ok(())
        );

        fs::write(repo.join("tracked_leak.txt"), "Review by quux_agent")
            .map_err(|e| e.to_string())?;
        let tracked_bad = b"clean.txt\0tracked_leak.txt\0";
        assert_eq!(
            scan_git_ls_files_output(&repo, tracked_bad, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // Invisible format/bidi/joiner chars, fullwidth ASCII, and Cyrillic/Greek homoglyphs
        // must not bypass term or numbered-prefix detection.
        for evasive in [
            "bram\u{200B}ble",
            "bram\u{00AD}ble",
            "bram\u{180B}ble",
            "bram\u{180F}ble",
            "bram\u{2060}ble",
            "bram\u{2063}ble",
            "bram\u{0301}ble",
            "bram\u{034F}ble",
            "bram\u{3164}ble",
            "bram\u{FFF9}ble",
            "bram\u{1D173}ble",
            "bram\u{E0001}ble",
            "\u{FEFF}bramble",
            "\u{FF22}\u{FF52}\u{FF41}\u{FF4D}\u{FF42}\u{FF4C}\u{FF45}",
            "\u{1D401}\u{1D42B}\u{1D41A}\u{1D426}\u{1D41B}\u{1D425}\u{1D41E}",
            "brambl\u{00E9}",
            "brambl\u{0435}",
            "brambl\u{03B5}",
            "quux\u{2002}agent",
            "quux\u{1680}agent",
            "quux\u{205F}agent",
            "score 45\u{2044}50",
            "score 45\u{2215}50",
            "score 45\u{FF0F}50",
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(evasive, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected rejection for evasive normalization case"
            );
        }
        assert_eq!(
            normalize_for_hygiene("\u{1D04}\u{0251}\u{2044}\u{2215}\u{FF0F}"),
            "ca///"
        );

        // Affixed hashed stems (`<stem><digits><optional letter>`) must be caught while
        // unrelated alphabetic suffixes remain accepted.
        let hashed_stem_policy = TextHygienePolicy {
            forbidden_term_sha256: BTreeSet::from([sha256_hex(b"bramble")]),
            ..TextHygienePolicy::default()
        };
        for affixed in ["bramble4", "bramble4o", "bramble7b", "bramble12"] {
            assert_eq!(
                validate_public_neutrality_with_policy(affixed, &hashed_stem_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected affixed stem rejection for `{affixed}`"
            );
        }
        assert_eq!(
            validate_public_neutrality_with_policy("bramblea", &hashed_stem_policy),
            Ok(())
        );
        assert_eq!(
            normalize_for_hygiene(
                "\u{1D7CE}\u{1D7D7}\u{212C}\u{2102}\u{2130}\u{2131}\u{210A}\u{210B}\u{2110}\u{2112}\u{2133}\u{2115}\u{2134}\u{2119}\u{211A}\u{211B}\u{2124}\u{00E0}\u{00E7}\u{00E9}\u{00ED}\u{00F1}\u{00F6}\u{00FC}\u{00FD}"
            ),
            "09bcefghilmnopqrzaceinouy"
        );
        assert_eq!(
            normalize_for_hygiene(
                "\u{0101}\u{0107}\u{010F}\u{0113}\u{011D}\u{0125}\u{012B}\u{0135}\u{0137}\u{013A}\u{0144}\u{014D}\u{0155}\u{015B}\u{0163}\u{016B}\u{0175}\u{0177}\u{017A}"
            ),
            "acdeghijklnorstuwyz"
        );

        // Numbered labels with an optional trailing ASCII letter suffix must be caught
        // in both plaintext and hashed prefix modes.
        let hashed_prefix_policy = TextHygienePolicy {
            numbered_prefix_sha256: BTreeMap::from([(sha256_hex(b"lot"), 1)]),
            ..TextHygienePolicy::default()
        };
        for suffixed in [
            "lot 1a",
            "lot-1b",
            "lot_2c",
            "lot0a",
            "lo\u{2063}t 1a",
            "lot 12345",
            "lot 1234567",
            "lot1234567",
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(suffixed, &policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected plaintext numbered-prefix rejection for `{suffixed}`"
            );
            assert_eq!(
                validate_public_neutrality_with_policy(suffixed, &hashed_prefix_policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected hashed numbered-prefix rejection for `{suffixed}`"
            );
        }

        // Relative file paths, directory names, and symlink targets must be scanned in
        // deterministic sorted order inside isolated fixtures.
        assert_eq!(
            scan_git_ls_files_output(&repo, b"docs/lot0-notes.md\0", &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        let dir_check = repo.join("dircheck");
        fs::create_dir_all(dir_check.join("lot-1")).map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&dir_check, &policy, true),
            Err("forbidden-transient-planning-label".to_owned())
        );
        // Adversarial creation order: create zzz first, aaa second; sorted traversal must
        // consistently report aaa's violation first regardless of filesystem readdir order.
        let order_check = repo.join("ordercheck");
        fs::create_dir_all(order_check.join("zzz-lot-1")).map_err(|e| e.to_string())?;
        fs::write(order_check.join("aaa.txt"), "bramble\n").map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&order_check, &policy, true),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let _ = fs::remove_dir_all(&dir_check);
        let _ = fs::remove_dir_all(&order_check);
        #[cfg(unix)]
        {
            let bad_link_dir = repo.join("symcheck");
            fs::create_dir_all(&bad_link_dir).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(
                repo.join("bramble-target.txt"),
                bad_link_dir.join("ok.link"),
            )
            .map_err(|e| e.to_string())?;
            assert_eq!(
                scan_dir_no_symlinks(&bad_link_dir, &policy, true),
                Err("forbidden-public-neutrality-marker".to_owned())
            );
            assert_eq!(
                scan_git_ls_files_output(&repo, b"symcheck/ok.link\0", &policy),
                Err("forbidden-public-neutrality-marker".to_owned())
            );
        }

        // Exercise all Cyrillic & Greek confusable foldings cleanly.
        assert_eq!(
            normalize_for_hygiene(
                "\u{0430}\u{0432}\u{0441}\u{0435}\u{043D}\u{0456}\u{0458}\u{043A}\u{043C}\u{043E}\u{0440}\u{0455}\u{0442}\u{0445}\u{0443}"
            ),
            "abcehijkmnopstxy".replace("mn", "m")
        );
        assert_eq!(
            normalize_for_hygiene(
                "\u{03B1}\u{03B2}\u{03B5}\u{03B6}\u{03B7}\u{03B9}\u{03BA}\u{03BC}\u{03BD}\u{03BF}\u{03C1}\u{03C4}\u{03C5}\u{03C7}"
            ),
            "abezhikmnoptyx"
        );

        // Pinned baseline enforcement must reject weakened rule files and digest mismatches.
        let baseline = pinned_baseline_policy()?;
        let dummy_policy = parse_text_hygiene_rules(&format!(
            "term_sha256 = {}\n",
            sha256_hex(b"dummy-only-token")
        ))?;
        assert_eq!(
            dummy_policy.enforces_baseline(&baseline),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut missing_prefix = baseline.clone();
        missing_prefix.numbered_prefix_sha256.clear();
        assert_eq!(
            missing_prefix.enforces_baseline(&baseline),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut weaker_digits = baseline.clone();
        for digits in weaker_digits.numbered_prefix_sha256.values_mut() {
            *digits = 2;
        }
        assert_eq!(
            weaker_digits.enforces_baseline(&baseline),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut wrong_ratio = baseline.clone();
        wrong_ratio.ratio_denominators = BTreeSet::from([50]);
        assert_eq!(
            wrong_ratio.enforces_baseline(&baseline),
            Err("hygiene-rules-weakened".to_owned())
        );
        let bad_root = repo.join("tampered-root");
        fs::create_dir_all(bad_root.join("ci")).map_err(|e| e.to_string())?;
        fs::write(
            bad_root.join(DEFAULT_RULES_REL_PATH),
            format!("term_sha256 = {}\n", sha256_hex(b"dummy-only-token")),
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            load_pinned_text_hygiene_rules(&bad_root),
            Err("hygiene-rules-digest-mismatch".to_owned())
        );

        // Rules parser error branches.
        for bad_rules in [
            "missing_equals\n",
            "term = \n",
            "term_sha256 = not-hex\n",
            "numbered_prefix = missing_colon\n",
            "numbered_prefix = foo:0\n",
            "numbered_prefix_sha256 = missing_colon\n",
            "numbered_prefix_sha256 = not-hex:2\n",
            "ratio_denominator = 0\n",
            "ratio_denominator = abc\n",
            "unknown_key = 1\n",
        ] {
            assert_eq!(
                parse_text_hygiene_rules(bad_rules),
                Err("invalid-hygiene-rules".to_owned()),
                "expected invalid-hygiene-rules for `{bad_rules}`"
            );
        }

        // Invalid UTF-8 files, non-UTF-8 tracked paths, missing tracked files, and binary formats
        // whose compressed/encoded streams cannot be audited must fail closed; forbidden text
        // inside a file with an accepted binary prefix must be rejected as a neutrality violation.
        assert_eq!(
            scan_git_ls_files_output(&repo, b"bad\xffname.txt\0", &policy),
            Err("non-utf8-tracked-path".to_owned())
        );
        assert_eq!(
            scan_git_ls_files_output(&repo, b"missing-tracked-file.txt\0", &policy),
            Err("missing-tracked-file".to_owned())
        );
        fs::write(repo.join("bad_utf8.txt"), b"clean\xff").map_err(|e| e.to_string())?;
        assert_eq!(
            scan_git_ls_files_output(&repo, b"bad_utf8.txt\0", &policy),
            Err("invalid-utf8-repository-file".to_owned())
        );
        let fallback_dir = repo.join("fallback");
        fs::create_dir_all(&fallback_dir).map_err(|e| e.to_string())?;
        for (name, bytes) in [
            ("icon.png", &b"\x89PNG\r\n\x1a\n\xff"[..]),
            ("fav.ico", &b"\x00\x00\x01\x00\xff"[..]),
            ("pic.jpg", &b"\xFF\xD8\xFF\xe0"[..]),
            ("img.webp", &b"RIFF\x00\x00\x00\x00WEBP\xff"[..]),
            ("font.woff", &b"wOFF\x00\x01"[..]),
            ("font.woff2", &b"wOF2\x00\x01"[..]),
            ("doc.pdf", &b"%PDF-1.7\n"[..]),
            ("mod.wasm", &b"\x00asm\x01\x00\x00\x00"[..]),
        ] {
            let p = fallback_dir.join(name);
            fs::write(&p, bytes).map_err(|e| e.to_string())?;
            assert_eq!(
                scan_file_bytes(&p, &policy),
                Err("unverifiable-binary-file".to_owned()),
                "binary format `{name}` must fail closed"
            );
            let _ = fs::remove_file(&p);
        }
        // Forbidden text hidden after a valid binary magic prefix (both UTF-8 PDF and non-UTF-8 PNG/WASM)
        // must be rejected as a neutrality violation rather than bypassed.
        let pdf_with_leak = fallback_dir.join("leak.pdf");
        fs::write(&pdf_with_leak, b"%PDF-1.7\n(bramble metadata)\n").map_err(|e| e.to_string())?;
        assert_eq!(
            scan_file_bytes(&pdf_with_leak, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let _ = fs::remove_file(&pdf_with_leak);
        let png_with_leak = fallback_dir.join("leak.png");
        fs::write(
            &png_with_leak,
            b"\x89PNG\r\n\x1a\n\xff\x00tEXtComment\x00bramble\x00",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            scan_file_bytes(&png_with_leak, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let _ = fs::remove_file(&png_with_leak);

        fs::write(fallback_dir.join("spoof.png"), b"clean text payload")
            .map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&fallback_dir, &policy, true),
            Err("mislabeled-binary-file".to_owned())
        );
        let _ = fs::remove_file(fallback_dir.join("spoof.png"));
        fs::write(fallback_dir.join("bad.txt"), b"clean\xff").map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&fallback_dir, &policy, true),
            Err("invalid-utf8-repository-file".to_owned())
        );
        // Malformed identity framing (control chars, missing @/domain, injected \x1f in body)
        // must fail closed.
        for bad_record in [
            "Bad\x07Name\x1fuser@example.com\x1fComm\x1fcomm@example.com\x1fmsg\0",
            "Author\x1fnot-an-email\x1fComm\x1fcomm@example.com\x1fmsg\0",
            "Author\x1fuser@nodot\x1fComm\x1fcomm@example.com\x1fmsg\0",
            "Author\x1fuser@example.com\x1fComm\x1fcomm@example.com\x1fmsg\x1finjected\0",
        ] {
            assert_eq!(
                validate_git_log_records(bad_record, &policy, false),
                Err("malformed-git-log-record".to_owned())
            );
        }
        Ok(())
    }

    #[test]
    fn fold_confusable_latin_covers_all_homoglyph_tables_and_slashes() {
        let pairs = [
            // Cyrillic
            ('\u{0430}', 'a'),
            ('\u{0432}', 'b'),
            ('\u{0441}', 'c'),
            ('\u{0435}', 'e'),
            ('\u{043D}', 'h'),
            ('\u{0456}', 'i'),
            ('\u{0458}', 'j'),
            ('\u{043A}', 'k'),
            ('\u{043C}', 'm'),
            ('\u{043E}', 'o'),
            ('\u{0440}', 'p'),
            ('\u{0455}', 's'),
            ('\u{0442}', 't'),
            ('\u{0445}', 'x'),
            ('\u{0443}', 'y'),
            // Greek
            ('\u{03B1}', 'a'),
            ('\u{03B2}', 'b'),
            ('\u{03B5}', 'e'),
            ('\u{03B6}', 'z'),
            ('\u{03B7}', 'h'),
            ('\u{03B9}', 'i'),
            ('\u{03BA}', 'k'),
            ('\u{03BC}', 'm'),
            ('\u{03BD}', 'n'),
            ('\u{03BF}', 'o'),
            ('\u{03C1}', 'p'),
            ('\u{03C4}', 't'),
            ('\u{03C5}', 'y'),
            ('\u{03C7}', 'x'),
            // IPA and small-capital Latin
            ('\u{0251}', 'a'),
            ('\u{1D00}', 'a'),
            ('\u{1D04}', 'c'),
            ('\u{1D05}', 'd'),
            ('\u{1D07}', 'e'),
            ('\u{0261}', 'g'),
            ('\u{026A}', 'i'),
            ('\u{1D0A}', 'j'),
            ('\u{1D0B}', 'k'),
            ('\u{1D0D}', 'm'),
            ('\u{0274}', 'n'),
            ('\u{1D0F}', 'o'),
            ('\u{1D18}', 'p'),
            ('\u{0280}', 'r'),
            ('\u{1D1B}', 't'),
            ('\u{1D1C}', 'u'),
            ('\u{1D20}', 'v'),
            ('\u{1D21}', 'w'),
            ('\u{028F}', 'y'),
            ('\u{1D22}', 'z'),
            ('q', 'q'),
        ];
        for (input, expected) in pairs {
            assert_eq!(fold_confusable_latin(input), expected);
        }
        assert_eq!(normalize_for_hygiene("42\u{2044}7"), "42/7");
        assert_eq!(normalize_for_hygiene("42\u{2215}7"), "42/7");
        assert_eq!(normalize_for_hygiene("42\u{FF0F}7"), "42/7");
        assert_eq!(contains_ratio_score("score 42/5o", 50), Ok(true));
        assert_eq!(contains_ratio_score("rating 42 out of 5o", 50), Ok(true));
        let homoglyph_ten = format!("42/{}0 points", "l");
        assert_eq!(contains_ratio_score(&homoglyph_ten, 10), Ok(true));
        assert_eq!(contains_ratio_score("score 42:50", 50), Ok(true));
        assert_eq!(contains_ratio_score("score 42\u{00F7}50", 50), Ok(true));
        assert_eq!(
            contains_ratio_score(
                "score was computed after nine intervening audit words here 42/50",
                50
            ),
            Ok(true)
        );
        // Standalone, bracketed, table-contained, and expanded review/audit/quality/health/approval/
        // pass/fail ratios are rejected, while counted-noun tallies, dates, and timestamps remain allowed.
        assert_eq!(contains_ratio_score("42/5o", 50), Ok(true));
        assert_eq!(contains_ratio_score("**42/50**", 50), Ok(true));
        assert_eq!(contains_ratio_score("[42/50]", 50), Ok(true));
        assert_eq!(contains_ratio_score("note (42 out of 50) ok", 50), Ok(true));
        assert_eq!(contains_ratio_score("| summary | 42/50 |", 50), Ok(true));
        assert_eq!(contains_ratio_score("review: 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("audit 42 out of 50", 50), Ok(true));
        assert_eq!(contains_ratio_score("quality: 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("health 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("approval 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("pass 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("evaluation 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("assessment 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("readiness 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("consensus 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("confidence 42/50", 50), Ok(true));
        assert_eq!(contains_ratio_score("score: 42/50 tests", 50), Ok(true));
        assert_eq!(
            contains_ratio_score("tests passed; review: 42/50", 50),
            Ok(true)
        );
        assert_eq!(contains_ratio_score("42/5o tests", 50), Ok(false));
        assert_eq!(contains_ratio_score("files checked: 42/50", 50), Ok(false));
        assert_eq!(contains_ratio_score("| 42/50 tests |", 50), Ok(false));
        assert_eq!(contains_ratio_score("2026/50/01", 50), Ok(false));
        assert_eq!(contains_ratio_score("12:50:00", 50), Ok(false));
        assert_eq!(contains_ratio_score("path /foo/50/bar", 50), Ok(false));
        assert_eq!(contains_ratio_score("budget 42/50 widgets", 50), Ok(false));
        let mut pct_ops = 0usize;
        let pct_sign = "%";
        let pct_word = ["per", "cent"].concat();
        for ctx in [
            ["rev", "iew"].concat(),
            ["au", "dit"].concat(),
            ["qual", "ity"].concat(),
        ] {
            let sample_sym = format!("{ctx} 96{pct_sign}");
            let sample_word = format!("{ctx} 96 {pct_word}");
            assert_eq!(
                contains_percentage_score_checked(&sample_sym, &mut pct_ops),
                Ok(true)
            );
            assert_eq!(
                contains_percentage_score_checked(&sample_word, &mut pct_ops),
                Ok(true)
            );
        }
        assert_eq!(
            contains_percentage_score_checked(
                &format!("coverage 96{pct_sign} must fail"),
                &mut pct_ops
            ),
            Ok(false)
        );
        let tally_denom = 50 * 2;
        let tally_slash = format!("{tally_denom}/{tally_denom} tests passed");
        let tally_of = format!("passed {tally_denom} of {tally_denom} checks");
        assert_eq!(contains_ratio_score(&tally_slash, tally_denom), Ok(false));
        assert_eq!(contains_ratio_score(&tally_of, tally_denom), Ok(false));
        assert_eq!(contains_ratio_score("score 42/51", 50), Ok(false));
        assert_eq!(contains_ratio_score("score /50", 50), Ok(false));
        assert_eq!(contains_ratio_score("score 42/", 50), Ok(false));
        // Math alphanumeric, leetspeak, numbered-prefix boundary, affix stem, bigram separator,
        // identity validation, binary magic, and printable-run EOF boundary assertions.
        assert_eq!(fold_math_alphanumeric('\u{1D400}'), Some('a'));
        assert_eq!(fold_math_alphanumeric('\u{1D401}'), Some('b'));
        for (entity, expected) in [
            ("nbsp", Some(' ')),
            ("ensp", Some(' ')),
            ("emsp", Some(' ')),
            ("thinsp", Some(' ')),
            ("shy", Some('\u{00AD}')),
            ("zwj", Some('\u{200D}')),
            ("zwnj", Some('\u{200C}')),
            ("dash", Some('-')),
            ("ndash", Some('-')),
            ("mdash", Some('-')),
            ("apos", Some('\'')),
            ("quot", Some('"')),
            ("amp", Some('&')),
            ("lt", Some('<')),
            ("gt", Some('>')),
            ("unknown", None),
        ] {
            assert_eq!(decode_named_html_entity(entity), expected);
        }
        assert_eq!(strip_html_markup("<b>x</b>"), Ok(("x".to_owned(), true)));
        assert_eq!(
            strip_html_markup("plain text"),
            Ok(("plain text".to_owned(), false))
        );
        // Bounded ratio-context scan must remain linear in candidate count (no O(n^2) tokenization)
        // and fail closed at the exact work-budget boundary.
        let many_tallies = "1/50 tests ".repeat(400);
        let mut ratio_ops = 0usize;
        assert_eq!(
            contains_ratio_score_checked(&many_tallies, 50, &mut ratio_ops),
            Ok(false)
        );
        assert!(
            ratio_ops < 10_000,
            "expected bounded linear ratio-context ops, observed {ratio_ops}"
        );
        let mut at_limit_left = MAX_HASH_OPS_PER_SCAN - 1;
        assert_eq!(
            has_nearby_score_context_counted("alpha", "", &mut at_limit_left),
            Ok(false)
        );
        let mut over_limit_left = MAX_HASH_OPS_PER_SCAN;
        assert_eq!(
            has_nearby_score_context_counted("alpha", "", &mut over_limit_left),
            Err("hygiene-work-budget-exceeded".to_owned())
        );
        let mut at_limit_right = MAX_HASH_OPS_PER_SCAN - 1;
        assert_eq!(
            has_nearby_score_context_counted("", "beta", &mut at_limit_right),
            Ok(false)
        );
        let mut over_limit_right = MAX_HASH_OPS_PER_SCAN;
        assert_eq!(
            has_nearby_score_context_counted("", "beta", &mut over_limit_right),
            Err("hygiene-work-budget-exceeded".to_owned())
        );
        let mut at_limit_ratio = MAX_HASH_OPS_PER_SCAN - 1;
        assert_eq!(
            contains_ratio_score_checked("a/b", 50, &mut at_limit_ratio),
            Ok(false)
        );
        let mut over_limit_ratio = MAX_HASH_OPS_PER_SCAN;
        assert_eq!(
            contains_ratio_score_checked("a/b", 50, &mut over_limit_ratio),
            Err("hygiene-work-budget-exceeded".to_owned())
        );
        for (ch, expected) in [
            ('\u{2070}', Some('0')),
            ('\u{24EA}', Some('0')),
            ('\u{00B9}', Some('1')),
            ('\u{00B2}', Some('2')),
            ('\u{00B3}', Some('3')),
            ('\u{2074}', Some('4')),
            ('\u{2079}', Some('9')),
            ('\u{2080}', Some('0')),
            ('\u{2085}', Some('5')),
            ('\u{2460}', Some('1')),
            ('\u{2464}', Some('5')),
            ('\u{0660}', Some('0')),
            ('\u{0665}', Some('5')),
            ('\u{06F0}', Some('0')),
            ('\u{06F5}', Some('5')),
            ('\u{0966}', Some('0')),
            ('\u{096B}', Some('5')),
            ('a', None),
        ] {
            assert_eq!(fold_unicode_digit(ch), expected);
        }
        assert!(fold_leetspeak_candidates("cobalt").is_empty());
        assert!(fold_leetspeak_candidates("1234").is_empty());
        assert!(!contains_numbered_prefix("lotone", "lot", 3));
        assert!(!contains_numbered_prefix("loti", "lot", 3));
        assert_eq!(strip_numeric_affix_stem("ab2"), None);
        assert_eq!(strip_numeric_affix_stem("abc2"), Some("abc"));
        assert_eq!(strip_numeric_affix_stem("abv2"), Some("abv"));
        assert_eq!(strip_numeric_affix_stem("abcv2"), Some("abc"));
        let mut memo = HashMemo::new();
        let mut bigram_hashes = HashSet::new();
        bigram_hashes.insert(sha256_bytes(b"foo bar"));
        let tokens_comma = extract_word_tokens("foo,bar");
        assert!(contains_hashed_term(
            &tokens_comma,
            "foo,bar",
            &bigram_hashes,
            &mut memo
        ));
        let tokens_caret = extract_word_tokens("foo^bar");
        assert!(!contains_hashed_term(
            &tokens_caret,
            "foo^bar",
            &bigram_hashes,
            &mut memo
        ));
        let tokens_dash = extract_word_tokens("foo-bar");
        assert!(contains_hashed_term(
            &tokens_dash,
            "foo-bar",
            &bigram_hashes,
            &mut memo
        ));
        let mut prefix_map = HashMap::new();
        prefix_map.insert(sha256_bytes(b"batch"), 2);
        let digits_only = extract_word_tokens("12");
        assert!(!contains_hashed_numbered_prefix(
            &digits_only,
            "12",
            &prefix_map,
            &mut memo
        ));
        let alpha_only = extract_word_tokens("batch");
        assert!(!contains_hashed_numbered_prefix(
            &alpha_only,
            "batch",
            &prefix_map,
            &mut memo
        ));
        assert!(!is_valid_identity_email(""));
        assert!(!is_valid_identity_email("a b@example.com"));
        assert!(!is_valid_identity_email("a\x07@example.com"));
        let policy = TextHygienePolicy {
            forbidden_terms: vec!["bramble".to_owned()],
            ..TextHygienePolicy::default()
        };
        assert_eq!(
            validate_git_log_records(
                "Author\x1fuser@example.com\x1f   \x1fcomm@example.com\x1fmsg\0",
                &policy,
                false,
            ),
            Err("malformed-git-log-record".to_owned())
        );
        assert_eq!(
            validate_git_log_records(
                "Author\x1fuser@example.com\x1fBad\x07Comm\x1fcomm@example.com\x1fmsg\0",
                &policy,
                false,
            ),
            Err("malformed-git-log-record".to_owned())
        );
        assert!(!has_valid_binary_magic(
            Path::new("short.webp"),
            b"RIFF0000"
        ));
        assert!(!has_valid_binary_magic(
            Path::new("bad.webp"),
            b"RIFF0000XXXX"
        ));
        assert_eq!(
            scan_printable_ascii_runs(b"\xffbramble", &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(scan_printable_ascii_runs(b"\xffze\xff", &policy), Ok(()));
        let bad_magic_dir = create_private_temp_dir("munio-bad-magic");
        assert!(bad_magic_dir.is_ok());
        if let Ok(guard) = bad_magic_dir {
            let tmp_bin = guard.0.join("bad-magic.png");
            let write_res = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_bin)
                .and_then(|mut f| std::io::Write::write_all(&mut f, b"\x00\xff\xff"));
            assert!(write_res.is_ok());
            assert_eq!(
                scan_file_bytes(&tmp_bin, &policy),
                Err("invalid-utf8-repository-file".to_owned())
            );
        }

        // Line breaks (LF, CRLF, CR, NEL, LS, PS) must not bypass plaintext or hashed
        // multiword terms, numbered prefixes, or ratio scores; benign controls stay accepted.
        let mut lb_policy = TextHygienePolicy {
            forbidden_terms: vec!["alpha beta".to_owned()],
            numbered_prefixes: vec![("lot".to_owned(), 1)],
            ratio_denominators: BTreeSet::from([50]),
            ..TextHygienePolicy::default()
        };
        lb_policy
            .forbidden_term_sha256
            .insert(sha256_hex(b"cobalt"));
        lb_policy
            .forbidden_term_sha256
            .insert(sha256_hex(b"gamma delta"));
        lb_policy
            .lettered_prefix_sha256
            .insert(sha256_hex(b"track"));
        lb_policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"batch"), 1);

        for sep in ["\n", "\r\n", "\r", "\u{0085}", "\u{2028}", "\u{2029}"] {
            let plain_bigram = format!("alpha{sep}beta");
            assert_eq!(
                validate_text_neutrality_with_policy(&plain_bigram, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned())
            );
            let hashed_bigram = format!("gamma{sep}delta");
            assert_eq!(
                validate_text_neutrality_with_policy(&hashed_bigram, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned())
            );
            let plain_prefix = format!("lot{sep}7");
            assert_eq!(
                validate_text_neutrality_with_policy(&plain_prefix, &lb_policy),
                Err("forbidden-transient-planning-label".to_owned())
            );
            let hashed_prefix = format!("batch{sep}7");
            assert_eq!(
                validate_text_neutrality_with_policy(&hashed_prefix, &lb_policy),
                Err("forbidden-transient-planning-label".to_owned())
            );
        }
        assert_eq!(
            validate_text_neutrality_with_policy(
                "alpha\nordinary\r\nprose\u{2028}lot\nword",
                &lb_policy
            ),
            Ok(())
        );

        // Plurals, possessives, `of` ratio connector, and intra-word dot/bullet obfuscations.
        for bad in [
            "cobalts",
            "cobaltes",
            "cobalt's",
            "c0b4lts",
            "gamma deltas",
            "co\u{00B7}balt",
            "co\u{2027}balt",
            "co\u{30FB}balt",
            "co\u{2022}balt",
            "score 42 of 50",
            "score 42\nof\r\n50",
            "rating 42 out\r\nof 50",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(bad, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected rejection for `{bad}`"
            );
        }
        for clean in [
            "\u{2022} ordinary bullet item",
            "hello \u{00B7} world \u{2027} clean \u{30FB} prose",
            "2 of 3 items",
            "about of 50",
            "42out of 50",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(clean, &lb_policy),
                Ok(()),
                "expected benign control to pass: `{clean}`"
            );
        }

        // Additive policy merge preserves baseline rules, lowers prefix minimum-digit bounds
        // (more restrictive), and unions ratio denominators so extra denominators are never discarded.
        let mut merged = TextHygienePolicy {
            forbidden_terms: vec!["alpha".to_owned()],
            ratio_denominators: BTreeSet::from([50]),
            ..TextHygienePolicy::default()
        };
        merged
            .numbered_prefix_sha256
            .insert(sha256_hex(b"batch"), 4);
        let mut extra = TextHygienePolicy {
            forbidden_terms: vec!["omega".to_owned()],
            ratio_denominators: BTreeSet::from([10]),
            ..TextHygienePolicy::default()
        };
        extra.numbered_prefix_sha256.insert(sha256_hex(b"batch"), 2);
        merged.merge(extra);
        assert_eq!(merged.ratio_denominators, BTreeSet::from([10, 50]));
        assert_eq!(
            merged.numbered_prefix_sha256.get(&sha256_hex(b"batch")),
            Some(&2)
        );

        // Plaintext and lettered-prefix weakening detection in enforces_baseline().
        let plain_base = TextHygienePolicy {
            forbidden_terms: vec!["alpha".to_owned()],
            lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
            numbered_prefixes: vec![("lot".to_owned(), 2)],
            ..TextHygienePolicy::default()
        };
        assert_eq!(plain_base.enforces_baseline(&plain_base), Ok(()));
        let mut missing_plain_term = plain_base.clone();
        missing_plain_term.forbidden_terms.clear();
        assert_eq!(
            missing_plain_term.enforces_baseline(&plain_base),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut missing_lettered = plain_base.clone();
        missing_lettered.lettered_prefix_sha256.clear();
        assert_eq!(
            missing_lettered.enforces_baseline(&plain_base),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut missing_plain_prefix = plain_base.clone();
        missing_plain_prefix.numbered_prefixes.clear();
        assert_eq!(
            missing_plain_prefix.enforces_baseline(&plain_base),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut weakened_plain_prefix = plain_base.clone();
        weakened_plain_prefix.numbered_prefixes = vec![("lot".to_owned(), 3)];
        assert_eq!(
            weakened_plain_prefix.enforces_baseline(&plain_base),
            Err("hygiene-rules-weakened".to_owned())
        );
        // Plaintext numbered_prefixes baseline may also be satisfied by an equal-or-stricter hashed prefix.
        let hashed_equivalent = TextHygienePolicy {
            forbidden_term_sha256: BTreeSet::from([sha256_hex(b"alpha")]),
            lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
            numbered_prefix_sha256: BTreeMap::from([(sha256_hex(b"lot"), 2)]),
            ..TextHygienePolicy::default()
        };
        assert_eq!(hashed_equivalent.enforces_baseline(&plain_base), Ok(()));
        let hashed_weaker = TextHygienePolicy {
            forbidden_term_sha256: BTreeSet::from([sha256_hex(b"alpha")]),
            lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
            numbered_prefix_sha256: BTreeMap::from([(sha256_hex(b"lot"), 3)]),
            ..TextHygienePolicy::default()
        };
        assert_eq!(
            hashed_weaker.enforces_baseline(&plain_base),
            Err("hygiene-rules-weakened".to_owned())
        );
        // A policy with ONLY lettered_prefix_sha256 populated must still invoke token matching.
        let lettered_only = TextHygienePolicy {
            lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
            ..TextHygienePolicy::default()
        };
        assert_eq!(
            validate_text_neutrality_with_policy("track-c", &lettered_only),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // Partial word splits across separators and two-word joined spellings must be caught.
        for partial_split in [
            "co-balt", "co.balt", "co_balt", "co'balt", "co/balt", "co balt", "co\nbalt",
            "co-balt4",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(partial_split, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected partial-split rejection for `{partial_split}`"
            );
        }

        // Generic letter-suffixed prefixes (separated and glued) and over-long numbered labels.
        for bad_lettered in [
            "track a",
            "track-c",
            "track-d",
            "track r",
            "track-s",
            "track y",
            "track_z",
            "tracks b",
            "trackA",
            "TrackA",
            "TRACKA",
            "tracka",
            "trackD",
            "TrackD",
            "TRACKD",
            "trackR",
            "TrackR",
            "TRACKR",
            "trackS",
            "TrackS",
            "TRACKSS",
            "trackY",
            "TrackY",
            "TRACKY",
            "track\u{FF24}",
            "track\u{FF32}",
            "track\u{FF33}",
            "track\u{FF39}",
            "track\u{1D403}",
            "track\u{24B9}",
            "track\u{24D3}",
            "track\u{249F}",
            "track\u{1F133}",
            "track\u{1F153}",
            "track\u{1F173}",
            "track\u{1F1E9}",
            "track\u{2145}",
            "track\u{2146}",
            "track\u{211B}",
            "track\u{216E}",
            "track\u{217E}",
            "track\u{1D05}",
            "track\u{1D30}",
            "track\u{1D48}",
            "track\u{0280}",
            "track\u{1D3F}",
            "track\u{02E2}",
            "track\u{A731}",
            "track\u{028F}",
            "track\u{02B8}",
            "track\u{0455}",
            "TRACK\u{A731}",
            "TRACK\u{0405}",
            "TRACK\u{24C8}",
            "track<b>S</b>",
            "track*D*",
            "tracksA",
            "tracksa",
            "tracksd",
            "tracksr",
            "tracksS",
            "tracksy",
            "Verified in TrackB during integration.",
            "Checked by tracksC before release.",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(bad_lettered, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected lettered-prefix rejection for `{bad_lettered}`"
            );
        }
        for benign_lettered in [
            "track alpha",
            "trackd",
            "trackr",
            "tracks",
            "tracky",
            "Tracks",
            "TRACKS",
            "TRACKs",
            "\u{FF34}\u{FF32}\u{FF21}\u{FF23}\u{FF2B}\u{FF33}",
            "track\u{FF44}",
            "track\u{1D41D}",
            "Multiple tracks remain open.",
            "tracked changes",
            "track1",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign_lettered, &lb_policy),
                Ok(()),
                "expected benign lettered control `{benign_lettered}` to pass"
            );
        }
        // Direct boundary checks for `matches_concatenated_lettered_prefix` (zero hash work on
        // empty/single-char/non-lowercase/empty-singular inputs, benign lowercase `d`/`r`/`s`/`y`
        // inflections, all-caps bare plurals, uppercase/ambiguous suffix rejections, plural-stem
        // glued labels, and shared authorship-suffix folding).
        let mut concat_prefixes = HashSet::new();
        if let Some(h) = hex_to_sha256_bytes(&sha256_hex(b"track")) {
            concat_prefixes.insert(h);
        }
        if let Some(h) = hex_to_sha256_bytes(&sha256_hex(b"batch")) {
            concat_prefixes.insert(h);
        }
        let mut empty_memo = HashMemo::new();
        for no_hash_tok in ["", "a", "s", "track1", "ss"] {
            assert!(
                !matches_concatenated_lettered_prefix(
                    no_hash_tok,
                    SourceCharCase::KnownLower,
                    false,
                    &concat_prefixes,
                    &mut empty_memo
                ),
                "expected no match for `{no_hash_tok}`"
            );
            assert_eq!(
                empty_memo.hash_ops, 0,
                "expected zero hash work for `{no_hash_tok}`"
            );
        }
        // Even if the empty digest were present in the prefix set, single-char and empty-singular
        // tokens (`a`, `sd`, `sr`, `ss`, `sy`, `esd`, `esr`, `ess`, `esy`) must never match.
        let mut empty_digest_set = HashSet::new();
        if let Some(h) = hex_to_sha256_bytes(&sha256_hex(b"")) {
            empty_digest_set.insert(h);
        }
        for empty_singular_tok in ["", "a", "sd", "sr", "ss", "sy", "esd", "esr", "ess", "esy"] {
            assert!(
                !matches_concatenated_lettered_prefix(
                    empty_singular_tok,
                    SourceCharCase::KnownLower,
                    false,
                    &empty_digest_set,
                    &mut empty_memo
                ),
                "expected empty-stem guard to reject `{empty_singular_tok}`"
            );
        }
        for benign_inflection in [
            "trackd", "trackr", "tracks", "tracky", "batchd", "batchr", "batches", "batchy",
        ] {
            assert!(
                !matches_concatenated_lettered_prefix(
                    benign_inflection,
                    SourceCharCase::KnownLower,
                    false,
                    &concat_prefixes,
                    &mut empty_memo
                ),
                "expected benign lowercase inflection `{benign_inflection}` to pass"
            );
        }
        assert!(
            !matches_concatenated_lettered_prefix(
                "tracks",
                SourceCharCase::KnownUpper,
                true,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected all-caps bare plural `TRACKS` to pass"
        );
        for all_caps_non_plural in ["trackd", "trackr", "tracky"] {
            assert!(
                matches_concatenated_lettered_prefix(
                    all_caps_non_plural,
                    SourceCharCase::KnownUpper,
                    true,
                    &concat_prefixes,
                    &mut empty_memo
                ),
                "expected all-caps non-plural `{all_caps_non_plural}` to be rejected"
            );
        }
        for upper_suffix_match in [
            "trackd", "trackr", "tracks", "tracky", "batchd", "batchr", "batchs", "batchy",
        ] {
            assert!(
                matches_concatenated_lettered_prefix(
                    upper_suffix_match,
                    SourceCharCase::KnownUpper,
                    false,
                    &concat_prefixes,
                    &mut empty_memo
                ),
                "expected mixed-case uppercase glued lettered match for `{upper_suffix_match}`"
            );
            assert!(
                matches_concatenated_lettered_prefix(
                    upper_suffix_match,
                    SourceCharCase::Ambiguous,
                    false,
                    &concat_prefixes,
                    &mut empty_memo
                ),
                "expected ambiguous folded suffix to fail closed for `{upper_suffix_match}`"
            );
        }
        assert!(
            matches_concatenated_lettered_prefix(
                "tracks",
                SourceCharCase::Ambiguous,
                true,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected all-caps stem with ambiguous folded `s` suffix to fail closed"
        );
        for glued_match in [
            "tracka",
            "tracksd",
            "tracksr",
            "trackss",
            "tracksy",
            "batchesa",
            "batchesd",
            "batchesr",
            "batchess",
            "batchesy",
            "trackcodesd",
            "trackcodesr",
            "trackcodess",
            "trackcodesy",
        ] {
            assert!(
                matches_concatenated_lettered_prefix(
                    glued_match,
                    SourceCharCase::KnownLower,
                    false,
                    &concat_prefixes,
                    &mut empty_memo
                ),
                "expected glued lettered match for `{glued_match}`"
            );
        }
        // Verify source-casing provenance across ASCII, fullwidth, math, enclosed, letterlike,
        // Roman numeral, and confusable normalization paths.
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1D403}'),
            Some(('d', SourceCharCase::KnownUpper))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1D41D}'),
            Some(('d', SourceCharCase::KnownLower))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1D7CE}'),
            Some(('0', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{249F}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{24B9}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{24D3}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1F133}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1F153}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1F173}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{1F1E9}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{2145}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(
            fold_math_alphanumeric_with_case('\u{2146}'),
            Some(('d', SourceCharCase::Ambiguous))
        );
        assert_eq!(expand_roman_numeral('\u{216E}'), Some("d"));
        assert_eq!(expand_roman_numeral('\u{217E}'), Some("d"));
        let multi_byte_norm = normalize_decoded_for_hygiene_with_case(
            "Aa\u{00DF}\u{FF24}\u{FF44}\u{FF10}\u{2018}\u{201C}\u{2014}\u{2044}\u{2070}\n\u{1D05}\u{00C9}",
        );
        assert_eq!(multi_byte_norm.text.len(), multi_byte_norm.byte_case.len());
        assert_eq!(
            multi_byte_norm.byte_case.first().copied(),
            Some(SourceCharCase::KnownUpper)
        );
        assert_eq!(
            multi_byte_norm.byte_case.get(1).copied(),
            Some(SourceCharCase::KnownLower)
        );
        assert_eq!(
            multi_byte_norm.byte_case.get(4).copied(),
            Some(SourceCharCase::KnownUpper)
        );
        assert_eq!(
            multi_byte_norm.byte_case.get(5).copied(),
            Some(SourceCharCase::KnownLower)
        );
        assert_eq!(
            multi_byte_norm.byte_case.get(6).copied(),
            Some(SourceCharCase::Ambiguous)
        );
        assert_eq!(
            multi_byte_norm.byte_case.last().copied(),
            Some(SourceCharCase::Ambiguous)
        );
        for overlong_num in ["batch 12345", "batch 1234567", "lot 1234567"] {
            assert_eq!(
                validate_text_neutrality_with_policy(overlong_num, &lb_policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected over-long numbered label rejection for `{overlong_num}`"
            );
        }
        let pinned = pinned_baseline_policy().unwrap_or_default();
        assert_eq!(
            validate_text_neutrality_with_policy(
                "Compiled with (-O3) and -O1 optimization flags.",
                &pinned
            ),
            Ok(())
        );
        assert_eq!(
            validate_text_neutrality_with_policy("omega", &merged),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_text_neutrality_with_policy("score 42/50", &merged),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let merged_ten = 5 * 2;
        assert_eq!(
            validate_text_neutrality_with_policy(&format!("score 9/{merged_ten}"), &merged),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // Lunate sigma U+03F2 / U+03F9 must fold to `c`.
        for lunate in ["\u{03F2}obalt", "\u{03F9}obalt"] {
            assert_eq!(
                validate_text_neutrality_with_policy(lunate, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected lunate sigma rejection for `{lunate}`"
            );
        }

        // F-09: git_command must enforce hardened global/system/prompt overrides.
        let cmd = git_command(Path::new("."));
        let envs: BTreeMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs.get("GIT_CONFIG_GLOBAL").and_then(|v| v.as_deref()),
            Some("/dev/null")
        );
        assert_eq!(
            envs.get("GIT_CONFIG_NOSYSTEM").and_then(|v| v.as_deref()),
            Some("1")
        );
        assert_eq!(
            envs.get("GIT_TERMINAL_PROMPT").and_then(|v| v.as_deref()),
            Some("0")
        );

        // Control bytes in UTF-8 files (other than TAB/LF/CR) must fail closed.
        let ctrl_dir = create_private_temp_dir("munio-hygiene-ctrl");
        assert!(ctrl_dir.is_ok());
        if let Ok(guard) = ctrl_dir {
            let control_root = &guard.0;
            assert!(fs::write(control_root.join("nul.txt"), b"clean\0payload").is_ok());
            assert_eq!(
                scan_file_bytes(&control_root.join("nul.txt"), &lb_policy),
                Err("control-char-repository-file".to_owned())
            );
            assert!(
                fs::write(control_root.join("nel.dat"), "clean\u{0085}text".as_bytes()).is_ok()
            );
            assert_eq!(
                scan_file_bytes(&control_root.join("nel.dat"), &lb_policy),
                Err("control-char-repository-file".to_owned())
            );
            assert!(fs::write(control_root.join("ok.txt"), b"clean\tline1\nline2\r\n").is_ok());
            assert_eq!(
                scan_file_bytes(&control_root.join("ok.txt"), &lb_policy),
                Ok(())
            );
        }

        // F-03: Authorship-suffix compounds on hashed terms must be rejected without
        // false-positiving on short stems or benign words.
        for bad_compound in [
            "cobaltbot",
            "cobaltcode",
            "cobaltcli",
            "cobaltai",
            "cobaltagent",
            "c0b4ltbot",
            "cobaltbots",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(bad_compound, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected authorship compound rejection for `{bad_compound}`"
            );
        }
        for benign_compound in ["abbot", "robot", "unicode", "decode", "barcode"] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign_compound, &lb_policy),
                Ok(()),
                "expected benign word `{benign_compound}` to pass"
            );
        }

        // F-05: Leetspeak folding on numbered prefixes and single-char separated token runs.
        for bad_prefix in ["l0t 1", "l0t1", "b4tch 2", "b4tch2", "b4tches iv"] {
            assert_eq!(
                validate_text_neutrality_with_policy(bad_prefix, &lb_policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected obfuscated numbered-prefix rejection for `{bad_prefix}`"
            );
        }
        for bad_separated in [
            "c.o.b.a.l.t",
            "c o b a l t",
            "c-o-b-a-l-t",
            "c_o_b_a_l_t",
            "c/o/b/a/l/t",
            "c,o,b,a,l,t",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(bad_separated, &lb_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected separated-run rejection for `{bad_separated}`"
            );
        }
        for benign_separated in [
            "a.b.c",
            "x y z",
            "c^o^b^a^l^t",
            "a b c d e f g h i j k l m n o p q",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign_separated, &lb_policy),
                Ok(()),
                "expected benign separated control `{benign_separated}` to pass"
            );
        }

        // Non-root `target/` subdirectories must be scanned, and directory/gitlink
        // entries in git ls-files output must fail closed.
        let nested_dir = create_private_temp_dir("munio-hygiene-nested");
        assert!(nested_dir.is_ok());
        if let Ok(guard) = nested_dir {
            let nested_root = &guard.0;
            let nested_target = nested_root.join("docs/target");
            assert!(fs::create_dir_all(&nested_target).is_ok());
            assert!(fs::write(nested_target.join("notes.md"), "cobalt").is_ok());
            assert_eq!(
                scan_dir_no_symlinks(nested_root, &lb_policy, true),
                Err("forbidden-public-neutrality-marker".to_owned())
            );
            let gitlink_dir = nested_root.join("submod");
            assert!(fs::create_dir_all(&gitlink_dir).is_ok());
            assert_eq!(
                scan_git_ls_files_output(nested_root, b"submod\0", &lb_policy),
                Err("unsupported-gitlink-entry".to_owned())
            );
        }
    }

    #[test]
    fn normalize_strips_lowercase_combining_marks_and_folds_extended_latin_and_cherokee() {
        // U+0130 ('İ') lowercases to 'i' + U+0307; the combining dot must be stripped.
        assert_eq!(normalize_for_hygiene("PR\u{0130}SM"), "prism");
        // Latin Extended Additional (U+1E00..=U+1EFF) including U+1E8A/U+1E8B -> 'x'.
        assert_eq!(
            normalize_for_hygiene("\u{1E02}\u{1E1E}\u{1E3E}\u{1E54}\u{1E7C}\u{1E8A}"),
            "bfmpvx"
        );
        // Cherokee & Armenian Latin lookalikes (including U+13DF -> 'c').
        assert_eq!(
            normalize_for_hygiene(
                "\u{13AA}\u{13F4}\u{13DF}\u{13A0}\u{13AC}\u{13BB}\u{13C6}\u{0578}\u{0585}\u{057D}\u{13D9}\u{13B3}\u{13C2}"
            ),
            "abcdehinouvwz"
        );
    }

    #[test]
    fn decoding_and_spaced_prefix_normalization_reject_encoded_and_spaced_variants() {
        let mut policy = TextHygienePolicy::default();
        policy.forbidden_term_sha256.insert(sha256_hex(b"cobalt"));
        policy.lettered_prefix_sha256.insert(sha256_hex(b"channel"));
        policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 1);

        // Numeric HTML entities (decimal & hex), percent-encoding, and Unicode/hex escapes.
        for encoded in [
            "&#99;&#111;&#98;&#97;&#108;&#116;",
            "&#x63;&#x6f;&#x62;&#x61;&#x6c;&#x74;",
            "&#X43;&#X4F;balt",
            "%63%6f%62%61%6c%74",
            "%2563%256f%2562%2561%256c%2574",
            "\\u0063\\u006f\\u0062\\u0061\\u006c\\u0074",
            "\\u{63}\\u{6f}balt",
            "\\U00000063obalt",
            "\\x63\\x6fbalt",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(encoded, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected encoded rejection for `{encoded}`"
            );
        }

        // UTF-16 surrogate pair decoding (`\uD835\uDC1C` -> Mathematical Bold Small C -> `c`).
        assert_eq!(normalize_for_hygiene("\\uD835\\uDC1Cobalt"), "cobalt");

        // Letter-spaced numbered, Roman-numeral, and lettered prefixes.
        for spaced_numbered in [
            "e p o c h 0",
            "e.p.o.c.h 12",
            "e p o c h I I",
            "e-p-o-c-h one",
            "e p o c h 1 a",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(spaced_numbered, &policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected spaced numbered prefix rejection for `{spaced_numbered}`"
            );
        }
        for spaced_lettered in ["c h a n n e l a", "c.h.a.n.n.e.l b"] {
            assert_eq!(
                validate_text_neutrality_with_policy(spaced_lettered, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected spaced lettered prefix rejection for `{spaced_lettered}`"
            );
        }

        // Benign controls must pass cleanly.
        for benign in [
            "100% complete and 50% faster",
            "invalid percent %ZZ stays literal",
            "non-utf8 %FF%FE stays literal",
            "benign entity &#x2605; and &unknown;",
            "c h a n n e l alpha",
            "e p o c h alpha",
            "epoch release notes",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign, &policy),
                Ok(()),
                "expected benign control `{benign}` to pass"
            );
        }

        // Edge-case boundaries for encoding decoder (truncated, zero-padded, overlong, non-hex, offsets > 0).
        assert_eq!(decode_obfuscated_encodings("x#65;"), "x#65;");
        assert_eq!(decode_obfuscated_encodings("&#123"), "&#123");
        assert_eq!(decode_obfuscated_encodings("&#00000065;"), "A");
        assert_eq!(decode_obfuscated_encodings("&#x0000041;"), "A");
        assert_eq!(decode_obfuscated_encodings("&#0000065;"), "A");
        assert_eq!(decode_obfuscated_encodings("&#x000041;"), "A");
        let overlong_dec = format!("&#{}65;", "0".repeat(72));
        assert_eq!(decode_obfuscated_encodings(&overlong_dec), overlong_dec);
        let overlong_hex = format!("&#x{}41;", "0".repeat(72));
        assert_eq!(decode_obfuscated_encodings(&overlong_hex), overlong_hex);
        assert_eq!(decode_obfuscated_encodings("%6"), "%6");
        assert_eq!(decode_obfuscated_encodings("%61%6"), "a%6");
        assert_eq!(decode_obfuscated_encodings("%4A"), "J");

        // Linear-work and mixed valid/invalid UTF-8 percent-decoding regressions.
        let valid_n = "%61".repeat(64);
        let valid_4n = "%61".repeat(256);
        let (out_vn, changed_vn, visits_vn) = decode_obfuscated_encodings_once_counted(&valid_n);
        let (out_v4n, changed_v4n, visits_v4n) =
            decode_obfuscated_encodings_once_counted(&valid_4n);
        assert_eq!(out_vn, "a".repeat(64));
        assert!(changed_vn);
        assert_eq!(out_v4n, "a".repeat(256));
        assert!(changed_v4n);
        assert_eq!(visits_vn, 64 * 3 + 1);
        assert_eq!(visits_v4n, 256 * 3 + 1);
        assert!(visits_v4n <= visits_vn * 4);

        let invalid_n = "%FF".repeat(64);
        let invalid_4n = "%FF".repeat(256);
        let (out_in, changed_in, visits_in) = decode_obfuscated_encodings_once_counted(&invalid_n);
        let (out_i4n, changed_i4n, visits_i4n) =
            decode_obfuscated_encodings_once_counted(&invalid_4n);
        assert_eq!(out_in, invalid_n);
        assert!(!changed_in);
        assert_eq!(out_i4n, invalid_4n);
        assert!(!changed_i4n);
        assert_eq!(visits_in, 64 * 3 + 1);
        assert_eq!(visits_i4n, 256 * 3 + 1);
        assert!(visits_i4n <= visits_in * 4);

        assert_eq!(
            decode_obfuscated_encodings_once("%FF%FE"),
            ("%FF%FE".to_owned(), false)
        );
        assert_eq!(
            decode_obfuscated_encodings_once("%C3"),
            ("%C3".to_owned(), false)
        );
        assert_eq!(
            decode_obfuscated_encodings_once("%61%C3"),
            ("a\u{FFFD}".to_owned(), true)
        );
        assert_eq!(
            decode_obfuscated_encodings_once("%FF%63%6f%62%61%6c%74"),
            ("\u{FFFD}cobalt".to_owned(), true)
        );
        assert_eq!(
            decode_obfuscated_encodings_once("%63%6f%62%61%6c%74%FF"),
            ("cobalt\u{FFFD}".to_owned(), true)
        );
        assert_eq!(
            decode_obfuscated_encodings_once("%FF%63%6f%62%61%6c%74%80"),
            ("\u{FFFD}cobalt\u{FFFD}".to_owned(), true)
        );
        for mixed_encoded in [
            "%FF%63%6f%62%61%6c%74",
            "%63%6f%62%61%6c%74%FF",
            "%FF%63%6f%62%61%6c%74%80",
            "%25FF%2563%256f%2562%2561%256c%2574%FF",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(mixed_encoded, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected mixed invalid/valid percent-encoded rejection for `{mixed_encoded}`"
            );
        }
        assert_eq!(decode_obfuscated_encodings("a\\"), "a\\");
        assert_eq!(decode_obfuscated_encodings("au0061"), "au0061");
        assert_eq!(decode_obfuscated_encodings("\\u{123"), "\\u{123");
        assert_eq!(decode_obfuscated_encodings("\\u{0000041}"), "\\u{0000041}");
        assert_eq!(decode_obfuscated_encodings("\\u{000041}"), "A");
        assert_eq!(decode_obfuscated_encodings("\\u12"), "\\u12");
        assert_eq!(decode_obfuscated_encodings("\\u+061"), "\\u+061");
        assert_eq!(
            decode_obfuscated_encodings("xx\\uD835\\uDC1C"),
            "xx\u{1D41C}"
        );
        assert_eq!(decode_obfuscated_encodings("\\U1234"), "\\U1234");
        assert_eq!(decode_obfuscated_encodings("\\U+0000061"), "\\U+0000061");
        assert_eq!(decode_obfuscated_encodings("x\\U00000061"), "xa");
        assert_eq!(decode_obfuscated_encodings("\\x1"), "\\x1");
        assert_eq!(decode_obfuscated_encodings("\\x+1"), "\\x+1");
        assert_eq!(decode_obfuscated_encodings("x\\x61"), "xa");
        assert_eq!(parse_hex_byte(b"a"), None);
        assert_eq!(parse_hex_byte(b"+1"), None);

        // Spaced numbered prefix respects min_digits > 1.
        let mut two_digit_policy = TextHygienePolicy::default();
        two_digit_policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 2);
        assert_eq!(
            validate_text_neutrality_with_policy("e p o c h 1", &two_digit_policy),
            Ok(())
        );
        assert_eq!(
            validate_text_neutrality_with_policy("e p o c h 12", &two_digit_policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
    }

    #[test]
    fn forbidden_domain_directive_enforces_baseline_and_rejects_malformed_values()
    -> Result<(), String> {
        for bad in [
            "forbidden_domain = localhost\n",
            "forbidden_domain = .example.invalid\n",
            "forbidden_domain = example.invalid.\n",
            "forbidden_domain = bad_host.invalid\n",
        ] {
            assert_eq!(
                parse_text_hygiene_rules(bad),
                Err("invalid-hygiene-rules".to_owned()),
                "expected malformed forbidden_domain rejection for `{bad}`"
            );
        }
        let base = parse_text_hygiene_rules("forbidden_domain = sub-1.example.invalid\n")?;
        let empty_domains = parse_text_hygiene_rules("term = cobalt\n")?;
        assert_eq!(
            empty_domains.enforces_baseline(&base),
            Err("hygiene-rules-weakened".to_owned())
        );
        let mut merged = empty_domains.clone();
        merged.merge(base.clone());
        assert_eq!(merged.enforces_baseline(&base), Ok(()));

        // Domain suffix boundary checks (start-of-string, subdomain, word-prefix negative).
        assert_eq!(
            validate_public_neutrality_with_policy("sub-1.example.invalid", &base),
            Err("forbidden-internal-endpoint".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy("api.sub-1.example.invalid", &base),
            Err("forbidden-internal-endpoint".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy("see sub-1.example.invalid", &base),
            Err("forbidden-internal-endpoint".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy("xsub-1.example.invalid", &base),
            Ok(())
        );

        // Reserved `.internal` hyphenated labels and negative suffix checks.
        let hyphen_internal = ["my-host-1", "corp-2", "internal"].join(".");
        assert_eq!(
            validate_no_internal_endpoints(&hyphen_internal),
            Err("forbidden-internal-endpoint".to_owned())
        );
        let internal_org = ["foo", "bar", "internal", "org"].join(".");
        let internal_word = format!("{}x", ["foo", "bar", "internal"].join("."));
        assert_eq!(validate_no_internal_endpoints(&internal_org), Ok(()));
        assert_eq!(validate_no_internal_endpoints(&internal_word), Ok(()));
        Ok(())
    }

    #[test]
    fn bounded_reads_hash_memoization_and_standards_citations_enforce_budgets() -> Result<(), String>
    {
        assert_eq!(MAX_HYGIENE_FILE_BYTES, 4_194_304);
        assert_eq!(MAX_HYGIENE_AGGREGATE_BYTES, 67_108_864);

        // Bounded reads reject payloads exceeding max_bytes while accepting exact max_bytes.
        assert_eq!(read_bounded(b"abcd".as_slice(), 4), Ok(b"abcd".to_vec()));
        assert_eq!(
            read_bounded(b"abcde".as_slice(), 4),
            Err("oversized-hygiene-input".to_owned())
        );

        let guard = create_private_temp_dir("munio-hygiene-bounds")?;
        let small = guard.0.join("small.txt");
        fs::write(&small, b"clean text").map_err(|e| e.to_string())?;
        let policy = synthetic_policy();
        let mut total = 0usize;
        assert_eq!(
            scan_file_bytes_with_budget(&small, &policy, &mut total, 10, 10),
            Ok(())
        );
        assert_eq!(total, 10);
        assert_eq!(
            scan_file_bytes_with_budget(&small, &policy, &mut total, 10, 15),
            Err("oversized-hygiene-input".to_owned())
        );
        let mut single_total = 0usize;
        assert_eq!(
            scan_file_bytes_with_budget(&small, &policy, &mut single_total, 9, 100),
            Err("oversized-hygiene-input".to_owned())
        );

        // Bounded HashMemo caches repeated digests, caps cache growth at max_entries,
        // and fails closed once max_hash_ops is exhausted.
        let mut memo = HashMemo::with_limits(2, 3);
        let h1 = memo.lookup_or_hash("alpha");
        assert!(h1.is_some());
        assert_eq!(memo.hits, 0);
        assert_eq!(memo.cache.len(), 1);
        assert_eq!(memo.lookup_or_hash("alpha"), h1);
        assert_eq!(memo.hits, 1);
        assert_eq!(memo.cache.len(), 1);
        assert!(memo.lookup_or_hash("beta").is_some());
        assert_eq!(memo.cache.len(), 2);
        assert!(memo.lookup_or_hash("gamma").is_some());
        assert_eq!(memo.cache.len(), 2);
        assert!(!memo.budget_exceeded);
        assert_eq!(memo.lookup_or_hash("delta"), None);
        assert!(memo.budget_exceeded);

        // Representative repeated-token input succeeds without exhausting the work budget.
        let mut hashed_policy = TextHygienePolicy::default();
        hashed_policy
            .forbidden_term_sha256
            .insert(sha256_hex(b"cobalt"));
        hashed_policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 1);
        hashed_policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"cycle"), 1);
        let repeated = "alpha beta gamma delta ".repeat(5_000);
        assert_eq!(
            validate_text_neutrality_with_policy(&repeated, &hashed_policy),
            Ok(())
        );

        // Pathological high-entropy unique single-char/token input fails closed via work budget.
        let mut adversarial = String::new();
        for idx in 0..40_000usize {
            use std::fmt::Write as _;
            let _ = write!(adversarial, "tok{idx} ");
        }
        assert_eq!(
            validate_text_neutrality_with_policy(&adversarial, &hashed_policy),
            Err("hygiene-work-budget-exceeded".to_owned())
        );

        // Citation context only exempts algorithm step/round vocabulary, never planning prefixes.
        assert_eq!(
            validate_text_neutrality_with_policy(
                "FIPS 180-4 section 6.2.2 step 1 message schedule",
                &hashed_policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_text_neutrality_with_policy("FIPS 180-4 epoch 0", &hashed_policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(
            validate_text_neutrality_with_policy("RFC 8032 section 5 epoch 1", &hashed_policy),
            Err("forbidden-transient-planning-label".to_owned())
        );

        // Rendered formatting, named HTML entities, comments, and tags do not bypass detection.
        for formatted in [
            "**epoch** 0",
            "*epoch* 1",
            "epoch `0`",
            "\"epoch\" \"1\"",
            "[epoch] (0)",
            "epoch&nbsp;0",
            "epoch&ndash;1",
            "<em>epoch</em> <code>0</code>",
            "epoch<!-- note -->0",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(formatted, &hashed_policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected formatted rejection for `{formatted}`"
            );
        }

        // Unified Unicode digit normalization and numeric-operand homoglyph folding.
        for unicode_num in [
            "epoch O",
            "epoch l",
            "epoch 1o",
            "epoch \u{2080}",
            "epoch \u{00B2}",
            "epoch \u{2460}",
            "epoch \u{0661}",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(unicode_num, &hashed_policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected unicode/homoglyph numeric rejection for `{unicode_num}`"
            );
        }
        for benign_prose in [
            "epoch oil",
            "epoch alpha",
            "SHA-256 round 1 compression",
            "commit 1 establishes the workspace",
            "100/100 unit tests passed",
            "verified 100 of 100 assertions",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign_prose, &hashed_policy),
                Ok(()),
                "expected benign prose `{benign_prose}` to pass"
            );
        }

        // Diverged-history merge-base range resolution: accepts diverged branches by scoping to
        // `merge_base..head`, rejects unrelated histories and reversed/empty ranges.
        assert_eq!(
            select_effective_git_range(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                true,
                b"1111111111111111111111111111111111111111\n",
            ),
            Ok(
                "1111111111111111111111111111111111111111..bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_owned()
            )
        );
        assert_eq!(
            select_effective_git_range("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", false, b"",),
            Err("unrelated-git-commit-range".to_owned())
        );
        assert_eq!(
            select_effective_git_range(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                true,
                b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
            ),
            Err("empty-git-commit-range".to_owned())
        );
        assert_eq!(
            select_effective_git_range("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true, b"   \n",),
            Err("empty-git-commit-range".to_owned())
        );

        // Empty git log records and empty/reversed commit ranges must fail closed.
        assert_eq!(
            validate_git_log_records("", &hashed_policy, true),
            Err("empty-git-commit-range".to_owned())
        );
        assert_eq!(
            validate_git_log_records("\n\0\n", &hashed_policy, false),
            Err("empty-git-commit-range".to_owned())
        );
        if let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent()
            && repo_root.join(".git").exists()
        {
            assert_eq!(
                validate_git_commit_range_with_policy(
                    repo_root,
                    "HEAD..HEAD",
                    &hashed_policy,
                    true
                ),
                Err("empty-git-commit-range".to_owned())
            );
            if verify_git_commit_rev(repo_root, "HEAD~1").is_ok() {
                assert_eq!(
                    validate_git_commit_range_with_policy(
                        repo_root,
                        "HEAD..HEAD~1",
                        &hashed_policy,
                        true
                    ),
                    Err("empty-git-commit-range".to_owned())
                );
            }
        }

        // HTML comments, tag attributes, and nested encodings must be validated BEFORE markup
        // stripping, while markers split across markup are still caught on the stripped view.
        for bad_markup in [
            "<!-- cobalt -->",
            "<!-- %63%6f%62%61%6c%74 -->",
            "&lt;!-- cobalt --&gt;",
            "<img alt=\"cobalt\" src=\"ok.png\">",
            "<b>cob</b>alt",
            "cob<!-- split -->alt",
            "<span class=\"x\">cob</span>alt",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(bad_markup, &hashed_policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected markup case `{bad_markup}` to be rejected"
            );
        }
        let internal_host = format!("svc.tx.{}{}", "int", "ernal");
        let cluster_host = format!("svc.{}.{}", "cluster", "local");
        for bad_endpoint_markup in [
            format!("<!-- {internal_host} -->"),
            format!("<a href=\"https://{internal_host}/path\">docs</a>"),
            format!("<b>svc</b>.tx.{}{}", "int", "ernal"),
            format!("https://{cluster_host}/api"),
            format!("api.ns.{cluster_host}"),
        ] {
            assert_eq!(
                validate_no_internal_endpoints(&bad_endpoint_markup),
                Err("forbidden-internal-endpoint".to_owned()),
                "expected endpoint markup case `{bad_endpoint_markup}` to be rejected"
            );
        }

        // Intermediate commit add-then-remove patch must be rejected on the added lines.
        let add_then_remove_patch = "\
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
+temporary cobalt marker
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,2 +1 @@
-temporary cobalt marker
";
        assert_eq!(
            handle_git_patch_output(true, add_then_remove_patch.as_bytes(), &hashed_policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            handle_git_patch_output(false, b"", &hashed_policy),
            Err("git-log-failed".to_owned())
        );
        assert_eq!(
            handle_git_patch_output(
                true,
                b"diff --git a/a b/a\n+++ b/a\n+clean line\n",
                &hashed_policy
            ),
            Ok(())
        );

        // Narrow technical standards citation context allows FIPS/RFC/NIST algorithm step/round
        // citations while still rejecting unrelated planning prefixes and bare standards words.
        for citation in [
            "FIPS 180-4 section 6.2.2 step 1: message schedule",
            "FIPS 202 step 2: theta mapping",
            "NIST SP 800-185 step 3: customization",
            "RFC 8032 step 1: scalar clamping",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(citation, &hashed_policy),
                Ok(()),
                "expected standards citation `{citation}` to pass"
            );
        }
        for non_citation in [
            "Complete epoch 1 of rollout",
            "See FIPS guidelines, epoch 1",
            "FIPS 180-4 rollout plan epoch 1",
            "RFC 8032 unrelated prose epoch 2",
            "FIPS section 1 epoch 1",
            "NIST SP draft epoch 1",
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(non_citation, &hashed_policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected non-citation `{non_citation}` to fail"
            );
        }

        // Fixed-point nested decoding catches 3-pass and 4-pass encodings and fails closed
        // when nesting exceeds MAX_DECODE_PASSES (8). Construct deep inputs dynamically so
        // the source file itself does not trigger the depth limit when scanned.
        let pass3 = format!("%{}63obalt", "25".repeat(2));
        let pass4 = format!("%{}63obalt", "25".repeat(3));
        assert_eq!(
            validate_text_neutrality_with_policy(&pass3, &hashed_policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_text_neutrality_with_policy(&pass4, &hashed_policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let pass8 = format!("%{}61", "25".repeat(7));
        assert_eq!(
            decode_obfuscated_encodings_checked(&pass8),
            Ok("a".to_owned())
        );
        let pass9 = format!("%{}61", "25".repeat(8));
        assert_eq!(
            decode_obfuscated_encodings_checked(&pass9),
            Err("excessive-encoding-depth".to_owned())
        );
        assert_eq!(
            validate_text_neutrality_with_policy(&pass9, &hashed_policy),
            Err("excessive-encoding-depth".to_owned())
        );

        // DCO trailer splitting isolates matching trailers only in the final trailer paragraph:
        // a multi-line trailer block where Signed-off-by precedes another trailer still works,
        // while a Signed-off-by line smuggled into an earlier body paragraph stays in prose.
        let multi_trailer = "feat(x): clean title\n\nSigned-off-by: Cobalt Author <cobalt@example.org>\nReviewed-by: Peer <peer@example.org>\n";
        let (prose_multi, dco_multi) =
            split_dco_trailer_lines(multi_trailer, "cobalt@example.org", "cobalt@example.org");
        assert_eq!(
            dco_multi,
            vec!["Signed-off-by: Cobalt Author <cobalt@example.org>"]
        );
        assert!(!prose_multi.contains("Cobalt Author"));
        assert!(prose_multi.contains("Reviewed-by: Peer"));

        let smuggled_body = "feat(x): title\n\nSigned-off-by: Cobalt Author <cobalt@example.org>\n\nTrailing clean paragraph\n";
        let (prose_smuggled, dco_smuggled) =
            split_dco_trailer_lines(smuggled_body, "cobalt@example.org", "cobalt@example.org");
        assert!(dco_smuggled.is_empty());
        assert!(prose_smuggled.contains("Cobalt Author"));
        let single_line_dco = "Signed-off-by: Cobalt Author <cobalt@example.org>";
        let (prose_single, dco_single) =
            split_dco_trailer_lines(single_line_dco, "cobalt@example.org", "cobalt@example.org");
        assert_eq!(dco_single, vec![single_line_dco]);
        assert!(prose_single.is_empty());
        Ok(())
    }

    #[test]
    fn commit_identity_emails_enforce_literal_and_hashed_vocabulary_across_separators() {
        let mut policy = TextHygienePolicy::default();
        policy.forbidden_terms.push("quartz".to_owned());
        policy.forbidden_term_sha256.insert(sha256_hex(b"cobalt"));
        policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 1);
        policy.lettered_prefix_sha256.insert(sha256_hex(b"channel"));
        policy.forbidden_domains.insert("corp.internal".to_owned());

        let record = |ae: &str, ce: &str, dco_email: &str| {
            format!(
                "Jane Doe\x1f{ae}\x1fJane Doe\x1f{ce}\x1ffeat(core): add parser\n\nSigned-off-by: Jane Doe <{dco_email}>\n\0"
            )
        };

        // Clean control passes.
        assert_eq!(
            validate_git_log_records(
                &record("jane@example.org", "jane@example.org", "jane@example.org"),
                &policy,
                true,
            ),
            Ok(())
        );

        // Literal forbidden term in author, committer, and matching DCO email positions
        // across local-part and domain-label separators (+, ., _, -).
        for (ae, ce, dco) in [
            (
                "jane+quartz@example.org",
                "jane@example.org",
                "jane@example.org",
            ),
            (
                "jane@example.org",
                "ops_quartz.bot@example.org",
                "jane@example.org",
            ),
            (
                "jane@example.org",
                "jane@example.org",
                "jane@quartz-lab.example.org",
            ),
        ] {
            let dco_record = if dco != ae && dco != ce {
                // Ensure matching DCO trailer carries the bad email by matching author/committer
                // on a separate case below; here check author/committer or DCO directly.
                record(dco, "jane@example.org", dco)
            } else {
                record(ae, ce, dco)
            };
            assert_eq!(
                validate_git_log_records(&dco_record, &policy, true),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected literal forbidden term rejection for ({ae}, {ce}, {dco})"
            );
        }

        // Hashed forbidden term across `@` separator and domain/local separators in all 3 positions.
        for (ae, ce, dco) in [
            (
                "cob@alt.example.org",
                "jane@example.org",
                "jane@example.org",
            ),
            (
                "jane@example.org",
                "jane-cobalt@example.org",
                "jane@example.org",
            ),
            (
                "jane@cobalt.example.org",
                "jane@example.org",
                "jane@cobalt.example.org",
            ),
        ] {
            assert_eq!(
                validate_git_log_records(&record(ae, ce, dco), &policy, true),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected hashed forbidden term rejection for ({ae}, {ce}, {dco})"
            );
        }

        // Hashed lettered and numbered prefix rules in emails (including across `@`).
        assert_eq!(
            validate_git_log_records(
                &record(
                    "jane+channel_a@example.org",
                    "jane@example.org",
                    "jane@example.org"
                ),
                &policy,
                true,
            ),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_git_log_records(
                &record(
                    "jane@example.org",
                    "epoch@1.example.org",
                    "jane@example.org"
                ),
                &policy,
                true,
            ),
            Err("forbidden-transient-planning-label".to_owned())
        );

        // Endpoint/domain restriction still applies.
        let internal_email = ["jane@corp", "internal"].join(".");
        assert_eq!(
            validate_git_log_records(
                &record(&internal_email, "jane@example.org", "jane@example.org"),
                &policy,
                true,
            ),
            Err("forbidden-internal-endpoint".to_owned())
        );
    }

    #[test]
    fn git_tree_scan_fails_closed_on_spawn_and_exit_errors() -> Result<(), String> {
        let base_tmp = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = base_tmp.join(format!("munio-git-scan-fail-closed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        fs::write(root.join("clean.txt"), "hello world\n").map_err(|e| e.to_string())?;

        let policy = TextHygienePolicy::default();
        // Without `.git`, the directory walker handles the tree cleanly.
        assert_eq!(scan_tree_for_internal_endpoints(&root, &policy), Ok(()));

        // With `.git` present, a missing git binary must fail closed instead of walking.
        fs::write(
            root.join(".git"),
            "gitdir: /nonexistent/munio-missing-gitdir\n",
        )
        .map_err(|e| e.to_string())?;
        let spawn_err = scan_tree_for_internal_endpoints_with_git(
            &root,
            "/nonexistent/munio-missing-git-bin",
            &policy,
        );
        assert!(
            matches!(spawn_err, Err(ref msg) if msg.starts_with("git-ls-files-spawn-failed:")),
            "expected spawn failure, got {spawn_err:?}"
        );

        // With `.git` present and real `git` exiting non-zero, scanning must fail closed.
        let exit_err = scan_tree_for_internal_endpoints(&root, &policy);
        assert_eq!(exit_err, Err("git-ls-files-failed".to_owned()));

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn git_patch_size_limits_and_commit_identity_collection_enforce_boundaries() {
        let policy = TextHygienePolicy::default();
        // Exact boundary passes; +1 byte fails closed with `oversized-hygiene-input`.
        assert_eq!(
            validate_git_patch_added_content_with_limit("@@ -0,0 +1 @@\n+abcd\n", &policy, 5),
            Ok(())
        );
        assert_eq!(
            validate_git_patch_added_content_with_limit("@@ -0,0 +1 @@\n+abcde\n", &policy, 5),
            Err("oversized-hygiene-input".to_owned())
        );
        assert_eq!(
            handle_git_patch_output_with_limits(true, b"@@ -0,0 +1 @@\n+ab\n", &policy, 18, 8),
            Ok(())
        );
        assert_eq!(
            handle_git_patch_output_with_limits(true, b"@@ -0,0 +1 @@\n+abc\n", &policy, 18, 8),
            Err("oversized-hygiene-input".to_owned())
        );

        // `parse_commit_identities` validates 5-field structure, trims, lowercases, and rejects
        // malformed or delimiter-injected records.
        let parsed = parse_commit_identities(
            " Alice \x1fAlice@Example.Org\x1f Bob \x1fbob@example.org\x1fsubject\0",
        );
        assert_eq!(
            parsed,
            Ok(BTreeSet::from([
                "alice".to_owned(),
                "alice@example.org".to_owned(),
                "bob".to_owned(),
                "bob@example.org".to_owned(),
            ]))
        );
        for malformed in [
            "",
            " \x1falice@example.org\x1fBob\x1fbob@example.org\x1fmsg\0",
            "Alice\x1falice@example.org\x1f \x1fbob@example.org\x1fmsg\0",
            "Alice\x1f\x1fAlice@Example.Org\x1f ",
            "Alice\x1fnot-an-email\x1fBob\x1fbob@example.org\x1fmsg\0",
            "Alice\x1falice@example.org\x1fBob\x1fnot-an-email\x1fmsg\0",
            "Alice\nInject\x1falice@example.org\x1fBob\x1fbob@example.org\x1fmsg\0",
            "Alice\x1falice@example.org\x1fBob\x1fbob@example.org\x1fmsg\x1finjected\0",
        ] {
            assert_eq!(
                parse_commit_identities(malformed),
                Err("commit-identity-unavailable".to_owned())
            );
        }

        // `collect_commit_range_identities` fails closed for a non-Git directory.
        let non_git = std::env::temp_dir();
        assert_eq!(
            collect_commit_range_identities(&non_git, "HEAD~1", "HEAD"),
            Err("commit-identity-unavailable".to_owned())
        );
    }

    #[test]
    fn hygiene_hardening_covers_trailing_dot_enclosed_unicode_html_quotes_and_git_content()
    -> Result<(), String> {
        let mut policy = TextHygienePolicy::default();
        let forbidden = "forbiddenword";
        policy
            .forbidden_term_sha256
            .insert(sha256_hex(forbidden.as_bytes()));
        policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"milestone"), 1);

        // Trailing-dot FQDNs for reserved internal suffixes and custom domains.
        let fqdn_internal = ["connect to api.prod", "internal."].join(".");
        assert_eq!(
            validate_no_internal_endpoints(&fqdn_internal),
            Err("forbidden-internal-endpoint".to_owned())
        );
        let fqdn_cluster = ["connect to svc", "cluster", "local."].join(".");
        assert_eq!(
            validate_no_internal_endpoints(&fqdn_cluster),
            Err("forbidden-internal-endpoint".to_owned())
        );
        let benign_fqdn = ["benign api.prod", "internal", "example.org"].join(".");
        assert_eq!(validate_no_internal_endpoints(&benign_fqdn), Ok(()));
        assert!(!is_hostname_right_boundary(".-hyphen"));
        assert_eq!(MAX_GIT_STDERR_BYTES, 1_048_576);

        // Enclosed alphanumerics (all ranges, offset >= 2 to kill `-` -> `/`), and Roman numerals.
        for (ch, expected) in [
            ('\u{249E}', Some('c')),
            ('\u{24B8}', Some('c')),
            ('\u{24D2}', Some('c')),
            ('\u{1F132}', Some('c')),
            ('\u{1F152}', Some('c')),
            ('\u{1F172}', Some('c')),
        ] {
            assert_eq!(fold_math_alphanumeric(ch), expected);
        }
        assert_eq!(expand_roman_numeral('\u{2169}'), Some("x"));
        assert_eq!(expand_roman_numeral('\u{2179}'), Some("x"));
        assert_eq!(expand_roman_numeral('\u{2162}'), Some("iii"));
        assert_eq!(expand_roman_numeral('\u{2172}'), Some("iii"));

        // Exact boundary checks for HTML tag scanning and zero-padded numeric HTML entities.
        let unquoted_nested_lt = format!("a <div {}<x{}", "a".repeat(20), "b".repeat(4_200));
        assert!(strip_html_markup(&unquoted_nested_lt).is_ok());
        let short_tag_at_high_offset = format!("{}<div a", "x".repeat(2_050));
        assert!(strip_html_markup(&short_tag_at_high_offset).is_ok());
        let offset_oversized = format!("xx<div x={}", "a".repeat(4_096));
        assert_eq!(
            strip_html_markup(&offset_oversized),
            Err("malformed-html-markup".to_owned())
        );
        assert_eq!(decode_obfuscated_encodings("&#000"), "&#000");
        assert_eq!(decode_obfuscated_encodings("&#0;"), "\0");
        assert_eq!(decode_obfuscated_encodings("&#000;"), "\0");
        assert_eq!(decode_obfuscated_encodings("&#;"), "&#;");
        let exact_64_zeros = format!("&#{}0000065;", "0".repeat(64));
        assert_eq!(decode_obfuscated_encodings(&exact_64_zeros), "A");
        let over_64_zeros = format!("&#{}0000065;", "0".repeat(65));
        assert_eq!(decode_obfuscated_encodings(&over_64_zeros), over_64_zeros);

        // Non-separator second boundary in 3-fragment concatenation must not match.
        assert_eq!(
            validate_public_neutrality_with_policy("for-bid^denword", &policy),
            Ok(())
        );

        // `.gitattributes` comments and benign lines must pass, and pure-deletion hunks are tracked.
        assert!(!line_disables_git_diff("# *.txt -diff"));
        let benign_attr_patch = "\
diff --git a/.gitattributes b/.gitattributes
--- a/.gitattributes
+++ b/.gitattributes
@@ -1,1 +0,0 @@
-old_line
@@ -0,0 +1,2 @@
+# *.txt -diff
+*.rs text eol=lf
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,1 +0,0 @@
-Binary files a/x and b/x differ
";
        assert_eq!(
            validate_git_patch_added_content_with_limit(benign_attr_patch, &policy, 4096),
            Ok(())
        );

        // Enclosed alphanumerics, single-codepoint Roman numerals, and 3-part punctuation splits.
        let circled = "\u{24D5}\u{24DE}\u{24E1}\u{24D1}\u{24D8}\u{24D3}\u{24D3}\u{24D4}\u{24DD}\u{24E6}\u{24DE}\u{24E1}\u{24D3}";
        assert_eq!(
            validate_public_neutrality_with_policy(circled, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy("milestone \u{2160}", &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy("forb,idden;word", &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // Quote-aware HTML stripping, oversized unclosed tag rejection, and zero-padded entities.
        let quoted_gt = "forb<span data-x=\"a>b\"></span>iddenword";
        assert_eq!(
            validate_public_neutrality_with_policy(quoted_gt, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let oversized_tag = format!("<div data-a=\"{}\">", "x".repeat(5000));
        assert_eq!(
            validate_public_neutrality_with_policy(&oversized_tag, &policy),
            Err("malformed-html-markup".to_owned())
        );
        let zero_padded = "&#000000000102;orbiddenword";
        assert_eq!(
            validate_public_neutrality_with_policy(zero_padded, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // Unicode full-stop variants (U+3002, U+FF61, U+FE52) normalize to `.` for hostname checks.
        for dot_variant in ["\u{3002}", "\u{FF61}", "\u{FE52}"] {
            let obfuscated_host = ["api", "prod", "internal"].join(dot_variant);
            assert_eq!(
                validate_no_internal_endpoints(&obfuscated_host),
                Err("forbidden-internal-endpoint".to_owned())
            );
        }

        // Spelled-out cardinal numerators and secondary /10 scales are caught inside score context,
        // while ordinary test tallies without score context remain allowed.
        let ctx_score = ["sco", "re"].concat();
        let ctx_rated = ["ra", "ted"].concat();
        let d100 = 100u32;
        let d10 = 10u32;
        assert_eq!(
            contains_ratio_score(&format!("{ctx_score} ninety-five out of {d100}"), d100),
            Ok(true)
        );
        assert_eq!(
            contains_ratio_score(&format!("{ctx_score} nine / {d10}"), d10),
            Ok(true)
        );
        assert_eq!(
            contains_ratio_score(&format!("{ctx_rated} 9/{d10} overall"), d10),
            Ok(true)
        );
        assert_eq!(
            contains_ratio_score(&format!("9/{d10} tests passed"), d10),
            Ok(false)
        );
        assert_eq!(
            contains_ratio_score(&format!("{ctx_score} unknown / {d100}"), d100),
            Ok(false)
        );
        assert_eq!(
            contains_ratio_score(&format!("{ctx_score} foo / {d100}"), d100),
            Ok(false)
        );
        assert_eq!(is_spelled_score_numerator("one two three four"), Some(4));

        // Bounded subprocess helper kills oversized stdout/stderr immediately and enforces timeouts.
        assert_eq!(DEFAULT_GIT_COMMAND_TIMEOUT, Duration::from_secs(60));
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf '12345'"]);
        let (ok, out) = run_git_command_bounded(&mut ok_cmd, 5, 64)?;
        assert!(ok && out == b"12345");
        let mut over_cmd = Command::new("sh");
        over_cmd.args(["-c", "printf '123456'"]);
        assert_eq!(
            run_git_command_bounded(&mut over_cmd, 5, 64),
            Err("oversized-hygiene-input".to_owned())
        );

        let start_stdout_kill = Instant::now();
        let mut sleeping_stdout = Command::new("sh");
        sleeping_stdout.args(["-c", "head -c 256 /dev/zero; exec sleep 30"]);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut sleeping_stdout,
                64,
                64,
                Duration::from_secs(5),
            ),
            Err("oversized-hygiene-input".to_owned())
        );
        assert!(start_stdout_kill.elapsed() < Duration::from_secs(2));

        let start_stderr_kill = Instant::now();
        let mut sleeping_stderr = Command::new("sh");
        sleeping_stderr.args(["-c", "head -c 256 /dev/zero >&2; exec sleep 30"]);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut sleeping_stderr,
                64,
                64,
                Duration::from_secs(5),
            ),
            Err("oversized-hygiene-input".to_owned())
        );
        assert!(start_stderr_kill.elapsed() < Duration::from_secs(2));

        let start_timeout = Instant::now();
        let mut hanging_cmd = Command::new("sh");
        hanging_cmd.args(["-c", "exec sleep 30"]);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut hanging_cmd,
                64,
                64,
                Duration::from_millis(150),
            ),
            Err("git-command-timed-out".to_owned())
        );
        assert!(start_timeout.elapsed() < Duration::from_secs(2));

        let start_post_eof = Instant::now();
        let mut post_eof_hang = Command::new("sh");
        post_eof_hang.args(["-c", "exec 1>&- 2>&-; exec sleep 30"]);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut post_eof_hang,
                64,
                64,
                Duration::from_millis(150),
            ),
            Err("git-command-timed-out".to_owned())
        );
        assert!(start_post_eof.elapsed() < Duration::from_secs(2));

        // Content-bearing hermetic Git repository (zero `git init`, zero `chmod`).
        let repo = create_private_temp_dir("munio-git-content")?;
        let git_dir = repo.0.join(".git");
        fs::create_dir_all(git_dir.join("objects")).map_err(|e| e.to_string())?;
        fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
        // Deliberately set `color.ui = always` in repo-local config to prove `-c color.ui=never`.
        fs::write(
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n[color]\n\tui = always\n",
        )
        .map_err(|e| e.to_string())?;

        fn sha1_raw(data: &[u8]) -> [u8; 20] {
            let mut h: [u32; 5] = [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ];
            let bit_len = (data.len() as u64) * 8;
            let mut msg = data.to_vec();
            msg.push(0x80);
            while (msg.len() % 64) != 56 {
                msg.push(0);
            }
            msg.extend_from_slice(&bit_len.to_be_bytes());
            for chunk in msg.as_chunks::<64>().0 {
                let mut w = [0u32; 80];
                for i in 0..16 {
                    w[i] = u32::from_be_bytes([
                        chunk[i * 4],
                        chunk[i * 4 + 1],
                        chunk[i * 4 + 2],
                        chunk[i * 4 + 3],
                    ]);
                }
                for i in 16..80 {
                    w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
                }
                let [mut a, mut b, mut c, mut d, mut e] = h;
                for (i, &wi) in w.iter().enumerate() {
                    let (f, k) = match i {
                        0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                        20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                        _ => (b ^ c ^ d, 0xCA62_C1D6),
                    };
                    let temp = a
                        .rotate_left(5)
                        .wrapping_add(f)
                        .wrapping_add(e)
                        .wrapping_add(k)
                        .wrapping_add(wi);
                    e = d;
                    d = c;
                    c = b.rotate_left(30);
                    b = a;
                    a = temp;
                }
                h[0] = h[0].wrapping_add(a);
                h[1] = h[1].wrapping_add(b);
                h[2] = h[2].wrapping_add(c);
                h[3] = h[3].wrapping_add(d);
                h[4] = h[4].wrapping_add(e);
            }
            let mut out = [0u8; 20];
            for (idx, word) in h.iter().enumerate() {
                out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            out
        }

        fn hex_of(raw: &[u8; 20]) -> String {
            let mut s = String::with_capacity(40);
            for b in raw {
                use std::fmt::Write;
                let _ = write!(&mut s, "{b:02x}");
            }
            s
        }

        fn zlib_stored(raw: &[u8]) -> Result<Vec<u8>, String> {
            let len = u16::try_from(raw.len()).map_err(|_| "git-object-too-large".to_owned())?;
            let mut out = Vec::with_capacity(2 + 5 + raw.len() + 4);
            out.extend_from_slice(&[0x78, 0x01, 0x01]);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(raw);
            let mut s1: u32 = 1;
            let mut s2: u32 = 0;
            for &b in raw {
                s1 = (s1 + u32::from(b)) % 65_521;
                s2 = (s2 + s1) % 65_521;
            }
            out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
            Ok(out)
        }

        let write_obj = |kind: &str, body: &[u8]| -> Result<([u8; 20], String), String> {
            let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
            raw.extend_from_slice(body);
            let digest = sha1_raw(&raw);
            let hex = hex_of(&digest);
            let obj_dir = git_dir.join("objects").join(&hex[..2]);
            fs::create_dir_all(&obj_dir).map_err(|e| e.to_string())?;
            fs::write(obj_dir.join(&hex[2..]), zlib_stored(&raw)?).map_err(|e| e.to_string())?;
            Ok((digest, hex))
        };

        let write_tree = |files: &[(&str, &[u8])]| -> Result<String, String> {
            let mut sorted: Vec<(&str, &[u8])> = files.to_vec();
            sorted.sort_by_key(|(name, _)| *name);
            let mut body = Vec::new();
            for (name, content) in sorted {
                let (blob_raw, _) = write_obj("blob", content)?;
                body.extend_from_slice(format!("100644 {name}\0").as_bytes());
                body.extend_from_slice(&blob_raw);
            }
            Ok(write_obj("tree", &body)?.1)
        };

        let write_commit = |tree: &str, parents: &[&str], msg: &str| -> Result<String, String> {
            let mut body = format!("tree {tree}\n");
            for p in parents {
                body.push_str(&format!("parent {p}\n"));
            }
            body.push_str(
                "author Jane Doe <jane@example.org> 1796083200 +0000\n\
                 committer Jane Doe <jane@example.org> 1796083200 +0000\n\n",
            );
            body.push_str(msg);
            body.push_str("\n\nSigned-off-by: Jane Doe <jane@example.org>\n");
            let (_, oid) = write_obj("commit", body.as_bytes())?;
            fs::write(git_dir.join("refs/heads/main"), format!("{oid}\n"))
                .map_err(|e| e.to_string())?;
            Ok(oid)
        };

        let t_base = write_tree(&[("README.md", b"hello\n")])?;
        let c_base = write_commit(&t_base, &[], "chore: base")?;

        // 1. Line starting with `++ ` inside a hunk (`+++ ...` in unified diff) is scanned.
        let t_plus = write_tree(&[("README.md", b"hello\n++ forbiddenword\n")])?;
        let c_plus = write_commit(&t_plus, &[&c_base], "docs: add note")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_plus}"),
                &policy,
                true
            ),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // 2. `.gitattributes` attempting `-diff` override is rejected.
        let t_attr = write_tree(&[
            ("README.md", b"hello\n"),
            (".gitattributes", b"*.txt -diff\n"),
        ])?;
        let c_attr = write_commit(&t_attr, &[&c_base], "chore: attrs")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_attr}"),
                &policy,
                true
            ),
            Err("forbidden-gitattributes-diff-override".to_owned())
        );

        // 3. Historical forbidden filename added in an earlier commit and deleted later is rejected.
        let t_bad_name = write_tree(&[("README.md", b"hello\n"), ("forbiddenword.txt", b"ok\n")])?;
        let c_bad_name = write_commit(&t_bad_name, &[&c_base], "chore: add file")?;
        let c_del_name = write_commit(&t_base, &[&c_bad_name], "chore: delete file")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_del_name}"),
                &policy,
                true
            ),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // 4. Merge-resolution addition followed by a cleanup commit is still caught via `--diff-merges=first-parent`.
        let t_side = write_tree(&[("README.md", b"hello\n"), ("side.txt", b"clean\n")])?;
        let c_side = write_commit(&t_side, &[&c_base], "chore: side")?;
        let t_evil_merge = write_tree(&[
            ("README.md", b"hello\n"),
            ("side.txt", b"clean\n"),
            ("merge.txt", b"forbiddenword\n"),
        ])?;
        let c_evil_merge = write_commit(&t_evil_merge, &[&c_base, &c_side], "merge: branch")?;
        let c_cleanup = write_commit(&t_side, &[&c_evil_merge], "chore: cleanup")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_cleanup}"),
                &policy,
                true
            ),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // 5. Contributor trailers (Co-authored-by, Signed-off-by) are included in commit-range
        // identity extraction, while non-contributor trailers are ignored.
        let c_trailer = write_commit(
            &t_base,
            &[&c_base],
            "chore: paired change\n\nCo-authored-by: Alice Coauthor <Alice.Co@Example.ORG>\nSigned-off-by: Bob Signoff <Bob.Sign@Example.ORG>\nReviewed-by: Carol Reviewer <Carol@Example.ORG>",
        )?;
        let trailer_ids = collect_commit_range_identities(&repo.0, &c_base, &c_trailer)?;
        assert!(trailer_ids.contains("alice coauthor"));
        assert!(trailer_ids.contains("alice.co@example.org"));
        assert!(trailer_ids.contains("bob signoff"));
        assert!(trailer_ids.contains("bob.sign@example.org"));
        assert!(!trailer_ids.contains("carol@example.org"));

        let parsed_bare = parse_commit_identities(
            "Jane\x1fjane@example.org\x1fJane\x1fjane@example.org\x1fCo-authored-by: bare_handle\nSigned-off-by:   \nNot-A-Trailer\n\0",
        )?;
        assert!(parsed_bare.contains("bare_handle"));
        assert!(parsed_bare.contains("jane@example.org"));
        assert!(!parsed_bare.contains("not-a-trailer"));

        // 6. Historical blobs added and later deleted are validated with the full file policy
        // (invalid UTF-8, binary PNG, control char, bidi control) while clean UTF-8 passes.
        let t_bad_utf8 =
            write_tree(&[("README.md", b"hello\n"), ("bad.txt", &[0xFF, 0xFE, b'\n'])])?;
        let c_bad_utf8 = write_commit(&t_bad_utf8, &[&c_base], "chore: add bad utf8")?;
        let c_del_utf8 = write_commit(&t_base, &[&c_bad_utf8], "chore: remove bad utf8")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_del_utf8}"),
                &policy,
                true
            ),
            Err("invalid-utf8-repository-file".to_owned())
        );

        let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let t_png = write_tree(&[("README.md", b"hello\n"), ("logo.png", png_bytes)])?;
        let c_png = write_commit(&t_png, &[&c_base], "chore: add png")?;
        let c_del_png = write_commit(&t_base, &[&c_png], "chore: remove png")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_del_png}"),
                &policy,
                true
            ),
            Err("unverifiable-binary-file".to_owned())
        );

        let t_ctrl = write_tree(&[("README.md", b"hello\n"), ("bell.txt", b"ok\x07\n")])?;
        let c_ctrl = write_commit(&t_ctrl, &[&c_base], "chore: add bell")?;
        let c_del_ctrl = write_commit(&t_base, &[&c_ctrl], "chore: remove bell")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_del_ctrl}"),
                &policy,
                true
            ),
            Err("control-char-repository-file".to_owned())
        );

        let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
        let bidi_blob = format!("clean {bidi_rlo} text\n");
        let t_bidi = write_tree(&[
            ("README.md", b"hello\n"),
            ("bidi.txt", bidi_blob.as_bytes()),
        ])?;
        let c_bidi = write_commit(&t_bidi, &[&c_base], "chore: add bidi")?;
        let c_del_bidi = write_commit(&t_base, &[&c_bidi], "chore: remove bidi")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_del_bidi}"),
                &policy,
                true
            ),
            Err("forbidden-bidi-control".to_owned())
        );

        let t_clean = write_tree(&[("README.md", b"hello\n"), ("notes.txt", b"plain text\n")])?;
        let c_clean = write_commit(&t_clean, &[&c_base], "chore: add clean note")?;
        assert_eq!(
            validate_git_commit_range_with_policy(
                &repo.0,
                &format!("{c_base}..{c_clean}"),
                &policy,
                true
            ),
            Ok(())
        );

        // Zero-OID entry is skipped cleanly; aggregate byte budget is enforced strictly.
        let zero_oid = "0".repeat(40);
        assert_eq!(
            validate_git_historical_blobs_with_budget(
                &repo.0,
                &[("100644".to_owned(), zero_oid, "deleted.txt".to_owned())],
                &policy,
                1024,
                1024,
            ),
            Ok(())
        );
        let (_, note_oid) = write_obj("blob", b"plain text\n")?;
        let blob_entry = vec![("100644".to_owned(), note_oid, "notes.txt".to_owned())];
        assert_eq!(
            validate_git_historical_blobs_with_budget(&repo.0, &blob_entry, &policy, 64, 11),
            Ok(())
        );
        assert_eq!(
            validate_git_historical_blobs_with_budget(&repo.0, &blob_entry, &policy, 64, 10),
            Err("oversized-hygiene-input".to_owned())
        );
        assert_eq!(
            validate_git_historical_blobs_with_budget(&repo.0, &blob_entry, &policy, 64, 9),
            Err("oversized-hygiene-input".to_owned())
        );

        Ok(())
    }

    #[test]
    fn bidi_controls_are_rejected_raw_and_encoded() {
        let policy = TextHygienePolicy::default();
        let mut samples: Vec<String> = [0x061C, 0x200E, 0x200F, 0x202A, 0x202E, 0x2066, 0x2069]
            .into_iter()
            .filter_map(char::from_u32)
            .map(|ch| format!("normal {ch} text"))
            .collect();
        samples.push(format!("encoded &#x202{}; override", "E"));
        samples.push(format!("encoded %E2%80%{} override", "AE"));
        for sample in &samples {
            assert_eq!(
                validate_text_neutrality_with_policy(sample, &policy),
                Err("forbidden-bidi-control".to_owned()),
                "expected bidi rejection for {sample:?}"
            );
        }
        assert_eq!(
            validate_text_neutrality_with_policy("plain ASCII and café text", &policy),
            Ok(())
        );
    }

    #[test]
    fn percentage_labels_require_context() {
        let policy = TextHygienePolicy {
            ratio_denominators: BTreeSet::from([100]),
            ..TextHygienePolicy::default()
        };
        let pct_sym = "%";
        let pct_word = "percent";
        let ninety_five = format!("ninety-{}", "five");
        for forbidden in [
            format!("score 95{pct_sym}"),
            format!("rating: 98 {pct_word} pass"),
            format!("verdict 100 {pct_sym}"),
            format!("grade {ninety_five} {pct_word}"),
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(&forbidden, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected rejection for {forbidden:?}"
            );
        }
        let attached_percent = format!("{} 95x{pct_word}", ["sc", "ore"].concat());
        let percentile_word = format!("{} 95 {pct_word}ile", ["sc", "ore"].concat());
        for benign in [
            "100% test coverage",
            "50% faster compilation",
            "improved latency by 20 percent",
            "percentile p99 latency",
            attached_percent.as_str(),
            percentile_word.as_str(),
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(benign, &policy),
                Ok(()),
                "expected benign prose to pass: {benign:?}"
            );
        }
        let mut ops_ok = MAX_HASH_OPS_PER_SCAN - 1;
        assert_eq!(
            contains_percentage_score_checked("plain % text", &mut ops_ok),
            Ok(false)
        );
        let mut ops_exact = MAX_HASH_OPS_PER_SCAN;
        assert_eq!(
            contains_percentage_score_checked("plain % text", &mut ops_exact),
            Err("hygiene-work-budget-exceeded".to_owned())
        );
        let mut ops_over = MAX_HASH_OPS_PER_SCAN + 1;
        assert_eq!(
            contains_percentage_score_checked("plain % text", &mut ops_over),
            Err("hygiene-work-budget-exceeded".to_owned())
        );
    }

    #[test]
    fn raw_blob_parser_and_strict_patch_utf8_decoding() {
        let raw = b"\n:000000 100644 0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 A\0src/lib.rs\0";
        assert_eq!(
            parse_git_raw_added_blobs(raw),
            Ok(vec![(
                "100644".to_owned(),
                "1111111111111111111111111111111111111111".to_owned(),
                "src/lib.rs".to_owned(),
            )])
        );
        let raw_type_change = b"\n:120000 100644 2222222222222222222222222222222222222222 3333333333333333333333333333333333333333 T\0docs/link.md\0";
        assert_eq!(
            parse_git_raw_added_blobs(raw_type_change),
            Ok(vec![(
                "100644".to_owned(),
                "3333333333333333333333333333333333333333".to_owned(),
                "docs/link.md".to_owned(),
            )])
        );
        assert_eq!(
            parse_git_raw_added_blobs(b"malformed\0"),
            Err("git-log-failed".to_owned())
        );
        assert_eq!(
            handle_git_patch_output(true, &[0xFF, 0xFE], &TextHygienePolicy::default()),
            Err("invalid-utf8-repository-file".to_owned())
        );
    }

    #[test]
    fn expanded_confusables_romans_ignorables_entities_markdown_and_hosts() -> Result<(), String> {
        let mut policy = TextHygienePolicy::default();
        policy.forbidden_term_sha256.insert(sha256_hex(b"cobalt"));
        policy
            .numbered_prefix_sha256
            .insert(sha256_hex(b"epoch"), 1);

        // Small-capitals, Cyrillic, letterlike, regional indicators, modifier letters, and Roman numerals.
        assert_eq!(
            normalize_for_hygiene("\u{0299}\u{A730}\u{0262}\u{029C}\u{029F}\u{A7AF}\u{A731}"),
            "bfghlqs"
        );
        assert_eq!(
            normalize_for_hygiene("\u{0454}\u{04BB}\u{051B}\u{051D}\u{04CF}\u{04AB}\u{04AF}"),
            "ehqwlcy"
        );
        assert_eq!(
            normalize_for_hygiene(
                "\u{212B}\u{212A}\u{2113}\u{2139}\u{2145}\u{2147}\u{2148}\u{2149}"
            ),
            "aklideij"
        );
        assert_eq!(
            normalize_for_hygiene("\u{1F1E8}\u{1F1F4}\u{1F1E7}\u{1F1E6}\u{1F1F1}\u{1F1F9}"),
            "cobalt"
        );
        assert_eq!(
            normalize_for_hygiene("\u{1D2C}\u{1D43}\u{2071}\u{207F}"),
            "aain"
        );
        assert_eq!(
            normalize_for_hygiene("\u{216D}o\u{0299}a\u{216C}t"),
            "cobalt"
        );
        assert_eq!(
            normalize_for_hygiene(
                "\u{2160} \u{2161} \u{2163} \u{2169} \u{216B} \u{216C} \u{216D} \u{216E} \u{216F}"
            ),
            "i ii iv x xii l c d m"
        );
        assert_eq!(
            validate_public_neutrality_with_policy("Deliverable for epoch \u{2161}", &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );

        // Default-ignorable shorthand format controls and tag/VS supplement planes are stripped.
        let with_ignorable = format!("co{}ba{}lt", '\u{1BCA0}', '\u{E0FFF}');
        assert_eq!(
            validate_public_neutrality_with_policy(&with_ignorable, &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );

        // HTML5 named entities (punctuation, whitespace, accented letters, and bidi entities).
        let entity_host = ["host&period;zone&period;", "internal&colon;443"].concat();
        let expected_host = ["host.zone", "internal:443"].join(".");
        assert_eq!(decode_obfuscated_encodings(&entity_host), expected_host);
        assert_eq!(
            validate_public_neutrality_with_policy("co&ZeroWidthSpace;balt", &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let lrm_entity = format!("&{};", "lrm");
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("hello {lrm_entity} world"), &policy),
            Err("forbidden-bidi-control".to_owned())
        );

        // Markdown rendering view catches link/image/emphasis/code/escape-split markers and hosts.
        for obfuscated in [
            "[co](https://example.com)balt",
            "![co](https://example.com)balt",
            "co`ba`lt",
            "co**ba**lt",
            "co~~ba~~lt",
            "co\\*\\*balt",
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(obfuscated, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected markdown view to reject: {obfuscated}"
            );
        }
        let md_host = ["[app.](https://example.com)corp", "internal"].join(".");
        assert_eq!(
            validate_no_internal_endpoints(&md_host),
            Err("forbidden-internal-endpoint".to_owned())
        );

        // Authority forms and Unicode labels for `.internal`.
        for host in [
            ["https://user:pass@host", "internal:8443/api"].join("."),
            ["//host", "internal/path"].join("."),
            ["host", "internal:443"].join("."),
            ["ops@host", "internal"].join("."),
            ["caf\u{00E9}.zone", "internal"].join("."),
            ["https://caf\u{00E9}", "internal/v1"].join("."),
        ] {
            assert_eq!(
                validate_no_internal_endpoints(&host),
                Err("forbidden-internal-endpoint".to_owned()),
                "expected internal host rejection for: {host}"
            );
        }
        assert_eq!(
            validate_no_internal_endpoints("Release is verified on self.internal."),
            Ok(())
        );
        let word_slashes = ["word//host", "internal"].join(".");
        assert_eq!(validate_no_internal_endpoints(&word_slashes), Ok(()));

        // Markdown edge cases: non-zero image offset, parens in label, trailing escapes/bangs, and oversized URLs.
        assert_eq!(
            strip_markdown_formatting("xx![co](https://example.com)balt"),
            ("xxcobalt".to_owned(), true)
        );
        assert_eq!(
            strip_markdown_formatting("xx[a)](https://example.com)b"),
            ("xxa)b".to_owned(), true)
        );
        assert_eq!(
            strip_markdown_formatting("xx[abcdef](u)b"),
            ("xxabcdefb".to_owned(), true)
        );
        assert!(contains_domain_suffix(
            "xexample.org and sub.example.org",
            "example.org"
        ));
        let patch_with_del = concat!(
            "diff --git a/README.md b/README.md\n",
            "+++ b/README.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-old line\n",
            "\\ No newline at end of file\n",
            "+safe replacement\n",
        );
        assert_eq!(
            validate_git_patch_added_content_with_limit(
                patch_with_del,
                &TextHygienePolicy::default(),
                4096
            ),
            Ok(())
        );
        assert_eq!(
            strip_markdown_formatting("a`b*c~d"),
            ("abcd".to_owned(), true)
        );
        assert_eq!(strip_markdown_formatting("a\\"), ("a\\".to_owned(), false));
        assert_eq!(strip_markdown_formatting("a!"), ("a!".to_owned(), false));
        assert_eq!(strip_markdown_formatting("!a"), ("!a".to_owned(), false));
        let long_md_url = format!("xx[co](https://example.com/{})", "a".repeat(5_000));
        assert_eq!(
            strip_markdown_formatting(&long_md_url),
            (long_md_url, false)
        );
        let utf8_boundary_md = format!("[{}\u{04BD}](https://example.com)", "a".repeat(4_094));
        assert!(!strip_markdown_formatting(&utf8_boundary_md).1);

        // Linear-time HTML comment stripping and benign unclosed `<` prose vs convincing unclosed tag.
        let unclosed_comments = "<!--".repeat(400);
        let (_, changed, comment_scans) = strip_html_markup_counted(&unclosed_comments)?;
        assert!(!changed);
        assert_eq!(
            comment_scans, 1,
            "unclosed comments must be scanned only once, saw {comment_scans}"
        );
        let (closed_out, closed_changed, closed_scans) =
            strip_html_markup_counted("<!-- 1234567890 --><a:b x=1>hi</a:b>")?;
        assert_eq!(closed_out, "hi");
        assert!(closed_changed);
        assert_eq!(closed_scans, 1);
        let benign_lt = format!("if x <alpha and y = 1 {} plain prose", "word ".repeat(1100));
        assert!(strip_html_markup(&benign_lt).is_ok());
        let space_before_eq = format!("xx<div =a{}", "a".repeat(4_096));
        assert!(strip_html_markup(&space_before_eq).is_ok());
        let high_offset_short_attr = format!("{}<div x={}", "p".repeat(2_050), "a".repeat(100));
        assert!(strip_html_markup(&high_offset_short_attr).is_ok());
        let nested_lt_after_attr =
            format!("x<div a=1 {}<span {}", "z".repeat(20), "a".repeat(5000));
        assert!(strip_html_markup(&nested_lt_after_attr).is_ok());
        let short_name_at_eof = "<div";
        assert_eq!(
            strip_html_markup(short_name_at_eof),
            Ok(("<div".to_owned(), false))
        );
        for attr_prefix in ["x=", "x-=", "x_=", "x:="] {
            let oversized_tag = format!("xx<div {attr_prefix}{}", "a".repeat(4_096));
            assert_eq!(
                strip_html_markup(&oversized_tag),
                Err("malformed-html-markup".to_owned()),
                "expected malformed-html-markup for attr prefix {attr_prefix}"
            );
        }
        let exact_limit_short = format!("xx<div x={}", "a".repeat(4_080));
        assert!(strip_html_markup(&exact_limit_short).is_ok());
        Ok(())
    }

    #[test]
    fn ratio_boundary_and_counted_noun_guards_fail_closed() {
        let mut policy = TextHygienePolicy::default();
        policy.ratio_denominators.insert(10);
        let r = format!("{}/{}", 9, 10);
        let r_colon = format!("{}:{}", 9, 10);
        // Counted tally noun on the left (including empty split tokens from multiple spaces)
        // suppresses extended ratio context words such as "pass".
        for benign in [
            format!("tests  {r} pass"),
            format!("checks {r} pass"),
            format!("alpha {r}"),
            format!("{r} alpha"),
            format!("alpha [{r} beta"),
            format!("alpha {r}] beta"),
            format!("alpha ({r} beta"),
            format!("alpha {r}) beta"),
            format!("alpha | {r} beta"),
            format!("alpha {r} | beta"),
            format!("review {r}/2026"),
            format!("review 2026/{r}"),
            format!("review 12:{r_colon}"),
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(&benign, &policy),
                Ok(()),
                "expected benign ratio boundary text to pass: {benign}"
            );
        }
        // Positive standalone, bracketed, table-cell, and contextual division forms remain rejected.
        let sample_bracketed = format!("alpha [{r}] beta");
        let sample_parens = format!("alpha ({r}) beta");
        let sample_table = format!("alpha | {r} | beta");
        let sample_div = format!("review 9{}10", '\u{00F7}');
        for rejected in [
            sample_bracketed.as_str(),
            sample_parens.as_str(),
            sample_table.as_str(),
            sample_div.as_str(),
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(rejected, &policy),
                Err("forbidden-public-neutrality-marker".to_owned()),
                "expected ratio rating form to be rejected: {rejected}"
            );
        }
    }

    #[test]
    fn contains_bounded_term_enforces_right_boundary_on_multi_segment_terms() {
        assert!(contains_bounded_term("alpha beta", "alpha beta"));
        assert!(contains_bounded_term("xx alpha-beta yy", "alpha beta"));
        assert!(!contains_bounded_term("alpha betax", "alpha beta"));
        assert!(!contains_bounded_term("xx alpha-betax yy", "alpha beta"));
        assert!(contains_bounded_term(
            "xx alpha_beta_gamma yy",
            "alpha beta gamma"
        ));
        assert!(!contains_bounded_term(
            "xx alpha_beta_gammax yy",
            "alpha beta gamma"
        ));
        assert!(!contains_bounded_term(
            "xx alpha_betax_gamma yy",
            "alpha beta gamma"
        ));
    }

    #[test]
    fn glue_ownership_rejects_decision_tokens_and_parser_or_validator_definitions() {
        assert_eq!(
            validate_glue_ownership(
                "// delegates to fn parse_cli and fn verify_x\nfn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks() { let _ = \"resolves outside repository root\"; }\n}\n"
            ),
            Ok(())
        );
        for forbidden in [
            "let _ = \"invalid-mutant-shard\";",
            "let _ = \"conflicting-hygiene-modes\";",
            "let _ = \"as-of-unix-requires-schema-only\";",
            "let _ = \"invalid-as-of-unix\";",
            "let _ = \"missing-expected-commit\";",
            "let _ = \"conflicting-evidence-input\";",
            "let _ = \"deps-update-requires-plan-flag\";",
            "let _ = \"resolves outside repository root\";",
            "let _ = \"changed concurrently during open\";",
            "let _ = \"traverses symlink\";",
            "let _ = \"has non-directory parent\";",
            "let _ = \"is not a regular file\";",
            "let _ = \"unsupported llvm version\";",
            "fn parse_extra_flags(args: &[String]) {}",
            "pub(crate) fn validate_extra_rule(x: &str) -> bool { !x.is_empty() }",
            "fn verify_confined_open_target() {}",
            "fn check_confinement() {}",
            "fn classify_target_entry() {}",
            "fn eval_policy_flag() {}",
            "fn enforce_limit() {}",
            "#[cfg(test)]\nmod tests {}\nfn verify_after_test_mod() {}",
            "macro_rules! emit_prod { (#[cfg(test)] $i:item) => { $i }; }\nemit_prod! {\n    #[cfg(test)]\n    fn verify_hidden_inside_macro_input() {}\n}\n",
            "fn unclosed( {",
        ] {
            assert_eq!(
                validate_glue_ownership(forbidden),
                Err("hygiene-glue-ownership-violation".to_owned()),
                "expected glue ownership violation for: {forbidden}"
            );
        }
    }

    #[test]
    fn standards_citation_context_requires_numeric_standard_identifiers() {
        let alg_tok = ["st", "ep"].concat();
        let valid_nist_sp = [
            ("nist", 0, 4),
            ("sp", 5, 7),
            ("800", 8, 11),
            ("185", 12, 15),
            (alg_tok.as_str(), 16, 20),
        ];
        assert!(is_standards_citation_context(&valid_nist_sp, 4));

        let non_numeric_nist_sp = [
            ("nist", 0, 4),
            ("sp", 5, 7),
            ("draft", 8, 13),
            (alg_tok.as_str(), 14, 18),
        ];
        assert!(!is_standards_citation_context(&non_numeric_nist_sp, 3));

        let valid_fips = [("fips", 0, 4), ("204", 5, 8), (alg_tok.as_str(), 9, 13)];
        assert!(is_standards_citation_context(&valid_fips, 2));

        let non_numeric_fips = [("fips", 0, 4), ("draft", 5, 10), (alg_tok.as_str(), 11, 15)];
        assert!(!is_standards_citation_context(&non_numeric_fips, 2));
    }

    #[test]
    fn ratio_score_requires_bounded_numeric_numerator_in_both_length_and_digits() {
        let label = ["sc", "ore"].concat();
        let denom = 100u32;
        let non_digit_short = format!("{label} foo/{denom}");
        let mut ops = 0usize;
        assert_eq!(
            contains_ratio_score_checked(&non_digit_short, denom, &mut ops),
            Ok(false),
            "1..=4 non-digit numerator must not match as a numeric ratio"
        );
        let overlong_digits = format!("{label} 12345/{denom}");
        ops = 0;
        assert_eq!(
            contains_ratio_score_checked(&overlong_digits, denom, &mut ops),
            Ok(false),
            "5-digit numerator must not match as a 1..=4 digit ratio"
        );
        let valid_ratio = format!("{label} 95/{denom}");
        ops = 0;
        assert_eq!(
            contains_ratio_score_checked(&valid_ratio, denom, &mut ops),
            Ok(true),
            "1..=4 digit numerator with context must match"
        );
    }
}

//! Cryptographic evidence, bootstrap tree-digest, and quality-gate verification decisions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

/// Validate that a `[coverage.*]` path from `ci/gates.toml` is a normalized repository-relative
/// POSIX path without absolute prefixes, parent traversals, or redundant dot/slash segments.
pub(crate) fn validate_coverage_rule_path(path: &str, section: &str) -> Result<(), String> {
    if path.is_empty()
        || path.contains('\\')
        || path.contains('\0')
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || Path::new(path).is_absolute()
    {
        return Err(format!(
            "coverage section [{section}] declares non-relative or malformed path `{path}`"
        ));
    }
    if path.split('/').any(|seg| seg == "." || seg == "..")
        || Path::new(path)
            .components()
            .any(|comp| !matches!(comp, Component::Normal(_)))
    {
        return Err(format!(
            "coverage section [{section}] declares unsafe path traversal `{path}`"
        ));
    }
    Ok(())
}

/// Maximum byte size permitted when reading a coverage-gated source file (16 MiB).
pub(crate) const MAX_COVERAGE_SOURCE_BYTES: u64 = 16_777_216;

/// LLVM toolchain versions whose `LineCoverageStats` segment-reconstruction semantics have been
/// explicitly verified against `reconstruct_mapped_lines`. Revalidate segment semantics whenever
/// updating the pinned Rust toolchain before adding a new LLVM version here.
pub(crate) const SUPPORTED_LLVM_VERSIONS: &[&str] = &["23.1.5"];

/// Observed filesystem entry kind during confined coverage-source traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfinedEntryKind {
    Directory,
    RegularFile,
    Symlink,
    Other,
}

/// Map observed filesystem entry flags into a [`ConfinedEntryKind`], checking symlink status
/// first so symlinks are always rejected regardless of target type.
pub(crate) fn confined_entry_kind_from_flags(
    is_symlink: bool,
    is_dir: bool,
    is_file: bool,
) -> ConfinedEntryKind {
    if is_symlink {
        ConfinedEntryKind::Symlink
    } else if is_dir {
        ConfinedEntryKind::Directory
    } else if is_file {
        ConfinedEntryKind::RegularFile
    } else {
        ConfinedEntryKind::Other
    }
}

/// One traversal step produced by [`plan_confined_traversal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfinedTraversalStep {
    pub(crate) segment: String,
    pub(crate) is_final: bool,
}

/// Validate `rel_path` and plan each repository-confined traversal step with its `is_final`
/// marker so callers perform only mechanical filesystem probes.
pub(crate) fn plan_confined_traversal(
    rel_path: &str,
    section: &str,
) -> Result<Vec<ConfinedTraversalStep>, String> {
    validate_coverage_rule_path(rel_path, section)?;
    let segments: Vec<String> = rel_path.split('/').map(str::to_owned).collect();
    let last_idx = segments.len() - 1;
    Ok(segments
        .into_iter()
        .enumerate()
        .map(|(idx, segment)| ConfinedTraversalStep {
            segment,
            is_final: idx == last_idx,
        })
        .collect())
}

/// Retain the device/inode pair observed on the final regular-file probe during confined
/// traversal, leaving `current` unchanged for intermediate directory entries.
pub(crate) fn select_confined_final_inode(
    current: Option<(u64, u64)>,
    is_final: bool,
    observed: Option<(u64, u64)>,
) -> Option<(u64, u64)> {
    if is_final { observed } else { current }
}

/// Validate a single traversed path entry during confined coverage-source loading.
pub(crate) fn validate_confined_path_entry(
    rel_path: &str,
    entry_display: &str,
    kind: ConfinedEntryKind,
    is_final: bool,
) -> Result<(), String> {
    match kind {
        ConfinedEntryKind::Symlink => Err(format!(
            "blocked: coverage target `{rel_path}` declared in ci/gates.toml traverses symlink `{entry_display}`"
        )),
        ConfinedEntryKind::Directory if !is_final => Ok(()),
        ConfinedEntryKind::RegularFile if is_final => Ok(()),
        _ if !is_final => Err(format!(
            "blocked: coverage target `{rel_path}` declared in ci/gates.toml has non-directory parent `{entry_display}`"
        )),
        _ => Err(format!(
            "blocked: coverage target `{rel_path}` declared in ci/gates.toml is not a regular file"
        )),
    }
}

/// Validate that a canonicalized coverage target remains strictly inside the canonicalized
/// repository root.
pub(crate) fn validate_confined_open_target(
    canonical_root: &Path,
    canonical_target: &Path,
    rel_path: &str,
) -> Result<(), String> {
    if !canonical_target.starts_with(canonical_root) {
        return Err(format!(
            "blocked: coverage target `{rel_path}` resolves outside repository root"
        ));
    }
    Ok(())
}

/// Validate metadata of an opened coverage target handle (regular file + unchanged device/inode
/// when available on Unix).
pub(crate) fn validate_confined_opened_file(
    rel_path: &str,
    is_regular_file: bool,
    expected_inode: Option<(u64, u64)>,
    actual_inode: Option<(u64, u64)>,
) -> Result<(), String> {
    if !is_regular_file {
        return Err(format!(
            "blocked: coverage target `{rel_path}` declared in ci/gates.toml is not a regular file"
        ));
    }
    if expected_inode != actual_inode {
        return Err(format!(
            "blocked: coverage target `{rel_path}` changed concurrently during open"
        ));
    }
    Ok(())
}

/// Validate bounded UTF-8 bytes read from a confined coverage target.
pub(crate) fn validate_confined_read_bytes(
    rel_path: &str,
    bytes: Vec<u8>,
    max_bytes: u64,
) -> Result<String, String> {
    if (bytes.len() as u64) > max_bytes {
        return Err(format!(
            "blocked: coverage target `{rel_path}` exceeds {max_bytes} byte limit"
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("coverage target `{rel_path}` is not valid UTF-8: {e}"))
}

/// Validate that the active compiler's LLVM version (`rustc -vV`) is in [`SUPPORTED_LLVM_VERSIONS`]
/// before reconstructing per-line coverage from `llvm-cov` segments.
pub(crate) fn validate_supported_llvm_version(rustc_vv: &str) -> Result<String, String> {
    let mut found: Option<&str> = None;
    for line in rustc_vv.lines() {
        if let Some(raw_ver) = line.strip_prefix("LLVM version:") {
            let trimmed = raw_ver.trim();
            if !trimmed.is_empty() {
                found = Some(trimmed);
                break;
            }
        }
    }
    let Some(version) = found else {
        return Err("blocked: unable to determine active LLVM version from `rustc -vV`".to_owned());
    };
    if !SUPPORTED_LLVM_VERSIONS.contains(&version) {
        return Err(format!(
            "blocked: unsupported llvm version `{version}` (supported: {}); revalidate LineCoverageStats segment semantics before updating SUPPORTED_LLVM_VERSIONS",
            SUPPORTED_LLVM_VERSIONS.join(", ")
        ));
    }
    Ok(version.to_owned())
}

/// A per-file coverage and mutation policy entry parsed from `ci/gates.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoverageRule {
    pub(crate) section: String,
    pub(crate) path: String,
    pub(crate) min_line_percent: u64,
    pub(crate) requires_zero_mutants: bool,
    pub(crate) target_os: Option<String>,
}

impl CoverageRule {
    pub(crate) fn applies_to_os(&self, host_os: &str) -> bool {
        self.target_os.as_deref().is_none_or(|os| os == host_os)
    }
}

fn parse_quoted_strings(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' | ',' | '[' | ']' => {}
            '"' => {
                let mut item = String::new();
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '\\' {
                        return Err(format!("unsupported escape in TOML string: `{raw}`"));
                    }
                    if inner == '"' {
                        closed = true;
                        break;
                    }
                    item.push(inner);
                }
                if !closed {
                    return Err(format!("unterminated TOML string: `{raw}`"));
                }
                out.push(item);
            }
            _ => {
                return Err(format!("unsupported TOML string syntax: `{raw}`"));
            }
        }
    }
    Ok(out)
}

/// Parse all `[coverage.*]` sections from `ci/gates.toml`, skipping sections that explicitly
/// declare `numeric_floor = "none"`.
pub(crate) fn parse_coverage_rules(gates_toml: &str) -> Result<Vec<CoverageRule>, String> {
    let mut rules = Vec::new();
    let mut current_section: Option<String> = None;
    let mut current_paths: Vec<String> = Vec::new();
    let mut current_min: Option<u64> = None;
    let mut current_no_floor = false;
    let mut current_zero_mutants = false;
    let mut current_target_os: Option<String> = None;
    let mut in_paths_array = false;

    let flush_section = |section: &mut Option<String>,
                         paths: &mut Vec<String>,
                         min: &mut Option<u64>,
                         no_floor: &mut bool,
                         zero_mutants: &mut bool,
                         target_os: &mut Option<String>,
                         out: &mut Vec<CoverageRule>|
     -> Result<(), String> {
        if let Some(sec) = section.take() {
            let exempt = *no_floor;
            let req_zero = *zero_mutants;
            let os_filter = target_os.take();
            *no_floor = false;
            *zero_mutants = false;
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
                validate_coverage_rule_path(&path, &sec)?;
                out.push(CoverageRule {
                    section: sec.clone(),
                    path,
                    min_line_percent: min_pct,
                    requires_zero_mutants: req_zero,
                    target_os: os_filter.clone(),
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
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if in_paths_array {
                return Err(format!(
                    "unterminated `paths` array before section [{header}]"
                ));
            }
            flush_section(
                &mut current_section,
                &mut current_paths,
                &mut current_min,
                &mut current_no_floor,
                &mut current_zero_mutants,
                &mut current_target_os,
                &mut rules,
            )?;
            if header.starts_with("coverage.") {
                current_section = Some(header.to_owned());
            }
            continue;
        }
        if current_section.is_none() {
            continue;
        }
        if in_paths_array {
            current_paths.extend(parse_quoted_strings(line)?);
            if line.contains(']') {
                in_paths_array = false;
            }
            continue;
        }
        if let Some(rhs) = line.strip_prefix("paths")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let val = val.trim();
            if !val.starts_with('[') {
                return Err(format!("expected `[` for `paths` array: `{val}`"));
            }
            current_paths.extend(parse_quoted_strings(val)?);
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
        } else if let Some(rhs) =
            line.strip_prefix("maximum_surviving_viable_non_equivalent_mutants_per_file")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
            && val.trim() == "0"
        {
            current_zero_mutants = true;
        } else if let Some(rhs) = line.strip_prefix("target_os")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let trimmed = val.trim();
            let Some(os) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                return Err(format!("invalid target_os value `{trimmed}`"));
            };
            if !matches!(os, "linux" | "macos" | "windows" | "freebsd") {
                return Err(format!("unsupported target_os `{os}` in ci/gates.toml"));
            }
            current_target_os = Some(os.to_owned());
        }
    }
    if in_paths_array {
        return Err("unterminated `paths` array at end of ci/gates.toml".to_owned());
    }
    flush_section(
        &mut current_section,
        &mut current_paths,
        &mut current_min,
        &mut current_no_floor,
        &mut current_zero_mutants,
        &mut current_target_os,
        &mut rules,
    )?;

    if rules.is_empty() {
        return Err("ci/gates.toml declared zero [coverage.*] rules".to_owned());
    }
    Ok(rules)
}

/// Non-increasing upper bound on Kani proof harnesses exempt from `kani::cover!` reachability
/// witnesses. Retired to zero so every declared proof harness must satisfy at least one
/// `kani::cover!` witness.
pub(crate) const MAX_KANI_COVER_EXEMPT_HARNESSES: usize = 0;

/// Parsed `[gates.kani_proofs]` configuration from `ci/gates.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KaniGateConfig {
    pub(crate) solver: String,
    pub(crate) harness_timeout_seconds: u64,
    pub(crate) setup_teardown_headroom_seconds: u64,
    pub(crate) harness_memory_limit_bytes: u64,
    pub(crate) harnesses: Vec<KaniHarnessTarget>,
}

/// A single bounded Kani proof target mapped to its Cargo package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KaniHarnessTarget {
    pub(crate) package: String,
    pub(crate) harness: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KaniArrayField {
    Harnesses,
    CoverExemptHarnesses,
    Command,
    RequiredAt,
}

impl KaniArrayField {
    const fn label(self) -> &'static str {
        match self {
            Self::Harnesses => "harnesses",
            Self::CoverExemptHarnesses => "cover_exempt_harnesses",
            Self::Command => "command",
            Self::RequiredAt => "required_at",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KaniSection {
    Root,
    GatesParent,
    KaniProofs,
    Other,
}

fn parse_single_toml_string(val: &str) -> Result<String, String> {
    let trimmed = val.trim();
    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!("expected quoted TOML string, found `{val}`"));
    };
    if inner.contains('"') || inner.contains('\\') {
        return Err(format!("unsupported TOML string syntax: `{val}`"));
    }
    Ok(inner.to_owned())
}

fn parse_toml_key_path_segments(raw: &str) -> Result<Vec<String>, String> {
    let mut rest = raw;
    let mut segments = Vec::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        let seg = if let Some(after_open) = rest.strip_prefix('"') {
            let mut decoded = String::new();
            let mut chars = after_open.chars();
            let mut closed = false;
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    let esc = chars
                        .next()
                        .ok_or_else(|| format!("unterminated escape in TOML key `{raw}`"))?;
                    match esc {
                        '"' => decoded.push('"'),
                        '\\' => decoded.push('\\'),
                        'u' => {
                            let mut hex = String::with_capacity(4);
                            for _ in 0..4 {
                                let digit = chars.next().ok_or_else(|| {
                                    format!("truncated unicode escape in TOML key `{raw}`")
                                })?;
                                hex.push(digit);
                            }
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                format!("invalid unicode escape `\\u{hex}` in TOML key `{raw}`")
                            })?;
                            let scalar = char::from_u32(code).ok_or_else(|| {
                                format!("invalid unicode scalar `\\u{hex}` in TOML key `{raw}`")
                            })?;
                            decoded.push(scalar);
                        }
                        _ => {
                            return Err(format!(
                                "unsupported escape `\\{esc}` in TOML key `{raw}`"
                            ));
                        }
                    }
                } else {
                    decoded.push(ch);
                }
            }
            if !closed {
                return Err(format!("unterminated quoted TOML key `{raw}`"));
            }
            rest = chars.as_str();
            decoded
        } else if let Some(after_open) = rest.strip_prefix('\'') {
            let Some((inner, after_close)) = after_open.split_once('\'') else {
                return Err(format!("unterminated literal TOML key `{raw}`"));
            };
            rest = after_close;
            inner.to_owned()
        } else {
            let bare_len = rest
                .bytes()
                .take_while(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            if bare_len == 0 {
                return Err(format!("invalid TOML key path `{raw}`"));
            }
            let bare = rest[..bare_len].to_owned();
            rest = &rest[bare_len..];
            bare
        };
        segments.push(seg);
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Ok(segments);
        }
        let Some(after_dot) = rest.strip_prefix('.') else {
            return Err(format!("invalid TOML key path `{raw}`"));
        };
        rest = after_dot;
    }
}

fn parse_toml_table_header(line: &str) -> Option<Result<(bool, &str), String>> {
    if let Some(after_open) = line.strip_prefix("[[") {
        let Some(inner) = after_open.strip_suffix("]]") else {
            return Some(Err(format!("malformed TOML table header `{line}`")));
        };
        Some(Ok((true, inner.trim())))
    } else if let Some(after_open) = line.strip_prefix('[') {
        let Some(inner) = after_open.strip_suffix(']') else {
            return Some(Err(format!("malformed TOML table header `{line}`")));
        };
        Some(Ok((false, inner.trim())))
    } else {
        None
    }
}

fn split_toml_assignment_lhs(line: &str) -> Option<&str> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, b) in line.bytes().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'=' {
            return Some(line[..idx].trim());
        }
    }
    None
}

#[derive(Debug)]
struct FlatStringArrayParser {
    items: Vec<String>,
    expect_item_or_close: bool,
    closed: bool,
}

impl FlatStringArrayParser {
    fn start(val: &str, field: KaniArrayField) -> Result<Self, String> {
        let Some(rest) = val.strip_prefix('[') else {
            return Err(format!(
                "[gates.kani_proofs] expected `[` for `{}` array: `{val}`",
                field.label()
            ));
        };
        let mut parser = Self {
            items: Vec::new(),
            expect_item_or_close: true,
            closed: false,
        };
        parser.feed_fragment(rest, field)?;
        Ok(parser)
    }

    fn feed_fragment(&mut self, fragment: &str, field: KaniArrayField) -> Result<(), String> {
        let mut chars = fragment.chars();
        while let Some(ch) = chars.next() {
            if matches!(ch, ' ' | '\t') {
                continue;
            }
            if self.closed {
                return Err(format!(
                    "[gates.kani_proofs] trailing tokens after closing `]` in `{}` array: `{fragment}`",
                    field.label()
                ));
            }
            match ch {
                ']' => {
                    self.closed = true;
                }
                ',' => {
                    if self.expect_item_or_close {
                        return Err(format!(
                            "[gates.kani_proofs] unexpected comma in `{}` array: `{fragment}`",
                            field.label()
                        ));
                    }
                    self.expect_item_or_close = true;
                }
                '"' => {
                    if !self.expect_item_or_close {
                        return Err(format!(
                            "[gates.kani_proofs] missing comma between elements in `{}` array: `{fragment}`",
                            field.label()
                        ));
                    }
                    let mut item = String::new();
                    let mut item_closed = false;
                    for inner in chars.by_ref() {
                        if inner == '\\' {
                            return Err(format!("unsupported escape in TOML string: `{fragment}`"));
                        }
                        if inner == '"' {
                            item_closed = true;
                            break;
                        }
                        item.push(inner);
                    }
                    if !item_closed {
                        return Err(format!("unterminated TOML string: `{fragment}`"));
                    }
                    self.items.push(item);
                    self.expect_item_or_close = false;
                }
                '[' => {
                    return Err(format!(
                        "[gates.kani_proofs] nested array is forbidden in `{}`: `{fragment}`",
                        field.label()
                    ));
                }
                _ => {
                    return Err(format!(
                        "[gates.kani_proofs] unsupported TOML string syntax in `{}` array: `{fragment}`",
                        field.label()
                    ));
                }
            }
        }
        Ok(())
    }
}

fn reject_multiline_toml_string(line: &str) -> Result<(), String> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if bytes[idx..].starts_with(b"\"\"\"") || bytes[idx..].starts_with(b"'''") {
            return Err(format!(
                "[gates.kani_proofs] multiline TOML strings are unsupported: `{line}`"
            ));
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        }
    }
    Ok(())
}

fn update_toml_nesting_depth(line: &str, depth: &mut usize) {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for b in line.bytes() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'[' || b == b'{' {
            *depth = depth.saturating_add(1);
        } else if b == b']' || b == b'}' {
            *depth = depth.saturating_sub(1);
        }
    }
}

/// Parse `[gates.kani_proofs]` from `ci/gates.toml`, failing closed on missing or invalid fields.
pub(crate) fn parse_kani_gate_config(gates_toml: &str) -> Result<KaniGateConfig, String> {
    let mut section = KaniSection::Root;
    let mut other_nesting_depth: usize = 0;
    let mut seen_section = false;
    let mut active_array: Option<(KaniArrayField, FlatStringArrayParser)> = None;
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut solver: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut setup_teardown_headroom_secs: Option<u64> = None;
    let mut memory_limit_bytes: Option<u64> = None;
    let mut raw_harnesses: Vec<String> = Vec::new();
    let mut raw_cover_exempt: Vec<String> = Vec::new();
    let mut cover_exempt_max_count: Option<usize> = None;
    let mut command: Option<Vec<String>> = None;
    let mut required_at: Option<Vec<String>> = None;
    let mut network: Option<String> = None;
    let mut provisioning_network: Option<String> = None;
    let mut precondition: Option<String> = None;
    let mut expected_exit: Option<u64> = None;
    let mut missing_input_result: Option<String> = None;

    for raw_line in gates_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        reject_multiline_toml_string(line)?;
        if other_nesting_depth == 0
            && let Some(header_res) = parse_toml_table_header(line)
        {
            if let Some((field, _)) = active_array.as_ref() {
                if header_res.is_ok() {
                    return Err(format!(
                        "[gates.kani_proofs] unterminated `{}` array before section {line}",
                        field.label()
                    ));
                }
            } else {
                let (is_array_table, trimmed_header) = header_res?;
                let segments = parse_toml_key_path_segments(trimmed_header)?;
                match segments.as_slice() {
                    [first, second] if first == "gates" && second == "kani_proofs" => {
                        if is_array_table || line != "[gates.kani_proofs]" {
                            return Err(format!(
                                "[gates.kani_proofs] non-canonical table header `{line}` is forbidden"
                            ));
                        }
                        if seen_section {
                            return Err(
                                "[gates.kani_proofs] duplicate section is forbidden".to_owned()
                            );
                        }
                        seen_section = true;
                        section = KaniSection::KaniProofs;
                    }
                    [first, second, ..] if first == "gates" && second == "kani_proofs" => {
                        return Err(format!(
                            "[gates.kani_proofs] child table `{line}` is forbidden"
                        ));
                    }
                    [first] if first == "gates" => {
                        section = KaniSection::GatesParent;
                    }
                    _ => {
                        section = KaniSection::Other;
                    }
                }
                continue;
            }
        }
        match section {
            KaniSection::Root => {
                if other_nesting_depth == 0
                    && let Some(lhs) = split_toml_assignment_lhs(line)
                    && let Ok(segs) = parse_toml_key_path_segments(lhs)
                    && segs.first().map(String::as_str) == Some("gates")
                    && (segs.len() == 1 || segs.get(1).map(String::as_str) == Some("kani_proofs"))
                {
                    return Err(format!(
                        "[gates.kani_proofs] dotted or inline table definition `{lhs}` is forbidden"
                    ));
                }
                update_toml_nesting_depth(line, &mut other_nesting_depth);
                continue;
            }
            KaniSection::GatesParent => {
                if other_nesting_depth == 0
                    && let Some(lhs) = split_toml_assignment_lhs(line)
                    && let Ok(segs) = parse_toml_key_path_segments(lhs)
                    && segs.first().map(String::as_str) == Some("kani_proofs")
                {
                    return Err(format!(
                        "[gates.kani_proofs] dotted or inline table definition `{lhs}` is forbidden"
                    ));
                }
                update_toml_nesting_depth(line, &mut other_nesting_depth);
                continue;
            }
            KaniSection::Other => {
                update_toml_nesting_depth(line, &mut other_nesting_depth);
                continue;
            }
            KaniSection::KaniProofs => {}
        }
        if let Some((field, mut parser)) = active_array.take() {
            parser.feed_fragment(line, field)?;
            if parser.closed {
                match field {
                    KaniArrayField::Harnesses => raw_harnesses = parser.items,
                    KaniArrayField::CoverExemptHarnesses => raw_cover_exempt = parser.items,
                    KaniArrayField::Command => command = Some(parser.items),
                    KaniArrayField::RequiredAt => required_at = Some(parser.items),
                }
            } else {
                active_array = Some((field, parser));
            }
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "[gates.kani_proofs] expected `key = value` entry, found `{line}`"
            ));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() {
            return Err(format!("[gates.kani_proofs] empty key in entry `{line}`"));
        }
        if key.contains('"') || key.contains('\'') {
            return Err(format!(
                "[gates.kani_proofs] quoted key `{key}` is forbidden"
            ));
        }
        if key.contains('.') {
            return Err(format!(
                "[gates.kani_proofs] dotted key `{key}` is forbidden"
            ));
        }
        if !seen_keys.insert(key.to_owned()) {
            return Err(format!(
                "[gates.kani_proofs] duplicate key `{key}` is forbidden"
            ));
        }
        match key {
            "harnesses" => {
                let parser = FlatStringArrayParser::start(val, KaniArrayField::Harnesses)?;
                if parser.closed {
                    raw_harnesses = parser.items;
                } else {
                    active_array = Some((KaniArrayField::Harnesses, parser));
                }
            }
            "cover_exempt_harnesses" => {
                let parser =
                    FlatStringArrayParser::start(val, KaniArrayField::CoverExemptHarnesses)?;
                if parser.closed {
                    raw_cover_exempt = parser.items;
                } else {
                    active_array = Some((KaniArrayField::CoverExemptHarnesses, parser));
                }
            }
            "cover_exempt_max_count" => {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|e| format!("invalid cover_exempt_max_count `{val}`: {e}"))?;
                cover_exempt_max_count = Some(parsed);
            }
            "cover_exempt_owner" | "cover_exempt_tracking_issue" | "cover_exempt_review_date" => {
                return Err(format!(
                    "[gates.kani_proofs] retired key `{key}` is forbidden (cover-witness exemptions are retired)"
                ));
            }
            "solver" => {
                let parsed = parse_single_toml_string(val)?;
                solver = (!parsed.is_empty()).then_some(parsed);
            }
            "harness_timeout_seconds" => {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid harness_timeout_seconds `{val}`: {e}"))?;
                timeout_secs = Some(parsed);
            }
            "setup_teardown_headroom_seconds" => {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid setup_teardown_headroom_seconds `{val}`: {e}"))?;
                setup_teardown_headroom_secs = Some(parsed);
            }
            "harness_memory_limit_bytes" => {
                let parsed = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid harness_memory_limit_bytes `{val}`: {e}"))?;
                memory_limit_bytes = Some(parsed);
            }
            "command" => {
                let parser = FlatStringArrayParser::start(val, KaniArrayField::Command)?;
                if parser.closed {
                    command = Some(parser.items);
                } else {
                    active_array = Some((KaniArrayField::Command, parser));
                }
            }
            "required_at" => {
                let parser = FlatStringArrayParser::start(val, KaniArrayField::RequiredAt)?;
                if parser.closed {
                    required_at = Some(parser.items);
                } else {
                    active_array = Some((KaniArrayField::RequiredAt, parser));
                }
            }
            "network" => {
                network = Some(parse_single_toml_string(val)?);
            }
            "provisioning_network" => {
                provisioning_network = Some(parse_single_toml_string(val)?);
            }
            "precondition" => {
                precondition = Some(parse_single_toml_string(val)?);
            }
            "expected_exit" => {
                let parsed = val.parse::<u64>().map_err(|e| {
                    format!("[gates.kani_proofs] invalid expected_exit `{val}`: {e}")
                })?;
                expected_exit = Some(parsed);
            }
            "missing_input_result" => {
                missing_input_result = Some(parse_single_toml_string(val)?);
            }
            other => {
                return Err(format!(
                    "[gates.kani_proofs] unknown key `{other}` is forbidden"
                ));
            }
        }
    }

    if let Some((field, _)) = active_array {
        return Err(format!(
            "[gates.kani_proofs] unterminated `{}` array at EOF",
            field.label()
        ));
    }

    let solver =
        solver.ok_or_else(|| "[gates.kani_proofs] missing non-empty `solver`".to_owned())?;
    let harness_timeout_seconds = timeout_secs.filter(|&v| v > 0).ok_or_else(|| {
        "[gates.kani_proofs] missing positive `harness_timeout_seconds`".to_owned()
    })?;
    let setup_teardown_headroom_seconds = setup_teardown_headroom_secs
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            "[gates.kani_proofs] missing positive `setup_teardown_headroom_seconds`".to_owned()
        })?;
    let harness_memory_limit_bytes = memory_limit_bytes.filter(|&v| v > 0).ok_or_else(|| {
        "[gates.kani_proofs] missing positive `harness_memory_limit_bytes`".to_owned()
    })?;
    if command.as_deref()
        != Some(&[
            "cargo".to_owned(),
            "xtask".to_owned(),
            "verify-kani".to_owned(),
        ])
    {
        return Err(
            "[gates.kani_proofs] `command` must be `[\"cargo\", \"xtask\", \"verify-kani\"]`"
                .to_owned(),
        );
    }
    if expected_exit != Some(0) {
        return Err("[gates.kani_proofs] `expected_exit` must be `0`".to_owned());
    }
    let required_at_entries =
        required_at.ok_or_else(|| "[gates.kani_proofs] missing `required_at`".to_owned())?;
    let mut seen_required_at = BTreeSet::new();
    for stage in &required_at_entries {
        if !matches!(stage.as_str(), "bootstrap" | "every-change" | "release") {
            return Err(format!(
                "[gates.kani_proofs] invalid `required_at` value `{stage}`"
            ));
        }
        if !seen_required_at.insert(stage.as_str()) {
            return Err(format!(
                "[gates.kani_proofs] duplicate `required_at` value `{stage}`"
            ));
        }
    }
    if !seen_required_at.contains("every-change") {
        return Err("[gates.kani_proofs] `required_at` must include `\"every-change\"`".to_owned());
    }
    if network.as_deref() != Some("none") {
        return Err("[gates.kani_proofs] `network` must be `\"none\"`".to_owned());
    }
    if !matches!(
        provisioning_network.as_deref(),
        Some("none" | "declared-mirror")
    ) {
        return Err(
            "[gates.kani_proofs] `provisioning_network` must be `\"none\"` or `\"declared-mirror\"`"
                .to_owned(),
        );
    }
    if precondition.as_deref() != Some("locked-toolchain-and-kani-verifier-provisioned") {
        return Err(
            "[gates.kani_proofs] `precondition` must be `\"locked-toolchain-and-kani-verifier-provisioned\"`"
                .to_owned(),
        );
    }
    if missing_input_result.as_deref() != Some("blocked") {
        return Err("[gates.kani_proofs] `missing_input_result` must be `\"blocked\"`".to_owned());
    }
    if raw_harnesses.is_empty() {
        return Err("[gates.kani_proofs] declared zero harnesses".to_owned());
    }

    let mut seen = BTreeSet::new();
    for harness in &raw_harnesses {
        let Some((crate_ident, rest)) = harness.split_once("::") else {
            return Err(format!(
                "[gates.kani_proofs] invalid harness path `{harness}` (expected `<crate>::<path>`)"
            ));
        };
        if crate_ident.is_empty() || rest.is_empty() {
            return Err(format!(
                "[gates.kani_proofs] invalid harness path `{harness}` (empty crate or symbol)"
            ));
        }
        if !seen.insert(harness.clone()) {
            return Err(format!("[gates.kani_proofs] duplicate harness `{harness}`"));
        }
    }

    if let Some(max_count) = cover_exempt_max_count
        && max_count > MAX_KANI_COVER_EXEMPT_HARNESSES
    {
        return Err(format!(
            "[gates.kani_proofs] `cover_exempt_max_count` ({max_count}) exceeds ceiling ({MAX_KANI_COVER_EXEMPT_HARNESSES})"
        ));
    }
    if !raw_cover_exempt.is_empty() {
        return Err(format!(
            "[gates.kani_proofs] cover-witness exemptions are retired; `cover_exempt_harnesses` must be empty (found {})",
            raw_cover_exempt.len()
        ));
    }

    let mut harnesses = Vec::with_capacity(raw_harnesses.len());
    for harness in raw_harnesses {
        let Some((crate_ident, rest)) = harness.split_once("::") else {
            return Err(format!(
                "[gates.kani_proofs] invalid harness path `{harness}` (expected `<crate>::<path>`)"
            ));
        };
        harnesses.push(KaniHarnessTarget {
            package: crate_ident.replace('_', "-"),
            harness: rest.to_owned(),
        });
    }

    Ok(KaniGateConfig {
        solver,
        harness_timeout_seconds,
        setup_teardown_headroom_seconds,
        harness_memory_limit_bytes,
        harnesses,
    })
}

/// Return the deterministic number of registered Kani harnesses assigned to round-robin shard
/// `shard_index / shard_count`.
pub(crate) fn kani_shard_harness_count(
    total_harnesses: usize,
    shard_index: u32,
    shard_count: u32,
) -> Result<usize, String> {
    if shard_count == 0 || shard_index >= shard_count {
        return Err("invalid-kani-shard".to_owned());
    }
    let total_shards = shard_count as usize;
    let index = shard_index as usize;
    let base = total_harnesses / total_shards;
    let extra = usize::from(index < (total_harnesses % total_shards));
    Ok(base + extra)
}

/// Deterministically select the Kani harnesses assigned to `shard` (or all harnesses when `None`).
pub(crate) fn select_kani_shard_harnesses<'a>(
    harnesses: &'a [KaniHarnessTarget],
    shard: Option<(u32, u32)>,
) -> Result<Vec<&'a KaniHarnessTarget>, String> {
    let Some((shard_index, shard_count)) = shard else {
        return Ok(harnesses.iter().collect());
    };
    let expected_count = kani_shard_harness_count(harnesses.len(), shard_index, shard_count)?;
    if expected_count == 0 {
        return Err("empty-kani-shard".to_owned());
    }
    let total_shards = shard_count as usize;
    let index = shard_index as usize;
    let selected: Vec<&'a KaniHarnessTarget> = harnesses
        .iter()
        .enumerate()
        .filter(|(pos, _)| pos % total_shards == index)
        .map(|(_, target)| target)
        .collect();
    Ok(selected)
}

/// Validate that the worst-case sum of per-harness timeout caps plus explicit setup/teardown
/// headroom for Kani shard `shard_index / shard_count` fits within `shard_timeout_minutes`.
pub(crate) fn validate_kani_shard_time_budget(
    kani_cfg: &KaniGateConfig,
    shard_index: u32,
    shard_count: u32,
    shard_timeout_minutes: u32,
) -> Result<(), String> {
    let count = kani_shard_harness_count(kani_cfg.harnesses.len(), shard_index, shard_count)?;
    if count == 0 {
        return Err("empty-kani-shard".to_owned());
    }
    if shard_timeout_minutes == 0 {
        return Err("kani-shard-timeout-budget-exceeded".to_owned());
    }
    let Some(harness_budget_secs) = (count as u64).checked_mul(kani_cfg.harness_timeout_seconds)
    else {
        return Err("kani-shard-timeout-budget-exceeded".to_owned());
    };
    let Some(worst_case_secs) =
        harness_budget_secs.checked_add(kani_cfg.setup_teardown_headroom_seconds)
    else {
        return Err("kani-shard-timeout-budget-exceeded".to_owned());
    };
    let job_budget_secs = u64::from(shard_timeout_minutes) * 60;
    if worst_case_secs > job_budget_secs {
        return Err("kani-shard-timeout-budget-exceeded".to_owned());
    }
    Ok(())
}

fn parse_kani_property_id(property: &str) -> Option<(&str, &str)> {
    let (owner_and_class, index) = property.rsplit_once('.')?;
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (owner, class) = owner_and_class.rsplit_once('.')?;
    if owner.is_empty() || class.is_empty() {
        return None;
    }
    Some((owner, class))
}

fn is_harness_property_owner(harness: &str, owner: &str) -> bool {
    fn matches_harness_root(harness: &str, candidate: &str) -> bool {
        candidate == harness
            || candidate
                .strip_suffix(harness)
                .is_some_and(|prefix| prefix.ends_with("::"))
    }

    matches_harness_root(harness, owner)
        || owner
            .split_once("::{closure#")
            .is_some_and(|(before, _)| matches_harness_root(harness, before))
}

/// Return `true` only for structured CBMC/Kani compiler-instrumentation property classes that
/// cannot be produced by user assertions or user-callable Kani check APIs (`assert!`,
/// `assert_eq!`, `kani::assert`, `kani::safety_check`, `panic!`, or `unreachable!`).
fn is_structured_compiler_property_class(class: &str) -> bool {
    matches!(
        class,
        "arithmetic_overflow"
            | "array_bounds"
            | "bit_count"
            | "bounds_check"
            | "division-by-zero"
            | "exact_div"
            | "finite_check"
            | "overflow"
            | "pointer"
            | "pointer_arithmetic"
            | "pointer_dereference"
            | "pointer_primitives"
            | "undefined_shift"
            | "unwind"
    )
}

fn parse_kani_cover_summary_line(trimmed: &str) -> Option<Result<(usize, usize), String>> {
    let rest = trimmed.strip_prefix("** ")?;
    let body = rest
        .strip_suffix(" cover properties satisfied")
        .or_else(|| rest.strip_suffix(" cover property satisfied"))?;
    let Some((sat_raw, total_raw)) = body.split_once(" of ") else {
        return Some(Err(format!("malformed kani cover summary `{trimmed}`")));
    };
    let Ok(satisfied) = sat_raw.parse::<usize>() else {
        return Some(Err(format!("malformed kani cover summary `{trimmed}`")));
    };
    let Ok(total) = total_raw.parse::<usize>() else {
        return Some(Err(format!("malformed kani cover summary `{trimmed}`")));
    };
    Some(Ok((satisfied, total)))
}

enum PendingKaniCheck {
    Cover { id: String },
    HarnessAssertion { id: String },
    HarnessStructuredCompilerCheck { id: String },
    HarnessOtherCheck { id: String },
}

fn flush_pending_kani_check(
    harness: &str,
    pending: Option<PendingKaniCheck>,
    context: &str,
) -> Result<(), String> {
    match pending {
        Some(PendingKaniCheck::Cover { id }) => Err(format!(
            "kani harness `{harness}` cover check `{id}` missing status before {context}"
        )),
        Some(PendingKaniCheck::HarnessAssertion { id }) => Err(format!(
            "kani harness `{harness}` assertion `{id}` missing status before {context}"
        )),
        Some(PendingKaniCheck::HarnessStructuredCompilerCheck { id }) => Err(format!(
            "kani harness `{harness}` compiler check `{id}` missing status before {context}"
        )),
        Some(PendingKaniCheck::HarnessOtherCheck { id }) => Err(format!(
            "kani harness `{harness}` check `{id}` missing status before {context}"
        )),
        None => Ok(()),
    }
}

/// Verify Kani `--output-format regular --log-file` output for a single harness, rejecting
/// missing verification success, unsatisfied/unreachable/mismatched `kani::cover!` properties,
/// missing `kani::cover!` properties, unreachable harness assertions (regardless of description
/// text), and unreachable harness checks without a recognized structured compiler property class.
pub(crate) fn verify_kani_log_output(harness: &str, log_text: &str) -> Result<(), String> {
    let mut in_summary = false;
    let mut pending_check: Option<PendingKaniCheck> = None;
    let mut satisfied_covers: usize = 0;
    let mut summary_cover: Option<(usize, usize)> = None;
    let mut verification_verdicts: usize = 0;

    for raw_line in log_text.lines() {
        let trimmed = raw_line.trim();
        if !in_summary {
            if trimmed == "SUMMARY:" {
                flush_pending_kani_check(harness, pending_check.take(), "SUMMARY")?;
                in_summary = true;
                continue;
            }
            if trimmed.starts_with("VERIFICATION:-") {
                return Err(format!(
                    "kani harness `{harness}` reported unexpected verdict before `SUMMARY:`"
                ));
            }
            if let Some(rest) = trimmed.strip_prefix("Check ")
                && let Some((_, prop)) = rest.split_once(": ")
            {
                flush_pending_kani_check(harness, pending_check.take(), "next check")?;
                if let Some((owner, class)) = parse_kani_property_id(prop) {
                    if class == "cover" {
                        pending_check = Some(PendingKaniCheck::Cover {
                            id: prop.to_owned(),
                        });
                    } else if is_harness_property_owner(harness, owner) {
                        pending_check = Some(if is_structured_compiler_property_class(class) {
                            PendingKaniCheck::HarnessStructuredCompilerCheck {
                                id: prop.to_owned(),
                            }
                        } else if class == "assertion" {
                            PendingKaniCheck::HarnessAssertion {
                                id: prop.to_owned(),
                            }
                        } else {
                            PendingKaniCheck::HarnessOtherCheck {
                                id: prop.to_owned(),
                            }
                        });
                    }
                }
                continue;
            }
            if let Some(status_raw) = trimmed.strip_prefix("- Status:") {
                let status = status_raw.trim();
                match pending_check.take() {
                    Some(PendingKaniCheck::Cover { id }) => {
                        if status != "SATISFIED" {
                            return Err(format!(
                                "kani harness `{harness}` cover check `{id}` reported `{status}` (expected `SATISFIED`)"
                            ));
                        }
                        satisfied_covers += 1;
                    }
                    Some(PendingKaniCheck::HarnessAssertion { id }) => {
                        if status == "UNREACHABLE" {
                            return Err(format!(
                                "kani harness `{harness}` assertion `{id}` is UNREACHABLE (assertion checks lack structured compiler provenance; description text cannot exempt unreachable assertions)"
                            ));
                        }
                        if status != "SUCCESS" {
                            return Err(format!(
                                "kani harness `{harness}` assertion `{id}` reported `{status}` (expected `SUCCESS`)"
                            ));
                        }
                    }
                    Some(PendingKaniCheck::HarnessStructuredCompilerCheck { id }) => {
                        if status != "SUCCESS" && status != "UNREACHABLE" {
                            return Err(format!(
                                "kani harness `{harness}` compiler check `{id}` reported `{status}` (expected `SUCCESS` or `UNREACHABLE`)"
                            ));
                        }
                    }
                    Some(PendingKaniCheck::HarnessOtherCheck { id }) => {
                        if status == "UNREACHABLE" {
                            return Err(format!(
                                "kani harness `{harness}` unclassified check `{id}` is UNREACHABLE (origin is ambiguous without a recognized compiler property class)"
                            ));
                        }
                        if status != "SUCCESS" {
                            return Err(format!(
                                "kani harness `{harness}` unclassified check `{id}` reported `{status}` (expected `SUCCESS`)"
                            ));
                        }
                    }
                    None => {}
                }
                continue;
            }
            continue;
        }

        if let Some(verdict_raw) = trimmed.strip_prefix("VERIFICATION:-") {
            let verdict = verdict_raw.trim();
            if verdict != "SUCCESSFUL" {
                return Err(format!(
                    "kani harness `{harness}` reported non-successful verdict `VERIFICATION:- {verdict}`"
                ));
            }
            verification_verdicts = verification_verdicts.saturating_add(1);
        } else if let Some(parsed) = parse_kani_cover_summary_line(trimmed) {
            let (satisfied, total) = parsed?;
            if satisfied != total {
                return Err(format!(
                    "kani harness `{harness}` satisfied only {satisfied} of {total} cover properties"
                ));
            }
            summary_cover = Some((satisfied, total));
        }
    }

    if verification_verdicts != 1 {
        return Err(format!(
            "kani harness `{harness}` log did not confirm a single `VERIFICATION:- SUCCESSFUL` verdict"
        ));
    }
    if satisfied_covers == 0 {
        return Err(format!(
            "kani harness `{harness}` requires at least one satisfied `kani::cover!` property"
        ));
    }
    match summary_cover {
        Some((_, total)) if total != satisfied_covers => Err(format!(
            "kani harness `{harness}` cover summary total ({total}) disagreed with satisfied cover checks ({satisfied_covers})"
        )),
        None => Err(format!(
            "kani harness `{harness}` reported {satisfied_covers} cover check(s) without a cover summary line"
        )),
        Some(_) => Ok(()),
    }
}

/// Derive the deduplicated ordered list of source files that require zero surviving viable
/// non-equivalent mutants across every `[coverage.*]` section in `ci/gates.toml` applicable to
/// `host_os`.
pub(crate) fn mutation_target_paths_for_os(
    gates_toml: &str,
    host_os: &str,
) -> Result<Vec<String>, String> {
    let rules = parse_coverage_rules(gates_toml)?;
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        if rule.applies_to_os(host_os)
            && rule.requires_zero_mutants
            && seen.insert(rule.path.clone())
        {
            targets.push(rule.path);
        }
    }
    if targets.is_empty() {
        return Err("ci/gates.toml declared zero mutation-gated paths".to_owned());
    }
    Ok(targets)
}

/// Derive the deduplicated ordered list of source files that require zero surviving viable
/// non-equivalent mutants across every `[coverage.*]` section in `ci/gates.toml` applicable to
/// the current host OS.
pub(crate) fn mutation_target_paths(gates_toml: &str) -> Result<Vec<String>, String> {
    mutation_target_paths_for_os(gates_toml, std::env::consts::OS)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonNumber {
    Uint(u64),
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    rest: &'a str,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn next_char(&mut self) -> Option<char> {
        let mut chars = self.rest.chars();
        let ch = chars.next()?;
        self.rest = chars.as_str();
        Some(ch)
    }

    fn consume(&mut self, expected: char) -> bool {
        if let Some(after) = self.rest.strip_prefix(expected) {
            self.rest = after;
            true
        } else {
            false
        }
    }

    fn consume_keyword(&mut self, keyword: &str) -> Result<(), String> {
        if let Some(after) = self.rest.strip_prefix(keyword) {
            self.rest = after;
            Ok(())
        } else {
            Err(format!("malformed llvm-cov json: expected `{keyword}`"))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("malformed llvm-cov json: nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        match self.rest.chars().next() {
            Some('{') => self.parse_object(depth + 1),
            Some('[') => self.parse_array(depth + 1),
            Some('"') => self.parse_string().map(JsonValue::String),
            Some('t') => {
                self.consume_keyword("true")?;
                Ok(JsonValue::Bool(true))
            }
            Some('f') => {
                self.consume_keyword("false")?;
                Ok(JsonValue::Bool(false))
            }
            Some('n') => {
                self.consume_keyword("null")?;
                Ok(JsonValue::Null)
            }
            Some('-' | '0'..='9') => self.parse_number().map(JsonValue::Number),
            _ => Err("malformed llvm-cov json: unexpected token".to_owned()),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        if !self.consume('{') {
            return Err("malformed llvm-cov json: expected `{`".to_owned());
        }
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.consume('}') {
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if !self.consume(':') {
                return Err("malformed llvm-cov json: expected `:`".to_owned());
            }
            let val = self.parse_value(depth)?;
            if map.insert(key, val).is_some() {
                return Err("malformed llvm-cov json: duplicate object key".to_owned());
            }
            self.skip_ws();
            if self.consume(',') {
                continue;
            }
            if self.consume('}') {
                return Ok(JsonValue::Object(map));
            }
            return Err("malformed llvm-cov json: expected `,` or `}`".to_owned());
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        if !self.consume('[') {
            return Err("malformed llvm-cov json: expected `[`".to_owned());
        }
        let mut items = Vec::new();
        self.skip_ws();
        if self.consume(']') {
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.consume(',') {
                continue;
            }
            if self.consume(']') {
                return Ok(JsonValue::Array(items));
            }
            return Err("malformed llvm-cov json: expected `,` or `]`".to_owned());
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let ch = self
                .next_char()
                .ok_or_else(|| "malformed llvm-cov json: truncated unicode escape".to_owned())?;
            let digit = ch
                .to_digit(16)
                .ok_or_else(|| "malformed llvm-cov json: invalid unicode escape".to_owned())?;
            let nibble = u16::try_from(digit)
                .map_err(|_| "malformed llvm-cov json: invalid unicode escape".to_owned())?;
            value = value.saturating_mul(16).saturating_add(nibble);
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if !self.consume('"') {
            return Err("malformed llvm-cov json: expected string".to_owned());
        }
        let mut out = String::new();
        while let Some(ch) = self.next_char() {
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .next_char()
                        .ok_or_else(|| "malformed llvm-cov json: truncated escape".to_owned())?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                self.consume_keyword("\\u")?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("malformed llvm-cov json: invalid surrogate pair"
                                        .to_owned());
                                }
                                let hi_part = u32::from(code - 0xD800) << 10;
                                let lo_part = u32::from(low - 0xDC00);
                                let combined =
                                    0x10000_u32.saturating_add(hi_part).saturating_add(lo_part);
                                let decoded = char::from_u32(combined).ok_or_else(|| {
                                    "malformed llvm-cov json: invalid unicode scalar".to_owned()
                                })?;
                                out.push(decoded);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(
                                    "malformed llvm-cov json: unpaired low surrogate".to_owned()
                                );
                            } else {
                                let decoded = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    "malformed llvm-cov json: invalid unicode scalar".to_owned()
                                })?;
                                out.push(decoded);
                            }
                        }
                        _ => return Err("malformed llvm-cov json: invalid escape".to_owned()),
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err("malformed llvm-cov json: unescaped control character".to_owned());
                }
                c => out.push(c),
            }
        }
        Err("malformed llvm-cov json: unterminated string".to_owned())
    }

    fn consume_digits(&mut self) -> usize {
        let before = self.rest.len();
        self.rest = self.rest.trim_start_matches(|c: char| c.is_ascii_digit());
        before.saturating_sub(self.rest.len())
    }

    fn parse_number(&mut self) -> Result<JsonNumber, String> {
        let raw = self.rest;
        let negative = self.consume('-');
        if self.consume('0') {
            if self.rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return Err("malformed llvm-cov json: leading zero in number".to_owned());
            }
        } else if self.consume_digits() == 0 {
            return Err("malformed llvm-cov json: invalid number".to_owned());
        }

        let mut has_frac = false;
        if self.consume('.') {
            has_frac = true;
            if self.consume_digits() == 0 {
                return Err("malformed llvm-cov json: missing fractional digits".to_owned());
            }
        }

        let mut has_exp = false;
        if self.consume('e') || self.consume('E') {
            has_exp = true;
            let _ = self.consume('+') || self.consume('-');
            if self.consume_digits() == 0 {
                return Err("malformed llvm-cov json: missing exponent digits".to_owned());
            }
        }

        let consumed = raw.len().saturating_sub(self.rest.len());
        let token = &raw[..consumed];
        if !negative && !has_frac && !has_exp {
            token
                .parse::<u64>()
                .map(JsonNumber::Uint)
                .map_err(|_| "malformed llvm-cov json: unsigned integer overflow".to_owned())
        } else {
            Ok(JsonNumber::Other(token.to_owned()))
        }
    }
}

pub(crate) fn parse_json_strict(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser { rest: input };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.rest.is_empty() {
        return Err("malformed llvm-cov json: trailing tokens".to_owned());
    }
    Ok(value)
}

fn require_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!(
            "malformed llvm-cov json: expected object for {context}"
        )),
    }
}

fn require_u64_field(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    filename: &str,
) -> Result<u64, String> {
    match map.get(key) {
        Some(JsonValue::Number(JsonNumber::Uint(val))) => Ok(*val),
        _ => Err(format!(
            "malformed llvm-cov json: invalid or missing unsigned integer `lines.{key}` for `{filename}`"
        )),
    }
}

fn require_u64_elem(val: &JsonValue, context: &str, filename: &str) -> Result<u64, String> {
    match val {
        JsonValue::Number(JsonNumber::Uint(n)) => Ok(*n),
        _ => Err(format!(
            "malformed llvm-cov json: expected unsigned integer for {context} in `{filename}`"
        )),
    }
}

fn require_bool_elem(val: &JsonValue, context: &str, filename: &str) -> Result<bool, String> {
    match val {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(format!(
            "malformed llvm-cov json: expected boolean for {context} in `{filename}`"
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoverageSegment {
    line: u64,
    col: u64,
    count: u64,
    has_count: bool,
    is_region_entry: bool,
    is_gap_region: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileCoverageReport {
    summary_count: u64,
    summary_covered: u64,
    mapped_lines: BTreeMap<u64, bool>,
}

const MAX_RECONSTRUCTED_COVERAGE_LINES: u64 = 1_000_000;

/// Reconstruct per-line mapped/covered status from sorted LLVM coverage segments using the exact
/// `LineCoverageStats` semantics from LLVM 23.1.5 `CoverageMapping.cpp` (including wrapped gap
/// segments and the separate mapping update for counted region-entry segments), bounded by
/// `summary_count` and [`MAX_RECONSTRUCTED_COVERAGE_LINES`] so adversarial line gaps cannot
/// allocate unbounded memory.
fn reconstruct_mapped_lines(
    segments: &[CoverageSegment],
    summary_count: u64,
    filename: &str,
) -> Result<BTreeMap<u64, bool>, String> {
    if summary_count > MAX_RECONSTRUCTED_COVERAGE_LINES {
        return Err(format!(
            "malformed llvm-cov json: summary.lines.count ({summary_count}) exceeds limit ({MAX_RECONSTRUCTED_COVERAGE_LINES}) for `{filename}`"
        ));
    }
    let mut mapped = BTreeMap::new();
    let mut wrapped: Option<CoverageSegment> = None;

    for line_segments in segments.chunk_by(|a, b| a.line == b.line) {
        let line = line_segments[0].line;
        if let Some(prev) = wrapped
            && prev.has_count
        {
            let gap = line.saturating_sub(prev.line).saturating_sub(1);
            if summary_count
                .checked_sub(mapped.len() as u64)
                .and_then(|rem| rem.checked_sub(gap))
                .is_none()
            {
                return Err(format!(
                    "malformed llvm-cov json: reconstructed segment line span exceeds summary.lines.count ({summary_count}) for `{filename}`"
                ));
            }
            let covered = prev.count > 0;
            for intermediate in (prev.line.saturating_add(1))..line {
                mapped.insert(intermediate, covered);
            }
        }

        let start_of_skipped_region =
            !line_segments[0].has_count && line_segments[0].is_region_entry;
        let wrapped_count = wrapped.filter(|w| w.has_count).map(|w| w.count);
        let wrapped_active = wrapped_count.is_some();
        let mut has_mapped_entry = false;
        let mut exec_count = wrapped_count.unwrap_or(0);
        for seg in line_segments {
            if seg.has_count && seg.is_region_entry {
                has_mapped_entry = true;
                if !seg.is_gap_region {
                    exec_count = exec_count.max(seg.count);
                }
            }
        }

        if !start_of_skipped_region && (wrapped_active || has_mapped_entry) {
            if (mapped.len() as u64) >= summary_count {
                return Err(format!(
                    "malformed llvm-cov json: reconstructed segment line count exceeds summary.lines.count ({summary_count}) for `{filename}`"
                ));
            }
            mapped.insert(line, exec_count > 0);
        }

        wrapped = line_segments.last().copied();
    }

    Ok(mapped)
}

/// Extract per-file summary totals and reconstructed deduplicated physical lines from full
/// `cargo llvm-cov --workspace --locked --json` output, enforcing structural consistency against
/// `summary.lines`.
///
/// LLVM computes `summary.lines` by summing per-instantiation-group `FunctionCoverageSummary`
/// entries (which counts closure lines once per enclosing/closure function and reports
/// per-instantiation misses), whereas `segments` encode LLVM's canonical deduplicated
/// physical-line coverage (`CoverageMapping::getCoverageForFile` / `LineCoverageStats` / `lcov`).
/// Consequently `reconstructed_count <= summary.lines.count` always holds, and emptiness /
/// zero-hit polarity must match between `segments` and `summary.lines`.
fn parse_llvm_cov_file_reports(
    json_report: &str,
) -> Result<BTreeMap<String, FileCoverageReport>, String> {
    let root = parse_json_strict(json_report)?;
    let root_map = require_object(&root, "root")?;
    let Some(JsonValue::Array(data_entries)) = root_map.get("data") else {
        return Err("malformed llvm-cov json: missing `data` array".to_owned());
    };
    if data_entries.is_empty() {
        return Err("malformed llvm-cov json: empty `data` array".to_owned());
    }

    let mut results = BTreeMap::new();
    for entry in data_entries {
        let entry_map = require_object(entry, "data entry")?;
        let Some(JsonValue::Array(files)) = entry_map.get("files") else {
            return Err("malformed llvm-cov json: missing `files` array".to_owned());
        };
        for file_val in files {
            let file_map = require_object(file_val, "file entry")?;
            let Some(JsonValue::String(raw_filename)) = file_map.get("filename") else {
                return Err("malformed llvm-cov json: missing `filename` string".to_owned());
            };
            if raw_filename.is_empty() {
                return Err("malformed llvm-cov json: empty `filename`".to_owned());
            }
            let filename = raw_filename.replace('\\', "/");

            let summary_val = file_map.get("summary").ok_or_else(|| {
                format!("malformed llvm-cov json: missing `summary` for `{filename}`")
            })?;
            let summary_map = require_object(summary_val, "summary")?;
            let lines_val = summary_map.get("lines").ok_or_else(|| {
                format!("malformed llvm-cov json: missing `lines` summary for `{filename}`")
            })?;
            let lines_map = require_object(lines_val, "lines")?;

            let summary_count = require_u64_field(lines_map, "count", &filename)?;
            let summary_covered = require_u64_field(lines_map, "covered", &filename)?;
            if summary_covered > summary_count {
                return Err(format!(
                    "malformed llvm-cov json: covered ({summary_covered}) exceeds count ({summary_count}) for `{filename}`"
                ));
            }

            let Some(JsonValue::Array(raw_segments)) = file_map.get("segments") else {
                return Err(format!(
                    "malformed llvm-cov json: missing `segments` array for `{filename}` (full `--json` report required)"
                ));
            };
            let mut segments = Vec::with_capacity(raw_segments.len());
            let mut prev_pos: Option<(u64, u64)> = None;
            for raw_seg in raw_segments {
                let JsonValue::Array(elems) = raw_seg else {
                    return Err(format!(
                        "malformed llvm-cov json: expected segment array for `{filename}`"
                    ));
                };
                if elems.len() != 5 && elems.len() != 6 {
                    return Err(format!(
                        "malformed llvm-cov json: invalid segment tuple length {} for `{filename}`",
                        elems.len()
                    ));
                }
                let line = require_u64_elem(&elems[0], "segment.line", &filename)?;
                let col = require_u64_elem(&elems[1], "segment.col", &filename)?;
                if line == 0 || col == 0 {
                    return Err(format!(
                        "malformed llvm-cov json: non-positive segment position ({line}, {col}) for `{filename}`"
                    ));
                }
                if let Some((prev_line, prev_col)) = prev_pos
                    && (line, col) < (prev_line, prev_col)
                {
                    return Err(format!(
                        "malformed llvm-cov json: unsorted segment ({line}, {col}) after ({prev_line}, {prev_col}) for `{filename}`"
                    ));
                }
                prev_pos = Some((line, col));
                let count = require_u64_elem(&elems[2], "segment.count", &filename)?;
                let has_count = require_bool_elem(&elems[3], "segment.has_count", &filename)?;
                let is_region_entry =
                    require_bool_elem(&elems[4], "segment.is_region_entry", &filename)?;
                let is_gap_region = if elems.len() == 6 {
                    require_bool_elem(&elems[5], "segment.is_gap_region", &filename)?
                } else {
                    false
                };
                segments.push(CoverageSegment {
                    line,
                    col,
                    count,
                    has_count,
                    is_region_entry,
                    is_gap_region,
                });
            }

            let mapped_lines = reconstruct_mapped_lines(&segments, summary_count, &filename)?;
            let reconstructed_count = mapped_lines.len() as u64;
            let reconstructed_covered = mapped_lines.values().filter(|&&cov| cov).count() as u64;
            if (summary_count > 0) != (reconstructed_count > 0) {
                return Err(format!(
                    "malformed llvm-cov json: reconstructed segment line count ({reconstructed_count}) disagrees with summary.lines.count ({summary_count}) for `{filename}`"
                ));
            }
            if (summary_covered > 0) != (reconstructed_covered > 0) {
                return Err(format!(
                    "malformed llvm-cov json: reconstructed covered line count ({reconstructed_covered}) disagrees with summary.lines.covered ({summary_covered}) for `{filename}`"
                ));
            }

            if results
                .insert(
                    filename.clone(),
                    FileCoverageReport {
                        summary_count,
                        summary_covered,
                        mapped_lines,
                    },
                )
                .is_some()
            {
                return Err(format!(
                    "malformed llvm-cov json: duplicate file entry `{filename}`"
                ));
            }
        }
    }

    if results.is_empty() {
        return Err("llvm-cov json contained zero file coverage entries".to_owned());
    }
    Ok(results)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RustTokKind {
    Hash,
    Bang,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Minus,
    Semi,
    Comma,
    Eq,
    Colon,
    Dot,
    Pipe,
    Amp,
    At,
    Question,
    ContinuationOp,
    Lifetime,
    Ident(String),
    RawIdent(String),
    StringLit,
    Other,
}

const MAX_CFG_PREDICATE_DEPTH: usize = 64;
const MAX_RUST_SCOPE_DEPTH: usize = 128;

impl RustTokKind {
    fn ident_name(&self) -> Option<&str> {
        match self {
            Self::Ident(name) | Self::RawIdent(name) => Some(name.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RustToken {
    kind: RustTokKind,
    start_line: usize,
    end_line: usize,
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn take_rust_ident_prefix(rest: &str) -> Option<(&str, &str)> {
    let mut indices = rest.char_indices();
    let (_, first) = indices.next()?;
    if !is_ident_start(first) {
        return None;
    }
    let end = indices
        .find(|&(_, ch)| !is_ident_continue(ch))
        .map_or(rest.len(), |(idx, _)| idx);
    Some(rest.split_at(end))
}

fn consume_rust_literal_suffix(rest: &str) -> &str {
    take_rust_ident_prefix(rest).map_or(rest, |(_, tail)| tail)
}

fn strip_rust_digits_and_underscores(rest: &str) -> &str {
    let len = rest
        .bytes()
        .take_while(|&b| b.is_ascii_digit() || b == b'_')
        .count();
    &rest[len..]
}

fn strip_rust_numeric_literal(rest: &str) -> Option<&str> {
    let mut chars = rest.chars();
    let first = chars.next()?;
    if !first.is_ascii_digit() {
        return None;
    }
    let mut tail = strip_rust_digits_and_underscores(chars.as_str());
    if let Some(after_dot) = tail.strip_prefix('.')
        && !after_dot.starts_with('.')
        && !after_dot.chars().next().is_some_and(is_ident_start)
    {
        tail = strip_rust_digits_and_underscores(after_dot);
    }
    if let Some(after_exp) = tail.strip_prefix(['e', 'E'])
        && let Some(after_sign) = after_exp.strip_prefix(['+', '-'])
    {
        tail = strip_rust_digits_and_underscores(after_sign);
    }
    Some(consume_rust_literal_suffix(tail))
}

fn scan_quoted_literal<'a>(rest: &'a str, quote: char, line: &mut usize) -> (&'a str, bool) {
    let mut escaped = false;
    let mut chars = rest.chars();
    for ch in chars.by_ref() {
        if ch == '\n' {
            *line += 1;
        }
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return (chars.as_str(), true);
        }
    }
    (chars.as_str(), false)
}

fn tokenize_rust_source(source: &str, path: &str) -> Result<Vec<RustToken>, String> {
    let mut tokens = Vec::new();
    let mut rest = source;
    let mut line = 1usize;

    while !rest.is_empty() {
        if let Some(after_nl) = rest.strip_prefix('\n') {
            line += 1;
            rest = after_nl;
            continue;
        }
        if rest.as_bytes()[0].is_ascii_whitespace() {
            rest = &rest[1..];
            continue;
        }

        // Line comment (`//...`).
        if let Some(after_slashes) = rest.strip_prefix("//") {
            let comment_len = after_slashes.find('\n').unwrap_or(after_slashes.len());
            rest = &after_slashes[comment_len..];
            continue;
        }

        // Nested block comment (`/* ... */`).
        if let Some(after_open) = rest.strip_prefix("/*") {
            rest = after_open;
            let mut depth = 1usize;
            while !rest.is_empty() && depth > 0 {
                if let Some(tail) = rest.strip_prefix('\n') {
                    line += 1;
                    rest = tail;
                } else if let Some(tail) = rest.strip_prefix("/*") {
                    depth += 1;
                    rest = tail;
                } else if let Some(tail) = rest.strip_prefix("*/") {
                    depth -= 1;
                    rest = tail;
                } else if let Some(ch) = rest.chars().next() {
                    rest = &rest[ch.len_utf8()..];
                }
            }
            if depth != 0 {
                return Err(format!(
                    "malformed rust source `{path}`: unterminated block comment"
                ));
            }
            continue;
        }

        // Raw string literal: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`.
        if let Some(after_raw_prefix) = rest
            .strip_prefix("br")
            .or_else(|| rest.strip_prefix("cr"))
            .or_else(|| rest.strip_prefix('r'))
        {
            let hashes = after_raw_prefix.bytes().take_while(|&b| b == b'#').count();
            if let Some(after_open) = after_raw_prefix[hashes..].strip_prefix('"') {
                let start_line = line;
                let mut inner = after_open;
                let mut closed = false;
                while !inner.is_empty() {
                    if let Some(tail) = inner.strip_prefix('\n') {
                        line += 1;
                        inner = tail;
                    } else if let Some(after_quote) = inner.strip_prefix('"') {
                        let matched = after_quote
                            .bytes()
                            .take(hashes)
                            .take_while(|&b| b == b'#')
                            .count();
                        if matched == hashes {
                            inner = &after_quote[hashes..];
                            closed = true;
                            break;
                        }
                        inner = after_quote;
                    } else if let Some(ch) = inner.chars().next() {
                        inner = &inner[ch.len_utf8()..];
                    }
                }
                if !closed {
                    return Err(format!(
                        "malformed rust source `{path}`: unterminated raw string literal"
                    ));
                }
                rest = consume_rust_literal_suffix(inner);
                tokens.push(RustToken {
                    kind: RustTokKind::StringLit,
                    start_line,
                    end_line: line,
                });
                continue;
            }
        }

        // Regular, byte, or C-string literal (`"..."`, `b"..."`, `c"..."`).
        if let Some(after_open) = rest
            .strip_prefix("b\"")
            .or_else(|| rest.strip_prefix("c\""))
            .or_else(|| rest.strip_prefix('"'))
        {
            let start_line = line;
            let (next_rest, closed) = scan_quoted_literal(after_open, '"', &mut line);
            if !closed {
                return Err(format!(
                    "malformed rust source `{path}`: unterminated string literal"
                ));
            }
            rest = consume_rust_literal_suffix(next_rest);
            tokens.push(RustToken {
                kind: RustTokKind::StringLit,
                start_line,
                end_line: line,
            });
            continue;
        }

        // Byte character literal (`b'...'`).
        if let Some(after_open) = rest.strip_prefix("b'") {
            let start_line = line;
            let (next_rest, closed) = scan_quoted_literal(after_open, '\'', &mut line);
            if !closed {
                return Err(format!(
                    "malformed rust source `{path}`: unterminated byte character literal"
                ));
            }
            rest = consume_rust_literal_suffix(next_rest);
            tokens.push(RustToken {
                kind: RustTokKind::Other,
                start_line,
                end_line: line,
            });
            continue;
        }

        // Character literal (`'a'`, `'\''`, `'\u{...}'`) vs lifetime/label (`'a`, `'static`, `'r#lbl`).
        if let Some(after_tick) = rest.strip_prefix('\'') {
            let start_line = line;
            let mut is_lifetime = false;
            if after_tick.starts_with('\\') {
                let (next_rest, closed) = scan_quoted_literal(after_tick, '\'', &mut line);
                if !closed {
                    return Err(format!(
                        "malformed rust source `{path}`: unterminated character literal"
                    ));
                }
                rest = consume_rust_literal_suffix(next_rest);
            } else {
                let mut chars = after_tick.chars();
                if let Some(ch) = chars.next()
                    && ch != '\''
                    && ch != '\n'
                    && chars.next() == Some('\'')
                {
                    rest = consume_rust_literal_suffix(chars.as_str());
                } else if let Some(after_raw) = after_tick.strip_prefix("r#")
                    && let Some((_, after_lifetime)) = take_rust_ident_prefix(after_raw)
                {
                    is_lifetime = true;
                    rest = after_lifetime;
                } else if let Some((_, after_lifetime)) = take_rust_ident_prefix(after_tick) {
                    is_lifetime = true;
                    rest = after_lifetime;
                } else {
                    rest = after_tick;
                }
            }
            tokens.push(RustToken {
                kind: if is_lifetime {
                    RustTokKind::Lifetime
                } else {
                    RustTokKind::Other
                },
                start_line,
                end_line: line,
            });
            continue;
        }

        // Numeric literal with optional Rust identifier suffix (e.g. `0u8`, `1.5e-2f64`,
        // `0r#"..."#` where `r` is the numeric suffix rather than a raw-string prefix).
        if let Some(after_num) = strip_rust_numeric_literal(rest) {
            let start_line = line;
            rest = after_num;
            tokens.push(RustToken {
                kind: RustTokKind::Other,
                start_line,
                end_line: line,
            });
            continue;
        }

        // Raw identifier (`r#ident`).
        if let Some(after_raw) = rest.strip_prefix("r#")
            && let Some((ident, after_ident)) = take_rust_ident_prefix(after_raw)
        {
            let start_line = line;
            rest = after_ident;
            tokens.push(RustToken {
                kind: RustTokKind::RawIdent(ident.to_owned()),
                start_line,
                end_line: line,
            });
            continue;
        }

        // Regular identifier.
        if let Some((ident, after_ident)) = take_rust_ident_prefix(rest) {
            let start_line = line;
            rest = after_ident;
            tokens.push(RustToken {
                kind: RustTokKind::Ident(ident.to_owned()),
                start_line,
                end_line: line,
            });
            continue;
        }

        let mut chars = rest.chars();
        let Some(ch) = chars.next() else {
            break;
        };
        rest = chars.as_str();
        let kind = match ch {
            '#' => RustTokKind::Hash,
            '!' => RustTokKind::Bang,
            '{' => RustTokKind::LBrace,
            '}' => RustTokKind::RBrace,
            '(' => RustTokKind::LParen,
            ')' => RustTokKind::RParen,
            '[' => RustTokKind::LBracket,
            ']' => RustTokKind::RBracket,
            '<' => RustTokKind::LAngle,
            '>' => RustTokKind::RAngle,
            '-' => RustTokKind::Minus,
            ';' => RustTokKind::Semi,
            ',' => RustTokKind::Comma,
            '=' => RustTokKind::Eq,
            ':' => RustTokKind::Colon,
            '.' => RustTokKind::Dot,
            '|' => RustTokKind::Pipe,
            '&' => RustTokKind::Amp,
            '@' => RustTokKind::At,
            '?' => RustTokKind::Question,
            '+' | '*' | '/' | '%' | '^' => RustTokKind::ContinuationOp,
            _ => RustTokKind::Other,
        };
        tokens.push(RustToken {
            kind,
            start_line: line,
            end_line: line,
        });
    }

    Ok(tokens)
}

fn precompute_matching_delims(
    tokens: &[RustToken],
    path: &str,
) -> Result<Vec<Option<usize>>, String> {
    let mut pairs = vec![None; tokens.len()];
    let mut stack: Vec<(usize, RustTokKind)> = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            RustTokKind::LBrace | RustTokKind::LParen | RustTokKind::LBracket => {
                if stack.len() >= MAX_RUST_SCOPE_DEPTH {
                    return Err(format!(
                        "malformed rust source `{path}`: delimiter nesting depth exceeds {MAX_RUST_SCOPE_DEPTH} at line {}",
                        tok.start_line
                    ));
                }
                let expected_close = match tok.kind {
                    RustTokKind::LBrace => RustTokKind::RBrace,
                    RustTokKind::LParen => RustTokKind::RParen,
                    _ => RustTokKind::RBracket,
                };
                stack.push((idx, expected_close));
            }
            RustTokKind::RBrace | RustTokKind::RParen | RustTokKind::RBracket => {
                let Some((open_idx, expected_close)) = stack.pop() else {
                    return Err(format!(
                        "malformed rust source `{path}`: unexpected closing delimiter at line {}",
                        tok.start_line
                    ));
                };
                if expected_close != tok.kind {
                    return Err(format!(
                        "malformed rust source `{path}`: mismatched delimiter at line {}",
                        tok.start_line
                    ));
                }
                pairs[open_idx] = Some(idx);
            }
            _ => {}
        }
    }
    if let Some((open_idx, _)) = stack.pop() {
        return Err(format!(
            "malformed rust source `{path}`: unclosed delimiter opened at line {}",
            tokens[open_idx].start_line
        ));
    }
    Ok(pairs)
}

fn matching_delim(
    match_delim: &[Option<usize>],
    tokens: &[RustToken],
    open_idx: usize,
    limit: usize,
    path: &str,
) -> Result<usize, String> {
    match match_delim.get(open_idx).copied().flatten() {
        Some(close) if close < limit => Ok(close),
        _ => Err(format!(
            "malformed rust source `{path}`: expected matched opening delimiter at line {}",
            tokens[open_idx].start_line
        )),
    }
}

fn split_top_level_comma_ranges(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    start: usize,
    end: usize,
) -> Vec<(usize, usize)> {
    let mut parts = Vec::new();
    let mut part_start = start;
    let mut skip_until = start;
    for idx in start..end {
        if idx < skip_until {
            continue;
        }
        if let Some(close) = match_delim[idx] {
            skip_until = close;
        } else if tokens[idx].kind == RustTokKind::Comma {
            parts.push((part_start, idx));
            part_start = idx + 1;
        }
    }
    if part_start < end {
        parts.push((part_start, end));
    }
    parts
}

fn parse_leading_rust_path(tokens: &[RustToken]) -> (Vec<&str>, usize) {
    let mut rest = match tokens {
        [
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
            tail @ ..,
        ] => tail,
        _ => tokens,
    };
    let mut segments = Vec::new();
    while let Some((first, after_seg)) = rest.split_first() {
        let Some(seg) = first.kind.ident_name() else {
            break;
        };
        segments.push(seg);
        rest = after_seg;
        if let [
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
            tail @ ..,
        ] = rest
        {
            rest = tail;
        } else {
            break;
        }
    }
    (segments, tokens.len() - rest.len())
}

fn is_std_prelude_path(segments: &[&str], leaf: &str) -> bool {
    matches!(
        segments,
        [
            "core" | "std",
            "prelude",
            "v1" | "rust_2015" | "rust_2018" | "rust_2021" | "rust_2024",
            end,
        ] if *end == leaf
    )
}

fn is_allowed_test_attribute_path(segments: &[&str]) -> bool {
    matches!(segments, ["test"]) || is_std_prelude_path(segments, "test")
}

fn is_allowed_cfg_attribute_path(segments: &[&str]) -> bool {
    matches!(segments, ["cfg"] | ["core" | "std", "cfg"]) || is_std_prelude_path(segments, "cfg")
}

fn is_allowed_cfg_attr_attribute_path(segments: &[&str]) -> bool {
    matches!(segments, ["cfg_attr"] | ["core" | "std", "cfg_attr"])
        || is_std_prelude_path(segments, "cfg_attr")
}

fn eval_cfg_predicate(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    start: usize,
    end: usize,
    depth: usize,
    path: &str,
) -> Result<TriBool, String> {
    if depth > MAX_CFG_PREDICATE_DEPTH {
        return Err(format!(
            "malformed `#[cfg(...)]` predicate nesting depth exceeds {MAX_CFG_PREDICATE_DEPTH} in `{path}`"
        ));
    }
    let slice = &tokens[start..end];
    if slice.is_empty() {
        return Err(format!("malformed `#[cfg(...)]` predicate in `{path}`"));
    }
    let Some(name) = slice[0].kind.ident_name() else {
        return Err(format!(
            "malformed `#[cfg(...)]` predicate at line {} in `{path}`",
            slice[0].start_line
        ));
    };

    // Bare identifier (`test`, `true`, `false`, `unix`, `windows`, `kani`, ...).
    if slice.len() == 1 {
        return Ok(match name {
            "true" => TriBool::True,
            "false" | "test" => TriBool::False,
            _ => TriBool::Unknown,
        });
    }

    // Key-value atom (`feature = "..."`, `target_os = "..."`, ...).
    if matches!(
        slice,
        [
            _,
            RustToken {
                kind: RustTokKind::Eq,
                ..
            },
            RustToken {
                kind: RustTokKind::StringLit,
                ..
            },
        ]
    ) {
        return Ok(TriBool::Unknown);
    }

    // Combinator (`not(...)`, `all(...)`, `any(...)`).
    if matches!(
        slice.get(1),
        Some(RustToken {
            kind: RustTokKind::LParen,
            ..
        })
    ) {
        let close = matching_delim(match_delim, tokens, start + 1, end, path)?;
        if close + 1 != end {
            return Err(format!(
                "malformed `#[cfg(...)]` trailing tokens at line {} in `{path}`",
                tokens[close].end_line
            ));
        }
        let args = split_top_level_comma_ranges(tokens, match_delim, start + 2, close);

        return match name {
            "not" => {
                if args.len() != 1 {
                    return Err(format!(
                        "malformed `#[cfg(not(...))]` arity at line {} in `{path}`",
                        slice[0].start_line
                    ));
                }
                let (arg_start, arg_end) = args[0];
                Ok(
                    eval_cfg_predicate(tokens, match_delim, arg_start, arg_end, depth + 1, path)?
                        .not(),
                )
            }
            "all" => {
                let mut acc = TriBool::True;
                for (arg_start, arg_end) in args {
                    acc = acc.and(eval_cfg_predicate(
                        tokens,
                        match_delim,
                        arg_start,
                        arg_end,
                        depth + 1,
                        path,
                    )?);
                }
                Ok(acc)
            }
            "any" => {
                let mut acc = TriBool::False;
                for (arg_start, arg_end) in args {
                    acc = acc.or(eval_cfg_predicate(
                        tokens,
                        match_delim,
                        arg_start,
                        arg_end,
                        depth + 1,
                        path,
                    )?);
                }
                Ok(acc)
            }
            other => Err(format!(
                "unsupported `#[cfg({other}(...))]` combinator at line {} in `{path}`",
                slice[0].start_line
            )),
        };
    }

    Err(format!(
        "unsupported `#[cfg(...)]` syntax at line {} in `{path}`",
        slice[0].start_line
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrTestEffect {
    TestOnly,
    IncludesProduction,
}

fn classify_attribute_body(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    body_start: usize,
    body_end: usize,
    path: &str,
) -> Result<AttrTestEffect, String> {
    let body = &tokens[body_start..body_end];
    let (segments, rel_pos) = parse_leading_rust_path(body);
    if segments.is_empty() {
        return Ok(AttrTestEffect::IncludesProduction);
    }
    let pos = body_start + rel_pos;
    let next_kind = tokens.get(pos).filter(|_| pos < body_end).map(|t| &t.kind);

    // Bare `#[test]` or standard-library prelude test paths (`::core::prelude::v1::test`, etc.).
    // Arbitrary macro paths such as `#[my_crate::test]` are counted as production so a proc-macro
    // emitting production code cannot shrink the production denominator.
    if is_allowed_test_attribute_path(&segments)
        && matches!(next_kind, None | Some(RustTokKind::LParen))
    {
        return Ok(AttrTestEffect::TestOnly);
    }

    // Bare `#[cfg(...)]` or standard-library `cfg` paths.
    if is_allowed_cfg_attribute_path(&segments) && matches!(next_kind, Some(RustTokKind::LParen)) {
        let close = matching_delim(match_delim, tokens, pos, body_end, path)?;
        if close + 1 != body_end {
            return Err(format!(
                "malformed `#[cfg(...)]` attribute at line {} in `{path}`",
                body[0].start_line
            ));
        }
        let prod_eval = eval_cfg_predicate(tokens, match_delim, pos + 1, close, 0, path)?;
        return Ok(if prod_eval == TriBool::False {
            AttrTestEffect::TestOnly
        } else {
            AttrTestEffect::IncludesProduction
        });
    }

    // `#[cfg_attr(pred, attr1, attr2, ...)]`: fail closed if a nested attribute expands to an
    // allowed `cfg`, `cfg_attr`, or `test` path so test-only gating cannot be smuggled through
    // `cfg_attr`.
    if is_allowed_cfg_attr_attribute_path(&segments)
        && matches!(next_kind, Some(RustTokKind::LParen))
    {
        let close = matching_delim(match_delim, tokens, pos, body_end, path)?;
        if close + 1 != body_end {
            return Err(format!(
                "malformed `#[cfg_attr(...)]` attribute at line {} in `{path}`",
                body[0].start_line
            ));
        }
        let args = split_top_level_comma_ranges(tokens, match_delim, pos + 1, close);
        if let Some((_, nested_attrs)) = args.split_first() {
            for &(sub_start, sub_end) in nested_attrs {
                let (sub_segs, _) = parse_leading_rust_path(&tokens[sub_start..sub_end]);
                if is_allowed_cfg_attribute_path(&sub_segs)
                    || is_allowed_cfg_attr_attribute_path(&sub_segs)
                    || is_allowed_test_attribute_path(&sub_segs)
                {
                    let seg = sub_segs.last().copied().unwrap_or("attr");
                    return Err(format!(
                        "ambiguous `#[cfg_attr(..., {seg})]` at line {} in `{path}`",
                        body[0].start_line
                    ));
                }
            }
        }
    }

    Ok(AttrTestEffect::IncludesProduction)
}

fn mark_lines(flags: &mut [bool], start_line: usize, end_line: usize) {
    let lo = start_line.saturating_sub(1);
    let hi = end_line.min(flags.len());
    for slot in flags.iter_mut().take(hi).skip(lo) {
        *slot = true;
    }
}

fn consume_optional_stmt_terminator(scope: &[RustToken], idx: usize) -> usize {
    if matches!(
        scope.get(idx).map(|t| &t.kind),
        Some(RustTokKind::Semi | RustTokKind::Comma)
    ) {
        idx + 1
    } else {
        idx
    }
}

fn is_inner_attr_at(scope: &[RustToken], idx: usize) -> bool {
    matches!(
        scope.get(idx..idx + 3),
        Some([
            RustToken {
                kind: RustTokKind::Hash,
                ..
            },
            RustToken {
                kind: RustTokKind::Bang,
                ..
            },
            RustToken {
                kind: RustTokKind::LBracket,
                ..
            },
        ])
    )
}

fn is_outer_attr_at(scope: &[RustToken], idx: usize) -> bool {
    matches!(
        scope.get(idx..idx + 2),
        Some([
            RustToken {
                kind: RustTokKind::Hash,
                ..
            },
            RustToken {
                kind: RustTokKind::LBracket,
                ..
            },
        ])
    )
}

fn is_macro_rules_def_at(scope: &[RustToken], idx: usize) -> bool {
    matches!(
        scope.get(idx..idx + 4),
        Some([
            RustToken {
                kind: RustTokKind::Ident(w),
                ..
            },
            RustToken {
                kind: RustTokKind::Bang,
                ..
            },
            RustToken {
                kind: RustTokKind::Ident(_) | RustTokKind::RawIdent(_),
                ..
            },
            RustToken {
                kind: RustTokKind::LBrace | RustTokKind::LParen | RustTokKind::LBracket,
                ..
            },
        ]) if w == "macro_rules"
    )
}

fn is_strict_rust_keyword(word: &str) -> bool {
    matches!(
        word,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "gen"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "yield"
    )
}

fn is_macro_invocation_at(scope: &[RustToken], idx: usize) -> bool {
    match scope.get(idx..idx + 3) {
        Some(
            [
                RustToken { kind: head, .. },
                RustToken {
                    kind: RustTokKind::Bang,
                    ..
                },
                RustToken {
                    kind: RustTokKind::LBrace | RustTokKind::LParen | RustTokKind::LBracket,
                    ..
                },
            ],
        ) => match head {
            RustTokKind::Ident(w) => !is_strict_rust_keyword(w),
            RustTokKind::RawIdent(_) => true,
            _ => false,
        },
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    General,
    EnumBody,
    TypeFields,
}

fn finish_block_expr_end(scope: &[RustToken], end: usize, path: &str) -> Result<usize, String> {
    let next = scope.get(end);
    let is_unsupported_continuation = match next.map(|t| &t.kind) {
        Some(
            RustTokKind::ContinuationOp
            | RustTokKind::Question
            | RustTokKind::Eq
            | RustTokKind::RAngle,
        ) => true,
        Some(RustTokKind::Ident(w)) if w == "as" => true,
        Some(RustTokKind::Dot) => {
            !matches!(scope.get(end + 1).map(|t| &t.kind), Some(RustTokKind::Dot))
        }
        Some(RustTokKind::Bang) => {
            matches!(scope.get(end + 1).map(|t| &t.kind), Some(RustTokKind::Eq))
        }
        _ => false,
    };
    if is_unsupported_continuation {
        return Err(format!(
            "unsupported continuation after attributed block expression at line {} in `{path}`",
            scope[end].start_line
        ));
    }
    Ok(consume_optional_stmt_terminator(scope, end))
}

fn is_turbofish_at(scope: &[RustToken], idx: usize) -> bool {
    matches!(
        scope.get(idx..idx + 3),
        Some([
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
            RustToken {
                kind: RustTokKind::LAngle,
                ..
            },
        ])
    )
}

fn is_prefix_qpath_position(scope: &[RustToken], base: usize, idx: usize) -> bool {
    if idx == base {
        return true;
    }
    match &scope[idx - 1].kind {
        RustTokKind::Pipe
        | RustTokKind::Amp
        | RustTokKind::At
        | RustTokKind::Eq
        | RustTokKind::Bang => true,
        RustTokKind::Colon => idx < base + 2 || scope[idx - 2].kind != RustTokKind::Colon,
        RustTokKind::Ident(w) => {
            matches!(
                w.as_str(),
                "let" | "mut" | "ref" | "if" | "in" | "return" | "break" | "else"
            )
        }
        _ => false,
    }
}

fn skip_balanced_angles(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    open_idx: usize,
    limit: usize,
    require_qpath_colons: bool,
    path: &str,
) -> Result<usize, String> {
    let scope = &tokens[..limit];
    let mut angle_depth: usize = 1;
    let mut skip_until: usize = 0;
    for (idx, tok) in scope.iter().enumerate().skip(open_idx + 1) {
        if idx < skip_until {
            continue;
        }
        match tok.kind {
            RustTokKind::LParen | RustTokKind::LBracket | RustTokKind::LBrace => {
                skip_until = matching_delim(match_delim, tokens, idx, limit, path)?;
            }
            RustTokKind::Minus
                if matches!(
                    scope.get(idx + 1).map(|t| &t.kind),
                    Some(RustTokKind::RAngle)
                ) =>
            {
                skip_until = idx + 2;
            }
            RustTokKind::LAngle => {
                angle_depth += 1;
                if angle_depth > MAX_RUST_SCOPE_DEPTH {
                    return Err(format!(
                        "malformed rust source `{path}`: generic angle nesting depth exceeds {MAX_RUST_SCOPE_DEPTH} at line {}",
                        tok.start_line
                    ));
                }
            }
            RustTokKind::RAngle => {
                angle_depth -= 1;
                if angle_depth == 0 {
                    if require_qpath_colons {
                        if matches!(
                            scope.get(idx + 1..idx + 3),
                            Some([
                                RustToken {
                                    kind: RustTokKind::Colon,
                                    ..
                                },
                                RustToken {
                                    kind: RustTokKind::Colon,
                                    ..
                                },
                            ])
                        ) {
                            return Ok(idx + 3);
                        }
                        return Err(format!(
                            "malformed rust source `{path}`: expected `::` after qualified path at line {}",
                            tok.end_line
                        ));
                    }
                    return Ok(idx + 1);
                }
            }
            RustTokKind::Semi => {
                return Err(format!(
                    "malformed rust source `{path}`: unclosed generic angle bracket opened at line {}",
                    tokens[open_idx].start_line
                ));
            }
            RustTokKind::Eq
                if matches!(
                    scope.get(idx + 1).map(|t| &t.kind),
                    Some(RustTokKind::RAngle)
                ) =>
            {
                return Err(format!(
                    "malformed rust source `{path}`: unclosed generic angle bracket opened at line {}",
                    tokens[open_idx].start_line
                ));
            }
            _ => {}
        }
    }
    Err(format!(
        "malformed rust source `{path}`: unclosed generic angle bracket opened at line {}",
        tokens[open_idx].start_line
    ))
}

fn skip_delim_group(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    open_idx: usize,
    limit: usize,
    path: &str,
) -> Result<usize, String> {
    Ok(matching_delim(match_delim, tokens, open_idx, limit, path)? + 1)
}

fn is_label_colon_at(scope: &[RustToken], idx: usize) -> bool {
    matches!(
        scope.get(idx..idx + 2),
        Some([
            RustToken {
                kind: RustTokKind::Lifetime,
                ..
            },
            RustToken {
                kind: RustTokKind::Colon,
                ..
            },
        ])
    ) && !matches!(
        scope.get(idx + 2).map(|t| &t.kind),
        Some(RustTokKind::Colon)
    )
}

/// Parse a control-flow header expression (`if <cond>`, `while <cond>`, `match <scrutinee>`,
/// `for <pat> in <iter>`) starting at `header_start`, skipping brace-delimited header expressions
/// (inline `const { ... }`, `unsafe { ... }`, `async [move] { ... }`, `gen [move] { ... }`,
/// `try { ... }`, bare `{ ... }`, labeled `'a: { ... }`, brace macro invocations `m! { ... }`,
/// nested control-flow headers, and `let <struct_pat> = ...` patterns) until the real body's
/// opening `{`.
fn find_control_header_body_brace(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    header_start: usize,
    limit: usize,
    depth: usize,
    path: &str,
) -> Result<usize, String> {
    let scope = &tokens[..limit];
    let mut expect_expr = true;
    let mut in_let_pattern = false;
    let mut skip_until = header_start;

    for (idx, tok) in scope.iter().enumerate().skip(header_start) {
        if idx < skip_until {
            continue;
        }
        if is_turbofish_at(scope, idx) {
            skip_until = skip_balanced_angles(tokens, match_delim, idx + 2, limit, false, path)?;
            expect_expr = false;
            continue;
        }
        if in_let_pattern {
            match tok.kind {
                RustTokKind::LParen | RustTokKind::LBracket | RustTokKind::LBrace => {
                    skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                }
                RustTokKind::LAngle if is_prefix_qpath_position(scope, header_start, idx) => {
                    skip_until = skip_balanced_angles(tokens, match_delim, idx, limit, true, path)?;
                }
                RustTokKind::Eq => {
                    in_let_pattern = false;
                    expect_expr = true;
                }
                RustTokKind::Semi => {
                    return Err(format!(
                        "malformed rust source `{path}`: unterminated `let` pattern in control-flow header at line {}",
                        tok.start_line
                    ));
                }
                _ => {}
            }
            continue;
        }

        if is_outer_attr_at(scope, idx) {
            skip_until = skip_delim_group(tokens, match_delim, idx + 1, limit, path)?;
            continue;
        }

        if expect_expr && is_label_colon_at(scope, idx) {
            match scope.get(idx + 2).map(|t| &t.kind) {
                Some(RustTokKind::LBrace) => {
                    skip_until = skip_delim_group(tokens, match_delim, idx + 2, limit, path)?;
                    expect_expr = false;
                    continue;
                }
                Some(RustTokKind::Ident(w)) if matches!(w.as_str(), "loop" | "while" | "for") => {
                    skip_until = find_control_flow_body_end(
                        tokens,
                        match_delim,
                        idx + 2,
                        limit,
                        depth + 1,
                        path,
                    )?;
                    expect_expr = false;
                    continue;
                }
                _ => {
                    return Err(format!(
                        "malformed rust source `{path}`: unsupported labeled expression in control-flow header at line {}",
                        tok.start_line
                    ));
                }
            }
        }

        match &tok.kind {
            RustTokKind::LBrace => {
                if expect_expr {
                    skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                    expect_expr = false;
                } else {
                    return Ok(idx);
                }
            }
            RustTokKind::LParen | RustTokKind::LBracket => {
                skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                expect_expr = false;
            }
            RustTokKind::LAngle if is_prefix_qpath_position(scope, header_start, idx) => {
                skip_until = skip_balanced_angles(tokens, match_delim, idx, limit, true, path)?;
                expect_expr = true;
            }
            RustTokKind::Ident(w)
                if expect_expr
                    && matches!(w.as_str(), "if" | "match" | "for" | "while" | "loop") =>
            {
                skip_until =
                    find_control_flow_body_end(tokens, match_delim, idx, limit, depth + 1, path)?;
                expect_expr = false;
            }
            RustTokKind::Ident(w) if expect_expr && w == "let" => {
                in_let_pattern = true;
            }
            RustTokKind::Ident(w)
                if matches!(
                    w.as_str(),
                    "const"
                        | "unsafe"
                        | "async"
                        | "move"
                        | "try"
                        | "gen"
                        | "mut"
                        | "ref"
                        | "raw"
                        | "as"
                        | "return"
                        | "break"
                        | "yield"
                        | "dyn"
                        | "impl"
                ) =>
            {
                expect_expr = true;
            }
            RustTokKind::Ident(_)
            | RustTokKind::RawIdent(_)
            | RustTokKind::StringLit
            | RustTokKind::Other
            | RustTokKind::Question => {
                expect_expr = false;
            }
            RustTokKind::Dot => {
                if matches!(scope.get(idx + 1).map(|t| &t.kind), Some(RustTokKind::Dot)) {
                    skip_until = idx + 2;
                    // `..` ends a range expression (`match 0.. { ... }`), whereas `..=` falls
                    // through to the `=` token at `idx + 2`, restoring `expect_expr = true`.
                    expect_expr = false;
                } else {
                    expect_expr = true;
                }
            }
            RustTokKind::Colon
            | RustTokKind::Bang
            | RustTokKind::Eq
            | RustTokKind::LAngle
            | RustTokKind::RAngle
            | RustTokKind::Minus
            | RustTokKind::Pipe
            | RustTokKind::Amp
            | RustTokKind::ContinuationOp
            | RustTokKind::Comma => {
                expect_expr = true;
            }
            RustTokKind::Semi
            | RustTokKind::Hash
            | RustTokKind::At
            | RustTokKind::Lifetime
            | RustTokKind::RBrace
            | RustTokKind::RParen
            | RustTokKind::RBracket => {
                return Err(format!(
                    "malformed rust source `{path}`: unexpected token in control-flow header at line {}",
                    tok.start_line
                ));
            }
        }
    }

    Err(format!(
        "malformed rust source `{path}`: unterminated control-flow header at line {}",
        tokens
            .get(header_start.saturating_sub(1))
            .map_or(0, |tok| tok.start_line)
    ))
}

/// Find the token index immediately after a control-flow expression (`if ... { ... } [else ...]`,
/// `match ... { ... }`, `for <pat> in <iter> { ... }`, `while ... { ... }`, `loop { ... }`).
fn find_control_flow_body_end(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    kw_idx: usize,
    limit: usize,
    depth: usize,
    path: &str,
) -> Result<usize, String> {
    if depth > MAX_RUST_SCOPE_DEPTH {
        return Err(format!(
            "malformed rust source `{path}`: control-flow nesting depth exceeds {MAX_RUST_SCOPE_DEPTH} at line {}",
            tokens[kw_idx].start_line
        ));
    }
    let scope = &tokens[..limit];
    let after_kw = kw_idx + 1;
    let kw = scope
        .get(kw_idx)
        .and_then(|t| match &t.kind {
            RustTokKind::Ident(w) => Some(w.as_str()),
            _ => None,
        })
        .unwrap_or("control");

    match kw {
        "loop" => {
            if !matches!(
                scope.get(after_kw).map(|t| &t.kind),
                Some(RustTokKind::LBrace)
            ) {
                return Err(format!(
                    "malformed rust source `{path}`: expected `{{` after `loop` at line {}",
                    scope[kw_idx].start_line
                ));
            }
            skip_delim_group(tokens, match_delim, after_kw, limit, path)
        }
        "for" => {
            // Scan `<pattern>` up to top-level `in` keyword so struct patterns like
            // `for Foo { x } in items { ... }` do not terminate on the pattern braces.
            let mut in_idx = None;
            let mut skip_until = 0usize;
            for (idx, tok) in scope.iter().enumerate().skip(after_kw) {
                if idx < skip_until {
                    continue;
                }
                if is_turbofish_at(scope, idx) {
                    skip_until =
                        skip_balanced_angles(tokens, match_delim, idx + 2, limit, false, path)?;
                    continue;
                }
                match &tok.kind {
                    RustTokKind::LParen | RustTokKind::LBracket | RustTokKind::LBrace => {
                        skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                    }
                    RustTokKind::LAngle if is_prefix_qpath_position(scope, after_kw, idx) => {
                        skip_until =
                            skip_balanced_angles(tokens, match_delim, idx, limit, true, path)?;
                    }
                    RustTokKind::Ident(w) if w == "in" => {
                        in_idx = Some(idx);
                        break;
                    }
                    RustTokKind::Semi => {
                        return Err(format!(
                            "malformed rust source `{path}`: unterminated `for` pattern at line {}",
                            scope[kw_idx].start_line
                        ));
                    }
                    _ => {}
                }
            }
            let Some(in_idx) = in_idx else {
                return Err(format!(
                    "malformed rust source `{path}`: missing `in` in `for` expression at line {}",
                    scope[kw_idx].start_line
                ));
            };
            let body_lbrace = find_control_header_body_brace(
                tokens,
                match_delim,
                in_idx + 1,
                limit,
                depth,
                path,
            )?;
            skip_delim_group(tokens, match_delim, body_lbrace, limit, path)
        }
        "while" | "match" => {
            let body_lbrace =
                find_control_header_body_brace(tokens, match_delim, after_kw, limit, depth, path)?;
            skip_delim_group(tokens, match_delim, body_lbrace, limit, path)
        }
        "if" => {
            let body_lbrace =
                find_control_header_body_brace(tokens, match_delim, after_kw, limit, depth, path)?;
            let mut after = skip_delim_group(tokens, match_delim, body_lbrace, limit, path)?;
            for _ in kw_idx..limit {
                if !matches!(
                    scope.get(after).map(|t| &t.kind),
                    Some(RustTokKind::Ident(w)) if w == "else"
                ) {
                    break;
                }
                match scope.get(after + 1).map(|t| &t.kind) {
                    Some(RustTokKind::Ident(w)) if w == "if" => {
                        let next_body = find_control_header_body_brace(
                            tokens,
                            match_delim,
                            after + 2,
                            limit,
                            depth,
                            path,
                        )?;
                        after = skip_delim_group(tokens, match_delim, next_body, limit, path)?;
                    }
                    Some(RustTokKind::LBrace) => {
                        after = skip_delim_group(tokens, match_delim, after + 1, limit, path)?;
                        break;
                    }
                    _ => {
                        return Err(format!(
                            "malformed rust source `{path}`: expected `if` or `{{` after `else` at line {}",
                            scope[after].start_line
                        ));
                    }
                }
            }
            Ok(after)
        }
        _ => Err(format!(
            "malformed rust source `{path}`: unsupported control-flow keyword `{kw}` at line {}",
            scope[kw_idx].start_line
        )),
    }
}

fn find_item_end(
    tokens: &[RustToken],
    match_delim: &[Option<usize>],
    start: usize,
    limit: usize,
    scope_kind: ScopeKind,
    depth: usize,
    path: &str,
) -> Result<usize, String> {
    if start >= limit {
        return Err(format!(
            "malformed rust source `{path}`: dangling attribute with no target item"
        ));
    }
    if depth > MAX_RUST_SCOPE_DEPTH {
        return Err(format!(
            "malformed rust source `{path}`: item nesting depth exceeds {MAX_RUST_SCOPE_DEPTH} at line {}",
            tokens[start].start_line
        ));
    }
    let scope = &tokens[..limit];

    // Skip optional visibility and item qualifiers (`pub(...)`, `default`, `unsafe`, `async [move]`,
    // `extern ["ABI"]`, and modifier `const` before `fn`/`unsafe`/`extern`/`{`).
    let mut scan = start;
    for (idx, tok) in scope.iter().enumerate().skip(start) {
        if idx < scan {
            continue;
        }
        match &tok.kind {
            RustTokKind::Ident(w) if w == "pub" => {
                let after_pub = idx + 1;
                scan = if matches!(
                    scope.get(after_pub).map(|t| &t.kind),
                    Some(RustTokKind::LParen)
                ) {
                    skip_delim_group(tokens, match_delim, after_pub, limit, path)?
                } else {
                    after_pub
                };
            }
            RustTokKind::Ident(w) if matches!(w.as_str(), "default" | "unsafe") => {
                scan = idx + 1;
            }
            RustTokKind::Ident(w) if w == "async" => {
                let after_async = idx + 1;
                scan = if matches!(
                    scope.get(after_async).map(|t| &t.kind),
                    Some(RustTokKind::Ident(n)) if n == "move"
                ) {
                    after_async + 1
                } else {
                    after_async
                };
            }
            RustTokKind::Ident(w) if w == "extern" => {
                let after_extern = idx + 1;
                scan = if matches!(
                    scope.get(after_extern).map(|t| &t.kind),
                    Some(RustTokKind::StringLit)
                ) {
                    after_extern + 1
                } else {
                    after_extern
                };
            }
            RustTokKind::Ident(w) if w == "const" => {
                let after_const = idx + 1;
                let is_item_modifier = match scope.get(after_const).map(|t| &t.kind) {
                    Some(RustTokKind::LBrace) => true,
                    Some(RustTokKind::Ident(n)) => {
                        matches!(n.as_str(), "fn" | "unsafe" | "extern")
                    }
                    _ => false,
                };
                if is_item_modifier {
                    scan = after_const;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }

    // Optional label prefix (`'label:` or `'r#label:`) on labeled blocks and loops.
    let has_label = scan == start
        && matches!(
            scope.get(scan..scan + 2),
            Some([
                RustToken {
                    kind: RustTokKind::Lifetime,
                    ..
                },
                RustToken {
                    kind: RustTokKind::Colon,
                    ..
                },
            ])
        )
        && !matches!(
            scope.get(scan + 2).map(|t| &t.kind),
            Some(RustTokKind::Colon)
        );
    if has_label {
        scan += 2;
    }

    // Block expression or `extern "C" { ... }` / `unsafe { ... }` / `const { ... }` / `async move { ... }` / `'b: { ... }`.
    if matches!(scope.get(scan).map(|t| &t.kind), Some(RustTokKind::LBrace)) {
        let end = skip_delim_group(tokens, match_delim, scan, limit, path)?;
        return finish_block_expr_end(scope, end, path);
    }

    let leading_kw = scope.get(scan).and_then(|t| match &t.kind {
        RustTokKind::Ident(w) => Some(w.as_str()),
        _ => None,
    });

    if has_label && !matches!(leading_kw, Some("loop" | "while" | "for")) {
        return Err(format!(
            "malformed rust source `{path}`: unsupported labeled expression at line {}",
            scope[start].start_line
        ));
    }

    // Semicolon-terminated items (`const`, `static`, `type`, `use`, `let`).
    if matches!(
        leading_kw,
        Some("const" | "static" | "type" | "use" | "let")
    ) {
        let mut skip_until = scan;
        for (idx, tok) in scope.iter().enumerate().skip(scan) {
            if idx < skip_until {
                continue;
            }
            match tok.kind {
                RustTokKind::LBrace | RustTokKind::LParen | RustTokKind::LBracket => {
                    skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                }
                RustTokKind::Semi => return Ok(idx + 1),
                _ => {}
            }
        }
        return Err(format!(
            "malformed rust source `{path}`: unterminated `{}` item at line {}",
            leading_kw.unwrap_or("item"),
            scope[start].start_line
        ));
    }

    // Brace-or-semicolon items (`fn`, `mod`, `struct`, `enum`, `union`, `trait`, `impl`, `macro_rules`).
    // Skip balanced generic angle lists (ignoring `->`) so const-generic expressions such as
    // `impl<const N: usize> Foo<{ N + 1 }> { ... }` never terminate on the inner `{ N + 1 }`.
    if matches!(
        leading_kw,
        Some("fn" | "mod" | "struct" | "enum" | "union" | "trait" | "impl" | "macro_rules")
    ) {
        let mut skip_until = scan;
        for (idx, tok) in scope.iter().enumerate().skip(scan) {
            if idx < skip_until {
                continue;
            }
            match tok.kind {
                RustTokKind::LParen | RustTokKind::LBracket => {
                    skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                }
                RustTokKind::LAngle => {
                    skip_until =
                        skip_balanced_angles(tokens, match_delim, idx, limit, false, path)?;
                }
                RustTokKind::LBrace => {
                    return skip_delim_group(tokens, match_delim, idx, limit, path);
                }
                RustTokKind::Semi => return Ok(idx + 1),
                _ => {}
            }
        }
        return Err(format!(
            "malformed rust source `{path}`: unterminated `{}` item at line {}",
            leading_kw.unwrap_or("item"),
            scope[start].start_line
        ));
    }

    // Control-flow expression statements (`if ... { ... } else ...`, `match`, `for`, `while`, `loop`).
    if matches!(leading_kw, Some("if" | "match" | "for" | "while" | "loop")) {
        let after = find_control_flow_body_end(tokens, match_delim, scan, limit, depth, path)?;
        return finish_block_expr_end(scope, after, path);
    }

    // Expression statements, struct/param fields, enum variants, match arms, or macro invocations.
    let mut skip_until = scan;
    for (idx, tok) in scope.iter().enumerate().skip(scan) {
        if idx < skip_until {
            continue;
        }
        if is_turbofish_at(scope, idx) {
            skip_until = skip_balanced_angles(tokens, match_delim, idx + 2, limit, false, path)?;
            continue;
        }
        match tok.kind {
            RustTokKind::LParen | RustTokKind::LBracket => {
                skip_until = skip_delim_group(tokens, match_delim, idx, limit, path)?;
            }
            RustTokKind::LAngle if scope_kind == ScopeKind::TypeFields => {
                skip_until = skip_balanced_angles(tokens, match_delim, idx, limit, false, path)?;
            }
            RustTokKind::LAngle if is_prefix_qpath_position(scope, scan, idx) => {
                skip_until = skip_balanced_angles(tokens, match_delim, idx, limit, true, path)?;
            }
            RustTokKind::Eq
                if matches!(
                    scope.get(idx + 1).map(|t| &t.kind),
                    Some(RustTokKind::RAngle)
                ) =>
            {
                // Match arm `pattern => expr`: delegate to `find_item_end` at the arm body so
                // block-bodied arms (`{ ... }`, `unsafe/const/async [move] { ... }`,
                // `'b: { ... }`, `['l:] if/match/for/while/loop ...`) terminate cleanly.
                return find_item_end(
                    tokens,
                    match_delim,
                    idx + 2,
                    limit,
                    ScopeKind::General,
                    depth + 1,
                    path,
                );
            }
            RustTokKind::LBrace => {
                let prev_is_bang = scope[start..idx]
                    .last()
                    .is_some_and(|prev| prev.kind == RustTokKind::Bang);
                let after_brace = skip_delim_group(tokens, match_delim, idx, limit, path)?;
                if prev_is_bang {
                    return Ok(consume_optional_stmt_terminator(scope, after_brace));
                }
                skip_until = after_brace;
            }
            RustTokKind::Semi | RustTokKind::Comma => return Ok(idx + 1),
            _ => {}
        }
    }
    Ok(limit)
}

struct RustScopeScan<'a> {
    tokens: &'a [RustToken],
    match_delim: &'a [Option<usize>],
    has_prod: &'a mut [bool],
    has_test_only: &'a mut [bool],
    path: &'a str,
}

impl RustScopeScan<'_> {
    fn scan_scope(
        &mut self,
        start: usize,
        end: usize,
        scope_start_line: usize,
        scope_end_line: usize,
        scope_kind: ScopeKind,
    ) -> Result<(), String> {
        let scope = &self.tokens[..end];
        let path = self.path;

        // Pass 1: inspect top-level inner attributes `#![...]` in this scope.
        let mut skip_until = start;
        for (probe, tok) in scope.iter().enumerate().skip(start) {
            if probe < skip_until {
                continue;
            }
            if is_inner_attr_at(scope, probe) {
                let close = matching_delim(self.match_delim, self.tokens, probe + 2, end, path)?;
                if classify_attribute_body(self.tokens, self.match_delim, probe + 3, close, path)?
                    == AttrTestEffect::TestOnly
                {
                    mark_lines(self.has_test_only, scope_start_line, scope_end_line);
                    return Ok(());
                }
                skip_until = close;
            } else if matches!(
                tok.kind,
                RustTokKind::LBrace | RustTokKind::LParen | RustTokKind::LBracket
            ) {
                skip_until = matching_delim(self.match_delim, self.tokens, probe, end, path)?;
            }
        }

        // Pass 2: walk items, attributes, and nested delimited scopes.
        let mut skip_until = start;
        let mut pending_item_kw: Option<&str> = None;
        for (idx, tok) in scope.iter().enumerate().skip(start) {
            if idx < skip_until {
                continue;
            }
            // Inner attribute `#![...]` (already proven non-test-only in pass 1).
            if is_inner_attr_at(scope, idx) {
                let close = matching_delim(self.match_delim, self.tokens, idx + 2, end, path)?;
                mark_lines(self.has_prod, scope[idx].start_line, scope[close].end_line);
                skip_until = close;
                continue;
            }

            // Skip `macro_rules! name <delim>` definitions as opaque production tokens so macro
            // pattern metavariables like `#[cfg($x:meta)]` are never misread as real cfg attributes.
            if is_macro_rules_def_at(scope, idx) {
                let close = matching_delim(self.match_delim, self.tokens, idx + 3, end, path)?;
                mark_lines(self.has_prod, scope[idx].start_line, scope[close].end_line);
                skip_until = close;
                pending_item_kw = None;
                continue;
            }

            // Skip macro invocation token trees (`path! { ... }`, `path!(...)`, `path![...]`) as
            // opaque production tokens so attribute-looking inputs such as `#[cfg(test)]` inside a
            // macro invocation cannot shrink production coverage or hide glue-ownership violations.
            if is_macro_invocation_at(scope, idx) {
                let close = matching_delim(self.match_delim, self.tokens, idx + 2, end, path)?;
                mark_lines(self.has_prod, scope[idx].start_line, scope[close].end_line);
                skip_until = close;
                pending_item_kw = None;
                continue;
            }

            // Consecutive outer attribute group `#[...]`*.
            if is_outer_attr_at(scope, idx) {
                let group_start = idx;
                let mut attr_idx = idx;
                let mut group_end_line = scope[group_start].end_line;
                let mut is_test_only = false;
                for _ in idx..end {
                    if !is_outer_attr_at(scope, attr_idx) {
                        break;
                    }
                    let close =
                        matching_delim(self.match_delim, self.tokens, attr_idx + 1, end, path)?;
                    if classify_attribute_body(
                        self.tokens,
                        self.match_delim,
                        attr_idx + 2,
                        close,
                        path,
                    )? == AttrTestEffect::TestOnly
                    {
                        is_test_only = true;
                    }
                    group_end_line = scope[close].end_line;
                    attr_idx = close + 1;
                }
                if is_test_only {
                    let item_end = find_item_end(
                        self.tokens,
                        self.match_delim,
                        attr_idx,
                        end,
                        scope_kind,
                        0,
                        path,
                    )?;
                    let span_start = scope[group_start].start_line;
                    let span_end = scope[item_end - 1].end_line;
                    mark_lines(self.has_test_only, span_start, span_end);
                    skip_until = item_end;
                    pending_item_kw = None;
                } else {
                    mark_lines(self.has_prod, scope[group_start].start_line, group_end_line);
                    skip_until = attr_idx;
                }
                continue;
            }

            match &tok.kind {
                RustTokKind::Ident(w)
                    if matches!(w.as_str(), "struct" | "union" | "enum" | "fn") =>
                {
                    pending_item_kw = Some(w.as_str());
                    mark_lines(self.has_prod, tok.start_line, tok.end_line);
                }
                RustTokKind::Semi => {
                    pending_item_kw = None;
                    mark_lines(self.has_prod, tok.start_line, tok.end_line);
                }
                RustTokKind::LBrace => {
                    let close = matching_delim(self.match_delim, self.tokens, idx, end, path)?;
                    let prev_is_ident = scope[start..idx].last().is_some_and(|t| {
                        matches!(t.kind, RustTokKind::Ident(_) | RustTokKind::RawIdent(_))
                    });
                    let child_kind = match (pending_item_kw.take(), scope_kind) {
                        (Some("struct" | "union"), _) => ScopeKind::TypeFields,
                        (None, ScopeKind::EnumBody) if prev_is_ident => ScopeKind::TypeFields,
                        (Some("enum"), _) => ScopeKind::EnumBody,
                        _ => ScopeKind::General,
                    };
                    mark_lines(self.has_prod, scope[idx].start_line, scope[idx].end_line);
                    self.scan_scope(
                        idx + 1,
                        close,
                        scope[idx].start_line,
                        scope[close].end_line,
                        child_kind,
                    )?;
                    skip_until = close;
                }
                RustTokKind::LParen => {
                    let close = matching_delim(self.match_delim, self.tokens, idx, end, path)?;
                    let next_kind = scope.get(close + 1).map(|t| &t.kind);
                    let next_is_where =
                        matches!(next_kind, Some(RustTokKind::Ident(w)) if w == "where");
                    let prev_is_ident = scope[start..idx].last().is_some_and(|t| {
                        matches!(t.kind, RustTokKind::Ident(_) | RustTokKind::RawIdent(_))
                    });
                    let child_kind = match (pending_item_kw, scope_kind) {
                        (Some("struct"), _)
                            if next_is_where || matches!(next_kind, Some(RustTokKind::Semi)) =>
                        {
                            pending_item_kw = None;
                            ScopeKind::TypeFields
                        }
                        (Some("fn"), _)
                            if next_is_where
                                || matches!(
                                    next_kind,
                                    Some(
                                        RustTokKind::Minus
                                            | RustTokKind::LBrace
                                            | RustTokKind::Semi
                                    )
                                ) =>
                        {
                            pending_item_kw = None;
                            ScopeKind::TypeFields
                        }
                        (None, ScopeKind::EnumBody) if prev_is_ident => ScopeKind::TypeFields,
                        _ => ScopeKind::General,
                    };
                    mark_lines(self.has_prod, scope[idx].start_line, scope[idx].end_line);
                    self.scan_scope(
                        idx + 1,
                        close,
                        scope[idx].start_line,
                        scope[close].end_line,
                        child_kind,
                    )?;
                    skip_until = close;
                }
                RustTokKind::LBracket => {
                    let close = matching_delim(self.match_delim, self.tokens, idx, end, path)?;
                    mark_lines(self.has_prod, scope[idx].start_line, scope[idx].end_line);
                    self.scan_scope(
                        idx + 1,
                        close,
                        scope[idx].start_line,
                        scope[close].end_line,
                        ScopeKind::General,
                    )?;
                    skip_until = close;
                }
                _ => {
                    mark_lines(self.has_prod, tok.start_line, tok.end_line);
                }
            }
        }

        Ok(())
    }
}

/// Classify 1-based source lines of a Rust file, returning `(total_lines, test_only_lines)`.
///
/// A line is excluded as test-only only when every construct on that line is provably excluded
/// from production builds (`#[cfg(...)]` evaluating to `False` when `test = false` under Kleene
/// three-valued logic, `#![cfg(...)]` with the same property, or `#[test]`). Any line containing
/// production tokens or ambiguous/platform-mixed `cfg` predicates (e.g. `#[cfg(any(unix, test))]`)
/// remains classified as production.
pub(crate) fn classify_test_only_rust_lines(
    source: &str,
    path: &str,
) -> Result<(usize, BTreeSet<u64>), String> {
    let total_lines = source.lines().count();
    let tokens = tokenize_rust_source(source, path)?;
    let match_delim = precompute_matching_delims(&tokens, path)?;
    if total_lines == 0 {
        return Ok((0, BTreeSet::new()));
    }
    let mut has_prod = vec![false; total_lines];
    let mut has_test_only = vec![false; total_lines];
    let mut scanner = RustScopeScan {
        tokens: &tokens,
        match_delim: &match_delim,
        has_prod: &mut has_prod,
        has_test_only: &mut has_test_only,
        path,
    };
    scanner.scan_scope(0, tokens.len(), 1, total_lines, ScopeKind::General)?;

    let mut test_only_lines = BTreeSet::new();
    for line_idx in 0..total_lines {
        if has_test_only[line_idx] && !has_prod[line_idx] {
            test_only_lines.insert((line_idx + 1) as u64);
        }
    }
    Ok((total_lines, test_only_lines))
}

/// Verify per-file production-only line coverage floors declared in `ci/gates.toml` for the
/// current host OS against a full `cargo llvm-cov --workspace --locked --json` report and the
/// corresponding Rust source files.
pub(crate) fn verify_llvm_cov_json(
    gates_toml: &str,
    json_report: &str,
    source_files: &BTreeMap<String, String>,
) -> Result<(), String> {
    verify_llvm_cov_json_for_os(gates_toml, json_report, source_files, std::env::consts::OS)
}

/// Verify per-file production-only line coverage floors declared in `ci/gates.toml` for a
/// specific `host_os` against a full `cargo llvm-cov --workspace --locked --json` report.
pub(crate) fn verify_llvm_cov_json_for_os(
    gates_toml: &str,
    json_report: &str,
    source_files: &BTreeMap<String, String>,
    host_os: &str,
) -> Result<(), String> {
    let rules = parse_coverage_rules(gates_toml)?;
    let measured = parse_llvm_cov_file_reports(json_report)?;
    let mut violations = Vec::new();

    for rule in rules.iter().filter(|rule| rule.applies_to_os(host_os)) {
        let suffix = format!("/{}", rule.path);
        let matches: Vec<_> = measured
            .iter()
            .filter(|(path, _)| path.as_str() == rule.path || path.ends_with(&suffix))
            .collect();
        let &(_, report) = match matches.as_slice() {
            [] => {
                violations.push(format!(
                    "[{}] `{}` missing from llvm-cov report (required >= {}%)",
                    rule.section, rule.path, rule.min_line_percent
                ));
                continue;
            }
            [single] => single,
            _ => {
                violations.push(format!(
                    "[{}] `{}` matched multiple ambiguous entries in llvm-cov report",
                    rule.section, rule.path
                ));
                continue;
            }
        };

        let Some(source_text) = source_files.get(&rule.path) else {
            return Err(format!(
                "blocked: missing Rust source text for coverage target `{}`",
                rule.path
            ));
        };
        let (total_source_lines, test_only_lines) =
            classify_test_only_rust_lines(source_text, &rule.path)?;
        let total_source_lines_u64 = total_source_lines as u64;

        let mut prod_count: u64 = 0;
        let mut prod_covered: u64 = 0;
        for (&line_no, &is_covered) in &report.mapped_lines {
            if line_no > total_source_lines_u64 {
                return Err(format!(
                    "malformed llvm-cov json: mapped line {line_no} exceeds source line count {total_source_lines_u64} for `{}`",
                    rule.path
                ));
            }
            if !test_only_lines.contains(&line_no) {
                prod_count += 1;
                if is_covered {
                    prod_covered += 1;
                }
            }
        }

        if prod_count == 0 {
            violations.push(format!(
                "[{}] `{}` has zero mapped production lines (total {}/{}; required >= {}%)",
                rule.section,
                rule.path,
                report.summary_covered,
                report.summary_count,
                rule.min_line_percent
            ));
            continue;
        }

        let passes = prod_covered.checked_mul(100).is_some_and(|lhs| {
            prod_count
                .checked_mul(rule.min_line_percent)
                .is_some_and(|rhs| lhs >= rhs)
        });
        if !passes {
            let pct_tenths = prod_covered
                .saturating_mul(1000)
                .checked_div(prod_count)
                .unwrap_or(0);
            violations.push(format!(
                "[{}] `{}` production line coverage {}.{}% ({prod_covered}/{prod_count}, total {}/{}) is below {}%",
                rule.section,
                rule.path,
                pct_tenths / 10,
                pct_tenths % 10,
                report.summary_covered,
                report.summary_count,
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

/// Validate that a bootstrap tree digest is exactly 64 lowercase hexadecimal characters.
pub(crate) fn validate_bootstrap_tree_digest(digest: &str) -> Result<(), String> {
    if digest.len() == 64 && digest.bytes().all(is_lower_hex) {
        Ok(())
    } else {
        Err("invalid-bootstrap-tree-digest".to_owned())
    }
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Parsed root-level gatekeeper policy from `governance/gatekeeper.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatekeeperPolicy {
    pub(crate) activation_enabled: bool,
    pub(crate) authority: String,
    pub(crate) expected_app_id: u64,
    pub(crate) required_check_context: String,
    pub(crate) allowed_ruleset_source_type: String,
    pub(crate) minimum_independent_reviews: u64,
    pub(crate) emergency_pre_merge_reviews: u64,
    pub(crate) emergency_sec_deadline_hours: u64,
    pub(crate) max_evidence_validity_hours: u64,
}

/// Parsed `[apps.<name>]` slug and App ID identity entry from `governance/identities.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DeclaredAppIdentity {
    pub(crate) slug: Option<String>,
    pub(crate) app_id: Option<u64>,
}

/// Parsed `[apps.metadata_publisher]` identity entry from `governance/identities.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MetadataPublisherIdentity {
    pub(crate) slug: Option<String>,
    pub(crate) provisioned: Option<bool>,
    pub(crate) app_id: Option<u64>,
    pub(crate) has_required_check_context: bool,
    pub(crate) permissions: Option<Vec<String>>,
}

/// Parsed reviewer, security-authorizer, alias, gatekeeper-app, metadata-publisher, and sibling
/// declared-app registries from `governance/identities.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IdentityRegistry {
    pub(crate) registered_reviewers: BTreeSet<String>,
    pub(crate) registered_security_authorizers: BTreeSet<String>,
    pub(crate) identity_aliases: BTreeMap<String, BTreeSet<String>>,
    pub(crate) non_reviewer_contributors: BTreeSet<String>,
    pub(crate) gatekeeper_slug: Option<String>,
    pub(crate) gatekeeper_app_id: Option<u64>,
    pub(crate) gatekeeper_check_context: Option<String>,
    pub(crate) metadata_publisher: Option<MetadataPublisherIdentity>,
    pub(crate) other_apps: BTreeMap<String, DeclaredAppIdentity>,
}

/// Parse and strictly validate `governance/identities.toml`, extracting `[reviewers]`,
/// `[reviewers.aliases]`, `[security_authorizers]`, `[security_authorizers.aliases]`,
/// `[apps.gatekeeper]`, `[apps.metadata_publisher]`, and sibling `[apps.<name>]` slugs/App IDs
/// while rejecting duplicate tables/keys, multiline strings, or malformed syntax.
///
/// The entire `[apps]` namespace enforces regular table structure: one regular `[apps]` table
/// (explicit or implied by child tables) and one regular `[apps.<name>]` table per declared App
/// identity. Array-table headers (`[[apps]]`, `[[apps.<name>]]`), array-scoped ancestors, and
/// nested table headers (`[apps.<name>.*]`) are rejected as malformed. `[apps.metadata_publisher]`
/// additionally rejects unknown keys.
pub(crate) fn parse_identity_registry(identities_toml: &str) -> Result<IdentityRegistry, String> {
    let mut registry = IdentityRegistry::default();
    let mut alias_owners: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_keys: BTreeSet<(ScopedTomlPath, String)> = BTreeSet::new();
    let mut declared_tables: BTreeMap<ScopedTomlPath, bool> = BTreeMap::new();
    let mut declared_array_tables: BTreeMap<ScopedTomlPath, usize> = BTreeMap::new();
    let mut declared_scalar_paths: BTreeSet<ScopedTomlPath> = BTreeSet::new();
    let mut current_table: ScopedTomlPath = Vec::new();
    let mut in_array = false;
    let mut array_expecting_comma = false;
    let mut active_array_target: Option<(Vec<String>, String)> = None;
    let mut active_array_items: Vec<TomlScalar> = Vec::new();

    let mut flush_array = |target: Option<(Vec<String>, String)>,
                           items: &mut Vec<TomlScalar>,
                           registry: &mut IdentityRegistry|
     -> Result<(), String> {
        let Some((table_names, key)) = target else {
            items.clear();
            return Ok(());
        };
        let as_strings = |vals: &[TomlScalar]| -> Result<Vec<String>, String> {
            let mut out = Vec::with_capacity(vals.len());
            for val in vals {
                let TomlScalar::Str(s) = val else {
                    return Err("malformed-identity-registry".to_owned());
                };
                out.push(s.clone());
            }
            Ok(out)
        };
        match (table_names.as_slice(), key.as_str()) {
            ([sec], "registered") if sec == "reviewers" || sec == "security_authorizers" => {
                for item in as_strings(items)? {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        return Err("empty-registered-identity".to_owned());
                    }
                    if !is_valid_reviewer_id(trimmed) {
                        return Err("invalid-registered-identity".to_owned());
                    }
                    if sec == "reviewers" {
                        registry.registered_reviewers.insert(trimmed.to_owned());
                    } else {
                        registry
                            .registered_security_authorizers
                            .insert(trimmed.to_owned());
                    }
                }
            }
            ([sec, sub], id_key)
                if (sec == "reviewers" || sec == "security_authorizers") && sub == "aliases" =>
            {
                if !is_valid_reviewer_id(id_key) {
                    return Err("invalid-registered-identity".to_owned());
                }
                let aliases = registry
                    .identity_aliases
                    .entry(id_key.to_owned())
                    .or_default();
                for alias in as_strings(items)? {
                    let trimmed = alias.trim();
                    if trimmed.is_empty() {
                        return Err("empty-identity-alias".to_owned());
                    }
                    let lowered = trimmed.to_ascii_lowercase();
                    if let Some(existing_owner) = alias_owners.get(&lowered)
                        && existing_owner != id_key
                    {
                        return Err("duplicate-identity-alias".to_owned());
                    }
                    alias_owners.insert(lowered.clone(), id_key.to_owned());
                    aliases.insert(lowered);
                }
            }
            ([sec], "non_reviewers") if sec == "contributors" => {
                for item in as_strings(items)? {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        return Err("empty-contributor-identity".to_owned());
                    }
                    registry
                        .non_reviewer_contributors
                        .insert(trimmed.to_ascii_lowercase());
                }
            }
            ([sec, app], "permissions") if sec == "apps" && app == "metadata_publisher" => {
                let perms = as_strings(items)?;
                let publisher = registry
                    .metadata_publisher
                    .get_or_insert_with(MetadataPublisherIdentity::default);
                publisher.permissions = Some(perms);
            }
            ([sec, app], "required_check_context")
                if sec == "apps" && app == "metadata_publisher" =>
            {
                let publisher = registry
                    .metadata_publisher
                    .get_or_insert_with(MetadataPublisherIdentity::default);
                publisher.has_required_check_context = true;
            }
            ([sec, app], _) if sec == "apps" && app == "metadata_publisher" => {
                return Err("malformed-identity-registry".to_owned());
            }
            _ => {}
        }
        items.clear();
        Ok(())
    };

    for raw_line in identities_toml.lines() {
        let stripped_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = trim_toml_ws(strip_toml_comment(stripped_cr));
        if line.is_empty() {
            continue;
        }
        if in_array {
            if let Some(before_close) = line.strip_suffix(']') {
                parse_toml_array_scalars(
                    before_close,
                    &mut array_expecting_comma,
                    &mut active_array_items,
                )
                .map_err(|_| "malformed-identity-registry".to_owned())?;
                flush_array(
                    active_array_target.take(),
                    &mut active_array_items,
                    &mut registry,
                )?;
                in_array = false;
                array_expecting_comma = false;
            } else {
                parse_toml_array_scalars(line, &mut array_expecting_comma, &mut active_array_items)
                    .map_err(|_| "malformed-identity-registry".to_owned())?;
            }
            continue;
        }
        if line.starts_with('[') {
            let (is_array_table, raw_inner) = if let Some(inner) =
                line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
            {
                (true, trim_toml_ws(inner))
            } else if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                (false, trim_toml_ws(inner))
            } else {
                return Err("malformed-identity-registry".to_owned());
            };
            let segments = parse_table_path_segments(raw_inner)
                .map_err(|_| "malformed-identity-registry".to_owned())?;
            let mut scoped: ScopedTomlPath = Vec::with_capacity(segments.len());
            for (idx_pos, seg) in segments.iter().enumerate() {
                let is_last = idx_pos + 1 == segments.len();
                let mut probe = scoped.clone();
                probe.push((seg.clone(), 0));
                if declared_scalar_paths.contains(&probe) {
                    return Err("malformed-identity-registry".to_owned());
                }
                if is_last {
                    if is_array_table {
                        if declared_tables.contains_key(&probe) {
                            return Err("malformed-identity-registry".to_owned());
                        }
                        let count = declared_array_tables.entry(probe).or_insert(0);
                        *count += 1;
                        scoped.push((seg.clone(), *count));
                    } else {
                        if declared_array_tables.contains_key(&probe) {
                            return Err("duplicate-identity-registry-table".to_owned());
                        }
                        match declared_tables.get_mut(&probe) {
                            Some(explicit) if *explicit => {
                                return Err("duplicate-identity-registry-table".to_owned());
                            }
                            Some(explicit) => {
                                *explicit = true;
                            }
                            None => {
                                declared_tables.insert(probe, true);
                            }
                        }
                        scoped.push((seg.clone(), 0));
                    }
                } else if let Some(&active_elem) = declared_array_tables.get(&probe) {
                    scoped.push((seg.clone(), active_elem));
                } else {
                    declared_tables.entry(probe).or_insert(false);
                    scoped.push((seg.clone(), 0));
                }
            }
            current_table = scoped;
            let table_names_hdr: Vec<&str> = current_table
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            if table_names_hdr.first() == Some(&"apps") {
                if current_table.iter().any(|(_, idx)| *idx != 0) || table_names_hdr.len() > 2 {
                    return Err("malformed-identity-registry".to_owned());
                }
                if table_names_hdr.get(1) == Some(&"metadata_publisher") {
                    registry
                        .metadata_publisher
                        .get_or_insert_with(MetadataPublisherIdentity::default);
                }
            }
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            return Err("malformed-identity-registry".to_owned());
        };
        let key = parse_toml_key(trim_toml_ws(lhs))
            .map_err(|_| "malformed-identity-registry".to_owned())?;
        let mut full_path = current_table.clone();
        full_path.push((key.clone(), 0));
        if declared_tables.contains_key(&full_path)
            || declared_array_tables.contains_key(&full_path)
        {
            return Err("malformed-identity-registry".to_owned());
        }
        if !seen_keys.insert((current_table.clone(), key.clone())) {
            return Err("duplicate-identity-registry-key".to_owned());
        }
        declared_scalar_paths.insert(full_path);

        let table_names: Vec<String> = current_table.iter().map(|(name, _)| name.clone()).collect();
        let table_refs: Vec<&str> = table_names.iter().map(String::as_str).collect();
        let val_raw = trim_toml_ws(rhs);
        let is_managed_array = matches!(
            (table_refs.as_slice(), key.as_str()),
            (["reviewers" | "security_authorizers"], "registered")
                | (["contributors"], "non_reviewers")
                | (["apps", "metadata_publisher"], "permissions")
                | (["reviewers" | "security_authorizers", "aliases"], _)
        );

        if let Some(after_open) = val_raw.strip_prefix('[') {
            array_expecting_comma = false;
            active_array_items.clear();
            if let Some(inner) = after_open.strip_suffix(']') {
                parse_toml_array_scalars(
                    inner,
                    &mut array_expecting_comma,
                    &mut active_array_items,
                )
                .map_err(|_| "malformed-identity-registry".to_owned())?;
                flush_array(
                    Some((table_names, key)),
                    &mut active_array_items,
                    &mut registry,
                )?;
            } else {
                parse_toml_array_scalars(
                    after_open,
                    &mut array_expecting_comma,
                    &mut active_array_items,
                )
                .map_err(|_| "malformed-identity-registry".to_owned())?;
                in_array = true;
                active_array_target = Some((table_names, key));
            }
        } else {
            if is_managed_array {
                return Err("malformed-identity-registry".to_owned());
            }
            let scalar = validate_toml_scalar_token(val_raw)
                .map_err(|_| "malformed-identity-registry".to_owned())?;
            if table_names.len() == 2 && table_names[0] == "apps" && table_names[1] == "gatekeeper"
            {
                match (key.as_str(), scalar) {
                    ("slug", TomlScalar::Str(s)) if !s.trim().is_empty() => {
                        registry.gatekeeper_slug = Some(s);
                    }
                    ("slug", _) => return Err("malformed-identity-registry".to_owned()),
                    ("app_id", TomlScalar::Int(n)) if n > 0 => {
                        registry.gatekeeper_app_id = u64::try_from(n).ok();
                    }
                    ("app_id", _) => return Err("malformed-identity-registry".to_owned()),
                    ("required_check_context", TomlScalar::Str(s)) if !s.trim().is_empty() => {
                        registry.gatekeeper_check_context = Some(s);
                    }
                    ("required_check_context", _) => {
                        return Err("malformed-identity-registry".to_owned());
                    }
                    _ => {}
                }
            } else if table_names.len() == 2
                && table_names[0] == "apps"
                && table_names[1] == "metadata_publisher"
            {
                let publisher = registry
                    .metadata_publisher
                    .get_or_insert_with(MetadataPublisherIdentity::default);
                match (key.as_str(), scalar) {
                    ("slug", TomlScalar::Str(s)) => {
                        publisher.slug = Some(s);
                    }
                    ("provisioned", TomlScalar::Bool(b)) => {
                        publisher.provisioned = Some(b);
                    }
                    ("app_id", TomlScalar::Int(n)) if n > 0 => {
                        publisher.app_id = u64::try_from(n).ok();
                    }
                    ("required_check_context", _) => {
                        publisher.has_required_check_context = true;
                    }
                    _ => return Err("malformed-identity-registry".to_owned()),
                }
            } else if table_names.len() == 2 && table_names[0] == "apps" {
                let app_entry = registry
                    .other_apps
                    .entry(table_names[1].clone())
                    .or_default();
                match (key.as_str(), scalar) {
                    ("slug", TomlScalar::Str(s)) if !s.trim().is_empty() => {
                        app_entry.slug = Some(s);
                    }
                    ("slug", _) => return Err("malformed-identity-registry".to_owned()),
                    ("app_id", TomlScalar::Int(n)) if n > 0 => {
                        app_entry.app_id = u64::try_from(n).ok();
                    }
                    ("app_id", _) => return Err("malformed-identity-registry".to_owned()),
                    _ => {}
                }
            }
        }
    }
    if in_array {
        return Err("malformed-identity-registry".to_owned());
    }
    for canonical in registry
        .registered_reviewers
        .iter()
        .chain(registry.registered_security_authorizers.iter())
    {
        if let Some(alias_owner) = alias_owners.get(&canonical.to_ascii_lowercase())
            && alias_owner != canonical
        {
            return Err("duplicate-identity-alias".to_owned());
        }
        if !registry
            .identity_aliases
            .get(canonical)
            .is_some_and(|aliases| !aliases.is_empty())
        {
            return Err("missing-identity-alias".to_owned());
        }
    }
    for contributor in &registry.non_reviewer_contributors {
        if alias_owners.contains_key(contributor)
            || registry
                .registered_reviewers
                .iter()
                .chain(registry.registered_security_authorizers.iter())
                .any(|id| id.eq_ignore_ascii_case(contributor))
        {
            return Err("duplicate-identity-alias".to_owned());
        }
    }
    Ok(registry)
}

fn is_valid_authority_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_reviewer_id(id: &str) -> bool {
    (3..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_valid_signature_syntax(sig: &str) -> bool {
    sig.strip_prefix("sig:v1:")
        .is_some_and(|hex| hex.len() >= 64 && hex.bytes().all(is_lower_hex))
}

fn is_valid_bare_toml_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Strip a `#` comment outside basic (`"..."`) and literal (`'...'`) TOML strings.
pub(crate) fn strip_toml_comment(raw_line: &str) -> &str {
    let bytes = raw_line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &raw_line[..idx];
        }
    }
    raw_line
}

/// Split a `key = value` line at the first `=` outside double quotes.
fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, b) in line.bytes().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b'=' {
            return Some((&line[..idx], &line[idx + 1..]));
        }
    }
    None
}

/// Parse a strict TOML basic string (`"..."`) with no trailing characters.
fn parse_toml_basic_string(raw: &str) -> Result<String, String> {
    let Some(rest) = raw.strip_prefix('"') else {
        return Err("malformed-gatekeeper-config".to_owned());
    };
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if chars.next().is_none() {
                    return Ok(out);
                }
                return Err("malformed-gatekeeper-config".to_owned());
            }
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                _ => return Err("malformed-gatekeeper-config".to_owned()),
            },
            c if ((c as u32) < 0x20 && c != '\t') || c == '\u{007F}' => {
                return Err("malformed-gatekeeper-config".to_owned());
            }
            c => out.push(c),
        }
    }
    Err("malformed-gatekeeper-config".to_owned())
}

/// Parse a canonical TOML key (bare or basic-quoted) so `"key"` and `key` normalize identically.
fn parse_toml_key(raw: &str) -> Result<String, String> {
    if raw.starts_with('"') {
        let decoded = parse_toml_basic_string(raw)?;
        if decoded.is_empty() {
            return Err("malformed-gatekeeper-config".to_owned());
        }
        Ok(decoded)
    } else if is_valid_bare_toml_key(raw) {
        Ok(raw.to_owned())
    } else {
        Err("malformed-gatekeeper-config".to_owned())
    }
}

/// Parse a strict TOML base-10 integer (optional leading `+`/`-`, rejecting leading zeros).
fn parse_toml_int(raw: &str) -> Result<i64, String> {
    let digits = raw
        .strip_prefix('+')
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    if digits.len() > 1 && digits.starts_with('0') {
        return Err("malformed-gatekeeper-config".to_owned());
    }
    raw.parse::<i64>()
        .map_err(|_| "malformed-gatekeeper-config".to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlScalar {
    Str(String),
    Int(i64),
    Bool(bool),
    ArrayStart,
    ArrayComplete,
}

fn validate_toml_scalar_token(raw: &str) -> Result<TomlScalar, String> {
    if raw == "true" {
        return Ok(TomlScalar::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlScalar::Bool(false));
    }
    if raw.starts_with('"') {
        return parse_toml_basic_string(raw).map(TomlScalar::Str);
    }
    parse_toml_int(raw).map(TomlScalar::Int)
}

const fn is_toml_ws(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

fn trim_toml_ws(s: &str) -> &str {
    s.trim_matches(is_toml_ws)
}

fn trim_toml_ws_start(s: &str) -> &str {
    s.trim_start_matches(is_toml_ws)
}

/// Parse and validate comma-separated scalar items inside a TOML array fragment while
/// preserving cross-line comma state in `expecting_comma`.
fn parse_toml_array_scalars(
    fragment: &str,
    expecting_comma: &mut bool,
    out: &mut Vec<TomlScalar>,
) -> Result<(), String> {
    let mut rest = trim_toml_ws(fragment);
    while !rest.is_empty() {
        if *expecting_comma {
            let Some(after_comma) = rest.strip_prefix(',') else {
                return Err("malformed-gatekeeper-config".to_owned());
            };
            *expecting_comma = false;
            rest = trim_toml_ws_start(after_comma);
            if rest.is_empty() {
                break;
            }
        }
        let item_end = if rest.starts_with('"') {
            let mut end = None;
            let mut escaped = false;
            for (idx, b) in rest.bytes().enumerate().skip(1) {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    end = Some(idx + 1);
                    break;
                }
            }
            end.ok_or_else(|| "malformed-gatekeeper-config".to_owned())?
        } else {
            rest.find(',').unwrap_or(rest.len())
        };
        let token = trim_toml_ws(&rest[..item_end]);
        out.push(validate_toml_scalar_token(token)?);
        rest = trim_toml_ws_start(&rest[item_end..]);
        if let Some(after_comma) = rest.strip_prefix(',') {
            *expecting_comma = false;
            rest = trim_toml_ws_start(after_comma);
        } else {
            *expecting_comma = true;
            if !rest.is_empty() {
                return Err("malformed-gatekeeper-config".to_owned());
            }
        }
    }
    Ok(())
}

/// Validate comma-separated scalar items inside a TOML array fragment while preserving
/// cross-line comma state in `expecting_comma`.
fn validate_toml_array_items(fragment: &str, expecting_comma: &mut bool) -> Result<(), String> {
    let mut scratch = Vec::new();
    parse_toml_array_scalars(fragment, expecting_comma, &mut scratch)
}

fn parse_toml_value(raw: &str, expecting_comma: &mut bool) -> Result<TomlScalar, String> {
    if let Some(after_open) = raw.strip_prefix('[') {
        *expecting_comma = false;
        if let Some(inner) = after_open.strip_suffix(']') {
            validate_toml_array_items(inner, expecting_comma)?;
            Ok(TomlScalar::ArrayComplete)
        } else {
            validate_toml_array_items(after_open, expecting_comma)?;
            Ok(TomlScalar::ArrayStart)
        }
    } else {
        validate_toml_scalar_token(raw)
    }
}

type ScopedTomlPath = Vec<(String, usize)>;

fn parse_table_path_segments(inner: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_quotes {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            current.push(ch);
        } else if ch == '.' {
            let key = parse_toml_key(trim_toml_ws(&current))?;
            parts.push(key);
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if in_quotes {
        return Err("malformed-gatekeeper-config".to_owned());
    }
    let key = parse_toml_key(trim_toml_ws(&current))?;
    parts.push(key);
    Ok(parts)
}

/// Parse and completely validate `governance/gatekeeper.toml`, extracting root-level
/// `gatekeeper_authority`, `minimum_independent_reviews`, `emergency_pre_merge_reviews`,
/// `emergency_sec_deadline_hours`, and `max_evidence_validity_hours`.
pub(crate) fn parse_gatekeeper_policy(gatekeeper_toml: &str) -> Result<GatekeeperPolicy, String> {
    let mut seen_keys: BTreeSet<(ScopedTomlPath, String)> = BTreeSet::new();
    let mut declared_tables: BTreeMap<ScopedTomlPath, bool> = BTreeMap::new();
    let mut declared_array_tables: BTreeMap<ScopedTomlPath, usize> = BTreeMap::new();
    let mut declared_scalar_paths: BTreeSet<ScopedTomlPath> = BTreeSet::new();
    let mut current_table: ScopedTomlPath = Vec::new();
    let mut in_array = false;
    let mut array_expecting_comma = false;
    let mut activation_enabled: Option<bool> = None;
    let mut authority: Option<String> = None;
    let mut expected_app_id: Option<u64> = None;
    let mut required_check_context: Option<String> = None;
    let mut allowed_ruleset_source_type: Option<String> = None;
    let mut minimum_independent_reviews: Option<u64> = None;
    let mut emergency_pre_merge_reviews: Option<u64> = None;
    let mut emergency_sec_deadline_hours: Option<u64> = None;
    let mut max_evidence_validity_hours: Option<u64> = None;

    for raw_line in gatekeeper_toml.lines() {
        let stripped_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = trim_toml_ws(strip_toml_comment(stripped_cr));
        if line.is_empty() {
            continue;
        }
        if in_array {
            if let Some(before_close) = line.strip_suffix(']') {
                validate_toml_array_items(before_close, &mut array_expecting_comma)?;
                in_array = false;
                array_expecting_comma = false;
            } else {
                validate_toml_array_items(line, &mut array_expecting_comma)?;
            }
            continue;
        }
        if line.starts_with('[') {
            let (is_array_table, raw_inner) = if let Some(inner) =
                line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
            {
                (true, trim_toml_ws(inner))
            } else if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                (false, trim_toml_ws(inner))
            } else {
                return Err("malformed-gatekeeper-config".to_owned());
            };
            let segments = parse_table_path_segments(raw_inner)?;
            let mut scoped: ScopedTomlPath = Vec::with_capacity(segments.len());
            for (idx_pos, seg) in segments.iter().enumerate() {
                let is_last = idx_pos + 1 == segments.len();
                let mut probe = scoped.clone();
                probe.push((seg.clone(), 0));
                if declared_scalar_paths.contains(&probe) {
                    return Err("malformed-gatekeeper-config".to_owned());
                }
                if is_last {
                    if is_array_table {
                        if declared_tables.contains_key(&probe) {
                            return Err("malformed-gatekeeper-config".to_owned());
                        }
                        let count = declared_array_tables.entry(probe).or_insert(0);
                        *count += 1;
                        scoped.push((seg.clone(), *count));
                    } else {
                        if declared_array_tables.contains_key(&probe) {
                            return Err("duplicate-gatekeeper-config-table".to_owned());
                        }
                        match declared_tables.get_mut(&probe) {
                            Some(explicit) if *explicit => {
                                return Err("duplicate-gatekeeper-config-table".to_owned());
                            }
                            Some(explicit) => {
                                *explicit = true;
                            }
                            None => {
                                declared_tables.insert(probe, true);
                            }
                        }
                        scoped.push((seg.clone(), 0));
                    }
                } else if let Some(&active_elem) = declared_array_tables.get(&probe) {
                    scoped.push((seg.clone(), active_elem));
                } else {
                    declared_tables.entry(probe).or_insert(false);
                    scoped.push((seg.clone(), 0));
                }
            }
            current_table = scoped;
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            return Err("malformed-gatekeeper-config".to_owned());
        };
        let key = parse_toml_key(trim_toml_ws(lhs))?;
        let mut full_path = current_table.clone();
        full_path.push((key.clone(), 0));
        if declared_tables.contains_key(&full_path)
            || declared_array_tables.contains_key(&full_path)
        {
            return Err("malformed-gatekeeper-config".to_owned());
        }
        if !seen_keys.insert((current_table.clone(), key.clone())) {
            return Err("duplicate-gatekeeper-config-key".to_owned());
        }
        declared_scalar_paths.insert(full_path);
        let val_raw = trim_toml_ws(rhs);
        let parsed_val = parse_toml_value(val_raw, &mut array_expecting_comma);
        if current_table.is_empty() {
            match key.as_str() {
                "activation_enabled" => match parsed_val {
                    Ok(TomlScalar::Bool(b)) => activation_enabled = Some(b),
                    _ => return Err("invalid-gatekeeper-activation-flag".to_owned()),
                },
                "gatekeeper_authority" => match parsed_val {
                    Ok(TomlScalar::Str(s)) if is_valid_authority_name(&s) => {
                        authority = Some(s);
                    }
                    _ => return Err("malformed-gatekeeper-authority".to_owned()),
                },
                "minimum_independent_reviews" => match parsed_val {
                    Ok(TomlScalar::Int(n)) if n >= 2 => {
                        minimum_independent_reviews = u64::try_from(n).ok();
                    }
                    _ => return Err("invalid-minimum-independent-reviews".to_owned()),
                },
                "emergency_pre_merge_reviews" => match parsed_val {
                    Ok(TomlScalar::Int(n)) if n >= 1 => {
                        emergency_pre_merge_reviews = u64::try_from(n).ok();
                    }
                    _ => return Err("invalid-emergency-pre-merge-reviews".to_owned()),
                },
                "emergency_sec_deadline_hours" => match parsed_val {
                    Ok(TomlScalar::Int(n)) if (1..=72).contains(&n) => {
                        emergency_sec_deadline_hours = u64::try_from(n).ok();
                    }
                    _ => return Err("invalid-emergency-sec-deadline-hours".to_owned()),
                },
                "max_evidence_validity_hours" => match parsed_val {
                    Ok(TomlScalar::Int(n)) if (1..=168).contains(&n) => {
                        max_evidence_validity_hours = u64::try_from(n).ok();
                    }
                    _ => return Err("invalid-max-evidence-validity-hours".to_owned()),
                },
                "schema_version" => match parsed_val {
                    Ok(TomlScalar::Int(1)) => {}
                    _ => return Err("malformed-gatekeeper-config".to_owned()),
                },
                "expected_app_id" => match parsed_val {
                    Ok(TomlScalar::Int(n)) if n > 0 => {
                        expected_app_id = u64::try_from(n).ok();
                    }
                    _ => return Err("malformed-gatekeeper-config".to_owned()),
                },
                "required_check_context" => match parsed_val {
                    Ok(TomlScalar::Str(s)) if !s.trim().is_empty() => {
                        required_check_context = Some(s);
                    }
                    _ => return Err("malformed-gatekeeper-config".to_owned()),
                },
                "allowed_ruleset_source_type" => match parsed_val {
                    Ok(TomlScalar::Str(s)) if !s.trim().is_empty() => {
                        allowed_ruleset_source_type = Some(s);
                    }
                    _ => return Err("malformed-gatekeeper-config".to_owned()),
                },
                _ => {
                    let _ = parsed_val?;
                    return Err("unknown-gatekeeper-config-key".to_owned());
                }
            }
        } else if matches!(parsed_val?, TomlScalar::ArrayStart) {
            in_array = true;
        }
    }

    if in_array {
        return Err("malformed-gatekeeper-config".to_owned());
    }

    let authority = authority.ok_or_else(|| "missing-or-empty-gatekeeper-authority".to_owned())?;
    let expected_app_id =
        expected_app_id.ok_or_else(|| "malformed-gatekeeper-config".to_owned())?;
    let required_check_context =
        required_check_context.ok_or_else(|| "malformed-gatekeeper-config".to_owned())?;
    let allowed_ruleset_source_type =
        allowed_ruleset_source_type.ok_or_else(|| "malformed-gatekeeper-config".to_owned())?;
    let minimum_independent_reviews = minimum_independent_reviews
        .ok_or_else(|| "missing-minimum-independent-reviews".to_owned())?;
    let emergency_pre_merge_reviews = emergency_pre_merge_reviews
        .filter(|&n| n < minimum_independent_reviews)
        .ok_or_else(|| "invalid-emergency-pre-merge-reviews".to_owned())?;
    let emergency_sec_deadline_hours = emergency_sec_deadline_hours
        .ok_or_else(|| "invalid-emergency-sec-deadline-hours".to_owned())?;
    let max_evidence_validity_hours = max_evidence_validity_hours
        .ok_or_else(|| "missing-max-evidence-validity-hours".to_owned())?;
    let activation_enabled =
        activation_enabled.ok_or_else(|| "invalid-gatekeeper-activation-flag".to_owned())?;
    Ok(GatekeeperPolicy {
        activation_enabled,
        authority,
        expected_app_id,
        required_check_context,
        allowed_ruleset_source_type,
        minimum_independent_reviews,
        emergency_pre_merge_reviews,
        emergency_sec_deadline_hours,
        max_evidence_validity_hours,
    })
}

/// Trusted reviewer/security-authorizer registry and contribution author/committer exclusion set
/// required to establish true reviewer and emergency-authorizer independence during authenticated
/// admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContributionIdentityContext<'a> {
    /// Registered reviewer identities sourced from `governance/identities.toml`.
    pub(crate) registered_reviewers: &'a BTreeSet<String>,
    /// Registered security-role authorizer identities sourced from `governance/identities.toml`.
    pub(crate) registered_security_authorizers: &'a BTreeSet<String>,
    /// Canonical-ID -> lowercase Git/GitHub identity aliases sourced from
    /// `governance/identities.toml` (`[reviewers.aliases]` / `[security_authorizers.aliases]`).
    pub(crate) identity_aliases: &'a BTreeMap<String, BTreeSet<String>>,
    /// Declared non-reviewer contributor identities sourced from
    /// `governance/identities.toml` (`[contributors].non_reviewers`).
    pub(crate) non_reviewer_contributors: &'a BTreeSet<String>,
    /// Author and committer identities excluded from counting toward independent review quorum
    /// or emergency security authorization.
    pub(crate) excluded_identities: &'a BTreeSet<String>,
}

impl ContributionIdentityContext<'_> {
    fn is_excluded(&self, canonical_id: &str) -> bool {
        let lower_id = canonical_id.to_ascii_lowercase();
        let excluded_has = |needle: &str| {
            self.excluded_identities
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(needle))
        };
        if excluded_has(&lower_id) {
            return true;
        }
        self.identity_aliases
            .get(canonical_id)
            .is_some_and(|aliases| aliases.iter().any(|alias| excluded_has(alias)))
    }

    fn is_mapped_contributor_identity(&self, observed: &str) -> bool {
        self.registered_reviewers
            .iter()
            .chain(self.registered_security_authorizers.iter())
            .any(|id| id.eq_ignore_ascii_case(observed))
            || self
                .identity_aliases
                .values()
                .any(|aliases| aliases.iter().any(|a| a.eq_ignore_ascii_case(observed)))
            || self
                .non_reviewer_contributors
                .iter()
                .any(|id| id.eq_ignore_ascii_case(observed))
    }
}

/// Validate the schema, mode, distinct commit-bound reviewer quorum, temporal validity window,
/// commit binding, and detached signature syntax of a gatekeeper evidence payload without
/// asserting cryptographic authenticity or binding `reviewer_id` values to a trusted registry.
///
/// For authenticated admission, callers MUST use [`validate_evidence_schema_with_identities`]
/// with registered identities from `governance/identities.toml` and excluded author/committer
/// identities before verifying cryptographic signatures.
pub(crate) fn validate_evidence_schema_for_policy(
    json: &str,
    policy: &GatekeeperPolicy,
    expected_commit: &str,
    as_of_unix: u64,
) -> Result<(), String> {
    validate_evidence_schema_inner(json, policy, expected_commit, as_of_unix, None)
}

/// Validate a gatekeeper evidence payload schema AND enforce reviewer registration and
/// author/committer independence against [`ContributionIdentityContext`].
pub(crate) fn validate_evidence_schema_with_identities(
    json: &str,
    policy: &GatekeeperPolicy,
    expected_commit: &str,
    as_of_unix: u64,
    identities: &ContributionIdentityContext<'_>,
) -> Result<(), String> {
    validate_evidence_schema_inner(json, policy, expected_commit, as_of_unix, Some(identities))
}

fn validate_evidence_schema_inner(
    json: &str,
    policy: &GatekeeperPolicy,
    expected_commit: &str,
    as_of_unix: u64,
    identities: Option<&ContributionIdentityContext<'_>>,
) -> Result<(), String> {
    if !is_valid_authority_name(&policy.authority) {
        return Err("missing-or-empty-gatekeeper-authority".to_owned());
    }
    if policy.minimum_independent_reviews < 2 {
        return Err("invalid-minimum-independent-reviews".to_owned());
    }
    if policy.emergency_pre_merge_reviews < 1
        || policy.emergency_pre_merge_reviews >= policy.minimum_independent_reviews
    {
        return Err("invalid-emergency-pre-merge-reviews".to_owned());
    }
    if !(1..=72).contains(&policy.emergency_sec_deadline_hours) {
        return Err("invalid-emergency-sec-deadline-hours".to_owned());
    }
    if !(1..=168).contains(&policy.max_evidence_validity_hours) {
        return Err("invalid-max-evidence-validity-hours".to_owned());
    }
    if expected_commit.len() != 40 || !expected_commit.bytes().all(is_lower_hex) {
        return Err("invalid-expected-commit-sha".to_owned());
    }
    let root = parse_json_strict(json).map_err(|_| "invalid-evidence-json".to_owned())?;
    let JsonValue::Object(map) = root else {
        return Err("invalid-evidence-json".to_owned());
    };

    match map.get("authority") {
        Some(JsonValue::String(authority)) if authority == &policy.authority => {}
        _ => return Err("untrusted-gatekeeper-authority".to_owned()),
    }

    match map.get("verdict") {
        Some(JsonValue::String(verdict)) if verdict == "PASS" => {}
        _ => return Err("evidence-verdict-not-pass".to_owned()),
    }

    let is_emergency = match map.get("review_mode") {
        Some(JsonValue::String(mode)) if mode == "standard" => false,
        Some(JsonValue::String(mode)) if mode == "emergency_sec" => true,
        _ => return Err("invalid-review-mode".to_owned()),
    };

    match map.get("commit_sha") {
        Some(JsonValue::String(sha)) if sha.len() == 40 && sha.bytes().all(is_lower_hex) => {
            if sha != expected_commit {
                return Err("commit-sha-mismatch".to_owned());
            }
        }
        _ => return Err("invalid-evidence-commit-sha".to_owned()),
    }

    let issued_at = match map.get("issued_at_unix") {
        Some(JsonValue::Number(JsonNumber::Uint(ts))) => *ts,
        _ => return Err("invalid-evidence-issued-at".to_owned()),
    };
    let expires_at = match map.get("expires_at_unix") {
        Some(JsonValue::Number(JsonNumber::Uint(ts))) => *ts,
        _ => return Err("invalid-evidence-expires-at".to_owned()),
    };
    if issued_at > as_of_unix {
        return Err("evidence-not-yet-valid".to_owned());
    }
    if as_of_unix >= expires_at {
        return Err("evidence-expired".to_owned());
    }
    let max_validity_secs = policy
        .max_evidence_validity_hours
        .checked_mul(3600)
        .ok_or_else(|| "invalid-max-evidence-validity-hours".to_owned())?;
    let max_expires_at = issued_at
        .checked_add(max_validity_secs)
        .ok_or_else(|| "evidence-validity-exceeds-policy".to_owned())?;
    if expires_at > max_expires_at {
        return Err("evidence-validity-exceeds-policy".to_owned());
    }

    match map.get("signature") {
        Some(JsonValue::String(sig)) if is_valid_signature_syntax(sig) => {}
        _ => return Err("unsigned-evidence-payload".to_owned()),
    }

    let Some(JsonValue::Array(reviews)) = map.get("reviews") else {
        return Err("insufficient-independent-reviews".to_owned());
    };
    let mut seen_reviewers = BTreeSet::new();
    let mut seen_digests = BTreeSet::new();
    for review in reviews {
        let JsonValue::Object(rev_map) = review else {
            return Err("invalid-review-attestation".to_owned());
        };
        let Some(JsonValue::String(reviewer_id)) = rev_map.get("reviewer_id") else {
            return Err("invalid-review-attestation".to_owned());
        };
        if !is_valid_reviewer_id(reviewer_id) {
            return Err("invalid-review-attestation".to_owned());
        }
        if let Some(ctx) = identities {
            if !ctx.registered_reviewers.contains(reviewer_id) {
                return Err("unregistered-reviewer-identity".to_owned());
            }
            if ctx.is_excluded(reviewer_id) {
                return Err("non-independent-reviewer-identity".to_owned());
            }
        }
        if !seen_reviewers.insert(reviewer_id.as_str()) {
            return Err("duplicate-independent-reviewer".to_owned());
        }
        match rev_map.get("verdict") {
            Some(JsonValue::String(v)) if v == "PASS" => {}
            _ => return Err("evidence-verdict-not-pass".to_owned()),
        }
        match rev_map.get("commit_sha") {
            Some(JsonValue::String(sha)) if sha == expected_commit => {}
            _ => return Err("commit-sha-mismatch".to_owned()),
        }
        match rev_map.get("attestation_digest") {
            Some(JsonValue::String(digest))
                if digest.len() == 64 && digest.bytes().all(is_lower_hex) =>
            {
                if !seen_digests.insert(digest.as_str()) {
                    return Err("duplicate-review-attestation-digest".to_owned());
                }
            }
            _ => return Err("invalid-review-attestation-digest".to_owned()),
        }
        if rev_map.len() != 4 {
            return Err("invalid-review-attestation".to_owned());
        }
    }

    let review_count = u64::try_from(seen_reviewers.len()).unwrap_or(0);
    let expected_field_count = if is_emergency {
        let Some(JsonValue::Object(sec_auth)) = map.get("security_authorization") else {
            return Err("missing-security-authorization".to_owned());
        };
        let Some(JsonValue::String(authorizer_id)) = sec_auth.get("authorizer_id") else {
            return Err("invalid-security-authorization".to_owned());
        };
        if !is_valid_reviewer_id(authorizer_id) {
            return Err("invalid-security-authorization".to_owned());
        }
        if seen_reviewers.contains(authorizer_id.as_str()) {
            return Err("non-independent-security-authorizer".to_owned());
        }
        if let Some(ctx) = identities {
            if !ctx.registered_security_authorizers.contains(authorizer_id) {
                if ctx.registered_reviewers.contains(authorizer_id) {
                    return Err("unauthorized-security-authorizer-role".to_owned());
                }
                return Err("unregistered-security-authorizer".to_owned());
            }
            if ctx.is_excluded(authorizer_id) {
                return Err("non-independent-security-authorizer".to_owned());
            }
        }
        match sec_auth.get("role") {
            Some(JsonValue::String(role)) if role == "security" => {}
            _ => return Err("invalid-security-authorization".to_owned()),
        }
        match sec_auth.get("commit_sha") {
            Some(JsonValue::String(sha)) if sha == expected_commit => {}
            _ => return Err("commit-sha-mismatch".to_owned()),
        }
        match sec_auth.get("signature") {
            Some(JsonValue::String(sig)) if is_valid_signature_syntax(sig) => {}
            _ => return Err("invalid-security-authorization".to_owned()),
        }
        let max_deadline = issued_at
            .checked_add(
                policy
                    .emergency_sec_deadline_hours
                    .checked_mul(3600)
                    .ok_or_else(|| "invalid-emergency-sec-deadline-hours".to_owned())?,
            )
            .ok_or_else(|| "invalid-emergency-followup-deadline".to_owned())?;
        let followup_deadline = match sec_auth.get("followup_deadline_unix") {
            Some(JsonValue::Number(JsonNumber::Uint(ts)))
                if *ts > issued_at && *ts <= max_deadline =>
            {
                *ts
            }
            _ => return Err("invalid-emergency-followup-deadline".to_owned()),
        };
        if sec_auth.len() != 5 {
            return Err("invalid-security-authorization".to_owned());
        }
        if review_count < policy.emergency_pre_merge_reviews {
            return Err("insufficient-independent-reviews".to_owned());
        }
        if review_count < policy.minimum_independent_reviews {
            if as_of_unix >= followup_deadline {
                return Err("emergency-followup-overdue".to_owned());
            }
            if expires_at > followup_deadline {
                return Err("emergency-partial-evidence-exceeds-deadline".to_owned());
            }
        }
        9
    } else {
        if review_count < policy.minimum_independent_reviews {
            return Err("insufficient-independent-reviews".to_owned());
        }
        8
    };

    if map.len() != expected_field_count {
        return Err("unexpected-evidence-fields".to_owned());
    }

    if let Some(ctx) = identities {
        for observed in ctx.excluded_identities {
            if !ctx.is_mapped_contributor_identity(observed) {
                return Err("unmapped-contributor-identity".to_owned());
            }
        }
    }

    Ok(())
}

/// Verify an evidence payload with cryptographic authentication and identity enforcement.
///
/// Always fails closed until `RFC-0002` provisions a vetted signature verifier backed by
/// pinned public keys from `governance/identities.toml`. Schema validation runs through
/// [`validate_evidence_schema_with_identities`] so reviewer registration and contribution
/// identity exclusion are enforced before any future authenticated admission.
pub(crate) fn verify_authenticated_evidence(
    json: &str,
    policy: &GatekeeperPolicy,
    expected_commit: &str,
    as_of_unix: u64,
    identities: &ContributionIdentityContext<'_>,
) -> Result<(), String> {
    validate_evidence_schema_with_identities(
        json,
        policy,
        expected_commit,
        as_of_unix,
        identities,
    )?;
    Err("blocked: cryptographic-signature-verifier-unprovisioned".to_owned())
}

const REQUIRED_ISOLATED_CONTRACTS_COMPILE_FAIL_DOCTESTS: &[(&str, &str, usize)] = &[
    (
        "crates/munio-contracts/src/ports.rs",
        "ports::AssertedAnchorCheckpoint",
        1,
    ),
    (
        "crates/munio-contracts/src/ports.rs",
        "ports::AnchorAckRecord",
        2,
    ),
    (
        "crates/munio-contracts/src/ports.rs",
        "ports::AnchorAckState",
        1,
    ),
    (
        "crates/munio-contracts/src/protection.rs",
        "protection::AssertedCustodySeal",
        4,
    ),
];

fn parse_doctest_summary_count(field: &str, label: &str) -> Option<usize> {
    field
        .trim()
        .strip_suffix(label)?
        .trim()
        .parse::<usize>()
        .ok()
}

/// Verify `cargo test -p munio-contracts --doc --locked` stdout, ensuring isolated feature-gated
/// `compile_fail` doctests (which workspace feature unification disables) actually executed and
/// passed with zero failures, zero ignored tests, and zero filtered-out tests.
pub(crate) fn verify_contracts_isolated_doctest_output(stdout: &str) -> Result<(), String> {
    let mut compile_fail_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut total_passed: usize = 0;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("test result: ") {
            let Some(stats) = rest.strip_prefix("ok. ") else {
                return Err(format!(
                    "isolated munio-contracts doctest summary did not succeed: `{line}`"
                ));
            };
            let parts: Vec<&str> = stats.split(';').collect();
            let (Some(passed), Some(failed), Some(ignored), Some(filtered)) = (
                parts
                    .first()
                    .and_then(|s| parse_doctest_summary_count(s, " passed")),
                parts
                    .get(1)
                    .and_then(|s| parse_doctest_summary_count(s, " failed")),
                parts
                    .get(2)
                    .and_then(|s| parse_doctest_summary_count(s, " ignored")),
                parts
                    .get(4)
                    .and_then(|s| parse_doctest_summary_count(s, " filtered out")),
            ) else {
                return Err(format!(
                    "malformed isolated munio-contracts doctest summary: `{line}`"
                ));
            };
            if failed != 0 || ignored != 0 || filtered != 0 {
                return Err(format!(
                    "isolated munio-contracts doctests reported non-zero failed/ignored/filtered counts: `{line}`"
                ));
            }
            total_passed = total_passed.saturating_add(passed);
            continue;
        }

        if let Some(body) = line.strip_prefix("test ") {
            let Some(test_name) = body.strip_suffix(" ... ok") else {
                return Err(format!(
                    "isolated munio-contracts doctest did not pass: `{line}`"
                ));
            };
            let Some(compile_fail_name) = test_name.strip_suffix(" - compile fail") else {
                continue;
            };
            let Some((raw_path, item_and_line)) = compile_fail_name.split_once(" - ") else {
                return Err(format!(
                    "malformed isolated munio-contracts compile_fail doctest line: `{line}`"
                ));
            };
            let Some((item, line_part)) = item_and_line.rsplit_once(" (line ") else {
                return Err(format!(
                    "malformed isolated munio-contracts compile_fail doctest line: `{line}`"
                ));
            };
            let Some(digits) = line_part.strip_suffix(')') else {
                return Err(format!(
                    "malformed isolated munio-contracts compile_fail doctest line: `{line}`"
                ));
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "malformed isolated munio-contracts compile_fail doctest line: `{line}`"
                ));
            }
            let normalized_path = raw_path.replace('\\', "/");
            let entry = compile_fail_counts
                .entry((normalized_path, item.to_owned()))
                .or_insert(0);
            *entry += 1;
        }
    }

    if total_passed == 0 {
        return Err(
            "isolated munio-contracts doctest output contained no passing test summary".to_owned(),
        );
    }

    for &(req_path, req_item, min_count) in REQUIRED_ISOLATED_CONTRACTS_COMPILE_FAIL_DOCTESTS {
        let observed = compile_fail_counts
            .get(&(req_path.to_owned(), req_item.to_owned()))
            .copied()
            .unwrap_or(0);
        if observed < min_count {
            return Err(format!(
                "isolated munio-contracts doctests ran only {observed} compile_fail test(s) for `{req_path}` `{req_item}` (expected at least {min_count}; verify feature gates were not unified on)"
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const SAMPLE_SIG: &str =
        "sig:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SAMPLE_ISSUED: u64 = 1_700_000_000;
    const SAMPLE_NOW: u64 = 1_700_000_500;
    const SAMPLE_EXPIRES: u64 = 1_700_001_000;

    const SAMPLE_AUTHORITY: &str = "munio-gatekeeper";
    const SAMPLE_DIGEST_A: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SAMPLE_DIGEST_B: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sample_policy() -> GatekeeperPolicy {
        GatekeeperPolicy {
            activation_enabled: false,
            authority: SAMPLE_AUTHORITY.to_owned(),
            expected_app_id: 5_978_459,
            required_check_context: "munio/gatekeeper".to_owned(),
            allowed_ruleset_source_type: "Repository".to_owned(),
            minimum_independent_reviews: 2,
            emergency_pre_merge_reviews: 1,
            emergency_sec_deadline_hours: 72,
            max_evidence_validity_hours: 24,
        }
    }

    fn sample_reviews(sha: &str) -> String {
        format!(
            r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}},{{"reviewer_id":"rev-02","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_B}"}}]"#
        )
    }

    fn sample_single_review(sha: &str) -> String {
        format!(
            r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
        )
    }

    fn sample_standard_payload(
        auth: &str,
        verdict: &str,
        sha: &str,
        issued: u64,
        expires: u64,
        sig: &str,
        reviews: &str,
    ) -> String {
        format!(
            r#"{{"authority":"{auth}","verdict":"{verdict}","review_mode":"standard","reviews":{reviews},"commit_sha":"{sha}","issued_at_unix":{issued},"expires_at_unix":{expires},"signature":"{sig}"}}"#
        )
    }

    fn validate_evidence_schema(json: &str) -> Result<(), String> {
        validate_evidence_schema_for_policy(json, &sample_policy(), SAMPLE_SHA, SAMPLE_NOW)
    }

    #[test]
    fn bootstrap_tree_digest_requires_64_lowercase_hex_chars() {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(validate_bootstrap_tree_digest(valid), Ok(()));
        assert_eq!(
            validate_bootstrap_tree_digest("0123456789abcdef"),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
        let uppercase = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bootstrap_tree_digest(uppercase),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
        let non_hex = "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bootstrap_tree_digest(non_hex),
            Err("invalid-bootstrap-tree-digest".to_owned())
        );
    }

    #[test]
    fn evidence_schema_enforces_authority_quorum_emergency_mode_window_signature_and_fail_closed() {
        let sha = SAMPLE_SHA;
        let other_sha = "fedcba9876543210fedcba9876543210fedcba98";
        let sig = SAMPLE_SIG;
        let auth = SAMPLE_AUTHORITY;
        let policy = sample_policy();
        let reviews = sample_reviews(sha);
        let single_review = sample_single_review(sha);

        let valid_ok = sample_standard_payload(
            auth,
            "PASS",
            sha,
            SAMPLE_ISSUED,
            SAMPLE_EXPIRES,
            sig,
            &reviews,
        );
        let boundary_ok =
            sample_standard_payload(auth, "PASS", sha, SAMPLE_NOW, SAMPLE_NOW + 1, sig, &reviews);
        assert_eq!(validate_evidence_schema(&valid_ok), Ok(()));
        assert_eq!(validate_evidence_schema(&boundary_ok), Ok(()));

        // Authenticated verification enforces identity registration & exclusion and always
        // fails closed until RFC-0002 provisions signature verification.
        let registered_reviewers = BTreeSet::from(["rev_01".to_owned(), "rev-02".to_owned()]);
        let partial_reviewers = BTreeSet::from(["rev_01".to_owned()]);
        let registered_sec = BTreeSet::from(["sec-lead".to_owned()]);
        let excluded_author = BTreeSet::from(["pr-author".to_owned()]);
        let non_reviewer_contributors = BTreeSet::from(["pr-author".to_owned()]);
        let excluded_empty = BTreeSet::new();
        let excluded_self = BTreeSet::from(["rev-02".to_owned()]);
        let empty_aliases = BTreeMap::new();
        let identities = ContributionIdentityContext {
            registered_reviewers: &registered_reviewers,
            registered_security_authorizers: &registered_sec,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &non_reviewer_contributors,
            excluded_identities: &excluded_author,
        };
        assert_eq!(
            verify_authenticated_evidence(&valid_ok, &policy, sha, SAMPLE_NOW, &identities),
            Err("blocked: cryptographic-signature-verifier-unprovisioned".to_owned())
        );
        assert_eq!(
            verify_authenticated_evidence("{}", &policy, sha, SAMPLE_NOW, &identities),
            Err("untrusted-gatekeeper-authority".to_owned())
        );
        let unregistered_ctx = ContributionIdentityContext {
            registered_reviewers: &partial_reviewers,
            registered_security_authorizers: &registered_sec,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &excluded_empty,
            excluded_identities: &excluded_empty,
        };
        assert_eq!(
            verify_authenticated_evidence(&valid_ok, &policy, sha, SAMPLE_NOW, &unregistered_ctx),
            Err("unregistered-reviewer-identity".to_owned())
        );
        let excluded_ctx = ContributionIdentityContext {
            registered_reviewers: &registered_reviewers,
            registered_security_authorizers: &registered_sec,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &excluded_empty,
            excluded_identities: &excluded_self,
        };
        assert_eq!(
            verify_authenticated_evidence(&valid_ok, &policy, sha, SAMPLE_NOW, &excluded_ctx),
            Err("non-independent-reviewer-identity".to_owned())
        );
        // Unmapped contributor identity (neither a registered reviewer/authorizer nor declared
        // in `[contributors].non_reviewers`) must fail closed.
        let unmapped_ctx = ContributionIdentityContext {
            registered_reviewers: &registered_reviewers,
            registered_security_authorizers: &registered_sec,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &excluded_empty,
            excluded_identities: &excluded_author,
        };
        assert_eq!(
            verify_authenticated_evidence(&valid_ok, &policy, sha, SAMPLE_NOW, &unmapped_ctx),
            Err("unmapped-contributor-identity".to_owned())
        );

        // EMERGENCY-SEC mode: 1 review + valid security_authorization within 72h deadline passes schema.
        let max_deadline = SAMPLE_ISSUED + 72 * 3600;
        let emergency_ok = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(validate_evidence_schema(&emergency_ok), Ok(()));

        // Emergency mode missing security_authorization, missing/bad authorizer_id, wrong role,
        // bad commit, bad sig, bad deadline, extra field.
        let emergency_no_auth = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_no_auth),
            Err("missing-security-authorization".to_owned())
        );
        let emergency_missing_authorizer = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_missing_authorizer),
            Err("invalid-security-authorization".to_owned())
        );
        let emergency_bad_authorizer = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"bad id!","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_bad_authorizer),
            Err("invalid-security-authorization".to_owned())
        );
        let emergency_reviewer_as_authorizer = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"rev_01","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_reviewer_as_authorizer),
            Err("non-independent-security-authorizer".to_owned())
        );
        let emergency_bad_role = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"lead","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_bad_role),
            Err("invalid-security-authorization".to_owned())
        );
        let emergency_bad_commit = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{other_sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_bad_commit),
            Err("commit-sha-mismatch".to_owned())
        );
        let emergency_bad_sig = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"bad","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_bad_sig),
            Err("invalid-security-authorization".to_owned())
        );
        let emergency_deadline_too_late = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{}}}}}"#,
            max_deadline + 1
        );
        assert_eq!(
            validate_evidence_schema(&emergency_deadline_too_late),
            Err("invalid-emergency-followup-deadline".to_owned())
        );
        let emergency_deadline_not_after = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{SAMPLE_ISSUED}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_deadline_not_after),
            Err("invalid-emergency-followup-deadline".to_owned())
        );
        let emergency_extra_sec_field = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline},"extra":1}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_extra_sec_field),
            Err("invalid-security-authorization".to_owned())
        );
        let emergency_zero_reviews = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"emergency_sec","reviews":[],"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{sha}","signature":"{sig}","followup_deadline_unix":{max_deadline}}}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&emergency_zero_reviews),
            Err("insufficient-independent-reviews".to_owned())
        );

        // Standard mode errors.
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                "unknown",
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &reviews
            )),
            Err("untrusted-gatekeeper-authority".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "FAIL",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &reviews
            )),
            Err("evidence-verdict-not-pass".to_owned())
        );
        let bad_mode = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"bypass","reviews":{reviews},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&bad_mode),
            Err("invalid-review-mode".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &single_review
            )),
            Err("insufficient-independent-reviews".to_owned())
        );

        // Duplicate reviewer_id, invalid reviewer_id, non-PASS review, mismatched review commit, bad digest, extra review field, non-object review.
        let dup_reviews = format!(
            r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}},{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_B}"}}]"#
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &dup_reviews
            )),
            Err("duplicate-independent-reviewer".to_owned())
        );
        for (bad_rev, expected_err) in [
            (r#"[123]"#.to_owned(), "invalid-review-attestation"),
            (
                format!(
                    r#"[{{"reviewer_id":123,"verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
                ),
                "invalid-review-attestation",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"ab","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
                ),
                "invalid-review-attestation",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"REV_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
                ),
                "invalid-review-attestation",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"rev_01","verdict":"FAIL","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
                ),
                "evidence-verdict-not-pass",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{other_sha}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
                ),
                "commit-sha-mismatch",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"short"}}]"#
                ),
                "invalid-review-attestation-digest",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"g{}"}}]"#,
                    "a".repeat(63)
                ),
                "invalid-review-attestation-digest",
            ),
            (
                format!(
                    r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{sha}","attestation_digest":"{SAMPLE_DIGEST_A}","extra":1}}]"#
                ),
                "invalid-review-attestation",
            ),
        ] {
            assert_eq!(
                validate_evidence_schema(&sample_standard_payload(
                    auth,
                    "PASS",
                    sha,
                    SAMPLE_ISSUED,
                    SAMPLE_EXPIRES,
                    sig,
                    &bad_rev
                )),
                Err(expected_err.to_owned())
            );
        }

        // Commit, window, signature, and JSON structure errors.
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                "short",
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &reviews
            )),
            Err("invalid-evidence-commit-sha".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                "g123456789abcdef0123456789abcdef01234567",
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &reviews
            )),
            Err("invalid-evidence-commit-sha".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                other_sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                sig,
                &reviews
            )),
            Err("commit-sha-mismatch".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_NOW + 1,
                SAMPLE_EXPIRES,
                sig,
                &reviews
            )),
            Err("evidence-not-yet-valid".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_NOW,
                sig,
                &reviews
            )),
            Err("evidence-expired".to_owned())
        );
        let missing_issued = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"standard","reviews":{reviews},"commit_sha":"{sha}","expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_issued),
            Err("invalid-evidence-issued-at".to_owned())
        );
        let missing_expires = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"standard","reviews":{reviews},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_expires),
            Err("invalid-evidence-expires-at".to_owned())
        );
        let missing_sig = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"standard","reviews":{reviews},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_sig),
            Err("unsigned-evidence-payload".to_owned())
        );
        let short_sig = format!("sig:v1:{}", "a".repeat(63));
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                &short_sig,
                &reviews
            )),
            Err("unsigned-evidence-payload".to_owned())
        );
        let non_hex_sig = format!("sig:v1:g{}", "a".repeat(63));
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                &non_hex_sig,
                &reviews
            )),
            Err("unsigned-evidence-payload".to_owned())
        );
        let bad_prefix_sig = format!("raw:{}", "a".repeat(64));
        assert_eq!(
            validate_evidence_schema(&sample_standard_payload(
                auth,
                "PASS",
                sha,
                SAMPLE_ISSUED,
                SAMPLE_EXPIRES,
                &bad_prefix_sig,
                &reviews
            )),
            Err("unsigned-evidence-payload".to_owned())
        );
        let missing_reviews = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"standard","commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_reviews),
            Err("insufficient-independent-reviews".to_owned())
        );
        assert_eq!(
            validate_evidence_schema("{}"),
            Err("untrusted-gatekeeper-authority".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(r#"{"authority":"munio-gatekeeper","verdict":}"#),
            Err("invalid-evidence-json".to_owned())
        );
        assert_eq!(
            validate_evidence_schema("[]"),
            Err("invalid-evidence-json".to_owned())
        );
        let duplicate_key = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","verdict":"FAIL","review_mode":"standard","reviews":{reviews},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&duplicate_key),
            Err("invalid-evidence-json".to_owned())
        );
        let extra_field = format!(
            r#"{{"authority":"{auth}","verdict":"PASS","review_mode":"standard","reviews":{reviews},"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","extra":1}}"#
        );
        assert_eq!(
            validate_evidence_schema(&extra_field),
            Err("unexpected-evidence-fields".to_owned())
        );
    }

    const SAMPLE_GATES: &str = r#"
[coverage.xtask_decisions]
paths = ["xtask/src/policy.rs", "xtask/src/evidence.rs"]
minimum_line_percent_per_file = 95
maximum_surviving_viable_non_equivalent_mutants_per_file = 0

[coverage.xtask_glue]
paths = ["xtask/src/quality.rs"]
numeric_floor = "none"
mutation_requirement = "none"

[coverage.core_decisions]
paths = [
    "crates/munio-contracts/src/ids.rs",
    "crates/munio-kernel/src/trust.rs",
    "xtask/src/evidence.rs",
]
minimum_line_percent_per_file = 95
maximum_surviving_viable_non_equivalent_mutants_per_file = 0

[coverage.cli_surface]
paths = ["crates/munio-cli/src/lib.rs"]
minimum_line_percent_per_file = 90
mutation_requirement = "none"
"#;

    fn make_segments_json(count: u64, covered: u64) -> String {
        let mut segs = Vec::new();
        for line in 1..=count {
            let hits = u64::from(line <= covered);
            segs.push(format!("[{line},1,{hits},true,true,false]"));
            segs.push(format!("[{line},10,0,false,false,false]"));
        }
        format!("[{}]", segs.join(","))
    }

    fn make_prod_source(lines: u64) -> String {
        let mut out = String::new();
        for i in 1..=lines {
            out.push_str(&format!("fn line_{i}() {{ let _ = {i}; }}\n"));
        }
        out
    }

    fn make_report(entries: &[(&str, u64, u64)]) -> (String, BTreeMap<String, String>) {
        let mut sources = BTreeMap::new();
        let files: Vec<String> = entries
            .iter()
            .map(|(path, count, covered)| {
                sources.insert((*path).to_owned(), make_prod_source((*count).max(1)));
                let segments = make_segments_json(*count, *covered);
                format!(
                    r#"{{"filename":"/repo/{path}","segments":{segments},"summary":{{"lines":{{"count":{count},"covered":{covered},"percent":0.0}}}}}}"#
                )
            })
            .collect();
        (
            format!(r#"{{"data":[{{"files":[{}]}}]}}"#, files.join(",")),
            sources,
        )
    }

    #[test]
    fn per_file_coverage_and_mutation_scope_decisions_fail_closed() {
        let targets = mutation_target_paths(SAMPLE_GATES);
        assert_eq!(
            targets,
            Ok(vec![
                "xtask/src/policy.rs".to_owned(),
                "xtask/src/evidence.rs".to_owned(),
                "crates/munio-contracts/src/ids.rs".to_owned(),
                "crates/munio-kernel/src/trust.rs".to_owned(),
            ])
        );
        let no_mutants_gates =
            "[coverage.cli_surface]\npaths = [\"a.rs\"]\nminimum_line_percent_per_file = 90\n";
        assert!(mutation_target_paths(no_mutants_gates).is_err());
        assert!(parse_coverage_rules("[gates.other]\nfoo = 1\n").is_err());
        assert!(
            parse_coverage_rules("[coverage.bad]\nminimum_line_percent_per_file = 95\n").is_err()
        );
        assert!(parse_coverage_rules("[coverage.bad]\npaths = [\"a.rs\"]\n").is_err());
        assert!(
            parse_coverage_rules(
                "[coverage.bad]\npaths = [\"a.rs\"]\nminimum_line_percent_per_file = nope\n"
            )
            .is_err()
        );
        assert!(
            parse_coverage_rules(
                "[coverage.bad]\npaths = \"a.rs\"]\nminimum_line_percent_per_file = 95\n"
            )
            .is_err()
        );
        assert!(
            parse_coverage_rules(
                "[coverage.bad]\nminimum_line_percent_per_file = 95\npaths = [\n  \"a.rs\",\n"
            )
            .is_err()
        );
        assert!(
            parse_coverage_rules(
                "[coverage.bad]\nminimum_line_percent_per_file = 95\npaths = [\n  \"a.rs\",\n[coverage.next]\npaths = [\"b.rs\"]\nminimum_line_percent_per_file = 95\n"
            )
            .is_err()
        );

        let (passing, passing_sources) = make_report(&[
            ("xtask/src/policy.rs", 100, 95),
            ("xtask/src/evidence.rs", 100, 96),
            ("crates/munio-contracts/src/ids.rs", 200, 195),
            ("crates/munio-kernel/src/trust.rs", 100, 95),
            ("crates/munio-cli/src/lib.rs", 100, 90),
        ]);
        assert_eq!(
            verify_llvm_cov_json(SAMPLE_GATES, &passing, &passing_sources),
            Ok(())
        );

        // Aggregate core coverage > 95%, yet trust.rs is 94% (< 95%): must fail.
        let (hidden_core_regression, hidden_sources) = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 900, 900),
            ("crates/munio-kernel/src/trust.rs", 100, 94),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        let core_err = verify_llvm_cov_json(SAMPLE_GATES, &hidden_core_regression, &hidden_sources);
        assert!(core_err.is_err());
        if let Err(msg) = core_err {
            assert!(msg.contains("crates/munio-kernel/src/trust.rs"));
            assert!(msg.contains("94.0%"));
        }

        // Core files are 100%, yet CLI is 89% (< 90%): must fail.
        let (cli_regression, cli_sources) = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
            ("crates/munio-cli/src/lib.rs", 100, 89),
        ]);
        let cli_err = verify_llvm_cov_json(SAMPLE_GATES, &cli_regression, &cli_sources);
        assert!(cli_err.is_err());
        if let Err(msg) = cli_err {
            assert!(msg.contains("crates/munio-cli/src/lib.rs"));
            assert!(msg.contains("89.0%"));
        }

        // Zero-line file or missing file or malformed JSON must fail closed.
        let (zero_lines, zero_sources) = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 0, 0),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        assert!(verify_llvm_cov_json(SAMPLE_GATES, &zero_lines, &zero_sources).is_err());

        let (missing_cli, missing_sources) = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
        ]);
        let missing_err = verify_llvm_cov_json(SAMPLE_GATES, &missing_cli, &missing_sources);
        assert!(missing_err.is_err());
        if let Err(msg) = missing_err {
            assert!(msg.contains("missing from llvm-cov report"));
        }

        for bad_json in [
            "{}",
            r#"{"data":[]}"#,
            r#"{"data":[{}]}"#,
            r#"{"data":[{"files":[]}]}"#,
            r#"{"data":[{"files":[123]}]}"#,
            r#"{"data":[{"files":[{"filename":""}]}]}"#,
            r#"{"data":[{"files":[{"filename":123}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs"}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":123}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":10,"covered":11}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":10.0,"covered":10}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":1e2,"covered":95}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":100,"covered":95.5}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":-1,"covered":0}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":01,"covered":0}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":99999999999999999999999,"covered":0}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":100,"count":100,"covered":95}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[123],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,true]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[0,1,1,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,0,1,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[2,1,1,true,true,false],[1,1,1,true,true,false]],"summary":{"lines":{"count":2,"covered":2}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":2,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,0,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,"bad",true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,"bad",true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]} trailing"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":1,"covered":1}}},{"filename":"a.rs","segments":[[1,1,1,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#,
        ] {
            assert!(
                verify_llvm_cov_json(SAMPLE_GATES, bad_json, &passing_sources).is_err(),
                "expected rejection for: {bad_json}"
            );
        }

        // Truncated valid report must be rejected (no partial-prefix acceptance).
        let truncated = &passing[..passing.len().saturating_sub(2)];
        assert!(verify_llvm_cov_json(SAMPLE_GATES, truncated, &passing_sources).is_err());

        // Ambiguous suffix match across two roots must fail closed.
        let (ambiguous, amb_sources) = make_report(&[
            ("a/xtask/src/policy.rs", 100, 100),
            ("b/xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        let amb_err = verify_llvm_cov_json(SAMPLE_GATES, &ambiguous, &amb_sources);
        assert!(amb_err.is_err());
        if let Err(msg) = amb_err {
            assert!(msg.contains("ambiguous"));
        }

        // Escaped Windows paths, forward-slash escapes, and \uXXXX filename escapes decode cleanly.
        let segs_96 = make_segments_json(100, 96);
        let segs_195 = make_segments_json(200, 195);
        let segs_95 = make_segments_json(100, 95);
        let segs_90 = make_segments_json(100, 90);
        let escaped_report = format!(
            r#"{{
                "data": [{{
                    "files": [
                        {{"filename": "C:\\repo\\xtask\\src\\\u0070olicy.rs", "segments": {segs_96}, "summary": {{"lines": {{"count": 100, "covered": 96, "percent": 96.0}}, "meta": [true, false, null, -1.5e+2, 1E-2, {{}}, []]}}}},
                        {{"filename": "\/repo\/xtask\/src\/evidence.rs", "segments": {segs_96}, "summary": {{"lines": {{"count": 100, "covered": 96, "percent": 96.0}}}}}},
                        {{"filename": "/repo/crates/munio-contracts/src/ids.rs", "segments": {segs_195}, "summary": {{"lines": {{"count": 200, "covered": 195, "percent": 97.5}}}}}},
                        {{"filename": "/repo/crates/munio-kernel/src/trust.rs", "segments": {segs_95}, "summary": {{"lines": {{"count": 100, "covered": 95, "percent": 95.0}}}}}},
                        {{"filename": "/repo/crates/munio-cli/src/lib.rs", "segments": {segs_90}, "summary": {{"lines": {{"count": 100, "covered": 90, "percent": 90.0}}}}}}
                    ]
                }}]
            }}"#
        );
        assert_eq!(
            verify_llvm_cov_json(SAMPLE_GATES, &escaped_report, &passing_sources),
            Ok(())
        );
    }

    #[test]
    fn production_only_coverage_excludes_only_provably_test_only_code_and_fails_closed() {
        let gates = "[coverage.core]\npaths = [\"crates/demo/src/lib.rs\"]\nminimum_line_percent_per_file = 95\n";

        // 20 production lines (16 covered = 80.0%) padded by 60 covered `#[cfg(test)]` lines
        // (overall 76/80 = 95.0%): production-only enforcement must reject at 80.0%.
        let mut padded_src = String::new();
        for i in 1..=20 {
            padded_src.push_str(&format!("pub fn p{i}() -> u32 {{ {i} }}\n"));
        }
        padded_src.push_str("#[cfg(test)]\nmod tests {\n");
        for i in 1..=57 {
            padded_src.push_str(&format!("    fn t{i}() -> u32 {{ {i} }}\n"));
        }
        padded_src.push_str("}\n");

        let mut segs = Vec::new();
        for line in 1..=20u64 {
            let hits = u64::from(line <= 16);
            segs.push(format!("[{line},1,{hits},true,true,false]"));
            segs.push(format!("[{line},30,0,false,false,false]"));
        }
        for line in 23..=79u64 {
            segs.push(format!("[{line},1,1,true,true,false]"));
            segs.push(format!("[{line},30,0,false,false,false]"));
        }
        let padded_json = format!(
            r#"{{"data":[{{"files":[{{"filename":"/repo/crates/demo/src/lib.rs","segments":[{}],"summary":{{"lines":{{"count":77,"covered":73,"percent":94.8}}}}}}]}}]}}"#,
            segs.join(",")
        );
        let mut sources = BTreeMap::new();
        sources.insert("crates/demo/src/lib.rs".to_owned(), padded_src.clone());
        let err = verify_llvm_cov_json(gates, &padded_json, &sources);
        assert!(
            matches!(err, Err(ref msg) if msg.contains("80.0%") && msg.contains("16/20")),
            "expected 80.0% production failure, got {err:?}"
        );

        // Conversely, 19/20 production lines covered (95.0%) with uncovered test-only lines passes.
        let mut pass_segs = Vec::new();
        for line in 1..=20u64 {
            let hits = u64::from(line <= 19);
            pass_segs.push(format!("[{line},1,{hits},true,true,false]"));
            pass_segs.push(format!("[{line},30,0,false,false,false]"));
        }
        for line in 23..=79u64 {
            pass_segs.push(format!("[{line},1,0,true,true,false]"));
            pass_segs.push(format!("[{line},30,0,false,false,false]"));
        }
        let pass_json = format!(
            r#"{{"data":[{{"files":[{{"filename":"/repo/crates/demo/src/lib.rs","segments":[{}],"summary":{{"lines":{{"count":77,"covered":19,"percent":24.6}}}}}}]}}]}}"#,
            pass_segs.join(",")
        );
        assert_eq!(verify_llvm_cov_json(gates, &pass_json, &sources), Ok(()));

        // Comprehensive Rust syntax classification:
        // - Test-only constructs excluded (`#[cfg(test)]`, `#[cfg(all(test, unix))]`,
        //   `#[cfg(not(not(test)))]`, `#[cfg(any(test, all(test, unix)))]`, `#![cfg(test)]`,
        //   `#[test]`, inline `#[cfg(test)] { ... }`, `#[cfg(test)] const`, `#[cfg(test)] extern`,
        //   struct field, `if/else`, macro item).
        // - Platform-mixed and production constructs NEVER excluded (`#[cfg(any(unix, test))]`,
        //   `#[cfg(any(not(unix), test))]`, `#[cfg(not(test))]`, `#[cfg_attr(unix, allow(dead_code))]`,
        //   mixed prod+test line, `macro_rules!` containing `#[cfg($x:meta)]`).
        let rich_src = concat!(
            "// line 1 comment with #[cfg(test)]\n",
            "/* outer /* nested #[cfg(test)] */ end */\n",
            "pub fn prod<'a>(s: &'a str) -> usize {\n",
            "    let _ = r#\"#[cfg(test)]\"#;\n",
            "    let _ = br\"raw\" ; let _ = cr\"cstr\" ; let _ = b'\\''; let _ = '\\''; let _ = 'a';\n",
            "    let r#match = \"escaped \\\"quote\\\"\";\n",
            "    #[cfg(test)]\n",
            "    {\n",
            "        let _t = 1;\n",
            "    }\n",
            "    let x = 1; #[cfg(test)] { let _mixed = x; }\n",
            "    #[cfg(test)]\n",
            "    if x > 0 {\n",
            "        let _a = 1;\n",
            "    } else {\n",
            "        let _b = 2;\n",
            "    }\n",
            "    s.len() + r#match.len()\n",
            "}\n",
            "pub struct S {\n",
            "    pub prod_field: u32,\n",
            "    #[cfg(test)]\n",
            "    test_field: u32,\n",
            "}\n",
            "#[cfg(any(unix, test))]\n",
            "pub fn unix_or_test() -> u32 { 1 }\n",
            "#[cfg(any(not(unix), test))]\n",
            "pub fn non_unix_or_test() -> u32 { 2 }\n",
            "#[cfg(not(test))]\n",
            "pub fn prod_only() -> u32 { 3 }\n",
            "#[cfg_attr(not(feature = \"x\"), doc = \"ok\")]\n",
            "pub fn with_doc_cfg_attr() -> u32 { 4 }\n",
            "macro_rules! gen_cfg { ($p:meta) => { #[cfg($p)] fn m() {} }; }\n",
            "#[cfg(all(test, unix))]\n",
            "pub(crate) const fn helper_all_test_unix() -> u32 { 5 }\n",
            "#[cfg(not(not(test)))]\n",
            "const TEST_CONST: usize = { 1 };\n",
            "#[cfg(any(test, all(test, feature = \"x\")))]\n",
            "extern \"C\" {\n",
            "    fn ext_sym();\n",
            "}\n",
            "#[test]\n",
            "fn standalone_test() {\n",
            "    assert_eq!(1, 1);\n",
            "}\n",
            "mod inner_attr_mod {\n",
            "    #![cfg(test)]\n",
            "    fn inside_inner_attr() -> u32 { 9 }\n",
            "}\n",
            "#[cfg(test)]\n",
            "some_macro! {\n",
            "    fn mac() {}\n",
            "}\n",
        );
        let classified = classify_test_only_rust_lines(rich_src, "rich.rs");
        assert!(
            classified.is_ok(),
            "rich source must classify: {classified:?}"
        );
        if let Ok((total_lines, test_only)) = classified {
            assert_eq!(total_lines, rich_src.lines().count());
            // Test-only lines must be excluded.
            for expected_test_line in [
                7, 8, 9, 10, // inline #[cfg(test)] { ... }
                12, 13, 14, 15, 16, 17, // #[cfg(test)] if/else
                22, 23, // #[cfg(test)] test_field: u32,
                34, 35, // #[cfg(all(test, unix))] const fn
                36, 37, // #[cfg(not(not(test)))] const TEST_CONST
                38, 39, 40, 41, // #[cfg(any(test, all(test, feature = "x")))] extern "C"
                42, 43, 44, 45, // #[test] fn standalone_test
                47, 48, // inside #![cfg(test)] module
                50, 51, 52, 53, // #[cfg(test)] some_macro! { ... }
            ] {
                assert!(
                    test_only.contains(&expected_test_line),
                    "expected line {expected_test_line} to be classified TestOnly"
                );
            }
            // Production, mixed, and platform-mixed lines must NEVER be excluded.
            for expected_prod_line in [3, 4, 5, 6, 11, 18, 21, 25, 26, 27, 28, 29, 30, 31, 32, 33] {
                assert!(
                    !test_only.contains(&expected_prod_line),
                    "line {expected_prod_line} must NOT be excluded as TestOnly"
                );
            }
        }

        // LLVM segment reconstruction semantics: 5-element tuples, gap regions, skipped regions,
        // multi-line wrapped segments, and max execution count across multiple regions on one line.
        let complex_segs = vec![
            CoverageSegment {
                line: 1,
                col: 1,
                count: 2,
                has_count: true,
                is_region_entry: true,
                is_gap_region: false,
            },
            CoverageSegment {
                line: 3,
                col: 1,
                count: 0,
                has_count: false,
                is_region_entry: true,
                is_gap_region: false,
            },
            CoverageSegment {
                line: 4,
                col: 1,
                count: 0,
                has_count: true,
                is_region_entry: true,
                is_gap_region: true,
            },
            CoverageSegment {
                line: 5,
                col: 1,
                count: 0,
                has_count: true,
                is_region_entry: true,
                is_gap_region: false,
            },
            CoverageSegment {
                line: 5,
                col: 12,
                count: 3,
                has_count: true,
                is_region_entry: true,
                is_gap_region: false,
            },
            CoverageSegment {
                line: 6,
                col: 1,
                count: 0,
                has_count: false,
                is_region_entry: false,
                is_gap_region: false,
            },
        ];
        let reconstructed = reconstruct_mapped_lines(&complex_segs, 5, "complex.rs");
        // Lines 1 & 2 covered via wrapped segment; line 3 skipped (unmapped); line 4 counted
        // gap-region entry (mapped, count 0 per LLVM 23.1.5 `LineCoverageStats`); line 5
        // max(0, 3) = 3 (covered); line 6 wrapped from line 5 (covered).
        assert_eq!(
            reconstructed,
            Ok(BTreeMap::from([
                (1, true),
                (2, true),
                (4, false),
                (5, true),
                (6, true),
            ]))
        );

        // 5-element segment tuple (without optional `is_gap_region`) must also parse cleanly.
        let five_elem_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[1,1,1,true,true],[1,10,0,false,false]],"summary":{"lines":{"count":1,"covered":1,"percent":100.0}}}]}]}"#;
        let mut one_line_src = BTreeMap::new();
        one_line_src.insert(
            "crates/demo/src/lib.rs".to_owned(),
            "pub fn ok() {}\n".to_owned(),
        );
        assert_eq!(
            verify_llvm_cov_json(gates, five_elem_json, &one_line_src),
            Ok(())
        );

        // Missing source text, mapped line past EOF, and zero mapped production lines fail closed.
        assert!(verify_llvm_cov_json(gates, five_elem_json, &BTreeMap::new()).is_err());
        let past_eof_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[2,1,1,true,true],[2,10,0,false,false]],"summary":{"lines":{"count":1,"covered":1,"percent":100.0}}}]}]}"#;
        assert!(verify_llvm_cov_json(gates, past_eof_json, &one_line_src).is_err());
        let mut all_test_src = BTreeMap::new();
        all_test_src.insert(
            "crates/demo/src/lib.rs".to_owned(),
            "#[cfg(test)]\nfn only_test() {}\n".to_owned(),
        );
        let test_only_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[2,1,1,true,true],[2,10,0,false,false]],"summary":{"lines":{"count":1,"covered":1,"percent":100.0}}}]}]}"#;
        assert!(matches!(
            verify_llvm_cov_json(gates, test_only_json, &all_test_src),
            Err(ref msg) if msg.contains("zero mapped production lines")
        ));

        // Fail-closed malformed/ambiguous Rust source and cfg predicates.
        for bad_src in [
            "/* unterminated block comment",
            "let s = r#\"unterminated;",
            "let s = \"unterminated;",
            "let c = b'unterminated;",
            "let c = '\\n;",
            "fn unclosed() {",
            "fn mismatch() { ] }",
            "fn extra_close() {} }",
            "#[cfg(test)]",
            "#[cfg(unknown_comb(test))]\nfn f() {}",
            "#[cfg(not(test, unix))]\nfn f() {}",
            "#[cfg()]\nfn f() {}",
            "#[cfg(test extra)]\nfn f() {}",
            "#[cfg(all(test)) extra]\nfn f() {}",
            "#[cfg_attr(test, cfg(any()))]\nfn f() {}",
            "#[cfg_attr(test, ::core::prelude::v1::test)]\nfn f() {}",
            "#[cfg_attr(test, allow(dead_code)) extra]\nfn f() {}",
            "#[cfg(test)]\nconst UNTERMINATED: u32 = 1",
            "#[cfg(test)]\nfn unterminated()",
        ] {
            assert!(
                classify_test_only_rust_lines(bad_src, "bad.rs").is_err(),
                "expected fail-closed error for:\n{bad_src}"
            );
        }

        // Rust 1.88+ boolean `cfg(true)` / `cfg(false)` predicates classify deterministically.
        let bool_cfg_src = "\
#[cfg(true)]
pub fn always_prod() -> u32 { 1 }
#[cfg(false)]
pub fn never_prod() -> u32 { 2 }
";
        let classified_bool = classify_test_only_rust_lines(bool_cfg_src, "bool_cfg.rs");
        assert!(matches!(
            classified_bool,
            Ok((4, ref test_lines))
                if !test_lines.contains(&2) && test_lines.contains(&3) && test_lines.contains(&4)
        ));

        // Hardened syntax edge cases: raw identifiers (`r#if` is not a keyword, `#[cfg(r#test)]`
        // is `test`), const-generic braces inside `<...>`, comma-less block match arms, and inline
        // `const { ... }` blocks.
        let edge_src = "\
fn prod_with_edges(x: u8) -> u8 {
    #[cfg(r#test)]
    r#if();
    let v = match x {
        #[cfg(test)]
        0 => {
            1
        }
        _ => {
            2
        }
    };
    #[cfg(test)]
    const { 1 + 1 };
    v
}
#[cfg(test)]
impl<const N: usize> Wrapper<{ N + 1 }> {
    fn test_only_const_generic() -> usize {
        N
    }
}
pub fn trailing_prod() -> u8 { 7 }
";
        let classified_edge = classify_test_only_rust_lines(edge_src, "edge.rs");
        assert!(
            classified_edge.is_ok(),
            "unexpected error: {classified_edge:?}"
        );
        if let Ok((23, edge_test_only)) = classified_edge {
            for t in [2u64, 3, 5, 6, 7, 8, 13, 14, 17, 18, 19, 20, 21, 22] {
                assert!(
                    edge_test_only.contains(&t),
                    "expected line {t} to be TestOnly in edge_src"
                );
            }
            for p in [1u64, 4, 9, 10, 11, 12, 15, 16, 23] {
                assert!(
                    !edge_test_only.contains(&p),
                    "expected line {p} to remain production in edge_src"
                );
            }
        }

        // LLVM `summary.lines` sums per-instantiation-group summaries (counting closures once per
        // function and per-instantiation misses), so `summary_count >= reconstructed_count` and
        // `summary_covered` may differ from `reconstructed_covered` while preserving polarity.
        let closure_summary_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[1,1,1,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":2,"covered":1,"percent":50.0}}}]}]}"#;
        assert_eq!(
            verify_llvm_cov_json(gates, closure_summary_json, &one_line_src),
            Ok(())
        );
        // Empty `segments` when `summary.lines.count > 0` or zero-hit polarity contradictions
        // must fail closed.
        let stripped_segs_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[],"summary":{"lines":{"count":1,"covered":1,"percent":100.0}}}]}]}"#;
        assert!(matches!(
            verify_llvm_cov_json(gates, stripped_segs_json, &one_line_src),
            Err(ref msg) if msg.contains("reconstructed segment line count (0) disagrees")
        ));
        let zero_hit_contradiction_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[1,1,1,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":1,"covered":0,"percent":0.0}}}]}]}"#;
        assert!(matches!(
            verify_llvm_cov_json(gates, zero_hit_contradiction_json, &one_line_src),
            Err(ref msg) if msg.contains("reconstructed covered line count (1) disagrees")
        ));

        // Adversarial huge segment line gaps and oversized summary counts fail closed in O(1).
        let huge_gap_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[1,1,1,true,true,false],[9000000000,1,0,false,false,false]],"summary":{"lines":{"count":2,"covered":2,"percent":100.0}}}]}]}"#;
        assert!(matches!(
            verify_llvm_cov_json(gates, huge_gap_json, &one_line_src),
            Err(ref msg) if msg.contains("reconstructed segment line span exceeds")
        ));
        let huge_count_json = r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":[[1,1,1,true,true,false],[1,10,0,false,false,false]],"summary":{"lines":{"count":2000000,"covered":1,"percent":0.0}}}]}]}"#;
        assert!(matches!(
            verify_llvm_cov_json(gates, huge_count_json, &one_line_src),
            Err(ref msg) if msg.contains("exceeds limit")
        ));
    }

    #[test]
    fn strict_json_parser_handles_escapes_surrogates_and_malformed_inputs() {
        assert_eq!(
            parse_json_strict(r#"" \"\\\/\b\f\n\r\t\u0041\uD83D\uDE00""#),
            Ok(JsonValue::String(
                " \"\\/\u{0008}\u{000C}\n\r\tA😀".to_owned()
            ))
        );
        assert_eq!(parse_json_strict("true"), Ok(JsonValue::Bool(true)));
        assert_eq!(parse_json_strict("false"), Ok(JsonValue::Bool(false)));
        assert_eq!(parse_json_strict("null"), Ok(JsonValue::Null));
        assert_eq!(
            parse_json_strict("0"),
            Ok(JsonValue::Number(JsonNumber::Uint(0)))
        );
        assert_eq!(
            parse_json_strict("-0.5"),
            Ok(JsonValue::Number(JsonNumber::Other("-0.5".to_owned())))
        );
        assert_ne!(parse_json_strict("1.5"), parse_json_strict("1.6"));
        assert_ne!(parse_json_strict("-1"), parse_json_strict("-2"));
        assert_ne!(parse_json_strict("1e2"), parse_json_strict("1e3"));

        let exact_array_depth = format!("{}0{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_json_strict(&exact_array_depth).is_ok());
        let too_deep_array = format!("{}0{}", "[".repeat(65), "]".repeat(65));
        assert!(parse_json_strict(&too_deep_array).is_err());
        let too_deep_object = format!("{}0{}", r#"{"a":"#.repeat(65), "}".repeat(65));
        assert!(parse_json_strict(&too_deep_object).is_err());

        for bad in [
            "",
            "tru",
            "fals",
            "nul",
            "{1:2}",
            r#"{"a" 1}"#,
            r#"{"a":1 "b":2}"#,
            "[1 2]",
            r#""unterminated"#,
            "\"raw\nnewline\"",
            r#""\x""#,
            r#""\"#,
            r#""\u123""#,
            r#""\uZZZZ""#,
            r#""\uDC00""#,
            r#""\uD83D""#,
            r#""\uD83D\u0041""#,
            "-",
            "1.",
            "1e",
            "1e+",
            "00",
        ] {
            assert!(parse_json_strict(bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn parse_kani_gate_config_enforces_solver_timeout_and_unique_harnesses() {
        const META: &str = "\
command = [\"cargo\", \"xtask\", \"verify-kani\"]
network = \"none\"
provisioning_network = \"declared-mirror\"
precondition = \"locked-toolchain-and-kani-verifier-provisioned\"
required_at = [\"every-change\", \"release\"]
expected_exit = 0
missing_input_result = \"blocked\"
setup_teardown_headroom_seconds = 60
";

        let valid = format!(
            "\
[gates.kani_proofs]
{META}solver = \"cadical\"
harness_timeout_seconds = 120
harness_memory_limit_bytes = 12884901888
harnesses = [
    \"munio_contracts::digest::kani_proofs::a\",
    \"munio_kernel::quorum::kani_proofs::b\",
]
cover_exempt_max_count = 0
cover_exempt_harnesses = [
]
"
        );
        let parsed = parse_kani_gate_config(&valid);
        assert_eq!(
            parsed,
            Ok(KaniGateConfig {
                solver: "cadical".to_owned(),
                harness_timeout_seconds: 120,
                setup_teardown_headroom_seconds: 60,
                harness_memory_limit_bytes: 12_884_901_888,
                harnesses: vec![
                    KaniHarnessTarget {
                        package: "munio-contracts".to_owned(),
                        harness: "digest::kani_proofs::a".to_owned(),
                    },
                    KaniHarnessTarget {
                        package: "munio-kernel".to_owned(),
                        harness: "quorum::kani_proofs::b".to_owned(),
                    },
                ],
            })
        );

        let no_exemptions = format!(
            "\
schema_version = 1
[gates]
other_key = \"ok\"
[gates.kani_proofs]
{META}solver = \"cadical\"
harness_timeout_seconds = 30
harness_memory_limit_bytes = 1048576
harnesses = [\"munio_contracts::mcj1::kani_proofs::c\"]
[other]
ignored = true
"
        );
        assert_eq!(
            parse_kani_gate_config(&no_exemptions),
            Ok(KaniGateConfig {
                solver: "cadical".to_owned(),
                harness_timeout_seconds: 30,
                setup_teardown_headroom_seconds: 60,
                harness_memory_limit_bytes: 1_048_576,
                harnesses: vec![KaniHarnessTarget {
                    package: "munio-contracts".to_owned(),
                    harness: "mcj1::kani_proofs::c".to_owned(),
                }],
            })
        );

        let retired_zero_ceiling = r#"
[gates.kani_proofs]
command = [
    "cargo",
    "xtask",
    "verify-kani",
]
network = "none"
provisioning_network = "none"
precondition = "locked-toolchain-and-kani-verifier-provisioned"
required_at = [
    "bootstrap",
    "every-change",
]
expected_exit = 0
missing_input_result = "blocked"
solver = "cadical"
harness_timeout_seconds = 30
setup_teardown_headroom_seconds = 90
harness_memory_limit_bytes = 1048576
harnesses = ["munio_contracts::mcj1::kani_proofs::c"]
cover_exempt_max_count = 0
cover_exempt_harnesses = []
[other.kani_proofs]
ignored = true
[gates.other]
ignored = true
[[other.items]]
ignored = true
"#;
        assert_eq!(
            parse_kani_gate_config(retired_zero_ceiling),
            Ok(KaniGateConfig {
                solver: "cadical".to_owned(),
                harness_timeout_seconds: 30,
                setup_teardown_headroom_seconds: 90,
                harness_memory_limit_bytes: 1_048_576,
                harnesses: vec![KaniHarnessTarget {
                    package: "munio-contracts".to_owned(),
                    harness: "mcj1::kani_proofs::c".to_owned(),
                }],
            })
        );

        // Verify quoted/escaped TOML key path decoding and assignment LHS splitting directly.
        assert_eq!(
            parse_toml_key_path_segments("gates.\"\\u006bani_proofs\".'sub'"),
            Ok(vec![
                "gates".to_owned(),
                "kani_proofs".to_owned(),
                "sub".to_owned()
            ])
        );
        assert_eq!(
            parse_toml_key_path_segments("\"a\\\"b\\\\c\""),
            Ok(vec!["a\"b\\c".to_owned()])
        );
        assert_eq!(
            split_toml_assignment_lhs("\"a=b\\\"=c\" . 'd=e' = 1"),
            Some("\"a=b\\\"=c\" . 'd=e'")
        );
        assert_eq!(split_toml_assignment_lhs("no_equals_here"), None);
        for bad_path in [
            "",
            ".gates",
            "gates.",
            "gates kani_proofs",
            "gates.\"unclosed",
            "gates.'unclosed",
            "gates.\"bad\\\"",
            "gates.\"bad\\n\"",
            "gates.\"bad\\u12\"",
            "gates.\"bad\\uzzzz\"",
            "gates.\"bad\\uD800\"",
        ] {
            assert!(
                parse_toml_key_path_segments(bad_path).is_err(),
                "expected invalid TOML key path error for `{bad_path}`"
            );
        }

        let base = format!(
            "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
        );
        let negative_cases: Vec<(String, &str)> = vec![
            (String::new(), "missing non-empty `solver`"),
            (
                format!(
                    "[gates.kani_proofs]\n{META}harness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "missing non-empty `solver`",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "missing non-empty `solver`",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = [\"cadical\"]\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "expected quoted TOML string",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"a\", \"b\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "unsupported TOML string syntax",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cad\\ical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "unsupported TOML string syntax",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "missing positive `harness_timeout_seconds`",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 0\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "missing positive `harness_timeout_seconds`",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = nope\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n"
                ),
                "invalid harness_timeout_seconds",
            ),
            (
                base.replace("setup_teardown_headroom_seconds = 60\n", ""),
                "missing positive `setup_teardown_headroom_seconds`",
            ),
            (
                base.replace(
                    "setup_teardown_headroom_seconds = 60\n",
                    "setup_teardown_headroom_seconds = 0\n",
                ),
                "missing positive `setup_teardown_headroom_seconds`",
            ),
            (
                base.replace(
                    "setup_teardown_headroom_seconds = 60\n",
                    "setup_teardown_headroom_seconds = nope\n",
                ),
                "invalid setup_teardown_headroom_seconds",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharnesses = [\"a::b\"]\n"
                ),
                "missing positive `harness_memory_limit_bytes`",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 0\nharnesses = [\"a::b\"]\n"
                ),
                "missing positive `harness_memory_limit_bytes`",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = nope\nharnesses = [\"a::b\"]\n"
                ),
                "invalid harness_memory_limit_bytes",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = []\n"
                ),
                "declared zero harnesses",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"no_separator\"]\n"
                ),
                "invalid harness path",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"::empty_crate\"]\n"
                ),
                "empty crate or symbol",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::\"]\n"
                ),
                "empty crate or symbol",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\", \"a::b\"]\n"
                ),
                "duplicate harness",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\", 'c::d']\n"
                ),
                "unsupported TOML string syntax",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::\\b\"]\n"
                ),
                "unsupported escape in TOML string",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"unterminated]\n"
                ),
                "unterminated TOML string",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [bareword]\n"
                ),
                "unsupported TOML string syntax",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = \"a::b\"]\n"
                ),
                "expected `[` for `harnesses` array",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\n  \"a::b\",\n"
                ),
                "unterminated `harnesses` array at EOF",
            ),
            (
                format!(
                    "[gates.kani_proofs]\n{META}solver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\n  \"a::b\",\n[other]\nfoo = 1\n"
                ),
                "unterminated `harnesses` array before section [other]",
            ),
            (
                format!("{base}cover_exempt_harnesses = \"a::b\"]\n"),
                "expected `[` for `cover_exempt_harnesses` array",
            ),
            (
                format!("{base}cover_exempt_harnesses = [\n  \"a::b\",\n"),
                "unterminated `cover_exempt_harnesses` array at EOF",
            ),
            (
                format!("{base}cover_exempt_harnesses = [\n  \"a::b\",\n[other]\nfoo = 1\n"),
                "unterminated `cover_exempt_harnesses` array before section [other]",
            ),
            (
                format!("{base}cover_exempt_harnesses = [\n  \"a::b\",\n]\n"),
                "cover-witness exemptions are retired",
            ),
            (
                format!("{base}cover_exempt_harnesses = [\"a::unknown\"]\n"),
                "cover-witness exemptions are retired",
            ),
            (
                format!("{base}cover_exempt_harnesses = [\"a::b\", \"a::b\"]\n"),
                "cover-witness exemptions are retired",
            ),
            (
                format!("{base}cover_exempt_max_count = 0\ncover_exempt_harnesses = [\"a::b\"]\n"),
                "cover-witness exemptions are retired",
            ),
            (
                format!("{base}cover_exempt_max_count = nope\ncover_exempt_harnesses = []\n"),
                "invalid cover_exempt_max_count",
            ),
            (
                format!("{base}cover_exempt_max_count = 1\ncover_exempt_harnesses = []\n"),
                "exceeds ceiling",
            ),
            (
                format!("{base}cover_exempt_max_count = 1\n"),
                "exceeds ceiling",
            ),
            (
                format!(
                    "{base}cover_exempt_max_count = 0\ncover_exempt_owner = \"safety\"\ncover_exempt_tracking_issue = \"#14\"\ncover_exempt_review_date = \"2027-03-01\"\ncover_exempt_harnesses = []\n"
                ),
                "retired key `cover_exempt_owner`",
            ),
            (
                format!(
                    "{base}cover_exempt_max_count = 0\ncover_exempt_owner = \"\"\ncover_exempt_harnesses = []\n"
                ),
                "retired key `cover_exempt_owner`",
            ),
            (
                format!(
                    "{base}cover_exempt_max_count = 0\ncover_exempt_tracking_issue = \"\"\ncover_exempt_harnesses = []\n"
                ),
                "retired key `cover_exempt_tracking_issue`",
            ),
            (
                format!(
                    "{base}cover_exempt_max_count = 0\ncover_exempt_review_date = \"\"\ncover_exempt_harnesses = []\n"
                ),
                "retired key `cover_exempt_review_date`",
            ),
            (
                format!("{base}cover_exempt_owner = \"safety\"\n"),
                "retired key `cover_exempt_owner`",
            ),
            (
                format!("{base}cover_exempt_tracking_issue = \"#14\"\n"),
                "retired key `cover_exempt_tracking_issue`",
            ),
            (
                format!("{base}cover_exempt_review_date = \"2027-03-01\"\n"),
                "retired key `cover_exempt_review_date`",
            ),
            (
                format!("{base}\"cover_exempt_owner\" = \"\"\n"),
                "quoted key `\"cover_exempt_owner\"` is forbidden",
            ),
            (
                format!("{base}'cover_exempt_owner' = ''\n"),
                "quoted key `'cover_exempt_owner'` is forbidden",
            ),
            (
                format!("{base}cover_exempt.owner = \"\"\n"),
                "dotted key `cover_exempt.owner` is forbidden",
            ),
            (
                format!("{base}unexpected_key = 1\n"),
                "unknown key `unexpected_key` is forbidden",
            ),
            (
                format!("{base}bare_line_without_equals\n"),
                "expected `key = value` entry",
            ),
            (format!("{base}= 1\n"), "empty key in entry"),
            (
                format!("{base}solver = \"cadical\"\n"),
                "duplicate key `solver` is forbidden",
            ),
            // Execution metadata pinning and array syntax failures.
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]\n",
                    "command = \"cargo\"\n",
                ),
                "expected `[` for `command` array",
            ),
            (
                format!(
                    "{}command = [\n  \"cargo\",\n",
                    base.replace("command = [\"cargo\", \"xtask\", \"verify-kani\"]\n", "")
                ),
                "unterminated `command` array at EOF",
            ),
            (
                format!(
                    "{}command = [\n  \"cargo\",\n[other]\nfoo = 1\n",
                    base.replace("command = [\"cargo\", \"xtask\", \"verify-kani\"]\n", "")
                ),
                "unterminated `command` array before section [other]",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]\n",
                    "command = [\"true\"]\n",
                ),
                "`command` must be",
            ),
            (
                base.replace("command = [\"cargo\", \"xtask\", \"verify-kani\"]\n", ""),
                "`command` must be",
            ),
            (
                base.replace(
                    "required_at = [\"every-change\", \"release\"]\n",
                    "required_at = \"every-change\"\n",
                ),
                "expected `[` for `required_at` array",
            ),
            (
                format!(
                    "{}required_at = [\n  \"every-change\",\n",
                    base.replace("required_at = [\"every-change\", \"release\"]\n", "")
                ),
                "unterminated `required_at` array at EOF",
            ),
            (
                base.replace(
                    "required_at = [\"every-change\", \"release\"]\n",
                    "required_at = [\"never\"]\n",
                ),
                "invalid `required_at` value `never`",
            ),
            (
                base.replace(
                    "required_at = [\"every-change\", \"release\"]\n",
                    "required_at = [\"every-change\", \"every-change\"]\n",
                ),
                "duplicate `required_at` value `every-change`",
            ),
            (
                base.replace(
                    "required_at = [\"every-change\", \"release\"]\n",
                    "required_at = [\"release\"]\n",
                ),
                "`required_at` must include `\"every-change\"`",
            ),
            (
                base.replace("required_at = [\"every-change\", \"release\"]\n", ""),
                "missing `required_at`",
            ),
            (
                base.replace("expected_exit = 0\n", "expected_exit = 1\n"),
                "`expected_exit` must be `0`",
            ),
            (
                base.replace("expected_exit = 0\n", "expected_exit = nope\n"),
                "invalid expected_exit",
            ),
            (
                base.replace("expected_exit = 0\n", ""),
                "`expected_exit` must be `0`",
            ),
            (
                base.replace(
                    "precondition = \"locked-toolchain-and-kani-verifier-provisioned\"\n",
                    "precondition = \"whatever\"\n",
                ),
                "`precondition` must be",
            ),
            (
                base.replace(
                    "precondition = \"locked-toolchain-and-kani-verifier-provisioned\"\n",
                    "",
                ),
                "`precondition` must be",
            ),
            (
                base.replace(
                    "missing_input_result = \"blocked\"\n",
                    "missing_input_result = \"whatever\"\n",
                ),
                "`missing_input_result` must be `\"blocked\"`",
            ),
            (
                base.replace("missing_input_result = \"blocked\"\n", ""),
                "`missing_input_result` must be `\"blocked\"`",
            ),
            (
                base.replace("network = \"none\"\n", "network = \"open\"\n"),
                "`network` must be `\"none\"`",
            ),
            (
                base.replace("network = \"none\"\n", ""),
                "`network` must be `\"none\"`",
            ),
            (
                base.replace(
                    "provisioning_network = \"declared-mirror\"\n",
                    "provisioning_network = \"open\"\n",
                ),
                "`provisioning_network` must be",
            ),
            (
                base.replace("provisioning_network = \"declared-mirror\"\n", ""),
                "`provisioning_network` must be",
            ),
            // Non-canonical, duplicate, array-table, child-table, and dotted/inline headers.
            (
                base.replace("[gates.kani_proofs]", "[gates.\"kani_proofs\"]"),
                "non-canonical table header",
            ),
            (
                base.replace("[gates.kani_proofs]", "['gates'.kani_proofs]"),
                "non-canonical table header",
            ),
            (
                base.replace("[gates.kani_proofs]", "[gates . kani_proofs]"),
                "non-canonical table header",
            ),
            (
                base.replace("[gates.kani_proofs]", "[ gates.kani_proofs ]"),
                "non-canonical table header",
            ),
            (
                base.replace("[gates.kani_proofs]", "[[gates.kani_proofs]]"),
                "non-canonical table header",
            ),
            (
                base.replace("[gates.kani_proofs]", "[gates.\"\\u006bani_proofs\"]"),
                "non-canonical table header",
            ),
            (
                format!("{base}[gates.kani_proofs]\ncover_exempt_max_count = 0\n"),
                "duplicate section is forbidden",
            ),
            (
                format!(
                    "{base}[gates.kani_proofs.cover_exempt_owner]\nnetwork = \"none\"\nname = \"safety\"\n"
                ),
                "child table `[gates.kani_proofs.cover_exempt_owner]` is forbidden",
            ),
            (
                format!(
                    "{base}[gates.kani_proofs.cover_exempt_tracking_issue]\nnetwork = \"none\"\n"
                ),
                "child table `[gates.kani_proofs.cover_exempt_tracking_issue]` is forbidden",
            ),
            (
                format!("{base}[gates.kani_proofs.cover_exempt_review_date]\nnetwork = \"none\"\n"),
                "child table `[gates.kani_proofs.cover_exempt_review_date]` is forbidden",
            ),
            (
                format!("{base}[gates.kani_proofs.unknown_child]\nnetwork = \"none\"\n"),
                "child table `[gates.kani_proofs.unknown_child]` is forbidden",
            ),
            (
                format!("{base}[gates.kani_proofs.\"unknown_child\"]\nnetwork = \"none\"\n"),
                "child table `[gates.kani_proofs.\"unknown_child\"]` is forbidden",
            ),
            (
                format!("{base}[gates.kani_proofs.'unknown_child']\nnetwork = \"none\"\n"),
                "child table `[gates.kani_proofs.'unknown_child']` is forbidden",
            ),
            (
                format!("{base}[[gates.kani_proofs.cover_exempt_owner]]\nnetwork = \"none\"\n"),
                "child table `[[gates.kani_proofs.cover_exempt_owner]]` is forbidden",
            ),
            (
                format!(
                    "{base}[gates.\"\\u006bani_proofs\".cover_exempt_owner]\nnetwork = \"none\"\n"
                ),
                "child table",
            ),
            (
                format!("gates.kani_proofs.cover_exempt_owner = \"safety\"\n{base}"),
                "dotted or inline table definition",
            ),
            (
                format!("[gates]\nkani_proofs.cover_exempt_owner = \"safety\"\n{base}"),
                "dotted or inline table definition",
            ),
            (
                format!("[gates]\n\"kani_proofs\" = {{ solver = \"cadical\" }}\n{base}"),
                "dotted or inline table definition",
            ),
            (
                format!("gates = {{ kani_proofs = {{ solver = \"x\" }} }}\n{base}"),
                "dotted or inline table definition",
            ),
            (
                format!("note = \"\"\"\n[\n\"\"\"\n{base}"),
                "multiline TOML strings are unsupported",
            ),
            (
                format!("note = '''\n[\n'''\n{base}"),
                "multiline TOML strings are unsupported",
            ),
            (
                format!("pair = [\"a\", \"\"\"\n{base}"),
                "multiline TOML strings are unsupported",
            ),
            (
                format!("pair = [\"ok\\\\\", \"\"\"\n{base}"),
                "multiline TOML strings are unsupported",
            ),
            (
                format!("pair = ['ok', '''\n{base}"),
                "multiline TOML strings are unsupported",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [[\"cargo\"], [\"xtask\", \"verify-kani\"]]",
                ),
                "nested array is forbidden",
            ),
            (
                base.replace(
                    "required_at = [\"every-change\", \"release\"]",
                    "required_at = [[\"every-change\"], [\"release\"]]",
                ),
                "nested array is forbidden",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\" \"xtask\", \"verify-kani\"]",
                ),
                "missing comma between elements",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\",, \"xtask\", \"verify-kani\"]",
                ),
                "unexpected comma",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [, \"cargo\", \"xtask\", \"verify-kani\"]",
                ),
                "unexpected comma",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"] trailing",
                ),
                "trailing tokens after closing `]`",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\n    \"cargo\",\n    [\"xtask\"],\n    \"verify-kani\",\n]",
                ),
                "nested array is forbidden",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\", 123, \"verify-kani\"]",
                ),
                "unsupported TOML string syntax",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo\\n\", \"xtask\", \"verify-kani\"]",
                ),
                "unsupported escape",
            ),
            (
                base.replace(
                    "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                    "command = [\"cargo",
                ),
                "unterminated TOML string",
            ),
            (
                format!("{base}cover_exempt_harnesses = [[\"munio_contracts::foo\"]]\n"),
                "nested array is forbidden",
            ),
            (
                format!("{base}[unterminated_header\n"),
                "malformed TOML table header",
            ),
            (
                format!("{base}[[unterminated_array_header]\n"),
                "malformed TOML table header",
            ),
        ];

        for (bad, expected_err) in negative_cases {
            let result = parse_kani_gate_config(&bad);
            assert!(
                matches!(result, Err(ref err) if err.contains(expected_err)),
                "expected error containing `{expected_err}`, got `{result:?}` for:\n{bad}"
            );
        }

        // Valid multiline arrays, comments containing triple quotes, single-line strings with
        // escaped/literal triple quotes, and unrelated root `gates.other` keys must succeed.
        let with_multiline_and_safe_quotes = format!(
            "# \"\"\" comment with triple quotes\nnote_basic = \"not \\\"\\\"\\\" multiline\"\nnote_single_in_double = \"a'''\"\nnote_lit = 'a\"\"\"'\ngates.other = 1\n{}",
            base.replace(
                "command = [\"cargo\", \"xtask\", \"verify-kani\"]",
                "command = [\n    \"cargo\",\n    \"xtask\",\n    \"verify-kani\",\n]"
            )
            .replace(
                "required_at = [\"every-change\", \"release\"]",
                "required_at = [\n    \"every-change\",\n    \"release\",\n]"
            )
        );
        assert!(parse_kani_gate_config(&with_multiline_and_safe_quotes).is_ok());

        // Multi-line nested arrays and inline tables (including unbalanced quoted brackets/braces
        // and escaped quotes) in preceding sections must not be misparsed as table headers and
        // must return nesting depth to 0 so `[gates.kani_proofs]` and subsequent headers parse.
        let with_other_nested = format!(
            "[gates.supply_chain]\ncommands = [\n    [\"cargo\", \"deny\", \"\\\"[\"],\n    ['cargo', 'vet', '{{'],\n]\ninline_meta = {{ note = \"[\" }}\n{base}"
        );
        assert!(parse_kani_gate_config(&with_other_nested).is_ok());
        // Unrelated single-segment tables containing a `kani_proofs` key must not be misclassified
        // as `[gates]`.
        let with_other_single_segment = format!("[other]\nkani_proofs = true\n{base}");
        assert!(parse_kani_gate_config(&with_other_single_segment).is_ok());
        let with_other_nested_and_child =
            format!("{with_other_nested}[gates.kani_proofs.unknown_child]\nnetwork = \"none\"\n");
        assert!(matches!(
            parse_kani_gate_config(&with_other_nested_and_child),
            Err(ref err) if err.contains("child table `[gates.kani_proofs.unknown_child]` is forbidden")
        ));
    }

    #[test]
    fn kani_sharding_partitions_exactly_once_and_enforces_worst_case_budget() -> Result<(), String>
    {
        let harnesses: Vec<KaniHarnessTarget> = (0..5)
            .map(|i| KaniHarnessTarget {
                package: "munio-contracts".to_owned(),
                harness: format!("m::kani_proofs::h{i}"),
            })
            .collect();
        let all = select_kani_shard_harnesses(&harnesses, None)?;
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].harness, "m::kani_proofs::h0");
        assert_eq!(all[4].harness, "m::kani_proofs::h4");

        // Partitioning 5 harnesses across 3 shards yields counts [2, 2, 1] and covers each once.
        let s0 = select_kani_shard_harnesses(&harnesses, Some((0, 3)))?;
        let s1 = select_kani_shard_harnesses(&harnesses, Some((1, 3)))?;
        let s2 = select_kani_shard_harnesses(&harnesses, Some((2, 3)))?;
        assert_eq!(
            s0.iter().map(|t| t.harness.as_str()).collect::<Vec<_>>(),
            vec!["m::kani_proofs::h0", "m::kani_proofs::h3"]
        );
        assert_eq!(
            s1.iter().map(|t| t.harness.as_str()).collect::<Vec<_>>(),
            vec!["m::kani_proofs::h1", "m::kani_proofs::h4"]
        );
        assert_eq!(
            s2.iter().map(|t| t.harness.as_str()).collect::<Vec<_>>(),
            vec!["m::kani_proofs::h2"]
        );
        assert_eq!(kani_shard_harness_count(5, 0, 3), Ok(2));
        assert_eq!(kani_shard_harness_count(5, 1, 3), Ok(2));
        assert_eq!(kani_shard_harness_count(5, 2, 3), Ok(1));

        // Invalid and empty shards fail closed.
        assert_eq!(
            kani_shard_harness_count(5, 0, 0),
            Err("invalid-kani-shard".to_owned())
        );
        assert_eq!(
            kani_shard_harness_count(5, 3, 3),
            Err("invalid-kani-shard".to_owned())
        );
        assert_eq!(
            select_kani_shard_harnesses(&harnesses, Some((0, 0))),
            Err("invalid-kani-shard".to_owned())
        );
        assert_eq!(
            select_kani_shard_harnesses(&harnesses, Some((5, 6))),
            Err("empty-kani-shard".to_owned())
        );

        // Exact worst-case budget boundary: shard 0/3 has 2 harnesses * 180s + 60s = 420s = 7m.
        let cfg = KaniGateConfig {
            solver: "cadical".to_owned(),
            harness_timeout_seconds: 180,
            setup_teardown_headroom_seconds: 60,
            harness_memory_limit_bytes: 1024,
            harnesses,
        };
        assert_eq!(validate_kani_shard_time_budget(&cfg, 0, 3, 7), Ok(()));
        assert_eq!(
            validate_kani_shard_time_budget(&cfg, 0, 3, 6),
            Err("kani-shard-timeout-budget-exceeded".to_owned())
        );
        // Shard 2/3 has 1 harness * 180s + 60s = 240s = 4m.
        assert_eq!(validate_kani_shard_time_budget(&cfg, 2, 3, 4), Ok(()));
        assert_eq!(
            validate_kani_shard_time_budget(&cfg, 2, 3, 3),
            Err("kani-shard-timeout-budget-exceeded".to_owned())
        );
        assert_eq!(
            validate_kani_shard_time_budget(&cfg, 0, 3, 0),
            Err("kani-shard-timeout-budget-exceeded".to_owned())
        );
        assert_eq!(
            validate_kani_shard_time_budget(&cfg, 5, 6, 60),
            Err("empty-kani-shard".to_owned())
        );
        assert_eq!(
            validate_kani_shard_time_budget(&cfg, 3, 3, 60),
            Err("invalid-kani-shard".to_owned())
        );

        // Checked multiplication and addition overflow fail closed.
        let mul_overflow_cfg = KaniGateConfig {
            harness_timeout_seconds: u64::MAX,
            setup_teardown_headroom_seconds: 1,
            ..cfg.clone()
        };
        assert_eq!(
            validate_kani_shard_time_budget(&mul_overflow_cfg, 0, 3, 120),
            Err("kani-shard-timeout-budget-exceeded".to_owned())
        );
        let add_overflow_cfg = KaniGateConfig {
            harness_timeout_seconds: 10,
            setup_teardown_headroom_seconds: u64::MAX,
            ..cfg
        };
        assert_eq!(
            validate_kani_shard_time_budget(&add_overflow_cfg, 0, 3, 120),
            Err("kani-shard-timeout-budget-exceeded".to_owned())
        );
        Ok(())
    }

    #[test]
    fn parse_gatekeeper_policy_and_dynamic_validation_work() {
        let cfg = "\
# comment
schema_version = 1
activation_enabled = false
gatekeeper_authority = \"munio-gatekeeper\" # trailing
expected_app_id = 5978459
required_check_context = \"munio/gatekeeper\"
allowed_ruleset_source_type = \"Repository\"
minimum_independent_reviews = +2 # signed positive integer is valid TOML
emergency_pre_merge_reviews = 1
emergency_sec_deadline_hours = 72
max_evidence_validity_hours = 24
[nested.section]
gatekeeper_authority = \"ignored\"
tags = [\"a\", \"b\"]
multiline = [
  \"x\",
  \"y\",
]
items = [\"one\", 2, true]
";
        let policy_res = parse_gatekeeper_policy(cfg);
        assert_eq!(
            policy_res,
            Ok(GatekeeperPolicy {
                activation_enabled: false,
                authority: "munio-gatekeeper".to_owned(),
                expected_app_id: 5_978_459,
                required_check_context: "munio/gatekeeper".to_owned(),
                allowed_ruleset_source_type: "Repository".to_owned(),
                minimum_independent_reviews: 2,
                emergency_pre_merge_reviews: 1,
                emergency_sec_deadline_hours: 72,
                max_evidence_validity_hours: 24,
            })
        );
        // Equivalent whitespace spelling `activation_enabled=true` parses as `true`.
        let compact_enabled = "\
activation_enabled=true
expected_app_id = 5978459
required_check_context = \"munio/gatekeeper\"
allowed_ruleset_source_type = \"Repository\"
gatekeeper_authority = \"munio-gatekeeper\"
minimum_independent_reviews = 2
emergency_pre_merge_reviews = 1
emergency_sec_deadline_hours = 72
max_evidence_validity_hours = 24
";
        assert_eq!(
            parse_gatekeeper_policy(compact_enabled).map(|p| p.activation_enabled),
            Ok(true)
        );
        // Unknown root keys and non-boolean activation flags must fail closed.
        assert_eq!(
            parse_gatekeeper_policy(&format!("{compact_enabled}unknown_key = 1\n")),
            Err("unknown-gatekeeper-config-key".to_owned())
        );
        assert_eq!(
            parse_gatekeeper_policy(
                &compact_enabled
                    .replace("activation_enabled=true", "activation_enabled = \"true\"")
            ),
            Err("invalid-gatekeeper-activation-flag".to_owned())
        );
        assert_eq!(
            parse_gatekeeper_policy(
                &compact_enabled.replace("activation_enabled=true", "activation_enabled = 1")
            ),
            Err("invalid-gatekeeper-activation-flag".to_owned())
        );
        let Ok(policy) = policy_res else {
            return;
        };

        let reviews = sample_reviews(SAMPLE_SHA);
        let payload_ok = sample_standard_payload(
            "munio-gatekeeper",
            "PASS",
            SAMPLE_SHA,
            SAMPLE_ISSUED,
            SAMPLE_EXPIRES,
            SAMPLE_SIG,
            &reviews,
        );
        assert_eq!(
            validate_evidence_schema_for_policy(&payload_ok, &policy, SAMPLE_SHA, SAMPLE_NOW),
            Ok(())
        );
        for (bad_policy, expected_err) in [
            (
                GatekeeperPolicy {
                    authority: "   ".to_owned(),
                    ..sample_policy()
                },
                "missing-or-empty-gatekeeper-authority",
            ),
            (
                GatekeeperPolicy {
                    minimum_independent_reviews: 1,
                    ..sample_policy()
                },
                "invalid-minimum-independent-reviews",
            ),
            (
                GatekeeperPolicy {
                    emergency_pre_merge_reviews: 0,
                    ..sample_policy()
                },
                "invalid-emergency-pre-merge-reviews",
            ),
            (
                GatekeeperPolicy {
                    emergency_pre_merge_reviews: 2,
                    ..sample_policy()
                },
                "invalid-emergency-pre-merge-reviews",
            ),
            (
                GatekeeperPolicy {
                    emergency_sec_deadline_hours: 0,
                    ..sample_policy()
                },
                "invalid-emergency-sec-deadline-hours",
            ),
            (
                GatekeeperPolicy {
                    emergency_sec_deadline_hours: 73,
                    ..sample_policy()
                },
                "invalid-emergency-sec-deadline-hours",
            ),
            (
                GatekeeperPolicy {
                    max_evidence_validity_hours: 0,
                    ..sample_policy()
                },
                "invalid-max-evidence-validity-hours",
            ),
        ] {
            assert_eq!(
                validate_evidence_schema_for_policy(
                    &payload_ok,
                    &bad_policy,
                    SAMPLE_SHA,
                    SAMPLE_NOW
                ),
                Err(expected_err.to_owned())
            );
        }
        assert_eq!(
            validate_evidence_schema_for_policy(&payload_ok, &policy, "0123", SAMPLE_NOW),
            Err("invalid-expected-commit-sha".to_owned())
        );
        assert_eq!(
            validate_evidence_schema_for_policy(&payload_ok, &policy, &"g".repeat(40), SAMPLE_NOW),
            Err("invalid-expected-commit-sha".to_owned())
        );

        let base_valid = "activation_enabled = false\ngatekeeper_authority = \"munio-gatekeeper\"\nexpected_app_id = 5978459\nrequired_check_context = \"munio/gatekeeper\"\nallowed_ruleset_source_type = \"Repository\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\nmax_evidence_validity_hours = 24\n[meta]\n\"quoted=key\" = \"hello world\"\nzero_val = 0\n";
        assert!(parse_gatekeeper_policy(base_valid).is_ok());

        let required_app_fields = "expected_app_id = 5978459\nrequired_check_context = \"munio/gatekeeper\"\nallowed_ruleset_source_type = \"Repository\"\n";
        // Complete TOML validation rejects unterminated headers, invalid values, leading-zero ints, quoted duplicate keys, and unterminated arrays.
        for (bad_toml, expected_err) in [
            ("", "missing-or-empty-gatekeeper-authority"),
            (
                "[other]\ngatekeeper_authority = \"munio-gatekeeper\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
                "missing-or-empty-gatekeeper-authority",
            ),
            (
                &format!("gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}"),
                "missing-minimum-independent-reviews",
            ),
            (
                &format!(
                    "gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}minimum_independent_reviews = 2\nemergency_sec_deadline_hours = 72\n"
                ),
                "invalid-emergency-pre-merge-reviews",
            ),
            (
                &format!(
                    "gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}minimum_independent_reviews = 2\nemergency_pre_merge_reviews = 0\nemergency_sec_deadline_hours = 72\n"
                ),
                "invalid-emergency-pre-merge-reviews",
            ),
            (
                &format!(
                    "gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}minimum_independent_reviews = 2\nemergency_pre_merge_reviews = 2\nemergency_sec_deadline_hours = 72\n"
                ),
                "invalid-emergency-pre-merge-reviews",
            ),
            (
                &format!(
                    "gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}minimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\n"
                ),
                "invalid-emergency-sec-deadline-hours",
            ),
            (
                &format!(
                    "gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}minimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 0\n"
                ),
                "invalid-emergency-sec-deadline-hours",
            ),
            (
                &format!(
                    "gatekeeper_authority = \"munio-gatekeeper\"\n{required_app_fields}minimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 73\n"
                ),
                "invalid-emergency-sec-deadline-hours",
            ),
            (
                "gatekeeper_authority = \"munio-gatekeeper\"\n\"gatekeeper_authority\" = \"other\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
                "duplicate-gatekeeper-config-key",
            ),
            (
                &format!("{base_valid}[unterminated\n"),
                "malformed-gatekeeper-config",
            ),
            (&format!("{base_valid}[]\n"), "malformed-gatekeeper-config"),
            (
                &format!("{base_valid}schema_version = invalid\n"),
                "malformed-gatekeeper-config",
            ),
            (
                "gatekeeper_authority = \"munio-gatekeeper\"\nminimum_independent_reviews = 02\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
                "invalid-minimum-independent-reviews",
            ),
            (
                "gatekeeper_authority = \"munio-gatekeeper\"\nminimum_independent_reviews = 1\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
                "invalid-minimum-independent-reviews",
            ),
            ("not_an_assignment\n", "malformed-gatekeeper-config"),
            ("\"\" = 1\n", "malformed-gatekeeper-config"),
            ("bad key = 1\n", "malformed-gatekeeper-config"),
            (
                &format!("{base_valid}arr = [\"a\" \"b\"]\n"),
                "malformed-gatekeeper-config",
            ),
            (
                &format!("{base_valid}arr = [\n  \"unterminated\"\n"),
                "malformed-gatekeeper-config",
            ),
            (
                &format!("{base_valid}bad_str = \"a\" extra\n"),
                "malformed-gatekeeper-config",
            ),
            (
                &format!("{base_valid}bad_esc = \"\\x\"\n"),
                "malformed-gatekeeper-config",
            ),
            (
                &format!("{base_valid}bad_ctrl = \"a\x01b\"\n"),
                "malformed-gatekeeper-config",
            ),
        ] {
            assert_eq!(
                parse_gatekeeper_policy(bad_toml),
                Err(expected_err.to_owned()),
                "expected `{expected_err}` for:\n{bad_toml}"
            );
        }

        for bad_auth in [
            "gatekeeper_authority = \"\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
            "gatekeeper_authority = \"Munio-Gatekeeper\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
            "gatekeeper_authority = 123\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n",
        ] {
            assert_eq!(
                parse_gatekeeper_policy(bad_auth),
                Err("malformed-gatekeeper-authority".to_owned())
            );
        }

        assert_eq!(
            parse_toml_basic_string(r#""a\"\\b\n\r\t""#),
            Ok("a\"\\b\n\r\t".to_owned())
        );
        assert_eq!(strip_toml_comment("k = \"a#b\" # trailing"), "k = \"a#b\" ");
        assert_eq!(
            strip_toml_comment("k = \"a\\\"#b\" # trailing"),
            "k = \"a\\\"#b\" "
        );
        assert_eq!(
            strip_toml_comment("k = \"a\\\\\" # trailing"),
            "k = \"a\\\\\" "
        );
        assert_eq!(strip_toml_comment("k = 'a#b' # trailing"), "k = 'a#b' ");
        assert_eq!(strip_toml_comment("k = 'a\\'#b' # trailing"), "k = 'a\\'");
        assert_eq!(strip_toml_comment("k = '\"#a' # trailing"), "k = '\"#a' ");
        assert_eq!(strip_toml_comment("k = \"'#a\" # trailing"), "k = \"'#a\" ");
    }

    #[test]
    fn evidence_rejects_duplicate_digest_and_excessive_lifetime() {
        let policy = sample_policy();
        let dup_reviews = format!(
            r#"[{{"reviewer_id":"rev_01","verdict":"PASS","commit_sha":"{SAMPLE_SHA}","attestation_digest":"{SAMPLE_DIGEST_A}"}},{{"reviewer_id":"rev_02","verdict":"PASS","commit_sha":"{SAMPLE_SHA}","attestation_digest":"{SAMPLE_DIGEST_A}"}}]"#
        );
        let dup_payload = sample_standard_payload(
            SAMPLE_AUTHORITY,
            "PASS",
            SAMPLE_SHA,
            SAMPLE_ISSUED,
            SAMPLE_EXPIRES,
            SAMPLE_SIG,
            &dup_reviews,
        );
        assert_eq!(
            validate_evidence_schema_for_policy(&dup_payload, &policy, SAMPLE_SHA, SAMPLE_NOW),
            Err("duplicate-review-attestation-digest".to_owned())
        );

        let reviews = sample_reviews(SAMPLE_SHA);
        let max_valid_exp = SAMPLE_ISSUED + policy.max_evidence_validity_hours * 3600;
        let ok_edge = sample_standard_payload(
            SAMPLE_AUTHORITY,
            "PASS",
            SAMPLE_SHA,
            SAMPLE_ISSUED,
            max_valid_exp,
            SAMPLE_SIG,
            &reviews,
        );
        assert_eq!(
            validate_evidence_schema_for_policy(&ok_edge, &policy, SAMPLE_SHA, SAMPLE_NOW),
            Ok(())
        );
        for too_long in [max_valid_exp + 1, u64::MAX] {
            let bad = sample_standard_payload(
                SAMPLE_AUTHORITY,
                "PASS",
                SAMPLE_SHA,
                SAMPLE_ISSUED,
                too_long,
                SAMPLE_SIG,
                &reviews,
            );
            assert_eq!(
                validate_evidence_schema_for_policy(&bad, &policy, SAMPLE_SHA, SAMPLE_NOW),
                Err("evidence-validity-exceeds-policy".to_owned())
            );
        }
    }

    #[test]
    fn emergency_evidence_enforces_followup_deadline_and_partial_quorum_expiry() {
        let policy = sample_policy();
        let deadline = SAMPLE_ISSUED + 1000;
        let one_review = sample_single_review(SAMPLE_SHA);
        let two_reviews = sample_reviews(SAMPLE_SHA);
        let mk_emergency = |reviews: &str, expires: u64| {
            format!(
                r#"{{"authority":"{SAMPLE_AUTHORITY}","verdict":"PASS","review_mode":"emergency_sec","commit_sha":"{SAMPLE_SHA}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{expires},"signature":"{SAMPLE_SIG}","reviews":{reviews},"security_authorization":{{"authorizer_id":"sec-lead","role":"security","commit_sha":"{SAMPLE_SHA}","signature":"{SAMPLE_SIG}","followup_deadline_unix":{deadline}}}}}"#
            )
        };

        // Partial quorum before deadline with expiry <= deadline passes.
        let partial_ok = mk_emergency(&one_review, deadline);
        assert_eq!(
            validate_evidence_schema_for_policy(&partial_ok, &policy, SAMPLE_SHA, deadline - 1),
            Ok(())
        );
        // Partial quorum whose expiry exceeds the follow-up deadline fails.
        let partial_over_exp = mk_emergency(&one_review, deadline + 100);
        assert_eq!(
            validate_evidence_schema_for_policy(
                &partial_over_exp,
                &policy,
                SAMPLE_SHA,
                deadline - 1
            ),
            Err("emergency-partial-evidence-exceeds-deadline".to_owned())
        );
        // Partial quorum evaluated at or after deadline fails.
        assert_eq!(
            validate_evidence_schema_for_policy(&partial_over_exp, &policy, SAMPLE_SHA, deadline),
            Err("emergency-followup-overdue".to_owned())
        );
        // Complete quorum (>= minimum_independent_reviews) remains valid at/after deadline
        // within normal bounded validity.
        let complete = mk_emergency(&two_reviews, deadline + 500);
        assert_eq!(
            validate_evidence_schema_for_policy(&complete, &policy, SAMPLE_SHA, deadline),
            Ok(())
        );
        assert_eq!(
            validate_evidence_schema_for_policy(&complete, &policy, SAMPLE_SHA, deadline + 100),
            Ok(())
        );
    }

    #[test]
    fn toml_parser_rejects_missing_cross_line_comma_duplicate_tables_and_supports_array_of_tables()
    {
        let base = "activation_enabled = false\ngatekeeper_authority = \"munio-gatekeeper\"\nexpected_app_id = 5978459\nrequired_check_context = \"munio/gatekeeper\"\nallowed_ruleset_source_type = \"Repository\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\nmax_evidence_validity_hours = 24\n";
        // Omitting max_evidence_validity_hours must fail closed.
        let missing_validity = "activation_enabled = false\ngatekeeper_authority = \"munio-gatekeeper\"\nexpected_app_id = 5978459\nrequired_check_context = \"munio/gatekeeper\"\nallowed_ruleset_source_type = \"Repository\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\n";
        assert_eq!(
            parse_gatekeeper_policy(missing_validity),
            Err("missing-max-evidence-validity-hours".to_owned())
        );
        // Missing comma across multiline array lines must fail.
        let missing_comma = format!("{base}[extra]\narr = [\n  \"a\"\n  \"b\"\n]\n");
        assert_eq!(
            parse_gatekeeper_policy(&missing_comma),
            Err("malformed-gatekeeper-config".to_owned())
        );
        // Repeated table declaration with different keys must fail.
        let dup_table = format!("{base}[extra]\na = 1\n[extra]\nb = 2\n");
        assert_eq!(
            parse_gatekeeper_policy(&dup_table),
            Err("duplicate-gatekeeper-config-table".to_owned())
        );
        // Whitespace-aliased table header must be canonicalized and rejected as duplicate.
        let alias_table = format!("{base}[a.b]\nx = 1\n[a . b]\ny = 2\n");
        assert_eq!(
            parse_gatekeeper_policy(&alias_table),
            Err("duplicate-gatekeeper-config-table".to_owned())
        );
        // Scalar/table path conflict must fail.
        let scalar_conflict = format!("{base}[parent]\nextra = 1\n[parent.extra]\na = 2\n");
        assert_eq!(
            parse_gatekeeper_policy(&scalar_conflict),
            Err("malformed-gatekeeper-config".to_owned())
        );
        // Valid repeated [[extra]] array-of-tables elements with the same key must pass.
        let valid_aot = format!("{base}[[extra]]\nk = \"one\"\n[[extra]]\nk = \"two\"\n");
        assert!(parse_gatekeeper_policy(&valid_aot).is_ok());
        // Valid repeated subtable [annotation.detail] under distinct [[annotation]] elements.
        let valid_aot_subtable = format!(
            "{base}[[annotation]]\nname = \"a\"\n[annotation.detail]\ncode = 1\n[[annotation]]\nname = \"b\"\n[annotation.detail]\ncode = 2\n"
        );
        assert!(parse_gatekeeper_policy(&valid_aot_subtable).is_ok());
        // Duplicate [annotation.detail] under the SAME [[annotation]] element must still fail.
        let dup_aot_subtable = format!(
            "{base}[[annotation]]\nname = \"a\"\n[annotation.detail]\ncode = 1\n[annotation.detail]\ncode = 2\n"
        );
        assert_eq!(
            parse_gatekeeper_policy(&dup_aot_subtable),
            Err("duplicate-gatekeeper-config-table".to_owned())
        );
        // Quoted dotted key `"meta.x"` inside a table is distinct from nested table `[outer.meta.x]`.
        let valid_quoted_dotted =
            format!("{base}[outer]\n\"meta.x\" = \"scalar\"\n[outer.meta.x]\nk = 1\n");
        assert!(parse_gatekeeper_policy(&valid_quoted_dotted).is_ok());
        // True scalar/nested-table prefix conflict (`meta = 1` vs `[outer.meta.x]`) must still fail.
        let prefix_conflict = format!("{base}[outer]\nmeta = 1\n[outer.meta.x]\nk = 1\n");
        assert_eq!(
            parse_gatekeeper_policy(&prefix_conflict),
            Err("malformed-gatekeeper-config".to_owned())
        );
        // Implicit ancestor tables created by `[t.a.b]` cannot later be redefined as scalars
        // or arrays of tables, while explicit reopening `[t.a]` remains valid TOML.
        let implicit_to_scalar = format!("{base}[t.a.b]\nx = 1\n[t]\na = 1\n");
        assert_eq!(
            parse_gatekeeper_policy(&implicit_to_scalar),
            Err("malformed-gatekeeper-config".to_owned())
        );
        let implicit_to_aot = format!("{base}[t.a.b]\nx = 1\n[[t.a]]\nx = 2\n");
        assert_eq!(
            parse_gatekeeper_policy(&implicit_to_aot),
            Err("malformed-gatekeeper-config".to_owned())
        );
        let implicit_to_explicit = format!("{base}[t.a.b]\nx = 1\n[t.a]\ny = 2\n");
        assert!(parse_gatekeeper_policy(&implicit_to_explicit).is_ok());
        // TOML 1.0 basic strings allow literal TAB (U+0009) and forbid unescaped DEL (U+007F)
        // in both values and quoted keys.
        let valid_tab = format!("{base}[extra]\nnote = \"col1\tcol2\"\n");
        assert!(parse_gatekeeper_policy(&valid_tab).is_ok());
        let del_in_value = format!("{base}[extra]\nnote = \"bad\u{007F}val\"\n");
        assert_eq!(
            parse_gatekeeper_policy(&del_in_value),
            Err("malformed-gatekeeper-config".to_owned())
        );
        let del_in_key = format!("{base}[extra]\n\"bad\u{007F}key\" = \"ok\"\n");
        assert_eq!(
            parse_gatekeeper_policy(&del_in_key),
            Err("malformed-gatekeeper-config".to_owned())
        );
        // TOML 1.0 lexical whitespace is strictly ASCII space (0x20) and TAB (0x09).
        // Non-TOML Unicode whitespace (e.g. NBSP U+00A0) must be rejected at lexical boundaries,
        // while ASCII space/TAB and Unicode inside quoted strings remain accepted.
        let valid_ascii_ws = "\tactivation_enabled\t = \tfalse\t\n\tgatekeeper_authority\t = \t\"munio-gatekeeper\"\t\nexpected_app_id = 5978459\nrequired_check_context = \"munio/gatekeeper\"\nallowed_ruleset_source_type = \"Repository\"\nminimum_independent_reviews =\t2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\nmax_evidence_validity_hours = 24\n[\textra\t]\nitems = [\t\"ok\u{00A0}inside\"\t,\t\"two\"\t]\n";
        assert!(parse_gatekeeper_policy(valid_ascii_ws).is_ok());
        for bad_ws in [
            "activation_enabled = false\ngatekeeper_authority = \"munio-gatekeeper\"\nminimum_independent_reviews =\u{00A0}2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\nmax_evidence_validity_hours = 24\n".to_owned(),
            format!("{base}\u{00A0}extra = 1\n"),
            format!("{base}[\u{00A0}extra]\na = 1\n"),
            format!("{base}[extra]\narr = [\"a\"\u{00A0}, \"b\"]\n"),
        ] {
            assert!(
                parse_gatekeeper_policy(&bad_ws).is_err(),
                "expected rejection for non-TOML lexical whitespace"
            );
        }
        // Quoted table path segments with escaped quotes/backslashes and out-of-range
        // max_evidence_validity_hours bounds.
        let escaped_table_path = format!("{base}[\"a.b\".\"c\\\"d\\\\e\"]\nk = 1\n");
        assert!(parse_gatekeeper_policy(&escaped_table_path).is_ok());
        for bad_validity in [0, 169] {
            let bad_cfg = format!(
                "activation_enabled = false\ngatekeeper_authority = \"munio-gatekeeper\"\nminimum_independent_reviews = 2\nemergency_pre_merge_reviews = 1\nemergency_sec_deadline_hours = 72\nmax_evidence_validity_hours = {bad_validity}\n"
            );
            assert_eq!(
                parse_gatekeeper_policy(&bad_cfg),
                Err("invalid-max-evidence-validity-hours".to_owned())
            );
        }
        // Identity registry parsing covers single-line, multi-line, empty, and malformed inputs.
        let reg = parse_identity_registry(
            "[reviewers]\nregistered = [\n  \"rev_01\",\n  \"rev_02\",\n]\n[reviewers.aliases]\nrev_01 = [\"r1@example.org\"]\nrev_02 = [\"r2@example.org\"]\n[security_authorizers]\nregistered = [\"sec_01\"]\n[security_authorizers.aliases]\nsec_01 = [\"s1@example.org\"]\n",
        );
        assert!(reg.is_ok());
        if let Ok(r) = reg {
            assert!(r.registered_reviewers.contains("rev_01"));
            assert!(r.registered_reviewers.contains("rev_02"));
            assert!(r.registered_security_authorizers.contains("sec_01"));
        }
        assert_eq!(
            parse_identity_registry("[reviewers]\nregistered = \"not-an-array\"\n"),
            Err("malformed-identity-registry".to_owned())
        );
        assert_eq!(
            parse_identity_registry("[reviewers]\nregistered = [\"rev_01\"\n"),
            Err("malformed-identity-registry".to_owned())
        );
        assert_eq!(
            parse_identity_registry("[reviewers]\nregistered = [\"   \"]\n"),
            Err("empty-registered-identity".to_owned())
        );
    }

    #[test]
    fn evidence_schema_with_identities_enforces_registration_and_author_exclusion() {
        let policy = sample_policy();
        let payload = sample_standard_payload(
            SAMPLE_AUTHORITY,
            "PASS",
            SAMPLE_SHA,
            SAMPLE_ISSUED,
            SAMPLE_EXPIRES,
            SAMPLE_SIG,
            &sample_reviews(SAMPLE_SHA),
        );
        let registered: BTreeSet<String> = ["rev_01".to_owned(), "rev-02".to_owned()]
            .into_iter()
            .collect();
        let security_authorizers: BTreeSet<String> = ["sec-lead".to_owned()].into_iter().collect();
        let excluded: BTreeSet<String> = ["contrib-author".to_owned()].into_iter().collect();
        let declared_non_reviewers: BTreeSet<String> =
            ["contrib-author".to_owned()].into_iter().collect();
        let empty_non_reviewers = BTreeSet::new();
        let empty_aliases = BTreeMap::new();
        let ok_ctx = ContributionIdentityContext {
            registered_reviewers: &registered,
            registered_security_authorizers: &security_authorizers,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &declared_non_reviewers,
            excluded_identities: &excluded,
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &payload, &policy, SAMPLE_SHA, SAMPLE_NOW, &ok_ctx
            ),
            Ok(())
        );
        let unmapped_contrib_ctx = ContributionIdentityContext {
            registered_reviewers: &registered,
            registered_security_authorizers: &security_authorizers,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &empty_non_reviewers,
            excluded_identities: &excluded,
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &payload,
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &unmapped_contrib_ctx
            ),
            Err("unmapped-contributor-identity".to_owned())
        );

        // Unregistered reviewer identity must fail closed.
        let incomplete_registry: BTreeSet<String> = ["rev_01".to_owned()].into_iter().collect();
        let unregistered_ctx = ContributionIdentityContext {
            registered_reviewers: &incomplete_registry,
            registered_security_authorizers: &security_authorizers,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &declared_non_reviewers,
            excluded_identities: &excluded,
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &payload,
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &unregistered_ctx
            ),
            Err("unregistered-reviewer-identity".to_owned())
        );

        // Author or committer appearing in the reviewer quorum (directly or via alias) must fail closed.
        let self_review_excluded: BTreeSet<String> = ["rev-02".to_owned()].into_iter().collect();
        let non_independent_ctx = ContributionIdentityContext {
            registered_reviewers: &registered,
            registered_security_authorizers: &security_authorizers,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &empty_non_reviewers,
            excluded_identities: &self_review_excluded,
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &payload,
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &non_independent_ctx
            ),
            Err("non-independent-reviewer-identity".to_owned())
        );
        let alias_map = BTreeMap::from([(
            "rev-02".to_owned(),
            BTreeSet::from(["alice@example.org".to_owned()]),
        )]);
        let email_excluded: BTreeSet<String> =
            ["Alice@Example.Org".to_owned()].into_iter().collect();
        let alias_excluded_ctx = ContributionIdentityContext {
            registered_reviewers: &registered,
            registered_security_authorizers: &security_authorizers,
            identity_aliases: &alias_map,
            non_reviewer_contributors: &empty_non_reviewers,
            excluded_identities: &email_excluded,
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &payload,
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &alias_excluded_ctx
            ),
            Err("non-independent-reviewer-identity".to_owned())
        );

        // Emergency security authorization identity binding: distinct registered security
        // principal passes; unregistered, wrong-role, excluded author/committer, and counted
        // reviewer all fail closed.
        let deadline = SAMPLE_ISSUED + 72 * 3600;
        let single_review = sample_single_review(SAMPLE_SHA);
        let mk_emergency = |authorizer_id: &str| {
            format!(
                r#"{{"authority":"{SAMPLE_AUTHORITY}","verdict":"PASS","review_mode":"emergency_sec","reviews":{single_review},"commit_sha":"{SAMPLE_SHA}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{SAMPLE_SIG}","security_authorization":{{"authorizer_id":"{authorizer_id}","role":"security","commit_sha":"{SAMPLE_SHA}","signature":"{SAMPLE_SIG}","followup_deadline_unix":{deadline}}}}}"#
            )
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &mk_emergency("sec-lead"),
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &ok_ctx,
            ),
            Ok(())
        );
        assert_eq!(
            validate_evidence_schema_with_identities(
                &mk_emergency("unknown-sec"),
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &ok_ctx,
            ),
            Err("unregistered-security-authorizer".to_owned())
        );
        assert_eq!(
            validate_evidence_schema_with_identities(
                &mk_emergency("rev-02"),
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &ok_ctx,
            ),
            Err("unauthorized-security-authorizer-role".to_owned())
        );
        assert_eq!(
            validate_evidence_schema_with_identities(
                &mk_emergency("rev_01"),
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &ok_ctx,
            ),
            Err("non-independent-security-authorizer".to_owned())
        );
        let excluded_sec: BTreeSet<String> = ["sec-lead".to_owned()].into_iter().collect();
        let excluded_sec_ctx = ContributionIdentityContext {
            registered_reviewers: &registered,
            registered_security_authorizers: &security_authorizers,
            identity_aliases: &empty_aliases,
            non_reviewer_contributors: &empty_non_reviewers,
            excluded_identities: &excluded_sec,
        };
        assert_eq!(
            validate_evidence_schema_with_identities(
                &mk_emergency("sec-lead"),
                &policy,
                SAMPLE_SHA,
                SAMPLE_NOW,
                &excluded_sec_ctx,
            ),
            Err("non-independent-security-authorizer".to_owned())
        );

        let zero_app_id = "schema_version = 1\n\
            activation_enabled = false\n\
            required_check_context = \"munio/gatekeeper\"\n\
            expected_app_id = 0\n\
            gatekeeper_authority = \"munio-gatekeeper\"\n\
            minimum_independent_reviews = 2\n\
            emergency_pre_merge_reviews = 1\n\
            emergency_sec_deadline_hours = 72\n\
            max_evidence_validity_hours = 24\n\
            allowed_ruleset_source_type = \"Repository\"\n";
        assert_eq!(
            parse_gatekeeper_policy(zero_app_id),
            Err("malformed-gatekeeper-config".to_owned())
        );
        for blank_field_cfg in [
            zero_app_id
                .replace("expected_app_id = 0", "expected_app_id = 5978459")
                .replace(
                    "required_check_context = \"munio/gatekeeper\"",
                    "required_check_context = \"   \"",
                ),
            zero_app_id
                .replace("expected_app_id = 0", "expected_app_id = 5978459")
                .replace(
                    "allowed_ruleset_source_type = \"Repository\"",
                    "allowed_ruleset_source_type = \"   \"",
                ),
        ] {
            assert_eq!(
                parse_gatekeeper_policy(&blank_field_cfg),
                Err("malformed-gatekeeper-config".to_owned())
            );
        }

        // `parse_identity_registry` parses reviewers, security authorizers, aliases, and gatekeeper app metadata,
        // while ignoring unrelated sections and array-of-tables entries cleanly.
        let reg_toml = "\
[apps.gatekeeper]
slug = \"anattix-munio-gatekeeper\"
app_id = 5978459
required_check_context = \"munio/gatekeeper\"

[apps.other]
slug = \"anattix-munio-other\"
app_id = 9999999

[reviewers]
registered = [\"rev_alpha\", \"rev_beta\"]

[reviewers.aliases]
rev_alpha = [\"Alice Example\", \"alice@example.org\"]
rev_beta = [\"Bob Example\", \"bob@example.org\"]

[reviewers.other]
notes = [\"ignored\"]

[security_authorizers]
registered = [\"sec_lead\"]

[security_authorizers.aliases]
sec_lead = [\"sec@example.org\"]

[other]
registered = [\"NOT VALID ID!\"]

[other.aliases]
foo = [\"   \"]

[[custom_entries]]
name = \"first\"

[[custom_entries]]
name = \"second\"

[[custom_entries]]
name = \"third\"
";
        let parsed = parse_identity_registry(reg_toml);
        assert!(parsed.is_ok(), "valid registry must parse: {parsed:?}");
        if let Ok(reg) = parsed {
            assert_eq!(
                reg.gatekeeper_slug.as_deref(),
                Some("anattix-munio-gatekeeper")
            );
            assert_eq!(reg.gatekeeper_app_id, Some(5_978_459));
            assert_eq!(
                reg.gatekeeper_check_context.as_deref(),
                Some("munio/gatekeeper")
            );
            assert_eq!(
                reg.other_apps.get("other"),
                Some(&DeclaredAppIdentity {
                    slug: Some("anattix-munio-other".to_owned()),
                    app_id: Some(9_999_999),
                })
            );
            assert!(reg.registered_reviewers.contains("rev_alpha"));
            assert!(reg.registered_security_authorizers.contains("sec_lead"));
            assert!(!reg.registered_reviewers.contains("NOT VALID ID!"));
            assert!(!reg.identity_aliases.contains_key("foo"));
            assert_eq!(
                reg.identity_aliases
                    .get("rev_alpha")
                    .map(|set| set.contains("alice example") && set.contains("alice@example.org")),
                Some(true)
            );
            let excluded_by_alias: BTreeSet<String> =
                ["alice@example.org".to_owned()].into_iter().collect();
            let alias_ctx = ContributionIdentityContext {
                registered_reviewers: &reg.registered_reviewers,
                registered_security_authorizers: &reg.registered_security_authorizers,
                identity_aliases: &reg.identity_aliases,
                non_reviewer_contributors: &reg.non_reviewer_contributors,
                excluded_identities: &excluded_by_alias,
            };
            assert!(alias_ctx.is_excluded("rev_alpha"));
            assert!(!alias_ctx.is_excluded("rev_beta"));
            assert!(alias_ctx.is_mapped_contributor_identity("alice@example.org"));
            assert!(alias_ctx.is_mapped_contributor_identity("rev_alpha"));
            assert!(!alias_ctx.is_mapped_contributor_identity("unknown@example.org"));
        }
        let reg_with_contributors = parse_identity_registry(
            "[contributors]\nnon_reviewers = [\"ext@example.org\", \"External Contrib\"]\n",
        );
        assert!(reg_with_contributors.is_ok());
        if let Ok(reg) = reg_with_contributors {
            assert!(reg.non_reviewer_contributors.contains("ext@example.org"));
            assert!(reg.non_reviewer_contributors.contains("external contrib"));
        }

        // Duplicate table, duplicate key, scalar/table conflict, invalid reviewer ID, empty alias,
        // and invalid `[apps.gatekeeper]` fields must fail closed.
        for (bad_reg, expected_err) in [
            (
                "[reviewers]\nregistered = [\"rev_a\"]\n[reviewers]\nregistered = [\"rev_b\"]\n",
                "duplicate-identity-registry-table",
            ),
            (
                "[reviewers]\nregistered = [\"rev_a\"]\nregistered = [\"rev_b\"]\n",
                "duplicate-identity-registry-key",
            ),
            (
                "[parent.extra]\na = 1\n[parent]\nextra = 2\n",
                "malformed-identity-registry",
            ),
            (
                "[reviewers]\nregistered = [\"BAD ID!\"]\n",
                "invalid-registered-identity",
            ),
            (
                "[reviewers.aliases]\nrev_alpha = [\"   \"]\n",
                "empty-identity-alias",
            ),
            (
                "[apps.gatekeeper]\napp_id = 0\n",
                "malformed-identity-registry",
            ),
            (
                "[apps.gatekeeper]\nrequired_check_context = \"   \"\n",
                "malformed-identity-registry",
            ),
            (
                "[apps.gatekeeper]\nrequired_check_context = 123\n",
                "malformed-identity-registry",
            ),
            (
                "[reviewers.aliases]\nrev_alpha = [\"shared@example.org\"]\nrev_beta = [\"SHARED@example.org\"]\n",
                "duplicate-identity-alias",
            ),
            (
                "[reviewers.aliases]\nrev_alpha = [\"shared@example.org\"]\n[security_authorizers.aliases]\nsec_lead = [\"shared@example.org\"]\n",
                "duplicate-identity-alias",
            ),
            (
                "[reviewers]\nregistered = [\"rev_alpha\", \"rev_beta\"]\n[reviewers.aliases]\nrev_alpha = [\"rev_beta\"]\n",
                "duplicate-identity-alias",
            ),
            (
                "[reviewers]\nregistered = [\"rev_alpha\"]\n",
                "missing-identity-alias",
            ),
            (
                "[reviewers]\nregistered = [\"rev_alpha\"]\n[reviewers.aliases]\nrev_alpha = []\n",
                "missing-identity-alias",
            ),
            (
                "[security_authorizers]\nregistered = [\"sec_lead\"]\n",
                "missing-identity-alias",
            ),
            (
                "[contributors]\nnon_reviewers = [\"   \"]\n",
                "empty-contributor-identity",
            ),
            (
                "[contributors]\nnon_reviewers = \"not-an-array\"\n",
                "malformed-identity-registry",
            ),
            (
                "[reviewers]\nregistered = [\"rev_alpha\"]\n[reviewers.aliases]\nrev_alpha = [\"alice@example.org\"]\n[contributors]\nnon_reviewers = [\"alice@example.org\"]\n",
                "duplicate-identity-alias",
            ),
            (
                "[reviewers]\nregistered = [\"rev_alpha\"]\n[reviewers.aliases]\nrev_alpha = [\"alice@example.org\"]\n[contributors]\nnon_reviewers = [\"rev_alpha\"]\n",
                "duplicate-identity-alias",
            ),
        ] {
            assert_eq!(
                parse_identity_registry(bad_reg),
                Err(expected_err.to_owned()),
                "expected {expected_err} for:\n{bad_reg}"
            );
        }
        let unrelated_section = parse_identity_registry("[other]\nnon_reviewers = [\"ghost\"]\n");
        assert!(unrelated_section.is_ok());
        assert!(
            unrelated_section
                .map(|r| r.non_reviewer_contributors.is_empty())
                .unwrap_or(false)
        );

        let pub_toml = "\
[apps.gatekeeper]
slug = \"anattix-munio-gatekeeper\"
app_id = 5978459

[apps.metadata_publisher]
slug = \"anattix-munio-metadata-publisher\"
provisioned = true
app_id = 7770001
permissions = [
  \"metadata:read\",
  \"issues:write\",
]

[apps.observer]
slug = \"anattix-munio-observer\"
app_id = 7770002
provisioned = true
";
        let pub_parsed = parse_identity_registry(pub_toml);
        assert_eq!(
            pub_parsed
                .as_ref()
                .ok()
                .and_then(|r| r.gatekeeper_slug.as_deref()),
            Some("anattix-munio-gatekeeper")
        );
        assert_eq!(
            pub_parsed
                .as_ref()
                .ok()
                .and_then(|r| r.other_apps.get("observer")),
            Some(&DeclaredAppIdentity {
                slug: Some("anattix-munio-observer".to_owned()),
                app_id: Some(7_770_002),
            })
        );
        assert_eq!(
            pub_parsed
                .as_ref()
                .ok()
                .and_then(|r| r.metadata_publisher.as_ref()),
            Some(&MetadataPublisherIdentity {
                slug: Some("anattix-munio-metadata-publisher".to_owned()),
                provisioned: Some(true),
                app_id: Some(7_770_001),
                has_required_check_context: false,
                permissions: Some(vec!["metadata:read".to_owned(), "issues:write".to_owned()]),
            })
        );
        let pub_ctx_scalar = parse_identity_registry(
            "[apps.metadata_publisher]\nrequired_check_context = \"munio/gatekeeper\"\n",
        );
        assert_eq!(
            pub_ctx_scalar
                .ok()
                .and_then(|r| r.metadata_publisher)
                .map(|p| p.has_required_check_context),
            Some(true)
        );
        let pub_ctx_array = parse_identity_registry(
            "[apps.metadata_publisher]\nrequired_check_context = [\"munio/gatekeeper\"]\n",
        );
        assert_eq!(
            pub_ctx_array
                .ok()
                .and_then(|r| r.metadata_publisher)
                .map(|p| p.has_required_check_context),
            Some(true)
        );
        let unrelated_ctx_arrays = parse_identity_registry(
            "[apps.other]\nrequired_check_context = [\"ignored\"]\n[other.metadata_publisher]\nrequired_check_context = [\"ignored\"]\n",
        );
        assert_eq!(
            unrelated_ctx_arrays.ok().and_then(|r| r.metadata_publisher),
            None
        );
        let explicit_apps = parse_identity_registry(
            "[apps]\n[apps.gatekeeper]\nslug = \"anattix-munio-gatekeeper\"\napp_id = 5978459\n",
        );
        assert_eq!(
            explicit_apps
                .as_ref()
                .ok()
                .and_then(|r| r.gatekeeper_app_id),
            Some(5_978_459)
        );
        assert_eq!(
            parse_identity_registry("[apps]\n[apps]\n"),
            Err("duplicate-identity-registry-table".to_owned())
        );
        for bad_pub in [
            "[[apps]]\n",
            "[[apps]]\n[apps.observer]\nslug = \"a\"\n",
            "[[apps.gatekeeper]]\nslug = \"a\"\n",
            "[[apps.observer]]\nslug = \"anattix-munio-metadata-publisher\"\n[[apps.observer]]\nslug = \"anattix-munio-observer\"\n",
            "[[apps.metadata_publisher]]\nslug = \"a\"\n",
            "[apps.gatekeeper.nested]\nslug = \"a\"\n",
            "[apps.observer.nested]\nslug = \"a\"\n",
            "[apps.metadata_publisher.nested]\nslug = \"a\"\n",
            "[apps.metadata_publisher]\nslug = 123\n",
            "[apps.metadata_publisher]\nprovisioned = \"false\"\n",
            "[apps.metadata_publisher]\napp_id = 0\n",
            "[apps.metadata_publisher]\napp_id = -1\n",
            "[apps.metadata_publisher]\napp_id = \"5978459\"\n",
            "[apps.metadata_publisher]\npermissions = \"issues:write\"\n",
            "[apps.metadata_publisher]\npermissions = [1]\n",
            "[apps.metadata_publisher]\nunknown_key = \"x\"\n",
            "[apps.metadata_publisher]\nunknown_arr = [\"x\"]\n",
            "[apps.gatekeeper]\nslug = \"   \"\n",
            "[apps.gatekeeper]\nslug = 123\n",
            "[apps.observer]\nslug = \"   \"\n",
            "[apps.observer]\nslug = 123\n",
            "[apps.observer]\napp_id = 0\n",
            "[apps.observer]\napp_id = \"123\"\n",
        ] {
            assert_eq!(
                parse_identity_registry(bad_pub),
                Err("malformed-identity-registry".to_owned()),
                "expected malformed-identity-registry for:\n{bad_pub}"
            );
        }
    }

    #[test]
    fn verify_kani_log_output_enforces_success_and_cover_satisfiability() {
        // Every harness unconditionally requires at least one satisfied `kani::cover!` witness;
        // unreachable harness checks are allowed only when their structured property class
        // proves compiler/CBMC instrumentation origin (never for `.assertion.` checks).
        let compiler_checks_prefix = "\
SAT checker: instance is UNSATISFIABLE
Check 1: foo::bar.assertion.1
\t - Status: SUCCESS
Check 2: foo::bar.cover.notdigits
\t - Status: SUCCESS
Check 3: foo::bar.cover.
\t - Status: SUCCESS
Check 4: foo::bar.assertion.notdigits
\t - Status: UNREACHABLE
\t - Description: \"assertion failed: ignored\"
Check 5: foo::bar.assertion.
\t - Status: UNREACHABLE
\t - Description: \"assertion failed: ignored\"
Check 6: other::helper.assertion.1
\t - Status: UNREACHABLE
\t - Description: \"assertion failed: helper path unreachable\"
Check 7: notfoo::bar.assertion.1
\t - Status: UNREACHABLE
\t - Description: \"assertion failed: mismatched prefix\"
Check 8: pointer_dereference.1
\t - Status: UNREACHABLE
\t - Description: \"dereference failure: pointer NULL\"
Check 9: .cover.1
\t - Status: SATISFIED
Check 10: foo::bar..1
\t - Status: UNREACHABLE
Check 11: foo::bar.unsupported_construct.1
\t - Status: SUCCESS
Check 12: crate_name::foo::bar.array_bounds.1
\t - Status: SUCCESS
Check 13: foo::bar.unreachable.1
\t - Status: SUCCESS
Check 14: other::helper::{closure#0}.assertion.1
\t - Status: UNREACHABLE
Check 15: foo::bar_other::{closure#0}.assertion.1
\t - Status: UNREACHABLE
";
        let no_cover = format!(
            "{compiler_checks_prefix}SUMMARY:\n ** 0 of 15 failed (8 unreachable)\n\nVERIFICATION:- SUCCESSFUL\n"
        );
        let no_cover_err = verify_kani_log_output("foo::bar", &no_cover);
        assert!(
            matches!(no_cover_err, Err(ref err) if err.contains("requires at least one satisfied `kani::cover!`")),
            "expected unconditional no-cover rejection (malformed `.cover.1` must not count), got {no_cover_err:?}"
        );

        let mut structured_compiler_block = String::from(compiler_checks_prefix);
        let structured_classes = [
            "arithmetic_overflow",
            "array_bounds",
            "bit_count",
            "bounds_check",
            "division-by-zero",
            "exact_div",
            "finite_check",
            "overflow",
            "pointer",
            "pointer_arithmetic",
            "pointer_dereference",
            "pointer_primitives",
            "undefined_shift",
            "unwind",
        ];
        for (idx, class) in structured_classes.iter().enumerate() {
            let check_num = 16 + idx;
            let owner = match idx % 3 {
                0 => "crate_name::foo::bar",
                1 => "foo::bar",
                _ => "crate_name::foo::bar::{closure#0}",
            };
            structured_compiler_block.push_str(&format!(
                "Check {check_num}: {owner}.{class}.1\n\t - Status: UNREACHABLE\n\t - Description: \"compiler check ({class})\"\n"
            ));
        }
        let compiler_checks_with_cover = format!(
            "{structured_compiler_block}Check 99: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 0 of 29 failed (22 unreachable)\n ** 1 of 1 cover property satisfied\n\nVERIFICATION:- SUCCESSFUL\n"
        );
        assert_eq!(
            verify_kani_log_output("foo::bar", &compiler_checks_with_cover),
            Ok(())
        );

        // Harness with satisfied cover checks (plural and singular summary lines) succeeds.
        let two_covers_ok = "\
Check 1: foo::bar.cover.1
\t - Status: SATISFIED
Check 2: foo::bar.cover.2
\t - Status: SATISFIED
SUMMARY:
 ** 0 of 8 failed (1 unreachable)

 ** 2 of 2 cover properties satisfied

VERIFICATION:- SUCCESSFUL
";
        assert!(verify_kani_log_output("foo::bar", two_covers_ok).is_ok());

        let one_cover_ok = "\
Check 1: foo::bar.cover.1
\t - Status: SATISFIED
SUMMARY:
 ** 0 of 5 failed

 ** 1 of 1 cover property satisfied

VERIFICATION:- SUCCESSFUL
";
        assert!(verify_kani_log_output("foo::bar", one_cover_ok).is_ok());

        // Unsatisfiable, unreachable, missing-status, malformed, or mismatched logs fail closed
        // for their specific error condition.
        for (bad, expected_err) in [
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 0 of 1 failed\n ** 1 of 1 cover property satisfied\n",
                "VERIFICATION:- SUCCESSFUL",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: UNSATISFIABLE\nSUMMARY:\n ** 0 of 1 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "UNSATISFIABLE",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: UNREACHABLE\nSUMMARY:\n ** 0 of 1 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "UNREACHABLE",
            ),
            (
                "Check 1: foo::bar.cover.1\nCheck 2: foo::bar.assertion.1\n\t - Status: SUCCESS\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "cover check `foo::bar.cover.1` missing status before next check",
            ),
            (
                "Check 1: foo::bar.cover.1\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "cover check `foo::bar.cover.1` missing status before SUMMARY",
            ),
            (
                "Check 1: foo::bar.assertion.1\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `foo::bar.assertion.1` missing status before next check",
            ),
            (
                "Check 1: foo::bar.assertion.1\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `foo::bar.assertion.1` missing status before SUMMARY",
            ),
            (
                "Check 1: foo::bar.array_bounds.1\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "compiler check `foo::bar.array_bounds.1` missing status before next check",
            ),
            (
                "Check 1: foo::bar.array_bounds.1\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "compiler check `foo::bar.array_bounds.1` missing status before SUMMARY",
            ),
            (
                "Check 1: foo::bar.unsupported_construct.1\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "check `foo::bar.unsupported_construct.1` missing status before next check",
            ),
            (
                "Check 1: foo::bar.unsupported_construct.1\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "check `foo::bar.unsupported_construct.1` missing status before SUMMARY",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 2 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "satisfied only 1 of 2",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "malformed kani cover summary",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** x of 1 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "malformed kani cover summary",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of y cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "malformed kani cover summary",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 2 of 2 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "disagreed with satisfied cover checks",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 0 of 5 failed\nVERIFICATION:- SUCCESSFUL\n",
                "without a cover summary line",
            ),
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: \"assertion failed: parsed.is_ok()\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `foo::bar.assertion.1` is UNREACHABLE",
            ),
            (
                "Check 1: my_crate::foo::bar.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: \"assertion `left == right` failed\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `my_crate::foo::bar.assertion.1` is UNREACHABLE",
            ),
            // User assertion spoofing a compiler prefix must fail closed.
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: \"attempt to spoof compiler check\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "lack structured compiler provenance",
            ),
            // Exact compiler description text on an `.assertion.` check is insufficient without structured provenance.
            (
                "Check 1: crate_name::foo::bar.assertion.2\n\t - Status: UNREACHABLE\n\t - Description: \"attempt to add with overflow\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "lack structured compiler provenance",
            ),
            (
                "Check 1: foo::bar.assertion.3\n\t - Status: UNREACHABLE\n\t - Description: \"index out of bounds: the length is 4 but the index is 4\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "lack structured compiler provenance",
            ),
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: FAILURE\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `foo::bar.assertion.1` reported `FAILURE`",
            ),
            (
                "Check 1: foo::bar.array_bounds.1\n\t - Status: FAILURE\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "compiler check `foo::bar.array_bounds.1` reported `FAILURE`",
            ),
            (
                "Check 1: foo::bar.unsupported_construct.1\n\t - Status: UNREACHABLE\n\t - Description: \"attempt to add with overflow\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "unclassified check `foo::bar.unsupported_construct.1` is UNREACHABLE",
            ),
            (
                "Check 1: foo::bar.safety_check.1\n\t - Status: UNREACHABLE\n\t - Description: \"user-callable safety check\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "unclassified check `foo::bar.safety_check.1` is UNREACHABLE",
            ),
            (
                "Check 1: foo::bar.unreachable.1\n\t - Status: UNREACHABLE\n\t - Description: \"internal error: entered unreachable code\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "unclassified check `foo::bar.unreachable.1` is UNREACHABLE",
            ),
            (
                "Check 1: foo::bar::{closure#0}.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: \"attempt to add with overflow\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `foo::bar::{closure#0}.assertion.1` is UNREACHABLE",
            ),
            (
                "Check 1: crate_name::foo::bar::{closure#0}.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: \"assertion failed\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "assertion `crate_name::foo::bar::{closure#0}.assertion.1` is UNREACHABLE",
            ),
            (
                "Check 1: foo::bar.unsupported_construct.1\n\t - Status: FAILURE\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "unclassified check `foo::bar.unsupported_construct.1` reported `FAILURE`",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 failed\n ** 1 of 1 cover property satisfied\nVERIFICATION:- FAILED\n",
                "non-successful verdict",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\nVERIFICATION:- FAILED\nVERIFICATION:- SUCCESSFUL\n",
                "non-successful verdict",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\nVERIFICATION:- FAILED\n",
                "non-successful verdict",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\nVERIFICATION:- SUCCESSFUL\n",
                "VERIFICATION:- SUCCESSFUL",
            ),
            (
                "Check 1: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\nVERIFICATION:- UNKNOWN\n",
                "non-successful verdict",
            ),
            (
                "VERIFICATION:- FAILED\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "unexpected verdict before `SUMMARY:`",
            ),
        ] {
            let result = verify_kani_log_output("foo::bar", bad);
            assert!(
                matches!(result, Err(ref err) if err.contains(expected_err)),
                "expected kani log verification error containing `{expected_err}`, got `{result:?}` for:\n{bad}"
            );
        }
    }

    #[test]
    fn reconstruct_mapped_lines_enforces_bounds_and_segment_semantics() {
        let seg = |line: u64,
                   col: u64,
                   count: u64,
                   has_count: bool,
                   is_region_entry: bool,
                   is_gap_region: bool| CoverageSegment {
            line,
            col,
            count,
            has_count,
            is_region_entry,
            is_gap_region,
        };

        // Exact limit succeeds; limit + 1 fails closed.
        assert_eq!(
            reconstruct_mapped_lines(&[], MAX_RECONSTRUCTED_COVERAGE_LINES, "a.rs"),
            Ok(BTreeMap::new())
        );
        assert!(matches!(
            reconstruct_mapped_lines(&[], MAX_RECONSTRUCTED_COVERAGE_LINES + 1, "a.rs"),
            Err(ref msg) if msg.contains("exceeds limit")
        ));

        // Exact gap boundary: line 1 mapped, intermediate lines 2..=3 filled from wrapped count,
        // line 4 starts a skipped region (not mapped) -> total 3 mapped lines.
        let gap_segments = [
            seg(1, 1, 2, true, true, false),
            seg(4, 1, 0, false, true, false),
        ];
        assert_eq!(
            reconstruct_mapped_lines(&gap_segments, 3, "gap.rs"),
            Ok(BTreeMap::from([(1, true), (2, true), (3, true)]))
        );
        assert!(matches!(
            reconstruct_mapped_lines(&gap_segments, 2, "gap.rs"),
            Err(ref msg) if msg.contains("reconstructed segment line span exceeds")
        ));

        // Intermediate gap from zero-count active region preserves uncovered status, while a new
        // covered region on the destination line overrides only that line.
        let zero_gap = [
            seg(1, 1, 0, true, true, false),
            seg(3, 1, 4, true, true, false),
        ];
        assert_eq!(
            reconstruct_mapped_lines(&zero_gap, 3, "zero.rs"),
            Ok(BTreeMap::from([(1, false), (2, false), (3, true)]))
        );

        // Non-entry closing segment (`has_count = false, is_region_entry = false`) is NOT a
        // skipped-region start, so the closing line stays mapped from the active wrapped region.
        let closing_segments = [
            seg(1, 1, 1, true, true, false),
            seg(2, 5, 0, false, false, false),
        ];
        assert_eq!(
            reconstruct_mapped_lines(&closing_segments, 2, "close.rs"),
            Ok(BTreeMap::from([(1, true), (2, true)]))
        );
        assert!(matches!(
            reconstruct_mapped_lines(&closing_segments, 1, "close.rs"),
            Err(ref msg) if msg.contains("reconstructed segment line count exceeds")
        ));

        // Gap-region tail does not activate wrapping into subsequent lines, and standalone
        // Exact LLVM 23.1.5 `LineCoverageStats` gap-region semantics:
        // - a wrapped counted gap segment carries its count across intermediate lines (line 2)
        //   and seeds `exec_count` on line 3;
        // - once cleared by a `has_count = false` segment, a counted gap region entry on line 4
        //   maps the line without raising `exec_count` (so line 4 is mapped as uncovered `false`);
        // - a counted non-entry segment on line 5 does not map the line without a wrapped segment;
        // - multiple counted non-gap entries on line 6 take the maximum count.
        let gap_region_segments = [
            seg(1, 1, 5, true, true, false),
            seg(1, 10, 9, true, false, true),
            seg(3, 1, 0, true, true, true),
            seg(3, 10, 0, false, false, false),
            seg(4, 1, 7, true, true, true),
            seg(4, 10, 0, false, false, false),
            seg(5, 1, 7, true, false, false),
            seg(5, 10, 0, false, false, false),
            seg(6, 1, 0, true, true, false),
            seg(6, 8, 3, true, true, false),
        ];
        assert_eq!(
            reconstruct_mapped_lines(&gap_region_segments, 5, "gap_region.rs"),
            Ok(BTreeMap::from([
                (1, true),
                (2, true),
                (3, true),
                (4, false),
                (6, true),
            ]))
        );
    }

    #[test]
    fn parse_llvm_cov_file_reports_validates_positions_order_and_zero_polarity() {
        // Non-positive line or col fails independently (kills `||` -> `&&`).
        let zero_line = r#"{"data":[{"files":[{"filename":"a.rs","segments":[[0,1,1,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#;
        assert!(matches!(
            parse_llvm_cov_file_reports(zero_line),
            Err(ref msg) if msg.contains("non-positive segment position")
        ));
        let zero_col = r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,0,1,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#;
        assert!(matches!(
            parse_llvm_cov_file_reports(zero_col),
            Err(ref msg) if msg.contains("non-positive segment position")
        ));

        // Duplicate identical (line, col) positions are allowed (kills `<` -> `<=` and `<` -> `==`),
        // while strictly decreasing positions fail closed.
        let same_pos = r#"{"data":[{"files":[{"filename":"a.rs","segments":[[1,1,1,true,true,false],[1,1,2,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#;
        assert!(parse_llvm_cov_file_reports(same_pos).is_ok());
        let unsorted = r#"{"data":[{"files":[{"filename":"a.rs","segments":[[2,1,1,true,true,false],[1,1,1,true,true,false]],"summary":{"lines":{"count":2,"covered":2}}}]}]}"#;
        assert!(matches!(
            parse_llvm_cov_file_reports(unsorted),
            Err(ref msg) if msg.contains("unsorted segment")
        ));

        // Zero-line file (`count == 0`, `covered == 0`, empty segments) and zero-covered file
        // (`count == 1`, `covered == 0`) both succeed (kills `> 0` -> `>= 0` on both lines).
        let empty_file = r#"{"data":[{"files":[{"filename":"empty.rs","segments":[],"summary":{"lines":{"count":0,"covered":0}}}]}]}"#;
        assert!(parse_llvm_cov_file_reports(empty_file).is_ok());
        let uncovered_file = r#"{"data":[{"files":[{"filename":"uncov.rs","segments":[[1,1,0,true,true,false]],"summary":{"lines":{"count":1,"covered":0}}}]}]}"#;
        assert!(parse_llvm_cov_file_reports(uncovered_file).is_ok());
        let covered_contradiction = r#"{"data":[{"files":[{"filename":"bad.rs","segments":[[1,1,0,true,true,false]],"summary":{"lines":{"count":1,"covered":1}}}]}]}"#;
        assert!(matches!(
            parse_llvm_cov_file_reports(covered_contradiction),
            Err(ref msg) if msg.contains("reconstructed covered line count (0) disagrees")
        ));
    }

    #[test]
    fn tri_bool_truth_tables_are_exact() {
        use TriBool::{False, True, Unknown};
        assert_eq!(True.not(), False);
        assert_eq!(False.not(), True);
        assert_eq!(Unknown.not(), Unknown);

        let and_cases = [
            (True, True, True),
            (True, False, False),
            (True, Unknown, Unknown),
            (False, True, False),
            (False, False, False),
            (False, Unknown, False),
            (Unknown, True, Unknown),
            (Unknown, False, False),
            (Unknown, Unknown, Unknown),
        ];
        for (a, b, expected) in and_cases {
            assert_eq!(a.and(b), expected);
        }

        let or_cases = [
            (True, True, True),
            (True, False, True),
            (True, Unknown, True),
            (False, True, True),
            (False, False, False),
            (False, Unknown, Unknown),
            (Unknown, True, True),
            (Unknown, False, Unknown),
            (Unknown, Unknown, Unknown),
        ];
        for (a, b, expected) in or_cases {
            assert_eq!(a.or(b), expected);
        }
    }

    #[test]
    fn tokenize_rust_source_handles_comments_raw_strings_literals_and_line_tracking() {
        let src = concat!(
            "// line comment\n",
            "/* outer\n",
            "   /* nested */ still comment */\n",
            "let a = r#\"raw\n\"quote\"\"#;\n",
            "let b = br\"bytes\";\n",
            "let c = cr#\"cstr\"#;\n",
            "let d = b\"bstr\";\n",
            "let e = c\"cstr\";\n",
            "let m = \"line1\nline2\";\n",
            "let f = b'\\n';\n",
            "let g = '\\'';\n",
            "let h = 'x';\n",
            "let brace = '{';\n",
            "fn k<'a>(r#type: &'a str) {}\n",
        );
        let Ok(toks) = tokenize_rust_source(src, "sample.rs") else {
            assert_eq!(tokenize_rust_source(src, "sample.rs"), Ok(Vec::new()));
            return;
        };
        assert!(toks.iter().any(|t| {
            t.kind == RustTokKind::Ident("let".to_owned()) && t.start_line == 4 && t.end_line == 4
        }));
        assert!(
            toks.iter().any(|t| {
                t.kind == RustTokKind::StringLit && t.start_line == 4 && t.end_line == 5
            })
        );
        assert!(toks.iter().any(|t| {
            t.kind == RustTokKind::StringLit && t.start_line == 10 && t.end_line == 11
        }));
        assert_eq!(
            toks.iter()
                .filter(|t| t.kind == RustTokKind::LBrace)
                .count(),
            1,
            "character literal '{{' must not emit an LBrace token"
        );
        assert!(
            toks.iter().any(|t| {
                t.kind == RustTokKind::RawIdent("type".to_owned()) && t.start_line == 16
            })
        );
        // Unterminated constructs fail closed.
        for (bad, needle) in [
            ("/* unclosed /* inner */", "unterminated block comment"),
            ("r#\"unclosed\"", "unterminated raw string literal"),
            ("\"unclosed\\\"", "unterminated string literal"),
            ("b'\\'", "unterminated byte character literal"),
            ("'\\'", "unterminated character literal"),
        ] {
            assert!(matches!(
                tokenize_rust_source(bad, "bad.rs"),
                Err(ref msg) if msg.contains(needle)
            ));
        }

        // Numeric and literal suffixes (e.g. `0r#"..."#`, `1.5e-2r#"..."#`, `"a"r#"..."#`) must
        // not desynchronize raw-string detection from rustc's lexer.
        let suffix_src = concat!(
            "m!(0r#\"\");\n",
            "#[cfg(test)]\n",
            "fn hidden_after_int_suffix() {}\n",
            "m!(1.5e-2r#\"\");\n",
            "m!(1.5E+3_r#\"\");\n",
            "m!(\"str\"r#\"\");\n",
            "m!(r#\"raw\"#suf);\n",
            "m!(b'x'suf, 'y'suf, '\\n'suf);\n",
            "let _ = (1..2, 1.abs(), 0x10_ff);\n",
        );
        let suffix_res = classify_test_only_rust_lines(suffix_src, "suffix.rs");
        assert_eq!(suffix_res, Ok((9, BTreeSet::from([2, 3]))));
    }

    #[test]
    fn classify_rust_cfg_predicates_attributes_and_item_forms_are_exact() {
        // Direct predicate evaluation: `true`, `false`, `test`, key-value, combinators, trailing
        // commas, nested delimiters, and malformed arity/syntax.
        let eval_str = |pred: &str| -> Result<TriBool, String> {
            let toks = tokenize_rust_source(pred, "pred.rs")?;
            let match_delim = precompute_matching_delims(&toks, "pred.rs")?;
            eval_cfg_predicate(&toks, &match_delim, 0, toks.len(), 0, "pred.rs")
        };
        assert_eq!(eval_str("true"), Ok(TriBool::True));
        assert_eq!(eval_str("false"), Ok(TriBool::False));
        assert_eq!(eval_str("test"), Ok(TriBool::False));
        assert_eq!(eval_str("unix"), Ok(TriBool::Unknown));
        assert_eq!(eval_str("feature = \"serde\""), Ok(TriBool::Unknown));
        assert_eq!(eval_str("not(true)"), Ok(TriBool::False));
        assert_eq!(eval_str("not(false)"), Ok(TriBool::True));
        assert_eq!(eval_str("not(test)"), Ok(TriBool::True));
        assert_eq!(eval_str("not(unix)"), Ok(TriBool::Unknown));
        assert_eq!(eval_str("all()"), Ok(TriBool::True));
        assert_eq!(eval_str("all(unix,)"), Ok(TriBool::Unknown));
        assert_eq!(
            eval_str("all(any(unix, windows), not(false), feature = \"a\")"),
            Ok(TriBool::Unknown)
        );
        assert_eq!(eval_str("all(true, test)"), Ok(TriBool::False));
        assert_eq!(eval_str("any()"), Ok(TriBool::False));
        assert_eq!(eval_str("any(false, test)"), Ok(TriBool::False));
        assert_eq!(eval_str("any(test, true)"), Ok(TriBool::True));
        for bad_pred in [
            "",
            "123",
            "feature = 123",
            "feature = \"a\" extra",
            "not(test, unix)",
            "bogus(test)",
            "all(test) trailing",
            "unix extra",
        ] {
            assert!(
                eval_str(bad_pred).is_err(),
                "expected malformed cfg predicate `{bad_pred}` to fail closed"
            );
        }

        // Direct attribute body classification: empty, leading `::`, multi-segment paths,
        // `#[test(...)]`, `#[cfg(...)]`, and `#[cfg_attr(...)]` nested path/delimiter checks.
        let classify_attr = |attr: &str| -> Result<AttrTestEffect, String> {
            let toks = tokenize_rust_source(attr, "attr.rs")?;
            let match_delim = precompute_matching_delims(&toks, "attr.rs")?;
            classify_attribute_body(&toks, &match_delim, 0, toks.len(), "attr.rs")
        };
        assert_eq!(classify_attr(""), Ok(AttrTestEffect::IncludesProduction));
        assert_eq!(classify_attr("::"), Ok(AttrTestEffect::IncludesProduction));
        assert_eq!(
            classify_attr("::core::prelude::v1::test"),
            Ok(AttrTestEffect::TestOnly)
        );
        assert_eq!(
            classify_attr("::std::prelude::rust_2024::test"),
            Ok(AttrTestEffect::TestOnly)
        );
        // External proc-macro test attributes are counted as production unless enclosed in
        // `#[cfg(test)]` so an arbitrary macro cannot shrink the production denominator.
        assert_eq!(
            classify_attr("tokio::test(flavor = \"multi_thread\")"),
            Ok(AttrTestEffect::IncludesProduction)
        );
        assert_eq!(
            classify_attr("custom_macro::cfg(test)"),
            Ok(AttrTestEffect::IncludesProduction)
        );
        assert_eq!(
            classify_attr("test = \"not-a-test-attr\""),
            Ok(AttrTestEffect::IncludesProduction)
        );
        assert_eq!(
            classify_attr("::core::cfg(test)"),
            Ok(AttrTestEffect::TestOnly)
        );
        assert_eq!(
            classify_attr("cfg = \"not-a-cfg-attr\""),
            Ok(AttrTestEffect::IncludesProduction)
        );
        assert_eq!(
            classify_attr("cfg_attr(all(unix, not(windows)), allow(a, b), doc(hidden))"),
            Ok(AttrTestEffect::IncludesProduction)
        );
        assert_eq!(
            classify_attr("cfg_attr(unix, custom([1, 2], {3, 4}), inline)"),
            Ok(AttrTestEffect::IncludesProduction)
        );
        assert_eq!(
            classify_attr("cfg_attr = \"not-a-cfg-attr\""),
            Ok(AttrTestEffect::IncludesProduction)
        );
        for bad_attr in [
            "cfg(test) trailing",
            "cfg_attr(unix, inline) trailing",
            "cfg_attr(all(unix, windows), allow(dead_code), ::core::prelude::v1::test)",
            "cfg_attr(unix, allow(dead_code), ::core::cfg(test))",
            "cfg_attr(unix, cfg_attr(test, inline))",
        ] {
            assert!(
                classify_attr(bad_attr).is_err(),
                "expected attribute `{bad_attr}` to fail closed"
            );
        }

        // Comprehensive item forms under `#[cfg(test)]`: every item must terminate before the
        // immediately following production line so the production line stays non-test-only.
        let items_src = concat!(
            "#![allow(dead_code)]\n",                                          // 1: prod
            "macro_rules! m { () => { #[cfg($x:meta)] fn ignored() {} }; }\n", // 2: prod
            "#[allow(\n",                                                      // 3: prod
            "    dead_code\n",                                                 // 4: prod
            ")]\n",                                                            // 5: prod
            "fn prod_start() {}\n",                                            // 6: prod
            "#[cfg(test)]\n",                                                  // 7: test
            "pub fn t_pub() {}\n",                                             // 8: test
            "fn p1() {}\n",                                                    // 9: prod
            "#[cfg(test)]\n",                                                  // 10: test
            "pub(crate) default unsafe async fn t_quals() {}\n",               // 11: test
            "fn p2() {}\n",                                                    // 12: prod
            "#[cfg(test)]\n",                                                  // 13: test
            "const unsafe extern \"C\" fn t_const_extern() {}\n",              // 14: test
            "fn p3() {}\n",                                                    // 15: prod
            "#[cfg(test)]\n",                                                  // 16: test
            "extern \"C\" { fn c_sym(); }\n",                                  // 17: test
            "fn p4() {}\n",                                                    // 18: prod
            "#[cfg(test)]\n",                                                  // 19: test
            "const K: usize = { 1 + 2 };\n",                                   // 20: test
            "fn p5() {}\n",                                                    // 21: prod
            "#[cfg(test)]\n",                                                  // 22: test
            "static S: [u8; 2] = [1, 2];\n",                                   // 23: test
            "fn p6() {}\n",                                                    // 24: prod
            "#[cfg(test)]\n",                                                  // 25: test
            "type T = (u8, u16);\n",                                           // 26: test
            "fn p7() {}\n",                                                    // 27: prod
            "#[cfg(test)]\n",                                                  // 28: test
            "fn gen_fn<F: Fn() -> Foo<{ 1 + 2 }>>(x: [u8; 4]) {\n",            // 29: test
            "    let _ = x;\n",                                                // 30: test
            "}\n",                                                             // 31: test
            "fn p8() {}\n",                                                    // 32: prod
            "#[cfg(test)]\n",                                                  // 33: test
            "struct Unit<T>(T);\n",                                            // 34: test
            "fn p9() {}\n",                                                    // 35: prod
            "fn blocks_and_match(x: u8) {\n",                                  // 36: prod
            "    #[cfg(test)]\n",                                              // 37: test
            "    { 1 };\n",                                                    // 38: test
            "    let _ = 1;\n",                                                // 39: prod
            "    #[cfg(test)]\n",                                              // 40: test
            "    async move { 2 };\n",                                         // 41: test
            "    let _ = 2;\n",                                                // 42: prod
            "    #[cfg(test)]\n",                                              // 43: test
            "    const { 3 };\n",                                              // 44: test
            "    let _ = 3;\n",                                                // 45: prod
            "    #[cfg(test)]\n",                                              // 46: test
            "    if (x == 0) {\n",                                             // 47: test
            "        a();\n",                                                  // 48: test
            "    } else if x == 1 {\n",                                        // 49: test
            "        b();\n",                                                  // 50: test
            "    } else {\n",                                                  // 51: test
            "        c();\n",                                                  // 52: test
            "    };\n",                                                        // 53: test
            "    let _ = 4;\n",                                                // 54: prod
            "    #[cfg(test)]\n",                                              // 55: test
            "    while [true][0] { break; }\n",                                // 56: test
            "    let _ = 5;\n",                                                // 57: prod
            "    match x {\n",                                                 // 58: prod
            "        #[cfg(test)]\n",                                          // 59: test
            "        1 => {\n",                                                // 60: test
            "            1\n",                                                 // 61: test
            "        }\n",                                                     // 62: test
            "        #[cfg(test)]\n",                                          // 63: test
            "        2 => unsafe {\n",                                         // 64: test
            "            2\n",                                                 // 65: test
            "        },\n",                                                    // 66: test
            "        #[cfg(test)]\n",                                          // 67: test
            "        3 => const { 3 }\n",                                      // 68: test
            "        #[cfg(test)]\n",                                          // 69: test
            "        4 => async { 4 }\n",                                      // 70: test
            "        #[cfg(test)]\n",                                          // 71: test
            "        5 => if true { 5 } else { 6 }\n",                         // 72: test
            "        #[cfg(test)]\n",                                          // 73: test
            "        6 => 6,\n",                                               // 74: test
            "        _ => 0,\n",                                               // 75: prod
            "    }\n",                                                         // 76: prod
            "    #[cfg(test)]\n",                                              // 77: test
            "    my_mac! { let z = 1; };\n",                                   // 78: test
            "    let _ = 6;\n",                                                // 79: prod
            "    #[cfg(test)]\n",                                              // 80: test
            "    my_mac! { let w = 2; }\n",                                    // 81: test
            "    let _ = 7;\n",                                                // 82: prod
            "    #[cfg(test)]\n",                                              // 83: test
            "    call(1, [2, 3]);\n",                                          // 84: test
            "    #[cfg(test)]\n",                                              // 85: test
            "    StructLit { a: 1 };\n",                                       // 86: test
            "    let _ = 8;\n",                                                // 87: prod
            "}\n",                                                             // 88: prod
        );
        let prod_lines: BTreeSet<u64> = BTreeSet::from([
            1, 2, 3, 4, 5, 6, 9, 12, 15, 18, 21, 24, 27, 32, 35, 36, 39, 42, 45, 54, 57, 58, 75,
            76, 79, 82, 87, 88,
        ]);
        let expected_test_lines: BTreeSet<u64> =
            (1u64..=88).filter(|l| !prod_lines.contains(l)).collect();
        assert_eq!(
            classify_test_only_rust_lines(items_src, "items.rs"),
            Ok((88, expected_test_lines))
        );

        // Pass 1 inner `#![cfg(test)]` after a non-test inner attr and a braced item marks the
        // entire file test-only.
        let inner_test_src = concat!(
            "#![allow(dead_code)]\n",
            "fn helper() {}\n",
            "#![cfg(test)]\n",
            "fn also_test() {}\n",
        );
        assert_eq!(
            classify_test_only_rust_lines(inner_test_src, "inner_test.rs"),
            Ok((4, BTreeSet::from([1, 2, 3, 4])))
        );

        // Unterminated generic header with `;` inside `<...>` fails closed as unterminated `fn`.
        assert!(classify_test_only_rust_lines("#[cfg(test)]\nfn bad<T;\n", "bad_gen.rs").is_err());
        // Dangling outer test attribute with no target item fails closed.
        assert!(classify_test_only_rust_lines("#[cfg(test)]\n", "dangling.rs").is_err());

        // Direct numeric literal lexer edge cases (underscores, ranges, dot-method calls, suffixes).
        assert_eq!(strip_rust_numeric_literal("1_000+2"), Some("+2"));
        assert_eq!(strip_rust_numeric_literal("0..1"), Some("..1"));
        assert_eq!(strip_rust_numeric_literal("0.abs()"), Some(".abs()"));
        assert_eq!(strip_rust_numeric_literal("1.5e-2f64;"), Some(";"));
        assert_eq!(strip_rust_numeric_literal("0r#\"x\"#"), Some("#\"x\"#"));
        assert_eq!(strip_rust_numeric_literal("abc"), None);

        // Edge cases for `find_item_end`: bare block modifiers without trailing `;`, non-`const`
        // keyword before `{`, internal `;` before `}` in `const`, single-depth `->` inside `<...>`
        // before `{`, unary `-` before `{ ... > ... }`, `unsafe` modifier, parenthesized block in
        // `if` condition, and `== { ... }` non-arm equality expressions.
        let edge_items_src = concat!(
            "fn edge_blocks() -> usize {\n",       // 1: prod
            "    #[cfg(test)]\n",                  // 2: test
            "    async move { 2 }\n",              // 3: test
            "    let _ = 2;\n",                    // 4: prod
            "    #[cfg(test)]\n",                  // 5: test
            "    const { 3 }\n",                   // 6: test
            "    let _ = 3;\n",                    // 7: prod
            "    #[cfg(test)]\n",                  // 8: test
            "    return { 1 } + 2;\n",             // 9: test
            "    #[cfg(test)]\n",                  // 10: test
            "    if ({ true }) { let _ = 1; }\n",  // 11: test
            "    let _ = 4;\n",                    // 12: prod
            "    #[cfg(test)]\n",                  // 13: test
            "    a == { 1 } && b();\n",            // 14: test
            "    9\n",                             // 15: prod
            "}\n",                                 // 16: prod
            "#[cfg(test)]\n",                      // 17: test
            "const K2: usize = { let a = 1; };\n", // 18: test
            "fn p_after_k2() {}\n",                // 19: prod
            "#[cfg(test)]\n",                      // 20: test
            "struct RetArrow<T = fn() -> (), const N: usize = { 1 }> { a: u8 }\n", // 21: test
            "fn p_after_arrow() {}\n",             // 22: prod
            "#[cfg(test)]\n",                      // 23: test
            "fn neg_gt<const N: i32 = -{ if 2 > 1 { 1 } else { 0 } }>() {}\n", // 24: test
            "fn p_after_neg_gt() {}\n",            // 25: prod
            "#[cfg(test)]\n",                      // 26: test
            "unsafe fn test_unsafe() {}\n",        // 27: test
            "fn p_after_unsafe() {}\n",            // 28: prod
        );
        let edge_prod: BTreeSet<u64> = BTreeSet::from([1, 4, 7, 12, 15, 16, 19, 22, 25, 28]);
        let edge_test: BTreeSet<u64> = (1u64..=28).filter(|l| !edge_prod.contains(l)).collect();
        assert_eq!(
            classify_test_only_rust_lines(edge_items_src, "edge_items.rs"),
            Ok((28, edge_test))
        );
    }

    #[test]
    fn classify_rust_labeled_blocks_loops_generics_and_nesting_bounds() {
        // Labeled blocks and loops, raw labels, range patterns after block match arms, and
        // attributed generic match arms/guards/fields must all preserve exact line boundaries.
        let labeled_and_generic_src = concat!(
            "fn labeled_and_generics<T>(x: u8) -> u8 {\n", // 1: prod
            "    #[cfg(test)]\n",                          // 2: test
            "    'outer: loop {\n",                        // 3: test
            "        break 'outer;\n",                     // 4: test
            "    }\n",                                     // 5: test
            "    let a = 1;\n",                            // 6: prod
            "    #[cfg(test)]\n",                          // 7: test
            "    'r#lbl: while x > 0 {\n",                 // 8: test
            "        break;\n",                            // 9: test
            "    }\n",                                     // 10: test
            "    let b = 2;\n",                            // 11: prod
            "    #[cfg(test)]\n",                          // 12: test
            "    'iter: for i in 0..2 {\n",                // 13: test
            "        let _ = i;\n",                        // 14: test
            "    }\n",                                     // 15: test
            "    let c = 3;\n",                            // 16: prod
            "    #[cfg(test)]\n",                          // 17: test
            "    'blk: {\n",                               // 18: test
            "        let _ = a;\n",                        // 19: test
            "    }\n",                                     // 20: test
            "    let d = match x {\n",                     // 21: prod
            "        #[cfg(test)]\n",                      // 22: test
            "        0 => 'arm: {\n",                      // 23: test
            "            1\n",                             // 24: test
            "        }\n",                                 // 25: test
            "        ..=5 => 2,\n",                        // 26: prod
            "        #[cfg(test)]\n",                      // 27: test
            "        Pair::<u8, u8>(1, _) => {\n",         // 28: test
            "            3\n",                             // 29: test
            "        }\n",                                 // 30: test
            "        #[cfg(test)]\n",                      // 31: test
            "        Foo::<Bar<A, B>, C>::Baz => 4,\n",    // 32: test
            "        #[cfg(test)]\n",                      // 33: test
            "        <T as Trait<A, B>>::Assoc => 5,\n",   // 34: test
            "        #[cfg(test)]\n",                      // 35: test
            "        A | <T as Trait<A, B>>::Assoc => 6,\n", // 36: test
            "        #[cfg(test)]\n",                      // 37: test
            "        Some(v) if check::<A, B>(v) => 7,\n", // 38: test
            "        #[cfg(test)]\n",                      // 39: test
            "        8 => a < b,\n",                       // 40: test
            "        9 => b > c,\n",                       // 41: prod
            "        _ => 10,\n",                          // 42: prod
            "    };\n",                                    // 43: prod
            "    #[cfg(test)]\n",                          // 44: test
            "    if check::<{ 1 + 2 }>() {\n",             // 45: test
            "        let _ = b;\n",                        // 46: test
            "    }\n",                                     // 47: test
            "    let _ = S {\n",                           // 48: prod
            "        #[cfg(test)]\n",                      // 49: test
            "        f1: a < b,\n",                        // 50: test
            "        f2: c > d,\n",                        // 51: prod
            "    };\n",                                    // 52: prod
            "    let _ = a << 1;\n",                       // 53: prod
            "    d\n",                                     // 54: prod
            "}\n",                                         // 55: prod
            "struct Fields<T: Fn()> where T: Fn() {\n",    // 56: prod
            "    #[cfg(test)]\n",                          // 57: test
            "    map: BTreeMap<String, Vec<u8>>,\n",       // 58: test
            "    prod: T,\n",                              // 59: prod
            "}\n",                                         // 60: prod
            "struct TupleFields(\n",                       // 61: prod
            "    #[cfg(test)]\n",                          // 62: test
            "    BTreeMap<u8, u16>,\n",                    // 63: test
            "    u32,\n",                                  // 64: prod
            ");\n",                                        // 65: prod
            "enum Variants<T: Fn()> {\n",                  // 66: prod
            "    Struct {\n",                              // 67: prod
            "        #[cfg(test)]\n",                      // 68: test
            "        m: BTreeMap<u8, u16>,\n",             // 69: test
            "        keep: u8,\n",                         // 70: prod
            "    },\n",                                    // 71: prod
            "    Tuple(\n",                                // 72: prod
            "        #[cfg(test)]\n",                      // 73: test
            "        BTreeMap<u8, u16>,\n",                // 74: test
            "        u8,\n",                               // 75: prod
            "    ),\n",                                    // 76: prod
            "}\n",                                         // 77: prod
            "fn params<F: Fn()>(\n",                       // 78: prod
            "    #[cfg(test)]\n",                          // 79: test
            "    m: BTreeMap<u8, fn() -> u8>,\n",          // 80: test
            "    keep: F,\n",                              // 81: prod
            ") {}\n",                                      // 82: prod
            "fn qpath_control<T>() {\n",                   // 83: prod
            "    #[cfg(test)]\n",                          // 84: test
            "    if <T as Trait<A, B>>::FLAG {\n",         // 85: test
            "        let _ = 1;\n",                        // 86: test
            "    }\n",                                     // 87: test
            "    let _ = 2;\n",                            // 88: prod
            "}\n",                                         // 89: prod
        );
        let prod_lines: BTreeSet<u64> = BTreeSet::from([
            1, 6, 11, 16, 21, 26, 41, 42, 43, 48, 51, 52, 53, 54, 55, 56, 59, 60, 61, 64, 65, 66,
            67, 70, 71, 72, 75, 76, 77, 78, 81, 82, 83, 88, 89,
        ]);
        let expected_test: BTreeSet<u64> = (1u64..=89)
            .filter(|line| !prod_lines.contains(line))
            .collect();
        assert_eq!(
            classify_test_only_rust_lines(labeled_and_generic_src, "labeled_generic.rs"),
            Ok((89, expected_test))
        );

        // Unsupported labeled targets and block-expression continuations must fail closed.
        for (bad_src, expected_substr) in [
            (
                "fn f() { #[cfg(test)] 'l: foo(); }",
                "unsupported labeled expression",
            ),
            (
                "fn f() { #[cfg(test)] 'b: { 1 } + 2; }",
                "unsupported continuation after attributed block expression",
            ),
            (
                "fn f() { #[cfg(test)] 'l: loop { break 1; }.to_string(); }",
                "unsupported continuation after attributed block expression",
            ),
            (
                "fn f() { #[cfg(test)] { 1 } as u64; }",
                "unsupported continuation after attributed block expression",
            ),
            (
                "fn f() { #[cfg(test)] { Ok(1) }?; }",
                "unsupported continuation after attributed block expression",
            ),
            (
                "fn f() { #[cfg(test)] { 1 } = 2; }",
                "unsupported continuation after attributed block expression",
            ),
            (
                "fn f() { #[cfg(test)] { 1 } > 0; }",
                "unsupported continuation after attributed block expression",
            ),
            (
                "fn f() { #[cfg(test)] { 1 } != 0; }",
                "unsupported continuation after attributed block expression",
            ),
            ("fn f() { #[cfg(test)] loop; }", "expected `{` after `loop`"),
            (
                "fn f(x: u8) { match x { #[cfg(test)] Pair::<u8, u8 => {} } }",
                "unclosed generic angle bracket",
            ),
            (
                "fn f(x: u8) { match x { #[cfg(test)] <T as Trait<A, B> => {} } }",
                "unclosed generic angle bracket",
            ),
            (
                "fn f(x: u8) { match x { #[cfg(test)] <T as Trait> => {} } }",
                "expected `::` after qualified path",
            ),
            (
                "fn f() { #[cfg(test)] Pair::<u8; }",
                "unclosed generic angle bracket",
            ),
            (
                "fn f() { #[cfg(test)] if < T as Trait {} }",
                "unclosed generic angle bracket",
            ),
            (
                "fn f() { #[cfg(test)] if let x; {} }",
                "unterminated `let` pattern in control-flow header",
            ),
            (
                "fn f() { #[cfg(test)] if let < T as Trait = x {} }",
                "unclosed generic angle bracket",
            ),
            (
                "fn f() { #[cfg(test)] if 'a: bogus {} }",
                "unsupported labeled expression in control-flow header",
            ),
            (
                "fn f() { #[cfg(test)] for x; in items {} }",
                "unterminated `for` pattern",
            ),
            (
                "fn f() { #[cfg(test)] for < T as Trait in items {} }",
                "unclosed generic angle bracket",
            ),
            (
                "fn f() { #[cfg(test)] if cond {} else bogus {} }",
                "expected `if` or `{` after `else`",
            ),
        ] {
            let err = classify_test_only_rust_lines(bad_src, "bad.rs");
            assert!(
                matches!(err, Err(ref msg) if msg.contains(expected_substr)),
                "expected `{bad_src}` to fail with `{expected_substr}`, got {err:?}"
            );
        }

        // Control-flow header edge cases: qualified paths in headers and patterns, `for` with
        // turbofish/bracketed-semicolon/block-iter, `if let` with non-qpath `<`, and exact
        // `MAX_RUST_SCOPE_DEPTH` recursion boundaries for both unlabeled and labeled nested
        // control-flow headers.
        assert_eq!(MAX_COVERAGE_SOURCE_BYTES, 16_777_216);
        let control_edge_src = "\
fn f() {\n\
    #[cfg(test)]\n\
    if <T as Trait<{ 1 }>>::flag() {\n\
        let a = 1;\n\
    }\n\
    #[cfg(test)]\n\
    if let Foo < Bar = x {\n\
        let b = 2;\n\
    }\n\
    #[cfg(test)]\n\
    if let [0; 4] = x {\n\
        let h = 7;\n\
    }\n\
    #[cfg(test)]\n\
    for Foo::<A<B>> in items {\n\
        let c = 3;\n\
    }\n\
    #[cfg(test)]\n\
    for [0; 4] in items {\n\
        let d = 4;\n\
    }\n\
    #[cfg(test)]\n\
    for Foo < Bar in items {\n\
        let e = 5;\n\
    }\n\
    #[cfg(test)]\n\
    for pat in { items } {\n\
        let g = 6;\n\
    }\n\
    let prod = 8;\n\
}\n";
        let (ce_total, ce_test_only) =
            classify_test_only_rust_lines(control_edge_src, "control_edges.rs")
                .unwrap_or_else(|_| (0, BTreeSet::new()));
        assert_eq!(ce_total, 31);
        for line in 2u64..=29u64 {
            assert!(
                ce_test_only.contains(&line),
                "expected attributed control-flow line {line} to be test-only"
            );
        }
        assert!(
            !ce_test_only.contains(&30),
            "production line after attributed control-flow statements must remain production"
        );

        // Exact control-flow header recursion depth (`find_item_end` starts at depth 0, so 129
        // nested header `if`s reach depth 128 == MAX_RUST_SCOPE_DEPTH and 130 reaches 129).
        let nested_header_if = |count: usize| -> String {
            let mut s = String::from("fn f() { #[cfg(test)] ");
            for _ in 0..count {
                s.push_str("if ");
            }
            s.push_str("true");
            for _ in 0..count {
                s.push_str(" { true }");
            }
            s.push_str(" }\n");
            s
        };
        assert!(classify_test_only_rust_lines(&nested_header_if(129), "cf_ok.rs").is_ok());
        assert!(matches!(
            classify_test_only_rust_lines(&nested_header_if(130), "cf_deep.rs"),
            Err(ref msg) if msg.contains("control-flow nesting depth exceeds")
        ));
        let nested_labeled_header = |count: usize| -> String {
            let mut s = String::from("fn f() { #[cfg(test)] if ");
            for _ in 0..count {
                s.push_str("'a: while ");
            }
            s.push_str("true");
            for _ in 0..count {
                s.push_str(" {}");
            }
            s.push_str(" {} }\n");
            s
        };
        assert!(classify_test_only_rust_lines(&nested_labeled_header(128), "lcf_ok.rs").is_ok());
        assert!(matches!(
            classify_test_only_rust_lines(&nested_labeled_header(129), "lcf_deep.rs"),
            Err(ref msg) if msg.contains("control-flow nesting depth exceeds")
        ));

        // Exact recursion and delimiter nesting boundaries (MAX_CFG_PREDICATE_DEPTH = 64,
        // MAX_RUST_SCOPE_DEPTH = 128).
        let nested_cfg = |depth: usize| -> String {
            format!(
                "#[cfg({}test{})]\nfn f() {{}}\n",
                "all(".repeat(depth),
                ")".repeat(depth)
            )
        };
        assert!(classify_test_only_rust_lines(&nested_cfg(64), "cfg_ok.rs").is_ok());
        assert!(matches!(
            classify_test_only_rust_lines(&nested_cfg(65), "cfg_deep.rs"),
            Err(ref msg) if msg.contains("`#[cfg(...)]` predicate nesting depth exceeds")
        ));

        let nested_braces = |depth: usize| -> String {
            format!("fn f() {} 1 {}\n", "{".repeat(depth), "}".repeat(depth))
        };
        assert!(classify_test_only_rust_lines(&nested_braces(128), "brace_ok.rs").is_ok());
        assert!(matches!(
            classify_test_only_rust_lines(&nested_braces(129), "brace_deep.rs"),
            Err(ref msg) if msg.contains("delimiter nesting depth exceeds")
        ));

        let nested_angles = |depth: usize| -> String {
            format!(
                "#[cfg(test)]\nstruct S{}T{}{};\n",
                "<".repeat(depth),
                ">".repeat(depth),
                ""
            )
        };
        assert!(classify_test_only_rust_lines(&nested_angles(128), "angle_ok.rs").is_ok());
        assert!(matches!(
            classify_test_only_rust_lines(&nested_angles(129), "angle_deep.rs"),
            Err(ref msg) if msg.contains("generic angle nesting depth exceeds")
        ));

        let nested_arms =
            |depth: usize| -> String { format!("#[cfg(test)]\n{}1;\n", "0 => ".repeat(depth)) };
        assert!(classify_test_only_rust_lines(&nested_arms(128), "arm_ok.rs").is_ok());
        assert!(matches!(
            classify_test_only_rust_lines(&nested_arms(129), "arm_deep.rs"),
            Err(ref msg) if msg.contains("item nesting depth exceeds")
        ));

        // `validate_coverage_rule_path` must reject traversal, absolute paths, backslashes,
        // empty/trailing segments, and NUL bytes while accepting clean relative paths.
        assert_eq!(
            validate_coverage_rule_path("crates/munio-contracts/src/lib.rs", "coverage.core"),
            Ok(())
        );
        for bad_path in [
            "",
            "/etc/passwd",
            "crates\\munio-contracts\\src\\lib.rs",
            "crates/munio-contracts/src/\0lib.rs",
            "crates/munio-contracts/",
            "crates//munio-contracts/src/lib.rs",
            "../outside.rs",
            "crates/./lib.rs",
            "crates/../lib.rs",
        ] {
            assert!(
                validate_coverage_rule_path(bad_path, "coverage.core").is_err(),
                "expected invalid coverage path `{bad_path}` to fail closed"
            );
        }

        // End-to-end production-only floor regression on an attributed generic match arm:
        // the `#[cfg(test)] Pair::<u8, u8>(1, _) => { ... }` arm is excluded while the
        // immediately following production arm remains enforced.
        let generic_arm_source = concat!(
            "fn classify(v: u8) -> u8 {\n",        // 1: prod
            "    match v {\n",                     // 2: prod
            "        #[cfg(test)]\n",              // 3: test
            "        Pair::<u8, u8>(1, _) => {\n", // 4: test
            "            10\n",                    // 5: test
            "        }\n",                         // 6: test
            "        _ => 20,\n",                  // 7: prod
            "    }\n",                             // 8: prod
            "}\n",                                 // 9: prod
        );
        let gates = concat!(
            "[coverage.core_decisions]\n",
            "minimum_line_percent_per_file = 95\n",
            "paths = [\"crates/demo/src/lib.rs\"]\n",
        );
        let sources = BTreeMap::from([(
            "crates/demo/src/lib.rs".to_owned(),
            generic_arm_source.to_owned(),
        )]);
        // Test arm lines (4, 5) are covered, but production arm line 7 is uncovered -> MUST FAIL.
        let uncovered_prod_json = concat!(
            r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":["#,
            r#"[1,1,1,true,true,false],"#,
            r#"[2,5,1,true,true,false],"#,
            r#"[3,1,0,false,true,false],"#,
            r#"[4,9,1,true,true,false],"#,
            r#"[5,13,1,true,true,false],"#,
            r#"[6,1,0,false,true,false],"#,
            r#"[7,9,0,true,true,false],"#,
            r#"[8,5,1,true,true,false],"#,
            r#"[9,1,0,false,true,false]"#,
            r#"],"summary":{"lines":{"count":6,"covered":5,"percent":83.33}}}]}]}"#,
        );
        let floor_err = verify_llvm_cov_json(gates, uncovered_prod_json, &sources);
        assert!(
            matches!(floor_err, Err(ref msg) if msg.contains("is below 95%")),
            "uncovered production arm after generic test arm must fail floor, got {floor_err:?}"
        );

        // Once the production arm on line 7 is covered, production-only floor passes at 100%.
        let covered_prod_json = concat!(
            r#"{"data":[{"files":[{"filename":"/repo/crates/demo/src/lib.rs","segments":["#,
            r#"[1,1,1,true,true,false],"#,
            r#"[2,5,1,true,true,false],"#,
            r#"[3,1,0,false,true,false],"#,
            r#"[4,9,0,true,true,false],"#,
            r#"[5,13,0,true,true,false],"#,
            r#"[6,1,0,false,true,false],"#,
            r#"[7,9,1,true,true,false],"#,
            r#"[8,5,1,true,true,false],"#,
            r#"[9,1,0,false,true,false]"#,
            r#"],"summary":{"lines":{"count":6,"covered":4,"percent":66.67}}}]}]}"#,
        );
        assert_eq!(
            verify_llvm_cov_json(gates, covered_prod_json, &sources),
            Ok(())
        );

        // `matching_delim` boundary: `close == limit` must fail closed while `close < limit` succeeds.
        let tok_sample = tokenize_rust_source("(x)", "delim.rs");
        assert!(tok_sample.is_ok());
        if let Ok(toks) = tok_sample {
            let match_map = precompute_matching_delims(&toks, "delim.rs");
            assert!(match_map.is_ok());
            if let Ok(mm) = match_map {
                assert_eq!(matching_delim(&mm, &toks, 0, 3, "delim.rs"), Ok(2));
                assert!(matching_delim(&mm, &toks, 0, 2, "delim.rs").is_err());
            }
        }

        // `not(...)` and `any(...)` combinator nesting depth limits must match `all(...)`.
        for comb in ["not", "any"] {
            let ok_src = format!(
                "#[cfg({}test{})]\nfn f() {{}}\n",
                format!("{comb}(").repeat(64),
                ")".repeat(64)
            );
            let deep_src = format!(
                "#[cfg({}test{})]\nfn f() {{}}\n",
                format!("{comb}(").repeat(65),
                ")".repeat(65)
            );
            assert!(classify_test_only_rust_lines(&ok_src, "comb_ok.rs").is_ok());
            assert!(matches!(
                classify_test_only_rust_lines(&deep_src, "comb_deep.rs"),
                Err(ref msg) if msg.contains("`#[cfg(...)]` predicate nesting depth exceeds")
            ));
        }

        // Direct unit assertions on `split_top_level_comma_ranges`, `is_prefix_qpath_position`,
        // and `skip_balanced_angles`.
        let comma_src = "(a, b), c";
        let comma_toks = tokenize_rust_source(comma_src, "comma.rs");
        assert!(comma_toks.is_ok());
        if let Ok(toks) = comma_toks {
            let mm = precompute_matching_delims(&toks, "comma.rs");
            assert!(mm.is_ok());
            if let Ok(mm) = mm {
                assert_eq!(
                    split_top_level_comma_ranges(&toks, &mm, 0, toks.len()),
                    vec![(0, 5), (6, 7)]
                );
            }
        }
        let qpath_src = ":<T> foo a b ::<T> a:<T> if <T> foo <T> Foo<u8,> Foo<u8;> Foo<fn() -> <T as Tr>::O> Foo<u8";
        let qpath_toks = tokenize_rust_source(qpath_src, "qpath.rs");
        assert!(qpath_toks.is_ok());
        if let Ok(toks) = qpath_toks {
            let mm = precompute_matching_delims(&toks, "qpath.rs");
            assert!(mm.is_ok());
            if let Ok(mm) = mm {
                // `:<T>` at base=0, idx=1 (idx < base + 2 -> true)
                assert!(is_prefix_qpath_position(&toks, 0, 1));
                // `foo a b ::<T>` has `:` at 7, `:` at 8, `<` at 9: both `base=4` and `base=7`
                // (`idx == base + 2` with double colon) must return `false`.
                assert!(!is_prefix_qpath_position(&toks, 4, 9));
                assert!(!is_prefix_qpath_position(&toks, 7, 9));
                // `a:<T>` at base=12 (`a`), idx=14 (`<`): single colon at idx == base + 2 -> true
                assert!(is_prefix_qpath_position(&toks, 12, 14));
                // `if <T>` at base=17 (`if`), idx=18 (`<`) -> true
                assert!(is_prefix_qpath_position(&toks, 17, 18));
                // `foo <T>` at base=21 (`foo`), idx=22 (`<`) -> false
                assert!(!is_prefix_qpath_position(&toks, 21, 22));
                // `Foo<u8,>` has `<` at index 26 and `>` at index 29 -> returns index 30 (`idx + 1`).
                assert_eq!(
                    skip_balanced_angles(&toks, &mm, 26, toks.len(), false, "qpath.rs"),
                    Ok(30)
                );
                // `Foo<u8;>` has `<` at index 31 and `;` inside -> fails closed as unclosed angle.
                assert!(matches!(
                    skip_balanced_angles(&toks, &mm, 31, toks.len(), false, "qpath.rs"),
                    Err(ref msg) if msg.contains("unclosed generic angle bracket")
                ));
                // `Foo<fn() -> <T as Tr>::O>` exercises `->` directly followed by nested `<...>`.
                let arrow_open = 36;
                assert_eq!(
                    skip_balanced_angles(&toks, &mm, arrow_open, toks.len(), false, "qpath.rs"),
                    Ok(51)
                );
                // Trailing `Foo<u8` reaches EOF without closing `>` -> fails closed.
                assert!(matches!(
                    skip_balanced_angles(&toks, &mm, 52, toks.len(), false, "qpath.rs"),
                    Err(ref msg) if msg.contains("unclosed generic angle bracket")
                ));
            }
        }

        // Control-flow qpath with direct `{ ... }` inside `<...>`, control-flow comparison
        // `if a < b`, unit struct semicolon reset before bare block (expression statement `a < b;`
        // so `ScopeKind::TypeFields` would reject the `<` if `;` did not reset `pending_item_kw`),
        // array `[...]` inner-attr child scope, and `enum` discriminant block vs struct/tuple variants.
        let control_and_scopes = concat!(
            "fn run(a: usize, b: usize) {\n",         // 1: prod
            "    struct Unit;\n",                     // 2: prod
            "    {\n",                                // 3: prod
            "        #[cfg(test)]\n",                 // 4: test
            "        a < b;\n",                       // 5: test
            "    }\n",                                // 6: prod
            "    #[cfg(test)]\n",                     // 7: test
            "    if <T as Trait<{ 1 }>>::flag() {\n", // 8: test
            "        work();\n",                      // 9: test
            "    }\n",                                // 10: test
            "    #[cfg(test)]\n",                     // 11: test
            "    if a < b {\n",                       // 12: test
            "        work();\n",                      // 13: test
            "    }\n",                                // 14: test
            "    #[cfg(test)]\n",                     // 15: test
            "    let _x: <T as Trait<[u8; { let _ = 1 > 0; 1 }]>>::O = 1;\n", // 16: test
            "    let _arr = [\n",                     // 17: prod
            "        #![cfg(test)]\n",                // 18: test
            "        1,\n",                           // 19: test
            "    ];\n",                               // 20: prod
            "}\n",                                    // 21: prod
            "struct Trailing {\n",                    // 22: prod
            "    #[cfg(test)]\n",                     // 23: test
            "    a: Foo<u8,>,\n",                     // 24: test
            "    b: u8,\n",                           // 25: prod
            "}\n",                                    // 26: prod
            "enum Kind {\n",                          // 27: prod
            "    A = {\n",                            // 28: prod
            "        #[cfg(test)]\n",                 // 29: test
            "        let _cmp = 1 < 2;\n",            // 30: test
            "        1\n",                            // 31: prod
            "    },\n",                               // 32: prod
            "    B {\n",                              // 33: prod
            "        #[cfg(test)]\n",                 // 34: test
            "        f: Foo<u8, u8>,\n",              // 35: test
            "        g: u8,\n",                       // 36: prod
            "    },\n",                               // 37: prod
            "    C(\n",                               // 38: prod
            "        #[cfg(test)]\n",                 // 39: test
            "        Foo<u8, u8>,\n",                 // 40: test
            "        u8,\n",                          // 41: prod
            "    ),\n",                               // 42: prod
            "}\n",                                    // 43: prod
        );
        let classified = classify_test_only_rust_lines(control_and_scopes, "scopes.rs");
        assert_eq!(
            classified,
            Ok((
                43,
                BTreeSet::from([
                    4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19, 23, 24, 29, 30, 34, 35, 39,
                    40,
                ])
            ))
        );
    }

    #[test]
    fn control_flow_header_blocks_and_patterns_exclude_full_test_only_spans() {
        // Exact probes from review plus sibling header-block, macro-brace, labeled-block,
        // nested control-flow, `if let` struct pattern, `for` struct pattern, open range,
        // and `else if` header-block chains.
        for (label, header) in [
            ("if-const-block", "if const { true }"),
            ("if-bare-block", "if { true }"),
            ("match-unsafe-block", "match unsafe { g() }"),
            ("if-paren-block", "if ({ true })"),
            ("if-async-move-block", "if async move { true }.await"),
            ("if-labeled-block", "if 'a: { break 'a true }"),
            ("if-macro-brace", "if check! { 1 }"),
            ("if-nested-match", "if match x { 1 => true, _ => false }"),
            (
                "if-let-struct-pat",
                "if let Foo { x } = const { Foo { x: 1 } } && { x > 0 }",
            ),
            ("while-const-block", "while const { false }"),
            ("while-let-struct-pat", "while let Foo { x } = { next() }"),
            ("for-struct-pat-and-block", "for Foo { x } in { items }"),
            ("for-open-range", "for x in 0.."),
            ("for-inclusive-range-block", "for x in 0..=const { 4 }"),
            ("if-postfix-try", "if fallible()?"),
            ("match-closure-block", "match |x: u8| { x }"),
            ("if-attr-const-block", "if #[allow(unused)] const { true }"),
            (
                "if-labeled-loop-in-header",
                "if 'lp: loop { break 'lp true }",
            ),
            ("if-qpath-plus-block", "if <T as Tr>::VAL == { 1 }"),
            ("if-turbofish-plus-block", "if f::<u8>() == { 1 }"),
            ("if-not-block", "if !{ false }"),
        ] {
            let src = format!(
                "fn prod() {{\n    #[cfg(test)]\n    {header} {{\n        a();\n        b();\n    }}\n    keep();\n}}\n"
            );
            assert_eq!(
                classify_test_only_rust_lines(&src, "hdr.rs"),
                Ok((8, BTreeSet::from([2, 3, 4, 5, 6]))),
                "header probe `{label}` must exclude full body lines 2..=6"
            );
        }

        // `if ... else if const { ... } { ... } else { ... }` chain.
        let else_chain = concat!(
            "fn prod() {\n",                     // 1
            "    #[cfg(test)]\n",                // 2
            "    if { true } {\n",               // 3
            "        a();\n",                    // 4
            "    } else if const { false } {\n", // 5
            "        b();\n",                    // 6
            "    } else {\n",                    // 7
            "        c();\n",                    // 8
            "    }\n",                           // 9
            "    keep();\n",                     // 10
            "}\n",                               // 11
        );
        assert_eq!(
            classify_test_only_rust_lines(else_chain, "chain.rs"),
            Ok((11, BTreeSet::from([2, 3, 4, 5, 6, 7, 8, 9])))
        );

        // Fail closed on malformed / unterminated control-flow headers and `else` clauses.
        for bad in [
            "fn f() {\n    #[cfg(test)]\n    if const { true }\n}\n",
            "fn f() {\n    #[cfg(test)]\n    if { true } { a(); } else bogus();\n}\n",
            "fn f() {\n    #[cfg(test)]\n    loop bogus();\n}\n",
            "fn f() {\n    #[cfg(test)]\n    for x ;\n}\n",
            "fn f() {\n    #[cfg(test)]\n    for x\n}\n",
            "fn f() {\n    #[cfg(test)]\n    if let Foo { x };\n}\n",
            "fn f() {\n    #[cfg(test)]\n    if a; { b(); }\n}\n",
            "fn f() {\n    #[cfg(test)]\n    if 'a: bogus() { b(); }\n}\n",
            "fn f() {\n    #[cfg(test)]\n    if 'a { b(); }\n}\n",
        ] {
            assert!(
                classify_test_only_rust_lines(bad, "bad.rs").is_err(),
                "malformed control-flow header must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn custom_attribute_paths_ending_in_test_or_cfg_remain_production() {
        let src = concat!(
            "#[my_crate::test]\n",                 // 1: prod (not std/core test)
            "fn macro_prod_fn() {}\n",             // 2: prod
            "#[my_crate::cfg(test)]\n",            // 3: prod
            "fn macro_cfg_fn() {}\n",              // 4: prod
            "#[my_crate::cfg_attr(test, test)]\n", // 5: prod (custom macro, not std cfg_attr)
            "fn macro_cfg_attr_fn() {}\n",         // 6: prod
            "#[test]\n",                           // 7: test
            "fn bare_test() {}\n",                 // 8: test
            "#[::core::prelude::v1::test]\n",      // 9: test
            "fn core_v1_test() {}\n",              // 10: test
            "#[std::prelude::rust_2024::test]\n",  // 11: test
            "fn std_2024_test() {}\n",             // 12: test
            "#[core::cfg(test)]\n",                // 13: test
            "fn core_cfg_test() {}\n",             // 14: test
            "#[::std::prelude::v1::cfg(test)]\n",  // 15: test
            "fn std_prelude_cfg_test() {}\n",      // 16: test
        );
        assert_eq!(
            classify_test_only_rust_lines(src, "attrs.rs"),
            Ok((16, BTreeSet::from([7, 8, 9, 10, 11, 12, 13, 14, 15, 16])))
        );
        assert!(
            classify_test_only_rust_lines(
                "#[std::cfg_attr(test, ::core::prelude::v1::test)]\nfn f() {}\n",
                "attrs.rs"
            )
            .is_err()
        );
    }

    #[test]
    fn macro_invocation_token_trees_stay_opaque_while_preserving_outer_cfg_and_never_types() {
        // Production macro invocations across all three delimiter forms, path-qualified names,
        // and raw-identifier names treat inner `#[cfg(test)]` tokens as opaque production input.
        let opaque_macros = concat!(
            "emit! {\n",                           // 1: prod
            "    #[cfg(test)]\n",                  // 2: prod (macro input)
            "    pub fn gen_brace() {}\n",         // 3: prod (macro input)
            "}\n",                                 // 4: prod
            "crate::m::emit!(\n",                  // 5: prod
            "    #[cfg(test)]\n",                  // 6: prod (macro input)
            "    pub fn gen_paren() {}\n",         // 7: prod (macro input)
            ");\n",                                // 8: prod
            "r#match![\n",                         // 9: prod
            "    #[cfg(test)]\n",                  // 10: prod (macro input)
            "    pub fn gen_bracket() {}\n",       // 11: prod (macro input)
            "];\n",                                // 12: prod
            "macro_rules! r#type {\n",             // 13: prod
            "    (#[cfg(test)] $i:item) => {};\n", // 14: prod
            "}\n",                                 // 15: prod
        );
        assert_eq!(
            classify_test_only_rust_lines(opaque_macros, "macros.rs"),
            Ok((15, BTreeSet::new()))
        );

        // Genuine outer `#[cfg(test)]` attributes on macro invocations remain excluded across all
        // three delimiter forms, and never-type `!` / unary `!` after strict keywords still scan
        // inner blocks normally.
        let mixed = concat!(
            "#[cfg(test)]\n",               // 1: test
            "emit! {\n",                    // 2: test
            "    fn only_in_test() {}\n",   // 3: test
            "}\n",                          // 4: test
            "#[cfg(test)]\n",               // 5: test
            "emit!(\n",                     // 6: test
            "    fn only_in_test_p() {}\n", // 7: test
            ");\n",                         // 8: test
            "#[cfg(test)]\n",               // 9: test
            "emit![\n",                     // 10: test
            "    fn only_in_test_b() {}\n", // 11: test
            "];\n",                         // 12: test
            "fn diverge() -> ! {\n",        // 13: prod
            "    #[cfg(test)]\n",           // 14: test
            "    fn helper_diverge() {}\n", // 15: test
            "    loop {}\n",                // 16: prod
            "}\n",                          // 17: prod
            "trait T {}\n",                 // 18: prod
            "impl T for ! {\n",             // 19: prod
            "    #[cfg(test)]\n",           // 20: test
            "    fn helper_never() {}\n",   // 21: test
            "}\n",                          // 22: prod
            "fn unary(flag: bool) {\n",     // 23: prod
            "    if !({\n",                 // 24: prod
            "        #[cfg(test)]\n",       // 25: test
            "        let _t = 1;\n",        // 26: test
            "        flag\n",               // 27: prod
            "    }) {}\n",                  // 28: prod
            "}\n",                          // 29: prod
        );
        assert_eq!(
            classify_test_only_rust_lines(mixed, "mixed_macros.rs"),
            Ok((
                29,
                BTreeSet::from([
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 20, 21, 25, 26
                ])
            ))
        );
    }

    #[test]
    fn confinement_and_llvm_version_predicates_fail_closed() {
        assert_eq!(
            confined_entry_kind_from_flags(true, true, true),
            ConfinedEntryKind::Symlink
        );
        assert_eq!(
            confined_entry_kind_from_flags(false, true, false),
            ConfinedEntryKind::Directory
        );
        assert_eq!(
            confined_entry_kind_from_flags(false, false, true),
            ConfinedEntryKind::RegularFile
        );
        assert_eq!(
            confined_entry_kind_from_flags(false, false, false),
            ConfinedEntryKind::Other
        );

        assert_eq!(
            plan_confined_traversal("src/lib.rs", "coverage.demo"),
            Ok(vec![
                ConfinedTraversalStep {
                    segment: "src".to_owned(),
                    is_final: false,
                },
                ConfinedTraversalStep {
                    segment: "lib.rs".to_owned(),
                    is_final: true,
                },
            ])
        );
        assert_eq!(
            plan_confined_traversal("lib.rs", "coverage.demo"),
            Ok(vec![ConfinedTraversalStep {
                segment: "lib.rs".to_owned(),
                is_final: true,
            }])
        );
        assert!(
            plan_confined_traversal("", "coverage.demo")
                .is_err_and(|e| e.contains("non-relative or malformed path"))
        );
        assert!(
            plan_confined_traversal("../escape.rs", "coverage.demo")
                .is_err_and(|e| e.contains("unsafe path traversal"))
        );

        assert_eq!(
            select_confined_final_inode(Some((1, 2)), false, Some((3, 4))),
            Some((1, 2))
        );
        assert_eq!(
            select_confined_final_inode(Some((1, 2)), true, Some((3, 4))),
            Some((3, 4))
        );
        assert_eq!(select_confined_final_inode(None, true, None), None);

        assert!(
            validate_confined_path_entry("src/lib.rs", "src", ConfinedEntryKind::Directory, false)
                .is_ok()
        );
        assert!(
            validate_confined_path_entry(
                "src/lib.rs",
                "src/lib.rs",
                ConfinedEntryKind::RegularFile,
                true
            )
            .is_ok()
        );
        assert!(
            validate_confined_path_entry("src/lib.rs", "src", ConfinedEntryKind::Symlink, false)
                .is_err_and(|e| e.contains("traverses symlink"))
        );
        assert!(
            validate_confined_path_entry(
                "src/lib.rs",
                "src/lib.rs",
                ConfinedEntryKind::Symlink,
                true
            )
            .is_err_and(|e| e.contains("traverses symlink"))
        );
        assert!(
            validate_confined_path_entry(
                "src/lib.rs",
                "src",
                ConfinedEntryKind::RegularFile,
                false
            )
            .is_err_and(|e| e.contains("non-directory parent"))
        );
        assert!(
            validate_confined_path_entry("src/lib.rs", "src", ConfinedEntryKind::Other, false)
                .is_err_and(|e| e.contains("non-directory parent"))
        );
        assert!(
            validate_confined_path_entry(
                "src/lib.rs",
                "src/lib.rs",
                ConfinedEntryKind::Directory,
                true
            )
            .is_err_and(|e| e.contains("not a regular file"))
        );

        assert!(
            validate_confined_open_target(
                Path::new("/repo"),
                Path::new("/repo/src/lib.rs"),
                "src/lib.rs"
            )
            .is_ok()
        );
        assert!(
            validate_confined_open_target(Path::new("/repo"), Path::new("/elsewhere"), "escape.rs")
                .is_err_and(|e| e.contains("resolves outside repository root"))
        );

        assert!(
            validate_confined_opened_file("src/lib.rs", true, Some((1, 2)), Some((1, 2))).is_ok()
        );
        assert!(validate_confined_opened_file("src/lib.rs", true, None, None).is_ok());
        assert!(
            validate_confined_opened_file("src/lib.rs", false, Some((1, 2)), Some((1, 2)))
                .is_err_and(|e| e.contains("not a regular file"))
        );
        assert!(
            validate_confined_opened_file("src/lib.rs", true, Some((1, 2)), Some((1, 3)))
                .is_err_and(|e| e.contains("changed concurrently during open"))
        );

        assert_eq!(
            validate_confined_read_bytes("src/lib.rs", b"abcd".to_vec(), 4),
            Ok("abcd".to_owned())
        );
        assert!(
            validate_confined_read_bytes("src/lib.rs", b"abcde".to_vec(), 4)
                .is_err_and(|e| e.contains("exceeds 4 byte limit"))
        );
        assert!(
            validate_confined_read_bytes("src/lib.rs", vec![0xFF, 0xFE], 4)
                .is_err_and(|e| e.contains("not valid UTF-8"))
        );

        assert_eq!(
            validate_supported_llvm_version(
                "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu\nLLVM version: 23.1.5\n"
            ),
            Ok("23.1.5".to_owned())
        );
        assert!(
            validate_supported_llvm_version("rustc 1.100.1\nLLVM version:   \n")
                .is_err_and(|e| e.contains("unable to determine active LLVM version"))
        );
        assert!(
            validate_supported_llvm_version("rustc 1.100.1\n")
                .is_err_and(|e| e.contains("unable to determine active LLVM version"))
        );
        assert!(
            validate_supported_llvm_version("rustc 1.100.1\nLLVM version: 24.0.0\n")
                .is_err_and(|e| e.contains("unsupported llvm version `24.0.0`"))
        );
    }

    #[test]
    fn target_os_scoped_coverage_and_mutation_rules_filter_per_host_os() {
        let toml = concat!(
            "[coverage.shared]\n",
            "paths = [\"crates/demo/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.linux_only]\n",
            "target_os = \"linux\"\n",
            "paths = [\"crates/demo/src/linux_os.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.macos_only]\n",
            "target_os = \"macos\"\n",
            "paths = [\"crates/demo/src/macos_os.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "[coverage.windows_only]\n",
            "target_os = \"windows\"\n",
            "paths = [\"crates/demo/src/windows_os.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "[coverage.freebsd_only]\n",
            "target_os = \"freebsd\"\n",
            "paths = [\"crates/demo/src/freebsd_os.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
        );
        let parsed = parse_coverage_rules(toml);
        assert!(parsed.is_ok(), "unexpected error: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        assert_eq!(rules.len(), 5);
        assert!(rules[0].applies_to_os("macos"));
        assert!(rules[0].applies_to_os("linux"));
        assert!(rules[1].applies_to_os("linux"));
        assert!(!rules[1].applies_to_os("macos"));
        assert!(!rules[1].applies_to_os("windows"));
        assert!(rules[2].applies_to_os("macos"));
        assert!(rules[3].applies_to_os("windows"));
        assert!(rules[4].applies_to_os("freebsd"));

        assert_eq!(
            mutation_target_paths_for_os(toml, "linux"),
            Ok(vec![
                "crates/demo/src/lib.rs".to_owned(),
                "crates/demo/src/linux_os.rs".to_owned(),
            ])
        );
        assert_eq!(
            mutation_target_paths_for_os(toml, "macos"),
            Ok(vec!["crates/demo/src/lib.rs".to_owned()])
        );

        let cov_json = concat!(
            "{\"data\":[{\"files\":[",
            "{\"filename\":\"/repo/crates/demo/src/lib.rs\",",
            "\"segments\":[[1,1,1,true,true,false],[1,25,0,false,false,false]],",
            "\"summary\":{\"lines\":{\"count\":1,\"covered\":1,\"percent\":100.0}}}",
            "]}]}"
        );
        let mut sources = BTreeMap::new();
        sources.insert(
            "crates/demo/src/lib.rs".to_owned(),
            "pub fn f() -> u32 { 1 }\n".to_owned(),
        );
        let two_rule_toml = concat!(
            "[coverage.shared]\n",
            "paths = [\"crates/demo/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
            "[coverage.linux_only]\n",
            "target_os = \"linux\"\n",
            "paths = [\"crates/demo/src/linux_os.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        );
        // On macOS, linux_only is skipped so missing linux_os.rs passes.
        assert_eq!(
            verify_llvm_cov_json_for_os(two_rule_toml, cov_json, &sources, "macos"),
            Ok(())
        );
        // On Linux, linux_only is active so missing linux_os.rs fails closed.
        assert!(verify_llvm_cov_json_for_os(two_rule_toml, cov_json, &sources, "linux").is_err());

        // Non-string and unsupported target_os values fail closed at parse time.
        let bad_syntax_toml = concat!(
            "[coverage.bad]\n",
            "target_os = linux\n",
            "paths = [\"crates/demo/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
        );
        assert!(parse_coverage_rules(bad_syntax_toml).is_err());

        let bad_os_toml = concat!(
            "[coverage.bad]\n",
            "target_os = \"solaris\"\n",
            "paths = [\"crates/demo/src/lib.rs\"]\n",
            "minimum_line_percent_per_file = 95\n",
        );
        assert!(parse_coverage_rules(bad_os_toml).is_err());
    }

    #[test]
    fn verify_contracts_isolated_doctest_output_enforces_compile_fail_gates() {
        let valid_unix = concat!(
            "running 9 tests\n",
            "test crates/munio-contracts/src/lib.rs - example (line 10) ... ok\n",
            "test crates/munio-contracts/src/ports.rs - ports::AnchorAckRecord (line 459) - compile fail ... ok\n",
            "test crates/munio-contracts/src/ports.rs - ports::AnchorAckRecord (line 483) - compile fail ... ok\n",
            "test crates/munio-contracts/src/ports.rs - ports::AnchorAckState (line 532) - compile fail ... ok\n",
            "test crates/munio-contracts/src/ports.rs - ports::AssertedAnchorCheckpoint (line 289) - compile fail ... ok\n",
            "test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 395) - compile fail ... ok\n",
            "test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 403) - compile fail ... ok\n",
            "test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 413) - compile fail ... ok\n",
            "test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 425) - compile fail ... ok\n",
            "\n",
            "test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.62s\n",
        );
        assert_eq!(verify_contracts_isolated_doctest_output(valid_unix), Ok(()));

        // Windows backslash path normalization and multi-summary accumulation (with trailing 0-passed
        // summary) both succeed.
        let valid_windows = format!(
            "{}test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n",
            valid_unix.replace('/', "\\").replace('\n', "\r\n"),
        );
        assert_eq!(
            verify_contracts_isolated_doctest_output(&valid_windows),
            Ok(())
        );

        // Dropping any single required compile_fail doctest (simulating feature unification) fails.
        for drop_line in [
            "test crates/munio-contracts/src/ports.rs - ports::AssertedAnchorCheckpoint (line 289) - compile fail ... ok\n",
            "test crates/munio-contracts/src/ports.rs - ports::AnchorAckRecord (line 483) - compile fail ... ok\n",
            "test crates/munio-contracts/src/ports.rs - ports::AnchorAckState (line 532) - compile fail ... ok\n",
            "test crates/munio-contracts/src/protection.rs - protection::AssertedCustodySeal (line 425) - compile fail ... ok\n",
        ] {
            let dropped = valid_unix.replacen(drop_line, "", 1);
            assert_ne!(dropped, valid_unix);
            assert!(
                verify_contracts_isolated_doctest_output(&dropped).is_err(),
                "expected error when dropping `{drop_line}`"
            );
        }

        // Summary failures, non-zero failed/ignored/filtered counts, zero passed, missing summary,
        // non-passing test lines, and malformed compile_fail lines all fail closed.
        for bad_output in [
            "",
            &valid_unix.replace("9 passed", "0 passed"),
            &valid_unix.replace("test result: ok.", "test result: FAILED."),
            &valid_unix.replace("0 failed", "1 failed"),
            &valid_unix.replace("0 ignored", "1 ignored"),
            &valid_unix.replace("0 filtered out", "1 filtered out"),
            &valid_unix.replace(
                "0 measured; 0 filtered out; finished in 0.62s",
                "0 measured",
            ),
            &valid_unix.replace(" ... ok\n", " ... FAILED\n"),
            &valid_unix.replace(
                "ports.rs - ports::AnchorAckState",
                "ports.rs ports::AnchorAckState",
            ),
            &valid_unix.replace("(line 532)", "line 532"),
            &valid_unix.replace("(line 532)", "(line 532"),
            &valid_unix.replace("(line 532)", "(line )"),
            &valid_unix.replace("(line 532)", "(line 53a)"),
        ] {
            assert!(
                verify_contracts_isolated_doctest_output(bad_output).is_err(),
                "expected failure for malformed doctest output:\n{bad_output}"
            );
        }
    }
}

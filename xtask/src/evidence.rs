//! Cryptographic evidence, bootstrap tree-digest, and quality-gate verification decisions.

use std::collections::{BTreeMap, BTreeSet};

/// A per-file coverage and mutation policy entry parsed from `ci/gates.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoverageRule {
    pub(crate) section: String,
    pub(crate) path: String,
    pub(crate) min_line_percent: u64,
    pub(crate) requires_zero_mutants: bool,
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
    let mut in_paths_array = false;

    let flush_section = |section: &mut Option<String>,
                         paths: &mut Vec<String>,
                         min: &mut Option<u64>,
                         no_floor: &mut bool,
                         zero_mutants: &mut bool,
                         out: &mut Vec<CoverageRule>|
     -> Result<(), String> {
        if let Some(sec) = section.take() {
            let exempt = *no_floor;
            let req_zero = *zero_mutants;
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
                out.push(CoverageRule {
                    section: sec.clone(),
                    path,
                    min_line_percent: min_pct,
                    requires_zero_mutants: req_zero,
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
        harness_memory_limit_bytes,
        harnesses,
    })
}

fn is_kani_cover_property_id(property: &str) -> bool {
    property
        .rsplit_once(".cover.")
        .is_some_and(|(_, suffix)| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

fn is_harness_assertion_property_id(harness: &str, property: &str) -> bool {
    let Some((owner, suffix)) = property.rsplit_once(".assertion.") else {
        return false;
    };
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    owner == harness
        || owner
            .strip_suffix(harness)
            .is_some_and(|prefix| prefix.ends_with("::"))
}

fn is_known_compiler_check_description(desc: &str) -> bool {
    desc.starts_with("index out of bounds:")
        || desc.starts_with("attempt to ")
        || desc.starts_with("range start index ")
        || desc.starts_with("range end index ")
        || desc.starts_with("slice index ")
        || desc == "internal error: entered unreachable code"
        || desc.starts_with("misaligned pointer dereference")
        || desc.starts_with("unsafe precondition(s) violated")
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
    HarnessAssertion { id: String, unreachable: bool },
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
        Some(PendingKaniCheck::HarnessAssertion {
            id,
            unreachable: true,
        }) => Err(format!(
            "kani harness `{harness}` assertion `{id}` reported UNREACHABLE without description before {context}"
        )),
        Some(PendingKaniCheck::HarnessAssertion {
            unreachable: false, ..
        })
        | None => Ok(()),
    }
}

/// Verify Kani `--output-format regular --log-file` output for a single harness, rejecting
/// missing verification success, unsatisfied/unreachable/mismatched `kani::cover!` properties,
/// missing `kani::cover!` properties, and unreachable harness user assertions.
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
                if is_kani_cover_property_id(prop) {
                    pending_check = Some(PendingKaniCheck::Cover {
                        id: prop.to_owned(),
                    });
                } else if is_harness_assertion_property_id(harness, prop) {
                    pending_check = Some(PendingKaniCheck::HarnessAssertion {
                        id: prop.to_owned(),
                        unreachable: false,
                    });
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
                    Some(PendingKaniCheck::HarnessAssertion { id, .. }) => {
                        if status == "UNREACHABLE" {
                            pending_check = Some(PendingKaniCheck::HarnessAssertion {
                                id,
                                unreachable: true,
                            });
                        } else if status != "SUCCESS" {
                            return Err(format!(
                                "kani harness `{harness}` assertion `{id}` reported `{status}` (expected `SUCCESS`)"
                            ));
                        }
                    }
                    None => {}
                }
                continue;
            }
            if let Some(desc_raw) = trimmed.strip_prefix("- Description:")
                && let Some(PendingKaniCheck::HarnessAssertion {
                    id,
                    unreachable: true,
                }) = pending_check.take()
            {
                let quoted = desc_raw.trim();
                let desc = quoted
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .ok_or_else(|| {
                        format!(
                            "kani harness `{harness}` unreachable assertion `{id}` had unquoted description `{quoted}`"
                        )
                    })?;
                if !is_known_compiler_check_description(desc) {
                    return Err(format!(
                        "kani harness `{harness}` user assertion `{id}` is UNREACHABLE (`{desc}`)"
                    ));
                }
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
/// non-equivalent mutants across every `[coverage.*]` section in `ci/gates.toml`.
pub(crate) fn mutation_target_paths(gates_toml: &str) -> Result<Vec<String>, String> {
    let rules = parse_coverage_rules(gates_toml)?;
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for rule in rules {
        if rule.requires_zero_mutants && seen.insert(rule.path.clone()) {
            targets.push(rule.path);
        }
    }
    if targets.is_empty() {
        return Err("ci/gates.toml declared zero mutation-gated paths".to_owned());
    }
    Ok(targets)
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

/// Extract per-file `(count, covered)` line totals from `cargo llvm-cov --json --summary-only`.
fn parse_llvm_cov_file_lines(json_report: &str) -> Result<BTreeMap<String, (u64, u64)>, String> {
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

            let count = require_u64_field(lines_map, "count", &filename)?;
            let covered = require_u64_field(lines_map, "covered", &filename)?;
            if covered > count {
                return Err(format!(
                    "malformed llvm-cov json: covered ({covered}) exceeds count ({count}) for `{filename}`"
                ));
            }
            if results.insert(filename.clone(), (count, covered)).is_some() {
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

/// Verify per-file line coverage floors declared in `ci/gates.toml` against a
/// `cargo llvm-cov --workspace --locked --json --summary-only` report.
pub(crate) fn verify_llvm_cov_json(gates_toml: &str, json_report: &str) -> Result<(), String> {
    let rules = parse_coverage_rules(gates_toml)?;
    let measured = parse_llvm_cov_file_lines(json_report)?;
    let mut violations = Vec::new();

    for rule in &rules {
        let suffix = format!("/{}", rule.path);
        let matches: Vec<_> = measured
            .iter()
            .filter(|(path, _)| path.as_str() == rule.path || path.ends_with(&suffix))
            .collect();
        let &(_, &(count, covered)) = match matches.as_slice() {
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
        let passes = count > 0
            && covered.checked_mul(100).is_some_and(|lhs| {
                count
                    .checked_mul(rule.min_line_percent)
                    .is_some_and(|rhs| lhs >= rhs)
            });
        if !passes {
            let pct_tenths = covered.saturating_mul(1000).checked_div(count).unwrap_or(0);
            violations.push(format!(
                "[{}] `{}` line coverage {}.{}% ({covered}/{count}) is below {}%",
                rule.section,
                rule.path,
                pct_tenths / 10,
                pct_tenths % 10,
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

/// Parsed reviewer, security-authorizer, alias, and gatekeeper-app registries from
/// `governance/identities.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IdentityRegistry {
    pub(crate) registered_reviewers: BTreeSet<String>,
    pub(crate) registered_security_authorizers: BTreeSet<String>,
    pub(crate) identity_aliases: BTreeMap<String, BTreeSet<String>>,
    pub(crate) non_reviewer_contributors: BTreeSet<String>,
    pub(crate) gatekeeper_app_id: Option<u64>,
    pub(crate) gatekeeper_check_context: Option<String>,
}

/// Parse and strictly validate `governance/identities.toml`, extracting `[reviewers]`,
/// `[reviewers.aliases]`, `[security_authorizers]`, `[security_authorizers.aliases]`, and
/// `[apps.gatekeeper]` while rejecting duplicate tables/keys, multiline strings, or malformed
/// syntax.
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
        let val_raw = trim_toml_ws(rhs);
        let is_managed_array = matches!(
            (table_names.as_slice(), key.as_str()),
            ([sec], "registered") if sec == "reviewers" || sec == "security_authorizers"
        ) || matches!(
            (table_names.as_slice(), key.as_str()),
            ([sec], "non_reviewers") if sec == "contributors"
        ) || matches!(
            table_names.as_slice(),
            [sec, sub] if (sec == "reviewers" || sec == "security_authorizers") && sub == "aliases"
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

    fn make_report(entries: &[(&str, u64, u64)]) -> String {
        let files: Vec<String> = entries
            .iter()
            .map(|(path, count, covered)| {
                format!(
                    r#"{{"filename":"/repo/{path}","summary":{{"lines":{{"count":{count},"covered":{covered},"percent":0.0}}}}}}"#
                )
            })
            .collect();
        format!(r#"{{"data":[{{"files":[{}]}}]}}"#, files.join(","))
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

        let passing = make_report(&[
            ("xtask/src/policy.rs", 100, 95),
            ("xtask/src/evidence.rs", 100, 96),
            ("crates/munio-contracts/src/ids.rs", 200, 195),
            ("crates/munio-kernel/src/trust.rs", 100, 95),
            ("crates/munio-cli/src/lib.rs", 100, 90),
        ]);
        assert_eq!(verify_llvm_cov_json(SAMPLE_GATES, &passing), Ok(()));

        // Aggregate core coverage > 95%, yet trust.rs is 94% (< 95%): must fail.
        let hidden_core_regression = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 900, 900),
            ("crates/munio-kernel/src/trust.rs", 100, 94),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        let core_err = verify_llvm_cov_json(SAMPLE_GATES, &hidden_core_regression);
        assert!(core_err.is_err());
        if let Err(msg) = core_err {
            assert!(msg.contains("crates/munio-kernel/src/trust.rs"));
            assert!(msg.contains("94.0%"));
        }

        // Core files are 100%, yet CLI is 89% (< 90%): must fail.
        let cli_regression = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
            ("crates/munio-cli/src/lib.rs", 100, 89),
        ]);
        let cli_err = verify_llvm_cov_json(SAMPLE_GATES, &cli_regression);
        assert!(cli_err.is_err());
        if let Err(msg) = cli_err {
            assert!(msg.contains("crates/munio-cli/src/lib.rs"));
            assert!(msg.contains("89.0%"));
        }

        // Zero-line file or missing file or malformed JSON must fail closed.
        let zero_lines = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 0, 0),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        assert!(verify_llvm_cov_json(SAMPLE_GATES, &zero_lines).is_err());

        let missing_cli = make_report(&[
            ("xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
        ]);
        let missing_err = verify_llvm_cov_json(SAMPLE_GATES, &missing_cli);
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
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":100,"covered":95}}}]}]} trailing"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":100,"covered":95}}}"#,
            r#"{"data":[{"files":[{"filename":"a.rs","summary":{"lines":{"count":100,"covered":95}}},{"filename":"a.rs","summary":{"lines":{"count":100,"covered":95}}}]}]}"#,
        ] {
            assert!(
                verify_llvm_cov_json(SAMPLE_GATES, bad_json).is_err(),
                "expected rejection for: {bad_json}"
            );
        }

        // Truncated valid report must be rejected (no partial-prefix acceptance).
        let truncated = &passing[..passing.len().saturating_sub(2)];
        assert!(verify_llvm_cov_json(SAMPLE_GATES, truncated).is_err());

        // Ambiguous suffix match across two roots must fail closed.
        let ambiguous = make_report(&[
            ("a/xtask/src/policy.rs", 100, 100),
            ("b/xtask/src/policy.rs", 100, 100),
            ("xtask/src/evidence.rs", 100, 100),
            ("crates/munio-contracts/src/ids.rs", 200, 200),
            ("crates/munio-kernel/src/trust.rs", 100, 100),
            ("crates/munio-cli/src/lib.rs", 100, 100),
        ]);
        let amb_err = verify_llvm_cov_json(SAMPLE_GATES, &ambiguous);
        assert!(amb_err.is_err());
        if let Err(msg) = amb_err {
            assert!(msg.contains("ambiguous"));
        }

        // Escaped Windows paths, forward-slash escapes, and \uXXXX filename escapes decode cleanly.
        let escaped_report = r#"{
            "data": [{
                "files": [
                    {"filename": "C:\\repo\\xtask\\src\\\u0070olicy.rs", "summary": {"lines": {"count": 100, "covered": 96, "percent": 96.0}, "meta": [true, false, null, -1.5e+2, 1E-2, {}, []]}},
                    {"filename": "\/repo\/xtask\/src\/evidence.rs", "summary": {"lines": {"count": 100, "covered": 96, "percent": 96.0}}},
                    {"filename": "/repo/crates/munio-contracts/src/ids.rs", "summary": {"lines": {"count": 200, "covered": 195, "percent": 97.5}}},
                    {"filename": "/repo/crates/munio-kernel/src/trust.rs", "summary": {"lines": {"count": 100, "covered": 95, "percent": 95.0}}},
                    {"filename": "/repo/crates/munio-cli/src/lib.rs", "summary": {"lines": {"count": 100, "covered": 90, "percent": 90.0}}}
                ]
            }]
        }"#;
        assert_eq!(verify_llvm_cov_json(SAMPLE_GATES, escaped_report), Ok(()));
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
app_id = 5978459
required_check_context = \"munio/gatekeeper\"

[apps.other]
app_id = 0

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
            assert_eq!(reg.gatekeeper_app_id, Some(5_978_459));
            assert_eq!(
                reg.gatekeeper_check_context.as_deref(),
                Some("munio/gatekeeper")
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
    }

    #[test]
    fn verify_kani_log_output_enforces_success_and_cover_satisfiability() {
        // Every harness unconditionally requires at least one satisfied `kani::cover!` witness;
        // compiler-generated unreachable checks and non-harness checks are allowed only when a
        // satisfied cover witness is also present.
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
Check 8: crate_name::foo::bar.assertion.2
\t - Status: UNREACHABLE
\t - Description: \"index out of bounds: the length is 4 but the index is 4\"
Check 9: foo::bar.assertion.3
\t - Status: UNREACHABLE
\t - Description: \"attempt to add with overflow\"
Check 10: foo::bar.assertion.4
\t - Status: UNREACHABLE
\t - Description: \"range start index 5 out of range for slice of length 4\"
Check 11: foo::bar.assertion.5
\t - Status: UNREACHABLE
\t - Description: \"range end index 5 out of range for slice of length 4\"
Check 12: foo::bar.assertion.6
\t - Status: UNREACHABLE
\t - Description: \"slice index starts at 4 but ends at 2\"
Check 13: foo::bar.assertion.7
\t - Status: UNREACHABLE
\t - Description: \"internal error: entered unreachable code\"
Check 14: foo::bar.assertion.8
\t - Status: UNREACHABLE
\t - Description: \"misaligned pointer dereference: address must be a multiple of 8\"
Check 15: foo::bar.assertion.9
\t - Status: UNREACHABLE
\t - Description: \"unsafe precondition(s) violated: ptr::read requires alignment\"
";
        let no_cover = format!(
            "{compiler_checks_prefix}SUMMARY:\n ** 0 of 15 failed (12 unreachable)\n\nVERIFICATION:- SUCCESSFUL\n"
        );
        let no_cover_err = verify_kani_log_output("foo::bar", &no_cover);
        assert!(
            matches!(no_cover_err, Err(ref err) if err.contains("requires at least one satisfied `kani::cover!`")),
            "expected unconditional no-cover rejection, got {no_cover_err:?}"
        );

        let compiler_checks_with_cover = format!(
            "{compiler_checks_prefix}Check 16: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 0 of 15 failed (12 unreachable)\n ** 1 of 1 cover property satisfied\n\nVERIFICATION:- SUCCESSFUL\n"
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
                "missing status before next check",
            ),
            (
                "Check 1: foo::bar.cover.1\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "missing status before SUMMARY",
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
                "user assertion `foo::bar.assertion.1` is UNREACHABLE",
            ),
            (
                "Check 1: my_crate::foo::bar.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: \"assertion `left == right` failed\"\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "user assertion `my_crate::foo::bar.assertion.1` is UNREACHABLE",
            ),
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: UNREACHABLE\nCheck 2: foo::bar.cover.1\n\t - Status: SATISFIED\nSUMMARY:\n ** 1 of 1 cover property satisfied\nVERIFICATION:- SUCCESSFUL\n",
                "without description before next check",
            ),
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: UNREACHABLE\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "without description before SUMMARY",
            ),
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: UNREACHABLE\n\t - Description: attempt to add with overflow\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "unquoted description",
            ),
            (
                "Check 1: foo::bar.assertion.1\n\t - Status: FAILURE\nSUMMARY:\nVERIFICATION:- SUCCESSFUL\n",
                "reported `FAILURE`",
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
}

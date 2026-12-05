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

/// Parse `[gates.kani_proofs]` from `ci/gates.toml`, failing closed on missing or invalid fields.
pub(crate) fn parse_kani_gate_config(gates_toml: &str) -> Result<KaniGateConfig, String> {
    let mut in_section = false;
    let mut in_harnesses = false;
    let mut solver: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut memory_limit_bytes: Option<u64> = None;
    let mut raw_harnesses: Vec<String> = Vec::new();

    for raw_line in gates_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if in_harnesses {
                return Err(format!(
                    "[gates.kani_proofs] unterminated `harnesses` array before section [{header}]"
                ));
            }
            in_section = header.trim() == "gates.kani_proofs";
            continue;
        }
        if !in_section {
            continue;
        }
        if in_harnesses {
            raw_harnesses.extend(parse_quoted_strings(line)?);
            if line.contains(']') {
                in_harnesses = false;
            }
            continue;
        }
        if let Some(rhs) = line.strip_prefix("harnesses")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let val = val.trim();
            if !val.starts_with('[') {
                return Err(format!(
                    "[gates.kani_proofs] expected `[` for `harnesses` array: `{val}`"
                ));
            }
            raw_harnesses.extend(parse_quoted_strings(val)?);
            if !val.contains(']') {
                in_harnesses = true;
            }
        } else if let Some(rhs) = line.strip_prefix("solver")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let parsed = parse_quoted_strings(val.trim())?.into_iter().next();
            solver = parsed.filter(|s| !s.is_empty());
        } else if let Some(rhs) = line.strip_prefix("harness_timeout_seconds")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let parsed = val
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("invalid harness_timeout_seconds `{val}`: {e}"))?;
            timeout_secs = Some(parsed);
        } else if let Some(rhs) = line.strip_prefix("harness_memory_limit_bytes")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            let parsed = val
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("invalid harness_memory_limit_bytes `{val}`: {e}"))?;
            memory_limit_bytes = Some(parsed);
        }
    }

    if in_harnesses {
        return Err("[gates.kani_proofs] unterminated `harnesses` array at EOF".to_owned());
    }

    let solver =
        solver.ok_or_else(|| "[gates.kani_proofs] missing non-empty `solver`".to_owned())?;
    let harness_timeout_seconds = timeout_secs.filter(|&v| v > 0).ok_or_else(|| {
        "[gates.kani_proofs] missing positive `harness_timeout_seconds`".to_owned()
    })?;
    let harness_memory_limit_bytes = memory_limit_bytes.filter(|&v| v > 0).ok_or_else(|| {
        "[gates.kani_proofs] missing positive `harness_memory_limit_bytes`".to_owned()
    })?;
    if raw_harnesses.is_empty() {
        return Err("[gates.kani_proofs] declared zero harnesses".to_owned());
    }

    let mut seen = BTreeSet::new();
    let mut harnesses = Vec::with_capacity(raw_harnesses.len());
    for harness in raw_harnesses {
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
enum JsonNumber {
    Uint(u64),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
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
            Ok(JsonNumber::Other)
        }
    }
}

fn parse_json_strict(input: &str) -> Result<JsonValue, String> {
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

/// Parse `required_provider_lanes` from `governance/gatekeeper.toml`, failing closed when
/// missing, malformed, or empty.
pub(crate) fn parse_required_provider_lanes(gatekeeper_toml: &str) -> Result<Vec<String>, String> {
    let mut in_array = false;
    let mut lanes = Vec::new();
    let mut found = false;

    for raw_line in gatekeeper_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_array {
            lanes.extend(parse_quoted_strings(line)?);
            if line.contains(']') {
                in_array = false;
            }
            continue;
        }
        if let Some(rhs) = line.strip_prefix("required_provider_lanes")
            && let Some(val) = rhs.trim_start().strip_prefix('=')
        {
            found = true;
            let val = val.trim();
            if !val.starts_with('[') {
                return Err("malformed-required-provider-lanes".to_owned());
            }
            lanes.extend(parse_quoted_strings(val)?);
            if !val.contains(']') {
                in_array = true;
            }
        }
    }

    if in_array {
        return Err("unterminated-required-provider-lanes".to_owned());
    }
    if !found || lanes.is_empty() || lanes.iter().any(String::is_empty) {
        return Err("missing-or-empty-required-provider-lanes".to_owned());
    }
    Ok(lanes)
}

/// Validate the schema, temporal validity window, commit binding, and detached signature
/// syntax of a maintainer evidence payload without asserting cryptographic authenticity.
pub(crate) fn validate_evidence_schema_for_lanes(
    json: &str,
    allowed_lanes: &[String],
    expected_commit: &str,
    as_of_unix: u64,
) -> Result<(), String> {
    if allowed_lanes.is_empty() {
        return Err("missing-or-empty-required-provider-lanes".to_owned());
    }
    if expected_commit.len() != 40 || !expected_commit.bytes().all(is_lower_hex) {
        return Err("invalid-expected-commit-sha".to_owned());
    }
    let root = parse_json_strict(json).map_err(|_| "invalid-evidence-json".to_owned())?;
    let JsonValue::Object(map) = root else {
        return Err("invalid-evidence-json".to_owned());
    };

    match map.get("lane") {
        Some(JsonValue::String(lane)) if allowed_lanes.iter().any(|allowed| allowed == lane) => {}
        _ => return Err("untrusted-provider-lane".to_owned()),
    }

    match map.get("verdict") {
        Some(JsonValue::String(verdict)) if verdict == "PASS" => {}
        _ => return Err("evidence-verdict-not-pass".to_owned()),
    }

    match map.get("score") {
        Some(JsonValue::Number(JsonNumber::Uint(score))) if (95..=100).contains(score) => {}
        _ => return Err("evidence-score-below-threshold".to_owned()),
    }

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

    match map.get("signature") {
        Some(JsonValue::String(sig))
            if sig
                .strip_prefix("sig:v1:")
                .is_some_and(|hex| hex.len() >= 64 && hex.bytes().all(is_lower_hex)) => {}
        _ => return Err("unsigned-evidence-payload".to_owned()),
    }

    if map.len() != 7 {
        return Err("unexpected-evidence-fields".to_owned());
    }

    Ok(())
}

/// Verify an evidence payload with cryptographic authentication.
///
/// Always fails closed until `RFC-0002` provisions a vetted signature verifier backed by
/// pinned public keys from `governance/identities.toml`.
pub(crate) fn verify_authenticated_evidence(
    json: &str,
    allowed_lanes: &[String],
    expected_commit: &str,
    as_of_unix: u64,
) -> Result<(), String> {
    validate_evidence_schema_for_lanes(json, allowed_lanes, expected_commit, as_of_unix)?;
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

    fn validate_evidence_schema(json: &str) -> Result<(), String> {
        let lanes = vec!["lane-a".to_owned(), "lane-b".to_owned()];
        validate_evidence_schema_for_lanes(json, &lanes, SAMPLE_SHA, SAMPLE_NOW)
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
    fn evidence_schema_enforces_lane_verdict_score_sha_window_signature_and_auth_fail_closed() {
        let sha = SAMPLE_SHA;
        let other_sha = "fedcba9876543210fedcba9876543210fedcba98";
        let sig = SAMPLE_SIG;
        let lanes = vec!["lane-a".to_owned(), "lane-b".to_owned()];
        let lane_a_ok = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":95,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        let lane_b_ok = format!(
            r#"{{"lane":"lane-b","verdict":"PASS","score":100,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_NOW},"expires_at_unix":{},"signature":"{sig}"}}"#,
            SAMPLE_NOW + 1
        );
        assert_eq!(validate_evidence_schema(&lane_a_ok), Ok(()));
        assert_eq!(validate_evidence_schema(&lane_b_ok), Ok(()));

        // Authenticated verification always fails closed until RFC-0002 provisions signature verification.
        assert_eq!(
            verify_authenticated_evidence(&lane_a_ok, &lanes, sha, SAMPLE_NOW),
            Err("blocked: cryptographic-signature-verifier-unprovisioned".to_owned())
        );
        // Invalid schema still surfaces its schema error before the verifier-unprovisioned block.
        assert_eq!(
            verify_authenticated_evidence("{}", &lanes, sha, SAMPLE_NOW),
            Err("untrusted-provider-lane".to_owned())
        );

        let bad_lane = format!(
            r#"{{"lane":"unknown","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&bad_lane),
            Err("untrusted-provider-lane".to_owned())
        );

        let bad_verdict = format!(
            r#"{{"lane":"lane-a","verdict":"FAIL","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&bad_verdict),
            Err("evidence-verdict-not-pass".to_owned())
        );

        let low_score = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":94,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&low_score),
            Err("evidence-score-below-threshold".to_owned())
        );

        let high_score = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":101,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&high_score),
            Err("evidence-score-below-threshold".to_owned())
        );

        let bad_sha = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"short","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&bad_sha),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        let bad_sha_chars = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"g123456789abcdef0123456789abcdef01234567","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&bad_sha_chars),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        let replayed_sha = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{other_sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&replayed_sha),
            Err("commit-sha-mismatch".to_owned())
        );

        let missing_issued = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_issued),
            Err("invalid-evidence-issued-at".to_owned())
        );

        let missing_expires = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_expires),
            Err("invalid-evidence-expires-at".to_owned())
        );

        let not_yet_valid = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#,
            SAMPLE_NOW + 1
        );
        assert_eq!(
            validate_evidence_schema(&not_yet_valid),
            Err("evidence-not-yet-valid".to_owned())
        );

        let expired_at_boundary = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_NOW},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&expired_at_boundary),
            Err("evidence-expired".to_owned())
        );

        let missing_sig = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES}}}"#
        );
        assert_eq!(
            validate_evidence_schema(&missing_sig),
            Err("unsigned-evidence-payload".to_owned())
        );

        let short_sig = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"sig:v1:{}"}}"#,
            "a".repeat(63)
        );
        assert_eq!(
            validate_evidence_schema(&short_sig),
            Err("unsigned-evidence-payload".to_owned())
        );

        let non_hex_sig = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"sig:v1:g{}"}}"#,
            "a".repeat(63)
        );
        assert_eq!(
            validate_evidence_schema(&non_hex_sig),
            Err("unsigned-evidence-payload".to_owned())
        );

        let bad_prefix_sig = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"raw:{}"}}"#,
            "a".repeat(64)
        );
        assert_eq!(
            validate_evidence_schema(&bad_prefix_sig),
            Err("unsigned-evidence-payload".to_owned())
        );

        assert_eq!(
            validate_evidence_schema("{}"),
            Err("untrusted-provider-lane".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(r#"{"lane":"lane-a"}"#),
            Err("evidence-verdict-not-pass".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(r#"{"lane":"lane-a","verdict":"PASS","score":}"#),
            Err("invalid-evidence-json".to_owned())
        );
        assert_eq!(
            validate_evidence_schema("[]"),
            Err("invalid-evidence-json".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(r#"{"lane":"lane-a","verdict":"PASS","score":"nan"}"#),
            Err("evidence-score-below-threshold".to_owned())
        );
        assert_eq!(
            validate_evidence_schema(r#"{"lane":"lane-a","verdict":"PASS","score":96}"#),
            Err("invalid-evidence-commit-sha".to_owned())
        );

        // Reject nested spoofed keys, duplicate keys, and unexpected extra fields.
        let nested_spoof = format!(
            r#"{{"meta":{{"verdict":"PASS","score":99}},"lane":"lane-a","verdict":"FAIL","score":40,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&nested_spoof),
            Err("evidence-verdict-not-pass".to_owned())
        );
        let duplicate_key = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","verdict":"FAIL","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}"}}"#
        );
        assert_eq!(
            validate_evidence_schema(&duplicate_key),
            Err("invalid-evidence-json".to_owned())
        );
        let extra_field = format!(
            r#"{{"lane":"lane-a","verdict":"PASS","score":96,"commit_sha":"{sha}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{sig}","extra":1}}"#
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
            Ok(JsonValue::Number(JsonNumber::Other))
        );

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
        let valid = r#"
[gates.kani_proofs]
solver = "cadical"
harness_timeout_seconds = 120
harness_memory_limit_bytes = 12884901888
harnesses = [
    "munio_contracts::digest::kani_proofs::a",
    "munio_kernel::quorum::kani_proofs::b",
]
"#;
        let parsed = parse_kani_gate_config(valid);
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

        let inline = r#"
[gates.kani_proofs]
solver = "cadical"
harness_timeout_seconds = 30
harness_memory_limit_bytes = 1048576
harnesses = ["munio_contracts::mcj1::kani_proofs::c"]
[other]
ignored = true
"#;
        assert!(parse_kani_gate_config(inline).is_ok());

        for bad in [
            "",
            "[gates.kani_proofs]\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 0\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = nope\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 0\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = nope\nharnesses = [\"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = []\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"no_separator\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"::empty_crate\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\", \"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::b\", 'c::d']\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"a::\\b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\"unterminated]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [bareword]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = \"a::b\"]\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\n  \"a::b\",\n",
            "[gates.kani_proofs]\nsolver = \"cadical\"\nharness_timeout_seconds = 10\nharness_memory_limit_bytes = 1024\nharnesses = [\n  \"a::b\",\n[other]\nfoo = 1\n",
        ] {
            assert!(
                parse_kani_gate_config(bad).is_err(),
                "expected error for:\n{bad}"
            );
        }
    }

    #[test]
    fn parse_required_provider_lanes_and_dynamic_validation_work() {
        let cfg = "required_provider_lanes = [\"alpha\", \"beta\"]\n";
        let lanes_res = parse_required_provider_lanes(cfg);
        assert_eq!(lanes_res, Ok(vec!["alpha".to_owned(), "beta".to_owned()]));
        let Ok(lanes) = lanes_res else {
            return;
        };
        assert_eq!(lanes, vec!["alpha".to_owned(), "beta".to_owned()]);

        let multiline = "required_provider_lanes = [\n  \"alpha\",\n  \"gamma\",\n]\n";
        assert_eq!(
            parse_required_provider_lanes(multiline),
            Ok(vec!["alpha".to_owned(), "gamma".to_owned()])
        );

        let payload_alpha = format!(
            r#"{{"lane":"alpha","verdict":"PASS","score":96,"commit_sha":"{SAMPLE_SHA}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{SAMPLE_SIG}"}}"#
        );
        let payload_removed = format!(
            r#"{{"lane":"removed","verdict":"PASS","score":96,"commit_sha":"{SAMPLE_SHA}","issued_at_unix":{SAMPLE_ISSUED},"expires_at_unix":{SAMPLE_EXPIRES},"signature":"{SAMPLE_SIG}"}}"#
        );
        assert_eq!(
            validate_evidence_schema_for_lanes(&payload_alpha, &lanes, SAMPLE_SHA, SAMPLE_NOW),
            Ok(())
        );
        assert_eq!(
            validate_evidence_schema_for_lanes(&payload_removed, &lanes, SAMPLE_SHA, SAMPLE_NOW),
            Err("untrusted-provider-lane".to_owned())
        );
        assert_eq!(
            validate_evidence_schema_for_lanes(&payload_alpha, &[], SAMPLE_SHA, SAMPLE_NOW),
            Err("missing-or-empty-required-provider-lanes".to_owned())
        );
        assert_eq!(
            validate_evidence_schema_for_lanes(&payload_alpha, &lanes, "short", SAMPLE_NOW),
            Err("invalid-expected-commit-sha".to_owned())
        );
        assert_eq!(
            validate_evidence_schema_for_lanes(
                &payload_alpha,
                &lanes,
                "g123456789abcdef0123456789abcdef01234567",
                SAMPLE_NOW
            ),
            Err("invalid-expected-commit-sha".to_owned())
        );

        for bad_cfg in [
            "",
            "required_provider_lanes = []\n",
            "required_provider_lanes = [\"\"]\n",
            "required_provider_lanes = ['alpha']\n",
            "required_provider_lanes = \"alpha\"]\n",
            "required_provider_lanes = [\n  \"alpha\",\n",
        ] {
            assert!(
                parse_required_provider_lanes(bad_cfg).is_err(),
                "expected error for:\n{bad_cfg}"
            );
        }
    }
}

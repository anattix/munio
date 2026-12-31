//! Repository label catalog validation (`labels-contract`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::evidence::JsonValue;
use crate::hygiene::{TextHygienePolicy, validate_text_neutrality_with_policy};

/// Permitted `<group>/<slug>` label prefixes in `.github/labels.json`.
///
/// The initial 38-label catalog ships `kind` (10), `area` (13), `status` (6), `priority` (4),
/// `release` (3), and `community` (2).
const ALLOWED_LABEL_PREFIXES: [&str; 5] = ["kind", "area", "priority", "release", "status"];

/// Standard top-level community labels admitted under `"group": "community"`.
const COMMUNITY_LABELS: [&str; 2] = ["good first issue", "help wanted"];

/// Six-digit lowercase hex colors forbidden in `.github/labels.json`:
/// `e4e669` (`invalid`), `cfd3d7` (`duplicate`), and `d876e3` (`question`) belong to surviving
/// default repository labels that synchronization intentionally leaves untouched.
const RESERVED_OR_DEFAULT_COLORS: [&str; 3] = ["e4e669", "cfd3d7", "d876e3"];

/// Maximum allowed label description length in Unicode scalar values (GitHub limit).
const MAX_LABEL_DESCRIPTION_CHARS: usize = 100;

/// Pinned LF-normalized SHA-256 digest of `ci/scripts/sync-labels.py`.
const PINNED_SYNC_LABELS_SCRIPT_SHA256: &str =
    "c76dea84f09868c604eef95f4a696676aebb87abc4ed623ba6a2ef7950bf68f2";

/// Return the required `group` for a valid catalog label name, or `None` if invalid.
pub(super) fn expected_group_for_label_name(name: &str) -> Option<&'static str> {
    if COMMUNITY_LABELS.contains(&name) {
        return Some("community");
    }
    let (prefix, slug) = name.split_once('/')?;
    let matched_prefix = ALLOWED_LABEL_PREFIXES
        .iter()
        .copied()
        .find(|candidate| *candidate == prefix)?;
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    Some(matched_prefix)
}

/// Return whether `color` is an exact 6-character lowercase hexadecimal RGB string.
pub(super) fn is_valid_label_color(color: &str) -> bool {
    color.len() == 6
        && color
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn attach_file_context(err: String, rel_path: &str) -> String {
    if let Some((code, detail)) = err.split_once(": ") {
        format!("{code}: {rel_path}: {detail}")
    } else {
        format!("{err}: {rel_path}")
    }
}

/// Validate `.github/labels.json` content and return the set of declared label names.
///
/// Enforces:
/// - non-empty strict JSON array of objects with exact string fields
///   `name`, `color`, `description`, and `group`;
/// - ASCII case-folded name uniqueness matching the ASCII label name grammar (no hard-coded count);
/// - `group` matching the label prefix (or `"community"` for community labels);
/// - lowercase 6-hex globally unique colors disjoint from surviving defaults and reserved colors;
/// - descriptions of 1..=100 characters that are non-blank and pass the repository hygiene policy.
pub(crate) fn validate_labels_catalog(
    labels_json: &str,
    hygiene_policy: &TextHygienePolicy,
) -> Result<BTreeSet<String>, String> {
    let parsed = crate::evidence::parse_json_strict(labels_json)
        .map_err(|err| format!("invalid-labels-json: {err}"))?;
    let JsonValue::Array(entries) = parsed else {
        return Err("invalid-labels-json: root value must be a JSON array".to_owned());
    };
    if entries.is_empty() {
        return Err("empty-labels-catalog: catalog must contain at least one entry".to_owned());
    }

    let mut declared = BTreeSet::new();
    let mut seen_folded = BTreeSet::new();
    let mut seen_colors = BTreeSet::new();

    for (idx, entry) in entries.into_iter().enumerate() {
        let JsonValue::Object(map) = entry else {
            return Err(format!(
                "invalid-label-entry: entry #{idx} must be a JSON object"
            ));
        };
        if map.len() != 4 {
            return Err(format!(
                "invalid-label-entry: entry #{idx} must contain exactly 4 fields"
            ));
        }
        let Some(JsonValue::String(name)) = map.get("name") else {
            return Err(format!(
                "invalid-label-entry: entry #{idx} missing string field 'name'"
            ));
        };
        let Some(JsonValue::String(color)) = map.get("color") else {
            return Err(format!(
                "invalid-label-entry: entry #{idx} label '{name}' missing string field 'color'"
            ));
        };
        let Some(JsonValue::String(description)) = map.get("description") else {
            return Err(format!(
                "invalid-label-entry: entry #{idx} label '{name}' missing string field 'description'"
            ));
        };
        let Some(JsonValue::String(group)) = map.get("group") else {
            return Err(format!(
                "invalid-label-entry: entry #{idx} label '{name}' missing string field 'group'"
            ));
        };

        // Enforce uniqueness with ASCII case folding matching the ASCII label name grammar
        // (kept in parity with `ci/scripts/sync-labels.py`).
        let folded = name.to_ascii_lowercase();
        if !seen_folded.insert(folded) {
            return Err(format!("duplicate-label-name: entry #{idx} label '{name}'"));
        }
        let expected_group = expected_group_for_label_name(name)
            .ok_or_else(|| format!("invalid-label-name: entry #{idx} label '{name}'"))?;
        if group != expected_group {
            return Err(format!(
                "label-group-mismatch: entry #{idx} label '{name}' has group '{group}', expected '{expected_group}'"
            ));
        }
        if !is_valid_label_color(color) {
            return Err(format!(
                "invalid-label-color: entry #{idx} label '{name}' color '{color}'"
            ));
        }
        if RESERVED_OR_DEFAULT_COLORS.contains(&color.as_str()) {
            return Err(format!(
                "reserved-label-color: entry #{idx} label '{name}' uses reserved color '{color}'"
            ));
        }
        if !seen_colors.insert(color.clone()) {
            return Err(format!(
                "duplicate-label-color: entry #{idx} label '{name}' reuses color '{color}'"
            ));
        }
        if description.trim().is_empty()
            || description.chars().count() > MAX_LABEL_DESCRIPTION_CHARS
            || description
                .chars()
                .any(|ch| ch < '\u{20}' || ch == '\u{7f}')
        {
            return Err(format!(
                "invalid-label-description: entry #{idx} label '{name}'"
            ));
        }
        validate_text_neutrality_with_policy(description, hygiene_policy).map_err(|err| {
            format!("label-description-hygiene-violation: entry #{idx} label '{name}' ({err})")
        })?;

        declared.insert(name.clone());
    }

    Ok(declared)
}

fn is_horizontal_ws(ch: char) -> bool {
    ch == ' ' || ch == '\t'
}

fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut chars = line.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' if idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t') => {
                    return line[..idx].trim_end_matches(is_horizontal_ws);
                }
                _ => {}
            }
        }
    }
    line.trim_end_matches(is_horizontal_ws)
}

fn decode_hex_unicode_escape(
    chars: &mut std::str::Chars<'_>,
    digits: usize,
    err_prefix: &str,
) -> Result<char, String> {
    let mut hex = String::with_capacity(digits);
    for _ in 0..digits {
        let ch = chars
            .next()
            .ok_or_else(|| format!("{err_prefix}: truncated unicode escape"))?;
        if !ch.is_ascii_hexdigit() {
            return Err(format!("{err_prefix}: invalid hex digit in unicode escape"));
        }
        hex.push(ch);
    }
    let code = u32::from_str_radix(&hex, 16)
        .map_err(|_| format!("{err_prefix}: invalid unicode scalar"))?;
    char::from_u32(code).ok_or_else(|| format!("{err_prefix}: invalid unicode scalar"))
}

fn decode_yaml_double_quoted(inner: &str) -> Result<String, String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Err("invalid-yaml-labels: unescaped double quote".to_owned());
        }
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let esc = chars
            .next()
            .ok_or_else(|| "invalid-yaml-labels: trailing escape".to_owned())?;
        let decoded = match esc {
            '\\' => '\\',
            '"' => '"',
            '/' => '/',
            '0' => '\0',
            'a' => '\x07',
            'b' => '\x08',
            't' | '\t' => '\t',
            'n' => '\n',
            'v' => '\x0b',
            'f' => '\x0c',
            'r' => '\r',
            'e' => '\x1b',
            ' ' => ' ',
            'N' => '\u{0085}',
            '_' => '\u{00A0}',
            'L' => '\u{2028}',
            'P' => '\u{2029}',
            'x' => decode_hex_unicode_escape(&mut chars, 2, "invalid-yaml-labels")?,
            'u' => decode_hex_unicode_escape(&mut chars, 4, "invalid-yaml-labels")?,
            'U' => decode_hex_unicode_escape(&mut chars, 8, "invalid-yaml-labels")?,
            _ => {
                return Err(format!("invalid-yaml-labels: unsupported escape '\\{esc}'"));
            }
        };
        out.push(decoded);
    }
    Ok(out)
}

fn decode_yaml_single_quoted(inner: &str) -> Result<String, String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.next() == Some('\'') {
                out.push('\'');
            } else {
                return Err("invalid-yaml-labels: unescaped single quote".to_owned());
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_yaml_scalar(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_matches(is_horizontal_ws);
    if trimmed.is_empty() {
        return Err("invalid-yaml-labels: empty scalar".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err("invalid-yaml-labels: unterminated double-quoted scalar".to_owned());
        };
        let out = decode_yaml_double_quoted(inner)?;
        if out.trim().is_empty() {
            return Err("invalid-yaml-labels: blank double-quoted scalar".to_owned());
        }
        return Ok(out);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err("invalid-yaml-labels: unterminated single-quoted scalar".to_owned());
        };
        let out = decode_yaml_single_quoted(inner)?;
        if out.trim().is_empty() {
            return Err("invalid-yaml-labels: blank single-quoted scalar".to_owned());
        }
        return Ok(out);
    }
    if trimmed.starts_with([
        '&', '*', '!', '{', '}', '[', ']', ',', '?', '|', '>', '%', '@', '`',
    ]) || trimmed.contains(['"', '\''])
    {
        return Err(format!(
            "invalid-yaml-labels: unsupported plain scalar '{trimmed}'"
        ));
    }
    Ok(trimmed.to_owned())
}

fn is_yaml_block_scalar_indicator(raw: &str) -> bool {
    let trimmed = raw.trim_matches(is_horizontal_ws);
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if first != b'|' && first != b'>' {
        return false;
    }
    let mut saw_chomp = false;
    let mut saw_indent = false;
    for b in bytes {
        match b {
            b'-' | b'+' if !saw_chomp => saw_chomp = true,
            b'1'..=b'9' if !saw_indent => saw_indent = true,
            _ => return false,
        }
    }
    true
}

fn strip_yaml_seq_marker(code: &str) -> Option<(usize, &str)> {
    let rest = code.strip_prefix('-')?;
    let after_ws = rest.trim_start_matches(is_horizontal_ws);
    if after_ws.len() == rest.len() {
        return None;
    }
    let consumed = code.len() - after_ws.len();
    Some((consumed, after_ws))
}

fn is_compact_nested_seq(rest: &str) -> bool {
    strip_yaml_seq_marker(rest).is_some() || rest == "-"
}

fn starts_with_yaml_node_property(s: &str) -> bool {
    s.starts_with(['!', '&', '*'])
}

/// Return whether `code` opens a YAML flow mapping (`{...}`) outside quotes.
///
/// Flow mappings are permitted in YAML only at the start of a node: line start, or
/// immediately following `-`, `:`, `[`, `,`, or `{` (ignoring horizontal whitespace).
fn contains_unquoted_yaml_flow_mapping(code: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut last_sig_byte: Option<u8> = None;
    let mut chars = code.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
                last_sig_byte = Some(b'"');
            }
        } else if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                    last_sig_byte = Some(b'\'');
                }
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '{' if matches!(last_sig_byte, None | Some(b'-' | b':' | b'[' | b',' | b'{')) => {
                    return true;
                }
                ' ' | '\t' => {}
                _ => {
                    last_sig_byte = Some(if ch.is_ascii() { ch as u8 } else { b'_' });
                }
            }
        }
    }
    false
}

/// Split a YAML mapping line (optionally preceded by a `- ` sequence item marker) into
/// `(effective_key_indent, decoded_key, rhs_after_colon)`.
fn split_yaml_mapping_entry(
    code: &str,
    base_indent: usize,
) -> Option<(usize, Result<String, String>, &str)> {
    let (key_indent, candidate) = if let Some((consumed, rest)) = strip_yaml_seq_marker(code) {
        if is_compact_nested_seq(rest) {
            return Some((
                base_indent,
                Err(
                    "invalid-yaml-labels: compact nested block sequences are not supported"
                        .to_owned(),
                ),
                "",
            ));
        }
        (base_indent + consumed, rest)
    } else {
        (base_indent, code)
    };

    if starts_with_yaml_node_property(candidate) {
        return Some((
            key_indent,
            Err(
                "invalid-yaml-labels: YAML tags, anchors, and aliases are not supported".to_owned(),
            ),
            "",
        ));
    }

    if candidate.starts_with('"') {
        let mut escaped = false;
        let mut close_idx = None;
        for (idx, ch) in candidate.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                close_idx = Some(idx);
                break;
            }
        }
        let close = close_idx?;
        let after_quote = candidate[close + 1..].trim_start_matches(is_horizontal_ws);
        let rhs = after_quote.strip_prefix(':')?;
        if !rhs.is_empty() && !rhs.starts_with(is_horizontal_ws) {
            return None;
        }
        let key_res = decode_yaml_double_quoted(&candidate[1..close]);
        return Some((key_indent, key_res, rhs));
    }

    if candidate.starts_with('\'') {
        let mut chars = candidate.char_indices().skip(1).peekable();
        let mut close_idx = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\'' {
                if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                    let _ = chars.next();
                } else {
                    close_idx = Some(idx);
                    break;
                }
            }
        }
        let close = close_idx?;
        let after_quote = candidate[close + 1..].trim_start_matches(is_horizontal_ws);
        let rhs = after_quote.strip_prefix(':')?;
        if !rhs.is_empty() && !rhs.starts_with(is_horizontal_ws) {
            return None;
        }
        let key_res = decode_yaml_single_quoted(&candidate[1..close]);
        return Some((key_indent, key_res, rhs));
    }

    let bytes = candidate.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' && (idx + 1 == bytes.len() || matches!(bytes[idx + 1], b' ' | b'\t')) {
            let key = candidate[..idx].trim_end_matches(is_horizontal_ws);
            if key.is_empty() {
                return None;
            }
            return Some((key_indent, Ok(key.to_owned()), &candidate[idx + 1..]));
        }
    }
    None
}

/// Inspect a YAML flow list starting with `[` and return:
/// - `Ok(true)` when the matching `]` is present at the end of `buf`,
/// - `Ok(false)` when the flow list is still open (multiline),
/// - `Err(_)` on nested `[` or trailing tokens after `]`.
fn check_yaml_flow_list_closed(buf: &str) -> Result<bool, String> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut chars = buf.char_indices().peekable();
    if chars.next().map(|(_, c)| c) != Some('[') {
        return Err("invalid-yaml-labels: expected flow sequence '['".to_owned());
    }
    while let Some((idx, ch)) = chars.next() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => {
                    return Err(
                        "invalid-yaml-labels: nested flow sequence is not supported".to_owned()
                    );
                }
                ']' => {
                    if !buf[idx + 1..].trim_matches(is_horizontal_ws).is_empty() {
                        return Err(
                            "invalid-yaml-labels: trailing tokens after flow sequence".to_owned()
                        );
                    }
                    return Ok(true);
                }
                _ => {}
            }
        }
    }
    Ok(false)
}

fn parse_yaml_flow_list(rhs: &str) -> Result<Vec<String>, String> {
    let inner = rhs
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| "invalid-yaml-labels: malformed flow sequence".to_owned())?
        .trim_matches(is_horizontal_ws);
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut start = 0usize;
    let mut chars = inner.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ',' => {
                    items.push(parse_yaml_scalar(&inner[start..idx])?);
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    if in_double || in_single {
        return Err("invalid-yaml-labels: unterminated quote in flow sequence".to_owned());
    }
    let tail = inner[start..].trim_matches(is_horizontal_ws);
    if !tail.is_empty() {
        items.push(parse_yaml_scalar(tail)?);
    }
    Ok(items)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum YamlQuoteKind {
    Double,
    Single,
}

fn unclosed_yaml_quote_kind(scalar: &str) -> Option<YamlQuoteKind> {
    if let Some(rest) = scalar.strip_prefix('"') {
        let mut escaped = false;
        for ch in rest.chars() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return None;
            }
        }
        return Some(YamlQuoteKind::Double);
    }
    if let Some(rest) = scalar.strip_prefix('\'') {
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                } else {
                    return None;
                }
            }
        }
        return Some(YamlQuoteKind::Single);
    }
    None
}

fn advance_yaml_quoted_scalar(line: &str, kind: YamlQuoteKind) -> Result<bool, String> {
    let close_after = match kind {
        YamlQuoteKind::Double => {
            let mut escaped = false;
            let mut found = None;
            for (idx, ch) in line.char_indices() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    found = Some(&line[idx + 1..]);
                    break;
                }
            }
            found
        }
        YamlQuoteKind::Single => {
            let mut chars = line.char_indices().peekable();
            let mut found = None;
            while let Some((idx, ch)) = chars.next() {
                if ch == '\'' {
                    if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                        let _ = chars.next();
                    } else {
                        found = Some(&line[idx + 1..]);
                        break;
                    }
                }
            }
            found
        }
    };
    let Some(tail) = close_after else {
        return Ok(false);
    };
    let trimmed_tail = tail.trim_start_matches(is_horizontal_ws);
    if !trimmed_tail.is_empty()
        && !(trimmed_tail.starts_with('#') && trimmed_tail.len() < tail.len())
    {
        return Err(
            "invalid-yaml-labels: trailing tokens after multiline quoted scalar".to_owned(),
        );
    }
    Ok(true)
}

fn is_yaml_doc_marker(code: &str, marker: &str) -> bool {
    code.strip_prefix(marker)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(is_horizontal_ws))
}

/// Extract all label references from YAML `labels:` keys (single- or multi-line flow sequence,
/// block sequence, or comma-separated scalar), supporting quoted keys, separator whitespace,
/// YAML 1.2 double-quoted escapes, multi-line quoted non-label scalars, standalone leading
/// document-start (`---`) markers, and block scalar headers with indentation/chomping indicators.
/// Reject standalone carriage returns (`\r` not immediately followed by `\n`) and Unicode line
/// separators (`U+0085`, `U+2028`, `U+2029`) before line-by-line scanning.
///
/// Rust's `str::lines()` splits only on LF and CRLF, whereas YAML 1.2 also treats standalone CR
/// as a line break and YAML 1.1 treated Unicode line separators as line breaks. Rejecting them
/// up front keeps LF and CRLF support intact while preventing hidden mapping lines or missed
/// Markdown front-matter fences.
fn validate_supported_line_breaks(text: &str, error_code: &str) -> Result<(), String> {
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(idx + 1) != Some(&b'\n') {
            return Err(format!(
                "{error_code}: unsupported line break (standalone CR)"
            ));
        }
    }
    if text.contains(['\u{0085}', '\u{2028}', '\u{2029}']) {
        return Err(format!(
            "{error_code}: unsupported line break (Unicode separator)"
        ));
    }
    Ok(())
}

/// Fails closed on same-line `--- <content>`, multi-document streams, document-end markers (`...`),
/// `%YAML`/`%TAG` directives, standalone CR, and Unicode line separators.
pub(super) fn extract_yaml_labels_entries(yaml_text: &str) -> Result<Vec<String>, String> {
    let yaml_text = yaml_text.strip_prefix('\u{feff}').unwrap_or(yaml_text);
    validate_supported_line_breaks(yaml_text, "invalid-yaml-labels")?;
    let mut out = Vec::new();
    let mut saw_doc_start = false;
    let mut saw_content = false;
    let mut block_scalar_indent: Option<usize> = None;
    let mut active_quoted_scalar: Option<YamlQuoteKind> = None;
    // Active scalar `labels:` key indentation: rejects any more-indented continuation lines.
    let mut active_scalar_labels_indent: Option<usize> = None;
    // Active block-sequence `labels:` declaration: `(key_indent, collected_any)`.
    let mut active_block_labels: Option<(usize, bool)> = None;
    // Active multiline flow-sequence `labels: [` buffer.
    let mut active_flow_labels: Option<String> = None;

    for raw_line in yaml_text.lines() {
        let starts_at_col0 = !raw_line.starts_with([' ', '\t']);
        if starts_at_col0 {
            let col0_code = strip_yaml_comment_outside_quotes(raw_line);
            if is_yaml_doc_marker(col0_code, "...") {
                return Err(
                    "invalid-yaml-labels: YAML document-end markers ('...') are not supported"
                        .to_owned(),
                );
            }
            if is_yaml_doc_marker(col0_code, "---") {
                if saw_doc_start || saw_content {
                    return Err(
                        "invalid-yaml-labels: multiple YAML documents are not supported".to_owned(),
                    );
                }
                saw_doc_start = true;
                let rest = col0_code[3..].trim_start_matches(is_horizontal_ws);
                if !rest.is_empty() {
                    return Err(
                        "invalid-yaml-labels: same-line content after document-start marker ('---') is not supported"
                            .to_owned(),
                    );
                }
                continue;
            }
        }

        if let Some(kind) = active_quoted_scalar {
            if advance_yaml_quoted_scalar(raw_line, kind)? {
                active_quoted_scalar = None;
            }
            continue;
        }

        let trimmed_start = raw_line.trim_start_matches(' ');
        let indent = raw_line.len() - trimmed_start.len();
        let trimmed = trimmed_start.trim_matches(is_horizontal_ws);

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(base) = block_scalar_indent {
            if indent > base {
                continue;
            }
            block_scalar_indent = None;
        }

        let code = strip_yaml_comment_outside_quotes(trimmed);
        if code.is_empty() {
            continue;
        }
        if starts_at_col0 && code.starts_with('%') {
            return Err(
                "invalid-yaml-labels: YAML directives ('%YAML'/'%TAG') are not supported"
                    .to_owned(),
            );
        }
        saw_content = true;

        if let Some(mut flow_buf) = active_flow_labels.take() {
            flow_buf.push(' ');
            flow_buf.push_str(code);
            if check_yaml_flow_list_closed(&flow_buf)? {
                out.extend(parse_yaml_flow_list(&flow_buf)?);
            } else {
                active_flow_labels = Some(flow_buf);
            }
            continue;
        }

        if let Some((key_indent, collected_any)) = active_block_labels {
            if indent >= key_indent
                && let Some((_, item)) = strip_yaml_seq_marker(code)
            {
                if is_compact_nested_seq(item) {
                    return Err(
                        "invalid-yaml-labels: compact nested block sequences are not supported"
                            .to_owned(),
                    );
                }
                out.push(parse_yaml_scalar(item)?);
                active_block_labels = Some((key_indent, true));
                continue;
            }
            if indent > key_indent {
                return Err("invalid-yaml-labels: unexpected indented block content".to_owned());
            }
            if !collected_any {
                return Err("invalid-yaml-labels: empty block labels sequence".to_owned());
            }
            active_block_labels = None;
        }

        if let Some(label_key_indent) = active_scalar_labels_indent {
            if indent > label_key_indent {
                return Err(
                    "invalid-yaml-labels: multiline scalar labels are not supported".to_owned(),
                );
            }
            active_scalar_labels_indent = None;
        }

        if code.starts_with('?') && (code.len() == 1 || code[1..].starts_with(is_horizontal_ws)) {
            return Err(
                "invalid-yaml-labels: explicit YAML mapping keys ('?') are not supported"
                    .to_owned(),
            );
        }

        if contains_unquoted_yaml_flow_mapping(code) {
            return Err("invalid-yaml-labels: YAML flow mappings are not supported".to_owned());
        }

        let Some((key_indent, key_res, raw_rhs)) = split_yaml_mapping_entry(code, indent) else {
            if let Some((_, rest)) = strip_yaml_seq_marker(code) {
                if is_yaml_block_scalar_indicator(rest) {
                    block_scalar_indent = Some(indent);
                } else if let Some(kind) = unclosed_yaml_quote_kind(rest) {
                    active_quoted_scalar = Some(kind);
                }
            }
            continue;
        };
        let key = key_res?;
        let rhs = raw_rhs.trim_matches(is_horizontal_ws);
        if key == "<<" {
            return Err("invalid-yaml-labels: YAML merge keys ('<<') are not supported".to_owned());
        }
        if starts_with_yaml_node_property(rhs) {
            return Err(
                "invalid-yaml-labels: YAML tags, anchors, and aliases are not supported".to_owned(),
            );
        }
        if key != "labels" {
            if is_yaml_block_scalar_indicator(rhs) {
                block_scalar_indent = Some(key_indent);
            } else if let Some(kind) = unclosed_yaml_quote_kind(rhs) {
                active_quoted_scalar = Some(kind);
            }
            continue;
        }

        if is_yaml_block_scalar_indicator(rhs) {
            return Err(
                "invalid-yaml-labels: block scalar syntax is not supported for 'labels'".to_owned(),
            );
        }
        if rhs.is_empty() {
            active_block_labels = Some((key_indent, false));
        } else if rhs.starts_with('[') {
            if check_yaml_flow_list_closed(rhs)? {
                out.extend(parse_yaml_flow_list(rhs)?);
            } else {
                active_flow_labels = Some(rhs.to_owned());
            }
        } else if rhs == "\"\"" || rhs == "''" {
            active_scalar_labels_indent = Some(key_indent);
        } else {
            let scalar = parse_yaml_scalar(rhs)?;
            for part in scalar.split(',') {
                let piece = part.trim_matches(is_horizontal_ws);
                if piece.is_empty() {
                    return Err("invalid-yaml-labels: empty item in label scalar".to_owned());
                }
                out.push(piece.to_owned());
            }
            active_scalar_labels_indent = Some(key_indent);
        }
    }

    if active_quoted_scalar.is_some() {
        return Err("invalid-yaml-labels: unterminated multiline quoted scalar".to_owned());
    }
    if active_flow_labels.is_some() {
        return Err("invalid-yaml-labels: unterminated multiline flow sequence".to_owned());
    }
    if active_block_labels.is_some_and(|(_, collected_any)| !collected_any) {
        return Err("invalid-yaml-labels: empty block labels sequence".to_owned());
    }

    Ok(out)
}

/// Validate that every `labels:` reference in a YAML document exists in `declared`.
pub(crate) fn validate_declared_labels_in_yaml(
    yaml_text: &str,
    declared: &BTreeSet<String>,
) -> Result<(), String> {
    validate_declared_labels_in_yaml_with_wildcard(yaml_text, declared, false)
}

/// Validate that every `labels:` reference in a YAML document exists in `declared`, optionally
/// admitting the exact `"*"` catch-all wildcard (supported by GitHub's `.github/release.{yml,yaml}`
/// release-notes configuration).
fn validate_declared_labels_in_yaml_with_wildcard(
    yaml_text: &str,
    declared: &BTreeSet<String>,
    allow_wildcard: bool,
) -> Result<(), String> {
    for label in extract_yaml_labels_entries(yaml_text)? {
        if allow_wildcard && label == "*" {
            continue;
        }
        if !declared.contains(&label) {
            return Err(format!("undeclared-yaml-label: {label}"));
        }
    }
    Ok(())
}

#[cfg(any(unix, test))]
const fn file_identity_matches(lstat_id: (u64, u64), fstat_id: (u64, u64)) -> bool {
    lstat_id.0 == fstat_id.0 && lstat_id.1 == fstat_id.1
}

/// Open `path` once after verifying `lstat_meta` refers to a regular file, verify the opened
/// descriptor's metadata, and read UTF-8 content through that same file handle.
///
/// On Unix, this cross-checks `(dev, ino)` identity between `symlink_metadata` and the opened
/// descriptor to detect path replacement between stat and open. On Windows, standard library
/// metadata does not expose a stable POSIX `(dev, ino)` pair, so verification relies on the
/// `symlink_metadata` and opened-handle `file_type().is_file()` checks.
fn read_regular_file_with_lstat(
    path: &Path,
    rel: &str,
    lstat_meta: &fs::Metadata,
) -> Result<String, String> {
    if !lstat_meta.file_type().is_file() {
        return Err(attach_file_context(
            "unsupported-label-config-path: expected regular file (symlinks and non-regular entries are forbidden)"
                .to_owned(),
            rel,
        ));
    }
    let mut file =
        fs::File::open(path).map_err(|e| attach_file_context(format!("io-error: {e}"), rel))?;
    let fstat_meta = file
        .metadata()
        .map_err(|e| attach_file_context(format!("io-error: {e}"), rel))?;
    if !fstat_meta.file_type().is_file() {
        return Err(attach_file_context(
            "unsupported-label-config-path: opened descriptor is not a regular file".to_owned(),
            rel,
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !file_identity_matches(
            (lstat_meta.dev(), lstat_meta.ino()),
            (fstat_meta.dev(), fstat_meta.ino()),
        ) {
            return Err(attach_file_context(
                "unsupported-label-config-path: file identity changed during open".to_owned(),
                rel,
            ));
        }
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| attach_file_context(format!("io-error: {e}"), rel))?;
    Ok(content)
}

/// Read a required regular UTF-8 file, failing closed with `rel` path context on I/O errors,
/// symlinks, or non-regular filesystem entries.
fn read_regular_label_file(path: &Path, rel: &str) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| attach_file_context(format!("io-error: {e}"), rel))?;
    read_regular_file_with_lstat(path, rel, &meta)
}

/// Read an optional regular UTF-8 file, returning `Ok(None)` only when `symlink_metadata` reports
/// `NotFound`. Dangling symlinks, live symlinks, directories, and non-regular entries fail closed
/// with `rel` path context.
fn read_optional_regular_label_file(path: &Path, rel: &str) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => read_regular_file_with_lstat(path, rel, &meta).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(attach_file_context(format!("io-error: {e}"), rel)),
    }
}

/// Extract the leading YAML front matter (`---` ... `---` or `...`) from a Markdown issue
/// template, failing closed on standalone CR, Unicode line separators, or an unterminated
/// opening front-matter fence.
fn extract_markdown_yaml_front_matter(markdown: &str) -> Result<Option<String>, String> {
    let content = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
    validate_supported_line_breaks(content, "invalid-markdown-front-matter")?;
    let mut lines = content.lines();
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    if first.trim_end_matches(is_horizontal_ws) != "---" {
        return Ok(None);
    }
    let mut front_matter = String::new();
    for line in lines {
        let trimmed = line.trim_end_matches(is_horizontal_ws);
        if trimmed == "---" || trimmed == "..." {
            return Ok(Some(front_matter));
        }
        front_matter.push_str(line);
        front_matter.push('\n');
    }
    Err("invalid-markdown-front-matter: unterminated YAML front matter".to_owned())
}

/// Validate `.github/labels.json` and cross-check every `labels:` entry in
/// `.github/ISSUE_TEMPLATE/*.{yml,yaml,md}`, optional `.github/dependabot.{yml,yaml}`, and
/// optional `.github/release.{yml,yaml}` (which additionally admits GitHub's `"*"` catch-all
/// release-notes wildcard).
pub(crate) fn validate_repo_labels_contract(
    repo_root: &Path,
    hygiene_policy: &TextHygienePolicy,
) -> Result<(), String> {
    let labels_json = read_regular_label_file(
        &repo_root.join(".github/labels.json"),
        ".github/labels.json",
    )?;
    let declared = validate_labels_catalog(&labels_json, hygiene_policy)
        .map_err(|err| attach_file_context(err, ".github/labels.json"))?;

    let issue_template_rel = ".github/ISSUE_TEMPLATE";
    let issue_template_dir = repo_root.join(issue_template_rel);
    let dir_meta = fs::symlink_metadata(&issue_template_dir)
        .map_err(|e| attach_file_context(format!("io-error: {e}"), issue_template_rel))?;
    if !dir_meta.file_type().is_dir() {
        return Err(attach_file_context(
            "unsupported-label-config-path: expected directory (symlinks and non-directories are forbidden)"
                .to_owned(),
            issue_template_rel,
        ));
    }
    let entries = fs::read_dir(&issue_template_dir)
        .map_err(|e| attach_file_context(format!("io-error: {e}"), issue_template_rel))?;
    let mut template_paths: Vec<(PathBuf, bool)> = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| attach_file_context(format!("io-error: {e}"), issue_template_rel))?;
        let path = entry.path();
        if let Some(ext) = path.extension().and_then(|ext| ext.to_str()) {
            if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") {
                template_paths.push((path, false));
            } else if ext.eq_ignore_ascii_case("md") {
                template_paths.push((path, true));
            }
        }
    }
    template_paths.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, is_markdown) in template_paths {
        let rel = path
            .strip_prefix(repo_root)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let content = read_regular_label_file(&path, &rel)?;
        if is_markdown {
            if let Some(front_matter) = extract_markdown_yaml_front_matter(&content)
                .map_err(|err| attach_file_context(err, &rel))?
            {
                validate_declared_labels_in_yaml(&front_matter, &declared)
                    .map_err(|err| attach_file_context(err, &rel))?;
            }
        } else {
            validate_declared_labels_in_yaml(&content, &declared)
                .map_err(|err| attach_file_context(err, &rel))?;
        }
    }

    for (rel, allow_wildcard) in [
        (".github/dependabot.yml", false),
        (".github/dependabot.yaml", false),
        (".github/release.yml", true),
        (".github/release.yaml", true),
    ] {
        let path = repo_root.join(rel);
        if let Some(content) = read_optional_regular_label_file(&path, rel)? {
            validate_declared_labels_in_yaml_with_wildcard(&content, &declared, allow_wildcard)
                .map_err(|err| attach_file_context(err, rel))?;
        }
    }

    Ok(())
}

/// Verify that `ci/scripts/sync-labels.py` is a regular file matching its reviewed pinned
/// LF-normalized SHA-256 digest.
pub(crate) fn validate_sync_labels_script_digest(repo_root: &Path) -> Result<(), String> {
    let rel = "ci/scripts/sync-labels.py";
    let script_py = read_regular_label_file(&repo_root.join(rel), rel)?;
    let lf = script_py.replace("\r\n", "\n");
    let digest = crate::hygiene::try_sha256_hex(lf.as_bytes())
        .map_err(|_| format!("sync-labels-script-digest-failed: {rel}"))?;
    if digest != PINNED_SYNC_LABELS_SCRIPT_SHA256 {
        return Err(format!(
            "sync-labels-script-digest-mismatch: {rel}: expected {PINNED_SYNC_LABELS_SCRIPT_SHA256}, got {digest}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_support::create_private_temp_dir;

    fn repo_hygiene_policy() -> Result<TextHygienePolicy, String> {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        crate::hygiene::load_pinned_text_hygiene_rules(&repo_root)
    }

    fn assert_err_code(res: Result<impl std::fmt::Debug, String>, code: &str, needle: &str) {
        assert!(
            res.is_err(),
            "expected Err('{code}: ...{needle}...'), got {res:?}"
        );
        if let Err(err) = res {
            assert!(
                err.starts_with(&format!("{code}: ")),
                "expected error prefix '{code}: ', got '{err}'"
            );
            assert!(
                err.contains(needle),
                "expected error '{err}' to contain context '{needle}'"
            );
        }
    }

    fn minimal_valid_catalog_json() -> &'static str {
        r#"[
  {
    "name": "kind/bug",
    "color": "d73a4a",
    "description": "Defect: behavior deviates from a documented contract",
    "group": "kind"
  },
  {
    "name": "area/contracts",
    "color": "fcd34d",
    "description": "Wire formats and canonical encodings",
    "group": "area"
  },
  {
    "name": "good first issue",
    "color": "7057ff",
    "description": "Good for newcomers",
    "group": "community"
  },
  {
    "name": "help wanted",
    "color": "008672",
    "description": "Maintainers welcome an external contribution",
    "group": "community"
  }
]"#
    }

    #[test]
    fn expected_group_for_label_name_validates_grammar() {
        assert_eq!(
            expected_group_for_label_name("good first issue"),
            Some("community")
        );
        assert_eq!(
            expected_group_for_label_name("help wanted"),
            Some("community")
        );
        for prefix in ALLOWED_LABEL_PREFIXES {
            assert_eq!(
                expected_group_for_label_name(&format!("{prefix}/a-b-0")),
                Some(prefix)
            );
        }
        assert_eq!(expected_group_for_label_name("kind/"), None);
        assert_eq!(expected_group_for_label_name("kind/Bug"), None);
        assert_eq!(expected_group_for_label_name("kind/a_b"), None);
        assert_eq!(expected_group_for_label_name("kind/a/b"), None);
        assert_eq!(expected_group_for_label_name("unknown/foo"), None);
        assert_eq!(expected_group_for_label_name("backport/v0.1"), None);
        assert_eq!(expected_group_for_label_name("bug"), None);
    }

    #[test]
    fn is_valid_label_color_accepts_only_six_lowercase_hex_digits() {
        assert!(is_valid_label_color("0123af"));
        assert!(is_valid_label_color("999fff"));
        assert!(!is_valid_label_color("0123a"));
        assert!(!is_valid_label_color("0123aff"));
        assert!(!is_valid_label_color("0123AF"));
        assert!(!is_valid_label_color("0123ag"));
        assert!(!is_valid_label_color("#12345"));
    }

    #[test]
    fn attach_file_context_formats_with_and_without_detail() {
        assert_eq!(
            attach_file_context("undeclared-yaml-label: kind/x".to_owned(), "a.yml"),
            "undeclared-yaml-label: a.yml: kind/x"
        );
        assert_eq!(
            attach_file_context("bare-error".to_owned(), "a.yml"),
            "bare-error: a.yml"
        );
    }

    #[test]
    fn validate_labels_catalog_accepts_valid_catalog_and_rejects_violations() -> Result<(), String>
    {
        let policy = repo_hygiene_policy()?;
        let declared = validate_labels_catalog(minimal_valid_catalog_json(), &policy)?;
        assert_eq!(declared.len(), 4);
        assert!(declared.contains("kind/bug"));

        // Invalid JSON, non-array root, and empty catalog
        assert_err_code(
            validate_labels_catalog("{", &policy),
            "invalid-labels-json",
            "",
        );
        assert_err_code(
            validate_labels_catalog("{}", &policy),
            "invalid-labels-json",
            "JSON array",
        );
        assert_err_code(
            validate_labels_catalog("[]", &policy),
            "empty-labels-catalog",
            "at least one",
        );

        // Non-object entry, extra key, missing/non-string fields
        assert_err_code(
            validate_labels_catalog(r#"["kind/bug"]"#, &policy),
            "invalid-label-entry",
            "entry #0",
        );
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"kind/bug","color":"d73a4a","description":"d","group":"kind","extra":"x"}]"#,
                &policy,
            ),
            "invalid-label-entry",
            "4 fields",
        );
        for (bad_entry, needle) in [
            (
                r#"[{"name":1,"color":"d73a4a","description":"d","group":"kind"}]"#,
                "'name'",
            ),
            (
                r#"[{"name":"kind/bug","color":1,"description":"d","group":"kind"}]"#,
                "'color'",
            ),
            (
                r#"[{"name":"kind/bug","color":"d73a4a","description":1,"group":"kind"}]"#,
                "'description'",
            ),
            (
                r#"[{"name":"kind/bug","color":"d73a4a","description":"d","group":1}]"#,
                "'group'",
            ),
        ] {
            assert_err_code(
                validate_labels_catalog(bad_entry, &policy),
                "invalid-label-entry",
                needle,
            );
        }

        // Duplicate case-folded name
        assert_err_code(
            validate_labels_catalog(
                r#"[
                    {"name":"kind/bug","color":"d73a4a","description":"a","group":"kind"},
                    {"name":"KIND/BUG","color":"1d76db","description":"b","group":"kind"}
                ]"#,
                &policy,
            ),
            "duplicate-label-name",
            "entry #1 label 'KIND/BUG'",
        );

        // Invalid label name
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"bogus/x","color":"d73a4a","description":"a","group":"kind"}]"#,
                &policy,
            ),
            "invalid-label-name",
            "bogus/x",
        );

        // Group mismatch
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"kind/bug","color":"d73a4a","description":"a","group":"area"}]"#,
                &policy,
            ),
            "label-group-mismatch",
            "expected 'kind'",
        );
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"help wanted","color":"008672","description":"a","group":"status"}]"#,
                &policy,
            ),
            "label-group-mismatch",
            "expected 'community'",
        );

        // Invalid color, reserved color, duplicate color
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"kind/bug","color":"D73A4A","description":"a","group":"kind"}]"#,
                &policy,
            ),
            "invalid-label-color",
            "D73A4A",
        );
        for reserved in RESERVED_OR_DEFAULT_COLORS {
            let json = format!(
                r#"[{{"name":"kind/bug","color":"{reserved}","description":"a","group":"kind"}}]"#
            );
            assert_err_code(
                validate_labels_catalog(&json, &policy),
                "reserved-label-color",
                reserved,
            );
        }
        assert_err_code(
            validate_labels_catalog(
                r#"[
                    {"name":"kind/bug","color":"d73a4a","description":"a","group":"kind"},
                    {"name":"kind/docs","color":"d73a4a","description":"b","group":"kind"}
                ]"#,
                &policy,
            ),
            "duplicate-label-color",
            "entry #1 label 'kind/docs' reuses color 'd73a4a'",
        );

        // Description length bounds (empty/blank, exact 100 passes, 101 fails) and C0/DEL control
        // character rejection (parity with ci/scripts/sync-labels.py)
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"kind/bug","color":"d73a4a","description":"   ","group":"kind"}]"#,
                &policy,
            ),
            "invalid-label-description",
            "kind/bug",
        );
        for ctrl_desc in [
            r"bad\u0000desc",
            r"bad\u0007desc",
            r"bad\tdesc",
            r"bad\ndesc",
            r"bad\u001fdesc",
            r"bad\u007fdesc",
        ] {
            let json = format!(
                r#"[{{"name":"kind/bug","color":"d73a4a","description":"{ctrl_desc}","group":"kind"}}]"#
            );
            assert_err_code(
                validate_labels_catalog(&json, &policy),
                "invalid-label-description",
                "kind/bug",
            );
        }
        // Boundary allowed characters: 0x20 (space), 0x7e ('~'), and valid non-ASCII Unicode
        assert!(
            validate_labels_catalog(
                r#"[{"name":"kind/bug","color":"d73a4a","description":"ok ~ café","group":"kind"}]"#,
                &policy,
            )
            .is_ok()
        );
        let exact_100 = "a".repeat(100);
        let over_100 = "a".repeat(101);
        assert!(
            validate_labels_catalog(
                &format!(
                    r#"[{{"name":"kind/bug","color":"d73a4a","description":"{exact_100}","group":"kind"}}]"#
                ),
                &policy,
            )
            .is_ok()
        );
        assert_err_code(
            validate_labels_catalog(
                &format!(
                    r#"[{{"name":"kind/bug","color":"d73a4a","description":"{over_100}","group":"kind"}}]"#
                ),
                &policy,
            ),
            "invalid-label-description",
            "kind/bug",
        );

        // Hygiene violation in description
        let synthetic_policy = TextHygienePolicy {
            forbidden_terms: vec!["blockedterm".to_owned()],
            ..TextHygienePolicy::default()
        };
        assert_err_code(
            validate_labels_catalog(
                r#"[{"name":"kind/bug","color":"d73a4a","description":"uses blockedterm value","group":"kind"}]"#,
                &synthetic_policy,
            ),
            "label-description-hygiene-violation",
            "kind/bug",
        );
        Ok(())
    }

    #[test]
    fn yaml_escapes_block_scalar_headers_and_key_spellings() -> Result<(), String> {
        // YAML 1.2 double-quoted escapes including \x, \u, \U
        assert_eq!(
            decode_yaml_double_quoted(
                r#"\\ \" \/ \0 \a \b \t \n \v \f \r \e \  \N \_ \L \P \x78 \u0079 \U0000007a"#
            ),
            Ok(
                "\\ \" / \0 \x07 \x08 \t \n \x0b \x0c \r \x1b   \u{0085} \u{00A0} \u{2028} \u{2029} x y z"
                    .to_owned()
            )
        );
        assert_eq!(decode_yaml_double_quoted("\\\t"), Ok("\t".to_owned()));
        assert_eq!(
            parse_yaml_scalar(r#""kind/\u0078""#),
            Ok("kind/x".to_owned())
        );
        for bad_esc in [
            r#"\q"#,
            r#"\x7"#,
            r#"\x7g"#,
            r#"\u007"#,
            r#"\uD800"#,
            r#"\U00110000"#,
            r#"a\"#,
            r#"a"b"#,
        ] {
            assert_err_code(
                decode_yaml_double_quoted(bad_esc),
                "invalid-yaml-labels",
                "",
            );
        }

        // Block scalar indicators with chomping and indentation modifiers in either order
        for valid_ind in [
            "|", "|-", "|+", "|2", "|2-", "|2+", "|-2", "|+9", ">2-", ">-3", ">+1",
        ] {
            assert!(
                is_yaml_block_scalar_indicator(valid_ind),
                "expected true: {valid_ind}"
            );
        }
        for not_ind in ["", "plain", "|0", "|10", "|--", "|22", "|x", ">x", "-"] {
            assert!(
                !is_yaml_block_scalar_indicator(not_ind),
                "expected false: {not_ind}"
            );
        }

        // Flow mapping detection outside quotes (and non-triggers in quoted/plain scalars)
        for flow_line in [
            "{ labels: [kind/nope] }",
            "- { package-ecosystem: cargo, labels: [kind/nope] }",
            "updates: [{ package-ecosystem: cargo, labels: [kind/nope] }]",
            "updates: [ { a: 1 }, { labels: [kind/nope] } ]",
            "entry: { labels: [kind/nope] }",
            "nested: {{ a: 1 }}",
        ] {
            assert!(
                contains_unquoted_yaml_flow_mapping(flow_line),
                "expected flow mapping detected: {flow_line}"
            );
        }
        for non_flow_line in [
            r#"placeholder: "Enter {value}""#,
            r#"placeholder: "a\" {b}""#,
            "placeholder: 'Enter ''{value}'''",
            "placeholder: Enter {value}",
            "placeholder: café {value}",
            "labels: [\"kind/bug\"]",
        ] {
            assert!(
                !contains_unquoted_yaml_flow_mapping(non_flow_line),
                "expected no flow mapping detected: {non_flow_line}"
            );
        }

        // Alternate YAML key spellings: quoted, escaped, spaces before ':', tab separator
        let alternate_keys = "\
\"labels\": [\"kind/bug\"]
'labels' : [\"area/contracts\"]
\"l\\u0061bels\"\t:\t[\"good first issue\"]
labels :\t\"help wanted\"
- \"labels\":
    - \"kind/\\u0062ug\"
- 'labels' :
  -\t'area/contracts'
\"it''s\": ignored
\"ignored\\\"key\": value
\"unclosed\":not_a_sep
'unclosed':not_a_sep
: leading_colon_ignored
";
        assert_eq!(
            extract_yaml_labels_entries(alternate_keys),
            Ok(vec![
                "kind/bug".to_owned(),
                "area/contracts".to_owned(),
                "good first issue".to_owned(),
                "help wanted".to_owned(),
                "kind/bug".to_owned(),
                "area/contracts".to_owned(),
            ])
        );

        // Block scalar with indentation indicator hides label-like body lines (including sequence item blocks)
        let indented_block = "\
description: |2
  labels:
    - kind/not-a-real-label
  { not-a-flow-mapping }
notes:
  - |2
    labels: [kind/not-a-real-label]
\"labels\":
  - \"kind/bug\"
";
        assert_eq!(
            extract_yaml_labels_entries(indented_block),
            Ok(vec!["kind/bug".to_owned()])
        );

        // Multiline flow sequence (with and without trailing comma and comments)
        let multiline_flow = "\
labels: [
  \"kind/bug\", # inline comment
  'area/contracts',
  \"kind/\\u0062ug\",
]
labels: [
  \"help wanted\",
  \"good first issue\"
]
";
        assert_eq!(
            extract_yaml_labels_entries(multiline_flow),
            Ok(vec![
                "kind/bug".to_owned(),
                "area/contracts".to_owned(),
                "kind/bug".to_owned(),
                "help wanted".to_owned(),
                "good first issue".to_owned(),
            ])
        );
        Ok(())
    }

    #[test]
    fn extract_yaml_labels_handles_flow_block_scalar_comments_and_rejects_malformed()
    -> Result<(), String> {
        let yaml = "\
# leading comment
name: Bug report
description: |
  Example markdown:

# column-zero comment inside block scalar
  labels:
    - not/a-real-label
labels:
  # comment inside block list
  - \"kind/bug\" # trailing comment
  - 'area/contracts'
  - good first issue
body:
  - type: input
    label: \"Not a labels key\"
    labels_extra: ignored
    labels:not_a_key: ignored
";
        let extracted = extract_yaml_labels_entries(yaml)?;
        assert_eq!(
            extracted,
            vec!["kind/bug", "area/contracts", "good first issue"]
        );

        let flow = "labels: [\"kind/bug\", 'help wanted', area/contracts] # comment\n";
        assert_eq!(
            extract_yaml_labels_entries(flow),
            Ok(vec![
                "kind/bug".to_owned(),
                "help wanted".to_owned(),
                "area/contracts".to_owned()
            ])
        );
        assert_eq!(
            parse_yaml_flow_list(r#"["a, b", 'c, d', 'it''s, fine', "e\", f"]"#),
            Ok(vec![
                "a, b".to_owned(),
                "c, d".to_owned(),
                "it's, fine".to_owned(),
                "e\", f".to_owned()
            ])
        );
        assert_eq!(extract_yaml_labels_entries("labels: []\n"), Ok(Vec::new()));

        let same_indent = "labels:\n- \"kind/bug\"\nnext: true\n";
        assert_eq!(
            extract_yaml_labels_entries(same_indent),
            Ok(vec!["kind/bug".to_owned()])
        );
        let consecutive = "labels:\n  - \"kind/bug\"\nlabels:\n  - \"area/contracts\"\n";
        assert_eq!(
            extract_yaml_labels_entries(consecutive),
            Ok(vec!["kind/bug".to_owned(), "area/contracts".to_owned()])
        );
        let dependabot = "\
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    labels:
      - \"kind/bug\"
      - \"area/contracts\"
    schedule:
      interval: weekly
    nested:
    - labels:
      - \"help wanted\"
    - package-ecosystem: cargo
  - labels: [\"good first issue\"]
";
        assert_eq!(
            extract_yaml_labels_entries(dependabot),
            Ok(vec![
                "kind/bug".to_owned(),
                "area/contracts".to_owned(),
                "help wanted".to_owned(),
                "good first issue".to_owned()
            ])
        );

        assert_eq!(
            extract_yaml_labels_entries("labels: \"kind/bug, area/contracts\"\n"),
            Ok(vec!["kind/bug".to_owned(), "area/contracts".to_owned()])
        );
        assert_eq!(parse_yaml_scalar("'it''s'"), Ok("it's".to_owned()));
        assert_eq!(parse_yaml_scalar("\"a\\\"b\""), Ok("a\"b".to_owned()));
        assert_eq!(strip_yaml_comment_outside_quotes("# full comment"), "");
        assert_eq!(
            strip_yaml_comment_outside_quotes("labels: foo# bar"),
            "labels: foo# bar"
        );
        assert_eq!(
            strip_yaml_comment_outside_quotes("labels: [\"a #b\", 'c'' #d']\t# real comment"),
            "labels: [\"a #b\", 'c'' #d']"
        );
        assert_eq!(
            strip_yaml_comment_outside_quotes("labels: [\"a\\\" #b\"] # end"),
            "labels: [\"a\\\" #b\"]"
        );
        assert_err_code(
            check_yaml_flow_list_closed("not-a-list"),
            "invalid-yaml-labels",
            "expected flow sequence",
        );
        assert_eq!(strip_yaml_seq_marker("- foo"), Some((2, "foo")));
        assert_eq!(strip_yaml_seq_marker("-  foo"), Some((3, "foo")));
        assert_eq!(strip_yaml_seq_marker("-\tfoo"), Some((2, "foo")));
        assert_eq!(strip_yaml_seq_marker("-foo"), None);
        assert_eq!(check_yaml_flow_list_closed(r#"["a]b"]"#), Ok(true));
        assert_eq!(check_yaml_flow_list_closed(r#"["a\"]b"]"#), Ok(true));
        assert_eq!(check_yaml_flow_list_closed("['a']"), Ok(true));
        assert_eq!(check_yaml_flow_list_closed("['a]b']"), Ok(true));
        assert_eq!(check_yaml_flow_list_closed("['a''b]c']"), Ok(true));
        assert_err_code(
            check_yaml_flow_list_closed("[[\"nested\"]]"),
            "invalid-yaml-labels",
            "nested flow sequence",
        );
        assert_err_code(
            parse_yaml_flow_list(r#"["unterminated]"#),
            "invalid-yaml-labels",
            "unterminated quote",
        );
        assert_err_code(
            parse_yaml_flow_list("['unterminated]"),
            "invalid-yaml-labels",
            "unterminated quote",
        );

        // Malformed or unsupported YAML label declarations fail closed
        for bad in [
            "labels:\n",
            "labels:\nnext: value\n",
            "labels:\n  not_a_list: true\n",
            "labels:\n  - \"kind/bug\"\n  not_a_list: true\n",
            "labels: [\"kind/bug\"\n",
            "labels: [\"kind/bug\"\n  \"area/contracts\"\n",
            "labels: [[\"kind/bug\"]]\n",
            "labels: [\"kind/bug\"] trailing\n",
            "labels: [, \"kind/bug\"]\n",
            "labels: [\"kind/bug\", , \"area/contracts\"]\n",
            "labels: [\"unterminated]\n",
            "labels: ['unterminated]\n",
            "labels: [foo\"bar]\n",
            "labels: [foo'bar]\n",
            "labels: \"kind/bug, \"\n",
            "labels: \"   \"\n",
            "labels: '   '\n",
            "labels: \"a\"b\"\n",
            "labels: \"a\\\"\n",
            "labels: 'a'b'\n",
            "labels: \"unclosed\n",
            "labels: 'unclosed\n",
            "labels: *alias\n",
            "labels: &anchor kind/bug\n",
            "labels: !tag kind/bug\n",
            "labels: >\n  kind/nope\n",
            "labels: |\n  kind/nope\n",
            "labels: |2-\n  kind/nope\n",
            "!!str labels: [\"kind/nope\"]\n",
            "!custom \"labels\": [\"kind/nope\"]\n",
            "&anchor labels: [\"kind/nope\"]\n",
            "- !!str labels: [\"kind/nope\"]\n",
            "- !tag value\n",
            "!!str value\n",
            "other: &anchor value\n",
            "<<: *alias\n",
            "\"bad\\q\": ignored\n",
            "{ labels: [\"kind/nope\"] }\n",
            "updates:\n  - { package-ecosystem: cargo, labels: [\"kind/nope\"] }\n",
            "updates: [{ package-ecosystem: cargo, labels: [\"kind/nope\"] }]\n",
            "updates: [\n  { package-ecosystem: cargo, labels: [\"kind/nope\"] }\n]\n",
            "?\n  labels\n: [\"kind/bug\"]\n",
            "? labels\n: [\"kind/bug\"]\n",
            "? \"labels\"\n: [\"kind/bug\"]\n",
        ] {
            assert_err_code(extract_yaml_labels_entries(bad), "invalid-yaml-labels", "");
        }
        Ok(())
    }

    #[test]
    fn validate_declared_labels_in_yaml_accepts_declared_and_rejects_undeclared() {
        let declared = BTreeSet::from([
            "kind/bug".to_owned(),
            "area/contracts".to_owned(),
            "area/cli".to_owned(),
        ]);
        assert!(validate_declared_labels_in_yaml("labels: [\"kind/bug\"]\n", &declared).is_ok());
        assert_err_code(
            validate_declared_labels_in_yaml("labels: [\"kind/missing\"]\n", &declared),
            "undeclared-yaml-label",
            "kind/missing",
        );
    }

    #[test]
    fn validate_repo_labels_contract_checks_templates_and_dependabot() -> Result<(), String> {
        let policy = repo_hygiene_policy()?;
        let dir = create_private_temp_dir("labels-contract")?;
        let root = dir.path();

        fs::create_dir_all(root.join(".github/ISSUE_TEMPLATE"))
            .map_err(|e| format!("mkdir templates: {e}"))?;
        fs::write(
            root.join(".github/labels.json"),
            minimal_valid_catalog_json(),
        )
        .map_err(|e| format!("write labels.json: {e}"))?;
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/bug.yml"),
            "name: Bug\nlabels: [\"kind/bug\"]\n",
        )
        .map_err(|e| format!("write bug.yml: {e}"))?;
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/README.txt"),
            "labels: [\"ignored\"]\n",
        )
        .map_err(|e| format!("write non-yaml: {e}"))?;

        validate_repo_labels_contract(root, &policy)?;

        // Undeclared label in .yml issue template fails closed with path and label context
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/bug.yml"),
            "name: Bug\n\"labels\" :\t[\"kind/missing\"]\n",
        )
        .map_err(|e| format!("write bad bug.yml: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "undeclared-yaml-label",
            ".github/ISSUE_TEMPLATE/bug.yml: kind/missing",
        );
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/bug.yml"),
            "name: Bug\nlabels: [\"kind/bug\"]\n",
        )
        .map_err(|e| format!("restore bug.yml: {e}"))?;

        // Optional dependabot.{yml,yaml} pass when valid, fail when referencing undeclared label
        for dep_rel in [".github/dependabot.yml", ".github/dependabot.yaml"] {
            fs::write(
                root.join(dep_rel),
                "version: 2\nupdates:\n  - package-ecosystem: cargo\n    labels:\n      - \"kind/bug\"\n",
            )
            .map_err(|e| format!("write {dep_rel}: {e}"))?;
            validate_repo_labels_contract(root, &policy)?;

            fs::write(
                root.join(dep_rel),
                "version: 2\nupdates:\n  - package-ecosystem: cargo\n    labels:\n      - \"kind/unknown\"\n",
            )
            .map_err(|e| format!("write bad {dep_rel}: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "undeclared-yaml-label",
                &format!("{dep_rel}: kind/unknown"),
            );
            fs::remove_file(root.join(dep_rel)).map_err(|e| format!("rm {dep_rel}: {e}"))?;
        }

        // Undeclared label in .yaml issue template fails closed with file context
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/extra.yaml"),
            "name: Extra\nlabels:\n  - \"status/missing\"\n",
        )
        .map_err(|e| format!("write extra.yaml: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "undeclared-yaml-label",
            ".github/ISSUE_TEMPLATE/extra.yaml: status/missing",
        );
        Ok(())
    }

    #[test]
    fn yaml_scalar_flow_mapping_and_standalone_node_property_helpers_are_exact() {
        // Plain scalar must reject BOTH leading YAML indicators (without quotes) AND embedded
        // quotes (without leading indicators).
        assert_err_code(parse_yaml_scalar("&anchor"), "invalid-yaml-labels", "");
        assert_err_code(parse_yaml_scalar("kind\"bug"), "invalid-yaml-labels", "");
        assert_err_code(parse_yaml_scalar("kind'bug"), "invalid-yaml-labels", "");

        // Quoted braces and escaped quotes are ignored (even when preceded by ':' inside quotes);
        // unquoted flow mappings after closing quotes are detected.
        assert!(!contains_unquoted_yaml_flow_mapping("title: \"a: {ok}\""));
        assert!(!contains_unquoted_yaml_flow_mapping(
            "title: \"say \\\"a: {ok}\\\"\""
        ));
        assert!(!contains_unquoted_yaml_flow_mapping(
            "title: \"ok\"{not_flow}"
        ));
        assert!(contains_unquoted_yaml_flow_mapping(
            "items: [\"ok\", {bad: 1}]"
        ));
        assert!(!contains_unquoted_yaml_flow_mapping("title: 'a: {ok}'"));
        assert!(!contains_unquoted_yaml_flow_mapping("title: 'it''s: {ok}'"));
        assert!(!contains_unquoted_yaml_flow_mapping(
            "title: 'ok'{not_flow}"
        ));
        assert!(contains_unquoted_yaml_flow_mapping(
            "items: ['ok', {bad: 1}]"
        ));

        // Standalone non-mapping lines starting with a YAML node property (directly or after a
        // sequence item marker) fail closed.
        assert_err_code(
            extract_yaml_labels_entries("&standalone_anchor\n"),
            "invalid-yaml-labels",
            "tags, anchors, and aliases",
        );
        assert_err_code(
            extract_yaml_labels_entries("- *standalone_alias\n"),
            "invalid-yaml-labels",
            "tags, anchors, and aliases",
        );

        // Leading UTF-8 BOM (U+FEFF) is stripped before parsing so a BOM-prefixed first key
        // cannot hide undeclared labels.
        assert_eq!(
            extract_yaml_labels_entries("\u{feff}labels: [\"kind/bug\"]\n"),
            Ok(vec!["kind/bug".to_owned()])
        );

        // Sequence-entry mapping key with a block-scalar value uses `key_indent`, so sibling keys
        // at `key_indent` are parsed while body lines indented past `key_indent` stay ignored.
        let seq_block_sibling = "\
updates:
  - description: |
      text
      labels: [\"kind/ignored-in-block\"]
    labels: [\"kind/bug\"]
  - |
    labels: [\"kind/ignored-in-bare-seq-block\"]
  - labels: [\"area/contracts\"]
";
        assert_eq!(
            extract_yaml_labels_entries(seq_block_sibling),
            Ok(vec!["kind/bug".to_owned(), "area/contracts".to_owned()])
        );

        // Compact nested block sequences fail closed both at mapping level and inside block lists.
        for nested_seq in [
            "- - labels: [\"kind/nope\"]\n",
            "- -\n  labels: [\"kind/nope\"]\n",
            "labels:\n  - - kind/bug\n",
            "labels:\n  - -\n",
        ] {
            assert_err_code(
                extract_yaml_labels_entries(nested_seq),
                "invalid-yaml-labels",
                "compact nested block sequences",
            );
        }

        // Markdown issue-template YAML front-matter extraction helper tests
        assert_eq!(extract_markdown_yaml_front_matter(""), Ok(None));
        assert_eq!(
            extract_markdown_yaml_front_matter("# No front matter\nlabels: [kind/nope]\n"),
            Ok(None)
        );
        assert_eq!(
            extract_markdown_yaml_front_matter(
                "---\nname: Legacy\nlabels: kind/bug\n---\nlabels: [kind/ignored-in-body]\n"
            ),
            Ok(Some("name: Legacy\nlabels: kind/bug\n".to_owned()))
        );
        assert_eq!(
            extract_markdown_yaml_front_matter("\u{feff}---  \nlabels: [kind/bug]\n...\t\nbody\n"),
            Ok(Some("labels: [kind/bug]\n".to_owned()))
        );
        assert_err_code(
            extract_markdown_yaml_front_matter("---\nlabels: kind/bug\n"),
            "invalid-markdown-front-matter",
            "unterminated",
        );
        // Valid CRLF (including leading CRLF and mid-line CRLF) is preserved in both YAML and
        // Markdown front matter, while standalone CR and Unicode line separators (U+0085, U+2028,
        // U+2029) fail closed before line splitting or front-matter fence detection.
        assert_eq!(
            extract_yaml_labels_entries("\r\nname: Bug\r\nlabels: [kind/bug]\r\n"),
            Ok(vec!["kind/bug".to_owned()])
        );
        assert_eq!(
            extract_markdown_yaml_front_matter(
                "---\r\nname: Legacy\r\nlabels: kind/bug\r\n---\r\nbody\r\n"
            ),
            Ok(Some("name: Legacy\nlabels: kind/bug\n".to_owned()))
        );
        for cr_yaml in [
            "name: Bug\rlabels: [kind/undeclared]\n",
            "labels: [kind/bug]\r",
            "\rlabels: [kind/bug]\n",
        ] {
            assert_err_code(
                extract_yaml_labels_entries(cr_yaml),
                "invalid-yaml-labels",
                "unsupported line break (standalone CR)",
            );
        }
        for sep in ['\u{0085}', '\u{2028}', '\u{2029}'] {
            let yaml_with_sep = format!("name: Bug{sep}labels: [kind/undeclared]\n");
            assert_err_code(
                extract_yaml_labels_entries(&yaml_with_sep),
                "invalid-yaml-labels",
                "unsupported line break (Unicode separator)",
            );
            let md_fence_with_sep = format!("---{sep}labels: [kind/undeclared]{sep}---{sep}body");
            assert_err_code(
                extract_markdown_yaml_front_matter(&md_fence_with_sep),
                "invalid-markdown-front-matter",
                "unsupported line break (Unicode separator)",
            );
        }
        for cr_md in [
            "---\rlabels: [kind/undeclared]\r---\rbody",
            "---\nname: Legacy\rlabels: [kind/undeclared]\n---\nbody\n",
            "# Plain markdown\rwith stray CR",
        ] {
            assert_err_code(
                extract_markdown_yaml_front_matter(cr_md),
                "invalid-markdown-front-matter",
                "unsupported line break (standalone CR)",
            );
        }
    }

    #[test]
    fn validate_repo_labels_contract_checks_markdown_issue_template_front_matter()
    -> Result<(), String> {
        let policy = repo_hygiene_policy()?;
        let dir = create_private_temp_dir("labels-md-template")?;
        let root = dir.path();

        fs::create_dir_all(root.join(".github/ISSUE_TEMPLATE"))
            .map_err(|e| format!("mkdir templates: {e}"))?;
        fs::write(
            root.join(".github/labels.json"),
            minimal_valid_catalog_json(),
        )
        .map_err(|e| format!("write labels.json: {e}"))?;

        // Plain .md without front matter and .md with declared front-matter labels both pass
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/plain.md"),
            "# Plain template\nlabels: [kind/ignored-body]\n",
        )
        .map_err(|e| format!("write plain.md: {e}"))?;
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/legacy.md"),
            "---\nname: Legacy bug\nlabels: kind/bug, area/contracts\n---\nlabels: [kind/body-ignored]\n",
        )
        .map_err(|e| format!("write legacy.md: {e}"))?;
        validate_repo_labels_contract(root, &policy)?;

        // Undeclared label in .md front matter fails closed with file and label context
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/legacy.md"),
            "---\nname: Legacy bug\nlabels: kind/missing\n---\nbody\n",
        )
        .map_err(|e| format!("write bad legacy.md: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "undeclared-yaml-label",
            ".github/ISSUE_TEMPLATE/legacy.md: kind/missing",
        );

        // Unterminated front matter in .md fails closed with file context
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/legacy.md"),
            "---\nname: Legacy bug\nlabels: kind/bug\n",
        )
        .map_err(|e| format!("write unterminated legacy.md: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "invalid-markdown-front-matter",
            ".github/ISSUE_TEMPLATE/legacy.md",
        );

        // Empty quoted label scalars (`""` and `''`) are accepted as empty label lists in
        // Markdown front matter, while whitespace-only quoted scalars and empty sequence items
        // remain rejected.
        for empty_scalar in ["\"\"", "''", "\"\" # intentionally empty", "'' # empty"] {
            fs::write(
                root.join(".github/ISSUE_TEMPLATE/legacy.md"),
                format!("---\nname: Label-free\nlabels: {empty_scalar}\n---\nbody\n"),
            )
            .map_err(|e| format!("write empty scalar legacy.md: {e}"))?;
            validate_repo_labels_contract(root, &policy)?;
        }
        for bad_empty in ["\"   \"", "'   '", "[\"\"]", "['']", "\n  - \"\""] {
            fs::write(
                root.join(".github/ISSUE_TEMPLATE/legacy.md"),
                format!("---\nname: Bad empty\nlabels: {bad_empty}\n---\nbody\n"),
            )
            .map_err(|e| format!("write bad empty legacy.md: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "invalid-yaml-labels",
                ".github/ISSUE_TEMPLATE/legacy.md",
            );
        }
        Ok(())
    }

    #[test]
    fn yaml_multiline_scalar_labels_and_multiline_quoted_descriptions_are_exact()
    -> Result<(), String> {
        let policy = repo_hygiene_policy()?;
        let dir = create_private_temp_dir("labels-multiline-yaml")?;
        let root = dir.path();

        fs::create_dir_all(root.join(".github/ISSUE_TEMPLATE"))
            .map_err(|e| format!("mkdir templates: {e}"))?;
        fs::write(
            root.join(".github/labels.json"),
            minimal_valid_catalog_json(),
        )
        .map_err(|e| format!("write labels.json: {e}"))?;

        // Unit helper coverage for quote-state tracking and trailing-token rejection.
        assert_eq!(unclosed_yaml_quote_kind("plain"), None);
        assert_eq!(unclosed_yaml_quote_kind("\"closed\""), None);
        assert_eq!(unclosed_yaml_quote_kind("\"with \\\"escaped\\\"\""), None);
        assert_eq!(
            unclosed_yaml_quote_kind("\"open \\\"escaped"),
            Some(YamlQuoteKind::Double)
        );
        assert_eq!(unclosed_yaml_quote_kind("'closed'"), None);
        assert_eq!(unclosed_yaml_quote_kind("'it''s closed'"), None);
        assert_eq!(
            unclosed_yaml_quote_kind("'it''s open"),
            Some(YamlQuoteKind::Single)
        );
        assert_eq!(
            advance_yaml_quoted_scalar("  still \\\"open\\\"", YamlQuoteKind::Double),
            Ok(false)
        );
        assert_eq!(
            advance_yaml_quoted_scalar("  ends with \\\\\"", YamlQuoteKind::Double),
            Ok(true)
        );
        assert_eq!(
            advance_yaml_quoted_scalar("  end\"   # comment", YamlQuoteKind::Double),
            Ok(true)
        );
        assert_err_code(
            advance_yaml_quoted_scalar("  end\"#no-space", YamlQuoteKind::Double),
            "invalid-yaml-labels",
            "trailing tokens",
        );
        assert_err_code(
            advance_yaml_quoted_scalar("  end\" trailing", YamlQuoteKind::Double),
            "invalid-yaml-labels",
            "trailing tokens",
        );
        assert_eq!(
            advance_yaml_quoted_scalar("  still ''open''", YamlQuoteKind::Single),
            Ok(false)
        );
        assert_eq!(
            advance_yaml_quoted_scalar("  end' \t # comment", YamlQuoteKind::Single),
            Ok(true)
        );
        assert_err_code(
            advance_yaml_quoted_scalar("  end' trailing", YamlQuoteKind::Single),
            "invalid-yaml-labels",
            "trailing tokens",
        );

        // Multi-line plain scalar `labels:` continuations (with and without leading comma,
        // including after comments or empty quoted scalars) fail closed.
        for bad_multiline in [
            "labels: kind/bug\n  , kind/nope\n",
            "labels: kind/bug\n  kind/nope\n",
            "labels: kind/bug\n# comment\n  , kind/nope\n",
            "labels: \"\"\n  , kind/nope\n",
            "updates:\n  - package-ecosystem: cargo\n    labels: kind/bug\n      , kind/nope\n",
        ] {
            assert_err_code(
                extract_yaml_labels_entries(bad_multiline),
                "invalid-yaml-labels",
                "multiline scalar labels",
            );
            fs::write(root.join(".github/ISSUE_TEMPLATE/bug.yml"), bad_multiline)
                .map_err(|e| format!("write bad multiline bug.yml: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "invalid-yaml-labels",
                ".github/ISSUE_TEMPLATE/bug.yml",
            );
        }

        // Scalar `labels:` followed by a sibling or ancestor key resets scalar state so later
        // unrelated nested content parses normally.
        let scalar_then_nested = "\
labels: kind/bug
body:
  - type: markdown
    attributes:
      value: hello
";
        assert_eq!(
            extract_yaml_labels_entries(scalar_then_nested),
            Ok(vec!["kind/bug".to_owned()])
        );
        fs::write(
            root.join(".github/ISSUE_TEMPLATE/bug.yml"),
            scalar_then_nested,
        )
        .map_err(|e| format!("write scalar_then_nested bug.yml: {e}"))?;
        validate_repo_labels_contract(root, &policy)?;

        // Multi-line double-quoted and single-quoted descriptions (and sequence items) containing
        // `labels:` lines, blank lines, comment-like lines, and escapes do not trigger false
        // label errors, while the genuine `labels:` entry after them is still validated.
        let multiline_double = "\
name: Bug
description: \"first line
  \\\"quoted\\\"
  # hash inside quote

  labels: text inside the description
  end\" # trailing comment
labels: [kind/bug]
";
        let multiline_single = "\
name: Bug
description: 'first line
  it''s still quoted
  labels: text inside the description
  end'
items:
  - 'sequence item
    labels: ignored inside sequence scalar
    end'
labels: [kind/bug]
";
        for valid_doc in [multiline_double, multiline_single] {
            assert_eq!(
                extract_yaml_labels_entries(valid_doc),
                Ok(vec!["kind/bug".to_owned()])
            );
            fs::write(root.join(".github/ISSUE_TEMPLATE/bug.yml"), valid_doc)
                .map_err(|e| format!("write multiline quoted bug.yml: {e}"))?;
            validate_repo_labels_contract(root, &policy)?;
        }

        // Unterminated multiline quoted scalar fails closed.
        assert_err_code(
            extract_yaml_labels_entries("description: \"unterminated\n  labels: [kind/bug]\n"),
            "invalid-yaml-labels",
            "unterminated multiline quoted scalar",
        );
        assert_err_code(
            extract_yaml_labels_entries("description: 'unterminated\n  labels: [kind/bug]\n"),
            "invalid-yaml-labels",
            "unterminated multiline quoted scalar",
        );
        Ok(())
    }

    #[test]
    fn validate_repo_labels_contract_checks_release_configs_wildcards_and_path_errors()
    -> Result<(), String> {
        let policy = repo_hygiene_policy()?;
        let dir = create_private_temp_dir("labels-release-and-paths")?;
        let root = dir.path();

        fs::create_dir_all(root.join(".github")).map_err(|e| format!("mkdir .github: {e}"))?;

        // Missing `.github/labels.json` includes path context in `io-error`.
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "io-error",
            ".github/labels.json",
        );

        fs::write(
            root.join(".github/labels.json"),
            minimal_valid_catalog_json(),
        )
        .map_err(|e| format!("write labels.json: {e}"))?;

        // Missing `.github/ISSUE_TEMPLATE` includes path context in `io-error`.
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "io-error",
            ".github/ISSUE_TEMPLATE",
        );

        // Non-directory `.github/ISSUE_TEMPLATE` fails closed with path context.
        fs::write(root.join(".github/ISSUE_TEMPLATE"), "not a dir")
            .map_err(|e| format!("write file at ISSUE_TEMPLATE: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "unsupported-label-config-path",
            ".github/ISSUE_TEMPLATE",
        );
        fs::remove_file(root.join(".github/ISSUE_TEMPLATE"))
            .map_err(|e| format!("remove file at ISSUE_TEMPLATE: {e}"))?;
        fs::create_dir_all(root.join(".github/ISSUE_TEMPLATE"))
            .map_err(|e| format!("mkdir ISSUE_TEMPLATE: {e}"))?;

        // Non-regular entry inside `.github/ISSUE_TEMPLATE` fails closed with path context.
        let dir_template = root.join(".github/ISSUE_TEMPLATE/bad.yml");
        fs::create_dir_all(&dir_template).map_err(|e| format!("mkdir bad.yml: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "unsupported-label-config-path",
            ".github/ISSUE_TEMPLATE/bad.yml",
        );
        fs::remove_dir(&dir_template).map_err(|e| format!("rmdir bad.yml: {e}"))?;

        // Valid `.github/release.yml` and `.github/release.yaml` accept declared labels and `*`
        // wildcard in release-notes categories, while rejecting undeclared labels in both
        // `exclude.labels` and `categories[].labels`.
        for rel in [".github/release.yml", ".github/release.yaml"] {
            let release_path = root.join(rel);
            fs::write(
                &release_path,
                "changelog:\n  exclude:\n    labels:\n      - area/contracts\n  categories:\n    - title: Features\n      labels:\n        - kind/bug\n    - title: Other\n      labels:\n        - \"*\"\n",
            )
            .map_err(|e| format!("write valid {rel}: {e}"))?;
            validate_repo_labels_contract(root, &policy)?;

            fs::write(
                &release_path,
                "changelog:\n  exclude:\n    labels:\n      - kind/missing-exclude\n",
            )
            .map_err(|e| format!("write bad exclude {rel}: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "undeclared-yaml-label",
                &format!("{rel}: kind/missing-exclude"),
            );

            fs::write(
                &release_path,
                "changelog:\n  categories:\n    - title: Broken\n      labels:\n        - kind/missing-cat\n",
            )
            .map_err(|e| format!("write bad category {rel}: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "undeclared-yaml-label",
                &format!("{rel}: kind/missing-cat"),
            );

            fs::remove_file(&release_path).map_err(|e| format!("remove {rel}: {e}"))?;

            // Directory at optional release config path fails closed with path context.
            fs::create_dir_all(&release_path).map_err(|e| format!("mkdir {rel}: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "unsupported-label-config-path",
                rel,
            );
            fs::remove_dir(&release_path).map_err(|e| format!("rmdir {rel}: {e}"))?;
        }

        // `"*"` wildcard is strictly rejected outside `.github/release.{yml,yaml}` (both in
        // `.github/ISSUE_TEMPLATE` and `.github/dependabot.{yml,yaml}`).
        let wildcard_template = root.join(".github/ISSUE_TEMPLATE/wildcard.yml");
        fs::write(&wildcard_template, "name: Wildcard\nlabels: [\"*\"]\n")
            .map_err(|e| format!("write wildcard template: {e}"))?;
        assert_err_code(
            validate_repo_labels_contract(root, &policy),
            "undeclared-yaml-label",
            ".github/ISSUE_TEMPLATE/wildcard.yml: *",
        );
        fs::remove_file(&wildcard_template)
            .map_err(|e| format!("remove wildcard template: {e}"))?;

        for rel in [".github/dependabot.yml", ".github/dependabot.yaml"] {
            let dep_path = root.join(rel);
            fs::write(
                &dep_path,
                "version: 2\nupdates:\n  - package-ecosystem: cargo\n    labels: [\"*\"]\n",
            )
            .map_err(|e| format!("write wildcard {rel}: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "undeclared-yaml-label",
                &format!("{rel}: *"),
            );
            fs::remove_file(&dep_path).map_err(|e| format!("remove wildcard {rel}: {e}"))?;
        }

        // Dangling optional-file symlinks and live symlinks are never silently skipped.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            for rel in [
                ".github/dependabot.yml",
                ".github/dependabot.yaml",
                ".github/release.yml",
                ".github/release.yaml",
            ] {
                let link_path = root.join(rel);
                symlink(root.join("nonexistent-target.yml"), &link_path)
                    .map_err(|e| format!("symlink {rel}: {e}"))?;
                assert_err_code(
                    validate_repo_labels_contract(root, &policy),
                    "unsupported-label-config-path",
                    rel,
                );
                fs::remove_file(&link_path).map_err(|e| format!("remove symlink {rel}: {e}"))?;
            }

            let tpl_link = root.join(".github/ISSUE_TEMPLATE/link.yml");
            symlink(root.join("nonexistent-template.yml"), &tpl_link)
                .map_err(|e| format!("symlink template: {e}"))?;
            assert_err_code(
                validate_repo_labels_contract(root, &policy),
                "unsupported-label-config-path",
                ".github/ISSUE_TEMPLATE/link.yml",
            );
            fs::remove_file(&tpl_link).map_err(|e| format!("remove template symlink: {e}"))?;
        }

        Ok(())
    }

    #[test]
    fn yaml_document_markers_directives_and_ascii_folding_and_fd_identity_are_enforced()
    -> Result<(), String> {
        let policy = repo_hygiene_policy()?;
        let declared = validate_labels_catalog(minimal_valid_catalog_json(), &policy)?;

        // Standalone leading `---` (with optional trailing comment) is accepted.
        assert_eq!(
            extract_yaml_labels_entries("---\nname: Bug\nlabels: [\"kind/bug\"]\n"),
            Ok(vec!["kind/bug".to_owned()])
        );
        assert_eq!(
            extract_yaml_labels_entries(
                "--- # leading document marker\nname: Bug\nlabels: [\"area/contracts\"]\n"
            ),
            Ok(vec!["area/contracts".to_owned()])
        );
        // Non-marker key starting with `---` without separating whitespace is treated as a key.
        assert_eq!(
            extract_yaml_labels_entries("---key: val\nlabels: [\"kind/bug\"]\n"),
            Ok(vec!["kind/bug".to_owned()])
        );
        // Indented `---` / `...` / `%YAML` inside block scalar content do not trigger marker errors.
        assert_eq!(
            extract_yaml_labels_entries(
                "description: |\n  ---\n  ...\n  %YAML 1.2\nlabels: [\"kind/bug\"]\n"
            ),
            Ok(vec!["kind/bug".to_owned()])
        );
        // Multiline quoted scalar containing `%` at column 0 is valid, while column-0 `---`/`...`
        // fails closed.
        assert_eq!(
            extract_yaml_labels_entries(
                "description: \"line1\n%not-a-directive\"\nlabels: [\"kind/bug\"]\n"
            ),
            Ok(vec!["kind/bug".to_owned()])
        );

        // Same-line content after column-zero `---` (plain, double-quoted, single-quoted, tab
        // separator, declared or undeclared) fails closed with `invalid-yaml-labels`.
        for same_line in [
            "--- labels: [kind/not-in-catalog]\n    name: Bug\n",
            "--- labels: [kind/bug]\n    name: Bug\n",
            "--- \"labels\": [kind/not-in-catalog]\n",
            "--- \"labels\": [kind/bug]\n",
            "--- 'labels': [kind/not-in-catalog]\n",
            "--- 'labels': [kind/bug]\n",
            "---\tlabels: [kind/not-in-catalog]\n",
            "--- name: Bug\n    labels: [kind/bug]\n",
        ] {
            assert_err_code(
                validate_declared_labels_in_yaml(same_line, &declared),
                "invalid-yaml-labels",
                "same-line content after document-start marker",
            );
        }

        // Additional document markers, document-end markers, and YAML directives fail closed.
        for multi_doc in [
            "---\n---\nlabels: [kind/bug]\n",
            "name: Bug\n---\nlabels: [kind/bug]\n",
            "description: \"unclosed\n---\nlabels: [kind/not-in-catalog]\n",
            "labels: [\n---\nkind/bug]\n",
        ] {
            assert_err_code(
                extract_yaml_labels_entries(multi_doc),
                "invalid-yaml-labels",
                "multiple YAML documents",
            );
        }
        for doc_end in [
            "labels: [kind/bug]\n...\n",
            "labels: [kind/bug]\n... # end\n",
            "labels: [kind/bug]\n... trailing\n",
            "description: \"unclosed\n...\n",
        ] {
            assert_err_code(
                extract_yaml_labels_entries(doc_end),
                "invalid-yaml-labels",
                "document-end markers",
            );
        }
        for directive in [
            "%YAML 1.2\n---\nlabels: [kind/bug]\n",
            "%TAG !e! tag:example.com,2000:app/\nlabels: [kind/bug]\n",
        ] {
            assert_err_code(
                extract_yaml_labels_entries(directive),
                "invalid-yaml-labels",
                "YAML directives",
            );
        }

        // ASCII case-folding parity: non-ASCII sharp-s (`ß`) does not fold to `ss`; both fail the
        // ASCII label grammar rather than spuriously colliding under Unicode case folding.
        assert_err_code(
            validate_labels_catalog(
                r#"[
                    {"name":"kind/ss","color":"d73a4a","description":"a","group":"kind"},
                    {"name":"kind/ß","color":"1d76db","description":"b","group":"kind"}
                ]"#,
                &policy,
            ),
            "invalid-label-name",
            "kind/ß",
        );

        // Descriptor identity helper and open-once verification guard.
        assert!(file_identity_matches((10, 20), (10, 20)));
        assert!(!file_identity_matches((10, 20), (10, 21)));
        assert!(!file_identity_matches((10, 20), (11, 20)));

        let tmp = create_private_temp_dir("labels-fd-identity")?;
        let file_a = tmp.path().join("a.yml");
        let file_b = tmp.path().join("b.yml");
        let sub_dir = tmp.path().join("dir");
        fs::write(&file_a, "name: A\n").map_err(|e| format!("write a.yml: {e}"))?;
        fs::write(&file_b, "name: B\n").map_err(|e| format!("write b.yml: {e}"))?;
        fs::create_dir(&sub_dir).map_err(|e| format!("mkdir dir: {e}"))?;
        let meta_a = fs::symlink_metadata(&file_a).map_err(|e| format!("lstat a.yml: {e}"))?;
        assert_eq!(
            read_regular_file_with_lstat(&file_a, "a.yml", &meta_a)?,
            "name: A\n"
        );
        // Opened descriptor pointing to a directory while lstat was a regular file fails closed.
        #[cfg(unix)]
        {
            assert_err_code(
                read_regular_file_with_lstat(&sub_dir, "dir", &meta_a),
                "unsupported-label-config-path",
                "opened descriptor is not a regular file",
            );
            assert_err_code(
                read_regular_file_with_lstat(&file_b, "b.yml", &meta_a),
                "unsupported-label-config-path",
                "file identity changed during open",
            );
        }
        Ok(())
    }

    #[test]
    fn validate_sync_labels_script_digest_accepts_pinned_and_rejects_tamper_or_symlink()
    -> Result<(), String> {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        validate_sync_labels_script_digest(&repo_root)?;

        let real_script = fs::read_to_string(repo_root.join("ci/scripts/sync-labels.py"))
            .map_err(|e| format!("read sync-labels.py: {e}"))?;
        let tmp = create_private_temp_dir("labels-script-digest")?;
        let root = tmp.path();

        // Missing file fails closed with path context.
        assert_err_code(
            validate_sync_labels_script_digest(root),
            "io-error",
            "ci/scripts/sync-labels.py",
        );

        fs::create_dir_all(root.join("ci/scripts"))
            .map_err(|e| format!("mkdir ci/scripts: {e}"))?;
        let script_path = root.join("ci/scripts/sync-labels.py");

        // CRLF line endings normalize cleanly to the pinned LF digest.
        let crlf_script = real_script.replace("\r\n", "\n").replace('\n', "\r\n");
        fs::write(&script_path, &crlf_script)
            .map_err(|e| format!("write crlf sync-labels.py: {e}"))?;
        validate_sync_labels_script_digest(root)?;

        // Any content tamper fails closed with digest mismatch and path context.
        fs::write(&script_path, format!("{real_script}# tampered\n"))
            .map_err(|e| format!("write tampered sync-labels.py: {e}"))?;
        assert_err_code(
            validate_sync_labels_script_digest(root),
            "sync-labels-script-digest-mismatch",
            "ci/scripts/sync-labels.py",
        );

        // Symlinked script path fails closed rather than following the link.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            fs::remove_file(&script_path)
                .map_err(|e| format!("remove tampered sync-labels.py: {e}"))?;
            let real_target = repo_root.join("ci/scripts/sync-labels.py");
            symlink(&real_target, &script_path)
                .map_err(|e| format!("symlink sync-labels.py: {e}"))?;
            assert_err_code(
                validate_sync_labels_script_digest(root),
                "unsupported-label-config-path",
                "ci/scripts/sync-labels.py",
            );
        }
        Ok(())
    }
}

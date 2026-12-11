//! Technical compound code-context, ordinary HTML tag, and Rust lifetime exemption guards.

use std::collections::BTreeSet;

use super::budget::HashMemo;
use super::markup::MAX_HTML_TAG_BYTES;
use super::normalize::{
    NormalizedHygieneText, SourceCharCase, is_lettered_prefix_case_b_separator, is_term_separator,
};

/// Return `true` when `segments` matches an exact complete-token technical exemption configured in
/// [`super::policy::TextHygienePolicy::technical_compound_exemptions`] (for example `BTreeSet` ->
/// `["b", "tree", "set"]`).
///
/// Exemptions apply strictly across adjacent tokens linked by explicit single-line code syntax
/// punctuation (`<prefix>: CStr`, `<prefix>: BTreeSet<String>`, `let <prefix> = BTreeSet::new()`,
/// `foo(<prefix>, BTreeMap::new())`, `<prefix><BTreeSet<String>>`, `<prefix> -> BTreeSet<String>`).
/// Glued intra-token identifiers (`<prefix>BTreeSet`, `<prefix>CString`), `::` path forms
/// (`<prefix>::CStr`, `<prefix>::VTable`), bare prose (`<prefix> CString`), partial stems
/// (`<prefix> B`, `<prefix> BTree`), and longer continuations (`BTreeSetHelper`) never match.
pub(super) fn is_exempt_technical_compound(
    segments: &[(&str, usize, usize)],
    exemptions: &BTreeSet<Vec<String>>,
) -> bool {
    exemptions.iter().any(|allowed| {
        allowed.len() == segments.len()
            && allowed
                .iter()
                .zip(segments.iter())
                .all(|(expected, &(actual, _, _))| expected == actual)
    })
}

/// Maximum byte span inspected after an exempt technical compound for a closed single-line
/// generic or index suffix (`<...>` / `[...]`).
pub(super) const MAX_CLOSED_DELIM_SUFFIX_BYTES: usize = 128;

/// Maximum nested delimiter depth (`<...>`, `[...]`, `(...)`) accepted inside a technical
/// compound generic or index suffix.
pub(super) const MAX_CLOSED_DELIM_NESTING_DEPTH: usize = 16;

pub(super) fn is_balanced_delim_suffix_bytes(
    bytes: &[u8],
    open: u8,
    close: u8,
    require_full_slice: bool,
    mut charge_byte: impl FnMut() -> bool,
) -> bool {
    if bytes.first() != Some(&open) {
        return false;
    }
    let Some(&first_inner) = bytes.get(1) else {
        return false;
    };
    if !(first_inner.is_ascii_alphanumeric() || matches!(first_inner, b'_' | b'&' | b'\'' | b'(')) {
        return false;
    }
    let mut stack = Vec::with_capacity(4);
    stack.push(close);
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if !charge_byte() {
            return false;
        }
        if matches!(b, b';' | b'{' | b'}') {
            return false;
        }
        // Ignore the `>` of a Rust return-type arrow (`->`) inside a generic argument list.
        if b == b'>' && bytes.get(idx - 1) == Some(&b'-') {
            continue;
        }
        match b {
            b'<' | b'[' | b'(' => {
                if stack.len() >= MAX_CLOSED_DELIM_NESTING_DEPTH {
                    return false;
                }
                let expected_close = match b {
                    b'<' => b'>',
                    b'[' => b']',
                    _ => b')',
                };
                stack.push(expected_close);
            }
            b'>' | b']' | b')' => {
                if stack.pop() != Some(b) {
                    return false;
                }
                if stack.is_empty() {
                    return !require_full_slice || idx + 1 == bytes.len();
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn has_closed_delim_suffix(
    normalized: &NormalizedHygieneText,
    after_start: usize,
    open: u8,
    close: u8,
    memo: &mut HashMemo,
) -> bool {
    let after = &normalized.text[after_start..];
    let max_len = after.len().min(MAX_CLOSED_DELIM_SUFFIX_BYTES);
    let line_limit = normalized
        .first_line_break_at_or_after(after_start)
        .map_or(max_len, |lb| lb.saturating_sub(after_start).min(max_len));
    let bytes = &after.as_bytes()[..line_limit];
    is_balanced_delim_suffix_bytes(bytes, open, close, false, || memo.charge_lookahead_byte())
}

/// Return `true` when two adjacent tokens (`norm[left_end..next_start]` and the immediate syntax
/// following `next_end`) appear in unambiguous single-line type/path/generic/assignment/argument
/// syntax rather than prose, multiline breaks, space-before-delimiter, unclosed or mismatched
/// delimiters, stray closing brackets, or loose punctuation (`.`, `(`, `)`, `]`, `&`, `*`, `;`,
/// `{`, `}`, bare `>`):
/// - immediate `:` / `::` or `->` followed only by horizontal spaces/tabs, optional `&`, and an
///   optional Markdown inline-code `` ` `` that closes on the same line,
/// - immediate `<` / `[` (no leading space) followed only by horizontal spaces/tabs or `&` and
///   closed immediately after `next_end` (`>` / `]`), or
/// - pure horizontal whitespace (`' '` / `'\t'`), an assignment `=` (with optional horizontal
///   spaces before and optional horizontal spaces/`&` after), an immediate argument/tuple `,`
///   (no leading space, optional horizontal spaces/`&` after), or a balanced outer `<...>` /
///   `[...]` (no leading space before `<` / `[`) combined with an immediate `::`, balanced closed
///   `<...>` / `[...]` suffix on the same line, or an identifier-adjacent generic suffix preserved
///   across HTML/Markdown stripping when no markup was removed strictly inside
///   `left_start..next_end`.
pub(super) fn has_technical_compound_code_context(
    normalized: &NormalizedHygieneText,
    left_start: usize,
    left_end: usize,
    next_start: usize,
    next_end: usize,
    memo: &mut HashMemo,
) -> bool {
    if normalized.has_line_break_in_range(left_end, next_start) {
        return false;
    }
    let norm = normalized.text.as_str();
    let between = &norm[left_end..next_start];
    let after = &norm[next_end..];
    let is_plain_type_tail = |rest_start: usize, rest: &str| -> bool {
        let bytes = rest.as_bytes();
        let mut cursor = bytes;
        while let Some((&first_byte, tail)) = cursor.split_first() {
            match first_byte {
                b' ' | b'\t' => cursor = tail,
                b'&' => {
                    if let Some(after_quote) = tail.strip_prefix(b"'") {
                        if normalized.has_stripped_markup_strictly_inside(left_start, next_end) {
                            return false;
                        }
                        let Some((&first_ident, ident_tail)) = after_quote.split_first() else {
                            return false;
                        };
                        let ident_start = rest_start + (bytes.len() - after_quote.len());
                        if !first_ident.is_ascii_lowercase()
                            || normalized.byte_case.get(ident_start)
                                != Some(&SourceCharCase::KnownLower)
                            || normalized.byte_ascii_origin.get(ident_start) != Some(&true)
                        {
                            return false;
                        }
                        let ident_tail_ascii = normalized
                            .byte_ascii_origin
                            .get(ident_start + 1..)
                            .unwrap_or(&[]);
                        let ident_rest_len = ident_tail
                            .iter()
                            .zip(ident_tail_ascii)
                            .take_while(|&(&b, &ascii)| {
                                (b.is_ascii_alphanumeric() || b == b'_') && ascii
                            })
                            .count();
                        let after_ident = &ident_tail[ident_rest_len..];
                        if !after_ident
                            .first()
                            .is_some_and(|b| matches!(b, b' ' | b'\t'))
                        {
                            return false;
                        }
                        cursor = after_ident;
                    } else {
                        cursor = tail;
                    }
                }
                _ => return false,
            }
        }
        true
    };
    let mut is_colon_or_arrow_tail = |rest_start: usize, rest: &str| -> bool {
        if let Some(before_tick) = rest.strip_suffix('`') {
            if !is_plain_type_tail(rest_start, before_tick) {
                return false;
            }
            let max_len = after.len().min(MAX_CLOSED_DELIM_SUFFIX_BYTES);
            let line_limit = normalized
                .first_line_break_at_or_after(next_end)
                .map_or(max_len, |lb| lb.saturating_sub(next_end).min(max_len));
            for &b in &after.as_bytes()[..line_limit] {
                if !memo.charge_lookahead_byte() {
                    return false;
                }
                if b == b'`' {
                    return true;
                }
            }
            false
        } else {
            is_plain_type_tail(rest_start, rest)
        }
    };
    let rest_offset = |rest: &str| -> usize { next_start - rest.len() };
    let has_immediate_colon = between
        .strip_prefix(':')
        .filter(|rest| !rest.starts_with(':'))
        .is_some_and(|rest| is_colon_or_arrow_tail(rest_offset(rest), rest));
    let has_closed_open_angle = between
        .strip_prefix('<')
        .is_some_and(|rest| is_plain_type_tail(rest_offset(rest), rest))
        && after.starts_with('>');
    let has_closed_open_bracket = between
        .strip_prefix('[')
        .is_some_and(|rest| is_plain_type_tail(rest_offset(rest), rest))
        && after.starts_with(']');
    let has_return_arrow = between
        .trim_start_matches([' ', '\t'])
        .strip_prefix("->")
        .is_some_and(|rest| is_colon_or_arrow_tail(rest_offset(rest), rest));
    if has_immediate_colon || has_closed_open_angle || has_closed_open_bracket || has_return_arrow {
        return true;
    }
    let between_allows_suffix = (!between.is_empty()
        && between.bytes().all(|b| matches!(b, b' ' | b'\t')))
        || between
            .trim_start_matches(' ')
            .strip_prefix('=')
            .is_some_and(|rest| is_plain_type_tail(rest_offset(rest), rest))
        || between
            .strip_prefix(',')
            .is_some_and(|rest| is_plain_type_tail(rest_offset(rest), rest))
        || (between
            .strip_prefix('<')
            .is_some_and(|rest| is_plain_type_tail(rest_offset(rest), rest))
            && has_closed_delim_suffix(normalized, left_end, b'<', b'>', memo))
        || (between
            .strip_prefix('[')
            .is_some_and(|rest| is_plain_type_tail(rest_offset(rest), rest))
            && has_closed_delim_suffix(normalized, left_end, b'[', b']', memo));
    if !between_allows_suffix {
        return false;
    }
    after.starts_with("::")
        || has_closed_delim_suffix(normalized, next_end, b'<', b'>', memo)
        || has_closed_delim_suffix(normalized, next_end, b'[', b']', memo)
        || (normalized.has_preserved_generic_suffix_at(next_end)
            && !normalized.has_stripped_markup_strictly_inside(left_start, next_end))
}

pub(super) fn is_single_letter_html_inline_tag(tag: &str) -> bool {
    matches!(tag, "a" | "b" | "i" | "p" | "q" | "s" | "u")
}

pub(super) fn is_html_single_letter_close_tag_at(
    normalized: &NormalizedHygieneText,
    pos: usize,
    tag_byte: u8,
    scan_limit: usize,
) -> bool {
    let bytes = &normalized.text.as_bytes()[..scan_limit.min(normalized.text.len())];
    bytes.get(pos..pos + 4) == Some(&[b'<', b'/', tag_byte, b'>'])
        && normalized.byte_case.get(pos + 2) == Some(&SourceCharCase::KnownLower)
        && normalized.byte_ascii_origin.get(pos + 2) == Some(&true)
}

pub(super) fn parse_html_single_letter_open_tag_end(
    normalized: &NormalizedHygieneText,
    lt_pos: usize,
    tag_byte: u8,
    scan_limit: usize,
    memo: &mut HashMemo,
) -> Option<usize> {
    let bytes = &normalized.text.as_bytes()[..scan_limit.min(normalized.text.len())];
    if bytes.get(lt_pos..lt_pos + 2) != Some(&[b'<', tag_byte])
        || normalized.byte_case.get(lt_pos + 1) != Some(&SourceCharCase::KnownLower)
        || normalized.byte_ascii_origin.get(lt_pos + 1) != Some(&true)
    {
        return None;
    }
    match bytes.get(lt_pos + 2) {
        Some(&b'>') => Some(lt_pos + 2),
        Some(&b' ') => {
            let mut quote: Option<u8> = None;
            let mut last_non_space: u8 = 0;
            for (idx, &b) in bytes.iter().enumerate().skip(lt_pos + 3) {
                if !memo.charge_lookahead_byte() {
                    return None;
                }
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                        last_non_space = b;
                    }
                } else {
                    match b {
                        b'"' | b'\'' => {
                            quote = Some(b);
                            last_non_space = b;
                        }
                        b'<' => return None,
                        b'>' => return (last_non_space != b'/').then_some(idx),
                        b' ' => {}
                        _ => last_non_space = b,
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Return `true` only when `next_tok` is a lowercase ASCII-origin single-letter HTML inline tag
/// (`a`, `b`, `i`, `p`, `q`, `s`, `u`) appearing either as:
/// - a closing tag `</tag>` matched by an unclosed lowercase `<tag...>` within
///   [`MAX_HTML_TAG_BYTES`] before `left_start`, or
/// - a non-self-closing opening tag `<tag...>` with non-whitespace inner content and a matching
///   nesting-balanced lowercase `</tag>` within [`MAX_HTML_TAG_BYTES`].
pub(super) fn is_ordinary_html_single_letter_tag(
    normalized: &NormalizedHygieneText,
    left_start: usize,
    left_end: usize,
    next_tok: &str,
    next_start: usize,
    memo: &mut HashMemo,
) -> bool {
    if !is_single_letter_html_inline_tag(next_tok) {
        return false;
    }
    let tag_byte = next_tok.as_bytes()[0];
    let bytes = normalized.text.as_bytes();
    let between = &normalized.text[left_end..next_start];
    if between.ends_with("</")
        && is_html_single_letter_close_tag_at(normalized, next_start - 2, tag_byte, bytes.len())
    {
        let mut pos = left_start.saturating_sub(MAX_HTML_TAG_BYTES);
        let mut open_depth: usize = 0;
        while let Some(&b) = bytes[..left_start].get(pos) {
            if !memo.charge_lookahead_byte() {
                return false;
            }
            if b == b'<' {
                if is_html_single_letter_close_tag_at(normalized, pos, tag_byte, left_start) {
                    open_depth = open_depth.saturating_sub(1);
                    pos += 4;
                    continue;
                }
                if let Some(gt_pos) = parse_html_single_letter_open_tag_end(
                    normalized, pos, tag_byte, left_start, memo,
                ) {
                    open_depth += 1;
                    pos = gt_pos;
                }
            }
            pos += 1;
        }
        return open_depth > 0;
    }
    if between.ends_with('<') {
        let open_lt = next_start - 1;
        let open_limit = open_lt.saturating_add(MAX_HTML_TAG_BYTES);
        let Some(gt_pos) =
            parse_html_single_letter_open_tag_end(normalized, open_lt, tag_byte, open_limit, memo)
        else {
            return false;
        };
        let body_start = gt_pos + 1;
        let scan_limit = body_start
            .saturating_add(MAX_HTML_TAG_BYTES)
            .min(bytes.len());
        let mut pos = body_start;
        let mut depth: usize = 1;
        let mut has_non_ws_body = false;
        while pos < scan_limit {
            if !memo.charge_lookahead_byte() {
                return false;
            }
            if bytes[pos] == b'<' {
                if is_html_single_letter_close_tag_at(normalized, pos, tag_byte, scan_limit) {
                    depth -= 1;
                    if depth == 0 {
                        return has_non_ws_body;
                    }
                    pos += 4;
                    continue;
                }
                if let Some(nested_gt) = parse_html_single_letter_open_tag_end(
                    normalized, pos, tag_byte, scan_limit, memo,
                ) {
                    depth += 1;
                    pos = nested_gt + 1;
                    continue;
                }
            }
            if bytes[pos] != b' ' {
                has_non_ws_body = true;
            }
            pos += 1;
        }
    }
    false
}

/// Return `true` when `norm[left_end..next_start]` ends with a single raw backslash (`\`, not
/// doubled `\\`) immediately before an ordinary lowercase ASCII string escape sequence (`\n`,
/// `\r`, `\t`, or `\u{...}`) with positive ASCII lowercase provenance on the escape letter.
///
/// Uppercase letters (`\A`, `\N`), doubled backslashes (`\\n`), and non-escape letters (`\a`,
/// `\b`, `\A1`, `\n1`) are never exempted and fail closed.
pub(super) fn is_ordinary_backslash_escape(
    normalized: &NormalizedHygieneText,
    left_end: usize,
    next_tok: &str,
    next_start: usize,
    next_end: usize,
) -> bool {
    let norm = normalized.text.as_str();
    let Some(before_bs) = norm[left_end..next_start].strip_suffix('\\') else {
        return false;
    };
    if before_bs.ends_with('\\') {
        return false;
    }
    if normalized.byte_case.get(next_start) != Some(&SourceCharCase::KnownLower)
        || normalized.byte_ascii_origin.get(next_start) != Some(&true)
    {
        return false;
    }
    matches!(next_tok, "n" | "r" | "t") || (next_tok == "u" && norm[next_end..].starts_with('{'))
}

/// Return `true` only when `next_tok` is a lowercase ASCII-origin single-letter Rust lifetime
/// (`'a`, not a char literal `'a'`) appearing on the same line without stripped markup inside
/// `left_start..next_end`, either as:
/// - a borrowed reference type (`:` / `->` / `=` / `,` / `(` / `[` / `<` + `&'a ` + optional
///   `mut ` + a Rust referent type starter: `[`, `(`, `&`, uppercase type identifier, Rust
///   primitive, module-qualified path `ident::`, or `dyn ` / `impl `), or
/// - an attached balanced generic lifetime parameter list (`<'a>`, `<'a, ...>`, `<'a: ...>`).
pub(super) fn is_ordinary_rust_single_letter_lifetime(
    normalized: &NormalizedHygieneText,
    left_start: usize,
    left_end: usize,
    next_start: usize,
    next_end: usize,
    memo: &mut HashMemo,
) -> bool {
    if normalized.byte_case.get(next_start) != Some(&SourceCharCase::KnownLower)
        || normalized.byte_ascii_origin.get(next_start) != Some(&true)
        || normalized.has_line_break_in_range(left_end, next_start)
        || normalized.has_stripped_markup_strictly_inside(left_start, next_end)
    {
        return false;
    }
    let norm = normalized.text.as_str();
    let bytes = norm.as_bytes();
    if bytes.get(next_end) == Some(&b'\'') {
        return false;
    }
    let between = &norm[left_end..next_start];
    if between == "<'" {
        return matches!(bytes.get(next_end), Some(b'>' | b',' | b':'))
            && has_closed_delim_suffix(normalized, left_end, b'<', b'>', memo);
    }
    let Some(before_ref) = between.strip_suffix("&'") else {
        return false;
    };
    if !matches!(
        before_ref.trim_matches(' '),
        ":" | "->" | "=" | "," | "(" | "[" | "<"
    ) {
        return false;
    }
    let mut pos = next_end;
    while bytes.get(pos) == Some(&b' ') {
        if !memo.charge_lookahead_byte() {
            return false;
        }
        pos += 1;
    }
    if pos == next_end {
        return false;
    }
    if norm[pos..].starts_with("mut ") {
        pos += 4;
        while bytes.get(pos) == Some(&b' ') {
            if !memo.charge_lookahead_byte() {
                return false;
            }
            pos += 1;
        }
    }
    if normalized.has_line_break_in_range(next_end, pos) {
        return false;
    }
    if matches!(bytes.get(pos), Some(b'[' | b'(' | b'&')) {
        return true;
    }
    let ident_start = pos;
    let ident_limit = ident_start
        .saturating_add(MAX_CLOSED_DELIM_SUFFIX_BYTES)
        .min(bytes.len());
    while pos < ident_limit && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
        if !memo.charge_lookahead_byte() {
            return false;
        }
        pos += 1;
    }
    if pos == ident_start {
        return false;
    }
    let ident = &norm[ident_start..pos];
    normalized.byte_case.get(ident_start) == Some(&SourceCharCase::KnownUpper)
        || matches!(
            ident,
            "str"
                | "bool"
                | "char"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f32"
                | "f64"
        )
        || norm[pos..].starts_with("::")
        || (matches!(ident, "dyn" | "impl")
            && bytes.get(pos) == Some(&b' ')
            && !normalized.has_line_break_in_range(pos, pos + 1))
}

/// Maximum `_`-joined identifier continuations traversed after the leading segment of a single
/// transparent lifetime annotation (allowing up to 9 total segments before failing closed).
pub(super) const MAX_LIFETIME_UNDERSCORE_CONTINUATIONS: usize = 8;

/// Maximum lifetime entries traversed inside a single angle-bracketed lifetime parameter list
/// (`<'a, 'b, ...>`) before failing closed.
pub(super) const MAX_LIFETIMES_PER_ANGLE_LIST: usize = 16;

/// Maximum consecutive transparent lifetime groups (`<'a>`, `&'b`, `'c`) traversed after a
/// prefix token before failing closed.
pub(super) const MAX_CHAINED_LIFETIME_GROUPS: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LifetimeTraversal<T> {
    None,
    Found(T),
    Exhausted,
}

pub(super) fn is_lifetime_underscore_run(sep: &str) -> bool {
    !sep.is_empty() && sep.bytes().all(|b| b == b'_')
}

/// Consume a single ASCII-alphanumeric lifetime token at `start_idx` along with up to
/// [`MAX_LIFETIME_UNDERSCORE_CONTINUATIONS`] `_`-joined continuation segments (`'ctx_a_1`, up to
/// 9 total segments), returning `Found(final_idx)`, `None` when `start_idx` is not an
/// ASCII-alphanumeric token, or `Exhausted` when another `_<alnum>` continuation follows the cap.
pub(super) fn consume_lifetime_ident_tokens(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    start_idx: usize,
) -> LifetimeTraversal<usize> {
    let Some(&(first_tok, _, _)) = tokens.get(start_idx) else {
        return LifetimeTraversal::None;
    };
    if !first_tok.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return LifetimeTraversal::None;
    }
    let mut cur = start_idx;
    for _ in 0..MAX_LIFETIME_UNDERSCORE_CONTINUATIONS {
        let Some(&(next_tok, next_start, _)) = tokens.get(cur + 1) else {
            return LifetimeTraversal::Found(cur);
        };
        if is_lifetime_underscore_run(&norm[tokens[cur].2..next_start])
            && next_tok.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            cur += 1;
        } else {
            return LifetimeTraversal::Found(cur);
        }
    }
    if let Some(&(next_tok, next_start, _)) = tokens.get(cur + 1)
        && is_lifetime_underscore_run(&norm[tokens[cur].2..next_start])
        && next_tok.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return LifetimeTraversal::Exhausted;
    }
    LifetimeTraversal::Found(cur)
}

/// Attempt to skip an angle-bracketed lifetime parameter list (`<'a>`, `<'a, 'b>`, `<'a: 'b>`,
/// `<'a + 'b>`, `::<'a>`, or malformed/numeric `<'1>`) starting at `cur_idx`, returning the index
/// of the first token after `>` and the byte offset immediately after `>`, `None` when not an
/// angle lifetime list, or `Exhausted` when a lifetime identifier or the angle list exceeds its
/// traversal bound.
pub(super) fn try_skip_angle_lifetime_group(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    before_quote: &str,
    cur_idx: usize,
    max_lifetimes: usize,
) -> LifetimeTraversal<(usize, usize)> {
    let Some(before_lt) = before_quote.trim_end_matches(' ').strip_suffix('<') else {
        return LifetimeTraversal::None;
    };
    if !before_lt.chars().all(is_term_separator) {
        return LifetimeTraversal::None;
    }
    let mut cur = cur_idx;
    for _ in 0..max_lifetimes {
        cur = match consume_lifetime_ident_tokens(tokens, norm, cur) {
            LifetimeTraversal::Found(end_idx) => end_idx,
            LifetimeTraversal::None => return LifetimeTraversal::None,
            LifetimeTraversal::Exhausted => return LifetimeTraversal::Exhausted,
        };
        let tok_end = tokens[cur].2;
        let Some(&(_, next_start, _)) = tokens.get(cur + 1) else {
            return LifetimeTraversal::None;
        };
        let after_gap = norm[tok_end..next_start].trim_start_matches('_');
        if after_gap.starts_with('\'') {
            return LifetimeTraversal::None;
        }
        let trimmed = after_gap.trim_start_matches(' ');
        let trimmed = trimmed
            .strip_prefix(',')
            .map_or(trimmed, |rest| rest.trim_start_matches(' '));
        if let Some(tail_after_gt) = trimmed.strip_prefix('>') {
            if tail_after_gt
                .chars()
                .all(is_lettered_prefix_case_b_separator)
            {
                let gt_end = next_start - tail_after_gt.len();
                return LifetimeTraversal::Found((cur + 1, gt_end));
            }
            return LifetimeTraversal::None;
        }
        let Some(before_next_quote) = after_gap.trim_end_matches('_').strip_suffix('\'') else {
            return LifetimeTraversal::None;
        };
        if matches!(before_next_quote.trim_matches(' '), "," | ":" | "+") {
            cur += 1;
        } else {
            return LifetimeTraversal::None;
        }
    }
    LifetimeTraversal::Exhausted
}

/// Attempt to skip a single bare or borrowed lifetime annotation (`'ident`, `&'ident`, `: &'ident`)
/// starting at `cur_idx`, returning the index of the next token and the end offset of the skipped
/// lifetime token, `None` when not a bare lifetime, or `Exhausted` when the lifetime identifier
/// exceeds [`MAX_LIFETIME_UNDERSCORE_CONTINUATIONS`].
pub(super) fn try_skip_bare_lifetime_group(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    before_quote: &str,
    cur_idx: usize,
) -> LifetimeTraversal<(usize, usize)> {
    if !before_quote
        .chars()
        .all(|c| is_term_separator(c) || c == '&')
    {
        return LifetimeTraversal::None;
    }
    let cur = match consume_lifetime_ident_tokens(tokens, norm, cur_idx) {
        LifetimeTraversal::Found(end_idx) => end_idx,
        LifetimeTraversal::None => return LifetimeTraversal::None,
        LifetimeTraversal::Exhausted => return LifetimeTraversal::Exhausted,
    };
    let tok_end = tokens[cur].2;
    let Some(&(_, next_start, _)) = tokens.get(cur + 1) else {
        return LifetimeTraversal::None;
    };
    let after_gap = norm[tok_end..next_start].trim_start_matches('_');
    if after_gap.is_empty()
        || after_gap.starts_with('\'')
        || !after_gap.chars().all(is_lettered_prefix_case_b_separator)
    {
        return LifetimeTraversal::None;
    }
    let skipped_end = next_start - after_gap.len();
    LifetimeTraversal::Found((cur + 1, skipped_end))
}

pub(super) fn try_skip_one_lifetime_group(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    anchor_end: usize,
    cur_idx: usize,
) -> LifetimeTraversal<(usize, usize)> {
    let Some(&(_, next_start, _)) = tokens.get(cur_idx) else {
        return LifetimeTraversal::None;
    };
    let Some(before_quote) = norm[anchor_end..next_start]
        .trim_end_matches('_')
        .strip_suffix('\'')
    else {
        return LifetimeTraversal::None;
    };
    match try_skip_angle_lifetime_group(
        tokens,
        norm,
        before_quote,
        cur_idx,
        MAX_LIFETIMES_PER_ANGLE_LIST,
    ) {
        LifetimeTraversal::None => {
            try_skip_bare_lifetime_group(tokens, norm, before_quote, cur_idx)
        }
        other => other,
    }
}

/// Skip one or more transparent lifetime annotations (`'ident`, `&'ident`, `<'ident[, 'ident]*>`,
/// `::<'ident[, 'ident]*>`, or bound forms `<'a: 'b>` / `<'a + 'b>`) immediately following
/// `tokens[idx]`, returning `Found(next_idx)` when at least one lifetime annotation was traversed
/// within the structural bounds, `None` when no lifetime annotation follows, or `Exhausted` when
/// any lifetime identifier, angle list, or chained-group bound is exceeded.
///
/// Both valid Rust lifetimes (`'a`, `'static`, `'ctx_a`) and malformed/numeric lifetime-shaped
/// separators (`'1`, `'ab`) are treated as transparent for look-through detection so neither can
/// shield a following lettered or numeric operand from adjacency checks.
pub(super) fn skip_transparent_lifetime_operand(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    idx: usize,
    allow_case_b_tail: bool,
) -> LifetimeTraversal<usize> {
    let Some(&(_, _, mut anchor_end)) = tokens.get(idx) else {
        return LifetimeTraversal::None;
    };
    let mut cur_idx = idx + 1;
    let mut skipped_any = false;
    let mut completed_all_groups = true;
    for _ in 0..MAX_CHAINED_LIFETIME_GROUPS {
        match try_skip_one_lifetime_group(tokens, norm, anchor_end, cur_idx) {
            LifetimeTraversal::Found((after_idx, new_anchor)) => {
                skipped_any = true;
                cur_idx = after_idx;
                anchor_end = new_anchor;
            }
            LifetimeTraversal::Exhausted => return LifetimeTraversal::Exhausted,
            LifetimeTraversal::None => {
                completed_all_groups = false;
                break;
            }
        }
    }
    if completed_all_groups
        && !matches!(
            try_skip_one_lifetime_group(tokens, norm, anchor_end, cur_idx),
            LifetimeTraversal::None
        )
    {
        return LifetimeTraversal::Exhausted;
    }
    if !skipped_any {
        return LifetimeTraversal::None;
    }
    let Some(&(_, target_start, _)) = tokens.get(cur_idx) else {
        return LifetimeTraversal::None;
    };
    let final_tail = &norm[anchor_end..target_start];
    let final_tail_ok = if allow_case_b_tail {
        final_tail.chars().all(is_lettered_prefix_case_b_separator)
    } else {
        final_tail.chars().all(is_term_separator)
    };
    if final_tail_ok {
        LifetimeTraversal::Found(cur_idx)
    } else {
        LifetimeTraversal::None
    }
}

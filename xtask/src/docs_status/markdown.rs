//! Strict, zero-dependency Markdown subset parser for tracked community documentation.
//!
//! Supported syntax (aligned with GitHub rendering and documented in `CONTRIBUTING.md`):
//! - Optional YAML front-matter (`---` ... `---` / `...`)
//! - Fenced (` ``` ` / `~~~`) and indented (`>= 4` columns) code blocks
//! - GFM §4.6 Type-2 HTML comment blocks (`<!-- ... -->`) and inline HTML comments (`<!-- ... -->`),
//!   which are ignored and contribute neither links nor heading anchors
//! - Blockquotes (`>`), unordered/ordered list items, thematic breaks, and ATX headings (`#`..`######`)
//! - Backslash ASCII punctuation escapes, equal-length backtick code spans, inline links and images
//!   (`[text](dest)` / `![alt](dest)` with optional `<...>` destination and title), HTTP(S)
//!   autolinks (`<https://...>` / `<http://...>`), and standard `*`/`_`/`~` emphasis in headings
//!
//! Explicitly rejected fail-closed (`doc-markdown-unsupported: <construct>`):
//! - Setext headings (`===` / `---` underlines beneath paragraphs)
//! - Link reference definitions (`[label]: dest`) and reference-style links (`[text][label]`, `[text][]`)
//! - Raw HTML tags and declarations outside code blocks/spans/comments and HTTP(S) autolinks
//! - HTML character references (`&named;`, `&#123;`, `&#x1F;`) outside code blocks/spans/comments
//! - Unclosed HTML comments (`<!--` without matching `-->`)

use std::collections::BTreeSet;

use super::links::is_http_or_https_url;
use super::render::{CodeFenceState, is_code_fence_close, parse_code_fence_open};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedMarkdown {
    pub(crate) links: Vec<String>,
    pub(crate) heading_slugs: BTreeSet<String>,
}

struct ScannedBlocks {
    prose_doc: String,
    headings: Vec<String>,
}

fn unsupported(kind: &str) -> String {
    format!("doc-markdown-unsupported: {kind}")
}

pub(super) fn skip_yaml_front_matter(lines: &[&str]) -> usize {
    if lines
        .first()
        .is_some_and(|line| line.trim_end_matches([' ', '\t']) == "---")
    {
        for (idx, line) in lines.iter().enumerate().skip(1) {
            let trimmed = line.trim_end_matches([' ', '\t']);
            if trimmed == "---" || trimmed == "..." {
                return idx + 1;
            }
        }
    }
    0
}

pub(super) fn leading_indent_columns(s: &str, start_col: usize) -> (usize, &str) {
    let mut col = start_col;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b' ' => col += 1,
            b'\t' => col += 4 - (col % 4),
            _ => return (col - start_col, &s[idx..]),
        }
    }
    (col - start_col, "")
}

pub(super) fn strip_blockquote_prefixes(mut line: &str) -> (usize, usize, &str) {
    let mut depth = 0usize;
    let mut extra_cols = 0usize;
    loop {
        let (indent, rest) = leading_indent_columns(line, extra_cols);
        let total_indent = extra_cols + indent;
        if total_indent > 3 {
            return (depth, total_indent, rest);
        }
        let Some(after_gt) = rest.strip_prefix('>') else {
            return (depth, total_indent, rest);
        };
        depth += 1;
        let col_after_gt = total_indent + 1;
        if let Some(after_sp) = after_gt.strip_prefix(' ') {
            extra_cols = 0;
            line = after_sp;
        } else if let Some(after_tab) = after_gt.strip_prefix('\t') {
            extra_cols = (4 - (col_after_gt % 4)) - 1;
            line = after_tab;
        } else {
            extra_cols = 0;
            line = after_gt;
        }
    }
}

pub(super) fn is_thematic_break(rest: &str) -> bool {
    let mut marker = None;
    let mut count = 0usize;
    for b in rest.bytes() {
        match b {
            b' ' | b'\t' => {}
            b'-' | b'*' | b'_' => {
                if let Some(m) = marker {
                    if m != b {
                        return false;
                    }
                } else {
                    marker = Some(b);
                }
                count += 1;
            }
            _ => return false,
        }
    }
    count >= 3
}

pub(super) fn is_setext_underline(rest: &str) -> bool {
    let trimmed = rest.trim_end_matches([' ', '\t']);
    !trimmed.is_empty()
        && (trimmed.bytes().all(|b| b == b'=') || trimmed.bytes().all(|b| b == b'-'))
}

pub(super) fn parse_atx_heading(rest: &str) -> Option<&str> {
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let after = &rest[hashes..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    let trimmed = after.trim_matches([' ', '\t']);
    let without_closing = trimmed.trim_end_matches('#');
    let title = if without_closing.len() == trimmed.len() {
        trimmed
    } else if without_closing.is_empty()
        || without_closing.ends_with(' ')
        || without_closing.ends_with('\t')
    {
        without_closing.trim_end_matches([' ', '\t'])
    } else {
        trimmed
    };
    Some(title)
}

pub(super) fn parse_list_marker(rest: &str, marker_col: usize) -> Option<(usize, usize, &str)> {
    let bytes = rest.as_bytes();
    let marker_len = match *bytes.first()? {
        b'-' | b'*' | b'+' => 1usize,
        b if b.is_ascii_digit() => {
            let digits = bytes.iter().take_while(|&&c| c.is_ascii_digit()).count();
            if digits > 9 || !matches!(bytes.get(digits), Some(b'.' | b')')) {
                return None;
            }
            digits + 1
        }
        _ => return None,
    };
    let after_marker = &rest[marker_len..];
    if !after_marker.is_empty() && !after_marker.starts_with(' ') && !after_marker.starts_with('\t')
    {
        return None;
    }
    let (ws_cols, content_rest) = leading_indent_columns(after_marker, marker_col + marker_len);
    let (content_col, rel_indent) = if content_rest.is_empty() || ws_cols > 4 {
        (marker_col + marker_len + 1, ws_cols.saturating_sub(1))
    } else {
        (marker_col + marker_len + ws_cols, 0)
    };
    Some((content_col, rel_indent, content_rest))
}

pub(super) fn looks_like_reference_definition(content: &str) -> bool {
    let Some(rest) = content.strip_prefix('[') else {
        return false;
    };
    let Some((raw_label, _)) = rest.split_once("]:") else {
        return false;
    };
    !raw_label.trim().is_empty() && !raw_label.contains('[') && !raw_label.contains(']')
}

fn scan_markdown_blocks(markdown: &str) -> Result<ScannedBlocks, String> {
    let raw_lines: Vec<&str> = markdown.lines().map(|l| l.trim_end_matches('\r')).collect();
    let start_idx = skip_yaml_front_matter(&raw_lines);

    let mut prose_lines: Vec<&str> = Vec::new();
    let mut headings: Vec<String> = Vec::new();

    let mut fence_state: Option<(usize, CodeFenceState)> = None;
    let mut html_comment_bq: Option<usize> = None;
    let mut list_stack: Vec<usize> = Vec::new();
    let mut has_open_para = false;
    let mut prev_bq_depth = 0usize;

    for &line in &raw_lines[start_idx..] {
        let (bq_depth, total_indent, rest) = strip_blockquote_prefixes(line);
        if bq_depth != prev_bq_depth {
            has_open_para = false;
            list_stack.clear();
            if let Some((fence_bq, _)) = fence_state
                && bq_depth < fence_bq
            {
                fence_state = None;
            }
            if let Some(comment_bq) = html_comment_bq
                && bq_depth < comment_bq
            {
                return Err(unsupported("unclosed-html-comment"));
            }
            prev_bq_depth = bq_depth;
        }

        // GFM §4.6 Type-2 HTML comment block takes precedence over blank lines, code fences,
        // headings, and links until its closing `-->`.
        if html_comment_bq.is_some() {
            if rest.contains("-->") {
                html_comment_bq = None;
            }
            prose_lines.push("");
            continue;
        }

        if rest.is_empty() {
            has_open_para = false;
            prose_lines.push("");
            continue;
        }

        while let Some(&top_indent) = list_stack.last() {
            if total_indent < top_indent {
                list_stack.pop();
            } else {
                break;
            }
        }
        let mut base_indent = list_stack.last().copied().unwrap_or(0);
        let mut rel_indent = total_indent.saturating_sub(base_indent);
        let mut content = rest;

        if let Some((_, open)) = fence_state {
            if rel_indent <= 3 && is_code_fence_close(content, open) {
                fence_state = None;
            }
            prose_lines.push("");
            continue;
        }

        // CommonMark §4.4: an indented code block starts/continues at 4+ columns when not
        // interrupting an open paragraph.
        if !has_open_para && rel_indent >= 4 {
            prose_lines.push("");
            continue;
        }

        // Setext headings are explicitly outside the supported community-doc subset.
        if has_open_para && rel_indent <= 3 && is_setext_underline(content) {
            return Err(unsupported("setext-heading"));
        }

        // Unwrap nested list item markers at indent <= 3 (unless thematic break).
        while rel_indent <= 3 && !is_thematic_break(content) {
            let Some((next_base, next_rel, next_content)) =
                parse_list_marker(content, base_indent + rel_indent)
            else {
                break;
            };
            has_open_para = false;
            list_stack.push(next_base);
            base_indent = next_base;
            rel_indent = next_rel;
            content = next_content;
            if content.is_empty() {
                break;
            }
        }

        if content.is_empty() {
            prose_lines.push("");
            continue;
        }

        if !has_open_para && rel_indent >= 4 {
            prose_lines.push("");
            continue;
        }

        if rel_indent <= 3 {
            if let Some(after_open) = content.strip_prefix("<!--") {
                has_open_para = false;
                if !after_open.contains("-->") {
                    html_comment_bq = Some(bq_depth);
                }
                prose_lines.push("");
                continue;
            }
            if let Some(open) = parse_code_fence_open(content) {
                has_open_para = false;
                fence_state = Some((bq_depth, open));
                prose_lines.push("");
                continue;
            }
            if is_thematic_break(content) {
                has_open_para = false;
                prose_lines.push("");
                continue;
            }
            if let Some(atx_title) = parse_atx_heading(content) {
                has_open_para = false;
                headings.push(atx_title.to_owned());
                prose_lines.push(content);
                continue;
            }
            if !has_open_para && looks_like_reference_definition(content) {
                return Err(unsupported("reference-link-definition"));
            }
        }

        has_open_para = true;
        prose_lines.push(content);
    }

    if html_comment_bq.is_some() {
        return Err(unsupported("unclosed-html-comment"));
    }

    Ok(ScannedBlocks {
        prose_doc: prose_lines.join("\n"),
        headings,
    })
}

const MAX_CHAR_REF_BYTES: usize = 33;

pub(crate) fn is_html_char_ref_at(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'&') {
        return false;
    }
    let limit = bytes.len().min(MAX_CHAR_REF_BYTES);
    let Some(rel_semi) = bytes[1..limit].iter().position(|&b| b == b';') else {
        return false;
    };
    let body = &s[1..rel_semi + 1];
    if let Some(num) = body.strip_prefix('#') {
        if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            return (1..=6).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
        return (1..=7).contains(&num.len()) && num.bytes().all(|b| b.is_ascii_digit());
    }
    body.len() >= 2
        && body.as_bytes()[0].is_ascii_alphabetic()
        && body.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub(super) fn find_inline_comment_end(doc: &str, lt_idx: usize) -> Result<Option<usize>, String> {
    let Some(after_open) = doc[lt_idx..].strip_prefix("<!--") else {
        return Ok(None);
    };
    let para_limit = after_open.find("\n\n").unwrap_or(after_open.len());
    let Some(rel_close) = after_open[..para_limit].find("-->") else {
        return Err(unsupported("unclosed-html-comment"));
    };
    Ok(Some(
        lt_idx
            .saturating_add(4)
            .saturating_add(rel_close)
            .saturating_add(3),
    ))
}

fn parse_http_autolink(doc: &str, lt_idx: usize) -> Option<(&str, usize)> {
    let after_lt = &doc[lt_idx + 1..];
    let para_limit = after_lt.find('\n').unwrap_or(after_lt.len());
    let rel_close = after_lt[..para_limit].find('>')?;
    let candidate = &after_lt[..rel_close];
    if is_http_or_https_url(candidate)
        && !candidate
            .bytes()
            .any(|c| c.is_ascii_whitespace() || c == b'<')
    {
        return Some((
            candidate,
            lt_idx
                .saturating_add(1)
                .saturating_add(rel_close)
                .saturating_add(1),
        ));
    }
    None
}

pub(super) fn is_unsupported_raw_html_at(doc: &str, lt_idx: usize) -> bool {
    let rest = &doc[lt_idx..];
    if rest.starts_with("<!") || rest.starts_with("<?") {
        return true;
    }
    let after_lt = &rest[1..];
    let after_slash = after_lt.strip_prefix('/').unwrap_or(after_lt);
    let Some(&first) = after_slash.as_bytes().first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    let para_limit = rest.find("\n\n").unwrap_or(rest.len());
    rest[..para_limit].contains('>')
}

pub(super) fn find_matching_backtick_run(
    bytes: &[u8],
    start: usize,
    run_len: usize,
) -> Option<usize> {
    let mut scan = start;
    while scan < bytes.len() {
        if bytes[scan] == b'\n' && bytes.get(scan.saturating_add(1)) == Some(&b'\n') {
            return None;
        }
        if bytes[scan] == b'`' {
            let tail = bytes[scan.saturating_add(1)..]
                .iter()
                .take_while(|&&b| b == b'`')
                .count();
            let count = tail.saturating_add(1);
            if count == run_len {
                return Some(scan.saturating_add(count));
            }
            scan = scan.saturating_add(count);
            continue;
        }
        scan = scan.saturating_add(1);
    }
    None
}

pub(super) fn find_matching_bracket(
    s: &str,
    open_bracket_idx: usize,
) -> Result<Option<usize>, String> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut skip_until = 0usize;
    for (scan, &b) in bytes.iter().enumerate().skip(open_bracket_idx + 1) {
        if scan < skip_until {
            continue;
        }
        if b == b'\\' {
            skip_until = scan + 2;
            continue;
        }
        if b == b'`' {
            let tail = bytes[scan + 1..].iter().take_while(|&&c| c == b'`').count();
            let run_len = tail + 1;
            skip_until = find_matching_backtick_run(bytes, scan + run_len, run_len)
                .unwrap_or(scan + run_len);
            continue;
        }
        if b == b'<'
            && let Some(after_comment) = find_inline_comment_end(s, scan)?
        {
            skip_until = after_comment;
            continue;
        }
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
            if depth == 0 {
                return Ok(Some(scan));
            }
        }
    }
    Ok(None)
}

pub(super) fn skip_optional_markdown_ws(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let mut saw_newline = false;
    while let Some(&b) = bytes.get(pos) {
        match b {
            b' ' | b'\t' => pos = pos.saturating_add(1),
            b'\n' => {
                if saw_newline {
                    return None;
                }
                saw_newline = true;
                pos = pos.saturating_add(1);
            }
            _ => break,
        }
    }
    Some(pos)
}

pub(super) fn parse_inline_link_title(bytes: &[u8], pos: usize) -> Option<usize> {
    let open = *bytes.get(pos)?;
    let close = match open {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    let mut scan = pos.saturating_add(1);
    while let Some(&b) = bytes.get(scan) {
        if b == b'\\'
            && bytes
                .get(scan.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            scan = scan.saturating_add(2);
            continue;
        }
        if b == b'\n' && bytes.get(scan.saturating_add(1)) == Some(&b'\n') {
            return None;
        }
        if open == b'(' && b == b'(' {
            return None;
        }
        if b == close {
            return Some(scan.saturating_add(1));
        }
        scan = scan.saturating_add(1);
    }
    None
}

pub(crate) fn unescape_markdown_destination(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut skip_until = 0usize;
    for (idx, ch) in raw.char_indices() {
        if idx < skip_until {
            continue;
        }
        if bytes[idx] == b'\\' && bytes.get(idx + 1).is_some_and(u8::is_ascii_punctuation) {
            out.push(bytes[idx + 1] as char);
            skip_until = idx + 2;
        } else if bytes[idx] == b'&' && is_html_char_ref_at(&raw[idx..]) {
            return Err(unsupported("html-char-ref"));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

pub(super) fn parse_inline_link_tail(
    doc: &str,
    open_paren_idx: usize,
) -> Result<Option<(Option<String>, usize)>, String> {
    let bytes = doc.as_bytes();
    let Some(mut pos) = skip_optional_markdown_ws(bytes, open_paren_idx.saturating_add(1)) else {
        return Ok(None);
    };
    if bytes.get(pos) == Some(&b')') {
        return Ok(Some((None, pos.saturating_add(1))));
    }
    let dest = if bytes.get(pos) == Some(&b'<') {
        let start = pos.saturating_add(1);
        let mut scan = start;
        let mut end = None;
        while let Some(&b) = bytes.get(scan) {
            if b == b'\\'
                && bytes
                    .get(scan.saturating_add(1))
                    .is_some_and(u8::is_ascii_punctuation)
            {
                scan = scan.saturating_add(2);
                continue;
            }
            if b == b'<' || b == b'\n' || b == b'\r' {
                return Ok(None);
            }
            if b == b'>' {
                end = Some(scan);
                break;
            }
            scan = scan.saturating_add(1);
        }
        let Some(close) = end else {
            return Ok(None);
        };
        pos = close.saturating_add(1);
        doc[start..close].trim()
    } else {
        let start = pos;
        let mut depth = 0usize;
        while let Some(&b) = bytes.get(pos) {
            if b == b'\\'
                && bytes
                    .get(pos.saturating_add(1))
                    .is_some_and(u8::is_ascii_punctuation)
            {
                pos = pos.saturating_add(2);
                continue;
            }
            if b == b' ' || b.is_ascii_control() {
                break;
            }
            if b == b'(' {
                depth = depth.saturating_add(1);
                pos = pos.saturating_add(1);
            } else if b == b')' {
                if depth == 0 {
                    break;
                }
                depth = depth.saturating_sub(1);
                pos = pos.saturating_add(1);
            } else {
                pos = pos.saturating_add(1);
            }
        }
        if depth != 0 {
            return Ok(None);
        }
        &doc[start..pos]
    };
    let dest = if dest.is_empty() {
        None
    } else {
        Some(unescape_markdown_destination(dest)?)
    };
    let after_dest = pos;
    let Some(next_pos) = skip_optional_markdown_ws(bytes, pos) else {
        return Ok(None);
    };
    pos = next_pos;
    if bytes.get(pos) == Some(&b')') {
        return Ok(Some((dest, pos.saturating_add(1))));
    }
    if pos == after_dest {
        return Ok(None);
    }
    let Some(after_title) = parse_inline_link_title(bytes, pos) else {
        return Ok(None);
    };
    let Some(after_ws) = skip_optional_markdown_ws(bytes, after_title) else {
        return Ok(None);
    };
    if bytes.get(after_ws) != Some(&b')') {
        return Ok(None);
    }
    Ok(Some((dest, after_ws.saturating_add(1))))
}

pub(super) fn parse_ref_label_tail(doc: &str, open_bracket_idx: usize) -> Option<usize> {
    let bytes = doc.as_bytes();
    let start = open_bracket_idx.saturating_add(1);
    let mut scan = start;
    while let Some(&b) = bytes.get(scan) {
        if b == b'\\'
            && bytes
                .get(scan.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            scan = scan.saturating_add(2);
            continue;
        }
        if b == b'['
            || b == b'`'
            || (b == b'\n' && bytes.get(scan.saturating_add(1)) == Some(&b'\n'))
        {
            return None;
        }
        if b == b']' {
            return Some(scan.saturating_add(1));
        }
        scan = scan.saturating_add(1);
    }
    None
}

struct UnderscoreRun {
    out_start: usize,
    orig_len: usize,
    remaining: usize,
    can_open: bool,
    can_close: bool,
}

fn strip_matched_underscore_delimiters(out: &mut String, runs: &mut [UnderscoreRun]) {
    let mut remove_ranges: Vec<(usize, usize)> = Vec::new();
    for closer_idx in 0..runs.len() {
        while runs[closer_idx].can_close && runs[closer_idx].remaining > 0 {
            let mut matched_opener = None;
            for opener_idx in (0..closer_idx).rev() {
                let opener = &runs[opener_idx];
                if !opener.can_open || opener.remaining == 0 {
                    continue;
                }
                let closer = &runs[closer_idx];
                // CommonMark §6.2 Rule 9/10: when either delimiter can both open and close,
                // forbid matching if `(opener + closer) % 3 == 0` unless both are multiples of 3.
                if (opener.can_close || closer.can_open)
                    && (opener.orig_len + closer.orig_len).is_multiple_of(3)
                    && !opener.orig_len.is_multiple_of(3)
                {
                    continue;
                }
                matched_opener = Some(opener_idx);
                break;
            }
            let Some(opener_idx) = matched_opener else {
                break;
            };
            let use_delims = if runs[opener_idx].remaining >= 2 && runs[closer_idx].remaining >= 2 {
                2
            } else {
                1
            };
            let opener_end = runs[opener_idx].out_start + runs[opener_idx].remaining;
            remove_ranges.push((opener_end - use_delims, opener_end));
            runs[opener_idx].remaining -= use_delims;

            let closer_used = runs[closer_idx].orig_len - runs[closer_idx].remaining;
            let closer_pos = runs[closer_idx].out_start + closer_used;
            remove_ranges.push((closer_pos, closer_pos + use_delims));
            runs[closer_idx].remaining -= use_delims;

            for inner in &mut runs[opener_idx + 1..closer_idx] {
                inner.remaining = 0;
            }
        }
    }
    if remove_ranges.is_empty() {
        return;
    }
    remove_ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut filtered = String::with_capacity(out.len());
    let mut cursor = 0usize;
    for (start, end) in remove_ranges {
        if let Some(seg) = out.get(cursor..start) {
            filtered.push_str(seg);
        }
        cursor = cursor.max(end);
    }
    filtered.push_str(&out[cursor..]);
    *out = filtered;
}

pub(crate) fn markdown_inline_visible_text(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut underscore_runs: Vec<UnderscoreRun> = Vec::new();
    let mut skip_until = 0usize;

    for (idx, ch) in raw.char_indices() {
        if idx < skip_until {
            continue;
        }
        let b = bytes[idx];
        if b == b'\\' && bytes.get(idx + 1).is_some_and(u8::is_ascii_punctuation) {
            out.push(bytes[idx + 1] as char);
            skip_until = idx + 2;
            continue;
        }
        if b == b'`' {
            let tail = bytes[idx + 1..].iter().take_while(|&&c| c == b'`').count();
            let run_len = tail + 1;
            if let Some(after) = find_matching_backtick_run(bytes, idx + run_len, run_len) {
                let mut inner = &raw[idx + run_len..after - run_len];
                if inner.len() >= 2
                    && inner.starts_with(' ')
                    && inner.ends_with(' ')
                    && inner.bytes().any(|c| c != b' ')
                {
                    inner = &inner[1..inner.len() - 1];
                }
                out.push_str(inner);
                skip_until = after;
            } else {
                out.push_str(&raw[idx..idx + run_len]);
                skip_until = idx + run_len;
            }
            continue;
        }
        if b == b'&' && is_html_char_ref_at(&raw[idx..]) {
            return Err(unsupported("html-char-ref"));
        }
        if b == b'<' {
            if let Some(after_comment) = find_inline_comment_end(raw, idx)? {
                skip_until = after_comment;
                continue;
            }
            if let Some((candidate, after_auto)) = parse_http_autolink(raw, idx) {
                out.push_str(candidate);
                skip_until = after_auto;
                continue;
            }
            if is_unsupported_raw_html_at(raw, idx) {
                return Err(unsupported("raw-html"));
            }
            out.push('<');
            continue;
        }
        if (b == b'!' && bytes.get(idx + 1) == Some(&b'[')) || b == b'[' {
            let open_bracket = if b == b'!' { idx + 1 } else { idx };
            if let Some(close_bracket) = find_matching_bracket(raw, open_bracket)? {
                let span = &raw[open_bracket + 1..close_bracket];
                if bytes.get(close_bracket + 1) == Some(&b'(')
                    && let Some((_, next_idx)) = parse_inline_link_tail(raw, close_bracket + 1)?
                {
                    out.push_str(&markdown_inline_visible_text(span)?);
                    skip_until = next_idx;
                    continue;
                }
                if bytes.get(close_bracket + 1) == Some(&b'[')
                    && parse_ref_label_tail(raw, close_bracket + 1).is_some()
                {
                    return Err(unsupported("reference-link"));
                }
            }
            out.push(ch);
            continue;
        }
        if b == b'_' {
            let run_len = bytes[idx..].iter().take_while(|&&c| c == b'_').count();
            let prev_ch = raw[..idx].chars().next_back();
            let next_ch = raw[idx + run_len..].chars().next();
            let prev_ws = prev_ch.is_none_or(char::is_whitespace);
            let next_ws = next_ch.is_none_or(char::is_whitespace);
            let prev_punct = prev_ch.is_some_and(|c| c.is_ascii_punctuation());
            let next_punct = next_ch.is_some_and(|c| c.is_ascii_punctuation());
            let left_flanking = !next_ws && (!next_punct || prev_ws || prev_punct);
            let right_flanking = !prev_ws && (!prev_punct || next_ws || next_punct);
            let can_open = left_flanking && (!right_flanking || prev_punct);
            let can_close = right_flanking && (!left_flanking || next_punct);
            let out_start = out.len();
            out.push_str(&raw[idx..idx + run_len]);
            if can_open || can_close {
                underscore_runs.push(UnderscoreRun {
                    out_start,
                    orig_len: run_len,
                    remaining: run_len,
                    can_open,
                    can_close,
                });
            }
            skip_until = idx + run_len;
            continue;
        }
        if b == b'*' || b == b'~' {
            continue;
        }
        out.push(ch);
    }
    if !underscore_runs.is_empty() {
        strip_matched_underscore_delimiters(&mut out, &mut underscore_runs);
    }
    Ok(out)
}

fn extract_links_from_prose(doc: &str) -> Result<Vec<String>, String> {
    let bytes = doc.as_bytes();
    let mut links = Vec::new();
    let mut bracket_starts: Vec<usize> = Vec::new();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'\\'
            && bytes
                .get(idx.saturating_add(1))
                .is_some_and(u8::is_ascii_punctuation)
        {
            idx = idx.saturating_add(2);
            continue;
        }
        if b == b'\n' && bytes.get(idx.saturating_add(1)) == Some(&b'\n') {
            bracket_starts.clear();
            idx = idx.saturating_add(1);
            continue;
        }
        if b == b'`' {
            let tail = bytes[idx.saturating_add(1)..]
                .iter()
                .take_while(|&&c| c == b'`')
                .count();
            let run_len = tail.saturating_add(1);
            if let Some(after_close) =
                find_matching_backtick_run(bytes, idx.saturating_add(run_len), run_len)
            {
                idx = after_close;
            } else {
                idx = idx.saturating_add(run_len);
            }
            continue;
        }
        if b == b'&' && is_html_char_ref_at(&doc[idx..]) {
            return Err(unsupported("html-char-ref"));
        }
        if b == b'<' {
            if let Some(after_comment) = find_inline_comment_end(doc, idx)? {
                idx = after_comment;
                continue;
            }
            if let Some((candidate, after_auto)) = parse_http_autolink(doc, idx) {
                links.push(candidate.to_owned());
                idx = after_auto;
                continue;
            }
            if is_unsupported_raw_html_at(doc, idx) {
                return Err(unsupported("raw-html"));
            }
        }
        if b == b'[' {
            bracket_starts.push(idx.saturating_add(1));
            idx = idx.saturating_add(1);
            continue;
        }
        if b == b']' && bracket_starts.pop().is_some() {
            if bytes.get(idx.saturating_add(1)) == Some(&b'(') {
                if let Some((maybe_target, next_idx)) =
                    parse_inline_link_tail(doc, idx.saturating_add(1))?
                {
                    if let Some(target) = maybe_target {
                        links.push(target);
                    }
                    idx = next_idx;
                    continue;
                }
            } else if bytes.get(idx.saturating_add(1)) == Some(&b'[')
                && parse_ref_label_tail(doc, idx.saturating_add(1)).is_some()
            {
                return Err(unsupported("reference-link"));
            }
        }
        idx = idx.saturating_add(1);
    }
    Ok(links)
}

fn build_heading_slugs(headings: &[String]) -> Result<BTreeSet<String>, String> {
    let mut slugs = BTreeSet::new();
    for raw_heading in headings {
        let visible = markdown_inline_visible_text(raw_heading)?;
        let mut base = String::new();
        for ch in visible.trim().chars() {
            if ch.is_alphanumeric() {
                for lower in ch.to_lowercase() {
                    base.push(lower);
                }
            } else if ch == '-' || ch == '_' {
                base.push(ch);
            } else if ch == ' ' {
                base.push('-');
            }
        }
        if base.is_empty() {
            continue;
        }
        let slug = if slugs.contains(&base) {
            (1..=slugs.len())
                .map(|suffix| format!("{base}-{suffix}"))
                .find(|candidate| !slugs.contains(candidate))
                .unwrap_or(base)
        } else {
            base
        };
        slugs.insert(slug);
    }
    Ok(slugs)
}

/// Parse a community Markdown document under the strict supported subset, returning extracted
/// link targets and GitHub-compatible heading anchor slugs.
pub(crate) fn parse_markdown_document(markdown: &str) -> Result<ParsedMarkdown, String> {
    let scanned = scan_markdown_blocks(markdown)?;
    let links = extract_links_from_prose(&scanned.prose_doc)?;
    let heading_slugs = build_heading_slugs(&scanned.headings)?;
    Ok(ParsedMarkdown {
        links,
        heading_slugs,
    })
}

/// Extract all links under the supported community-doc Markdown subset.
#[cfg(test)]
pub(super) fn extract_markdown_links(markdown: &str) -> Result<Vec<String>, String> {
    Ok(parse_markdown_document(markdown)?.links)
}

/// Extract GitHub-style heading anchors under the supported community-doc Markdown subset.
pub(crate) fn extract_markdown_heading_slugs(markdown: &str) -> Result<BTreeSet<String>, String> {
    Ok(parse_markdown_document(markdown)?.heading_slugs)
}

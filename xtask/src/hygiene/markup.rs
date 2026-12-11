//! HTML/Markdown stripping and obfuscated encoding decoders.

use super::lifetimes::{MAX_CLOSED_DELIM_SUFFIX_BYTES, is_balanced_delim_suffix_bytes};

pub(super) fn parse_hex_byte(bytes: &[u8]) -> Option<u8> {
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
pub(super) fn decode_percent_run_into(
    raw_run: &str,
    mut decoded_bytes: &[u8],
    out: &mut String,
) -> bool {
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

pub(super) const NAMED_HTML_ENTITIES: &[(&str, u32)] = &[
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

pub(super) fn decode_named_html_entity(name: &str) -> Option<char> {
    let lower = name.to_ascii_lowercase();
    NAMED_HTML_ENTITIES
        .iter()
        .find(|&&(key, _)| key == lower)
        .and_then(|&(_, scalar)| char::from_u32(scalar))
}

pub(super) const MAX_HTML_TAG_BYTES: usize = 4096;

#[derive(Default)]
pub(super) struct StrippedMarkupMeta {
    /// Sorted byte offsets in the associated text where an HTML tag/comment, Markdown formatting
    /// delimiter, or ignorable obfuscation character was removed.
    pub(super) stripped_offsets: Vec<usize>,
    /// Sorted byte offsets in the associated text immediately after an ASCII identifier byte where
    /// HTML tag stripping removed a single-line balanced generic `<...>` suffix.
    pub(super) generic_suffix_ends: Vec<usize>,
}

impl StrippedMarkupMeta {
    pub(super) fn push_unique(vec: &mut Vec<usize>, offset: usize) {
        if vec.last() != Some(&offset) {
            vec.push(offset);
        }
    }

    pub(super) fn push_stripped(&mut self, offset: usize) {
        Self::push_unique(&mut self.stripped_offsets, offset);
    }

    pub(super) fn push_generic_suffix_end(&mut self, offset: usize) {
        Self::push_unique(&mut self.generic_suffix_ends, offset);
    }

    pub(super) fn remove_generic_suffix_end(&mut self, offset: usize) {
        if self.generic_suffix_ends.last().copied() == Some(offset) {
            self.generic_suffix_ends.pop();
        }
    }

    pub(super) fn sub_slice(&self, start: usize, end: usize) -> Self {
        let mut sub = Self::default();
        let s_idx = self.stripped_offsets.partition_point(|&off| off < start);
        for &off in &self.stripped_offsets[s_idx..] {
            if off > end {
                break;
            }
            sub.push_stripped(off - start);
        }
        let g_idx = self.generic_suffix_ends.partition_point(|&off| off < start);
        for &off in &self.generic_suffix_ends[g_idx..] {
            if off > end {
                break;
            }
            sub.push_generic_suffix_end(off - start);
        }
        sub
    }
}

pub(super) fn is_rust_primitive_type(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "char"
            | "str"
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
}

pub(super) fn is_valid_generic_angle_suffix(tag: &str) -> bool {
    if tag.len() > MAX_CLOSED_DELIM_SUFFIX_BYTES
        || tag.ends_with("/>")
        || tag.contains(['"', '\'', '='])
        || !is_balanced_delim_suffix_bytes(tag.as_bytes(), b'<', b'>', true, || true)
    {
        return false;
    }
    let inner = tag
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or("");
    let first_ident = inner
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | ':')))
        .next()
        .unwrap_or("");
    first_ident
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_uppercase)
        || first_ident.contains("::")
        || is_rust_primitive_type(first_ident)
}

/// Strip HTML comments (`<!-- ... -->`) and quote-aware inline HTML tags (`<tag ...>` / `</tag>`)
/// in strictly linear time so markup-split tokens are exposed as a secondary view, recording
/// removed markup positions and identifier-adjacent generic `<...>` suffixes.
///
/// Fails closed with `"malformed-html-markup"` when a syntactically convincing attribute-bearing
/// opening tag exceeds [`MAX_HTML_TAG_BYTES`] without closing. Callers MUST validate the full
/// decoded source *before* calling this helper so content inside comments or tag attributes is
/// never discarded prior to inspection.
pub(super) fn strip_html_markup_with_meta(
    input: &str,
) -> Result<(String, bool, usize, StrippedMarkupMeta), String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut meta = StrippedMarkupMeta::default();
    let mut i = 0;
    let mut changed = false;
    let mut comment_terminator_exhausted = false;
    let mut comment_scans = 0usize;
    let mut last_generic_tag: Option<(usize, &str)> = None;

    for _ in 0..bytes.len() {
        if i == bytes.len() {
            break;
        }
        if bytes[i] != b'<' {
            let next_lt = bytes[i..]
                .iter()
                .position(|&b| b == b'<')
                .map_or(bytes.len(), |rel| i + rel);
            out.push_str(&input[i..next_lt]);
            i = next_lt;
            continue;
        }
        if !comment_terminator_exhausted && input[i..].starts_with("<!--") {
            comment_scans += 1;
            if let Some(rel_end) = input[i + 4..].find("-->") {
                meta.push_stripped(out.len());
                if last_generic_tag.is_some_and(|(off, _)| off == out.len()) {
                    meta.remove_generic_suffix_end(out.len());
                    last_generic_tag = None;
                }
                i = i + 4 + rel_end + 3;
                changed = true;
                continue;
            }
            comment_terminator_exhausted = true;
        }
        let is_closing_tag = bytes.get(i + 1) == Some(&b'/');
        let name_start = match (bytes.get(i + 1), bytes.get(i + 2)) {
            (Some(b), _) if b.is_ascii_alphabetic() => Some(i + 1),
            (Some(b'/'), Some(b)) if b.is_ascii_alphabetic() => Some(i + 2),
            _ => None,
        };
        if let Some(tag_name_start) = name_start {
            let mut pos = tag_name_start;
            let scan_end = (i + MAX_HTML_TAG_BYTES).min(bytes.len());
            for &b in &bytes[pos..scan_end] {
                if b.is_ascii_alphanumeric() || b == b'-' || b == b':' {
                    pos += 1;
                } else {
                    break;
                }
            }
            let tag_name = &input[tag_name_start..pos];
            let boundary_ok =
                pos < scan_end && matches!(bytes[pos], b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n');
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
                    meta.push_stripped(out.len());
                    if let Some((prev_off, prev_name)) = last_generic_tag
                        && prev_off == out.len()
                    {
                        if !is_closing_tag || tag_name.eq_ignore_ascii_case(prev_name) {
                            meta.remove_generic_suffix_end(out.len());
                            last_generic_tag = None;
                        }
                    } else {
                        let preceded_by_ident = i.checked_sub(1).is_some_and(|prev| {
                            bytes[prev].is_ascii_alphanumeric() || bytes[prev] == b'_'
                        });
                        if !is_closing_tag
                            && preceded_by_ident
                            && !saw_attr_equals
                            && !saw_quoted_attr
                            && is_valid_generic_angle_suffix(&input[i..=end])
                        {
                            meta.push_generic_suffix_end(out.len());
                            last_generic_tag = Some((out.len(), tag_name));
                        }
                    }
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
        out.push('<');
        i += 1;
    }

    Ok((out, changed, comment_scans, meta))
}

#[cfg(test)]
pub(super) fn strip_html_markup_counted(input: &str) -> Result<(String, bool, usize), String> {
    let (out, changed, comment_scans, _) = strip_html_markup_with_meta(input)?;
    Ok((out, changed, comment_scans))
}

#[cfg(test)]
pub(super) fn strip_html_markup(input: &str) -> Result<(String, bool), String> {
    let (out, changed, _, _) = strip_html_markup_with_meta(input)?;
    Ok((out, changed))
}

/// Produce a Markdown-rendered text view by unwrapping inline links (`[text](url)`), images
/// (`![alt](url)`), backslash-escaped ASCII punctuation, inline code ticks (`` ` ``), and
/// inline emphasis/strikethrough delimiters (`*`, `~`) in bounded linear time, propagating any
/// upstream HTML stripping metadata to output byte offsets.
///
/// Callers MUST validate the full decoded source and HTML-stripped view *before* calling this
/// helper so URL destinations and literal markup are inspected prior to unwrapping.
pub(super) fn strip_markdown_formatting_with_meta(
    input: &str,
    upstream: Option<&StrippedMarkupMeta>,
) -> (String, bool, StrippedMarkupMeta) {
    let bytes = input.as_bytes();
    let has_link_mid = input.contains("](");
    let mut out = String::with_capacity(input.len());
    let mut out_meta = StrippedMarkupMeta::default();
    let mut s_rest: &[usize] = upstream.map_or(&[], |m| m.stripped_offsets.as_slice());
    let mut g_rest: &[usize] = upstream.map_or(&[], |m| m.generic_suffix_ends.as_slice());
    let mut i = 0;
    let mut changed = false;

    let flush_upstream = |src_pos: usize,
                          out_len: usize,
                          s_rest: &mut &[usize],
                          g_rest: &mut &[usize],
                          out_meta: &mut StrippedMarkupMeta| {
        let mut pushed_s = false;
        while let Some((&off, tail)) = s_rest.split_first() {
            if off <= src_pos {
                pushed_s = true;
                *s_rest = tail;
            } else {
                break;
            }
        }
        if pushed_s {
            out_meta.push_stripped(out_len);
        }
        let mut last_g = None;
        while let Some((&off, tail)) = g_rest.split_first() {
            if off <= src_pos {
                last_g = Some(off);
                *g_rest = tail;
            } else {
                break;
            }
        }
        if last_g == Some(src_pos) {
            out_meta.push_generic_suffix_end(out_len);
        }
    };

    let is_md_trigger = |c: u8| matches!(c, b'\\' | b'[' | b'!' | b'`' | b'*' | b'~');

    for _ in 0..bytes.len() {
        if i == bytes.len() {
            break;
        }
        flush_upstream(i, out.len(), &mut s_rest, &mut g_rest, &mut out_meta);
        let b = bytes[i];
        if s_rest.is_empty() && g_rest.is_empty() && !is_md_trigger(b) {
            let next = bytes[i..]
                .iter()
                .position(|&c| is_md_trigger(c))
                .map_or(bytes.len(), |rel| i + rel);
            out.push_str(&input[i..next]);
            i = next;
            continue;
        }
        // Backslash-escaped ASCII punctuation (`\*`, `\_`, `\[`, `\.`, etc.)
        if b == b'\\' && bytes.get(i + 1).is_some_and(u8::is_ascii_punctuation) {
            out_meta.push_stripped(out.len());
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
                    out_meta.push_stripped(out.len());
                    let label = &input[open_sq + 1..close_sq];
                    let sub_upstream = upstream.map(|meta| meta.sub_slice(open_sq + 1, close_sq));
                    let (inner, _, inner_meta) =
                        strip_markdown_formatting_with_meta(label, sub_upstream.as_ref());
                    let base_out = out.len();
                    for off in inner_meta.stripped_offsets {
                        out_meta.push_stripped(base_out + off);
                    }
                    for off in inner_meta.generic_suffix_ends {
                        out_meta.push_generic_suffix_end(base_out + off);
                    }
                    out.push_str(&inner);
                    out_meta.push_stripped(out.len());
                    let link_end = url_start + rel_end + 1;
                    g_rest = &g_rest[g_rest.partition_point(|&off| off < link_end)..];
                    i = link_end;
                    changed = true;
                    continue;
                }
            }
        }
        // Inline code ticks, emphasis asterisks, and strikethrough tildes
        if matches!(b, b'`' | b'*' | b'~') {
            out_meta.push_stripped(out.len());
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
    flush_upstream(
        bytes.len(),
        out.len(),
        &mut s_rest,
        &mut g_rest,
        &mut out_meta,
    );

    (out, changed, out_meta)
}

#[cfg(test)]
pub(super) fn strip_markdown_formatting(input: &str) -> (String, bool) {
    let (out, changed, _) = strip_markdown_formatting_with_meta(input, None);
    (out, changed)
}

pub(super) fn decode_obfuscated_encodings_once_counted(input: &str) -> (String, bool, usize) {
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
        if !matches!(bytes[i], b'&' | b'%' | b'\\') {
            let next_trigger = bytes[i..]
                .iter()
                .position(|&b| matches!(b, b'&' | b'%' | b'\\'))
                .map_or(bytes.len(), |rel| i + rel);
            out.push_str(&input[i..next_trigger]);
            i = next_trigger;
            continue;
        }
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

        out.push(char::from(bytes[i]));
        i += 1;
    }

    (out, changed, visits)
}

pub(super) fn decode_obfuscated_encodings_once(input: &str) -> (String, bool) {
    let (out, changed, _) = decode_obfuscated_encodings_once_counted(input);
    (out, changed)
}

/// Maximum nested obfuscation decoding passes before failing closed.
pub(super) const MAX_DECODE_PASSES: usize = 8;

pub(super) fn decode_obfuscated_encodings_checked(input: &str) -> Result<String, String> {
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
pub(super) fn decode_obfuscated_encodings(input: &str) -> String {
    decode_obfuscated_encodings_checked(input).unwrap_or_else(|_| input.to_owned())
}

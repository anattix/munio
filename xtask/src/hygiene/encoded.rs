//! Canonical Base64 and PEM block classification and boundary candidate helpers.

use super::normalize::{NormalizedHygieneText, SourceCharCase, is_word_char};

/// Maximum byte length of a collapsed multi-segment probe (excluding whole-token probes).
pub(super) const MAX_COLLAPSED_SEGMENT_BYTES: usize = 24;

/// Maximum combined byte length of an intra-token multi-segment bigram split (`left` + `right`
/// where at least one side spans multiple case segments), keeping internal-split scanning bounded
/// on high-entropy mixed-case payloads such as base64 fixtures while covering multi-word phrases.
pub(super) const MAX_INTERNAL_BIGRAM_BYTES: usize = 18;

/// Maximum number of case segments spanned by an intra-token multi-segment bigram split, keeping
/// per-segment bigram work strictly bounded on short alternating letter/digit tokens.
pub(super) const MAX_INTERNAL_BIGRAM_SEGMENTS: usize = 4;

/// Maximum number of case segments spanned by a digit-bearing collapsed/leetspeak multi-segment
/// probe, keeping worst-case per-segment hash operations below the per-segment work allowance
/// even after the hash memoization table saturates while pure-alphabetic collapsed spans continue
/// up to [`MAX_COLLAPSED_SEGMENT_BYTES`].
pub(super) const MAX_COLLAPSED_LEET_SEGMENTS: usize = 3;

/// Minimum byte length of a canonically validated base64 payload before classifying it for
/// reduced interior-segment probing.
pub(super) const MIN_HIGH_ENTROPY_RUN_BYTES: usize = 32;

/// Minimum case-transition count inside a mixed-case + digit validated base64 payload of at least
/// [`MIN_HIGH_ENTROPY_RUN_BYTES`] bytes to classify it as high-entropy encoded data.
pub(super) const MIN_HIGH_ENTROPY_RUN_TRANSITIONS: usize = 8;

/// Minimum case-transition count inside a digit-free validated base64 payload of at least
/// [`MIN_HIGH_ENTROPY_RUN_BYTES`] bytes (with average segment length `<= 4` bytes) to classify it
/// as high-entropy encoded data.
pub(super) const MIN_HIGH_ENTROPY_ALPHA_RUN_TRANSITIONS: usize = 12;

/// Minimum pure-alphabetic interior single-segment byte length probed inside validated encoded
/// payloads, avoiding incidental 3–4 character collisions in random base64 while still catching
/// embedded long forbidden words (first and last segments are always probed at every length).
pub(super) const MIN_HIGH_ENTROPY_SEGMENT_BYTES: usize = 5;

/// Minimum alphabetic stem length for interior lettered/numbered prefix probes inside
/// validated encoded payloads.
pub(super) const MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES: usize = 4;

/// Minimum pure-alphabetic segment length for each side of an adjacent cross-token bigram when
/// at least one side belongs to a validated encoded payload.
pub(super) const MIN_ENCODED_BOUNDARY_BIGRAM_SIDE_BYTES: usize = 3;

pub(super) fn is_ascii_alnum_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub(super) fn is_base64_intra_run_sep(between: &str) -> bool {
    !between.is_empty() && between.bytes().all(|b| matches!(b, b'+' | b'/'))
}

pub(super) fn base64_sextet(byte: u8, case: SourceCharCase) -> Option<u8> {
    match (byte, case) {
        (b'a'..=b'z', SourceCharCase::KnownUpper) => Some(byte - b'a'),
        (b'a'..=b'z', SourceCharCase::KnownLower) => Some(26 + (byte - b'a')),
        (b'0'..=b'9', SourceCharCase::Ambiguous) => Some(52 + (byte - b'0')),
        (b'+', SourceCharCase::Ambiguous) => Some(62),
        (b'/', SourceCharCase::Ambiguous) => Some(63),
        _ => None,
    }
}

/// Validate that `normalized.text[start..end]` with its decoded-source casing and ASCII origin
/// provenance is a canonically encoded RFC 4648 base64 payload of at least
/// [`MIN_HIGH_ENTROPY_RUN_BYTES`] base64 characters (zero unused trailing padding bits, strictly
/// ASCII decoded-source alphabet/delimiters/padding/whitespace with no confusable or non-ASCII
/// characters, and no non-padding characters following `=`).
pub(super) fn is_valid_canonical_base64_slice(
    normalized: &NormalizedHygieneText,
    start: usize,
    end: usize,
    allow_spaces: bool,
    require_padding: bool,
) -> bool {
    let bytes = normalized.text.as_bytes();
    let byte_case = normalized.byte_case.as_slice();
    let byte_ascii_origin = normalized.byte_ascii_origin.as_slice();
    let mut data_len = 0usize;
    let mut pad_len = 0usize;
    let mut last_val = 0u8;
    for i in start..end {
        if !byte_ascii_origin[i] {
            return false;
        }
        let b = bytes[i];
        if allow_spaces && b == b' ' {
            continue;
        }
        if b == b'=' {
            pad_len += 1;
            if pad_len > 2 {
                return false;
            }
            continue;
        }
        if pad_len > 0 {
            return false;
        }
        let Some(val) = base64_sextet(b, byte_case[i]) else {
            return false;
        };
        data_len += 1;
        last_val = val;
    }
    let total_len = data_len + pad_len;
    if total_len < MIN_HIGH_ENTROPY_RUN_BYTES {
        return false;
    }
    match data_len % 4 {
        0 => pad_len == 0,
        1 => false,
        2 => {
            let pad_ok = if require_padding {
                pad_len == 2
            } else {
                pad_len == 0 || pad_len == 2
            };
            pad_ok && (last_val & 0x0F) == 0
        }
        _ => {
            let pad_ok = if require_padding {
                pad_len == 1
            } else {
                pad_len == 0 || pad_len == 1
            };
            pad_ok && (last_val & 0x03) == 0
        }
    }
}

pub(super) fn is_high_entropy_range(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    norm: &str,
    byte_case: &[SourceCharCase],
    first_tok: usize,
    end_tok: usize,
    non_space_len: usize,
) -> bool {
    if non_space_len < MIN_HIGH_ENTROPY_RUN_BYTES {
        return false;
    }
    let transitions: usize = token_segments[first_tok..end_tok]
        .iter()
        .map(|segs| segs.len().saturating_sub(1))
        .sum();
    if transitions < MIN_HIGH_ENTROPY_RUN_TRANSITIONS {
        return false;
    }
    let run_start = tokens[first_tok].1;
    let run_end = tokens[end_tok - 1].2;
    let slice_cases = &byte_case[run_start..run_end];
    let slice_bytes = &norm.as_bytes()[run_start..run_end];
    let has_lower = slice_cases.iter().any(|c| c.is_lowercase());
    let has_digit = slice_bytes.iter().any(u8::is_ascii_digit);
    (has_lower && has_digit && transitions.saturating_mul(8) >= non_space_len)
        || (transitions >= MIN_HIGH_ENTROPY_ALPHA_RUN_TRANSITIONS
            && transitions.saturating_mul(4) >= non_space_len)
}

/// Classification of a word token with respect to validated encoded payloads (PEM blocks and
/// `+`/`/`-delimited canonical RFC 4648 base64 runs). Bare alphanumeric identifiers always
/// remain [`EncodedTokenClass::Normal`] and undergo full strict scanning.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) enum EncodedTokenClass {
    /// Ordinary identifier or prose token undergoing full scanning.
    Normal,
    /// Interior token of a validated PEM block (probes `>= 5`-byte pure-alphabetic interior
    /// segments; whole-token checks still run unconditionally).
    PemInterior,
    /// Token in a standalone validated `+`/`/` base64 run or at the first/last boundary of a
    /// validated PEM block (always runs full term matching on first/last case segments at every
    /// length, in addition to `>= 5`-byte interior segments).
    EncodedEdge,
}

impl EncodedTokenClass {
    pub(super) fn is_encoded(self) -> bool {
        !matches!(self, Self::Normal)
    }
}

pub(super) const PEM_DASHES: &str = "-----";
pub(super) const PEM_BEGIN_PREFIX: &str = "-----begin ";
pub(super) const PEM_END_PREFIX: &str = "-----end ";
pub(super) const MAX_PEM_LABEL_BYTES: usize = 64;
pub(super) const PEM_SEARCH_WINDOW: usize = MAX_PEM_LABEL_BYTES + PEM_DASHES.len();

pub(super) fn is_valid_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_PEM_LABEL_BYTES
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-'))
}

/// Forward-only linear-time PEM framing parser (`O(n)` visited bytes with zero repeated suffix
/// searches). Marks tokens strictly inside ASCII-origin PEM-framed blocks
/// (`-----BEGIN <LABEL>-----` ... `-----END <LABEL>-----`) whose body is canonically valid,
/// ASCII-origin, high-entropy RFC 4648 base64, and returns the exact number of bytes visited.
pub(super) fn mark_validated_pem_blocks_counted(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    normalized: &NormalizedHygieneText,
    flags: &mut [EncodedTokenClass],
) -> usize {
    let norm = normalized.text.as_str();
    let byte_case = normalized.byte_case.as_slice();
    let byte_ascii_origin = normalized.byte_ascii_origin.as_slice();
    let mut visited_bytes = 0usize;
    let mut rest = norm;
    let mut open_block: Option<(&str, usize)> = None;

    while let Some(rel_dash) = rest.find(PEM_DASHES) {
        let cursor = norm.len() - rest.len();
        let marker_start = cursor + rel_dash;
        visited_bytes = visited_bytes.saturating_add(rel_dash + PEM_DASHES.len());
        let tail = &rest[rel_dash..];
        if let Some(after_begin) = tail.strip_prefix(PEM_BEGIN_PREFIX) {
            // Any subsequent `-----` boundary invalidates an earlier open PEM frame because `-` is
            // never valid in a canonical RFC 4648 base64 body.
            open_block = None;
            let search_len =
                after_begin.floor_char_boundary(PEM_SEARCH_WINDOW.min(after_begin.len()));
            let search_slice = &after_begin[..search_len];
            if let Some(rel_hdr_end) = search_slice.find(PEM_DASHES) {
                visited_bytes = visited_bytes.saturating_add(rel_hdr_end + PEM_DASHES.len());
                let label = &after_begin[..rel_hdr_end];
                let after_label = &after_begin[rel_hdr_end..];
                let after_hdr = after_label.strip_prefix(PEM_DASHES).unwrap_or("");
                let body_raw_start = norm.len() - after_hdr.len();
                if is_valid_pem_label(label)
                    && byte_ascii_origin[marker_start..body_raw_start]
                        .iter()
                        .all(|&ok| ok)
                {
                    open_block = Some((label, body_raw_start));
                    rest = after_hdr;
                } else {
                    // Leave the closing `-----` unconsumed in case it starts a subsequent valid
                    // `-----begin ` header.
                    rest = after_label;
                }
            } else {
                visited_bytes = visited_bytes.saturating_add(search_len);
                if search_len == after_begin.len() {
                    rest = "";
                } else {
                    let trailing_dashes = search_slice
                        .bytes()
                        .rev()
                        .take_while(|&b| b == b'-')
                        .count();
                    rest = &after_begin[search_len - trailing_dashes..];
                }
            }
        } else if let Some(after_end_prefix) = tail.strip_prefix(PEM_END_PREFIX) {
            let active = open_block.take();
            let search_len =
                after_end_prefix.floor_char_boundary(PEM_SEARCH_WINDOW.min(after_end_prefix.len()));
            let search_slice = &after_end_prefix[..search_len];
            if let Some(rel_end_close) = search_slice.find(PEM_DASHES) {
                visited_bytes = visited_bytes.saturating_add(rel_end_close + PEM_DASHES.len());
                let end_label = &after_end_prefix[..rel_end_close];
                let after_label = &after_end_prefix[rel_end_close..];
                let after_end_slice = after_label.strip_prefix(PEM_DASHES).unwrap_or("");
                let after_end = norm.len() - after_end_slice.len();
                if let Some((open_label, body_raw_start)) = active
                    && open_label == end_label
                    && byte_ascii_origin[marker_start..after_end]
                        .iter()
                        .all(|&ok| ok)
                {
                    let body_raw_end = marker_start;
                    visited_bytes =
                        visited_bytes.saturating_add(body_raw_end.saturating_sub(body_raw_start));
                    let body_start = body_raw_start
                        + norm.as_bytes()[body_raw_start..body_raw_end]
                            .iter()
                            .take_while(|&&b| b == b' ')
                            .count();
                    let body_end = body_raw_end
                        - norm.as_bytes()[body_start..body_raw_end]
                            .iter()
                            .rev()
                            .take_while(|&&b| b == b' ')
                            .count();
                    if is_valid_canonical_base64_slice(normalized, body_start, body_end, true, true)
                    {
                        let first_tok = tokens.partition_point(|&(_, s, _)| s < body_start);
                        let end_tok = tokens.partition_point(|&(_, _, e)| e <= body_end);
                        let non_space_len = norm.as_bytes()[body_start..body_end]
                            .iter()
                            .filter(|&&b| b != b' ' && b != b'=')
                            .count();
                        if is_high_entropy_range(
                            tokens,
                            token_segments,
                            norm,
                            byte_case,
                            first_tok,
                            end_tok,
                            non_space_len,
                        ) {
                            for flag in &mut flags[first_tok..end_tok] {
                                *flag = EncodedTokenClass::PemInterior;
                            }
                            flags[first_tok] = EncodedTokenClass::EncodedEdge;
                            flags[end_tok - 1] = EncodedTokenClass::EncodedEdge;
                        }
                    }
                    rest = after_end_slice;
                } else {
                    rest = after_label;
                }
            } else {
                visited_bytes = visited_bytes.saturating_add(search_len);
                if search_len == after_end_prefix.len() {
                    rest = "";
                } else {
                    let trailing_dashes = search_slice
                        .bytes()
                        .rev()
                        .take_while(|&b| b == b'-')
                        .count();
                    rest = &after_end_prefix[search_len - trailing_dashes..];
                }
            }
        } else {
            open_block = None;
            let after_dashes = tail.strip_prefix(PEM_DASHES).unwrap_or("");
            let extra_dashes = after_dashes.bytes().take_while(|&b| b == b'-').count();
            visited_bytes = visited_bytes.saturating_add(extra_dashes);
            rest = &tail[extra_dashes.max(1)..];
        }
    }
    visited_bytes = visited_bytes.saturating_add(rest.len());
    visited_bytes
}

/// Mark tokens strictly inside explicitly PEM-framed blocks (`-----BEGIN <LABEL>-----` ...
/// `-----END <LABEL>-----`) whose body is canonically valid, ASCII-origin, high-entropy RFC 4648
/// base64.
pub(super) fn mark_validated_pem_blocks(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    normalized: &NormalizedHygieneText,
    flags: &mut [EncodedTokenClass],
) {
    let _ = mark_validated_pem_blocks_counted(tokens, token_segments, normalized, flags);
}

/// Classify tokens that belong to explicitly delimited, canonically validated ASCII-origin
/// high-entropy base64 payloads (PEM-framed blocks or `+`/`/`-delimited base64 runs; never bare
/// alphanumeric identifiers or text following `=` padding) so interior probing stays bounded
/// without weakening ordinary identifier scanning or edge-segment marker detection.
pub(super) fn classify_high_entropy_tokens(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    normalized: &NormalizedHygieneText,
) -> Vec<EncodedTokenClass> {
    let norm = normalized.text.as_str();
    let byte_case = normalized.byte_case.as_slice();
    let mut flags = vec![EncodedTokenClass::Normal; tokens.len()];
    mark_validated_pem_blocks(tokens, token_segments, normalized, &mut flags);
    let mut next_start = 0usize;
    for run_first in 0..tokens.len() {
        if run_first < next_start
            || flags[run_first].is_encoded()
            || !is_ascii_alnum_token(tokens[run_first].0)
        {
            continue;
        }
        let mut run_last = run_first;
        for (cand, &(cand_tok, cand_start, _)) in tokens.iter().enumerate().skip(run_first + 1) {
            if !flags[cand].is_encoded()
                && is_ascii_alnum_token(cand_tok)
                && is_base64_intra_run_sep(&norm[tokens[run_last].2..cand_start])
            {
                run_last = cand;
            } else {
                break;
            }
        }
        next_start = run_last.saturating_add(1);
        // Standalone encoded runs require at least one explicit `+` or `/` delimiter; bare
        // alphanumeric identifiers are never classified as encoded data.
        if run_last == run_first {
            continue;
        }
        let run_start = tokens[run_first].1;
        let run_end = tokens[run_last].2;
        let pad_len = norm.as_bytes()[run_end..]
            .iter()
            .take_while(|&&b| b == b'=')
            .count();
        let padded_end = run_end + pad_len;
        let trailing_after_pad_ok = pad_len == 0
            || norm[padded_end..]
                .chars()
                .next()
                .is_none_or(|c| !is_word_char(c));
        if trailing_after_pad_ok
            && is_valid_canonical_base64_slice(normalized, run_start, padded_end, false, false)
            && is_high_entropy_range(
                tokens,
                token_segments,
                norm,
                byte_case,
                run_first,
                run_last + 1,
                run_end.saturating_sub(run_start),
            )
        {
            for flag in &mut flags[run_first..=run_last] {
                *flag = EncodedTokenClass::EncodedEdge;
            }
        }
    }
    flags
}

pub(super) fn collect_boundary_left_suffixes<'a>(
    tok: &'a str,
    tok_end: usize,
    segments: &[(&'a str, usize, usize)],
    norm: &'a str,
) -> Vec<&'a str> {
    if segments.is_empty() {
        return vec![tok];
    }
    let mut out = Vec::with_capacity(segments.len() + 1);
    for seg_count in 1..=segments.len() {
        let start = segments[segments.len() - seg_count].1;
        let cand = &norm[start..tok_end];
        if seg_count > 1 && cand.len() > MAX_COLLAPSED_SEGMENT_BYTES {
            break;
        }
        if seg_count > MAX_COLLAPSED_LEET_SEGMENTS && !cand.bytes().all(|b| b.is_ascii_lowercase())
        {
            break;
        }
        out.push(cand);
    }
    if out.last().copied() != Some(tok) {
        out.push(tok);
    }
    out
}

pub(super) fn collect_boundary_right_prefixes<'a>(
    tok: &'a str,
    tok_start: usize,
    segments: &[(&'a str, usize, usize)],
    norm: &'a str,
) -> Vec<&'a str> {
    if segments.is_empty() {
        return vec![tok];
    }
    let mut out = Vec::with_capacity(segments.len() + 1);
    for seg_count in 1..=segments.len() {
        let end = segments[seg_count - 1].2;
        let cand = &norm[tok_start..end];
        if seg_count > 1 && cand.len() > MAX_COLLAPSED_SEGMENT_BYTES {
            break;
        }
        if seg_count > MAX_COLLAPSED_LEET_SEGMENTS && !cand.bytes().all(|b| b.is_ascii_lowercase())
        {
            break;
        }
        out.push(cand);
    }
    if out.last().copied() != Some(tok) {
        out.push(tok);
    }
    out
}

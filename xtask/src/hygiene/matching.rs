//! Hashed/plaintext vocabulary, lettered/numbered prefix, single-char run, and neutrality validation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::BuildHasher;

#[cfg(test)]
use super::budget::MAX_HASH_MEMO_ENTRIES;
use super::budget::{
    DigestCache, DigestMap, DigestSet, FastMap, FastSet, HashMemo, RatioWorkBudget,
    hex_to_sha256_bytes, try_sha256_bytes,
};
use super::encoded::{
    EncodedTokenClass, MAX_COLLAPSED_LEET_SEGMENTS, MAX_COLLAPSED_SEGMENT_BYTES,
    MAX_INTERNAL_BIGRAM_BYTES, MAX_INTERNAL_BIGRAM_SEGMENTS,
    MIN_ENCODED_BOUNDARY_BIGRAM_SIDE_BYTES, MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES,
    MIN_HIGH_ENTROPY_SEGMENT_BYTES, classify_high_entropy_tokens, collect_boundary_left_suffixes,
    collect_boundary_right_prefixes,
};
use super::lifetimes::{
    LifetimeTraversal, has_technical_compound_code_context, is_exempt_technical_compound,
    is_ordinary_backslash_escape, is_ordinary_html_single_letter_tag,
    is_ordinary_rust_single_letter_lifetime, skip_transparent_lifetime_operand,
};
use super::markup::{
    decode_obfuscated_encodings_checked, strip_html_markup_with_meta,
    strip_markdown_formatting_with_meta,
};
use super::normalize::{
    NormalizedHygieneText, SourceCharCase, canonical_hygiene_term, fold_digit_homoglyphs,
    fold_leetspeak_candidates, has_trailing_numbered_suffix, is_forbidden_bidi_control,
    is_lettered_prefix_case_b_separator, is_numbered_prefix_connector, is_numbered_prefix_ordinal,
    is_numeric_ordinal_1_to_9, is_roman_or_spelled_cardinal, is_spelled_ordinal_1_to_9,
    is_term_separator, normalize_decoded_for_hygiene_with_case,
    normalize_decoded_for_hygiene_with_case_and_meta, normalize_for_hygiene,
    precompute_token_case_segments,
};
use super::policy::{
    MAX_CANONICAL_TERM_BYTES, MAX_CANONICAL_TERM_SEGMENTS, TextHygienePolicy,
    contains_domain_suffix_checked, contains_reserved_internal_hostname,
};
use super::ratios::{
    contains_any_ratio_score_checked, contains_percentage_score_with_budget, extract_word_tokens,
};

/// Extract an alphabetic stem (`>= 3` ASCII lowercase letters) when `tok` ends with
/// `[v]?<1+ ASCII digits><optional single ASCII lowercase letter>` (e.g. `stem4`, `stem4o`, `stemv2`).
pub(super) fn strip_numeric_affix_stem(tok: &str) -> Option<&str> {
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
pub(super) const AUTHORSHIP_COMPOUND_SUFFIXES: [&str; 10] = [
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

pub(super) fn strip_authorship_suffix(tok: &str) -> Option<&str> {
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

pub(super) fn lookup_hashed_term_direct<S: BuildHasher>(
    tok: &str,
    hashes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    if memo.contains_hash(tok, hashes) {
        return true;
    }
    strip_authorship_suffix(tok).is_some_and(|stem| memo.contains_hash(stem, hashes))
}

pub(super) fn lookup_hashed_term_or_plural<S: BuildHasher>(
    tok: &str,
    hashes: &HashSet<[u8; 32], S>,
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

pub(super) fn lookup_hashed_term_or_plural_with_leet<S: BuildHasher>(
    tok: &str,
    hashes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    if lookup_hashed_term_or_plural(tok, hashes, memo) {
        return true;
    }
    for folded in fold_leetspeak_candidates(tok) {
        if lookup_hashed_term_or_plural(&folded, hashes, memo) {
            return true;
        }
    }
    false
}

/// Probe maximal contiguous ASCII-lowercase runs (`>= 3` bytes) inside a mixed alphanumeric
/// token that contains at least one ASCII digit, plus the version-letter stem when a run ends
/// with `'v'` immediately before an ASCII digit (`<term>v<digits><suffix>`).
pub(super) fn matches_digit_bounded_alpha_runs<S: BuildHasher>(
    unit: &str,
    hashes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    if !unit.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }
    for piece in unit.split_inclusive(|c: char| !c.is_ascii_lowercase()) {
        if memo.is_budget_exceeded() {
            return false;
        }
        let (run, followed_by_digit) = match piece.chars().next_back() {
            Some(last) if !last.is_ascii_lowercase() => (
                &piece[..piece.len() - last.len_utf8()],
                last.is_ascii_digit(),
            ),
            _ => (piece, false),
        };
        if run.len() >= 3 {
            if lookup_hashed_term_or_plural(run, hashes, memo) {
                return true;
            }
            if followed_by_digit
                && let Some(stem) = run.strip_suffix('v')
                && stem.len() >= 3
                && lookup_hashed_term_direct(stem, hashes, memo)
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn matches_hashed_term_unit<S: BuildHasher>(
    unit: &str,
    hashes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    if lookup_hashed_term_or_plural(unit, hashes, memo)
        || matches_digit_bounded_alpha_runs(unit, hashes, memo)
    {
        return true;
    }
    for folded in fold_leetspeak_candidates(unit) {
        if lookup_hashed_term_or_plural(&folded, hashes, memo)
            || matches_digit_bounded_alpha_runs(&folded, hashes, memo)
        {
            return true;
        }
    }
    false
}

/// Match SHA-256 hashed terms against normalized whole tokens and camelCase/PascalCase
/// sub-tokens (including `s`/`es` plurals and narrowly defined authorship suffixes),
/// separator-joined adjacent bi-grams (including leetspeak and trailing numeric-affix folding),
/// version/numeric-affixed stems (`<stem>[v]?<digits>[<ascii-letter>]`), and leetspeak-folded
/// mixed alphanumeric tokens. Single-character token runs are evaluated in a shared pass by
/// [`scan_single_char_runs`].
///
/// Intentional boundary: arbitrary fully lowercase alphabetic compound words and all-caps-to-
/// lowercase concatenations without a TitleCase boundary (outside the explicit authorship suffix
/// list, separator/case boundaries, or numeric affixes) are not substring-matched to avoid false
/// positives on ordinary technical vocabulary.
pub(super) fn bigram_allows_leet_or_affix(left: &str, right: &str) -> bool {
    let left_alpha = left.bytes().filter(u8::is_ascii_lowercase).count();
    let right_alpha = right.bytes().filter(u8::is_ascii_lowercase).count();
    left.len() >= 3 && right.len() >= 3 && (left_alpha >= 3 || right_alpha >= 3)
}

pub(super) fn lookup_bigram_hashed_term<S: BuildHasher>(
    left: &str,
    right: &str,
    probe: &mut String,
    hashes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    probe.clear();
    probe.push_str(left);
    probe.push(' ');
    probe.push_str(right);
    if lookup_hashed_term_or_plural(probe, hashes, memo) {
        return true;
    }
    if let Some(right_stem) = strip_numeric_affix_stem(right) {
        probe.clear();
        probe.push_str(left);
        probe.push(' ');
        probe.push_str(right_stem);
        if lookup_hashed_term_or_plural(probe, hashes, memo) {
            return true;
        }
    }
    let left_leet = fold_leetspeak_candidates(left);
    let right_leet = fold_leetspeak_candidates(right);
    if left_leet.is_empty() && right_leet.is_empty() {
        return false;
    }
    let mut left_cands: Vec<&str> = Vec::with_capacity(1 + left_leet.len());
    left_cands.push(left);
    left_cands.extend(left_leet.iter().map(String::as_str));
    let mut right_cands: Vec<&str> = Vec::with_capacity(1 + right_leet.len());
    right_cands.push(right);
    right_cands.extend(right_leet.iter().map(String::as_str));
    for (li, &l_cand) in left_cands.iter().enumerate() {
        for (ri, &r_cand) in right_cands.iter().enumerate() {
            if li == 0 && ri == 0 {
                continue;
            }
            if memo.is_budget_exceeded() {
                return false;
            }
            probe.clear();
            probe.push_str(l_cand);
            probe.push(' ');
            probe.push_str(r_cand);
            if lookup_hashed_term_or_plural(probe, hashes, memo) {
                return true;
            }
            if let Some(r_stem) = strip_numeric_affix_stem(r_cand) {
                probe.clear();
                probe.push_str(l_cand);
                probe.push(' ');
                probe.push_str(r_stem);
                if lookup_hashed_term_or_plural(probe, hashes, memo) {
                    return true;
                }
            }
        }
    }
    false
}

/// Evaluate intra-token camelCase/PascalCase case segments:
/// - For validated high-entropy base64/PEM payloads, edge tokens probe first/last case segments at
///   every length while interior segments probe pure-alphabetic single segments of at least
///   [`MIN_HIGH_ENTROPY_SEGMENT_BYTES`] bytes.
/// - For all ordinary tokens (including bare unframed alphanumeric identifiers of any length or
///   segment count), single segments at every length, adjacent pairs, bounded contiguous collapsed
///   windows up to [`MAX_COLLAPSED_SEGMENT_BYTES`] (skipping whole `tok`), and internal two-word
///   bigram splits within [`MAX_INTERNAL_BIGRAM_BYTES`] are evaluated under the shared cumulative
///   [`HashMemo`] work budget.
pub(super) fn scan_token_case_segments<S: BuildHasher>(
    segments: &[(&str, usize, usize)],
    norm: &str,
    encoded_class: EncodedTokenClass,
    probe: &mut String,
    hashes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    if encoded_class.is_encoded() {
        let probe_edges = encoded_class == EncodedTokenClass::EncodedEdge;
        let last_idx = segments.len().saturating_sub(1);
        for (seg_idx, &(s0, _, _)) in segments.iter().enumerate() {
            if memo.charge_cached_probes(1).is_err() {
                return false;
            }
            if probe_edges && (seg_idx == 0 || seg_idx == last_idx) {
                if matches_hashed_term_unit(s0, hashes, memo) {
                    return true;
                }
            } else if s0.len() >= MIN_HIGH_ENTROPY_SEGMENT_BYTES
                && s0.bytes().all(|b| b.is_ascii_lowercase())
                && lookup_hashed_term_or_plural(s0, hashes, memo)
            {
                return true;
            }
        }
        return false;
    }
    for (start, &(s0, start_byte, _)) in segments.iter().enumerate() {
        if memo.is_budget_exceeded() {
            return false;
        }
        if matches_hashed_term_unit(s0, hashes, memo) {
            return true;
        }
        for end in (start + 1)..segments.len() {
            if memo.is_budget_exceeded() {
                return false;
            }
            let end_byte = segments[end].2;
            let span = &norm[start_byte..end_byte];
            if end > start + 1 && span.len() > MAX_COLLAPSED_SEGMENT_BYTES {
                break;
            }
            let seg_span = end - start + 1;
            let span_is_alpha = span.bytes().all(|b| b.is_ascii_lowercase());
            if end == start + 1 {
                let s1 = segments[end].0;
                let matched = if s0.len() >= 3 && s1.len() >= 3 {
                    lookup_bigram_hashed_term(s0, s1, probe, hashes, memo)
                } else {
                    probe.clear();
                    probe.push_str(s0);
                    probe.push(' ');
                    probe.push_str(s1);
                    lookup_hashed_term_or_plural(probe, hashes, memo)
                };
                if matched {
                    return true;
                }
            } else if span.len() <= MAX_INTERNAL_BIGRAM_BYTES
                && seg_span <= MAX_INTERNAL_BIGRAM_SEGMENTS
            {
                for &(_, split_byte, _) in segments[start..=end].iter().skip(1) {
                    if memo.is_budget_exceeded() {
                        return false;
                    }
                    let left = &norm[start_byte..split_byte];
                    let right = &norm[split_byte..end_byte];
                    if left.len() < 2 || right.len() < 2 {
                        continue;
                    }
                    let matched = if bigram_allows_leet_or_affix(left, right) {
                        lookup_bigram_hashed_term(left, right, probe, hashes, memo)
                    } else if span_is_alpha || seg_span <= MAX_COLLAPSED_LEET_SEGMENTS {
                        probe.clear();
                        probe.push_str(left);
                        probe.push(' ');
                        probe.push_str(right);
                        lookup_hashed_term_or_plural(probe, hashes, memo)
                    } else {
                        false
                    };
                    if matched {
                        return true;
                    }
                }
            }
            let is_whole_token = start == 0 && end + 1 == segments.len();
            if !is_whole_token
                && (seg_span <= MAX_COLLAPSED_LEET_SEGMENTS || span_is_alpha)
                && matches_hashed_term_unit(span, hashes, memo)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
pub(super) fn contains_hashed_term(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    byte_case: &[SourceCharCase],
    hashes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    let normalized = NormalizedHygieneText {
        text: norm.to_owned(),
        byte_case: byte_case.to_vec(),
        byte_ascii_origin: vec![true; norm.len()],
        line_break_offsets: Vec::new(),
        stripped_markup_offsets: Vec::new(),
        preserved_generic_suffix_ends: Vec::new(),
    };
    let token_segments = precompute_token_case_segments(tokens, norm, byte_case);
    let token_high_entropy = classify_high_entropy_tokens(tokens, &token_segments, &normalized);
    contains_hashed_term_with_segments(
        tokens,
        &token_segments,
        &token_high_entropy,
        norm,
        hashes,
        memo,
    )
}

pub(super) const MAX_INLINE_SEG_SPLITS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum SegmentSplits {
    Empty,
    Inline {
        len: u8,
        offsets: [usize; MAX_INLINE_SEG_SPLITS],
    },
    Overflow(Vec<usize>),
}

impl SegmentSplits {
    pub(super) fn from_segments(tok_start: usize, segments: &[(&str, usize, usize)]) -> Self {
        let split_count = segments.len().saturating_sub(1);
        if split_count == 0 {
            return Self::Empty;
        }
        if split_count <= MAX_INLINE_SEG_SPLITS {
            let mut offsets = [0usize; MAX_INLINE_SEG_SPLITS];
            for (slot, &(_, seg_start, _)) in offsets.iter_mut().zip(segments.iter().skip(1)) {
                *slot = seg_start.saturating_sub(tok_start);
            }
            return Self::Inline {
                len: split_count as u8,
                offsets,
            };
        }
        Self::Overflow(
            segments
                .iter()
                .skip(1)
                .map(|&(_, seg_start, _)| seg_start.saturating_sub(tok_start))
                .collect(),
        )
    }
}

#[derive(Default)]
pub(super) struct HygieneViewCache {
    interner: FastMap<String, Vec<(EncodedTokenClass, SegmentSplits, usize)>>,
    shape_count: usize,
    term_clean_single: Vec<bool>,
    term_clean_pair: FastSet<(usize, usize)>,
    term_clean_triple: FastSet<(usize, usize, usize)>,
    lettered_clean_single: Vec<Vec<Vec<SourceCharCase>>>,
    lettered_single_entries: usize,
    lettered_clean_case_b_left: Vec<bool>,
    numbered_clean_single: Vec<bool>,
    numbered_clean_case_b_left: Vec<bool>,
    numbered_clean_pre_ordinal_right: Vec<bool>,
    single_char_clean_windows: FastSet<(u128, u8, u16, u16)>,
    single_char_clean_runs: FastSet<(u128, bool, bool, bool)>,
}

impl HygieneViewCache {
    fn push_shape_slot(&mut self) {
        self.term_clean_single.push(false);
        self.lettered_clean_single.push(Vec::new());
        self.lettered_clean_case_b_left.push(false);
        self.numbered_clean_single.push(false);
        self.numbered_clean_case_b_left.push(false);
        self.numbered_clean_pre_ordinal_right.push(false);
    }

    pub(super) fn intern_shapes(
        &mut self,
        tokens: &[(&str, usize, usize)],
        token_segments: &[Vec<(&str, usize, usize)>],
        token_high_entropy: &[EncodedTokenClass],
        max_entries: usize,
    ) -> Vec<Option<usize>> {
        let mut ids = Vec::with_capacity(tokens.len());
        for (idx, &(tok, tok_start, _)) in tokens.iter().enumerate() {
            let class = token_high_entropy[idx];
            let splits = SegmentSplits::from_segments(tok_start, &token_segments[idx]);
            let existing = self.interner.get(tok).and_then(|variants| {
                variants
                    .iter()
                    .find(|(c, s, _)| *c == class && *s == splits)
                    .map(|&(_, _, id)| id)
            });
            if let Some(id) = existing {
                ids.push(Some(id));
            } else if self.shape_count < max_entries {
                let next_id = self.shape_count;
                self.shape_count += 1;
                self.interner
                    .entry(tok.to_owned())
                    .or_default()
                    .push((class, splits, next_id));
                self.push_shape_slot();
                ids.push(Some(next_id));
            } else {
                ids.push(None);
            }
        }
        ids
    }
}

#[cfg(test)]
pub(super) fn intern_term_token_shapes(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    max_entries: usize,
) -> Vec<Option<usize>> {
    let mut cache = HygieneViewCache::default();
    cache.intern_shapes(tokens, token_segments, token_high_entropy, max_entries)
}

#[cfg(test)]
pub(super) fn contains_hashed_term_with_segments(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    norm: &str,
    hashes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    let mut cache = HygieneViewCache::default();
    let shape_ids =
        cache.intern_shapes(tokens, token_segments, token_high_entropy, memo.max_entries);
    contains_hashed_term_with_shapes(
        tokens,
        token_segments,
        token_high_entropy,
        &shape_ids,
        norm,
        hashes,
        &mut cache,
        memo,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares pre-interned token shape IDs, cross-view clean caches, and view slices across matching passes without extra wrapper allocation"
)]
pub(super) fn contains_hashed_term_with_shapes<S: BuildHasher>(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    shape_ids: &[Option<usize>],
    norm: &str,
    hashes: &HashSet<[u8; 32], S>,
    cache: &mut HygieneViewCache,
    memo: &mut HashMemo,
) -> bool {
    if hashes.is_empty() {
        return false;
    }
    let sep_after: Vec<bool> = tokens
        .iter()
        .enumerate()
        .map(|(idx, &(_, _, end))| {
            tokens.get(idx + 1).is_some_and(|&(_, next_start, _)| {
                norm[end..next_start].chars().all(is_term_separator)
            })
        })
        .collect();
    let clean_single = &mut cache.term_clean_single;
    let clean_pair = &mut cache.term_clean_pair;
    let clean_triple = &mut cache.term_clean_triple;
    let mut probe = String::with_capacity(32);
    for (idx, &(tok, _, tok_end)) in tokens.iter().enumerate() {
        if memo.is_budget_exceeded() {
            return false;
        }
        let left_class = token_high_entropy[idx];
        let left_high_entropy = left_class.is_encoded();
        let left_segs = &token_segments[idx];
        let single_shape = shape_ids[idx];
        if single_shape.is_some_and(|id| clean_single[id]) {
            if memo.charge_cached_probes(1).is_err() {
                return false;
            }
        } else {
            let matched_whole = if !left_high_entropy {
                matches_hashed_term_unit(tok, hashes, memo)
            } else {
                lookup_hashed_term_or_plural(tok, hashes, memo)
            };
            if matched_whole {
                return true;
            }
            if !left_segs.is_empty()
                && scan_token_case_segments(left_segs, norm, left_class, &mut probe, hashes, memo)
            {
                return true;
            }
            if !memo.is_budget_exceeded()
                && let Some(id) = single_shape
            {
                clean_single[id] = true;
            }
        }
        let sep_to_next = sep_after[idx];
        // Check whole-token bigrams, bounded multi-segment boundary bigrams/collapses, and
        // 2-/3-token collapsed probes across separator boundaries so mixed camelCase + space
        // forms (e.g. `AlPha Beta`, `myAlpha BeTaHelper`, `myAlPha BetaHelper`, `myBrAmBlE
        // BeTaHelper`, `myCo BaltHelper`, or `myCo Ba LtHelper`) match without quadratic work
        // over unsplit prose runs or high-entropy encoded payloads.
        if sep_to_next && let Some(&(next_tok, next_start, _)) = tokens.get(idx + 1) {
            let right_high_entropy = token_high_entropy[idx + 1].is_encoded();
            let mut left_suffixes: Option<Vec<&str>> = None;
            let pair_key = single_shape.zip(shape_ids[idx + 1]);
            if pair_key.is_some_and(|k| clean_pair.contains(&k)) {
                if memo.charge_cached_probes(1).is_err() {
                    return false;
                }
            } else {
                let intra_high_entropy = left_high_entropy && right_high_entropy;
                if lookup_bigram_hashed_term(tok, next_tok, &mut probe, hashes, memo) {
                    return true;
                }
                if !intra_high_entropy {
                    probe.clear();
                    probe.push_str(tok);
                    probe.push_str(next_tok);
                    let matched_concat = if !left_high_entropy && !right_high_entropy {
                        matches_hashed_term_unit(&probe, hashes, memo)
                    } else {
                        lookup_hashed_term_or_plural(&probe, hashes, memo)
                    };
                    if matched_concat {
                        return true;
                    }
                }
                let right_segs = &token_segments[idx + 1];
                if !left_high_entropy
                    && !right_high_entropy
                    && (!left_segs.is_empty() || !right_segs.is_empty())
                {
                    let last_left = left_segs.last().map_or(tok, |&(seg, _, _)| seg);
                    let first_right = right_segs.first().map_or(next_tok, |&(seg, _, _)| seg);
                    let left_slice = left_suffixes
                        .get_or_insert_with(|| {
                            collect_boundary_left_suffixes(tok, tok_end, left_segs, norm)
                        })
                        .as_slice();
                    let right_owned =
                        collect_boundary_right_prefixes(next_tok, next_start, right_segs, norm);
                    for &l_cand in left_slice {
                        for &r_cand in &right_owned {
                            if l_cand == tok && r_cand == next_tok {
                                continue;
                            }
                            if memo.is_budget_exceeded() {
                                return false;
                            }
                            let is_edge_or_whole_bigram = (l_cand == last_left || l_cand == tok)
                                && (r_cand == first_right || r_cand == next_tok);
                            if is_edge_or_whole_bigram
                                || l_cand.len().saturating_add(r_cand.len())
                                    <= MAX_INTERNAL_BIGRAM_BYTES
                            {
                                let matched = if bigram_allows_leet_or_affix(l_cand, r_cand) {
                                    lookup_bigram_hashed_term(
                                        l_cand, r_cand, &mut probe, hashes, memo,
                                    )
                                } else {
                                    probe.clear();
                                    probe.push_str(l_cand);
                                    probe.push(' ');
                                    probe.push_str(r_cand);
                                    lookup_hashed_term_or_plural(&probe, hashes, memo)
                                };
                                if matched {
                                    return true;
                                }
                            }
                            if l_cand.len().saturating_add(r_cand.len())
                                <= MAX_COLLAPSED_SEGMENT_BYTES
                                || (l_cand == last_left && r_cand == first_right)
                            {
                                probe.clear();
                                probe.push_str(l_cand);
                                probe.push_str(r_cand);
                                if matches_hashed_term_unit(&probe, hashes, memo) {
                                    return true;
                                }
                            }
                        }
                    }
                } else if left_high_entropy || right_high_entropy {
                    let right_class = token_high_entropy[idx + 1];
                    let left_cands = match left_class {
                        EncodedTokenClass::Normal => {
                            collect_boundary_left_suffixes(tok, tok_end, left_segs, norm)
                        }
                        EncodedTokenClass::PemInterior | EncodedTokenClass::EncodedEdge => {
                            vec![left_segs.last().map_or(tok, |&(seg, _, _)| seg)]
                        }
                    };
                    let right_cands = match right_class {
                        EncodedTokenClass::Normal => {
                            collect_boundary_right_prefixes(next_tok, next_start, right_segs, norm)
                        }
                        EncodedTokenClass::PemInterior | EncodedTokenClass::EncodedEdge => {
                            vec![right_segs.first().map_or(next_tok, |&(seg, _, _)| seg)]
                        }
                    };
                    for &l_cand in &left_cands {
                        if !l_cand.bytes().all(|b| b.is_ascii_lowercase()) {
                            continue;
                        }
                        for &r_cand in &right_cands {
                            if l_cand == tok && r_cand == next_tok {
                                continue;
                            }
                            if !r_cand.bytes().all(|b| b.is_ascii_lowercase()) {
                                continue;
                            }
                            if memo.is_budget_exceeded() {
                                return false;
                            }
                            let combined_len = l_cand.len().saturating_add(r_cand.len());
                            if l_cand.len() >= MIN_ENCODED_BOUNDARY_BIGRAM_SIDE_BYTES
                                && r_cand.len() >= MIN_ENCODED_BOUNDARY_BIGRAM_SIDE_BYTES
                                && combined_len <= MAX_INTERNAL_BIGRAM_BYTES
                                && lookup_bigram_hashed_term(
                                    l_cand, r_cand, &mut probe, hashes, memo,
                                )
                            {
                                return true;
                            }
                        }
                    }
                }
                if !memo.is_budget_exceeded()
                    && let Some(k) = pair_key
                    && clean_pair.len() < memo.max_entries
                {
                    clean_pair.insert(k);
                }
            }
            if sep_after[idx + 1]
                && let Some(&(third_tok, third_start, _)) = tokens.get(idx + 2)
            {
                let triple_key = pair_key
                    .zip(shape_ids[idx + 2])
                    .map(|((a, b), c)| (a, b, c));
                if triple_key.is_some_and(|k| clean_triple.contains(&k)) {
                    if memo.charge_cached_probes(1).is_err() {
                        return false;
                    }
                } else {
                    let third_high_entropy = token_high_entropy[idx + 2].is_encoded();
                    if !(left_high_entropy && right_high_entropy && third_high_entropy)
                        && tok
                            .len()
                            .saturating_add(next_tok.len())
                            .saturating_add(third_tok.len())
                            <= MAX_COLLAPSED_SEGMENT_BYTES
                    {
                        probe.clear();
                        probe.push_str(tok);
                        probe.push_str(next_tok);
                        probe.push_str(third_tok);
                        if matches_hashed_term_unit(&probe, hashes, memo) {
                            return true;
                        }
                    }
                    let third_segs = &token_segments[idx + 2];
                    let allow_boundary_3 = !left_high_entropy
                        && !third_high_entropy
                        && (!left_segs.is_empty() || !third_segs.is_empty());
                    if allow_boundary_3 {
                        let left_cands = left_suffixes.get_or_insert_with(|| {
                            collect_boundary_left_suffixes(tok, tok_end, left_segs, norm)
                        });
                        let third_prefixes = collect_boundary_right_prefixes(
                            third_tok,
                            third_start,
                            third_segs,
                            norm,
                        );
                        for &l_cand in left_cands.iter() {
                            for &r3_cand in &third_prefixes {
                                if l_cand == tok && r3_cand == third_tok {
                                    continue;
                                }
                                if l_cand
                                    .len()
                                    .saturating_add(next_tok.len())
                                    .saturating_add(r3_cand.len())
                                    > MAX_COLLAPSED_SEGMENT_BYTES
                                {
                                    continue;
                                }
                                if memo.is_budget_exceeded() {
                                    return false;
                                }
                                probe.clear();
                                probe.push_str(l_cand);
                                probe.push_str(next_tok);
                                probe.push_str(r3_cand);
                                if matches_hashed_term_unit(&probe, hashes, memo) {
                                    return true;
                                }
                            }
                        }
                    }
                    if !memo.is_budget_exceeded()
                        && let Some(k) = triple_key
                        && clean_triple.len() < memo.max_entries
                    {
                        clean_triple.insert(k);
                    }
                }
            }
        }
    }
    false
}

pub(super) fn numeric_suffix_digit_count(token: &str) -> Option<usize> {
    // Apply digit-letter homoglyph folding (`o` -> `0`, `l`/`i` -> `1`) to single-letter
    // homoglyphs (`o`, `l`) and mixed-digit operands (`1o`, `o0`) while leaving ordinary
    // alphabetic words (`oil`, `alpha`) and Roman numerals untouched.
    if !matches!(token, "o" | "l") && !token.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let normalized = fold_digit_homoglyphs(token);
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

pub(super) fn lookup_hashed_prefix_direct<S: BuildHasher>(
    tok: &str,
    prefixes: &HashMap<[u8; 32], usize, S>,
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

pub(super) fn lookup_hashed_prefix_or_plural<S: BuildHasher>(
    tok: &str,
    prefixes: &HashMap<[u8; 32], usize, S>,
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

pub(super) fn matches_concatenated_lettered_prefix<S: BuildHasher>(
    tok: &str,
    last_case: SourceCharCase,
    stem_all_upper: bool,
    prefixes: &HashSet<[u8; 32], S>,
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
        // fail closed, while plural-stem glued labels (`<prefix>s<l>` / `<prefix>es<l>`, including
        // leetspeak-folded stems) are still caught through the shared direct-lookup helper.
        let matches_plural_stem = |candidate: &str, memo: &mut HashMemo| -> bool {
            ["es", "s"].into_iter().any(|suffix| {
                candidate.strip_suffix(suffix).is_some_and(|singular| {
                    !singular.is_empty() && lookup_hashed_term_direct(singular, prefixes, memo)
                })
            })
        };
        if matches_plural_stem(stem, memo) {
            return true;
        }
        return fold_leetspeak_candidates(stem)
            .into_iter()
            .any(|folded| matches_plural_stem(&folded, memo));
    }
    lookup_hashed_term_or_plural_with_leet(stem, prefixes, memo)
}

/// Return `true` when `tok` is a lowercase ASCII-origin Rust numeric primitive type name
/// (`u8`..`u128`, `i8`..`i128`, `f32`, `f64`), preventing false positives on Rust signatures
/// such as `channel: &'a [u8]` or `channel: u32` while still rejecting uppercase qualifiers
/// (`channel U8`) and non-primitive `<letter><digits>` labels (`channel a1`, `channel b2`).
pub(super) fn is_ordinary_rust_numeric_primitive(
    normalized: &NormalizedHygieneText,
    tok: &str,
    tok_start: usize,
) -> bool {
    matches!(
        tok,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "f32"
            | "f64"
    ) && normalized.byte_case.get(tok_start) == Some(&SourceCharCase::KnownLower)
        && normalized.byte_ascii_origin.get(tok_start) == Some(&true)
}

/// Return `true` when `operand` is a single ASCII lowercase letter optionally followed by
/// one or more ASCII digits (e.g. `a`, `b`, `a1`, `b2`).
pub(super) fn is_single_letter_with_optional_digits(operand: &str) -> bool {
    let bytes = operand.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase) && bytes[1..].iter().all(u8::is_ascii_digit)
}

pub(super) fn matches_lettered_prefix_span<S: BuildHasher>(
    span: &str,
    start: usize,
    end: usize,
    byte_case: &[SourceCharCase],
    prefixes: &HashSet<[u8; 32], S>,
    memo: &mut HashMemo,
) -> bool {
    let digit_tail_len = span
        .as_bytes()
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let letter_end = end.saturating_sub(digit_tail_len);
    let letter_span = &span[..span.len() - digit_tail_len];
    let last_case = letter_end
        .checked_sub(1)
        .and_then(|pos| byte_case.get(pos).copied())
        .unwrap_or(SourceCharCase::Ambiguous);
    let stem_all_upper = letter_end
        .checked_sub(1)
        .and_then(|stem_end| byte_case.get(start..stem_end))
        .is_some_and(|slice| slice.iter().all(|&case| case == SourceCharCase::KnownUpper));
    matches_concatenated_lettered_prefix(letter_span, last_case, stem_all_upper, prefixes, memo)
}

#[cfg(test)]
pub(super) fn contains_hashed_lettered_prefix_with_segments(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    normalized: &NormalizedHygieneText,
    prefixes: &HashSet<[u8; 32]>,
    exemptions: &BTreeSet<Vec<String>>,
    memo: &mut HashMemo,
) -> bool {
    let mut cache = HygieneViewCache::default();
    let shape_ids =
        cache.intern_shapes(tokens, token_segments, token_high_entropy, memo.max_entries);
    contains_hashed_lettered_prefix_with_shapes(
        tokens,
        token_segments,
        token_high_entropy,
        &shape_ids,
        normalized,
        prefixes,
        exemptions,
        &mut cache,
        memo,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares pre-interned token shape IDs, cross-view clean caches, view slices, and technical compound exemptions without extra wrapper allocation"
)]
pub(super) fn contains_hashed_lettered_prefix_with_shapes<S: BuildHasher>(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    shape_ids: &[Option<usize>],
    normalized: &NormalizedHygieneText,
    prefixes: &HashSet<[u8; 32], S>,
    exemptions: &BTreeSet<Vec<String>>,
    cache: &mut HygieneViewCache,
    memo: &mut HashMemo,
) -> bool {
    let norm = normalized.text.as_str();
    let byte_case = normalized.byte_case.as_slice();
    if prefixes.is_empty() {
        return false;
    }
    for (idx, &(tok, start, end)) in tokens.iter().enumerate() {
        if memo.is_budget_exceeded() {
            return false;
        }
        let segments = &token_segments[idx];
        let token_class = token_high_entropy[idx];
        let single_shape = shape_ids[idx];
        let tok_cases = &byte_case[start..end];
        if single_shape.is_some_and(|id| {
            cache.lettered_clean_single[id]
                .iter()
                .any(|cases| cases.as_slice() == tok_cases)
        }) {
            if memo.charge_cached_probes(1).is_err() {
                return false;
            }
        } else {
            // Case A: concatenated `<prefix><letter>` or `<prefix>(s|es)<letter>` within a single token.
            if matches_lettered_prefix_span(tok, start, end, byte_case, prefixes, memo) {
                return true;
            }
            if token_class.is_encoded() {
                for &(seg, seg_start, seg_end) in segments {
                    if memo.charge_cached_probes(1).is_err() {
                        return false;
                    }
                    if seg.len() > MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES
                        && seg.bytes().all(|b| b.is_ascii_lowercase())
                        && matches_lettered_prefix_span(
                            seg, seg_start, seg_end, byte_case, prefixes, memo,
                        )
                    {
                        return true;
                    }
                }
            } else {
                for end_idx in 0..segments.len() {
                    if memo.charge_cached_probes(1).is_err() {
                        return false;
                    }
                    let end_is_single_letter =
                        is_single_letter_with_optional_digits(segments[end_idx].0);
                    let next_is_non_exempt_letter =
                        segments.get(end_idx + 1).is_some_and(|&(next_seg, _, _)| {
                            is_single_letter_with_optional_digits(next_seg)
                        });
                    if end_is_single_letter && !next_is_non_exempt_letter {
                        continue;
                    }
                    let span_end = segments[end_idx].2;
                    for start_idx in (0..=end_idx).rev() {
                        if memo.is_budget_exceeded() {
                            return false;
                        }
                        let span_start = segments[start_idx].1;
                        let span = &norm[span_start..span_end];
                        if span.len() > MAX_COLLAPSED_SEGMENT_BYTES {
                            break;
                        }
                        if memo.charge_cached_probes(1).is_err() {
                            return false;
                        }
                        let seg_span = end_idx - start_idx + 1;
                        if seg_span > MAX_COLLAPSED_LEET_SEGMENTS
                            && !span.bytes().all(|b| b.is_ascii_lowercase())
                        {
                            continue;
                        }
                        if !end_is_single_letter
                            && matches_lettered_prefix_span(
                                span, span_start, span_end, byte_case, prefixes, memo,
                            )
                        {
                            return true;
                        }
                        if next_is_non_exempt_letter
                            && lookup_hashed_term_or_plural_with_leet(span, prefixes, memo)
                        {
                            return true;
                        }
                    }
                }
            }
            if !memo.is_budget_exceeded()
                && let Some(id) = single_shape
                && cache.lettered_single_entries < memo.max_entries
            {
                cache.lettered_clean_single[id].push(tok_cases.to_vec());
                cache.lettered_single_entries += 1;
            }
        }
        // Case B: `<prefix>[s|es]?<sep>+<single ASCII lowercase letter>` across adjacent tokens
        // (looking through transparent lifetime annotations such as `<'a>`, `<'a, 'b>`, `'a`, and
        // `&'a`, and matching whole `tok` or any bounded trailing case-segment span against either
        // whole `next_tok` or its leading case segment, e.g. `myChanNel A` or `myChannel AHelper`,
        // while preserving configured complete technical type names in code context such as
        // `myChannels: &'a BTreeSet<String>` and ordinary paired single-letter HTML tags).
        let direct_target = tokens
            .get(idx + 1)
            .filter(|&&(_, next_start, _)| {
                norm[end..next_start]
                    .chars()
                    .all(is_lettered_prefix_case_b_separator)
            })
            .map(|_| idx + 1);
        let mut lifetime_exhausted = false;
        let lifetime_target = match skip_transparent_lifetime_operand(tokens, norm, idx, true) {
            LifetimeTraversal::Found(target_idx) => Some(target_idx),
            LifetimeTraversal::None => None,
            LifetimeTraversal::Exhausted => {
                lifetime_exhausted = true;
                None
            }
        };
        let mut candidate_targets: [(usize, bool, bool); 2] = [(0, false, false); 2];
        let mut candidate_count = 0usize;
        for target_idx in [direct_target, lifetime_target].into_iter().flatten() {
            let next_tok = tokens[target_idx].0;
            let next_is_letter_qualifier = is_single_letter_with_optional_digits(next_tok);
            let next_leading_exempt_candidate = !next_is_letter_qualifier
                && !token_high_entropy[target_idx].is_encoded()
                && token_segments.get(target_idx).is_some_and(|next_segs| {
                    next_segs.first().is_some_and(|&(first_seg, _, _)| {
                        is_single_letter_with_optional_digits(first_seg)
                    })
                });
            if next_is_letter_qualifier || next_leading_exempt_candidate {
                candidate_targets[candidate_count] = (
                    target_idx,
                    next_is_letter_qualifier,
                    next_leading_exempt_candidate,
                );
                candidate_count += 1;
            }
        }
        if candidate_count != 0 || lifetime_exhausted {
            let mut left_matches_prefix = false;
            if single_shape.is_some_and(|id| cache.lettered_clean_case_b_left[id]) {
                if memo.charge_cached_probes(1).is_err() {
                    return false;
                }
            } else {
                left_matches_prefix = lookup_hashed_term_or_plural_with_leet(tok, prefixes, memo);
                if !left_matches_prefix && !token_class.is_encoded() {
                    if let Some(&(last_seg, _, _)) = segments.last()
                        && lookup_hashed_term_or_plural_with_leet(last_seg, prefixes, memo)
                    {
                        left_matches_prefix = true;
                    }
                    if !left_matches_prefix {
                        for start_idx in (1..segments.len().saturating_sub(1)).rev() {
                            if memo.is_budget_exceeded() {
                                return false;
                            }
                            let span = &norm[segments[start_idx].1..end];
                            if span.len() > MAX_COLLAPSED_SEGMENT_BYTES {
                                break;
                            }
                            if lookup_hashed_term_or_plural_with_leet(span, prefixes, memo) {
                                left_matches_prefix = true;
                                break;
                            }
                        }
                    }
                }
                if memo.is_budget_exceeded() {
                    return false;
                }
                if !left_matches_prefix && let Some(id) = single_shape {
                    cache.lettered_clean_case_b_left[id] = true;
                }
            }
            if left_matches_prefix {
                if lifetime_exhausted {
                    return true;
                }
                for &(target_idx, next_is_letter_qualifier, next_leading_exempt_candidate) in
                    &candidate_targets[..candidate_count]
                {
                    let (next_tok, next_start, next_end) = tokens[target_idx];
                    let exempt_in_code_context = next_leading_exempt_candidate
                        && token_segments.get(target_idx).is_some_and(|next_segs| {
                            is_exempt_technical_compound(next_segs, exemptions)
                                && has_technical_compound_code_context(
                                    normalized, start, end, next_start, next_end, memo,
                                )
                        });
                    let exempt_single_letter = next_is_letter_qualifier
                        && (is_ordinary_rust_numeric_primitive(normalized, next_tok, next_start)
                            || is_ordinary_rust_single_letter_lifetime(
                                normalized, start, end, next_start, next_end, memo,
                            )
                            || is_ordinary_backslash_escape(
                                normalized, end, next_tok, next_start, next_end,
                            )
                            || is_ordinary_html_single_letter_tag(
                                normalized, start, end, next_tok, next_start, memo,
                            ));
                    if memo.is_budget_exceeded() {
                        return false;
                    }
                    if !exempt_in_code_context && !exempt_single_letter {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Strip a glued transparent numbering connector (`no`, `nr`, `num`, `number`) when followed
/// directly by a numeric or single-digit ordinal suffix (e.g. `no1`, `nr2`, `num01`, `number1`,
/// `no1st`).
fn strip_glued_numbered_connector(tok: &str) -> Option<&str> {
    for connector in ["number", "num", "no", "nr"] {
        if let Some(rest) = tok.strip_prefix(connector)
            && !rest.is_empty()
            && (numeric_suffix_digit_count(rest).is_some() || is_numeric_ordinal_1_to_9(rest))
        {
            return Some(rest);
        }
    }
    None
}

pub(super) fn matches_concatenated_numbered_prefix<S: BuildHasher>(
    tok: &str,
    prefixes: &HashMap<[u8; 32], usize, S>,
    memo: &mut HashMemo,
) -> bool {
    // Glued leading single-digit numeric ordinal before a prefix (e.g. `1stepoch`, `2ndlot`).
    if let Some((ord, rest)) = tok.split_at_checked(3)
        && is_numeric_ordinal_1_to_9(ord)
        && lookup_hashed_prefix_or_plural(rest, prefixes, memo)
            .is_some_and(|min_digits| min_digits <= 1)
    {
        return true;
    }
    let tok_without_ordinal = if tok.len() >= 3
        && tok
            .get(tok.len() - 3..)
            .is_some_and(is_numeric_ordinal_1_to_9)
    {
        &tok[..tok.len() - 2]
    } else {
        tok
    };
    let tok_without_letter = if tok_without_ordinal.len() == tok.len() {
        tok.strip_suffix(|c: char| c.is_ascii_lowercase())
            .filter(|stem| stem.as_bytes().last().is_some_and(u8::is_ascii_digit))
            .unwrap_or(tok)
    } else {
        tok_without_ordinal
    };
    let trailing_digits = tok_without_letter
        .as_bytes()
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if trailing_digits == 0 {
        return false;
    }
    let prefix_part = &tok_without_letter[..tok_without_letter.len() - trailing_digits];
    memo.get_prefix(prefix_part, prefixes)
        .or_else(|| {
            fold_leetspeak_candidates(prefix_part)
                .into_iter()
                .find_map(|c| memo.get_prefix(&c, prefixes))
        })
        .is_some_and(|min_digits| trailing_digits >= min_digits)
}

pub(super) fn is_algorithm_step_vocabulary(tok: &str) -> bool {
    let without_letter = tok
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .filter(|stem| stem.as_bytes().last().is_some_and(u8::is_ascii_digit))
        .unwrap_or(tok);
    let stem = without_letter.trim_end_matches(|c: char| c.is_ascii_digit());
    matches!(stem, "step" | "steps" | "round" | "rounds")
}

fn is_ascii_digits_in_len(tok: &str, min_len: usize, max_len: usize) -> bool {
    tok.len() >= min_len && tok.len() <= max_len && tok.bytes().all(|b| b.is_ascii_digit())
}

fn is_standards_planning_prose_word(tok: &str) -> bool {
    matches!(
        tok,
        "rollout"
            | "roadmap"
            | "milestone"
            | "milestones"
            | "sprint"
            | "sprints"
            | "backlog"
            | "delivery"
            | "deliverable"
            | "deploy"
            | "deployment"
            | "launch"
            | "ship"
            | "migration"
            | "cutover"
            | "plan"
            | "planning"
            | "release"
            | "merge"
            | "ticket"
            | "epic"
            | "issue"
            | "task"
            | "todo"
            | "review"
            | "audit"
            | "pr"
    )
}

fn is_algorithm_specification_term(tok: &str) -> bool {
    matches!(
        tok,
        "message"
            | "schedule"
            | "compression"
            | "expansion"
            | "padding"
            | "block"
            | "blocks"
            | "hash"
            | "digest"
            | "key"
            | "keys"
            | "derivation"
            | "signature"
            | "sign"
            | "verify"
            | "verification"
            | "encrypt"
            | "encryption"
            | "decrypt"
            | "decryption"
            | "encapsulate"
            | "decapsulate"
            | "permutation"
            | "sponge"
            | "absorb"
            | "squeeze"
            | "theta"
            | "rho"
            | "pi"
            | "chi"
            | "iota"
            | "mapping"
            | "customization"
            | "scalar"
            | "clamping"
            | "curve"
            | "field"
            | "modulus"
            | "polynomial"
            | "lattice"
            | "ntt"
            | "sampling"
            | "sample"
            | "encode"
            | "encoding"
            | "decode"
            | "decoding"
            | "bit"
            | "bits"
            | "byte"
            | "bytes"
            | "word"
            | "words"
            | "state"
            | "lane"
            | "lanes"
            | "constant"
            | "constants"
            | "function"
            | "subroutine"
            | "algorithm"
            | "output"
            | "input"
            | "nonce"
            | "salt"
            | "tag"
            | "seed"
            | "counter"
            | "mask"
            | "xor"
            | "add"
            | "multiply"
            | "reduce"
            | "reduction"
            | "shift"
            | "rotate"
            | "rotation"
            | "checksum"
            | "mac"
            | "hmac"
            | "hkdf"
            | "kdf"
            | "aead"
            | "handshake"
            | "frame"
            | "header"
            | "payload"
    )
}

fn clause_ended_between(
    normalized: &NormalizedHygieneText,
    prev_end: usize,
    next_start: usize,
) -> bool {
    normalized.has_line_break_in_range(prev_end, next_start)
        || normalized.text[prev_end..next_start]
            .bytes()
            .any(|b| matches!(b, b'.' | b',' | b';' | b')' | b']'))
}

/// Narrow citation-context exception: allow numbered algorithm step/round descriptions
/// immediately preceded on the same line by a well-formed standards citation
/// (`FIPS 180-4`, `FIPS 202`, `NIST SP 800-185`, `RFC 8032`, `IEEE 754`, `ISO/IEC 27001`, etc.)
/// with body-specific publication-number syntax, at most one structural citation keyword
/// (`section`/`sec`/`clause`/`appendix`/`algorithm`/`table`), and either a clean clause boundary
/// immediately after the step reference or a same-clause continuation containing algorithm
/// specification vocabulary without rollout/planning prose. Unrelated planning prefixes are never
/// exempted by citations.
pub(super) fn is_standards_citation_context(
    normalized: &NormalizedHygieneText,
    tokens: &[(&str, usize, usize)],
    idx: usize,
) -> bool {
    let Some(&(current_tok, current_start, current_end)) = tokens.get(idx) else {
        return false;
    };
    if !is_algorithm_step_vocabulary(current_tok) {
        return false;
    }
    let start = idx.saturating_sub(7);
    let window = &tokens[start..idx];
    let mut matched_preceding = false;
    for (pos, &(body, _, body_end)) in window.iter().enumerate() {
        if normalized.has_line_break_in_range(body_end, current_start) {
            continue;
        }
        let after_body = &window[pos + 1..];
        let rest = match (body, after_body) {
            ("nist", [("sp", _, _), (num, _, _), tail @ ..])
                if is_ascii_digits_in_len(num, 3, 4) =>
            {
                tail
            }
            ("fips", [(num, _, _), tail @ ..]) if is_ascii_digits_in_len(num, 1, 3) => tail,
            ("rfc", [(num, _, _), tail @ ..]) if is_ascii_digits_in_len(num, 1, 5) => tail,
            ("ieee", [(num, _, _), tail @ ..]) if is_ascii_digits_in_len(num, 3, 5) => tail,
            ("iso" | "iec", [(num, _, _), tail @ ..]) if is_ascii_digits_in_len(num, 1, 6) => tail,
            _ => continue,
        };
        let mut structural_count = 0usize;
        let tail_ok = rest.iter().all(|&(t, _, _)| {
            if t.bytes().all(|b| b.is_ascii_digit()) {
                true
            } else if matches!(
                t,
                "section" | "sec" | "clause" | "appendix" | "algorithm" | "table"
            ) {
                structural_count += 1;
                structural_count <= 1
            } else {
                false
            }
        });
        if tail_ok {
            matched_preceding = true;
            break;
        }
    }
    if !matched_preceding {
        return false;
    }
    let ref_idx = if has_trailing_numbered_suffix(current_tok) {
        idx
    } else if let Some(&(next_tok, next_start, _)) = tokens.get(idx + 1)
        && !normalized.has_line_break_in_range(current_end, next_start)
        && (numeric_suffix_digit_count(next_tok).is_some()
            || is_roman_or_spelled_cardinal(next_tok))
    {
        idx + 1
    } else {
        return false;
    };
    let Some(&(_, first_after_start, _)) = tokens.get(ref_idx + 1) else {
        return true;
    };
    if clause_ended_between(normalized, tokens[ref_idx].2, first_after_start) {
        return true;
    }
    let mut prev_end = tokens[ref_idx].2;
    let mut saw_spec_term = false;
    for &(tok, tok_start, tok_end) in tokens[ref_idx + 1..].iter().take(4) {
        if clause_ended_between(normalized, prev_end, tok_start) {
            break;
        }
        if is_standards_planning_prose_word(tok) {
            return false;
        }
        if is_algorithm_specification_term(tok) {
            saw_spec_term = true;
        }
        prev_end = tok_end;
    }
    saw_spec_term
}

#[cfg(test)]
pub(super) fn contains_hashed_numbered_prefix(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    byte_case: &[SourceCharCase],
    prefixes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> bool {
    let normalized = NormalizedHygieneText {
        text: norm.to_owned(),
        byte_case: byte_case.to_vec(),
        byte_ascii_origin: vec![true; norm.len()],
        line_break_offsets: Vec::new(),
        stripped_markup_offsets: Vec::new(),
        preserved_generic_suffix_ends: Vec::new(),
    };
    let token_segments = precompute_token_case_segments(tokens, norm, byte_case);
    let token_high_entropy = classify_high_entropy_tokens(tokens, &token_segments, &normalized);
    contains_hashed_numbered_prefix_with_segments(
        tokens,
        &token_segments,
        &token_high_entropy,
        &normalized,
        prefixes,
        &BTreeSet::new(),
        memo,
    )
}

#[cfg(test)]
pub(super) fn contains_hashed_numbered_prefix_with_segments(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    normalized: &NormalizedHygieneText,
    prefixes: &HashMap<[u8; 32], usize>,
    exemptions: &BTreeSet<Vec<String>>,
    memo: &mut HashMemo,
) -> bool {
    let mut cache = HygieneViewCache::default();
    let shape_ids =
        cache.intern_shapes(tokens, token_segments, token_high_entropy, memo.max_entries);
    contains_hashed_numbered_prefix_with_shapes(
        tokens,
        token_segments,
        token_high_entropy,
        &shape_ids,
        normalized,
        prefixes,
        exemptions,
        &mut cache,
        memo,
    )
}

/// Match configured numbered planning prefixes (both hashed and plaintext) across:
/// - concatenated forms (`<prefix><digits>[a-z]?`, `<prefix><1st..9th>`, `<1st..9th><prefix>`),
/// - camelCase/PascalCase segments (including connector segments `no`/`nr`/`num`/`number` and
///   pre-/post-prefix ordinals `1st`..`9th` and `first`..`ninth`),
/// - adjacent tokens with optional transparent numbering connectors (`#`, `no`, `no.`, `nr`,
///   `nr.`, `num`, `number`, glued `no1`/`nr2`/`num1`/`number1`) and lifetime annotations, and
/// - pre-prefix ordinals (`1st <prefix>`..`9th <prefix>`, `first <prefix>`..`ninth <prefix>`).
///
/// Configured complete technical type names (e.g. `VTable` via `v+table`) are preserved in code
/// context when matched only via their leading case segment, while standalone operands, glued
/// tokens, bare prose, and extended unconfigured compounds remain rejected.
///
/// Intentional prose boundary: standalone ordinal phrases such as `first <prefix> of` are rejected
/// whenever `<prefix>` is configured with `min_digits <= 1`, while hyphenated compound modifiers
/// immediately preceding a whitespace-separated prefix (e.g. `anchor-first commit`) stay accepted.
#[expect(
    clippy::too_many_arguments,
    reason = "shares pre-interned token shape IDs, cross-view clean caches, view slices, and technical compound exemptions without extra wrapper allocation"
)]
pub(super) fn contains_hashed_numbered_prefix_with_shapes<S: BuildHasher>(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    token_high_entropy: &[EncodedTokenClass],
    shape_ids: &[Option<usize>],
    normalized: &NormalizedHygieneText,
    prefixes: &HashMap<[u8; 32], usize, S>,
    exemptions: &BTreeSet<Vec<String>>,
    cache: &mut HygieneViewCache,
    memo: &mut HashMemo,
) -> bool {
    let norm = normalized.text.as_str();
    if prefixes.is_empty() {
        return false;
    }
    let is_possible_operand = |operand: &str| -> bool {
        numeric_suffix_digit_count(operand).is_some()
            || is_roman_or_spelled_cardinal(operand)
            || is_numbered_prefix_ordinal(operand)
            || strip_glued_numbered_connector(operand).is_some()
    };
    let next_matches_operand = |operand: &str, min_digits: usize| -> bool {
        if let Some(rest) = strip_glued_numbered_connector(operand) {
            return numeric_suffix_digit_count(rest)
                .is_some_and(|digit_len| digit_len >= min_digits)
                || (is_numeric_ordinal_1_to_9(rest) && min_digits <= 1);
        }
        numeric_suffix_digit_count(operand).is_some_and(|digit_len| digit_len >= min_digits)
            || is_roman_or_spelled_cardinal(operand)
            || (is_numbered_prefix_ordinal(operand) && min_digits <= 1)
    };
    let clean_single = &mut cache.numbered_clean_single;
    let clean_case_b_left = &mut cache.numbered_clean_case_b_left;
    let clean_pre_ordinal_right = &mut cache.numbered_clean_pre_ordinal_right;
    for (idx, &(tok, start, end)) in tokens.iter().enumerate() {
        if memo.is_budget_exceeded() {
            return false;
        }
        if is_standards_citation_context(normalized, tokens, idx) {
            continue;
        }
        let segments = &token_segments[idx];
        let token_class = token_high_entropy[idx];
        let single_shape = shape_ids[idx];
        if single_shape.is_some_and(|id| clean_single[id]) {
            if memo.charge_cached_probes(1).is_err() {
                return false;
            }
        } else {
            // Case A: concatenated `<prefix><digits>[a-z]?`, `<prefix><1st..9th>`, or
            // `<1st..9th><prefix>` within a single token.
            if matches_concatenated_numbered_prefix(tok, prefixes, memo) {
                return true;
            }
            if token_class.is_encoded() {
                for &(seg, _, _) in segments {
                    if memo.charge_cached_probes(1).is_err() {
                        return false;
                    }
                    if has_trailing_numbered_suffix(seg)
                        && seg.bytes().take_while(u8::is_ascii_lowercase).count()
                            >= MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES
                        && matches_concatenated_numbered_prefix(seg, prefixes, memo)
                    {
                        return true;
                    }
                }
            } else {
                let mut last_ordinal_idx: Option<usize> = None;
                for end_idx in 0..segments.len() {
                    if memo.charge_cached_probes(1).is_err() {
                        return false;
                    }
                    let span_end = segments[end_idx].2;
                    let has_window_prev_ordinal = last_ordinal_idx.is_some_and(|ord_idx| {
                        span_end.saturating_sub(segments[ord_idx + 1].1)
                            <= MAX_COLLAPSED_SEGMENT_BYTES
                    });
                    if is_numbered_prefix_ordinal(segments[end_idx].0) {
                        last_ordinal_idx = Some(end_idx);
                    }
                    let check_concat = has_trailing_numbered_suffix(segments[end_idx].0);
                    let next_operand = segments.get(end_idx + 1).and_then(|&(next_seg, _, _)| {
                        if is_possible_operand(next_seg) {
                            Some(next_seg)
                        } else if is_numbered_prefix_connector(next_seg) {
                            segments
                                .get(end_idx + 2)
                                .map(|&(after_conn, _, _)| after_conn)
                                .filter(|seg| is_possible_operand(seg))
                        } else {
                            None
                        }
                    });
                    if !check_concat && next_operand.is_none() && !has_window_prev_ordinal {
                        continue;
                    }
                    for start_idx in (0..=end_idx).rev() {
                        if memo.is_budget_exceeded() {
                            return false;
                        }
                        let span_start = segments[start_idx].1;
                        let span = &norm[span_start..span_end];
                        if span.len() > MAX_COLLAPSED_SEGMENT_BYTES {
                            break;
                        }
                        if memo.charge_cached_probes(1).is_err() {
                            return false;
                        }
                        let seg_span = end_idx - start_idx + 1;
                        let stem_has_digit = span
                            .trim_end_matches(|c: char| c.is_ascii_lowercase())
                            .trim_end_matches(|c: char| c.is_ascii_digit())
                            .bytes()
                            .any(|b| b.is_ascii_digit());
                        if seg_span > MAX_COLLAPSED_LEET_SEGMENTS && stem_has_digit {
                            continue;
                        }
                        if check_concat
                            && matches_concatenated_numbered_prefix(span, prefixes, memo)
                        {
                            return true;
                        }
                        let alpha_or_short = seg_span <= MAX_COLLAPSED_LEET_SEGMENTS
                            || span.bytes().all(|b| b.is_ascii_lowercase());
                        if let Some(next_seg) = next_operand
                            && alpha_or_short
                            && let Some(min_digits) =
                                lookup_hashed_prefix_or_plural(span, prefixes, memo)
                            && next_matches_operand(next_seg, min_digits)
                        {
                            return true;
                        }
                        if start_idx > 0
                            && is_numbered_prefix_ordinal(segments[start_idx - 1].0)
                            && alpha_or_short
                            && lookup_hashed_prefix_or_plural(span, prefixes, memo)
                                .is_some_and(|min_digits| min_digits <= 1)
                        {
                            return true;
                        }
                    }
                }
            }
            if !memo.is_budget_exceeded()
                && let Some(id) = single_shape
            {
                clean_single[id] = true;
            }
        }
        // Case B1: pre-prefix ordinal across adjacent tokens (`1st <prefix>`..`9th <prefix>`,
        // `first <prefix>`..`ninth <prefix>`), skipping hyphenated compound modifiers such as
        // `anchor-first commit`.
        if idx > 0 {
            let (prev_tok, prev_start, prev_end) = tokens[idx - 1];
            let between_prev = &norm[prev_end..start];
            if !between_prev.is_empty() && between_prev.chars().all(is_term_separator) {
                let prev_direct_ordinal = is_numbered_prefix_ordinal(prev_tok);
                let prev_seg_ordinal = !token_high_entropy[idx - 1].is_encoded()
                    && token_segments[idx - 1]
                        .last()
                        .is_some_and(|&(last_seg, _, _)| is_numbered_prefix_ordinal(last_seg));
                let hyphenated_compound_modifier = prev_direct_ordinal
                    && is_spelled_ordinal_1_to_9(prev_tok)
                    && idx >= 2
                    && &norm[tokens[idx - 2].2..prev_start] == "-"
                    && !between_prev.contains('-');
                if (prev_direct_ordinal || prev_seg_ordinal) && !hyphenated_compound_modifier {
                    if single_shape.is_some_and(|id| clean_pre_ordinal_right[id]) {
                        if memo.charge_cached_probes(1).is_err() {
                            return false;
                        }
                    } else {
                        if lookup_hashed_prefix_or_plural(tok, prefixes, memo)
                            .is_some_and(|min_digits| min_digits <= 1)
                        {
                            return true;
                        }
                        if !token_class.is_encoded() {
                            for seg_end_idx in 0..segments.len() {
                                if memo.is_budget_exceeded() {
                                    return false;
                                }
                                let span = &norm[start..segments[seg_end_idx].2];
                                if span.len() > MAX_COLLAPSED_SEGMENT_BYTES {
                                    break;
                                }
                                if lookup_hashed_prefix_or_plural(span, prefixes, memo)
                                    .is_some_and(|min_digits| min_digits <= 1)
                                {
                                    return true;
                                }
                            }
                        }
                        if let Some(id) = single_shape {
                            clean_pre_ordinal_right[id] = true;
                        }
                    }
                }
            }
        }
        // Case B2: `<prefix>[s]?<sep>+[connector<sep>+]<digits[a-z]? | roman | spelled cardinal |
        // ordinal>` across adjacent tokens (looking through transparent lifetime annotations such
        // as `<'a>`, `::<'a>`, `'a`, and `&'a`, transparent numbering connectors `no`/`nr`/`num`/
        // `number`, and matching whole `tok` or any bounded trailing case-segment span against
        // either whole `next_tok` or its leading case segment, while preserving configured
        // complete technical type names in code context such as `<prefix>: VTable`).
        let direct_target = tokens
            .get(idx + 1)
            .filter(|&&(_, next_start, _)| {
                let between = &norm[end..next_start];
                !between.is_empty() && between.chars().all(is_term_separator)
            })
            .map(|_| idx + 1);
        let mut lifetime_exhausted = false;
        let lifetime_target = match skip_transparent_lifetime_operand(tokens, norm, idx, false) {
            LifetimeTraversal::Found(target_idx) => Some(target_idx),
            LifetimeTraversal::None => None,
            LifetimeTraversal::Exhausted => {
                lifetime_exhausted = true;
                None
            }
        };
        let mut operand_targets: [(usize, &str, Option<&str>); 4] = [(0, "", None); 4];
        let mut operand_target_count = 0usize;
        let mut push_target = |target_idx: usize| {
            if operand_target_count >= operand_targets.len() {
                return;
            }
            let (next_tok, next_start, next_end) = tokens[target_idx];
            if target_idx == idx + 1
                && &norm[end..next_start] == "."
                && next_tok == "first"
                && (norm[next_end..].starts_with("()") || norm[next_end..].starts_with("_mut()"))
            {
                return;
            }
            let next_high_entropy = token_high_entropy[target_idx].is_encoded();
            let next_first_seg = if next_high_entropy {
                None
            } else {
                token_segments
                    .get(target_idx)
                    .and_then(|next_segs| next_segs.first())
                    .map(|&(first_seg, _, _)| first_seg)
            };
            if is_possible_operand(next_tok) || next_first_seg.is_some_and(is_possible_operand) {
                operand_targets[operand_target_count] = (target_idx, next_tok, next_first_seg);
                operand_target_count += 1;
            }
        };
        for target_idx in [direct_target, lifetime_target].into_iter().flatten() {
            push_target(target_idx);
            let (conn_tok, _, conn_end) = tokens[target_idx];
            if is_numbered_prefix_connector(conn_tok)
                && let Some(&(_, after_start, _)) = tokens.get(target_idx + 1)
            {
                let between_conn = &norm[conn_end..after_start];
                if !between_conn.is_empty() && between_conn.chars().all(is_term_separator) {
                    push_target(target_idx + 1);
                }
            }
        }
        if operand_target_count != 0 || lifetime_exhausted {
            if single_shape.is_some_and(|id| clean_case_b_left[id]) {
                if memo.charge_cached_probes(1).is_err() {
                    return false;
                }
                continue;
            }
            let matches_next_operand = |min_digits: usize, memo: &mut HashMemo| -> bool {
                if lifetime_exhausted {
                    return true;
                }
                for &(target_idx, next_tok, next_first_seg) in
                    &operand_targets[..operand_target_count]
                {
                    if next_matches_operand(next_tok, min_digits) {
                        return true;
                    }
                    if next_first_seg
                        .is_some_and(|first_seg| next_matches_operand(first_seg, min_digits))
                    {
                        let (_, next_start, next_end) = tokens[target_idx];
                        let exempt_in_code_context =
                            token_segments.get(target_idx).is_some_and(|next_segs| {
                                is_exempt_technical_compound(next_segs, exemptions)
                                    && has_technical_compound_code_context(
                                        normalized, start, end, next_start, next_end, memo,
                                    )
                            });
                        if memo.is_budget_exceeded() {
                            return false;
                        }
                        if !exempt_in_code_context {
                            return true;
                        }
                    }
                }
                false
            };
            let mut matched_any_prefix = false;
            if let Some(min_digits) = lookup_hashed_prefix_or_plural(tok, prefixes, memo) {
                matched_any_prefix = true;
                if matches_next_operand(min_digits, memo) {
                    return true;
                }
            }
            if !token_class.is_encoded() {
                if let Some(&(last_seg, _, _)) = segments.last()
                    && let Some(min_digits) =
                        lookup_hashed_prefix_or_plural(last_seg, prefixes, memo)
                {
                    matched_any_prefix = true;
                    if matches_next_operand(min_digits, memo) {
                        return true;
                    }
                }
                for start_idx in (1..segments.len().saturating_sub(1)).rev() {
                    if memo.is_budget_exceeded() {
                        return false;
                    }
                    let span = &norm[segments[start_idx].1..end];
                    if span.len() > MAX_COLLAPSED_SEGMENT_BYTES {
                        break;
                    }
                    if let Some(min_digits) = lookup_hashed_prefix_or_plural(span, prefixes, memo) {
                        matched_any_prefix = true;
                        if matches_next_operand(min_digits, memo) {
                            return true;
                        }
                    }
                }
            }
            if !matched_any_prefix
                && !memo.is_budget_exceeded()
                && let Some(id) = single_shape
            {
                clean_case_b_left[id] = true;
            }
        }
    }
    false
}

pub(super) struct SingleCharRunTargets<'a> {
    pub(super) term_hashes: &'a [[u8; 32]],
    pub(super) lettered_hashes: &'a [[u8; 32]],
    pub(super) numbered_hashes: &'a [([u8; 32], usize)],
}

impl SingleCharRunTargets<'_> {
    pub(super) fn check_digest(
        &self,
        digest: [u8; 32],
        want_terms: bool,
        want_lettered: bool,
        follower_digits: Option<usize>,
        follower_cardinal: bool,
    ) -> Result<bool, String> {
        if (want_terms && self.term_hashes.binary_search(&digest).is_ok())
            || (want_lettered && self.lettered_hashes.binary_search(&digest).is_ok())
        {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
        if (follower_digits.is_some() || follower_cardinal)
            && let Ok(pos) = self
                .numbered_hashes
                .binary_search_by_key(&digest, |&(h, _)| h)
        {
            if follower_cardinal
                || follower_digits.is_some_and(|d| d >= self.numbered_hashes[pos].1)
            {
                return Err("forbidden-transient-planning-label".to_owned());
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn check_candidate(
        &self,
        cand: &str,
        want_terms: bool,
        want_lettered: bool,
        follower_digits: Option<usize>,
        follower_cardinal: bool,
        memo: &mut HashMemo,
    ) -> Result<bool, String> {
        let check_direct = |unit: &str, memo: &mut HashMemo| -> Result<bool, String> {
            let mut saw_numbered = false;
            if let Some(digest) = memo.lookup_or_hash(unit) {
                saw_numbered |= self.check_digest(
                    digest,
                    want_terms,
                    want_lettered,
                    follower_digits,
                    follower_cardinal,
                )?;
            }
            if (want_terms || want_lettered)
                && let Some(stem) = strip_authorship_suffix(unit)
                && let Some(digest) = memo.lookup_or_hash(stem)
            {
                let _ = self.check_digest(digest, want_terms, want_lettered, None, false)?;
            }
            Ok(saw_numbered)
        };
        let mut saw_numbered = check_direct(cand, memo)?;
        for suffix in ["es", "s"] {
            if let Some(singular) = cand.strip_suffix(suffix)
                && !singular.is_empty()
            {
                saw_numbered |= check_direct(singular, memo)?;
            }
        }
        if want_terms
            && let Some(stem) = strip_numeric_affix_stem(cand)
            && let Some(digest) = memo.lookup_or_hash(stem)
            && self.term_hashes.binary_search(&digest).is_ok()
        {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
        Ok(saw_numbered)
    }
}

/// Shared single-character token-run pass across hashed terms, lettered prefixes, and numbered
/// prefixes so each bounded run (`2..=16` single-char tokens) is constructed and hashed once per
/// step across active rule families.
fn scan_single_char_runs_compiled(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    compiled: &CompiledHygieneHashes,
    cache: &mut HygieneViewCache,
    memo: &mut HashMemo,
) -> Result<(), String> {
    let check_terms = !compiled.sorted_terms.is_empty();
    let check_lettered = !compiled.sorted_lettered.is_empty();
    let check_numbered = !compiled.sorted_numbered.is_empty();
    let targets = SingleCharRunTargets {
        term_hashes: &compiled.sorted_terms,
        lettered_hashes: &compiled.sorted_lettered,
        numbered_hashes: &compiled.sorted_numbered,
    };
    let sep_ok = |pos: usize| -> bool {
        tokens.get(pos + 1).is_some_and(|&(_, next_start, _)| {
            let between = &norm[tokens[pos].2..next_start];
            !between.is_empty() && between.chars().all(is_term_separator)
        })
    };
    let follower_digits_of = |t: &str| -> Option<usize> {
        numeric_suffix_digit_count(t)
            .or_else(|| {
                strip_glued_numbered_connector(t).and_then(|rest| {
                    numeric_suffix_digit_count(rest)
                        .or_else(|| is_numeric_ordinal_1_to_9(rest).then_some(1))
                })
            })
            .or_else(|| is_numbered_prefix_ordinal(t).then_some(1))
    };
    let num_follower_at = |after_pos: usize| -> Option<usize> {
        if !sep_ok(after_pos) {
            return None;
        }
        let fi = after_pos + 1;
        if is_numbered_prefix_connector(tokens[fi].0) && sep_ok(fi) {
            Some(fi + 1)
        } else {
            Some(fi)
        }
    };
    const FLAG_SEP_OK: u8 = 1;
    const FLAG_LETTERED_AFTER: u8 = 2;
    const FLAG_NUM_FOLLOWER_AFTER: u8 = 4;
    let mut single_flags = vec![0u8; tokens.len()];
    for (i, &(tok, _, _)) in tokens.iter().enumerate() {
        if tok.len() != 1 {
            continue;
        }
        let mut f = 0u8;
        if sep_ok(i) {
            f |= FLAG_SEP_OK;
            let next_tok = tokens[i + 1].0;
            if check_lettered && next_tok.len() == 1 && next_tok.as_bytes()[0].is_ascii_lowercase()
            {
                f |= FLAG_LETTERED_AFTER;
            }
            if check_numbered
                && let Some(fi) = num_follower_at(i)
                && (follower_digits_of(tokens[fi].0).is_some()
                    || is_roman_or_spelled_cardinal(tokens[fi].0))
            {
                f |= FLAG_NUM_FOLLOWER_AFTER;
            }
        }
        single_flags[i] = f;
    }
    let clean_windows = &mut cache.single_char_clean_windows;
    let clean_runs = &mut cache.single_char_clean_runs;
    let mut joined = String::with_capacity(16);
    for (idx, &(tok, _, _)) in tokens.iter().enumerate() {
        if let Some(err) = memo.budget_error() {
            return Err(err);
        }
        if tok.len() != 1 {
            continue;
        }
        let pre_ordinal = check_numbered
            && idx > 0
            && is_numbered_prefix_ordinal(tokens[idx - 1].0)
            && sep_ok(idx - 1)
            && !(is_spelled_ordinal_1_to_9(tokens[idx - 1].0)
                && idx >= 2
                && &norm[tokens[idx - 2].2..tokens[idx - 1].1] == "-"
                && !norm[tokens[idx - 1].2..tokens[idx].1].contains('-'));
        let mut window_bytes = [0u8; 16];
        window_bytes[0] = tok.as_bytes()[0];
        let mut max_run_len: u8 = 1;
        let mut want_lettered_mask: u16 = 0;
        let mut want_numbered_mask: u16 = 0;
        for (offset, &(off_tok, _, _)) in tokens[idx + 1..].iter().take(15).enumerate() {
            let pos = idx + offset;
            if (single_flags[pos] & FLAG_SEP_OK) == 0 || off_tok.len() != 1 {
                break;
            }
            max_run_len += 1;
            window_bytes[offset + 1] = off_tok.as_bytes()[0];
            let next_flags = single_flags[pos + 1];
            if (next_flags & FLAG_LETTERED_AFTER) != 0 {
                want_lettered_mask |= 1u16 << offset;
            }
            if check_numbered && (pre_ordinal || (next_flags & FLAG_NUM_FOLLOWER_AFTER) != 0) {
                want_numbered_mask |= 1u16 << offset;
            }
        }
        if max_run_len < 2 {
            continue;
        }
        let window_key = (
            u128::from_le_bytes(window_bytes),
            max_run_len,
            want_lettered_mask,
            want_numbered_mask,
        );
        if clean_windows.contains(&window_key) {
            memo.charge_cached_probes(1)?;
            continue;
        }
        let window_hashes_before = memo.hash_ops;
        let mut window_saw_numbered = false;
        let mut key_bytes = [0u8; 16];
        key_bytes[0] = window_bytes[0];
        for offset in 0..usize::from(max_run_len - 1) {
            if let Some(err) = memo.budget_error() {
                return Err(err);
            }
            let pos = idx + offset;
            let run_len = offset + 2;
            key_bytes[offset + 1] = window_bytes[offset + 1];
            let num_follower_idx = if check_numbered {
                num_follower_at(pos + 1)
            } else {
                None
            };
            let want_terms = check_terms && run_len >= 3;
            let want_lettered = (want_lettered_mask & (1u16 << offset)) != 0;
            let follower_digits = if check_numbered {
                num_follower_idx
                    .and_then(|fi| follower_digits_of(tokens[fi].0))
                    .or_else(|| pre_ordinal.then_some(1))
            } else {
                None
            };
            let follower_cardinal = check_numbered
                && follower_digits.is_none()
                && num_follower_idx.is_some_and(|fi| is_roman_or_spelled_cardinal(tokens[fi].0));
            let want_numbered = follower_digits.is_some() || follower_cardinal;
            let cache_key = (
                u128::from_le_bytes(key_bytes),
                want_terms,
                want_lettered,
                want_numbered,
            );
            if clean_runs.contains(&cache_key) {
                memo.charge_cached_probes(1)?;
                continue;
            }
            joined.clear();
            for &b in &key_bytes[..run_len] {
                joined.push(char::from(b));
            }
            let hashes_before = memo.hash_ops;
            let mut saw_numbered = false;
            if want_terms || want_lettered || want_numbered {
                saw_numbered |= targets.check_candidate(
                    &joined,
                    want_terms,
                    want_lettered,
                    follower_digits,
                    follower_cardinal,
                    memo,
                )?;
                for folded in fold_leetspeak_candidates(&joined) {
                    if let Some(err) = memo.budget_error() {
                        return Err(err);
                    }
                    saw_numbered |= targets.check_candidate(
                        &folded,
                        want_terms,
                        want_lettered,
                        follower_digits,
                        follower_cardinal,
                        memo,
                    )?;
                }
            }
            if check_numbered
                && matches_concatenated_numbered_prefix(&joined, &compiled.numbered_hashes, memo)
            {
                return Err("forbidden-transient-planning-label".to_owned());
            }
            if let Some(err) = memo.budget_error() {
                return Err(err);
            }
            window_saw_numbered |= saw_numbered;
            if !saw_numbered
                && memo.hash_ops == hashes_before
                && clean_runs.len() < memo.max_entries
            {
                clean_runs.insert(cache_key);
            }
        }
        if !window_saw_numbered
            && memo.hash_ops == window_hashes_before
            && clean_windows.len() < memo.max_entries
        {
            clean_windows.insert(window_key);
        }
    }
    if let Some(err) = memo.budget_error() {
        return Err(err);
    }
    Ok(())
}

/// Maximum extra bytes a matching multi-segment candidate can have beyond the longest registered
/// canonical term for that segment count (`"es".len()` = 2 for plural stripping; authorship
/// compound suffixes only strip single-word all-lowercase stems without spaces).
pub(super) const MAX_MULTI_SEGMENT_SUFFIX_SLACK_BYTES: usize = 2;

/// Match 3+-segment plaintext terms folded into per-length SHA-256 sets over connected
/// separator/case-transition unit runs under the shared [`HashMemo`] work budget.
pub(super) fn contains_multi_segment_hashed_terms<S: BuildHasher>(
    tokens: &[(&str, usize, usize)],
    token_segments: &[Vec<(&str, usize, usize)>],
    norm: &str,
    multi_segment_hashes: &BTreeMap<usize, (HashSet<[u8; 32], S>, usize)>,
    memo: &mut HashMemo,
) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let mut runs: Vec<Vec<&str>> = Vec::new();
    let mut current_run: Vec<&str> = Vec::new();
    for (idx, &(tok, tok_start, _)) in tokens.iter().enumerate() {
        let connected = idx > 0
            && norm[tokens[idx - 1].2..tok_start]
                .chars()
                .all(is_term_separator);
        if !connected && !current_run.is_empty() {
            runs.push(std::mem::take(&mut current_run));
        }
        let segs = &token_segments[idx];
        if segs.is_empty() {
            current_run.push(tok);
        } else {
            current_run.extend(segs.iter().map(|&(seg, _, _)| seg));
        }
    }
    if !current_run.is_empty() {
        runs.push(current_run);
    }
    let mut probe = String::with_capacity(48);
    for (&seg_count, (hashes, max_term_bytes)) in multi_segment_hashes {
        if memo.charge_cached_probes(1).is_err() {
            return false;
        }
        let max_candidate_len = max_term_bytes.saturating_add(MAX_MULTI_SEGMENT_SUFFIX_SLACK_BYTES);
        for run in &runs {
            if run.len() < seg_count {
                continue;
            }
            for window in run.windows(seg_count) {
                let window_bytes = window
                    .iter()
                    .map(|unit| unit.len())
                    .fold(seg_count.saturating_sub(1), usize::saturating_add);
                if window_bytes > max_candidate_len {
                    if memo.charge_cached_probes(1).is_err() {
                        return false;
                    }
                    continue;
                }
                if memo.is_budget_exceeded() {
                    return false;
                }
                probe.clear();
                for (i, &unit) in window.iter().enumerate() {
                    if i > 0 {
                        probe.push(' ');
                    }
                    probe.push_str(unit);
                }
                if lookup_hashed_term_or_plural_with_leet(&probe, hashes, memo) {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) struct CompiledHygieneHashes {
    term_hashes: DigestSet,
    multi_segment_hashes: BTreeMap<usize, (DigestSet, usize)>,
    lettered_hashes: DigestSet,
    numbered_hashes: DigestMap<usize>,
    sorted_terms: Vec<[u8; 32]>,
    sorted_lettered: Vec<[u8; 32]>,
    sorted_numbered: Vec<([u8; 32], usize)>,
}

impl CompiledHygieneHashes {
    fn from_policy(policy: &TextHygienePolicy) -> Result<Self, String> {
        let mut term_hashes: DigestSet = policy
            .forbidden_term_sha256
            .iter()
            .filter_map(|h| hex_to_sha256_bytes(h))
            .collect();
        let mut multi_segment_hashes: BTreeMap<usize, (DigestSet, usize)> = BTreeMap::new();
        for term in &policy.forbidden_terms {
            let (canon, seg_count) = canonical_hygiene_term(term);
            if seg_count == 0 {
                continue;
            }
            if seg_count > MAX_CANONICAL_TERM_SEGMENTS || canon.len() > MAX_CANONICAL_TERM_BYTES {
                return Err("invalid-hygiene-rules".to_owned());
            }
            let digest = try_sha256_bytes(canon.as_bytes())
                .map_err(|_| "hygiene-rules-digest-failed".to_owned())?;
            if seg_count <= 2 {
                term_hashes.insert(digest);
            } else {
                let entry = multi_segment_hashes
                    .entry(seg_count)
                    .or_insert_with(|| (DigestSet::default(), 0));
                entry.0.insert(digest);
                entry.1 = entry.1.max(canon.len());
            }
        }
        let lettered_hashes: DigestSet = policy
            .lettered_prefix_sha256
            .iter()
            .filter_map(|h| hex_to_sha256_bytes(h))
            .collect();
        let mut numbered_hashes: DigestMap<usize> = policy
            .numbered_prefix_sha256
            .iter()
            .filter_map(|(h, &d)| hex_to_sha256_bytes(h).map(|b| (b, d)))
            .collect();
        for (prefix, min_digits) in &policy.numbered_prefixes {
            let norm_prefix = normalize_for_hygiene(prefix);
            let norm_prefix = norm_prefix.trim();
            if norm_prefix.is_empty() {
                continue;
            }
            if norm_prefix.len() > MAX_CANONICAL_TERM_BYTES {
                return Err("invalid-hygiene-rules".to_owned());
            }
            let prefix_digest = try_sha256_bytes(norm_prefix.as_bytes())
                .map_err(|_| "hygiene-rules-digest-failed".to_owned())?;
            numbered_hashes
                .entry(prefix_digest)
                .and_modify(|existing| *existing = (*existing).min(*min_digits))
                .or_insert(*min_digits);
        }
        let mut sorted_terms: Vec<[u8; 32]> = term_hashes.iter().copied().collect();
        sorted_terms.sort_unstable();
        let mut sorted_lettered: Vec<[u8; 32]> = lettered_hashes.iter().copied().collect();
        sorted_lettered.sort_unstable();
        let mut sorted_numbered: Vec<([u8; 32], usize)> =
            numbered_hashes.iter().map(|(&k, &v)| (k, v)).collect();
        sorted_numbered.sort_unstable_by_key(|&(k, _)| k);
        Ok(Self {
            term_hashes,
            multi_segment_hashes,
            lettered_hashes,
            numbered_hashes,
            sorted_terms,
            sorted_lettered,
            sorted_numbered,
        })
    }
}

#[cfg(test)]
pub(super) fn validate_normalized_public_neutrality(
    normalized: &NormalizedHygieneText,
    policy: &TextHygienePolicy,
    memo: &mut HashMemo,
    ratio_budget: &mut RatioWorkBudget,
) -> Result<(), String> {
    let mut compiled = None;
    let mut view_cache = HygieneViewCache::default();
    validate_normalized_public_neutrality_with_compiled(
        normalized,
        policy,
        &mut compiled,
        &mut view_cache,
        memo,
        ratio_budget,
    )
}

fn validate_normalized_public_neutrality_with_compiled(
    normalized: &NormalizedHygieneText,
    policy: &TextHygienePolicy,
    compiled_slot: &mut Option<CompiledHygieneHashes>,
    view_cache: &mut HygieneViewCache,
    memo: &mut HashMemo,
    ratio_budget: &mut RatioWorkBudget,
) -> Result<(), String> {
    let norm = normalized.text.as_str();
    let byte_case = normalized.byte_case.as_slice();
    for domain in &policy.forbidden_domains {
        if contains_domain_suffix_checked(norm, domain, memo)? {
            return Err("forbidden-internal-endpoint".to_owned());
        }
    }
    if !policy.ratio_denominators.is_empty() {
        if contains_any_ratio_score_checked(norm, &policy.ratio_denominators, ratio_budget)? {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
        if contains_percentage_score_with_budget(norm, ratio_budget)? {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
    }
    if !policy.forbidden_terms.is_empty()
        || !policy.numbered_prefixes.is_empty()
        || !policy.forbidden_term_sha256.is_empty()
        || !policy.lettered_prefix_sha256.is_empty()
        || !policy.numbered_prefix_sha256.is_empty()
    {
        let compiled = match compiled_slot {
            Some(compiled) => compiled,
            None => compiled_slot.insert(CompiledHygieneHashes::from_policy(policy)?),
        };
        let tokens = extract_word_tokens(norm);
        let token_segments = precompute_token_case_segments(&tokens, norm, byte_case);
        let token_high_entropy = classify_high_entropy_tokens(&tokens, &token_segments, normalized);
        let eligible_case_segments: usize = token_segments
            .iter()
            .zip(token_high_entropy.iter())
            .filter(|(_, class)| !class.is_encoded())
            .map(|(segs, _)| segs.len())
            .sum();
        let single_or_digit_tokens = tokens
            .iter()
            .zip(token_segments.iter())
            .zip(token_high_entropy.iter())
            .filter(|(((tok, _, _), segs), class)| {
                tok.len() == 1
                    || (!class.is_encoded()
                        && segs.is_empty()
                        && tok.bytes().any(|b| b.is_ascii_digit()))
            })
            .count();
        let eligible_segments = eligible_case_segments.saturating_add(single_or_digit_tokens);
        memo.record_view_workload(norm.len(), eligible_segments);
        let shape_ids = view_cache.intern_shapes(
            &tokens,
            &token_segments,
            &token_high_entropy,
            memo.max_entries,
        );
        if contains_hashed_term_with_shapes(
            &tokens,
            &token_segments,
            &token_high_entropy,
            &shape_ids,
            norm,
            &compiled.term_hashes,
            view_cache,
            memo,
        ) || (!compiled.multi_segment_hashes.is_empty()
            && contains_multi_segment_hashed_terms(
                &tokens,
                &token_segments,
                norm,
                &compiled.multi_segment_hashes,
                memo,
            ))
            || contains_hashed_lettered_prefix_with_shapes(
                &tokens,
                &token_segments,
                &token_high_entropy,
                &shape_ids,
                normalized,
                &compiled.lettered_hashes,
                &policy.technical_compound_exemptions,
                view_cache,
                memo,
            )
        {
            return Err("forbidden-public-neutrality-marker".to_owned());
        }
        if let Some(err) = memo.budget_error() {
            return Err(err);
        }
        if contains_hashed_numbered_prefix_with_shapes(
            &tokens,
            &token_segments,
            &token_high_entropy,
            &shape_ids,
            normalized,
            &compiled.numbered_hashes,
            &policy.technical_compound_exemptions,
            view_cache,
            memo,
        ) {
            return Err("forbidden-transient-planning-label".to_owned());
        }
        if let Some(err) = memo.budget_error() {
            return Err(err);
        }
        scan_single_char_runs_compiled(&tokens, norm, compiled, view_cache, memo)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn scan_single_char_runs(
    tokens: &[(&str, usize, usize)],
    norm: &str,
    term_hashes: &HashSet<[u8; 32]>,
    lettered_hashes: &HashSet<[u8; 32]>,
    numbered_hashes: &HashMap<[u8; 32], usize>,
    memo: &mut HashMemo,
) -> Result<(), String> {
    let mut sorted_terms: Vec<[u8; 32]> = term_hashes.iter().copied().collect();
    sorted_terms.sort_unstable();
    let mut sorted_lettered: Vec<[u8; 32]> = lettered_hashes.iter().copied().collect();
    sorted_lettered.sort_unstable();
    let mut sorted_numbered: Vec<([u8; 32], usize)> =
        numbered_hashes.iter().map(|(&k, &v)| (k, v)).collect();
    sorted_numbered.sort_unstable_by_key(|&(k, _)| k);
    let compiled = CompiledHygieneHashes {
        term_hashes: DigestSet::default(),
        multi_segment_hashes: BTreeMap::new(),
        lettered_hashes: DigestSet::default(),
        numbered_hashes: DigestMap::default(),
        sorted_terms,
        sorted_lettered,
        sorted_numbered,
    };
    let mut view_cache = HygieneViewCache::default();
    scan_single_char_runs_compiled(tokens, norm, &compiled, &mut view_cache, memo)
}

/// Validate public neutrality using a caller-supplied [`TextHygienePolicy`], enforcing a single
/// cumulative hash-work allowance across the raw, HTML-stripped, and Markdown-stripped views.
#[cfg(test)]
pub(crate) fn validate_public_neutrality_with_policy(
    content: &str,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    validate_public_neutrality_with_policy_counted(content, policy)
        .map(|_| ())
        .map_err(|(err, _)| err)
}

#[cfg(test)]
pub(super) fn validate_public_neutrality_with_policy_counted(
    content: &str,
    policy: &TextHygienePolicy,
) -> Result<usize, (String, usize)> {
    validate_public_neutrality_with_policy_and_limit(content, policy, None)
}

#[cfg(test)]
pub(super) fn validate_public_neutrality_with_policy_and_limit(
    content: &str,
    policy: &TextHygienePolicy,
    max_hash_ops_override: Option<usize>,
) -> Result<usize, (String, usize)> {
    validate_public_neutrality_with_policy_stats(content, policy, max_hash_ops_override)
        .map(|(hash_ops, _)| hash_ops)
        .map_err(|(err, hash_ops, _)| (err, hash_ops))
}

/// Reusable per-scan cache sharing compiled policy hash tables and a bounded read-through
/// SHA-256 digest cache across sibling files in a tree, patch, or history scan.
#[derive(Default)]
pub(super) struct TreeScanCache {
    pub(super) compiled: Option<CompiledHygieneHashes>,
    pub(super) digests: DigestCache,
}

fn contains_forbidden_bidi_control(text: &str) -> bool {
    !text.is_ascii() && text.chars().any(is_forbidden_bidi_control)
}

#[cfg(test)]
pub(super) fn validate_public_neutrality_with_policy_stats(
    content: &str,
    policy: &TextHygienePolicy,
    max_hash_ops_override: Option<usize>,
) -> Result<(usize, usize), (String, usize, usize)> {
    if contains_forbidden_bidi_control(content) {
        return Err(("forbidden-bidi-control".to_owned(), 0, 0));
    }
    let decoded = decode_obfuscated_encodings_checked(content).map_err(|e| (e, 0, 0))?;
    if contains_forbidden_bidi_control(&decoded) {
        return Err(("forbidden-bidi-control".to_owned(), 0, 0));
    }
    let norm = normalize_decoded_for_hygiene_with_case(&decoded);
    let mut memo = match max_hash_ops_override {
        Some(limit) => HashMemo::with_limits(MAX_HASH_MEMO_ENTRIES, limit),
        None => HashMemo::for_normalized_len(norm.text.len()),
    };
    let mut ratio_budget = RatioWorkBudget::for_normalized_len(norm.text.len());
    let mut compiled = None;
    let mut view_cache = HygieneViewCache::default();
    validate_normalized_public_neutrality_with_compiled(
        &norm,
        policy,
        &mut compiled,
        &mut view_cache,
        &mut memo,
        &mut ratio_budget,
    )
    .map_err(|e| (e, memo.hash_ops, memo.total_probes()))?;
    let (stripped, html_changed, _, html_meta) = strip_html_markup_with_meta(&decoded)
        .map_err(|e| (e, memo.hash_ops, memo.total_probes()))?;
    let (md_source, md_upstream_meta) = if html_changed {
        let stripped_decoded = decode_obfuscated_encodings_checked(&stripped)
            .map_err(|e| (e, memo.hash_ops, memo.total_probes()))?;
        if contains_forbidden_bidi_control(&stripped_decoded) {
            return Err((
                "forbidden-bidi-control".to_owned(),
                memo.hash_ops,
                memo.total_probes(),
            ));
        }
        let html_meta_opt = (stripped_decoded == stripped).then_some(&html_meta);
        let stripped_norm =
            normalize_decoded_for_hygiene_with_case_and_meta(&stripped_decoded, html_meta_opt);
        validate_normalized_public_neutrality_with_compiled(
            &stripped_norm,
            policy,
            &mut compiled,
            &mut view_cache,
            &mut memo,
            &mut ratio_budget,
        )
        .map_err(|e| (e, memo.hash_ops, memo.total_probes()))?;
        (stripped.as_str(), html_meta_opt)
    } else {
        (decoded.as_str(), None)
    };
    let (md_stripped, md_changed, md_meta) =
        strip_markdown_formatting_with_meta(md_source, md_upstream_meta);
    if md_changed {
        let md_decoded = decode_obfuscated_encodings_checked(&md_stripped)
            .map_err(|e| (e, memo.hash_ops, memo.total_probes()))?;
        if contains_forbidden_bidi_control(&md_decoded) {
            return Err((
                "forbidden-bidi-control".to_owned(),
                memo.hash_ops,
                memo.total_probes(),
            ));
        }
        let md_meta_opt = (md_decoded == md_stripped).then_some(&md_meta);
        let md_norm = normalize_decoded_for_hygiene_with_case_and_meta(&md_decoded, md_meta_opt);
        validate_normalized_public_neutrality_with_compiled(
            &md_norm,
            policy,
            &mut compiled,
            &mut view_cache,
            &mut memo,
            &mut ratio_budget,
        )
        .map_err(|e| (e, memo.hash_ops, memo.total_probes()))?;
    }
    Ok((memo.hash_ops, memo.total_probes()))
}

fn validate_text_neutrality_with_policy_impl(
    content: &str,
    policy: &TextHygienePolicy,
    mut cache: Option<&mut TreeScanCache>,
) -> Result<(), String> {
    let decoded = decode_obfuscated_encodings_checked(content)?;
    let norm = normalize_decoded_for_hygiene_with_case(&decoded);
    if contains_reserved_internal_hostname(&norm.text) {
        return Err("forbidden-internal-endpoint".to_owned());
    }
    let (stripped, html_changed, _, html_meta) = strip_html_markup_with_meta(&decoded)?;
    let (stripped_view, md_source, md_upstream_meta) = if html_changed {
        let stripped_decoded = decode_obfuscated_encodings_checked(&stripped)?;
        let html_meta_opt = (stripped_decoded == stripped).then_some(&html_meta);
        let stripped_norm =
            normalize_decoded_for_hygiene_with_case_and_meta(&stripped_decoded, html_meta_opt);
        if contains_reserved_internal_hostname(&stripped_norm.text) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
        let stripped_has_bidi = contains_forbidden_bidi_control(&stripped_decoded);
        (
            Some((stripped_norm, stripped_has_bidi)),
            stripped.as_str(),
            html_meta_opt,
        )
    } else {
        (None, decoded.as_str(), None)
    };
    let (md_stripped, md_changed, md_meta) =
        strip_markdown_formatting_with_meta(md_source, md_upstream_meta);
    let md_view = if md_changed {
        let md_decoded = decode_obfuscated_encodings_checked(&md_stripped)?;
        let md_meta_opt = (md_decoded == md_stripped).then_some(&md_meta);
        let md_norm = normalize_decoded_for_hygiene_with_case_and_meta(&md_decoded, md_meta_opt);
        if contains_reserved_internal_hostname(&md_norm.text) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
        let md_has_bidi = contains_forbidden_bidi_control(&md_decoded);
        Some((md_norm, md_has_bidi))
    } else {
        None
    };

    if contains_forbidden_bidi_control(content) || contains_forbidden_bidi_control(&decoded) {
        return Err("forbidden-bidi-control".to_owned());
    }
    let mut memo = HashMemo::for_normalized_len(norm.text.len());
    if let Some(tree_cache) = cache.as_deref_mut() {
        memo.shared_digests = Some(std::mem::take(&mut tree_cache.digests));
    }
    let mut ratio_budget = RatioWorkBudget::for_normalized_len(norm.text.len());
    let mut local_compiled = None;
    let compiled_slot = match cache.as_deref_mut() {
        Some(tree_cache) => &mut tree_cache.compiled,
        None => &mut local_compiled,
    };
    let mut view_cache = HygieneViewCache::default();
    let res = (|| {
        validate_normalized_public_neutrality_with_compiled(
            &norm,
            policy,
            compiled_slot,
            &mut view_cache,
            &mut memo,
            &mut ratio_budget,
        )?;
        if let Some((ref stripped_norm, stripped_has_bidi)) = stripped_view {
            if stripped_has_bidi {
                return Err("forbidden-bidi-control".to_owned());
            }
            validate_normalized_public_neutrality_with_compiled(
                stripped_norm,
                policy,
                compiled_slot,
                &mut view_cache,
                &mut memo,
                &mut ratio_budget,
            )?;
        }
        if let Some((ref md_norm, md_has_bidi)) = md_view {
            if md_has_bidi {
                return Err("forbidden-bidi-control".to_owned());
            }
            validate_normalized_public_neutrality_with_compiled(
                md_norm,
                policy,
                compiled_slot,
                &mut view_cache,
                &mut memo,
                &mut ratio_budget,
            )?;
        }
        Ok(())
    })();
    if let (Some(tree_cache), Some(digests)) = (cache, memo.shared_digests.take()) {
        tree_cache.digests = digests;
    }
    res
}

pub(super) fn validate_text_neutrality_with_policy_cached(
    content: &str,
    policy: &TextHygienePolicy,
    cache: &mut TreeScanCache,
) -> Result<(), String> {
    validate_text_neutrality_with_policy_impl(content, policy, Some(cache))
}

/// Validate arbitrary public text for internal endpoints and configured hygiene rules.
pub(crate) fn validate_text_neutrality_with_policy(
    content: &str,
    policy: &TextHygienePolicy,
) -> Result<(), String> {
    validate_text_neutrality_with_policy_impl(content, policy, None)
}

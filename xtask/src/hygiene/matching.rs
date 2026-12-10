//! Hashed/plaintext vocabulary, prefix, and public neutrality matching.

use std::collections::{HashMap, HashSet};

use super::budget::{HashMemo, hex_to_sha256_bytes};
use super::markup::{
    decode_obfuscated_encodings_checked, strip_html_markup, strip_markdown_formatting,
};
use super::normalize::{
    NormalizedHygieneText, SourceCharCase, contains_domain_suffix, fold_digit_homoglyphs,
    fold_leetspeak_candidates, is_forbidden_bidi_control, is_roman_or_spelled_cardinal,
    is_term_separator, is_word_char, left_boundary_ok, normalize_decoded_for_hygiene_with_case,
    normalize_for_hygiene, normalize_for_hygiene_with_case_checked, right_boundary_ok,
    validate_no_internal_endpoints,
};
use super::policy::TextHygienePolicy;
use super::ratios::{contains_percentage_score_checked, contains_ratio_score_checked};

/// Check whether normalized `text` contains `term` bounded by non-word Unicode characters,
/// treating spaces, hyphens, and underscores as equivalent separators between segments.
pub(super) fn contains_bounded_term(norm: &str, term: &str) -> bool {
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
pub(super) fn contains_numbered_prefix(norm: &str, prefix: &str, min_digits: usize) -> bool {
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

/// Extract contiguous Unicode word tokens with their byte spans from normalized text.
pub(super) fn extract_word_tokens(norm: &str) -> Vec<(&str, usize, usize)> {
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

pub(super) fn lookup_hashed_term_direct(
    tok: &str,
    hashes: &HashSet<[u8; 32]>,
    memo: &mut HashMemo,
) -> bool {
    if memo.contains_hash(tok, hashes) {
        return true;
    }
    strip_authorship_suffix(tok).is_some_and(|stem| memo.contains_hash(stem, hashes))
}

pub(super) fn lookup_hashed_term_or_plural(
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
pub(super) fn contains_hashed_term(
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

pub(super) fn numeric_suffix_digit_count(token: &str) -> Option<usize> {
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

pub(super) fn lookup_hashed_prefix_direct(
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

pub(super) fn lookup_hashed_prefix_or_plural(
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

pub(super) fn matches_concatenated_lettered_prefix(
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

pub(super) fn contains_hashed_lettered_prefix(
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

pub(super) fn matches_concatenated_numbered_prefix(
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

pub(super) fn is_algorithm_step_vocabulary(tok: &str) -> bool {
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
pub(super) fn is_standards_citation_context(tokens: &[(&str, usize, usize)], idx: usize) -> bool {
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

pub(super) fn contains_hashed_numbered_prefix(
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
pub(super) fn scan_single_char_runs(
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

pub(super) fn validate_normalized_public_neutrality(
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

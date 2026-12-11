//! Ratio and percentage score detection with counted-noun and context-window guards.

use std::collections::BTreeSet;

#[cfg(test)]
use super::budget::MAX_HASH_OPS_PER_SCAN;
use super::budget::RatioWorkBudget;
use super::normalize::{fold_digit_homoglyphs, is_word_char};

pub(super) fn is_core_score_context_word(tok: &str) -> bool {
    matches!(
        tok,
        "score"
            | "scores"
            | "scored"
            | "scoring"
            | "rating"
            | "ratings"
            | "rated"
            | "grade"
            | "grades"
            | "graded"
            | "rubric"
            | "points"
            | "pts"
            | "verdict"
            | "verdicts"
    )
}

/// Review, audit, quality, approval, and evaluation vocabulary that overrides counted-noun
/// tally exemptions (for example an assessment keyword adjacent to a numerator/denominator tally).
pub(super) fn is_review_assessment_score_context_word(tok: &str) -> bool {
    is_core_score_context_word(tok)
        || matches!(
            tok,
            "review"
                | "reviews"
                | "reviewed"
                | "reviewer"
                | "reviewers"
                | "audit"
                | "audits"
                | "audited"
                | "auditor"
                | "auditors"
                | "quality"
                | "health"
                | "approval"
                | "approve"
                | "approved"
                | "evaluation"
                | "evaluations"
                | "evaluated"
                | "assessment"
                | "assessments"
                | "assessed"
                | "readiness"
                | "consensus"
                | "confidence"
                | "overall"
                | "mark"
                | "marks"
        )
}

/// Outcome/status vocabulary (`pass`/`fail`/`result`/`status`) that triggers ratio detection
/// when the ratio is not immediately qualified by a counted tally noun (rejecting unqualified
/// outcome ratios while keeping explicit counted test/check tallies accepted).
pub(super) fn is_outcome_ratio_score_context_word(tok: &str) -> bool {
    matches!(
        tok,
        "pass"
            | "passes"
            | "passed"
            | "passing"
            | "fail"
            | "fails"
            | "failed"
            | "failing"
            | "result"
            | "results"
            | "status"
    )
}

pub(super) fn is_percentage_score_context_word(tok: &str) -> bool {
    is_core_score_context_word(tok)
        || matches!(
            tok,
            "review"
                | "reviews"
                | "reviewed"
                | "audit"
                | "audits"
                | "audited"
                | "quality"
                | "health"
                | "approval"
                | "approve"
                | "approved"
                | "evaluation"
                | "evaluations"
                | "evaluated"
                | "assessment"
                | "assessments"
                | "assessed"
                | "readiness"
                | "consensus"
                | "confidence"
        )
}

pub(super) fn is_counted_tally_noun(tok: &str) -> bool {
    matches!(
        tok,
        "test"
            | "tests"
            | "check"
            | "checks"
            | "assertion"
            | "assertions"
            | "case"
            | "cases"
            | "file"
            | "files"
            | "line"
            | "lines"
            | "byte"
            | "bytes"
            | "crate"
            | "crates"
            | "item"
            | "items"
            | "entry"
            | "entries"
            | "record"
            | "records"
            | "row"
            | "rows"
            | "shard"
            | "shards"
            | "job"
            | "jobs"
            | "step"
            | "steps"
            | "rule"
            | "rules"
            | "harness"
            | "harnesses"
            | "proof"
            | "proofs"
            | "mutant"
            | "mutants"
            | "vector"
            | "vectors"
            | "fixture"
            | "fixtures"
            | "suite"
            | "suites"
            | "spec"
            | "specs"
            | "page"
            | "pages"
            | "part"
            | "parts"
            | "chunk"
            | "chunks"
            | "block"
            | "blocks"
            | "batch"
            | "batches"
            | "commit"
            | "commits"
            | "node"
            | "nodes"
            | "target"
            | "targets"
            | "second"
            | "seconds"
            | "ms"
            | "millisecond"
            | "milliseconds"
            | "minute"
            | "minutes"
            | "hour"
            | "hours"
            | "day"
            | "days"
            | "request"
            | "requests"
            | "packet"
            | "packets"
            | "attempt"
            | "attempts"
            | "retry"
            | "retries"
    )
}

pub(super) fn is_tally_clause_boundary(ch: char) -> bool {
    matches!(ch, '|' | '[' | ']' | '(' | ')' | '.' | ';' | ',' | '\n')
}

pub(super) const MAX_RATIO_CONTEXT_BYTES: usize = 512;

pub(super) fn clamp_ratio_context_windows<'a>(
    left_before_num: &'a str,
    right_after_den: &'a str,
) -> (&'a str, &'a str) {
    let left_start = left_before_num.ceil_char_boundary(
        left_before_num
            .len()
            .saturating_sub(MAX_RATIO_CONTEXT_BYTES),
    );
    let right_end =
        right_after_den.floor_char_boundary(MAX_RATIO_CONTEXT_BYTES.min(right_after_den.len()));
    (
        &left_before_num[left_start..],
        &right_after_den[..right_end],
    )
}

pub(super) fn has_adjacent_counted_noun(
    left_before_num: &str,
    right_after_den: &str,
    budget: &mut RatioWorkBudget,
) -> Result<bool, String> {
    let (left_win, right_win) = clamp_ratio_context_windows(left_before_num, right_after_den);
    budget.charge()?;
    let right_clause = right_win
        .split(is_tally_clause_boundary)
        .next()
        .unwrap_or("");
    for tok in right_clause
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .take(2)
    {
        budget.charge()?;
        if is_counted_tally_noun(tok) {
            return Ok(true);
        }
    }
    let left_clause = left_win
        .rsplit(is_tally_clause_boundary)
        .next()
        .unwrap_or("");
    for tok in left_clause
        .split(|c: char| !is_word_char(c))
        .rev()
        .filter(|t| !t.is_empty())
        .take(2)
    {
        budget.charge()?;
        if is_counted_tally_noun(tok) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn is_standalone_bracketed_or_table_ratio(
    left_before_num: &str,
    right_after_den: &str,
    budget: &mut RatioWorkBudget,
) -> Result<bool, String> {
    let (left_win, right_win) = clamp_ratio_context_windows(left_before_num, right_after_den);
    budget.charge()?;
    let is_decor = |c: char| matches!(c, ' ' | '*' | '_' | '`' | '~');
    let left_trim = left_win.trim_end_matches(is_decor);
    let right_trim = right_win.trim_start_matches(is_decor);
    if !left_trim.chars().any(is_word_char) && !right_trim.chars().any(is_word_char) {
        return Ok(true);
    }
    if (left_trim.ends_with('[') && right_trim.starts_with(']'))
        || (left_trim.ends_with('(') && right_trim.starts_with(')'))
    {
        return Ok(true);
    }
    Ok(left_trim.ends_with('|') && right_trim.starts_with('|'))
}

pub(super) fn has_nearby_context_match_counted(
    left_before_num: &str,
    right_after_den: &str,
    budget: &mut RatioWorkBudget,
    predicate: fn(&str) -> bool,
) -> Result<bool, String> {
    let (left_win, right_win) = clamp_ratio_context_windows(left_before_num, right_after_den);
    for tok in left_win
        .split(|c: char| !is_word_char(c))
        .rev()
        .filter(|t| !t.is_empty())
        .take(12)
    {
        budget.charge()?;
        if predicate(tok) {
            return Ok(true);
        }
    }

    for tok in right_win
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .take(8)
    {
        budget.charge()?;
        if predicate(tok) {
            return Ok(true);
        }
    }

    Ok(false)
}

#[cfg(test)]
pub(super) fn has_nearby_score_context_counted(
    left_before_num: &str,
    right_after_den: &str,
    ops: &mut usize,
) -> Result<bool, String> {
    let mut budget = RatioWorkBudget::with_used_and_limit(*ops, MAX_HASH_OPS_PER_SCAN);
    let res = has_nearby_context_match_counted(
        left_before_num,
        right_after_den,
        &mut budget,
        is_core_score_context_word,
    );
    *ops = budget.used;
    res
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpelledCardinal {
    Zero,
    Unit(u32),
    Teen(u32),
    Ten(u32),
    Hundred,
}

fn spelled_score_cardinal_value(word: &str) -> Option<SpelledCardinal> {
    match word {
        "zero" => Some(SpelledCardinal::Zero),
        "one" => Some(SpelledCardinal::Unit(1)),
        "two" => Some(SpelledCardinal::Unit(2)),
        "three" => Some(SpelledCardinal::Unit(3)),
        "four" => Some(SpelledCardinal::Unit(4)),
        "five" => Some(SpelledCardinal::Unit(5)),
        "six" => Some(SpelledCardinal::Unit(6)),
        "seven" => Some(SpelledCardinal::Unit(7)),
        "eight" => Some(SpelledCardinal::Unit(8)),
        "nine" => Some(SpelledCardinal::Unit(9)),
        "ten" => Some(SpelledCardinal::Teen(10)),
        "eleven" => Some(SpelledCardinal::Teen(11)),
        "twelve" => Some(SpelledCardinal::Teen(12)),
        "thirteen" => Some(SpelledCardinal::Teen(13)),
        "fourteen" => Some(SpelledCardinal::Teen(14)),
        "fifteen" => Some(SpelledCardinal::Teen(15)),
        "sixteen" => Some(SpelledCardinal::Teen(16)),
        "seventeen" => Some(SpelledCardinal::Teen(17)),
        "eighteen" => Some(SpelledCardinal::Teen(18)),
        "nineteen" => Some(SpelledCardinal::Teen(19)),
        "twenty" => Some(SpelledCardinal::Ten(20)),
        "thirty" => Some(SpelledCardinal::Ten(30)),
        "forty" => Some(SpelledCardinal::Ten(40)),
        "fifty" => Some(SpelledCardinal::Ten(50)),
        "sixty" => Some(SpelledCardinal::Ten(60)),
        "seventy" => Some(SpelledCardinal::Ten(70)),
        "eighty" => Some(SpelledCardinal::Ten(80)),
        "ninety" => Some(SpelledCardinal::Ten(90)),
        "hundred" => Some(SpelledCardinal::Hundred),
        _ => None,
    }
}

pub(super) fn is_spelled_score_cardinal_word(word: &str) -> bool {
    spelled_score_cardinal_value(word).is_some()
}

fn is_ratio_connector_sep(ch: char) -> bool {
    matches!(ch, ' ' | '-' | '_')
}

fn next_ratio_word(text: &str, offset: usize) -> Option<(&str, usize)> {
    let tail = text.get(offset..)?;
    let sep_len: usize = tail
        .chars()
        .take_while(|&c| is_ratio_connector_sep(c))
        .map(char::len_utf8)
        .sum();
    let word_start = offset + sep_len;
    let word_tail = text.get(word_start..)?;
    let word_len: usize = word_tail
        .chars()
        .take_while(|&c| is_word_char(c))
        .map(char::len_utf8)
        .sum();
    if word_len == 0 {
        return None;
    }
    Some((
        &text[word_start..word_start + word_len],
        word_start + word_len,
    ))
}

/// Parse a leading spelled-out English cardinal denominator (`zero`..`nine hundred ninety-nine`,
/// including bare and article-prefixed century forms) using the canonical
/// [`is_spelled_score_cardinal_word`] vocabulary, returning `(numeric_value, consumed_byte_len)`.
pub(super) fn parse_spelled_score_denominator(rhs: &str) -> Option<(u32, usize)> {
    let (w0, end0) = next_ratio_word(rhs, 0)?;
    let (hundreds_base, after_hundreds) = if w0 == "a" {
        let (w1, end1) = next_ratio_word(rhs, end0)?;
        if spelled_score_cardinal_value(w1) == Some(SpelledCardinal::Hundred) {
            (100u32, end1)
        } else {
            return None;
        }
    } else {
        match spelled_score_cardinal_value(w0)? {
            SpelledCardinal::Zero => return Some((0, end0)),
            SpelledCardinal::Teen(v) => return Some((v, end0)),
            SpelledCardinal::Ten(t) => {
                if let Some((w1, end1)) = next_ratio_word(rhs, end0)
                    && let Some(SpelledCardinal::Unit(u)) = spelled_score_cardinal_value(w1)
                {
                    return Some((t + u, end1));
                }
                return Some((t, end0));
            }
            SpelledCardinal::Hundred => (100u32, end0),
            SpelledCardinal::Unit(u) => {
                if let Some((w1, end1)) = next_ratio_word(rhs, end0)
                    && spelled_score_cardinal_value(w1) == Some(SpelledCardinal::Hundred)
                {
                    (u * 100, end1)
                } else {
                    return Some((u, end0));
                }
            }
        }
    };

    let Some((rem_word, rem_end)) = next_ratio_word(rhs, after_hundreds) else {
        return Some((hundreds_base, after_hundreds));
    };
    let (next_w, next_end) = if rem_word == "and" {
        let Some(after_and) = next_ratio_word(rhs, rem_end) else {
            return Some((hundreds_base, after_hundreds));
        };
        after_and
    } else {
        (rem_word, rem_end)
    };
    match spelled_score_cardinal_value(next_w) {
        Some(SpelledCardinal::Unit(u)) => Some((hundreds_base + u, next_end)),
        Some(SpelledCardinal::Teen(v)) => Some((hundreds_base + v, next_end)),
        Some(SpelledCardinal::Ten(t)) => {
            if let Some((w2, end2)) = next_ratio_word(rhs, next_end)
                && let Some(SpelledCardinal::Unit(u)) = spelled_score_cardinal_value(w2)
            {
                Some((hundreds_base + t + u, end2))
            } else {
                Some((hundreds_base + t, next_end))
            }
        }
        _ => Some((hundreds_base, after_hundreds)),
    }
}

pub(super) fn is_spelled_score_numerator(lhs: &str) -> Option<usize> {
    let mut end = lhs.len();
    let mut matched = 0usize;
    let mut cursor = lhs;
    for _ in 0..3 {
        let trimmed = cursor.trim_end_matches(is_ratio_connector_sep);
        let word_len: usize = trimmed
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        if word_len == 0 {
            break;
        }
        let start = trimmed.len() - word_len;
        let word = &trimmed[start..];
        if !is_spelled_score_cardinal_word(word) {
            break;
        }
        end = start;
        cursor = &trimmed[..start];
        matched += 1;
    }
    if matched > 0 { Some(end) } else { None }
}

fn is_interposed_score_unit(word: &str) -> bool {
    matches!(word, "pt" | "pts" | "point" | "points" | "mark" | "marks")
}

fn is_numeric_ratio_numerator(word: &str) -> bool {
    let folded = fold_digit_homoglyphs(word);
    (1..=4).contains(&folded.len()) && folded.bytes().all(|b| b.is_ascii_digit())
}

fn strip_glued_score_unit(word: &str) -> Option<&str> {
    for unit in ["points", "point", "marks", "mark", "pts", "pt"] {
        if let Some(stem) = word.strip_suffix(unit)
            && stem.bytes().any(|b| b.is_ascii_digit())
            && is_numeric_ratio_numerator(stem)
        {
            return Some(stem);
        }
    }
    None
}

/// Parse a trailing ratio numerator from `lhs`, optionally allowing at most one intervening
/// score unit (`pt`, `pts`, `point`, `points`, `mark`, `marks`, with optional trailing `.` on
/// `pt.`/`pts.`) separated by connector whitespace/punctuation or glued directly onto a numeric
/// numerator (e.g. `95 pts`, `95 points`, `95pts`, `ninety-five marks`). Returns
/// `(ctx_lhs_end, has_interposed_unit)`.
fn parse_ratio_numerator(lhs: &str) -> Option<(usize, bool)> {
    let effective_lhs = lhs
        .strip_suffix('.')
        .filter(|s| s.ends_with("pt") || s.ends_with("pts"))
        .unwrap_or(lhs);
    let num_word_len: usize = effective_lhs
        .chars()
        .rev()
        .take_while(|&c| is_word_char(c))
        .map(char::len_utf8)
        .sum();
    let num_start = effective_lhs.len() - num_word_len;
    let raw_word = &effective_lhs[num_start..];
    if effective_lhs.len() == lhs.len() && is_numeric_ratio_numerator(raw_word) {
        return Some((num_start, false));
    }
    if strip_glued_score_unit(raw_word).is_some() {
        return Some((num_start, true));
    }
    if is_interposed_score_unit(raw_word) {
        let before_unit = effective_lhs[..num_start].trim_end_matches(is_ratio_connector_sep);
        let prev_len: usize = before_unit
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let prev_start = before_unit.len() - prev_len;
        if is_numeric_ratio_numerator(&before_unit[prev_start..]) {
            return Some((prev_start, true));
        }
        if let Some(spelled_start) = is_spelled_score_numerator(before_unit) {
            return Some((spelled_start, true));
        }
        return None;
    }
    if effective_lhs.len() == lhs.len() {
        is_spelled_score_numerator(lhs).map(|start| (start, false))
    } else {
        None
    }
}

/// Return `true` when `tail` immediately following a denominator in an `on a <den>...` phrase
/// completes a scale expression (`-point scale`, `point scale`, `points scale`, `pt scale`,
/// `pts scale`, or `scale`).
fn has_trailing_scale_phrase(tail: &str) -> bool {
    let Some((w0, end0)) = next_ratio_word(tail, 0) else {
        return false;
    };
    if w0 == "scale" {
        return true;
    }
    matches!(w0, "pt" | "pts" | "point" | "points")
        && next_ratio_word(tail, end0).is_some_and(|(w1, _)| w1 == "scale")
}

/// Extract the denominator slice from a `0 to <den>`, `1 to <den>`, `0-<den>`, or `1-<den>`
/// scale range starting at `start` inside `text`.
fn extract_scale_range_rhs(text: &str, start: usize) -> Option<&str> {
    let (low, after_low) = next_ratio_word(text, start)?;
    if !matches!(low, "0" | "1" | "zero" | "one") {
        return None;
    }
    if let Some(("to", after_to)) = next_ratio_word(text, after_low) {
        return Some(text[after_to..].trim_start_matches(is_ratio_connector_sep));
    }
    let sep_tail = text[after_low..].trim_start_matches(' ');
    if let Some(after_hyphen) = sep_tail.strip_prefix('-') {
        return Some(after_hyphen.trim_start_matches(is_ratio_connector_sep));
    }
    None
}

/// Check whether normalized `text` contains a score-like `<numerator><connector><denominator>`
/// ratio for any configured denominator over bounded context windows per connector occurrence,
/// supporting symbolic separators (`/`, `:`, `÷`), space/hyphen/underscore-normalized word
/// connectors (`of`, `out of`, parenthetical `(out of ...)` / `[out of ...]`, `per`, `over`,
/// `on a <den>-point scale`, `on a scale of [0|1 to] <den>`), at most one intervening score unit
/// (`pt`/`pts`/`point`/`points`/`mark`/`marks`), digit-letter homoglyphs (`o` -> `0`,
/// `l`/`i` -> `1`), spelled-out cardinal numerators, and spelled-out cardinal denominators parsed
/// to numeric values.
/// Matches core score/rating/grade/verdict and review/audit/quality/health/approval/assessment
/// vocabulary unconditionally (even alongside counted tally nouns),
/// while outcome/status vocabulary (`pass`/`fail`/`result`/`status`) and standalone, bracketed,
/// or table-cell ratios apply when not immediately qualified by an explicit counted tally noun
/// (`tests`, `checks`, `files`, `assertions`, `seconds`, `requests`, etc.), while excluding
/// chained dates and timestamps.
pub(super) fn contains_any_ratio_score_checked(
    norm: &str,
    denominators: &BTreeSet<u32>,
    budget: &mut RatioWorkBudget,
) -> Result<bool, String> {
    if denominators.is_empty() {
        return Ok(false);
    }
    let mut check_pair = |lhs_raw: &str,
                          rhs_raw: &str,
                          chained_sep: Option<&str>,
                          closing_delim: Option<char>,
                          require_scale_suffix: bool,
                          force_scale_context: bool|
     -> Result<bool, String> {
        budget.charge()?;
        let lhs = lhs_raw.trim_end_matches(' ');
        let rhs = rhs_raw.trim_start_matches(' ');
        let den_word_len: usize = rhs
            .chars()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let den_tok = fold_digit_homoglyphs(&rhs[..den_word_len]);
        let numeric_den_matched = !den_tok.is_empty()
            && (!den_tok.starts_with('0') || den_tok == "0")
            && den_tok
                .parse::<u32>()
                .ok()
                .is_some_and(|val| denominators.contains(&val));
        let den_consumed_len = if numeric_den_matched {
            den_word_len
        } else if let Some((spelled_val, consumed)) = parse_spelled_score_denominator(rhs)
            && denominators.contains(&spelled_val)
        {
            consumed
        } else {
            return Ok(false);
        };
        let Some((ctx_lhs_end, has_interposed_unit)) = parse_ratio_numerator(lhs) else {
            return Ok(false);
        };
        let mut right_after_den = &rhs[den_consumed_len..];
        if require_scale_suffix && !has_trailing_scale_phrase(right_after_den) {
            return Ok(false);
        }
        if let Some(close) = closing_delim {
            let trimmed = right_after_den.trim_start_matches(' ');
            if let Some(after_close) = trimmed.strip_prefix(close) {
                right_after_den = after_close;
            }
        }
        let (left_ctx, right_ctx) =
            clamp_ratio_context_windows(&lhs[..ctx_lhs_end], right_after_den);
        if let Some(sep) = chained_sep
            && (left_ctx.trim_end_matches(' ').ends_with(sep)
                || right_ctx.trim_start_matches(' ').starts_with(sep))
        {
            return Ok(false);
        }
        if has_interposed_unit
            || force_scale_context
            || has_nearby_context_match_counted(
                left_ctx,
                right_ctx,
                budget,
                is_review_assessment_score_context_word,
            )?
        {
            return Ok(true);
        }
        if has_adjacent_counted_noun(left_ctx, right_ctx, budget)? {
            return Ok(false);
        }
        if has_nearby_context_match_counted(
            left_ctx,
            right_ctx,
            budget,
            is_outcome_ratio_score_context_word,
        )? {
            return Ok(true);
        }
        is_standalone_bracketed_or_table_ratio(left_ctx, right_ctx, budget)
    };
    for sep in ["/", ":", "\u{00F7}"] {
        let chained = (sep == "/" || sep == ":").then_some(sep);
        for (sep_idx, _) in norm.match_indices(sep) {
            if check_pair(
                &norm[..sep_idx],
                &norm[sep_idx + sep.len()..],
                chained,
                None,
                false,
                false,
            )? {
                return Ok(true);
            }
        }
    }
    for (of_idx, _) in norm.match_indices("of") {
        let before = &norm[..of_idx];
        let after = &norm[of_idx + "of".len()..];
        if before
            .chars()
            .next_back()
            .is_some_and(is_ratio_connector_sep)
            && after.chars().next().is_some_and(is_ratio_connector_sep)
        {
            let trimmed = before.trim_end_matches(is_ratio_connector_sep);
            let (lhs, closing_delim) = if let Some(before_out) = trimmed.strip_suffix("out") {
                let before_out_sep = before_out.trim_end_matches(is_ratio_connector_sep);
                let has_sep_before_out = before_out_sep.len() < before_out.len();
                if let Some(before_paren) = before_out_sep.strip_suffix('(') {
                    (
                        before_paren.trim_end_matches(is_ratio_connector_sep),
                        Some(')'),
                    )
                } else if let Some(before_bracket) = before_out_sep.strip_suffix('[') {
                    (
                        before_bracket.trim_end_matches(is_ratio_connector_sep),
                        Some(']'),
                    )
                } else if before_out.is_empty() || has_sep_before_out {
                    (before_out_sep, None)
                } else {
                    (trimmed, None)
                }
            } else {
                (trimmed, None)
            };
            let rhs = after.trim_start_matches(is_ratio_connector_sep);
            if check_pair(lhs, rhs, None, closing_delim, false, false)? {
                return Ok(true);
            }
        }
    }
    for word in ["per", "over"] {
        for (word_idx, _) in norm.match_indices(word) {
            let before = &norm[..word_idx];
            let after = &norm[word_idx + word.len()..];
            if before
                .chars()
                .next_back()
                .is_some_and(is_ratio_connector_sep)
                && after.chars().next().is_some_and(is_ratio_connector_sep)
            {
                let lhs = before.trim_end_matches(is_ratio_connector_sep);
                let rhs = after.trim_start_matches(is_ratio_connector_sep);
                if check_pair(lhs, rhs, None, None, false, false)? {
                    return Ok(true);
                }
            }
        }
    }
    for (on_idx, _) in norm.match_indices("on") {
        let before = &norm[..on_idx];
        let after = &norm[on_idx + "on".len()..];
        if before
            .chars()
            .next_back()
            .is_some_and(is_ratio_connector_sep)
            && after.chars().next().is_some_and(is_ratio_connector_sep)
            && let Some((article, after_article)) = next_ratio_word(after, 0)
            && matches!(article, "a" | "an" | "the")
        {
            let lhs = before.trim_end_matches(is_ratio_connector_sep);
            let after_article_tail =
                after[after_article..].trim_start_matches(is_ratio_connector_sep);
            if check_pair(lhs, after_article_tail, None, None, true, true)? {
                return Ok(true);
            }
            if let Some(range_scale_rhs) = extract_scale_range_rhs(after, after_article)
                && check_pair(lhs, range_scale_rhs, None, None, true, true)?
            {
                return Ok(true);
            }
            if let Some(("scale", after_scale)) = next_ratio_word(after, after_article)
                && let Some(("of", after_of)) = next_ratio_word(after, after_scale)
            {
                let direct_rhs = after[after_of..].trim_start_matches(is_ratio_connector_sep);
                if check_pair(lhs, direct_rhs, None, None, false, true)? {
                    return Ok(true);
                }
                if let Some(range_rhs) = extract_scale_range_rhs(after, after_of)
                    && check_pair(lhs, range_rhs, None, None, false, true)?
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
pub(super) fn contains_ratio_score_checked(
    norm: &str,
    denominator: u32,
    ops: &mut usize,
) -> Result<bool, String> {
    let denoms = BTreeSet::from([denominator]);
    let mut budget = RatioWorkBudget::with_used_and_limit(*ops, MAX_HASH_OPS_PER_SCAN);
    let res = contains_any_ratio_score_checked(norm, &denoms, &mut budget);
    *ops = budget.used;
    res
}

/// Check whether normalized `norm` contains a contextual percentage rating label
/// (`<1..=3 digits>%`, `<1..=3 digits> %`, or `<1..=3 digits> percent`), requiring nearby
/// rating/review/audit/quality/verdict vocabulary so ordinary prose about coverage or speedups
/// never triggers false positives.
pub(super) fn contains_percentage_score_with_budget(
    norm: &str,
    budget: &mut RatioWorkBudget,
) -> Result<bool, String> {
    let mut check_lhs = |lhs_raw: &str, rhs_raw: &str| -> Result<bool, String> {
        budget.charge()?;
        let lhs = lhs_raw.trim_end_matches(' ');
        let num_word_len: usize = lhs
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let num_start = lhs.len() - num_word_len;
        let num_tok = fold_digit_homoglyphs(&lhs[num_start..]);
        let numeric_lhs_start =
            if (1..=3).contains(&num_tok.len()) && num_tok.bytes().all(|b| b.is_ascii_digit()) {
                Some(num_start)
            } else {
                is_spelled_score_numerator(lhs)
            };
        if let Some(ctx_lhs_end) = numeric_lhs_start {
            has_nearby_context_match_counted(
                &lhs[..ctx_lhs_end],
                rhs_raw,
                budget,
                is_percentage_score_context_word,
            )
        } else {
            Ok(false)
        }
    };
    for (pct_idx, _) in norm.match_indices('%') {
        let after = norm[pct_idx..].strip_prefix('%').unwrap_or("");
        if check_lhs(&norm[..pct_idx], after)? {
            return Ok(true);
        }
    }
    for (word_idx, _) in norm.match_indices("percent") {
        let before = &norm[..word_idx];
        let after = &norm[word_idx + "percent".len()..];
        let left_ok = before.chars().next_back().is_none_or(|c| !is_word_char(c));
        let right_ok = after.chars().next().is_none_or(|c| !is_word_char(c));
        if left_ok && right_ok && check_lhs(before, after)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
pub(super) fn contains_percentage_score_checked(
    norm: &str,
    ops: &mut usize,
) -> Result<bool, String> {
    let mut budget = RatioWorkBudget::with_used_and_limit(*ops, MAX_HASH_OPS_PER_SCAN);
    let res = contains_percentage_score_with_budget(norm, &mut budget);
    *ops = budget.used;
    res
}

#[cfg(test)]
pub(super) fn contains_ratio_score(norm: &str, denominator: u32) -> Result<bool, String> {
    let mut ops = 0usize;
    contains_ratio_score_checked(norm, denominator, &mut ops)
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

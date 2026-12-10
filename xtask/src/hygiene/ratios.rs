//! Contextual score-ratio and percentage rating label detection.

use super::budget::MAX_HASH_OPS_PER_SCAN;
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

pub(super) fn is_extended_ratio_score_context_word(tok: &str) -> bool {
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
                | "pass"
                | "passes"
                | "passed"
                | "passing"
                | "fail"
                | "fails"
                | "failed"
                | "failing"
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
                | "result"
                | "results"
                | "mark"
                | "marks"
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
    )
}

pub(super) fn is_tally_clause_boundary(ch: char) -> bool {
    matches!(ch, '|' | '[' | ']' | '(' | ')' | '.' | ';' | ',' | '\n')
}

pub(super) fn has_adjacent_counted_noun(left_before_num: &str, right_after_den: &str) -> bool {
    let right_clause = right_after_den
        .split(is_tally_clause_boundary)
        .next()
        .unwrap_or("");
    if right_clause
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .take(2)
        .any(is_counted_tally_noun)
    {
        return true;
    }
    let left_clause = left_before_num
        .rsplit(is_tally_clause_boundary)
        .next()
        .unwrap_or("");
    left_clause
        .split(|c: char| !is_word_char(c))
        .rev()
        .filter(|t| !t.is_empty())
        .take(2)
        .any(is_counted_tally_noun)
}

pub(super) fn is_standalone_bracketed_or_table_ratio(
    left_before_num: &str,
    right_after_den: &str,
) -> bool {
    let is_decor = |c: char| matches!(c, ' ' | '*' | '_' | '`' | '~');
    let left_trim = left_before_num.trim_end_matches(is_decor);
    let right_trim = right_after_den.trim_start_matches(is_decor);
    if !left_trim.chars().any(is_word_char) && !right_trim.chars().any(is_word_char) {
        return true;
    }
    if (left_trim.ends_with('[') && right_trim.starts_with(']'))
        || (left_trim.ends_with('(') && right_trim.starts_with(')'))
    {
        return true;
    }
    left_trim.ends_with('|') && right_trim.starts_with('|')
}

pub(super) const MAX_RATIO_CONTEXT_BYTES: usize = 512;

pub(super) fn has_nearby_context_match_counted(
    left_before_num: &str,
    right_after_den: &str,
    ops: &mut usize,
    predicate: fn(&str) -> bool,
) -> Result<bool, String> {
    let left_start = left_before_num.ceil_char_boundary(
        left_before_num
            .len()
            .saturating_sub(MAX_RATIO_CONTEXT_BYTES),
    );
    for tok in left_before_num[left_start..]
        .split(|c: char| !is_word_char(c))
        .rev()
        .filter(|t| !t.is_empty())
        .take(12)
    {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        if predicate(tok) {
            return Ok(true);
        }
    }

    let right_end =
        right_after_den.floor_char_boundary(MAX_RATIO_CONTEXT_BYTES.min(right_after_den.len()));
    for tok in right_after_den[..right_end]
        .split(|c: char| !is_word_char(c))
        .filter(|t| !t.is_empty())
        .take(8)
    {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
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
    has_nearby_context_match_counted(
        left_before_num,
        right_after_den,
        ops,
        is_core_score_context_word,
    )
}

pub(super) fn is_spelled_score_cardinal_word(word: &str) -> bool {
    matches!(
        word,
        "zero"
            | "one"
            | "two"
            | "three"
            | "four"
            | "five"
            | "six"
            | "seven"
            | "eight"
            | "nine"
            | "ten"
            | "eleven"
            | "twelve"
            | "thirteen"
            | "fourteen"
            | "fifteen"
            | "sixteen"
            | "seventeen"
            | "eighteen"
            | "nineteen"
            | "twenty"
            | "thirty"
            | "forty"
            | "fifty"
            | "sixty"
            | "seventy"
            | "eighty"
            | "ninety"
            | "hundred"
    )
}

pub(super) fn is_spelled_score_numerator(lhs: &str) -> Option<usize> {
    let mut end = lhs.len();
    let mut matched = 0usize;
    let mut cursor = lhs;
    for _ in 0..3 {
        let trimmed = cursor.trim_end_matches([' ', '-']);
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

/// Check whether normalized `text` contains a score-like `<1..=4 digits>/<denominator>`,
/// `<1..=4 digits> / <denominator>`, `<1..=4 digits> of <denominator>`,
/// `<1..=4 digits> out of <denominator>`, or spelled-out cardinal numerators, including common
/// digit-letter homoglyphs (`o` -> `0`, `l`/`i` -> `1`).
/// Matches core score/rating/grade/verdict vocabulary unconditionally, extended review/audit/
/// quality/health/approval/pass/fail vocabulary as well as standalone, bracketed, or
/// table-cell ratios when not immediately qualified by an explicit counted tally noun
/// (`tests`, `checks`, `files`, `assertions`, etc.), while excluding chained dates and timestamps.
pub(super) fn contains_ratio_score_checked(
    norm: &str,
    denominator: u32,
    ops: &mut usize,
) -> Result<bool, String> {
    let denom = denominator.to_string();
    let mut check_pair = |lhs_raw: &str,
                          rhs_raw: &str,
                          chained_sep: Option<&str>|
     -> Result<bool, String> {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
        let lhs = lhs_raw.trim_end_matches(' ');
        let rhs = rhs_raw.trim_start_matches(' ');
        let num_word_len: usize = lhs
            .chars()
            .rev()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let den_word_len: usize = rhs
            .chars()
            .take_while(|&c| is_word_char(c))
            .map(char::len_utf8)
            .sum();
        let num_start = lhs.len() - num_word_len;
        let num_tok = fold_digit_homoglyphs(&lhs[num_start..]);
        let den_tok = fold_digit_homoglyphs(&rhs[..den_word_len]);
        if den_tok != denom {
            return Ok(false);
        }
        let numeric_lhs_start =
            if (1..=4).contains(&num_tok.len()) && num_tok.bytes().all(|b| b.is_ascii_digit()) {
                Some(num_start)
            } else {
                is_spelled_score_numerator(lhs)
            };
        let Some(ctx_lhs_end) = numeric_lhs_start else {
            return Ok(false);
        };
        let left_ctx = &lhs[..ctx_lhs_end];
        let right_ctx = &rhs[den_word_len..];
        if let Some(sep) = chained_sep
            && (left_ctx.trim_end_matches(' ').ends_with(sep)
                || right_ctx.trim_start_matches(' ').starts_with(sep))
        {
            return Ok(false);
        }
        if has_nearby_context_match_counted(left_ctx, right_ctx, ops, is_core_score_context_word)? {
            return Ok(true);
        }
        if has_adjacent_counted_noun(left_ctx, right_ctx) {
            return Ok(false);
        }
        if has_nearby_context_match_counted(
            left_ctx,
            right_ctx,
            ops,
            is_extended_ratio_score_context_word,
        )? {
            return Ok(true);
        }
        Ok(is_standalone_bracketed_or_table_ratio(left_ctx, right_ctx))
    };
    for sep in ["/", ":", "\u{00F7}"] {
        let chained = (sep == "/" || sep == ":").then_some(sep);
        for (sep_idx, _) in norm.match_indices(sep) {
            if check_pair(&norm[..sep_idx], &norm[sep_idx + sep.len()..], chained)? {
                return Ok(true);
            }
        }
    }
    for (of_idx, _) in norm.match_indices("of") {
        let before = &norm[..of_idx];
        let after = &norm[of_idx + "of".len()..];
        if before.ends_with(' ') && after.starts_with(' ') {
            let trimmed = before.trim_end_matches(' ');
            let lhs = trimmed
                .strip_suffix("out")
                .filter(|s| s.is_empty() || s.ends_with(' '))
                .unwrap_or(trimmed);
            if check_pair(lhs, after, None)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Check whether normalized `norm` contains a contextual percentage rating label
/// (`<1..=3 digits>%`, `<1..=3 digits> %`, or `<1..=3 digits> percent`), requiring nearby
/// rating/review/audit/quality/verdict vocabulary so ordinary prose about coverage or speedups
/// never triggers false positives.
pub(super) fn contains_percentage_score_checked(
    norm: &str,
    ops: &mut usize,
) -> Result<bool, String> {
    let mut check_lhs = |lhs_raw: &str, rhs_raw: &str| -> Result<bool, String> {
        *ops = ops.saturating_add(1);
        if *ops > MAX_HASH_OPS_PER_SCAN {
            return Err("hygiene-work-budget-exceeded".to_owned());
        }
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
                ops,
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
pub(super) fn contains_ratio_score(norm: &str, denominator: u32) -> Result<bool, String> {
    let mut ops = 0usize;
    contains_ratio_score_checked(norm, denominator, &mut ops)
}

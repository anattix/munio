use std::collections::BTreeSet;

use super::{
    HashMemo, MAX_HASH_OPS_PER_SCAN, MAX_HYGIENE_FILE_BYTES, MAX_RATIO_CONTEXT_BYTES,
    MAX_RATIO_OPS_HARD_CAP, MAX_RATIO_OPS_PER_NORMALIZED_BYTE, RatioWorkBudget, TextHygienePolicy,
    clamp_ratio_context_windows, contains_any_ratio_score_checked,
    contains_percentage_score_checked, contains_ratio_score_checked, has_adjacent_counted_noun,
    is_standalone_bracketed_or_table_ratio, max_ratio_ops_for_normalized_len,
    normalize_decoded_for_hygiene_with_case, parse_spelled_score_denominator,
    validate_normalized_public_neutrality, validate_public_neutrality_with_policy,
    validate_text_neutrality_with_policy,
};

#[test]
fn percentage_labels_require_context() {
    let policy = TextHygienePolicy {
        ratio_denominators: BTreeSet::from([100]),
        ..TextHygienePolicy::default()
    };
    let pct_sym = "%";
    let pct_word = "percent";
    let ninety_five = format!("ninety-{}", "five");
    for forbidden in [
        format!("score 95{pct_sym}"),
        format!("rating: 98 {pct_word} pass"),
        format!("verdict 100 {pct_sym}"),
        format!("grade {ninety_five} {pct_word}"),
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(&forbidden, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected rejection for {forbidden:?}"
        );
    }
    let attached_percent = format!("{} 95x{pct_word}", ["sc", "ore"].concat());
    let percentile_word = format!("{} 95 {pct_word}ile", ["sc", "ore"].concat());
    for benign in [
        "100% test coverage",
        "50% faster compilation",
        "improved latency by 20 percent",
        "percentile p99 latency",
        attached_percent.as_str(),
        percentile_word.as_str(),
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign, &policy),
            Ok(()),
            "expected benign prose to pass: {benign:?}"
        );
    }
    let mut ops_ok = MAX_HASH_OPS_PER_SCAN - 1;
    assert_eq!(
        contains_percentage_score_checked("plain % text", &mut ops_ok),
        Ok(false)
    );
    let mut ops_exact = MAX_HASH_OPS_PER_SCAN;
    assert_eq!(
        contains_percentage_score_checked("plain % text", &mut ops_exact),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );
    let mut ops_over = MAX_HASH_OPS_PER_SCAN + 1;
    assert_eq!(
        contains_percentage_score_checked("plain % text", &mut ops_over),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );
}

#[test]
fn ratio_boundary_and_counted_noun_guards_fail_closed() {
    let mut policy = TextHygienePolicy::default();
    policy.ratio_denominators.insert(10);
    let r = format!("{}/{}", 9, 10);
    let r_colon = format!("{}:{}", 9, 10);
    // Counted tally noun on the left (including empty split tokens from multiple spaces)
    // suppresses extended ratio context words such as "pass".
    for benign in [
        format!("tests  {r} pass"),
        format!("checks {r} pass"),
        format!("alpha {r}"),
        format!("{r} alpha"),
        format!("alpha [{r} beta"),
        format!("alpha {r}] beta"),
        format!("alpha ({r} beta"),
        format!("alpha {r}) beta"),
        format!("alpha | {r} beta"),
        format!("alpha {r} | beta"),
        format!("review {r}/2026"),
        format!("review 2026/{r}"),
        format!("review 12:{r_colon}"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&benign, &policy),
            Ok(()),
            "expected benign ratio boundary text to pass: {benign}"
        );
    }
    // Positive standalone, bracketed, table-cell, and contextual division forms remain rejected.
    let sample_bracketed = format!("alpha [{r}] beta");
    let sample_parens = format!("alpha ({r}) beta");
    let sample_table = format!("alpha | {r} | beta");
    let sample_div = format!("review 9{}10", '\u{00F7}');
    for rejected in [
        sample_bracketed.as_str(),
        sample_parens.as_str(),
        sample_table.as_str(),
        sample_div.as_str(),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(rejected, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected ratio rating form to be rejected: {rejected}"
        );
    }
}

#[test]
fn ratio_score_requires_bounded_numeric_numerator_in_both_length_and_digits() {
    let label = ["sc", "ore"].concat();
    let denom = 100u32;
    let non_digit_short = format!("{label} foo/{denom}");
    let mut ops = 0usize;
    assert_eq!(
        contains_ratio_score_checked(&non_digit_short, denom, &mut ops),
        Ok(false),
        "1..=4 non-digit numerator must not match as a numeric ratio"
    );
    let overlong_digits = format!("{label} 12345/{denom}");
    ops = 0;
    assert_eq!(
        contains_ratio_score_checked(&overlong_digits, denom, &mut ops),
        Ok(false),
        "5-digit numerator must not match as a 1..=4 digit ratio"
    );
    let valid_ratio = format!("{label} 95/{denom}");
    ops = 0;
    assert_eq!(
        contains_ratio_score_checked(&valid_ratio, denom, &mut ops),
        Ok(true),
        "1..=4 digit numerator with context must match"
    );
}

#[test]
fn percentage_score_requires_bounded_numeric_numerator_in_both_length_and_digits() {
    let label = ["au", "dit"].concat();
    let pct = '%';
    let word_unit = ["per", "cent"].concat();
    for non_numeric in [
        format!("{label} {pct}"),
        format!("{label} abc{pct}"),
        format!("{label} 1234{pct}"),
        format!("{label} abc {word_unit}"),
        format!("{label} 1234 {word_unit}"),
    ] {
        let mut ops = 0usize;
        assert_eq!(
            contains_percentage_score_checked(&non_numeric, &mut ops),
            Ok(false),
            "non-1..=3-digit percentage `{non_numeric}` must not match"
        );
    }
    for valid in [
        format!("{label} 95{pct}"),
        format!("{label} 95 {word_unit}"),
    ] {
        let mut ops = 0usize;
        assert_eq!(
            contains_percentage_score_checked(&valid, &mut ops),
            Ok(true),
            "1..=3-digit percentage `{valid}` with context must match"
        );
    }
}

#[test]
fn ratio_work_budget_scales_cumulatively_and_scans_denominators_once() {
    super::matching::assert_large_corpus_cache_sanity();
    assert_eq!(
        MAX_RATIO_OPS_HARD_CAP,
        MAX_HYGIENE_FILE_BYTES * MAX_RATIO_OPS_PER_NORMALIZED_BYTE
    );
    assert_eq!(MAX_RATIO_OPS_HARD_CAP, 3 * MAX_HYGIENE_FILE_BYTES);
    assert_eq!(max_ratio_ops_for_normalized_len(0), MAX_HASH_OPS_PER_SCAN);
    assert_eq!(
        max_ratio_ops_for_normalized_len(87_381),
        MAX_HASH_OPS_PER_SCAN
    );
    assert_eq!(max_ratio_ops_for_normalized_len(200_000), 600_000);
    assert_eq!(
        max_ratio_ops_for_normalized_len(MAX_HYGIENE_FILE_BYTES),
        MAX_RATIO_OPS_HARD_CAP
    );
    assert_eq!(
        max_ratio_ops_for_normalized_len(MAX_HYGIENE_FILE_BYTES * 2),
        MAX_RATIO_OPS_HARD_CAP
    );

    // Empty denominator list returns Ok(false) without charging any work.
    let mut empty_budget = RatioWorkBudget::with_used_and_limit(0, 10);
    let empty_denoms = BTreeSet::new();
    assert_eq!(
        contains_any_ratio_score_checked("a/b c:d", &empty_denoms, &mut empty_budget),
        Ok(false)
    );
    assert_eq!(empty_budget.used, 0);

    // Single-pass ratio scanning charges identical work regardless of how many denominators
    // are configured on benign separator-dense text.
    let sep_sample = "https://example.org/a/b/c:8080/d/e ".repeat(50);
    let mut single_denom_budget = RatioWorkBudget::for_normalized_len(sep_sample.len());
    let mut multi_denom_budget = RatioWorkBudget::for_normalized_len(sep_sample.len());
    let one_denom = BTreeSet::from([100]);
    let many_denoms = BTreeSet::from([5, 10, 20, 50, 100, 500, 1000]);
    assert_eq!(
        contains_any_ratio_score_checked(&sep_sample, &one_denom, &mut single_denom_budget),
        Ok(false)
    );
    assert_eq!(
        contains_any_ratio_score_checked(&sep_sample, &many_denoms, &mut multi_denom_budget),
        Ok(false)
    );
    assert_eq!(
        single_denom_budget.used, multi_denom_budget.used,
        "single-pass denominator matching must not multiply separator work by denominator count"
    );

    // Cumulative RatioWorkBudget does not reset across views when threaded through
    // `validate_normalized_public_neutrality`.
    let policy = TextHygienePolicy {
        ratio_denominators: BTreeSet::from([10, 20, 50, 100, 1000]),
        ..TextHygienePolicy::default()
    };
    let small_norm = normalize_decoded_for_hygiene_with_case("a/b c/d e/f");
    let mut tight_memo = HashMemo::new();
    let mut tight_ratio = RatioWorkBudget::with_used_and_limit(0, 4);
    assert_eq!(
        validate_normalized_public_neutrality(
            &small_norm,
            &policy,
            &mut tight_memo,
            &mut tight_ratio,
        ),
        Ok(()),
        "first view uses 3 separator ops <= 4"
    );
    assert_eq!(tight_ratio.used, 3);
    assert_eq!(
        validate_normalized_public_neutrality(
            &small_norm,
            &policy,
            &mut tight_memo,
            &mut tight_ratio,
        ),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned()),
        "second view shares the cumulative ratio budget and fails closed above limit"
    );

    // Benign separator-dense multi-view document (raw, HTML-stripped, and Markdown-stripped
    // views with 5 configured denominators) must pass without exhausting ratio work budgets.
    let mut large_benign = String::with_capacity(66_000);
    large_benign.push_str("<b>**</b>");
    let chunk = "a/b/c:d/e/f:g/h/i ";
    while large_benign.len() < 64_000 {
        large_benign.push_str(chunk);
    }
    assert!(large_benign.len() < MAX_HYGIENE_FILE_BYTES);
    assert_eq!(
        validate_public_neutrality_with_policy(&large_benign, &policy),
        Ok(()),
        "benign separator-dense multi-view text below file-size cap must pass"
    );
}

#[test]
fn ratio_clause_and_standalone_helpers_are_window_clamped_and_budgeted() {
    let long_left = format!("files {}", "a".repeat(MAX_RATIO_CONTEXT_BYTES + 64));
    let long_right = format!("{} tests", "b".repeat(MAX_RATIO_CONTEXT_BYTES + 64));
    let (clamped_l, clamped_r) = clamp_ratio_context_windows(&long_left, &long_right);
    assert_eq!(clamped_l.len(), MAX_RATIO_CONTEXT_BYTES);
    assert_eq!(clamped_r.len(), MAX_RATIO_CONTEXT_BYTES);
    assert!(!clamped_l.contains("files"));
    assert!(!clamped_r.contains("tests"));

    // Adjacent counted nouns outside MAX_RATIO_CONTEXT_BYTES are clamped out, while nouns
    // inside the bounded window are still recognized and charged against RatioWorkBudget.
    let mut far_budget = RatioWorkBudget::with_used_and_limit(0, 64);
    assert_eq!(
        has_adjacent_counted_noun(&long_left, &long_right, &mut far_budget),
        Ok(false)
    );
    assert!(far_budget.used > 0 && far_budget.used <= 5);

    let mut near_right_budget = RatioWorkBudget::with_used_and_limit(0, 64);
    assert_eq!(
        has_adjacent_counted_noun("summary ", " unit tests", &mut near_right_budget),
        Ok(true)
    );
    assert!(near_right_budget.used >= 2);

    let mut near_left_budget = RatioWorkBudget::with_used_and_limit(0, 64);
    assert_eq!(
        has_adjacent_counted_noun("files checked: ", " ready", &mut near_left_budget),
        Ok(true)
    );
    assert!(near_left_budget.used >= 3);

    let mut tight_noun_budget = RatioWorkBudget::with_used_and_limit(0, 1);
    assert_eq!(
        has_adjacent_counted_noun("summary ", " unit tests", &mut tight_noun_budget),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );

    // Standalone check clamps unbounded filler and charges RatioWorkBudget.
    let mut standalone_budget = RatioWorkBudget::with_used_and_limit(0, 8);
    assert_eq!(
        is_standalone_bracketed_or_table_ratio(
            &format!("word{}", " ".repeat(MAX_RATIO_CONTEXT_BYTES + 32)),
            &format!("{}word", " ".repeat(MAX_RATIO_CONTEXT_BYTES + 32)),
            &mut standalone_budget,
        ),
        Ok(true)
    );
    assert_eq!(standalone_budget.used, 1);

    let mut tight_standalone = RatioWorkBudget::with_used_and_limit(0, 0);
    assert_eq!(
        is_standalone_bracketed_or_table_ratio("[", "]", &mut tight_standalone),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );

    // Large-input ratio clause scan stays bounded in RatioWorkBudget::used and fails closed
    // under a tight budget.
    let filler = "x".repeat(4096);
    let large_ratio_input = format!("{filler} 46/50 tests {filler} 47/50 files {filler}");
    let denoms = BTreeSet::from([50u32]);
    let mut large_budget = RatioWorkBudget::for_normalized_len(large_ratio_input.len());
    assert_eq!(
        contains_any_ratio_score_checked(&large_ratio_input, &denoms, &mut large_budget),
        Ok(false)
    );
    assert!(
        large_budget.used <= 32,
        "two counted ratios on a large input must use bounded budget ops, got {}",
        large_budget.used
    );

    let mut tight_ratio = RatioWorkBudget::with_used_and_limit(0, 4);
    assert_eq!(
        contains_any_ratio_score_checked(&large_ratio_input, &denoms, &mut tight_ratio),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );
}

#[test]
fn review_assessment_ratio_context_overrides_adjacent_counted_nouns() {
    let denoms = BTreeSet::from([10u32, 50u32, 100u32]);
    let check_ratio = |text: &str| -> Result<bool, String> {
        let mut budget = RatioWorkBudget::for_normalized_len(text.len());
        contains_any_ratio_score_checked(text, &denoms, &mut budget)
    };

    // Review/audit/quality/grading assessment words take precedence over adjacent counted nouns.
    for assessment in [
        format!("review {}/{} checks", 95, 100),
        format!("audit {}/{} checks", 9, 10),
        format!("quality {}/{} tests", 95, 100),
        format!("grade {}/{} suites", 48, 50),
        format!("rating {}/{} files", 49, 50),
        format!("evaluation {}/{} items", 95, 100),
        format!("approval {}/{} checks", 45, 50),
        format!("consensus {}/{} checks", 48, 50),
    ] {
        assert_eq!(
            check_ratio(&assessment),
            Ok(true),
            "assessment ratio `{assessment}` must be caught even beside a counted noun"
        );
    }

    // Pure test-count/execution outcomes with adjacent counted nouns stay accepted.
    for test_count in [
        format!("{}/{} tests completed", 10, 10),
        format!("{}/{} unit tests passed", 100, 100),
        format!("passed {}/{} checks", 50, 50),
        format!("verified {}/{} suites", 10, 10),
        format!("total {}/{} files ok", 50, 50),
    ] {
        assert_eq!(
            check_ratio(&test_count),
            Ok(false),
            "counted outcome ratio `{test_count}` must stay accepted"
        );
    }

    // Outcome context words without an adjacent counted noun still flag bare review scores.
    for bare_outcome in [
        format!("passed {}/{}", 95, 100),
        format!("result {}/{}", 48, 50),
        format!("status {}/{}", 49, 50),
    ] {
        assert_eq!(
            check_ratio(&bare_outcome),
            Ok(true),
            "bare outcome ratio `{bare_outcome}` without counted noun must be caught"
        );
    }
}

#[test]
fn parse_spelled_score_denominator_handles_cardinals_compounds_and_boundaries() {
    assert_eq!(parse_spelled_score_denominator("zero"), Some((0, 4)));
    assert_eq!(parse_spelled_score_denominator("seven"), Some((7, 5)));
    assert_eq!(parse_spelled_score_denominator("ten"), Some((10, 3)));
    assert_eq!(parse_spelled_score_denominator("nineteen"), Some((19, 8)));
    assert_eq!(parse_spelled_score_denominator("fifty"), Some((50, 5)));
    assert_eq!(
        parse_spelled_score_denominator("twenty-five"),
        Some((25, 11))
    );
    assert_eq!(
        parse_spelled_score_denominator("twenty_five"),
        Some((25, 11))
    );
    assert_eq!(parse_spelled_score_denominator("hundred"), Some((100, 7)));
    assert_eq!(parse_spelled_score_denominator("a hundred"), Some((100, 9)));
    assert_eq!(parse_spelled_score_denominator("a-hundred"), Some((100, 9)));
    assert_eq!(
        parse_spelled_score_denominator("one hundred"),
        Some((100, 11))
    );
    assert_eq!(
        parse_spelled_score_denominator("one-hundred"),
        Some((100, 11))
    );
    assert_eq!(
        parse_spelled_score_denominator("one_hundred"),
        Some((100, 11))
    );
    assert_eq!(
        parse_spelled_score_denominator("two hundred five"),
        Some((205, 16))
    );
    assert_eq!(
        parse_spelled_score_denominator("two hundred and fifteen"),
        Some((215, 23))
    );
    assert_eq!(
        parse_spelled_score_denominator("two hundred and fifty"),
        Some((250, 21))
    );
    assert_eq!(
        parse_spelled_score_denominator("three hundred twenty-four"),
        Some((324, 25))
    );
    assert_eq!(
        parse_spelled_score_denominator("one hundred and tests"),
        Some((100, 11))
    );
    assert_eq!(
        parse_spelled_score_denominator("one hundred tests"),
        Some((100, 11))
    );
    assert_eq!(
        parse_spelled_score_denominator("fifty fifty"),
        Some((50, 5))
    );
    assert_eq!(parse_spelled_score_denominator("a"), None);
    assert_eq!(parse_spelled_score_denominator("a test"), None);
    assert_eq!(parse_spelled_score_denominator("fiftyx"), None);
    assert_eq!(parse_spelled_score_denominator(""), None);
    assert_eq!(parse_spelled_score_denominator("unknown"), None);
}

#[test]
fn ratio_connectors_and_spelled_denominators_match_configured_values_only() {
    let policy_50 = TextHygienePolicy {
        ratio_denominators: BTreeSet::from([50]),
        ..TextHygienePolicy::default()
    };
    let policy_100 = TextHygienePolicy {
        ratio_denominators: BTreeSet::from([100]),
        ..TextHygienePolicy::default()
    };
    let score_kw = ["sc", "ore"].concat();
    let forty_five = format!("forty-{}", "five");
    let forty_five_us = format!("forty_{}", "five");
    let ninety_five = format!("ninety-{}", "five");

    for rejected_50 in [
        format!("{score_kw}: 45-out-of-50"),
        format!("{score_kw}: 45_out_of_50"),
        format!("{score_kw}: 45-of-50"),
        format!("{score_kw}: 45_of_50"),
        "45-out-of-50".to_owned(),
        "45_out_of_50".to_owned(),
        format!("{score_kw}: 45 / fifty"),
        format!("{score_kw}: forty five/fifty"),
        format!("{score_kw}: {forty_five} out of fifty"),
        format!("{score_kw}: {forty_five}-out-of-fifty"),
        format!("{score_kw}: {forty_five_us}_out_of_fifty"),
        "45 / fifty".to_owned(),
        format!("{score_kw}: 45 per 50"),
        format!("{score_kw}: 45 over 50"),
        format!("{score_kw}: 45-per-50"),
        format!("{score_kw}: 45_over_50"),
        format!("{score_kw}: 45 per fifty"),
        format!("{score_kw}: 45 over fifty"),
        "45 per 50".to_owned(),
        "45 over 50".to_owned(),
        "alpha (45 over 50) beta".to_owned(),
        "passed 45 per 50".to_owned(),
        "status 45 over 50".to_owned(),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&rejected_50, &policy_50),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected configured-50 ratio form to be rejected: {rejected_50:?}"
        );
    }

    let hundred = ["hun", "dred"].concat();
    let ten = ["1", "0"].concat();
    for rejected_100 in [
        format!("{score_kw}: 95 out of one {hundred}"),
        format!("{score_kw}: {ninety_five} / one-{hundred}"),
        format!("{score_kw}: 95 / a {hundred}"),
        format!("{score_kw}: 95 per {hundred}"),
        format!("{score_kw}: 95 over one_{hundred}"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&rejected_100, &policy_100),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected configured-100 spelled denominator form to be rejected: {rejected_100:?}"
        );
    }

    // Spelled denominators whose numeric value is NOT configured must not match.
    for unconfigured in [
        format!("{score_kw}: 45 / twenty"),
        format!("{score_kw}: 45 out of forty"),
        format!("{score_kw}: 45 per thirty"),
        format!("{score_kw}: 45 over one {hundred}"),
        "45 / twenty".to_owned(),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&unconfigured, &policy_50),
            Ok(()),
            "unconfigured spelled denominator must stay accepted: {unconfigured:?}"
        );
    }

    // Benign technical prose using `per`, `over`, and counted spelled denominators must pass.
    let policy_10_50 = TextHygienePolicy {
        ratio_denominators: BTreeSet::from([10, 50]),
        ..TextHygienePolicy::default()
    };
    for benign in [
        format!("50 requests per {ten} seconds"),
        format!("allow 5 per {ten} seconds"),
        format!("status: 5 per {ten} seconds"),
        format!("passed 4 over {ten} attempts"),
        "45 bytes over 50 blocks".to_owned(),
        "45 out of fifty tests".to_owned(),
        "45-out-of-fifty tests passed".to_owned(),
        format!("retries 5 per {ten} minutes"),
        format!("window over {ten} minutes"),
        format!("throughput: 5 per {ten}"),
        "latency over 50 ms".to_owned(),
        "shout of 50 items".to_owned(),
        "out of 50 checks".to_owned(),
        // Leading-zero numeric denominators and non-delimited `per`/`over` substrings stay clean.
        format!("{score_kw}: 45 / 050"),
        format!("{score_kw}: 45over 50"),
        format!("{score_kw}: 45 over50"),
        format!("{score_kw}: 45per 50"),
        format!("{score_kw}: 45 per50"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&benign, &policy_10_50),
            Ok(()),
            "benign technical prose must stay accepted: {benign:?}"
        );
    }

    // Complete spelled cardinal table coverage and non-separator termination in `next_ratio_word`.
    for (word, expected_val) in [
        ("zero", 0_u32),
        ("one", 1),
        ("two", 2),
        ("three", 3),
        ("four", 4),
        ("five", 5),
        ("six", 6),
        ("seven", 7),
        ("eight", 8),
        ("nine", 9),
        ("ten", 10),
        ("eleven", 11),
        ("twelve", 12),
        ("thirteen", 13),
        ("fourteen", 14),
        ("fifteen", 15),
        ("sixteen", 16),
        ("seventeen", 17),
        ("eighteen", 18),
        ("nineteen", 19),
        ("twenty", 20),
        ("thirty", 30),
        ("forty", 40),
        ("fifty", 50),
        ("sixty", 60),
        ("seventy", 70),
        ("eighty", 80),
        ("ninety", 90),
        ("hundred", 100),
    ] {
        assert_eq!(
            parse_spelled_score_denominator(word),
            Some((expected_val, word.len())),
            "expected spelled cardinal `{word}` to parse as {expected_val}"
        );
    }
    assert_eq!(parse_spelled_score_denominator("one,hundred"), Some((1, 3)));
    assert_eq!(
        parse_spelled_score_denominator("twenty.five"),
        Some((20, 6))
    );
}

#[test]
fn ratio_interposed_units_parenthetical_out_of_and_scale_phrasings() {
    let policy_50 = TextHygienePolicy {
        ratio_denominators: BTreeSet::from([50]),
        ..TextHygienePolicy::default()
    };
    let score_kw = ["sc", "ore"].concat();
    let forty_five = format!("forty-{}", "five");

    for rejected in [
        // Interposed score units (separated, abbreviated, glued, spelled numerator).
        "45 pt / 50".to_owned(),
        "45 pts / 50".to_owned(),
        "45 pt. / 50".to_owned(),
        "45 pts. / 50".to_owned(),
        "45 point / 50".to_owned(),
        "45 points/50".to_owned(),
        "45 mark / 50".to_owned(),
        "45 marks / 50".to_owned(),
        "45pts / 50".to_owned(),
        "45pts./50".to_owned(),
        "45points/50".to_owned(),
        "45marks / 50".to_owned(),
        format!("{score_kw} 45 pts out of 50"),
        format!("{forty_five} marks / 50"),
        format!("{forty_five} points / fifty"),
        "45 pts (out of 50)".to_owned(),
        "45 pts on a 50-point scale".to_owned(),
        // Parenthetical and bracketed `out of` forms.
        "45 (out of 50)".to_owned(),
        "45 [out of 50]".to_owned(),
        format!("{score_kw} 45 (out of 50)"),
        "review 45 [out of 50]".to_owned(),
        "45 ( out of 50 )".to_owned(),
        "45 [ out of 50 ]".to_owned(),
        "45 (out of fifty)".to_owned(),
        "45 (out of 50) pass".to_owned(),
        // Scale phrasing (`on a <den>-point scale`, `on a scale of [0|1 to|-] <den>`, `on a 0-50 scale`).
        "45 on a 50-point scale".to_owned(),
        "45 on a 50 point scale".to_owned(),
        "45 on a 50 points scale".to_owned(),
        "45 on a 50-pt scale".to_owned(),
        "45 on a 50 pts scale".to_owned(),
        "45 on a 50 scale".to_owned(),
        "45 on the 50-point scale".to_owned(),
        "45 on a scale of 50".to_owned(),
        "45 on a scale of fifty".to_owned(),
        "45 on a scale of 0 to 50".to_owned(),
        "45 on a scale of 1 to 50".to_owned(),
        "45 on a scale of zero to 50".to_owned(),
        "45 on a scale of one to 50".to_owned(),
        "45 on a scale of 0-50".to_owned(),
        "45 on a scale of 1-50".to_owned(),
        "45 on a 0-50 scale".to_owned(),
        "45 on a 1-50 point scale".to_owned(),
        "45 on a 0 to 50 scale".to_owned(),
        "45 on a 1 to 50-point scale".to_owned(),
        format!("{forty_five} on a fifty-point scale"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&rejected, &policy_50),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected interposed-unit / parenthetical / scale ratio rejection for {rejected:?}"
        );
    }

    // Counted-tally exclusions, non-score prose, chained dates/ratios, homoglyph non-digit stems,
    // and unconfigured denominators must stay accepted.
    for benign in [
        "passed 45 (out of 50) tests",
        "45 [out of 50] checks passed",
        "45 pts points / 50",
        "45 pts / 50 / 2026",
        "opt / 50",
        "lpt / 50",
        "ipt / 50",
        "pts / 50",
        "sentence 45. / 50",
        "accept. / 50",
        "on a 50-point scale",
        "ran 5 on a 50-node cluster",
        "45 on a 50-point checklist",
        "45 on a 50-node scale",
        "45 on a 50-byte buffer",
        "45 on a 2-50 scale",
        "45 on a scale of 2 to 50",
        "45 on a scale of 0 50",
        "45 on a 40-point scale",
        "45 on a scale of 40",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(benign, &policy_50),
            Ok(()),
            "expected benign control to stay accepted: {benign:?}"
        );
    }
}

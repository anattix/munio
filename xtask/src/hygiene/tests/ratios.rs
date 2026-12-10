use std::collections::BTreeSet;

use super::super::budget::MAX_HASH_OPS_PER_SCAN;
use super::super::matching::{
    validate_public_neutrality_with_policy, validate_text_neutrality_with_policy,
};
use super::super::policy::TextHygienePolicy;
use super::super::ratios::{contains_percentage_score_checked, contains_ratio_score_checked};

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
        Err("hygiene-work-budget-exceeded".to_owned())
    );
    let mut ops_over = MAX_HASH_OPS_PER_SCAN + 1;
    assert_eq!(
        contains_percentage_score_checked("plain % text", &mut ops_over),
        Err("hygiene-work-budget-exceeded".to_owned())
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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{
    HashMemo, MAX_CLOSED_DELIM_SUFFIX_BYTES, MAX_GIT_STDERR_BYTES, MAX_HASH_OPS_PER_SCAN,
    NormalizedHygieneText, SourceCharCase, StrippedMarkupMeta, TextHygienePolicy,
    collect_commit_range_identities, contains_domain_suffix_checked,
    contains_hashed_numbered_prefix, contains_hashed_term, contains_percentage_score_checked,
    contains_ratio_score, contains_ratio_score_checked, create_private_temp_dir,
    decode_named_html_entity, decode_obfuscated_encodings, decode_obfuscated_encodings_once,
    decode_obfuscated_encodings_once_counted, expand_roman_numeral, extract_word_tokens,
    fold_confusable_latin, fold_leetspeak_candidates, fold_math_alphanumeric,
    fold_math_alphanumeric_with_case, fold_unicode_digit, git_ceiling_directory, git_command,
    has_nearby_score_context_counted, has_trailing_numbered_suffix, has_valid_binary_magic,
    hex_to_sha256_bytes, is_hostname_right_boundary, is_spelled_score_numerator,
    is_valid_generic_angle_suffix, is_valid_identity_email, line_disables_git_diff,
    matches_concatenated_lettered_prefix, normalize_decoded_for_hygiene_with_case,
    normalize_for_hygiene, parse_commit_identities, parse_hex_byte, parse_text_hygiene_rules,
    pinned_baseline_policy, scan_dir_no_symlinks, scan_file_bytes, scan_git_ls_files_output,
    scan_printable_ascii_runs, strip_html_markup, strip_html_markup_counted,
    strip_html_markup_with_meta, strip_markdown_formatting, strip_markdown_formatting_with_meta,
    strip_numeric_affix_stem, strip_windows_verbatim_prefix, try_sha256_bytes, try_sha256_hex,
    validate_git_ceiling_entry, validate_git_commit_range_with_policy,
    validate_git_historical_blobs_with_budget, validate_git_log_records,
    validate_git_patch_added_content_with_limit, validate_no_internal_endpoints,
    validate_public_neutrality_with_policy, validate_text_neutrality_with_policy,
};

#[test]
fn fold_confusable_latin_covers_all_homoglyph_tables_and_slashes() {
    let pairs = [
        // Cyrillic
        ('\u{0430}', 'a'),
        ('\u{0432}', 'b'),
        ('\u{0441}', 'c'),
        ('\u{0435}', 'e'),
        ('\u{043D}', 'h'),
        ('\u{0456}', 'i'),
        ('\u{0458}', 'j'),
        ('\u{043A}', 'k'),
        ('\u{043C}', 'm'),
        ('\u{043E}', 'o'),
        ('\u{0440}', 'p'),
        ('\u{0455}', 's'),
        ('\u{0442}', 't'),
        ('\u{0445}', 'x'),
        ('\u{0443}', 'y'),
        // Greek
        ('\u{03B1}', 'a'),
        ('\u{03B2}', 'b'),
        ('\u{03B5}', 'e'),
        ('\u{03B6}', 'z'),
        ('\u{03B7}', 'h'),
        ('\u{03B9}', 'i'),
        ('\u{03BA}', 'k'),
        ('\u{03BC}', 'm'),
        ('\u{03BD}', 'n'),
        ('\u{03BF}', 'o'),
        ('\u{03C1}', 'p'),
        ('\u{03C4}', 't'),
        ('\u{03C5}', 'y'),
        ('\u{03C7}', 'x'),
        // IPA and small-capital Latin
        ('\u{0251}', 'a'),
        ('\u{1D00}', 'a'),
        ('\u{1D04}', 'c'),
        ('\u{1D05}', 'd'),
        ('\u{1D07}', 'e'),
        ('\u{0261}', 'g'),
        ('\u{026A}', 'i'),
        ('\u{1D0A}', 'j'),
        ('\u{1D0B}', 'k'),
        ('\u{1D0D}', 'm'),
        ('\u{0274}', 'n'),
        ('\u{1D0F}', 'o'),
        ('\u{1D18}', 'p'),
        ('\u{0280}', 'r'),
        ('\u{1D1B}', 't'),
        ('\u{1D1C}', 'u'),
        ('\u{1D20}', 'v'),
        ('\u{1D21}', 'w'),
        ('\u{028F}', 'y'),
        ('\u{1D22}', 'z'),
        ('q', 'q'),
    ];
    for (input, expected) in pairs {
        assert_eq!(fold_confusable_latin(input), expected);
    }
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{210E}'),
        Some(('h', SourceCharCase::Ambiguous))
    );
    assert_eq!(normalize_for_hygiene("\u{210E}"), "h");
    assert_eq!(normalize_for_hygiene("42\u{2044}7"), "42/7");
    assert_eq!(normalize_for_hygiene("42\u{2215}7"), "42/7");
    assert_eq!(normalize_for_hygiene("42\u{FF0F}7"), "42/7");
}

#[test]
fn ratio_and_percentage_score_contexts_enforce_budgets() {
    assert_eq!(contains_ratio_score("score 42/5o", 50), Ok(true));
    assert_eq!(contains_ratio_score("rating 42 out of 5o", 50), Ok(true));
    let homoglyph_ten = format!("42/{}0 points", "l");
    assert_eq!(contains_ratio_score(&homoglyph_ten, 10), Ok(true));
    assert_eq!(contains_ratio_score("score 42:50", 50), Ok(true));
    assert_eq!(contains_ratio_score("score 42\u{00F7}50", 50), Ok(true));
    assert_eq!(
        contains_ratio_score(
            "score was computed after nine intervening audit words here 42/50",
            50
        ),
        Ok(true)
    );
    // Standalone, bracketed, table-contained, and expanded review/audit/quality/health/approval/
    // pass/fail ratios are rejected, while counted-noun tallies, dates, and timestamps remain allowed.
    assert_eq!(contains_ratio_score("42/5o", 50), Ok(true));
    assert_eq!(contains_ratio_score("**42/50**", 50), Ok(true));
    assert_eq!(contains_ratio_score("[42/50]", 50), Ok(true));
    assert_eq!(contains_ratio_score("note (42 out of 50) ok", 50), Ok(true));
    assert_eq!(contains_ratio_score("| summary | 42/50 |", 50), Ok(true));
    assert_eq!(contains_ratio_score("review: 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("audit 42 out of 50", 50), Ok(true));
    assert_eq!(contains_ratio_score("quality: 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("health 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("approval 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("pass 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("evaluation 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("assessment 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("readiness 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("consensus 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("confidence 42/50", 50), Ok(true));
    assert_eq!(contains_ratio_score("score: 42/50 tests", 50), Ok(true));
    assert_eq!(
        contains_ratio_score("tests passed; review: 42/50", 50),
        Ok(true)
    );
    assert_eq!(contains_ratio_score("42/5o tests", 50), Ok(false));
    assert_eq!(contains_ratio_score("files checked: 42/50", 50), Ok(false));
    assert_eq!(contains_ratio_score("| 42/50 tests |", 50), Ok(false));
    assert_eq!(contains_ratio_score("2026/50/01", 50), Ok(false));
    assert_eq!(contains_ratio_score("12:50:00", 50), Ok(false));
    assert_eq!(contains_ratio_score("path /foo/50/bar", 50), Ok(false));
    assert_eq!(contains_ratio_score("budget 42/50 widgets", 50), Ok(false));
    let mut pct_ops = 0usize;
    let pct_sign = "%";
    let pct_word = ["per", "cent"].concat();
    for ctx in [
        ["rev", "iew"].concat(),
        ["au", "dit"].concat(),
        ["qual", "ity"].concat(),
    ] {
        let sample_sym = format!("{ctx} 96{pct_sign}");
        let sample_word = format!("{ctx} 96 {pct_word}");
        assert_eq!(
            contains_percentage_score_checked(&sample_sym, &mut pct_ops),
            Ok(true)
        );
        assert_eq!(
            contains_percentage_score_checked(&sample_word, &mut pct_ops),
            Ok(true)
        );
    }
    assert_eq!(
        contains_percentage_score_checked(
            &format!("coverage 96{pct_sign} must fail"),
            &mut pct_ops
        ),
        Ok(false)
    );
    assert_eq!(
        contains_percentage_score_checked(
            &format!("{} abc{pct_sign}", ["au", "dit"].concat()),
            &mut pct_ops
        ),
        Ok(false)
    );
    assert_eq!(
        contains_percentage_score_checked(
            &format!("{} 1234{pct_sign}", ["au", "dit"].concat()),
            &mut pct_ops
        ),
        Ok(false)
    );
    let tally_denom = 50 * 2;
    let tally_slash = format!("{tally_denom}/{tally_denom} tests passed");
    let tally_of = format!("passed {tally_denom} of {tally_denom} checks");
    assert_eq!(contains_ratio_score(&tally_slash, tally_denom), Ok(false));
    assert_eq!(contains_ratio_score(&tally_of, tally_denom), Ok(false));
    assert_eq!(contains_ratio_score("score 42/51", 50), Ok(false));
    assert_eq!(contains_ratio_score("score /50", 50), Ok(false));
    assert_eq!(contains_ratio_score("score 42/", 50), Ok(false));
    // Math alphanumeric, leetspeak, numbered-prefix boundary, affix stem, bigram separator,
    // identity validation, binary magic, and printable-run EOF boundary assertions.
    assert_eq!(fold_math_alphanumeric('\u{1D400}'), Some('a'));
    assert_eq!(fold_math_alphanumeric('\u{1D401}'), Some('b'));
    for (entity, expected) in [
        ("nbsp", Some(' ')),
        ("ensp", Some(' ')),
        ("emsp", Some(' ')),
        ("thinsp", Some(' ')),
        ("shy", Some('\u{00AD}')),
        ("zwj", Some('\u{200D}')),
        ("zwnj", Some('\u{200C}')),
        ("dash", Some('-')),
        ("ndash", Some('-')),
        ("mdash", Some('-')),
        ("apos", Some('\'')),
        ("quot", Some('"')),
        ("amp", Some('&')),
        ("lt", Some('<')),
        ("gt", Some('>')),
        ("unknown", None),
    ] {
        assert_eq!(decode_named_html_entity(entity), expected);
    }
    assert_eq!(strip_html_markup("<b>x</b>"), Ok(("x".to_owned(), true)));
    assert_eq!(
        strip_html_markup("plain text"),
        Ok(("plain text".to_owned(), false))
    );
    // Bounded ratio-context scan must remain linear in candidate count (no O(n^2) tokenization)
    // and fail closed at the exact work-budget boundary.
    let many_tallies = "1/50 tests ".repeat(400);
    let mut ratio_ops = 0usize;
    assert_eq!(
        contains_ratio_score_checked(&many_tallies, 50, &mut ratio_ops),
        Ok(false)
    );
    assert!(
        ratio_ops < 10_000,
        "expected bounded linear ratio-context ops, observed {ratio_ops}"
    );
    let mut at_limit_left = MAX_HASH_OPS_PER_SCAN - 1;
    assert_eq!(
        has_nearby_score_context_counted("alpha", "", &mut at_limit_left),
        Ok(false)
    );
    let mut over_limit_left = MAX_HASH_OPS_PER_SCAN;
    assert_eq!(
        has_nearby_score_context_counted("alpha", "", &mut over_limit_left),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );
    let mut at_limit_right = MAX_HASH_OPS_PER_SCAN - 1;
    assert_eq!(
        has_nearby_score_context_counted("", "beta", &mut at_limit_right),
        Ok(false)
    );
    let mut over_limit_right = MAX_HASH_OPS_PER_SCAN;
    assert_eq!(
        has_nearby_score_context_counted("", "beta", &mut over_limit_right),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );
    let mut at_limit_ratio = MAX_HASH_OPS_PER_SCAN - 1;
    assert_eq!(
        contains_ratio_score_checked("a/b", 50, &mut at_limit_ratio),
        Ok(false)
    );
    let mut over_limit_ratio = MAX_HASH_OPS_PER_SCAN;
    assert_eq!(
        contains_ratio_score_checked("a/b", 50, &mut over_limit_ratio),
        Err("hygiene-work-budget-exceeded: ratio-ops".to_owned())
    );
}

#[test]
fn unicode_digits_leetspeak_affixes_identities_and_binary_magic()
-> Result<(), munio_crypto::digest::DigestError> {
    for (ch, expected) in [
        ('\u{2070}', Some('0')),
        ('\u{24EA}', Some('0')),
        ('\u{00B9}', Some('1')),
        ('\u{00B2}', Some('2')),
        ('\u{00B3}', Some('3')),
        ('\u{2074}', Some('4')),
        ('\u{2079}', Some('9')),
        ('\u{2080}', Some('0')),
        ('\u{2085}', Some('5')),
        ('\u{2460}', Some('1')),
        ('\u{2464}', Some('5')),
        ('\u{0660}', Some('0')),
        ('\u{0665}', Some('5')),
        ('\u{06F0}', Some('0')),
        ('\u{06F5}', Some('5')),
        ('\u{0966}', Some('0')),
        ('\u{096B}', Some('5')),
        ('a', None),
    ] {
        assert_eq!(fold_unicode_digit(ch), expected);
    }
    assert!(fold_leetspeak_candidates("cobalt").is_empty());
    assert!(fold_leetspeak_candidates("1234").is_empty());
    let lot3_policy = TextHygienePolicy {
        numbered_prefixes: vec![("lot".to_owned(), 3)],
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_public_neutrality_with_policy("lotone", &lot3_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("loti", &lot3_policy),
        Ok(())
    );
    assert_eq!(strip_numeric_affix_stem("ab2"), None);
    assert_eq!(strip_numeric_affix_stem("abc2"), Some("abc"));
    assert_eq!(strip_numeric_affix_stem("abv2"), Some("abv"));
    assert_eq!(strip_numeric_affix_stem("abcv2"), Some("abc"));
    let mut memo = HashMemo::new();
    let mut bigram_hashes = HashSet::new();
    bigram_hashes.insert(try_sha256_bytes(b"foo bar")?);
    let tokens_comma = extract_word_tokens("foo,bar");
    assert!(contains_hashed_term(
        &tokens_comma,
        "foo,bar",
        &[],
        &bigram_hashes,
        &mut memo
    ));
    let tokens_caret = extract_word_tokens("foo^bar");
    assert!(!contains_hashed_term(
        &tokens_caret,
        "foo^bar",
        &[],
        &bigram_hashes,
        &mut memo
    ));
    let tokens_dash = extract_word_tokens("foo-bar");
    assert!(contains_hashed_term(
        &tokens_dash,
        "foo-bar",
        &[],
        &bigram_hashes,
        &mut memo
    ));
    let mut prefix_map = HashMap::new();
    prefix_map.insert(try_sha256_bytes(b"batch")?, 2);
    let digits_only = extract_word_tokens("12");
    assert!(!contains_hashed_numbered_prefix(
        &digits_only,
        "12",
        &[],
        &prefix_map,
        &mut memo
    ));
    let alpha_only = extract_word_tokens("batch");
    assert!(!contains_hashed_numbered_prefix(
        &alpha_only,
        "batch",
        &[],
        &prefix_map,
        &mut memo
    ));
    assert!(!is_valid_identity_email(""));
    assert!(!is_valid_identity_email("a b@example.com"));
    assert!(!is_valid_identity_email("a\x07@example.com"));
    let policy = TextHygienePolicy {
        forbidden_terms: vec!["bramble".to_owned()],
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_git_log_records(
            "Author\x1fuser@example.com\x1f   \x1fcomm@example.com\x1fmsg\0",
            &policy,
            false,
        ),
        Err("malformed-git-log-record".to_owned())
    );
    assert_eq!(
        validate_git_log_records(
            "Author\x1fuser@example.com\x1fBad\x07Comm\x1fcomm@example.com\x1fmsg\0",
            &policy,
            false,
        ),
        Err("malformed-git-log-record".to_owned())
    );
    assert!(!has_valid_binary_magic(
        Path::new("short.webp"),
        b"RIFF0000"
    ));
    assert!(!has_valid_binary_magic(
        Path::new("bad.webp"),
        b"RIFF0000XXXX"
    ));
    assert_eq!(
        scan_printable_ascii_runs(b"\xffbramble", &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(scan_printable_ascii_runs(b"\xffze\xff", &policy), Ok(()));
    let bad_magic_dir = create_private_temp_dir("munio-bad-magic");
    assert!(bad_magic_dir.is_ok());
    if let Ok(guard) = bad_magic_dir {
        let tmp_bin = guard.0.join("bad-magic.png");
        let write_res = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_bin)
            .and_then(|mut f| std::io::Write::write_all(&mut f, b"\x00\xff\xff"));
        assert!(write_res.is_ok());
        assert_eq!(
            scan_file_bytes(&tmp_bin, &policy),
            Err("invalid-utf8-repository-file".to_owned())
        );
    }
    Ok(())
}

fn synthetic_obfuscation_policy() -> Result<TextHygienePolicy, munio_crypto::digest::DigestError> {
    let mut lb_policy = TextHygienePolicy {
        forbidden_terms: vec!["alpha beta".to_owned()],
        numbered_prefixes: vec![("lot".to_owned(), 1)],
        ratio_denominators: BTreeSet::from([50]),
        ..TextHygienePolicy::default()
    };
    lb_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    lb_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"gamma delta")?);
    lb_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"track")?);
    lb_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"batch")?, 1);
    Ok(lb_policy)
}

#[test]
fn line_breaks_plurals_and_intra_word_bullets_are_caught()
-> Result<(), munio_crypto::digest::DigestError> {
    // Line breaks (LF, CRLF, CR, NEL, LS, PS) must not bypass plaintext or hashed
    // multiword terms, numbered prefixes, or ratio scores; benign controls stay accepted.
    let lb_policy = synthetic_obfuscation_policy()?;

    for sep in ["\n", "\r\n", "\r", "\u{0085}", "\u{2028}", "\u{2029}"] {
        let plain_bigram = format!("alpha{sep}beta");
        assert_eq!(
            validate_text_neutrality_with_policy(&plain_bigram, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let hashed_bigram = format!("gamma{sep}delta");
        assert_eq!(
            validate_text_neutrality_with_policy(&hashed_bigram, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let plain_prefix = format!("lot{sep}7");
        assert_eq!(
            validate_text_neutrality_with_policy(&plain_prefix, &lb_policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        let hashed_prefix = format!("batch{sep}7");
        assert_eq!(
            validate_text_neutrality_with_policy(&hashed_prefix, &lb_policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
    }
    assert_eq!(
        validate_text_neutrality_with_policy(
            "alpha\nordinary\r\nprose\u{2028}lot\nword",
            &lb_policy
        ),
        Ok(())
    );

    // Plurals, possessives, `of` ratio connector, and intra-word dot/bullet obfuscations.
    for bad in [
        "cobalts",
        "cobaltes",
        "cobalt's",
        "c0b4lts",
        "gamma deltas",
        "co\u{00B7}balt",
        "co\u{2027}balt",
        "co\u{30FB}balt",
        "co\u{2022}balt",
        "score 42 of 50",
        "score 42\nof\r\n50",
        "rating 42 out\r\nof 50",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(bad, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected rejection for `{bad}`"
        );
    }
    for clean in [
        "\u{2022} ordinary bullet item",
        "hello \u{00B7} world \u{2027} clean \u{30FB} prose",
        "2 of 3 items",
        "about of 50",
        "42out of 50",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(clean, &lb_policy),
            Ok(()),
            "expected benign control to pass: `{clean}`"
        );
    }
    Ok(())
}

#[test]
fn additive_policy_merge_and_baseline_enforcement_preserve_bounds()
-> Result<(), munio_crypto::digest::DigestError> {
    // Additive policy merge preserves baseline rules, lowers prefix minimum-digit bounds
    // (more restrictive), and unions ratio denominators so extra denominators are never discarded.
    let mut merged = TextHygienePolicy {
        forbidden_terms: vec!["alpha".to_owned()],
        ratio_denominators: BTreeSet::from([50]),
        ..TextHygienePolicy::default()
    };
    merged
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"batch")?, 4);
    let mut extra = TextHygienePolicy {
        forbidden_terms: vec!["omega".to_owned()],
        ratio_denominators: BTreeSet::from([10]),
        technical_compound_exemptions: BTreeSet::from([vec![
            "b".to_owned(),
            "tree".to_owned(),
            "set".to_owned(),
        ]]),
        ..TextHygienePolicy::default()
    };
    extra
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"batch")?, 2);
    merged.merge(extra);
    assert_eq!(merged.ratio_denominators, BTreeSet::from([10, 50]));
    assert!(
        merged.technical_compound_exemptions.is_empty(),
        "merge() must never widen technical_compound_exemptions beyond baseline"
    );
    assert_eq!(
        merged
            .numbered_prefix_sha256
            .get(&try_sha256_hex(b"batch")?),
        Some(&2)
    );

    // Plaintext, lettered-prefix, and exemption-widening detection in enforces_baseline().
    let plain_base = TextHygienePolicy {
        forbidden_terms: vec!["alpha".to_owned()],
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"track")?]),
        numbered_prefixes: vec![("lot".to_owned(), 2)],
        technical_compound_exemptions: BTreeSet::from([vec!["c".to_owned(), "str".to_owned()]]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(plain_base.enforces_baseline(&plain_base), Ok(()));
    let mut widened_exemptions = plain_base.clone();
    widened_exemptions
        .technical_compound_exemptions
        .insert(vec!["b".to_owned(), "tree".to_owned(), "set".to_owned()]);
    assert_eq!(
        widened_exemptions.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut narrowed_exemptions = plain_base.clone();
    narrowed_exemptions.technical_compound_exemptions.clear();
    assert_eq!(narrowed_exemptions.enforces_baseline(&plain_base), Ok(()));
    assert_eq!(
        parse_text_hygiene_rules("technical_compound_exemption = b+tree+set\n"),
        Err("empty-hygiene-rules".to_owned()),
        "exemptions alone must not satisfy non-empty rule requirement"
    );
    let two_char_second_segment =
        parse_text_hygiene_rules("term = marker\ntechnical_compound_exemption = a+bc\n");
    assert!(
        two_char_second_segment.is_ok(),
        "2-character second segment in technical_compound_exemption must be accepted"
    );
    if let Ok(parsed) = two_char_second_segment {
        assert!(
            parsed
                .technical_compound_exemptions
                .contains(&vec!["a".to_owned(), "bc".to_owned()])
        );
    }
    let mut missing_plain_term = plain_base.clone();
    missing_plain_term.forbidden_terms.clear();
    assert_eq!(
        missing_plain_term.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut missing_lettered = plain_base.clone();
    missing_lettered.lettered_prefix_sha256.clear();
    assert_eq!(
        missing_lettered.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut missing_plain_prefix = plain_base.clone();
    missing_plain_prefix.numbered_prefixes.clear();
    assert_eq!(
        missing_plain_prefix.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut weakened_plain_prefix = plain_base.clone();
    weakened_plain_prefix.numbered_prefixes = vec![("lot".to_owned(), 3)];
    assert_eq!(
        weakened_plain_prefix.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    // Plaintext numbered_prefixes baseline may also be satisfied by an equal-or-stricter hashed prefix.
    let hashed_equivalent = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([try_sha256_hex(b"alpha")?]),
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"track")?]),
        numbered_prefix_sha256: BTreeMap::from([(try_sha256_hex(b"lot")?, 2)]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(hashed_equivalent.enforces_baseline(&plain_base), Ok(()));
    let hashed_weaker = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([try_sha256_hex(b"alpha")?]),
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"track")?]),
        numbered_prefix_sha256: BTreeMap::from([(try_sha256_hex(b"lot")?, 3)]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        hashed_weaker.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    // A policy with ONLY lettered_prefix_sha256 populated must still invoke token matching.
    let lettered_only = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"track")?]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_text_neutrality_with_policy("track-c", &lettered_only),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("omega", &merged),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("score 42/50", &merged),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let merged_ten = 5 * 2;
    assert_eq!(
        validate_text_neutrality_with_policy(&format!("score 9/{merged_ten}"), &merged),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    Ok(())
}

#[test]
fn lettered_prefixes_and_source_casing_provenance_boundaries()
-> Result<(), munio_crypto::digest::DigestError> {
    let lb_policy = synthetic_obfuscation_policy()?;
    // Partial word splits across separators and two-word joined spellings must be caught.
    for partial_split in [
        "co-balt", "co.balt", "co_balt", "co'balt", "co/balt", "co balt", "co\nbalt", "co-balt4",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(partial_split, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected partial-split rejection for `{partial_split}`"
        );
    }

    // Generic letter-suffixed prefixes (separated and glued) and over-long numbered labels.
    for bad_lettered in [
        "track a",
        "track-c",
        "track-d",
        "track r",
        "track-s",
        "track y",
        "track_z",
        "tracks b",
        "trackA",
        "TrackA",
        "TRACKA",
        "tracka",
        "trackD",
        "TrackD",
        "TRACKD",
        "trackR",
        "TrackR",
        "TRACKR",
        "trackS",
        "TrackS",
        "TRACKSS",
        "trackY",
        "TrackY",
        "TRACKY",
        "track\u{FF24}",
        "track\u{FF32}",
        "track\u{FF33}",
        "track\u{FF39}",
        "track\u{1D403}",
        "track\u{24B9}",
        "track\u{24D3}",
        "track\u{249F}",
        "track\u{1F133}",
        "track\u{1F153}",
        "track\u{1F173}",
        "track\u{1F1E9}",
        "track\u{2145}",
        "track\u{2146}",
        "track\u{211B}",
        "track\u{216E}",
        "track\u{217E}",
        "track\u{1D05}",
        "track\u{1D30}",
        "track\u{1D48}",
        "track\u{0280}",
        "track\u{1D3F}",
        "track\u{02E2}",
        "track\u{A731}",
        "track\u{028F}",
        "track\u{02B8}",
        "track\u{0455}",
        "TRACK\u{A731}",
        "TRACK\u{0405}",
        "TRACK\u{24C8}",
        "track<b>S</b>",
        "track*D*",
        "tracksA",
        "tracksa",
        "tracksd",
        "tracksr",
        "tracksS",
        "tracksy",
        "Verified in TrackB during integration.",
        "Checked by tracksC before release.",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(bad_lettered, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected lettered-prefix rejection for `{bad_lettered}`"
        );
    }
    for benign_lettered in [
        "track alpha",
        "trackd",
        "trackr",
        "tracks",
        "tracky",
        "Tracks",
        "TRACKS",
        "TRACKs",
        "\u{FF34}\u{FF32}\u{FF21}\u{FF23}\u{FF2B}\u{FF33}",
        "track\u{FF44}",
        "track\u{1D41D}",
        "Multiple tracks remain open.",
        "tracked changes",
        "track1",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign_lettered, &lb_policy),
            Ok(()),
            "expected benign lettered control `{benign_lettered}` to pass"
        );
    }
    // Direct boundary checks for `matches_concatenated_lettered_prefix` (zero hash work on
    // empty/single-char/non-lowercase/empty-singular inputs, benign lowercase `d`/`r`/`s`/`y`
    // inflections, all-caps bare plurals, uppercase/ambiguous suffix rejections, plural-stem
    // glued labels, and shared authorship-suffix folding).
    let mut concat_prefixes = HashSet::new();
    if let Some(h) = hex_to_sha256_bytes(&try_sha256_hex(b"track")?) {
        concat_prefixes.insert(h);
    }
    if let Some(h) = hex_to_sha256_bytes(&try_sha256_hex(b"batch")?) {
        concat_prefixes.insert(h);
    }
    let mut empty_memo = HashMemo::new();
    for no_hash_tok in ["", "a", "s", "track1", "ss"] {
        assert!(
            !matches_concatenated_lettered_prefix(
                no_hash_tok,
                SourceCharCase::KnownLower,
                false,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected no match for `{no_hash_tok}`"
        );
        assert_eq!(
            empty_memo.hash_ops, 0,
            "expected zero hash work for `{no_hash_tok}`"
        );
    }
    // Even if the empty digest were present in the prefix set, single-char and empty-singular
    // tokens (`a`, `sd`, `sr`, `ss`, `sy`, `esd`, `esr`, `ess`, `esy`) must never match.
    let mut empty_digest_set = HashSet::new();
    if let Some(h) = hex_to_sha256_bytes(&try_sha256_hex(b"")?) {
        empty_digest_set.insert(h);
    }
    for empty_singular_tok in ["", "a", "sd", "sr", "ss", "sy", "esd", "esr", "ess", "esy"] {
        assert!(
            !matches_concatenated_lettered_prefix(
                empty_singular_tok,
                SourceCharCase::KnownLower,
                false,
                &empty_digest_set,
                &mut empty_memo
            ),
            "expected empty-stem guard to reject `{empty_singular_tok}`"
        );
    }
    for benign_inflection in [
        "trackd", "trackr", "tracks", "tracky", "batchd", "batchr", "batches", "batchy",
    ] {
        assert!(
            !matches_concatenated_lettered_prefix(
                benign_inflection,
                SourceCharCase::KnownLower,
                false,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected benign lowercase inflection `{benign_inflection}` to pass"
        );
    }
    assert!(
        !matches_concatenated_lettered_prefix(
            "tracks",
            SourceCharCase::KnownUpper,
            true,
            &concat_prefixes,
            &mut empty_memo
        ),
        "expected all-caps bare plural `TRACKS` to pass"
    );
    for all_caps_non_plural in ["trackd", "trackr", "tracky"] {
        assert!(
            matches_concatenated_lettered_prefix(
                all_caps_non_plural,
                SourceCharCase::KnownUpper,
                true,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected all-caps non-plural `{all_caps_non_plural}` to be rejected"
        );
    }
    for upper_suffix_match in [
        "trackd", "trackr", "tracks", "tracky", "batchd", "batchr", "batchs", "batchy",
    ] {
        assert!(
            matches_concatenated_lettered_prefix(
                upper_suffix_match,
                SourceCharCase::KnownUpper,
                false,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected mixed-case uppercase glued lettered match for `{upper_suffix_match}`"
        );
        assert!(
            matches_concatenated_lettered_prefix(
                upper_suffix_match,
                SourceCharCase::Ambiguous,
                false,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected ambiguous folded suffix to fail closed for `{upper_suffix_match}`"
        );
    }
    assert!(
        matches_concatenated_lettered_prefix(
            "tracks",
            SourceCharCase::Ambiguous,
            true,
            &concat_prefixes,
            &mut empty_memo
        ),
        "expected all-caps stem with ambiguous folded `s` suffix to fail closed"
    );
    for glued_match in [
        "tracka",
        "tracksd",
        "tracksr",
        "trackss",
        "tracksy",
        "batchesa",
        "batchesd",
        "batchesr",
        "batchess",
        "batchesy",
        "trackcodesd",
        "trackcodesr",
        "trackcodess",
        "trackcodesy",
    ] {
        assert!(
            matches_concatenated_lettered_prefix(
                glued_match,
                SourceCharCase::KnownLower,
                false,
                &concat_prefixes,
                &mut empty_memo
            ),
            "expected glued lettered match for `{glued_match}`"
        );
    }
    // Verify source-casing provenance across ASCII, fullwidth, math, enclosed, letterlike,
    // Roman numeral, and confusable normalization paths.
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1D403}'),
        Some(('d', SourceCharCase::KnownUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1D41D}'),
        Some(('d', SourceCharCase::KnownLower))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1D7CE}'),
        Some(('0', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{249F}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{24B9}'),
        Some(('d', SourceCharCase::UnicodeUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{24D3}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F133}'),
        Some(('d', SourceCharCase::UnicodeUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F153}'),
        Some(('d', SourceCharCase::UnicodeUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F173}'),
        Some(('d', SourceCharCase::UnicodeUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F1E9}'),
        Some(('d', SourceCharCase::UnicodeUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{2145}'),
        Some(('d', SourceCharCase::UnicodeUpper))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{2146}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(expand_roman_numeral('\u{216E}'), Some("d"));
    assert_eq!(expand_roman_numeral('\u{217E}'), Some("d"));
    let multi_byte_norm = normalize_decoded_for_hygiene_with_case(
        "Aa\u{00DF}\u{FF24}\u{FF44}\u{FF10}\u{2018}\u{201C}\u{2014}\u{2044}\u{2070}\n\u{1D05}\u{00C9}",
    );
    assert_eq!(multi_byte_norm.text.len(), multi_byte_norm.byte_case.len());
    assert_eq!(
        multi_byte_norm.byte_case.first().copied(),
        Some(SourceCharCase::KnownUpper)
    );
    assert_eq!(
        multi_byte_norm.byte_case.get(1).copied(),
        Some(SourceCharCase::KnownLower)
    );
    assert_eq!(
        multi_byte_norm.byte_case.get(4).copied(),
        Some(SourceCharCase::KnownUpper)
    );
    assert_eq!(
        multi_byte_norm.byte_case.get(5).copied(),
        Some(SourceCharCase::KnownLower)
    );
    assert_eq!(
        multi_byte_norm.byte_case.get(6).copied(),
        Some(SourceCharCase::Ambiguous)
    );
    assert_eq!(
        multi_byte_norm
            .byte_case
            .get(multi_byte_norm.byte_case.len() - 2)
            .copied(),
        Some(SourceCharCase::Ambiguous)
    );
    assert_eq!(
        multi_byte_norm.byte_case.last().copied(),
        Some(SourceCharCase::UnicodeUpper)
    );
    Ok(())
}

#[test]
fn obfuscated_prefixes_authorship_compounds_and_separated_runs_are_caught()
-> Result<(), munio_crypto::digest::DigestError> {
    let lb_policy = synthetic_obfuscation_policy()?;
    for overlong_num in ["batch 12345", "batch 1234567", "lot 1234567"] {
        assert_eq!(
            validate_text_neutrality_with_policy(overlong_num, &lb_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected over-long numbered label rejection for `{overlong_num}`"
        );
    }
    let pinned = pinned_baseline_policy().unwrap_or_default();
    assert_eq!(
        validate_text_neutrality_with_policy(
            "Compiled with (-O3) and -O1 optimization flags.",
            &pinned
        ),
        Ok(())
    );

    // Lunate sigma U+03F2 / U+03F9 must fold to `c`.
    for lunate in ["\u{03F2}obalt", "\u{03F9}obalt"] {
        assert_eq!(
            validate_text_neutrality_with_policy(lunate, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected lunate sigma rejection for `{lunate}`"
        );
    }

    // Authorship-suffix compounds on hashed terms must be rejected without
    // false-positiving on short stems or benign words.
    for bad_compound in [
        "cobaltbot",
        "cobaltcode",
        "cobaltcli",
        "cobaltai",
        "cobaltagent",
        "c0b4ltbot",
        "cobaltbots",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(bad_compound, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected authorship compound rejection for `{bad_compound}`"
        );
    }
    for benign_compound in ["abbot", "robot", "unicode", "decode", "barcode"] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign_compound, &lb_policy),
            Ok(()),
            "expected benign word `{benign_compound}` to pass"
        );
    }

    // Leetspeak folding on numbered prefixes and single-char separated token runs.
    for bad_prefix in ["l0t 1", "l0t1", "b4tch 2", "b4tch2", "b4tches iv"] {
        assert_eq!(
            validate_text_neutrality_with_policy(bad_prefix, &lb_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected obfuscated numbered-prefix rejection for `{bad_prefix}`"
        );
    }
    for bad_separated in [
        "c.o.b.a.l.t",
        "c o b a l t",
        "c-o-b-a-l-t",
        "c_o_b_a_l_t",
        "c/o/b/a/l/t",
        "c,o,b,a,l,t",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(bad_separated, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected separated-run rejection for `{bad_separated}`"
        );
    }
    for benign_separated in [
        "a.b.c",
        "x y z",
        "c^o^b^a^l^t",
        "a b c d e f g h i j k l m n o p q",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign_separated, &lb_policy),
            Ok(()),
            "expected benign separated control `{benign_separated}` to pass"
        );
    }
    Ok(())
}

#[test]
fn git_command_hardening_control_bytes_nested_target_and_gitlink_fail_closed()
-> Result<(), munio_crypto::digest::DigestError> {
    let lb_policy = synthetic_obfuscation_policy()?;

    // git_command must enforce hardened global/system/prompt overrides and validated ceilings.
    let cmd = git_command(Path::new("."));
    assert!(cmd.is_ok(), "git_command(.) failed: {cmd:?}");
    let Ok(cmd) = cmd else {
        return Ok(());
    };
    let envs: BTreeMap<_, _> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|s| s.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        envs.get("GIT_CONFIG_GLOBAL").and_then(|v| v.as_deref()),
        Some("/dev/null")
    );
    assert_eq!(
        envs.get("GIT_CONFIG_NOSYSTEM").and_then(|v| v.as_deref()),
        Some("1")
    );
    assert_eq!(
        envs.get("GIT_TERMINAL_PROMPT").and_then(|v| v.as_deref()),
        Some("0")
    );
    assert_eq!(
        envs.get("GIT_NO_LAZY_FETCH").and_then(|v| v.as_deref()),
        Some("1")
    );
    assert_eq!(
        envs.get("GIT_ALLOW_PROTOCOL").and_then(|v| v.as_deref()),
        Some("")
    );
    assert_eq!(envs.get("LC_ALL").and_then(|v| v.as_deref()), Some("C"));
    assert_eq!(envs.get("LANG").and_then(|v| v.as_deref()), Some("C"));
    let expected_ceiling = git_ceiling_directory(Path::new("."))
        .ok()
        .flatten()
        .map(|p| p.to_string_lossy().into_owned());
    assert!(expected_ceiling.is_some());
    assert_eq!(
        envs.get("GIT_CEILING_DIRECTORIES")
            .and_then(|v| v.as_deref()),
        expected_ceiling.as_deref()
    );
    // Nonexistent relative path falls back to `std::path::absolute`, while empty paths and
    // unrepresentable platform path-list separators fail closed; filesystem root has no parent
    // ceiling, and Windows verbatim prefixes are stripped cleanly.
    let fallback_ceiling =
        git_ceiling_directory(Path::new("munio-nonexistent-ceiling-parent/child"));
    assert!(
        matches!(
            fallback_ceiling,
            Ok(Some(ref p)) if p.ends_with("munio-nonexistent-ceiling-parent")
        ),
        "expected fallback ceiling, got {fallback_ceiling:?}"
    );
    assert_eq!(
        git_ceiling_directory(Path::new("")),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        git_command(Path::new("")).err(),
        Some("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\server\share\repo")),
        std::path::PathBuf::from(r"\\server\share\repo")
    );
    assert_eq!(
        strip_windows_verbatim_prefix(Path::new(r"\\?\C:\work\repo")),
        std::path::PathBuf::from(r"C:\work\repo")
    );
    assert_eq!(
        strip_windows_verbatim_prefix(Path::new("/tmp/repo")),
        std::path::PathBuf::from("/tmp/repo")
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new(""), false),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new(""), true),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new("/tmp/a:b"), false),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new("/tmp/a;b"), false),
        Ok(std::path::PathBuf::from("/tmp/a;b"))
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new(r"\\?\C:\work\clean"), true),
        Ok(std::path::PathBuf::from(r"C:\work\clean"))
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new(r"\\?\C:\work\clean"), false),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new(r"\\?\C:\work\dir;semi"), true),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new("/tmp/a\0b"), false),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    assert_eq!(
        validate_git_ceiling_entry(Path::new("C:\\work\\a\0b"), true),
        Err("unrepresentable-git-ceiling".to_owned())
    );
    #[cfg(unix)]
    assert_eq!(git_ceiling_directory(Path::new("/")), Ok(None));

    // Control bytes in UTF-8 files (other than TAB/LF/CR) must fail closed.
    let ctrl_dir = create_private_temp_dir("munio-hygiene-ctrl");
    assert!(ctrl_dir.is_ok());
    if let Ok(guard) = ctrl_dir {
        let control_root = &guard.0;
        assert!(fs::write(control_root.join("zero-byte.txt"), b"clean\0payload").is_ok());
        assert_eq!(
            scan_file_bytes(&control_root.join("zero-byte.txt"), &lb_policy),
            Err("control-char-repository-file".to_owned())
        );
        assert!(fs::write(control_root.join("nel.dat"), "clean\u{0085}text".as_bytes()).is_ok());
        assert_eq!(
            scan_file_bytes(&control_root.join("nel.dat"), &lb_policy),
            Err("control-char-repository-file".to_owned())
        );
        assert!(fs::write(control_root.join("ok.txt"), b"clean\tline1\nline2\r\n").is_ok());
        assert_eq!(
            scan_file_bytes(&control_root.join("ok.txt"), &lb_policy),
            Ok(())
        );
    }

    // Non-root `target/` subdirectories must be scanned, and directory/gitlink
    // entries in git ls-files output must fail closed.
    let nested_dir = create_private_temp_dir("munio-hygiene-nested");
    assert!(nested_dir.is_ok());
    if let Ok(guard) = nested_dir {
        let nested_root = &guard.0;
        let nested_target = nested_root.join("docs/target");
        assert!(fs::create_dir_all(&nested_target).is_ok());
        assert!(fs::write(nested_target.join("notes.md"), "cobalt").is_ok());
        assert_eq!(
            scan_dir_no_symlinks(nested_root, &lb_policy, true),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        let gitlink_dir = nested_root.join("submod");
        assert!(fs::create_dir_all(&gitlink_dir).is_ok());
        assert_eq!(
            scan_git_ls_files_output(nested_root, b"submod\0", &lb_policy),
            Err("unsupported-gitlink-entry".to_owned())
        );
    }
    Ok(())
}

#[test]
fn normalize_strips_lowercase_combining_marks_and_folds_extended_latin_and_cherokee() {
    // U+0130 ('İ') lowercases to 'i' + U+0307; the combining dot must be stripped.
    assert_eq!(normalize_for_hygiene("PR\u{0130}SM"), "prism");
    // Latin Extended Additional (U+1E00..=U+1EFF) including U+1E8A/U+1E8B -> 'x'.
    assert_eq!(
        normalize_for_hygiene("\u{1E02}\u{1E1E}\u{1E3E}\u{1E54}\u{1E7C}\u{1E8A}"),
        "bfmpvx"
    );
    // Cherokee & Armenian Latin lookalikes (including U+13DF -> 'c').
    assert_eq!(
        normalize_for_hygiene(
            "\u{13AA}\u{13F4}\u{13DF}\u{13A0}\u{13AC}\u{13BB}\u{13C6}\u{0578}\u{0585}\u{057D}\u{13D9}\u{13B3}\u{13C2}"
        ),
        "abcdehinouvwz"
    );
}

#[test]
fn decoding_and_spaced_prefix_normalization_reject_encoded_and_spaced_variants()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut policy = TextHygienePolicy::default();
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);

    // Numeric HTML entities (decimal & hex), percent-encoding, and Unicode/hex escapes.
    for encoded in [
        "&#99;&#111;&#98;&#97;&#108;&#116;",
        "&#x63;&#x6f;&#x62;&#x61;&#x6c;&#x74;",
        "&#X43;&#X4F;balt",
        "%63%6f%62%61%6c%74",
        "%2563%256f%2562%2561%256c%2574",
        "\\u0063\\u006f\\u0062\\u0061\\u006c\\u0074",
        "\\u{63}\\u{6f}balt",
        "\\U00000063obalt",
        "\\x63\\x6fbalt",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(encoded, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected encoded rejection for `{encoded}`"
        );
    }

    // UTF-16 surrogate pair decoding (`\uD835\uDC1C` -> Mathematical Bold Small C -> `c`).
    assert_eq!(normalize_for_hygiene("\\uD835\\uDC1Cobalt"), "cobalt");

    // Letter-spaced numbered, Roman-numeral, and lettered prefixes.
    for spaced_numbered in [
        "e p o c h 0",
        "e.p.o.c.h 12",
        "e p o c h I I",
        "e-p-o-c-h one",
        "e p o c h 1 a",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(spaced_numbered, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected spaced numbered prefix rejection for `{spaced_numbered}`"
        );
    }
    for spaced_lettered in ["c h a n n e l a", "c.h.a.n.n.e.l b"] {
        assert_eq!(
            validate_text_neutrality_with_policy(spaced_lettered, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected spaced lettered prefix rejection for `{spaced_lettered}`"
        );
    }

    // Benign controls must pass cleanly.
    for benign in [
        "100% complete and 50% faster",
        "invalid percent %ZZ stays literal",
        "non-utf8 %FF%FE stays literal",
        "benign entity &#x2605; and &unknown;",
        "c h a n n e l alpha",
        "e p o c h alpha",
        "epoch release notes",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign, &policy),
            Ok(()),
            "expected benign control `{benign}` to pass"
        );
    }

    // Edge-case boundaries for encoding decoder (truncated, zero-padded, overlong, non-hex, offsets > 0).
    assert_eq!(decode_obfuscated_encodings("x#65;"), "x#65;");
    assert_eq!(decode_obfuscated_encodings("&#123"), "&#123");
    assert_eq!(decode_obfuscated_encodings("&#00000065;"), "A");
    assert_eq!(decode_obfuscated_encodings("&#x0000041;"), "A");
    assert_eq!(decode_obfuscated_encodings("&#0000065;"), "A");
    assert_eq!(decode_obfuscated_encodings("&#x000041;"), "A");
    let overlong_dec = format!("&#{}65;", "0".repeat(72));
    assert_eq!(decode_obfuscated_encodings(&overlong_dec), overlong_dec);
    let overlong_hex = format!("&#x{}41;", "0".repeat(72));
    assert_eq!(decode_obfuscated_encodings(&overlong_hex), overlong_hex);
    assert_eq!(decode_obfuscated_encodings("%6"), "%6");
    assert_eq!(decode_obfuscated_encodings("%61%6"), "a%6");
    assert_eq!(decode_obfuscated_encodings("%4A"), "J");

    // Linear-work and mixed valid/invalid UTF-8 percent-decoding regressions.
    let valid_n = "%61".repeat(64);
    let valid_4n = "%61".repeat(256);
    let (out_vn, changed_vn, visits_vn) = decode_obfuscated_encodings_once_counted(&valid_n);
    let (out_v4n, changed_v4n, visits_v4n) = decode_obfuscated_encodings_once_counted(&valid_4n);
    assert_eq!(out_vn, "a".repeat(64));
    assert!(changed_vn);
    assert_eq!(out_v4n, "a".repeat(256));
    assert!(changed_v4n);
    assert_eq!(visits_vn, 64 * 3 + 1);
    assert_eq!(visits_v4n, 256 * 3 + 1);
    assert!(visits_v4n <= visits_vn * 4);

    let invalid_n = "%FF".repeat(64);
    let invalid_4n = "%FF".repeat(256);
    let (out_in, changed_in, visits_in) = decode_obfuscated_encodings_once_counted(&invalid_n);
    let (out_i4n, changed_i4n, visits_i4n) = decode_obfuscated_encodings_once_counted(&invalid_4n);
    assert_eq!(out_in, invalid_n);
    assert!(!changed_in);
    assert_eq!(out_i4n, invalid_4n);
    assert!(!changed_i4n);
    assert_eq!(visits_in, 64 * 3 + 1);
    assert_eq!(visits_i4n, 256 * 3 + 1);
    assert!(visits_i4n <= visits_in * 4);

    assert_eq!(
        decode_obfuscated_encodings_once("%FF%FE"),
        ("%FF%FE".to_owned(), false)
    );
    assert_eq!(
        decode_obfuscated_encodings_once("%C3"),
        ("%C3".to_owned(), false)
    );
    assert_eq!(
        decode_obfuscated_encodings_once("%61%C3"),
        ("a\u{FFFD}".to_owned(), true)
    );
    assert_eq!(
        decode_obfuscated_encodings_once("%FF%63%6f%62%61%6c%74"),
        ("\u{FFFD}cobalt".to_owned(), true)
    );
    assert_eq!(
        decode_obfuscated_encodings_once("%63%6f%62%61%6c%74%FF"),
        ("cobalt\u{FFFD}".to_owned(), true)
    );
    assert_eq!(
        decode_obfuscated_encodings_once("%FF%63%6f%62%61%6c%74%80"),
        ("\u{FFFD}cobalt\u{FFFD}".to_owned(), true)
    );
    for mixed_encoded in [
        "%FF%63%6f%62%61%6c%74",
        "%63%6f%62%61%6c%74%FF",
        "%FF%63%6f%62%61%6c%74%80",
        "%25FF%2563%256f%2562%2561%256c%2574%FF",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(mixed_encoded, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected mixed invalid/valid percent-encoded rejection for `{mixed_encoded}`"
        );
    }
    assert_eq!(decode_obfuscated_encodings("a\\"), "a\\");
    assert_eq!(decode_obfuscated_encodings("au0061"), "au0061");
    assert_eq!(decode_obfuscated_encodings("\\u{123"), "\\u{123");
    assert_eq!(decode_obfuscated_encodings("\\u{0000041}"), "\\u{0000041}");
    assert_eq!(decode_obfuscated_encodings("\\u{000041}"), "A");
    assert_eq!(decode_obfuscated_encodings("\\u12"), "\\u12");
    assert_eq!(decode_obfuscated_encodings("\\u+061"), "\\u+061");
    assert_eq!(
        decode_obfuscated_encodings("xx\\uD835\\uDC1C"),
        "xx\u{1D41C}"
    );
    assert_eq!(decode_obfuscated_encodings("\\U1234"), "\\U1234");
    assert_eq!(decode_obfuscated_encodings("\\U+0000061"), "\\U+0000061");
    assert_eq!(decode_obfuscated_encodings("x\\U00000061"), "xa");
    assert_eq!(decode_obfuscated_encodings("\\x1"), "\\x1");
    assert_eq!(decode_obfuscated_encodings("\\x+1"), "\\x+1");
    assert_eq!(decode_obfuscated_encodings("x\\x61"), "xa");
    assert_eq!(parse_hex_byte(b"a"), None);
    assert_eq!(parse_hex_byte(b"+1"), None);

    // Spaced numbered prefix respects min_digits > 1.
    let mut two_digit_policy = TextHygienePolicy::default();
    two_digit_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 2);
    assert_eq!(
        validate_text_neutrality_with_policy("e p o c h 1", &two_digit_policy),
        Ok(())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("e p o c h 12", &two_digit_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    Ok(())
}

#[test]
fn trailing_dot_fqdns_enclosed_unicode_html_quotes_and_spelled_ratios()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut policy = TextHygienePolicy::default();
    let forbidden = "forbiddenword";
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(forbidden.as_bytes())?);
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"milestone")?, 1);

    // Trailing-dot FQDNs for reserved internal suffixes and custom domains.
    let fqdn_internal = ["connect to api.prod", "internal."].join(".");
    assert_eq!(
        validate_no_internal_endpoints(&fqdn_internal),
        Err("forbidden-internal-endpoint".to_owned())
    );
    let fqdn_cluster = ["connect to svc", "cluster", "local."].join(".");
    assert_eq!(
        validate_no_internal_endpoints(&fqdn_cluster),
        Err("forbidden-internal-endpoint".to_owned())
    );
    let benign_fqdn = ["benign api.prod", "internal", "example.org"].join(".");
    assert_eq!(validate_no_internal_endpoints(&benign_fqdn), Ok(()));
    assert!(!is_hostname_right_boundary(".-hyphen"));
    assert_eq!(MAX_GIT_STDERR_BYTES, 1_048_576);

    // Enclosed alphanumerics (all ranges, offset >= 2 to kill `-` -> `/`), and Roman numerals.
    for (ch, expected) in [
        ('\u{249E}', Some('c')),
        ('\u{24B8}', Some('c')),
        ('\u{24D2}', Some('c')),
        ('\u{1F132}', Some('c')),
        ('\u{1F152}', Some('c')),
        ('\u{1F172}', Some('c')),
    ] {
        assert_eq!(fold_math_alphanumeric(ch), expected);
    }
    assert_eq!(expand_roman_numeral('\u{2169}'), Some("x"));
    assert_eq!(expand_roman_numeral('\u{2179}'), Some("x"));
    assert_eq!(expand_roman_numeral('\u{2162}'), Some("iii"));
    assert_eq!(expand_roman_numeral('\u{2172}'), Some("iii"));

    // Exact boundary checks for HTML tag scanning and zero-padded numeric HTML entities.
    let unquoted_nested_lt = format!("a <div {}<x{}", "a".repeat(20), "b".repeat(4_200));
    assert!(strip_html_markup(&unquoted_nested_lt).is_ok());
    let short_tag_at_high_offset = format!("{}<div a", "x".repeat(2_050));
    assert!(strip_html_markup(&short_tag_at_high_offset).is_ok());
    let offset_oversized = format!("xx<div x={}", "a".repeat(4_096));
    assert_eq!(
        strip_html_markup(&offset_oversized),
        Err("malformed-html-markup".to_owned())
    );
    assert_eq!(decode_obfuscated_encodings("&#000"), "&#000");
    assert_eq!(decode_obfuscated_encodings("&#0;"), "\0");
    assert_eq!(decode_obfuscated_encodings("&#000;"), "\0");
    assert_eq!(decode_obfuscated_encodings("&#;"), "&#;");
    let exact_64_zeros = format!("&#{}0000065;", "0".repeat(64));
    assert_eq!(decode_obfuscated_encodings(&exact_64_zeros), "A");
    let over_64_zeros = format!("&#{}0000065;", "0".repeat(65));
    assert_eq!(decode_obfuscated_encodings(&over_64_zeros), over_64_zeros);

    // Non-separator second boundary in 3-fragment concatenation must not match.
    assert_eq!(
        validate_public_neutrality_with_policy("for-bid^denword", &policy),
        Ok(())
    );

    // `.gitattributes` comments and benign lines must pass, and pure-deletion hunks are tracked.
    assert!(!line_disables_git_diff("# *.txt -diff"));
    let benign_attr_patch = "\
diff --git a/.gitattributes b/.gitattributes
--- a/.gitattributes
+++ b/.gitattributes
@@ -1,1 +0,0 @@
-old_line
@@ -0,0 +1,2 @@
+# *.txt -diff
+*.rs text eol=lf
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,1 +0,0 @@
-Binary files a/x and b/x differ
";
    assert_eq!(
        validate_git_patch_added_content_with_limit(benign_attr_patch, &policy, 4096),
        Ok(())
    );

    // Enclosed alphanumerics, single-codepoint Roman numerals, and 3-part punctuation splits.
    let circled = "\u{24D5}\u{24DE}\u{24E1}\u{24D1}\u{24D8}\u{24D3}\u{24D3}\u{24D4}\u{24DD}\u{24E6}\u{24DE}\u{24E1}\u{24D3}";
    assert_eq!(
        validate_public_neutrality_with_policy(circled, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("milestone \u{2160}", &policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("forb,idden;word", &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // Quote-aware HTML stripping, oversized unclosed tag rejection, and zero-padded entities.
    let quoted_gt = "forb<span data-x=\"a>b\"></span>iddenword";
    assert_eq!(
        validate_public_neutrality_with_policy(quoted_gt, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let oversized_tag = format!("<div data-a=\"{}\">", "x".repeat(5000));
    assert_eq!(
        validate_public_neutrality_with_policy(&oversized_tag, &policy),
        Err("malformed-html-markup".to_owned())
    );
    let zero_padded = "&#000000000102;orbiddenword";
    assert_eq!(
        validate_public_neutrality_with_policy(zero_padded, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // Unicode full-stop variants (U+3002, U+FF61, U+FE52) normalize to `.` for hostname checks.
    for dot_variant in ["\u{3002}", "\u{FF61}", "\u{FE52}"] {
        let obfuscated_host = ["api", "prod", "internal"].join(dot_variant);
        assert_eq!(
            validate_no_internal_endpoints(&obfuscated_host),
            Err("forbidden-internal-endpoint".to_owned())
        );
    }

    // Spelled-out cardinal numerators and secondary /10 scales are caught inside score context,
    // while ordinary test tallies without score context remain allowed.
    let ctx_score = ["sco", "re"].concat();
    let ctx_rated = ["ra", "ted"].concat();
    let d100 = 100u32;
    let d10 = 10u32;
    assert_eq!(
        contains_ratio_score(&format!("{ctx_score} ninety-five out of {d100}"), d100),
        Ok(true)
    );
    assert_eq!(
        contains_ratio_score(&format!("{ctx_score} nine / {d10}"), d10),
        Ok(true)
    );
    assert_eq!(
        contains_ratio_score(&format!("{ctx_rated} 9/{d10} overall"), d10),
        Ok(true)
    );
    assert_eq!(
        contains_ratio_score(&format!("9/{d10} tests passed"), d10),
        Ok(false)
    );
    assert_eq!(
        contains_ratio_score(&format!("{ctx_score} unknown / {d100}"), d100),
        Ok(false)
    );
    assert_eq!(
        contains_ratio_score(&format!("{ctx_score} foo / {d100}"), d100),
        Ok(false)
    );
    assert_eq!(is_spelled_score_numerator("one two three four"), Some(4));
    Ok(())
}

#[test]
fn hermetic_git_commit_range_scans_hunks_attributes_merges_trailers_and_historical_blobs()
-> Result<(), String> {
    let mut policy = TextHygienePolicy::default();
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"forbiddenword").map_err(|e| e.to_string())?);

    // Content-bearing hermetic Git repository (zero `git init`, zero `chmod`).
    let repo = create_private_temp_dir("munio-git-content")?;
    let git_dir = repo.0.join(".git");
    fs::create_dir_all(git_dir.join("objects")).map_err(|e| e.to_string())?;
    fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    // Deliberately set `color.ui = always` in repo-local config to prove `-c color.ui=never`.
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n[color]\n\tui = always\n",
    )
    .map_err(|e| e.to_string())?;

    fn sha1_raw(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (idx, word) in h.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn hex_of(raw: &[u8; 20]) -> String {
        let mut s = String::with_capacity(40);
        for b in raw {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn zlib_stored(raw: &[u8]) -> Result<Vec<u8>, String> {
        let len = u16::try_from(raw.len()).map_err(|_| "git-object-too-large".to_owned())?;
        let mut out = Vec::with_capacity(2 + 5 + raw.len() + 4);
        out.extend_from_slice(&[0x78, 0x01, 0x01]);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(raw);
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in raw {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
        Ok(out)
    }

    let write_obj = |kind: &str, body: &[u8]| -> Result<([u8; 20], String), String> {
        let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
        raw.extend_from_slice(body);
        let digest = sha1_raw(&raw);
        let hex = hex_of(&digest);
        let obj_dir = git_dir.join("objects").join(&hex[..2]);
        fs::create_dir_all(&obj_dir).map_err(|e| e.to_string())?;
        fs::write(obj_dir.join(&hex[2..]), zlib_stored(&raw)?).map_err(|e| e.to_string())?;
        Ok((digest, hex))
    };

    let write_tree = |files: &[(&str, &[u8])]| -> Result<String, String> {
        let mut sorted: Vec<(&str, &[u8])> = files.to_vec();
        sorted.sort_by_key(|(name, _)| *name);
        let mut body = Vec::new();
        for (name, content) in sorted {
            let (blob_raw, _) = write_obj("blob", content)?;
            body.extend_from_slice(format!("100644 {name}\0").as_bytes());
            body.extend_from_slice(&blob_raw);
        }
        Ok(write_obj("tree", &body)?.1)
    };

    let write_commit = |tree: &str, parents: &[&str], msg: &str| -> Result<String, String> {
        let mut body = format!("tree {tree}\n");
        for p in parents {
            body.push_str(&format!("parent {p}\n"));
        }
        body.push_str(
            "author Jane Doe <jane@example.org> 1796083200 +0000\n\
             committer Jane Doe <jane@example.org> 1796083200 +0000\n\n",
        );
        body.push_str(msg);
        body.push_str("\n\nSigned-off-by: Jane Doe <jane@example.org>\n");
        let (_, oid) = write_obj("commit", body.as_bytes())?;
        fs::write(git_dir.join("refs/heads/main"), format!("{oid}\n"))
            .map_err(|e| e.to_string())?;
        Ok(oid)
    };

    let t_base = write_tree(&[("README.md", b"hello\n")])?;
    let c_base = write_commit(&t_base, &[], "chore: base")?;

    // 1. Line starting with `++ ` inside a hunk (`+++ ...` in unified diff) is scanned.
    let t_plus = write_tree(&[("README.md", b"hello\n++ forbiddenword\n")])?;
    let c_plus = write_commit(&t_plus, &[&c_base], "docs: add note")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_plus}"),
            &policy,
            true
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 2. `.gitattributes` attempting `-diff` override is rejected.
    let t_attr = write_tree(&[
        ("README.md", b"hello\n"),
        (".gitattributes", b"*.txt -diff\n"),
    ])?;
    let c_attr = write_commit(&t_attr, &[&c_base], "chore: attrs")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_attr}"),
            &policy,
            true
        ),
        Err("forbidden-gitattributes-diff-override".to_owned())
    );

    // 3. Historical forbidden filename added in an earlier commit and deleted later is rejected.
    let t_bad_name = write_tree(&[("README.md", b"hello\n"), ("forbiddenword.txt", b"ok\n")])?;
    let c_bad_name = write_commit(&t_bad_name, &[&c_base], "chore: add file")?;
    let c_del_name = write_commit(&t_base, &[&c_bad_name], "chore: delete file")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_del_name}"),
            &policy,
            true
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 4. Merge-resolution addition followed by a cleanup commit is still caught via `--diff-merges=first-parent`.
    let t_side = write_tree(&[("README.md", b"hello\n"), ("side.txt", b"clean\n")])?;
    let c_side = write_commit(&t_side, &[&c_base], "chore: side")?;
    let t_evil_merge = write_tree(&[
        ("README.md", b"hello\n"),
        ("side.txt", b"clean\n"),
        ("merge.txt", b"forbiddenword\n"),
    ])?;
    let c_evil_merge = write_commit(&t_evil_merge, &[&c_base, &c_side], "merge: branch")?;
    let c_cleanup = write_commit(&t_side, &[&c_evil_merge], "chore: cleanup")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_cleanup}"),
            &policy,
            true
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 5. Contributor trailers (Co-authored-by, Signed-off-by) are included in commit-range
    // identity extraction, while non-contributor trailers are ignored.
    let c_trailer = write_commit(
        &t_base,
        &[&c_base],
        "chore: paired change\n\nCo-authored-by: Alice Coauthor <Alice.Co@Example.ORG>\nSigned-off-by: Bob Signoff <Bob.Sign@Example.ORG>\nReviewed-by: Carol Reviewer <Carol@Example.ORG>",
    )?;
    let trailer_ids = collect_commit_range_identities(&repo.0, &c_base, &c_trailer)?;
    assert!(trailer_ids.contains("alice coauthor"));
    assert!(trailer_ids.contains("alice.co@example.org"));
    assert!(trailer_ids.contains("bob signoff"));
    assert!(trailer_ids.contains("bob.sign@example.org"));
    assert!(!trailer_ids.contains("carol@example.org"));

    let parsed_bare = parse_commit_identities(
        "Jane\x1fjane@example.org\x1fJane\x1fjane@example.org\x1fCo-authored-by: bare_handle\nSigned-off-by:   \nNot-A-Trailer\n\0",
    )?;
    assert!(parsed_bare.contains("bare_handle"));
    assert!(parsed_bare.contains("jane@example.org"));
    assert!(!parsed_bare.contains("not-a-trailer"));

    // 6. Historical blobs added and later deleted are validated with the full file policy
    // (invalid UTF-8, binary PNG, control char, bidi control) while clean UTF-8 passes.
    let t_bad_utf8 = write_tree(&[("README.md", b"hello\n"), ("bad.txt", &[0xFF, 0xFE, b'\n'])])?;
    let c_bad_utf8 = write_commit(&t_bad_utf8, &[&c_base], "chore: add bad utf8")?;
    let c_del_utf8 = write_commit(&t_base, &[&c_bad_utf8], "chore: remove bad utf8")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_del_utf8}"),
            &policy,
            true
        ),
        Err("invalid-utf8-repository-file".to_owned())
    );

    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let t_png = write_tree(&[("README.md", b"hello\n"), ("logo.png", png_bytes)])?;
    let c_png = write_commit(&t_png, &[&c_base], "chore: add png")?;
    let c_del_png = write_commit(&t_base, &[&c_png], "chore: remove png")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_del_png}"),
            &policy,
            true
        ),
        Err("unverifiable-binary-file".to_owned())
    );

    let t_ctrl = write_tree(&[("README.md", b"hello\n"), ("bell.txt", b"ok\x07\n")])?;
    let c_ctrl = write_commit(&t_ctrl, &[&c_base], "chore: add bell")?;
    let c_del_ctrl = write_commit(&t_base, &[&c_ctrl], "chore: remove bell")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_del_ctrl}"),
            &policy,
            true
        ),
        Err("control-char-repository-file".to_owned())
    );

    let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
    let bidi_blob = format!("clean {bidi_rlo} text\n");
    let t_bidi = write_tree(&[
        ("README.md", b"hello\n"),
        ("bidi.txt", bidi_blob.as_bytes()),
    ])?;
    let c_bidi = write_commit(&t_bidi, &[&c_base], "chore: add bidi")?;
    let c_del_bidi = write_commit(&t_base, &[&c_bidi], "chore: remove bidi")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_del_bidi}"),
            &policy,
            true
        ),
        Err("forbidden-bidi-control".to_owned())
    );

    let t_clean = write_tree(&[("README.md", b"hello\n"), ("notes.txt", b"plain text\n")])?;
    let c_clean = write_commit(&t_clean, &[&c_base], "chore: add clean note")?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_clean}"),
            &policy,
            true
        ),
        Ok(())
    );

    // Zero-OID entry is skipped cleanly; aggregate byte budget is enforced strictly.
    let zero_oid = "0".repeat(40);
    assert_eq!(
        validate_git_historical_blobs_with_budget(
            &repo.0,
            &[("100644".to_owned(), zero_oid, "deleted.txt".to_owned())],
            &policy,
            1024,
            1024,
        ),
        Ok(())
    );
    let (_, note_oid) = write_obj("blob", b"plain text\n")?;
    let blob_entry = vec![("100644".to_owned(), note_oid, "notes.txt".to_owned())];
    assert_eq!(
        validate_git_historical_blobs_with_budget(&repo.0, &blob_entry, &policy, 64, 11),
        Ok(())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget(&repo.0, &blob_entry, &policy, 64, 10),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget(&repo.0, &blob_entry, &policy, 64, 9),
        Err("oversized-hygiene-input".to_owned())
    );

    // Repository binding: a linked worktree `.git` file at `wt` succeeds under
    // `GIT_CEILING_DIRECTORIES`, while a non-Git subdirectory inside `repo` fails closed
    // with `git-repository-not-found` instead of climbing up to `repo/.git`.
    let wt = create_private_temp_dir("munio-git-worktree")?;
    let git_dir_portable = git_dir.to_string_lossy().replace('\\', "/");
    fs::write(wt.0.join(".git"), format!("gitdir: {git_dir_portable}\n"))
        .map_err(|e| e.to_string())?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &wt.0,
            &format!("{c_base}..{c_clean}"),
            &policy,
            true,
        ),
        Ok(())
    );
    let nested_non_repo = repo.0.join("nested-non-repo");
    fs::create_dir_all(&nested_non_repo).map_err(|e| e.to_string())?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &nested_non_repo,
            &format!("{c_base}..{c_clean}"),
            &policy,
            true,
        ),
        Err("git-repository-not-found".to_owned())
    );
    // Unrepresentable Unix `GIT_CEILING_DIRECTORIES` parent (legal directory name containing `:`)
    // must fail closed before spawning Git instead of losing the ceiling and discovering `repo/.git`.
    #[cfg(unix)]
    {
        let colon_parent_nested = repo.0.join("dir:with:colon").join("nested");
        fs::create_dir_all(&colon_parent_nested).map_err(|e| e.to_string())?;
        assert_eq!(
            git_command(&colon_parent_nested).err(),
            Some("unrepresentable-git-ceiling".to_owned())
        );
        assert_eq!(
            validate_git_commit_range_with_policy(
                &colon_parent_nested,
                &format!("{c_base}..{c_clean}"),
                &policy,
                true,
            ),
            Err("unrepresentable-git-ceiling".to_owned())
        );
    }

    // Missing objects + promisor lazy-fetch ban (`GIT_NO_LAZY_FETCH=1` + `GIT_ALLOW_PROTOCOL=""`):
    // configure a promisor remote pointing to a local full-object mirror on disk and delete
    // a referenced blob, tree, and parent commit in turn; each must fail closed with
    // `missing-git-object` without fetching from the promisor mirror.
    let mirror = create_private_temp_dir("munio-git-promisor-mirror")?;
    let mirror_git = mirror.0.join(".git");
    fs::create_dir_all(mirror_git.join("objects")).map_err(|e| e.to_string())?;
    fs::create_dir_all(mirror_git.join("refs/heads")).map_err(|e| e.to_string())?;
    fs::write(mirror_git.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(
        mirror_git.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
    )
    .map_err(|e| e.to_string())?;
    let (_, missing_blob_oid) = write_obj("blob", b"unique-promisor-blob\n")?;
    let mirror_blob_dir = mirror_git.join("objects").join(&missing_blob_oid[..2]);
    fs::create_dir_all(&mirror_blob_dir).map_err(|e| e.to_string())?;
    let repo_blob_path = git_dir
        .join("objects")
        .join(&missing_blob_oid[..2])
        .join(&missing_blob_oid[2..]);
    let saved_blob_bytes = fs::read(&repo_blob_path).map_err(|e| e.to_string())?;
    fs::write(
        mirror_blob_dir.join(&missing_blob_oid[2..]),
        &saved_blob_bytes,
    )
    .map_err(|e| e.to_string())?;
    let t_promisor = write_tree(&[
        ("README.md", b"hello\n"),
        ("promisor.txt", b"unique-promisor-blob\n"),
    ])?;
    let c_promisor = write_commit(&t_promisor, &[&c_base], "chore: promisor fixture")?;
    let mirror_portable = mirror.0.to_string_lossy().replace('\\', "/");
    let mirror_url = if mirror_portable.starts_with('/') {
        format!("file://{mirror_portable}")
    } else {
        format!("file:///{mirror_portable}")
    };
    fs::write(
        git_dir.join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 1\n\tfilemode = false\n\tbare = false\n\
             [extensions]\n\tpartialclone = origin\n\
             [remote \"origin\"]\n\turl = {mirror_url}\n\tpromisor = true\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::remove_file(&repo_blob_path).map_err(|e| e.to_string())?;
    let missing_blob_start = Instant::now();
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_promisor}"),
            &policy,
            true,
        ),
        Err("missing-git-object".to_owned())
    );
    assert!(missing_blob_start.elapsed() < Duration::from_secs(15));
    // Restore blob and verify missing tree object fails closed with `missing-git-object`.
    fs::write(&repo_blob_path, &saved_blob_bytes).map_err(|e| e.to_string())?;
    let repo_tree_path = git_dir
        .join("objects")
        .join(&t_promisor[..2])
        .join(&t_promisor[2..]);
    let saved_tree_bytes = fs::read(&repo_tree_path).map_err(|e| e.to_string())?;
    fs::remove_file(&repo_tree_path).map_err(|e| e.to_string())?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_promisor}"),
            &policy,
            true,
        ),
        Err("missing-git-object".to_owned())
    );
    // Restore tree and verify missing parent commit in merge-base traversal fails closed
    // across both commit-range validation and commit-identity collection.
    fs::write(&repo_tree_path, &saved_tree_bytes).map_err(|e| e.to_string())?;
    let c_mid = write_commit(&t_promisor, &[&c_base], "chore: mid commit")?;
    let c_tip = write_commit(&t_promisor, &[&c_mid], "chore: tip commit")?;
    let mid_commit_path = git_dir.join("objects").join(&c_mid[..2]).join(&c_mid[2..]);
    fs::remove_file(&mid_commit_path).map_err(|e| e.to_string())?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &repo.0,
            &format!("{c_base}..{c_tip}"),
            &policy,
            true,
        ),
        Err("missing-git-object".to_owned())
    );
    assert_eq!(
        super::collect_commit_range_identities(&repo.0, &c_base, &c_tip),
        Err("missing-git-object".to_owned())
    );

    Ok(())
}

#[test]
fn bidi_controls_are_rejected_raw_and_encoded() {
    let policy = TextHygienePolicy::default();
    let mut samples: Vec<String> = [0x061C, 0x200E, 0x200F, 0x202A, 0x202E, 0x2066, 0x2069]
        .into_iter()
        .filter_map(char::from_u32)
        .map(|ch| format!("normal {ch} text"))
        .collect();
    samples.push(format!("encoded &#x202{}; override", "E"));
    samples.push(format!("encoded %E2%80%{} override", "AE"));
    for sample in &samples {
        assert_eq!(
            validate_text_neutrality_with_policy(sample, &policy),
            Err("forbidden-bidi-control".to_owned()),
            "expected bidi rejection for {sample:?}"
        );
    }
    assert_eq!(
        validate_text_neutrality_with_policy("plain ASCII and café text", &policy),
        Ok(())
    );
}

#[test]
fn expanded_confusables_romans_ignorables_entities_markdown_and_hosts() -> Result<(), String> {
    let mut policy = TextHygienePolicy::default();
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt").map_err(|e| e.to_string())?);
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch").map_err(|e| e.to_string())?, 1);

    // Small-capitals, Cyrillic, letterlike, regional indicators, modifier letters, and Roman numerals.
    assert_eq!(
        normalize_for_hygiene("\u{0299}\u{A730}\u{0262}\u{029C}\u{029F}\u{A7AF}\u{A731}"),
        "bfghlqs"
    );
    assert_eq!(
        normalize_for_hygiene("\u{0454}\u{04BB}\u{051B}\u{051D}\u{04CF}\u{04AB}\u{04AF}"),
        "ehqwlcy"
    );
    assert_eq!(
        normalize_for_hygiene("\u{212B}\u{212A}\u{2113}\u{2139}\u{2145}\u{2147}\u{2148}\u{2149}"),
        "aklideij"
    );
    assert_eq!(
        normalize_for_hygiene("\u{1F1E8}\u{1F1F4}\u{1F1E7}\u{1F1E6}\u{1F1F1}\u{1F1F9}"),
        "cobalt"
    );
    assert_eq!(
        normalize_for_hygiene("\u{1D2C}\u{1D43}\u{2071}\u{207F}"),
        "aain"
    );
    assert_eq!(
        normalize_for_hygiene("\u{216D}o\u{0299}a\u{216C}t"),
        "cobalt"
    );
    assert_eq!(
        normalize_for_hygiene(
            "\u{2160} \u{2161} \u{2163} \u{2169} \u{216B} \u{216C} \u{216D} \u{216E} \u{216F}"
        ),
        "i ii iv x xii l c d m"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("Deliverable for epoch \u{2161}", &policy),
        Err("forbidden-transient-planning-label".to_owned())
    );

    // Default-ignorable shorthand format controls and tag/VS supplement planes are stripped.
    let with_ignorable = format!("co{}ba{}lt", '\u{1BCA0}', '\u{E0FFF}');
    assert_eq!(
        validate_public_neutrality_with_policy(&with_ignorable, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // HTML5 named entities (punctuation, whitespace, accented letters, and bidi entities).
    let entity_host = ["host&period;zone&period;", "internal&colon;443"].concat();
    let expected_host = ["host.zone", "internal:443"].join(".");
    assert_eq!(decode_obfuscated_encodings(&entity_host), expected_host);
    assert_eq!(
        validate_public_neutrality_with_policy("co&ZeroWidthSpace;balt", &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let lrm_entity = format!("&{};", "lrm");
    assert_eq!(
        validate_public_neutrality_with_policy(&format!("hello {lrm_entity} world"), &policy),
        Err("forbidden-bidi-control".to_owned())
    );

    // Markdown rendering view catches link/image/emphasis/code/escape-split markers and hosts.
    for obfuscated in [
        "[co](https://example.com)balt",
        "![co](https://example.com)balt",
        "co`ba`lt",
        "co**ba**lt",
        "co~~ba~~lt",
        "co\\*\\*balt",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(obfuscated, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected markdown view to reject: {obfuscated}"
        );
    }
    let md_host = ["[app.](https://example.com)corp", "internal"].join(".");
    assert_eq!(
        validate_no_internal_endpoints(&md_host),
        Err("forbidden-internal-endpoint".to_owned())
    );

    // Authority forms and Unicode labels for `.internal`.
    for host in [
        ["https://client@host", "internal:8443/api"].join("."),
        ["//host", "internal/path"].join("."),
        ["host", "internal:443"].join("."),
        ["ops@host", "internal"].join("."),
        ["caf\u{00E9}.zone", "internal"].join("."),
        ["https://caf\u{00E9}", "internal/v1"].join("."),
    ] {
        assert_eq!(
            validate_no_internal_endpoints(&host),
            Err("forbidden-internal-endpoint".to_owned()),
            "expected internal host rejection for: {host}"
        );
    }
    assert_eq!(
        validate_no_internal_endpoints("Release is verified on self.internal."),
        Ok(())
    );
    let word_slashes = ["word//host", "internal"].join(".");
    assert_eq!(validate_no_internal_endpoints(&word_slashes), Ok(()));

    // Markdown edge cases: non-zero image offset, parens in label, trailing escapes/bangs, and oversized URLs.
    assert_eq!(
        strip_markdown_formatting("xx![co](https://example.com)balt"),
        ("xxcobalt".to_owned(), true)
    );
    assert_eq!(
        strip_markdown_formatting("xx[a)](https://example.com)b"),
        ("xxa)b".to_owned(), true)
    );
    assert_eq!(
        strip_markdown_formatting("xx[abcdef](u)b"),
        ("xxabcdefb".to_owned(), true)
    );
    assert_eq!(
        contains_domain_suffix_checked(
            "xexample.org and sub.example.org",
            "example.org",
            &mut HashMemo::new()
        ),
        Ok(true)
    );
    let patch_with_del = concat!(
        "diff --git a/README.md b/README.md\n",
        "+++ b/README.md\n",
        "@@ -1,1 +1,1 @@\n",
        "-old line\n",
        "\\ No newline at end of file\n",
        "+safe replacement\n",
    );
    assert_eq!(
        validate_git_patch_added_content_with_limit(
            patch_with_del,
            &TextHygienePolicy::default(),
            4096
        ),
        Ok(())
    );
    assert_eq!(
        strip_markdown_formatting("a`b*c~d"),
        ("abcd".to_owned(), true)
    );
    assert_eq!(strip_markdown_formatting("a\\"), ("a\\".to_owned(), false));
    assert_eq!(strip_markdown_formatting("a!"), ("a!".to_owned(), false));
    assert_eq!(strip_markdown_formatting("!a"), ("!a".to_owned(), false));
    let long_md_url = format!("xx[co](https://example.com/{})", "a".repeat(5_000));
    assert_eq!(
        strip_markdown_formatting(&long_md_url),
        (long_md_url, false)
    );
    let utf8_boundary_md = format!("[{}\u{04BD}](https://example.com)", "a".repeat(4_094));
    assert!(!strip_markdown_formatting(&utf8_boundary_md).1);

    // Linear-time HTML comment stripping and benign unclosed `<` prose vs convincing unclosed tag.
    let unclosed_comments = "<!--".repeat(400);
    let (_, changed, comment_scans) = strip_html_markup_counted(&unclosed_comments)?;
    assert!(!changed);
    assert_eq!(
        comment_scans, 1,
        "unclosed comments must be scanned only once, saw {comment_scans}"
    );
    let (closed_out, closed_changed, closed_scans) =
        strip_html_markup_counted("<!-- 1234567890 --><a:b x=1>hi</a:b>")?;
    assert_eq!(closed_out, "hi");
    assert!(closed_changed);
    assert_eq!(closed_scans, 1);
    let benign_lt = format!("if x <alpha and y = 1 {} plain prose", "word ".repeat(1100));
    assert!(strip_html_markup(&benign_lt).is_ok());
    let space_before_eq = format!("xx<div =a{}", "a".repeat(4_096));
    assert!(strip_html_markup(&space_before_eq).is_ok());
    let high_offset_short_attr = format!("{}<div x={}", "p".repeat(2_050), "a".repeat(100));
    assert!(strip_html_markup(&high_offset_short_attr).is_ok());
    let nested_lt_after_attr = format!("x<div a=1 {}<span {}", "z".repeat(20), "a".repeat(5000));
    assert!(strip_html_markup(&nested_lt_after_attr).is_ok());
    let short_name_at_eof = "<div";
    assert_eq!(
        strip_html_markup(short_name_at_eof),
        Ok(("<div".to_owned(), false))
    );
    let open_div = format!("{}div", '<');
    for attr_prefix in ["x=", "x-=", "x_=", "x:="] {
        let oversized_tag = format!("xx{open_div} {attr_prefix}{}", "a".repeat(4_096));
        assert_eq!(
            strip_html_markup(&oversized_tag),
            Err("malformed-html-markup".to_owned()),
            "expected malformed-html-markup for attr prefix {attr_prefix}"
        );
    }
    let exact_limit_short = format!("xx{open_div} x={}", "a".repeat(4_080));
    assert!(strip_html_markup(&exact_limit_short).is_ok());
    Ok(())
}

#[test]
fn generic_suffix_preserved_across_html_and_markdown_views_without_obfuscation_bypass()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        technical_compound_exemptions: BTreeSet::from([
            vec!["b".to_owned(), "tree".to_owned(), "set".to_owned()],
            vec!["c".to_owned(), "string".to_owned()],
        ]),
        ..TextHygienePolicy::default()
    };

    // Direct unit assertions on generic suffix validation and metadata boundaries.
    assert!(is_valid_generic_angle_suffix("<T>"));
    assert!(is_valid_generic_angle_suffix("<String>"));
    assert!(is_valid_generic_angle_suffix("<u8>"));
    assert!(is_valid_generic_angle_suffix("<std::string::String>"));
    assert!(is_valid_generic_angle_suffix("<T + Send>"));
    assert!(!is_valid_generic_angle_suffix("<b>"));
    assert!(!is_valid_generic_angle_suffix("<p>"));
    assert!(!is_valid_generic_angle_suffix("<T/>"));
    assert!(!is_valid_generic_angle_suffix("<a href=\"x\">"));
    assert!(!is_valid_generic_angle_suffix("<div class=x>"));
    assert!(!is_valid_generic_angle_suffix("<'a>"));
    assert!(!is_valid_generic_angle_suffix("<T;U>"));
    assert!(!is_valid_generic_angle_suffix("<T<U>"));
    let exact_limit = format!("<T{}>", "a".repeat(MAX_CLOSED_DELIM_SUFFIX_BYTES - 3));
    assert_eq!(exact_limit.len(), MAX_CLOSED_DELIM_SUFFIX_BYTES);
    assert!(is_valid_generic_angle_suffix(&exact_limit));
    let over_limit = format!("<T{}>", "a".repeat(MAX_CLOSED_DELIM_SUFFIX_BYTES - 2));
    assert_eq!(over_limit.len(), MAX_CLOSED_DELIM_SUFFIX_BYTES + 1);
    assert!(!is_valid_generic_angle_suffix(&over_limit));

    let mut meta = StrippedMarkupMeta::default();
    meta.push_stripped(1);
    meta.push_stripped(5);
    meta.push_stripped(5);
    meta.push_stripped(7);
    meta.push_stripped(10);
    meta.push_stripped(15);
    meta.push_generic_suffix_end(2);
    meta.push_generic_suffix_end(5);
    meta.push_generic_suffix_end(5);
    meta.push_generic_suffix_end(8);
    meta.push_generic_suffix_end(10);
    meta.push_generic_suffix_end(14);
    let sub = meta.sub_slice(5, 10);
    assert_eq!(sub.stripped_offsets, vec![0, 2, 5]);
    assert_eq!(sub.generic_suffix_ends, vec![0, 3, 5]);
    meta.remove_generic_suffix_end(10);
    assert_eq!(meta.generic_suffix_ends, vec![2, 5, 8, 10, 14]);
    meta.remove_generic_suffix_end(14);
    assert_eq!(meta.generic_suffix_ends, vec![2, 5, 8, 10]);

    // Underscore-preceded vs space-preceded generic tags in `strip_html_markup_with_meta`.
    let html_underscore = strip_html_markup_with_meta("foo_<T>");
    assert!(html_underscore.is_ok());
    if let Ok((stripped, changed, _, html_meta)) = html_underscore {
        assert_eq!(stripped, "foo_");
        assert!(changed);
        assert_eq!(html_meta.generic_suffix_ends, vec![4]);
    }
    let html_spaced = strip_html_markup_with_meta("foo <T>");
    assert!(html_spaced.is_ok());
    if let Ok((stripped, changed, _, html_meta)) = html_spaced {
        assert_eq!(stripped, "foo ");
        assert!(changed);
        assert!(html_meta.generic_suffix_ends.is_empty());
    }

    // Combined HTML -> Markdown link propagation with non-zero prefix (`base_out > 1`),
    // stripped tags and generic suffixes inside the link label, inside the URL, right at
    // `link_end`, and after the link, plus escaped backslash skipping an upstream offset.
    let combo_input = "ab [c<b>d</b> E<T>](https://x.y/u<b>v</b>W<U>)<V>\\*z<b>w</b> Q<R>";
    let combo_html = strip_html_markup_with_meta(combo_input);
    assert!(combo_html.is_ok());
    if let Ok((html_out, _, _, html_meta)) = combo_html {
        let (md_out, md_changed, md_meta) =
            strip_markdown_formatting_with_meta(&html_out, Some(&html_meta));
        assert!(md_changed);
        assert_eq!(md_out, "ab cd E*zw Q");
        // `ab ` (3) + `c` (1) -> stripped `<b>` at 4, `</b>` at 5; `E<T>` ends at 7;
        // link closes at 7, `<V>` sits at link_end (not preceded by ident, stripped at 7);
        // `\*` strips at 7; `<b>` at 9, `</b>` at 10; `Q<R>` ends at 12.
        assert!(md_meta.stripped_offsets.contains(&4));
        assert!(md_meta.stripped_offsets.contains(&5));
        assert!(md_meta.stripped_offsets.contains(&7));
        assert!(md_meta.stripped_offsets.contains(&9));
        assert!(md_meta.stripped_offsets.contains(&10));
        assert_eq!(md_meta.generic_suffix_ends, vec![7, 12]);
    }

    // Upstream generic suffix right at `link_end` and inside a skipped backslash escape.
    let mut synthetic_upstream = StrippedMarkupMeta::default();
    synthetic_upstream.push_stripped(2);
    synthetic_upstream.push_stripped(5);
    synthetic_upstream.push_stripped(8);
    synthetic_upstream.push_stripped(9);
    synthetic_upstream.push_stripped(11);
    synthetic_upstream.push_generic_suffix_end(5);
    synthetic_upstream.push_generic_suffix_end(8);
    synthetic_upstream.push_generic_suffix_end(9);
    synthetic_upstream.push_generic_suffix_end(10);
    synthetic_upstream.push_generic_suffix_end(12);
    // "xx[a](u)\\*yz": link is bytes 2..8 (`link_end = 8`), `\*` is 8..10 (`src_pos` jumps 8 -> 10),
    // `y` is 10, `z` is 11, EOF is 12.
    let (syn_out, syn_changed, syn_meta) =
        strip_markdown_formatting_with_meta("xx[a](u)\\*yz", Some(&synthetic_upstream));
    assert!(syn_changed);
    assert_eq!(syn_out, "xxa*yz");
    // Byte 8 (`link_end`) maps to output offset 3; byte 10 (`y`) maps to 4; byte 12 (EOF) maps to 6.
    // Byte 5 (inside URL) was discarded; byte 9 (skipped inside `\*`) does not emit a duplicate.
    assert_eq!(syn_meta.generic_suffix_ends, vec![3, 4, 6]);
    assert!(syn_meta.stripped_offsets.contains(&2));
    assert!(syn_meta.stripped_offsets.contains(&3));
    assert!(syn_meta.stripped_offsets.contains(&5));

    // Upstream generic suffix strictly inside a skipped `\*` escape must be dropped (not shifted).
    let mut skipped_gen = StrippedMarkupMeta::default();
    skipped_gen.push_generic_suffix_end(3);
    let (sk_out, sk_changed, sk_meta) =
        strip_markdown_formatting_with_meta("xx\\*y", Some(&skipped_gen));
    assert!(sk_changed);
    assert_eq!(sk_out, "xx*y");
    assert!(sk_meta.generic_suffix_ends.is_empty());

    let meta_norm = NormalizedHygieneText {
        text: "channel cstring".to_owned(),
        byte_case: vec![SourceCharCase::KnownLower; 15],
        byte_ascii_origin: vec![true; 15],
        line_break_offsets: Vec::new(),
        stripped_markup_offsets: vec![0, 15],
        preserved_generic_suffix_ends: vec![15],
    };
    assert!(!meta_norm.has_stripped_markup_strictly_inside(0, 15));
    assert!(meta_norm.has_preserved_generic_suffix_at(15));
    assert!(!meta_norm.has_preserved_generic_suffix_at(14));

    // Legitimate Rust generic type syntax must pass across raw, HTML-stripped, and
    // Markdown-stripped views (including multi-byte UTF-8 prefixes).
    for clean in [
        "channel CString<T>",
        "channel BTreeSet<String>",
        "channel BTreeSet<u8>",
        "channel BTreeSet<std::string::String>",
        "channel BTreeSet<T + Send>",
        "<p>channel CString<T></p>",
        "<p>channel BTreeSet<String></p>",
        "`channel CString<T>`",
        "`channel BTreeSet<u8>`",
        "[channel CString<T>](https://example.com)",
        "**channel CString<T>**",
        "**channel BTreeSet<String>**",
        "channel: `BTreeSet<String>`",
        "<p>\u{00E9}moji \u{2014} channel CString<T></p>",
        "**\u{00E9}moji \u{2014} channel BTreeSet<u8>**",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(clean, &synthetic),
            Ok(()),
            "legitimate generic context `{clean}` must pass all hygiene views"
        );
    }

    // Markup/entity obfuscation inside the token pair, empty tag pairs, comments, spaces,
    // HTML attributes, or non-generic tags must fail closed.
    for bad in [
        "ch<b>an</b>nel CString<T>",
        "channel<b></b> CString<T>",
        "channel C<b>String</b><T>",
        "channel CString<b></b><T>",
        "channel CString<B></B><T>",
        "channel CString<!--x--><T>",
        "channel CString <T>",
        "ch*an*nel CString<T>",
        "channel B*Tree*Set<String>",
        "channel CString<a href=\"x\">",
        "channel CString<b>",
        "channel CString<T/>",
        "channel CString<T><U>",
        "channel CString<T><!--x-->",
        "channel BTree&#x<b></b>53;et<String>",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "obfuscated or non-generic markup `{bad}` must fail closed"
        );
    }

    // Trailing numeric/ordinal suffix quick-filter checks exact end-3 slice indexing.
    assert!(has_trailing_numbered_suffix("1st"));
    assert!(has_trailing_numbered_suffix("epoch1st"));
    assert!(has_trailing_numbered_suffix("epoch2nd"));
    assert!(has_trailing_numbered_suffix("epoch3rd"));
    assert!(has_trailing_numbered_suffix("epoch4th"));
    assert!(has_trailing_numbered_suffix("epoch9a"));
    assert!(!has_trailing_numbered_suffix("epoch"));
    assert!(!has_trailing_numbered_suffix("1stx"));
    Ok(())
}

#[test]
fn ascii_whitespace_and_vertical_tab_preserve_exact_ascii_origin() {
    let vt = normalize_decoded_for_hygiene_with_case("a\x0Bb");
    assert_eq!(vt.text, "a b");
    assert_eq!(vt.byte_ascii_origin, vec![true, false, true]);
    assert!(vt.line_break_offsets.is_empty());

    let space_after_ignorable = normalize_decoded_for_hygiene_with_case("a\u{200B} b");
    assert_eq!(space_after_ignorable.text, "a b");
    assert_eq!(
        space_after_ignorable.byte_ascii_origin,
        vec![false, false, true]
    );

    let ff = normalize_decoded_for_hygiene_with_case("a\x0Cb");
    assert_eq!(ff.text, "a b");
    assert_eq!(ff.byte_ascii_origin, vec![true, true, true]);
    assert!(ff.line_break_offsets.is_empty());
}

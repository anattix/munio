use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::super::budget::{
    HashMemo, MAX_HASH_OPS_PER_SCAN, hex_to_sha256_bytes, sha256_bytes, sha256_hex,
};
use super::super::git::{
    git_command, has_valid_binary_magic, is_valid_identity_email, scan_dir_no_symlinks,
    scan_file_bytes, scan_git_ls_files_output, scan_printable_ascii_runs, validate_git_log_records,
    validate_git_patch_added_content_with_limit,
};
use super::super::markup::{
    decode_named_html_entity, decode_obfuscated_encodings, decode_obfuscated_encodings_once,
    decode_obfuscated_encodings_once_counted, parse_hex_byte, strip_html_markup,
    strip_html_markup_counted, strip_markdown_formatting,
};
use super::super::matching::{
    contains_hashed_numbered_prefix, contains_hashed_term, contains_numbered_prefix,
    extract_word_tokens, matches_concatenated_lettered_prefix, strip_numeric_affix_stem,
    validate_public_neutrality_with_policy, validate_text_neutrality_with_policy,
};
use super::super::normalize::{
    SourceCharCase, contains_domain_suffix, expand_roman_numeral, fold_confusable_latin,
    fold_leetspeak_candidates, fold_math_alphanumeric, fold_math_alphanumeric_with_case,
    fold_unicode_digit, normalize_decoded_for_hygiene_with_case, normalize_for_hygiene,
    validate_no_internal_endpoints,
};
use super::super::policy::{TextHygienePolicy, pinned_baseline_policy};
use super::super::ratios::{
    contains_percentage_score_checked, contains_ratio_score, contains_ratio_score_checked,
    has_nearby_score_context_counted,
};
use super::create_private_temp_dir;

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
    assert_eq!(normalize_for_hygiene("42\u{2044}7"), "42/7");
    assert_eq!(normalize_for_hygiene("42\u{2215}7"), "42/7");
    assert_eq!(normalize_for_hygiene("42\u{FF0F}7"), "42/7");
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
        Err("hygiene-work-budget-exceeded".to_owned())
    );
    let mut at_limit_right = MAX_HASH_OPS_PER_SCAN - 1;
    assert_eq!(
        has_nearby_score_context_counted("", "beta", &mut at_limit_right),
        Ok(false)
    );
    let mut over_limit_right = MAX_HASH_OPS_PER_SCAN;
    assert_eq!(
        has_nearby_score_context_counted("", "beta", &mut over_limit_right),
        Err("hygiene-work-budget-exceeded".to_owned())
    );
    let mut at_limit_ratio = MAX_HASH_OPS_PER_SCAN - 1;
    assert_eq!(
        contains_ratio_score_checked("a/b", 50, &mut at_limit_ratio),
        Ok(false)
    );
    let mut over_limit_ratio = MAX_HASH_OPS_PER_SCAN;
    assert_eq!(
        contains_ratio_score_checked("a/b", 50, &mut over_limit_ratio),
        Err("hygiene-work-budget-exceeded".to_owned())
    );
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
    assert!(!contains_numbered_prefix("lotone", "lot", 3));
    assert!(!contains_numbered_prefix("loti", "lot", 3));
    assert_eq!(strip_numeric_affix_stem("ab2"), None);
    assert_eq!(strip_numeric_affix_stem("abc2"), Some("abc"));
    assert_eq!(strip_numeric_affix_stem("abv2"), Some("abv"));
    assert_eq!(strip_numeric_affix_stem("abcv2"), Some("abc"));
    let mut memo = HashMemo::new();
    let mut bigram_hashes = HashSet::new();
    bigram_hashes.insert(sha256_bytes(b"foo bar"));
    let tokens_comma = extract_word_tokens("foo,bar");
    assert!(contains_hashed_term(
        &tokens_comma,
        "foo,bar",
        &bigram_hashes,
        &mut memo
    ));
    let tokens_caret = extract_word_tokens("foo^bar");
    assert!(!contains_hashed_term(
        &tokens_caret,
        "foo^bar",
        &bigram_hashes,
        &mut memo
    ));
    let tokens_dash = extract_word_tokens("foo-bar");
    assert!(contains_hashed_term(
        &tokens_dash,
        "foo-bar",
        &bigram_hashes,
        &mut memo
    ));
    let mut prefix_map = HashMap::new();
    prefix_map.insert(sha256_bytes(b"batch"), 2);
    let digits_only = extract_word_tokens("12");
    assert!(!contains_hashed_numbered_prefix(
        &digits_only,
        "12",
        &prefix_map,
        &mut memo
    ));
    let alpha_only = extract_word_tokens("batch");
    assert!(!contains_hashed_numbered_prefix(
        &alpha_only,
        "batch",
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

    // Line breaks (LF, CRLF, CR, NEL, LS, PS) must not bypass plaintext or hashed
    // multiword terms, numbered prefixes, or ratio scores; benign controls stay accepted.
    let mut lb_policy = TextHygienePolicy {
        forbidden_terms: vec!["alpha beta".to_owned()],
        numbered_prefixes: vec![("lot".to_owned(), 1)],
        ratio_denominators: BTreeSet::from([50]),
        ..TextHygienePolicy::default()
    };
    lb_policy
        .forbidden_term_sha256
        .insert(sha256_hex(b"cobalt"));
    lb_policy
        .forbidden_term_sha256
        .insert(sha256_hex(b"gamma delta"));
    lb_policy
        .lettered_prefix_sha256
        .insert(sha256_hex(b"track"));
    lb_policy
        .numbered_prefix_sha256
        .insert(sha256_hex(b"batch"), 1);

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

    // Additive policy merge preserves baseline rules, lowers prefix minimum-digit bounds
    // (more restrictive), and unions ratio denominators so extra denominators are never discarded.
    let mut merged = TextHygienePolicy {
        forbidden_terms: vec!["alpha".to_owned()],
        ratio_denominators: BTreeSet::from([50]),
        ..TextHygienePolicy::default()
    };
    merged
        .numbered_prefix_sha256
        .insert(sha256_hex(b"batch"), 4);
    let mut extra = TextHygienePolicy {
        forbidden_terms: vec!["omega".to_owned()],
        ratio_denominators: BTreeSet::from([10]),
        ..TextHygienePolicy::default()
    };
    extra.numbered_prefix_sha256.insert(sha256_hex(b"batch"), 2);
    merged.merge(extra);
    assert_eq!(merged.ratio_denominators, BTreeSet::from([10, 50]));
    assert_eq!(
        merged.numbered_prefix_sha256.get(&sha256_hex(b"batch")),
        Some(&2)
    );

    // Plaintext and lettered-prefix weakening detection in enforces_baseline().
    let plain_base = TextHygienePolicy {
        forbidden_terms: vec!["alpha".to_owned()],
        lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
        numbered_prefixes: vec![("lot".to_owned(), 2)],
        ..TextHygienePolicy::default()
    };
    assert_eq!(plain_base.enforces_baseline(&plain_base), Ok(()));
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
        forbidden_term_sha256: BTreeSet::from([sha256_hex(b"alpha")]),
        lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
        numbered_prefix_sha256: BTreeMap::from([(sha256_hex(b"lot"), 2)]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(hashed_equivalent.enforces_baseline(&plain_base), Ok(()));
    let hashed_weaker = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([sha256_hex(b"alpha")]),
        lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
        numbered_prefix_sha256: BTreeMap::from([(sha256_hex(b"lot"), 3)]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        hashed_weaker.enforces_baseline(&plain_base),
        Err("hygiene-rules-weakened".to_owned())
    );
    // A policy with ONLY lettered_prefix_sha256 populated must still invoke token matching.
    let lettered_only = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([sha256_hex(b"track")]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_text_neutrality_with_policy("track-c", &lettered_only),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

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
    if let Some(h) = hex_to_sha256_bytes(&sha256_hex(b"track")) {
        concat_prefixes.insert(h);
    }
    if let Some(h) = hex_to_sha256_bytes(&sha256_hex(b"batch")) {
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
    if let Some(h) = hex_to_sha256_bytes(&sha256_hex(b"")) {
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
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{24D3}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F133}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F153}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F173}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{1F1E9}'),
        Some(('d', SourceCharCase::Ambiguous))
    );
    assert_eq!(
        fold_math_alphanumeric_with_case('\u{2145}'),
        Some(('d', SourceCharCase::Ambiguous))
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
        multi_byte_norm.byte_case.last().copied(),
        Some(SourceCharCase::Ambiguous)
    );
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

    // Lunate sigma U+03F2 / U+03F9 must fold to `c`.
    for lunate in ["\u{03F2}obalt", "\u{03F9}obalt"] {
        assert_eq!(
            validate_text_neutrality_with_policy(lunate, &lb_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected lunate sigma rejection for `{lunate}`"
        );
    }

    // F-09: git_command must enforce hardened global/system/prompt overrides.
    let cmd = git_command(Path::new("."));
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

    // F-03: Authorship-suffix compounds on hashed terms must be rejected without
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

    // F-05: Leetspeak folding on numbered prefixes and single-char separated token runs.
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
fn decoding_and_spaced_prefix_normalization_reject_encoded_and_spaced_variants() {
    let mut policy = TextHygienePolicy::default();
    policy.forbidden_term_sha256.insert(sha256_hex(b"cobalt"));
    policy.lettered_prefix_sha256.insert(sha256_hex(b"channel"));
    policy
        .numbered_prefix_sha256
        .insert(sha256_hex(b"epoch"), 1);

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
        .insert(sha256_hex(b"epoch"), 2);
    assert_eq!(
        validate_text_neutrality_with_policy("e p o c h 1", &two_digit_policy),
        Ok(())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("e p o c h 12", &two_digit_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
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
    policy.forbidden_term_sha256.insert(sha256_hex(b"cobalt"));
    policy
        .numbered_prefix_sha256
        .insert(sha256_hex(b"epoch"), 1);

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
        ["https://user:pass@host", "internal:8443/api"].join("."),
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
    assert!(contains_domain_suffix(
        "xexample.org and sub.example.org",
        "example.org"
    ));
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
    for attr_prefix in ["x=", "x-=", "x_=", "x:="] {
        let oversized_tag = format!("xx<div {attr_prefix}{}", "a".repeat(4_096));
        assert_eq!(
            strip_html_markup(&oversized_tag),
            Err("malformed-html-markup".to_owned()),
            "expected malformed-html-markup for attr prefix {attr_prefix}"
        );
    }
    let exact_limit_short = format!("xx<div x={}", "a".repeat(4_080));
    assert!(strip_html_markup(&exact_limit_short).is_ok());
    Ok(())
}

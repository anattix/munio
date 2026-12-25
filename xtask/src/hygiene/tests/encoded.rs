use std::collections::BTreeMap;

use super::{
    EncodedTokenClass, HashMemo, MAX_HASH_MEMO_ENTRIES, MAX_HASH_OPS_HARD_CAP,
    MAX_HASH_OPS_PER_NORMALIZED_BYTE, MAX_HASH_OPS_PER_SCAN, MIN_HIGH_ENTROPY_RUN_TRANSITIONS,
    RatioWorkBudget, SourceCharCase, TextHygienePolicy, base64_sextet,
    classify_high_entropy_tokens, extract_word_tokens, has_technical_compound_code_context,
    is_ascii_alnum_token, is_high_entropy_range, is_valid_canonical_base64_slice,
    mark_validated_pem_blocks_counted, max_hash_ops_for_normalized_len,
    normalize_decoded_for_hygiene_with_case, pinned_baseline_policy,
    precompute_token_case_segments, split_token_case_segments, synth_base64_pem_fixture,
    try_sha256_hex, validate_normalized_public_neutrality, validate_public_neutrality_with_policy,
    validate_public_neutrality_with_policy_and_limit,
    validate_public_neutrality_with_policy_counted,
};

fn classify_encoded_text(text: &str) -> Vec<EncodedTokenClass> {
    let norm = normalize_decoded_for_hygiene_with_case(text);
    let tokens = extract_word_tokens(&norm.text);
    let segs: Vec<_> = tokens
        .iter()
        .map(|&(tok, start, end)| {
            split_token_case_segments(tok, start, end, &norm.text, &norm.byte_case)
        })
        .collect();
    classify_high_entropy_tokens(&tokens, &segs, &norm)
}

#[test]
fn high_entropy_base64_pem_fixtures_and_rfc4648_decoder_boundaries() {
    super::matching::assert_large_corpus_cache_sanity();
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return;
    };
    for (raw_bytes, seed) in [(1_200usize, 7u64), (12_000, 1), (48_000, 2), (120_000, 3)] {
        let pem = synth_base64_pem_fixture(raw_bytes, seed);
        let res = validate_public_neutrality_with_policy_counted(&pem, &base_policy);
        assert!(
            res.is_ok(),
            "expected high-entropy base64 PEM fixture ({raw_bytes} raw bytes, seed {seed}) to pass pinned neutrality policy, got {res:?}"
        );
        let Ok(ops) = res else {
            return;
        };
        assert!(
            ops <= MAX_HASH_OPS_HARD_CAP,
            "high-entropy fixture ({raw_bytes} raw bytes) exceeded hard cap: {ops}"
        );
    }

    // Direct unit tests for canonical RFC 4648 base64 decoding and PEM block validation.
    assert_eq!(base64_sextet(b'a', SourceCharCase::KnownUpper), Some(0));
    assert_eq!(base64_sextet(b'z', SourceCharCase::KnownUpper), Some(25));
    assert_eq!(base64_sextet(b'a', SourceCharCase::KnownLower), Some(26));
    assert_eq!(base64_sextet(b'z', SourceCharCase::KnownLower), Some(51));
    assert_eq!(base64_sextet(b'0', SourceCharCase::Ambiguous), Some(52));
    assert_eq!(base64_sextet(b'9', SourceCharCase::Ambiguous), Some(61));
    assert_eq!(base64_sextet(b'+', SourceCharCase::Ambiguous), Some(62));
    assert_eq!(base64_sextet(b'/', SourceCharCase::Ambiguous), Some(63));
    assert_eq!(base64_sextet(b'=', SourceCharCase::Ambiguous), None);
    assert_eq!(base64_sextet(b'a', SourceCharCase::Ambiguous), None);
    assert_eq!(base64_sextet(b'0', SourceCharCase::KnownUpper), None);

    let check_b64 = |raw: &str, allow_spaces: bool, require_padding: bool| -> bool {
        let norm = normalize_decoded_for_hygiene_with_case(raw);
        is_valid_canonical_base64_slice(&norm, 0, norm.text.len(), allow_spaces, require_padding)
    };
    assert!(check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1w",
        false,
        true
    ));
    assert!(check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==",
        false,
        true
    ));
    assert!(check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXwg=",
        false,
        true
    ));
    assert!(check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw",
        false,
        true
    ));
    assert!(check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXwg",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXwg",
        false,
        true
    ));
    // Non-canonical trailing padding bits, data_len % 4 == 1, >2 pads, chars after `=`, and short slices fail.
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wX2==",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXwh=",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wX",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1w=",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw===",
        false,
        false
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==a",
        false,
        false
    ));
    assert!(!check_b64("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT", false, false));
    assert!(check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP 8/qR9sT0uV1wXw==",
        true,
        true
    ));
    assert!(!check_b64(
        "aB1cD2eF3gH4+iJ5kL6mN7oP 8/qR9sT0uV1wXw==",
        false,
        true
    ));
}

#[test]
fn high_entropy_token_classifier_enforces_base64_and_pem_thresholds() {
    // High-entropy classifier strictly requires explicitly delimited canonical base64 runs
    // (PEM-framed blocks or `+`/`/`-delimited runs; never bare alphanumeric identifiers or
    // text glued after `=` padding) and enforces exact run-length and density thresholds.
    let classify_text = classify_encoded_text;
    let norm_cls = EncodedTokenClass::Normal;
    let edge_cls = EncodedTokenClass::EncodedEdge;
    let pem_cls = EncodedTokenClass::PemInterior;
    assert_eq!(
        classify_text("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw=="),
        vec![edge_cls, edge_cls, edge_cls],
        "canonical base64 run joined by + and / must flag every member token as EncodedEdge"
    );
    assert_eq!(
        classify_text("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wX2=="),
        vec![norm_cls, norm_cls, norm_cls],
        "base64 run with non-canonical trailing pad bits must not be flagged as encoded"
    );
    assert_eq!(
        classify_text("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==Cobalt"),
        vec![norm_cls, norm_cls, norm_cls, norm_cls],
        "base64 padding followed directly by word characters must not be flagged as encoded"
    );
    assert_eq!(
        classify_text("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT"),
        vec![norm_cls, norm_cls, norm_cls],
        "31-byte run below 32-byte threshold must not be flagged as encoded"
    );
    assert_eq!(
        classify_text(
            "myBrAmBlEHelper HTTP1ClientTLS13ConfigManagerHelperV2 parseSha256DigestV2Entry FooBarBazQuxQuuxCorgeGrault AlphaBetaGammaDelta1"
        ),
        vec![norm_cls, norm_cls, norm_cls, norm_cls, norm_cls],
        "camelCase, acronym-rich, and multi-word real identifiers must remain Normal"
    );
    assert_eq!(
        classify_text("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV"),
        vec![norm_cls],
        "bare 32-byte mixed-case+digit alphanumeric identifier stays Normal (never classified as encoded)"
    );
    assert_eq!(
        classify_text("aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeF"),
        vec![norm_cls],
        "bare 32-byte alpha-only alternating-case token stays Normal"
    );
    assert_eq!(
        classify_text("aBcDeFgHiJkL+mNoPqRsTuVwXyZ/aBcDeFgH"),
        vec![edge_cls, edge_cls, edge_cls],
        "canonical +//-delimited alternating-case alpha-only base64 run with >= 12 transitions must classify as EncodedEdge"
    );
    assert_eq!(
        classify_text("aBcDeFgHiJkL+aaaaaaaaaaaaaa/aaaaBBBB"),
        vec![norm_cls, norm_cls, norm_cls],
        "alpha-only run with < 12 transitions must not classify as encoded"
    );
    assert_eq!(
        classify_text("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1w aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        vec![edge_cls, edge_cls, edge_cls, norm_cls],
        "whitespace breaks standalone encoded runs between adjacent tokens"
    );
    // PEM block validation marks body edges as EncodedEdge, interior body tokens as PemInterior,
    // and leaves PEM headers/footers and malformed PEM blocks as Normal.
    let valid_pem = "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5k\nL6mN7oP8qR9sT0uV\n1wX2yZ3aB4cD5eF6\n-----END TEST-----";
    assert_eq!(
        classify_text(valid_pem),
        vec![
            norm_cls, norm_cls, edge_cls, pem_cls, edge_cls, norm_cls, norm_cls
        ],
        "validated PEM block must mark first/last body tokens as EncodedEdge and interior tokens as PemInterior"
    );
    for invalid_pem in [
        "-----BEGIN -----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END -----",
        "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END OTHER-----",
        "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX\n-----END TEST-----",
        "-----BEGIN TEST-----\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n-----END TEST-----",
        "-----BEGIN BAD*LABEL-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END BAD*LABEL-----",
    ] {
        assert!(
            classify_text(invalid_pem).iter().all(|&cls| !matches!(
                cls,
                EncodedTokenClass::PemInterior | EncodedTokenClass::EncodedEdge
            )),
            "malformed or low-entropy PEM block `{invalid_pem}` must never receive PEM/base64 classification"
        );
    }
    // Direct unit coverage for `is_ascii_alnum_token` and every `classify_high_entropy_tokens`
    // threshold/run-advancement edge case.
    assert!(!is_ascii_alnum_token(""));
    assert!(is_ascii_alnum_token("abc123"));
    assert!(!is_ascii_alnum_token("café"));
    assert_eq!(
        classify_text("café aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw=="),
        vec![norm_cls, edge_cls, edge_cls, edge_cls],
        "non-ASCII leading token must not stall high-entropy run scanning"
    );
    assert_eq!(
        classify_text(&format!(
            "plain {}/aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV",
            "a".repeat(200)
        )),
        vec![norm_cls, norm_cls, norm_cls],
        "merged base64 run whose aggregate density is below threshold must not promote members to EncodedEdge"
    );
    // Uppercase+digit only (8 transitions < 12, no lowercase) must fail `has_lower`.
    assert_eq!(
        classify_text("A1AA1AA1AA1A+A1AA1AA1AA1A/A1AAAAAA00"),
        vec![norm_cls, norm_cls, norm_cls],
        "uppercase+digit run without lowercase and < 12 transitions must not be high-entropy"
    );
    // Mixed-case without digits (8 transitions < 12, 8*8 >= 32) must fail `has_digit`.
    assert_eq!(
        classify_text("aBaaBaaBaaBa+aBaaBaaBaaBa/aBaaaaaaaa"),
        vec![norm_cls, norm_cls, norm_cls],
        "digit-free run with 8 transitions (< 12) must not be high-entropy"
    );
    // Mixed-case+digit with 8 transitions over 68 bytes (8*8 = 64 < 68) must fail density check.
    assert_eq!(
        classify_text(&format!("aB1aB1aB1aB1+aB1aB1aB1aB1/{}", "a".repeat(42))),
        vec![norm_cls, norm_cls, norm_cls],
        "sparse mixed-case+digit run below 1-per-8-byte transition density must not be high-entropy"
    );
    // Alpha-only with 12 transitions over 52 bytes (12*4 = 48 < 52) must fail alpha density check.
    assert_eq!(
        classify_text(&format!("aBaBaBaBaBaB+aBaBaBaBaBaB/{}", "a".repeat(26))),
        vec![norm_cls, norm_cls, norm_cls],
        "sparse alpha-only run below 1-per-4-byte transition density must not be high-entropy"
    );
}

#[test]
fn high_entropy_runs_catch_embedded_edge_and_cross_token_markers()
-> Result<(), munio_crypto::digest::DigestError> {
    let classify_text = classify_encoded_text;
    let norm_cls = EncodedTokenClass::Normal;
    let edge_cls = EncodedTokenClass::EncodedEdge;

    // High-entropy runs still catch whole-token, start/end edge segments at every length,
    // >= 5-byte interior segments, and > 4-byte single-segment lettered/numbered markers;
    // bare dense alphanumeric identifiers and text after `=` padding always get full scanning.
    let mut synthetic = TextHygienePolicy::default();
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"alpha beta")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"quartz")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"banxyz")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"bnnxyz")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"zzzq")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"zzmq")?);
    synthetic
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);
    synthetic
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"step")?);
    synthetic
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"run")?);
    synthetic
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    for (bad_blob, expected_reason) in [
        // Bare dense alphanumeric identifiers (no `+`/`/`) always receive full scanning.
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1Cobalt",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1Zzzq",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1AlphaBeta",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1Runa",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1EpochOne",
            "forbidden-transient-planning-label",
        ),
        // Text appended after `=` padding breaks encoded classification and is fully scanned.
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==Zzzq",
            "forbidden-public-neutrality-marker",
        ),
        // Validated `+`/`/` base64 runs catch short markers at start/end segments and >=5-byte
        // interior segments, plus whole tokens and >4-byte lettered/numbered prefix segments.
        (
            "Zzzq2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wX",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0Zzzq",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/Cobalt/qR9sT0uV1wXw==",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/ChannelA/qR9sT0uV1wXw==",
            "forbidden-public-neutrality-marker",
        ),
        // Exact boundary for `seg.len() > MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES` (4) inside a
        // validated encoded run: 5-byte `Stepa` (`step` + `a`) and 8-byte `Channela` both match.
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9StepaXw",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9ChannelaX",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4+iJ5kL6mN7oP8/Epoch1/qR9sT0uV1wXw==",
            "forbidden-transient-planning-label",
        ),
        // Validated PEM blocks still catch short markers at first/last body boundaries.
        (
            "-----BEGIN TEST-----\nZzzqD2eF3gH4iJ5k\nL6mN7oP8qR9sT0uV\n1wX2yZ3aB4cD5eF6\n-----END TEST-----",
            "forbidden-public-neutrality-marker",
        ),
        (
            "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5k\nL6mN7oP8qR9sT0uV\n1wX2yZ3aB4cDZzzq\n-----END TEST-----",
            "forbidden-public-neutrality-marker",
        ),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad_blob, &synthetic),
            Err(expected_reason.to_owned()),
            "expected embedded marker `{bad_blob}` to fail closed"
        );
    }
    // Inside a validated canonical base64 run, a 4-byte interior lettered-prefix segment (`runa`,
    // len == 4 == MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES) and a 4-byte interior PEM segment (`zzzq`)
    // must not trigger random base64 false positives.
    assert_eq!(
        validate_public_neutrality_with_policy("aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9RunaXw1", &synthetic),
        Ok(()),
        "4-byte interior lettered-prefix segment inside validated base64 run must not trigger false positive"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(
            "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5k\nL6ZzzqP8qR9sT0uV\n1wX2yZ3aB4cD5eF6\n-----END TEST-----",
            &synthetic
        ),
        Ok(()),
        "4-byte interior segment inside validated PEM body must not trigger false positive"
    );

    // Non-high-entropy tokens at and beyond 16 segments preserve local multi-segment matching
    // (single segments, adjacent bigrams, intra-token collapsed windows, cross-token
    // boundaries, and trailing Case B lettered/numbered prefixes) bounded by
    // MAX_COLLAPSED_SEGMENT_BYTES and the shared cumulative HashMemo budget.
    let seventeen_seg_bad =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenCobalt";
    assert_eq!(
        validate_public_neutrality_with_policy(seventeen_seg_bad, &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "17-segment camelCase token must still catch single-segment forbidden marker"
    );
    let seventeen_seg_leading_bigram = "AlphaBetaThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenSeventeen";
    assert_eq!(
        validate_public_neutrality_with_policy(seventeen_seg_leading_bigram, &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "17-segment camelCase token must still catch immediate adjacent bigram at segment 0"
    );
    let seventeen_seg_clean = "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenSeventeen";
    assert_eq!(
        validate_public_neutrality_with_policy(seventeen_seg_clean, &synthetic),
        Ok(()),
        "17-segment benign camelCase token must pass without budget blowup"
    );

    // Cross-token boundary collapse rules for mixed normal vs. validated base64 and >16-segment
    // tokens (protecting `idx + 1`, `intra_high_entropy`, boundary-2/boundary-3 expansions,
    // and trailing-segment Case B lettered/numbered checks).
    let he_tail_ban = "aB1cD2eF3gH4+iJ5kL6mN7oP8+qR9sT0uV1w/ban";
    let he_tail_b = "aB1cD2eF3gH4+iJ5kL6mN7oP8+qR9sT0uV1wXy/b";
    let he_tail_b_nn = "aB1cD2eF3gH4+iJ5kL6mN7oP8+qR9sT0uV1/b/nn";
    let he_head_nn_xyz = "nn/xyz/aB1cD2eF3gH4+iJ5kL6mN7oP8+qR9sT0u";
    let he_head_xyz = "xyz/aB1cD2eF3gH4+iJ5kL6mN7oP8+qR9sT0uV1w";
    let he_head_a = "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1w";
    let he_head_one = "1Ab2cD3eF4gH+5iJ6kL7mN8oP/9qR0sT1uV2";
    let he_zzz = "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uZzz";
    let he_zz = "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uVZz";
    let he_q = "QAb1cD2eF3gH+4iJ5kL6mN7oP/8qR9sT0uV1";
    let he_chan = "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9Channel";
    let he_ep = "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sTEpoch";
    let seventeen_end_zzz =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenZzz";
    let seventeen_end_zz =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenZz";
    let seventeen_start_q =
        "QTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenSeventeen";
    let seventeen_end_chan =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenChannel";
    let seventeen_end_split_chan =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenChanNel";
    let seventeen_end_ep =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenSixteenEpoch";
    let seventeen_end_split_ep =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenEpOch";
    let seventeen_end_split_zzz =
        "OneTwoThreeFourFiveSixSevenEightNineTenElevenTwelveThirteenFourteenFifteenZzZ";

    for he_run in [
        he_tail_ban,
        he_tail_b,
        he_tail_b_nn,
        he_head_nn_xyz,
        he_head_xyz,
        he_head_a,
        he_head_one,
        he_zzz,
        he_zz,
        he_q,
        he_chan,
        he_ep,
    ] {
        let classes = classify_text(he_run);
        assert!(
            !classes.is_empty() && classes.iter().all(|&c| c == edge_cls),
            "validated base64 fixture `{he_run}` must classify every token as EncodedEdge, got {classes:?}"
        );
    }
    for non_he_single in [
        seventeen_end_zzz,
        seventeen_end_zz,
        seventeen_start_q,
        seventeen_end_chan,
        seventeen_end_split_chan,
        seventeen_end_ep,
        seventeen_end_split_ep,
        seventeen_end_split_zzz,
    ] {
        assert_eq!(
            classify_text(non_he_single),
            vec![norm_cls],
            "17-segment fixture `{non_he_single}` must classify as Normal"
        );
    }

    // Whole-token 2- and 3-token collapses remain active when not all members are encoded.
    assert_eq!(
        validate_public_neutrality_with_policy(&format!("{he_tail_ban} xyz"), &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "2-token collapse with only left token encoded must still catch whole-token marker"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(&format!("ban {he_head_xyz}"), &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "2-token collapse with only right token encoded must still catch whole-token marker"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(&format!("{he_tail_b_nn} xyz"), &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "3-token collapse with (encoded, encoded, normal) must still catch whole-token marker"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(&format!("b {he_head_nn_xyz}"), &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "3-token collapse with (normal, encoded, encoded) must still catch whole-token marker"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(
            &format!("{he_tail_b} nn {he_head_xyz}"),
            &synthetic
        ),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "3-token collapse with (encoded, normal, encoded) must still catch whole-token marker"
    );
    // >16-segment normal tokens must catch single-segment AND multi-segment trailing Case B
    // lettered/numbered prefixes plus 2-token and 3-token cross-boundary expansions.
    for (over_seg_bad, expected_reason) in [
        (
            format!("{seventeen_end_chan} a"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("{seventeen_end_chan} AHelper"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("{seventeen_end_split_chan} a"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("{seventeen_end_ep} 1"),
            "forbidden-transient-planning-label",
        ),
        (
            format!("{seventeen_end_ep} One"),
            "forbidden-transient-planning-label",
        ),
        (
            format!("{seventeen_end_split_ep} 1"),
            "forbidden-transient-planning-label",
        ),
        (
            format!("{seventeen_end_zzz} QPost"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("{seventeen_end_split_zzz} QPost"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("preZzz {seventeen_start_q}"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("{seventeen_end_zz} m QPost"),
            "forbidden-public-neutrality-marker",
        ),
        (
            format!("preZz m {seventeen_start_q}"),
            "forbidden-public-neutrality-marker",
        ),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_seg_bad, &synthetic),
            Err(expected_reason.to_owned()),
            "expected >16-segment boundary/split probe `{over_seg_bad}` to fail closed"
        );
    }
    // Multi-segment boundary-2/boundary-3 expansions must NOT fire when any member is
    // validated-encoded.
    for suppressed_boundary in [
        format!("preZzz {he_q}"),
        format!("{he_zzz} QPost"),
        format!("{he_zz} m QPost"),
        format!("preZz m {he_q}"),
        format!("channel {he_head_a}"),
        format!("{he_chan} a"),
        format!("epoch {he_head_one}"),
        format!("{he_ep} 1"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&suppressed_boundary, &synthetic),
            Ok(()),
            "expected suppressed validated-encoded boundary `{suppressed_boundary}` to pass"
        );
    }
    // Positive controls verifying that normal boundary-2/boundary-3 still catch.
    assert_eq!(
        validate_public_neutrality_with_policy("preZzz QPost", &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("preZz m QPost", &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    // PemInterior token whose leading segment (seg_idx == 0) is a 4-byte synthetic term
    // (`Zzzq`) must NOT trigger edge probing (only EncodedEdge probes short edge segments).
    let pem_interior_leading_short = "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5k\nZzzq7oP8qR9sT0uV\n1wX2yZ3aB4cD5eF6\n-----END TEST-----";
    assert_eq!(
        classify_text(pem_interior_leading_short),
        vec![
            norm_cls,
            norm_cls,
            edge_cls,
            EncodedTokenClass::PemInterior,
            edge_cls,
            norm_cls,
            norm_cls,
        ],
        "3-token PEM block must classify middle token as PemInterior"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(pem_interior_leading_short, &synthetic),
        Ok(()),
        "4-byte leading segment on a PemInterior token must not trigger EncodedEdge probing"
    );
    Ok(())
}

#[test]
fn rfc4648_base64_pem_framing_and_technical_compound_code_context_boundaries() {
    let classify_text = classify_encoded_text;
    let norm_cls = EncodedTokenClass::Normal;
    let edge_cls = EncodedTokenClass::EncodedEdge;

    // Canonical RFC 4648 base64 and high-entropy range boundary invariants.
    let valid_b64 = |raw: &str, allow_spaces: bool, require_padding: bool| {
        let norm = normalize_decoded_for_hygiene_with_case(raw);
        is_valid_canonical_base64_slice(&norm, 0, norm.text.len(), allow_spaces, require_padding)
    };
    assert!(
        !valid_b64("aB1cD2eF3gH4iJ5kL6m=N7oP8qR9sT0uV1wX2yZA", false, true),
        "non-padding base64 characters after `=` must be rejected"
    );
    assert!(
        valid_b64("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sTA==", false, true),
        "exact 32-byte (30 data + 2 pad) canonical base64 slice must be accepted"
    );
    assert!(
        valid_b64("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sTA==", false, false),
        "exact 32-byte padded canonical base64 slice must be accepted without required padding"
    );
    assert!(
        !valid_b64("aB1cD2eF3gH4iJ5kL6mN7oP8qR9s", false, false),
        "28-byte (< 32) canonical base64 slice must be rejected"
    );
    assert!(
        !valid_b64("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVA", false, false),
        "33-byte (mod 4 == 1) base64 slice must be rejected"
    );
    assert!(
        !valid_b64("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0A==", false, false),
        "31-data-byte (mod 4 == 3) slice with 2 `=` padding chars must be rejected"
    );

    let check_he_range = |raw: &str, non_space_len: usize| {
        let norm = normalize_decoded_for_hygiene_with_case(raw);
        let toks = extract_word_tokens(&norm.text);
        let segs = precompute_token_case_segments(&toks, &norm.text, &norm.byte_case);
        (
            segs[0].len().saturating_sub(1),
            is_high_entropy_range(
                &toks,
                &segs,
                &norm.text,
                &norm.byte_case,
                0,
                toks.len(),
                non_space_len,
            ),
        )
    };
    let (exact_eight_transitions, exact_eight_ok) =
        check_he_range("aB1cD2eF3gH4iJ5kL6mN7oP8qrstuvwx", 32);
    assert_eq!(exact_eight_transitions, MIN_HIGH_ENTROPY_RUN_TRANSITIONS);
    assert!(
        exact_eight_ok,
        "exact 32-byte and exact 8-transition range must classify as high-entropy"
    );
    assert!(
        !check_he_range("aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV", 31).1,
        "31-byte (< 32) range must fail high-entropy length threshold"
    );

    // PEM header/label/whitespace/padding/end-token boundary invariants.
    let two_pems = "intro -----BEGIN PUBLIC KEY-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END PUBLIC KEY-----\ngap -----BEGIN X509-CERT-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END X509-CERT-----";
    let two_pems_classes = classify_text(two_pems);
    assert_eq!(
        two_pems_classes.iter().filter(|&&c| c == edge_cls).count(),
        2,
        "both offset PEM blocks with space/digit/hyphen labels must classify body tokens as EncodedEdge, got {two_pems_classes:?}"
    );
    let label_64 = "A".repeat(64);
    let pem_64 = format!(
        "-----BEGIN {label_64}-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END {label_64}-----"
    );
    assert_eq!(
        classify_text(&pem_64)
            .iter()
            .filter(|&&c| c == edge_cls)
            .count(),
        1,
        "exact 64-byte PEM label must be accepted"
    );
    let label_65 = "A".repeat(65);
    let pem_65 = format!(
        "-----BEGIN {label_65}-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV\n-----END {label_65}-----"
    );
    assert!(
        classify_text(&pem_65)
            .iter()
            .all(|&c| c != edge_cls && c != EncodedTokenClass::PemInterior),
        "65-byte (> 64) PEM label must be rejected as PEM framing"
    );
    let pem_no_spaces = "-----BEGIN TEST-----aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV-----END TEST-----";
    assert_eq!(
        classify_text(pem_no_spaces),
        vec![norm_cls, norm_cls, edge_cls, norm_cls, norm_cls],
        "PEM body with zero leading/trailing spaces must still validate cleanly"
    );
    let pem_symbols_only =
        "prefix -----BEGIN TEST-----\n++++++++++++++++++++++++++++++++\n-----END TEST----- suffix";
    assert!(
        classify_text(pem_symbols_only)
            .iter()
            .all(|&c| c == norm_cls),
        "valid symbol-only PEM body with zero word tokens must leave all surrounding tokens Normal"
    );
    let pem_30_plus_pad =
        "-----BEGIN TEST-----\naB1cD2eF3gH4iJ5kL6mN7oP8qR9sTA==\n-----END TEST-----";
    assert!(
        classify_text(pem_30_plus_pad)
            .iter()
            .all(|&c| c != edge_cls && c != EncodedTokenClass::PemInterior),
        "30-data-byte + `==` PEM body has non_space_len 30 (< 32) and must not classify as PEM"
    );
    let pem_7_trans_mixed_end =
        "-----BEGIN CERT-----\naB1cD2eF3gH4iJ5kL6mN7opqrstuvwxy\n-----eNd cErT-----";
    assert!(
        classify_text(pem_7_trans_mixed_end)
            .iter()
            .all(|&c| c != edge_cls && c != EncodedTokenClass::PemInterior),
        "7-transition PEM body must not borrow transitions from the trailing END marker"
    );
    let nested_pem_inside_outer = format!(
        "-----BEGIN {label_64}----- -----BEGIN C----- aB1cD2eF3gH4iJ5k L6mN7oP8qR9sT0uV -----END C----- -----END {label_64}-----"
    );
    let nested_classes = classify_text(&nested_pem_inside_outer);
    assert!(
        nested_classes.contains(&edge_cls),
        "forward-only PEM framing recovers an inner valid PEM block after an unclosed outer BEGIN marker: {nested_classes:?}"
    );
    assert_eq!(
        nested_classes.first().copied(),
        Some(norm_cls),
        "outer BEGIN marker tokens must remain Normal"
    );
    assert_eq!(
        nested_classes.last().copied(),
        Some(norm_cls),
        "trailing unmatched outer END marker tokens must remain Normal"
    );
    let exact_eight_two_tok_run = "aB1cD2eF3gH4iJ5kL6mN7+oP8qrstuvw";
    assert_eq!(
        classify_text(exact_eight_two_tok_run),
        vec![edge_cls, edge_cls],
        "two-token 32-byte standalone run reaching 8 transitions on its last token must classify as EncodedEdge"
    );

    // Standalone run advancement invariants across non-ASCII-alnum prefixes and invalid super-runs.
    let after_non_alnum = "東京+aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1x";
    assert_eq!(
        classify_text(after_non_alnum),
        vec![norm_cls, edge_cls, edge_cls, edge_cls],
        "non-ASCII-alnum prefix token must be skipped so the following valid base64 run classifies"
    );
    let invalid_super_run = "a+aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1x";
    assert_eq!(
        classify_text(invalid_super_run),
        vec![norm_cls, norm_cls, norm_cls, norm_cls],
        "rejected `+`-joined super-run must advance past all its tokens without re-accepting a suffix"
    );

    // Code-context delimiter check directly distinguishes prose and loose punctuation from
    // unambiguous type/path/generic syntax.
    let check_code_ctx = |raw: &str, left_end: usize, next_start: usize, next_end: usize| {
        let norm = normalize_decoded_for_hygiene_with_case(raw);
        let mut memo = HashMemo::new();
        has_technical_compound_code_context(&norm, 0, left_end, next_start, next_end, &mut memo)
    };
    assert!(!check_code_ctx("channel cstr", 7, 8, 12));
    assert!(!check_code_ctx("channel, btreeset", 7, 9, 17));
    assert!(!check_code_ctx("channel. btreeset", 7, 9, 17));
    assert!(!check_code_ctx("channel.vtable", 7, 8, 14));
    assert!(!check_code_ctx("channel = cstring", 7, 10, 17));
    assert!(!check_code_ctx("channel (btreeset)", 7, 9, 17));
    assert!(!check_code_ctx("channel & cstring", 7, 10, 17));
    assert!(!check_code_ctx("channel * cstring", 7, 10, 17));
    assert!(!check_code_ctx("channel; cstring", 7, 9, 16));
    assert!(!check_code_ctx("channel { btreeset }", 7, 10, 18));
    assert!(check_code_ctx("channel: cstr", 7, 9, 13));
    assert!(!check_code_ctx("channel:\ncstr", 7, 9, 13));
    assert!(check_code_ctx("channel: &cstr", 7, 10, 14));
    assert!(check_code_ctx("channel<btreeset>", 7, 8, 16));
    assert!(check_code_ctx("channel -> cstring", 7, 11, 18));
    assert!(check_code_ctx("channel[btreeset]", 7, 8, 16));
    assert!(!check_code_ctx("channel] btreeset", 7, 9, 17));
    assert!(check_code_ctx("channel cstr::new", 7, 8, 12));
    assert!(check_code_ctx("channel btreeset<u8>", 7, 8, 16));
    assert!(!check_code_ctx("channel cstring(x)", 7, 8, 15));
    assert!(check_code_ctx("channel btreeset[0]", 7, 8, 16));
}

#[test]
fn adversarial_multi_view_input_respects_single_cumulative_hard_cap() {
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return;
    };
    // Verify exact proportional scaling floor and 1,048,576 hard cap on 4 MiB normalized lengths.
    assert_eq!(max_hash_ops_for_normalized_len(0), MAX_HASH_OPS_PER_SCAN);
    assert_eq!(
        max_hash_ops_for_normalized_len(262_144),
        MAX_HASH_OPS_PER_SCAN
    );
    assert_eq!(max_hash_ops_for_normalized_len(500_000), 500_000);
    assert_eq!(
        max_hash_ops_for_normalized_len(MAX_HASH_OPS_HARD_CAP),
        MAX_HASH_OPS_HARD_CAP
    );
    assert_eq!(
        max_hash_ops_for_normalized_len(4 * 1024 * 1024),
        4 * 1024 * 1024 * MAX_HASH_OPS_PER_NORMALIZED_BYTE
    );
    assert_eq!(
        max_hash_ops_for_normalized_len(MAX_HASH_OPS_HARD_CAP + 1),
        MAX_HASH_OPS_HARD_CAP
    );
    assert_eq!(
        HashMemo::for_normalized_len(4 * 1024 * 1024).max_hash_ops,
        4 * 1024 * 1024 * MAX_HASH_OPS_PER_NORMALIZED_BYTE
    );
    assert_eq!(
        HashMemo::for_normalized_len(MAX_HASH_OPS_HARD_CAP + 1).max_hash_ops,
        MAX_HASH_OPS_HARD_CAP
    );

    // Construct a multi-view payload with inline HTML and Markdown markup so raw,
    // HTML-stripped, and Markdown-stripped views each produce distinct token combinations
    // while sharing ONE cumulative HashMemo budget. Choose a budget slightly above the
    // single raw view's exact op count so the single view succeeds while the combined three
    // views trip the shared cumulative budget cleanly in <50ms.
    let mut payload = String::with_capacity(8_192);
    for idx in 0..40usize {
        use std::fmt::Write as _;
        let c0 = (b'a' + (idx % 26) as u8) as char;
        let c1 = (b'a' + ((idx / 26) % 26) as u8) as char;
        let _ = write!(payload, "Foo{c0}{c1}<b>Bar</b>{c1}{c0}**Baz**{c0} ");
    }
    let raw_norm = normalize_decoded_for_hygiene_with_case(&payload);
    let mut single_view_memo = HashMemo::with_limits(MAX_HASH_MEMO_ENTRIES, 16_384);
    let mut single_view_ratio = RatioWorkBudget::for_normalized_len(raw_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &raw_norm,
            &base_policy,
            &mut single_view_memo,
            &mut single_view_ratio,
        ),
        Ok(()),
        "single raw view must stay within 16_384 ops"
    );
    assert!(
        single_view_memo.hash_ops >= 256,
        "single raw view must exercise meaningful hash work, got {}",
        single_view_memo.hash_ops
    );
    let shared_cap = single_view_memo.hash_ops + 64;
    let res =
        validate_public_neutrality_with_policy_and_limit(&payload, &base_policy, Some(shared_cap));
    assert!(
        res.is_err(),
        "expected multi-view unique-token payload to trip shared cumulative budget ({shared_cap}), got {res:?}"
    );
    if let Err((reason, ops)) = res {
        assert_eq!(reason, "hygiene-work-budget-exceeded: hash-ops");
        assert!(
            ops <= shared_cap,
            "single cumulative budget across all 3 views must never exceed cap ({shared_cap}), got {ops}"
        );
    }
}

#[test]
fn pem_framing_is_linear_on_incomplete_and_mismatched_frames() {
    let run_pem_counted = |text: &str| -> (Vec<EncodedTokenClass>, usize) {
        let norm = normalize_decoded_for_hygiene_with_case(text);
        let tokens = extract_word_tokens(&norm.text);
        let segs = precompute_token_case_segments(&tokens, &norm.text, &norm.byte_case);
        let mut flags = vec![EncodedTokenClass::Normal; tokens.len()];
        let visited = mark_validated_pem_blocks_counted(&tokens, &segs, &norm, &mut flags);
        (flags, visited)
    };

    // Incomplete opening headers must scale linearly in visited bytes (never O(k * n)).
    let incomplete_small = "-----BEGIN CERTIFICATE----- aB1cD2eF3gH4 ".repeat(100);
    let incomplete_large = "-----BEGIN CERTIFICATE----- aB1cD2eF3gH4 ".repeat(400);
    let (flags_inc_s, visited_inc_s) = run_pem_counted(&incomplete_small);
    let (flags_inc_l, visited_inc_l) = run_pem_counted(&incomplete_large);
    assert!(flags_inc_s.iter().all(|&f| f == EncodedTokenClass::Normal));
    assert!(flags_inc_l.iter().all(|&f| f == EncodedTokenClass::Normal));
    assert!(
        visited_inc_s <= incomplete_small.len().saturating_mul(2),
        "incomplete PEM small visited {visited_inc_s} > 2 * {}",
        incomplete_small.len()
    );
    assert!(
        visited_inc_l <= incomplete_large.len().saturating_mul(2),
        "incomplete PEM large visited {visited_inc_l} > 2 * {}",
        incomplete_large.len()
    );
    assert!(
        visited_inc_l <= visited_inc_s.saturating_mul(5),
        "4x incomplete PEM input must scale linearly, got {visited_inc_s} -> {visited_inc_l}"
    );

    // Mismatched begin/end frames must scale linearly and never classify tokens as PEM.
    let valid_body = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1w==";
    let mismatch_unit =
        format!("-----BEGIN CERTIFICATE----- {valid_body} -----END PRIVATE KEY----- ");
    let mismatch_small = mismatch_unit.repeat(100);
    let mismatch_large = mismatch_unit.repeat(400);
    let (flags_mis_s, visited_mis_s) = run_pem_counted(&mismatch_small);
    let (flags_mis_l, visited_mis_l) = run_pem_counted(&mismatch_large);
    assert!(flags_mis_s.iter().all(|&f| f == EncodedTokenClass::Normal));
    assert!(flags_mis_l.iter().all(|&f| f == EncodedTokenClass::Normal));
    assert!(
        visited_mis_l <= mismatch_large.len().saturating_mul(2),
        "mismatched PEM large visited {visited_mis_l} > 2 * {}",
        mismatch_large.len()
    );
    assert!(
        visited_mis_l <= visited_mis_s.saturating_mul(5),
        "4x mismatched PEM input must scale linearly, got {visited_mis_s} -> {visited_mis_l}"
    );

    // Unclosed begin/end prefixes with multibyte UTF-8 right on the 69-byte search window
    // boundary must never panic and must remain bounded linearly.
    let accented_e = char::from_u32(0x00E9).unwrap_or('e');
    let accented_tail = format!("{accented_e}{accented_e}{accented_e} ");
    let unclosed_utf8_begin = format!(
        "-----BEGIN {}{}-----END {}{}",
        "a".repeat(66),
        accented_tail,
        "b".repeat(66),
        accented_tail,
    );
    let (flags_u8, visited_u8) = run_pem_counted(&unclosed_utf8_begin);
    assert!(flags_u8.iter().all(|&f| f == EncodedTokenClass::Normal));
    assert!(
        visited_u8 <= unclosed_utf8_begin.len().saturating_mul(3),
        "unclosed UTF-8 PEM prefixes visited {visited_u8} bytes"
    );

    // Malformed open/end headers immediately preceding a valid PEM block must not consume the
    // valid block's opening dashes, and extra leading dashes (6+) still align to `-----BEGIN `.
    let recovered_after_bad_begin =
        format!("-----BEGIN bad_lbl -----BEGIN CERT----- {valid_body} -----END CERT-----");
    let (flags_rec_b, _) = run_pem_counted(&recovered_after_bad_begin);
    assert!(
        flags_rec_b.contains(&EncodedTokenClass::EncodedEdge),
        "valid PEM block after malformed begin header must still be recognized: {flags_rec_b:?}"
    );
    let recovered_after_bad_end =
        format!("-----END orphan -----BEGIN CERT----- {valid_body} -----END CERT-----");
    let (flags_rec_e, _) = run_pem_counted(&recovered_after_bad_end);
    assert!(
        flags_rec_e.contains(&EncodedTokenClass::EncodedEdge),
        "valid PEM block after orphan end header must still be recognized: {flags_rec_e:?}"
    );
    let extra_dashes = format!("-------BEGIN CERT----- {valid_body} -----END CERT-----");
    let (flags_extra, visited_extra) = run_pem_counted(&extra_dashes);
    assert!(
        flags_extra.contains(&EncodedTokenClass::EncodedEdge),
        "6+ dashes before BEGIN must still parse the valid PEM frame: {flags_extra:?}"
    );
    assert!(visited_extra <= extra_dashes.len().saturating_mul(3));

    // Long dash runs without PEM markers must finish in linear visited bytes.
    let dash_run = "-".repeat(4_000);
    let (_, visited_dashes) = run_pem_counted(&dash_run);
    assert!(
        visited_dashes <= dash_run.len().saturating_mul(2),
        "dash run visited {visited_dashes} > 2 * {}",
        dash_run.len()
    );

    // Exact 64-byte PEM label is accepted; 65-byte label is rejected.
    let lbl_64 = "a".repeat(64);
    let pem_64 = format!("-----BEGIN {lbl_64}----- {valid_body} -----END {lbl_64}-----");
    let (flags_64, _) = run_pem_counted(&pem_64);
    assert!(
        flags_64.contains(&EncodedTokenClass::EncodedEdge),
        "64-byte ASCII PEM label must be accepted"
    );
    let lbl_65 = "a".repeat(65);
    let pem_65 = format!("-----BEGIN {lbl_65}----- {valid_body} -----END {lbl_65}-----");
    let (flags_65, _) = run_pem_counted(&pem_65);
    assert!(
        flags_65.iter().all(|&f| f == EncodedTokenClass::Normal),
        "65-byte PEM label must be rejected"
    );

    // Exact visited-byte accounting on a small valid PEM frame, an oversized begin label
    // preceding a valid frame, and straddling `-----BEGIN` markers crossing the 69-byte
    // search-window boundary for both BEGIN and END prefixes (plus EOF trailing dashes).
    let exact_pem = format!("lead -----BEGIN CERT----- {valid_body} -----END CERT----- tail");
    let (flags_exact, visited_exact) = run_pem_counted(&exact_pem);
    assert!(flags_exact.contains(&EncodedTokenClass::EncodedEdge));
    // 5 ("lead ") + 5 ("-----") + (4 + 5) ("cert-----") + (38 + 5) (" <valid_body> -----")
    // + (4 + 5) ("cert-----") + 38 (body scan) + 5 (" tail") = 114 bytes.
    assert_eq!(visited_exact, 114);

    let oversized_then_valid = format!(
        "-----BEGIN {}-----BEGIN CERT----- {valid_body} -----END CERT-----",
        "a".repeat(80)
    );
    let (flags_ov, visited_ov) = run_pem_counted(&oversized_then_valid);
    assert!(flags_ov.contains(&EncodedTokenClass::EncodedEdge));
    // Search window caps the oversized label scan at 69 bytes instead of scanning to byte 80:
    // 5 + 69 + (11 + 5) + (4 + 5) + (38 + 5) + (4 + 5) + 38 = 189 bytes.
    assert_eq!(visited_ov, 189);

    let straddle_after_begin = format!(
        "-----BEGIN {}-----BEGIN CERT----- {valid_body} -----END CERT-----",
        "a".repeat(66)
    );
    let (flags_sb, _) = run_pem_counted(&straddle_after_begin);
    assert!(
        flags_sb.contains(&EncodedTokenClass::EncodedEdge),
        "straddling -----BEGIN across 69-byte begin window must be recovered"
    );
    let straddle_after_end = format!(
        "-----END {}-----BEGIN CERT----- {valid_body} -----END CERT-----",
        "a".repeat(66)
    );
    let (flags_se, _) = run_pem_counted(&straddle_after_end);
    assert!(
        flags_se.contains(&EncodedTokenClass::EncodedEdge),
        "straddling -----BEGIN across 69-byte end window must be recovered"
    );
    for eof_dashes in ["-----BEGIN ----", "-----END ----"] {
        let (flags_eof, _) = run_pem_counted(eof_dashes);
        assert!(flags_eof.iter().all(|&f| f == EncodedTokenClass::Normal));
    }
}

#[test]
fn encoded_base64_and_pem_require_decoded_ascii_origin()
-> Result<(), munio_crypto::digest::DigestError> {
    let valid_b64 = |raw: &str, allow_spaces: bool, require_padding: bool| {
        let norm = normalize_decoded_for_hygiene_with_case(raw);
        is_valid_canonical_base64_slice(&norm, 0, norm.text.len(), allow_spaces, require_padding)
    };
    let classify = |raw: &str| {
        let norm = normalize_decoded_for_hygiene_with_case(raw);
        let tokens = extract_word_tokens(&norm.text);
        let segs = precompute_token_case_segments(&tokens, &norm.text, &norm.byte_case);
        classify_high_entropy_tokens(&tokens, &segs, &norm)
    };

    // Positive ASCII baseline.
    let ascii_run = "aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wXw==";
    assert!(valid_b64(ascii_run, false, true));
    assert_eq!(
        classify(ascii_run),
        vec![
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::EncodedEdge,
        ]
    );

    // Direct byte_ascii_origin provenance checks for Cyrillic confusables, Latin diacritics,
    // and stripped zero-width characters in the fallback normalization branch.
    let cyrillic_a = char::from_u32(0x0430).unwrap_or('?');
    let accented_a = char::from_u32(0x00E1).unwrap_or('?');
    let zwsp = char::from_u32(0x200B).unwrap_or('?');
    assert_eq!(
        normalize_decoded_for_hygiene_with_case(&format!("a{cyrillic_a}b")).byte_ascii_origin,
        vec![true, false, true]
    );
    assert_eq!(
        normalize_decoded_for_hygiene_with_case(&format!("a{accented_a}b")).byte_ascii_origin,
        vec![true, false, true]
    );
    assert_eq!(
        normalize_decoded_for_hygiene_with_case(&format!("a{zwsp}b")).byte_ascii_origin,
        vec![false, false]
    );

    // Non-ASCII spellings that fold to ASCII letters, digits, delimiters, padding, or spaces
    // must all be rejected by the canonical base64 validator and encoded classifier.
    let ch = |cp: u32| char::from_u32(cp).unwrap_or('?').to_string();
    let non_ascii_runs = [
        // Cyrillic small `a` (confusable fallback arm)
        ascii_run.replacen('a', &ch(0x0430), 1),
        // Latin small `a` with acute (diacritic fallback arm)
        ascii_run.replacen('a', &ch(0x00E1), 1),
        // Fullwidth uppercase & lowercase letters
        ascii_run.replacen("aB", &format!("{}{}", ch(0xFF41), ch(0xFF22)), 1),
        // Mathematical bold a / B
        ascii_run.replacen("aB", &format!("{}{}", ch(0x1D41A), ch(0x1D401)), 1),
        // Mathematical bold digit 1
        ascii_run.replacen('1', &ch(0x1D7CF), 1),
        // Unicode superscript digit 1
        ascii_run.replacen('1', &ch(0x00B9), 1),
        // Fullwidth `+` delimiter
        ascii_run.replacen('+', &ch(0xFF0B), 1),
        // Fraction slash delimiter
        ascii_run.replacen('/', &ch(0x2044), 1),
        // Fullwidth `=` padding
        ascii_run.replacen("==", &format!("{}=", ch(0xFF1D)), 1),
        // Zero-width space injected inside otherwise-ASCII base64
        ascii_run.replacen("5kL6", &format!("5k{}L6", ch(0x200B)), 1),
        // Combining accent injected inside otherwise-ASCII base64
        ascii_run.replacen("5kL6", &format!("5k{}L6", ch(0x0301)), 1),
    ];
    for sample in &non_ascii_runs {
        assert!(
            !valid_b64(sample, false, true),
            "non-ASCII folded base64 must be rejected: {sample:?}"
        );
        assert!(
            classify(sample)
                .iter()
                .all(|&c| c == EncodedTokenClass::Normal),
            "non-ASCII folded base64 must stay EncodedTokenClass::Normal: {sample:?}"
        );
    }

    // Non-ASCII space (NBSP) inside spaced PEM base64 must also be rejected, while ASCII space passes.
    let spaced_ascii = ascii_run.replacen("oP8", "oP 8", 1);
    let spaced_nbsp = ascii_run.replacen("oP8", &format!("oP{}8", ch(0x00A0)), 1);
    assert!(valid_b64(&spaced_ascii, true, true));
    assert!(!valid_b64(&spaced_nbsp, true, true));

    // Full-policy regression: a 4-byte forbidden leading segment on the middle token of a
    // 3-token PEM block is exempted only when the entire PEM header, footer, and body have
    // pure ASCII origin. Substituting fullwidth, math, Unicode-digit, Unicode-dash, or
    // zero-width characters revokes PEM classification so full scanning catches the marker.
    let mut synthetic = TextHygienePolicy::default();
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"zork")?);
    let pem_body = ascii_run.replacen("iJ5k", "Zork", 1);
    let ascii_pem = format!("-----BEGIN CERTIFICATE-----\n{pem_body}\n-----END CERTIFICATE-----");
    assert_eq!(
        validate_public_neutrality_with_policy(&ascii_pem, &synthetic),
        Ok(()),
        "genuine ASCII PEM interior token with 4-byte leading segment remains exempted"
    );
    let non_ascii_pems = [
        // Fullwidth letter inside body
        ascii_pem.replacen("aB1", &format!("{}B1", ch(0xFF41)), 1),
        // Mathematical letter inside body
        ascii_pem.replacen("aB1", &format!("{}B1", ch(0x1D41A)), 1),
        // Unicode digit inside body
        ascii_pem.replacen("aB1", &format!("aB{}", ch(0x0661)), 1),
        // Unicode en-dash in BEGIN header
        ascii_pem.replacen("-----BEGIN", &format!("----{}BEGIN", ch(0x2013)), 1),
        // Fullwidth letter in END footer
        ascii_pem.replacen(
            "END CERTIFICATE",
            &format!("END {}ERTIFICATE", ch(0xFF23)),
            1,
        ),
    ];
    for sample in &non_ascii_pems {
        assert_eq!(
            validate_public_neutrality_with_policy(sample, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "non-ASCII PEM variant must not receive PemInterior exemption: {sample:?}"
        );
    }
    Ok(())
}

#[test]
fn high_entropy_numbered_prefix_stem_and_workload_accounting_boundaries()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        numbered_prefix_sha256: BTreeMap::from([
            (try_sha256_hex(b"epoch")?, 1usize),
            (try_sha256_hex(b"epoc")?, 1usize),
            (try_sha256_hex(b"abc")?, 1usize),
        ]),
        ..TextHygienePolicy::default()
    };
    // Valid canonical RFC 4648 base64 payloads (>= 32 bytes, >= 8 mixed-case/digit
    // transitions, `+`-delimited, zero unused padding bits) containing 5-letter (`Epoch1`),
    // 4-letter (`Epoc1`, exact MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES boundary), and 3-letter
    // (`Abc1`, below threshold) interior stems.
    let b64_with_5char = "Ab1Cd2Ef3+Gh4Ij5Kl6+Mn7Op8Qr9+St0Epoch1Uv2+Wx3Yz4Ac=";
    let b64_with_4char = "Ab1Cd2Ef3+Gh4Ij5Kl6+Mn7Op8Qr9+St0Epoc1Uv2+Wx3Yz4Ab4=";
    let b64_with_3char = "Ab1Cd2Ef3+Gh4Ij5Kl6+Mn7Op8Qr9+St0Abc1Uv2+Wx3Yz4Ab5E=";
    for sample in [b64_with_5char, b64_with_4char, b64_with_3char] {
        let norm = normalize_decoded_for_hygiene_with_case(sample);
        assert!(
            is_valid_canonical_base64_slice(&norm, 0, norm.text.len(), false, true),
            "test fixture must be valid canonical RFC 4648 base64: {sample}"
        );
        let tokens = extract_word_tokens(&norm.text);
        let segs = precompute_token_case_segments(&tokens, &norm.text, &norm.byte_case);
        assert!(
            classify_high_entropy_tokens(&tokens, &segs, &norm)
                .iter()
                .all(|class| class.is_encoded()),
            "test fixture must classify as high-entropy encoded base64: {sample}"
        );
    }
    assert_eq!(
        validate_public_neutrality_with_policy(b64_with_5char, &synthetic),
        Err("forbidden-transient-planning-label".to_owned()),
        "5-letter interior numbered prefix inside high-entropy base64 must be caught"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(b64_with_4char, &synthetic),
        Err("forbidden-transient-planning-label".to_owned()),
        "4-letter interior numbered prefix inside high-entropy base64 must be caught"
    );
    assert_eq!(
        validate_public_neutrality_with_policy(b64_with_3char, &synthetic),
        Ok(()),
        "3-letter interior numbered prefix below MIN_HIGH_ENTROPY_PREFIX_STEM_BYTES must not fire inside high-entropy base64"
    );

    // Encoded high-entropy base64 tokens must not inflate `scanned_eligible_segments`, while
    // ordinary camelCase tokens, digit-bearing single-case tokens, and single-character tokens
    // do.
    let mixed = format!("AlphaBeta {b64_with_3char} row1 q");
    let mixed_norm = normalize_decoded_for_hygiene_with_case(&mixed);
    let mut memo = HashMemo::for_normalized_len(mixed_norm.text.len());
    let mut ratio = RatioWorkBudget::for_normalized_len(mixed_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(&mixed_norm, &synthetic, &mut memo, &mut ratio),
        Ok(())
    );
    // `AlphaBeta` contributes 2 case segments, `row1` contributes 1 digit-bearing token, and
    // `q` contributes 1 single-char token; the encoded base64 payload contributes 0.
    assert_eq!(memo.scanned_eligible_segments, 4);
    Ok(())
}

#[test]
fn bare_high_entropy_alnum_identifiers_stay_normal_within_budget() {
    super::matching::assert_large_corpus_cache_sanity();
    // 1. Bare unframed alphanumeric identifiers of any length, casing, or digit density ALWAYS
    // classify as `EncodedTokenClass::Normal`; only explicitly framed PEM blocks and `+`/`/`
    // canonical RFC 4648 base64 runs receive reduced interior scanning.
    let classify = classify_encoded_text;
    let norm_cls = EncodedTokenClass::Normal;
    for bare_ident in [
        "aB1cD2eF3gH4iJ5kL6m",
        "aB1cD2eF3gH4iJ5kL6mN",
        "aB1cD2eFaaaaaaaaaaaa",
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV",
        "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeF",
        "\u{ff41}B1cD2eF3gH4iJ5kL6mN",
        "A1B2C3D4E5F6G7H8I9J0",
        "a1b2c3d4e5f6g7h8i9j0",
        "HTTP1ClientTLS13ConfigManagerHelperV2",
        "parseSha256DigestV2Entry",
        "FooBarBazQuxQuuxCorgeGrault",
        "AlphaBetaGammaDelta1",
    ] {
        assert_eq!(
            classify(bare_ident),
            vec![norm_cls],
            "bare unframed identifier `{bare_ident}` must always remain Normal"
        );
    }

    // 2. Compact generated 30-character mixed-case + digit bare identifiers from `aAbBcC1D`
    // stay strictly within the linear `HashMemo` work budget under full `Normal` scanning
    // (the full >= 64 KiB scale corpus runs in `xtask/tests/governance.rs`).
    let mixed_alphabet = b"aAbBcC1D";
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_byte = |alpha: &[u8]| -> char {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        alpha[(state as usize) % alpha.len()] as char
    };
    let mut sample_mixed = String::with_capacity(512);
    for idx in 0..16 {
        if idx > 0 {
            sample_mixed.push(' ');
        }
        for _ in 0..30 {
            sample_mixed.push(next_byte(mixed_alphabet));
        }
    }
    let pinned_policy = match pinned_baseline_policy() {
        Ok(policy) => policy,
        Err(err) => {
            assert!(err.is_empty(), "pinned baseline policy must parse: {err}");
            return;
        }
    };
    assert_eq!(
        validate_public_neutrality_with_policy(&sample_mixed, &pinned_policy),
        Ok(()),
        "generated mixed-case bare alphanumeric identifiers must stay within hygiene work budget"
    );
}

fn synthetic_bare_identifier_policy() -> Result<TextHygienePolicy, munio_crypto::digest::DigestError>
{
    let mut synthetic = TextHygienePolicy::default();
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"zzzq")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"xyz")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"xez")?);
    synthetic
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"alpha beta")?);
    synthetic
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"run")?);
    synthetic
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"mark")?);
    synthetic
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    synthetic.technical_compound_exemptions.insert(vec![
        "b".to_owned(),
        "tree".to_owned(),
        "set".to_owned(),
    ]);
    Ok(synthetic)
}

#[test]
fn bare_high_entropy_alnum_identifiers_catch_embedded_short_terms_and_enforce_budgets()
-> Result<(), munio_crypto::digest::DigestError> {
    let classify = classify_encoded_text;
    let norm_cls = EncodedTokenClass::Normal;
    // Full strict detection inside bare high-entropy alphanumeric identifiers: configured
    // 3-byte edge/interior terms, 3-byte leet-folded terms, 4-byte interior terms, >=5-byte
    // embedded words, alternating-case splits, bigrams, lettered prefixes, numbered prefixes,
    // and glued technical compounds are ALL rejected without exception.
    let synthetic = synthetic_bare_identifier_policy()?;
    for (bad_token, expected) in [
        // 3-byte and 4-byte forbidden terms (edge, interior, and leet-folded) inside bare
        // high-entropy alphanumeric identifiers MUST be rejected.
        (
            "XyzAb1cD2eF3gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3XyzGh4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7Xyz",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3X3zGh4iJ5kL6mN7oP8",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7X3z",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3ZzzqGh4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "ZzzqAb1cD2eF3gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "ZzZqAb1cD2eF3gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7ZzZq",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3RunaGh4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3RunAGh4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        // Longer embedded & alternating-case terms, bigrams, lettered/numbered prefixes, and
        // glued technical compounds.
        (
            "aB1cD2eF3Cobalt9gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3CoBaLt9gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3CoBaLtGh4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7Cobalt",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3AlphaBeta4gH5iJ6kL7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3AlPhaBeTa4gH5iJ6kL7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7AlPha BeTaAb1cD2eF3gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7Co Balt",
            "forbidden-public-neutrality-marker",
        ),
        (
            "Co BaLtAb1cD2eF3gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "RuNAAb1cD2eF3gH4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3MaRkAGh4iJ5kL6mN7",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7RuN A",
            "forbidden-public-neutrality-marker",
        ),
        (
            "aB1cD2eF3EpOcHOneGh4iJ5kL6",
            "forbidden-transient-planning-label",
        ),
        (
            "aB1cD2eF3EpOcHsOneGh4iJ5kL6",
            "forbidden-transient-planning-label",
        ),
        (
            "aB1cD2eF3EpOcH2gH4iJ5kL6mN7",
            "forbidden-transient-planning-label",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7EpOcH 1",
            "forbidden-transient-planning-label",
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7MarkBTreeSet",
            "forbidden-public-neutrality-marker",
        ),
    ] {
        assert!(
            classify(bad_token).iter().all(|&c| c == norm_cls),
            "bare identifier `{bad_token}` must classify strictly as Normal"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(bad_token, &synthetic),
            Err(expected.to_owned()),
            "forbidden marker in bare identifier `{bad_token}` must be rejected"
        );
    }

    // 4. Separate validated-encoded control: short 3–4 byte interior noise strictly inside an
    // independently validated PEM/base64 payload does NOT fire, while edge/long markers do.
    let validated_b64_short_interior = "aB1cD2eF3gH4+iJ5kZzzqXyzL6mN7oP8/qR9sT0uV1wX2g==";
    assert_eq!(
        classify(validated_b64_short_interior),
        vec![
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::EncodedEdge,
        ]
    );
    assert_eq!(
        validate_public_neutrality_with_policy(validated_b64_short_interior, &synthetic),
        Ok(()),
        "3–4 byte interior noise strictly inside validated RFC 4648 base64 must not fire"
    );

    // Exhausting the shared HashMemo budget on bare high-entropy identifiers must fail closed.
    for budget_sample in [
        "aB1cD2eF3CoBaLtGh4iJ5kL6mN7",
        "aB1cD2eF3MaRkAGh4iJ5kL6mN7",
        "aB1cD2eF3EpOcH2gH4iJ5kL6mN7",
    ] {
        let bnorm = normalize_decoded_for_hygiene_with_case(budget_sample);
        let mut tiny_memo = HashMemo::with_limits(8, 1);
        let mut tiny_ratio = RatioWorkBudget::for_normalized_len(bnorm.text.len());
        assert_eq!(
            validate_normalized_public_neutrality(
                &bnorm,
                &synthetic,
                &mut tiny_memo,
                &mut tiny_ratio,
            ),
            Err("hygiene-work-budget-exceeded: hash-ops".to_owned()),
            "budget exhaustion on bare identifier `{budget_sample}` must fail closed"
        );
    }
    Ok(())
}

#[test]
fn encoded_edge_adjacent_to_normal_enforces_cross_boundary_bigram_limits()
-> Result<(), munio_crypto::digest::DigestError> {
    let classify = classify_encoded_text;
    let norm_cls = EncodedTokenClass::Normal;
    let synthetic = synthetic_bare_identifier_policy()?;

    // Validated base64 `EncodedEdge` adjacent to `Normal`: collapsed edge joining is NOT
    // allowed, while cross-token bigrams >= 3 bytes on each side within MAX_INTERNAL_BIGRAM_BYTES
    // (18 bytes) ARE caught and shorter (<3) or oversized (>18) cross-boundary bigrams are not.
    let mut boundary_policy = synthetic.clone();
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"qwe rty")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"ab rty")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"qwe cd")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"tenletters tenmorechs")?); // 20 bytes > MAX_INTERNAL_BIGRAM_BYTES=18
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"ninechars nineother")?); // 18 bytes == MAX_INTERNAL_BIGRAM_BYTES

    let b64_adj = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0Co Balt";
    assert_eq!(
        classify(b64_adj),
        vec![
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::Normal,
        ]
    );
    assert_eq!(
        validate_public_neutrality_with_policy(b64_adj, &boundary_policy),
        Ok(())
    );
    let b64_adj_rev = "Co BaltD2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uv";
    assert_eq!(
        classify(b64_adj_rev),
        vec![
            EncodedTokenClass::Normal,
            EncodedTokenClass::EncodedEdge,
            EncodedTokenClass::EncodedEdge,
        ]
    );
    assert_eq!(
        validate_public_neutrality_with_policy(b64_adj_rev, &boundary_policy),
        Ok(())
    );
    // Cross-boundary bigrams across EncodedEdge + Normal (both directions, exact 3+3 and 9+9=18).
    for (edge_bigram, expected_ok) in [
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9sTQwe RtyHelper",
            false,
        ),
        (
            "prefixQwe RtyC1d2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u",
            false,
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9Ninechars NineotherHelper",
            false,
        ),
        // Below 3-byte minimum on left or right side, or > 18 bytes combined.
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0Ab RtyHelper",
            true,
        ),
        (
            "prefixQwe CdC1d2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uv",
            true,
        ),
        (
            "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0u+aB1cD2eF3gH4iJ5kL6mN7oP8qRTenletters TenmorechsHelper",
            true,
        ),
    ] {
        let classes = classify(edge_bigram);
        assert!(
            classes.contains(&EncodedTokenClass::EncodedEdge) && classes.contains(&norm_cls),
            "expected mixed EncodedEdge+Normal classes for `{edge_bigram}`, got {classes:?}"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(edge_bigram, &boundary_policy).is_ok(),
            expected_ok,
            "unexpected EncodedEdge+Normal bigram outcome for `{edge_bigram}`"
        );
    }
    Ok(())
}

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::{
    DigestBuildHasher, DigestCache, EncodedTokenClass, HashMemo, HygieneBudgetKind,
    HygieneBuildHasher, MAX_CANDIDATE_BYTES_HARD_CAP, MAX_CANDIDATE_BYTES_PER_PROBE,
    MAX_CANONICAL_TERM_BYTES, MAX_CANONICAL_TERM_SEGMENTS, MAX_COLLAPSED_LEET_SEGMENTS,
    MAX_COLLAPSED_SEGMENT_BYTES, MAX_HASH_MEMO_BYTES, MAX_HASH_MEMO_ENTRIES, MAX_HASH_OPS_HARD_CAP,
    MAX_HASH_OPS_PER_ELIGIBLE_SEGMENT, MAX_HASH_OPS_PER_NORMALIZED_BYTE, MAX_HASH_OPS_PER_SCAN,
    MAX_HASH_PROBES_HARD_CAP, MAX_HASH_PROBES_PER_HASH_OP, MAX_HYGIENE_AGGREGATE_BYTES,
    MAX_HYGIENE_FILE_BYTES, MAX_INTERNAL_BIGRAM_BYTES, MAX_INTERNAL_BIGRAM_SEGMENTS,
    MAX_MULTI_SEGMENT_SUFFIX_SLACK_BYTES, MAX_TREE_DIGEST_CACHE_BYTES, RatioWorkBudget,
    SegmentSplits, TextHygienePolicy, TreeScanCache, bigram_allows_leet_or_affix,
    classify_high_entropy_tokens, collect_boundary_left_suffixes, collect_boundary_right_prefixes,
    contains_hashed_lettered_prefix_with_segments, contains_hashed_numbered_prefix_with_segments,
    contains_hashed_term, contains_hashed_term_with_segments, contains_multi_segment_hashed_terms,
    create_private_temp_dir, decode_obfuscated_encodings_checked, extract_word_tokens,
    handle_git_patch_output, intern_term_token_shapes, is_case_transition_boundary,
    is_html_single_letter_close_tag_at, is_single_letter_with_optional_digits,
    is_standards_citation_context, matches_digit_bounded_alpha_runs,
    max_candidate_bytes_for_probes, max_hash_ops_for_normalized_len, max_hash_ops_for_workload,
    max_probes_for_hash_ops, normalize_decoded_for_hygiene_with_case,
    parse_html_single_letter_open_tag_end, parse_text_hygiene_rules, pinned_baseline_policy,
    precompute_token_case_segments, read_bounded, scan_file_bytes_with_budget,
    scan_single_char_runs, scan_tree_for_internal_endpoints, select_effective_git_range,
    split_dco_trailer_lines, strip_html_markup, strip_html_markup_with_meta,
    strip_markdown_formatting, synthetic_case_transition_policy, synthetic_policy,
    try_sha256_bytes, try_sha256_hex, validate_git_commit_range_with_policy,
    validate_git_log_records, validate_no_internal_endpoints,
    validate_normalized_public_neutrality, validate_public_neutrality_with_policy,
    validate_public_neutrality_with_policy_and_limit,
    validate_public_neutrality_with_policy_counted, validate_public_neutrality_with_policy_stats,
    validate_text_neutrality_with_policy, validate_text_neutrality_with_policy_cached,
    verify_git_commit_rev,
};

fn synthetic_hashed_budget_policy() -> Result<TextHygienePolicy, munio_crypto::digest::DigestError>
{
    let mut hashed_policy = TextHygienePolicy::default();
    hashed_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    hashed_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    hashed_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"cycle")?, 1);
    Ok(hashed_policy)
}

pub(super) fn assert_large_corpus_cache_sanity() {
    // Sub-millisecond guard so broken memoization caps, clean-pair/clean-left caching, or
    // encoded-boundary bigram indexing fail immediately before multi-megabyte corpus scans run.
    assert_eq!(MAX_HASH_MEMO_BYTES, 2 * 1024 * 1024);

    use std::hash::{BuildHasher as _, Hasher as _};

    let bh_seeded = HygieneBuildHasher::with_seed(0x0123_4567_89ab_cdef);
    let mix = |state: u64, word: u64| -> u64 {
        (state.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95)
    };
    let mut h_exact = bh_seeded.build_hasher();
    h_exact.write(b"abcdefgh");
    assert_eq!(
        h_exact.finish(),
        mix(mix(bh_seeded.seed, u64::from_le_bytes(*b"abcdefgh")), 8)
    );
    let mut h_bytes = bh_seeded.build_hasher();
    h_bytes.write(b"abcdefghZ");
    let expected_bytes = mix(
        mix(
            mix(bh_seeded.seed, u64::from_le_bytes(*b"abcdefgh")),
            u64::from_le_bytes(*b"Z\0\0\0\0\0\0\0"),
        ),
        9,
    );
    assert_eq!(h_bytes.finish(), expected_bytes);
    let bh_default = HygieneBuildHasher::default();
    assert_ne!(bh_default.hash_one("alpha"), bh_default.hash_one("beta"));
    let mut h_ints = bh_seeded.build_hasher();
    h_ints.write_u8(0x11);
    h_ints.write_u16(0x2233);
    h_ints.write_u64(0x4455_6677_8899_aabb);
    h_ints.write_u128(0x0102_0304_0506_0708_1112_1314_1516_1718);
    h_ints.write_usize(0x55aa);
    let expected_ints = mix(
        mix(
            mix(
                mix(
                    mix(mix(bh_seeded.seed, 0x11), 0x2233),
                    0x4455_6677_8899_aabb,
                ),
                0x1112_1314_1516_1718,
            ),
            0x0102_0304_0506_0708,
        ),
        0x55aa,
    );
    assert_eq!(h_ints.finish(), expected_ints);

    let dbh_seeded = DigestBuildHasher::with_seed(0xfedc_ba98_7654_3210);
    let mut dh = dbh_seeded.build_hasher();
    dh.write(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(
        dh.finish(),
        0xfedc_ba98_7654_3210 ^ u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8])
    );
    let mut dh_short = dbh_seeded.build_hasher();
    dh_short.write(&[1, 2, 3]);
    assert_eq!(dh_short.finish(), 0xfedc_ba98_7654_3210);
    let dbh_default = DigestBuildHasher::default();
    assert_ne!(
        dbh_default.hash_one([1u8; 32]),
        dbh_default.hash_one([2u8; 32])
    );

    let mut memo_check = HashMemo::with_limits(2, 4);
    let first = memo_check.lookup_or_hash("probe");
    assert!(first.is_some());
    assert_eq!(memo_check.cache.len(), 1);
    assert_eq!(memo_check.lookup_or_hash("probe"), first);
    assert_eq!(memo_check.hits, 1);

    let dummy_res = try_sha256_bytes(b"zzznevermatch");
    assert!(dummy_res.is_ok());
    let Ok(dummy_hash) = dummy_res else {
        return;
    };
    let dummy_term: HashSet<[u8; 32]> = [dummy_hash].into_iter().collect();
    let pair_norm = normalize_decoded_for_hygiene_with_case("XqZv YbQh XqZv YbQh XqZv YbQh");
    let pair_tokens = extract_word_tokens(&pair_norm.text);
    let pair_segs =
        precompute_token_case_segments(&pair_tokens, &pair_norm.text, &pair_norm.byte_case);
    let pair_classes = classify_high_entropy_tokens(&pair_tokens, &pair_segs, &pair_norm);
    let mut pair_cap2 = HashMemo::with_limits(2, 4096);
    assert!(!contains_hashed_term_with_segments(
        &pair_tokens,
        &pair_segs,
        &pair_classes,
        &pair_norm.text,
        &dummy_term,
        &mut pair_cap2,
    ));
    let mut pair_cap1 = HashMemo::with_limits(1, 4096);
    assert!(!contains_hashed_term_with_segments(
        &pair_tokens,
        &pair_segs,
        &pair_classes,
        &pair_norm.text,
        &dummy_term,
        &mut pair_cap1,
    ));
    assert!(
        pair_cap1.total_probes() > pair_cap2.total_probes(),
        "clean_pair caching sanity check failed (cap1={}, cap2={})",
        pair_cap1.total_probes(),
        pair_cap2.total_probes()
    );

    let mut dummy_numbered = HashMap::new();
    dummy_numbered.insert(dummy_hash, 1usize);
    let num_once_norm = normalize_decoded_for_hygiene_with_case("XqZvJkWp 1");
    let num_once_tokens = extract_word_tokens(&num_once_norm.text);
    let num_once_segs = precompute_token_case_segments(
        &num_once_tokens,
        &num_once_norm.text,
        &num_once_norm.byte_case,
    );
    let num_once_classes =
        classify_high_entropy_tokens(&num_once_tokens, &num_once_segs, &num_once_norm);
    let mut num_once = HashMemo::with_limits(16, 4096);
    assert!(!contains_hashed_numbered_prefix_with_segments(
        &num_once_tokens,
        &num_once_segs,
        &num_once_classes,
        &num_once_norm,
        &dummy_numbered,
        &BTreeSet::new(),
        &mut num_once,
    ));
    let num_norm = normalize_decoded_for_hygiene_with_case(
        "XqZvJkWp 1 XqZvJkWp 1 XqZvJkWp 1 XqZvJkWp 1 XqZvJkWp 1",
    );
    let num_tokens = extract_word_tokens(&num_norm.text);
    let num_segs = precompute_token_case_segments(&num_tokens, &num_norm.text, &num_norm.byte_case);
    let num_classes = classify_high_entropy_tokens(&num_tokens, &num_segs, &num_norm);
    let mut num_cached = HashMemo::with_limits(16, 4096);
    assert!(!contains_hashed_numbered_prefix_with_segments(
        &num_tokens,
        &num_segs,
        &num_classes,
        &num_norm,
        &dummy_numbered,
        &BTreeSet::new(),
        &mut num_cached,
    ));
    assert!(
        num_cached.total_probes() < num_once.total_probes() * 3,
        "numbered clean_case_b_left caching sanity check failed (cached={}, once={})",
        num_cached.total_probes(),
        num_once.total_probes()
    );

    // Lettered clean_single case-provenance cache check (kills `cases == tok_cases` -> `!=`
    // before multi-megabyte corpus scans run).
    let let_once_norm = normalize_decoded_for_hygiene_with_case("XqZvJkWp");
    let let_once_tokens = extract_word_tokens(&let_once_norm.text);
    let let_once_segs = precompute_token_case_segments(
        &let_once_tokens,
        &let_once_norm.text,
        &let_once_norm.byte_case,
    );
    let let_once_classes =
        classify_high_entropy_tokens(&let_once_tokens, &let_once_segs, &let_once_norm);
    let mut let_once = HashMemo::with_limits(16, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_once_tokens,
        &let_once_segs,
        &let_once_classes,
        &let_once_norm,
        &dummy_term,
        &BTreeSet::new(),
        &mut let_once,
    ));
    let let_rep_norm =
        normalize_decoded_for_hygiene_with_case("XqZvJkWp XqZvJkWp XqZvJkWp XqZvJkWp XqZvJkWp");
    let let_rep_tokens = extract_word_tokens(&let_rep_norm.text);
    let let_rep_segs = precompute_token_case_segments(
        &let_rep_tokens,
        &let_rep_norm.text,
        &let_rep_norm.byte_case,
    );
    let let_rep_classes =
        classify_high_entropy_tokens(&let_rep_tokens, &let_rep_segs, &let_rep_norm);
    let mut let_cached = HashMemo::with_limits(16, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_rep_tokens,
        &let_rep_segs,
        &let_rep_classes,
        &let_rep_norm,
        &dummy_term,
        &BTreeSet::new(),
        &mut let_cached,
    ));
    assert!(
        let_cached.total_probes() < let_once.total_probes() * 2,
        "lettered clean_single caching sanity check failed (cached={}, once={})",
        let_cached.total_probes(),
        let_once.total_probes()
    );

    let ab_res = try_sha256_bytes(b"alpha beta");
    assert!(ab_res.is_ok());
    let Ok(ab_hash) = ab_res else {
        return;
    };
    let bigram_hashes: HashSet<[u8; 32]> = [ab_hash].into_iter().collect();
    // Left EncodedEdge + Right Normal multi-segment prefix (verifies `token_high_entropy[idx + 1]`
    // and partial right candidate skipping logic).
    let edge_norm_sample = normalize_decoded_for_hygiene_with_case("fooAlpha BeTaHelper");
    let edge_norm_tokens = extract_word_tokens(&edge_norm_sample.text);
    let edge_norm_segs = precompute_token_case_segments(
        &edge_norm_tokens,
        &edge_norm_sample.text,
        &edge_norm_sample.byte_case,
    );
    let mut edge_memo = HashMemo::new();
    assert!(
        contains_hashed_term_with_segments(
            &edge_norm_tokens,
            &edge_norm_segs,
            &[EncodedTokenClass::EncodedEdge, EncodedTokenClass::Normal],
            &edge_norm_sample.text,
            &bigram_hashes,
            &mut edge_memo,
        ),
        "encoded-left + normal-right boundary bigram must resolve right_class at idx + 1"
    );
    // Exact whole-left (`l_cand == tok`) + partial-right (`r_cand != next_tok`) and vice versa.
    for (sample, classes) in [
        (
            "alpha BetaHelper",
            [EncodedTokenClass::Normal, EncodedTokenClass::EncodedEdge],
        ),
        (
            "FooAlpha beta",
            [EncodedTokenClass::EncodedEdge, EncodedTokenClass::Normal],
        ),
    ] {
        let s_norm = normalize_decoded_for_hygiene_with_case(sample);
        let s_tokens = extract_word_tokens(&s_norm.text);
        let s_segs = precompute_token_case_segments(&s_tokens, &s_norm.text, &s_norm.byte_case);
        let mut s_memo = HashMemo::new();
        assert!(
            contains_hashed_term_with_segments(
                &s_tokens,
                &s_segs,
                &classes,
                &s_norm.text,
                &bigram_hashes,
                &mut s_memo,
            ),
            "encoded boundary bigram `{sample}` must not be skipped when only one side is whole"
        );
    }

    // Intra-token multi-segment bigram splits enforce BOTH byte and segment bounds together
    // (`span.len() <= MAX_INTERNAL_BIGRAM_BYTES && seg_span <= MAX_INTERNAL_BIGRAM_SEGMENTS`).
    assert_eq!(MAX_INTERNAL_BIGRAM_BYTES, 18);
    assert_eq!(MAX_INTERNAL_BIGRAM_SEGMENTS, 4);
    for (sample, target_bigram, expected_match, label) in [
        (
            "abcdEfghIjklMnopqr",
            b"abcdefgh ijklmnopqr".as_slice(),
            true,
            "exact MAX_INTERNAL_BIGRAM_BYTES (18) and MAX_INTERNAL_BIGRAM_SEGMENTS (4) must match",
        ),
        (
            "abcdefGhijklMnopqrst",
            b"abcdef ghijklmnopqrst".as_slice(),
            false,
            "byte length > MAX_INTERNAL_BIGRAM_BYTES (20 > 18) must not match even when seg_span <= 4",
        ),
        (
            "abCdEfGhIj",
            b"abcd efghij".as_slice(),
            false,
            "segment count > MAX_INTERNAL_BIGRAM_SEGMENTS (5 > 4) must not match even when len <= 18",
        ),
    ] {
        let b_norm = normalize_decoded_for_hygiene_with_case(sample);
        let b_tokens = extract_word_tokens(&b_norm.text);
        let b_segs = precompute_token_case_segments(&b_tokens, &b_norm.text, &b_norm.byte_case);
        let target_res = try_sha256_bytes(target_bigram);
        assert!(target_res.is_ok());
        let Ok(target_hash) = target_res else {
            return;
        };
        let b_hashes: HashSet<[u8; 32]> = [target_hash].into_iter().collect();
        let mut b_memo = HashMemo::new();
        assert_eq!(
            contains_hashed_term_with_segments(
                &b_tokens,
                &b_segs,
                &[EncodedTokenClass::Normal],
                &b_norm.text,
                &b_hashes,
                &mut b_memo,
            ),
            expected_match,
            "{label} (sample `{sample}`)"
        );
    }
}

#[test]
fn bounded_reads_and_hash_memoization_enforce_file_and_op_budgets() -> Result<(), String> {
    assert_large_corpus_cache_sanity();
    assert_eq!(MAX_HYGIENE_FILE_BYTES, 4_194_304);
    assert_eq!(MAX_HYGIENE_AGGREGATE_BYTES, 67_108_864);

    // Bounded reads reject payloads exceeding max_bytes while accepting exact max_bytes.
    assert_eq!(read_bounded(b"abcd".as_slice(), 4), Ok(b"abcd".to_vec()));
    assert_eq!(
        read_bounded(b"abcde".as_slice(), 4),
        Err("oversized-hygiene-input".to_owned())
    );

    let guard = create_private_temp_dir("munio-hygiene-bounds")?;
    let small = guard.0.join("small.txt");
    fs::write(&small, b"clean text").map_err(|e| e.to_string())?;
    let policy = synthetic_policy();
    let mut total = 0usize;
    assert_eq!(
        scan_file_bytes_with_budget(&small, &policy, &mut total, 10, 10),
        Ok(())
    );
    assert_eq!(total, 10);
    assert_eq!(
        scan_file_bytes_with_budget(&small, &policy, &mut total, 10, 15),
        Err("oversized-hygiene-input".to_owned())
    );
    let mut single_total = 0usize;
    assert_eq!(
        scan_file_bytes_with_budget(&small, &policy, &mut single_total, 9, 100),
        Err("oversized-hygiene-input".to_owned())
    );

    // Bounded HashMemo caches repeated digests, caps cache growth at max_entries,
    // and fails closed once max_hash_ops is exhausted.
    let mut memo = HashMemo::with_limits(2, 3);
    let h1 = memo.lookup_or_hash("alpha");
    assert!(h1.is_some());
    assert_eq!(memo.hits, 0);
    assert_eq!(memo.cache.len(), 1);
    assert_eq!(memo.lookup_or_hash("alpha"), h1);
    assert_eq!(memo.hits, 1);
    assert_eq!(memo.cache.len(), 1);
    assert!(memo.lookup_or_hash("beta").is_some());
    assert_eq!(memo.cache.len(), 2);
    assert!(memo.lookup_or_hash("gamma").is_some());
    assert_eq!(memo.cache.len(), 2);
    assert!(!memo.is_budget_exceeded());
    assert_eq!(memo.lookup_or_hash("delta"), None);
    assert!(memo.is_budget_exceeded());
    assert_eq!(
        memo.budget_error(),
        Some("hygiene-work-budget-exceeded: hash-ops".to_owned())
    );

    // Representative repeated-token input succeeds without exhausting the work budget.
    let hashed_policy = synthetic_hashed_budget_policy().map_err(|e| e.to_string())?;
    let repeated = "alpha beta gamma delta ".repeat(5_000);
    assert_eq!(
        validate_text_neutrality_with_policy(&repeated, &hashed_policy),
        Ok(())
    );

    // Unique digit-bearing single-case identifiers pass within the dynamic workload allowance,
    // while a fixed tight cap still fails closed with the hash-ops budget diagnostic (full
    // >= 200 KiB scale coverage runs in `xtask/tests/governance.rs`).
    let mut benign_rows = String::with_capacity(10_000);
    for idx in 0..1_000usize {
        use std::fmt::Write as _;
        let _ = write!(benign_rows, "row{idx}, ");
    }
    assert_eq!(
        validate_text_neutrality_with_policy(&benign_rows, &hashed_policy),
        Ok(()),
        "benign unique digit-bearing identifier list must pass within dynamic budget"
    );
    assert_eq!(
        validate_public_neutrality_with_policy_and_limit(&benign_rows, &hashed_policy, Some(256))
            .err()
            .map(|(e, _)| e),
        Some("hygiene-work-budget-exceeded: hash-ops".to_owned())
    );
    Ok(())
}

#[test]
fn standards_citations_markup_unicode_digits_and_encoding_depth_boundaries()
-> Result<(), munio_crypto::digest::DigestError> {
    let hashed_policy = synthetic_hashed_budget_policy()?;

    // Citation context only exempts algorithm step/round vocabulary, never planning prefixes.
    assert_eq!(
        validate_text_neutrality_with_policy(
            "FIPS 180-4 section 6.2.2 step 1 message schedule",
            &hashed_policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("FIPS 180-4 epoch 0", &hashed_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("RFC 8032 section 5 epoch 1", &hashed_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );

    // Rendered formatting, named HTML entities, comments, and tags do not bypass detection.
    for formatted in [
        "**epoch** 0",
        "*epoch* 1",
        "epoch `0`",
        "\"epoch\" \"1\"",
        "[epoch] (0)",
        "epoch&nbsp;0",
        "epoch&ndash;1",
        "<em>epoch</em> <code>0</code>",
        "epoch<!-- note -->0",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(formatted, &hashed_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected formatted rejection for `{formatted}`"
        );
    }

    // Unified Unicode digit normalization and numeric-operand homoglyph folding.
    for unicode_num in [
        "epoch O",
        "epoch l",
        "epoch 1o",
        "epoch \u{2080}",
        "epoch \u{00B2}",
        "epoch \u{2460}",
        "epoch \u{0661}",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(unicode_num, &hashed_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected unicode/homoglyph numeric rejection for `{unicode_num}`"
        );
    }
    for benign_prose in [
        "epoch oil",
        "epoch alpha",
        "SHA-256 round 1 compression",
        "commit 1 establishes the workspace",
        "100/100 unit tests passed",
        "verified 100 of 100 assertions",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign_prose, &hashed_policy),
            Ok(()),
            "expected benign prose `{benign_prose}` to pass"
        );
    }

    // HTML comments, tag attributes, and nested encodings must be validated BEFORE markup
    // stripping, while markers split across markup are still caught on the stripped view.
    for bad_markup in [
        "<!-- cobalt -->",
        "<!-- %63%6f%62%61%6c%74 -->",
        "&lt;!-- cobalt --&gt;",
        "<img alt=\"cobalt\" src=\"ok.png\">",
        "<b>cob</b>alt",
        "cob<!-- split -->alt",
        "<span class=\"x\">cob</span>alt",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(bad_markup, &hashed_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected markup case `{bad_markup}` to be rejected"
        );
    }
    let internal_host = format!("svc.tx.{}{}", "int", "ernal");
    let cluster_host = format!("svc.{}.{}", "cluster", "local");
    for bad_endpoint_markup in [
        format!("<!-- {internal_host} -->"),
        format!("<a href=\"https://{internal_host}/path\">docs</a>"),
        format!("<b>svc</b>.tx.{}{}", "int", "ernal"),
        format!("https://{cluster_host}/api"),
        format!("api.ns.{cluster_host}"),
    ] {
        assert_eq!(
            validate_no_internal_endpoints(&bad_endpoint_markup),
            Err("forbidden-internal-endpoint".to_owned()),
            "expected endpoint markup case `{bad_endpoint_markup}` to be rejected"
        );
    }

    // Narrow technical standards citation context allows FIPS/RFC/NIST algorithm step/round
    // citations while still rejecting unrelated planning prefixes and bare standards words.
    for citation in [
        "FIPS 180-4 section 6.2.2 step 1: message schedule",
        "FIPS 202 step 2: theta mapping",
        "NIST SP 800-185 step 3: customization",
        "RFC 8032 step 1: scalar clamping",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(citation, &hashed_policy),
            Ok(()),
            "expected standards citation `{citation}` to pass"
        );
    }
    for non_citation in [
        "Complete epoch 1 of rollout",
        "See FIPS guidelines, epoch 1",
        "FIPS 180-4 rollout plan epoch 1",
        "RFC 8032 unrelated prose epoch 2",
        "FIPS section 1 epoch 1",
        "NIST SP draft epoch 1",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(non_citation, &hashed_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected non-citation `{non_citation}` to fail"
        );
    }

    // Fixed-point nested decoding catches 3-pass and 4-pass encodings and fails closed
    // when nesting exceeds MAX_DECODE_PASSES (8). Construct deep inputs dynamically so
    // the source file itself does not trigger the depth limit when scanned.
    let pass3 = format!("%{}63obalt", "25".repeat(2));
    let pass4 = format!("%{}63obalt", "25".repeat(3));
    assert_eq!(
        validate_text_neutrality_with_policy(&pass3, &hashed_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy(&pass4, &hashed_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let pass8 = format!("%{}61", "25".repeat(7));
    assert_eq!(
        decode_obfuscated_encodings_checked(&pass8),
        Ok("a".to_owned())
    );
    let pass9 = format!("%{}61", "25".repeat(8));
    assert_eq!(
        decode_obfuscated_encodings_checked(&pass9),
        Err("excessive-encoding-depth".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy(&pass9, &hashed_policy),
        Err("excessive-encoding-depth".to_owned())
    );
    Ok(())
}

#[test]
fn git_range_resolution_patch_scanning_and_dco_trailer_splitting()
-> Result<(), munio_crypto::digest::DigestError> {
    let hashed_policy = synthetic_hashed_budget_policy()?;

    // Diverged-history merge-base range resolution: accepts diverged branches by scoping to
    // `merge_base..head`, rejects unrelated histories and reversed/empty ranges.
    assert_eq!(
        select_effective_git_range(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            true,
            b"1111111111111111111111111111111111111111\n",
            b"",
        ),
        Ok(
            "1111111111111111111111111111111111111111..bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_owned()
        )
    );
    assert_eq!(
        select_effective_git_range("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", false, b"", b""),
        Err("unrelated-git-commit-range".to_owned())
    );
    assert_eq!(
        select_effective_git_range(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            false,
            b"",
            b"error: Could not read 1111111111111111111111111111111111111111\n",
        ),
        Err("missing-git-object".to_owned())
    );
    assert_eq!(
        select_effective_git_range(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            true,
            b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
            b"",
        ),
        Err("empty-git-commit-range".to_owned())
    );
    assert_eq!(
        select_effective_git_range(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            true,
            b"   \n",
            b"",
        ),
        Err("empty-git-commit-range".to_owned())
    );

    // Empty git log records and empty/reversed commit ranges must fail closed.
    assert_eq!(
        validate_git_log_records("", &hashed_policy, true),
        Err("empty-git-commit-range".to_owned())
    );
    assert_eq!(
        validate_git_log_records("\n\0\n", &hashed_policy, false),
        Err("empty-git-commit-range".to_owned())
    );
    if let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent()
        && repo_root.join(".git").exists()
    {
        assert_eq!(
            validate_git_commit_range_with_policy(repo_root, "HEAD..HEAD", &hashed_policy, true),
            Err("empty-git-commit-range".to_owned())
        );
        if verify_git_commit_rev(repo_root, "HEAD~1").is_ok() {
            assert_eq!(
                validate_git_commit_range_with_policy(
                    repo_root,
                    "HEAD..HEAD~1",
                    &hashed_policy,
                    true
                ),
                Err("empty-git-commit-range".to_owned())
            );
        }
    }

    // Intermediate commit add-then-remove patch must be rejected on the added lines.
    let add_then_remove_patch = "\
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
+temporary cobalt marker
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,2 +1 @@
-temporary cobalt marker
";
    assert_eq!(
        handle_git_patch_output(true, add_then_remove_patch.as_bytes(), b"", &hashed_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        handle_git_patch_output(false, b"", b"", &hashed_policy),
        Err("git-log-failed".to_owned())
    );
    assert_eq!(
        handle_git_patch_output(
            false,
            b"",
            b"fatal: unable to read deadbeef\n",
            &hashed_policy
        ),
        Err("missing-git-object".to_owned())
    );
    assert_eq!(
        handle_git_patch_output(
            true,
            b"diff --git a/a b/a\n+++ b/a\n+clean line\n",
            b"",
            &hashed_policy
        ),
        Ok(())
    );

    // DCO trailer splitting isolates matching trailers only in the final trailer paragraph:
    // a multi-line trailer block where Signed-off-by precedes another trailer still works,
    // while a Signed-off-by line smuggled into an earlier body paragraph stays in prose.
    let multi_trailer = "feat(x): clean title\n\nSigned-off-by: Cobalt Author <cobalt@example.org>\nReviewed-by: Peer <peer@example.org>\n";
    let (prose_multi, dco_multi) =
        split_dco_trailer_lines(multi_trailer, "cobalt@example.org", "cobalt@example.org");
    assert_eq!(
        dco_multi,
        vec!["Signed-off-by: Cobalt Author <cobalt@example.org>"]
    );
    assert!(!prose_multi.contains("Cobalt Author"));
    assert!(prose_multi.contains("Reviewed-by: Peer"));

    let smuggled_body = "feat(x): title\n\nSigned-off-by: Cobalt Author <cobalt@example.org>\n\nTrailing clean paragraph\n";
    let (prose_smuggled, dco_smuggled) =
        split_dco_trailer_lines(smuggled_body, "cobalt@example.org", "cobalt@example.org");
    assert!(dco_smuggled.is_empty());
    assert!(prose_smuggled.contains("Cobalt Author"));
    let single_line_dco = "Signed-off-by: Cobalt Author <cobalt@example.org>";
    let (prose_single, dco_single) =
        split_dco_trailer_lines(single_line_dco, "cobalt@example.org", "cobalt@example.org");
    assert_eq!(dco_single, vec![single_line_dco]);
    assert!(prose_single.is_empty());
    Ok(())
}

#[test]
fn plaintext_multi_segment_terms_enforce_boundaries_and_match_separators() {
    let two_seg_policy = TextHygienePolicy {
        forbidden_terms: vec!["alpha beta".to_owned()],
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_public_neutrality_with_policy("alpha beta", &two_seg_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("xx alpha-beta yy", &two_seg_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("alpha betax", &two_seg_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("xx alpha-betax yy", &two_seg_policy),
        Ok(())
    );

    let three_seg_policy = TextHygienePolicy {
        forbidden_terms: vec!["alpha beta gamma".to_owned()],
        ..TextHygienePolicy::default()
    };
    for hit in [
        "xx alpha_beta_gamma yy",
        "myAlphaBetaGammaHelper",
        "alpha-beta-gammas",
        "alpha b3ta gamma",
        "alpha b3ta g4mmas",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(hit, &three_seg_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected 3-segment plaintext hit for `{hit}`"
        );
    }
    for miss in [
        "xx alpha_beta_gammax yy",
        "xx alpha_betax_gamma yy",
        "alpha^beta gamma",
        "alpha beta",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(miss, &three_seg_policy),
            Ok(()),
            "expected 3-segment plaintext benign control `{miss}` to pass"
        );
    }
}

#[test]
fn case_transition_boundaries_and_plaintext_matchers_preserve_benign_camel_case() {
    // Direct boundary predicate checks across index 0, out-of-bounds, lower->upper,
    // non-upper->upper, acronym->TitleCase, all-caps, and all-lowercase inputs.
    let my_cobalt = normalize_decoded_for_hygiene_with_case("myCobalt");
    assert!(!is_case_transition_boundary(
        &my_cobalt.text,
        &my_cobalt.byte_case,
        0
    ));
    assert!(!is_case_transition_boundary(
        &my_cobalt.text,
        &my_cobalt.byte_case,
        1
    ));
    assert!(is_case_transition_boundary(
        &my_cobalt.text,
        &my_cobalt.byte_case,
        2
    ));
    assert!(!is_case_transition_boundary(
        &my_cobalt.text,
        &my_cobalt.byte_case,
        3
    ));
    assert!(!is_case_transition_boundary(
        &my_cobalt.text,
        &my_cobalt.byte_case,
        99
    ));

    let foo_cobalt = normalize_decoded_for_hygiene_with_case("FOOCobalt");
    assert!(!is_case_transition_boundary(
        &foo_cobalt.text,
        &foo_cobalt.byte_case,
        2
    ));
    assert!(is_case_transition_boundary(
        &foo_cobalt.text,
        &foo_cobalt.byte_case,
        3
    ));
    let all_caps = normalize_decoded_for_hygiene_with_case("FOOCOBALT");
    assert!(!is_case_transition_boundary(
        &all_caps.text,
        &all_caps.byte_case,
        3
    ));
    let v2_cobalt = normalize_decoded_for_hygiene_with_case("v2Cobalt");
    assert!(is_case_transition_boundary(
        &v2_cobalt.text,
        &v2_cobalt.byte_case,
        2
    ));
    let lower_concat = normalize_decoded_for_hygiene_with_case("mycobalt");
    assert!(!is_case_transition_boundary(
        &lower_concat.text,
        &lower_concat.byte_case,
        2
    ));
    let upper_to_lower = normalize_decoded_for_hygiene_with_case("PREFIXcobalt");
    assert!(!is_case_transition_boundary(
        &upper_to_lower.text,
        &upper_to_lower.byte_case,
        6
    ));
    let multi_byte_acronym = normalize_decoded_for_hygiene_with_case("FOO\u{03A9}mega");
    assert!(is_case_transition_boundary(
        &multi_byte_acronym.text,
        &multi_byte_acronym.byte_case,
        3
    ));
    let multi_byte_all_upper = normalize_decoded_for_hygiene_with_case("FOO\u{03A9}MEGA");
    assert!(!is_case_transition_boundary(
        &multi_byte_all_upper.text,
        &multi_byte_all_upper.byte_case,
        3
    ));
    // Acronym->TitleCase lookahead with Unicode lowercase diacritics, Cyrillic/Greek
    // lowercase confusables, and digit-leet runs leading into lowercase letters; small-capital
    // and modifier letters plus ordinary acronym+version strings stay non-boundaries.
    for (acronym_hit, expected_idx) in [
        ("FOOC\u{043E}balt", 3),
        ("FOOC\u{00F6}balt", 3),
        ("FOOC\u{03BF}balt", 3),
        ("FOOC0balt", 3),
        ("FOOC04lt", 3),
        ("FOOC0\u{0430}lt", 3),
    ] {
        let norm = normalize_decoded_for_hygiene_with_case(acronym_hit);
        assert!(
            is_case_transition_boundary(&norm.text, &norm.byte_case, expected_idx),
            "expected acronym->word boundary at {expected_idx} for `{acronym_hit}`"
        );
    }
    for (acronym_miss, idx) in [
        ("FOOC\u{1D0F}balt", 3),
        ("FOOC\u{02E2}balt", 3),
        ("FOOC\u{A731}balt", 3),
        ("HTTP1Client", 3),
        ("TLS13Config", 2),
        ("SHA1", 2),
        ("FIPS180", 3),
        ("FOO2cobalt", 2),
    ] {
        let norm = normalize_decoded_for_hygiene_with_case(acronym_miss);
        assert!(
            !is_case_transition_boundary(&norm.text, &norm.byte_case, idx),
            "expected no acronym->word boundary at {idx} for `{acronym_miss}`"
        );
    }

    // Plaintext bounded terms and multi-segment terms across case transitions.
    let bramble_plain = TextHygienePolicy {
        forbidden_terms: vec!["bramble".to_owned()],
        ..TextHygienePolicy::default()
    };
    let quux_plain = TextHygienePolicy {
        forbidden_terms: vec!["quux-agent".to_owned()],
        ..TextHygienePolicy::default()
    };
    for hit in [
        "myBramble",
        "myBrambleHelper",
        "FOOBramble",
        "brambleHelper",
        "myQuuxAgent",
        "myQuux-AgentHelper",
        "quuxAgentHelper",
    ] {
        let term_policy = if hit.to_ascii_lowercase().contains("bramble") {
            &bramble_plain
        } else {
            &quux_plain
        };
        assert_eq!(
            validate_public_neutrality_with_policy(hit, term_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected case-transition hit for `{hit}`"
        );
    }
    for miss in ["mybramble", "brambleus", "myQuuxagent", "FOOBRAMBLE"] {
        let term_policy = if miss.to_ascii_lowercase().contains("bramble") {
            &bramble_plain
        } else {
            &quux_plain
        };
        assert_eq!(
            validate_public_neutrality_with_policy(miss, term_policy),
            Ok(()),
            "expected non-hit for `{miss}`"
        );
    }

    // Plaintext numbered prefixes across camelCase boundaries and trailing segments.
    let lot2_plain = TextHygienePolicy {
        numbered_prefixes: vec![("lot".to_owned(), 2)],
        ..TextHygienePolicy::default()
    };
    for hit in [
        "preLot12",
        "preLot12Helper",
        "preLotOne",
        "lotOneStep",
        "preLot 12",
        "preLots 12",
        "preLot II",
        "preLot 12Helper",
        "preLot IIHelper",
        "preLot OneHelper",
        "FOOLot12",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(hit, &lot2_plain),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected numbered-prefix hit for `{hit}`"
        );
    }
    for miss in [
        "prelot12",
        "prelot 12",
        "preLot1",
        "preLot 1Helper",
        "myLotConfig",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(miss, &lot2_plain),
            Ok(()),
            "expected benign numbered-prefix control `{miss}` to pass"
        );
    }
}

#[test]
fn hashed_case_transitions_and_technical_compound_exemptions()
-> Result<(), munio_crypto::digest::DigestError> {
    // Full policy checks covering hashed terms, multi-word hashed terms, leetspeak inside
    // camelCase, hashed lettered prefixes (with plural/inflection exemptions intact), and
    // hashed numbered prefixes.
    let mut policy = synthetic_case_transition_policy()?;

    for (bad, expected) in [
        ("myCobalt", "forbidden-public-neutrality-marker"),
        ("myCobaltHelper", "forbidden-public-neutrality-marker"),
        ("FOOCobalt", "forbidden-public-neutrality-marker"),
        ("FOOC\u{043E}balt", "forbidden-public-neutrality-marker"),
        ("MYC\u{043E}balt", "forbidden-public-neutrality-marker"),
        (
            "XMLC\u{043E}baltParser",
            "forbidden-public-neutrality-marker",
        ),
        ("FOOC\u{00F6}balt", "forbidden-public-neutrality-marker"),
        ("FOOC\u{03BF}balt", "forbidden-public-neutrality-marker"),
        ("FOOC0balt", "forbidden-public-neutrality-marker"),
        ("FOOC0b4lt", "forbidden-public-neutrality-marker"),
        ("v2Cobalt", "forbidden-public-neutrality-marker"),
        ("myCobalt2", "forbidden-public-neutrality-marker"),
        ("myC0b4lt", "forbidden-public-neutrality-marker"),
        ("myCoBalt", "forbidden-public-neutrality-marker"),
        ("myCoBalt2", "forbidden-public-neutrality-marker"),
        ("myCoB4lt", "forbidden-public-neutrality-marker"),
        ("myCoB4lt2", "forbidden-public-neutrality-marker"),
        ("myCoB4ltHelper", "forbidden-public-neutrality-marker"),
        ("myCoB4lt2Helper", "forbidden-public-neutrality-marker"),
        ("myCo B4ltHelper", "forbidden-public-neutrality-marker"),
        ("myC0 Ba L7Helper", "forbidden-public-neutrality-marker"),
        ("c 0 b 4 l t", "forbidden-public-neutrality-marker"),
        ("myCoBaLtHelper", "forbidden-public-neutrality-marker"),
        ("myCoBaLt2Helper", "forbidden-public-neutrality-marker"),
        ("myCo BaltHelper", "forbidden-public-neutrality-marker"),
        ("myCo Ba LtHelper", "forbidden-public-neutrality-marker"),
        ("myCoBa LtHelper", "forbidden-public-neutrality-marker"),
        ("myCo BaLtHelper", "forbidden-public-neutrality-marker"),
        ("CoBa lT", "forbidden-public-neutrality-marker"),
        ("CoBa Lt 2", "forbidden-public-neutrality-marker"),
        ("AlPha Beta", "forbidden-public-neutrality-marker"),
        ("AlPha BeTa", "forbidden-public-neutrality-marker"),
        ("AlPha B3ta", "forbidden-public-neutrality-marker"),
        ("4lpha B3ta", "forbidden-public-neutrality-marker"),
        ("myA1pha B3ta", "forbidden-public-neutrality-marker"),
        ("myAlpha Beta2", "forbidden-public-neutrality-marker"),
        ("myAlpha B3ta2", "forbidden-public-neutrality-marker"),
        ("alpha b3ta", "forbidden-public-neutrality-marker"),
        ("alpha beta2", "forbidden-public-neutrality-marker"),
        (
            "myAaaaaaaaaaBbbbbbbbbbCcccHelper",
            "forbidden-public-neutrality-marker",
        ),
        (
            "AaaaaAaaaa Bbbbbbbbbb Cccc",
            "forbidden-public-neutrality-marker",
        ),
        ("myAlphaBeta", "forbidden-public-neutrality-marker"),
        ("myAlpha Beta", "forbidden-public-neutrality-marker"),
        ("myAlpha BetaHelper", "forbidden-public-neutrality-marker"),
        ("alpha BetaHelper", "forbidden-public-neutrality-marker"),
        ("my\u{FF23}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{0421}obalt", "forbidden-public-neutrality-marker"),
        ("FOO\u{0421}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{24B8}obalt", "forbidden-public-neutrality-marker"),
        ("FOO\u{24B8}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{1F132}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{1F152}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{1F172}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{1F1E8}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{2102}obalt", "forbidden-public-neutrality-marker"),
        ("FOO\u{2102}obalt", "forbidden-public-neutrality-marker"),
        ("my\u{216D}obalt", "forbidden-public-neutrality-marker"),
        ("FOO\u{216D}obalt", "forbidden-public-neutrality-marker"),
        ("CHANNEL\u{24C8}", "forbidden-public-neutrality-marker"),
        (
            "\u{24B8}\u{24BD}\u{24B6}\u{24C3}\u{24C3}\u{24BA}\u{24C1}\u{24C8}",
            "forbidden-public-neutrality-marker",
        ),
        ("CHANNEL\u{0405}", "forbidden-public-neutrality-marker"),
        ("CHANNEL\u{0455}", "forbidden-public-neutrality-marker"),
        ("myChannel\u{0455}", "forbidden-public-neutrality-marker"),
        ("myChannelA", "forbidden-public-neutrality-marker"),
        ("myChannelD", "forbidden-public-neutrality-marker"),
        ("myChannelS", "forbidden-public-neutrality-marker"),
        ("myChannelAHelper", "forbidden-public-neutrality-marker"),
        ("myChannela", "forbidden-public-neutrality-marker"),
        ("myCHANNELA", "forbidden-public-neutrality-marker"),
        ("myChannel\u{1d05}", "forbidden-public-neutrality-marker"),
        (
            "myChannel\u{1d05}Helper",
            "forbidden-public-neutrality-marker",
        ),
        ("myChannel A", "forbidden-public-neutrality-marker"),
        ("myChannel AHelper", "forbidden-public-neutrality-marker"),
        ("myChannel BHelper", "forbidden-public-neutrality-marker"),
        ("myChannelBHelper", "forbidden-public-neutrality-marker"),
        ("myChannel aHelper", "forbidden-public-neutrality-marker"),
        ("myChannels B", "forbidden-public-neutrality-marker"),
        ("myChannels BHelper", "forbidden-public-neutrality-marker"),
        ("myChannelBTreeSet", "forbidden-public-neutrality-marker"),
        (
            "myChannels: BTreeSet<String>",
            "forbidden-public-neutrality-marker",
        ),
        ("FOOChannelA", "forbidden-public-neutrality-marker"),
        ("4lpha beta", "forbidden-public-neutrality-marker"),
        ("myA1pha Beta", "forbidden-public-neutrality-marker"),
        ("alpha b3ta", "forbidden-public-neutrality-marker"),
        ("myAlpha B3ta", "forbidden-public-neutrality-marker"),
        ("5igma tau", "forbidden-public-neutrality-marker"),
        ("myS1gma Tau", "forbidden-public-neutrality-marker"),
        ("sigma t4u", "forbidden-public-neutrality-marker"),
        ("mySigma T4u", "forbidden-public-neutrality-marker"),
        ("co ba LtHelper", "forbidden-public-neutrality-marker"),
        ("myCo ba lt", "forbidden-public-neutrality-marker"),
        ("myEpoch1", "forbidden-transient-planning-label"),
        ("myEpoch1Helper", "forbidden-transient-planning-label"),
        ("myEpochOne", "forbidden-transient-planning-label"),
        ("myEpochII", "forbidden-transient-planning-label"),
        ("myEpoch\u{2161}", "forbidden-transient-planning-label"),
        ("myEpoch\u{216B}", "forbidden-transient-planning-label"),
        ("myEpochO", "forbidden-transient-planning-label"),
        ("myEpoch 1", "forbidden-transient-planning-label"),
        ("myEpoch 1Helper", "forbidden-transient-planning-label"),
        ("myEpoch 12aHelper", "forbidden-transient-planning-label"),
        ("myEpoch IIHelper", "forbidden-transient-planning-label"),
        ("myEpoch OneHelper", "forbidden-transient-planning-label"),
        ("myEpochs 2", "forbidden-transient-planning-label"),
        ("myEpoch II", "forbidden-transient-planning-label"),
        ("mySlab 12Helper", "forbidden-transient-planning-label"),
        ("FOOEpoch1", "forbidden-transient-planning-label"),
        ("FOOE\u{0440}och1", "forbidden-transient-planning-label"),
        ("my\u{00C9}poch1", "forbidden-transient-planning-label"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &policy),
            Err(expected.to_owned()),
            "expected rejection for `{bad}`"
        );
    }

    for benign in [
        "mycobalt",
        "PREFIXcobalt",
        "myChannels",
        "myChanneld",
        "myChannelr",
        "myChannely",
        "myCHANNELS",
        "CAF\u{00C9}CHANNELS",
        "myChannelsHelper",
        "myChannelId",
        "myChannel Id",
        "myChannelManager",
        "myCamelCaseHelper",
        "HTTPSessionManager",
        "HTTP1Client",
        "TLS13Config",
        "FOOC\u{1D0F}balt",
        "FOOC\u{02E2}balt",
        "myCo&Balt",
        "AaaaaAaaaa Bbbbbbbbbb&Cccc",
        "AaaaaAaaaa Bbbbbbbbbb Ccccc",
        "myAaaaaaaaaaBbbbbbbbbbCccccHelper",
        "myEpochTimestamp",
        "epochConfigBuilder",
        "myepoch1",
        "mySlabO",
        "mySlab 1Helper",
        "epoch&1",
        "myEpoch&1",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(benign, &policy),
            Ok(()),
            "expected benign camelCase / lowercase control `{benign}` to pass"
        );
    }

    // Config-driven technical compound exemptions allow exact complete type names only,
    // requiring code-syntax delimiters on cross-token matches while rejecting bare prose and
    // longer continuations or partial stems.
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return Ok(());
    };
    policy.technical_compound_exemptions = base_policy.technical_compound_exemptions.clone();
    for exact_exempt in [
        "myChannels: BTreeSet<String>",
        "myChanNel: BTreeSet<String>",
        "myChannels: BTreeMap<String, usize>",
        "myChannel: CStr",
        "channel<CStr>",
        "myChannel: CString",
        "channel: CString",
        "channel[CString]",
        "myChannel: VTable",
        "channel VTable::new()",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(exact_exempt, &policy),
            Ok(()),
            "expected configured exact technical compound `{exact_exempt}` to pass"
        );
    }
    for bare_prose_or_extended in [
        "myChannelBTreeSet",
        "myChanNelBTreeSet",
        "channelBTreeSet",
        "myChannelBTreeMap",
        "channelBTreeMap",
        "myChannelCStr",
        "channel::CStr",
        "myChannelCString",
        "myChannelVTable",
        "channel::VTable",
        "myChanNel BTreeSet",
        "channel, BTreeSet",
        "channel. BTreeSet",
        "channel.VTable",
        "channel(CStr)",
        "channel CStr",
        "channel CString",
        "channel VTable",
        "channel B",
        "channel BTree",
        "channelBTreeSetHelper",
        "channel CStrHelper",
        "myChannelBTreeSetHelper",
        "myChanNelBTreeSetHelper",
        "myChannelBTreeCustom",
        "myChannelBTree",
        "myChannel: BTreeSetHelper",
        "myChannel: BTreeCustom",
        "myChannel: CStringBuilder",
        "myChannelCStrHelper",
        "myChannel: VTableEntry",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bare_prose_or_extended, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected bare prose or non-exact technical compound `{bare_prose_or_extended}` to fail closed"
        );
    }
    Ok(())
}

#[test]
fn multi_segment_collapsed_terms_and_split_prefixes()
-> Result<(), munio_crypto::digest::DigestError> {
    let policy = synthetic_case_transition_policy()?;
    // Multi-segment collapsed hashed terms (4+ case segments) and intra-token multiword
    // internal splits must be caught regardless of internal case-split count (within
    // MAX_COLLAPSED_SEGMENT_BYTES), while benign controls pass.
    let mut bramble_policy = TextHygienePolicy::default();
    bramble_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"bramble")?);
    for bramble_bad in [
        "myBrAmBlE",
        "BrAmBlEHelper",
        "myBrAmBlEHelper",
        "my BrAmBlEHelper",
        "myBrAmBLe",
        "fooBRaMbLe",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bramble_bad, &bramble_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected multi-segment collapsed hashed term rejection for `{bramble_bad}`"
        );
    }
    assert_eq!(
        validate_public_neutrality_with_policy("gardenHelper", &bramble_policy),
        Ok(())
    );
    // 4+ case-segment suffix across separator boundary (no fixed 3-segment cap).
    let mut bramble_phrase_policy = TextHygienePolicy::default();
    bramble_phrase_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"bramble beta")?);
    assert_eq!(
        validate_public_neutrality_with_policy("myBrAmBlE BeTaHelper", &bramble_phrase_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myBrAmBlE GammaHelper", &bramble_phrase_policy),
        Ok(())
    );

    // Internally case-split prefixes after a leading word must be caught across hashed
    // lettered-prefix, hashed numbered-prefix, and plaintext numbered-prefix matchers, while
    // preserving ordinary plural/inflection and technical-compound controls.
    for split_lettered_bad in [
        "myChanNelA",
        "myChanNel A",
        "myChanNela",
        "myChanNel AHelper",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(split_lettered_bad, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected internally split hashed lettered-prefix rejection for `{split_lettered_bad}`"
        );
    }
    for split_lettered_good in [
        "channels",
        "myChanNels",
        "CHANNELS",
        "myCHANNELS",
        "BTreeSet",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(split_lettered_good, &policy),
            Ok(()),
            "expected benign lettered-prefix control `{split_lettered_good}` to pass"
        );
    }
    let mut plain_epoch_policy = TextHygienePolicy::default();
    plain_epoch_policy
        .numbered_prefixes
        .push(("epoch".to_owned(), 1));
    for split_numbered_bad in [
        "myEpOch1",
        "myEpOch 1",
        "myEpOch1Helper",
        "myEpOchOne",
        "myEpOch 1Helper",
        "myEpOch One",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(split_numbered_bad, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected internally split hashed numbered-prefix rejection for `{split_numbered_bad}`"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(split_numbered_bad, &plain_epoch_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected internally split plaintext numbered-prefix rejection for `{split_numbered_bad}`"
        );
    }
    for split_numbered_good in ["myEpochTimestamp", "myEpOchTimestamp", "myEpOchHelper"] {
        assert_eq!(
            validate_public_neutrality_with_policy(split_numbered_good, &policy),
            Ok(()),
            "expected benign hashed numbered-prefix control `{split_numbered_good}` to pass"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(split_numbered_good, &plain_epoch_policy),
            Ok(()),
            "expected benign plaintext numbered-prefix control `{split_numbered_good}` to pass"
        );
    }
    // Fail-closed budget exhaustion on multi-segment prefix and unit-run loops.
    let mut tiny_memo = HashMemo::with_limits(0, 1);
    let split_norm =
        normalize_decoded_for_hygiene_with_case("myGaRdEnHelper myPlAnEtA myTiMeStAmp1");
    let mut split_ratio = RatioWorkBudget::for_normalized_len(split_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &split_norm,
            &policy,
            &mut tiny_memo,
            &mut split_ratio,
        ),
        Err("hygiene-work-budget-exceeded: hash-ops".to_owned())
    );

    // Hash-only multiword parity: with ONLY SHA256("alpha beta") (no "alphabeta" hash),
    // hashed and plaintext policies must agree when either or both words contain internal
    // case transitions inside one token or across a separator boundary.
    let mut hash_only_phrase_policy = TextHygienePolicy::default();
    hash_only_phrase_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"alpha beta")?);
    let mut plain_phrase_policy = TextHygienePolicy::default();
    plain_phrase_policy
        .forbidden_terms
        .push("alpha beta".to_owned());
    for multiword_bad in [
        "myAlpha BeTaHelper",
        "myAlPha BetaHelper",
        "myAlPha BeTaHelper",
        "myAlPhaBetaHelper",
        "myAlphaBeTaHelper",
        "myAlPhaBeTaHelper",
        "Alpha BeTaHelper",
        "myAlPha Beta",
        "myPrefixAlPha BeTaSuffix",
        "myAlPhA BeTaHelper",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(multiword_bad, &plain_phrase_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected plaintext multiword rejection for `{multiword_bad}`"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(multiword_bad, &hash_only_phrase_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected hashed multiword parity rejection for `{multiword_bad}`"
        );
    }
    for multiword_leet_bad in [
        "myAlPh4 B3TaHelper",
        "myAlPha B3TaHelper",
        "myAlPh4 BetaHelper",
        "4lPha B3TaHelper",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(multiword_leet_bad, &hash_only_phrase_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected hashed multiword leetspeak rejection for `{multiword_leet_bad}`"
        );
    }
    for multiword_good in [
        "myAlpha GammaHelper",
        "myAlphaGammaHelper",
        "myBeta AlphaHelper",
        "myAlPha GammaDeltaHelper",
        "VeryLongPrefixSegmentOneTwoThreeFour FiveSixSevenEightNineTenElevenTwelve",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(multiword_good, &plain_phrase_policy),
            Ok(()),
            "expected plaintext multiword benign control `{multiword_good}` to pass"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(multiword_good, &hash_only_phrase_policy),
            Ok(()),
            "expected hashed multiword benign control `{multiword_good}` to pass"
        );
    }

    // Direct boundary-collector and uncached deduplication assertions.
    let unsplit = collect_boundary_left_suffixes("plain", 5, &[], "plain");
    assert_eq!(unsplit, vec!["plain"]);
    let unsplit_r = collect_boundary_right_prefixes("plain", 0, &[], "plain");
    assert_eq!(unsplit_r, vec!["plain"]);
    let long_norm = "aaaaaaaaaaaaaaaaaaaaaaaaaaabbbbb";
    let long_segs = [
        (&long_norm[0..27], 0usize, 27usize),
        (&long_norm[27..32], 27usize, 32usize),
    ];
    assert_eq!(
        collect_boundary_left_suffixes(long_norm, 32, &long_segs, long_norm),
        vec!["bbbbb", long_norm]
    );
    assert_eq!(
        collect_boundary_right_prefixes(long_norm, 0, &long_segs, long_norm),
        vec![&long_norm[0..27], long_norm]
    );
    let long_tail_norm = "bbbbbaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let long_tail_segs = [
        (&long_tail_norm[0..5], 0usize, 5usize),
        (&long_tail_norm[5..32], 5usize, 32usize),
    ];
    assert_eq!(
        collect_boundary_left_suffixes(long_tail_norm, 32, &long_tail_segs, long_tail_norm),
        vec![&long_tail_norm[5..32], long_tail_norm]
    );
    let dedup_norm = normalize_decoded_for_hygiene_with_case("myAlpha BeTaHelper");
    let mut uncached_memo = HashMemo::with_limits(0, 256);
    let dedup_tokens = extract_word_tokens(&dedup_norm.text);
    let empty_hashes: HashSet<[u8; 32]> = HashSet::from([try_sha256_bytes(b"unrelated")?]);
    assert!(!contains_hashed_term(
        &dedup_tokens,
        &dedup_norm.text,
        &dedup_norm.byte_case,
        &empty_hashes,
        &mut uncached_memo,
    ));
    // Uncached op breakdown for "myAlpha BeTaHelper":
    // tok0: 1 whole + 2 segments + 1 intra-token bigram = 4
    // boundary: 1 whole bigram + 1 whole 2-collapse + 5 boundary bigrams + 5 boundary collapses = 12
    // tok1: 1 whole + 3 segments + 4 intra-token bigrams/splits + 2 intra-token collapses = 10
    // Total = 26.
    assert_eq!(
        uncached_memo.hash_ops, 26,
        "boundary and intra-token loops must skip already-probed whole-token pairs"
    );
    Ok(())
}

#[test]
fn work_budget_scaling_and_benign_corpora_headroom() -> Result<(), munio_crypto::digest::DigestError>
{
    assert_large_corpus_cache_sanity();
    let policy = synthetic_case_transition_policy()?;
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return Ok(());
    };
    // Work-budget efficiency and capped linear scaling: plain non-camelCase runs avoid
    // redundant unit-run probes, single cumulative allowance clamps normalized-length scaling
    // between MAX_HASH_OPS_PER_SCAN and MAX_HASH_OPS_HARD_CAP, and a deterministic benign
    // mixed identifier corpus above the proportional threshold keeps >= 2x hash-op headroom
    // against the pinned baseline policy without filesystem walking.
    assert_eq!(max_hash_ops_for_normalized_len(0), MAX_HASH_OPS_PER_SCAN);
    assert_eq!(
        max_hash_ops_for_normalized_len(MAX_HASH_OPS_PER_SCAN / MAX_HASH_OPS_PER_NORMALIZED_BYTE),
        MAX_HASH_OPS_PER_SCAN
    );
    assert_eq!(
        max_hash_ops_for_normalized_len(400_000),
        400_000 * MAX_HASH_OPS_PER_NORMALIZED_BYTE
    );
    assert_eq!(
        max_hash_ops_for_normalized_len(4 * 1024 * 1024),
        4 * 1024 * 1024 * MAX_HASH_OPS_PER_NORMALIZED_BYTE
    );
    assert_eq!(MAX_HASH_OPS_HARD_CAP, MAX_HYGIENE_FILE_BYTES * 4);
    assert_eq!(
        max_hash_ops_for_normalized_len(MAX_HASH_OPS_HARD_CAP + 1),
        MAX_HASH_OPS_HARD_CAP
    );
    let mut plain_memo = HashMemo::new();
    let plain_norm = normalize_decoded_for_hygiene_with_case("gamma delta epsilon zeta");
    let mut plain_ratio = RatioWorkBudget::for_normalized_len(plain_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &plain_norm,
            &policy,
            &mut plain_memo,
            &mut plain_ratio,
        ),
        Ok(())
    );
    // 4 tokens -> 4 single + 3 bigrams + 3 2-collapses + 2 3-collapses + 4 lettered stems = 16 ops
    // (zero wasted numbered-prefix ops and zero redundant unit-run probes).
    assert!(
        plain_memo.hash_ops <= 20,
        "expected plain 4-token scan to stay minimal, got {} hash ops",
        plain_memo.hash_ops
    );
    // Deterministic benign mixed Rust/PascalCase corpus stays fast in unoptimized CI/mutation
    // builds while proving >= 2x linear hash-op headroom against the pinned baseline policy.
    const WORDS_A: [&str; 16] = [
        "Alpha", "Amber", "Atlas", "Azure", "Birch", "Cedar", "Cloud", "Coral", "Delta", "Dune",
        "Ember", "Fjord", "Flint", "Frost", "Grove", "Haven",
    ];
    const WORDS_B: [&str; 16] = [
        "Anchor", "Beacon", "Bridge", "Buffer", "Cipher", "Cursor", "Digest", "Driver", "Engine",
        "Filter", "Frames", "Header", "Ledger", "Matrix", "Parser", "Router",
    ];
    const WORDS_C: [&str; 16] = [
        "Broker", "Client", "Config", "Daemon", "Fabric", "Guards", "Handle", "Kernel", "Loader",
        "Mapper", "Module", "Policy", "Reader", "Runner", "Schema", "Worker",
    ];
    let mut det_corpus = String::with_capacity(40_000);
    for idx in 0..480usize {
        use std::fmt::Write as _;
        let a = WORDS_A[idx % WORDS_A.len()];
        let b = WORDS_B[(idx / 16) % WORDS_B.len()];
        let c = WORDS_C[(idx / 256) % WORDS_C.len()];
        let s1 = (b'a' + (idx % 26) as u8) as char;
        let s2 = (b'a' + ((idx / 26) % 26) as u8) as char;
        let _ = writeln!(
            det_corpus,
            "fn check_{s1}{s2}_{idx}(input: &{a}{b}{c}) -> Result<bool, String> {{ Ok(input.is_valid()) }}"
        );
    }
    assert!(
        det_corpus.len() >= 32 * 1024,
        "deterministic benign corpus must be >= 32 KiB, got {} bytes",
        det_corpus.len()
    );
    let det_norm = normalize_decoded_for_hygiene_with_case(&det_corpus);
    let mut det_memo = HashMemo::for_normalized_len(det_norm.text.len());
    let mut det_ratio = RatioWorkBudget::for_normalized_len(det_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &det_norm,
            &base_policy,
            &mut det_memo,
            &mut det_ratio,
        ),
        Ok(()),
        "deterministic benign Rust/PascalCase corpus must pass pinned neutrality checks"
    );
    assert!(
        det_memo.hash_ops.saturating_mul(2)
            <= det_norm
                .text
                .len()
                .saturating_mul(MAX_HASH_OPS_PER_NORMALIZED_BYTE),
        "deterministic corpus ({} bytes) used {} hash ops (< 2x linear per-byte headroom)",
        det_corpus.len(),
        det_memo.hash_ops,
    );

    // Markup-bearing identifier-dense corpus must retain linear headroom across raw,
    // HTML-stripped, and Markdown-stripped scans (never regressing into budget failure).
    let mut markup_corpus = String::with_capacity(16_000);
    markup_corpus.push_str("**y** <b>x</b> ");
    for idx in 0..320usize {
        use std::fmt::Write as _;
        let a = WORDS_A[idx % WORDS_A.len()];
        let b = WORDS_B[(idx / 16) % WORDS_B.len()];
        let c = WORDS_C[(idx / 256) % WORDS_C.len()];
        let _ = write!(markup_corpus, "{a}{b}::{b}{c}::{c}{a} ");
    }
    assert!(
        markup_corpus.len() >= 12 * 1024,
        "markup corpus must be >= 12 KiB, got {} bytes",
        markup_corpus.len()
    );
    assert_eq!(
        validate_public_neutrality_with_policy(&markup_corpus, &base_policy),
        Ok(()),
        "markup-bearing identifier-dense corpus must pass neutrality budget"
    );
    Ok(())
}

#[test]
fn collapsed_segment_byte_cap_and_boundary_exact_limits()
-> Result<(), munio_crypto::digest::DigestError> {
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return Ok(());
    };
    let empty_hashes: HashSet<[u8; 32]> = HashSet::from([try_sha256_bytes(b"unrelated")?]);
    // Exact boundary coverage for MAX_COLLAPSED_SEGMENT_BYTES (24 bytes), internal bigram
    // split length guards, adjacent 2-segment >24-byte bigrams, >24-byte boundary collapses,
    // 3-token boundary collapses, and percentage-score numeric LHS guard.
    assert_eq!(
        validate_public_neutrality_with_policy("score: foo%", &base_policy),
        Ok(()),
        "non-digit 1..=3 char token before % must not trigger percentage score"
    );

    let exact_24_left_norm = "zzzzzaaaaaaaaaaaabbbbbbbbbbbb";
    let exact_24_left_segs = [
        (&exact_24_left_norm[0..5], 0usize, 5usize),
        (&exact_24_left_norm[5..17], 5usize, 17usize),
        (&exact_24_left_norm[17..29], 17usize, 29usize),
    ];
    assert_eq!(
        collect_boundary_left_suffixes(
            exact_24_left_norm,
            29,
            &exact_24_left_segs,
            exact_24_left_norm
        ),
        vec![
            "bbbbbbbbbbbb",
            "aaaaaaaaaaaabbbbbbbbbbbb",
            exact_24_left_norm
        ]
    );
    let over_24_left_norm = "zzzzzaaaaaaaaaaaabbbbbbbbbbbbb";
    let over_24_left_segs = [
        (&over_24_left_norm[0..5], 0usize, 5usize),
        (&over_24_left_norm[5..17], 5usize, 17usize),
        (&over_24_left_norm[17..30], 17usize, 30usize),
    ];
    assert_eq!(
        collect_boundary_left_suffixes(
            over_24_left_norm,
            30,
            &over_24_left_segs,
            over_24_left_norm
        ),
        vec!["bbbbbbbbbbbbb", over_24_left_norm]
    );
    let exact_24_right_norm = "aaaaaaaaaaaabbbbbbbbbbbbzzzzz";
    let exact_24_right_segs = [
        (&exact_24_right_norm[0..12], 0usize, 12usize),
        (&exact_24_right_norm[12..24], 12usize, 24usize),
        (&exact_24_right_norm[24..29], 24usize, 29usize),
    ];
    assert_eq!(
        collect_boundary_right_prefixes(
            exact_24_right_norm,
            0,
            &exact_24_right_segs,
            exact_24_right_norm
        ),
        vec![
            "aaaaaaaaaaaa",
            "aaaaaaaaaaaabbbbbbbbbbbb",
            exact_24_right_norm
        ]
    );
    let over_24_right_norm = "aaaaaaaaaaaabbbbbbbbbbbbbzzzzz";
    let over_24_right_segs = [
        (&over_24_right_norm[0..12], 0usize, 12usize),
        (&over_24_right_norm[12..25], 12usize, 25usize),
        (&over_24_right_norm[25..30], 25usize, 30usize),
    ];
    assert_eq!(
        collect_boundary_right_prefixes(
            over_24_right_norm,
            0,
            &over_24_right_segs,
            over_24_right_norm
        ),
        vec!["aaaaaaaaaaaa", over_24_right_norm]
    );

    // Exact 24 vs 25 byte span boundaries across plaintext numbered, hashed lettered, and
    // hashed numbered prefix matchers.
    let mut plain_len_policy = TextHygienePolicy::default();
    plain_len_policy
        .numbered_prefixes
        .push(("abcdefghijklmopqrstuvwx".to_owned(), 1)); // 23 bytes
    plain_len_policy
        .numbered_prefixes
        .push(("abcdefghijklmopqrstuvwxy".to_owned(), 1)); // 24 bytes
    plain_len_policy
        .numbered_prefixes
        .push(("abcdefghijklmopqrstuvwxyz".to_owned(), 1)); // 25 bytes
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwX1", &plain_len_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXy1", &plain_len_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXy 1", &plain_len_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXyz 1", &plain_len_policy),
        Ok(())
    );

    let mut hashed_len_policy = TextHygienePolicy::default();
    hashed_len_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"abcdefghijklmopqrstuvwx")?); // 23 bytes
    hashed_len_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"abcdefghijklmopqrstuvwxy")?); // 24 bytes
    hashed_len_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"abcdefghijklmopqrstuvwxyz")?); // 25 bytes
    hashed_len_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"abcdefghijklmopqrstuvwx")?, 1);
    hashed_len_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"abcdefghijklmopqrstuvwxy")?, 1);
    hashed_len_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"abcdefghijklmopqrstuvwxyz")?, 1);
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXa", &hashed_len_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXya", &hashed_len_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXy A", &hashed_len_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXyz A", &hashed_len_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwX1", &hashed_len_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXy1", &hashed_len_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXy 1", &hashed_len_policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("myAbCdEfGhIjKlMoPqRsTuVwXyz 1", &hashed_len_policy),
        Ok(())
    );

    // Adjacent 2-segment >24-byte bigram at non-zero start index, internal bigram min-side
    // length (>=2 bytes on both sides), >24-byte boundary last_left+first_right collapse, and
    // 3-token boundary collapse exact 24 vs 25 byte boundary.
    let mut boundary_policy = TextHygienePolicy::default();
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"twelvecharsa thirteenchars")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"ab cdefg")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"abcde fg")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"a cdefg")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"abcde f")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"thirteencharathirteencharb")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"eightchaeightchbeightchc")?);
    boundary_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"eightchaninecharbeightchc")?);
    for must_reject in [
        "myTwelvecharsaThirteenchars",
        "AbCdeFg",
        "myThirteenchara ThirteencharbHelper",
        "myEightcha Eightchb EightchcHelper",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(must_reject, &boundary_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected boundary rejection for `{must_reject}`"
        );
    }
    // Verify both >=2 byte split sides independently.
    let mut left_two_policy = TextHygienePolicy::default();
    left_two_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"ab cdefg")?);
    assert_eq!(
        validate_public_neutrality_with_policy("AbCdeFg", &left_two_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let mut right_two_policy = TextHygienePolicy::default();
    right_two_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"abcde fg")?);
    assert_eq!(
        validate_public_neutrality_with_policy("AbCdeFg", &right_two_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    for must_pass in ["ACdeFg", "AbCdeF", "myEightcha Ninecharb EightchcHelper"] {
        assert_eq!(
            validate_public_neutrality_with_policy(must_pass, &boundary_policy),
            Ok(()),
            "expected bounded boundary control `{must_pass}` to pass"
        );
    }
    // Uncached op count on >24-byte multi-segment boundary tokens verifies only the exact
    // (last_left, first_right) pair bypasses the 24-byte collapse ceiling.
    let over_pair_norm = normalize_decoded_for_hygiene_with_case(
        "myTwelvecharsaThirteenchara ThirteencharbTwelvecharsb",
    );
    let over_pair_tokens = extract_word_tokens(&over_pair_norm.text);
    let mut over_pair_memo = HashMemo::with_limits(0, 256);
    assert!(!contains_hashed_term(
        &over_pair_tokens,
        &over_pair_norm.text,
        &over_pair_norm.byte_case,
        &empty_hashes,
        &mut over_pair_memo,
    ));
    assert_eq!(
        over_pair_memo.hash_ops, 18,
        "only (last_left, first_right) may bypass MAX_COLLAPSED_SEGMENT_BYTES on >24-byte boundary pairs"
    );
    // Intermediate multi-segment suffixes (>MAX_INTERNAL_BIGRAM_BYTES when paired with
    // `first_right`) must not bypass the bigram length cap even though the right candidate is
    // `first_right` (both sides must be edge/whole to bypass).
    let mut inter_bigram_policy = TextHygienePolicy::default();
    inter_bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"eightchaeightchb thirteencharb")?);
    assert_eq!(
        validate_public_neutrality_with_policy(
            "PreEightchaEightchb ThirteencharbPost",
            &inter_bigram_policy
        ),
        Ok(()),
        "intermediate multi-segment boundary bigram exceeding MAX_INTERNAL_BIGRAM_BYTES must remain bounded"
    );
    Ok(())
}

#[test]
fn standards_citation_context_requires_numeric_standard_identifiers() {
    let alg_tok = ["st", "ep"].concat();
    let check_citation = |text: &str, target_idx: usize| -> bool {
        let norm = normalize_decoded_for_hygiene_with_case(text);
        let tokens = extract_word_tokens(&norm.text);
        is_standards_citation_context(&norm, &tokens, target_idx)
    };

    // Valid body-specific publication numbers, standalone or with algorithm spec terms.
    assert!(check_citation(&format!("NIST SP 800-185 {alg_tok} 3"), 4));
    assert!(check_citation(
        &format!("NIST SP 1800-38 section 2 {alg_tok} 1: key derivation"),
        6
    ));
    assert!(check_citation(&format!("FIPS 204 {alg_tok} 1"), 2));
    assert!(check_citation(
        &format!("FIPS 180-4 section 6.2.2 {alg_tok} 1 message schedule"),
        7
    ));
    assert!(check_citation(
        &format!("FIPS 202 {alg_tok}1: theta mapping"),
        2
    ));
    assert!(check_citation(
        &format!("RFC 8032 {alg_tok} 1: scalar clamping"),
        2
    ));
    assert!(check_citation(&format!("RFC 8032 {alg_tok} 1."), 2));
    assert!(check_citation(&format!("(IEEE 754 {alg_tok} 2)"), 2));
    assert!(check_citation(
        &format!("ISO/IEC 27001 clause 5 {alg_tok} 1: hash verification"),
        5
    ));
    assert!(check_citation(
        &format!("IEC 62443 {alg_tok} 1: signature verify"),
        2
    ));
    assert!(check_citation(
        &format!("ISO 8601 {alg_tok} 1: encode payload"),
        2
    ));
    // Clean clause boundary before unrelated sentence stays allowed.
    assert!(check_citation(
        &format!("RFC 8032 {alg_tok} 1. Complete the rollout."),
        2
    ));

    // Invalid body/number shapes, stacked structural keywords, line breaks, and non-spec prose fail closed.
    assert!(!check_citation(&format!("NIST SP draft {alg_tok} 1"), 3));
    assert!(!check_citation(
        &format!("NIST 800 {alg_tok} 1: message schedule"),
        2
    ));
    assert!(!check_citation(
        &format!("NIST SP 12 {alg_tok} 1: message schedule"),
        3
    ));
    assert!(!check_citation(
        &format!("NIST SP 12345 {alg_tok} 1: message schedule"),
        3
    ));
    assert!(!check_citation(&format!("FIPS draft {alg_tok} 1"), 2));
    assert!(!check_citation(
        &format!("FIPS SP 202 {alg_tok} 1: theta mapping"),
        3
    ));
    assert!(!check_citation(
        &format!("FIPS 123456 {alg_tok} 1: message schedule"),
        2
    ));
    assert!(!check_citation(
        &format!("RFC 123456 {alg_tok} 1: scalar clamping"),
        2
    ));
    assert!(!check_citation(
        &format!("IEEE 12 {alg_tok} 1: block padding"),
        2
    ));
    assert!(!check_citation(
        &format!("ISO 1234567 {alg_tok} 1: key derivation"),
        2
    ));
    assert!(!check_citation(
        &format!("ISO/IEC 1234567 {alg_tok} 1: key derivation"),
        3
    ));
    assert!(!check_citation(
        &format!("RFC 8032\n{alg_tok} 1: scalar clamping"),
        2
    ));
    assert!(!check_citation(
        &format!("RFC 8032 section clause {alg_tok} 1: scalar clamping"),
        4
    ));
    assert!(!check_citation(
        &format!("RFC 1 {alg_tok} 1 complete the rollout"),
        2
    ));
    assert!(!check_citation(
        &format!("RFC 1 {alg_tok} 1: deploy release"),
        2
    ));
    assert!(!check_citation(
        &format!("RFC 8032 {alg_tok} 1: scalar rollout"),
        2
    ));
    assert!(!check_citation(
        &format!("RFC 8032 {alg_tok} 1: update documentation"),
        2
    ));
    // Line break between step and operand leaves the following prose outside the citation.
    assert!(!check_citation(
        &format!("RFC 8032 {alg_tok}\n1: scalar clamping"),
        2
    ));
    assert!(!check_citation(
        &format!("RFC 8032 {alg_tok} scalar clamping"),
        2
    ));
}

#[test]
fn lettered_prefix_case_b_requires_term_separators_between_adjacent_tokens()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut policy = TextHygienePolicy::default();
    policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"track")?);
    assert_eq!(
        validate_public_neutrality_with_policy("fast track ^ a", &policy),
        Ok(()),
        "non-separator punctuation `^` between prefix and single letter must not trigger"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("fast track % a", &policy),
        Ok(()),
        "non-separator punctuation `%` between prefix and single letter must not trigger"
    );
    for sep_sample in [
        "fast track a",
        "fast track & a",
        "fast track < a",
        "fast track -> a",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(sep_sample, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "Case B separator in `{sep_sample}` must trigger"
        );
    }
    Ok(())
}

#[test]
fn long_camel_case_tokens_preserve_local_matching_at_and_beyond_sixteen_segments()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([
            try_sha256_hex(b"cobalt")?,
            try_sha256_hex(b"alpha beta")?,
            try_sha256_hex(b"zzzq")?,
        ]),
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        numbered_prefix_sha256: BTreeMap::from([(try_sha256_hex(b"epoch")?, 1)]),
        ..TextHygienePolicy::default()
    };
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return Ok(());
    };

    const LEAD_SEGS: [&str; 24] = [
        "Birch", "Cedar", "Delta", "Ember", "Fjord", "Flint", "Frost", "Grove", "Haven", "Ivory",
        "Kestrel", "Linden", "Maple", "Nectar", "Ochre", "Pebble", "Quartz", "River", "Spruce",
        "Timber", "Umber", "Velvet", "Willow", "Zephyr",
    ];
    let build_prefix = |count: usize| -> String {
        let mut out = String::new();
        for seg in LEAD_SEGS.iter().take(count) {
            out.push_str(seg);
        }
        out
    };

    // Combined regressions at 15, 16, 17, and 24 total case segments (split terms,
    // internal bigrams, glued and spaced lettered/numbered prefixes).
    for total_segments in [15usize, 16, 17, 24] {
        let lead_for_2 = build_prefix(total_segments - 2);
        let lead_for_3 = build_prefix(total_segments - 3);
        let lead_for_4 = build_prefix(total_segments - 4);
        let clean_token = build_prefix(total_segments);

        assert_eq!(
            validate_public_neutrality_with_policy(&clean_token, &synthetic),
            Ok(()),
            "benign {total_segments}-segment token must pass"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&clean_token, &base_policy),
            Ok(()),
            "benign {total_segments}-segment token must pass pinned baseline"
        );

        for (bad, expected, label) in [
            (
                format!("{lead_for_2}CoBalt"),
                "forbidden-public-neutrality-marker",
                "intra-token split term",
            ),
            (
                format!("{lead_for_4}AlPhaBeTa"),
                "forbidden-public-neutrality-marker",
                "intra-token split multi-word bigram",
            ),
            (
                format!("{lead_for_2}ChanNela"),
                "forbidden-public-neutrality-marker",
                "intra-token glued split lettered prefix",
            ),
            (
                format!("{lead_for_3}ChanNelA"),
                "forbidden-public-neutrality-marker",
                "intra-token separated split lettered prefix",
            ),
            (
                format!("{lead_for_2}ChanNel a"),
                "forbidden-public-neutrality-marker",
                "adjacent-token spaced split lettered prefix",
            ),
            (
                format!("{lead_for_2}ChanNel AHelper"),
                "forbidden-public-neutrality-marker",
                "adjacent-token camelCase split lettered prefix",
            ),
            (
                format!("{lead_for_2}EpOch1"),
                "forbidden-transient-planning-label",
                "intra-token glued split numbered prefix",
            ),
            (
                format!("{lead_for_2}EpOch 1"),
                "forbidden-transient-planning-label",
                "adjacent-token spaced split numbered prefix",
            ),
            (
                format!("{lead_for_3}EpOchOne"),
                "forbidden-transient-planning-label",
                "intra-token spelled-cardinal split numbered prefix",
            ),
            (
                format!("{lead_for_2}ZzZ QPost"),
                "forbidden-public-neutrality-marker",
                "cross-token 2-token split boundary collapse",
            ),
        ] {
            assert_eq!(
                validate_text_neutrality_with_policy(&bad, &synthetic),
                Err(expected.to_owned()),
                "{label} at {total_segments} total segments (`{bad}`) must fail closed"
            );
        }

        // Verify the pinned baseline retains hashed term, lettered-prefix, and numbered-prefix
        // rule sets without embedding or reconstructing reserved vocabulary in source.
        assert!(
            !base_policy.forbidden_term_sha256.is_empty()
                && !base_policy.lettered_prefix_sha256.is_empty()
                && !base_policy.numbered_prefix_sha256.is_empty(),
            "pinned baseline must preserve non-empty hashed policy sets"
        );
    }
    Ok(())
}

#[test]
fn dense_unique_multi_segment_identifier_corpus_passes_with_hard_cap() {
    assert_large_corpus_cache_sanity();
    let baseline = pinned_baseline_policy();
    assert!(
        baseline.is_ok(),
        "pinned baseline policy must parse cleanly"
    );
    let Ok(base_policy) = baseline else {
        return;
    };

    // Direct unit checks for workload-aware allowance, cached probe allowance, and hard-cap
    // clamping.
    assert_eq!(max_hash_ops_for_workload(0, 0), MAX_HASH_OPS_PER_SCAN);
    assert_eq!(
        max_hash_ops_for_workload(68_000, 16_000),
        68_000 + 16_000 * MAX_HASH_OPS_PER_ELIGIBLE_SEGMENT
    );
    assert_eq!(
        max_hash_ops_for_workload(4 * 1024 * 1024, 400_000),
        MAX_HASH_OPS_HARD_CAP
    );
    assert_eq!(
        max_probes_for_hash_ops(10),
        10 * MAX_HASH_PROBES_PER_HASH_OP
    );
    assert_eq!(MAX_HASH_PROBES_HARD_CAP, 67_108_864);
    assert_eq!(
        max_probes_for_hash_ops(MAX_HASH_OPS_HARD_CAP),
        MAX_HASH_PROBES_HARD_CAP
    );
    let mut fixed_memo = HashMemo::with_limits(MAX_HASH_MEMO_ENTRIES, 512);
    fixed_memo.record_view_workload(68_000, 16_000);
    assert_eq!(
        fixed_memo.max_hash_ops, 512,
        "fixed override limit must not expand on record_view_workload"
    );
    assert_eq!(
        fixed_memo.max_probes,
        512 * MAX_HASH_PROBES_PER_HASH_OP,
        "fixed override probe limit must not expand on record_view_workload"
    );
    let mut dynamic_memo = HashMemo::for_normalized_len(68_000);
    dynamic_memo.record_view_workload(68_000, 16_000);
    assert_eq!(
        dynamic_memo.max_hash_ops,
        68_000 + 16_000 * MAX_HASH_OPS_PER_ELIGIBLE_SEGMENT
    );
    assert_eq!(
        dynamic_memo.max_probes,
        max_probes_for_hash_ops(dynamic_memo.max_hash_ops)
    );
    dynamic_memo.record_view_workload(68_000, 500_000);
    assert_eq!(dynamic_memo.max_hash_ops, MAX_HASH_OPS_HARD_CAP);
    assert_eq!(dynamic_memo.max_probes, MAX_HASH_PROBES_HARD_CAP);

    // Repeated cache-hit probes are accounted against `max_probes` and fail closed even when
    // distinct uncached `hash_ops` stay well below `max_hash_ops`.
    let mut repeat_memo = HashMemo::with_limits(64, 4);
    assert_eq!(repeat_memo.max_probes, 4 * MAX_HASH_PROBES_PER_HASH_OP);
    assert!(repeat_memo.lookup_or_hash("alpha").is_some());
    for _ in 1..repeat_memo.max_probes {
        assert!(
            repeat_memo.lookup_or_hash("alpha").is_some(),
            "cached probe within max_probes must succeed"
        );
    }
    assert_eq!(repeat_memo.hash_ops, 1);
    assert_eq!(repeat_memo.hits, repeat_memo.max_probes - 1);
    assert!(
        repeat_memo.lookup_or_hash("alpha").is_none(),
        "probe beyond max_probes must trip budget_exceeded even on cache hit"
    );
    assert!(repeat_memo.is_budget_exceeded());
    assert_eq!(
        repeat_memo.budget_error(),
        Some("hygiene-work-budget-exceeded: probes".to_owned())
    );

    // End-to-end repeating-segment token fails closed under a small fixed budget via cached
    // probe exhaustion even though distinct digests stay well below the 64 hash-op limit.
    let repeating_token = "Aa".repeat(128);
    let repeat_exhausted =
        validate_public_neutrality_with_policy_and_limit(&repeating_token, &base_policy, Some(64));
    assert_eq!(
        repeat_exhausted.err().map(|(e, _)| e),
        Some("hygiene-work-budget-exceeded: probes".to_owned()),
        "repeating-segment cache-hit storm must fail closed with probes budget diagnostic"
    );

    // Build a deterministic benign corpus of 256 unique 8-segment PascalCase identifiers
    // (zero repeated identifiers across the corpus).
    const SYLLABLES: [&str; 16] = [
        "Bir", "Ced", "Del", "Emb", "Fjo", "Fli", "Fro", "Gro", "Hav", "Ivo", "Kes", "Lin", "Map",
        "Nec", "Och", "Peb",
    ];
    const TAILS: [&str; 16] = [
        "Qua", "Riv", "Spr", "Tim", "Umb", "Vel", "Wil", "Zep", "Arc", "Bas", "Cor", "Dun", "Elm",
        "Fer", "Gar", "Hel",
    ];
    let mut dense_corpus = String::with_capacity(8_000);
    for idx in 0..256usize {
        let s0 = SYLLABLES[idx & 0x0F];
        let s1 = TAILS[(idx >> 4) & 0x0F];
        let s2 = SYLLABLES[(idx >> 8) & 0x0F];
        let s3 = TAILS[(idx.wrapping_mul(3) + 1) & 0x0F];
        let s4 = SYLLABLES[(idx.wrapping_mul(5) + 2) & 0x0F];
        let s5 = TAILS[(idx.wrapping_mul(7) + 3) & 0x0F];
        let s6 = SYLLABLES[(idx.wrapping_mul(11) + 4) & 0x0F];
        let s7 = TAILS[(idx.wrapping_mul(13) + 5) & 0x0F];
        dense_corpus.push_str(s0);
        dense_corpus.push_str(s1);
        dense_corpus.push_str(s2);
        dense_corpus.push_str(s3);
        dense_corpus.push_str(s4);
        dense_corpus.push_str(s5);
        dense_corpus.push_str(s6);
        dense_corpus.push_str(s7);
        dense_corpus.push('\n');
    }
    assert!(
        dense_corpus.len() >= 6_000,
        "expected >= 6 KiB dense multi-segment corpus, got {} bytes",
        dense_corpus.len()
    );
    let plain_res = validate_public_neutrality_with_policy_counted(&dense_corpus, &base_policy);
    assert!(
        plain_res.is_ok(),
        "benign corpus of 256 unique 8-segment identifiers must pass, got {plain_res:?}"
    );
    let multi_view_corpus = format!("<b>x</b> **y**\n{dense_corpus}");
    let multi_res =
        validate_public_neutrality_with_policy_counted(&multi_view_corpus, &base_policy);
    assert!(
        multi_res.is_ok(),
        "markup-bearing corpus of 256 unique 8-segment identifiers must pass within hard cap, got {multi_res:?}"
    );
    if let Ok(ops) = multi_res {
        assert!(
            ops <= MAX_HASH_OPS_HARD_CAP,
            "multi-view scan must remain within MAX_HASH_OPS_HARD_CAP ({ops})"
        );
    }

    // End-to-end 64 KiB dense benign ordinary-word camelCase corpus (3-7 segments per
    // identifier) proves ops/byte headroom scales cleanly within MAX_HASH_OPS_HARD_CAP up to
    // MAX_HYGIENE_FILE_BYTES while staying fast under unoptimized mutation testing.
    const WORDS: [&str; 32] = [
        "Anchor", "Beacon", "Canvas", "Driver", "Engine", "Fabric", "Garden", "Harbor", "Island",
        "Kernel", "Ledger", "Matrix", "Nebula", "Oracle", "Packet", "Quartz", "Router", "Socket",
        "Tablet", "Uplink", "Vector", "Window", "Zenith", "Alpine", "Bridge", "Cipher", "Domain",
        "Filter", "Global", "Health", "Import", "Journal",
    ];
    let mut large_corpus = String::with_capacity(64 * 1024 + 256);
    let mut idx: usize = 0;
    while large_corpus.len() < 64 * 1024 {
        let segs = 3 + (idx % 5);
        for s in 0..segs {
            let w = WORDS[(idx.wrapping_mul(7) + s.wrapping_mul(11) + (idx >> 5)) & 31];
            if s == 0 {
                large_corpus.push_str(&w.to_ascii_lowercase());
            } else {
                large_corpus.push_str(w);
            }
        }
        large_corpus.push(' ');
        idx += 1;
    }
    assert!(
        large_corpus.len() >= 64 * 1024 && large_corpus.len() < MAX_HYGIENE_FILE_BYTES,
        "expected >= 64 KiB benign corpus below file cap, got {} bytes",
        large_corpus.len()
    );
    let large_res = validate_public_neutrality_with_policy_counted(&large_corpus, &base_policy);
    assert!(
        large_res.is_ok(),
        "64 KiB dense ordinary-word camelCase corpus must pass within hard cap, got {large_res:?}"
    );
    if let Ok(ops) = large_res {
        assert!(
            ops.saturating_mul(MAX_HYGIENE_FILE_BYTES / large_corpus.len())
                <= MAX_HASH_OPS_HARD_CAP,
            "projected 4 MiB ops from 64 KiB corpus ({ops} ops) must stay within MAX_HASH_OPS_HARD_CAP"
        );
    }

    // Fixed small budget still fails closed cleanly with hash-ops budget diagnostic.
    let exhausted =
        validate_public_neutrality_with_policy_and_limit(&dense_corpus, &base_policy, Some(256));
    assert_eq!(
        exhausted.err().map(|(e, _)| e),
        Some("hygiene-work-budget-exceeded: hash-ops".to_owned()),
        "budget exhaustion must still fail closed"
    );
}

#[test]
fn lettered_prefix_matching_applies_leetspeak_folding_and_preserves_inflections()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([
            try_sha256_hex(b"channel")?,
            try_sha256_hex(b"track")?,
            try_sha256_hex(b"batch")?,
        ]),
        ..TextHygienePolicy::default()
    };

    for bad in [
        "ch4nn3la",
        "myCh4nn3la",
        "myCh4nn3lA",
        "myCh4nN3lA",
        "ch4nn3l a",
        "myCh4nn3l a",
        "myCh4nn3l AHelper",
        "myCh4nN3l a",
        "c h 4 n n 3 l a",
        "tr4cka",
        "tr4ckD",
        "tr4ckS",
        "tr4cksd",
        "tr4cksr",
        "tr4ckss",
        "tr4cksy",
        "b4tch3sd",
        "CH4NN3LS",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected leetspeak lettered-prefix form `{bad}` to be rejected"
        );
    }

    for clean in [
        "channels", "CHANNELS", "tracks", "trackd", "trackr", "tracky", "ch4nn3ls", "tr4cks",
        "tr4ckd",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(clean, &synthetic),
            Ok(()),
            "expected ordinary inflection `{clean}` to remain exempt"
        );
    }
    Ok(())
}

#[test]
fn single_char_token_runs_share_hashing_and_enforce_probe_budgets()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([try_sha256_hex(b"cobalt")?, try_sha256_hex(b"qz")?]),
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        numbered_prefix_sha256: BTreeMap::from([
            (try_sha256_hex(b"epoch")?, 1usize),
            (try_sha256_hex(b"sprint")?, 2usize),
        ]),
        ..TextHygienePolicy::default()
    };

    for (bad, expected) in [
        ("c o b a l t", "forbidden-public-neutrality-marker"),
        ("c o b a l t s", "forbidden-public-neutrality-marker"),
        ("q z s", "forbidden-public-neutrality-marker"),
        ("q z b o t", "forbidden-public-neutrality-marker"),
        ("c o b a l t b o t", "forbidden-public-neutrality-marker"),
        ("c o b a l t 4", "forbidden-public-neutrality-marker"),
        ("c 0 b 4 l t", "forbidden-public-neutrality-marker"),
        ("c h a n n e l a", "forbidden-public-neutrality-marker"),
        ("c h a n n e l s a", "forbidden-public-neutrality-marker"),
        ("c h 4 n n 3 l a", "forbidden-public-neutrality-marker"),
        ("e p o c h 0", "forbidden-transient-planning-label"),
        ("e p o c h 12", "forbidden-transient-planning-label"),
        ("e p o c h i i", "forbidden-transient-planning-label"),
        ("e p o c h one", "forbidden-transient-planning-label"),
        ("s p r i n t 12", "forbidden-transient-planning-label"),
        ("e p o c h 1 a", "forbidden-transient-planning-label"),
        (
            "x p o c h 1 stop x p o c h 1 stop e p o c h 1",
            "forbidden-transient-planning-label",
        ),
        (
            "s p r i n t 1 stop s p r i n t 1 stop s p r i n t 12",
            "forbidden-transient-planning-label",
        ),
        (
            "s p r i n t s 1 stop s p r i n t s 1 stop s p r i n t s 12",
            "forbidden-transient-planning-label",
        ),
        (
            "s p r 1 n t 1 stop s p r 1 n t 1 stop s p r 1 n t 12",
            "forbidden-transient-planning-label",
        ),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &synthetic),
            Err(expected.to_owned()),
            "spaced single-char run `{bad}` must trigger `{expected}`"
        );
    }
    assert_eq!(
        validate_public_neutrality_with_policy("s p r i n t 1", &synthetic),
        Ok(()),
        "single-char numbered prefix below min_digits must remain accepted"
    );
    let non_sep_norm = "e p o c h$1";
    let non_sep_tokens = extract_word_tokens(non_sep_norm);
    let non_sep_numbered = HashMap::from([(try_sha256_bytes(b"epoch")?, 1usize)]);
    let mut non_sep_memo = HashMemo::with_limits(16, 16);
    assert_eq!(
        scan_single_char_runs(
            &non_sep_tokens,
            non_sep_norm,
            &HashSet::new(),
            &HashSet::new(),
            &non_sep_numbered,
            &mut non_sep_memo,
        ),
        Ok(()),
        "non-separator before trailing digit must not bridge single-char run into follower"
    );
    // Lettered-only policy (empty `forbidden_term_sha256`) with a leetspeak authorship suffix
    // (`4i` -> `ai`) prevents the bare prefix from matching early and proves authorship-suffix
    // stripping runs when `want_lettered` is true and `want_terms` is false.
    let lettered_only = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_public_neutrality_with_policy("c h a n n e l 4 i a", &lettered_only),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // Direct boundary assertions for `HashMemo::charge_cached_probes` and cache-cap guarding.
    let mut probe_memo = HashMemo::with_limits(4, 1);
    assert_eq!(probe_memo.max_probes, MAX_HASH_PROBES_PER_HASH_OP);
    assert_eq!(probe_memo.charge_cached_probes(0), Ok(()));
    assert_eq!(probe_memo.hits, 0);
    assert_eq!(
        probe_memo.charge_cached_probes(MAX_HASH_PROBES_PER_HASH_OP - 1),
        Ok(())
    );
    assert_eq!(probe_memo.hits, MAX_HASH_PROBES_PER_HASH_OP - 1);
    assert_eq!(probe_memo.charge_cached_probes(1), Ok(()));
    assert_eq!(probe_memo.total_probes(), probe_memo.max_probes);
    assert!(!probe_memo.is_budget_exceeded());
    assert_eq!(
        probe_memo.charge_cached_probes(1),
        Err("hygiene-work-budget-exceeded: probes".to_owned())
    );
    assert!(probe_memo.is_budget_exceeded());
    assert_eq!(probe_memo.total_probes(), probe_memo.max_probes);
    assert_eq!(
        probe_memo.charge_cached_probes(0),
        Err("hygiene-work-budget-exceeded: probes".to_owned())
    );

    let mut capped_memo = HashMemo::with_limits(1, 2);
    assert!(capped_memo.lookup_or_hash("seed").is_some());
    let cap_norm = "a b c stop a b c";
    let cap_tokens = extract_word_tokens(cap_norm);
    let cap_terms = HashSet::from([try_sha256_bytes(b"cobalt")?]);
    let empty_set = HashSet::new();
    let empty_map = HashMap::new();
    assert_eq!(
        scan_single_char_runs(
            &cap_tokens,
            cap_norm,
            &cap_terms,
            &empty_set,
            &empty_map,
            &mut capped_memo,
        ),
        Err("hygiene-work-budget-exceeded: hash-ops".to_owned()),
        "once HashMemo reaches max_entries, repeated uncached runs must still consume hash_ops"
    );

    // Repeated clean runs under a tight probe budget must still charge cached probes and fail
    // closed once max_probes is exhausted.
    let mut hit_budget_memo = HashMemo::with_limits(16, 1);
    let hit_norm = "a b c stop a b c stop a b c stop a b c stop a b c";
    let hit_tokens = extract_word_tokens(hit_norm);
    assert_eq!(
        scan_single_char_runs(
            &hit_tokens,
            hit_norm,
            &cap_terms,
            &empty_set,
            &empty_map,
            &mut hit_budget_memo,
        ),
        Err("hygiene-work-budget-exceeded: probes".to_owned()),
        "cached clean runs must still charge total_probes and fail closed on exhaustion"
    );
    assert_eq!(hit_budget_memo.total_probes(), hit_budget_memo.max_probes);
    Ok(())
}

#[test]
fn single_char_token_runs_scale_to_1_mib_plain_and_markdown()
-> Result<(), munio_crypto::digest::DigestError> {
    assert_large_corpus_cache_sanity();
    // 64 KiB dense single-character plain and Markdown corpora prove ops/probe scaling stays
    // well within the dynamic workload allowance and hard probe cap when projected to 1 MiB
    // and 4 MiB while remaining fast under unoptimized debug/mutation runs.
    let baseline = pinned_baseline_policy();
    assert!(baseline.is_ok());
    let Ok(base_policy) = baseline else {
        return Ok(());
    };
    let plain_64k = "a b c d e f g h ".repeat(4_096);
    assert_eq!(plain_64k.len(), 64 * 1024);
    let plain_norm = normalize_decoded_for_hygiene_with_case(&plain_64k);
    let mut plain_memo = HashMemo::for_normalized_len(plain_norm.text.len());
    let mut plain_ratio = RatioWorkBudget::for_normalized_len(plain_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &plain_norm,
            &base_policy,
            &mut plain_memo,
            &mut plain_ratio,
        ),
        Ok(()),
        "64 KiB dense single-character plain corpus must pass cleanly"
    );
    let scale_to_1mib = (1024 * 1024) / plain_64k.len();
    assert!(
        plain_memo.hash_ops.saturating_mul(scale_to_1mib) <= MAX_HASH_OPS_HARD_CAP
            && plain_memo.total_probes().saturating_mul(scale_to_1mib) <= MAX_HASH_PROBES_HARD_CAP,
        "projected 1 MiB plain single-char workload must fit within hard caps (ops={}, probes={})",
        plain_memo.hash_ops,
        plain_memo.total_probes()
    );

    let md_line = "- a b c d e f g h\n";
    let md_64k = md_line.repeat((64 * 1024) / md_line.len() + 1);
    assert!(md_64k.len() >= 64 * 1024 && md_64k.len() < MAX_HYGIENE_FILE_BYTES);
    let md_res = validate_public_neutrality_with_policy_counted(&md_64k, &base_policy);
    assert!(
        md_res.is_ok(),
        "64 KiB dense single-character Markdown corpus must pass cleanly, got {md_res:?}"
    );
    if let Ok(md_ops) = md_res {
        assert!(
            md_ops.saturating_mul(scale_to_1mib) <= MAX_HASH_OPS_HARD_CAP,
            "projected 1 MiB Markdown single-char ops ({md_ops}) must stay within hard cap"
        );
    }

    // Verify exact 4 MiB budget math gives full `MAX_HASH_PROBES_HARD_CAP` headroom (full 256 KiB
    // three-view and near-4 MiB corpus runs live in `xtask/tests/governance.rs`).
    let mut near_4m_memo = HashMemo::for_normalized_len(4_188_132);
    near_4m_memo.record_view_workload(4_188_132, 2_094_066);
    assert_eq!(near_4m_memo.max_probes, MAX_HASH_PROBES_HARD_CAP);
    assert_eq!(
        MAX_HASH_PROBES_HARD_CAP,
        MAX_HASH_OPS_HARD_CAP * MAX_HASH_PROBES_PER_HASH_OP
    );

    // Direct `scan_single_char_runs` soundness & window-cache invariants:
    // 1. Repeated long single-char windows charge 1 probe on window hit (fitting a tight
    //    budget that would overflow if every sub-run re-charged probes).
    // 2. Shared prefixes across differing windows reuse `clean_runs` in 1 probe each.
    // 3. Different follower masks (`want_lettered` / `want_numbered`) and `saw_numbered` runs
    //    are never conflated in `clean_windows` or `clean_runs`.
    let win_terms = HashSet::from([try_sha256_bytes(b"cobalt")?]);
    let win_lettered = HashSet::from([try_sha256_bytes(b"channel")?]);
    let win_numbered = HashMap::from([(try_sha256_bytes(b"epoch")?, 2usize)]);
    let repeated_win_norm = "a b c d e f g h stop ".repeat(12);
    let repeated_win_tokens = extract_word_tokens(&repeated_win_norm);
    let mut tight_win_memo = HashMemo::with_limits(4_096, 128);
    assert_eq!(
        scan_single_char_runs(
            &repeated_win_tokens,
            &repeated_win_norm,
            &win_terms,
            &win_lettered,
            &win_numbered,
            &mut tight_win_memo,
        ),
        Ok(())
    );
    // After warm-up (2 occurrences = 14 unique starting windows), the remaining 10 repeats
    // each charge only 1 probe per window (7 windows/repeat = 70 probes), keeping total probes
    // far below uncached sub-run cost.
    assert!(
        tight_win_memo.total_probes() < 260,
        "expected window caching to keep probes < 260, got {}",
        tight_win_memo.total_probes()
    );
    // Differing follower mask: clean `c h a n n e l` followed by `stop` must NOT shield
    // `c h a n n e l a`.
    let lettered_mask_norm = "c h a n n e l stop c h a n n e l stop c h a n n e l a";
    let lettered_mask_tokens = extract_word_tokens(lettered_mask_norm);
    let mut mask_memo = HashMemo::new();
    assert_eq!(
        scan_single_char_runs(
            &lettered_mask_tokens,
            lettered_mask_norm,
            &win_terms,
            &win_lettered,
            &win_numbered,
            &mut mask_memo,
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    // `saw_numbered` suppression: `e p o c h 1` (below min_digits = 2) repeated must NEVER
    // cache as clean and allow `e p o c h 12` to bypass.
    let numbered_mask_norm = "e p o c h 1 stop e p o c h 1 stop e p o c h 12";
    let numbered_mask_tokens = extract_word_tokens(numbered_mask_norm);
    let mut num_mask_memo = HashMemo::new();
    assert_eq!(
        scan_single_char_runs(
            &numbered_mask_tokens,
            numbered_mask_norm,
            &win_terms,
            &win_lettered,
            &win_numbered,
            &mut num_mask_memo,
        ),
        Err("forbidden-transient-planning-label".to_owned())
    );
    // Shared-prefix windows (`a b c d e` vs `a b c d f`) exercise `clean_runs` 1-probe hits.
    let shared_prefix_norm = "a b c d e stop a b c d e stop a b c d f";
    let shared_prefix_tokens = extract_word_tokens(shared_prefix_norm);
    let mut shared_memo = HashMemo::new();
    assert_eq!(
        scan_single_char_runs(
            &shared_prefix_tokens,
            shared_prefix_norm,
            &win_terms,
            &win_lettered,
            &win_numbered,
            &mut shared_memo,
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn segment_splits_and_shape_memoization_soundness_invariants()
-> Result<(), munio_crypto::digest::DigestError> {
    // 1. SegmentSplits exact inline (16 splits) vs overflow (17 splits) boundary and
    //    distinction of identical text with different split boundaries.
    let make_segs = |starts: &[usize], total_len: usize| -> Vec<(&str, usize, usize)> {
        let mut out = Vec::with_capacity(starts.len());
        for (i, &s) in starts.iter().enumerate() {
            let e = starts.get(i + 1).copied().unwrap_or(total_len);
            out.push(("", s, e));
        }
        out
    };
    assert!(matches!(
        SegmentSplits::from_segments(10, &[]),
        SegmentSplits::Empty
    ));
    assert!(matches!(
        SegmentSplits::from_segments(10, &[("abc", 10, 13)]),
        SegmentSplits::Empty
    ));
    let starts_16: Vec<usize> = (0..=16).map(|i| 10 + i * 2).collect();
    let segs_16 = make_segs(&starts_16, 44);
    let splits_16 = SegmentSplits::from_segments(10, &segs_16);
    assert!(matches!(splits_16, SegmentSplits::Inline { len: 16, .. }));
    let starts_17: Vec<usize> = (0..=17).map(|i| 10 + i * 2).collect();
    let segs_17 = make_segs(&starts_17, 46);
    let splits_17 = SegmentSplits::from_segments(10, &segs_17);
    assert!(matches!(splits_17, SegmentSplits::Overflow(ref v) if v.len() == 17));
    let mut starts_17_alt = starts_17.clone();
    starts_17_alt[17] += 1;
    let segs_17_alt = make_segs(&starts_17_alt, 47);
    assert_ne!(splits_17, SegmentSplits::from_segments(10, &segs_17_alt));

    // 3. Soundness invariants across shape memoization caches, boundary bigrams, HTML tags,
    //    and Rust lifetime exemptions:
    let synthetic = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([
            try_sha256_hex(b"cobalt")?,
            try_sha256_hex(b"beta gamma")?,
            try_sha256_hex(b"al beta")?,
        ]),
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        numbered_prefix_sha256: BTreeMap::from([
            (try_sha256_hex(b"tick")?, 1),
            (try_sha256_hex(b"epoch")?, 2),
        ]),
        technical_compound_exemptions: BTreeSet::from([vec![
            "b".to_owned(),
            "tree".to_owned(),
            "set".to_owned(),
        ]]),
        ..TextHygienePolicy::default()
    };
    // - Pair cache must index `(shape[idx], shape[idx + 1])` (not `shape[idx * 1]`): caching
    //   clean `(beta, beta)` at `idx = 1` must not suppress forbidden `(beta, gamma)` at `idx = 2`.
    assert_eq!(
        validate_public_neutrality_with_policy("alpha beta beta gamma", &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    // - Unsegmented short left token + segmented right token (`left_segs` empty, `right_segs`
    //   non-empty) must enter the normal boundary-bigram branch (not the high-entropy fallback).
    assert_eq!(
        validate_public_neutrality_with_policy("al betaHelper", &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    // - HTML single-letter inline tag checks must reject non-ASCII close/open tag letters,
    //   unquoted `<` inside attributes, self-closing `<a / >`, malformed `</b x>`, and
    //   line-broken Rust lifetimes without stripped markup.
    for bad_exemption in [
        "<b>channel </\u{ff42}>",
        "<\u{ff42}>channel</b>",
        "channel <a x<y>ok</a>",
        "channel <a / >ok</a>",
        "<b>channel</b x>",
        "channel:\n&'a str",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad_exemption, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "malformed tag/lifetime must not exempt lettered prefix: {bad_exemption:?}"
        );
    }
    // Directly assert the close-tag ASCII-origin index (`pos + 2`, not `pos - 2`) and
    // unquoted `<` rejection inside HTML open-tag attributes without relying on secondary
    // markup-stripping passes.
    let non_ascii_close = normalize_decoded_for_hygiene_with_case("<b>channel </\u{ff42}>");
    assert!(!is_html_single_letter_close_tag_at(
        &non_ascii_close,
        11,
        b'b',
        non_ascii_close.text.len()
    ));
    let nested_lt_open = normalize_decoded_for_hygiene_with_case("channel <a x<y>ok</a>");
    let mut html_memo = HashMemo::new();
    assert_eq!(
        parse_html_single_letter_open_tag_end(
            &nested_lt_open,
            8,
            b'a',
            nested_lt_open.text.len(),
            &mut html_memo
        ),
        None
    );
    // - Lettered Case A must isolate byte_case (`channels` clean vs `channelS` rejected).
    assert_eq!(
        validate_public_neutrality_with_policy("channels channelS", &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    // - Lettered Case B must never cache exempted positive left tokens as clean.
    assert_eq!(
        validate_public_neutrality_with_policy(
            "channel: BTreeSet<String> and channel A",
            &synthetic
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("<p>channel</p> and channel A", &synthetic),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    // - Numbered Case A must never let a standards citation cache poison later non-citation use.
    assert_eq!(
        validate_public_neutrality_with_policy("RFC 8032 Tick1 and later Tick1", &synthetic),
        Err("forbidden-transient-planning-label".to_owned())
    );
    // - Numbered Case B must never cache a prefix that failed min_digits (`epoch 1` vs `epoch 12`).
    assert_eq!(
        validate_public_neutrality_with_policy("epoch 1 and epoch 12", &synthetic),
        Err("forbidden-transient-planning-label".to_owned())
    );
    // - Single-char run window memoization must distinguish follower masks (clean `b a t c h`
    //   followed by `b a t c h 123` or `b a t c h two`), scan 2-char single-char runs (`q x 12`),
    //   and never cache a window whose numbered prefix matched below `min_digits`.
    let sc_empty_terms: HashSet<[u8; 32]> = HashSet::new();
    let sc_empty_lettered: HashSet<[u8; 32]> = HashSet::new();
    let sc_numbered = HashMap::from([
        (try_sha256_bytes(b"qx")?, 1usize),
        (try_sha256_bytes(b"batch")?, 3usize),
    ]);
    for forbidden_sc in [
        "q x 12",
        "b a t c h stop b a t c h stop b a t c h 123",
        "b a t c h stop b a t c h stop b a t c h two",
        "b a t c h 12 stop b a t c h 12 stop b a t c h 123",
    ] {
        let sc_norm = normalize_decoded_for_hygiene_with_case(forbidden_sc);
        let sc_tokens = extract_word_tokens(&sc_norm.text);
        let mut sc_memo = HashMemo::new();
        assert_eq!(
            scan_single_char_runs(
                &sc_tokens,
                &sc_norm.text,
                &sc_empty_terms,
                &sc_empty_lettered,
                &sc_numbered,
                &mut sc_memo,
            ),
            Err("forbidden-transient-planning-label".to_owned()),
            "single-char run memoization must reject: {forbidden_sc}"
        );
    }
    // - Single-char run `clean_runs` and `clean_windows` must enforce strict `< max_entries`.
    let sc_dummy_terms = HashSet::from([[0x11u8; 32]]);
    let empty_lettered: HashSet<[u8; 32]> = HashSet::new();
    let empty_numbered: HashMap<[u8; 32], usize> = HashMap::new();
    let sc_runs_sample = "3 p q x stop 3 p q y stop 3 p q z stop 3 p q w";
    let sc_runs_norm = normalize_decoded_for_hygiene_with_case(sc_runs_sample);
    let sc_runs_tokens = extract_word_tokens(&sc_runs_norm.text);
    let mut sc_runs_cap3 = HashMemo::with_limits(3, 4096);
    assert_eq!(
        scan_single_char_runs(
            &sc_runs_tokens,
            &sc_runs_norm.text,
            &sc_dummy_terms,
            &empty_lettered,
            &empty_numbered,
            &mut sc_runs_cap3,
        ),
        Ok(())
    );
    let mut sc_runs_cap4 = HashMemo::with_limits(4, 4096);
    assert_eq!(
        scan_single_char_runs(
            &sc_runs_tokens,
            &sc_runs_norm.text,
            &sc_dummy_terms,
            &empty_lettered,
            &empty_numbered,
            &mut sc_runs_cap4,
        ),
        Ok(())
    );
    assert!(
        sc_runs_cap3.total_probes() > sc_runs_cap4.total_probes(),
        "scan_single_char_runs clean_runs must enforce strict < max_entries (cap3={}, cap4={})",
        sc_runs_cap3.total_probes(),
        sc_runs_cap4.total_probes()
    );
    let sc_win_sample = "p q r stop p q r stop p q r";
    let sc_win_norm = normalize_decoded_for_hygiene_with_case(sc_win_sample);
    let sc_win_tokens = extract_word_tokens(&sc_win_norm.text);
    let mut sc_win_cap1 = HashMemo::with_limits(1, 4096);
    assert_eq!(
        scan_single_char_runs(
            &sc_win_tokens,
            &sc_win_norm.text,
            &sc_dummy_terms,
            &empty_lettered,
            &empty_numbered,
            &mut sc_win_cap1,
        ),
        Ok(())
    );
    let mut sc_win_cap2 = HashMemo::with_limits(2, 4096);
    assert_eq!(
        scan_single_char_runs(
            &sc_win_tokens,
            &sc_win_norm.text,
            &sc_dummy_terms,
            &empty_lettered,
            &empty_numbered,
            &mut sc_win_cap2,
        ),
        Ok(())
    );
    assert!(
        sc_win_cap1.total_probes() > sc_win_cap2.total_probes(),
        "scan_single_char_runs clean_windows must enforce strict < max_entries (cap1={}, cap2={})",
        sc_win_cap1.total_probes(),
        sc_win_cap2.total_probes()
    );
    Ok(())
}

#[test]
fn shape_memoization_caps_and_probe_budget_enforcement() {
    // Memoization reduces probes on repeated benign tokens across terms, lettered Case A/B,
    // and numbered Case A/B, respects `max_entries == 0` / small caps, and still fails closed
    // with `hygiene-work-budget-exceeded: probes` when cached hits exhaust `max_probes`.
    let rep_terms = "XqZvJkWp YbQhFmTr ".repeat(20);
    let rep_norm = normalize_decoded_for_hygiene_with_case(&rep_terms);
    let rep_tokens = extract_word_tokens(&rep_norm.text);
    let rep_segs = precompute_token_case_segments(&rep_tokens, &rep_norm.text, &rep_norm.byte_case);
    let rep_classes = classify_high_entropy_tokens(&rep_tokens, &rep_segs, &rep_norm);
    let dummy_terms = HashSet::from([[0x11u8; 32]]);
    let mut memo_cached = HashMemo::with_limits(64, 4096);
    assert!(!contains_hashed_term_with_segments(
        &rep_tokens,
        &rep_segs,
        &rep_classes,
        &rep_norm.text,
        &dummy_terms,
        &mut memo_cached,
    ));
    let mut memo_uncached = HashMemo::with_limits(0, 4096);
    assert!(!contains_hashed_term_with_segments(
        &rep_tokens,
        &rep_segs,
        &rep_classes,
        &rep_norm.text,
        &dummy_terms,
        &mut memo_uncached,
    ));
    assert!(memo_cached.total_probes() < memo_uncached.total_probes() / 4);

    // Tight probe budget exhaustion on cached hits in term, lettered, and numbered scans.
    let mut tight_term = HashMemo::with_limits(64, 200);
    tight_term.max_probes = memo_cached.total_probes().saturating_sub(1);
    assert!(!contains_hashed_term_with_segments(
        &rep_tokens,
        &rep_segs,
        &rep_classes,
        &rep_norm.text,
        &dummy_terms,
        &mut tight_term,
    ));
    assert_eq!(
        tight_term.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: probes")
    );

    let rep_lettered = "XqZvJkWp a ".repeat(30);
    let let_norm = normalize_decoded_for_hygiene_with_case(&rep_lettered);
    let let_tokens = extract_word_tokens(&let_norm.text);
    let let_segs = precompute_token_case_segments(&let_tokens, &let_norm.text, &let_norm.byte_case);
    let let_classes = classify_high_entropy_tokens(&let_tokens, &let_segs, &let_norm);
    let dummy_lettered = HashSet::from([[0x22u8; 32]]);
    let mut let_cached = HashMemo::with_limits(64, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_tokens,
        &let_segs,
        &let_classes,
        &let_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut let_cached,
    ));
    let mut let_uncached = HashMemo::with_limits(0, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_tokens,
        &let_segs,
        &let_classes,
        &let_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut let_uncached,
    ));
    assert!(let_cached.total_probes() < let_uncached.total_probes() / 4);
    let mut tight_let = HashMemo::with_limits(64, 4096);
    tight_let.max_probes = let_cached.total_probes().saturating_sub(1);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_tokens,
        &let_segs,
        &let_classes,
        &let_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut tight_let,
    ));
    assert_eq!(
        tight_let.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: probes")
    );

    let rep_numbered = "AaBbCcDdEeFfGgHhIiJj12 AaBbCcDdEeFfGgHhIiJj 12 ".repeat(30);
    let num_norm = normalize_decoded_for_hygiene_with_case(&rep_numbered);
    let num_tokens = extract_word_tokens(&num_norm.text);
    let num_segs = precompute_token_case_segments(&num_tokens, &num_norm.text, &num_norm.byte_case);
    let num_classes = classify_high_entropy_tokens(&num_tokens, &num_segs, &num_norm);
    let dummy_numbered = HashMap::from([([0x33u8; 32], 1usize)]);
    let mut num_cached = HashMemo::with_limits(64, 4096);
    assert!(!contains_hashed_numbered_prefix_with_segments(
        &num_tokens,
        &num_segs,
        &num_classes,
        &num_norm,
        &dummy_numbered,
        &BTreeSet::new(),
        &mut num_cached,
    ));
    let mut num_uncached = HashMemo::with_limits(0, 4096);
    assert!(!contains_hashed_numbered_prefix_with_segments(
        &num_tokens,
        &num_segs,
        &num_classes,
        &num_norm,
        &dummy_numbered,
        &BTreeSet::new(),
        &mut num_uncached,
    ));
    assert!(num_cached.total_probes() < num_uncached.total_probes() / 4);
    let mut tight_num = HashMemo::with_limits(64, 4096);
    tight_num.max_probes = num_cached.total_probes().saturating_sub(1);
    assert!(!contains_hashed_numbered_prefix_with_segments(
        &num_tokens,
        &num_segs,
        &num_classes,
        &num_norm,
        &dummy_numbered,
        &BTreeSet::new(),
        &mut tight_num,
    ));
    assert_eq!(
        tight_num.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: probes")
    );

    // Verify exact strict `< max_entries` cache bounds on `clean_pair`, `clean_triple`,
    // `clean_single`, and `clean_case_b_left` (distinguishing `<` from `<=`).
    let pair_sample = "AaBb CcDd CcDd AaBb CcDd AaBb";
    let pair_norm = normalize_decoded_for_hygiene_with_case(pair_sample);
    let pair_tokens = extract_word_tokens(&pair_norm.text);
    let pair_segs =
        precompute_token_case_segments(&pair_tokens, &pair_norm.text, &pair_norm.byte_case);
    let pair_classes = classify_high_entropy_tokens(&pair_tokens, &pair_segs, &pair_norm);
    let mut pair_cap2 = HashMemo::with_limits(2, 4096);
    assert!(!contains_hashed_term_with_segments(
        &pair_tokens,
        &pair_segs,
        &pair_classes,
        &pair_norm.text,
        &dummy_terms,
        &mut pair_cap2,
    ));
    let mut pair_cap3 = HashMemo::with_limits(3, 4096);
    assert!(!contains_hashed_term_with_segments(
        &pair_tokens,
        &pair_segs,
        &pair_classes,
        &pair_norm.text,
        &dummy_terms,
        &mut pair_cap3,
    ));
    assert!(
        pair_cap2.total_probes() > pair_cap3.total_probes(),
        "clean_pair must enforce strict < max_entries (cap2={}, cap3={})",
        pair_cap2.total_probes(),
        pair_cap3.total_probes()
    );

    // Two distinct tokens produce at most 4 pairs (all fit in `clean_pair` at `max_entries = 4`)
    // while producing >4 triples with the 5th distinct triple `(1, 1, 0)` repeating at index 7.
    let triple_sample = "AaBb AaBb AaBb CcDd CcDd CcDd AaBb CcDd CcDd AaBb";
    let triple_norm = normalize_decoded_for_hygiene_with_case(triple_sample);
    let triple_tokens = extract_word_tokens(&triple_norm.text);
    let triple_segs =
        precompute_token_case_segments(&triple_tokens, &triple_norm.text, &triple_norm.byte_case);
    let triple_classes = classify_high_entropy_tokens(&triple_tokens, &triple_segs, &triple_norm);
    let mut triple_cap4 = HashMemo::with_limits(4, 4096);
    assert!(!contains_hashed_term_with_segments(
        &triple_tokens,
        &triple_segs,
        &triple_classes,
        &triple_norm.text,
        &dummy_terms,
        &mut triple_cap4,
    ));
    let mut triple_cap5 = HashMemo::with_limits(5, 4096);
    assert!(!contains_hashed_term_with_segments(
        &triple_tokens,
        &triple_segs,
        &triple_classes,
        &triple_norm.text,
        &dummy_terms,
        &mut triple_cap5,
    ));
    assert!(
        triple_cap4.total_probes() > triple_cap5.total_probes(),
        "clean_triple must enforce strict < max_entries (cap4={}, cap5={})",
        triple_cap4.total_probes(),
        triple_cap5.total_probes()
    );

    let let_single_sample = "XqZvJkWp YbQhFmTr YbQhFmTr";
    let let_single_norm = normalize_decoded_for_hygiene_with_case(let_single_sample);
    let let_single_tokens = extract_word_tokens(&let_single_norm.text);
    let let_single_segs = precompute_token_case_segments(
        &let_single_tokens,
        &let_single_norm.text,
        &let_single_norm.byte_case,
    );
    let let_single_classes =
        classify_high_entropy_tokens(&let_single_tokens, &let_single_segs, &let_single_norm);
    let mut let_single_cap1 = HashMemo::with_limits(1, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_single_tokens,
        &let_single_segs,
        &let_single_classes,
        &let_single_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut let_single_cap1,
    ));
    let mut let_single_cap2 = HashMemo::with_limits(2, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_single_tokens,
        &let_single_segs,
        &let_single_classes,
        &let_single_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut let_single_cap2,
    ));
    assert!(
        let_single_cap1.total_probes() > let_single_cap2.total_probes(),
        "clean_single must enforce strict < max_entries (cap1={}, cap2={})",
        let_single_cap1.total_probes(),
        let_single_cap2.total_probes()
    );

    let let_case_b_sample = "XqZvJkWp a YbQhFmTr a YbQhFmTr a YbQhFmTr a";
    let let_case_b_norm = normalize_decoded_for_hygiene_with_case(let_case_b_sample);
    let let_case_b_tokens = extract_word_tokens(&let_case_b_norm.text);
    let let_case_b_segs = precompute_token_case_segments(
        &let_case_b_tokens,
        &let_case_b_norm.text,
        &let_case_b_norm.byte_case,
    );
    let let_case_b_classes =
        classify_high_entropy_tokens(&let_case_b_tokens, &let_case_b_segs, &let_case_b_norm);
    let mut let_case_b_cap2 = HashMemo::with_limits(2, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_case_b_tokens,
        &let_case_b_segs,
        &let_case_b_classes,
        &let_case_b_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut let_case_b_cap2,
    ));
    let mut let_case_b_cap3 = HashMemo::with_limits(3, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &let_case_b_tokens,
        &let_case_b_segs,
        &let_case_b_classes,
        &let_case_b_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut let_case_b_cap3,
    ));
    assert!(
        let_case_b_cap2.total_probes() > let_case_b_cap3.total_probes(),
        "clean_case_b_left must enforce shape-interned max_entries cap (cap2={}, cap3={})",
        let_case_b_cap2.total_probes(),
        let_case_b_cap3.total_probes()
    );

    // Same shape (`tok="abcsk"`, `splits=Empty`) with two distinct `byte_case` slices verifies
    // `lettered_single_entries < memo.max_entries` strict bound and increment.
    let same_shape_cases_norm = normalize_decoded_for_hygiene_with_case("Abcsk ABCSK ABCSK");
    let same_shape_tokens = extract_word_tokens(&same_shape_cases_norm.text);
    let same_shape_segs = precompute_token_case_segments(
        &same_shape_tokens,
        &same_shape_cases_norm.text,
        &same_shape_cases_norm.byte_case,
    );
    let same_shape_classes =
        classify_high_entropy_tokens(&same_shape_tokens, &same_shape_segs, &same_shape_cases_norm);
    let mut case_cap1 = HashMemo::with_limits(1, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &same_shape_tokens,
        &same_shape_segs,
        &same_shape_classes,
        &same_shape_cases_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut case_cap1,
    ));
    let mut case_cap2 = HashMemo::with_limits(2, 4096);
    assert!(!contains_hashed_lettered_prefix_with_segments(
        &same_shape_tokens,
        &same_shape_segs,
        &same_shape_classes,
        &same_shape_cases_norm,
        &dummy_lettered,
        &BTreeSet::new(),
        &mut case_cap2,
    ));
    assert!(
        case_cap1.total_probes() > case_cap2.total_probes(),
        "lettered_single_entries must enforce strict < max_entries across same-shape case variants (cap1={}, cap2={})",
        case_cap1.total_probes(),
        case_cap2.total_probes()
    );

    let cap_sample = "AbCd EfGh IjKl AbCd EfGh IjKl";
    let cap_norm = normalize_decoded_for_hygiene_with_case(cap_sample);
    let cap_tokens = extract_word_tokens(&cap_norm.text);
    let cap_segs = precompute_token_case_segments(&cap_tokens, &cap_norm.text, &cap_norm.byte_case);
    let cap_classes = classify_high_entropy_tokens(&cap_tokens, &cap_segs, &cap_norm);
    let cap_ids = intern_term_token_shapes(&cap_tokens, &cap_segs, &cap_classes, 1);
    assert_eq!(cap_ids, vec![Some(0), None, None, Some(0), None, None]);

    // Same lowercase `tok` with distinct `splits` or distinct `EncodedTokenClass` must receive
    // distinct shape IDs (verifying `*c == class && *s == splits`).
    let split_norm = normalize_decoded_for_hygiene_with_case("alphabeta alphaBeta alphabeta");
    let split_tokens = extract_word_tokens(&split_norm.text);
    let split_segs =
        precompute_token_case_segments(&split_tokens, &split_norm.text, &split_norm.byte_case);
    let split_ids = intern_term_token_shapes(
        &split_tokens,
        &split_segs,
        &[
            EncodedTokenClass::Normal,
            EncodedTokenClass::Normal,
            EncodedTokenClass::EncodedEdge,
        ],
        8,
    );
    assert_eq!(split_ids, vec![Some(0), Some(1), Some(2)]);
}

#[test]
fn encoded_boundary_bigram_and_cross_view_cache_invariants() -> Result<(), String> {
    assert_large_corpus_cache_sanity();

    // 1. Same-shape tokens with different `byte_case` provenance must never share
    //    `lettered_clean_single` entries (`channels` lowercase plural is exempt; ambiguous
    //    small-cap `s` U+A731 fails closed).
    let mut lettered_policy = TextHygienePolicy::default();
    lettered_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel").map_err(|e| e.to_string())?);
    lettered_policy.technical_compound_exemptions.insert(vec![
        "b".to_owned(),
        "tree".to_owned(),
        "set".to_owned(),
    ]);
    assert_eq!(
        validate_public_neutrality_with_policy("channels", &lettered_policy),
        Ok(())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("channels channel\u{a731}", &lettered_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 2. An exempt Case B lettered-prefix occurrence (`channel: BTreeSet<String>`) must never
    //    poison `lettered_clean_case_b_left` for a subsequent forbidden `channel A` occurrence.
    assert_eq!(
        validate_public_neutrality_with_policy(
            "channel: BTreeSet<String>\nchannel A",
            &lettered_policy
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 3. Cross-view `HygieneViewCache` reduces redundant probes on HTML/Markdown views while
    //    still catching markers exposed only after HTML or Markdown stripping.
    let mut term_policy = TextHygienePolicy::default();
    term_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt").map_err(|e| e.to_string())?);
    assert_eq!(
        validate_public_neutrality_with_policy("cob<span></span>alt", &term_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("cob**alt**", &term_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let clean_html_md = "<b>AlphaBeta</b> **GammaDelta** ".repeat(40);
    let (_, probes_multi_view) =
        validate_public_neutrality_with_policy_stats(&clean_html_md, &term_policy, None)
            .map_err(|(e, _, _)| e)?;
    assert!(probes_multi_view > 0);

    // 4. Single-char run window cache keys distinguish pre-ordinal and numbered-follower masks,
    //    and pre-ordinal detection requires a real term separator directly before the run.
    let mut numbered_policy = TextHygienePolicy::default();
    numbered_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch").map_err(|e| e.to_string())?, 1);
    numbered_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"rune").map_err(|e| e.to_string())?, 1);
    for rejected in [
        "r u n e foo; first r u n e",
        "e p o c h foo; e p o c h no 1",
        "e p o c h foo; e p o c h 1 bar",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(rejected, &numbered_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "single-char window cache must not conflate clean and numbered-follower `{rejected}`"
        );
    }
    assert_eq!(
        validate_public_neutrality_with_policy("first$e p o c h", &numbered_policy),
        Ok(()),
        "non-separator before single-char run must not trigger pre-ordinal match"
    );
    Ok(())
}

#[test]
fn repetitive_large_camel_case_corpus_passes_under_production_policy() -> Result<(), String> {
    assert_large_corpus_cache_sanity();
    // Fast sanity guard on HTML stripping before allocating the 4 MiB corpus, so broken
    // markup predicates fail immediately instead of scanning 4 MiB quadratically.
    let (stripped_tag, tag_changed, _, _) = strip_html_markup_with_meta("<b>ok</b>")?;
    assert_eq!(stripped_tag, "ok");
    assert!(tag_changed);

    // Fast unit check of the repetitive camelCase unit under the production policy (the full
    // exact 4 MiB - 64 B corpus runs in `xtask/tests/governance.rs`).
    let unit = "XqZvJkWpYbQhFm ";
    assert_eq!(unit.len(), 15);
    let compact_corpus = unit.repeat(64);
    let prod_policy = pinned_baseline_policy()?;
    assert_eq!(
        validate_public_neutrality_with_policy(&compact_corpus, &prod_policy),
        Ok(())
    );
    Ok(())
}

#[test]
fn plaintext_rules_match_hashed_parity_and_share_work_budget() -> Result<(), String> {
    // 1. Plaintext `numbered_prefix` parity with `numbered_prefix_sha256`, including all
    //    Rust lifetime-interposition forms and fail-closed `LifetimeTraversal::Exhausted`.
    let plain_lot = parse_text_hygiene_rules("numbered_prefix = lot:1\n")?;
    let hashed_lot = parse_text_hygiene_rules(&format!(
        "numbered_prefix_sha256 = {}:1\n",
        try_sha256_hex(b"lot").map_err(|e| e.to_string())?
    ))?;
    for bad in [
        "lot<'a>1",
        "lot<'a> 1",
        "lot::<'a>1",
        "lot: &'a 1",
        "lot 'a 1",
        "lot<'a, 'b>1",
        "lot<'a_b_c_d_e_f_g_h_i_j>1",
        "lot<'a, 'b, 'c, 'd, 'e, 'f, 'g, 'h, 'i>1",
        "lot<'a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s_t_u_v_w_x_y_z_0_1_2_3_4_5_6>1",
        "l o t 1",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &plain_lot),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected plaintext numbered_prefix rejection for `{bad}`"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &hashed_lot),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected hashed numbered_prefix rejection for `{bad}`"
        );
    }
    for good in ["lot<'a>config", "lot: &'a str", "lot<'a, 'b>helper"] {
        assert_eq!(
            validate_public_neutrality_with_policy(good, &plain_lot),
            Ok(()),
            "expected plaintext numbered_prefix benign control `{good}` to pass"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(good, &hashed_lot),
            Ok(()),
            "expected hashed numbered_prefix benign control `{good}` to pass"
        );
    }

    // 2. Plaintext `term` parity with `term_sha256` across plurals, leetspeak, single-char
    //    runs, and 2-segment terms while keeping negative controls clean.
    let plain_bramble = parse_text_hygiene_rules("term = bramble\n")?;
    let hashed_bramble = parse_text_hygiene_rules(&format!(
        "term_sha256 = {}\n",
        try_sha256_hex(b"bramble").map_err(|e| e.to_string())?
    ))?;
    for bad in [
        "bramble",
        "brambles",
        "Brambles",
        "BRAMBLES",
        "br4mble",
        "b r a m b l e",
        "myBramble",
        "FOOBramble",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &plain_bramble),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected plaintext term rejection for `{bad}`"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &hashed_bramble),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected hashed term rejection for `{bad}`"
        );
    }
    for good in ["mybramble", "brambleus", "FOOBRAMBLE"] {
        assert_eq!(
            validate_public_neutrality_with_policy(good, &plain_bramble),
            Ok(()),
            "expected plaintext term benign control `{good}` to pass"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(good, &hashed_bramble),
            Ok(()),
            "expected hashed term benign control `{good}` to pass"
        );
    }

    let plain_quux = parse_text_hygiene_rules("term = quux-agent\n")?;
    let hashed_quux = parse_text_hygiene_rules(&format!(
        "term_sha256 = {}\n",
        try_sha256_hex(b"quux agent").map_err(|e| e.to_string())?
    ))?;
    for bad in ["quux-agent", "quux-agents", "quux-4gent", "myQuuxAgent"] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &plain_quux),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected plaintext 2-seg term rejection for `{bad}`"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &hashed_quux),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected hashed 2-seg term rejection for `{bad}`"
        );
    }
    for good in ["quuxagent", "myQuuxagent", "quux-agency"] {
        assert_eq!(
            validate_public_neutrality_with_policy(good, &plain_quux),
            Ok(()),
            "expected plaintext 2-seg benign control `{good}` to pass"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(good, &hashed_quux),
            Ok(()),
            "expected hashed 2-seg benign control `{good}` to pass"
        );
    }

    // 3. Parser hardening & baseline enforcement: reject separator-only rules, retain
    //    strictest `min_digits` across duplicate lines, and enforce canonical baseline parity.
    assert_eq!(
        parse_text_hygiene_rules("term = ---\n"),
        Err("invalid-hygiene-rules".to_owned())
    );
    assert_eq!(
        parse_text_hygiene_rules("numbered_prefix = \u{200B}:1\n"),
        Err("invalid-hygiene-rules".to_owned())
    );
    let dup_hashed = parse_text_hygiene_rules(&format!(
        "numbered_prefix_sha256 = {h}:1\nnumbered_prefix_sha256 = {h}:4\n",
        h = try_sha256_hex(b"lot").map_err(|e| e.to_string())?
    ))?;
    assert_eq!(
        dup_hashed
            .numbered_prefix_sha256
            .get(&try_sha256_hex(b"lot").map_err(|e| e.to_string())?),
        Some(&1)
    );
    let dup_plain = parse_text_hygiene_rules("numbered_prefix = lot:1\nnumbered_prefix = lot:4\n")?;
    assert_eq!(
        validate_public_neutrality_with_policy("lot1", &dup_plain),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(hashed_quux.enforces_baseline(&plain_quux), Ok(()));
    let three_seg_base = parse_text_hygiene_rules("term = alpha beta gamma\n")?;
    let three_seg_dash = parse_text_hygiene_rules("term = alpha-beta-gamma\n")?;
    let three_seg_hashed_only = parse_text_hygiene_rules(&format!(
        "term_sha256 = {}\n",
        try_sha256_hex(b"alpha beta gamma").map_err(|e| e.to_string())?
    ))?;
    assert_eq!(three_seg_dash.enforces_baseline(&three_seg_base), Ok(()));
    assert_eq!(
        three_seg_hashed_only.enforces_baseline(&three_seg_base),
        Err("hygiene-rules-weakened".to_owned())
    );

    // 4. Shared `HashMemo` work accounting: scaling plaintext rule count 500x keeps
    //    scan hash work O(1) in rule count, and tight limits fail closed across all
    //    plaintext rule families (1-seg, 3-seg, numbered_prefix, and forbidden_domain).
    let sample = "steady neutral sentence with camelCaseToken and plain identifiers";
    let one_rule = TextHygienePolicy {
        forbidden_terms: vec!["markerterm0".to_owned()],
        numbered_prefixes: vec![("markerpfx0".to_owned(), 2)],
        ..TextHygienePolicy::default()
    };
    let single_rule_ops =
        validate_public_neutrality_with_policy_counted(sample, &one_rule).map_err(|(e, _)| e)?;
    assert!(
        single_rule_ops > 0,
        "expected non-zero hash ops for baseline"
    );
    let mut many_rules = TextHygienePolicy::default();
    for idx in 0..500usize {
        many_rules.forbidden_terms.push(format!("markerterm{idx}"));
        many_rules
            .numbered_prefixes
            .push((format!("markerpfx{idx}"), 2));
    }
    let many_rules_ops =
        validate_public_neutrality_with_policy_counted(sample, &many_rules).map_err(|(e, _)| e)?;
    assert_eq!(
        many_rules_ops, single_rule_ops,
        "plaintext rules folded into hash tables must not multiply hash ops by rule count"
    );

    for (label, policy, text) in [
        ("plain-1seg", &plain_bramble, "alpha beta gamma delta"),
        ("plain-3seg", &three_seg_base, "one two three four five"),
        ("plain-numbered", &plain_lot, "alpha1 beta2 gamma3 delta4"),
    ] {
        let res = validate_public_neutrality_with_policy_and_limit(text, policy, Some(1));
        assert_eq!(
            res.map_err(|(e, _)| e),
            Err("hygiene-work-budget-exceeded: hash-ops".to_owned()),
            "expected fail-closed hash-ops budget error for `{label}`"
        );
    }

    // Domain rules and multi-segment length buckets also charge cumulative probe budget.
    let mut many_domains = TextHygienePolicy::default();
    for idx in 0..40usize {
        many_domains
            .forbidden_domains
            .insert(format!("corp{idx}.example.invalid"));
    }
    assert_eq!(
        validate_public_neutrality_with_policy_and_limit(
            "https://public.example.org/docs",
            &many_domains,
            Some(1)
        )
        .map_err(|(e, _)| e),
        Err("hygiene-work-budget-exceeded: probes".to_owned())
    );

    let domain_only = parse_text_hygiene_rules("forbidden_domain = corp.example.invalid\n")?;
    let repeated_non_boundary = "xcorp.example.invalid ".repeat(25);
    assert_eq!(
        validate_public_neutrality_with_policy_and_limit(
            &repeated_non_boundary,
            &domain_only,
            Some(1)
        )
        .map_err(|(e, _)| e),
        Err("hygiene-work-budget-exceeded: probes".to_owned())
    );

    let mut many_multi_seg_lengths = TextHygienePolicy::default();
    for seg_len in 3..=MAX_CANONICAL_TERM_SEGMENTS {
        let words: Vec<String> = (0..seg_len).map(|i| format!("w{i}")).collect();
        many_multi_seg_lengths.forbidden_terms.push(words.join(" "));
    }
    assert_eq!(
        validate_public_neutrality_with_policy_and_limit(
            "short text",
            &many_multi_seg_lengths,
            Some(1)
        )
        .map_err(|(e, _)| e),
        Err("hygiene-work-budget-exceeded: probes".to_owned())
    );
    // Empty text has no tokens and must short-circuit before charging multi-segment probes.
    assert_eq!(
        validate_public_neutrality_with_policy_and_limit("", &many_multi_seg_lengths, Some(1)),
        Ok(0)
    );
    Ok(())
}

#[test]
fn enforces_baseline_checks_hashed_numbered_prefix_digit_bounds() -> Result<(), String> {
    let digest = try_sha256_hex(b"lot").map_err(|e| e.to_string())?;
    let mut baseline = TextHygienePolicy::default();
    baseline.numbered_prefix_sha256.insert(digest.clone(), 2);

    // Exact equal digit floor satisfies the baseline.
    let mut equal_candidate = TextHygienePolicy::default();
    equal_candidate
        .numbered_prefix_sha256
        .insert(digest.clone(), 2);
    assert_eq!(equal_candidate.enforces_baseline(&baseline), Ok(()));

    // Stricter (lower) digit floor also satisfies the baseline.
    let mut stricter_candidate = TextHygienePolicy::default();
    stricter_candidate
        .numbered_prefix_sha256
        .insert(digest.clone(), 1);
    assert_eq!(stricter_candidate.enforces_baseline(&baseline), Ok(()));

    // Looser (higher) digit floor weakens the baseline and fails closed.
    let mut looser_candidate = TextHygienePolicy::default();
    looser_candidate.numbered_prefix_sha256.insert(digest, 3);
    assert_eq!(
        looser_candidate.enforces_baseline(&baseline),
        Err("hygiene-rules-weakened".to_owned())
    );

    // Dropping the hashed numbered prefix fails closed.
    let missing_candidate = TextHygienePolicy::default();
    assert_eq!(
        missing_candidate.enforces_baseline(&baseline),
        Err("hygiene-rules-weakened".to_owned())
    );
    Ok(())
}

#[test]
fn digit_bounded_alpha_runs_catch_mixed_alnum_compounds()
-> Result<(), munio_crypto::digest::DigestError> {
    let hashes = HashSet::from([try_sha256_bytes(b"cobalt")?, try_sha256_bytes(b"abc")?]);
    let mut memo = HashMemo::new();

    // Direct helper short-circuits when no ASCII digit is present.
    assert!(!matches_digit_bounded_alpha_runs(
        "cobalt", &hashes, &mut memo
    ));
    assert!(!matches_digit_bounded_alpha_runs(
        "mycobaltword",
        &hashes,
        &mut memo
    ));
    // Minimum run length (3 bytes) and version-letter stripping boundaries.
    assert!(!matches_digit_bounded_alpha_runs(
        "co12", &hashes, &mut memo
    ));
    assert!(!matches_digit_bounded_alpha_runs(
        "abv2", &hashes, &mut memo
    ));
    assert!(matches_digit_bounded_alpha_runs("abc2", &hashes, &mut memo));
    assert!(matches_digit_bounded_alpha_runs(
        "abcv2", &hashes, &mut memo
    ));
    assert!(matches_digit_bounded_alpha_runs(
        "cobalt42helper",
        &hashes,
        &mut memo
    ));
    assert!(matches_digit_bounded_alpha_runs(
        "cobaltv2helper",
        &hashes,
        &mut memo
    ));
    assert!(matches_digit_bounded_alpha_runs(
        "prefix2cobalt3suffix",
        &hashes,
        &mut memo
    ));
    // Trailing `v` not followed by a digit is not stripped as a version suffix.
    assert!(!matches_digit_bounded_alpha_runs(
        "2cobaltv", &hashes, &mut memo
    ));

    // End-to-end validation catches digit-bounded lowercase and leetspeak compounds while
    // keeping digit-free ordinary compounds accepted.
    let mut policy = TextHygienePolicy::default();
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    for bad in [
        "cobalt42helper",
        "prefix2cobalt3suffix",
        "cobaltv2helper",
        "c0balt88helper",
        "myCobalt42helper",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "digit-bounded compound `{bad}` must be rejected"
        );
    }
    for clean in ["mycobaltword", "garden42helper", "ab12cd34"] {
        assert_eq!(
            validate_public_neutrality_with_policy(clean, &policy),
            Ok(()),
            "benign control `{clean}` must pass"
        );
    }
    Ok(())
}

#[test]
fn lettered_prefixes_catch_backslash_and_letter_digit_qualifiers()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut policy = TextHygienePolicy::default();
    policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);

    // Direct helper checks for single-letter-with-optional-digits operands.
    assert!(is_single_letter_with_optional_digits("a"));
    assert!(is_single_letter_with_optional_digits("a1"));
    assert!(is_single_letter_with_optional_digits("b23"));
    assert!(!is_single_letter_with_optional_digits(""));
    assert!(!is_single_letter_with_optional_digits("1a"));
    assert!(!is_single_letter_with_optional_digits("ab"));
    assert!(!is_single_letter_with_optional_digits("a1b"));

    // Backslash separators and `<letter><digits>` qualifiers fail closed.
    for bad in [
        r"channel\a",
        r"channel\A",
        r"channel\A1",
        r"channel\N",
        r"channel\\n",
        r"channel = \\n",
        r#"channel = ["   "]\N"#,
        r#"channel = ["   "]\a"#,
        r#"channel = ["   "]\n1"#,
        r"channel\u",
        "channel A1",
        "channel-a1",
        "channel_b2",
        "channel/A1",
        "channelA1",
        "channela1",
        "channelB2",
        "channelS1",
        "myChannelA1",
        "myChannelA1Helper",
        "channel A1Helper",
        "channel U8",
        "channel I32",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "lettered prefix bypass `{bad}` must be rejected"
        );
    }

    // Legitimate string escapes, Rust numeric primitive types, and ordinary plural/word-digit
    // identifiers stay accepted.
    for clean in [
        r"channel\n",
        r"channel\r",
        r"channel\t",
        r#"[channel]\n"#,
        r#"channel = ["   "]\n"#,
        r"channel\u{...}",
        r"channel\u{0020}",
        r"channel\x20",
        "channel: u8",
        "channel: &'a [u8]",
        "channel: i32",
        "channel: f64",
        "channels1",
        "CHANNELS1",
        "channelid1",
        "channelalpha1",
        "channel1",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(clean, &policy),
            Ok(()),
            "benign control `{clean}` must pass"
        );
    }
    Ok(())
}

#[test]
fn candidate_byte_budget_memo_byte_cap_and_term_ceilings_fail_closed() -> Result<(), String> {
    assert_eq!(MAX_HASH_MEMO_BYTES, 2 * 1024 * 1024);
    assert_eq!(MAX_CANDIDATE_BYTES_PER_PROBE, 64);
    assert_eq!(MAX_CANDIDATE_BYTES_HARD_CAP, MAX_HYGIENE_FILE_BYTES * 64);
    assert_eq!(
        max_candidate_bytes_for_probes(10),
        10 * MAX_CANDIDATE_BYTES_PER_PROBE
    );
    assert_eq!(
        max_candidate_bytes_for_probes(usize::MAX),
        MAX_CANDIDATE_BYTES_HARD_CAP
    );

    // 1. Plaintext `term` and `numbered_prefix` byte and segment ceilings in parser and
    //    programmatic policy validation.
    let exact_bytes_term = "a".repeat(MAX_CANONICAL_TERM_BYTES);
    let over_bytes_term = "a".repeat(MAX_CANONICAL_TERM_BYTES + 1);
    let exact_segs_term = (0..MAX_CANONICAL_TERM_SEGMENTS)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let over_segs_term = (0..=MAX_CANONICAL_TERM_SEGMENTS)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(parse_text_hygiene_rules(&format!("term = {exact_bytes_term}\n")).is_ok());
    assert_eq!(
        parse_text_hygiene_rules(&format!("term = {over_bytes_term}\n")),
        Err("invalid-hygiene-rules".to_owned())
    );
    assert!(parse_text_hygiene_rules(&format!("term = {exact_segs_term}\n")).is_ok());
    assert_eq!(
        parse_text_hygiene_rules(&format!("term = {over_segs_term}\n")),
        Err("invalid-hygiene-rules".to_owned())
    );
    assert!(parse_text_hygiene_rules(&format!("numbered_prefix = {exact_bytes_term}:2\n")).is_ok());
    assert_eq!(
        parse_text_hygiene_rules(&format!("numbered_prefix = {over_bytes_term}:2\n")),
        Err("invalid-hygiene-rules".to_owned())
    );

    let programmatic_over_bytes = TextHygienePolicy {
        forbidden_terms: vec![over_bytes_term.clone()],
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_public_neutrality_with_policy("neutral input", &programmatic_over_bytes),
        Err("invalid-hygiene-rules".to_owned())
    );
    let programmatic_over_segs = TextHygienePolicy {
        forbidden_terms: vec![over_segs_term],
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_public_neutrality_with_policy("neutral input", &programmatic_over_segs),
        Err("invalid-hygiene-rules".to_owned())
    );
    let programmatic_over_prefix = TextHygienePolicy {
        numbered_prefixes: vec![(over_bytes_term, 2)],
        ..TextHygienePolicy::default()
    };
    assert_eq!(
        validate_public_neutrality_with_policy("neutral input", &programmatic_over_prefix),
        Err("invalid-hygiene-rules".to_owned())
    );

    // 2. HashMemo retained cache byte cap keeps `cache_bytes <= max_cache_bytes` even while
    //    `cache.len() < max_entries`, and cache hits still charge `candidate_bytes` before lookup.
    let mut byte_capped = HashMemo::with_byte_limits(16, 12, 16, 40);
    assert!(byte_capped.lookup_or_hash("aaaaaa").is_some()); // 6 bytes -> cached (6/12)
    assert!(byte_capped.lookup_or_hash("bbbbbb").is_some()); // 6 bytes -> cached (12/12)
    assert!(byte_capped.lookup_or_hash("cccccc").is_some()); // 6 bytes -> not cached (12/12)
    assert_eq!(byte_capped.cache.len(), 2);
    assert_eq!(byte_capped.cache_bytes, 12);
    assert_eq!(byte_capped.candidate_bytes, 18);
    // Repeated cache hits still accumulate candidate bytes and fail closed once exhausted.
    assert!(byte_capped.lookup_or_hash("aaaaaa").is_some()); // 24
    assert!(byte_capped.lookup_or_hash("aaaaaa").is_some()); // 30
    assert!(byte_capped.lookup_or_hash("aaaaaa").is_some()); // 36
    assert_eq!(byte_capped.hits, 3);
    assert!(byte_capped.lookup_or_hash("aaaaaa").is_none()); // 36 + 6 = 42 > 40 -> rejected pre-lookup
    assert_eq!(byte_capped.hits, 3);
    assert_eq!(
        byte_capped.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: candidate-bytes")
    );
    // Subsequent charge after budget exhaustion remains sticky and does not mutate counters.
    assert!(!byte_capped.charge_candidate_bytes(1));
    assert_eq!(byte_capped.candidate_bytes, 36);

    // 3. Multi-segment window scanning skips impossible-length windows beyond suffix slack
    //    without copying or hashing them (charging only a single probe), fails closed on
    //    candidate-byte exhaustion for within-slack windows before computing any SHA-256 digest,
    //    and still matches exact `max_term_bytes + MAX_MULTI_SEGMENT_SUFFIX_SLACK_BYTES`.
    let huge_a = "x".repeat(256);
    let huge_text = format!("{huge_a} beta gamma");
    let huge_norm = normalize_decoded_for_hygiene_with_case(&huge_text);
    let huge_tokens = extract_word_tokens(&huge_norm.text);
    let huge_segs =
        precompute_token_case_segments(&huge_tokens, &huge_norm.text, &huge_norm.byte_case);
    let mut multi_map: BTreeMap<usize, (HashSet<[u8; 32]>, usize)> = BTreeMap::new();
    multi_map.insert(
        3,
        (
            HashSet::from([try_sha256_bytes(b"alpha beta gamma").map_err(|e| e.to_string())?]),
            "alpha beta gamma".len(),
        ),
    );
    // Oversized 267-byte window is skipped before hashing or charging candidate bytes.
    let mut slack_memo = HashMemo::with_byte_limits(16, 1024, 16, 4096);
    assert!(!contains_multi_segment_hashed_terms(
        &huge_tokens,
        &huge_segs,
        &huge_norm.text,
        &multi_map,
        &mut slack_memo,
    ));
    assert_eq!(slack_memo.hash_ops, 0);
    assert_eq!(slack_memo.candidate_bytes, 0);
    assert_eq!(slack_memo.total_probes(), 2);
    assert_eq!(slack_memo.budget_error(), None);

    // Repeated oversized windows still exhaust the probe budget cleanly.
    let mut probe_tight = HashMemo::with_limits(16, 1); // max_probes = 4
    let many_huge = [huge_a.as_str(); 6].join(" ");
    let many_huge_norm = normalize_decoded_for_hygiene_with_case(&many_huge);
    let many_huge_tokens = extract_word_tokens(&many_huge_norm.text);
    let many_huge_segs = precompute_token_case_segments(
        &many_huge_tokens,
        &many_huge_norm.text,
        &many_huge_norm.byte_case,
    );
    assert!(!contains_multi_segment_hashed_terms(
        &many_huge_tokens,
        &many_huge_segs,
        &many_huge_norm.text,
        &multi_map,
        &mut probe_tight,
    ));
    assert_eq!(
        probe_tight.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: probes")
    );

    // Within-slack 18-byte window fails closed on candidate-bytes before computing any SHA-256 digest.
    let slack_text = "alpha beta gammaes";
    let slack_norm = normalize_decoded_for_hygiene_with_case(slack_text);
    let slack_tokens = extract_word_tokens(&slack_norm.text);
    let slack_segs =
        precompute_token_case_segments(&slack_tokens, &slack_norm.text, &slack_norm.byte_case);
    let mut tight_bytes_memo = HashMemo::with_byte_limits(16, 1024, 16, 10);
    assert!(!contains_multi_segment_hashed_terms(
        &slack_tokens,
        &slack_segs,
        &slack_norm.text,
        &multi_map,
        &mut tight_bytes_memo,
    ));
    assert_eq!(tight_bytes_memo.hash_ops, 0);
    assert_eq!(
        tight_bytes_memo.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: candidate-bytes")
    );

    // Exact slack boundary (`"alpha beta gamma"` + `"es"` = +2 bytes) still matches.
    let three_seg_policy = parse_text_hygiene_rules("term = alpha beta gamma\n")?;
    let exact_slack_hit = "alpha beta gammaes";
    assert_eq!(
        exact_slack_hit.len(),
        "alpha beta gamma".len() + MAX_MULTI_SEGMENT_SUFFIX_SLACK_BYTES
    );
    assert_eq!(
        validate_public_neutrality_with_policy(exact_slack_hit, &three_seg_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 4. Shared candidate-byte budget accumulates across raw, HTML-stripped, and Markdown-stripped views.
    let shared_policy = parse_text_hygiene_rules("term = cobalt\nterm = alpha beta gamma\n")?;
    let mut shared_memo = HashMemo::with_byte_limits(64, 4096, 64, 160);
    let mut ratio_budget = RatioWorkBudget::for_normalized_len(128);
    let raw_norm = normalize_decoded_for_hygiene_with_case("<span>steady</span> **neutral** token");
    assert_eq!(
        validate_normalized_public_neutrality(
            &raw_norm,
            &shared_policy,
            &mut shared_memo,
            &mut ratio_budget
        ),
        Ok(())
    );
    let after_raw = shared_memo.candidate_bytes;
    assert!(after_raw > 0);
    let (html_stripped, html_changed) = strip_html_markup("<span>steady</span> **neutral** token")?;
    assert!(html_changed);
    let html_norm = normalize_decoded_for_hygiene_with_case(&html_stripped);
    assert_eq!(
        validate_normalized_public_neutrality(
            &html_norm,
            &shared_policy,
            &mut shared_memo,
            &mut ratio_budget
        ),
        Ok(())
    );
    assert!(shared_memo.candidate_bytes > after_raw);
    let (md_stripped, md_changed) = strip_markdown_formatting(&html_stripped);
    assert!(md_changed);
    let md_norm = normalize_decoded_for_hygiene_with_case(&md_stripped);
    let third_view_res = validate_normalized_public_neutrality(
        &md_norm,
        &shared_policy,
        &mut shared_memo,
        &mut ratio_budget,
    );
    assert_eq!(
        third_view_res,
        Err("hygiene-work-budget-exceeded: candidate-bytes".to_owned())
    );
    Ok(())
}

#[test]
fn uppercase_hex_and_alternating_letter_digit_fixtures_stay_within_budget() -> Result<(), String> {
    assert_large_corpus_cache_sanity();
    assert_eq!(MAX_INTERNAL_BIGRAM_SEGMENTS, 4);
    assert_eq!(MAX_COLLAPSED_LEET_SEGMENTS, 3);

    let pinned_policy = pinned_baseline_policy()?;

    // 1. All-uppercase hex digests (64-char SHA-256, 128-char SHA-512, 0X-prefixed, and >=64 KiB
    //    multi-digest fixture) match lowercase hex parity with zero case-segment fan-out.
    let upper_sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
    let lower_sha256 = upper_sha256.to_ascii_lowercase();
    let upper_norm = normalize_decoded_for_hygiene_with_case(upper_sha256);
    let upper_tokens = extract_word_tokens(&upper_norm.text);
    assert!(
        precompute_token_case_segments(&upper_tokens, &upper_norm.text, &upper_norm.byte_case)[0]
            .is_empty(),
        "single-case uppercase hex digest must not synthesize camelCase segments"
    );
    let upper_ops = validate_public_neutrality_with_policy_counted(upper_sha256, &pinned_policy)
        .map_err(|(e, _)| e)?;
    let lower_ops = validate_public_neutrality_with_policy_counted(&lower_sha256, &pinned_policy)
        .map_err(|(e, _)| e)?;
    assert_eq!(
        upper_ops, lower_ops,
        "uppercase and lowercase hex digests must consume identical hash operations"
    );

    // Deterministic compact uppercase hex fixture tested both directly (stdin path) and via
    // repository tree scan (the full >=64 KiB hex, alternating-digit, short-leet, and
    // alternating-alpha scale corpora run in parallel inside `xtask/tests/governance.rs`).
    let hex_digits = b"0123456789ABCDEF";
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_from = |alphabet: &[u8]| -> char {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        alphabet[(state as usize) % alphabet.len()] as char
    };
    let mut hex_sample = String::with_capacity(1_024);
    for _ in 0..4 {
        hex_sample.push_str("0X");
        for _ in 0..64 {
            hex_sample.push(next_from(hex_digits));
        }
        hex_sample.push(' ');
        for _ in 0..128 {
            hex_sample.push(next_from(hex_digits));
        }
        hex_sample.push('\n');
    }
    assert_eq!(
        validate_public_neutrality_with_policy(&hex_sample, &pinned_policy),
        Ok(()),
        "uppercase hex sample must stay within hygiene work budget on stdin path"
    );
    let guard = create_private_temp_dir("munio-hygiene-upper-hex")?;
    let hex_fixture = guard.0.join("digests.txt");
    fs::write(&hex_fixture, &hex_sample).map_err(|e| e.to_string())?;
    assert_eq!(
        scan_tree_for_internal_endpoints(&guard.0, &pinned_policy),
        Ok(()),
        "uppercase hex sample must stay within hygiene work budget on repo scan path"
    );

    // 3. Adversarial controls: real forbidden markers in uppercase, leetspeak, digit-bounded
    //    uppercase, camelCase, and multi-segment compounds remain strictly rejected.
    let mut ctrl_policy = TextHygienePolicy::default();
    ctrl_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt").map_err(|e| e.to_string())?);
    ctrl_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"channels").map_err(|e| e.to_string())?);
    ctrl_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"alpha beta").map_err(|e| e.to_string())?);
    ctrl_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch").map_err(|e| e.to_string())?, 1);
    for bad in [
        "C0BA17",
        "MY_C0BA17",
        "CH4NN3LS",
        "V2COBALT",
        "FOO2COBALT3BAR",
        "FOOC0balt",
        "myAlPh4BeTa",
        "myAlPh4 B3TaHelper",
        "myCoBaLtHelper",
        "EPOCH1",
    ] {
        assert!(
            validate_public_neutrality_with_policy(bad, &ctrl_policy).is_err(),
            "adversarial control `{bad}` must remain rejected"
        );
    }
    Ok(())
}

#[test]
fn collapsed_leet_and_bigram_boundary_guards() -> Result<(), munio_crypto::digest::DigestError> {
    // 1. HashMemo::charge_candidate_bytes exact capacity boundary (`>` vs `>=`).
    let mut memo = HashMemo::with_byte_limits(16, 1024, 64, 128);
    let cap = memo.max_candidate_bytes;
    assert!(
        memo.charge_candidate_bytes(cap),
        "exact max_candidate_bytes charge must succeed"
    );
    assert!(
        !memo.charge_candidate_bytes(1),
        "exceeding max_candidate_bytes by 1 must fail closed"
    );

    // 2. collect_boundary_left_suffixes & collect_boundary_right_prefixes:
    //    exact MAX_COLLAPSED_LEET_SEGMENTS (3) boundary for digit-bearing vs pure-alpha spans.
    let alpha5 = "aabbccddee";
    let alpha5_segs = [
        (&alpha5[0..2], 0usize, 2usize),
        (&alpha5[2..4], 2usize, 4usize),
        (&alpha5[4..6], 4usize, 6usize),
        (&alpha5[6..8], 6usize, 8usize),
        (&alpha5[8..10], 8usize, 10usize),
    ];
    assert_eq!(
        collect_boundary_left_suffixes(alpha5, alpha5.len(), &alpha5_segs, alpha5),
        vec!["ee", "ddee", "ccddee", "bbccddee", "aabbccddee"],
        "pure-alpha 4-segment left suffix must be retained beyond MAX_COLLAPSED_LEET_SEGMENTS"
    );
    assert_eq!(
        collect_boundary_right_prefixes(alpha5, 0, &alpha5_segs, alpha5),
        vec!["aa", "aabb", "aabbcc", "aabbccdd", "aabbccddee"],
        "pure-alpha 4-segment right prefix must be retained beyond MAX_COLLAPSED_LEET_SEGMENTS"
    );

    let left_leet5 = "zzaab1ccdd";
    let left_leet5_segs = [
        (&left_leet5[0..2], 0usize, 2usize),
        (&left_leet5[2..4], 2usize, 4usize),
        (&left_leet5[4..6], 4usize, 6usize),
        (&left_leet5[6..8], 6usize, 8usize),
        (&left_leet5[8..10], 8usize, 10usize),
    ];
    assert_eq!(
        collect_boundary_left_suffixes(left_leet5, left_leet5.len(), &left_leet5_segs, left_leet5),
        vec!["dd", "ccdd", "b1ccdd", left_leet5],
        "digit-bearing left suffix must stop strictly after MAX_COLLAPSED_LEET_SEGMENTS (3)"
    );

    let right_leet5 = "aabbc1ddzz";
    let right_leet5_segs = [
        (&right_leet5[0..2], 0usize, 2usize),
        (&right_leet5[2..4], 2usize, 4usize),
        (&right_leet5[4..6], 4usize, 6usize),
        (&right_leet5[6..8], 6usize, 8usize),
        (&right_leet5[8..10], 8usize, 10usize),
    ];
    assert_eq!(
        collect_boundary_right_prefixes(right_leet5, 0, &right_leet5_segs, right_leet5),
        vec!["aa", "aabb", "aabbc1", right_leet5],
        "digit-bearing right prefix must stop strictly after MAX_COLLAPSED_LEET_SEGMENTS (3)"
    );

    // 3. bigram_allows_leet_or_affix exact truth table + end-to-end bigram boundaries.
    assert!(bigram_allows_leet_or_affix("abc", "d1e"));
    assert!(bigram_allows_leet_or_affix("a1b", "def"));
    assert!(bigram_allows_leet_or_affix("abc", "def"));
    assert!(!bigram_allows_leet_or_affix("ab", "def"));
    assert!(!bigram_allows_leet_or_affix("abc", "de"));
    assert!(!bigram_allows_leet_or_affix("a1b", "c2d"));

    let mut bigram_policy = TextHygienePolicy::default();
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"fox bar")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"fo bar")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"fox ba")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"aa bbccdd")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"a1 bbcc")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"c1 ddeeff")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"fox barquz")?);
    bigram_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"aib c2d")?);

    // 2-segment adjacent leet bigram (`s0.len() >= 3 && s1.len() >= 3`).
    assert_eq!(
        validate_public_neutrality_with_policy("F0xB4r", &bigram_policy),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "3+3 adjacent leet segments must match via lookup_bigram_hashed_term"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("F0B4r", &bigram_policy),
        Ok(()),
        "2+3 adjacent leet segments must not leet-fold the 2-byte side"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("F0xB4", &bigram_policy),
        Ok(()),
        "3+2 adjacent leet segments must not leet-fold the 2-byte side"
    );

    // 3/4-segment internal bigram boundaries (`seg_span`, `span_is_alpha`, `MAX_COLLAPSED_LEET_SEGMENTS`).
    assert_eq!(
        validate_public_neutrality_with_policy("ZzAaBbCcDd", &bigram_policy),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "4-segment pure-alpha internal bigram starting at segment 1 must match"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("A1BbCc", &bigram_policy),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "3-segment digit-bearing internal bigram with 2-byte left side must match directly"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("C1DdEeFf", &bigram_policy),
        Ok(()),
        "4-segment digit-bearing internal bigram with 2-byte left side must stay skipped"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("F0xB4rQuz", &bigram_policy),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "alpha-rich 3-segment leet bigram must match"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreF0x B4rQuzSuf", &bigram_policy),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "cross-token alpha-rich leet bigram must match"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreA1b C2dSuf", &bigram_policy),
        Ok(()),
        "cross-token non-alpha-rich leet bigram must not leet-fold"
    );

    // 4. Lettered prefix 3-segment vs 4-segment digit-bearing span cap (prefixed so only the
    //    segment loop can match, not the whole-token check).
    let mut lettered_policy = TextHygienePolicy::default();
    lettered_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"axibycz")?);
    lettered_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"axibyczdw")?);
    assert_eq!(
        validate_public_neutrality_with_policy("PreAx1ByCzA", &lettered_policy),
        Err("forbidden-public-neutrality-marker".to_owned()),
        "3-segment digit-bearing lettered prefix span must match"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreAx1ByCzDwA", &lettered_policy),
        Ok(()),
        "4-segment digit-bearing lettered prefix span must stay excluded"
    );

    // 5. Numbered prefix 3-segment vs 4-segment concatenated & separate-operand boundaries
    //    (prefixed so only the segment loop can match, not the whole-token check).
    let mut numbered_policy = TextHygienePolicy::default();
    numbered_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"axibycz")?, 1);
    numbered_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"axibyczdw")?, 1);
    numbered_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"aabbccdd")?, 1);
    assert_eq!(
        validate_public_neutrality_with_policy("PreAx1ByCz7", &numbered_policy),
        Err("forbidden-transient-planning-label".to_owned()),
        "3-segment digit-bearing concatenated numbered prefix starting at index 1 must match"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreAx1ByCzDw7", &numbered_policy),
        Ok(()),
        "4-segment digit-bearing concatenated numbered prefix must stay excluded"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreAx1ByCzTwo", &numbered_policy),
        Err("forbidden-transient-planning-label".to_owned()),
        "3-segment digit-bearing stem before separate operand must match"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreAx1ByCzDwTwo", &numbered_policy),
        Ok(()),
        "4-segment digit-bearing stem before separate operand must stay excluded"
    );
    assert_eq!(
        validate_public_neutrality_with_policy("PreAaBbCcDdTwo", &numbered_policy),
        Err("forbidden-transient-planning-label".to_owned()),
        "4-segment pure-alpha stem before separate operand must still match"
    );

    // 6. Exact MAX_CANONICAL_TERM_BYTES boundary for plaintext forbidden_terms and numbered_prefixes.
    let mut exact_term_policy = TextHygienePolicy::default();
    exact_term_policy
        .forbidden_terms
        .push("a".repeat(MAX_CANONICAL_TERM_BYTES));
    assert_eq!(
        validate_public_neutrality_with_policy("clean text", &exact_term_policy),
        Ok(()),
        "forbidden_term of exact MAX_CANONICAL_TERM_BYTES must be accepted"
    );
    exact_term_policy
        .forbidden_terms
        .push("a".repeat(MAX_CANONICAL_TERM_BYTES + 1));
    assert_eq!(
        validate_public_neutrality_with_policy("clean text", &exact_term_policy),
        Err("invalid-hygiene-rules".to_owned()),
        "forbidden_term exceeding MAX_CANONICAL_TERM_BYTES must fail closed"
    );

    let mut exact_prefix_policy = TextHygienePolicy::default();
    exact_prefix_policy
        .numbered_prefixes
        .push(("b".repeat(MAX_CANONICAL_TERM_BYTES), 1));
    assert_eq!(
        validate_public_neutrality_with_policy("clean text", &exact_prefix_policy),
        Ok(()),
        "numbered_prefix of exact MAX_CANONICAL_TERM_BYTES must be accepted"
    );
    exact_prefix_policy
        .numbered_prefixes
        .push(("b".repeat(MAX_CANONICAL_TERM_BYTES + 1), 1));
    assert_eq!(
        validate_public_neutrality_with_policy("clean text", &exact_prefix_policy),
        Err("invalid-hygiene-rules".to_owned()),
        "numbered_prefix exceeding MAX_CANONICAL_TERM_BYTES must fail closed"
    );
    Ok(())
}

#[test]
fn numbered_prefix_connectors_and_ordinals_reject_hashed_and_plaintext_policies()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut hashed_policy = TextHygienePolicy::default();
    hashed_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    hashed_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"tag")?, 2);

    let mut plaintext_policy = TextHygienePolicy::default();
    plaintext_policy
        .numbered_prefixes
        .push(("epoch".to_owned(), 1));
    plaintext_policy
        .numbered_prefixes
        .push(("tag".to_owned(), 2));

    let connector_and_ordinal_samples = [
        // Connectors (`no`, `nr`, `num`, `number`, `#`, glued, camelCase, lifetime, single-char run).
        "epoch no 1",
        "epoch no. 1",
        "epoch No.1",
        "epoch nr 1",
        "epoch nr. 1",
        "epoch num 1",
        "epoch number 1",
        "epoch #1",
        "epoch no. #1",
        "epoch no1",
        "epoch nr2",
        "epoch num3",
        "epoch number4",
        "epoch no1st",
        "epochNo1",
        "epochNumber1",
        "epochNoFirst",
        "epochNumberOne",
        "epoch<'a> no. 1",
        "epoch no. 1st",
        "epoch number first",
        "e p o c h no. 1",
        "e p o c h number 2",
        "e p o c h no1",
        // Numeric ordinals 1st..9th (post-prefix, pre-prefix, glued, camelCase, single-char run).
        "epoch 1st",
        "epoch 2nd",
        "epoch 3rd",
        "epoch 4th",
        "epoch 5th",
        "epoch 6th",
        "epoch 7th",
        "epoch 8th",
        "epoch 9th",
        "epoch1st",
        "epoch2nd",
        "epoch9th",
        "Epoch1st",
        "1st epoch",
        "2nd epoch",
        "3rd epoch",
        "4th epoch",
        "5th epoch",
        "6th epoch",
        "7th epoch",
        "8th epoch",
        "9th epoch",
        "1st-epoch",
        "1stEpoch",
        "1stepoch",
        "e p o c h 1st",
        "1st e p o c h",
        // Spelled ordinals first..ninth (post-prefix, pre-prefix, camelCase, single-char run).
        "epoch first",
        "epoch second",
        "epoch third",
        "epoch fourth",
        "epoch fifth",
        "epoch sixth",
        "epoch seventh",
        "epoch eighth",
        "epoch ninth",
        "EpochFirst",
        "first epoch",
        "second epoch",
        "third epoch",
        "fourth epoch",
        "fifth epoch",
        "sixth epoch",
        "seventh epoch",
        "eighth epoch",
        "ninth epoch",
        "first_epoch",
        "first-epoch",
        "my-first-epoch",
        "FirstEpoch",
        "MyFirstEpoch",
        "first epochReview",
        "e p o c h first",
        "first e p o c h",
        // Documented prose boundary: `first <prefix> of` is rejected when `<prefix>` is configured.
        "first epoch of the release",
        // Non-method dot/call variants must stay rejected.
        "epochs.first",
        "epochs first()",
        "epochs.second()",
        "epochs.1st()",
        "epochs no. first()",
        // Two-digit prefix (`tag`, min_digits = 2) still rejects 2-digit operands via connectors.
        "tag no. 01",
        "tag number 02",
        "tag #03",
        "tag no04",
        "tag01st",
        "t a g no. 05",
        // Non-initial token (`idx >= 2`) with trailing CamelCase ordinal segment triggers Case B1.
        "alpha betaFirst epoch",
        // CamelCase token with embedded ordinal suffix exercises `has_trailing_numbered_suffix`.
        "alphaEpoch1st",
    ];

    for (label, policy) in [("hashed", &hashed_policy), ("plaintext", &plaintext_policy)] {
        for sample in connector_and_ordinal_samples {
            assert_eq!(
                validate_public_neutrality_with_policy(sample, policy),
                Err("forbidden-transient-planning-label".to_owned()),
                "expected {label} policy to reject `{sample}`"
            );
        }
        // Hyphenated compound modifier (`anchor-first <prefix>`), Rust `.first()` / `.first_mut()`
        // slice method calls, non-separator punctuation, high-entropy predecessor tokens,
        // non-adjacent CamelCase ordinals, non-connector single-char followers, and min_digits=2
        // single-digit ordinals/connectors stay accepted.
        for benign in [
            "anchor-first epoch handling",
            "anchor-first e p o c h note",
            "if let Some(entry) = parsed.epochs.first() { }",
            "if let Some(entry) = parsed.epochs.first_mut() { }",
            "epoch note without number",
            "epoch number summary",
            "first^epoch",
            "epoch no^1",
            "firstAlphaEpoch",
            "e p o c h safe 1",
            "ok aB1cD2eF3gH4+iJ5kL6mN7oP8/qR9sT0uV1wX9zFirst epoch",
            "tag 1st",
            "tag first",
            "first tag",
            "1st tag",
            "tag1st",
            "1sttag",
            "tag no. 1",
            "tag no1",
            "tag no1st",
            "t a g 1st",
            "first t a g",
        ] {
            assert_eq!(
                validate_public_neutrality_with_policy(benign, policy),
                Ok(()),
                "expected {label} policy to accept `{benign}`"
            );
        }
    }

    // Case B1 collapsed segment byte boundary: exact `MAX_COLLAPSED_SEGMENT_BYTES` (24) matches,
    // while 25 bytes is skipped without matching.
    let prefix_24 = "aaaaaaaabbbbbbbbcccccccc";
    let prefix_25 = "aaaaaaaabbbbbbbbccccccccd";
    let mut boundary_policy = TextHygienePolicy::default();
    boundary_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(prefix_24.as_bytes())?, 1);
    boundary_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(prefix_25.as_bytes())?, 1);
    assert_eq!(
        validate_public_neutrality_with_policy(
            "first AaaaaaaaBbbbbbbbCcccccccTail",
            &boundary_policy
        ),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy(
            "first AaaaaaaaBbbbbbbbCcccccccdTail",
            &boundary_policy
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn long_camelcase_token_stays_linear_across_views_and_enforces_probe_budget()
-> Result<(), munio_crypto::digest::DigestError> {
    assert_large_corpus_cache_sanity();
    let policy = synthetic_case_transition_policy()?;
    let short_tok = "Ab".repeat(128);
    let long_tok = "Ab".repeat(1024);

    // Raw, HTML-stripped, and Markdown-stripped views on one long CamelCase token must scale
    // linearly in total probes (O(k), never O(k^2)) and accurately charge per-segment work.
    for (label, short_input, long_input) in [
        ("raw", short_tok.clone(), long_tok.clone()),
        (
            "html",
            format!("<span>{short_tok}</span>"),
            format!("<span>{long_tok}</span>"),
        ),
        (
            "markdown",
            format!("**{short_tok}**"),
            format!("**{long_tok}**"),
        ),
        (
            "leading-ordinal",
            format!("First{short_tok}"),
            format!("First{long_tok}"),
        ),
    ] {
        let short_res = validate_public_neutrality_with_policy_stats(&short_input, &policy, None);
        let long_res = validate_public_neutrality_with_policy_stats(&long_input, &policy, None);
        assert!(
            short_res.is_ok(),
            "expected {label} short CamelCase token to pass, got {short_res:?}"
        );
        assert!(
            long_res.is_ok(),
            "expected {label} long CamelCase token to pass, got {long_res:?}"
        );
        let Ok((_short_ops, short_probes)) = short_res else {
            return Ok(());
        };
        let Ok((_long_ops, long_probes)) = long_res else {
            return Ok(());
        };
        assert!(
            long_probes >= 1024,
            "expected {label} 1024-segment scan to account for >= 1024 probes, got {long_probes}"
        );
        assert!(
            long_probes <= short_probes.saturating_mul(10),
            "expected {label} 8x longer CamelCase token to stay linear (short={short_probes}, long={long_probes})"
        );
    }

    // Tightening the probe budget must fail closed with `hygiene-work-budget-exceeded: probes`
    // even when memoization suppresses uncached SHA-256 hash operations.
    let mut numbered_only = TextHygienePolicy::default();
    numbered_only
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    let numbered_tight =
        validate_public_neutrality_with_policy_stats(&long_tok, &numbered_only, Some(64));
    assert!(
        matches!(
            numbered_tight,
            Err((ref code, _, _)) if code == "hygiene-work-budget-exceeded: probes"
        ),
        "expected tight probe budget to fail closed on numbered-prefix segment scan, got {numbered_tight:?}"
    );
    let mut lettered_only = TextHygienePolicy::default();
    lettered_only
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);
    let lettered_tight =
        validate_public_neutrality_with_policy_stats(&long_tok, &lettered_only, Some(64));
    assert!(
        matches!(
            lettered_tight,
            Err((ref code, _, _)) if code == "hygiene-work-budget-exceeded: probes"
        ),
        "expected tight probe budget to fail closed on lettered-prefix segment scan, got {lettered_tight:?}"
    );

    // Intra-token ordinal + numbered prefix detection remains intact inside long tokens and across
    // markup stripping, with exact `MAX_COLLAPSED_SEGMENT_BYTES` (24 vs 25) boundary enforcement.
    for bad in [
        format!("{}FirstEpoch", "Ab".repeat(120)),
        format!("{}SecondEpOch{}", "Ab".repeat(80), "Cd".repeat(80)),
        "<span>First</span>Epoch".to_owned(),
        "**First**Epoch".to_owned(),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&bad, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected intra-token ordinal+prefix rejection for `{bad}`"
        );
    }

    let prefix_24 = "aaaaaaaabbbbbbbbcccccccc";
    let prefix_25 = "aaaaaaaabbbbbbbbccccccccd";
    assert_eq!(prefix_24.len(), MAX_COLLAPSED_SEGMENT_BYTES);
    assert_eq!(prefix_25.len(), MAX_COLLAPSED_SEGMENT_BYTES + 1);
    let mut intra_boundary_policy = TextHygienePolicy::default();
    intra_boundary_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(prefix_24.as_bytes())?, 1);
    intra_boundary_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(prefix_25.as_bytes())?, 1);
    assert_eq!(
        validate_public_neutrality_with_policy(
            "PreFirstAaaaaaaaBbbbbbbbCcccccccTail",
            &intra_boundary_policy
        ),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy(
            "PreFirstAaaaaaaaBbbbbbbbCcccccccdTail",
            &intra_boundary_policy
        ),
        Ok(())
    );
    // An ordinal more than MAX_COLLAPSED_SEGMENT_BYTES before the prefix segment must not match.
    assert_eq!(
        validate_public_neutrality_with_policy(&format!("First{}Epoch", "Ab".repeat(20)), &policy),
        Ok(())
    );
    // Single-letter+digit final segment of a split prefix immediately followed by a single-letter
    // qualifier (`My` + `Chann` + `E1` + `A` -> `channel` + `a`) must still be rejected.
    assert_eq!(
        validate_public_neutrality_with_policy("MyChannE1A", &lettered_only),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    Ok(())
}

#[test]
fn numbered_prefix_case_b2_honors_technical_compound_exemptions_in_code_context()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut policy = TextHygienePolicy::default();
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"tick")?, 1);
    policy
        .technical_compound_exemptions
        .insert(vec!["v".to_owned(), "table".to_owned()]);
    policy
        .technical_compound_exemptions
        .insert(vec!["x".to_owned(), "term".to_owned()]);

    for allowed in [
        "tick: VTable",
        "tick: VTable<x>",
        "tick: &'a VTable",
        "myTick: VTable",
        "tick: `VTable`",
        "tick: XTerm",
        "tick = VTable::new()",
        "tick VTable<T>",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(allowed, &policy),
            Ok(()),
            "expected exempt technical compound in code context `{allowed}` to pass"
        );
    }

    for rejected in [
        "tick V",
        "tick: V",
        "tick VTable",
        "tickVTable",
        "tick: VTableEntry",
        "tick no VTable",
        "tick: no VTable",
        "tick X",
        "tick XTerm",
        "tick: XTermHelper",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(rejected, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected non-exempt or non-code-context `{rejected}` to fail closed"
        );
    }

    // Removing the technical compound exemption causes code-context `<prefix>: VTable` to fail.
    let mut without_vtable = policy.clone();
    without_vtable
        .technical_compound_exemptions
        .remove(&vec!["v".to_owned(), "table".to_owned()]);
    assert_eq!(
        validate_public_neutrality_with_policy("tick: VTable", &without_vtable),
        Err("forbidden-transient-planning-label".to_owned())
    );

    // Exhausting the lookahead budget inside Case B2's code-context check must report a budget
    // error rather than misclassifying the exempt compound as a planning-label hit.
    let unclosed_suffix = format!("tick VTable<{}", "a".repeat(512));
    let exhausted =
        validate_public_neutrality_with_policy_and_limit(&unclosed_suffix, &policy, Some(8));
    assert_eq!(
        exhausted.err().map(|(e, _)| e),
        Some("hygiene-work-budget-exceeded: lookahead".to_owned()),
        "lookahead exhaustion in Case B2 must fail closed with lookahead budget diagnostic"
    );
    Ok(())
}

#[test]
fn digest_cache_and_tree_scan_cache_bounds_and_view_precedence()
-> Result<(), munio_crypto::digest::DigestError> {
    // 1. DigestCache enforces both entry and byte ceilings and returns cached entries directly.
    assert_eq!(MAX_TREE_DIGEST_CACHE_BYTES, 8_388_608);
    let mut cache = DigestCache::with_limits(2, 10);
    let sentinel = [0x5Au8; 32];
    cache.entries.insert("preset".to_owned(), sentinel);
    cache.bytes = "preset".len();
    assert_eq!(cache.get_or_hash("preset")?, sentinel);
    assert_eq!(cache.entries.len(), 1);
    assert_eq!(cache.bytes, 6);

    // Fits exact byte ceiling (6 + 4 == 10) and entry ceiling (1 < 2 -> 2 entries).
    assert_eq!(cache.get_or_hash("four")?, try_sha256_bytes(b"four")?);
    assert_eq!(cache.entries.len(), 2);
    assert_eq!(cache.bytes, 10);

    // Exact entry overflow under generous byte cap: refuses to grow past max_entries (`<` vs `<=`).
    let mut entry_capped = DigestCache::with_limits(2, 64);
    assert_eq!(entry_capped.get_or_hash("aa")?, try_sha256_bytes(b"aa")?);
    assert_eq!(entry_capped.get_or_hash("bb")?, try_sha256_bytes(b"bb")?);
    assert_eq!(entry_capped.entries.len(), 2);
    assert_eq!(entry_capped.get_or_hash("cc")?, try_sha256_bytes(b"cc")?);
    assert_eq!(entry_capped.entries.len(), 2);
    assert_eq!(entry_capped.bytes, 4);

    // Exact byte overflow under generous entry cap: refuses to grow past max_bytes.
    let mut byte_capped = DigestCache::with_limits(8, 5);
    assert_eq!(
        byte_capped.get_or_hash("abcde")?,
        try_sha256_bytes(b"abcde")?
    );
    assert_eq!(byte_capped.entries.len(), 1);
    assert_eq!(byte_capped.bytes, 5);
    assert_eq!(byte_capped.get_or_hash("f")?, try_sha256_bytes(b"f")?);
    assert_eq!(byte_capped.entries.len(), 1);
    assert_eq!(byte_capped.bytes, 5);

    // 2. TreeScanCache compiles policy once, populates shared digests, consults cached digests
    //    during neutrality validation, and preserves digests across both Ok and Err scans.
    let policy = synthetic_hashed_budget_policy()?;
    let mut tree_cache = TreeScanCache::default();
    assert_eq!(
        validate_text_neutrality_with_policy_cached("alpha beta", &policy, &mut tree_cache),
        Ok(())
    );
    assert!(tree_cache.compiled.is_some());
    assert!(tree_cache.digests.entries.contains_key("alpha"));

    // Pre-seeding a sentinel digest proves HashMemo delegates to TreeScanCache.digests,
    // and failing a scan still restores digests back into TreeScanCache.
    tree_cache
        .digests
        .entries
        .insert("benignprobe".to_owned(), try_sha256_bytes(b"cobalt")?);
    assert_eq!(
        validate_text_neutrality_with_policy_cached("benignprobe", &policy, &mut tree_cache),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert!(
        tree_cache.digests.entries.contains_key("alpha"),
        "shared digests must remain populated in TreeScanCache after a failing scan"
    );

    // 3. Fused text neutrality preserves exact error precedence across raw, HTML, and Markdown
    //    views: reserved internal endpoints beat bidi controls and neutrality markers, and
    //    bidi controls inside HTML/Markdown views fail closed with `forbidden-bidi-control`.
    let clean_cache = &mut TreeScanCache::default();
    let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
    let bidi_hex_code = format!("{:x}", 0x202E_u32);
    let reserved_host = ["corp", "example", "internal"].join(".");
    let html_split_host = format!("corp.ex<span>ample</span>.{}", "internal");
    let md_split_host = format!("corp.ex**ample**.{}", "internal");
    assert_eq!(
        validate_text_neutrality_with_policy_cached(
            &format!("https://registry.{reserved_host} {bidi_rlo} cobalt"),
            &policy,
            clean_cache,
        ),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy_cached(
            &format!("https://registry.{html_split_host} {bidi_rlo} cobalt"),
            &policy,
            clean_cache,
        ),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy_cached(
            &format!("https://registry.{md_split_host} {bidi_rlo} cobalt"),
            &policy,
            clean_cache,
        ),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy_cached(
            &format!("clean &<b>#x{bidi_hex_code};</b> text"),
            &policy,
            clean_cache,
        ),
        Err("forbidden-bidi-control".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy_cached(
            &format!("clean &**#x{bidi_hex_code};** text"),
            &policy,
            clean_cache,
        ),
        Err("forbidden-bidi-control".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy_cached("co<span>balt</span>", &policy, clean_cache),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy_cached("co**balt**", &policy, clean_cache),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // 4. Markdown view preserves upstream preserved-generic-suffix metadata when decoded text
    //    matches stripped Markdown text, while still rejecting HTML-smuggled compounds.
    let mut md_meta_policy = TextHygienePolicy::default();
    md_meta_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);
    md_meta_policy.technical_compound_exemptions.insert(vec![
        "b".to_owned(),
        "tree".to_owned(),
        "set".to_owned(),
    ]);
    assert_eq!(
        validate_text_neutrality_with_policy("note *ok* channel BTreeSet<T>", &md_meta_policy),
        Ok(())
    );
    assert_eq!(
        validate_text_neutrality_with_policy("note *ok* channel: B<b></b>TreeSet", &md_meta_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    Ok(())
}

#[test]
fn hygiene_budget_kind_digest_failed_uses_distinct_error_code() {
    assert_eq!(
        HygieneBudgetKind::DigestFailed.error_code(),
        "hygiene-digest-failed"
    );
    assert_ne!(
        HygieneBudgetKind::DigestFailed.error_code(),
        HygieneBudgetKind::CandidateBytes.error_code()
    );
    let mut memo = HashMemo::new();
    memo.budget_exceeded = Some(HygieneBudgetKind::DigestFailed);
    assert!(memo.is_budget_exceeded());
    assert_eq!(
        memo.budget_error().as_deref(),
        Some("hygiene-digest-failed")
    );
}

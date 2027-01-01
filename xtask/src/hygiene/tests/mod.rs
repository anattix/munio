use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use super::budget::{
    DigestBuildHasher, DigestCache, HashMemo, HygieneBudgetKind, HygieneBuildHasher,
    MAX_CANDIDATE_BYTES_HARD_CAP, MAX_CANDIDATE_BYTES_PER_PROBE, MAX_HASH_MEMO_BYTES,
    MAX_HASH_MEMO_ENTRIES, MAX_HASH_OPS_HARD_CAP, MAX_HASH_OPS_PER_ELIGIBLE_SEGMENT,
    MAX_HASH_OPS_PER_NORMALIZED_BYTE, MAX_HASH_OPS_PER_SCAN, MAX_HASH_PROBES_HARD_CAP,
    MAX_HASH_PROBES_PER_HASH_OP, MAX_HYGIENE_AGGREGATE_BYTES, MAX_HYGIENE_FILE_BYTES,
    MAX_RATIO_OPS_HARD_CAP, MAX_RATIO_OPS_PER_NORMALIZED_BYTE, MAX_TREE_DIGEST_CACHE_BYTES,
    RatioWorkBudget, hex_to_sha256_bytes, max_candidate_bytes_for_probes,
    max_hash_ops_for_normalized_len, max_hash_ops_for_workload, max_probes_for_hash_ops,
    max_ratio_ops_for_normalized_len, read_bounded, read_regular_file_utf8_bounded_with_hook,
    try_sha256_bytes, try_sha256_hex,
};
use super::encoded::{
    EncodedTokenClass, MAX_COLLAPSED_LEET_SEGMENTS, MAX_COLLAPSED_SEGMENT_BYTES,
    MAX_INTERNAL_BIGRAM_BYTES, MAX_INTERNAL_BIGRAM_SEGMENTS, MIN_HIGH_ENTROPY_RUN_TRANSITIONS,
    base64_sextet, classify_high_entropy_tokens, collect_boundary_left_suffixes,
    collect_boundary_right_prefixes, is_ascii_alnum_token, is_high_entropy_range,
    is_valid_canonical_base64_slice, mark_validated_pem_blocks_counted,
};
use super::git::{
    DEFAULT_GIT_COMMAND_TIMEOUT, GIT_POLL_INITIAL_INTERVAL, GIT_POLL_MAX_INTERVAL, GitRunnerOps,
    MAX_CAT_FILE_BATCH_OIDS, MAX_GIT_STDERR_BYTES, MAX_HYGIENE_PATCH_ADDED_BYTES,
    classify_git_command_failure, collect_commit_range_identities, format_teardown_error,
    git_ceiling_directory, git_command, handle_commit_identity_log_output, handle_git_log_output,
    handle_git_name_only_output, handle_git_patch_output, handle_git_patch_output_with_limits,
    has_valid_binary_magic, has_valid_dco_signoff, is_valid_identity_email, line_disables_git_diff,
    next_git_poll_interval, parse_commit_identities, parse_git_cat_file_batch_output,
    parse_git_raw_added_blobs, partition_historical_blob_batches, run_git_command_bounded,
    run_git_command_bounded_with_input, run_git_command_bounded_with_input_and_ops,
    run_git_command_bounded_with_ops, run_git_command_bounded_with_timeout, scan_dir_no_symlinks,
    scan_file_bytes, scan_file_bytes_with_budget, scan_git_ls_files_output,
    scan_printable_ascii_runs, scan_tree_for_internal_endpoints,
    scan_tree_for_internal_endpoints_with_git, select_effective_git_range, split_dco_trailer_lines,
    strip_windows_verbatim_prefix, validate_git_ceiling_entry,
    validate_git_commit_range_with_policy, validate_git_historical_blobs_with_budget,
    validate_git_historical_blobs_with_budget_and_batch_size, validate_git_log_records,
    validate_git_patch_added_content_with_limit, validate_git_patch_added_content_with_limits,
    validate_git_range_syntax, validate_no_git_conflict_markers, verify_git_commit_rev,
};
#[cfg(unix)]
use super::git::{GitChildGuard, spawn_detached_thread};
use super::lifetimes::{
    LifetimeTraversal, MAX_CLOSED_DELIM_NESTING_DEPTH, MAX_CLOSED_DELIM_SUFFIX_BYTES,
    consume_lifetime_ident_tokens, has_technical_compound_code_context,
    is_html_single_letter_close_tag_at, is_lifetime_underscore_run,
    is_ordinary_html_single_letter_tag, is_ordinary_rust_single_letter_lifetime,
    parse_html_single_letter_open_tag_end, skip_transparent_lifetime_operand,
};
use super::markup::{
    MAX_HTML_TAG_BYTES, StrippedMarkupMeta, decode_named_html_entity, decode_obfuscated_encodings,
    decode_obfuscated_encodings_checked, decode_obfuscated_encodings_once,
    decode_obfuscated_encodings_once_counted, is_valid_generic_angle_suffix, parse_hex_byte,
    strip_html_markup, strip_html_markup_counted, strip_html_markup_with_meta,
    strip_markdown_formatting, strip_markdown_formatting_with_meta,
};
use super::matching::{
    MAX_MULTI_SEGMENT_SUFFIX_SLACK_BYTES, SegmentSplits, TreeScanCache,
    bigram_allows_leet_or_affix, contains_hashed_lettered_prefix_with_segments,
    contains_hashed_numbered_prefix, contains_hashed_numbered_prefix_with_segments,
    contains_hashed_term, contains_hashed_term_with_segments, contains_multi_segment_hashed_terms,
    intern_term_token_shapes, is_single_letter_with_optional_digits, is_standards_citation_context,
    matches_concatenated_lettered_prefix, matches_digit_bounded_alpha_runs, scan_single_char_runs,
    strip_numeric_affix_stem, validate_normalized_public_neutrality,
    validate_public_neutrality_with_policy, validate_public_neutrality_with_policy_and_limit,
    validate_public_neutrality_with_policy_counted, validate_public_neutrality_with_policy_stats,
    validate_text_neutrality_with_policy, validate_text_neutrality_with_policy_cached,
};
use super::normalize::{
    NormalizedHygieneText, SourceCharCase, expand_roman_numeral, fold_confusable_latin,
    fold_leetspeak_candidates, fold_math_alphanumeric, fold_math_alphanumeric_with_case,
    fold_unicode_digit, has_trailing_numbered_suffix, is_case_transition_boundary,
    normalize_decoded_for_hygiene_with_case, normalize_for_hygiene, precompute_token_case_segments,
    split_token_case_segments,
};
use super::policy::{
    DEFAULT_RULES_REL_PATH, MAX_CANONICAL_TERM_BYTES, MAX_CANONICAL_TERM_SEGMENTS,
    TextHygienePolicy, canonical_cooldown_duration, contains_domain_suffix_checked,
    is_hostname_right_boundary, load_pinned_text_hygiene_rules, load_text_hygiene_rules,
    parse_text_hygiene_rules, parse_xtask_glue_paths, pinned_baseline_policy,
    plan_dependency_updates, render_codeowners, validate_codeowners_drift,
    validate_cooldown_projection, validate_glue_ownership, validate_no_internal_endpoints,
};
use super::ratios::{
    MAX_RATIO_CONTEXT_BYTES, clamp_ratio_context_windows, contains_any_ratio_score_checked,
    contains_percentage_score_checked, contains_ratio_score, contains_ratio_score_checked,
    extract_word_tokens, has_adjacent_counted_noun, has_nearby_score_context_counted,
    is_spelled_score_numerator, is_standalone_bracketed_or_table_ratio,
    parse_spelled_score_denominator,
};
use super::read_text;

mod encoded;
mod git;
mod lifetimes;
mod matching;
mod normalize;
mod policy;
mod ratios;

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_private_temp_dir(prefix: &str) -> Result<TempDirGuard, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for _ in 0..16 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = root.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&candidate) {
            Ok(()) => return Ok(TempDirGuard(candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("create private temp dir: {err}")),
        }
    }
    Err("exhausted-private-temp-dir-attempts".to_owned())
}

fn synthetic_policy() -> TextHygienePolicy {
    TextHygienePolicy {
        forbidden_terms: vec!["quux-agent".to_owned(), "bramble".to_owned()],
        forbidden_term_sha256: BTreeSet::new(),
        lettered_prefix_sha256: BTreeSet::new(),
        numbered_prefixes: vec![("lot".to_owned(), 1), ("batch".to_owned(), 1)],
        numbered_prefix_sha256: BTreeMap::new(),
        ratio_denominators: BTreeSet::from([50]),
        forbidden_domains: BTreeSet::new(),
        technical_compound_exemptions: BTreeSet::new(),
    }
}

fn synthetic_case_transition_policy() -> Result<TextHygienePolicy, munio_crypto::digest::DigestError>
{
    let mut policy = synthetic_policy();
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"alpha beta")?);
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"alphabeta")?);
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"sigma tau")?);
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"aaaaaaaaaabbbbbbbbbbcccc")?); // exact 24-byte 3-fragment boundary
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"aaaaaaaaaabbbbbbbbbbccccc")?); // 25-byte (>24) 3-fragment cap
    policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"slab")?, 2);
    Ok(policy)
}

fn synth_base64_pem_fixture(raw_bytes: usize, seed: u64) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut raw = Vec::with_capacity(raw_bytes);
    for _ in 0..raw_bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        raw.push((state & 0xFF) as u8);
    }
    let mut b64 = String::with_capacity(raw_bytes.div_ceil(3) * 4 + raw_bytes / 48 + 64);
    b64.push_str("-----BEGIN CERTIFICATE-----\n");
    let mut line_len = 0usize;
    for chunk in raw.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let chars = [
            B64[((triple >> 18) & 0x3F) as usize] as char,
            B64[((triple >> 12) & 0x3F) as usize] as char,
            if chunk.len() > 1 {
                B64[((triple >> 6) & 0x3F) as usize] as char
            } else {
                '='
            },
            if chunk.len() > 2 {
                B64[(triple & 0x3F) as usize] as char
            } else {
                '='
            },
        ];
        for ch in chars {
            b64.push(ch);
            line_len += 1;
            if line_len == 64 {
                b64.push('\n');
                line_len = 0;
            }
        }
    }
    if line_len > 0 {
        b64.push('\n');
    }
    b64.push_str("-----END CERTIFICATE-----\n");
    b64
}

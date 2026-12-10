use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use super::super::budget::{
    DEFAULT_GIT_COMMAND_TIMEOUT, HashMemo, MAX_GIT_STDERR_BYTES, MAX_HYGIENE_AGGREGATE_BYTES,
    MAX_HYGIENE_FILE_BYTES, read_bounded, sha256_hex,
};
use super::super::git::{
    collect_commit_range_identities, handle_git_patch_output, line_disables_git_diff,
    parse_commit_identities, run_git_command_bounded, run_git_command_bounded_with_timeout,
    scan_file_bytes_with_budget, select_effective_git_range, split_dco_trailer_lines,
    validate_git_commit_range_with_policy, validate_git_historical_blobs_with_budget,
    validate_git_log_records, validate_git_patch_added_content_with_limit, verify_git_commit_rev,
};
use super::super::markup::{
    decode_obfuscated_encodings, decode_obfuscated_encodings_checked, strip_html_markup,
};
use super::super::matching::{
    contains_bounded_term, is_standards_citation_context, validate_public_neutrality_with_policy,
    validate_text_neutrality_with_policy,
};
use super::super::normalize::{
    expand_roman_numeral, fold_math_alphanumeric, is_hostname_right_boundary,
    validate_no_internal_endpoints,
};
use super::super::policy::TextHygienePolicy;
use super::super::ratios::{contains_ratio_score, is_spelled_score_numerator};
use super::{create_private_temp_dir, synthetic_policy};

#[test]
fn bounded_reads_hash_memoization_and_standards_citations_enforce_budgets() -> Result<(), String> {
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
    assert!(!memo.budget_exceeded);
    assert_eq!(memo.lookup_or_hash("delta"), None);
    assert!(memo.budget_exceeded);

    // Representative repeated-token input succeeds without exhausting the work budget.
    let mut hashed_policy = TextHygienePolicy::default();
    hashed_policy
        .forbidden_term_sha256
        .insert(sha256_hex(b"cobalt"));
    hashed_policy
        .numbered_prefix_sha256
        .insert(sha256_hex(b"epoch"), 1);
    hashed_policy
        .numbered_prefix_sha256
        .insert(sha256_hex(b"cycle"), 1);
    let repeated = "alpha beta gamma delta ".repeat(5_000);
    assert_eq!(
        validate_text_neutrality_with_policy(&repeated, &hashed_policy),
        Ok(())
    );

    // Pathological high-entropy unique single-char/token input fails closed via work budget.
    let mut adversarial = String::new();
    for idx in 0..40_000usize {
        use std::fmt::Write as _;
        let _ = write!(adversarial, "tok{idx} ");
    }
    assert_eq!(
        validate_text_neutrality_with_policy(&adversarial, &hashed_policy),
        Err("hygiene-work-budget-exceeded".to_owned())
    );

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

    // Diverged-history merge-base range resolution: accepts diverged branches by scoping to
    // `merge_base..head`, rejects unrelated histories and reversed/empty ranges.
    assert_eq!(
        select_effective_git_range(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            true,
            b"1111111111111111111111111111111111111111\n",
        ),
        Ok(
            "1111111111111111111111111111111111111111..bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_owned()
        )
    );
    assert_eq!(
        select_effective_git_range("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", false, b"",),
        Err("unrelated-git-commit-range".to_owned())
    );
    assert_eq!(
        select_effective_git_range(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            true,
            b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
        ),
        Err("empty-git-commit-range".to_owned())
    );
    assert_eq!(
        select_effective_git_range("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true, b"   \n",),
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
        handle_git_patch_output(true, add_then_remove_patch.as_bytes(), &hashed_policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        handle_git_patch_output(false, b"", &hashed_policy),
        Err("git-log-failed".to_owned())
    );
    assert_eq!(
        handle_git_patch_output(
            true,
            b"diff --git a/a b/a\n+++ b/a\n+clean line\n",
            &hashed_policy
        ),
        Ok(())
    );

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
fn hygiene_hardening_covers_trailing_dot_enclosed_unicode_html_quotes_and_git_content()
-> Result<(), String> {
    let mut policy = TextHygienePolicy::default();
    let forbidden = "forbiddenword";
    policy
        .forbidden_term_sha256
        .insert(sha256_hex(forbidden.as_bytes()));
    policy
        .numbered_prefix_sha256
        .insert(sha256_hex(b"milestone"), 1);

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

    // Bounded subprocess helper kills oversized stdout/stderr immediately and enforces timeouts.
    assert_eq!(DEFAULT_GIT_COMMAND_TIMEOUT, Duration::from_secs(60));
    let mut ok_cmd = Command::new("sh");
    ok_cmd.args(["-c", "printf '12345'"]);
    let (ok, out) = run_git_command_bounded(&mut ok_cmd, 5, 64)?;
    assert!(ok && out == b"12345");
    let mut over_cmd = Command::new("sh");
    over_cmd.args(["-c", "printf '123456'"]);
    assert_eq!(
        run_git_command_bounded(&mut over_cmd, 5, 64),
        Err("oversized-hygiene-input".to_owned())
    );

    let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let make_subproc = |mode: &str| {
        let mut cmd = Command::new(&self_exe);
        cmd.args([
            "--exact",
            "hygiene::tests::matching::bounded_subprocess_test_helper",
            "--ignored",
            "--quiet",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("MUNIO_HYGIENE_SUBPROC_MODE", mode);
        cmd
    };

    let start_stdout_kill = Instant::now();
    let mut sleeping_stdout = make_subproc("stdout_overflow");
    assert_eq!(
        run_git_command_bounded_with_timeout(
            &mut sleeping_stdout,
            512,
            512,
            Duration::from_secs(5),
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert!(start_stdout_kill.elapsed() < Duration::from_secs(2));

    let start_stderr_kill = Instant::now();
    let mut sleeping_stderr = make_subproc("stderr_overflow");
    assert_eq!(
        run_git_command_bounded_with_timeout(
            &mut sleeping_stderr,
            512,
            512,
            Duration::from_secs(5),
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert!(start_stderr_kill.elapsed() < Duration::from_secs(2));

    let start_timeout = Instant::now();
    let mut hanging_cmd = make_subproc("sleep");
    assert_eq!(
        run_git_command_bounded_with_timeout(
            &mut hanging_cmd,
            512,
            512,
            Duration::from_millis(150),
        ),
        Err("git-command-timed-out".to_owned())
    );
    assert!(start_timeout.elapsed() < Duration::from_secs(2));

    #[cfg(unix)]
    {
        let start_post_eof = Instant::now();
        let mut post_eof_hang = Command::new("sh");
        post_eof_hang.args(["-c", "exec 1>&- 2>&-; exec sleep 30"]);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut post_eof_hang,
                64,
                64,
                Duration::from_millis(150),
            ),
            Err("git-command-timed-out".to_owned())
        );
        assert!(start_post_eof.elapsed() < Duration::from_secs(2));
    }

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

    Ok(())
}

#[test]
fn contains_bounded_term_enforces_right_boundary_on_multi_segment_terms() {
    assert!(contains_bounded_term("alpha beta", "alpha beta"));
    assert!(contains_bounded_term("xx alpha-beta yy", "alpha beta"));
    assert!(!contains_bounded_term("alpha betax", "alpha beta"));
    assert!(!contains_bounded_term("xx alpha-betax yy", "alpha beta"));
    assert!(contains_bounded_term(
        "xx alpha_beta_gamma yy",
        "alpha beta gamma"
    ));
    assert!(!contains_bounded_term(
        "xx alpha_beta_gammax yy",
        "alpha beta gamma"
    ));
    assert!(!contains_bounded_term(
        "xx alpha_betax_gamma yy",
        "alpha beta gamma"
    ));
}

#[test]
fn standards_citation_context_requires_numeric_standard_identifiers() {
    let alg_tok = ["st", "ep"].concat();
    let valid_nist_sp = [
        ("nist", 0, 4),
        ("sp", 5, 7),
        ("800", 8, 11),
        ("185", 12, 15),
        (alg_tok.as_str(), 16, 20),
    ];
    assert!(is_standards_citation_context(&valid_nist_sp, 4));

    let non_numeric_nist_sp = [
        ("nist", 0, 4),
        ("sp", 5, 7),
        ("draft", 8, 13),
        (alg_tok.as_str(), 14, 18),
    ];
    assert!(!is_standards_citation_context(&non_numeric_nist_sp, 3));

    let valid_fips = [("fips", 0, 4), ("204", 5, 8), (alg_tok.as_str(), 9, 13)];
    assert!(is_standards_citation_context(&valid_fips, 2));

    let non_numeric_fips = [("fips", 0, 4), ("draft", 5, 10), (alg_tok.as_str(), 11, 15)];
    assert!(!is_standards_citation_context(&non_numeric_fips, 2));
}

#[test]
#[ignore = "helper subprocess invoked by bounded git command timeout and overflow tests"]
fn bounded_subprocess_test_helper() {
    use std::io::Write;
    match std::env::var("MUNIO_HYGIENE_SUBPROC_MODE").as_deref() {
        Ok("stdout_overflow") => {
            let _ = std::io::stdout().write_all(&[b'x'; 1024]);
            let _ = std::io::stdout().flush();
            std::thread::sleep(Duration::from_secs(30));
        }
        Ok("stderr_overflow") => {
            let _ = std::io::stderr().write_all(&[b'e'; 1024]);
            let _ = std::io::stderr().flush();
            std::thread::sleep(Duration::from_secs(30));
        }
        Ok("sleep") => {
            std::thread::sleep(Duration::from_secs(30));
        }
        _ => {}
    }
}

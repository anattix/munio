use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use super::{
    DEFAULT_GIT_COMMAND_TIMEOUT, DEFAULT_RULES_REL_PATH, GIT_POLL_INITIAL_INTERVAL,
    GIT_POLL_MAX_INTERVAL, GitRunnerOps, MAX_CAT_FILE_BATCH_OIDS, MAX_HYGIENE_AGGREGATE_BYTES,
    MAX_HYGIENE_FILE_BYTES, MAX_HYGIENE_PATCH_ADDED_BYTES, TempDirGuard, TextHygienePolicy,
    classify_git_command_failure, collect_commit_range_identities, create_private_temp_dir,
    format_teardown_error, handle_commit_identity_log_output, handle_git_log_output,
    handle_git_name_only_output, handle_git_patch_output, handle_git_patch_output_with_limits,
    has_valid_dco_signoff, load_pinned_text_hygiene_rules, next_git_poll_interval,
    normalize_for_hygiene, parse_commit_identities, parse_git_cat_file_batch_output,
    parse_git_raw_added_blobs, parse_text_hygiene_rules, partition_historical_blob_batches,
    pinned_baseline_policy, run_git_command_bounded, run_git_command_bounded_with_input,
    run_git_command_bounded_with_input_and_ops, run_git_command_bounded_with_ops,
    run_git_command_bounded_with_timeout, scan_dir_no_symlinks, scan_file_bytes,
    scan_git_ls_files_output, scan_tree_for_internal_endpoints,
    scan_tree_for_internal_endpoints_with_git, split_dco_trailer_lines, synthetic_policy,
    try_sha256_hex, validate_git_commit_range_with_policy,
    validate_git_historical_blobs_with_budget_and_batch_size, validate_git_log_records,
    validate_git_patch_added_content_with_limit, validate_git_patch_added_content_with_limits,
    validate_git_range_syntax, validate_no_git_conflict_markers,
    validate_public_neutrality_with_policy,
};
#[cfg(unix)]
use super::{GitChildGuard, spawn_detached_thread};

/// Generous wall-clock hang ceiling for subprocess containment tests so busy CI runners do not
/// flake while still failing decisively if a 30-second descendant blocks completion.
const CONTAINMENT_HANG_CEILING: Duration = Duration::from_secs(15);

#[test]
fn git_range_syntax_dco_and_identity_records_fail_closed() -> Result<(), String> {
    assert_eq!(
        validate_git_range_syntax("origin/main..HEAD"),
        Ok(("origin/main", "HEAD"))
    );
    for bad_range in [
        "",
        "   ",
        "--output=/tmp/x",
        "HEAD",
        "..HEAD",
        "HEAD..",
        "-a..HEAD",
        "HEAD..-b",
        "a..b..c",
        "a ..b",
        "a\0..b",
    ] {
        assert_eq!(
            validate_git_range_syntax(bad_range),
            Err("invalid-git-range".to_owned()),
            "expected invalid-git-range for `{bad_range}`"
        );
    }

    let policy = synthetic_policy();
    let good_record = "Romain Wager\x1fromain@example.org\x1fRomain Wager\x1fromain@example.org\x1ffeat: clean\n\nSigned-off-by: Romain Wager <romain@example.org>\n\0";
    assert_eq!(validate_git_log_records(good_record, &policy, true), Ok(()));

    // Missing DCO sign-off must fail when require_dco is true.
    let no_dco = "Romain Wager\x1fromain@example.org\x1fRomain Wager\x1fromain@example.org\x1ffeat: no trailer\n\0";
    assert_eq!(
        validate_git_log_records(no_dco, &policy, true),
        Err("missing-dco-signoff".to_owned())
    );
    assert_eq!(validate_git_log_records(no_dco, &policy, false), Ok(()));
    assert!(!has_valid_dco_signoff(
        "Signed-off-by: missing-angle",
        "romain@example.org",
        "romain@example.org"
    ));
    assert!(!has_valid_dco_signoff(
        "Signed-off-by: <missing-name@example.org>",
        "missing-name@example.org",
        "missing-name@example.org"
    ));
    assert!(!has_valid_dco_signoff(
        "Signed-off-by: Name <not-an-email>",
        "not-an-email",
        "not-an-email"
    ));
    assert!(!has_valid_dco_signoff(
        "Signed-off-by: Name <bad email@example.org>",
        "bad email@example.org",
        "bad email@example.org"
    ));
    // Mid-body sign-off (not in final trailer paragraph) must fail.
    assert!(!has_valid_dco_signoff(
        "feat: title\n\nSigned-off-by: Romain Wager <romain@example.org>\n\nTrailing prose paragraph.\n",
        "romain@example.org",
        "romain@example.org"
    ));
    // Third-party sign-off whose email matches neither author nor committer must fail.
    assert!(!has_valid_dco_signoff(
        "feat: title\n\nSigned-off-by: Someone Else <other@example.org>\n",
        "romain@example.org",
        "romain@example.org"
    ));
    // Sign-off matching committer email (case-insensitive) in final trailer paragraph passes.
    assert!(has_valid_dco_signoff(
        "feat: title\n\nSigned-off-by: Maintainer <COMMITTER@example.org>\n",
        "author@example.org",
        "committer@example.org"
    ));

    // Commit author, committer, and DCO sign-off names are subject to full vocabulary
    // checks (numbered/lettered prefixes, score ratios, prohibited terms, and endpoints).
    let mut identity_policy = TextHygienePolicy::default();
    identity_policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt").map_err(|e| e.to_string())?);
    identity_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch").map_err(|e| e.to_string())?, 1);
    identity_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel").map_err(|e| e.to_string())?);
    identity_policy.ratio_denominators.insert(50);

    for (bad_record, expected_err) in [
        (
            "Cobalt Smith\x1fcobalt@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0",
            "forbidden-public-neutrality-marker",
        ),
        (
            "Epoch 1 Author\x1fauthor@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0",
            "forbidden-transient-planning-label",
        ),
        (
            "Jane Doe\x1fjane@example.org\x1fChannel A Bot\x1fbot@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0",
            "forbidden-public-neutrality-marker",
        ),
        (
            "Jane Doe\x1fjane@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Score 48/50 <jane@example.org>\n\0",
            "forbidden-public-neutrality-marker",
        ),
        (
            "Jane Doe\x1fjane@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Epoch 2 Signer <jane@example.org>\n\0",
            "forbidden-transient-planning-label",
        ),
    ] {
        assert_eq!(
            validate_git_log_records(bad_record, &identity_policy, true),
            Err(expected_err.to_owned()),
            "expected rejection for `{bad_record:?}`"
        );
    }

    let legitimate_record = "Jane Doe\x1fjane@example.org\x1fJane Doe\x1fjane@example.org\x1ffeat: clean\n\nSigned-off-by: Jane Doe <jane@example.org>\n\0";
    assert_eq!(
        validate_git_log_records(legitimate_record, &identity_policy, true),
        Ok(())
    );

    let mut domain_policy = policy.clone();
    domain_policy
        .forbidden_domains
        .insert("corp.example.invalid".to_owned());
    let bad_author_domain = "Romain\x1fromain@corp.example.invalid\x1fRomain\x1fromain@example.org\x1ffeat: clean\n\nSigned-off-by: Romain <romain@example.org>\n\0";
    assert_eq!(
        validate_git_log_records(bad_author_domain, &domain_policy, true),
        Err("forbidden-internal-endpoint".to_owned())
    );
    let bad_dco_domain = "Romain\x1fromain@example.org\x1fRomain\x1fromain@corp.example.invalid\x1ffeat: clean\n\nSigned-off-by: Romain <romain@corp.example.invalid>\n\0";
    assert_eq!(
        validate_git_log_records(bad_dco_domain, &domain_policy, true),
        Err("forbidden-internal-endpoint".to_owned())
    );
    // Empty body helper coverage.
    assert_eq!(
        split_dco_trailer_lines("   \n", "a@example.org", "a@example.org"),
        (String::new(), Vec::new())
    );

    // Malformed records (missing fields or any empty identity field) must fail closed.
    for bad_record in [
        "only-one-field\0",
        "\x1fa@b\x1fc\x1fd@e\x1fbody\0",
        "a\x1f\x1fc\x1fd@e\x1fbody\0",
        "a\x1fa@b\x1f\x1fd@e\x1fbody\0",
        "a\x1fa@b\x1fc\x1f\x1fbody\0",
    ] {
        assert_eq!(
            validate_git_log_records(bad_record, &policy, true),
            Err("malformed-git-log-record".to_owned()),
            "expected malformed-git-log-record for `{bad_record:?}`"
        );
    }

    assert_eq!(
        handle_git_log_output(false, b"", b"", &policy, true),
        Err("git-log-failed".to_owned())
    );
    assert_eq!(
        handle_git_log_output(true, good_record.as_bytes(), b"", &policy, true),
        Ok(())
    );
    Ok(())
}

#[test]
fn git_commit_range_fixture_validates_dco_and_ignores_show_signature() -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

    let policy = synthetic_policy();
    // Hermetic temp-dir Git fixture exercising rev-parse + git log on a non-empty range
    // (supports configurable MUNIO_TEST_TMPDIR, creates an unpredictable owner-only
    // directory atomically without pre-emptive deletion, and uses sanitized git_command).
    let temp_root = std::env::var_os("MUNIO_TEST_TMPDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let git_tmp = temp_root.join(format!(
        "munio-hygiene-git-range-{}-{nonce:x}-{seq}",
        std::process::id()
    ));
    #[cfg(unix)]
    let dir_builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let dir_builder = fs::DirBuilder::new();
    dir_builder.create(&git_tmp).map_err(|e| {
        format!(
            "atomic fixture dir create failed for {}: {e}",
            git_tmp.display()
        )
    })?;
    let _git_guard = TempDirGuard(git_tmp.clone());

    // Construct a real Git repository on disk using plain directory/file writes
    // (no `git init` / `git commit` chmod syscalls) so the end-to-end `git rev-parse`
    // and `git log` integration assertions execute hermetically even in chmod-restricted
    // sandboxes.
    fn test_sha1_hex(data: &[u8]) -> String {
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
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
            for (i, &word) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(word);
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
        let mut hex = String::with_capacity(40);
        for word in h {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }

    fn test_zlib_stored(raw: &[u8]) -> Result<Vec<u8>, String> {
        let len = u16::try_from(raw.len()).map_err(|_| "git-object-too-large".to_owned())?;
        let nlen = !len;
        let mut out = Vec::with_capacity(2 + 5 + raw.len() + 4);
        out.extend_from_slice(&[0x78, 0x01, 0x01]);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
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

    let git_dir = git_tmp.join(".git");
    fs::create_dir_all(git_dir.join("objects")).map_err(|e| e.to_string())?;
    fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = false\n[log]\n\tshowSignature = true\n",
    )
    .map_err(|e| e.to_string())?;

    let write_git_object = |kind: &str, body: &[u8]| -> Result<String, String> {
        let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
        raw.extend_from_slice(body);
        let oid = test_sha1_hex(&raw);
        let obj_dir = git_dir.join("objects").join(&oid[..2]);
        fs::create_dir_all(&obj_dir).map_err(|e| e.to_string())?;
        let compressed = test_zlib_stored(&raw)?;
        fs::write(obj_dir.join(&oid[2..]), compressed).map_err(|e| e.to_string())?;
        Ok(oid)
    };
    let empty_tree = write_git_object("tree", b"")?;
    let write_commit_with_identities = |parents: &[&str],
                                        author_name: &str,
                                        author_email: &str,
                                        committer_name: &str,
                                        committer_email: &str,
                                        message: &str|
     -> Result<String, String> {
        let mut payload = format!("tree {empty_tree}\n");
        for parent in parents {
            payload.push_str(&format!("parent {parent}\n"));
        }
        payload.push_str(&format!(
            "author {author_name} <{author_email}> 1796083200 +0000\n\
             committer {committer_name} <{committer_email}> 1796083200 +0000\n\n"
        ));
        payload.push_str(message);
        payload.push('\n');
        let oid = write_git_object("commit", payload.as_bytes())?;
        fs::write(git_dir.join("refs/heads/main"), format!("{oid}\n"))
            .map_err(|e| e.to_string())?;
        Ok(oid)
    };
    let write_commit = |parents: &[&str], message: &str| -> Result<String, String> {
        write_commit_with_identities(
            parents,
            "Test Author",
            "author@example.org",
            "Test Committer",
            "author@example.org",
            message,
        )
    };

    fs::write(git_tmp.join("a.txt"), "initial\n").map_err(|e| e.to_string())?;
    let c1 = write_commit(
        &[],
        "chore: initial\n\nSigned-off-by: Test Author <author@example.org>",
    )?;
    let c2 = write_commit(
        &[&c1],
        "feat: signed commit\n\nSigned-off-by: Test Author <author@example.org>",
    )?;
    assert_eq!(
        validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
        Ok(())
    );
    let _c3 = write_commit(&[&c2], "feat: missing dco trailer")?;
    assert_eq!(
        validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
        Err("missing-dco-signoff".to_owned())
    );

    // Merge commits in a range must also carry a valid DCO trailer.
    let c_side = write_commit(
        &[&c2],
        "feat: side commit\n\nSigned-off-by: Test Author <author@example.org>",
    )?;
    let c_base = write_commit(
        &[&c2],
        "feat: base commit\n\nSigned-off-by: Test Author <author@example.org>",
    )?;
    let _c_merge_unsigned = write_commit(&[&c_base, &c_side], "merge: unsigned merge commit")?;
    assert_eq!(
        validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
        Err("missing-dco-signoff".to_owned())
    );
    let _c_merge_signed = write_commit(
        &[&c_base, &c_side],
        "merge: signed merge commit\n\nSigned-off-by: Test Author <author@example.org>",
    )?;
    assert_eq!(
        validate_git_commit_range_with_policy(&git_tmp, "HEAD~1..HEAD", &policy, true),
        Ok(())
    );
    // Hermetic end-to-end git-range checks for legitimate identity, labelled author,
    // labelled committer, and labelled DCO sign-off names (zero chmod syscalls).
    let mut id_policy = policy.clone();
    id_policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch").map_err(|e| e.to_string())?, 1);
    id_policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel").map_err(|e| e.to_string())?);
    let c_legit = write_commit_with_identities(
        &[&c2],
        "Jane Doe",
        "jane@example.org",
        "Jane Doe",
        "jane@example.org",
        "feat(core): add parser\n\nSigned-off-by: Jane Doe <jane@example.org>",
    )?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &git_tmp,
            &format!("{c2}..{c_legit}"),
            &id_policy,
            true
        ),
        Ok(())
    );
    let c_second_author = write_commit_with_identities(
        &[&c_legit],
        "Bob Maintainer",
        "bob@example.org",
        "Bob Maintainer",
        "bob@example.org",
        "feat(core): follow-up\n\nSigned-off-by: Bob Maintainer <bob@example.org>",
    )?;
    let multi_commit_ids = collect_commit_range_identities(&git_tmp, &c2, &c_second_author)?;
    assert_eq!(
        multi_commit_ids,
        BTreeSet::from([
            "bob maintainer".to_owned(),
            "bob@example.org".to_owned(),
            "jane doe".to_owned(),
            "jane@example.org".to_owned(),
        ])
    );
    let two_author_policy = crate::evidence::GatekeeperPolicy {
        activation_enabled: true,
        authority: "munio-gatekeeper".to_owned(),
        expected_app_id: 5_978_459,
        required_check_context: "munio/gatekeeper".to_owned(),
        allowed_ruleset_source_type: "Repository".to_owned(),
        minimum_independent_reviews: 2,
        emergency_pre_merge_reviews: 1,
        emergency_sec_deadline_hours: 72,
        max_evidence_validity_hours: 24,
    };
    let two_author_reviewers: BTreeSet<String> =
        BTreeSet::from(["jane-doe".to_owned(), "carol-rev".to_owned()]);
    let two_author_sec = BTreeSet::from(["sec-lead".to_owned()]);
    let two_author_aliases = BTreeMap::from([(
        "jane-doe".to_owned(),
        BTreeSet::from(["jane@example.org".to_owned()]),
    )]);
    let two_author_non_reviewers: BTreeSet<String> = BTreeSet::new();
    let two_author_ctx = crate::evidence::ContributionIdentityContext {
        registered_reviewers: &two_author_reviewers,
        registered_security_authorizers: &two_author_sec,
        identity_aliases: &two_author_aliases,
        non_reviewer_contributors: &two_author_non_reviewers,
        excluded_identities: &multi_commit_ids,
    };
    let digest_a = "a".repeat(64);
    let digest_b = "b".repeat(64);
    let sig_hex = format!("sig:v1:{}", "c".repeat(64));
    let two_author_payload = format!(
        r#"{{"authority":"munio-gatekeeper","verdict":"PASS","review_mode":"standard","reviews":[{{"reviewer_id":"jane-doe","verdict":"PASS","commit_sha":"{c_second_author}","attestation_digest":"{digest_a}"}},{{"reviewer_id":"carol-rev","verdict":"PASS","commit_sha":"{c_second_author}","attestation_digest":"{digest_b}"}}],"commit_sha":"{c_second_author}","issued_at_unix":1700000000,"expires_at_unix":1700003600,"signature":"{sig_hex}"}}"#
    );
    assert_eq!(
        crate::evidence::verify_authenticated_evidence(
            &two_author_payload,
            &two_author_policy,
            &c_second_author,
            1_700_000_100,
            &two_author_ctx,
        ),
        Err("non-independent-reviewer-identity".to_owned())
    );
    let c_bad_author = write_commit_with_identities(
        &[&c2],
        "Epoch 1 Contributor",
        "author@example.org",
        "Jane Doe",
        "jane@example.org",
        "feat(core): add parser\n\nSigned-off-by: Jane Doe <jane@example.org>",
    )?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &git_tmp,
            &format!("{c2}..{c_bad_author}"),
            &id_policy,
            true
        ),
        Err("forbidden-transient-planning-label".to_owned())
    );
    let c_bad_committer = write_commit_with_identities(
        &[&c2],
        "Jane Doe",
        "jane@example.org",
        "Channel A Maintainer",
        "jane@example.org",
        "feat(core): add parser\n\nSigned-off-by: Jane Doe <jane@example.org>",
    )?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &git_tmp,
            &format!("{c2}..{c_bad_committer}"),
            &id_policy,
            true
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let c_bad_dco = write_commit_with_identities(
        &[&c2],
        "Jane Doe",
        "jane@example.org",
        "Jane Doe",
        "jane@example.org",
        "feat(core): add parser\n\nSigned-off-by: Epoch 2 Reviewer <jane@example.org>",
    )?;
    assert_eq!(
        validate_git_commit_range_with_policy(
            &git_tmp,
            &format!("{c2}..{c_bad_dco}"),
            &id_policy,
            true
        ),
        Err("forbidden-transient-planning-label".to_owned())
    );
    assert_eq!(scan_tree_for_internal_endpoints(&git_tmp, &policy), Ok(()));

    assert_eq!(
        handle_git_log_output(true, b"bad\xffutf8", b"", &policy, false),
        Err("non-utf8-git-log".to_owned())
    );

    // Option injection and nonexistent revisions must fail closed before/during rev-parse.
    assert_eq!(
        validate_git_commit_range_with_policy(&git_tmp, "--output=/tmp/pwn", &policy, true),
        Err("invalid-git-range".to_owned())
    );
    assert_eq!(
        validate_git_commit_range_with_policy(
            &git_tmp,
            "nonexistent-rev-abc..nonexistent-rev-def",
            &policy,
            true
        ),
        Err("invalid-git-range".to_owned())
    );
    Ok(())
}

#[test]
fn tree_scan_skips_git_and_target_and_catches_real_leaks() -> Result<(), String> {
    let guard = create_private_temp_dir("munio-hygiene-scan")?;
    let base = guard.0.clone();
    let policy = synthetic_policy();

    fs::create_dir_all(base.join(".git")).map_err(|e| e.to_string())?;
    fs::create_dir_all(base.join("target")).map_err(|e| e.to_string())?;
    fs::create_dir_all(base.join("sub")).map_err(|e| e.to_string())?;
    let leak = format!(
        "https://registry.{}",
        ["corp", "example", "internal"].join(".")
    );
    fs::write(base.join(".git/ignored.txt"), &leak).map_err(|e| e.to_string())?;
    fs::write(base.join("target/ignored.txt"), &leak).map_err(|e| e.to_string())?;
    fs::write(base.join("sub/nested.txt"), "clean nested file").map_err(|e| e.to_string())?;
    fs::write(base.join("clean.txt"), "https://github.com/anattix/munio")
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&base, base.join("loop_link")).map_err(|e| e.to_string())?;
    }

    // A broken `.git` directory fails closed under `scan_tree_for_internal_endpoints`.
    assert_eq!(
        scan_tree_for_internal_endpoints(&base, &policy),
        Err("git-ls-files-failed".to_owned())
    );

    // The non-Git directory walker itself skips `.git` and root `target/`.
    assert_eq!(scan_dir_no_symlinks(&base, &policy, true), Ok(()));

    fs::write(base.join("leaked.txt"), &leak).map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&base, &policy, true),
        Err("forbidden-internal-endpoint".to_owned())
    );
    let _ = fs::remove_file(base.join("leaked.txt"));

    fs::write(base.join("neutrality.txt"), "Review by bramble").map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&base, &policy, true),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    Ok(())
}

#[test]
fn git_tracked_scan_ignores_untracked_skips_symlinks_and_catches_tracked_leaks()
-> Result<(), String> {
    let guard = create_private_temp_dir("munio-hygiene-git")?;
    let repo = guard.0.clone();
    let policy = synthetic_policy();
    fs::write(
        repo.join("clean.txt"),
        "Independent maintainer verification",
    )
    .map_err(|e| e.to_string())?;
    fs::write(repo.join("untracked_leak.txt"), "Review by bramble").map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(repo.join("untracked_leak.txt"), repo.join("link_leak.txt"))
            .map_err(|e| e.to_string())?;
    }

    #[cfg(unix)]
    let tracked_clean: &[u8] = b"clean.txt\0link_leak.txt\0";
    #[cfg(not(unix))]
    let tracked_clean: &[u8] = b"clean.txt\0";
    assert_eq!(
        scan_git_ls_files_output(&repo, tracked_clean, &policy),
        Ok(())
    );

    fs::write(repo.join("tracked_leak.txt"), "Review by quux_agent").map_err(|e| e.to_string())?;
    let tracked_bad = b"clean.txt\0tracked_leak.txt\0";
    assert_eq!(
        scan_git_ls_files_output(&repo, tracked_bad, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );

    // Invisible format/bidi/joiner chars, fullwidth ASCII, and Cyrillic/Greek homoglyphs
    // must not bypass term or numbered-prefix detection.
    for evasive in [
        "bram\u{200B}ble",
        "bram\u{00AD}ble",
        "bram\u{180B}ble",
        "bram\u{180F}ble",
        "bram\u{2060}ble",
        "bram\u{2063}ble",
        "bram\u{0301}ble",
        "bram\u{034F}ble",
        "bram\u{3164}ble",
        "bram\u{FFF9}ble",
        "bram\u{1D173}ble",
        "bram\u{E0001}ble",
        "\u{FEFF}bramble",
        "\u{FF22}\u{FF52}\u{FF41}\u{FF4D}\u{FF42}\u{FF4C}\u{FF45}",
        "\u{1D401}\u{1D42B}\u{1D41A}\u{1D426}\u{1D41B}\u{1D425}\u{1D41E}",
        "brambl\u{00E9}",
        "brambl\u{0435}",
        "brambl\u{03B5}",
        "quux\u{2002}agent",
        "quux\u{1680}agent",
        "quux\u{205F}agent",
        "score 45\u{2044}50",
        "score 45\u{2215}50",
        "score 45\u{FF0F}50",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(evasive, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected rejection for evasive normalization case"
        );
    }
    assert_eq!(
        normalize_for_hygiene("\u{1D04}\u{0251}\u{2044}\u{2215}\u{FF0F}"),
        "ca///"
    );

    // Affixed hashed stems (`<stem><digits><optional letter>`) must be caught while
    // unrelated alphabetic suffixes remain accepted.
    let hashed_stem_policy = TextHygienePolicy {
        forbidden_term_sha256: BTreeSet::from([
            try_sha256_hex(b"bramble").map_err(|e| e.to_string())?
        ]),
        ..TextHygienePolicy::default()
    };
    for affixed in ["bramble4", "bramble4o", "bramble7b", "bramble12"] {
        assert_eq!(
            validate_public_neutrality_with_policy(affixed, &hashed_stem_policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected affixed stem rejection for `{affixed}`"
        );
    }
    assert_eq!(
        validate_public_neutrality_with_policy("bramblea", &hashed_stem_policy),
        Ok(())
    );
    assert_eq!(
        normalize_for_hygiene(
            "\u{1D7CE}\u{1D7D7}\u{212C}\u{2102}\u{2130}\u{2131}\u{210A}\u{210B}\u{2110}\u{2112}\u{2133}\u{2115}\u{2134}\u{2119}\u{211A}\u{211B}\u{2124}\u{00E0}\u{00E7}\u{00E9}\u{00ED}\u{00F1}\u{00F6}\u{00FC}\u{00FD}"
        ),
        "09bcefghilmnopqrzaceinouy"
    );
    assert_eq!(
        normalize_for_hygiene(
            "\u{0101}\u{0107}\u{010F}\u{0113}\u{011D}\u{0125}\u{012B}\u{0135}\u{0137}\u{013A}\u{0144}\u{014D}\u{0155}\u{015B}\u{0163}\u{016B}\u{0175}\u{0177}\u{017A}"
        ),
        "acdeghijklnorstuwyz"
    );

    // Numbered labels with an optional trailing ASCII letter suffix must be caught
    // in both plaintext and hashed prefix modes.
    let hashed_prefix_policy = TextHygienePolicy {
        numbered_prefix_sha256: BTreeMap::from([(
            try_sha256_hex(b"lot").map_err(|e| e.to_string())?,
            1,
        )]),
        ..TextHygienePolicy::default()
    };
    for suffixed in [
        "lot 1a",
        "lot-1b",
        "lot_2c",
        "lot0a",
        "lo\u{2063}t 1a",
        "lot 12345",
        "lot 1234567",
        "lot1234567",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(suffixed, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected plaintext numbered-prefix rejection for `{suffixed}`"
        );
        assert_eq!(
            validate_public_neutrality_with_policy(suffixed, &hashed_prefix_policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected hashed numbered-prefix rejection for `{suffixed}`"
        );
    }

    // Relative file paths, directory names, and symlink targets must be scanned in
    // deterministic sorted order inside isolated fixtures.
    assert_eq!(
        scan_git_ls_files_output(&repo, b"docs/lot0-notes.md\0", &policy),
        Err("forbidden-transient-planning-label".to_owned())
    );
    let dir_check = repo.join("dircheck");
    fs::create_dir_all(dir_check.join("lot-1")).map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&dir_check, &policy, true),
        Err("forbidden-transient-planning-label".to_owned())
    );
    // Adversarial creation order: create zzz first, aaa second; sorted traversal must
    // consistently report aaa's violation first regardless of filesystem readdir order.
    let order_check = repo.join("ordercheck");
    fs::create_dir_all(order_check.join("zzz-lot-1")).map_err(|e| e.to_string())?;
    fs::write(order_check.join("aaa.txt"), "bramble\n").map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&order_check, &policy, true),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let _ = fs::remove_dir_all(&dir_check);
    let _ = fs::remove_dir_all(&order_check);
    #[cfg(unix)]
    {
        let bad_link_dir = repo.join("symcheck");
        fs::create_dir_all(&bad_link_dir).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(
            repo.join("bramble-target.txt"),
            bad_link_dir.join("ok.link"),
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            scan_dir_no_symlinks(&bad_link_dir, &policy, true),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            scan_git_ls_files_output(&repo, b"symcheck/ok.link\0", &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
    }

    // Exercise all Cyrillic & Greek confusable foldings cleanly.
    assert_eq!(
        normalize_for_hygiene(
            "\u{0430}\u{0432}\u{0441}\u{0435}\u{043D}\u{0456}\u{0458}\u{043A}\u{043C}\u{043E}\u{0440}\u{0455}\u{0442}\u{0445}\u{0443}"
        ),
        "abcehijkmnopstxy".replace("mn", "m")
    );
    assert_eq!(
        normalize_for_hygiene(
            "\u{03B1}\u{03B2}\u{03B5}\u{03B6}\u{03B7}\u{03B9}\u{03BA}\u{03BC}\u{03BD}\u{03BF}\u{03C1}\u{03C4}\u{03C5}\u{03C7}"
        ),
        "abezhikmnoptyx"
    );

    // Pinned baseline enforcement must reject weakened rule files and digest mismatches.
    let baseline = pinned_baseline_policy()?;
    let dummy_policy = parse_text_hygiene_rules(&format!(
        "term_sha256 = {}\n",
        try_sha256_hex(b"dummy-only-token").map_err(|e| e.to_string())?
    ))?;
    assert_eq!(
        dummy_policy.enforces_baseline(&baseline),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut missing_prefix = baseline.clone();
    missing_prefix.numbered_prefix_sha256.clear();
    assert_eq!(
        missing_prefix.enforces_baseline(&baseline),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut weaker_digits = baseline.clone();
    for digits in weaker_digits.numbered_prefix_sha256.values_mut() {
        *digits = 2;
    }
    assert_eq!(
        weaker_digits.enforces_baseline(&baseline),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut wrong_ratio = baseline.clone();
    wrong_ratio.ratio_denominators = BTreeSet::from([50]);
    assert_eq!(
        wrong_ratio.enforces_baseline(&baseline),
        Err("hygiene-rules-weakened".to_owned())
    );
    let bad_root = repo.join("tampered-root");
    fs::create_dir_all(bad_root.join("ci")).map_err(|e| e.to_string())?;
    fs::write(
        bad_root.join(DEFAULT_RULES_REL_PATH),
        format!(
            "term_sha256 = {}\n",
            try_sha256_hex(b"dummy-only-token").map_err(|e| e.to_string())?
        ),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        load_pinned_text_hygiene_rules(&bad_root),
        Err("hygiene-rules-digest-mismatch".to_owned())
    );

    // Rules parser error branches.
    for bad_rules in [
        "missing_equals\n",
        "term = \n",
        "term_sha256 = not-hex\n",
        "numbered_prefix = missing_colon\n",
        "numbered_prefix = foo:0\n",
        "numbered_prefix_sha256 = missing_colon\n",
        "numbered_prefix_sha256 = not-hex:2\n",
        "ratio_denominator = 0\n",
        "ratio_denominator = abc\n",
        "unknown_key = 1\n",
    ] {
        assert_eq!(
            parse_text_hygiene_rules(bad_rules),
            Err("invalid-hygiene-rules".to_owned()),
            "expected invalid-hygiene-rules for `{bad_rules}`"
        );
    }

    // Invalid UTF-8 files, non-UTF-8 tracked paths, missing tracked files, and binary formats
    // whose compressed/encoded streams cannot be audited must fail closed; forbidden text
    // inside a file with an accepted binary prefix must be rejected as a neutrality violation.
    assert_eq!(
        scan_git_ls_files_output(&repo, b"bad\xffname.txt\0", &policy),
        Err("non-utf8-tracked-path".to_owned())
    );
    assert_eq!(
        scan_git_ls_files_output(&repo, b"missing-tracked-file.txt\0", &policy),
        Err("missing-tracked-file".to_owned())
    );
    fs::write(repo.join("bad_utf8.txt"), b"clean\xff").map_err(|e| e.to_string())?;
    assert_eq!(
        scan_git_ls_files_output(&repo, b"bad_utf8.txt\0", &policy),
        Err("invalid-utf8-repository-file".to_owned())
    );
    let fallback_dir = repo.join("fallback");
    fs::create_dir_all(&fallback_dir).map_err(|e| e.to_string())?;
    for (name, bytes) in [
        ("icon.png", &b"\x89PNG\r\n\x1a\n\xff"[..]),
        ("fav.ico", &b"\x00\x00\x01\x00\xff"[..]),
        ("pic.jpg", &b"\xFF\xD8\xFF\xe0"[..]),
        ("img.webp", &b"RIFF\x00\x00\x00\x00WEBP\xff"[..]),
        ("font.woff", &b"wOFF\x00\x01"[..]),
        ("font.woff2", &b"wOF2\x00\x01"[..]),
        ("doc.pdf", &b"%PDF-1.7\n"[..]),
        ("mod.wasm", &b"\x00asm\x01\x00\x00\x00"[..]),
    ] {
        let p = fallback_dir.join(name);
        fs::write(&p, bytes).map_err(|e| e.to_string())?;
        assert_eq!(
            scan_file_bytes(&p, &policy),
            Err("unverifiable-binary-file".to_owned()),
            "binary format `{name}` must fail closed"
        );
        let _ = fs::remove_file(&p);
    }
    // Forbidden text hidden after a valid binary magic prefix (both UTF-8 PDF and non-UTF-8 PNG/WASM)
    // must be rejected as a neutrality violation rather than bypassed.
    let pdf_with_leak = fallback_dir.join("leak.pdf");
    fs::write(&pdf_with_leak, b"%PDF-1.7\n(bramble metadata)\n").map_err(|e| e.to_string())?;
    assert_eq!(
        scan_file_bytes(&pdf_with_leak, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let _ = fs::remove_file(&pdf_with_leak);
    let png_with_leak = fallback_dir.join("leak.png");
    fs::write(
        &png_with_leak,
        b"\x89PNG\r\n\x1a\n\xff\x00tEXtComment\x00bramble\x00",
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        scan_file_bytes(&png_with_leak, &policy),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    let _ = fs::remove_file(&png_with_leak);

    fs::write(fallback_dir.join("spoof.png"), b"clean text payload").map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&fallback_dir, &policy, true),
        Err("mislabeled-binary-file".to_owned())
    );
    let _ = fs::remove_file(fallback_dir.join("spoof.png"));
    fs::write(fallback_dir.join("bad.txt"), b"clean\xff").map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&fallback_dir, &policy, true),
        Err("invalid-utf8-repository-file".to_owned())
    );
    // Malformed identity framing (control chars, missing @/domain, injected \x1f in body)
    // must fail closed.
    for bad_record in [
        "Bad\x07Name\x1fuser@example.com\x1fComm\x1fcomm@example.com\x1fmsg\0",
        "Author\x1fnot-an-email\x1fComm\x1fcomm@example.com\x1fmsg\0",
        "Author\x1fuser@nodot\x1fComm\x1fcomm@example.com\x1fmsg\0",
        "Author\x1fuser@example.com\x1fComm\x1fcomm@example.com\x1fmsg\x1finjected\0",
    ] {
        assert_eq!(
            validate_git_log_records(bad_record, &policy, false),
            Err("malformed-git-log-record".to_owned())
        );
    }
    Ok(())
}

#[test]
fn commit_identity_emails_enforce_literal_and_hashed_vocabulary_across_separators()
-> Result<(), munio_crypto::digest::DigestError> {
    let mut policy = TextHygienePolicy::default();
    policy.forbidden_terms.push("quartz".to_owned());
    policy
        .forbidden_term_sha256
        .insert(try_sha256_hex(b"cobalt")?);
    policy
        .numbered_prefix_sha256
        .insert(try_sha256_hex(b"epoch")?, 1);
    policy
        .lettered_prefix_sha256
        .insert(try_sha256_hex(b"channel")?);
    policy.forbidden_domains.insert("corp.internal".to_owned());

    let record = |ae: &str, ce: &str, dco_email: &str| {
        format!(
            "Jane Doe\x1f{ae}\x1fJane Doe\x1f{ce}\x1ffeat(core): add parser\n\nSigned-off-by: Jane Doe <{dco_email}>\n\0"
        )
    };

    // Clean control passes.
    assert_eq!(
        validate_git_log_records(
            &record("jane@example.org", "jane@example.org", "jane@example.org"),
            &policy,
            true,
        ),
        Ok(())
    );

    // Literal forbidden term in author, committer, and matching DCO email positions
    // across local-part and domain-label separators (+, ., _, -).
    for (ae, ce, dco) in [
        (
            "jane+quartz@example.org",
            "jane@example.org",
            "jane@example.org",
        ),
        (
            "jane@example.org",
            "ops_quartz.bot@example.org",
            "jane@example.org",
        ),
        (
            "jane@example.org",
            "jane@example.org",
            "jane@quartz-lab.example.org",
        ),
    ] {
        let dco_record = if dco != ae && dco != ce {
            // Ensure matching DCO trailer carries the bad email by matching author/committer
            // on a separate case below; here check author/committer or DCO directly.
            record(dco, "jane@example.org", dco)
        } else {
            record(ae, ce, dco)
        };
        assert_eq!(
            validate_git_log_records(&dco_record, &policy, true),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected literal forbidden term rejection for ({ae}, {ce}, {dco})"
        );
    }

    // Hashed forbidden term across `@` separator and domain/local separators in all 3 positions.
    for (ae, ce, dco) in [
        (
            "cob@alt.example.org",
            "jane@example.org",
            "jane@example.org",
        ),
        (
            "jane@example.org",
            "jane-cobalt@example.org",
            "jane@example.org",
        ),
        (
            "jane@cobalt.example.org",
            "jane@example.org",
            "jane@cobalt.example.org",
        ),
    ] {
        assert_eq!(
            validate_git_log_records(&record(ae, ce, dco), &policy, true),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected hashed forbidden term rejection for ({ae}, {ce}, {dco})"
        );
    }

    // Hashed lettered and numbered prefix rules in emails (including across `@`).
    assert_eq!(
        validate_git_log_records(
            &record(
                "jane+channel_a@example.org",
                "jane@example.org",
                "jane@example.org"
            ),
            &policy,
            true,
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_git_log_records(
            &record(
                "jane@example.org",
                "epoch@1.example.org",
                "jane@example.org"
            ),
            &policy,
            true,
        ),
        Err("forbidden-transient-planning-label".to_owned())
    );

    // Endpoint/domain restriction still applies.
    let internal_email = ["jane@corp", "internal"].join(".");
    assert_eq!(
        validate_git_log_records(
            &record(&internal_email, "jane@example.org", "jane@example.org"),
            &policy,
            true,
        ),
        Err("forbidden-internal-endpoint".to_owned())
    );
    Ok(())
}

#[test]
fn git_tree_scan_fails_closed_on_spawn_and_exit_errors() -> Result<(), String> {
    let base_tmp = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let root = base_tmp.join(format!("munio-git-scan-fail-closed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    fs::write(root.join("clean.txt"), "hello world\n").map_err(|e| e.to_string())?;

    let policy = TextHygienePolicy::default();
    // Without `.git`, the directory walker handles the tree cleanly.
    assert_eq!(scan_tree_for_internal_endpoints(&root, &policy), Ok(()));

    // With `.git` present, a missing git binary must fail closed instead of walking.
    fs::write(
        root.join(".git"),
        "gitdir: /nonexistent/munio-missing-gitdir\n",
    )
    .map_err(|e| e.to_string())?;
    let spawn_err = scan_tree_for_internal_endpoints_with_git(
        &root,
        "/nonexistent/munio-missing-git-bin",
        &policy,
    );
    assert!(
        matches!(spawn_err, Err(ref msg) if msg.starts_with("git-ls-files-spawn-failed:")),
        "expected spawn failure, got {spawn_err:?}"
    );

    // With `.git` present and real `git` exiting non-zero, scanning must fail closed.
    let exit_err = scan_tree_for_internal_endpoints(&root, &policy);
    assert_eq!(exit_err, Err("git-ls-files-failed".to_owned()));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn git_patch_size_limits_and_commit_identity_collection_enforce_boundaries() {
    let policy = TextHygienePolicy::default();
    // Exact boundary passes; +1 byte fails closed with `oversized-hygiene-input`.
    assert_eq!(
        validate_git_patch_added_content_with_limit("@@ -0,0 +1 @@\n+abcd\n", &policy, 5),
        Ok(())
    );
    assert_eq!(
        validate_git_patch_added_content_with_limit("@@ -0,0 +1 @@\n+abcde\n", &policy, 5),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        validate_git_patch_added_content_with_limits(
            "diff --git a/a.txt b/a.txt\n@@ -0,0 +1 @@\n+abcd\n\
             diff --git a/b.txt b/b.txt\n@@ -0,0 +1 @@\n+efgh\n",
            &policy,
            5,
            10,
        ),
        Ok(())
    );
    assert_eq!(
        validate_git_patch_added_content_with_limits(
            "diff --git a/a.txt b/a.txt\n@@ -0,0 +1 @@\n+abcde\n",
            &policy,
            5,
            10,
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        validate_git_patch_added_content_with_limits(
            "diff --git a/a.txt b/a.txt\n@@ -0,0 +1,2 @@\n+ab\n+cd\n",
            &policy,
            5,
            10,
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        validate_git_patch_added_content_with_limits(
            "diff --git a/a.txt b/a.txt\n@@ -0,0 +1 @@\n+abcd\n\
             diff --git a/b.txt b/b.txt\n@@ -0,0 +1 @@\n+efgh\n\
             diff --git a/c.txt b/c.txt\n@@ -0,0 +1 @@\n+i\n",
            &policy,
            5,
            10,
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        handle_git_patch_output_with_limits(true, b"@@ -0,0 +1 @@\n+ab\n", b"", &policy, 18, 3, 8),
        Ok(())
    );
    assert_eq!(
        handle_git_patch_output_with_limits(true, b"@@ -0,0 +1 @@\n+abc\n", b"", &policy, 18, 8, 8),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        handle_git_patch_output_with_limits(true, b"@@ -0,0 +1 @@\n+ab\n", b"", &policy, 32, 2, 8),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        handle_git_patch_output_with_limits(
            true,
            b"diff --git a/a.txt b/a.txt\n@@ -0,0 +1 @@\n+ab\ndiff --git a/b.txt b/b.txt\n@@ -0,0 +1 @@\n+cd\n",
            b"",
            &policy,
            128,
            3,
            5
        ),
        Err("oversized-hygiene-input".to_owned())
    );

    // `parse_commit_identities` validates 5-field structure, trims, lowercases, and rejects
    // malformed or delimiter-injected records.
    let parsed = parse_commit_identities(
        " Alice \x1fAlice@Example.Org\x1f Bob \x1fbob@example.org\x1fsubject\0",
    );
    assert_eq!(
        parsed,
        Ok(BTreeSet::from([
            "alice".to_owned(),
            "alice@example.org".to_owned(),
            "bob".to_owned(),
            "bob@example.org".to_owned(),
        ]))
    );
    for malformed in [
        "",
        " \x1falice@example.org\x1fBob\x1fbob@example.org\x1fmsg\0",
        "Alice\x1falice@example.org\x1f \x1fbob@example.org\x1fmsg\0",
        "Alice\x1f\x1fAlice@Example.Org\x1f ",
        "Alice\x1fnot-an-email\x1fBob\x1fbob@example.org\x1fmsg\0",
        "Alice\x1falice@example.org\x1fBob\x1fnot-an-email\x1fmsg\0",
        "Alice\nInject\x1falice@example.org\x1fBob\x1fbob@example.org\x1fmsg\0",
        "Alice\x1falice@example.org\x1fBob\x1fbob@example.org\x1fmsg\x1finjected\0",
    ] {
        assert_eq!(
            parse_commit_identities(malformed),
            Err("commit-identity-unavailable".to_owned())
        );
    }

    // `handle_commit_identity_log_output` preserves underlying Git failure classifications
    // (`missing-git-object`, `git-repository-not-found`) while falling back to
    // `commit-identity-unavailable` on generic or malformed log output.
    assert_eq!(
        handle_commit_identity_log_output(
            true,
            b"Alice\x1falice@example.org\x1fBob\x1fbob@example.org\x1fsubject\0",
            b"",
        ),
        Ok(BTreeSet::from([
            "alice".to_owned(),
            "alice@example.org".to_owned(),
            "bob".to_owned(),
            "bob@example.org".to_owned(),
        ]))
    );
    assert_eq!(
        handle_commit_identity_log_output(true, &[0xFF, 0xFE], b""),
        Err("commit-identity-unavailable".to_owned())
    );
    assert_eq!(
        handle_commit_identity_log_output(false, b"", b"fatal: bad object deadbeef\n"),
        Err("missing-git-object".to_owned())
    );
    assert_eq!(
        handle_commit_identity_log_output(
            false,
            b"",
            b"fatal: not a git repository (or any of the parent directories): .git\n",
        ),
        Err("git-repository-not-found".to_owned())
    );
    assert_eq!(
        handle_commit_identity_log_output(false, b"", b"fatal: unrecognized log error\n"),
        Err("commit-identity-unavailable".to_owned())
    );

    // `collect_commit_range_identities` preserves specific Git errors (`git-repository-not-found`,
    // `unrepresentable-git-ceiling`) instead of collapsing every failure.
    let non_git = std::env::temp_dir();
    assert_eq!(
        collect_commit_range_identities(&non_git, "HEAD~1", "HEAD"),
        Err("git-repository-not-found".to_owned())
    );
    #[cfg(unix)]
    {
        let colon_path = std::path::PathBuf::from("/tmp/munio:colon/repo");
        assert_eq!(
            collect_commit_range_identities(&colon_path, "HEAD~1", "HEAD"),
            Err("unrepresentable-git-ceiling".to_owned())
        );
    }
}

#[test]
fn raw_blob_parser_and_strict_patch_utf8_decoding() {
    let raw = b"\n:000000 100644 0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 A\0src/lib.rs\0";
    assert_eq!(
        parse_git_raw_added_blobs(raw),
        Ok(vec![(
            "100644".to_owned(),
            "1111111111111111111111111111111111111111".to_owned(),
            "src/lib.rs".to_owned(),
        )])
    );
    let raw_type_change = b"\n:120000 100644 2222222222222222222222222222222222222222 3333333333333333333333333333333333333333 T\0docs/link.md\0";
    assert_eq!(
        parse_git_raw_added_blobs(raw_type_change),
        Ok(vec![(
            "100644".to_owned(),
            "3333333333333333333333333333333333333333".to_owned(),
            "docs/link.md".to_owned(),
        )])
    );
    assert_eq!(
        parse_git_raw_added_blobs(b"malformed\0"),
        Err("git-log-failed".to_owned())
    );
    assert_eq!(
        handle_git_patch_output(true, &[0xFF, 0xFE], b"", &TextHygienePolicy::default()),
        Err("invalid-utf8-repository-file".to_owned())
    );
}

#[test]
fn bounded_git_subprocess_enforces_output_limits_and_timeouts() -> Result<(), String> {
    assert_eq!(DEFAULT_GIT_COMMAND_TIMEOUT, Duration::from_secs(60));
    assert_eq!(GIT_POLL_INITIAL_INTERVAL, Duration::from_millis(15));
    assert_eq!(GIT_POLL_MAX_INTERVAL, Duration::from_millis(250));
    assert_eq!(
        next_git_poll_interval(Duration::from_millis(15)),
        Duration::from_millis(30)
    );
    assert_eq!(
        next_git_poll_interval(Duration::from_millis(30)),
        Duration::from_millis(60)
    );
    assert_eq!(
        next_git_poll_interval(Duration::from_millis(60)),
        Duration::from_millis(120)
    );
    assert_eq!(
        next_git_poll_interval(Duration::from_millis(120)),
        Duration::from_millis(240)
    );
    assert_eq!(
        next_git_poll_interval(Duration::from_millis(240)),
        Duration::from_millis(250)
    );
    assert_eq!(
        next_git_poll_interval(Duration::MAX),
        Duration::from_millis(250)
    );

    let mut ok_cmd = Command::new("sh");
    ok_cmd.args(["-c", "printf '12345'"]);
    let out = run_git_command_bounded(&mut ok_cmd, 5, 64)?;
    assert!(out.success && out.stdout == b"12345" && out.stderr.is_empty());
    let mut stdin_cmd = Command::new("sh");
    stdin_cmd.args(["-c", "cat"]);
    let stdin_out =
        run_git_command_bounded_with_input(&mut stdin_cmd, b"hello-batch\n".to_vec(), 64, 64)?;
    assert!(
        stdin_out.success && stdin_out.stdout == b"hello-batch\n" && stdin_out.stderr.is_empty()
    );
    let mut over_cmd = Command::new("sh");
    over_cmd.args(["-c", "printf '123456'"]);
    assert_eq!(
        run_git_command_bounded(&mut over_cmd, 5, 64),
        Err("oversized-hygiene-input".to_owned())
    );

    // Redirect LLVM coverage output for abruptly-killed child helpers into a private test temp dir
    // outside `CARGO_LLVM_COV_TARGET_DIR` so SIGKILL during exit cannot leave a truncated `.profraw`
    // file in the shared `cargo llvm-cov` artifact directory.
    let profraw_guard = create_private_temp_dir("munio-hygiene-killed-profraw")?;
    let profraw_pattern = profraw_guard.0.join("killed-helper-%p.profraw");
    let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let helper_cmd = |mode: &str| {
        let mut cmd = Command::new(&self_exe);
        cmd.args([
            "--exact",
            "hygiene::tests::git::bounded_subprocess_test_helper",
            "--ignored",
            "--quiet",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("MUNIO_TEST_BOUNDED_SUBPROCESS_MODE", mode);
        if std::env::var_os("LLVM_PROFILE_FILE").is_some() {
            cmd.env("LLVM_PROFILE_FILE", &profraw_pattern);
        }
        cmd
    };

    let start_stdout_kill = Instant::now();
    let mut sleeping_stdout = helper_cmd("stdout_overflow");
    assert_eq!(
        run_git_command_bounded_with_timeout(
            &mut sleeping_stdout,
            512,
            512,
            Duration::from_secs(10),
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert!(start_stdout_kill.elapsed() < CONTAINMENT_HANG_CEILING);

    let start_stderr_kill = Instant::now();
    let mut sleeping_stderr = helper_cmd("stderr_overflow");
    assert_eq!(
        run_git_command_bounded_with_timeout(
            &mut sleeping_stderr,
            512,
            512,
            Duration::from_secs(10),
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert!(start_stderr_kill.elapsed() < CONTAINMENT_HANG_CEILING);

    let start_timeout = Instant::now();
    let mut hanging_cmd = helper_cmd("sleep");
    assert_eq!(
        run_git_command_bounded_with_timeout(
            &mut hanging_cmd,
            512,
            512,
            Duration::from_millis(150),
        ),
        Err("git-command-timed-out".to_owned())
    );
    assert!(start_timeout.elapsed() < CONTAINMENT_HANG_CEILING);

    // Cross-platform verification of injectable reader-start and stdin-writer-start failures
    // with teardown-error propagation via `GitRunnerOps`.
    {
        let mut spawn_fail = |_task| Err(std::io::Error::other("simulated-cross-platform-spawn"));
        #[cfg(unix)]
        let mut probe_state = crate::quality::probe_process_state;
        #[cfg(unix)]
        let mut probe_group_state = crate::quality::probe_process_group_state;
        #[cfg(unix)]
        let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
        let mut terminate_group = |pgid: u32| -> Result<(), String> {
            #[cfg(unix)]
            let _ = crate::quality::terminate_process_group(pgid);
            #[cfg(not(unix))]
            let _ = pgid;
            Err("simulated-cross-platform-teardown".to_owned())
        };
        let mut ops = GitRunnerOps {
            poll_initial: GIT_POLL_INITIAL_INTERVAL,
            spawn_reader: &mut spawn_fail,
            #[cfg(unix)]
            probe_state: &mut probe_state,
            #[cfg(unix)]
            probe_group_state: &mut probe_group_state,
            #[cfg(unix)]
            cleanup_exited_group: &mut cleanup_exited_group,
            terminate_group: &mut terminate_group,
        };
        let mut cmd = helper_cmd("sleep");
        assert_eq!(
            run_git_command_bounded_with_ops(&mut cmd, 512, 512, Duration::from_secs(10), &mut ops),
            Err(
                "io-error: pipe-reader-spawn-failed: simulated-cross-platform-spawn; teardown: simulated-cross-platform-teardown"
                    .to_owned()
            )
        );

        let mut writer_fail_cmd = helper_cmd("sleep");
        assert_eq!(
            run_git_command_bounded_with_input_and_ops(
                &mut writer_fail_cmd,
                Some(b"payload\n".to_vec()),
                512,
                512,
                Duration::from_secs(10),
                &mut ops,
            ),
            Err(
                "io-error: pipe-writer-spawn-failed: simulated-cross-platform-spawn; teardown: simulated-cross-platform-teardown"
                    .to_owned()
            )
        );
    }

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
        assert!(start_post_eof.elapsed() < CONTAINMENT_HANG_CEILING);

        let mut post_eof_ok = Command::new("sh");
        post_eof_ok.args(["-c", "printf 'ok'; exec 1>&- 2>&-; sleep 0.08; exit 0"]);
        let post_eof_ok_out = run_git_command_bounded_with_timeout(
            &mut post_eof_ok,
            64,
            64,
            Duration::from_secs(10),
        )?;
        assert!(post_eof_ok_out.success);
        assert_eq!(post_eof_ok_out.stdout, b"ok");
        assert!(post_eof_ok_out.stderr.is_empty());
    }
    Ok(())
}

#[test]
fn git_failure_classification_and_descendant_containment_enforce_deadlines() -> Result<(), String> {
    // Teardown error formatter preserves base errors verbatim on Ok and appends
    // teardown diagnostics on Err.
    assert_eq!(
        format_teardown_error("io-error: probe-failed".to_owned(), Ok(())),
        "io-error: probe-failed"
    );
    assert_eq!(
        format_teardown_error(
            "io-error: probe-failed".to_owned(),
            Err("pg-kill-failed".to_owned()),
        ),
        "io-error: probe-failed; teardown: pg-kill-failed"
    );

    // Exhaustive classification matrix for Git failure stderr payloads.
    assert_eq!(
        classify_git_command_failure(
            b"fatal: not a git repository (or any of the parent directories): .git\n",
            "invalid-git-range",
        ),
        "git-repository-not-found"
    );
    let sha256_oid = "a".repeat(64);
    let sha256_unable = format!("fatal: unable to read {sha256_oid}\n");
    for missing_stderr in [
        b"fatal: unable to read deadbee\n".as_slice(),
        b"fatal: unable to read deadbeef\n".as_slice(),
        sha256_unable.as_bytes(),
        b"fatal: unable to read object 'deadbeef'\n".as_slice(),
        b"fatal: unable to read blob \"deadbeef\"\n".as_slice(),
        b"fatal: unable to read tree (deadbeef)\n".as_slice(),
        b"fatal: unable to read commit: deadbeef\n".as_slice(),
        b"fatal: unable to read tag, deadbeef.\n".as_slice(),
        b"fatal: unable to read config file\nfatal: unable to read deadbeef\n".as_slice(),
        b"error: Could not read deadbeef\n".as_slice(),
        b"error: could not read commit 'deadbeef'\n".as_slice(),
        b"fatal: git cat-file deadbeef: bad file\n".as_slice(),
        b"fatal: bad object deadbeef\n".as_slice(),
        b"fatal: lazy fetching disabled\n".as_slice(),
        b"fatal: missing blob object 'deadbeef'\n".as_slice(),
        b"fatal: missing tree object 'deadbeef'\n".as_slice(),
        b"fatal: missing commit object 'deadbeef'\n".as_slice(),
        b"fatal: missing tag object 'deadbeef'\n".as_slice(),
        b"error: missing object deadbeef\n".as_slice(),
        b"fatal: missing promisor object deadbeef\n".as_slice(),
    ] {
        assert_eq!(
            classify_git_command_failure(missing_stderr, "git-log-failed"),
            "missing-git-object",
            "expected missing-git-object for `{}`",
            String::from_utf8_lossy(missing_stderr),
        );
    }
    let hex65 = "a".repeat(65);
    let hex65_unable = format!("fatal: unable to read {hex65}\n");
    for (usage_stderr, fallback) in [
        (
            b"fatal: Needed a single revision\n".as_slice(),
            "invalid-git-range",
        ),
        (
            b"fatal: missing argument for option '--max-count'\n".as_slice(),
            "git-log-failed",
        ),
        (
            b"error: option 'format' requires a value (missing value)\n".as_slice(),
            "git-log-failed",
        ),
        (
            b"usage: git log [<options>] missing revision argument\n".as_slice(),
            "invalid-git-range",
        ),
        (
            b"fatal: could not read '/etc/gitconfig': Permission denied\n".as_slice(),
            "git-log-failed",
        ),
        (
            b"fatal: unable to read config file '.git/config': Permission denied\n".as_slice(),
            "git-log-failed",
        ),
        (
            b"error: unable to read .git/HEAD: Permission denied\n".as_slice(),
            "git-log-failed",
        ),
        (
            b"fatal: unable to read deadbe\n".as_slice(),
            "git-log-failed",
        ),
        (hex65_unable.as_bytes(), "git-log-failed"),
        (
            b"fatal: unable to read deadbeez\n".as_slice(),
            "git-log-failed",
        ),
        (b"fatal: unable to read   \n".as_slice(), "git-log-failed"),
        (b"fatal: could not read   \n".as_slice(), "git-log-failed"),
        (b"fatal: bad file descriptor\n".as_slice(), "git-log-failed"),
        (b"error: /tmp/foo: bad file\n".as_slice(), "git-log-failed"),
        (
            b"fatal: git cat-file: invalid option\n".as_slice(),
            "git-log-failed",
        ),
    ] {
        assert_eq!(
            classify_git_command_failure(usage_stderr, fallback),
            fallback,
            "expected fallback `{fallback}` for `{}`",
            String::from_utf8_lossy(usage_stderr),
        );
    }
    assert_eq!(
        handle_git_name_only_output(false, b"", b"", &TextHygienePolicy::default()),
        Err("git-log-failed".to_owned())
    );
    assert_eq!(
        handle_git_name_only_output(
            false,
            b"",
            b"fatal: unable to read tree (deadbeef)\n",
            &TextHygienePolicy::default(),
        ),
        Err("missing-git-object".to_owned())
    );

    #[cfg(unix)]
    {
        use crate::supervisor::{ProcessGroupState, ProcessState};

        let scratch = create_private_temp_dir("munio-git-containment")?;
        let read_pid = |path: &Path| -> Result<u32, String> {
            let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
            raw.trim()
                .parse::<u32>()
                .map_err(|e| format!("invalid descendant pid `{raw}`: {e}"))
        };
        let assert_pid_terminated = |pid: u32, label: &str| -> Result<(), String> {
            let wait_until = Instant::now() + Duration::from_secs(5);
            loop {
                match crate::quality::probe_process_state(pid) {
                    Ok(ProcessState::Terminated) => return Ok(()),
                    Ok(ProcessState::Alive) => {}
                    Err(err) => return Err(format!("probe error for {label} pid {pid}: {err}")),
                }
                if Instant::now() >= wait_until {
                    return Err(format!("descendant pid {pid} remained alive for {label}"));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };

        let assert_pid_reaped = |pid: u32, label: &str| -> Result<(), String> {
            // On Unix, `kill -0 <pid>` succeeds even on an unreaped zombie and fails with
            // ESRCH once the parent has reaped the child via `wait`.
            let status = Command::new("/bin/sh")
                .args(["-c", "kill -0 \"$1\" 2>/dev/null", "_"])
                .arg(pid.to_string())
                .status()
                .map_err(|e| format!("reap check failed for {label} pid {pid}: {e}"))?;
            if status.success() {
                return Err(format!(
                    "leader pid {pid} still present in process table (unreaped) for {label}"
                ));
            }
            Ok(())
        };

        // 1. Successful command that runs longer than one poll slice completes cleanly.
        let slow_start = Instant::now();
        let mut slow_ok = Command::new("/bin/sh");
        slow_ok.args(["-c", "sleep 0.08; printf 'slow-ok'; printf 'warn' >&2"]);
        let slow_out =
            run_git_command_bounded_with_timeout(&mut slow_ok, 64, 64, Duration::from_secs(10))?;
        assert!(slow_out.success && slow_out.stdout == b"slow-ok" && slow_out.stderr == b"warn");
        assert!(slow_start.elapsed() < CONTAINMENT_HANG_CEILING);

        // 2. Descendant holding stdout open on timeout is terminated within measured deadline.
        let pid_stdout_to = scratch.0.join("desc-stdout-timeout.pid");
        let t0 = Instant::now();
        let mut desc_stdout_timeout = Command::new("/bin/sh");
        desc_stdout_timeout
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; exec sleep 30",
                "_",
            ])
            .arg(&pid_stdout_to);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut desc_stdout_timeout,
                64,
                64,
                Duration::from_millis(250),
            ),
            Err("git-command-timed-out".to_owned())
        );
        assert!(t0.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_stdout_to)?, "descendant-stdout-timeout")?;

        // 3. Descendant holding stderr open (after stdout closed) on timeout is terminated.
        let pid_stderr_to = scratch.0.join("desc-stderr-timeout.pid");
        let t1 = Instant::now();
        let mut desc_stderr_timeout = Command::new("/bin/sh");
        desc_stderr_timeout
            .args([
                "-c",
                "exec 1>&-; (sleep 30 >&2) & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; exec sleep 30",
                "_",
            ])
            .arg(&pid_stderr_to);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut desc_stderr_timeout,
                64,
                64,
                Duration::from_millis(250),
            ),
            Err("git-command-timed-out".to_owned())
        );
        assert!(t1.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_stderr_to)?, "descendant-stderr-timeout")?;

        // 4. Direct-child exit (0) before descendant exit holding stdout returns promptly
        //    with authentic output and terminates the descendant.
        let pid_child_exit_out = scratch.0.join("desc-child-exit-stdout.pid");
        let t2 = Instant::now();
        let mut child_exit_stdout = Command::new("/bin/sh");
        child_exit_stdout
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; printf 'done'; exit 0",
                "_",
            ])
            .arg(&pid_child_exit_out);
        let out2 = run_git_command_bounded_with_timeout(
            &mut child_exit_stdout,
            64,
            64,
            Duration::from_secs(10),
        )?;
        assert!(out2.success && out2.stdout == b"done");
        assert!(t2.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_child_exit_out)?, "direct-child-exit-stdout")?;

        // 5. Direct-child exit (non-zero) before descendant exit holding stderr returns
        //    promptly with authentic failure status and terminates the descendant.
        let pid_child_exit_err = scratch.0.join("desc-child-exit-stderr.pid");
        let t3 = Instant::now();
        let mut child_exit_stderr = Command::new("/bin/sh");
        child_exit_stderr
            .args([
                "-c",
                "exec 1>&-; (sleep 30 >&2) & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; printf 'err' >&2; exit 1",
                "_",
            ])
            .arg(&pid_child_exit_err);
        let out3 = run_git_command_bounded_with_timeout(
            &mut child_exit_stderr,
            64,
            64,
            Duration::from_secs(10),
        )?;
        assert!(!out3.success && out3.stderr == b"err");
        assert!(t3.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_child_exit_err)?, "direct-child-exit-stderr")?;

        // 6. Direct-child exit with a stdio-closed descendant still tears down the descendant.
        let pid_closed_stdio = scratch.0.join("desc-closed-stdio.pid");
        let t4 = Instant::now();
        let mut child_closed_stdio = Command::new("/bin/sh");
        child_closed_stdio
            .args([
                "-c",
                "(exec 1>&- 2>&-; exec sleep 30) & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; printf 'eof'; exit 0",
                "_",
            ])
            .arg(&pid_closed_stdio);
        let out4 = run_git_command_bounded_with_timeout(
            &mut child_closed_stdio,
            64,
            64,
            Duration::from_secs(10),
        )?;
        assert!(out4.success && out4.stdout == b"eof");
        assert!(t4.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_closed_stdio)?, "stdio-closed-descendant")?;

        // 7. Stdout byte overflow while a descendant holds stderr open fails closed promptly
        //    and terminates the descendant.
        let pid_overflow_out = scratch.0.join("desc-overflow-stdout.pid");
        let t5 = Instant::now();
        let mut overflow_stdout = Command::new("/bin/sh");
        overflow_stdout
            .args([
                "-c",
                "(sleep 30 >&2) & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; head -c 256 /dev/zero; sleep 30",
                "_",
            ])
            .arg(&pid_overflow_out);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut overflow_stdout,
                64,
                64,
                Duration::from_secs(10),
            ),
            Err("oversized-hygiene-input".to_owned())
        );
        assert!(t5.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_overflow_out)?, "overflow-stdout-descendant")?;

        // 8. Stderr byte overflow while a descendant holds stdout open fails closed promptly
        //    and terminates the descendant.
        let pid_overflow_err = scratch.0.join("desc-overflow-stderr.pid");
        let t6 = Instant::now();
        let mut overflow_stderr = Command::new("/bin/sh");
        overflow_stderr
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; head -c 256 /dev/zero >&2; sleep 30",
                "_",
            ])
            .arg(&pid_overflow_err);
        assert_eq!(
            run_git_command_bounded_with_timeout(
                &mut overflow_stderr,
                64,
                64,
                Duration::from_secs(10),
            ),
            Err("oversized-hygiene-input".to_owned())
        );
        assert!(t6.elapsed() < CONTAINMENT_HANG_CEILING);
        assert_pid_terminated(read_pid(&pid_overflow_err)?, "overflow-stderr-descendant")?;

        let wait_for_pid_file = |path: &Path, label: &str| -> Result<(), String> {
            let wait_until = Instant::now() + Duration::from_secs(5);
            while !path.exists() {
                if Instant::now() >= wait_until {
                    return Err(format!("timed out waiting for pid file for {label}"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        };

        // 9. Exited-leader cleanup runs exactly once when a descendant survives (both open-stdio
        //    and closed-stdio paths), and is skipped cleanly when no live group members remain;
        //    fast pipe completions never trigger Loop 1 process-state probes.
        let mut descendant_cleanups = 0usize;
        let mut descendant_group_probes = 0usize;
        let mut once_descendant = Command::new("/bin/sh");
        once_descendant.args(["-c", "sleep 30 & printf 'once'; exit 0"]);
        let once_out = {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = |pid| {
                descendant_group_probes += 1;
                crate::quality::probe_process_group_state(pid)
            };
            let mut cleanup_exited_group = |pgid| {
                descendant_cleanups += 1;
                crate::quality::kill_process_group_immediate(pgid)
            };
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            run_git_command_bounded_with_ops(
                &mut once_descendant,
                64,
                64,
                Duration::from_secs(10),
                &mut ops,
            )?
        };
        assert!(once_out.success && once_out.stdout == b"once");
        assert_eq!(descendant_cleanups, 1);
        assert_eq!(descendant_group_probes, 0);

        let mut fast_cleanups = 0usize;
        let mut fast_loop1_probes = 0usize;
        let mut fast_group_probes = 0usize;
        let mut fast_once = Command::new("/bin/sh");
        fast_once.args(["-c", "printf 'fast'; exit 0"]);
        let fast_out = {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = |pid| {
                fast_loop1_probes += 1;
                crate::quality::probe_process_state(pid)
            };
            let mut probe_group_state = |pid| {
                fast_group_probes += 1;
                crate::quality::probe_process_group_state(pid)
            };
            let mut cleanup_exited_group = |pgid| {
                fast_cleanups += 1;
                crate::quality::kill_process_group_immediate(pgid)
            };
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                // Generous initial poll interval guarantees Condvar wakeup occurs before any
                // poll slice expires, deterministically verifying zero Loop 1 probes.
                poll_initial: Duration::from_secs(5),
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            run_git_command_bounded_with_ops(
                &mut fast_once,
                64,
                64,
                Duration::from_secs(10),
                &mut ops,
            )?
        };
        assert!(fast_out.success && fast_out.stdout == b"fast");
        assert_eq!(fast_loop1_probes, 0);
        assert!(fast_group_probes >= 1);
        assert_eq!(fast_cleanups, 0);

        let pid_closed_once = scratch.0.join("desc-closed-once.pid");
        let mut closed_once_cleanups = 0usize;
        let mut closed_once_cmd = Command::new("/bin/sh");
        closed_once_cmd
            .args([
                "-c",
                "(exec 1>&- 2>&-; exec sleep 30) & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; printf 'closed'; exit 0",
                "_",
            ])
            .arg(&pid_closed_once);
        let closed_once_out = {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = |pgid| {
                closed_once_cleanups += 1;
                crate::quality::kill_process_group_immediate(pgid)
            };
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: Duration::from_secs(5),
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            run_git_command_bounded_with_ops(
                &mut closed_once_cmd,
                64,
                64,
                Duration::from_secs(10),
                &mut ops,
            )?
        };
        assert!(closed_once_out.success && closed_once_out.stdout == b"closed");
        assert_eq!(closed_once_cleanups, 1);
        assert_pid_terminated(read_pid(&pid_closed_once)?, "closed-once-descendant")?;

        // 10. Process-state probe failures fail closed promptly in both the pipe-reading loop
        //     and the post-EOF completion loop instead of spinning until timeout.
        let t_probe1 = Instant::now();
        let mut probe_err_loop1 = Command::new("/bin/sh");
        probe_err_loop1.args(["-c", "sleep 30"]);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = |_| Err("simulated-loop1-probe-error".to_owned());
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut probe_err_loop1,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err("io-error: simulated-loop1-probe-error".to_owned())
            );
        }
        assert!(t_probe1.elapsed() < CONTAINMENT_HANG_CEILING);

        let loop2_marker = scratch.0.join("loop2-probe-marker");
        let t_probe2 = Instant::now();
        let mut probe_err_loop2 = Command::new("/bin/sh");
        probe_err_loop2
            .args([
                "-c",
                "exec 1>&- 2>&-; sleep 0.05; : > \"$1\"; exec sleep 30",
                "_",
            ])
            .arg(&loop2_marker);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = |_| Ok(ProcessState::Alive);
            let mut probe_group_state = |_| {
                if loop2_marker.exists() {
                    Err("simulated-loop2-probe-error".to_owned())
                } else {
                    Ok(ProcessGroupState::LeaderAlive)
                }
            };
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut probe_err_loop2,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err("io-error: simulated-loop2-probe-error".to_owned())
            );
        }
        assert!(t_probe2.elapsed() < CONTAINMENT_HANG_CEILING);

        // 11. Exited-leader process-group cleanup failures fail closed in both Loop 1
        //     (pipe-draining) and Loop 2 (post-EOF completion), tearing down descendants and
        //     reaping the leader instead of returning Ok.
        let pid_cleanup_err1 = scratch.0.join("desc-cleanup-err-loop1.pid");
        let mut cleanup_err1_calls = 0usize;
        let mut cleanup_err1_leader: Option<u32> = None;
        let mut cleanup_err_loop1 = Command::new("/bin/sh");
        cleanup_err_loop1
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; exit 0",
                "_",
            ])
            .arg(&pid_cleanup_err1);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = |pgid| {
                cleanup_err1_calls += 1;
                cleanup_err1_leader = Some(pgid);
                Err("simulated-loop1-cleanup-error".to_owned())
            };
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut cleanup_err_loop1,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err(
                    "io-error: process-group-cleanup-failed: simulated-loop1-cleanup-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(cleanup_err1_calls, 1);
        assert_pid_terminated(read_pid(&pid_cleanup_err1)?, "loop1-cleanup-err-descendant")?;
        let loop1_leader = cleanup_err1_leader.ok_or("missing-loop1-cleanup-leader-pid")?;
        assert_pid_reaped(loop1_leader, "loop1-cleanup-err-leader")?;

        let pid_cleanup_err2 = scratch.0.join("desc-cleanup-err-loop2.pid");
        let loop2_cleanup_marker = scratch.0.join("loop2-cleanup-marker");
        let mut cleanup_err2_calls = 0usize;
        let mut cleanup_err2_leader: Option<u32> = None;
        let mut cleanup_err_loop2 = Command::new("/bin/sh");
        cleanup_err_loop2
            .args([
                "-c",
                "(exec 1>&- 2>&-; exec sleep 30) & pid=$!; printf '%s\\n' \"$pid\" > \"$1\"; exec 1>&- 2>&-; sleep 0.05; : > \"$2\"; exit 0",
                "_",
            ])
            .arg(&pid_cleanup_err2)
            .arg(&loop2_cleanup_marker);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = |_| Ok(ProcessState::Alive);
            let mut probe_group_state = |pid| {
                if loop2_cleanup_marker.exists() {
                    crate::quality::probe_process_group_state(pid)
                } else {
                    Ok(ProcessGroupState::LeaderAlive)
                }
            };
            let mut cleanup_exited_group = |pgid| {
                cleanup_err2_calls += 1;
                cleanup_err2_leader = Some(pgid);
                Err("simulated-loop2-cleanup-error".to_owned())
            };
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut cleanup_err_loop2,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err(
                    "io-error: process-group-cleanup-failed: simulated-loop2-cleanup-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(cleanup_err2_calls, 1);
        assert_pid_terminated(read_pid(&pid_cleanup_err2)?, "loop2-cleanup-err-descendant")?;
        let loop2_leader = cleanup_err2_leader.ok_or("missing-loop2-cleanup-leader-pid")?;
        assert_pid_reaped(loop2_leader, "loop2-cleanup-err-leader")?;

        // 12. Fallible pipe-reader startup tears down the process group and reaps the leader
        //     on both first-start (stdout) and second-start (stderr) failures without panicking,
        //     and preserves teardown diagnostics when teardown also fails.
        let pid_reader_first = scratch.0.join("desc-reader-first-fail.pid");
        let mut reader_first_spawns = 0usize;
        let mut reader_first_leader: Option<u32> = None;
        let mut reader_first_cmd = Command::new("/bin/sh");
        reader_first_cmd
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                "_",
            ])
            .arg(&pid_reader_first);
        {
            let mut spawn_reader = |_task| {
                reader_first_spawns += 1;
                let _ = wait_for_pid_file(&pid_reader_first, "reader-first-fail");
                Err(std::io::Error::other("simulated-stdout-reader-spawn-error"))
            };
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = |pgid| {
                reader_first_leader = Some(pgid);
                crate::quality::terminate_process_group(pgid)
            };
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut reader_first_cmd,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err(
                    "io-error: pipe-reader-spawn-failed: simulated-stdout-reader-spawn-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(reader_first_spawns, 1);
        assert_pid_terminated(read_pid(&pid_reader_first)?, "reader-first-fail-descendant")?;
        let first_leader = reader_first_leader.ok_or("missing-reader-first-leader-pid")?;
        assert_pid_reaped(first_leader, "reader-first-fail-leader")?;

        let pid_reader_second = scratch.0.join("desc-reader-second-fail.pid");
        let mut reader_second_spawns = 0usize;
        let mut reader_second_leader: Option<u32> = None;
        let mut reader_second_cmd = Command::new("/bin/sh");
        reader_second_cmd
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                "_",
            ])
            .arg(&pid_reader_second);
        {
            let mut spawn_reader = |task| {
                reader_second_spawns += 1;
                if reader_second_spawns == 1 {
                    spawn_detached_thread(task)
                } else {
                    let _ = wait_for_pid_file(&pid_reader_second, "reader-second-fail");
                    Err(std::io::Error::other("simulated-stderr-reader-spawn-error"))
                }
            };
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = |pgid| {
                reader_second_leader = Some(pgid);
                let _ = crate::quality::terminate_process_group(pgid);
                Err("simulated-stderr-reader-teardown-error".to_owned())
            };
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut reader_second_cmd,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err(
                    "io-error: pipe-reader-spawn-failed: simulated-stderr-reader-spawn-error; teardown: simulated-stderr-reader-teardown-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(reader_second_spawns, 2);
        assert_pid_terminated(
            read_pid(&pid_reader_second)?,
            "reader-second-fail-descendant",
        )?;
        let second_leader = reader_second_leader.ok_or("missing-reader-second-leader-pid")?;
        assert_pid_reaped(second_leader, "reader-second-fail-leader")?;

        // 13. Pipe-overflow and both timeout branches preserve both the original failure cause
        //     and any process-group teardown error.
        let pid_overflow_td = scratch.0.join("desc-overflow-teardown-err.pid");
        let mut overflow_td_calls = 0usize;
        let mut overflow_td_leader: Option<u32> = None;
        let mut overflow_td_cmd = Command::new("/bin/sh");
        overflow_td_cmd
            .args([
                "-c",
                "(sleep 30 >&2) & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; head -c 256 /dev/zero; sleep 30",
                "_",
            ])
            .arg(&pid_overflow_td);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = |pgid| {
                overflow_td_calls += 1;
                overflow_td_leader = Some(pgid);
                let _ = crate::quality::terminate_process_group(pgid);
                Err("simulated-overflow-teardown-error".to_owned())
            };
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut overflow_td_cmd,
                    64,
                    64,
                    Duration::from_secs(10),
                    &mut ops,
                ),
                Err(
                    "oversized-hygiene-input; teardown: simulated-overflow-teardown-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(overflow_td_calls, 1);
        assert_pid_terminated(read_pid(&pid_overflow_td)?, "overflow-td-descendant")?;
        let overflow_leader = overflow_td_leader.ok_or("missing-overflow-td-leader-pid")?;
        assert_pid_reaped(overflow_leader, "overflow-td-leader")?;

        let pid_to1_td = scratch.0.join("desc-loop1-timeout-teardown-err.pid");
        let mut to1_td_calls = 0usize;
        let mut to1_td_leader: Option<u32> = None;
        let mut to1_td_cmd = Command::new("/bin/sh");
        to1_td_cmd
            .args([
                "-c",
                "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                "_",
            ])
            .arg(&pid_to1_td);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = |pgid| {
                to1_td_calls += 1;
                to1_td_leader = Some(pgid);
                let _ = crate::quality::terminate_process_group(pgid);
                Err("simulated-loop1-timeout-teardown-error".to_owned())
            };
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut to1_td_cmd,
                    64,
                    64,
                    Duration::from_millis(200),
                    &mut ops,
                ),
                Err(
                    "git-command-timed-out; teardown: simulated-loop1-timeout-teardown-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(to1_td_calls, 1);
        assert_pid_terminated(read_pid(&pid_to1_td)?, "loop1-timeout-td-descendant")?;
        let to1_leader = to1_td_leader.ok_or("missing-loop1-timeout-td-leader-pid")?;
        assert_pid_reaped(to1_leader, "loop1-timeout-td-leader")?;

        let pid_to2_td = scratch.0.join("desc-loop2-timeout-teardown-err.pid");
        let mut to2_td_calls = 0usize;
        let mut to2_td_leader: Option<u32> = None;
        let mut to2_td_cmd = Command::new("/bin/sh");
        to2_td_cmd
            .args([
                "-c",
                "(exec 1>&- 2>&-; exec sleep 30) & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec 1>&- 2>&-; exec sleep 30",
                "_",
            ])
            .arg(&pid_to2_td);
        {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = |pgid| {
                to2_td_calls += 1;
                to2_td_leader = Some(pgid);
                let _ = crate::quality::terminate_process_group(pgid);
                Err("simulated-loop2-timeout-teardown-error".to_owned())
            };
            let mut ops = GitRunnerOps {
                poll_initial: GIT_POLL_INITIAL_INTERVAL,
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            assert_eq!(
                run_git_command_bounded_with_ops(
                    &mut to2_td_cmd,
                    64,
                    64,
                    Duration::from_millis(200),
                    &mut ops,
                ),
                Err(
                    "git-command-timed-out; teardown: simulated-loop2-timeout-teardown-error"
                        .to_owned()
                )
            );
        }
        assert_eq!(to2_td_calls, 1);
        assert_pid_terminated(read_pid(&pid_to2_td)?, "loop2-timeout-td-descendant")?;
        let to2_leader = to2_td_leader.ok_or("missing-loop2-timeout-td-leader-pid")?;
        assert_pid_reaped(to2_leader, "loop2-timeout-td-leader")?;

        // 14. `GitChildGuard` tears down and reaps on armed `Drop`, disarms after explicit
        //     `teardown()` (never running twice), disarms on `wait()` success, and remains
        //     armed to tear down and preserve teardown diagnostics when `wait()` fails.
        {
            use std::os::unix::process::CommandExt;

            let pid_drop = scratch.0.join("desc-guard-drop.pid");
            let mut drop_cmd = Command::new("/bin/sh");
            drop_cmd
                .args([
                    "-c",
                    "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                    "_",
                ])
                .arg(&pid_drop)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0);
            let child = drop_cmd.spawn().map_err(|e| e.to_string())?;
            let leader_pid = child.id();
            wait_for_pid_file(&pid_drop, "guard-drop")?;
            let mut drop_calls = 0usize;
            {
                let mut term = |pgid| {
                    drop_calls += 1;
                    crate::quality::terminate_process_group(pgid)
                };
                let _guard = GitChildGuard::new(child, &mut term);
            }
            assert_eq!(drop_calls, 1);
            assert_pid_terminated(read_pid(&pid_drop)?, "guard-drop-descendant")?;
            assert_pid_reaped(leader_pid, "guard-drop-leader")?;

            let mut td_cmd = Command::new("/bin/sh");
            td_cmd
                .args(["-c", "exec sleep 30"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0);
            let td_child = td_cmd.spawn().map_err(|e| e.to_string())?;
            let td_leader = td_child.id();
            let mut td_calls = 0usize;
            {
                let mut term = |pgid| {
                    td_calls += 1;
                    crate::quality::terminate_process_group(pgid)
                };
                let guard = GitChildGuard::new(td_child, &mut term);
                assert_eq!(guard.teardown(), Ok(()));
            }
            assert_eq!(td_calls, 1);
            assert_pid_reaped(td_leader, "guard-teardown-leader")?;

            let mut wait_cmd = Command::new("/bin/sh");
            wait_cmd
                .args(["-c", "exit 0"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0);
            let wait_child = wait_cmd.spawn().map_err(|e| e.to_string())?;
            let mut wait_calls = 0usize;
            {
                let mut term = |pgid| {
                    wait_calls += 1;
                    crate::quality::terminate_process_group(pgid)
                };
                let guard = GitChildGuard::new(wait_child, &mut term);
                let status = guard.wait().map_err(|e| e.to_string())?;
                assert!(status.success());
            }
            assert_eq!(wait_calls, 0);

            let pid_wait_fail = scratch.0.join("desc-guard-wait-fail.pid");
            let mut wait_fail_cmd = Command::new("/bin/sh");
            wait_fail_cmd
                .args([
                    "-c",
                    "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                    "_",
                ])
                .arg(&pid_wait_fail)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0);
            let wait_fail_child = wait_fail_cmd.spawn().map_err(|e| e.to_string())?;
            let wait_fail_leader = wait_fail_child.id();
            wait_for_pid_file(&pid_wait_fail, "guard-wait-fail")?;
            let mut wait_fail_calls = 0usize;
            {
                let mut term = |pgid| {
                    wait_fail_calls += 1;
                    crate::quality::terminate_process_group(pgid)
                };
                let guard = GitChildGuard::new(wait_fail_child, &mut term);
                assert_eq!(
                    guard.wait_with(|_| Err(std::io::Error::other("simulated-wait-error"))),
                    Err("io-error: simulated-wait-error".to_owned())
                );
            }
            assert_eq!(wait_fail_calls, 1);
            assert_pid_terminated(read_pid(&pid_wait_fail)?, "guard-wait-fail-descendant")?;
            assert_pid_reaped(wait_fail_leader, "guard-wait-fail-leader")?;

            let pid_wait_fail_td = scratch.0.join("desc-guard-wait-fail-td.pid");
            let mut wait_fail_td_cmd = Command::new("/bin/sh");
            wait_fail_td_cmd
                .args([
                    "-c",
                    "sleep 30 & pid=$!; printf '%s\\n' \"$pid\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                    "_",
                ])
                .arg(&pid_wait_fail_td)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0);
            let wait_fail_td_child = wait_fail_td_cmd.spawn().map_err(|e| e.to_string())?;
            let wait_fail_td_leader = wait_fail_td_child.id();
            wait_for_pid_file(&pid_wait_fail_td, "guard-wait-fail-td")?;
            let mut wait_fail_td_calls = 0usize;
            {
                let mut term = |pgid| {
                    wait_fail_td_calls += 1;
                    let _ = crate::quality::terminate_process_group(pgid);
                    Err("simulated-wait-teardown-error".to_owned())
                };
                let guard = GitChildGuard::new(wait_fail_td_child, &mut term);
                assert_eq!(
                    guard.wait_with(|_| Err(std::io::Error::other("simulated-wait-error"))),
                    Err(
                        "io-error: simulated-wait-error; teardown: simulated-wait-teardown-error"
                            .to_owned()
                    )
                );
            }
            assert_eq!(wait_fail_td_calls, 1);
            assert_pid_terminated(
                read_pid(&pid_wait_fail_td)?,
                "guard-wait-fail-td-descendant",
            )?;
            assert_pid_reaped(wait_fail_td_leader, "guard-wait-fail-td-leader")?;
        }

        // 15. Exponential backoff caps process probing during long-running Loop 1 and Loop 2
        //     waits, and a batch of ordinary fast commands completes cleanly under a load-safe
        //     outer hang ceiling.
        let mut loop1_backoff_probes = 0usize;
        let mut loop1_slow = Command::new("/bin/sh");
        loop1_slow.args(["-c", "sleep 0.35; printf 'backed-off'"]);
        let loop1_slow_out = {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = |pid| {
                loop1_backoff_probes += 1;
                crate::quality::probe_process_state(pid)
            };
            let mut probe_group_state = crate::quality::probe_process_group_state;
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: Duration::from_millis(20),
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            run_git_command_bounded_with_ops(
                &mut loop1_slow,
                64,
                64,
                Duration::from_secs(10),
                &mut ops,
            )?
        };
        assert!(loop1_slow_out.success && loop1_slow_out.stdout == b"backed-off");
        assert!(
            (1..=8).contains(&loop1_backoff_probes),
            "expected backed-off Loop 1 probes in 1..=8, got {loop1_backoff_probes}"
        );

        let mut loop2_backoff_probes = 0usize;
        let mut loop2_slow = Command::new("/bin/sh");
        loop2_slow.args(["-c", "exec 1>&- 2>&-; sleep 0.35; exit 0"]);
        let loop2_slow_out = {
            let mut spawn_reader = spawn_detached_thread;
            let mut probe_state = crate::quality::probe_process_state;
            let mut probe_group_state = |pid| {
                loop2_backoff_probes += 1;
                crate::quality::probe_process_group_state(pid)
            };
            let mut cleanup_exited_group = crate::quality::kill_process_group_immediate;
            let mut terminate_group = crate::quality::terminate_process_group;
            let mut ops = GitRunnerOps {
                poll_initial: Duration::from_millis(20),
                spawn_reader: &mut spawn_reader,
                probe_state: &mut probe_state,
                probe_group_state: &mut probe_group_state,
                cleanup_exited_group: &mut cleanup_exited_group,
                terminate_group: &mut terminate_group,
            };
            run_git_command_bounded_with_ops(
                &mut loop2_slow,
                64,
                64,
                Duration::from_secs(10),
                &mut ops,
            )?
        };
        assert!(loop2_slow_out.success);
        assert!(
            (1..=8).contains(&loop2_backoff_probes),
            "expected backed-off Loop 2 probes in 1..=8, got {loop2_backoff_probes}"
        );

        let batch_start = Instant::now();
        for _ in 0..8 {
            let mut fast_cmd = Command::new("/bin/sh");
            fast_cmd.args(["-c", "exit 0"]);
            let batch_out = run_git_command_bounded_with_timeout(
                &mut fast_cmd,
                64,
                64,
                Duration::from_secs(10),
            )?;
            assert!(batch_out.success);
        }
        let batch_elapsed = batch_start.elapsed();
        assert!(
            batch_elapsed < CONTAINMENT_HANG_CEILING,
            "8 fast bounded commands exceeded hang ceiling ({batch_elapsed:?})"
        );
    }

    Ok(())
}

#[test]
fn git_cat_file_batch_parser_and_multi_chunk_historical_blob_scan() -> Result<(), String> {
    assert_eq!(MAX_CAT_FILE_BATCH_OIDS, 512);

    // Pure batch partitioning tests verify exact chunk boundaries, within-chunk OID
    // deduplication, cross-chunk slot resets, empty input, and `batch_size = 0` clamping.
    assert!(partition_historical_blob_batches(&[], 2).is_empty());
    let partitioned = partition_historical_blob_batches(
        &[
            ("100644", "oid1", "a.txt"),
            ("100644", "oid1", "a_dup.txt"),
            ("100644", "oid2", "b.txt"),
            ("100644", "oid3", "c.txt"),
            ("100644", "oid1", "a_again.txt"),
            ("100644", "oid4", "d.txt"),
        ],
        2,
    );
    assert_eq!(partitioned.len(), 3);
    assert_eq!(partitioned[0].unique_oids, vec!["oid1", "oid2"]);
    assert_eq!(
        partitioned[0].entries,
        vec![
            ("100644", 0, "a.txt"),
            ("100644", 0, "a_dup.txt"),
            ("100644", 1, "b.txt"),
        ]
    );
    assert_eq!(partitioned[1].unique_oids, vec!["oid3", "oid1"]);
    assert_eq!(
        partitioned[1].entries,
        vec![("100644", 0, "c.txt"), ("100644", 1, "a_again.txt")]
    );
    assert_eq!(partitioned[2].unique_oids, vec!["oid4"]);
    assert_eq!(partitioned[2].entries, vec![("100644", 0, "d.txt")]);
    assert_eq!(
        partition_historical_blob_batches(
            &[("100644", "oid1", "a.txt"), ("100644", "oid2", "b.txt")],
            0,
        )
        .len(),
        2
    );

    // Pure parser unit tests covering multi-blob output, empty blobs, missing objects,
    // mismatched OIDs, non-blob object types, size limits, and malformed framing.
    assert_eq!(
        parse_git_cat_file_batch_output(&[], b"", 64),
        Ok(Vec::new())
    );
    let oid_a = "a".repeat(40);
    let oid_b = "b".repeat(40);
    let oid_c = "c".repeat(40);
    let multi_raw = format!("{oid_a} blob 5\nhello\n{oid_b} blob 0\n\n{oid_c} blob 6\na\nb\nc\n\n");
    assert_eq!(
        parse_git_cat_file_batch_output(
            &[oid_a.as_str(), oid_b.as_str(), oid_c.as_str()],
            multi_raw.as_bytes(),
            6,
        ),
        Ok(vec![
            b"hello".as_slice(),
            b"".as_slice(),
            b"a\nb\nc\n".as_slice(),
        ])
    );
    assert_eq!(
        parse_git_cat_file_batch_output(
            &[oid_a.as_str()],
            format!("{oid_a} blob 5\nhello\n").as_bytes(),
            4
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        parse_git_cat_file_batch_output(
            &[oid_a.as_str()],
            format!("{oid_a} missing\n").as_bytes(),
            64
        ),
        Err("missing-git-object".to_owned())
    );
    for malformed in [
        format!("{oid_a} blob 5"),
        format!("{oid_b} blob 5\nhello\n"),
        format!("{oid_a} tree 5\nhello\n"),
        format!("{oid_a} blob\n"),
        format!("{oid_a} blob nope\n"),
        format!("{oid_a} blob 5\nhi\n"),
        format!("{oid_a} blob 5\nhelloX"),
        format!("{oid_a} blob 5\nhello\nextra"),
    ] {
        assert_eq!(
            parse_git_cat_file_batch_output(&[oid_a.as_str()], malformed.as_bytes(), 64),
            Err("git-log-failed".to_owned()),
            "expected git-log-failed for malformed batch output `{malformed:?}`"
        );
    }
    assert_eq!(
        parse_git_cat_file_batch_output(&[oid_a.as_str()], b"\xff\xfe\n", 64),
        Err("git-log-failed".to_owned())
    );

    // Live hermetic Git repository fixture exercising chunked `git cat-file --batch`
    // historical blob scanning (zero `git init`, zero `chmod`).
    let guard = create_private_temp_dir("munio-cat-file-batch")?;
    let repo = &guard.0;
    let git_dir = repo.join(".git");
    fs::create_dir_all(git_dir.join("objects")).map_err(|e| e.to_string())?;
    fs::create_dir_all(git_dir.join("refs/heads")).map_err(|e| e.to_string())?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
    )
    .map_err(|e| e.to_string())?;

    let write_blob = |body: &[u8]| -> Result<String, String> {
        let mut raw = format!("blob {}\0", body.len()).into_bytes();
        raw.extend_from_slice(body);
        // SHA-1 (RFC 3174) + stored-block zlib (RFC 1950) without shelling out to `git hash-object`.
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        let bit_len = (raw.len() as u64).wrapping_mul(8);
        let mut msg = raw.clone();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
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
            for (i, &word) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(word);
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
        let mut oid = String::with_capacity(40);
        for word in h {
            use std::fmt::Write as _;
            let _ = write!(&mut oid, "{word:08x}");
        }
        let len = u16::try_from(raw.len()).map_err(|_| "git-object-too-large".to_owned())?;
        let nlen = !len;
        let mut z = Vec::with_capacity(2 + 5 + raw.len() + 4);
        z.extend_from_slice(&[0x78, 0x01, 0x01]);
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&nlen.to_le_bytes());
        z.extend_from_slice(&raw);
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in &raw {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        z.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
        let obj_dir = git_dir.join("objects").join(&oid[..2]);
        fs::create_dir_all(&obj_dir).map_err(|e| e.to_string())?;
        fs::write(obj_dir.join(&oid[2..]), z).map_err(|e| e.to_string())?;
        Ok(oid)
    };

    let policy = synthetic_policy();
    let b1 = write_blob(b"clean alpha\n")?;
    let b2 = write_blob(b"clean beta\n")?;
    let b3 = write_blob(b"clean gamma\n")?;
    let b4 = write_blob(b"clean delta\n")?;
    let b5 = write_blob(b"clean epsilon\n")?;
    let b_hist_conflict = write_blob(concat!("ok\n", ">>>", ">>>> origin/main\n").as_bytes())?;
    let b_link_ok = write_blob(b"docs/target.md")?;
    let b_link_bad = write_blob(b"docs/bramble.md")?;
    let b_link_non_utf8 = write_blob(&[0xFF, 0xFE])?;
    let zero_oid = "0".repeat(40);

    // 5 unique regular blobs + 1 clean symlink + duplicate `(oid, path)` + zero OID across
    // multiple batches (`batch_size = 2`, and `batch_size = 0` clamped safely to 1).
    let multi_entries = vec![
        ("100644".to_owned(), b1.clone(), "a.txt".to_owned()),
        ("100644".to_owned(), b1.clone(), "a.txt".to_owned()),
        ("100644".to_owned(), zero_oid, "deleted.txt".to_owned()),
        ("100644".to_owned(), b2.clone(), "b.txt".to_owned()),
        ("100644".to_owned(), b3.clone(), "c.txt".to_owned()),
        ("100644".to_owned(), b4.clone(), "d.txt".to_owned()),
        ("100644".to_owned(), b5.clone(), "e.txt".to_owned()),
        ("120000".to_owned(), b_link_ok, "link.txt".to_owned()),
    ];
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &multi_entries,
            &policy,
            64,
            256,
            2,
        ),
        Ok(())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &multi_entries[..2],
            &policy,
            64,
            256,
            0,
        ),
        Ok(())
    );

    // Shared OID across two different paths validates each path's extension rules independently
    // while querying the OID once per chunk.
    let shared_oid_spoof = vec![
        ("100644".to_owned(), b1.clone(), "ok.txt".to_owned()),
        ("100644".to_owned(), b1.clone(), "spoof.png".to_owned()),
    ];
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &shared_oid_spoof,
            &policy,
            64,
            256,
            2,
        ),
        Err("mislabeled-binary-file".to_owned())
    );

    // Aggregate byte cap spans multiple chunks and duplicate `(oid, path)` is not double-counted.
    let two_distinct = vec![
        ("100644".to_owned(), b1.clone(), "a.txt".to_owned()),
        ("100644".to_owned(), b2.clone(), "b.txt".to_owned()),
    ];
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &two_distinct,
            &policy,
            64,
            23,
            1,
        ),
        Ok(())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &two_distinct,
            &policy,
            64,
            22,
            1,
        ),
        Err("oversized-hygiene-input".to_owned())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &two_distinct,
            &policy,
            11,
            256,
            2,
        ),
        Err("oversized-hygiene-input".to_owned())
    );

    // Historical blobs with a conflict marker fixed in a later commit do not retroactively
    // block fix-forward commit-range checks (tracked tree scans enforce conflict markers).
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &[(
                "100644".to_owned(),
                b_hist_conflict,
                "CHANGELOG.md".to_owned()
            )],
            &policy,
            64,
            256,
            2,
        ),
        Ok(())
    );

    // Symlink neutrality violation, non-UTF8 symlink target, missing object, gitlink, and
    // invalid OID all fail closed.
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &[("120000".to_owned(), b_link_bad, "bad.link".to_owned())],
            &policy,
            64,
            256,
            2,
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &[(
                "120000".to_owned(),
                b_link_non_utf8,
                "nonutf8.link".to_owned(),
            )],
            &policy,
            64,
            256,
            2,
        ),
        Err("invalid-utf8-repository-file".to_owned())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &[(
                "100644".to_owned(),
                "deadbeef".repeat(5),
                "missing.txt".to_owned()
            )],
            &policy,
            64,
            256,
            2,
        ),
        Err("missing-git-object".to_owned())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &[("160000".to_owned(), b1, "submod".to_owned())],
            &policy,
            64,
            256,
            2,
        ),
        Err("unsupported-gitlink-entry".to_owned())
    );
    assert_eq!(
        validate_git_historical_blobs_with_budget_and_batch_size(
            repo,
            &[(
                "100644".to_owned(),
                "not-hex!".to_owned(),
                "bad.txt".to_owned()
            )],
            &policy,
            64,
            256,
            2,
        ),
        Err("git-log-failed".to_owned())
    );
    Ok(())
}

#[test]
fn git_conflict_markers_rejected_in_tracked_files_with_fixture_optout() -> Result<(), String> {
    let normal_path = std::path::Path::new("crates/munio-policy/src/lib.rs");
    let fixture_path = std::path::Path::new("xtask/tests/fixtures/conflict-sample.txt");
    let traversal_path = std::path::Path::new("xtask/tests/fixtures/../src/lib.rs");

    // Empty and ordinary text files (including 6-char, 8-char, indented, non-space-delimited
    // decorative lines, and valid Markdown setext H1 / RST section underlines of seven `=`)
    // pass cleanly.
    for clean in [
        "",
        "plain line\n",
        concat!("Probe Title\n", "===", "====\n"),
        concat!("Probe Title\r\n", "===", "====\r\n"),
        concat!("===", "====\n"),
        concat!("===", "====\r"),
        concat!("<<<", "<<< HEAD\n"),
        concat!("<<<", "<<<<< HEAD\n"),
        concat!("<<<", "<<<<HEAD\n"),
        concat!(" ", "<<<", "<<<< HEAD\n"),
        concat!("|||", "||| base\n"),
        concat!("|||", "||||| base\n"),
        concat!("|||", "||||base\n"),
        concat!("===", "===\n"),
        concat!("===", "=====\n"),
        concat!("===", "==== extra\n"),
        concat!(">>>", ">>> origin/main\n"),
        concat!(">>>", ">>>>> origin/main\n"),
        concat!(">>>", ">>>>origin/main\n"),
    ] {
        assert_eq!(
            validate_no_git_conflict_markers(normal_path, clean),
            Ok(()),
            "expected clean text to pass: `{clean:?}`"
        );
    }

    // Complete conflict triples and standalone opening, diff3 base, and closing markers (bare,
    // labeled, line 1, later lines, BOM, LF, CRLF counted as one line break, and lone-CR line
    // endings) must fail closed with `git-conflict-marker: <path>:<1-based line>`.
    for (polluted, expected_line) in [
        (concat!("<<<", "<<<<\n"), 1),
        (concat!("<<<", "<<<< HEAD\n"), 1),
        (concat!("\u{feff}", "<<<", "<<<< HEAD\n"), 1),
        (concat!("ok\r\n", "<<<", "<<<< HEAD\r\n"), 2),
        (concat!("ok\r", "<<<", "<<<< HEAD\r"), 2),
        (concat!("a\r\nb\r\n", "<<<", "<<<< HEAD\r\n"), 3),
        (
            concat!(
                "intro\n",
                "<<<",
                "<<<< HEAD\n",
                "ours\n",
                "===",
                "====\n",
                "theirs\n",
                ">>>",
                ">>>> origin/main\n"
            ),
            2,
        ),
        (
            concat!("===", "====\r\ntheirs\r\n", ">>>", ">>>> origin/main\r\n"),
            3,
        ),
        (concat!("|||", "||||\n"), 1),
        (concat!("|||", "|||| merged common ancestors\n"), 1),
        (concat!("ok\n", "|||", "|||| base\n"), 2),
        (concat!(">>>", ">>>>\n"), 1),
        (concat!(">>>", ">>>> origin/main\n"), 1),
        (concat!("ok\n", ">>>", ">>>> origin/main\n"), 2),
        (concat!("ok\r", ">>>", ">>>> origin/main\r"), 2),
    ] {
        assert_eq!(
            validate_no_git_conflict_markers(normal_path, polluted),
            Err(format!(
                "git-conflict-marker: crates/munio-policy/src/lib.rs:{expected_line}"
            )),
            "expected git-conflict-marker rejection at line {expected_line} for `{polluted:?}`"
        );
    }

    // Explicit line-1 fixture opt-out comments (`#` or `//`, with optional BOM/whitespace) allow
    // intentional conflict-marker test fixtures ONLY under `xtask/tests/fixtures/**` (never in
    // ordinary tracked files, path traversals, or on line 2).
    for opted_out in [
        concat!(
            "# munio-hygiene: allow-conflict-markers-fixture\n",
            "<<<",
            "<<<< HEAD\n",
            "===",
            "====\n",
            ">>>",
            ">>>> origin/main\n"
        ),
        concat!(
            "\u{feff}  // munio-hygiene: allow-conflict-markers-fixture  \r\n",
            ">>>",
            ">>>> origin/main\r\n"
        ),
    ] {
        assert_eq!(
            validate_no_git_conflict_markers(fixture_path, opted_out),
            Ok(()),
            "expected explicit line-1 fixture opt-out to pass under xtask/tests/fixtures/"
        );
        assert_eq!(
            validate_no_git_conflict_markers(normal_path, opted_out),
            Err("git-conflict-marker: crates/munio-policy/src/lib.rs:2".to_owned()),
            "non-fixture tracked files must reject conflict-marker opt-out"
        );
        assert_eq!(
            validate_no_git_conflict_markers(traversal_path, opted_out),
            Err("git-conflict-marker: xtask/tests/fixtures/../src/lib.rs:2".to_owned()),
            "parent-dir traversal must not qualify as fixture path"
        );
        assert_eq!(
            validate_no_git_conflict_markers(
                std::path::Path::new("xtask/tests/fixtures/nested/sample.txt"),
                opted_out,
            ),
            Ok(()),
            "nested files beneath repository-root xtask/tests/fixtures/ must allow fixture opt-out"
        );
        for non_fixture in [
            std::path::Path::new("xtask/tests/fixtures"),
            std::path::Path::new("other/tests/fixtures/sample.txt"),
            std::path::Path::new("xtask/other/fixtures/sample.txt"),
            std::path::Path::new("xtask/tests/other/sample.txt"),
            std::path::Path::new("repo/sub/xtask/tests/fixtures/nested/sample.txt"),
            std::path::Path::new("crates/foo/xtask/tests/fixtures/sample.txt"),
            std::path::Path::new("/xtask/tests/fixtures/sample.txt"),
        ] {
            let expected = format!(
                "git-conflict-marker: {}:2",
                non_fixture.to_string_lossy().replace('\\', "/")
            );
            assert_eq!(
                validate_no_git_conflict_markers(non_fixture, opted_out),
                Err(expected),
                "non-fixture path `{}` must reject conflict-marker opt-out",
                non_fixture.display()
            );
        }
    }
    const {
        assert!(MAX_HYGIENE_FILE_BYTES <= MAX_HYGIENE_PATCH_ADDED_BYTES);
        assert!(MAX_HYGIENE_PATCH_ADDED_BYTES < MAX_HYGIENE_AGGREGATE_BYTES);
        assert!(MAX_HYGIENE_PATCH_ADDED_BYTES == 32 * 1024 * 1024);
    }
    let line2_optout = concat!(
        "heading\n",
        "# munio-hygiene: allow-conflict-markers-fixture\n",
        ">>>",
        ">>>> origin/main\n"
    );
    assert_eq!(
        validate_no_git_conflict_markers(fixture_path, line2_optout),
        Err("git-conflict-marker: xtask/tests/fixtures/conflict-sample.txt:3".to_owned())
    );

    // End-to-end tracked-file and directory scans enforce conflict-marker rejection and
    // root-anchored fixture containment.
    let scratch = create_private_temp_dir("munio-conflict-marker-scan")?;
    let policy = TextHygienePolicy::default();
    let opted_out_fixture = concat!(
        "# munio-hygiene: allow-conflict-markers-fixture\n",
        "<<<",
        "<<<< HEAD\n",
        "===",
        "====\n",
        ">>>",
        ">>>> origin/main\n"
    );
    let changelog = scratch.0.join("CHANGELOG.md");
    fs::write(
        &changelog,
        concat!("# Changelog\n\n", ">>>", ">>>> origin/main\n"),
    )
    .map_err(|e| e.to_string())?;
    let scan_file_err = scan_file_bytes(&changelog, &policy);
    assert_eq!(
        scan_file_err,
        Err(format!(
            "git-conflict-marker: {}:3",
            changelog.to_string_lossy().replace('\\', "/")
        ))
    );
    assert_eq!(
        scan_dir_no_symlinks(&scratch.0, &policy, true),
        Err("git-conflict-marker: CHANGELOG.md:3".to_owned())
    );
    assert_eq!(
        scan_git_ls_files_output(&scratch.0, b"CHANGELOG.md\0", &policy),
        Err("git-conflict-marker: CHANGELOG.md:3".to_owned())
    );
    // Valid Markdown setext H1 heading passes end-to-end tree and Git scans.
    fs::write(
        &changelog,
        concat!("Heading\n", "===", "====\n\nClean entry.\n"),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(scan_dir_no_symlinks(&scratch.0, &policy, true), Ok(()));
    assert_eq!(
        scan_git_ls_files_output(&scratch.0, b"CHANGELOG.md\0", &policy),
        Ok(())
    );

    // Legitimate fixture under `<root>/xtask/tests/fixtures/` passes both tree and Git scans.
    let real_fixture_dir = scratch.0.join("xtask").join("tests").join("fixtures");
    fs::create_dir_all(&real_fixture_dir).map_err(|e| e.to_string())?;
    fs::write(real_fixture_dir.join("sample.txt"), opted_out_fixture).map_err(|e| e.to_string())?;
    assert_eq!(scan_dir_no_symlinks(&scratch.0, &policy, true), Ok(()));
    assert_eq!(
        scan_git_ls_files_output(
            &scratch.0,
            b"CHANGELOG.md\0xtask/tests/fixtures/sample.txt\0",
            &policy
        ),
        Ok(())
    );

    // Nested lookalike directory `<root>/crates/foo/xtask/tests/fixtures/` must NOT be exempted.
    let nested_lookalike_dir = scratch
        .0
        .join("crates")
        .join("foo")
        .join("xtask")
        .join("tests")
        .join("fixtures");
    fs::create_dir_all(&nested_lookalike_dir).map_err(|e| e.to_string())?;
    let nested_lookalike = nested_lookalike_dir.join("sample.txt");
    fs::write(&nested_lookalike, opted_out_fixture).map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&scratch.0, &policy, true),
        Err("git-conflict-marker: crates/foo/xtask/tests/fixtures/sample.txt:2".to_owned())
    );
    assert_eq!(
        scan_git_ls_files_output(
            &scratch.0,
            b"crates/foo/xtask/tests/fixtures/sample.txt\0",
            &policy
        ),
        Err("git-conflict-marker: crates/foo/xtask/tests/fixtures/sample.txt:2".to_owned())
    );
    fs::remove_file(&nested_lookalike).map_err(|e| e.to_string())?;

    // Checkout parent containing `xtask/tests/fixtures` must NOT exempt non-fixture repo files.
    let parent_lookalike_repo = scratch
        .0
        .join("xtask")
        .join("tests")
        .join("fixtures")
        .join("nested-checkout");
    let parent_lookalike_src = parent_lookalike_repo.join("src");
    fs::create_dir_all(&parent_lookalike_src).map_err(|e| e.to_string())?;
    fs::write(parent_lookalike_src.join("lib.rs"), opted_out_fixture).map_err(|e| e.to_string())?;
    assert_eq!(
        scan_dir_no_symlinks(&parent_lookalike_repo, &policy, true),
        Err("git-conflict-marker: src/lib.rs:2".to_owned())
    );
    assert_eq!(
        scan_git_ls_files_output(&parent_lookalike_repo, b"src/lib.rs\0", &policy),
        Err("git-conflict-marker: src/lib.rs:2".to_owned())
    );

    // Tracked paths attempting traversal or root escape fail closed before reading.
    assert_eq!(
        scan_git_ls_files_output(&scratch.0, b"../escape.txt\0", &policy),
        Err("path-outside-repository-root".to_owned())
    );
    assert_eq!(
        scan_git_ls_files_output(&scratch.0, b"/etc/hosts\0", &policy),
        Err("path-outside-repository-root".to_owned())
    );
    Ok(())
}

#[test]
#[ignore = "subprocess helper invoked directly by bounded git command tests"]
fn bounded_subprocess_test_helper() {
    use std::io::Write as _;

    match std::env::var("MUNIO_TEST_BOUNDED_SUBPROCESS_MODE")
        .ok()
        .as_deref()
    {
        Some("stdout_overflow") => {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&[b'x'; 1024]);
            let _ = out.flush();
            std::thread::sleep(Duration::from_secs(30));
        }
        Some("stderr_overflow") => {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(&[b'x'; 1024]);
            let _ = err.flush();
            std::thread::sleep(Duration::from_secs(30));
        }
        Some("sleep") => {
            std::thread::sleep(Duration::from_secs(30));
        }
        _ => {}
    }
}

use std::collections::{BTreeMap, BTreeSet};

use super::super::budget::sha256_hex;
use super::super::matching::{
    contains_bounded_term, contains_numbered_prefix, validate_public_neutrality_with_policy,
    validate_text_neutrality_with_policy,
};
use super::super::normalize::validate_no_internal_endpoints;
use super::super::policy::{
    TextHygienePolicy, canonical_cooldown_duration, parse_text_hygiene_rules,
    pinned_baseline_policy, plan_dependency_updates, render_codeowners, validate_codeowners_drift,
    validate_cooldown_projection, validate_glue_ownership,
};
use super::synthetic_policy;

#[test]
fn canonical_cooldown_formats_singular_and_plural() {
    assert_eq!(canonical_cooldown_duration(0), None);
    assert_eq!(canonical_cooldown_duration(1).as_deref(), Some("1 day"));
    assert_eq!(canonical_cooldown_duration(7).as_deref(), Some("7 days"));
}

#[test]
fn cooldown_projection_accepts_valid_and_rejects_mismatches() {
    let gates_7 = "[dependency_updates]\nminimum_publish_age_days = 7\n";
    let gates_1 = "[dependency_updates]\nminimum_publish_age_days = 1\n";
    let cfg_7 = "[registry]\nglobal-min-publish-age = \"7 days\"\n";
    let cfg_1 = "[registry]\nglobal-min-publish-age = \"1 day\"\n";

    assert_eq!(validate_cooldown_projection(cfg_7, gates_7), Ok(()));
    assert_eq!(validate_cooldown_projection(cfg_1, gates_1), Ok(()));
    assert_eq!(
        validate_cooldown_projection(
            "[registry]\nglobal-min-publish-age = \"14 days\"\n",
            gates_7
        ),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection("[registry]\nglobal-min-publish-age = \"1 days\"\n", gates_1),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection("[registry]\nglobal-min-publish-age = \"7 day\"\n", gates_7),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection("[resolver]\nincompatible-publish-age = \"deny\"\n", gates_7),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection("[registry]\nglobal-min-publish-age = 7\n", gates_7),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection(
            cfg_7,
            "[dependency_updates]\nminimum_publish_age_days = 0\n"
        ),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection(cfg_7, "[dependency_updates]\nschedule = \"weekly\"\n"),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
    assert_eq!(
        validate_cooldown_projection(
            cfg_7,
            "[dependency_updates]\nminimum_publish_age_days = \"seven\"\n"
        ),
        Err("dependency-cooldown-projection-mismatch".to_owned())
    );
}

#[test]
fn codeowners_projection_detects_drift_and_malformed_ownership() {
    let ownership = "\
schema_version = 1

[default]
owner = \"lead\"
github_handle = \"@romainwager\"

[[paths]]
pattern = \"/ci/\"
owner = \"lead\"
github_handle = \"@romainwager\"

[[paths]]
pattern = \"/xtask/\"
owner = \"lead\"
github_handle = \"@romainwager\"

[unsafe_boundary]
admitted_crates = []
";
    let expected = "\
# GENERATED from governance/ownership.toml — do not edit manually.
* @romainwager
/ci/ @romainwager
/xtask/ @romainwager
";
    assert_eq!(validate_codeowners_drift(ownership, expected), Ok(()));
    assert_eq!(
        validate_codeowners_drift(ownership, "* @someone-else\n"),
        Err("codeowners-drift".to_owned())
    );
    assert_eq!(
        render_codeowners("[default]\nowner = \"lead\"\n"),
        Err("codeowners-missing-default-handle".to_owned())
    );
    assert_eq!(
        render_codeowners("[default]\ngithub_handle = \"\"\n"),
        Err("codeowners-invalid-default-handle".to_owned())
    );
    assert_eq!(
        render_codeowners("[default]\ngithub_handle = \"@a\"\n[[paths]]\npattern = \"/ci/\"\n"),
        Err("codeowners-incomplete-path-entry".to_owned())
    );
    assert_eq!(
        render_codeowners(
            "[default]\ngithub_handle = \"@a\"\n[[paths]]\npattern = \"\"\ngithub_handle = \"@a\"\n"
        ),
        Err("codeowners-invalid-path-value".to_owned())
    );
}

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // NIST 448-bit (56-byte) and 896-bit (112-byte, multi-block) KAT vectors.
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256_hex(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
    // Padding boundary lengths (55, 56, 63, 64, 65 bytes).
    assert_eq!(
        sha256_hex(&[b'a'; 55]),
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 56]),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 63]),
        "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 64]),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 65]),
        "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
    );
}

#[test]
fn rules_parser_handles_valid_and_malformed_directives() {
    let raw = "\
# Synthetic hygiene rules
term = quux-agent
term = bramble
numbered_prefix = lot:3
ratio_denominator = 50
";
    let parsed = parse_text_hygiene_rules(raw);
    assert_eq!(
        parsed,
        Ok(TextHygienePolicy {
            forbidden_terms: vec!["quux-agent".to_owned(), "bramble".to_owned()],
            forbidden_term_sha256: BTreeSet::new(),
            lettered_prefix_sha256: BTreeSet::new(),
            numbered_prefixes: vec![("lot".to_owned(), 3)],
            numbered_prefix_sha256: BTreeMap::new(),
            ratio_denominators: BTreeSet::from([50]),
            forbidden_domains: BTreeSet::new(),
            technical_compound_exemptions: BTreeSet::new(),
        })
    );
    assert_eq!(
        parse_text_hygiene_rules("# empty\n"),
        Err("empty-hygiene-rules".to_owned())
    );
    for bad in [
        "missing_equals",
        "term =   ",
        "term_sha256 = nothex",
        "numbered_prefix = lot",
        "numbered_prefix = :2",
        "numbered_prefix = lot:0",
        "numbered_prefix = lot:7",
        "numbered_prefix = lot:abc",
        "numbered_prefix_sha256 = deadbeef:2",
        "ratio_denominator = 0",
        "ratio_denominator = nope",
        "unknown_key = value",
    ] {
        assert_eq!(
            parse_text_hygiene_rules(bad),
            Err("invalid-hygiene-rules".to_owned()),
            "expected error for `{bad}`"
        );
    }
}

#[test]
fn internal_endpoint_and_glue_ownership_guards_enforce_boundaries() -> Result<(), String> {
    assert_eq!(
        validate_no_internal_endpoints("https://github.com/anattix/munio"),
        Ok(())
    );
    // Ordinary single-identifier Rust field access must not false-positive.
    assert_eq!(validate_no_internal_endpoints("self.internal"), Ok(()));
    let synth_zone = ["corp", "example", "internal"].join(".");
    let bad = format!("https://registry.{synth_zone}");
    assert_eq!(
        validate_no_internal_endpoints(&bad),
        Err("forbidden-internal-endpoint".to_owned())
    );
    let single_label_url = format!("https://{}/api", ["host", "internal"].join("."));
    assert_eq!(
        validate_no_internal_endpoints(&single_label_url),
        Err("forbidden-internal-endpoint".to_owned())
    );

    assert_eq!(validate_glue_ownership("pub fn run_ci() {}"), Ok(()));
    assert_eq!(
        validate_glue_ownership("let _ = \"deprecated-ban-package-spec\";"),
        Err("hygiene-glue-ownership-violation".to_owned())
    );

    // Default built-in policy produces zero false positives on ordinary technical prose.
    let default_policy = TextHygienePolicy::default();
    for benign in [
        "First, install rustup",
        "Initial handshake protocol",
        "Primary bootloader image",
        "Reverts commit 7452f9f on main.",
        "commit 9a8b7c6d",
        "Compiled with (-O3) and -O1 optimization.",
        "ratio 3/4 and 100/1000",
        "Independent maintainer verification on main.",
        "100% complete and 50% faster with &#x2605; marker",
    ] {
        assert_eq!(
            validate_text_neutrality_with_policy(benign, &default_policy),
            Ok(()),
            "unexpected default rejection for `{benign}`"
        );
    }
    assert_eq!(
        validate_text_neutrality_with_policy(&bad, &default_policy),
        Err("forbidden-internal-endpoint".to_owned())
    );
    // Case-insensitive and invisible-character internal endpoint checks using synthetic ICANN `.internal`.
    let bad_upper = bad.to_ascii_uppercase();
    let bad_mixed = format!(
        "https://Registry.{}",
        ["Corp", "Example", "INTERNAL"].join(".")
    );
    let bad_zwsp = format!(
        "https://registry.{}",
        ["corp\u{200B}", "example", "internal"].join(".")
    );
    for variant in [&bad_upper, &bad_mixed, &bad_zwsp] {
        assert_eq!(
            validate_no_internal_endpoints(variant),
            Err("forbidden-internal-endpoint".to_owned()),
            "expected rejection for `{variant}`"
        );
    }

    // Out-of-band `forbidden_domain` rule using synthetic RFC 2606 `.invalid` domain.
    let domain_policy = parse_text_hygiene_rules("forbidden_domain = corp.example.invalid\n")?;
    assert_eq!(
        validate_text_neutrality_with_policy(
            "https://registry.corp.example.invalid/v2",
            &domain_policy
        ),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_text_neutrality_with_policy(
            "https://corp.example.invalid.org/public",
            &domain_policy
        ),
        Ok(())
    );

    // Synthetic policy tests Unicode boundaries, typographic punctuation, separators, and ratios.
    let policy = synthetic_policy();
    assert!(!contains_bounded_term("abc", "---"));
    assert!(!contains_bounded_term("quuxagent", "quux-agent"));
    assert!(!contains_numbered_prefix("abc", "", 2));
    for benign in [
        "caf\u{00e9}bramble",
        "brambleus",
        "quux-agency",
        "prelot 1 and subbatch-2",
        "lot alpha and lot 1alpha",
        "ratio 50/500 and a45/50 and 3/4",
        "45out of 50 and 45 out of50",
        "score 45of 50 and score 45 of50 and score 45 out of50",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(benign, &policy),
            Ok(()),
            "unexpected synthetic rejection for `{benign}`"
        );
    }

    // Curly quotes, typographic dashes, NBSP, tabs, underscores, and Unicode case.
    for bad_marker in [
        "\u{201C}bramble\u{201D}",
        "\u{2018}BRAMBLE\u{2019}",
        "quux\u{2013}agent",
        "quux\u{2014}agent",
        "quux_agent",
        "quux\u{00A0}agent",
        "QUUX\tAGENT",
        "score 45/50",
        "score 45 / 50",
        "score 45 out of 50",
        "score 45\u{00A0}out\u{00A0}of\u{00A0}50",
        "verdict (50/50)",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad_marker, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected marker rejection for `{bad_marker}`"
        );
    }

    for bad_prefix in ["lot 1", "lot-12", "lot_123", "lot1", "batch 9", "batch-42"] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad_prefix, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "expected prefix rejection for `{bad_prefix}`"
        );
    }
    Ok(())
}

#[test]
fn dependency_update_planner_validates_timestamp_and_age() {
    let plan = plan_dependency_updates("2026-12-02T00:00:00Z", 7);
    assert_eq!(
        plan,
        Ok("dependency-update-plan: as_of=2026-12-02T00:00:00Z cooldown=\"7 days\" pending_vet_stubs=deny".to_owned())
    );
    assert!(plan_dependency_updates("2020-01-01T00:00:00Z", 1).is_ok());
    assert!(plan_dependency_updates("2026-12-31T23:59:59Z", 2).is_ok());
    assert_eq!(
        plan_dependency_updates("2026-12-02T00:00:00Z", 0),
        Err("invalid-minimum-publish-age".to_owned())
    );
    for bad in [
        "2026-12-02",
        "2026/12-02T00:00:00Z",
        "2026-12/02T00:00:00Z",
        "2026-12-02 00:00:00Z",
        "2026-12-02T00-00:00Z",
        "2026-12-02T00:00-00Z",
        "2026-12-02T00:00:00+",
        "2019-12-02T00:00:00Z",
        "2026-00-02T00:00:00Z",
        "2026-13-02T00:00:00Z",
        "2026-12-00T00:00:00Z",
        "2026-12-32T00:00:00Z",
        "2026-12-02T24:00:00Z",
        "2026-12-02T00:60:00Z",
        "2026-12-02T00:00:60Z",
        "2026-ab-02T00:00:00Z",
    ] {
        assert_eq!(
            plan_dependency_updates(bad, 7),
            Err("invalid-as-of-timestamp".to_owned()),
            "expected invalid timestamp for {bad}"
        );
    }
}

#[test]
fn forbidden_domain_directive_enforces_baseline_and_rejects_malformed_values() -> Result<(), String>
{
    for bad in [
        "forbidden_domain = localhost\n",
        "forbidden_domain = .example.invalid\n",
        "forbidden_domain = example.invalid.\n",
        "forbidden_domain = bad_host.invalid\n",
    ] {
        assert_eq!(
            parse_text_hygiene_rules(bad),
            Err("invalid-hygiene-rules".to_owned()),
            "expected malformed forbidden_domain rejection for `{bad}`"
        );
    }
    let base = parse_text_hygiene_rules("forbidden_domain = sub-1.example.invalid\n")?;
    let empty_domains = parse_text_hygiene_rules("term = cobalt\n")?;
    assert_eq!(
        empty_domains.enforces_baseline(&base),
        Err("hygiene-rules-weakened".to_owned())
    );
    let mut merged = empty_domains.clone();
    merged.merge(base.clone());
    assert_eq!(merged.enforces_baseline(&base), Ok(()));

    // Domain suffix boundary checks (start-of-string, subdomain, word-prefix negative).
    assert_eq!(
        validate_public_neutrality_with_policy("sub-1.example.invalid", &base),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("api.sub-1.example.invalid", &base),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("see sub-1.example.invalid", &base),
        Err("forbidden-internal-endpoint".to_owned())
    );
    assert_eq!(
        validate_public_neutrality_with_policy("xsub-1.example.invalid", &base),
        Ok(())
    );

    // Reserved `.internal` hyphenated labels and negative suffix checks.
    let hyphen_internal = ["my-host-1", "corp-2", "internal"].join(".");
    assert_eq!(
        validate_no_internal_endpoints(&hyphen_internal),
        Err("forbidden-internal-endpoint".to_owned())
    );
    let internal_org = ["foo", "bar", "internal", "org"].join(".");
    let internal_word = format!("{}x", ["foo", "bar", "internal"].join("."));
    assert_eq!(validate_no_internal_endpoints(&internal_org), Ok(()));
    assert_eq!(validate_no_internal_endpoints(&internal_word), Ok(()));
    Ok(())
}

#[test]
fn glue_ownership_rejects_decision_tokens_and_parser_or_validator_definitions() {
    assert_eq!(
        validate_glue_ownership(
            "// delegates to fn parse_cli and fn verify_x\nfn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks() { let _ = \"resolves outside repository root\"; }\n}\n"
        ),
        Ok(())
    );
    for forbidden in [
        "let _ = \"invalid-mutant-shard\";",
        "let _ = \"conflicting-hygiene-modes\";",
        "let _ = \"as-of-unix-requires-schema-only\";",
        "let _ = \"invalid-as-of-unix\";",
        "let _ = \"missing-expected-commit\";",
        "let _ = \"conflicting-evidence-input\";",
        "let _ = \"deps-update-requires-plan-flag\";",
        "let _ = \"resolves outside repository root\";",
        "let _ = \"changed concurrently during open\";",
        "let _ = \"traverses symlink\";",
        "let _ = \"has non-directory parent\";",
        "let _ = \"is not a regular file\";",
        "let _ = \"unsupported llvm version\";",
        "fn parse_extra_flags(args: &[String]) {}",
        "pub(crate) fn validate_extra_rule(x: &str) -> bool { !x.is_empty() }",
        "fn verify_confined_open_target() {}",
        "fn check_confinement() {}",
        "fn classify_target_entry() {}",
        "fn eval_policy_flag() {}",
        "fn enforce_limit() {}",
        "#[cfg(test)]\nmod tests {}\nfn verify_after_test_mod() {}",
        "macro_rules! emit_prod { (#[cfg(test)] $i:item) => { $i }; }\nemit_prod! {\n    #[cfg(test)]\n    fn verify_hidden_inside_macro_input() {}\n}\n",
        "fn unclosed( {",
    ] {
        assert_eq!(
            validate_glue_ownership(forbidden),
            Err("hygiene-glue-ownership-violation".to_owned()),
            "expected glue ownership violation for: {forbidden}"
        );
    }
}

/// Verifies parser grammar (including rejection of single-letter trailing segments),
/// narrowing-only baseline validation, non-widening merge, and exact baseline pinning.
/// Matching consumption is intentionally out of scope for this directive baseline.
#[test]
fn technical_compound_exemption_parser_baseline_narrowing_and_pinned_set() -> Result<(), String> {
    // Reject malformed exemption entries (including single-letter trailing segments and
    // non-lowercase characters in any position) and exemption-only policies.
    for bad in [
        "term = cobalt\ntechnical_compound_exemption = b\n",
        "term = cobalt\ntechnical_compound_exemption = ab+tree\n",
        "term = cobalt\ntechnical_compound_exemption = +tree\n",
        "term = cobalt\ntechnical_compound_exemption = B+tree\n",
        "term = cobalt\ntechnical_compound_exemption = 1+tree\n",
        "term = cobalt\ntechnical_compound_exemption = b+t\n",
        "term = cobalt\ntechnical_compound_exemption = b++tree\n",
        "term = cobalt\ntechnical_compound_exemption = b+tree+\n",
        "term = cobalt\ntechnical_compound_exemption = b+tree+x\n",
        "term = cobalt\ntechnical_compound_exemption = c+str+q\n",
        "term = cobalt\ntechnical_compound_exemption = b+t+set\n",
        "term = cobalt\ntechnical_compound_exemption = b+Tree\n",
        "term = cobalt\ntechnical_compound_exemption = b+tree+Set\n",
        "term = cobalt\ntechnical_compound_exemption = b+tree1\n",
        "term = cobalt\ntechnical_compound_exemption = b+tree+set-extra\n",
        "term = cobalt\ntechnical_compound_exemption = b + tr\n",
        "term = cobalt\ntechnical_compound_exemption = b+ tr\n",
        "term = cobalt\ntechnical_compound_exemption = b +tr\n",
    ] {
        assert_eq!(
            parse_text_hygiene_rules(bad),
            Err("invalid-hygiene-rules".to_owned()),
            "expected malformed technical_compound_exemption rejection for `{bad}`"
        );
    }
    assert_eq!(
        parse_text_hygiene_rules("technical_compound_exemption = b+tree+set\n"),
        Err("empty-hygiene-rules".to_owned())
    );

    // Valid exact boundaries (length-2 second and trailing segments) with outer-value trimming
    // only (no internal whitespace around `+`).
    let parsed = parse_text_hygiene_rules(
        "term = cobalt\ntechnical_compound_exemption =   b+tr   \ntechnical_compound_exemption = b+tree+io\ntechnical_compound_exemption = b+tree+set\n",
    )?;
    assert_eq!(
        parsed.technical_compound_exemptions,
        BTreeSet::from([
            vec!["b".to_owned(), "tr".to_owned()],
            vec!["b".to_owned(), "tree".to_owned(), "io".to_owned()],
            vec!["b".to_owned(), "tree".to_owned(), "set".to_owned()],
        ])
    );

    // Narrowing-only baseline invariant: equal or subset passes; widening fails closed.
    let base = parse_text_hygiene_rules(
        "term = cobalt\ntechnical_compound_exemption = b+tree+set\ntechnical_compound_exemption = c+str\n",
    )?;
    let narrowed =
        parse_text_hygiene_rules("term = cobalt\ntechnical_compound_exemption = b+tree+set\n")?;
    let widened = parse_text_hygiene_rules(
        "term = cobalt\ntechnical_compound_exemption = b+tree+set\ntechnical_compound_exemption = c+str\ntechnical_compound_exemption = v+table\n",
    )?;
    assert_eq!(base.enforces_baseline(&base), Ok(()));
    assert_eq!(narrowed.enforces_baseline(&base), Ok(()));
    assert_eq!(
        widened.enforces_baseline(&base),
        Err("hygiene-rules-weakened".to_owned())
    );

    // `merge` never widens `technical_compound_exemptions` from out-of-band policies.
    let extra =
        parse_text_hygiene_rules("term = bramble\ntechnical_compound_exemption = v+table\n")?;
    let mut merged = narrowed.clone();
    merged.merge(extra);
    assert_eq!(
        merged.technical_compound_exemptions,
        narrowed.technical_compound_exemptions
    );
    assert_eq!(merged.enforces_baseline(&base), Ok(()));

    // Pin the exact compiled-in exemption set in `ci/hygiene-rules.toml`.
    let pinned = pinned_baseline_policy()?;
    assert_eq!(
        pinned.technical_compound_exemptions,
        BTreeSet::from([
            vec!["b".to_owned(), "tree".to_owned(), "map".to_owned()],
            vec!["b".to_owned(), "tree".to_owned(), "set".to_owned()],
            vec!["c".to_owned(), "str".to_owned()],
            vec!["c".to_owned(), "string".to_owned()],
            vec!["v".to_owned(), "table".to_owned()],
        ])
    );
    Ok(())
}

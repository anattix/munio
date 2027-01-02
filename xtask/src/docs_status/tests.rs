use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use crate::policy::CANONICAL_APACHE_2_LICENSE_LEN;

use super::evidence::{
    AssuranceEvidence, BadgeEvidence, REPO_SLUG_INVALID_ERR,
    build_rendered_blocks_with_tag_verifier, ci_enforces_coverage,
    ci_enforces_main_and_daily_mutation_sweeps, ci_enforces_supply_chain,
    ci_runs_kani_on_pr_and_main, deny_enforces_apache_2_only, extract_postgres_majors_from_ci,
    extract_repo_slug, has_zero_survivor_mutation_policy, is_daily_cron_expression,
    release_workflow_produces_provenance, ruleset_has_required_context,
};
use super::links::{
    extract_github_repo_subpath, github_repo_route_path, is_http_or_https_url,
    normalize_relative_repo_target, percent_decode_utf8_once, split_local_uri_components,
    validate_single_doc_links,
};
use super::markdown::{
    extract_markdown_heading_slugs, extract_markdown_links, find_inline_comment_end,
    find_matching_backtick_run, find_matching_bracket, is_html_char_ref_at, is_setext_underline,
    is_thematic_break, is_unsupported_raw_html_at, leading_indent_columns,
    looks_like_reference_definition, markdown_inline_visible_text, parse_atx_heading,
    parse_inline_link_tail, parse_inline_link_title, parse_list_marker, parse_markdown_document,
    parse_ref_label_tail, skip_optional_markdown_ws, skip_yaml_front_matter,
    strip_blockquote_prefixes, unescape_markdown_destination,
};
use super::registry::{
    CrateEntry, CrateTransition, MAX_LIMITATIONS_CHARS, MAX_SUMMARY_CHARS, ReleaseHeading,
    consume_required_transitions, contains_ascii_word_case_insensitive, extract_unreleased_bullets,
    is_canonical_semver_triplet, is_numbered_adr_filename, is_safe_relative_path,
    latest_stable_train_release, normalize_member_rel_path, parse_changelog_transition_record,
    parse_inventory_adrs, parse_stable_train_patch, parse_strict_toml_string_array,
    parse_toml_basic_string, split_bullet_transition_segments, take_backtick_token,
};
use super::render::{
    CodeFenceState, RenderedBlocks, format_natural_list, is_code_fence_close, parse_begin_marker,
    parse_code_fence_open, parse_end_marker, render_assurance_block, render_badges_block,
    render_crate_table_block, render_release_status_block, render_releases_block,
    strip_markdown_link_targets,
};
use super::*;

fn empty_hygiene() -> TextHygienePolicy {
    TextHygienePolicy::default()
}

fn sample_registry_toml() -> &'static str {
    concat!(
        "schema_version = 1\n",
        "\n",
        "[[crates]]\n",
        "package = \"demo-core\"\n",
        "path = \"crates/demo-core\"\n",
        "area = \"contracts\"\n",
        "role = \"library\"\n",
        "maturity = \"unassessed\"\n",
        "since = \"unreleased\"\n",
        "summary = \"Canonical wire formats and identifiers\"\n",
        "limitations = \"\"\n",
        "\n",
        "[[crates]]\n",
        "package = \"xtask\"\n",
        "path = \"xtask\"\n",
        "area = \"governance\"\n",
        "role = \"tooling\"\n",
        "maturity = \"experimental\"\n",
        "since = \"0.1.0\"\n",
        "summary = \"Repository automation runner\"\n",
        "limitations = \"Offline checks only\"\n",
    )
}

fn sample_areas() -> BTreeSet<String> {
    ["contracts", "governance", "ci"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn parse_and_validate_crate_registry_accepts_valid_and_rejects_malformed() {
    let reg = parse_crate_registry(sample_registry_toml()).ok();
    assert!(reg.is_some());
    let reg = match reg {
        Some(r) => r,
        None => return,
    };
    assert_eq!(reg.crates.len(), 2);
    let released: BTreeSet<String> = ["0.1.0".to_owned()].into_iter().collect();
    assert_eq!(
        validate_crate_registry_entries(&reg, &sample_areas(), &released, &empty_hygiene(), "demo"),
        Ok(())
    );

    // Reject CRLF, bad schema version, unknown/removed section, duplicate key, missing required key
    for bad_toml in [
        sample_registry_toml().replace('\n', "\r\n"),
        sample_registry_toml().replace("schema_version = 1", "schema_version = 2"),
        format!("{}\n[extra]\na = \"b\"\n", sample_registry_toml()),
        format!(
            "{}\n[[root_paths]]\npath = \"governance/\"\narea = \"governance\"\n",
            sample_registry_toml()
        ),
        "schema_version = 1\n[[crates]]\npackage = \"a\"\npackage = \"b\"\n".to_owned(),
        "schema_version = 1\n[[crates]]\npackage = \"a\"\n".to_owned(),
        "schema_version = 1\n".to_owned(),
        "schema_version = 1\n[[crates]]\nunknown = \"x\"\n".to_owned(),
        "schema_version = 1\nnot-a-kv-line\n".to_owned(),
    ] {
        let err = parse_crate_registry(&bad_toml);
        assert!(
            matches!(err, Err(ref msg) if msg.starts_with("crate-registry-invalid: ")),
            "expected structured crate-registry-invalid for:\n{bad_toml}\ngot: {err:?}"
        );
    }
}

#[test]
fn validate_crate_registry_entries_rejects_every_invalid_field() {
    let base = match parse_crate_registry(sample_registry_toml()) {
        Ok(r) => r,
        Err(_) => return,
    };
    let areas = sample_areas();
    let released: BTreeSet<String> = ["0.1.0".to_owned()].into_iter().collect();

    // Unknown area
    let mut bad = base.clone();
    bad.crates[0].area = "missing".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `area`".to_owned())
    );
    // Invalid role
    let mut bad = base.clone();
    bad.crates[0].role = "daemon".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `role`".to_owned())
    );
    // Invalid maturity
    let mut bad = base.clone();
    bad.crates[0].maturity = "beta".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `maturity`".to_owned())
    );
    // Stable maturity cannot pair with unreleased since
    let mut bad = base.clone();
    bad.crates[0].maturity = "stable".to_owned();
    bad.crates[0].since = "unreleased".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `since`".to_owned())
    );
    // Stable maturity with a released version passes
    let mut good_stable = base.clone();
    good_stable.crates[0].maturity = "stable".to_owned();
    good_stable.crates[0].since = "0.1.0".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&good_stable, &areas, &released, &empty_hygiene(), "demo"),
        Ok(())
    );
    // Unknown since version
    let mut bad = base.clone();
    bad.crates[0].since = "0.1.9".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `since`".to_owned())
    );
    // Summary too long / pipe / product name / leading space
    let mut bad = base.clone();
    bad.crates[0].summary = "a".repeat(81);
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
    );
    let mut bad = base.clone();
    bad.crates[0].summary = "Bad | pipe".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
    );
    let mut bad = base.clone();
    bad.crates[0].summary = "Mentions Demo inside summary".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
    );
    let mut bad = base.clone();
    bad.crates[0].summary = " leading space".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
    );
    // Limitations too long / product name
    let mut bad = base.clone();
    bad.crates[0].limitations = "x".repeat(121);
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
    );
    let mut bad = base.clone();
    bad.crates[0].limitations = "Mentions Demo inside limitations".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
    );
    // Bad package name and bad path
    let mut bad = base.clone();
    bad.crates[0].package = "UPPER".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: entry has invalid package name".to_owned())
    );
    let mut bad = base;
    bad.crates[0].path = "../escape".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &empty_hygiene(), "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `path`".to_owned())
    );
}

#[test]
fn registry_workspace_matching_detects_order_missing_extra_and_name_drift() {
    let reg = match parse_crate_registry(sample_registry_toml()) {
        Ok(r) => r,
        Err(_) => return,
    };
    let order = vec!["crates/demo-core".to_owned(), "xtask".to_owned()];
    let meta: BTreeMap<String, String> = [
        ("crates/demo-core".to_owned(), "demo-core".to_owned()),
        ("xtask".to_owned(), "xtask".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        validate_registry_matches_workspace(&reg, &order, &meta),
        Ok(())
    );

    // Swapped order fails
    let swapped = vec!["xtask".to_owned(), "crates/demo-core".to_owned()];
    assert_eq!(
        validate_registry_matches_workspace(&reg, &swapped, &meta),
        Err("crate-registry-drift".to_owned())
    );

    // Wrong package name fails
    let mut wrong_pkg = meta.clone();
    wrong_pkg.insert("crates/demo-core".to_owned(), "other-core".to_owned());
    assert_eq!(
        validate_registry_matches_workspace(&reg, &order, &wrong_pkg),
        Err("crate-registry-drift".to_owned())
    );

    // Extra member fails
    let extra = vec![
        "crates/demo-core".to_owned(),
        "xtask".to_owned(),
        "crates/extra".to_owned(),
    ];
    assert_eq!(
        validate_registry_matches_workspace(&reg, &extra, &meta),
        Err("crate-registry-drift".to_owned())
    );
}

#[test]
fn metadata_member_parser_extracts_relative_paths() {
    let json = r#"{
        "workspace_root": "/repo",
        "workspace_members": ["demo-core 0.1.0 (path+file:///repo/crates/demo-core)"],
        "packages": [
            {"id": "demo-core 0.1.0 (path+file:///repo/crates/demo-core)", "name": "demo-core", "manifest_path": "/repo/crates/demo-core/Cargo.toml"},
            {"id": "ext 1.0.0", "name": "ext", "manifest_path": "/cargo/ext/Cargo.toml"}
        ]
    }"#;
    let map = parse_metadata_workspace_members(json).ok();
    assert_eq!(
        map,
        Some(
            [("crates/demo-core".to_owned(), "demo-core".to_owned())]
                .into_iter()
                .collect()
        )
    );
    assert_eq!(
        parse_metadata_workspace_members("{}"),
        Err("crate-registry-drift".to_owned())
    );
}

#[test]
fn changelog_release_headings_and_maturity_transitions_are_enforced() {
    let changelog = "\
# Changelog\n\
\n\
## [Unreleased]\n\
\n\
- `demo-core` maturity: `unassessed` -> `preview` (promoted after verification)\n\
\n\
## [0.1.0] - 2026-12-27\n\
\n\
- Initial release.\n\
\n\
## [0.1.0-rc.1] - 2026-12-20\n\
";
    let releases = parse_changelog_releases(changelog);
    assert_eq!(
        releases,
        vec![ReleaseHeading {
            version: "0.1.0".to_owned(),
            date: "2026-12-27".to_owned(),
        }]
    );
    assert_eq!(
        latest_stable_train_release(&releases).map(|r| r.version.as_str()),
        Some("0.1.0")
    );

    let base = match parse_crate_registry(sample_registry_toml()) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut promoted = base.clone();
    promoted.crates[0].maturity = "preview".to_owned();
    assert_eq!(
        validate_maturity_transitions(&base, &promoted, changelog),
        Ok(())
    );
    // Free-form prose, reversed order, invalid maturity values, or unspaced rationale fail closed.
    for bad_maturity in [
        "# Changelog\n\n## [Unreleased]\n\n- Promote `demo-core` maturity from `unassessed` to `preview`.\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` maturity: `preview` -> `unassessed`\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` from `unassessed` to `preview`\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` maturity: `unassessed` -> `preview`(missing space)\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` maturity: `unassessed` -> `preview` trailing prose\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` maturity: `unassessed` -> `preview` (unclosed rationale\n",
    ] {
        assert_eq!(
            validate_maturity_transitions(&base, &promoted, bad_maturity),
            Err("changelog-transition-missing".to_owned()),
            "expected Err for {bad_maturity}"
        );
    }
    assert_eq!(
        validate_maturity_transitions(&base, &base, "# Changelog\n"),
        Ok(())
    );
    let mut undocumented = base.clone();
    undocumented.crates[0].maturity = "stable".to_owned();
    assert_eq!(
        validate_maturity_transitions(&base, &undocumented, changelog),
        Err("changelog-transition-missing".to_owned())
    );
    assert_eq!(
        validate_maturity_transitions(&base, &promoted, "# Changelog\n"),
        Err("changelog-transition-missing".to_owned())
    );

    // Newly added crates starting at unassessed/experimental with since="unreleased" need no
    // changelog record, whereas preview/stable or released `since` require explicit structured records.
    let empty_base = CrateRegistry { crates: Vec::new() };
    let mut unreleased_base = base.clone();
    unreleased_base.crates[1].since = "unreleased".to_owned();
    assert_eq!(
        validate_maturity_transitions(&empty_base, &unreleased_base, "# Changelog\n"),
        Ok(())
    );
    assert_eq!(
        validate_maturity_transitions(&empty_base, &base, "# Changelog\n"),
        Err("changelog-transition-missing".to_owned())
    );
    let added_since_changelog =
        "# Changelog\n\n## [Unreleased]\n\n- `xtask` added since: `0.1.0` (initial train)\n";
    assert_eq!(
        validate_maturity_transitions(&empty_base, &base, added_since_changelog),
        Ok(())
    );
    // Incidental prose or wrong grammar for added `since` fails closed.
    for bad_added_since in [
        "# Changelog\n\n## [Unreleased]\n\n- Record `xtask` at `0.1.0` since it shipped.\n",
        "# Changelog\n\n## [Unreleased]\n\n- `xtask` since: `0.1.0`\n",
        "# Changelog\n\n## [Unreleased]\n\n- `xtask` added since: `unreleased`\n",
        "# Changelog\n\n## [Unreleased]\n\n- `xtask` added maturity: `experimental`\n",
    ] {
        assert_eq!(
            validate_maturity_transitions(&empty_base, &base, bad_added_since),
            Err("changelog-transition-missing".to_owned()),
            "expected Err for {bad_added_since}"
        );
    }
    let mut promoted_unreleased = unreleased_base.clone();
    promoted_unreleased.crates[0].maturity = "preview".to_owned();
    assert_eq!(
        validate_maturity_transitions(&empty_base, &promoted_unreleased, "# Changelog\n"),
        Err("changelog-transition-missing".to_owned())
    );
    assert_eq!(
        validate_maturity_transitions(&empty_base, &promoted_unreleased, changelog),
        Err("changelog-transition-missing".to_owned())
    );
    assert_eq!(
        validate_maturity_transitions(
            &empty_base,
            &promoted_unreleased,
            "# Changelog\n\n## [Unreleased]\n\n- `demo-core` added maturity: `preview` (ready)\n"
        ),
        Ok(())
    );
    let mut new_stable = unreleased_base.clone();
    new_stable.crates[0].maturity = "stable".to_owned();
    assert_eq!(
        validate_maturity_transitions(
            &empty_base,
            &new_stable,
            "# Changelog\n\n## [Unreleased]\n\n- `demo-core` added maturity: `stable`\n"
        ),
        Ok(())
    );

    // Changing `since` on an existing crate requires `<package> since: <from> -> <to>`.
    let mut since_bumped = base.clone();
    since_bumped.crates[0].since = "0.1.0".to_owned();
    assert_eq!(
        validate_maturity_transitions(&base, &since_bumped, changelog),
        Err("changelog-transition-missing".to_owned())
    );
    let since_changelog =
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` since: `unreleased` -> `0.1.0`\n";
    assert_eq!(
        validate_maturity_transitions(&base, &since_bumped, since_changelog),
        Ok(())
    );
    // Wrapped continuation line within the same bullet passes; separate bullets, code fences,
    // and intermediate headings fail closed.
    let wrapped_since_changelog = concat!(
        "# Changelog\n\n## [Unreleased]\n\n",
        "+ `demo-core` since: `unreleased`\n",
        "  -> `0.1.0` (wrapped rationale; note)\n",
    );
    assert_eq!(
        validate_maturity_transitions(&base, &since_bumped, wrapped_since_changelog),
        Ok(())
    );
    for split_bad in [
        concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "- `demo-core` since: `unreleased`\n",
            "- -> `0.1.0`\n",
        ),
        concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "- `demo-core` since: `unreleased`\n",
            "```md\n",
            "-> `0.1.0`\n",
            "```\n",
        ),
        concat!(
            "# Changelog\n\n## [Unreleased]\n\n",
            "- `demo-core` since: `unreleased`\n",
            "### Changed\n",
            "-> `0.1.0`\n",
        ),
        "# Changelog\n\n## [Unreleased]\n\n- Update `demo-core` from `unreleased` to `0.1.0` since it stabilized.\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` mysince: `unreleased` -> `0.1.0`\n",
        "# Changelog\n\n## [Unreleased]\n\n- `demo-core` since: `0.1.0` -> `unreleased`\n",
    ] {
        assert_eq!(
            validate_maturity_transitions(&base, &since_bumped, split_bad),
            Err("changelog-transition-missing".to_owned()),
            "expected Err for {split_bad}"
        );
    }

    // Semicolon-separated multi-record bullets satisfy multiple transitions cleanly, while
    // semicolons inside `(rationale; detail)` stay attached to the record.
    let mut both_changed = base.clone();
    both_changed.crates[0].maturity = "preview".to_owned();
    both_changed.crates[0].since = "0.1.0".to_owned();
    assert_eq!(
        validate_maturity_transitions(
            &base,
            &both_changed,
            "# Changelog\n\n## [Unreleased]\n\n- `demo-core` maturity: `unassessed` -> `preview` (note; tested); `demo-core` since: `unreleased` -> `0.1.0` (`a;b`)\n"
        ),
        Ok(())
    );
    // One record cannot satisfy two distinct required transitions.
    assert_eq!(
        validate_maturity_transitions(&base, &both_changed, since_changelog),
        Err("changelog-transition-missing".to_owned())
    );
    let mut one_available = BTreeMap::new();
    let rec = CrateTransition::Removed {
        package: "xtask".to_owned(),
    };
    one_available.insert(rec.clone(), 1);
    assert_eq!(
        consume_required_transitions(&[rec.clone(), rec], &mut one_available),
        Err("changelog-transition-missing".to_owned())
    );

    // Direct parser edge cases.
    assert_eq!(parse_changelog_transition_record("`Bad_Pkg` removed"), None);
    assert_eq!(
        parse_changelog_transition_record("`xtask` removed extra"),
        None
    );
    assert_eq!(
        parse_changelog_transition_record("`xtask` maturity: `unknown` -> `preview`"),
        None
    );
    assert_eq!(
        parse_changelog_transition_record("`xtask` since: `bad` -> `0.1.0`"),
        None
    );
    assert_eq!(
        parse_changelog_transition_record("`xtask` added other: `preview`"),
        None
    );

    // Removing a crate requires `<package> removed` (optional trailing rationale).
    let mut removed_one = base.clone();
    removed_one.crates.pop();
    assert_eq!(
        validate_maturity_transitions(&base, &removed_one, changelog),
        Err("changelog-transition-missing".to_owned())
    );
    assert_eq!(
        validate_maturity_transitions(
            &base,
            &removed_one,
            "# Changelog\n\n## [Unreleased]\n\n- Remove `xtask` from the workspace.\n"
        ),
        Err("changelog-transition-missing".to_owned())
    );
    assert_eq!(
        validate_maturity_transitions(
            &base,
            &removed_one,
            "# Changelog\n\n## [Unreleased]\n\n- `xtask` removed (retired crate)\n"
        ),
        Ok(())
    );
    assert_eq!(
        validate_maturity_transitions(
            &base,
            &removed_one,
            "# Changelog\n\n## [Unreleased]\n\n- `xtask` removed\n"
        ),
        Ok(())
    );
}

#[test]
fn evidence_gated_renderers_omit_lines_when_predicates_fail() {
    let full_badges = render_badges_block(&BadgeEvidence {
        repo_slug: "org/repo".to_owned(),
        has_ci_workflow: true,
        license_canonical: true,
        toolchain_channel: "1.100.1".to_owned(),
    });
    assert!(full_badges.contains("workflows/ci.yml/badge.svg"));
    assert!(full_badges.contains("license-Apache--2.0"));
    assert!(full_badges.contains("rust-1.100.1"));

    let minimal_badges = render_badges_block(&BadgeEvidence {
        repo_slug: "org/repo".to_owned(),
        has_ci_workflow: false,
        license_canonical: false,
        toolchain_channel: "1.100.1".to_owned(),
    });
    assert!(!minimal_badges.contains("workflows/ci.yml"));
    assert!(!minimal_badges.contains("Apache--2.0"));
    assert!(minimal_badges.contains("rust-1.100.1"));

    assert_eq!(
        render_release_status_block("org/repo", None),
        "**Status: pre-release.** No version has been published yet."
    );
    assert_eq!(render_releases_block("org/repo", None), "No releases yet.");

    let rel = ReleaseHeading {
        version: "0.1.0".to_owned(),
        date: "2026-12-27".to_owned(),
    };
    assert_eq!(
        render_release_status_block("org/repo", Some(&rel)),
        "**Status: released.** Latest version: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27)."
    );
    assert_eq!(
        render_releases_block("org/repo", Some(&rel)),
        concat!(
            "Latest release: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27).\n",
            "\n",
            "Verify release archives against the signed workflow provenance:\n",
            "\n",
            "```sh\n",
            "gh attestation verify <archive> --repo org/repo \\\n",
            "  --signer-workflow org/repo/.github/workflows/release.yml\n",
            "```",
        )
    );

    let full_assurance = render_assurance_block(&AssuranceEvidence {
        kani_harness_count: Some(161),
        decision_coverage_floor: Some(95),
        cli_coverage_floor: Some(90),
        zero_survivor_mutation: true,
        postgres_majors: vec!["15".to_owned(), "16".to_owned(), "17".to_owned()],
        vet_exemption_count: Some(5),
    });
    assert!(full_assurance.contains("161 bounded Kani harnesses"));
    assert!(full_assurance.contains("at least 95 % for declared decision files"));
    assert!(full_assurance.contains("at least 90 % for the CLI surface"));
    assert!(full_assurance.contains("Zero surviving viable mutants"));
    assert!(full_assurance.contains("majors 15, 16 and 17"));
    assert!(full_assurance.contains("5 time-limited exemptions"));

    let zero_ex = render_assurance_block(&AssuranceEvidence {
        kani_harness_count: None,
        decision_coverage_floor: None,
        cli_coverage_floor: None,
        zero_survivor_mutation: false,
        postgres_majors: vec!["19".to_owned()],
        vet_exemption_count: Some(0),
    });
    assert!(!zero_ex.contains("Kani"));
    assert!(!zero_ex.contains("coverage"));
    assert!(!zero_ex.contains("mutants"));
    assert!(zero_ex.contains("majors 19."));
    assert!(zero_ex.contains("zero exemptions."));

    let one_ex = render_assurance_block(&AssuranceEvidence {
        kani_harness_count: None,
        decision_coverage_floor: None,
        cli_coverage_floor: None,
        zero_survivor_mutation: false,
        postgres_majors: vec!["18".to_owned(), "19".to_owned()],
        vet_exemption_count: Some(1),
    });
    assert!(one_ex.contains("majors 18 and 19."));
    assert!(one_ex.contains("1 time-limited exemption listed"));
}

#[test]
fn rewrite_generated_blocks_is_idempotent_and_rejects_malformed_markers() {
    let blocks = RenderedBlocks {
        badges: "badge".to_owned(),
        release_status: "status".to_owned(),
        crate_table: "table".to_owned(),
        assurance: "assurance".to_owned(),
        releases: "releases".to_owned(),
    };
    let template = "\
# Demo\n\
\n\
<!-- BEGIN GENERATED: badges (source: rust-toolchain.toml) -->\n\
old\n\
<!-- END GENERATED: badges -->\n\
<!-- BEGIN GENERATED: release-status (source: CHANGELOG.md) -->\n\
old\n\
<!-- END GENERATED: release-status -->\n\
<!-- BEGIN GENERATED: crate-table (source: governance/crates.toml) -->\n\
old\n\
<!-- END GENERATED: crate-table -->\n\
<!-- BEGIN GENERATED: assurance (sources: ci/gates.toml) -->\n\
old\n\
<!-- END GENERATED: assurance -->\n\
<!-- BEGIN GENERATED: releases (source: CHANGELOG.md) -->\n\
old\n\
<!-- END GENERATED: releases -->\n";
    let once = match rewrite_generated_blocks(template, &blocks) {
        Ok(s) => s,
        Err(_) => return,
    };
    let twice = rewrite_generated_blocks(&once, &blocks);
    assert_eq!(twice, Ok(once.clone()));
    assert!(once.contains("\nbadge\n"));
    assert!(once.contains("\ntable\n"));

    // Missing block fails
    assert_eq!(
        rewrite_generated_blocks("# Demo\n", &blocks),
        Err("readme-generated-block-drift".to_owned())
    );
    // Unclosed block fails
    assert_eq!(
        rewrite_generated_blocks(
            "# Demo\n<!-- BEGIN GENERATED: badges (source: x) -->\n",
            &blocks
        ),
        Err("readme-generated-block-drift".to_owned())
    );
    // Mismatched end marker fails
    assert_eq!(
        rewrite_generated_blocks(
            "# Demo\n<!-- BEGIN GENERATED: badges (source: x) -->\n<!-- END GENERATED: releases -->\n",
            &blocks
        ),
        Err("readme-generated-block-drift".to_owned())
    );
    // Duplicate block fails
    let dup = format!(
        "{once}<!-- BEGIN GENERATED: badges (source: x) -->\nbadge\n<!-- END GENERATED: badges -->\n"
    );
    assert_eq!(
        rewrite_generated_blocks(&dup, &blocks),
        Err("readme-generated-block-drift".to_owned())
    );
}

#[test]
fn readme_name_isolation_allows_h1_generated_code_and_urls_but_rejects_prose() {
    let valid = "\
# Demo\n\
\n\
<!-- BEGIN GENERATED: badges (source: x) -->\n\
Demo inside generated block\n\
<!-- END GENERATED: badges -->\n\
\n\
The platform runs checks.\n\
\n\
```sh\n\
cargo run --package demo -- --help\n\
```\n\
\n\
See [issues](https://github.com/org/demo/issues/new/choose).\n";
    assert_eq!(
        validate_readme_name_isolation(valid, &empty_hygiene()),
        Ok(())
    );

    let prose_leak = valid.replace("The platform", "Demo");
    assert_eq!(
        validate_readme_name_isolation(&prose_leak, &empty_hygiene()),
        Err("readme-name-isolation".to_owned())
    );
    assert_eq!(
        validate_readme_name_isolation("No heading here\n", &empty_hygiene()),
        Err("readme-name-isolation".to_owned())
    );
}

#[test]
fn markdown_links_and_heading_slugs_extract_and_validate() {
    let md = "\
# Top Heading\n\
\n\
## Verify It Yourself\n\
\n\
## Verify It Yourself\n\
\n\
## Sécurité & Prüfung\n\
\n\
<!--\n\
## Commented Heading\n\
[ignored-comment](broken-comment.md)\n\
-->\n\
\n\
```sh\n\
[ignored](broken.md)\n\
[ignored-ref]: broken-ref.md\n\
<https://ignored.example>\n\
```\n\
\n\
Inline `[also-ignored](nope.md)` and `<https://also-ignored.example>` and <!-- [inline-comment](broken-inline.md) --> real [link](docs/a.md#verify-it-yourself-1)\n\
and spaced [guide](<docs/my guide.md> \"title\") and badge [![CI](https://example.com/a.svg)](LICENSE)\n\
and autolink <https://example.com/auto>.\n";
    let slugs = match extract_markdown_heading_slugs(md) {
        Ok(s) => s,
        Err(err) => {
            assert_eq!(err, "");
            return;
        }
    };
    assert!(slugs.contains("top-heading"));
    assert!(slugs.contains("verify-it-yourself"));
    assert!(slugs.contains("verify-it-yourself-1"));
    assert!(slugs.contains("sécurité--prüfung"));
    assert!(!slugs.contains("commented-heading"));

    let links = extract_markdown_links(md);
    assert_eq!(
        links,
        Ok(vec![
            "docs/a.md#verify-it-yourself-1".to_owned(),
            "docs/my guide.md".to_owned(),
            "https://example.com/a.svg".to_owned(),
            "LICENSE".to_owned(),
            "https://example.com/auto".to_owned(),
        ])
    );
}

#[test]
fn ci_and_repo_slug_helpers_evaluate_predicates_accurately() {
    let ci = concat!(
        "on:\n",
        "  pull_request:\n",
        "  push:\n",
        "    branches: [main]\n",
        "  schedule:\n",
        "    - cron: '0 3 * * *'\n",
        "jobs:\n",
        "  mutation-plan:\n",
        "    runs-on: ubuntu-24.04\n",
        "  mutation-shards:\n",
        "    needs: [mutation-plan]\n",
        "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
        "  coverage-and-mutants:\n",
        "    name: Coverage & Mutation Gates\n",
        "    needs: [mutation-plan, mutation-shards]\n",
        "    if: always()\n",
        "  kani-proofs-matrix:\n",
        "    runs-on: ubuntu-24.04\n",
        "  kani-proofs:\n",
        "    name: Bounded Kani Formal Verification\n",
        "    needs: [kani-proofs-matrix]\n",
        "    if: always()\n",
        "  postgres-rls-conformance-matrix:\n",
        "    strategy:\n",
        "      matrix:\n",
        "        include:\n",
        "          - pg_version: \"15\"\n",
        "          - pg_version: \"18\"\n",
        "          - pg_version: \"19\"\n",
        "  postgres-rls-conformance:\n",
        "    name: PostgreSQL RLS Conformance\n",
        "    needs: [postgres-rls-conformance-matrix]\n",
        "    if: always()\n",
        "  next-job:\n",
        "    steps:\n",
        "      - run: echo \"pg_version: 99\"\n",
    );
    let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
    assert!(ci_enforces_main_and_daily_mutation_sweeps(
        ci,
        cov_mut_ruleset
    ));
    assert!(ci_runs_kani_on_pr_and_main(ci));
    assert_eq!(
        extract_postgres_majors_from_ci(ci),
        vec!["15".to_owned(), "18".to_owned(), "19".to_owned()]
    );

    // Block-list push branches, quotes, comments, blank lines, and negative cases for Kani CI predicate
    let ci_block_branches = concat!(
        "on:\n",
        "\n",
        "  # comment inside on:\n",
        "  pull_request:\n",
        "  push:\n",
        "    branches:\n",
        "      - develop\n",
        "      - 'main'\n",
        "jobs:\n",
        "  kani-proofs-matrix:\n",
        "    runs-on: ubuntu-24.04\n",
        "  kani-proofs:\n",
        "    name: \"Bounded Kani Formal Verification\"\n",
        "    needs: [kani-proofs-matrix]\n",
        "    if: always()\n",
    );
    assert!(ci_runs_kani_on_pr_and_main(ci_block_branches));
    assert!(ci_runs_kani_on_pr_and_main(
        "on:\n  pull_request:\n  push:\n    branches: [dev, \"main\"]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n"
    ));
    for failing_ci in [
        // Missing pull_request
        "on:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        // Missing push to main (only develop)
        "on:\n  pull_request:\n  push:\n    branches: [develop]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        // Missing Kani job name
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Other Job\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        // Missing kani-proofs-matrix job
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        // Missing kani-proofs gate job
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n",
        // Disabled via if: false or continue-on-error: true
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    if: false\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    continue-on-error: true\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [other]\n    if: always()\n",
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: false\n",
        "on:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n    continue-on-error: true\n",
        // Branches under pull_request must not satisfy push.branches
        "on:\n  pull_request:\n    branches: [main]\njobs:\n  kani-proofs-matrix:\n    runs-on: ubuntu-24.04\n  kani-proofs:\n    name: Bounded Kani Formal Verification\n    needs: [kani-proofs-matrix]\n    if: always()\n",
    ] {
        assert!(
            !ci_runs_kani_on_pr_and_main(failing_ci),
            "expected false for:\n{failing_ci}"
        );
    }

    assert_eq!(
        extract_repo_slug(
            "[workspace.package]\nrepository = \"https://github.com/anattix/munio\"\n"
        ),
        Ok("anattix/munio".to_owned())
    );
    assert_eq!(
        extract_repo_slug("[workspace.package]\nrepository = \"https://example.com/a/b\"\n"),
        Err(REPO_SLUG_INVALID_ERR.to_owned())
    );
}

#[test]
fn repo_state_snapshot_parser_handles_feature_toggles() {
    assert_eq!(
        parse_repo_state_snapshot(
            "# tracked repository state\n\nhas_discussions = true\nprivate_vulnerability_reporting = false\n"
        ),
        Ok(RepoStateSnapshot {
            has_discussions: true,
            private_vulnerability_reporting: false,
        })
    );
    for bad in [
        "has_discussions = maybe\nprivate_vulnerability_reporting = true\n",
        "has_discussions = false\nprivate_vulnerability_reporting = maybe\n",
        "not-a-key-value\n",
        // Missing required key
        "has_discussions = false\n",
        "private_vulnerability_reporting = true\n",
        // Duplicate keys
        "has_discussions = false\nhas_discussions = false\nprivate_vulnerability_reporting = true\n",
        "has_discussions = false\nprivate_vulnerability_reporting = true\nprivate_vulnerability_reporting = true\n",
        // Unknown key or section header rejected fail-closed
        "[state]\nhas_discussions = false\nprivate_vulnerability_reporting = true\n",
        "has_discussions = false\nprivate_vulnerability_reporting = true\nunknown = true\n",
    ] {
        let err = parse_repo_state_snapshot(bad);
        assert!(
            matches!(err, Err(ref msg) if msg.starts_with(REPO_STATE_ERR_PREFIX)),
            "expected repository-state-invalid for {bad}, got {err:?}"
        );
    }
}

#[test]
fn toml_and_path_and_semver_parsers_enforce_every_edge_case() {
    // parse_toml_basic_string escapes and rejections
    assert_eq!(
        parse_toml_basic_string("\"a\\\"b\\\\c\\td\"", "e"),
        Ok("a\"b\\c\td".to_owned())
    );
    assert_eq!(
        parse_toml_basic_string("\"bad\\n\"", "e"),
        Err("e".to_owned())
    );
    assert_eq!(
        parse_toml_basic_string("\"a\"b\"", "e"),
        Err("e".to_owned())
    );
    assert_eq!(
        parse_toml_basic_string("\"a\nb\"", "e"),
        Err("e".to_owned())
    );
    assert_eq!(
        parse_toml_basic_string("no-quotes", "e"),
        Err("e".to_owned())
    );

    // parse_strict_toml_string_array
    assert_eq!(
        parse_strict_toml_string_array("\n\t \"a\\\"1\",\n  \"b\" , ", "e"),
        Ok(vec!["a\"1".to_owned(), "b".to_owned()])
    );
    assert_eq!(
        parse_strict_toml_string_array("\"a\" \"b\"", "e"),
        Err("e".to_owned())
    );
    assert_eq!(
        parse_strict_toml_string_array("123", "e"),
        Err("e".to_owned())
    );
    assert_eq!(
        parse_strict_toml_string_array("\"unclosed", "e"),
        Err("e".to_owned())
    );

    // is_safe_relative_path
    assert!(is_safe_relative_path("crates/a"));
    assert!(!is_safe_relative_path("crates/a/"));
    assert!(!is_safe_relative_path("/"));
    assert!(!is_safe_relative_path(""));
    assert!(!is_safe_relative_path("a\\b"));
    assert!(!is_safe_relative_path("a\0b"));
    assert!(!is_safe_relative_path("a//b"));
    assert!(!is_safe_relative_path("."));
    assert!(!is_safe_relative_path("a/./b"));
    assert!(!is_safe_relative_path("a/../b"));

    // semver and stable train
    assert!(is_canonical_semver_triplet("0.1.0"));
    assert!(is_canonical_semver_triplet("12.34.56"));
    assert!(!is_canonical_semver_triplet("01.0.0"));
    assert!(!is_canonical_semver_triplet("0.01.0"));
    assert!(!is_canonical_semver_triplet("0.1.01"));
    assert!(!is_canonical_semver_triplet("0.1"));
    assert!(!is_canonical_semver_triplet("0.1.0.1"));
    assert!(!is_canonical_semver_triplet("0.1.a"));
    assert_eq!(parse_stable_train_patch("0.1.0"), Some(0));
    assert_eq!(parse_stable_train_patch("0.1.12"), Some(12));
    assert_eq!(parse_stable_train_patch("0.1.01"), None);
    assert_eq!(parse_stable_train_patch("0.1."), None);
    assert_eq!(parse_stable_train_patch("0.2.0"), None);
    assert_eq!(parse_stable_train_patch("1.0.0"), None);

    // latest_stable_train_release picks the numerically highest 0.1.N regardless of ordering
    let releases = parse_changelog_releases(
        "## [1.0.0] - 2027-01-01\r\n## [bad\r\n## [0.1.9] - 2026-12-28\r\n## [0.1.10] - 2026-12-29\r\n## [0.1.2] - 2026-12-27\r\n## [0.1.0] - bad-date\r\n",
    );
    assert_eq!(releases.len(), 4);
    assert_eq!(
        latest_stable_train_release(&releases).map(|r| r.version.as_str()),
        Some("0.1.10")
    );
    let reversed_order =
        parse_changelog_releases("## [0.1.10] - 2026-12-29\n## [0.1.9] - 2026-12-28\n");
    assert_eq!(
        latest_stable_train_release(&reversed_order).map(|r| r.version.as_str()),
        Some("0.1.10")
    );
    assert_eq!(latest_stable_train_release(&releases[..1]), None);
}

#[test]
fn registry_and_token_and_metadata_edge_cases_are_covered() {
    // Omitted optional limitations
    let minimal = concat!(
        "schema_version = 1\n",
        "[[crates]]\n",
        "package = \"demo-core\"\n",
        "path = \"crates/demo-core\"\n",
        "area = \"contracts\"\n",
        "role = \"library\"\n",
        "maturity = \"unassessed\"\n",
        "since = \"unreleased\"\n",
        "summary = \"Core types\"\n",
    );
    let parsed = parse_crate_registry(minimal);
    assert!(parsed.is_ok());
    let Ok(parsed) = parsed else {
        return;
    };
    assert_eq!(parsed.crates.len(), 1);
    assert_eq!(parsed.crates[0].limitations, "");

    // Missing schema_version / duplicate schema_version / missing required field
    assert_eq!(
        parse_crate_registry("[[crates]]\npackage = \"a\"\n"),
        Err("crate-registry-invalid: missing required field `path`".to_owned())
    );
    assert_eq!(
        parse_crate_registry(minimal.trim_start_matches("schema_version = 1\n")),
        Err("crate-registry-invalid: missing schema_version or crates".to_owned())
    );
    assert_eq!(
        parse_crate_registry("schema_version = 1\n"),
        Err("crate-registry-invalid: missing schema_version or crates".to_owned())
    );
    assert_eq!(
        parse_crate_registry("schema_version = 1\nschema_version = 1\n"),
        Err("crate-registry-invalid: expected single schema_version = 1".to_owned())
    );

    // Word/token boundary checks with false prefix/suffix before true match
    assert!(!contains_ascii_word_case_insensitive("demo", ""));
    assert!(!contains_ascii_word_case_insensitive(
        "demos xdemo demo_1",
        "demo"
    ));
    assert!(contains_ascii_word_case_insensitive(
        "demos and Demo!",
        "demo"
    ));
    assert_eq!(
        parse_changelog_transition_record("`demo-core` removed"),
        Some(CrateTransition::Removed {
            package: "demo-core".to_owned(),
        })
    );
    assert_eq!(parse_changelog_transition_record("`demo-core`"), None);
    assert_eq!(parse_changelog_transition_record("`` removed"), None);

    // Hygiene policy + control char checks in validate_crate_registry_entries
    let mut hygiene = TextHygienePolicy::default();
    hygiene.forbidden_terms.push("bannedword".to_owned());
    let areas = sample_areas();
    let released: BTreeSet<String> = ["0.1.0".to_owned()].into_iter().collect();

    let mut bad = parsed.clone();
    bad.crates[0].summary = "Uses bannedword".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
    );
    let mut bad = parsed.clone();
    bad.crates[0].limitations = "Uses bannedword".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
    );
    let mut bad = parsed.clone();
    bad.crates[0].limitations = " leading".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
    );
    let mut bad = parsed.clone();
    bad.crates[0].limitations = "bad\tctrl".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `limitations`".to_owned())
    );
    let mut bad = parsed.clone();
    bad.crates[0].summary = "bad\tctrl".to_owned();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
        Err("crate-registry-invalid: crate `demo-core` has invalid `summary`".to_owned())
    );
    let mut bad = parsed;
    bad.crates[0].package = String::new();
    assert_eq!(
        validate_crate_registry_entries(&bad, &areas, &released, &hygiene, "demo"),
        Err("crate-registry-invalid: entry has invalid package name".to_owned())
    );

    // parse_workspace_members_order
    assert_eq!(
        parse_workspace_members_order("[workspace]\nmembers = [\"crates/a\", \"xtask\"]\n"),
        Ok(vec!["crates/a".to_owned(), "xtask".to_owned()])
    );
    assert_eq!(
        parse_workspace_members_order("[workspace]\nmembers = []\n"),
        Err("crate-registry-drift".to_owned())
    );
    assert_eq!(
        parse_workspace_members_order("[workspace]\n"),
        Err("crate-registry-drift".to_owned())
    );
    assert_eq!(
        parse_workspace_members_order("[workspace]\nmembers = [\"crates/a\"\n"),
        Err("crate-registry-drift".to_owned())
    );

    // normalize_member_rel_path & parse_metadata_workspace_members error branches
    assert_eq!(
        normalize_member_rel_path(r"C:\repo\", r"C:\repo\crates\a\Cargo.toml"),
        Ok("crates/a".to_owned())
    );
    assert_eq!(
        normalize_member_rel_path("/repo", "/other/crates/a/Cargo.toml"),
        Err("crate-registry-drift".to_owned())
    );
    assert_eq!(
        normalize_member_rel_path("/repo", "/repo/crates/a/Other.toml"),
        Err("crate-registry-drift".to_owned())
    );
    assert_eq!(
        normalize_member_rel_path("/repo", "/repo/crates/../a/Cargo.toml"),
        Err("crate-registry-drift".to_owned())
    );

    for malformed in [
        "[]",
        r#"{"workspace_root": 1}"#,
        r#"{"workspace_root": "/r", "workspace_members": 1}"#,
        r#"{"workspace_root": "/r", "workspace_members": [1], "packages": []}"#,
        r#"{"workspace_root": "/r", "workspace_members": [], "packages": 1}"#,
        r#"{"workspace_root": "/r", "workspace_members": [], "packages": [1]}"#,
        r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": [{}]}"#,
        r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": [{"id":"a"}]}"#,
        r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": [{"id":"a","name":"a"}]}"#,
        r#"{"workspace_root": "/r", "workspace_members": ["a","b"], "packages": [{"id":"a","name":"a","manifest_path":"/r/c/Cargo.toml"},{"id":"b","name":"b","manifest_path":"/r/c/Cargo.toml"}]}"#,
        r#"{"workspace_root": "/r", "workspace_members": ["a"], "packages": []}"#,
    ] {
        assert_eq!(
            parse_metadata_workspace_members(malformed),
            Err("crate-registry-drift".to_owned()),
            "expected error for {malformed}"
        );
    }

    // validate_registry_matches_workspace duplicate / missing metadata key
    let dup_reg = CrateRegistry {
        crates: vec![
            CrateEntry {
                package: "a".to_owned(),
                path: "crates/a".to_owned(),
                area: "contracts".to_owned(),
                role: "library".to_owned(),
                maturity: "unassessed".to_owned(),
                since: "unreleased".to_owned(),
                summary: "A".to_owned(),
                limitations: String::new(),
            },
            CrateEntry {
                package: "a".to_owned(),
                path: "crates/b".to_owned(),
                area: "contracts".to_owned(),
                role: "library".to_owned(),
                maturity: "unassessed".to_owned(),
                since: "unreleased".to_owned(),
                summary: "B".to_owned(),
                limitations: String::new(),
            },
        ],
    };
    let order = vec!["crates/a".to_owned(), "crates/b".to_owned()];
    let meta: BTreeMap<String, String> = [
        ("crates/a".to_owned(), "a".to_owned()),
        ("crates/b".to_owned(), "b".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        validate_registry_matches_workspace(&dup_reg, &order, &meta),
        Err("crate-registry-drift".to_owned())
    );
    let meta_missing_key: BTreeMap<String, String> = [
        ("crates/a".to_owned(), "a".to_owned()),
        ("crates/c".to_owned(), "c".to_owned()),
    ]
    .into_iter()
    .collect();
    let mut distinct_reg = dup_reg;
    distinct_reg.crates[1].package = "b".to_owned();
    assert_eq!(
        validate_registry_matches_workspace(&distinct_reg, &order, &meta_missing_key),
        Err("crate-registry-drift".to_owned())
    );
}

#[test]
fn predicates_markers_and_markdown_edge_cases_are_covered() {
    // extract_repo_slug variants
    assert_eq!(
        extract_repo_slug(
            "[workspace.package]\nrepository = \"https://github.com/anattix/munio.git\"\n"
        ),
        Ok("anattix/munio".to_owned())
    );
    assert_eq!(
        extract_repo_slug(
            "[workspace.package]\nrepository = \"https://github.com/anattix/munio/\"\n"
        ),
        Ok("anattix/munio".to_owned())
    );
    for bad_cargo in [
        "[workspace.package]\n",
        "[workspace.package]\nrepository = \"https://github.com/onlyorg\"\n",
        "[workspace.package]\nrepository = \"https://github.com/org/repo/extra\"\n",
        "[workspace.package]\nrepository = \"https://github.com/org/bad$repo\"\n",
    ] {
        assert_eq!(
            extract_repo_slug(bad_cargo),
            Err(REPO_SLUG_INVALID_ERR.to_owned())
        );
    }

    // ci_enforces_main_and_daily_mutation_sweeps false cases
    let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
    assert!(!ci_enforces_main_and_daily_mutation_sweeps(
        "on:\n  push:\njobs:\n  schedule:\n",
        cov_mut_ruleset
    ));
    assert!(!ci_enforces_main_and_daily_mutation_sweeps(
        "on:\n  schedule:\n",
        cov_mut_ruleset
    ));

    // ruleset_has_required_context edge cases
    assert!(!ruleset_has_required_context("not-json", "Kani"));
    assert!(!ruleset_has_required_context("{}", "Kani"));
    assert!(!ruleset_has_required_context(
        r#"{"rules":[1,{"type":"other"},{"type":"required_status_checks"},{"type":"required_status_checks","parameters":{}},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Other"}]}}]}"#,
        "Kani"
    ));
    assert!(ruleset_has_required_context(
        r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Kani"}]}}]}"#,
        "Kani"
    ));

    // deny_enforces_apache_2_only
    assert!(!deny_enforces_apache_2_only("[advisories]\n"));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"MIT\"]\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\", \"MIT\"]\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\", \"GPL-3.0-only\"]\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = [{ allow = [\"MIT\"], crate = \"foo\" }]\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = \"invalid\"\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"]\n[[licenses.exceptions]]\ncrate = \"foo\"\n"
    ));
    assert!(!deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"]\n[licenses.exceptions]\ncrate = \"foo\"\n"
    ));
    assert!(deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"]\n"
    ));
    assert!(deny_enforces_apache_2_only(
        "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = []\n[licenses.private]\nignore = false\n"
    ));

    // has_zero_survivor_mutation_policy & format_natural_list
    assert!(has_zero_survivor_mutation_policy(concat!(
        "[coverage.xtask_decisions]\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        "[coverage.core_decisions]\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
    )));
    assert!(!has_zero_survivor_mutation_policy(concat!(
        "[coverage.xtask_decisions]\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        "[coverage.core_decisions]\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 1\n",
    )));
    assert_eq!(format_natural_list(&[]), "");

    // rewrite_generated_blocks edge cases
    let blocks = RenderedBlocks {
        badges: "b".to_owned(),
        release_status: "rs".to_owned(),
        crate_table: "ct".to_owned(),
        assurance: String::new(),
        releases: "rel".to_owned(),
    };
    assert_eq!(
        rewrite_generated_blocks("# Demo\r\n", &blocks),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        rewrite_generated_blocks("# Demo", &blocks),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        rewrite_generated_blocks("# Demo\n<!-- END GENERATED: badges -->\n", &blocks),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        rewrite_generated_blocks(
            "# Demo\n<!-- BEGIN GENERATED: unknown (x) -->\n<!-- END GENERATED: unknown -->\n",
            &blocks
        ),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        rewrite_generated_blocks(
            "# Demo\n<!-- BEGIN GENERATED: badges (x) -->\n<!-- BEGIN GENERATED: releases (x) -->\n<!-- END GENERATED: badges -->\n",
            &blocks
        ),
        Err("readme-generated-block-drift".to_owned())
    );
    let trailing_ws_blocks = RenderedBlocks {
        badges: "bad ".to_owned(),
        ..blocks.clone()
    };
    let min_readme = concat!(
        "# Demo\n",
        "<!-- BEGIN GENERATED: badges (x) -->\n<!-- END GENERATED: badges -->\n",
        "<!-- BEGIN GENERATED: release-status (x) -->\n<!-- END GENERATED: release-status -->\n",
        "<!-- BEGIN GENERATED: crate-table (x) -->\n<!-- END GENERATED: crate-table -->\n",
        "<!-- BEGIN GENERATED: assurance (x) -->\n<!-- END GENERATED: assurance -->\n",
        "<!-- BEGIN GENERATED: releases (x) -->\n<!-- END GENERATED: releases -->\n",
    );
    assert!(rewrite_generated_blocks(min_readme, &blocks).is_ok());
    assert_eq!(
        rewrite_generated_blocks(min_readme, &trailing_ws_blocks),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(parse_begin_marker("<!-- BEGIN GENERATED:  (x) -->"), None);
    assert_eq!(
        parse_begin_marker("<!-- BEGIN GENERATED: badges (x -->"),
        None
    );
    assert_eq!(parse_end_marker("<!-- END GENERATED:  -->"), None);

    // extract_readme_product_token & validate_readme_name_isolation edge cases
    assert_eq!(
        extract_readme_product_token("\n\n# Demo\n"),
        Ok("demo".to_owned())
    );
    assert_eq!(
        extract_readme_product_token("   \n"),
        Err("readme-name-isolation".to_owned())
    );
    assert_eq!(
        extract_readme_product_token("# Two Words\n"),
        Err("readme-name-isolation".to_owned())
    );
    assert_eq!(
        validate_readme_name_isolation("# Demo\r\n", &empty_hygiene()),
        Err("readme-name-isolation".to_owned())
    );
    let tilde_and_parens = concat!(
        "# Demo\n\n",
        "~~~sh\nDemo in tilde fence\n~~~\n\n",
        "See [spec](https://example.com/demo(1)).\n",
    );
    assert_eq!(
        validate_readme_name_isolation(tilde_and_parens, &empty_hygiene()),
        Ok(())
    );
    let mut hygiene = TextHygienePolicy::default();
    hygiene.forbidden_terms.push("forbidden".to_owned());
    assert_eq!(
        validate_readme_name_isolation("# Demo\n\nThis is forbidden.\n", &hygiene),
        Err("readme-name-isolation".to_owned())
    );

    // Markdown headings, links, and relative target normalization
    let md = concat!(
        "~~~md\n# Ignored\n[ignored](a.md)\n~~~\n",
        "####### TooDeep\n",
        "#NoSpace\n",
        "# !!!\n",
        "## Keep_Me-1 ##\n",
        "[nested](https://ex.com/a(b)) [angle](<docs/a.md> \"title\") [empty]() [broken](unclosed\n",
    );
    let slugs = extract_markdown_heading_slugs(md);
    assert_eq!(slugs, Ok(["keep_me-1".to_owned()].into_iter().collect()));
    assert_eq!(
        extract_markdown_links(md),
        Ok(vec![
            "https://ex.com/a(b)".to_owned(),
            "docs/a.md".to_owned()
        ])
    );

    assert_eq!(
        normalize_relative_repo_target("docs/a.md", "../README.md"),
        Some(PathBuf::from("README.md"))
    );
    assert_eq!(
        normalize_relative_repo_target("README.md", "./LICENSE"),
        Some(PathBuf::from("LICENSE"))
    );
    for bad_rel in ["", "/abs", "a\\b", "a\0b", "../escape", "."] {
        assert_eq!(normalize_relative_repo_target("README.md", bad_rel), None);
    }

    // parse_inventory_adrs edge cases
    assert_eq!(
        parse_inventory_adrs("[docs]\n"),
        Err("adr-inventory-drift".to_owned())
    );
    assert_eq!(
        parse_inventory_adrs("[docs]\nadrs = [\"docs/decisions/0001-a.md\"\n"),
        Err("adr-inventory-drift".to_owned())
    );
    assert_eq!(
        parse_inventory_adrs(
            "[docs]\nadrs = [\"docs/decisions/0001-a.md\", \"docs/decisions/0001-a.md\"]\n"
        ),
        Err("adr-inventory-drift".to_owned())
    );
    assert_eq!(
        parse_inventory_adrs("[docs]\nadrs = [\"../escape.md\"]\n"),
        Err("adr-inventory-drift".to_owned())
    );
}

#[test]
fn filesystem_docs_status_adr_links_and_blocks_cover_all_branches() {
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let unique = format!(
        "munio-docs-status-unit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let tmp = base.join(unique);
    let _ = fs::remove_dir_all(&tmp);
    let created = fs::create_dir_all(&tmp);
    assert!(created.is_ok());
    if created.is_err() {
        return;
    }

    // 1. ADR inventory checks
    let inv = "[docs]\nadrs = [\"docs/decisions/0001-core.md\"]\n";
    assert_eq!(
        validate_adr_inventory(&tmp, inv),
        Err("adr-inventory-drift".to_owned())
    );
    let decisions = tmp.join("docs/decisions");
    assert!(fs::create_dir_all(&decisions).is_ok());
    assert!(fs::write(decisions.join("README.md"), "# Index\n").is_ok());
    assert!(fs::write(decisions.join("123-short.md"), "# Short\n").is_ok());
    assert!(fs::write(decisions.join("0001-core.md"), "   \n").is_ok());
    assert_eq!(
        validate_adr_inventory(&tmp, inv),
        Err("adr-inventory-drift".to_owned())
    );
    assert!(fs::write(decisions.join("0001-core.md"), "# Core\n").is_ok());
    assert_eq!(validate_adr_inventory(&tmp, inv), Ok(()));
    assert!(fs::create_dir_all(decisions.join("0002-dir.md")).is_ok());
    assert_eq!(
        validate_adr_inventory(&tmp, inv),
        Err("adr-inventory-drift".to_owned())
    );
    let _ = fs::remove_dir_all(decisions.join("0002-dir.md"));
    assert!(fs::write(decisions.join("0002-extra.md"), "# Extra\n").is_ok());
    assert_eq!(
        validate_adr_inventory(&tmp, inv),
        Err("adr-inventory-drift".to_owned())
    );
    let _ = fs::remove_file(decisions.join("0002-extra.md"));

    // 2. Community doc links & repository-state.toml (must fail closed when absent)
    assert_eq!(
        load_repo_state_snapshot(&tmp),
        Err(format!("{REPO_STATE_ERR_PREFIX}unreadable"))
    );
    assert!(fs::create_dir_all(tmp.join("governance")).is_ok());
    assert!(
        fs::write(
            tmp.join("governance/repository-state.toml"),
            "has_discussions = true\nprivate_vulnerability_reporting = false\n"
        )
        .is_ok()
    );
    assert_eq!(
        load_repo_state_snapshot(&tmp),
        Ok(RepoStateSnapshot {
            has_discussions: true,
            private_vulnerability_reporting: false,
        })
    );
    assert!(
        fs::write(
            tmp.join("governance/repository-state.toml"),
            "has_discussions = false\nprivate_vulnerability_reporting = true\n"
        )
        .is_ok()
    );

    assert!(fs::write(tmp.join("LICENSE"), "custom").is_ok());
    assert!(
        fs::write(
            tmp.join("SECURITY.md"),
            "# Security\n\n[Mail](mailto:sec@example.com)\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            tmp.join("CONTRIBUTING.md"),
            "# Contributing\n\n## Steps\n\n[Self](#steps)\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            tmp.join("GOVERNANCE.md"),
            "# Governance\n\n[Contrib](CONTRIBUTING.md#steps)\n"
        )
        .is_ok()
    );
    assert!(fs::write(tmp.join("README.md"), "# Demo\n\n[License](LICENSE)\n").is_ok());
    assert!(
        fs::write(
            tmp.join("SUPPORT.md"),
            "# Support\n\n[Ext](https://example.com)\n"
        )
        .is_ok()
    );

    let default_state = RepoStateSnapshot {
        has_discussions: false,
        private_vulnerability_reporting: true,
    };
    assert_eq!(
        validate_community_doc_links(&tmp, "org/repo", None, default_state),
        Ok(())
    );
    // Discussions blocked when disabled, allowed when enabled
    let disc_md = "# Demo\n\n[Discuss](https://github.com/org/repo/discussions)\n";
    assert_eq!(
        validate_community_doc_links(&tmp, "org/repo", Some(disc_md), default_state),
        Err("doc-link-broken".to_owned())
    );
    assert_eq!(
        validate_community_doc_links(
            &tmp,
            "org/repo",
            Some(disc_md),
            RepoStateSnapshot {
                has_discussions: true,
                private_vulnerability_reporting: true,
            }
        ),
        Ok(())
    );
    // Advisories blocked when disabled, allowed when enabled
    let adv_md = "# Demo\n\n[Adv](https://github.com/org/repo/security/advisories/new)\n";
    assert_eq!(
        validate_community_doc_links(&tmp, "org/repo", Some(adv_md), default_state),
        Ok(())
    );
    assert_eq!(
        validate_community_doc_links(
            &tmp,
            "org/repo",
            Some(adv_md),
            RepoStateSnapshot {
                has_discussions: false,
                private_vulnerability_reporting: false,
            }
        ),
        Err("doc-link-broken".to_owned())
    );
    // Broken fragment / empty fragment / missing file / dir fragment / broken SUPPORT.md
    for broken in [
        "# Demo\n\n[Empty](#)\n",
        "# Demo\n\n[Miss](#nope)\n",
        "# Demo\n\n[MissFile](nope.md)\n",
        "# Demo\n\n[EmptyFrag](CONTRIBUTING.md#)\n",
        "# Demo\n\n[BadFrag](CONTRIBUTING.md#missing)\n",
        "# Demo\n\n[DirFrag](docs#steps)\n",
        "# Demo\n\n[Escape](../outside.md)\n",
    ] {
        assert_eq!(
            validate_community_doc_links(&tmp, "org/repo", Some(broken), default_state),
            Err("doc-link-broken".to_owned()),
            "expected failure for {broken}"
        );
    }
    assert!(fs::write(tmp.join("SUPPORT.md"), "# Support\n\n[Broken](nope.md)\n").is_ok());
    assert_eq!(
        validate_community_doc_links(&tmp, "org/repo", None, default_state),
        Err("doc-link-broken".to_owned())
    );
    let _ = fs::remove_file(tmp.join("SUPPORT.md"));

    // 3. build_rendered_blocks + execute_docs_status_with_inputs (Check/Write/maturity-base)
    assert!(fs::create_dir_all(tmp.join(".github/rulesets")).is_ok());
    assert!(fs::create_dir_all(tmp.join("ci")).is_ok());
    assert!(fs::create_dir_all(tmp.join("supply-chain")).is_ok());
    let cargo_toml = concat!(
        "[workspace]\nmembers = [\"crates/demo-core\"]\n",
        "[workspace.package]\nrepository = \"https://github.com/org/demo\"\n",
    );
    let crates_toml = concat!(
        "schema_version = 1\n",
        "[[crates]]\n",
        "package = \"demo-core\"\n",
        "path = \"crates/demo-core\"\n",
        "area = \"contracts\"\n",
        "role = \"library\"\n",
        "maturity = \"preview\"\n",
        "since = \"unreleased\"\n",
        "summary = \"Core domain types\"\n",
        "limitations = \"\"\n",
    );
    let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let labels_json = fs::read_to_string(real_root.join(".github/labels.json")).unwrap_or_default();
    let changelog = "# Changelog\n\n## [Unreleased]\n\n- `demo-core` maturity: `experimental` -> `preview` (promoted)\n";
    let gates_toml = concat!(
        "[kani]\nmode = \"ci\"\nharnesses = [\"h1\"]\n",
        "[coverage.xtask_decisions]\nmin_line_percent = 95\nfiles = [\"xtask/src/cli.rs\"]\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        "[coverage.core_decisions]\nmin_line_percent = 90\nfiles = [\"crates/demo-core/src/lib.rs\"]\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        "[coverage.cli_surface]\nmin_line_percent = 90\nfiles = [\"crates/demo-core/src/lib.rs\"]\n",
    );
    assert!(fs::write(tmp.join("Cargo.toml"), cargo_toml).is_ok());
    assert!(
        fs::write(
            tmp.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\n"
        )
        .is_ok()
    );
    assert!(fs::write(tmp.join("governance/crates.toml"), crates_toml).is_ok());
    assert!(fs::write(tmp.join(".github/labels.json"), labels_json).is_ok());
    assert!(fs::write(tmp.join("CHANGELOG.md"), changelog).is_ok());
    assert!(fs::write(tmp.join("governance/inventory.toml"), inv).is_ok());
    assert!(fs::write(tmp.join("ci/gates.toml"), gates_toml).is_ok());
    assert!(
        fs::write(
            tmp.join(".github/rulesets/branches.json"),
            r#"{"rules":[]}"#
        )
        .is_ok()
    );
    assert!(fs::write(tmp.join("deny.toml"), "[licenses]\nallow = [\"MIT\"]\n").is_ok());
    assert!(fs::write(tmp.join("supply-chain/config.toml"), "").is_ok());
    assert!(fs::write(tmp.join("governance/exceptions.toml"), "").is_ok());
    let seed_readme = concat!(
        "# Demo\n\n",
        "<!-- BEGIN GENERATED: badges (source: rust-toolchain.toml) -->\nold\n<!-- END GENERATED: badges -->\n\n",
        "<!-- BEGIN GENERATED: release-status (source: CHANGELOG.md) -->\nold\n<!-- END GENERATED: release-status -->\n\n",
        "<!-- BEGIN GENERATED: crate-table (source: governance/crates.toml) -->\nold\n<!-- END GENERATED: crate-table -->\n\n",
        "<!-- BEGIN GENERATED: assurance (sources: ci/gates.toml) -->\nold\n<!-- END GENERATED: assurance -->\n\n",
        "<!-- BEGIN GENERATED: releases (source: CHANGELOG.md) -->\nold\n<!-- END GENERATED: releases -->\n",
    );
    assert!(fs::write(tmp.join("README.md"), seed_readme).is_ok());

    let norm_tmp = tmp.to_string_lossy().replace('\\', "/");
    let meta_json = format!(
        r#"{{"workspace_root":"{norm_tmp}","workspace_members":["demo-core 0.1.0"],"packages":[{{"id":"demo-core 0.1.0","name":"demo-core","manifest_path":"{norm_tmp}/crates/demo-core/Cargo.toml"}}]}}"#
    );
    // Check detects drift
    assert_eq!(
        validate_docs_status(&tmp, &meta_json, &empty_hygiene(), "1.100.1", 0, None, None,),
        Err("readme-generated-block-drift".to_owned())
    );
    // Reject mutually exclusive maturity_base + maturity_base_rev
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Check,
            Some("base-crates.toml"),
            Some("HEAD"),
            false,
        ),
        Err("conflicting-maturity-base-flags".to_owned())
    );
    // Reject --write with --require-release-evidence
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Write,
            None,
            None,
            true,
        ),
        Err("require-release-evidence-requires-check".to_owned())
    );
    // Write reconciles README.md atomically
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Write,
            None,
            None,
            false,
        ),
        Ok(())
    );
    // Check now passes with relative and absolute maturity_base documented in CHANGELOG
    let base_crates = tmp.join("base-crates.toml");
    assert!(
        fs::write(
            &base_crates,
            crates_toml.replace("maturity = \"preview\"", "maturity = \"experimental\"")
        )
        .is_ok()
    );
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Check,
            Some("base-crates.toml"),
            None,
            false,
        ),
        Ok(())
    );
    // Absolute maturity_base paths must fail closed (confined repository-relative paths only)
    let abs_base = base_crates.to_string_lossy().into_owned();
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Check,
            Some(&abs_base),
            None,
            false,
        ),
        Err("maturity-base-unreadable: path must be a regular file inside repository".to_owned())
    );
    // Escaping or missing maturity_base file fails
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Check,
            Some("../outside.toml"),
            None,
            false,
        ),
        Err("maturity-base-unreadable: path must be a regular file inside repository".to_owned())
    );
    assert_eq!(
        execute_docs_status_with_inputs(
            &tmp,
            &meta_json,
            &empty_hygiene(),
            "1.100.1",
            0,
            DocsStatusMode::Check,
            Some("nonexistent.toml"),
            None,
            false,
        ),
        Err("maturity-base-unreadable: path must be a regular file inside repository".to_owned())
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinks must be rejected across optional docs, repo-state, links, ADRs, and maturity-base
        let outside_file = base.join(format!("munio-outside-{}.md", std::process::id()));
        let _ = fs::write(&outside_file, "# Outside\n");
        let sym_support = tmp.join("SUPPORT.md");
        let _ = fs::remove_file(&sym_support);
        if symlink(&outside_file, &sym_support).is_ok() {
            assert_eq!(
                validate_community_doc_links(&tmp, "org/repo", None, default_state),
                Err("doc-link-broken".to_owned())
            );
            let _ = fs::remove_file(&sym_support);
        }
        let sym_state = tmp.join("governance/repository-state.toml");
        let _ = fs::remove_file(&sym_state);
        if symlink(&outside_file, &sym_state).is_ok() {
            assert_eq!(
                load_repo_state_snapshot(&tmp),
                Err(format!("{REPO_STATE_ERR_PREFIX}unreadable"))
            );
            let _ = fs::remove_file(&sym_state);
        }
        let sym_link_target = tmp.join("linked.md");
        if symlink(&outside_file, &sym_link_target).is_ok() {
            assert_eq!(
                validate_community_doc_links(
                    &tmp,
                    "org/repo",
                    Some("# Demo\n\n[Out](linked.md)\n"),
                    default_state,
                ),
                Err("doc-link-broken".to_owned())
            );
            let _ = fs::remove_file(&sym_link_target);
        }
        let sym_adr = decisions.join("0099-sym.md");
        if symlink(&outside_file, &sym_adr).is_ok() {
            assert_eq!(
                validate_adr_inventory(&tmp, inv),
                Err("adr-inventory-drift".to_owned())
            );
            let _ = fs::remove_file(&sym_adr);
        }
        let sym_base = tmp.join("sym-base.toml");
        if symlink(&base_crates, &sym_base).is_ok() {
            assert_eq!(
                read_maturity_base_file(&tmp, "sym-base.toml"),
                Err(
                    "maturity-base-unreadable: path must be a regular file inside repository"
                        .to_owned()
                )
            );
            let sym_base_abs = sym_base.to_string_lossy().into_owned();
            assert_eq!(
                read_maturity_base_file(&tmp, &sym_base_abs),
                Err(
                    "maturity-base-unreadable: path must be a regular file inside repository"
                        .to_owned()
                )
            );
            let _ = fs::remove_file(&sym_base);
        }
        let outside_dir = base.join(format!("munio-outside-dir-{}", std::process::id()));
        let _ = fs::create_dir_all(&outside_dir);
        let _ = fs::write(outside_dir.join("base.toml"), crates_toml);
        let sym_dir = tmp.join("sym-dir");
        if symlink(&outside_dir, &sym_dir).is_ok() {
            assert_eq!(
                read_maturity_base_file(&tmp, "sym-dir/base.toml"),
                Err(
                    "maturity-base-unreadable: path must be a regular file inside repository"
                        .to_owned()
                )
            );
            let _ = fs::remove_file(&sym_dir);
        }
        let _ = fs::remove_dir_all(&outside_dir);
        let _ = fs::remove_file(&outside_file);
    }

    let _ = fs::remove_dir_all(&tmp);

    // 4. Exercise run_docs_status in-process against the live repository root (including HEAD
    //    rev when `.git` is present; stripped mutation-test scratch copies omit `.git` and must
    //    fail closed with `git-repository-not-found`).
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(repo_root) = manifest_dir.parent() {
        assert_eq!(
            run_docs_status(repo_root, DocsStatusMode::Check, None, None, false),
            Ok(())
        );
        assert_eq!(
            run_docs_status(repo_root, DocsStatusMode::Check, None, None, true),
            Err("release-evidence-missing".to_owned())
        );
        let head_expected = if repo_root.join(".git").exists() {
            Ok(())
        } else {
            Err("git-repository-not-found".to_owned())
        };
        assert_eq!(
            run_docs_status(repo_root, DocsStatusMode::Check, None, Some("HEAD"), false),
            head_expected
        );
    }
}

#[test]
fn mutant_killing_boundary_assertions_cover_every_predicate_and_loop() {
    // 1. Complete [[crates]] with duplicate key or unknown key
    let complete_crate = concat!(
        "schema_version = 1\n",
        "[[crates]]\n",
        "package = \"demo-core\"\n",
        "path = \"crates/demo-core\"\n",
        "area = \"contracts\"\n",
        "role = \"library\"\n",
        "maturity = \"unassessed\"\n",
        "since = \"unreleased\"\n",
        "summary = \"Core types\"\n",
    );
    assert_eq!(
        parse_crate_registry(&format!("{complete_crate}package = \"dup\"\n")),
        Err("crate-registry-invalid: unknown or duplicate field".to_owned())
    );
    assert_eq!(
        parse_crate_registry(&format!("{complete_crate}extra = \"nope\"\n")),
        Err("crate-registry-invalid: unknown or duplicate field".to_owned())
    );

    // 2. Exact MAX_SUMMARY_CHARS (80) and MAX_LIMITATIONS_CHARS (120) pass
    let mut exact_bounds = match parse_crate_registry(complete_crate) {
        Ok(r) => r,
        Err(_) => return,
    };
    exact_bounds.crates[0].summary = "s".repeat(MAX_SUMMARY_CHARS);
    exact_bounds.crates[0].limitations = "l".repeat(MAX_LIMITATIONS_CHARS);
    let areas = sample_areas();
    let released: BTreeSet<String> = BTreeSet::new();
    assert_eq!(
        validate_crate_registry_entries(&exact_bounds, &areas, &released, &empty_hygiene(), "demo"),
        Ok(())
    );

    // 3. validate_registry_matches_workspace length and uniqueness edges
    let two_entry_reg = match parse_crate_registry(sample_registry_toml()) {
        Ok(r) => r,
        Err(_) => return,
    };
    let two_order = vec!["crates/demo-core".to_owned(), "xtask".to_owned()];
    let three_meta: BTreeMap<String, String> = [
        ("crates/demo-core".to_owned(), "demo-core".to_owned()),
        ("xtask".to_owned(), "xtask".to_owned()),
        ("crates/extra".to_owned(), "extra".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        validate_registry_matches_workspace(&two_entry_reg, &two_order, &three_meta),
        Err("crate-registry-drift".to_owned())
    );
    let two_meta: BTreeMap<String, String> = [
        ("crates/demo-core".to_owned(), "demo-core".to_owned()),
        ("xtask".to_owned(), "xtask".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        validate_registry_matches_workspace(&exact_bounds, &two_order, &two_meta),
        Err("crate-registry-drift".to_owned())
    );
    // Duplicate package where metadata also matches both paths
    let mut dup_pkg_reg = two_entry_reg.clone();
    dup_pkg_reg.crates[1].package = "demo-core".to_owned();
    let dup_pkg_meta: BTreeMap<String, String> = [
        ("crates/demo-core".to_owned(), "demo-core".to_owned()),
        ("xtask".to_owned(), "demo-core".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        validate_registry_matches_workspace(&dup_pkg_reg, &two_order, &dup_pkg_meta),
        Err("crate-registry-drift".to_owned())
    );
    // Duplicate path in registry + member_order with distinct package names
    let mut dup_path_reg = two_entry_reg;
    dup_path_reg.crates[1].path = "crates/demo-core".to_owned();
    let dup_path_order = vec!["crates/demo-core".to_owned(), "crates/demo-core".to_owned()];
    assert_eq!(
        validate_registry_matches_workspace(&dup_path_reg, &dup_path_order, &two_meta),
        Err("crate-registry-drift".to_owned())
    );

    // 4. is_numbered_adr_filename exact boundaries
    assert!(!is_numbered_adr_filename("0001-.md"));
    assert!(!is_numbered_adr_filename("0001_bad.md"));
    assert!(is_numbered_adr_filename("0001-a.md"));

    // 5. extract_repo_slug invalid org
    assert_eq!(
        extract_repo_slug(
            "[workspace.package]\nrepository = \"https://github.com/bad$org/repo\"\n"
        ),
        Err(REPO_SLUG_INVALID_ERR.to_owned())
    );

    // 6. extract_postgres_majors_from_ci empty, duplicate, and non-digit filtering
    let ci_pg = concat!(
        "jobs:\n",
        "  postgres-rls-conformance-matrix:\n",
        "    strategy:\n",
        "      matrix:\n",
        "        include:\n",
        "          - pg_version: \"\"\n",
        "          - pg_version: \"18\"\n",
        "          - pg_version: \"18\"\n",
        "          - pg_version: \"latest\"\n",
        "  postgres-rls-conformance:\n",
        "    name: PostgreSQL RLS Conformance\n",
        "    needs: [postgres-rls-conformance-matrix]\n",
        "    if: always()\n",
    );
    assert_eq!(
        extract_postgres_majors_from_ci(ci_pg),
        vec!["18".to_owned()]
    );

    // 7. ci_enforces_main_and_daily_mutation_sweeps with top-level comment inside on:
    let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
    let ci_comment_on = concat!(
        "on:\n",
        "  push:\n",
        "    branches: [main]\n",
        "# scheduled nightly\n",
        "  schedule:\n",
        "    - cron: '0 3 * * *'\n",
        "jobs:\n",
        "  mutation-plan:\n",
        "    runs-on: ubuntu-24.04\n",
        "  mutation-shards:\n",
        "    needs: [mutation-plan]\n",
        "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
        "  coverage-and-mutants:\n",
        "    name: Coverage & Mutation Gates\n",
        "    needs: [mutation-plan, mutation-shards]\n",
        "    if: always()\n",
    );
    assert!(ci_enforces_main_and_daily_mutation_sweeps(
        ci_comment_on,
        cov_mut_ruleset
    ));

    // 8. Reference definition detection and non-HTTP angle bracket rejection
    assert!(!looks_like_reference_definition("[a[b]]: docs/a.md"));
    assert!(!looks_like_reference_definition("[ ]: docs/a.md"));
    assert!(looks_like_reference_definition("[guide]: docs/a.md"));
    assert_eq!(
        extract_markdown_links("Not autolink <http://bad space.example>"),
        Err("doc-markdown-unsupported: raw-html".to_owned())
    );
    assert_eq!(
        extract_markdown_links("Not autolink <ftp://x.example>"),
        Err("doc-markdown-unsupported: raw-html".to_owned())
    );
    assert_eq!(
        extract_markdown_links("Math compare a < b and c > d"),
        Ok(Vec::<String>::new())
    );

    // 9. rewrite_generated_blocks CRLF-only and missing-trailing-newline-only rejections
    let blocks = RenderedBlocks {
        badges: "b".to_owned(),
        release_status: "rs".to_owned(),
        crate_table: "ct".to_owned(),
        assurance: "as".to_owned(),
        releases: "rel".to_owned(),
    };
    let valid_readme = concat!(
        "# Demo\n",
        "<!-- BEGIN GENERATED: badges (x) -->\nb\n<!-- END GENERATED: badges -->\n",
        "<!-- BEGIN GENERATED: release-status (x) -->\nrs\n<!-- END GENERATED: release-status -->\n",
        "<!-- BEGIN GENERATED: crate-table (x) -->\nct\n<!-- END GENERATED: crate-table -->\n",
        "<!-- BEGIN GENERATED: assurance (x) -->\nas\n<!-- END GENERATED: assurance -->\n",
        "<!-- BEGIN GENERATED: releases (x) -->\nrel\n<!-- END GENERATED: releases -->\n",
    );
    assert_eq!(
        rewrite_generated_blocks(&valid_readme.replace('\n', "\r\n"), &blocks),
        Err("readme-generated-block-drift".to_owned())
    );
    assert_eq!(
        rewrite_generated_blocks(valid_readme.trim_end_matches('\n'), &blocks),
        Err("readme-generated-block-drift".to_owned())
    );

    // 10. strip_markdown_link_targets direct assertions
    assert_eq!(
        strip_markdown_link_targets("[text](https://example.com/demo(1)(2)) after"),
        "[text]() after"
    );
    assert_eq!(strip_markdown_link_targets("plain ] text"), "plain ] text");
    assert_eq!(
        strip_markdown_link_targets("[a](x) and [b](y(z))"),
        "[a]() and [b]()"
    );

    // 11. Second H1 with product name must be rejected
    assert_eq!(
        validate_readme_name_isolation("# Demo\n\n# Demo\n", &empty_hygiene()),
        Err("readme-name-isolation".to_owned())
    );

    // 12. Heading level 6 is accepted
    assert!(
        extract_markdown_heading_slugs("###### Level Six\n").is_ok_and(|s| s.contains("level-six"))
    );

    // 13. extract_markdown_links with nested parens, inline code, and plain ]
    assert_eq!(
        extract_markdown_links("[a](x) [b](y(z)) `[c](w)` plain ] text"),
        Ok(vec!["x".to_owned(), "y(z)".to_owned()])
    );

    // 14. normalize_relative_repo_target rejects empty link from nested doc
    assert_eq!(normalize_relative_repo_target("docs/a.md", ""), None);

    // 15-17. Filesystem tests for advisories/issues, readme_override vs disk, and build_rendered_blocks
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let tmp = base.join(format!("munio-docs-status-mut-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    if fs::create_dir_all(tmp.join(".github/rulesets")).is_err()
        || fs::create_dir_all(tmp.join(".github/workflows")).is_err()
        || fs::create_dir_all(tmp.join("ci")).is_err()
        || fs::create_dir_all(tmp.join("supply-chain")).is_err()
        || fs::create_dir_all(tmp.join("governance")).is_err()
    {
        return;
    }
    let no_pvr = RepoStateSnapshot {
        has_discussions: false,
        private_vulnerability_reporting: false,
    };
    assert_eq!(
        validate_single_doc_links(
            &tmp,
            "README.md",
            "[Issues](https://github.com/org/repo/issues)\n",
            "org/repo",
            no_pvr,
        ),
        Ok(())
    );
    assert_eq!(
        validate_single_doc_links(
            &tmp,
            "README.md",
            "[Adv](https://github.com/org/repo/security/advisories)\n",
            "org/repo",
            no_pvr,
        ),
        Err("doc-link-broken".to_owned())
    );

    // Disk README.md is broken while override is valid -> override must apply ONLY to README.md
    assert!(
        fs::write(
            tmp.join("LICENSE"),
            "a".repeat(CANONICAL_APACHE_2_LICENSE_LEN)
        )
        .is_ok()
    );
    assert!(fs::write(tmp.join("README.md"), "# Demo\n\n[Broken](nope.md)\n").is_ok());
    assert!(fs::write(tmp.join("SECURITY.md"), "# Security\n").is_ok());
    assert!(fs::write(tmp.join("CONTRIBUTING.md"), "# Contributing\n").is_ok());
    assert!(fs::write(tmp.join("GOVERNANCE.md"), "# Governance\n").is_ok());
    assert_eq!(
        validate_community_doc_links(
            &tmp,
            "org/repo",
            Some("# Demo\n\n[License](LICENSE)\n"),
            RepoStateSnapshot {
                has_discussions: false,
                private_vulnerability_reporting: true,
            },
        ),
        Ok(())
    );

    // build_rendered_blocks: fake 11357-byte LICENSE, 0% coverage floors, zero-survivor combinations, Kani check
    let cargo_toml = "[workspace.package]\nrepository = \"https://github.com/org/demo\"\n";
    let gates_zero_cov = concat!(
        "[coverage.xtask_decisions]\n",
        "paths = [\"xtask/src/cli.rs\"]\n",
        "minimum_line_percent_per_file = 0\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        "[coverage.core_decisions]\n",
        "paths = [\"crates/demo-core/src/lib.rs\"]\n",
        "minimum_line_percent_per_file = 0\n",
        "maximum_surviving_viable_non_equivalent_mutants_per_file = 0\n",
        "[coverage.cli_surface]\n",
        "paths = [\"crates/demo-core/src/lib.rs\"]\n",
        "minimum_line_percent_per_file = 0\n",
    );
    assert!(fs::write(tmp.join("ci/gates.toml"), gates_zero_cov).is_ok());
    assert!(
        fs::write(
            tmp.join(".github/rulesets/branches.json"),
            r#"{"rules":[]}"#
        )
        .is_ok()
    );
    assert!(fs::write(tmp.join("deny.toml"), "[licenses]\nallow = [\"MIT\"]\n").is_ok());
    assert!(fs::write(tmp.join("supply-chain/config.toml"), "").is_ok());
    assert!(fs::write(tmp.join("governance/exceptions.toml"), "").is_ok());

    let built_no_ci = build_rendered_blocks(
        &tmp,
        cargo_toml,
        &exact_bounds,
        "# Changelog\n",
        "1.100.1",
        0,
        false,
    );
    assert!(built_no_ci.is_ok());
    if let Ok((_, blocks)) = built_no_ci {
        assert!(!blocks.badges.contains("Apache--2.0"));
        assert!(!blocks.assurance.contains("line coverage"));
        assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
    }

    // Now add ci.yml with push + schedule + active mutation pair, but gates with 1 surviving mutant -> still omitted
    assert!(
        fs::write(
            tmp.join(".github/workflows/ci.yml"),
            concat!(
                "on:\n",
                "  push:\n",
                "    branches: [main]\n",
                "  schedule:\n",
                "    - cron: '0 3 * * *'\n",
                "jobs:\n",
                "  mutation-plan:\n",
                "    runs-on: ubuntu-24.04\n",
                "  mutation-shards:\n",
                "    needs: [mutation-plan]\n",
                "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
                "  coverage-and-mutants:\n",
                "    name: Coverage & Mutation Gates\n",
                "    needs: [mutation-plan, mutation-shards]\n",
                "    if: always()\n",
            )
        )
        .is_ok()
    );
    let gates_non_zero_mut = gates_zero_cov
        .replace(
            "minimum_line_percent_per_file = 0",
            "minimum_line_percent_per_file = 95",
        )
        .replace(
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 0",
            "maximum_surviving_viable_non_equivalent_mutants_per_file = 1",
        );
    assert!(fs::write(tmp.join("ci/gates.toml"), &gates_non_zero_mut).is_ok());
    let built_non_zero_mut = build_rendered_blocks(
        &tmp,
        cargo_toml,
        &exact_bounds,
        "# Changelog\n",
        "1.100.1",
        0,
        false,
    );
    assert!(built_non_zero_mut.is_ok());
    if let Ok((_, blocks)) = built_non_zero_mut {
        // Without active CI coverage-check + ruleset enforcement, coverage claims are omitted.
        assert!(!blocks.assurance.contains("line coverage"));
        assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
        assert!(!blocks.assurance.contains("cargo-deny"));
    }

    // Now add active coverage + supply-chain CI jobs and ruleset contexts -> both rendered.
    assert!(
        fs::write(
            tmp.join("deny.toml"),
            "[licenses]\nallow = [\"Apache-2.0\"]\nexceptions = []\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            tmp.join(".github/rulesets/branches.json"),
            r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"},{"context":"Supply-Chain Gates"}]}}]}"#
        )
        .is_ok()
    );
    assert!(
        fs::write(
            tmp.join(".github/workflows/ci.yml"),
            concat!(
                "on:\n",
                "  push:\n",
                "    branches: [main]\n",
                "  schedule:\n",
                "    - cron: '0 3 * * *'\n",
                "jobs:\n",
                "  coverage-check:\n",
                "    runs-on: ubuntu-24.04\n",
                "    steps:\n",
                "      - name: Enforce coverage\n",
                "        run: |\n",
                "          set -euo pipefail\n",
                "          cargo xtask verify-coverage\n",
                "  mutation-plan:\n",
                "    runs-on: ubuntu-24.04\n",
                "  mutation-shards:\n",
                "    needs: [mutation-plan]\n",
                "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
                "  coverage-and-mutants:\n",
                "    name: Coverage & Mutation Gates\n",
                "    needs: [coverage-check, mutation-plan, mutation-shards]\n",
                "    if: always()\n",
                "  supply-chain:\n",
                "    name: Supply-Chain Gates\n",
                "    runs-on: ubuntu-24.04\n",
                "    steps:\n",
                "      - run: cargo deny --locked --offline --all-features check\n",
                "      - run: cargo vet --locked\n",
            )
        )
        .is_ok()
    );
    let built_enforced = build_rendered_blocks(
        &tmp,
        cargo_toml,
        &exact_bounds,
        "# Changelog\n",
        "1.100.1",
        0,
        false,
    );
    assert!(built_enforced.is_ok());
    if let Ok((_, blocks)) = built_enforced {
        assert!(
            blocks
                .assurance
                .contains("at least 95 % for declared decision files")
        );
        assert!(
            blocks
                .assurance
                .contains("at least 95 % for the CLI surface")
        );
        assert!(blocks.assurance.contains("cargo-deny"));
        assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
    }

    // Coverage floors of 0%, mismatched decision floors, and non-Apache deny.toml while
    // CI supply-chain gate is active must all omit their corresponding assurance claims.
    assert!(fs::write(tmp.join("ci/gates.toml"), gates_zero_cov).is_ok());
    assert!(fs::write(tmp.join("deny.toml"), "[licenses]\nallow = [\"MIT\"]\n").is_ok());
    if let Ok((_, blocks)) = build_rendered_blocks(
        &tmp,
        cargo_toml,
        &exact_bounds,
        "# Changelog\n",
        "1.100.1",
        0,
        false,
    ) {
        assert!(!blocks.assurance.contains("line coverage"));
        assert!(!blocks.assurance.contains("for declared decision files"));
        assert!(!blocks.assurance.contains("for the CLI surface"));
        assert!(!blocks.assurance.contains("cargo-deny"));
    }
    let mismatched_gates = gates_non_zero_mut.replacen(
        "minimum_line_percent_per_file = 95",
        "minimum_line_percent_per_file = 90",
        1,
    );
    assert!(fs::write(tmp.join("ci/gates.toml"), &mismatched_gates).is_ok());
    if let Ok((_, blocks)) = build_rendered_blocks(
        &tmp,
        cargo_toml,
        &exact_bounds,
        "# Changelog\n",
        "1.100.1",
        0,
        false,
    ) {
        assert!(!blocks.assurance.contains("for declared decision files"));
        assert!(
            blocks
                .assurance
                .contains("at least 95 % for the CLI surface")
        );
    }

    // Now use real ci/gates.toml with empty ruleset -> Kani and mutation claims omitted;
    // with Coverage & Mutation Gates ruleset -> mutation claim included; with Kani ruleset
    // + ci.yml Kani job -> Kani included.
    assert!(
        fs::write(
            tmp.join(".github/rulesets/branches.json"),
            r#"{"rules":[]}"#
        )
        .is_ok()
    );
    let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if let Ok(real_gates) = fs::read_to_string(real_root.join("ci/gates.toml")) {
        assert!(fs::write(tmp.join("ci/gates.toml"), &real_gates).is_ok());
        if let Ok((_, blocks)) = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        ) {
            assert!(!blocks.assurance.contains("bounded Kani harnesses"));
            assert!(!blocks.assurance.contains("Zero surviving viable mutants"));
        }
        assert!(
            fs::write(
                tmp.join(".github/rulesets/branches.json"),
                r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"},{"context":"Bounded Kani Formal Verification"}]}}]}"#
            )
            .is_ok()
        );
        if let Ok((_, blocks)) = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        ) {
            assert!(!blocks.assurance.contains("bounded Kani harnesses"));
            assert!(blocks.assurance.contains("Zero surviving viable mutants"));
        }
        assert!(
            fs::write(
                tmp.join(".github/workflows/ci.yml"),
                concat!(
                    "on:\n",
                    "  pull_request:\n",
                    "  push:\n",
                    "    branches: [main]\n",
                    "  schedule:\n",
                    "    - cron: '0 3 * * *'\n",
                    "jobs:\n",
                    "  kani-proofs-matrix:\n",
                    "    runs-on: ubuntu-24.04\n",
                    "  kani-proofs:\n",
                    "    name: Bounded Kani Formal Verification\n",
                    "    needs: [kani-proofs-matrix]\n",
                    "    if: always()\n",
                )
            )
            .is_ok()
        );
        if let Ok((_, blocks)) = build_rendered_blocks(
            &tmp,
            cargo_toml,
            &exact_bounds,
            "# Changelog\n",
            "1.100.1",
            0,
            false,
        ) {
            assert!(blocks.assurance.contains("bounded Kani harnesses"));
        }
    }

    // extract_repo_slug with underscore and dot segments
    assert_eq!(
        extract_repo_slug(
            "[workspace.package]\nrepository = \"https://github.com/anattix_org/munio.rs\"\n"
        )
        .as_deref(),
        Ok("anattix_org/munio.rs")
    );
    // ci_enforces_main_and_daily_mutation_sweeps must ignore 4-space nested keys under push:
    assert!(!ci_enforces_main_and_daily_mutation_sweeps(
        "on:\n  push:\n    schedule:\n",
        cov_mut_ruleset
    ));

    // Markdown reference definitions: single '[' or single ']' in label is not a ref-def,
    // while real reference definitions and reference-style links fail closed.
    assert!(!looks_like_reference_definition(
        "[a[b]: https://example.com"
    ));
    assert!(!looks_like_reference_definition(
        "[a]b]: https://example.com"
    ));
    assert!(looks_like_reference_definition("[ok]: https://example.com"));

    // Autolink advance: a trailing backtick inside the autolink catches under-advance
    // (toggling inline code) and over-advance (skipping the following link).
    assert_eq!(
        extract_markdown_links("p <https://a.example/`>[b](c.md)"),
        Ok(vec!["https://a.example/`".to_owned(), "c.md".to_owned()])
    );

    // Reference definitions and reference-style links fail closed explicitly.
    assert_eq!(
        extract_markdown_links("[longref]: docs/guide.md\n[text][longref]\n"),
        Err("doc-markdown-unsupported: reference-link-definition".to_owned())
    );
    assert_eq!(
        extract_markdown_links("[text][longref]\n"),
        Err("doc-markdown-unsupported: reference-link".to_owned())
    );
    assert_eq!(
        extract_markdown_links("[text][]\n"),
        Err("doc-markdown-unsupported: reference-link".to_owned())
    );
    assert_eq!(
        extract_markdown_links("[text][a`b]\n"),
        Ok(Vec::<String>::new())
    );

    // TempFileGuard: armed guard deletes on drop; disarmed guard preserves file on drop
    let armed_file = tmp.join("armed.tmp");
    assert!(fs::write(&armed_file, "x").is_ok());
    {
        let _guard = TempFileGuard::new(armed_file.clone());
    }
    assert!(!armed_file.exists());

    let disarmed_file = tmp.join("disarmed.tmp");
    assert!(fs::write(&disarmed_file, "x").is_ok());
    {
        let mut guard = TempFileGuard::new(disarmed_file.clone());
        guard.disarm();
    }
    assert!(disarmed_file.exists());
    let _ = fs::remove_file(&disarmed_file);

    // write_readme_atomically_with_seq retries past AlreadyExists collisions
    let collision_path = tmp.join(format!(".README.md.xtask-tmp-{}-0", std::process::id()));
    assert!(fs::write(&collision_path, "stale").is_ok());
    let local_seq = AtomicU64::new(0);
    assert_eq!(
        write_readme_atomically_with_seq(&tmp, "# Atomic\n", &local_seq),
        Ok(())
    );
    assert_eq!(
        fs::read_to_string(tmp.join("README.md")).ok().as_deref(),
        Some("# Atomic\n")
    );
    let _ = fs::remove_file(&collision_path);

    // Exhausting all 64 temporary-file collision retries fails closed.
    let exhaust_base = 10_000u64;
    for offset in 0..64u64 {
        let p = tmp.join(format!(
            ".README.md.xtask-tmp-{}-{}",
            std::process::id(),
            exhaust_base + offset
        ));
        assert!(fs::write(&p, "taken").is_ok());
    }
    let exhaust_seq = AtomicU64::new(exhaust_base);
    assert_eq!(
        write_readme_atomically_with_seq(&tmp, "# Exhausted\n", &exhaust_seq),
        Err("write-readme-failed: temp-path-exhausted".to_owned())
    );
    for offset in 0..64u64 {
        let p = tmp.join(format!(
            ".README.md.xtask-tmp-{}-{}",
            std::process::id(),
            exhaust_base + offset
        ));
        let _ = fs::remove_file(&p);
    }

    // Missing repository-state.toml, unreadable maturity base, missing README, and git error mapping.
    assert_eq!(
        load_repo_state_snapshot(&tmp),
        Err("repository-state-invalid: governance/repository-state.toml: unreadable".to_owned())
    );
    assert_eq!(
        read_maturity_base_file(&tmp, "does-not-exist.toml"),
        Err("maturity-base-unreadable: path must be a regular file inside repository".to_owned())
    );
    assert_eq!(
        map_maturity_base_git_error("invalid-git-rev".to_owned()),
        "invalid-maturity-base-rev".to_owned()
    );
    assert_eq!(
        map_maturity_base_git_error("git-blob-not-utf8".to_owned()),
        "maturity-base-unreadable".to_owned()
    );
    assert_eq!(
        map_maturity_base_git_error("other-git-error".to_owned()),
        "other-git-error".to_owned()
    );
    let empty_dir = tmp.join("no-readme");
    assert!(fs::create_dir_all(&empty_dir).is_ok());
    assert!(
        write_readme_atomically(&empty_dir, "# Missing\n")
            .err()
            .is_some_and(|e| e.starts_with("write-readme-failed: "))
    );

    // On Unix, atomic README rewrites must preserve both tighter (0o600) and wider-than-umask
    // (0o666) file modes without widening permissions or dropping mode bits.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let readme_path = tmp.join("README.md");
        let _ = fs::remove_file(&readme_path);
        let tight = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&readme_path);
        assert!(tight.is_ok());
        drop(tight);
        assert_eq!(
            write_readme_atomically_with_seq(&tmp, "# Tight\n", &local_seq),
            Ok(())
        );
        let tight_mode = fs::metadata(&readme_path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777);
        assert_eq!(tight_mode, Some(0o600));

        match fs::set_permissions(&readme_path, fs::Permissions::from_mode(0o666)) {
            Ok(()) => {
                assert_eq!(
                    write_readme_atomically_with_seq(&tmp, "# Wide\n", &local_seq),
                    Ok(())
                );
                let wide_mode = fs::metadata(&readme_path)
                    .ok()
                    .map(|m| m.permissions().mode() & 0o777);
                assert_eq!(wide_mode, Some(0o666));
            }
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn commonmark_fences_links_routes_limitations_and_ci_pairs_cover_every_branch() {
    // 1. CommonMark fenced code block state machine
    assert_eq!(
        parse_code_fence_open("   ```rust"),
        Some(CodeFenceState { ch: b'`', len: 3 })
    );
    assert_eq!(parse_code_fence_open("    ```rust"), None);
    assert_eq!(parse_code_fence_open("``rust"), None);
    assert_eq!(parse_code_fence_open("```bad`info"), None);
    assert_eq!(
        parse_code_fence_open("~~~~info`ok"),
        Some(CodeFenceState { ch: b'~', len: 4 })
    );
    let fence = CodeFenceState { ch: b'`', len: 4 };
    assert!(!is_code_fence_close("```", fence));
    assert!(!is_code_fence_close("~~~~", fence));
    assert!(!is_code_fence_close("    ````", fence));
    assert!(!is_code_fence_close("```` trailing", fence));
    assert!(is_code_fence_close("   `````   ", fence));

    // Markers inside fenced code blocks in prose do not trigger generated-block rewrite
    let blocks = RenderedBlocks {
        badges: "b".to_owned(),
        release_status: "rs".to_owned(),
        crate_table: "ct".to_owned(),
        assurance: "as".to_owned(),
        releases: "rel".to_owned(),
    };
    let readme_with_fenced_marker = concat!(
        "# Demo\n",
        "````md\n",
        "```sh\n",
        "<!-- BEGIN GENERATED: badges (source: fake) -->\n",
        "<!-- END GENERATED: badges -->\n",
        "```\n",
        "````\n",
        "<!-- BEGIN GENERATED: badges (source: x) -->\nold\n<!-- END GENERATED: badges -->\n",
        "<!-- BEGIN GENERATED: release-status (source: x) -->\nold\n<!-- END GENERATED: release-status -->\n",
        "<!-- BEGIN GENERATED: crate-table (source: x) -->\nold\n<!-- END GENERATED: crate-table -->\n",
        "<!-- BEGIN GENERATED: assurance (source: x) -->\nold\n<!-- END GENERATED: assurance -->\n",
        "<!-- BEGIN GENERATED: releases (source: x) -->\nold\n<!-- END GENERATED: releases -->\n",
    );
    let rewritten = rewrite_generated_blocks(readme_with_fenced_marker, &blocks);
    assert!(rewritten.is_ok());
    if let Ok(out) = rewritten {
        assert!(out.contains("<!-- BEGIN GENERATED: badges (source: fake) -->"));
        assert!(out.contains("\nb\n"));
    }

    // 4-backtick outer fence containing a 3-backtick inner fence hides headings, links, and prose
    let nested_fence_md = concat!(
        "# Demo\n\n",
        "````md\n",
        "```sh\n",
        "Demo inside nested fence\n",
        "# Hidden Heading\n",
        "[hidden](missing.md)\n",
        "```\n",
        "Still inside outer fence: Demo and [still-hidden](missing2.md)\n",
        "````\n",
        "## Visible Heading\n",
        "[visible](ok.md)\n",
    );
    assert_eq!(
        validate_readme_name_isolation(nested_fence_md, &empty_hygiene()),
        Ok(())
    );
    let slugs = match extract_markdown_heading_slugs(nested_fence_md) {
        Ok(s) => s,
        Err(err) => {
            assert_eq!(err, "");
            return;
        }
    };
    assert!(slugs.contains("visible-heading"));
    assert!(!slugs.contains("hidden-heading"));
    assert_eq!(
        extract_markdown_links(nested_fence_md),
        Ok(vec!["ok.md".to_owned()])
    );

    // 2. CommonMark inline links: backslash escapes, multi-backtick spans, unmatched backticks,
    //    multi-line links, optional titles, and blank-line resets.
    let complex_md = concat!(
        "Unmatched ` backtick before [real](docs/real.md)\n",
        "Multi-backtick ``[ignored](docs/ignored.md)`` and [esc\\]text](docs/esc\\)path.md \"tit\\\"le\")\n",
        "Single title [s](docs/s.md 'o\\'k') and paren title [p](docs/p.md (t\\)ok))\n",
        "Multi-line [split\nlabel](docs/multi.md\n  \"multiline title\")\n",
        "Blank line [not\n\na link](docs/blank.md)\n",
        "Newline in dest [bad](docs/\nnewline.md) and unclosed title [bad2](docs/x.md \"unclosed)\n",
        "Angle [ang](<docs/a\\>b.md> \"t\") and unclosed angle [bad3](<docs/a.md)\n",
    );
    assert_eq!(
        extract_markdown_links(complex_md),
        Ok(vec![
            "docs/real.md".to_owned(),
            "docs/esc)path.md".to_owned(),
            "docs/s.md".to_owned(),
            "docs/p.md".to_owned(),
            "docs/multi.md".to_owned(),
            "docs/a>b.md".to_owned(),
        ])
    );
    assert_eq!(skip_optional_markdown_ws(b"  \n\n  x", 0), None);
    assert_eq!(skip_optional_markdown_ws(b"  \n  x", 0), Some(5));
    assert_eq!(parse_inline_link_title(b"\"a\n\nb\"", 0), None);
    assert_eq!(parse_inline_link_title(b"\"a\nb\"", 0), Some(5));
    assert_eq!(parse_inline_link_title(b"\"a\\\"b\"x", 0), Some(6));
    assert_eq!(parse_inline_link_title(b"(a(b))", 0), None);
    assert_eq!(parse_inline_link_title(b"plain", 0), None);
    assert_eq!(parse_inline_link_tail("(<docs/a<b.md>)", 0), Ok(None));
    assert_eq!(parse_inline_link_tail("(<docs/a\nb.md>)", 0), Ok(None));
    assert_eq!(parse_inline_link_tail("(<docs/a\rb.md>)", 0), Ok(None));
    assert_eq!(parse_inline_link_tail("(docs/a(b.md)", 0), Ok(None));
    assert_eq!(parse_inline_link_tail("(\x01)", 0), Ok(None));
    assert_eq!(
        parse_inline_link_tail("(docs/a.md\n\"t\")", 0),
        Ok(Some((Some("docs/a.md".to_owned()), 15)))
    );
    assert_eq!(find_matching_backtick_run(b"``code``", 2, 2), Some(8));
    assert_eq!(find_matching_backtick_run(b"``code```", 2, 2), None);
    assert_eq!(find_matching_backtick_run(b"``a\nb``", 2, 2), Some(7));
    assert_eq!(find_matching_backtick_run(b"``a\n\nb``", 2, 2), None);
    assert_eq!(parse_ref_label_tail("[my\nref]", 0), Some(8));
    assert_eq!(parse_ref_label_tail("[my\n\nref]", 0), None);

    // 3. Route normalization (query, fragment, trailing slash, ASCII case)
    assert_eq!(
        github_repo_route_path("Discussions/?q=1#top"),
        "discussions"
    );
    assert_eq!(
        github_repo_route_path("Security/Advisories/New#form"),
        "security/advisories/new"
    );
    assert_eq!(github_repo_route_path("issues?state=open"), "issues");

    // 4. Crate table renders declared limitations when present and omits section when empty
    let reg_with_lim = match parse_crate_registry(sample_registry_toml()) {
        Ok(r) => r,
        Err(_) => return,
    };
    let rendered_with_lim = render_crate_table_block(&reg_with_lim);
    assert!(rendered_with_lim.contains("Declared crate limitations:"));
    assert!(rendered_with_lim.contains("- `xtask`: Offline checks only"));
    assert!(!rendered_with_lim.contains("- `demo-core`:"));
    let mut reg_no_lim = reg_with_lim;
    reg_no_lim.crates[1].limitations.clear();
    let rendered_no_lim = render_crate_table_block(&reg_no_lim);
    assert!(!rendered_no_lim.contains("Declared crate limitations:"));

    // 5. Structured transition record parsing and CI active job-pair edge cases
    assert_eq!(
        parse_changelog_transition_record("`demo-core` maturity: `experimental` -> `preview`"),
        Some(CrateTransition::MaturityChanged {
            package: "demo-core".to_owned(),
            from: "experimental".to_owned(),
            to: "preview".to_owned(),
        })
    );
    assert_eq!(
        parse_changelog_transition_record("`demo-core` maturity: `unknown` -> `preview`"),
        None
    );
    assert_eq!(
        parse_changelog_transition_record("`demo-core` since: `unreleased` -> `0.1.0`"),
        Some(CrateTransition::SinceChanged {
            package: "demo-core".to_owned(),
            from: "unreleased".to_owned(),
            to: "0.1.0".to_owned(),
        })
    );
    assert_eq!(
        parse_changelog_transition_record("`demo-core` since: `0.1.0` -> `bad`"),
        None
    );

    let cov_mut_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
    let valid_mutation_ci = concat!(
        "on:\n",
        "  push:\n",
        "    branches: [main]\n",
        "  schedule:\n",
        "    - cron: '17 3 * * *'\n",
        "jobs:\n",
        "  mutation-plan:\n",
        "    runs-on: ubuntu-24.04\n",
        "  mutation-shards:\n",
        "    needs: [mutation-plan]\n",
        "    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
        "  coverage-and-mutants:\n",
        "    name: Coverage & Mutation Gates\n",
        "    needs: [mutation-plan, mutation-shards]\n",
        "    if: always()\n",
    );
    assert!(ci_enforces_main_and_daily_mutation_sweeps(
        valid_mutation_ci,
        cov_mut_ruleset
    ));
    assert!(!ci_enforces_main_and_daily_mutation_sweeps(
        valid_mutation_ci,
        r#"{"rules":[]}"#
    ));

    for (cron, expected) in [
        ("0 0 * * *", true),
        ("59 23 * * *", true),
        ("17 3 * * *", true),
        ("60 0 * * *", false),
        ("0 24 * * *", false),
        ("+1 3 * * *", false),
        ("1 +3 * * *", false),
        ("0 3 * * 1", false),
        ("0 3 1 * *", false),
        ("0 3 * 1 *", false),
        ("0 3 * *", false),
        ("0 3 * * * *", false),
        ("", false),
    ] {
        assert_eq!(
            is_daily_cron_expression(cron),
            expected,
            "unexpected daily cron classification for `{cron}`"
        );
    }

    for bad_mutation_ci in [
        // Missing schedule
        "on:\n  push:\n    branches: [main]\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // Missing push
        "on:\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // Push does not target main
        "on:\n  push:\n    branches: [develop]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // Push omits branches list
        "on:\n  push:\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // Weekly cron instead of daily
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '0 4 * * 1'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // Disabled mutation-plan
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    if: false\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // continue-on-error on mutation-plan
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    continue-on-error: true\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // mutation-shards wrong needs
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [other]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // mutation-shards disabled
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: false\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // Missing mutation-shards
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan]\n    if: always()\n",
        // Missing coverage-and-mutants aggregate gate
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n",
        // Wrong coverage-and-mutants name
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Wrong Gate\n    needs: [mutation-plan, mutation-shards]\n    if: always()\n",
        // coverage-and-mutants missing mutation-plan dependency
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-shards]\n    if: always()\n",
        // coverage-and-mutants missing mutation-shards dependency
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan]\n    if: always()\n",
        // coverage-and-mutants missing if: always()
        "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '17 3 * * *'\njobs:\n  mutation-plan:\n    runs-on: ubuntu-24.04\n  mutation-shards:\n    needs: [mutation-plan]\n    if: needs.mutation-plan.outputs.mode != 'skip' && needs.mutation-plan.outputs.shards != '[]' && needs.mutation-plan.outputs.shards != ''\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [mutation-plan, mutation-shards]\n",
    ] {
        assert!(
            !ci_enforces_main_and_daily_mutation_sweeps(bad_mutation_ci, cov_mut_ruleset),
            "expected false for:\n{bad_mutation_ci}"
        );
    }
    for bad_pg_ci in [
        "jobs:\n  postgres-rls-conformance-matrix:\n    if: false\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    needs: [postgres-rls-conformance-matrix]\n    if: always()\n",
        "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: Wrong Name\n    needs: [postgres-rls-conformance-matrix]\n    if: always()\n",
        "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    needs: [other]\n    if: always()\n",
        "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n  postgres-rls-conformance:\n    name: PostgreSQL RLS Conformance\n    needs: [postgres-rls-conformance-matrix]\n    if: false\n",
        "jobs:\n  postgres-rls-conformance-matrix:\n    strategy:\n      matrix:\n        include:\n          - pg_version: \"18\"\n",
    ] {
        assert!(
            extract_postgres_majors_from_ci(bad_pg_ci).is_empty(),
            "expected empty majors for:\n{bad_pg_ci}"
        );
    }

    // 6. parse_stable_train_patch boundaries
    assert_eq!(parse_stable_train_patch("0.1.0"), Some(0));
    assert_eq!(parse_stable_train_patch("0.1.10"), Some(10));
    assert_eq!(parse_stable_train_patch("0.1.01"), None);
    assert_eq!(parse_stable_train_patch("0.1.+1"), None);
    assert_eq!(parse_stable_train_patch("0.2.0"), None);
    assert_eq!(parse_stable_train_patch("0.1."), None);

    // 7. CommonMark indented code blocks, list continuations, blockquotes, front-matter,
    //    thematic breaks, setext/ATX headings, and inline visible heading text.
    let indented_and_containers = concat!(
        "---\n",
        "title: Front Matter\n",
        "link: [ignored-fm](missing-fm.md)\n",
        "---\n\n",
        "Top-level intro.\n\n",
        "    [top-4sp](missing-1.md)\n\n",
        "    [after-blank-4sp](missing-2.md)\n\n",
        "\t[tab-code](missing-3.md)\n\n",
        "Paragraph continues\n",
        "    [para-cont](docs/para-cont.md)\n\n",
        "- List item [list-inline](docs/list-inline.md)\n",
        "  continuation [list-cont](docs/list-cont.md)\n\n",
        "      [list-indented-code](missing-4.md)\n\n",
        "    [list-second-para](docs/list-second-para.md)\n",
        "  - Nested item [nested](docs/nested.md)\n",
        "  -     [nested-5sp-code](missing-5.md)\n",
        "1. Ordered item [ordered](docs/ordered.md)\n",
        "12) Ordered paren [ordered-paren](docs/ordered-paren.md)\n\n",
        "> Quoted intro [quoted](docs/quoted.md)\n",
        ">\n",
        ">     [quoted-indented-code](missing-6.md)\n",
        ">\t\t[quoted-tab-code](missing-7.md)\n",
        "> > Nested quote [nested-q](docs/nested-q.md)\n",
        "> ```sh\n",
        "> [fenced-in-quote](missing-8.md)\n",
        "After unclosed quoted fence [after-q](docs/after-q.md)\n",
        "***\n",
        "- - -\n",
        "___\n",
        "- \n",
        "    [after-empty-list-prose](docs/after-empty-list-prose.md)\n\n",
        "- \n",
        "      [after-empty-list-code](missing-9.md)\n",
    );
    assert_eq!(
        extract_markdown_links(indented_and_containers),
        Ok(vec![
            "docs/para-cont.md".to_owned(),
            "docs/list-inline.md".to_owned(),
            "docs/list-cont.md".to_owned(),
            "docs/list-second-para.md".to_owned(),
            "docs/nested.md".to_owned(),
            "docs/ordered.md".to_owned(),
            "docs/ordered-paren.md".to_owned(),
            "docs/quoted.md".to_owned(),
            "docs/nested-q.md".to_owned(),
            "docs/after-q.md".to_owned(),
            "docs/after-empty-list-prose.md".to_owned(),
        ])
    );

    // YAML front-matter closed with `...`, immediate close (`idx == 1`), vs unclosed `---`
    assert_eq!(
        extract_markdown_links("---\n[fm](missing.md)\n...\n[real](ok.md)\n"),
        Ok(vec!["ok.md".to_owned()])
    );
    assert_eq!(
        extract_markdown_links("---\n---\n[after-empty-fm](ok.md)\n"),
        Ok(vec!["ok.md".to_owned()])
    );
    assert_eq!(skip_yaml_front_matter(&["---", "---", "body"]), 2);
    assert_eq!(
        extract_markdown_links("---\n\n[after-hr](ok.md)\n"),
        Ok(vec!["ok.md".to_owned()])
    );
    // Column-aware tab expansion (4-column tab stops at various starting columns)
    assert_eq!(leading_indent_columns("\tfoo", 0), (4, "foo"));
    assert_eq!(leading_indent_columns("\tfoo", 1), (3, "foo"));
    assert_eq!(leading_indent_columns("\tfoo", 2), (2, "foo"));
    assert_eq!(leading_indent_columns("\tfoo", 3), (1, "foo"));
    assert_eq!(leading_indent_columns("  \tfoo", 0), (4, "foo"));
    assert_eq!(leading_indent_columns("   ", 1), (3, ""));

    // ATX headings (including C#, tab after #, closing #), inline comments, and visible text
    let rich_headings_md = concat!(
        "---\n",
        "# Front Matter Heading\n",
        "---\n\n",
        "## [Audit Heading](https://www.rust-lang.org/)\n",
        "## [Audit Heading](https://www.rust-lang.org/)\n",
        "## ![Image Alt](https://example.com/a.png) Heading\n",
        "## [![Nested Badge](https://example.com/b.svg)](https://example.com/)\n",
        "## **Bold** _Italic_ __Double__ ~~Strike~~ ` code_span ` ``unclosed\n",
        "## C# and Keep_Me-1 and a__b and \\_Escaped\\_\n",
        "## Comment <!-- hidden --> <https://example.com/auto> a < b\n",
        "##\tTab Heading ##\n",
        "## ###\n",
        "## [Unreleased]\n\n",
        "    ## Indented Code Heading\n\n",
        "    Not Setext\n",
        "    ----------\n\n",
        "---\n\n",
        "<!--\n",
        "## Block Commented Heading\n",
        "-->\n\n",
        "====\n",
    );
    let rich_slugs = match extract_markdown_heading_slugs(rich_headings_md) {
        Ok(s) => s,
        Err(err) => {
            assert_eq!(err, "");
            return;
        }
    };
    for expected in [
        "audit-heading",
        "audit-heading-1",
        "image-alt-heading",
        "nested-badge",
        "bold-italic-double-strike-code_span-unclosed",
        "c-and-keep_me-1-and-a__b-and-_escaped_",
        "comment--httpsexamplecomauto-a--b",
        "tab-heading",
        "unreleased",
    ] {
        assert!(
            rich_slugs.contains(expected),
            "missing expected slug `{expected}` in {rich_slugs:?}"
        );
    }
    for unexpected in [
        "front-matter-heading",
        "indented-code-heading",
        "not-setext",
        "block-commented-heading",
        "audit-headinghttpswwwrust-langorg",
        "hidden",
    ] {
        assert!(
            !rich_slugs.contains(unexpected),
            "unexpected slug `{unexpected}` in {rich_slugs:?}"
        );
    }

    // Direct unit assertions for markdown block/inline helpers and fail-closed rejections
    assert!(is_thematic_break(" * * * "));
    assert!(!is_thematic_break("--"));
    assert!(!is_thematic_break("- * -"));
    assert!(!is_thematic_break("---x"));
    assert!(is_setext_underline("==="));
    assert!(is_setext_underline("---  "));
    assert!(!is_setext_underline("= ="));
    assert!(!is_setext_underline(""));
    assert_eq!(parse_atx_heading("## C#"), Some("C#"));
    assert_eq!(parse_atx_heading("## Title\t##"), Some("Title"));
    assert_eq!(parse_atx_heading("## ###"), Some(""));
    assert_eq!(parse_atx_heading("####### Seven"), None);
    assert_eq!(parse_atx_heading("#NoSpace"), None);
    assert_eq!(parse_list_marker("1234567890. too long", 0), None);
    assert_eq!(
        parse_list_marker("123456789. item", 0),
        Some((11, 0, "item"))
    );
    assert_eq!(parse_list_marker("1. item", 0), Some((3, 0, "item")));
    assert_eq!(parse_list_marker("12. item", 0), Some((4, 0, "item")));
    assert_eq!(parse_list_marker("12x item", 0), None);
    assert_eq!(parse_list_marker("1.nospace", 0), None);
    assert_eq!(parse_list_marker("-nospace", 0), None);
    assert_eq!(parse_list_marker("plain", 0), None);
    assert_eq!(parse_list_marker("-\titem", 2), Some((4, 0, "item")));
    assert_eq!(parse_list_marker("-    item", 0), Some((5, 0, "item")));
    assert_eq!(parse_list_marker("12.     item", 2), Some((6, 4, "item")));
    assert_eq!(parse_list_marker("12.   item", 2), Some((8, 0, "item")));
    assert_eq!(strip_blockquote_prefixes("   > foo"), (1, 0, "foo"));
    assert_eq!(strip_blockquote_prefixes("    > foo"), (0, 4, "> foo"));
    assert_eq!(strip_blockquote_prefixes("     > foo"), (0, 5, "> foo"));
    assert_eq!(strip_blockquote_prefixes(">\tfoo"), (1, 2, "foo"));
    assert_eq!(strip_blockquote_prefixes(" >\tfoo"), (1, 1, "foo"));
    assert_eq!(strip_blockquote_prefixes("  >\tfoo"), (1, 0, "foo"));
    assert_eq!(strip_blockquote_prefixes("   >\tfoo"), (1, 3, "foo"));
    assert_eq!(
        extract_markdown_links(
            "> ```\n> > [deep](m1.md)\n> [still-fenced](m2.md)\n> ```\n[after](ok.md)\n"
        ),
        Ok(vec!["ok.md".to_owned()])
    );
    assert_eq!(
        extract_markdown_heading_slugs("Para\n    - still para\n---\n"),
        Err("doc-markdown-unsupported: setext-heading".to_owned())
    );
    assert_eq!(
        extract_markdown_heading_slugs("> Quoted Setext\n> -------------\n"),
        Err("doc-markdown-unsupported: setext-heading".to_owned())
    );
    assert_eq!(
        extract_markdown_heading_slugs("- List Setext\n  ===========\n"),
        Err("doc-markdown-unsupported: setext-heading".to_owned())
    );
    assert_eq!(
        extract_markdown_links("- outer\n   - nested\n\n        [prose](docs/p.md)\n"),
        Ok(vec!["docs/p.md".to_owned()])
    );
    assert_eq!(find_matching_bracket("ab[cd]", 2), Ok(Some(5)));
    assert_eq!(find_matching_bracket("ab[\\]]", 2), Ok(Some(5)));
    assert_eq!(find_matching_bracket("ab[``]`]``c]", 2), Ok(Some(11)));
    assert_eq!(find_matching_bracket("ab[``]`]", 2), Ok(Some(5)));
    assert_eq!(
        find_matching_bracket("[a \\[b\\] `]` <!-- ] --> [c]] rest", 0),
        Ok(Some(27))
    );
    assert_eq!(find_matching_bracket("[unclosed `a", 0), Ok(None));
    assert_eq!(
        find_matching_bracket("[<!-- unclosed", 0),
        Err("doc-markdown-unsupported: unclosed-html-comment".to_owned())
    );
    assert_eq!(find_inline_comment_end("<!-- c -->x", 0), Ok(Some(10)));
    assert_eq!(
        find_inline_comment_end("<!-- unclosed", 0),
        Err("doc-markdown-unsupported: unclosed-html-comment".to_owned())
    );
    assert_eq!(find_inline_comment_end("<span>", 0), Ok(None));
    assert!(is_unsupported_raw_html_at("</span>x", 0));
    assert!(is_unsupported_raw_html_at("<!DOCTYPE html>", 0));
    assert!(is_unsupported_raw_html_at("<?xml ?>", 0));
    assert!(!is_unsupported_raw_html_at("<1bad>", 0));
    assert!(!is_unsupported_raw_html_at("<unclosed", 0));
    assert_eq!(
        markdown_inline_visible_text("`   ` and ` a `"),
        Ok("    and a".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("ab\\c ab\\[cd a ``unclosed b"),
        Ok("ab\\c ab[cd a ``unclosed b".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("<https://example.com/a> <http://example.com/b> a < b"),
        Ok("https://example.com/a http://example.com/b a < b".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("x ![Alt](u) !a](u) !plain [Link](u) y"),
        Ok("x Alt !a](u) !plain Link y".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("**Bold** ~~Strike~~ a__b __c__"),
        Ok("Bold Strike a__b c".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("## HTML <span>Tag</span>"),
        Err("doc-markdown-unsupported: raw-html".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("## Ref [Link][id]"),
        Err("doc-markdown-unsupported: reference-link".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("## Ent &amp;"),
        Err("doc-markdown-unsupported: html-char-ref".to_owned())
    );

    // 8. ci_enforces_coverage & ci_enforces_supply_chain active-enforcement predicates
    let cov_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Coverage & Mutation Gates"}]}}]}"#;
    let sc_ruleset = r#"{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Supply-Chain Gates"}]}}]}"#;
    let valid_cov_ci = concat!(
        "jobs:\n",
        "  coverage-check:\n",
        "    runs-on: ubuntu-24.04\n",
        "    steps:\n",
        "      - run: |\n",
        "          set -euo pipefail\n",
        "          cargo xtask verify-coverage\n",
        "  coverage-and-mutants:\n",
        "    name: Coverage & Mutation Gates\n",
        "    needs: [coverage-check]\n",
        "    if: always()\n",
    );
    assert!(ci_enforces_coverage(valid_cov_ci, cov_ruleset));
    assert!(!ci_enforces_coverage(valid_cov_ci, r#"{"rules":[]}"#));
    for bad_cov_ci in [
        // Commented-out command
        valid_cov_ci.replace(
            "cargo xtask verify-coverage",
            "# cargo xtask verify-coverage",
        ),
        // Error-suppressed shell command
        valid_cov_ci.replace(
            "cargo xtask verify-coverage",
            "cargo xtask verify-coverage || true",
        ),
        // Step skipped via if:
        valid_cov_ci.replace(
            "      - run: |",
            "      - if: false\n        run: |",
        ),
        // Step continue-on-error: true
        valid_cov_ci.replace(
            "      - run: |",
            "      - continue-on-error: true\n        run: |",
        ),
        // Job disabled
        valid_cov_ci.replace(
            "  coverage-check:\n",
            "  coverage-check:\n    if: false\n",
        ),
        // Gate wrong name
        valid_cov_ci.replace("Coverage & Mutation Gates", "Other Gate"),
        // Gate wrong needs
        valid_cov_ci.replace("needs: [coverage-check]", "needs: [other]"),
        // Gate wrong if
        valid_cov_ci.replace("if: always()", "if: false"),
        // Missing coverage-check job
        "jobs:\n  coverage-and-mutants:\n    name: Coverage & Mutation Gates\n    needs: [coverage-check]\n    if: always()\n".to_owned(),
        // Missing gate job
        "jobs:\n  coverage-check:\n    steps:\n      - run: cargo xtask verify-coverage\n".to_owned(),
    ] {
        assert!(
            !ci_enforces_coverage(&bad_cov_ci, cov_ruleset),
            "expected ci_enforces_coverage=false for:\n{bad_cov_ci}"
        );
    }

    let valid_sc_ci = concat!(
        "jobs:\n",
        "  supply-chain:\n",
        "    name: Supply-Chain Gates\n",
        "    runs-on: ubuntu-24.04\n",
        "    steps:\n",
        "      - run: cargo deny --locked --offline --all-features check\n",
        "      - run: cargo vet --locked\n",
    );
    assert!(ci_enforces_supply_chain(valid_sc_ci, sc_ruleset));
    assert!(!ci_enforces_supply_chain(valid_sc_ci, r#"{"rules":[]}"#));
    for bad_sc_ci in [
        // Missing cargo vet
        valid_sc_ci.replace("cargo vet --locked", "echo skip"),
        // Missing cargo deny
        valid_sc_ci.replace(
            "cargo deny --locked --offline --all-features check",
            "echo skip",
        ),
        // Suppressed with || true
        valid_sc_ci.replace("cargo vet --locked", "cargo vet --locked || true"),
        // Job disabled
        valid_sc_ci.replace("  supply-chain:\n", "  supply-chain:\n    if: false\n"),
        // Wrong job name
        valid_sc_ci.replace("Supply-Chain Gates", "Other"),
        // Missing supply-chain job
        "jobs:\n  other:\n    runs-on: ubuntu-24.04\n".to_owned(),
    ] {
        assert!(
            !ci_enforces_supply_chain(&bad_sc_ci, sc_ruleset),
            "expected ci_enforces_supply_chain=false for:\n{bad_sc_ci}"
        );
    }
}

#[test]
fn heading_slug_collisions_match_github_slugger_orderings() {
    let order_a = "# Item\n\n## Item-1\n\n## Item\n";
    let expected_a: BTreeSet<String> = ["item", "item-1", "item-2"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(extract_markdown_heading_slugs(order_a), Ok(expected_a));

    let order_b = "# Item\n\n## Item\n\n## Item-1\n";
    let expected_b: BTreeSet<String> = ["item", "item-1", "item-1-1"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(extract_markdown_heading_slugs(order_b), Ok(expected_b));

    let order_c = "# Item\n\n## Item\n\n## Item-1\n\n## Item-1\n";
    let expected_c: BTreeSet<String> = ["item", "item-1", "item-1-1", "item-1-2"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(extract_markdown_heading_slugs(order_c), Ok(expected_c));
}

#[test]
fn release_provenance_and_evidence_gate_fail_closed_and_map_git_errors() {
    assert_eq!(
        map_maturity_base_git_error("invalid-git-rev".to_owned()),
        "invalid-maturity-base-rev"
    );
    assert_eq!(
        map_maturity_base_git_error("git-blob-not-utf8".to_owned()),
        "maturity-base-unreadable"
    );
    assert_eq!(
        map_maturity_base_git_error("git-repository-not-found".to_owned()),
        "git-repository-not-found"
    );

    let valid_sha = "0123456789abcdef0123456789abcdef01234567";
    let valid_job_perms = format!(
        concat!(
            "on:\n",
            "  push:\n",
            "    tags: ['v*']\n",
            "permissions:\n",
            "  contents: read\n",
            "jobs:\n",
            "  release:\n",
            "    runs-on: ubuntu-24.04\n",
            "    permissions:\n",
            "      id-token: write\n",
            "      attestations: write\n",
            "    steps:\n",
            "      - uses: actions/attest-build-provenance@{sha}\n",
        ),
        sha = valid_sha,
    );
    assert!(release_workflow_produces_provenance(&valid_job_perms));

    let valid_inherited_perms = format!(
        concat!(
            "on:\n",
            "  push:\n",
            "    tags: ['v*']\n",
            "permissions:\n",
            "  id-token: write\n",
            "  attestations: write\n",
            "jobs:\n",
            "  release:\n",
            "    runs-on: ubuntu-24.04\n",
            "    steps:\n",
            "      - uses: actions/attest-build-provenance@{sha}\n",
        ),
        sha = valid_sha,
    );
    assert!(release_workflow_produces_provenance(&valid_inherited_perms));

    for bad_wf in [
        // Job overrides top-level permissions without attestations: write
        valid_inherited_perms.replace(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n",
        ),
        // Missing id-token: write
        valid_job_perms.replace("id-token: write", "id-token: read"),
        // Missing attestations: write
        valid_job_perms.replace("attestations: write", "attestations: read"),
        // Unpinned tag instead of 40-hex SHA
        valid_job_perms.replace(valid_sha, "v2"),
        // Short all-hex SHA (< 40 chars)
        valid_job_perms.replace(valid_sha, "0123456789abcdef"),
        // Oversized all-hex SHA (> 40 chars)
        valid_job_perms.replace(valid_sha, &format!("{valid_sha}aa")),
        // Non-hex 40-char SHA
        valid_job_perms.replace(valid_sha, &"g".repeat(40)),
        // Step continue-on-error: true
        valid_job_perms.replace(
            "      - uses:",
            "      - continue-on-error: true\n        uses:",
        ),
        // Step conditional if
        valid_job_perms.replace("      - uses:", "      - if: false\n        uses:"),
        // Job disabled
        valid_job_perms.replace("  release:\n", "  release:\n    if: false\n"),
        // Malformed YAML (tab indent)
        "\ton:\n  push:\n".to_owned(),
        // Top-level permissions: {} without job-level permissions
        valid_inherited_perms.replace(
            "permissions:\n  id-token: write\n  attestations: write\n",
            "permissions: {}\n",
        ),
        // Top-level permissions scalar (read-all / invalid anchor) without job permissions
        valid_inherited_perms.replace(
            "permissions:\n  id-token: write\n  attestations: write\n",
            "permissions: read-all\n",
        ),
        valid_job_perms.replace("permissions:\n  contents: read\n", "permissions: &anchor\n"),
        // Duplicate top-level permissions key
        format!("permissions:\n  contents: read\n{valid_job_perms}"),
        // Duplicate permission scope under top-level permissions
        valid_inherited_perms.replace(
            "  attestations: write\n",
            "  attestations: write\n  id-token: write\n",
        ),
        // Wrong indent under top-level permissions
        valid_inherited_perms.replace("  id-token: write\n", "    id-token: write\n"),
        // Empty permission value under top-level permissions
        valid_inherited_perms.replace("  id-token: write\n", "  id-token:\n"),
        // Non-KV line at top-level or under permissions
        format!("bare-top-level-token\n{valid_job_perms}"),
        valid_inherited_perms.replace("  id-token: write\n", "  bare-perm-line\n"),
        // Missing provenance action
        valid_job_perms.replace("actions/attest-build-provenance@", "actions/checkout@"),
    ] {
        assert!(
            !release_workflow_produces_provenance(&bad_wf),
            "expected release_workflow_produces_provenance=false for:\n{bad_wf}"
        );
    }

    // Top-level empty map / scalar permissions with valid job-level permissions still passes.
    assert!(release_workflow_produces_provenance(
        &valid_job_perms.replace("permissions:\n  contents: read\n", "permissions: {}\n")
    ));
    assert!(release_workflow_produces_provenance(
        &valid_job_perms.replace(
            "permissions:\n  contents: read\n",
            "permissions: read-all\n"
        )
    ));

    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let unique = format!(
        "munio-release-evidence-gate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let dir = DirGuard(base.join(unique));
    let root = dir.0.as_path();
    let _ = fs::remove_dir_all(root);
    assert!(fs::create_dir_all(root).is_ok());
    let write_ok = |rel: &str, body: &str| {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            assert!(fs::create_dir_all(parent).is_ok());
        }
        assert!(fs::write(path, body).is_ok());
    };
    write_ok("ci/gates.toml", "schema_version = 1\n");
    write_ok(".github/rulesets/branches.json", r#"{"rules":[]}"#);
    write_ok("deny.toml", "[licenses]\nallow = [\"Apache-2.0\"]\n");
    let root_cargo = "[workspace.package]\nrepository = \"https://github.com/org/repo\"\n";
    let registry = CrateRegistry { crates: Vec::new() };
    let released_changelog = "# Changelog\n\n## [0.1.0] - 2026-12-27\n";

    // 0. Pre-release changelog fails closed when --require-release-evidence is requested.
    assert_eq!(
        build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            "# Changelog\n\n## [Unreleased]\n",
            "1.100.1",
            0,
            true,
            |_, _| Ok(true),
        ),
        Err("release-evidence-missing".to_owned())
    );

    // 1. Missing `.github/workflows/release.yml` fails closed in both modes.
    assert_eq!(
        build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            false,
            |_, _| Err("tag-verifier-must-not-be-called".to_owned()),
        ),
        Err("release-evidence-missing".to_owned())
    );
    assert_eq!(
        build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            true,
            |_, tag| {
                assert_eq!(tag, "v0.1.0");
                Ok(true)
            },
        ),
        Err("release-evidence-missing".to_owned())
    );

    // 2. Valid `.github/workflows/release.yml`:
    //    - Default mode (`require_release_evidence = false`) renders deterministically from
    //      tracked files without invoking `.git` tag queries (pre-tag PR / shallow clone parity).
    //    - Strict mode (`require_release_evidence = true`) requires `Ok(true)` and propagates
    //      infrastructure errors verbatim instead of conflating them with missing tags.
    write_ok(".github/workflows/release.yml", &valid_job_perms);
    let pre_tag_rendered = match build_rendered_blocks_with_tag_verifier(
        root,
        root_cargo,
        &registry,
        released_changelog,
        "1.100.1",
        0,
        false,
        |_, _| Err("tag-verifier-must-not-be-called".to_owned()),
    ) {
        Ok((_slug, blocks)) => blocks,
        Err(err) => {
            assert_eq!(err, "");
            return;
        }
    };
    assert_eq!(
        build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            true,
            |_, _| Ok(false),
        ),
        Err("release-evidence-missing".to_owned())
    );
    assert_eq!(
        build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            true,
            |_, _| Err("git-repository-not-found".to_owned()),
        ),
        Err("git-repository-not-found".to_owned())
    );

    // 3. Invalid `.github/workflows/release.yml` fails closed even with verified tag.
    write_ok(
        ".github/workflows/release.yml",
        &valid_job_perms.replace("attestations: write", "attestations: read"),
    );
    assert_eq!(
        build_rendered_blocks_with_tag_verifier(
            root,
            root_cargo,
            &registry,
            released_changelog,
            "1.100.1",
            0,
            true,
            |_, _| Ok(true),
        ),
        Err("release-evidence-missing".to_owned())
    );

    // 4. Valid `.github/workflows/release.yml` + verified published tag succeeds with exact
    //    byte-for-byte parity against pre-tag deterministic rendering.
    write_ok(".github/workflows/release.yml", &valid_job_perms);
    let rendered = match build_rendered_blocks_with_tag_verifier(
        root,
        root_cargo,
        &registry,
        released_changelog,
        "1.100.1",
        0,
        true,
        |_, tag| {
            assert_eq!(tag, "v0.1.0");
            Ok(true)
        },
    ) {
        Ok((_slug, blocks)) => blocks,
        Err(err) => {
            assert_eq!(err, "");
            return;
        }
    };
    assert_eq!(pre_tag_rendered, rendered);
    assert_eq!(
        rendered.release_status,
        "**Status: released.** Latest version: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27)."
    );
    assert_eq!(
        rendered.releases,
        concat!(
            "Latest release: [`v0.1.0`](https://github.com/org/repo/releases/tag/v0.1.0) (2026-12-27).\n",
            "\n",
            "Verify release archives against the signed workflow provenance:\n",
            "\n",
            "```sh\n",
            "gh attestation verify <archive> --repo org/repo \\\n",
            "  --signer-workflow org/repo/.github/workflows/release.yml\n",
            "```",
        )
    );
}

#[test]
fn markdown_char_refs_and_percent_decoding_match_gfm_boundaries() {
    // Character reference detector recognizes named, decimal, and hex forms and ignores non-refs.
    for valid_ref in [
        "&amp;tail",
        "&AMP;",
        "&eacute;",
        "&CounterClockwiseContourIntegral;",
        "&#233;",
        "&#xE9;",
        "&#Xe9;",
        "&#1114111;",
        "&#x10FFFF;",
    ] {
        assert!(
            is_html_char_ref_at(valid_ref),
            "expected char ref match for `{valid_ref}`"
        );
    }
    for non_ref in [
        "&#12345678;",
        "&#x010FFFF;",
        "&#;",
        "&#x;",
        "&#12a;",
        "&#x12g;",
        "&a;",
        "&not_valid;",
        "&amp",
        "plain",
    ] {
        assert!(
            !is_html_char_ref_at(non_ref),
            "expected no char ref match for `{non_ref}`"
        );
    }

    // HTML character references outside code spans/blocks fail closed, while escaped ampersands,
    // code spans, and literal Unicode characters are accepted.
    assert_eq!(
        extract_markdown_heading_slugs("## Install &amp; Configure\n"),
        Err("doc-markdown-unsupported: html-char-ref".to_owned())
    );
    assert_eq!(
        extract_markdown_heading_slugs("## Caf&#233;\n"),
        Err("doc-markdown-unsupported: html-char-ref".to_owned())
    );
    assert_eq!(
        extract_markdown_links("[a](docs/entity&amp;note.md)\n"),
        Err("doc-markdown-unsupported: html-char-ref".to_owned())
    );
    assert_eq!(
        unescape_markdown_destination("docs/entity&amp;note.md"),
        Err("doc-markdown-unsupported: html-char-ref".to_owned())
    );
    assert_eq!(
        unescape_markdown_destination("docs/escaped\\&amp;note.md"),
        Ok("docs/escaped&amp;note.md".to_owned())
    );
    assert_eq!(
        unescape_markdown_destination("docs/a\\b"),
        Ok("docs/a\\b".to_owned())
    );
    assert_eq!(
        unescape_markdown_destination("docs/a\\"),
        Ok("docs/a\\".to_owned())
    );

    let literal_md = concat!(
        "## Install & Configure\n\n",
        "## Café\n\n",
        "## Escaped \\&amp; and `&amp;`\n",
    );
    let slugs = match extract_markdown_heading_slugs(literal_md) {
        Ok(s) => s,
        Err(err) => {
            assert_eq!(err, "");
            return;
        }
    };
    assert!(slugs.contains("install--configure"), "slugs={slugs:?}");
    assert!(slugs.contains("café"), "slugs={slugs:?}");
    assert!(slugs.contains("escaped-amp-and-amp"), "slugs={slugs:?}");

    // Block and inline HTML comments are ignored without producing links or headings, while
    // unclosed HTML comments fail closed across EOF, blockquote drop, or paragraph break.
    let comments_md = concat!(
        "<!--\n",
        "# Hidden\n",
        "[hidden](broken.md)\n",
        "-->\n\n",
        "<!-- single-line block comment -->\n\n",
        "> <!--\n",
        "> [bq-hidden](broken.md)\n",
        "> -->\n\n",
        "Visible <!-- inline [x](broken.md) --> [real](docs/ok.md)\n",
    );
    assert_eq!(
        extract_markdown_links(comments_md),
        Ok(vec!["docs/ok.md".to_owned()])
    );
    assert_eq!(
        extract_markdown_heading_slugs(comments_md),
        Ok(BTreeSet::new())
    );
    for unclosed in [
        "<!--\nstill open\n",
        "> <!--\n> open\noutside\n",
        "Text <!-- unclosed\n\nnext para\n",
    ] {
        assert_eq!(
            parse_markdown_document(unclosed),
            Err("doc-markdown-unsupported: unclosed-html-comment".to_owned()),
            "expected unclosed comment error for `{unclosed}`"
        );
    }

    // Single-pass percent decoding & URI component splitting.
    assert_eq!(
        split_local_uri_components("docs/my%20guide.md?plain=1#caf%C3%A9"),
        ("docs/my%20guide.md", Some("caf%C3%A9"))
    );
    assert_eq!(
        split_local_uri_components("docs/what%3F.md"),
        ("docs/what%3F.md", None)
    );
    assert_eq!(
        percent_decode_utf8_once("docs/my%20guide.md"),
        Some("docs/my guide.md".to_owned())
    );
    assert_eq!(
        percent_decode_utf8_once("caf%C3%A9"),
        Some("café".to_owned())
    );
    assert_eq!(
        percent_decode_utf8_once("caf%c3%a9"),
        Some("café".to_owned())
    );
    assert_eq!(
        percent_decode_utf8_once("100%2520"),
        Some("100%20".to_owned())
    );
    assert_eq!(percent_decode_utf8_once("bad%2"), None);
    assert_eq!(percent_decode_utf8_once("bad%ZZ"), None);
    assert_eq!(percent_decode_utf8_once("bad%FF"), None);
    assert_eq!(percent_decode_utf8_once("bad%00"), Some("bad\0".to_owned()));

    // End-to-end validation in a confined temp repository: encoded paths, Unicode,
    // literal %, parent-relative within repo, malformed/escaped/control rejections.
    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let unique = format!(
        "munio-doc-links-gfm-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let tmp = DirGuard(base.join(unique));
    let root = tmp.0.as_path();
    let _ = fs::remove_dir_all(root);
    assert!(fs::create_dir_all(root.join("docs/sub")).is_ok());
    assert!(fs::write(root.join("docs/my guide.md"), "# Guide\n\n## Café\n").is_ok());
    assert!(fs::write(root.join("docs/café.md"), "# Café\n").is_ok());
    assert!(fs::write(root.join("docs/100%.md"), "# Percent\n").is_ok());
    assert!(fs::write(root.join("docs/entity&note.md"), "# Entity\n").is_ok());
    let state = RepoStateSnapshot {
        has_discussions: false,
        private_vulnerability_reporting: true,
    };
    let valid_doc = concat!(
        "# Root\n\n",
        "## Install & Configure\n\n",
        "## Café\n\n",
        "- [self-amp](#install--configure)\n",
        "- [self-cafe-pct](#caf%C3%A9)\n",
        "- [space](docs/my%20guide.md#caf%C3%A9)\n",
        "- [space-lit](<docs/my guide.md#café>)\n",
        "- [unicode](docs/caf%C3%A9.md)\n",
        "- [unicode-lit](docs/café.md)\n",
        "- [pct](docs/100%25.md)\n",
        "- [literal-amp](docs/entity&note.md)\n",
        "- [parent-in-repo](docs/sub/../my%20guide.md)\n",
    );
    assert_eq!(
        validate_single_doc_links(root, "README.md", valid_doc, "org/repo", state),
        Ok(())
    );
    for broken in [
        "[empty-frag](docs/café.md#)",
        "[bare-pct](docs/100%.md)",
        "[bad-pct](docs/my%2guide.md)",
        "[bad-utf8](docs/caf%FF.md)",
        "[bad-frag-pct](#caf%ZZ)",
        "[bad-target-frag-pct](docs/my%20guide.md#caf%ZZ)",
        "[double-encoded](docs/my%2520guide.md)",
        "[encoded-nul](docs/caf%00.md)",
        "[encoded-escape](docs/%2e%2e/%2e%2e/etc/passwd)",
        "[encoded-abs](%2Fetc/passwd)",
        "[encoded-bsol](docs%5Ccafé.md)",
        "[encoded-c1](docs/a%C2%85b.md)",
    ] {
        assert_eq!(
            validate_single_doc_links(root, "README.md", broken, "org/repo", state),
            Err("doc-link-broken".to_owned()),
            "expected failure for {broken}"
        );
    }
    // Unsupported Markdown constructs inside a tracked doc fail closed directly.
    assert_eq!(
        validate_single_doc_links(root, "README.md", "Title\n=====\n", "org/repo", state),
        Err("doc-markdown-unsupported: setext-heading".to_owned())
    );
    assert_eq!(
        validate_single_doc_links(
            root,
            "README.md",
            "See [Guide][g]\n\n[g]: docs/café.md\n",
            "org/repo",
            state,
        ),
        Err("doc-markdown-unsupported: reference-link-definition".to_owned())
    );
    assert_eq!(
        validate_single_doc_links(root, "README.md", "<span>raw</span>\n", "org/repo", state),
        Err("doc-markdown-unsupported: raw-html".to_owned())
    );
    assert_eq!(
        validate_single_doc_links(root, "README.md", "A &amp; B\n", "org/repo", state),
        Err("doc-markdown-unsupported: html-char-ref".to_owned())
    );
}

#[test]
fn case_insensitive_urls_and_underscore_emphasis() {
    // 1. Case-insensitive URI schemes, hostnames, repo slugs, and leading/trailing slashes.
    assert!(is_http_or_https_url("HTTPS://EXAMPLE.COM/a"));
    assert!(is_http_or_https_url("Http://example.com/a"));
    assert!(!is_http_or_https_url("ftp://example.com/a"));
    assert_eq!(
        extract_github_repo_subpath("HTTP://GITHUB.COM/ORG/REPO/discussions", "org/repo"),
        Some("discussions")
    );
    assert_eq!(
        extract_github_repo_subpath(
            "https://WWW.GITHUB.COM/Org/Repo//Security/Advisories/new?x=1",
            "org/repo"
        ),
        Some("/Security/Advisories/new?x=1")
    );
    assert_eq!(
        extract_github_repo_subpath("https://github.com/org/repo-other/discussions", "org/repo"),
        None
    );
    assert_eq!(
        github_repo_route_path("//Discussions/?q=1#top"),
        "discussions"
    );

    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let tmp_dir = base.join(format!("munio-docs-url-case-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    assert!(fs::create_dir_all(&tmp_dir).is_ok());
    let disabled_all = RepoStateSnapshot {
        has_discussions: false,
        private_vulnerability_reporting: false,
    };
    assert_eq!(
        validate_single_doc_links(
            &tmp_dir,
            "README.md",
            "[Mail](MAILTO:security@example.com) and [Other](https://github.com/org/repo-other/discussions)\n",
            "org/repo",
            disabled_all,
        ),
        Ok(())
    );
    for blocked in [
        "[D1](http://github.com/org/repo/discussions)",
        "[D2](HTTPS://GITHUB.COM/ORG/REPO/discussions)",
        "[D3](https://www.github.com/org/repo/discussions/12)",
        "[D4](https://github.com/org/repo//discussions/)",
        "<HTTPS://WWW.GITHUB.COM/ORG/REPO/discussions>",
        "[A1](HTTP://WWW.GITHUB.COM/Org/Repo/Security/Advisories/new)",
        "[A2](https://github.com/org/repo///security/advisories)",
    ] {
        assert_eq!(
            validate_single_doc_links(&tmp_dir, "README.md", blocked, "org/repo", disabled_all),
            Err("doc-link-broken".to_owned()),
            "expected blocked repository feature URL: {blocked}"
        );
    }
    let _ = fs::remove_dir_all(&tmp_dir);

    // 2. CommonMark §6.2 matched-delimiter underscore emphasis in heading slugs.
    for (heading_raw, expected_visible, expected_slug) in [
        ("_Title", "_Title", "_title"),
        ("Title_", "Title_", "title_"),
        ("foo_bar_baz", "foo_bar_baz", "foo_bar_baz"),
        ("foo__bar", "foo__bar", "foo__bar"),
        ("_Title_", "Title", "title"),
        ("__Title__", "Title", "title"),
        ("___Title___", "Title", "title"),
        ("__Title_", "_Title", "_title"),
        ("___Title__", "_Title", "_title"),
        ("(_Title_)", "(Title)", "title"),
        ("_(a)_", "(a)", "a"),
        ("foo_bar _baz_", "foo_bar baz", "foo_bar-baz"),
        ("_a_b_", "a_b", "a_b"),
        ("_a _b_", "_a b", "_a-b"),
        ("_a_ _b_", "a b", "a-b"),
        ("foo_bar_", "foo_bar_", "foo_bar_"),
        ("\\_Title\\_", "_Title_", "_title_"),
        ("`_Title_`", "_Title_", "_title_"),
        ("(_a__)_", "(a_)_", "a__"),
        ("(_)__", "(_)__", "___"),
        ("(___a___)", "(a)", "a"),
    ] {
        let visible = markdown_inline_visible_text(heading_raw);
        assert_eq!(
            visible,
            Ok(expected_visible.to_owned()),
            "visible text mismatch for `{heading_raw}`"
        );
        let slugs = extract_markdown_heading_slugs(&format!("## {heading_raw}\n"));
        assert!(
            slugs.as_ref().is_ok_and(|s| s.contains(expected_slug)),
            "expected slug `{expected_slug}` for `{heading_raw}`, got {slugs:?}"
        );
    }

    // 3. Changelog bullet flushing, backtick-aware segment splitting, and strict transition parsing.
    let flush_unreleased = concat!(
        "- `munio-kernel` maturity: `experimental` -> `preview`\n",
        "\n",
        "trailing prose after blank line\n",
        "- `munio-crypto` maturity: `experimental` -> `preview`\n",
        "### Changed\n",
        "trailing prose after heading\n",
    );
    assert_eq!(
        extract_unreleased_bullets(flush_unreleased),
        vec![
            "`munio-kernel` maturity: `experimental` -> `preview`".to_owned(),
            "`munio-crypto` maturity: `experimental` -> `preview`".to_owned(),
        ]
    );
    assert_eq!(
        split_bullet_transition_segments("`a;b`; c"),
        vec!["`a;b`", " c"]
    );
    assert_eq!(
        split_bullet_transition_segments("`(`; c"),
        vec!["`(`", " c"]
    );
    assert_eq!(
        split_bullet_transition_segments("(`)`; a); c"),
        vec!["(`)`; a)", " c"]
    );
    assert_eq!(take_backtick_token("``"), None);
    assert_eq!(take_backtick_token("`a b`"), None);
    assert_eq!(take_backtick_token("`ok` rest"), Some(("ok", " rest")));
    for invalid_record in [
        "`munio-kernel`removed",
        "`munio-kernel` maturity:`experimental` -> `preview`",
        "`munio-kernel` maturity: `experimental`-> `preview`",
        "`munio-kernel` maturity: `experimental` ->`preview`",
        "`munio-kernel` added maturity: `preview` extra",
        "`munio-kernel` added maturity: `experimental`",
        "`munio-kernel` added since: `0.1.0` extra",
        "`munio-kernel` added since: `unreleased`",
    ] {
        assert_eq!(
            parse_changelog_transition_record(invalid_record),
            None,
            "expected invalid transition record to be rejected: {invalid_record}"
        );
    }

    // 4. Blockquote HTML comments, thematic breaks before indented code, and inline image/bang edges.
    assert_eq!(
        extract_markdown_links("> <!--\n> > inner\n> -->\n"),
        Ok(Vec::<String>::new())
    );
    assert_eq!(
        extract_markdown_links("> <!--\n-->\n"),
        Err("doc-markdown-unsupported: unclosed-html-comment".to_owned())
    );
    assert_eq!(
        extract_markdown_links("- - -\n    [indented-code-after-hr](bad.md)\n"),
        Ok(Vec::<String>::new())
    );
    assert_eq!(
        markdown_inline_visible_text("![alt](img.png)"),
        Ok("alt".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("x![alt](img.png)"),
        Ok("xalt".to_owned())
    );
    assert_eq!(
        markdown_inline_visible_text("!a](c.md)"),
        Ok("!a](c.md)".to_owned())
    );
}

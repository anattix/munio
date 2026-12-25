use std::collections::{BTreeMap, BTreeSet};

use super::{
    HashMemo, LifetimeTraversal, MAX_CLOSED_DELIM_NESTING_DEPTH, MAX_CLOSED_DELIM_SUFFIX_BYTES,
    MAX_HASH_PROBES_PER_HASH_OP, MAX_HTML_TAG_BYTES, NormalizedHygieneText, RatioWorkBudget,
    SourceCharCase, TextHygienePolicy, consume_lifetime_ident_tokens, extract_word_tokens,
    has_technical_compound_code_context, is_lifetime_underscore_run,
    is_ordinary_html_single_letter_tag, is_ordinary_rust_single_letter_lifetime,
    normalize_decoded_for_hygiene_with_case, skip_transparent_lifetime_operand, try_sha256_hex,
    validate_normalized_public_neutrality, validate_public_neutrality_with_policy,
    validate_public_neutrality_with_policy_and_limit,
};

#[test]
fn technical_compound_code_context_rejects_assignment_and_parenthetical_punctuation()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        technical_compound_exemptions: BTreeSet::from([
            vec!["b".to_owned(), "tree".to_owned(), "set".to_owned()],
            vec!["c".to_owned(), "str".to_owned()],
            vec!["c".to_owned(), "string".to_owned()],
        ]),
        ..TextHygienePolicy::default()
    };

    for bad in [
        "channel = CString",
        "channel (BTreeSet)",
        "channel(CStr)",
        "channel * CString",
        "channel; CString",
        "channel { BTreeSet }",
        "channel CString",
        "channel BTreeSet",
        "channel : CStr",
        "channel:\nCStr",
        "channel:\r\nCStr",
        "channel:\u{2028}CStr",
        "channel: ; CStr",
        "channel] BTreeSet",
        "channel [ BTreeSet",
        "channel[; BTreeSet]",
        "channel[\nBTreeSet]",
        "channel[BTreeSet",
        "channel CString(note)",
        "channel BTreeSet<",
        "channel BTreeSet<>",
        "channel BTreeSet< foo>",
        "channel BTreeSet<a; b>",
        "channel BTreeSet[",
        "channel BTreeSet[]",
        "channel BTreeSet[ 0]",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "non-type punctuation `{bad}` must not exempt technical compound"
        );
    }

    // Direct boundary assertions on `NormalizedHygieneText::has_line_break_in_range` and
    // `first_line_break_at_or_after`.
    let lb_norm = NormalizedHygieneText {
        text: "0123456789".to_owned(),
        byte_case: vec![SourceCharCase::Ambiguous; 10],
        byte_ascii_origin: vec![true; 10],
        line_break_offsets: vec![3, 7],
        stripped_markup_offsets: Vec::new(),
        preserved_generic_suffix_ends: Vec::new(),
    };
    assert_eq!(lb_norm.first_line_break_at_or_after(0), Some(3));
    assert_eq!(lb_norm.first_line_break_at_or_after(2), Some(3));
    assert_eq!(lb_norm.first_line_break_at_or_after(3), Some(3));
    assert_eq!(lb_norm.first_line_break_at_or_after(4), Some(7));
    assert_eq!(lb_norm.first_line_break_at_or_after(7), Some(7));
    assert_eq!(lb_norm.first_line_break_at_or_after(8), None);
    assert!(!lb_norm.has_line_break_in_range(0, 3));
    assert!(lb_norm.has_line_break_in_range(3, 4));
    assert!(lb_norm.has_line_break_in_range(2, 4));
    assert!(!lb_norm.has_line_break_in_range(4, 7));
    assert!(lb_norm.has_line_break_in_range(7, 8));
    assert!(!lb_norm.has_line_break_in_range(8, 10));

    // Direct unit assertions on `has_technical_compound_code_context` so bare `>`, loose
    // space-before-colon, newline-after-colon, multiline suffixes, unbalanced nested
    // delimiters, and excluded punctuation are rejected.
    let check_ctx =
        |text: &str, left_end: usize, next_start: usize, next_end: usize, has_lb: bool| {
            let norm = if has_lb {
                NormalizedHygieneText {
                    text: text.to_owned(),
                    byte_case: vec![SourceCharCase::Ambiguous; text.len()],
                    byte_ascii_origin: vec![true; text.len()],
                    line_break_offsets: vec![left_end],
                    stripped_markup_offsets: Vec::new(),
                    preserved_generic_suffix_ends: Vec::new(),
                }
            } else {
                normalize_decoded_for_hygiene_with_case(text)
            };
            let mut memo = HashMemo::new();
            has_technical_compound_code_context(&norm, 0, left_end, next_start, next_end, &mut memo)
        };
    assert!(!check_ctx("channel : cstr", 7, 10, 14, false));
    assert!(!check_ctx("channel:\ncstr", 7, 9, 13, false));
    assert!(!check_ctx("channel: cstr", 7, 9, 13, true));
    assert!(!check_ctx("channel: ; cstr", 7, 11, 15, false));
    assert!(!check_ctx("channel::cstr", 7, 9, 13, false));
    assert!(check_ctx("channel:\tcstr", 7, 9, 13, false));
    assert!(!check_ctx("channel = cstring", 7, 10, 17, false));
    assert!(!check_ctx("channel (btreeset)", 7, 9, 17, false));
    assert!(!check_ctx("channel & cstring", 7, 10, 17, false));
    assert!(!check_ctx("channel * cstring", 7, 10, 17, false));
    assert!(!check_ctx("channel > btreeset", 7, 10, 18, false));
    assert!(check_ctx("channel -> cstring", 7, 11, 18, false));
    assert!(check_ctx("channel->&cstr", 7, 10, 14, false));
    assert!(check_ctx("channel<&cstr>", 7, 9, 13, false));
    assert!(!check_ctx("channel < btreeset", 7, 10, 18, false));
    assert!(!check_ctx("channel [ btreeset", 7, 10, 18, false));
    assert!(!check_ctx("channel; -> cstring", 7, 12, 19, false));
    assert!(!check_ctx("channel -> cstring", 7, 11, 18, true));
    assert!(!check_ctx("channel<btreeset>", 7, 8, 16, true));
    assert!(!check_ctx("channel btreeset<string>", 7, 8, 16, true));
    assert!(!check_ctx("channel cstring::new", 7, 8, 15, true));
    assert!(!check_ctx("channel<cstr", 7, 8, 12, false));
    assert!(check_ctx("channel<cstr>", 7, 8, 12, false));
    assert!(!check_ctx("channel<; btreeset>", 7, 10, 18, false));
    assert!(!check_ctx("channel[btreeset", 7, 8, 16, false));
    assert!(check_ctx("channel[btreeset]", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<string>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<&str>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<'a>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<_>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<(u8, u16)>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<vec<u8>>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset<vec[u8]>", 7, 8, 16, false));
    assert!(check_ctx(
        "channel btreeset<fn(u8) -> u16>",
        7,
        8,
        16,
        false
    ));
    assert!(check_ctx("channel btreeset[foo(0)]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset< foo>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<a; b>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<a{b}>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<a}b>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<a", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<vec<u8>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<vec[u8>]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<(u8>]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<u8]>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<a->", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<\nstring>", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset<string\n>", 7, 8, 16, false));
    assert!(check_ctx("channel btreeset[0]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset[", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset[]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset[ 0]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset[0", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset[foo(0]", 7, 8, 16, false));
    assert!(!check_ctx("channel btreeset[0\n]", 7, 8, 16, false));
    // Assignment (`=`) and immediate argument/tuple `,` are accepted when followed by a valid
    // suffix (`::`, balanced `<...>`/`[...]`), while loose punctuation (`.`, `&`, `>`,
    // space-before-`,`, `==`) and malformed outer delimiters remain rejected.
    assert!(check_ctx("channel, btreeset<string>", 7, 9, 17, false));
    assert!(check_ctx("channel, &btreeset::new()", 7, 10, 18, false));
    assert!(!check_ctx("channel , btreeset<string>", 7, 10, 18, false));
    assert!(!check_ctx("channel. btreeset[string]", 7, 9, 17, false));
    assert!(check_ctx("channel = btreeset::new()", 7, 10, 18, false));
    assert!(check_ctx("channel=btreeset::new()", 7, 8, 16, false));
    assert!(check_ctx("channel = &btreeset::new()", 7, 11, 19, false));
    assert!(!check_ctx("channel == btreeset::new()", 7, 11, 19, false));
    assert!(!check_ctx("channel & btreeset<string>", 7, 10, 18, false));
    assert!(!check_ctx("channel > btreeset<string>", 7, 10, 18, false));
    assert!(!check_ctx("channel<btreeset<string>", 7, 8, 16, false));
    assert!(check_ctx("channel<btreeset<string>>", 7, 8, 16, false));
    assert!(check_ctx("channel<btreeset::new()>", 7, 8, 16, false));
    assert!(!check_ctx("channel <btreeset<string>>", 7, 9, 17, false));
    assert!(!check_ctx("channel<; btreeset<string>>", 7, 10, 18, false));
    assert!(!check_ctx("channel[btreeset<string>", 7, 8, 16, false));
    assert!(check_ctx("channel[btreeset<string>]", 7, 8, 16, false));
    assert!(!check_ctx("channel [btreeset<string>]", 7, 9, 17, false));
    assert!(!check_ctx("channel[; btreeset<string>]", 7, 10, 18, false));

    // Exact MAX_CLOSED_DELIM_SUFFIX_BYTES (128) and MAX_CLOSED_DELIM_NESTING_DEPTH (16)
    // boundary assertions.
    let exact_span = format!(
        "channel btreeset<{}>",
        "a".repeat(MAX_CLOSED_DELIM_SUFFIX_BYTES - 2)
    );
    let over_span = format!(
        "channel btreeset<{}>",
        "a".repeat(MAX_CLOSED_DELIM_SUFFIX_BYTES - 1)
    );
    assert!(check_ctx(&exact_span, 7, 8, 16, false));
    assert!(!check_ctx(&over_span, 7, 8, 16, false));

    let exact_depth = format!(
        "channel btreeset<{}u{}>",
        "a<".repeat(MAX_CLOSED_DELIM_NESTING_DEPTH - 1),
        ">".repeat(MAX_CLOSED_DELIM_NESTING_DEPTH - 1)
    );
    let over_depth = format!(
        "channel btreeset<{}u{}>",
        "a<".repeat(MAX_CLOSED_DELIM_NESTING_DEPTH),
        ">".repeat(MAX_CLOSED_DELIM_NESTING_DEPTH)
    );
    assert!(check_ctx(&exact_depth, 7, 8, 16, false));
    assert!(!check_ctx(&over_depth, 7, 8, 16, false));

    for bad_multiline_or_nested in [
        "channel\nBTreeSet<String>",
        "channel:\n    BTreeSet::<u8>",
        "channel\nCString::new",
        "channel BTreeSet<\nString>",
        "channel BTreeSet<String\n>",
        "channel BTreeSet<Vec<u8>",
        "channel BTreeSet<Vec[u8>]",
        "channel BTreeSet<(u8>]",
        "channel BTreeSet<u8]>",
        "channel BTreeSet<a->",
        "channel BTreeSet[foo(0]",
        // Loose preceding punctuation must never be overridden by a valid suffix.
        "channel , BTreeSet<String>",
        "channel. BTreeSet<String>",
        "channel == BTreeSet<String>",
        "channel(BTreeSet<String>)",
        "channel) BTreeSet<String>",
        "channel] BTreeSet<String>",
        "channel; BTreeSet<String>",
        "channel , BTreeSet[String]",
        "channel. BTreeSet[String]",
        "channel == BTreeSet[String]",
        "channel(BTreeSet[String])",
        "channel) BTreeSet[String]",
        "channel] BTreeSet[String]",
        "channel , BTreeSet::new()",
        "channel. BTreeSet::new()",
        "channel == BTreeSet::new()",
        "channel(BTreeSet::new())",
        "channel) BTreeSet::new()",
        "channel] BTreeSet::new()",
        "<p>channel. BTreeSet<String></p>",
        "**channel. BTreeSet<String>**",
        "<p>channel, <b>BTreeSet<String></b></p>",
        "<p>channel = <b>BTreeSet<String></b></p>",
        "**channel] BTreeSet<String>**",
        "channel[BTreeSet<String>",
        "channel [BTreeSet<String>]",
        "channel[; BTreeSet<String>]",
        "channel: `BTreeSet<String>",
        "channel: `BTreeSet\n`",
        "channel: ``BTreeSet``",
        "channel, `BTreeSet<String>`",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad_multiline_or_nested, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "multiline, loose-punctuation, or malformed delimiter `{bad_multiline_or_nested}` must not exempt technical compound"
        );
    }

    // Tight lookahead budget exhaustion inside inline-code backtick scanning must fail closed.
    let tick_norm = normalize_decoded_for_hygiene_with_case("channel: `BTreeSet<String>`");
    let mut tight_tick_memo = HashMemo::with_limits(8, 1);
    tight_tick_memo.max_probes = 1;
    assert!(!has_technical_compound_code_context(
        &tick_norm,
        0,
        7,
        10,
        18,
        &mut tight_tick_memo,
    ));
    assert!(tight_tick_memo.is_budget_exceeded());

    for clean in [
        "channel: CStr",
        "heading\nchannel: CStr\n",
        "channel: &CStr",
        "channel: BTreeSet<String>",
        "channel: `BTreeSet`",
        "channel: `BTreeSet<String>`",
        "channel -> CString",
        "channel -> `BTreeSet<String>`",
        "channel->&CStr",
        "channel CString::new",
        "channel\tBTreeSet::new()",
        "channel BTreeSet::<u8>",
        "channel BTreeSet<Vec<u8>>",
        "channel BTreeSet<(u8, u16)>",
        "channel BTreeSet<fn(u8) -> u16>",
        "channel BTreeSet<Vec[u8]>",
        "channel BTreeSet[0]",
        "channel BTreeSet[foo(0)]",
        "channel[BTreeSet]",
        "channel[BTreeSet<String>]",
        "channel<CStr>",
        "channel<&CStr>",
        "channel<BTreeSet<String>>",
        "channel<BTreeSet::new()>",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(clean, &synthetic),
            Ok(()),
            "unambiguous code/type context `{clean}` must preserve technical compound exemption"
        );
    }
    for glued_or_path in ["myChannelBTreeSet", "myChannelCString", "channel::CStr"] {
        assert_eq!(
            validate_public_neutrality_with_policy(glued_or_path, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "glued or path-joined technical compound `{glued_or_path}` must fail closed"
        );
    }
    Ok(())
}

#[test]
fn technical_compound_suffix_lookahead_is_gated_and_budgeted()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        technical_compound_exemptions: BTreeSet::from([vec![
            "b".to_owned(),
            "tree".to_owned(),
            "set".to_owned(),
        ]]),
        ..TextHygienePolicy::default()
    };

    // Direct boundary assertions on `HashMemo::charge_lookahead_byte` + `total_probes`.
    let mut tight_memo = HashMemo::with_limits(64, 1);
    assert_eq!(tight_memo.max_probes, MAX_HASH_PROBES_PER_HASH_OP);
    assert!(tight_memo.lookup_or_hash("seed").is_some());
    for _ in 1..tight_memo.max_probes {
        assert!(tight_memo.charge_lookahead_byte());
    }
    assert_eq!(tight_memo.lookahead_bytes, tight_memo.max_probes - 1);
    assert!(!tight_memo.is_budget_exceeded());
    assert!(!tight_memo.charge_lookahead_byte());
    assert!(tight_memo.is_budget_exceeded());
    assert_eq!(
        tight_memo.budget_error(),
        Some("hygiene-work-budget-exceeded: lookahead".to_owned())
    );
    assert!(!tight_memo.charge_lookahead_byte());
    assert!(tight_memo.lookup_or_hash("seed").is_none());

    // Non-matching prefixes and non-exempt compounds perform zero suffix lookahead bytes.
    let non_prefix_input = format!("alpha BTreeSet<{}\n", "a".repeat(256)).repeat(32);
    let non_prefix_norm = normalize_decoded_for_hygiene_with_case(&non_prefix_input);
    let mut non_prefix_memo = HashMemo::for_normalized_len(non_prefix_norm.text.len());
    let mut non_prefix_ratio = RatioWorkBudget::for_normalized_len(non_prefix_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &non_prefix_norm,
            &synthetic,
            &mut non_prefix_memo,
            &mut non_prefix_ratio,
        ),
        Ok(())
    );
    assert_eq!(
        non_prefix_memo.lookahead_bytes, 0,
        "non-matching prefix must never trigger technical compound suffix lookahead"
    );

    let non_exempt_input = format!("channel AHelper<{}", "a".repeat(256));
    let non_exempt_norm = normalize_decoded_for_hygiene_with_case(&non_exempt_input);
    let mut non_exempt_memo = HashMemo::for_normalized_len(non_exempt_norm.text.len());
    let mut non_exempt_ratio = RatioWorkBudget::for_normalized_len(non_exempt_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &non_exempt_norm,
            &synthetic,
            &mut non_exempt_memo,
            &mut non_exempt_ratio,
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        non_exempt_memo.lookahead_bytes, 0,
        "non-exempt compound must never trigger suffix lookahead"
    );

    // Matching prefix + exempt compound with a long unclosed suffix charges at most
    // MAX_CLOSED_DELIM_SUFFIX_BYTES - 1 bytes and fails closed under a fixed small budget.
    let unclosed_suffix = format!("channel BTreeSet<{}", "a".repeat(512));
    let unclosed_norm = normalize_decoded_for_hygiene_with_case(&unclosed_suffix);
    let mut bounded_memo = HashMemo::new();
    let mut bounded_ratio = RatioWorkBudget::for_normalized_len(unclosed_norm.text.len());
    assert_eq!(
        validate_normalized_public_neutrality(
            &unclosed_norm,
            &synthetic,
            &mut bounded_memo,
            &mut bounded_ratio,
        ),
        Err("forbidden-public-neutrality-marker".to_owned())
    );
    assert_eq!(
        bounded_memo.lookahead_bytes,
        MAX_CLOSED_DELIM_SUFFIX_BYTES - 1,
        "single unclosed suffix scan must stop at MAX_CLOSED_DELIM_SUFFIX_BYTES"
    );

    let exhausted =
        validate_public_neutrality_with_policy_and_limit(&unclosed_suffix, &synthetic, Some(8));
    assert_eq!(
        exhausted.err().map(|(e, _)| e),
        Some("hygiene-work-budget-exceeded: lookahead".to_owned()),
        "lookahead exhaustion must fail closed with lookahead budget diagnostic"
    );
    Ok(())
}

#[test]
fn lettered_prefix_angle_separators_and_ordinary_html_single_letter_tags()
-> Result<(), munio_crypto::digest::DigestError> {
    let synthetic = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        technical_compound_exemptions: BTreeSet::from([
            vec!["b".to_owned(), "tree".to_owned(), "set".to_owned()],
            vec!["b".to_owned(), "tree".to_owned(), "map".to_owned()],
            vec!["c".to_owned(), "str".to_owned()],
        ]),
        ..TextHygienePolicy::default()
    };

    // Positive controls: balanced angle-delimited technical compounds, assignment/argument
    // technical compounds, and ordinary paired lowercase ASCII single-letter HTML inline tags.
    for clean in [
        "channel<BTreeSet>",
        "channel<BTreeSet<String>>",
        "let seen_channels = BTreeSet::new();",
        "let channel=BTreeSet::new();",
        "let channel = &BTreeSet::new();",
        "foo(channel, BTreeMap::new())",
        "foo(channel, &BTreeMap::new())",
        "foo(channel, BTreeSet<String>)",
        "<p>channel, BTreeSet<String></p>",
        "<p>channel = BTreeSet<String></p>",
        "**channel, BTreeSet<String>**",
        "<a>channel</a>",
        "<b>channel</b>",
        "<i>channel</i>",
        "<p>channel</p>",
        "<q>channel</q>",
        "<s>channel</s>",
        "<u>channel</u>",
        "<p>channel.</p>",
        "<b >channel</b>",
        "<a href=\"https://example.com/\">channel</a>",
        "<a title='</b>'>channel</a>",
        "<b>foo</b><b>channel</b>",
        "<b><b>channel</b></b>",
        "channel <a>link</a>",
        "channel <b>bold</b>",
        "channel<b>bold</b>",
        "channel <b >bold</b>",
        "channel <b title=\">\">bold</b>",
        "channel <b title='>'>bold</b>",
        "channel <i>italic</i>",
        "channel <p>paragraph</p>",
        "channel <q>quote</q>",
        "channel <s>strike</s>",
        "channel <u>underline</u>",
        "channel <a href=\"https://example.com\">link</a>",
        "channel <a href=\"https://example.com/\">link</a>",
        "channel <b>foo <b>bar</b> baz</b>",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(clean, &synthetic),
            Ok(()),
            "expected valid code or paired HTML control `{clean}` to be accepted"
        );
    }

    // Negative cases: angle-delimited markers, malformed/unbalanced/empty/self-closing/
    // non-lowercase/non-HTML single-letter tags, and bare/non-exact assignment or comma prose.
    for bad in [
        "channel <B>",
        "channel<B>",
        "channel -> B",
        "channel: &B",
        "channel <BTreeSet>",
        "channel<BTreeSet",
        "channel<BTreeSetHelper>",
        "channel <b>",
        "channel <b></b>",
        "channel <b>   </b>",
        "channel <b><b></b></b>",
        "channel <b/>",
        "channel <b />",
        "channel <b x=1/>",
        "channel <b title=\"x\" <y>bold</b>",
        "channel <B>bold</B>",
        "channel <b>bold</B>",
        "channel <x>text</x>",
        "channel</b>",
        "<b>foo</b> channel</b>",
        "<B>channel</b>",
        "<b/>channel</b>",
        "<b>channel</B>",
        "channel <b>foo <b>bar</b>",
        "channel <b>B</b>",
        "channel<b>b</b>",
        "<b>channel</b> b",
        "channel <\u{ff42}>bold</\u{ff42}>",
        "<\u{ff42}>channel</\u{ff42}>",
        "channel = BTreeSet",
        "channel = BTreeSetHelper::new()",
        "channel, BTreeSet",
        "channel, BTreeSetHelper::new()",
        "channel =\nBTreeSet::new()",
        "channel,\nBTreeSet::new()",
        "channel, <b>BTreeSet<String></b>",
        "channel = <b>BTreeSet<String></b>",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(bad, &synthetic),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "expected disallowed angle/HTML/prose form `{bad}` to be rejected"
        );
    }

    // Exact `MAX_HTML_TAG_BYTES` boundary checks for closing lookback, opening attribute span,
    // and opening body lookahead (direct helper calls so HTML-stripping limits stay separate).
    let check_html = |text: &str, left_start: usize, left_end: usize, next_start: usize| {
        let norm = normalize_decoded_for_hygiene_with_case(text);
        let next_tok = &norm.text[next_start..next_start + 1];
        let mut memo = HashMemo::new();
        is_ordinary_html_single_letter_tag(
            &norm, left_start, left_end, next_tok, next_start, &mut memo,
        )
    };
    // Closing tag lookback: `<b >` at distance exactly MAX_HTML_TAG_BYTES vs MAX_HTML_TAG_BYTES + 1.
    let exact_close_prefix = format!("<b>{}", "x".repeat(MAX_HTML_TAG_BYTES - 3));
    let exact_close_text = format!("{exact_close_prefix}channel</b>");
    assert!(check_html(
        &exact_close_text,
        MAX_HTML_TAG_BYTES,
        MAX_HTML_TAG_BYTES + 7,
        MAX_HTML_TAG_BYTES + 9
    ));
    let over_close_prefix = format!("<b>{}", "x".repeat(MAX_HTML_TAG_BYTES - 2));
    let over_close_text = format!("{over_close_prefix}channel</b>");
    assert!(!check_html(
        &over_close_text,
        MAX_HTML_TAG_BYTES + 1,
        MAX_HTML_TAG_BYTES + 8,
        MAX_HTML_TAG_BYTES + 10
    ));
    // Opening tag attribute scan: exact MAX_HTML_TAG_BYTES vs +1.
    let exact_attr = format!("channel <b {}>x</b>", "a".repeat(MAX_HTML_TAG_BYTES - 4));
    assert!(check_html(&exact_attr, 0, 7, 9));
    let over_attr = format!("channel <b {}>x</b>", "a".repeat(MAX_HTML_TAG_BYTES - 3));
    assert!(!check_html(&over_attr, 0, 7, 9));
    // Opening tag body scan: exact MAX_HTML_TAG_BYTES (including `</b>`) vs +1.
    let exact_body = format!("channel <b>{}</b>", "x".repeat(MAX_HTML_TAG_BYTES - 4));
    assert!(check_html(&exact_body, 0, 7, 9));
    let over_body = format!("channel <b>{}</b>", "x".repeat(MAX_HTML_TAG_BYTES - 3));
    assert!(!check_html(&over_body, 0, 7, 9));

    // Tight lookahead budget exhaustion inside both opening-tag and closing-tag HTML scans
    // must fail closed with `hygiene-work-budget-exceeded: lookahead`.
    let open_sample = "channel <b title=\"longattr\">bodytext</b>";
    let open_norm = normalize_decoded_for_hygiene_with_case(open_sample);
    let mut open_memo = HashMemo::with_limits(64, 4);
    assert!(!is_ordinary_html_single_letter_tag(
        &open_norm,
        0,
        7,
        "b",
        9,
        &mut open_memo
    ));
    assert_eq!(
        open_memo.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: lookahead")
    );

    let close_sample = "<b>0123456789</b><b>0123456789channel</b>";
    let close_norm = normalize_decoded_for_hygiene_with_case(close_sample);
    let close_left_start = close_sample.find("channel").unwrap_or(0);
    let mut close_memo = HashMemo::with_limits(64, 4);
    assert!(!is_ordinary_html_single_letter_tag(
        &close_norm,
        close_left_start,
        close_left_start + 7,
        "b",
        close_left_start + 9,
        &mut close_memo
    ));
    assert_eq!(
        close_memo.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: lookahead")
    );
    Ok(())
}

#[test]
fn lettered_prefix_ordinary_rust_lifetimes_and_adversarial_rejections()
-> Result<(), munio_crypto::digest::DigestError> {
    let policy = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        numbered_prefix_sha256: BTreeMap::from([
            (try_sha256_hex(b"epoch")?, 1),
            (try_sha256_hex(b"batch")?, 2),
        ]),
        technical_compound_exemptions: BTreeSet::from([vec![
            "b".to_owned(),
            "tree".to_owned(),
            "set".to_owned(),
        ]]),
        ..TextHygienePolicy::default()
    };
    for allowed in [
        "pub(crate) channels: &'a BTreeSet<String>,",
        "CHANNELS: &'a BTreeSet<String>,",
        "pub(crate) channels: &'static BTreeSet<String>,",
        "pub(crate) channels: &'ctx_1 BTreeSet<String>,",
        "pub(crate) channels: &'a &'b BTreeSet<String>,",
        "`pub(crate) channels: &'a BTreeSet<String>,`",
        "fn f<'a>(channel: &'a [u8]) -> &'a str",
        "type Alias<'a> = &'a mut (u8, u8);",
        "fn g<'a>(channel: &'a   mut   &'b std::path::Path)",
        "fn g<'a, 'b>(channel<'a>: &'b str)",
        "call(channel, &'a dyn Display)",
        "fn h(channel: &'a impl Iterator<Item = u8>)",
        "struct Channel<'a>",
        "struct Channel<'a, T>",
        "struct Channel<'a, 'b, T>",
        "fn bound<'a, 'b>(channel<'a: 'b>)",
        "let x = (&[channel, &'a bool]);",
        "fn f<'a>(epoch: &'a [u8]) -> &'a str",
        "struct Epoch<'a> { count: usize }",
        "if epoch<'a> < 2 { }",
        "epoch 'a' 2",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(allowed, &policy),
            Ok(()),
            "ordinary Rust lifetime syntax must be allowed: {allowed}"
        );
    }
    for forbidden in [
        "channel: &a BTreeSet<String>",
        "channel: &'A BTreeSet<String>",
        "channel: &'Ab BTreeSet<String>",
        "channel: &'1 BTreeSet<String>",
        "channel: &'1b BTreeSet<String>",
        "channel: &'1_a BTreeSet<String>",
        "channel: &'a &'1 BTreeSet<String>",
        "channel: &'a' BTreeSet<String>",
        "channel: &'a `BTreeSet<String>",
        "channel: &'1 `BTreeSet<String>`",
        "channel: &'a BTreeSetHelper",
        "channel: &'a B",
        "channel: &'a b",
        "channel: &'ab B",
        "channel: &'a &'b B",
        "channel: &'a hello world",
        "channel: &'a dynamic",
        "channel: &'a dyn\nDisplay",
        "channel: &'a\nBTreeSet<String>",
        "channel: &'a mut\nBTreeSet<String>",
        "channel: &'a(Foo)",
        "channel: &'a ",
        "channel: &'a mut ",
        "channel &'a BTreeSet<String>",
        "channel <'a>",
        "channel<'A>",
        "channel<'a'>",
        "channel<'a",
        "channel<'a hello>",
        "channel<'a>B",
        "channel<'a> B",
        "channel<'a>-B",
        "channel<'a>b",
        "Channel<'a>B",
        "channel<'1>B",
        "channel<'ab>B",
        "channel<'a_b>B",
        "channel<'a, 'b>B",
        "channel<'a, 'b,> B",
        "channel<'a: 'b>B",
        "channel<'a + 'b>B",
        "channel::<'ab>B",
        "channel<'a> &'b B",
        "channel'ab B",
        "channel&'ab B",
        "myChannel<'a>B",
        "channel: &'\u{0430} BTreeSet<String>",
        "channel: &'\u{0430}b BTreeSet<String>",
        "channel: &'a\u{0430} BTreeSet<String>",
        "channel: &'ab_\u{0430} BTreeSet<String>",
        "channel: &'a_\u{0430} BTreeSet<String>",
        "channel: &' BTreeSet<String>",
        "channel: &'aBTreeSet<String>",
        "channel: &'a BTreeSet<String> and channel A",
        "channel: &<b>'a</b> BTreeSet<String>",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(forbidden, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "adversarial or non-lifetime syntax must be rejected: {forbidden}"
        );
    }
    for forbidden_numbered in [
        "epoch<'a>2",
        "epoch<'a> 2",
        "epoch<'a>-2",
        "epoch::<'a>2",
        "epoch'a 2",
        "epoch&'a 2",
        "epoch: &'a 2",
        "epoch<'1>2",
        "epoch<'ab>2",
        "epoch<'a_b>2",
        "epoch<'a, 'b>2",
        "epoch<'a: 'b> 2",
        "epoch<'a + 'b> two",
        "epoch<'a> 2Helper",
        "epoch: &'a &'b 2",
        "epoch<'a>: &'b 2",
        "myEpoch<'a>2",
        "batch'1 12",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(forbidden_numbered, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "lifetime-interposed numbered prefix must be rejected: {forbidden_numbered}"
        );
    }
    // Lookahead budget exhaustion inside lifetime referent scanning fails closed.
    let long_sample = "channel: &'a   mut   VeryLongReferentIdentifierName";
    let long_norm = normalize_decoded_for_hygiene_with_case(long_sample);
    let mut small_memo = HashMemo::with_limits(64, 3);
    assert!(!is_ordinary_rust_single_letter_lifetime(
        &long_norm,
        0,
        7,
        11,
        12,
        &mut small_memo
    ));
    assert_eq!(
        small_memo.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: lookahead")
    );
    let mut ident_memo = HashMemo::with_limits(64, 8);
    assert!(!is_ordinary_rust_single_letter_lifetime(
        &long_norm,
        0,
        7,
        11,
        12,
        &mut ident_memo
    ));
    assert_eq!(
        ident_memo.budget_error().as_deref(),
        Some("hygiene-work-budget-exceeded: lookahead")
    );
    Ok(())
}

#[test]
fn lifetime_traversal_bounds_fail_closed_and_preserve_benign_code()
-> Result<(), munio_crypto::digest::DigestError> {
    let policy = TextHygienePolicy {
        lettered_prefix_sha256: BTreeSet::from([try_sha256_hex(b"channel")?]),
        numbered_prefix_sha256: BTreeMap::from([
            (try_sha256_hex(b"epoch")?, 1),
            (try_sha256_hex(b"batch")?, 2),
        ]),
        technical_compound_exemptions: BTreeSet::from([vec![
            "b".to_owned(),
            "tree".to_owned(),
            "set".to_owned(),
        ]]),
        ..TextHygienePolicy::default()
    };

    // Direct helper boundary coverage (including underscore-run helper and EOF / non-alnum).
    assert!(!is_lifetime_underscore_run(""));
    assert!(is_lifetime_underscore_run("_"));
    assert!(is_lifetime_underscore_run("__"));
    assert!(!is_lifetime_underscore_run("_a"));
    assert_eq!(
        consume_lifetime_ident_tokens(&[], "", 0),
        LifetimeTraversal::None
    );
    assert_eq!(
        skip_transparent_lifetime_operand(&[], "", 0, true),
        LifetimeTraversal::None
    );
    let non_ascii_tok = [("\u{00e9}", 0, "\u{00e9}".len())];
    assert_eq!(
        consume_lifetime_ident_tokens(&non_ascii_tok, "\u{00e9}", 0),
        LifetimeTraversal::None
    );
    let cont_ident = |continuations: usize| -> String {
        (0..=continuations)
            .map(|i| format!("lt{i}"))
            .collect::<Vec<_>>()
            .join("_")
    };
    let angle_list = |count: usize| -> String {
        let inner = (1..=count)
            .map(|i| format!("'lt{i:02}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("<{inner}>")
    };
    let chained_angle =
        |groups: usize| -> String { (1..=groups).map(|i| format!("<'g{i}>")).collect::<String>() };
    let chained_bare = |groups: usize| -> String {
        (1..=groups)
            .map(|i| format!("&'g{i}"))
            .collect::<Vec<_>>()
            .join(" ")
    };

    // Direct token-index assertions at below (7), at (8), and above (9) underscore
    // continuations (= 8, 9, 10 total identifier segments).
    for (continuations, expected) in [
        (7usize, LifetimeTraversal::Found(7)),
        (8usize, LifetimeTraversal::Found(8)),
        (9usize, LifetimeTraversal::Exhausted),
    ] {
        let sample = cont_ident(continuations);
        let norm = normalize_decoded_for_hygiene_with_case(&sample);
        let tokens = extract_word_tokens(&norm.text);
        assert_eq!(
            consume_lifetime_ident_tokens(&tokens, &norm.text, 0),
            expected,
            "unexpected consume_lifetime_ident_tokens outcome for {continuations} continuations"
        );
    }

    // Leading, internal double, and trailing underscores inside lifetime identifiers must
    // still be traversed transparently for both prefix families.
    for underscore_forbidden in [
        "channel<'_lt>B",
        "channel<'lt__a>B",
        "channel<'lt_>B",
        "channel<'a, '_lt>B",
        "channel: &'_lt B",
        "channel: &'lt_ B",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(underscore_forbidden, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "underscore-form lifetime must not shield lettered prefix: {underscore_forbidden}"
        );
    }
    for underscore_numbered in [
        "epoch<'_lt>2",
        "epoch<'lt__a>2",
        "epoch<'lt_>2",
        "epoch<'a, '_lt> 2",
        "epoch: &'_lt 2",
        "epoch: &'lt_ 2",
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(underscore_numbered, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "underscore-form lifetime must not shield numbered prefix: {underscore_numbered}"
        );
    }

    // Bound 1: underscore continuations below (7 = 8 segs), at (8 = 9 segs), and above (9 = 10 segs).
    for continuations in [7usize, 8usize] {
        let ident = cont_ident(continuations);
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("channel<'{ident}>B"), &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("channel: &'{ident} B"), &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("epoch<'{ident}>2"), &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("epoch: &'{ident} 2"), &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        // Benign tails below and at the exact bound remain accepted (kills off-by-one `<`).
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("channel<'{ident}> {{ let ok = true; }}"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("pub(crate) channels: &'{ident} BTreeSet<String>,"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("epoch<'{ident}> {{ let ok = true; }}"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("fn f(epoch: &'{ident} str)"), &policy),
            Ok(())
        );
    }
    let over_cont = cont_ident(9);
    for over_lettered in [
        format!("channel<'{over_cont}>B"),
        format!("channel: &'{over_cont} B"),
        format!("channel<'{over_cont}> {{ let ok = true; }}"),
        format!("pub(crate) channels: &'{over_cont} BTreeSet<String>,"),
        format!("myChannel<'{over_cont}>B"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_lettered, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "over-limit underscore continuations must fail closed for lettered prefix: {over_lettered}"
        );
    }
    for over_numbered in [
        format!("epoch<'{over_cont}>2"),
        format!("epoch: &'{over_cont} 2"),
        format!("epoch<'{over_cont}> {{ let ok = true; }}"),
        format!("fn f(epoch: &'{over_cont} str)"),
        format!("batch<'{over_cont}>12"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_numbered, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "over-limit underscore continuations must fail closed for numbered prefix: {over_numbered}"
        );
    }

    // Bound 2: lifetimes per angle list below (15), at (16), and above (17).
    for count in [15usize, 16usize] {
        let list = angle_list(count);
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("channel{list}B"), &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("epoch{list}2"), &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("channel{list} {{ let ok = true; }}"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("epoch{list} {{ let ok = true; }}"),
                &policy
            ),
            Ok(())
        );
    }
    let over_list = angle_list(17);
    for over_lettered in [
        format!("channel{over_list}B"),
        format!("channel{over_list} {{ let ok = true; }}"),
        // 17 single-letter lifetimes must still fail closed rather than hiding behind `<'a, ...>` exemption.
        "channel<'a, 'b, 'c, 'd, 'e, 'f, 'g, 'h, 'i, 'j, 'k, 'l, 'm, 'n, 'o, 'p, 'q>B".to_owned(),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_lettered, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "over-limit angle lifetime list must fail closed for lettered prefix: {over_lettered}"
        );
    }
    for over_numbered in [
        format!("epoch{over_list}2"),
        format!("epoch{over_list} {{ let ok = true; }}"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_numbered, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "over-limit angle lifetime list must fail closed for numbered prefix: {over_numbered}"
        );
    }

    // Bound 3: chained lifetime groups below (3), at (4), and above (5).
    for groups in [3usize, 4usize] {
        let angles = chained_angle(groups);
        let bares = chained_bare(groups);
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("channel{angles}B"), &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("channel: {bares} B"), &policy),
            Err("forbidden-public-neutrality-marker".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("epoch{angles}2"), &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("epoch: {bares} 2"), &policy),
            Err("forbidden-transient-planning-label".to_owned())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("channel{angles} {{ let ok = true; }}"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("pub(crate) channels: {bares} BTreeSet<String>,"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(
                &format!("epoch{angles} {{ let ok = true; }}"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_public_neutrality_with_policy(&format!("fn f(epoch: {bares} str)"), &policy),
            Ok(())
        );
    }
    let over_angles = chained_angle(5);
    let over_bares = chained_bare(5);
    for over_lettered in [
        format!("channel{over_angles}B"),
        format!("channel{over_angles} {{ let ok = true; }}"),
        format!("channel: {over_bares} B"),
        format!("pub(crate) channels: {over_bares} BTreeSet<String>,"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_lettered, &policy),
            Err("forbidden-public-neutrality-marker".to_owned()),
            "over-limit chained lifetime groups must fail closed for lettered prefix: {over_lettered}"
        );
    }
    for over_numbered in [
        format!("epoch{over_angles}2"),
        format!("epoch{over_angles} {{ let ok = true; }}"),
        format!("epoch: {over_bares} 2"),
        format!("fn f(epoch: {over_bares} str)"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&over_numbered, &policy),
            Err("forbidden-transient-planning-label".to_owned()),
            "over-limit chained lifetime groups must fail closed for numbered prefix: {over_numbered}"
        );
    }

    // Non-prefix identifiers followed by over-limit lifetime structures must never trigger
    // false positives.
    for benign_non_prefix in [
        format!("other<'{over_cont}>B"),
        format!("other: &'{over_cont} BTreeSet<String>"),
        format!("other{over_list}2"),
        format!("other{over_angles}B"),
        format!("other: {over_bares} 2"),
    ] {
        assert_eq!(
            validate_public_neutrality_with_policy(&benign_non_prefix, &policy),
            Ok(()),
            "non-prefix identifier must stay accepted: {benign_non_prefix}"
        );
    }
    Ok(())
}

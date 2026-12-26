//! Pure-ASCII Rust 2024 lexical analysis aligned with `rustc_lexer` token boundaries.

pub(super) fn is_ascii_rust_whitespace(c: char) -> bool {
    matches!(c as u32, 0x0009..=0x000D | 0x0020)
}

pub(super) fn is_rust_pattern_whitespace(c: char) -> bool {
    matches!(
        c as u32,
        0x0009..=0x000D | 0x0020 | 0x0085 | 0x200E..=0x200F | 0x2028..=0x2029
    )
}

pub(super) fn strip_rust_block_comment(rest: &str) -> Option<&str> {
    let mut tail = rest.strip_prefix("/*")?;
    let mut depth: usize = 1;
    while depth > 0 {
        if let Some(after_open) = tail.strip_prefix("/*") {
            depth = depth.saturating_add(1);
            tail = after_open;
        } else if let Some(after_close) = tail.strip_prefix("*/") {
            depth -= 1;
            tail = after_close;
        } else {
            let mut chars = tail.chars();
            if chars.next().is_none() {
                return Some("");
            }
            tail = chars.as_str();
        }
    }
    Some(tail)
}

fn strip_rust_raw_string_for_edition(rest: &str, edition_2021_plus: bool) -> Option<&str> {
    let after_prefix = rest
        .strip_prefix("br")
        .or_else(|| {
            if edition_2021_plus {
                rest.strip_prefix("cr")
            } else {
                None
            }
        })
        .or_else(|| rest.strip_prefix('r'))?;
    let hashes = after_prefix.bytes().take_while(|&b| b == b'#').count();
    let after_open = after_prefix[hashes..].strip_prefix('"')?;
    let mut closing = String::with_capacity(hashes + 1);
    closing.push('"');
    for _ in 0..hashes {
        closing.push('#');
    }
    Some(after_open.split_once(&closing).map_or("", |(_, tail)| tail))
}

fn strip_rust_quoted_string_for_edition(rest: &str, edition_2021_plus: bool) -> Option<&str> {
    let mut tail = rest
        .strip_prefix("b\"")
        .or_else(|| {
            if edition_2021_plus {
                rest.strip_prefix("c\"")
            } else {
                None
            }
        })
        .or_else(|| rest.strip_prefix('"'))?;
    loop {
        let Some(pos) = tail.find(['\\', '"']) else {
            return Some("");
        };
        let from = &tail[pos..];
        if let Some(after_quote) = from.strip_prefix('"') {
            return Some(after_quote);
        }
        let mut chars = from[1..].chars();
        let _ = chars.next();
        tail = chars.as_str();
    }
}

pub(super) fn strip_rust_char_literal(rest: &str) -> Option<&str> {
    let after_quote = rest
        .strip_prefix("b'")
        .or_else(|| rest.strip_prefix('\''))?;
    if let Some(after_slash) = after_quote.strip_prefix('\\') {
        if let Some(after_u) = after_slash.strip_prefix("u{") {
            let hex_len = after_u
                .bytes()
                .take_while(|&b| b.is_ascii_hexdigit() || b == b'_')
                .count();
            if hex_len == 0 || !after_u.as_bytes()[0].is_ascii_hexdigit() {
                return None;
            }
            return after_u[hex_len..].strip_prefix("}'");
        }
        if let Some(after_x) = after_slash.strip_prefix('x') {
            let bytes = after_x.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_hexdigit() && bytes[1].is_ascii_hexdigit() {
                return after_x[2..].strip_prefix('\'');
            }
            return None;
        }
        let mut chars = after_slash.chars();
        let escaped = chars.next()?;
        if matches!(escaped, '\n' | '\r') {
            return None;
        }
        return chars.as_str().strip_prefix('\'');
    }
    let mut chars = after_quote.chars();
    let ch = chars.next()?;
    if matches!(ch, '\'' | '\n' | '\r' | '\t') {
        return None;
    }
    chars.as_str().strip_prefix('\'')
}

fn strip_rust_lifetime_for_edition(
    rest: &str,
    edition_2021_plus: bool,
) -> Result<Option<&str>, String> {
    let Some(after_quote) = rest.strip_prefix('\'') else {
        return Ok(None);
    };
    if edition_2021_plus && let Some(after_raw) = after_quote.strip_prefix("r#") {
        if after_raw.as_bytes().first().is_some_and(|b| !b.is_ascii()) {
            return Err("uninspected-non-ascii-rust-token".to_owned());
        }
        if let Some((_, tail)) = take_rust_ident_prefix(after_raw) {
            if tail.as_bytes().first().is_some_and(|b| !b.is_ascii()) {
                return Err("uninspected-non-ascii-rust-token".to_owned());
            }
            return Ok(Some(tail));
        }
    }
    if after_quote
        .as_bytes()
        .first()
        .is_some_and(|b| !b.is_ascii())
    {
        return Err("uninspected-non-ascii-rust-token".to_owned());
    }
    if let Some((_, tail)) = take_rust_ident_prefix(after_quote) {
        if tail.as_bytes().first().is_some_and(|b| !b.is_ascii()) {
            return Err("uninspected-non-ascii-rust-token".to_owned());
        }
        return Ok(Some(tail));
    }
    Ok(None)
}

pub(super) fn skip_rust_ws_and_comments(mut rest: &str) -> &str {
    loop {
        rest = rest.trim_start_matches(is_ascii_rust_whitespace);
        if let Some(after_slashes) = rest.strip_prefix("//") {
            rest = after_slashes.split_once('\n').map_or("", |(_, tail)| tail);
            continue;
        }
        if let Some(after_comment) = strip_rust_block_comment(rest) {
            rest = after_comment;
            continue;
        }
        return rest;
    }
}

pub(super) fn parse_plain_rust_string_literal(rest: &str) -> Option<(&str, &str)> {
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let inner = &after_quote[..end];
        if inner.contains('\\') {
            return None;
        }
        return Some((inner, &after_quote[end + 1..]));
    }
    if let Some(after_r) = rest.strip_prefix('r') {
        let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
        let after_open = after_r[hashes..].strip_prefix('"')?;
        let mut closing = String::with_capacity(hashes + 1);
        closing.push('"');
        for _ in 0..hashes {
            closing.push('#');
        }
        let (inner, tail) = after_open.split_once(&closing)?;
        return Some((inner, tail));
    }
    None
}

pub(super) fn is_ascii_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

pub(super) fn is_ascii_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn take_rust_ident_prefix(input: &str) -> Option<(&str, &str)> {
    let bytes = input.as_bytes();
    let &first = bytes.first()?;
    if is_ascii_ident_start(first) {
        let end = bytes
            .iter()
            .enumerate()
            .skip(1)
            .find(|&(_, &b)| !is_ascii_ident_continue(b))
            .map_or(bytes.len(), |(idx, _)| idx);
        Some(input.split_at(end))
    } else {
        None
    }
}

pub(super) fn parse_rust_ident(rest: &str) -> Option<(&str, bool, &str)> {
    if let Some(after_raw_ident) = rest.strip_prefix("r#")
        && let Some((ident, tail)) = take_rust_ident_prefix(after_raw_ident)
    {
        return Some((ident, true, tail));
    }
    let (ident, tail) = take_rust_ident_prefix(rest)?;
    Some((ident, false, tail))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RustToken<'a> {
    Ident { text: &'a str, raw: bool },
    Lifetime,
    Literal,
    Punct(char),
}

pub(super) fn consume_rust_literal_suffix(rest: &str) -> Result<&str, String> {
    let Some(&first) = rest.as_bytes().first() else {
        return Ok(rest);
    };
    if !first.is_ascii() {
        return Err("uninspected-non-ascii-rust-token".to_owned());
    }
    if !is_ascii_ident_start(first) {
        return Ok(rest);
    }
    let bytes = rest.as_bytes();
    let end = bytes
        .iter()
        .enumerate()
        .skip(1)
        .find(|&(_, &b)| !is_ascii_ident_continue(b))
        .map_or(bytes.len(), |(idx, _)| idx);
    let tail = &rest[end..];
    if tail.as_bytes().first().is_some_and(|b| !b.is_ascii()) {
        return Err("uninspected-non-ascii-rust-token".to_owned());
    }
    Ok(tail)
}

pub(super) fn strip_rust_digits_and_underscores(rest: &str) -> &str {
    let len = rest
        .bytes()
        .take_while(|&b| b.is_ascii_digit() || b == b'_')
        .count();
    &rest[len..]
}

pub(super) fn strip_rust_numeric_literal(rest: &str) -> Option<&str> {
    let mut chars = rest.chars();
    let first = chars.next()?;
    if !first.is_ascii_digit() {
        return None;
    }
    // Consume remaining decimal digits (or the rest of `0x`/`0b`/`0o`, whose base prefix and
    // hex/octal/binary digits are all identifier-continue characters consumed immediately
    // afterwards by `consume_rust_literal_suffix`).
    let mut tail = strip_rust_digits_and_underscores(chars.as_str());
    if let Some(after_dot) = tail.strip_prefix('.') {
        let starts_field_or_range = after_dot
            .as_bytes()
            .first()
            .is_some_and(|&b| b == b'.' || !b.is_ascii() || is_ascii_ident_start(b));
        if !starts_field_or_range {
            tail = strip_rust_digits_and_underscores(after_dot);
        }
    }
    if let Some(after_exp) = tail.strip_prefix(['e', 'E'])
        && let Some(after_sign) = after_exp.strip_prefix(['+', '-'])
    {
        tail = strip_rust_digits_and_underscores(after_sign);
    }
    Some(tail)
}

pub(super) fn next_rust_token(rest: &str) -> Result<Option<(RustToken<'_>, &str)>, String> {
    next_rust_token_for_edition(rest, true)
}

pub(super) fn next_rust_token_for_edition(
    rest: &str,
    edition_2021_plus: bool,
) -> Result<Option<(RustToken<'_>, &str)>, String> {
    let rest = skip_rust_ws_and_comments(rest);
    if rest.is_empty() {
        return Ok(None);
    }
    if let Some(after_raw) = strip_rust_raw_string_for_edition(rest, edition_2021_plus) {
        return Ok(Some((
            RustToken::Literal,
            consume_rust_literal_suffix(after_raw)?,
        )));
    }
    if let Some(after_str) = strip_rust_quoted_string_for_edition(rest, edition_2021_plus) {
        return Ok(Some((
            RustToken::Literal,
            consume_rust_literal_suffix(after_str)?,
        )));
    }
    if let Some(after_char) = strip_rust_char_literal(rest) {
        return Ok(Some((
            RustToken::Literal,
            consume_rust_literal_suffix(after_char)?,
        )));
    }
    if let Some(after_lifetime) = strip_rust_lifetime_for_edition(rest, edition_2021_plus)? {
        return Ok(Some((RustToken::Lifetime, after_lifetime)));
    }
    if let Some(after_num) = strip_rust_numeric_literal(rest) {
        return Ok(Some((
            RustToken::Literal,
            consume_rust_literal_suffix(after_num)?,
        )));
    }
    if let Some((text, raw, after_ident)) = parse_rust_ident(rest) {
        if after_ident
            .as_bytes()
            .first()
            .is_some_and(|b| !b.is_ascii())
        {
            return Err("uninspected-non-ascii-rust-token".to_owned());
        }
        return Ok(Some((RustToken::Ident { text, raw }, after_ident)));
    }
    let mut chars = rest.chars();
    let Some(ch) = chars.next() else {
        return Ok(None);
    };
    if !ch.is_ascii() {
        return Err("uninspected-non-ascii-rust-token".to_owned());
    }
    Ok(Some((RustToken::Punct(ch), chars.as_str())))
}

fn is_rust_doc_line_comment(after_double_slash: &str) -> bool {
    let mut chars = after_double_slash.chars();
    match chars.next() {
        Some('!') => true,
        Some('/') => chars.next() != Some('/'),
        _ => false,
    }
}

fn is_rust_doc_block_comment(after_slash_star: &str) -> bool {
    let mut chars = after_slash_star.chars();
    match chars.next() {
        Some('!') => true,
        Some('*') => !matches!(chars.next(), Some('*' | '/')),
        _ => false,
    }
}

fn skip_rust_shebang_ws_and_non_doc_comments(mut rest: &str) -> &str {
    loop {
        rest = rest.trim_start_matches(is_rust_pattern_whitespace);
        if let Some(after_slashes) = rest.strip_prefix("//") {
            if is_rust_doc_line_comment(after_slashes) {
                return rest;
            }
            rest = after_slashes.split_once('\n').map_or("", |(_, tail)| tail);
            continue;
        }
        if let Some(after_open) = rest.strip_prefix("/*") {
            if is_rust_doc_block_comment(after_open) {
                return rest;
            }
            rest = strip_rust_block_comment(rest).unwrap_or("");
            continue;
        }
        return rest;
    }
}

pub(super) fn strip_rust_bom_and_shebang(source: &str) -> &str {
    let rest = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let Some(after_bang) = rest.strip_prefix("#!") else {
        return rest;
    };
    if skip_rust_shebang_ws_and_non_doc_comments(after_bang).starts_with('[') {
        return rest;
    }
    after_bang.split_once('\n').map_or("", |(_, tail)| tail)
}

pub(super) fn skip_balanced_rust_group(
    mut rest: &str,
    open: char,
    close: char,
) -> Result<&str, String> {
    let mut depth: usize = 1;
    while let Some((tok, next_rest)) = next_rust_token(rest)? {
        rest = next_rest;
        if tok == RustToken::Punct(open) {
            depth = depth.saturating_add(1);
        } else if tok == RustToken::Punct(close) {
            depth -= 1;
            if depth == 0 {
                return Ok(rest);
            }
        }
    }
    Err("invalid-contracts-custody-seal-definition".to_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::policy::custody_seal::{
        RestrictedIdentMode, validate_rust_source_custody_seal, validate_rust_source_with_mode,
    };
    use crate::policy::test_support::create_private_temp_dir;
    use crate::policy::unsafe_boundary::validate_rust_source_no_unsafe;

    struct CompilerParityCase {
        name: &'static str,
        source: &'static str,
        expected_error: Option<&'static str>,
    }

    const COMPILER_PARITY_CORPUS: &[CompilerParityCase] = &[
        // Benign Rust 2024 inputs accepted by both `rustc` and the scanner.
        CompilerParityCase {
            name: "plain_shebang",
            source: "#!/usr/bin/env rustc\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "shebang_unterminated_quote",
            source: "#!/usr/bin/env \"\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "shebang_block_comment_open",
            source: "#!/usr/bin/env /*\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "bom_plain_shebang",
            source: "\u{FEFF}#!/usr/bin/env \"\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "bom_inner_attr",
            source: "\u{FEFF}#![allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "comment_inner_attr",
            source: "#!/*c*/[allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "empty_block_comment_inner_attr",
            source: "#!/**/[allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "triple_star_block_comment_inner_attr",
            source: "#!/*** star */[allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "nested_block_comment_inner_attr",
            source: "#!/* outer /* inner */ */[allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "plain_line_comment_inner_attr",
            source: "#!// plain\n[allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "quad_slash_line_comment_inner_attr",
            source: "#!//// plain\n[allow(dead_code)]\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "outer_doc_block_shebang_with_quote",
            source: "#!/** doc */ \"\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "inner_doc_block_shebang_with_quote",
            source: "#!/*! doc */ \"\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "outer_doc_line_shebang_with_quote",
            source: "#!/// doc \"\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "inner_doc_line_shebang_with_quote",
            source: "#!//! doc \"\npub fn ok() {}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "precise_capture_with_mul",
            source: "pub fn f<'a, T: Copy>(x: &'a T) -> impl Copy + use<'a, T> {\n    let _ = 2 * 3;\n    *x\n}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "precise_capture_empty_with_mul",
            source: "pub fn g() -> impl Copy + use<> {\n    2 * 3\n}\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "nested_grouped_use",
            source: "use core::{fmt::{self, Display}, marker::PhantomData};\npub fn h(_: PhantomData<u8>, _: &dyn Display) { let _ = fmt::Error; }\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "raw_ident_use_and_pub_items",
            source: "pub struct S { pub r#use: u8, pub r#pub: u8 }\npub fn r#use(s: S) -> u8 { s.r#use * s.r#pub }\npub fn r#pub() -> u8 { r#use(S { r#use: 2, r#pub: 3 }) }\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "raw_ident_alias_and_lifetime",
            source: "mod m { pub fn helper() -> u8 { 1 } }\npub use m::helper as r#use;\npub fn r#as<'r#use>(x: &'r#use str) -> (&'r#use str, u8) { (x, r#use()) }\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "raw_ident_pub_before_private_super_glob",
            source: "mod inner { pub const X: u8 = 1; mod child { pub fn g() -> u8 { let r#pub = 2u8; use super::*; r#pub + X } } }\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "macro_repetition_and_crate_metavar",
            source: "pub fn helper(x: u8) -> u8 { x }\nmacro_rules! sum_all { ($($x:literal),*) => { { let mut acc = 0u8; $(acc = acc.wrapping_add($crate::helper($x));)* acc } }; }\npub fn run() -> u8 { sum_all!(1, 2, 3) }\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "macro_expr_and_expr_2021_metavar_allowed",
            source: "pub fn helper(x: u8) -> u8 { x }\nmacro_rules! sum_expr { ($($x:expr),*; $y:expr_2021) => { { let mut acc = $crate::helper($y); $(acc = acc.wrapping_add($crate::helper($x));)* acc } }; }\npub fn run() -> u8 { sum_expr!(1, 2; 3) }\n",
            expected_error: None,
        },
        CompilerParityCase {
            name: "macro_tt_metavar_rejected",
            source: "macro_rules! passthrough_tt { ($($t:tt)*) => { $($t)* }; }\npub fn run() -> u8 { passthrough_tt!(1 + 2) }\n",
            expected_error: Some("uninspected-custody-seal-macro-metavar"),
        },
        CompilerParityCase {
            name: "macro_item_metavar_rejected",
            source: "macro_rules! emit_item { ($i:item) => { $i }; }\nemit_item!(pub fn run() -> u8 { 1 });\n",
            expected_error: Some("uninspected-custody-seal-macro-metavar"),
        },
        // Compiler-accepted adversarial inputs rejected fail-closed by the custody-seal scanner.
        CompilerParityCase {
            name: "shebang_quote_smuggle",
            source: "#!/usr/bin/env \"\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "shebang_comment_smuggle",
            source: "#!/usr/bin/env /*\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "bom_shebang_quote_smuggle",
            source: "\u{FEFF}#!/usr/bin/env \"\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "outer_doc_block_shebang_block_comment_smuggle",
            source: "#!/** doc */[allow(dead_code)] /*\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n// */\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "inner_doc_block_shebang_block_comment_smuggle",
            source: "#!/*! doc */[allow(dead_code)] /*\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n// */\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "outer_doc_block_shebang_quote_smuggle",
            source: "#!/** doc */[allow(dead_code)] \"\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n// \"\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "outer_doc_line_shebang_smuggle",
            source: "#!/// doc\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "inner_doc_line_shebang_smuggle",
            source: "#!//! doc\nconst ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { ASSERTED_SEAL }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "precise_capture_followed_by_seal",
            source: "pub fn f<'a, T: Copy>(x: &'a T) -> impl Copy + use<'a, T> {\n    const ASSERTED_SEAL: u8 = 1;\n    let _ = ASSERTED_SEAL;\n    *x\n}\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "raw_ident_asserted_seal",
            source: "const ASSERTED_SEAL: u8 = 1;\npub fn leak() -> u8 { r#ASSERTED_SEAL }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        CompilerParityCase {
            name: "raw_ident_seal_fn",
            source: "fn seal_with_assertion() {}\npub fn leak() { r#seal_with_assertion(); }\n",
            expected_error: Some("unauthorized-custody-seal-source-usage"),
        },
        // Compiler-accepted raw-ident macro metavariables rejected fail-closed.
        CompilerParityCase {
            name: "raw_ident_fragment_specifier",
            source: "macro_rules! m { ($x:r#ident) => {}; }\n",
            expected_error: Some("uninspected-custody-seal-macro-metavar"),
        },
        CompilerParityCase {
            name: "raw_ident_metavar_invocation",
            source: "macro_rules! m { ($r#x:ident) => { $r#x!(); }; }\n",
            expected_error: Some("uninspected-custody-seal-macro-metavar"),
        },
        // Compiler-accepted non-ASCII identifier inputs rejected fail-closed under pure-ASCII rule.
        CompilerParityCase {
            name: "unicode_combining_mark_include_use_pub_and_seal",
            source: "pub fn include\u{0301}() {}\npub fn use\u{0301}d() -> u8 { 2 * 3 }\npub const ASSERTED_SEAL\u{0301}: u8 = 1;\npub fn pub\u{0301}() {}\npub fn \u{16EA0}_ok\u{10D40}() {}\n",
            expected_error: Some("uninspected-non-ascii-rust-token"),
        },
        CompilerParityCase {
            name: "unicode_combining_mark_before_seal_ident",
            source: "pub const a\u{0301}ASSERTED_SEAL: u8 = 1;\n",
            expected_error: Some("uninspected-non-ascii-rust-token"),
        },
    ];

    #[test]
    fn custody_seal_scanner_matches_rustc_bom_shebang_and_precise_capture_bounds()
    -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-custody-rustc-parity")?;
        let root = root_guard.path();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));

        let assert_rustc_accepts = |name: &str, src: &str| -> Result<(), String> {
            let src_path = root.join(format!("{name}.rs"));
            fs::write(&src_path, src).map_err(|e| e.to_string())?;
            let output = std::process::Command::new(&rustc)
                .arg("--edition=2024")
                .arg("--crate-type=lib")
                .arg("--emit=metadata")
                .arg("--crate-name")
                .arg(name)
                .arg("--out-dir")
                .arg(root)
                .arg(&src_path)
                .output()
                .map_err(|e| format!("failed to invoke rustc: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "rustc rejected {name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            Ok(())
        };

        for case in COMPILER_PARITY_CORPUS {
            assert_rustc_accepts(case.name, case.source)?;
            let expected = case
                .expected_error
                .map_or(Ok(()), |err| Err(err.to_owned()));
            assert_eq!(
                validate_rust_source_custody_seal(case.source),
                expected,
                "compiler-parity corpus case `{}` diverged from expected scanner result",
                case.name
            );
        }
        // `r#super` is not the `super` keyword, so glob imports reject it.
        assert_eq!(
            validate_rust_source_custody_seal("use r#super::*;"),
            Err("uninspected-custody-seal-glob-import".to_owned()),
            "non-keyword raw super glob must fail closed"
        );

        // Only non-raw `$crate::` path prefix is exempt from fragment-specifier validation.
        for bad_dollar_colon in [
            "macro_rules! m { ($crate:ident) => {}; }\n",
            "macro_rules! m { ($r#crate::foo) => {}; }\n",
            "macro_rules! m { ($x::foo) => {}; }\n",
        ] {
            assert_eq!(
                validate_rust_source_custody_seal(bad_dollar_colon),
                Err("uninspected-custody-seal-macro-metavar".to_owned()),
                "non-`$crate::` dollar-colon sequence must fail closed: {bad_dollar_colon}"
            );
        }

        // Single-line shebang with no newline is empty after stripping.
        assert_eq!(
            validate_rust_source_custody_seal("#!/usr/bin/env rustc"),
            Ok(())
        );
        // Direct doc-vs-non-doc comment parity checks for `strip_rust_bom_and_shebang`.
        for (doc_shebang, expected_tail) in [
            ("#!/// doc\n[x]", "[x]"),
            ("#!///\n[x]", "[x]"),
            ("#!//! doc\n[x]", "[x]"),
            ("#!/** doc */[x]\npub fn ok() {}", "pub fn ok() {}"),
            ("#!/**\n[x]", "[x]"),
            ("#!/*! doc */[x]\npub fn ok() {}", "pub fn ok() {}"),
            ("#!/* unterminated\npub fn ok() {}", "pub fn ok() {}"),
        ] {
            assert_eq!(
                strip_rust_bom_and_shebang(doc_shebang),
                expected_tail,
                "doc-comment or unterminated-comment shebang must be stripped: {doc_shebang:?}"
            );
        }
        for non_doc_attr in [
            "#!/**/[allow(dead_code)]",
            "#!/*** star */[allow(dead_code)]",
            "#!//// plain\n[allow(dead_code)]",
            "#!// plain\n[allow(dead_code)]",
        ] {
            assert_eq!(
                strip_rust_bom_and_shebang(non_doc_attr),
                non_doc_attr,
                "non-doc comment inner attribute must be preserved: {non_doc_attr:?}"
            );
        }

        // Shebang/BOM + include! and inner/outer #[path = "../evil.rs"] regressions.
        assert_eq!(
            validate_rust_source_custody_seal("#!/usr/bin/env \"\ninclude!(\"x.rs\");\n"),
            Err("uninspected-custody-seal-include-macro".to_owned())
        );
        for bad_attr_src in [
            "#!/usr/bin/env rustc\n#![path = \"../evil.rs\"]\n",
            "\u{FEFF}#![path = \"../evil.rs\"]\n",
            "#!/*c*/[path = \"../evil.rs\"]\n",
            "#!/**/[path = \"../evil.rs\"]\n",
            "#!/*** star */[path = \"../evil.rs\"]\n",
            "#!//// plain\n[path = \"../evil.rs\"]\n",
            "#!// plain\n[path = \"../evil.rs\"]\n",
            "pub fn f<'a>() -> impl Copy + use<'a> { 1 }\n#[path = \"../evil.rs\"]\nmod evil;\n",
        ] {
            assert_eq!(
                validate_rust_source_custody_seal(bad_attr_src),
                Err("uninspected-custody-seal-path-attribute".to_owned()),
                "path attribute must fail closed: {bad_attr_src:?}"
            );
        }

        // Precise-capture restricted identifiers and malformed use/precise-capture syntax.
        assert_eq!(
            validate_rust_source_custody_seal("pub fn f() -> impl Copy + use<ASSERTED_SEAL> { 1 }"),
            Err("unauthorized-custody-seal-source-usage".to_owned())
        );
        assert_eq!(
            validate_rust_source_custody_seal("pub fn f() -> impl Copy + use<include> { 1 }"),
            Err("uninspected-custody-seal-include-macro".to_owned())
        );
        for bad_use_syntax in [
            "pub fn f() -> impl Copy + use<#[path = \"../evil.rs\"]> { 1 }",
            "pub fn f() -> impl Copy + use<'a",
            "pub use<T>;",
            "use foo #[path = \"../evil.rs\"] ;",
            "use foo::bar::#[path = \"../evil.rs\"] baz;",
            "use super:foo;",
            "use foo::bar",
            "use core::*\n",
            "use foo::{bar;",
            "use foo::};",
            "use foo, bar;",
        ] {
            assert_eq!(
                validate_rust_source_custody_seal(bad_use_syntax),
                Err("uninspected-custody-seal-use-syntax".to_owned()),
                "malformed use / precise-capture syntax must fail closed: {bad_use_syntax:?}"
            );
        }
        assert_eq!(
            validate_rust_source_custody_seal("use $super::*;"),
            Err("uninspected-custody-seal-macro-metavar".to_owned()),
            "non-`$crate::` metavariable in use path must fail closed"
        );
        for bad_glob in ["use $crate::*;", "use super::*::a;", "use super::{a, *};"] {
            assert_eq!(
                validate_rust_source_custody_seal(bad_glob),
                Err("uninspected-custody-seal-glob-import".to_owned()),
                "non-local glob must fail closed: {bad_glob:?}"
            );
        }

        // Parser-state invariant: no preceding valid token state may cause subsequent
        // `#[path = ...]`, `#![path = ...]`, or `#[cfg_attr(..., path = ...)]` inspection to be skipped.
        for prefix in [
            "",
            "\u{FEFF}",
            "#!/usr/bin/env rustc\n",
            "pub ",
            "pub(crate) ",
            "use core::fmt;\n",
            "use super::*;\n",
            "pub fn f<'a, T>(x: &'a T) -> impl Copy + use<'a, T> { let _ = 2 * 3; *x }\n",
            "let _ = r#\"raw\"#;\n",
            "/* nested /* comment */ */\n",
        ] {
            for attr in [
                "#[path = \"../evil.rs\"] mod m;",
                "#![path = \"../evil.rs\"]",
                "#[cfg_attr(all(), path = \"../evil.rs\")] mod m;",
            ] {
                let combined = format!("{prefix}{attr}");
                assert_eq!(
                    validate_rust_source_custody_seal(&combined),
                    Err("uninspected-custody-seal-path-attribute".to_owned()),
                    "attribute validation must not be skipped for: {combined:?}"
                );
            }
        }

        // Compiler parity for Edition 2018 vs Edition 2021+ prefix tokenization:
        // Under Edition 2018, `c"..."` and `cr"..."` split into an identifier token (`c` / `cr`)
        // followed by a string literal, whereas Edition 2021+ parses them as single C-string
        // literal tokens (the exact grammar implemented by our lexical scanner).
        let edition_2018_prefix_macro = "\
macro_rules! eat_c { (c $s:literal) => {}; }\n\
macro_rules! eat_cr { (cr $s:literal) => {}; }\n\
eat_c!(c\"ok\");\n\
eat_cr!(cr\"ok\");\n\
pub fn ok() {}\n";
        let ed2018_macro_src = root.join("edition_2018_prefix_macro.rs");
        fs::write(&ed2018_macro_src, edition_2018_prefix_macro).map_err(|e| e.to_string())?;
        let ed2018_macro_status = std::process::Command::new(&rustc)
            .args([
                "--crate-type=lib",
                "--edition=2018",
                "--emit=metadata",
                "-o",
            ])
            .arg(root.join("edition_2018_prefix_macro.rmeta"))
            .arg(&ed2018_macro_src)
            .status()
            .map_err(|e| e.to_string())?;
        assert!(
            ed2018_macro_status.success(),
            "Edition 2018 must split c\"...\" / cr\"...\" into ident + literal"
        );
        for modern_edition in ["2021", "2024"] {
            let modern_status = std::process::Command::new(&rustc)
                .args([
                    "--crate-type=lib",
                    &format!("--edition={modern_edition}"),
                    "--emit=metadata",
                    "-o",
                ])
                .arg(root.join(format!("edition_{modern_edition}_prefix_macro.rmeta")))
                .arg(&ed2018_macro_src)
                .output()
                .map_err(|e| e.to_string())?;
            assert!(
                !modern_status.status.success(),
                "Edition {modern_edition} must reject Edition 2018 c\"...\" macro splitting"
            );
        }

        let modern_cstr_src = root.join("modern_cstr_literals.rs");
        let modern_cstr_code = "\
pub const C1: &core::ffi::CStr = c\"ASSERTED_SEAL\";\n\
pub const C2: &core::ffi::CStr = cr\"ASSERTED_SEAL\";\n\
pub const C3: &core::ffi::CStr = cr#\"ASSERTED_SEAL\"#;\n";
        fs::write(&modern_cstr_src, modern_cstr_code).map_err(|e| e.to_string())?;
        assert_eq!(validate_rust_source_custody_seal(modern_cstr_code), Ok(()));
        let ed2018_cstr_out = std::process::Command::new(&rustc)
            .args([
                "--crate-type=lib",
                "--edition=2018",
                "--emit=metadata",
                "-o",
            ])
            .arg(root.join("modern_cstr_2018.rmeta"))
            .arg(&modern_cstr_src)
            .output()
            .map_err(|e| e.to_string())?;
        assert!(
            !ed2018_cstr_out.status.success(),
            "Edition 2018 must reject C-string literals accepted by Edition 2021+"
        );
        for modern_edition in ["2021", "2024"] {
            let modern_cstr_status = std::process::Command::new(&rustc)
                .args([
                    "--crate-type=lib",
                    &format!("--edition={modern_edition}"),
                    "--emit=metadata",
                    "-o",
                ])
                .arg(root.join(format!("modern_cstr_{modern_edition}.rmeta")))
                .arg(&modern_cstr_src)
                .status()
                .map_err(|e| e.to_string())?;
            assert!(
                modern_cstr_status.success(),
                "Edition {modern_edition} must accept C-string literals"
            );
        }

        Ok(())
    }
    #[test]
    fn rust_numeric_and_literal_suffix_tokenization_matches_rustc() -> Result<(), String> {
        let tokenize = |src: &str| -> Result<Vec<(u8, String)>, String> {
            let mut rest = src;
            let mut out = Vec::new();
            while let Some((tok, next)) = next_rust_token(rest)? {
                let entry = match tok {
                    RustToken::Ident { text, raw } => (u8::from(raw), text.to_owned()),
                    RustToken::Literal => (2, String::new()),
                    RustToken::Punct(ch) => (3, ch.to_string()),
                    RustToken::Lifetime => (4, String::new()),
                };
                out.push(entry);
                rest = next;
            }
            Ok(out)
        };

        // Numeric literal forms and suffixes matching rustc_lexer.
        for (src, expected) in [
            ("0", vec![(2, String::new())]),
            ("42_000u64", vec![(2, String::new())]),
            ("0b10_1u8", vec![(2, String::new())]),
            ("0b2r", vec![(2, String::new())]),
            ("0br", vec![(2, String::new())]),
            ("0o77_1usize", vec![(2, String::new())]),
            ("0o9r", vec![(2, String::new())]),
            ("0or", vec![(2, String::new())]),
            ("0xDEAD_beef", vec![(2, String::new())]),
            ("0x1r", vec![(2, String::new())]),
            ("0xr", vec![(2, String::new())]),
            ("1.0", vec![(2, String::new())]),
            ("1.", vec![(2, String::new())]),
            ("1.2_3e+4_5f64", vec![(2, String::new())]),
            ("1.2e-3", vec![(2, String::new())]),
            ("1e5", vec![(2, String::new())]),
            ("1E+2", vec![(2, String::new())]),
            ("1e_r", vec![(2, String::new())]),
            ("0er", vec![(2, String::new())]),
            // `.` followed by `.` or an identifier start is NOT a fractional part.
            (
                "0..1",
                vec![
                    (2, String::new()),
                    (3, ".".to_owned()),
                    (3, ".".to_owned()),
                    (2, String::new()),
                ],
            ),
            (
                "0.foo",
                vec![
                    (2, String::new()),
                    (3, ".".to_owned()),
                    (0, "foo".to_owned()),
                ],
            ),
            (
                "0.r#\"ok\"#",
                vec![(2, String::new()), (3, ".".to_owned()), (2, String::new())],
            ),
            // Numeric and string/char suffixes consume trailing `r`/`br`/`cr` as part of the
            // first literal rather than starting a raw string on `#`.
            (
                "0r#\"x\"#",
                vec![
                    (2, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "1br#\"x\"#",
                vec![
                    (2, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "0cr#\"x\"#",
                vec![
                    (2, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "'a'r#\"x\"#",
                vec![
                    (2, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "\"a\"r#\"x\"#",
                vec![
                    (2, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "r#\"a\"#r#\"x\"#",
                vec![
                    (2, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
        ] {
            assert_eq!(
                tokenize(src)?,
                expected,
                "tokenization mismatch for `{src}`"
            );
        }

        // Non-ASCII bytes immediately after a literal, dot, or suffix fail closed.
        for bad in ["0é", "0abcé", "0.é", "\"a\"é", "'a'é", "r#\"a\"#é"] {
            assert_eq!(
                tokenize(bad),
                Err("uninspected-non-ascii-rust-token".to_owned()),
                "non-ASCII literal boundary must fail closed: `{bad}`"
            );
        }

        // Smuggling restricted tokens behind `0r#"..."#` / `1br#"..."#` / `0cr#"..."#` and
        // suffixed float/hex/bin/oct/char/string/raw-string literals must be caught by both
        // custody-seal and unsafe-boundary source scanners.
        for prefix in [
            "0r",
            "1br",
            "0cr",
            "0x1r",
            "0b1r",
            "0o7r",
            "1.0r",
            "1e+2br",
            "'a'r",
            "b'a'r",
            "\"a\"r",
            "b\"a\"r",
            "c\"a\"r",
            "r#\"a\"#r",
        ] {
            let seal_smuggle = format!(
                "fn f() {{ m!({prefix}#\"\"); let _ = AssertedCustodySeal::ASSERTED_SEAL; m!(\"\"#); }}\n"
            );
            assert_eq!(
                validate_rust_source_with_mode(
                    &seal_smuggle,
                    None,
                    None,
                    RestrictedIdentMode::ForbidCustodySealAndInclude
                ),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "custody-seal smuggle via `{prefix}` must be rejected"
            );

            let unsafe_smuggle =
                format!("fn f() {{ m!({prefix}#\"\"); unsafe {{}} m!(\"\"#); }}\n");
            assert_eq!(
                validate_rust_source_no_unsafe(&unsafe_smuggle),
                Err("unauthorized-unsafe-code".to_owned()),
                "unsafe smuggle via `{prefix}` must be rejected"
            );
        }

        // Lifetime, raw-lifetime, label, and tightened character-literal escape tokenization.
        for (src, expected) in [
            ("'a", vec![(4, String::new())]),
            ("'_", vec![(4, String::new())]),
            ("'r#async", vec![(4, String::new())]),
            (
                "'r#b\"a\\\"\"",
                vec![(4, String::new()), (2, String::new())],
            ),
            ("'b\"a\\\"\"", vec![(4, String::new()), (2, String::new())]),
            ("'c\"a\\\"\"", vec![(4, String::new()), (2, String::new())]),
            ("'r\"a\\\"\"", vec![(4, String::new()), (2, String::new())]),
            ("'br\"a\\\"\"", vec![(4, String::new()), (2, String::new())]),
            ("'cr\"a\\\"\"", vec![(4, String::new()), (2, String::new())]),
            ("'_\"a\\\"\"", vec![(4, String::new()), (2, String::new())]),
            (
                "'r#\"x\"#",
                vec![
                    (4, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "'br#\"x\"#",
                vec![
                    (4, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            (
                "'cr#\"x\"#",
                vec![
                    (4, String::new()),
                    (3, "#".to_owned()),
                    (2, String::new()),
                    (3, "#".to_owned()),
                ],
            ),
            ("'\\u{00_41}'", vec![(2, String::new())]),
            ("'\\x41'", vec![(2, String::new())]),
            ("b'\\x7f'", vec![(2, String::new())]),
            ("'\\''", vec![(2, String::new())]),
            ("'\\\\'", vec![(2, String::new())]),
            ("'\\n'", vec![(2, String::new())]),
            ("'é'", vec![(2, String::new())]),
            // Bare apostrophe, empty char literal, raw control chars in char literals, and
            // malformed/unclosed escapes must NOT consume across lines or swallow tokens.
            ("'", vec![(3, "'".to_owned())]),
            ("'1", vec![(3, "'".to_owned()), (2, String::new())]),
            ("''", vec![(3, "'".to_owned()), (3, "'".to_owned())]),
            ("'\n'", vec![(3, "'".to_owned()), (3, "'".to_owned())]),
            ("'\r'", vec![(3, "'".to_owned()), (3, "'".to_owned())]),
            ("'\t'", vec![(3, "'".to_owned()), (3, "'".to_owned())]),
            (
                "'\\\n'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
            (
                "'\\\r'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
            (
                "'\\u{}'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (0, "u".to_owned()),
                    (3, "{".to_owned()),
                    (3, "}".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
            (
                "'\\u{_41}'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (0, "u".to_owned()),
                    (3, "{".to_owned()),
                    (0, "_41".to_owned()),
                    (3, "}".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
            (
                "'\\x4'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (0, "x4".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
            (
                "'\\xZ4'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (0, "xZ4".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
            (
                "'\\x4Z'",
                vec![
                    (3, "'".to_owned()),
                    (3, "\\".to_owned()),
                    (0, "x4Z".to_owned()),
                    (3, "'".to_owned()),
                ],
            ),
        ] {
            assert_eq!(
                tokenize(src)?,
                expected,
                "lifetime/char tokenization mismatch for `{src}`"
            );
        }

        // Unclosed char-escape before a newline must never swallow following restricted tokens.
        for unclosed in [
            "fn f() { let _ = '\\a\nlet _ = ASSERTED_SEAL;\nlet _ = '\n'; }",
            "fn f() { let _ = '\\x41\nlet _ = ASSERTED_SEAL;\nlet _ = '\n'; }",
            "fn f() { let _ = '\\u{41}\nlet _ = ASSERTED_SEAL;\nlet _ = '\n'; }",
        ] {
            assert_eq!(
                validate_rust_source_with_mode(
                    unclosed,
                    None,
                    None,
                    RestrictedIdentMode::ForbidCustodySealAndInclude
                ),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "unclosed char escape must not swallow restricted ident: `{unclosed}`"
            );
        }

        // Non-ASCII lifetime boundaries fail closed.
        for bad_lt in ["'é", "'aé", "'r#é", "'r#aé"] {
            assert_eq!(
                tokenize(bad_lt),
                Err("uninspected-non-ascii-rust-token".to_owned()),
                "non-ASCII lifetime must fail closed: `{bad_lt}`"
            );
        }

        // Bare apostrophe is no longer accepted inside `use<...>` precise-capture bounds.
        assert_eq!(
            validate_rust_source_custody_seal("pub fn f() -> impl Copy + use<'> { 1 }"),
            Err("uninspected-custody-seal-use-syntax".to_owned())
        );

        // Lifetime-prefixed quoted strings (`'r"a\""`, `'br"a\""`, `'cr"a\""`, `'r#r"a\""`,
        // `'r#b"a\""`, `'b"a\""`, `'c"a\""`, `'_"a\""`) must NOT be misparsed as raw/byte/c
        // strings that disable backslash escaping and swallow subsequent restricted tokens.
        for lifetime in [
            "'r", "'br", "'cr", "'r#r", "'r#br", "'r#cr", "'r#b", "'b", "'c", "'_",
        ] {
            let seal_smuggle = format!(
                "pub fn f() {{\n\
                     m!({lifetime}\"a\\\"\");\n\
                     let _ = ASSERTED_SEAL;\n\
                     m!(\"\\\"\");\n\
                 }}\n"
            );
            assert_eq!(
                validate_rust_source_with_mode(
                    &seal_smuggle,
                    None,
                    None,
                    RestrictedIdentMode::ForbidCustodySealAndInclude
                ),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "custody-seal smuggle after lifetime `{lifetime}` must be rejected"
            );

            let unsafe_smuggle = format!(
                "pub fn f() {{\n\
                     m!({lifetime}\"a\\\"\");\n\
                     unsafe {{}}\n\
                     m!(\"\\\"\");\n\
                 }}\n"
            );
            assert_eq!(
                validate_rust_source_no_unsafe(&unsafe_smuggle),
                Err("unauthorized-unsafe-code".to_owned()),
                "unsafe smuggle after lifetime `{lifetime}` must be rejected"
            );
        }

        Ok(())
    }

    #[test]
    fn rust_lifetime_literal_comment_matrix_matches_rustc() -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-rustc-token-matrix")?;
        let root = root_guard.path();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));

        let compile_crate = |name: &str, src: &str| -> Result<(), String> {
            let src_path = root.join(format!("{name}.rs"));
            fs::write(&src_path, src).map_err(|e| e.to_string())?;
            let output = std::process::Command::new(&rustc)
                .arg("--edition=2024")
                .arg("--crate-type=lib")
                .arg("--emit=metadata")
                .arg("--crate-name")
                .arg(name)
                .arg("--out-dir")
                .arg(root)
                .arg(&src_path)
                .output()
                .map_err(|e| format!("failed to invoke rustc: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "rustc rejected generated matrix crate `{name}`:\n{}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            Ok(())
        };

        let lifetimes = [
            "'a", "'_", "'b", "'c", "'r", "'br", "'cr", "'r#b", "'r#r", "'r#async", "'r#use",
        ];
        let strings = ["\"a\\\"\"", "b\"a\\\"\"", "c\"a\\\"\"", "r#\"a\"\"#"];
        let chars = ["'a'", "b'a'", "'\\''", "'\\\\'", "'\\x41'", "'\\u{00_41}'"];
        let num_suffixes = ["0r", "1br", "0cr", "0x1r", "1.0r", "1e+2r"];
        let comments = ["", "/* c1 /* nested */ c2 */"];

        // 1. Positive compiler-backed matrix: macro_rules! proves exact rustc 2024 token-kind
        //    boundaries (`$l:lifetime $s:literal $i:ident`, `$c:literal $i:ident`, labels,
        //    nested comments, and numeric suffixes) and our scanners agree on every item.
        let macro_prelude = "macro_rules! check_lt_lit {\n\
                 ($l:lifetime $s:literal $i:ident) => {};\n\
             }\n\
             macro_rules! check_lit_ident {\n\
                 ($c:literal $i:ident) => {};\n\
             }\n\
             macro_rules! swallow {\n\
                 ($($t:tt)*) => {};\n\
             }\n";
        let mut benign_body = String::from(
            "pub fn labels() -> u8 {\n\
                 let mut x = 0u8;\n\
                 'lbl: loop { x += 1; break 'lbl; }\n\
                 'r#match: loop { x += 1; break 'r#match; }\n\
                 x\n\
             }\n",
        );
        for (idx, lt) in lifetimes.into_iter().enumerate() {
            for comment in comments {
                // Lifetime immediately followed by plain quoted string with escaped quote
                // (no space when comment is empty) must lex as ($l:lifetime $s:literal $i:ident).
                let call = format!("check_lt_lit!({lt}{comment}\"a\\\"\" ok_ident);\n");
                benign_body.push_str(&call);
                // Check our tokenizer agrees: Lifetime, Literal, Ident("ok_ident") inside parens.
                let snippet = format!("{lt}{comment}\"a\\\"\" ok_ident");
                let mut rest = snippet.as_str();
                let mut kinds = Vec::new();
                while let Some((tok, next)) = next_rust_token(rest)? {
                    kinds.push(tok);
                    rest = next;
                }
                assert_eq!(
                    kinds,
                    vec![
                        RustToken::Lifetime,
                        RustToken::Literal,
                        RustToken::Ident {
                            text: "ok_ident",
                            raw: false,
                        },
                    ],
                    "scanner token boundary disagreed with rustc for `{snippet}`"
                );
                // With separator comment or space before every string/raw-string kind.
                let sep = if comment.is_empty() { " " } else { comment };
                for s in strings {
                    benign_body.push_str(&format!("check_lt_lit!({lt}{sep}{s} ok_ident);\n"));
                }
            }
            // Also verify compiler-accepted adversarial visibility for each lifetime directly
            // abutting `"a\""` followed by live restricted code.
            let adv_seal_body = format!(
                "const ASSERTED_SEAL: u8 = 1;\n\
                 pub fn probe_{idx}() -> u8 {{\n\
                     swallow!({lt}\"a\\\"\");\n\
                     let v = ASSERTED_SEAL;\n\
                     swallow!(\"\\\"\");\n\
                     v\n\
                 }}\n"
            );
            let adv_seal_crate =
                format!("macro_rules! swallow {{ ($($t:tt)*) => {{}}; }}\n{adv_seal_body}");
            let adv_unsafe_body = format!(
                "pub fn probe_u_{idx}() {{\n\
                     swallow!({lt}\"a\\\"\");\n\
                     #[allow(unused_unsafe)] unsafe {{}}\n\
                     swallow!(\"\\\"\");\n\
                 }}\n"
            );
            let adv_unsafe_crate =
                format!("macro_rules! swallow {{ ($($t:tt)*) => {{}}; }}\n{adv_unsafe_body}");
            // Spot-check compiler acceptance on the representative raw-string-prefix lifetimes.
            if matches!(lt, "'r" | "'br" | "'cr" | "'r#r" | "'r#b" | "'_") {
                compile_crate(&format!("adv_seal_{idx}"), &adv_seal_crate)?;
                compile_crate(&format!("adv_unsafe_{idx}"), &adv_unsafe_crate)?;
            }
            assert_eq!(
                validate_rust_source_custody_seal(&adv_seal_body),
                Err("unauthorized-custody-seal-source-usage".to_owned()),
                "generated lifetime `{lt}` custody-seal probe must fail closed"
            );
            assert_eq!(
                validate_rust_source_no_unsafe(&adv_unsafe_body),
                Err("unauthorized-unsafe-code".to_owned()),
                "generated lifetime `{lt}` unsafe probe must fail closed"
            );
        }
        for ch in chars {
            for comment in comments {
                benign_body.push_str(&format!("check_lit_ident!({ch}{comment} ok_ident);\n"));
                let snippet = format!("{ch}{comment} ok_ident");
                let mut rest = snippet.as_str();
                let mut kinds = Vec::new();
                while let Some((tok, next)) = next_rust_token(rest)? {
                    kinds.push(tok);
                    rest = next;
                }
                assert_eq!(
                    kinds,
                    vec![
                        RustToken::Literal,
                        RustToken::Ident {
                            text: "ok_ident",
                            raw: false,
                        },
                    ],
                    "char literal boundary disagreed with rustc for `{snippet}`"
                );
            }
        }
        for num in num_suffixes {
            for comment in comments {
                benign_body.push_str(&format!("swallow!({num}{comment}\"a\\\"\");\n"));
                let snippet = format!("{num}{comment}\"a\\\"\" ok_ident");
                let mut rest = snippet.as_str();
                let mut kinds = Vec::new();
                while let Some((tok, next)) = next_rust_token(rest)? {
                    kinds.push(tok);
                    rest = next;
                }
                assert_eq!(
                    kinds,
                    vec![
                        RustToken::Literal,
                        RustToken::Literal,
                        RustToken::Ident {
                            text: "ok_ident",
                            raw: false,
                        },
                    ],
                    "numeric suffix boundary disagreed with rustc for `{snippet}`"
                );
            }
        }

        let benign_crate = format!("{macro_prelude}{benign_body}");
        compile_crate("benign_token_matrix", &benign_crate)?;
        assert_eq!(
            validate_rust_source_custody_seal(&benign_body),
            Ok(()),
            "benign compiler-accepted token matrix must pass custody-seal scanner"
        );
        assert_eq!(
            validate_rust_source_no_unsafe(&benign_crate),
            Ok(()),
            "benign compiler-accepted token matrix must pass unsafe scanner"
        );

        Ok(())
    }

    #[test]
    fn generated_differential_unsupported_syntax_fails_closed() -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-rustc-unsupported-diff")?;
        let root = root_guard.path();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));

        let rustc_accepts = |name: &str, src: &str| -> Result<bool, String> {
            let src_path = root.join(format!("{name}.rs"));
            fs::write(&src_path, src).map_err(|e| e.to_string())?;
            let output = std::process::Command::new(&rustc)
                .arg("--edition=2024")
                .arg("--crate-type=lib")
                .arg("--emit=metadata")
                .arg("--crate-name")
                .arg(name)
                .arg("--out-dir")
                .arg(root)
                .arg(&src_path)
                .output()
                .map_err(|e| format!("failed to invoke rustc: {e}"))?;
            Ok(output.status.success())
        };

        // 1. Generated non-ASCII token matrix across identifiers, lifetimes, literal suffixes,
        //    and inter-token whitespace/control characters: both custody-seal and unsafe scanners
        //    must fail closed regardless of whether rustc 2024 accepts or rejects the codepoint.
        let unicode_probes: [(&str, u32, bool); 6] = [
            ("alpha", 0x03B1, true),
            ("acute", 0x0301, true),
            ("eacute", 0x00E9, true),
            ("nbsp", 0x00A0, false),
            ("zwsp", 0x200B, false),
            ("rlo", 0x202E, false),
        ];
        for (label, codepoint, valid_in_ident) in unicode_probes {
            let ch = char::from_u32(codepoint)
                .ok_or_else(|| format!("invalid test scalar {codepoint:#x}"))?;
            let ident_src = format!("pub fn f{ch}() {{}}\n");
            assert_eq!(
                rustc_accepts(&format!("diff_ident_{label}"), &ident_src)?,
                valid_in_ident,
                "rustc 2024 differential expectation for identifier `{label}`"
            );
            let lifetime_src = format!("pub fn g<'a{ch}>(x: &'a{ch} str) -> &'a{ch} str {{ x }}\n");
            let raw_lifetime_src =
                format!("pub fn h<'r#a{ch}>(x: &'r#a{ch} str) -> &'r#a{ch} str {{ x }}\n");
            let suffix_forms = [
                format!("pub const S: &str = \"x\"{ch};\n"),
                format!("pub const N: u8 = 0{ch};\n"),
                format!("pub const C: char = 'a'{ch};\n"),
                format!("pub const R: &str = r#\"x\"#{ch};\n"),
                format!("pub{ch}fn sep() {{}}\n"),
            ];
            for (kind, src) in [
                ("ident", ident_src),
                ("lifetime", lifetime_src),
                ("raw_lifetime", raw_lifetime_src),
            ]
            .into_iter()
            .chain(suffix_forms.into_iter().enumerate().map(|(i, s)| {
                let tag = match i {
                    0 => "str_suffix",
                    1 => "num_suffix",
                    2 => "char_suffix",
                    3 => "raw_str_suffix",
                    _ => "between_tokens",
                };
                (tag, s)
            })) {
                assert_eq!(
                    validate_rust_source_custody_seal(&src),
                    Err("uninspected-non-ascii-rust-token".to_owned()),
                    "custody-seal scanner must fail closed on non-ASCII `{label}` ({kind})"
                );
                assert_eq!(
                    validate_rust_source_no_unsafe(&src),
                    Err("uninspected-non-ascii-rust-token".to_owned()),
                    "unsafe scanner must fail closed on non-ASCII `{label}` ({kind})"
                );
            }
        }

        // 2. Generated raw-ident macro metavariables & fragment specifiers across fragment kinds.
        let fragment_kinds = ["ident", "path", "tt", "item", "expr"];
        for frag in fragment_kinds {
            let raw_frag_src = format!("macro_rules! m_{frag} {{ ($x:r#{frag}) => {{}}; }}\n");
            assert!(
                rustc_accepts(&format!("diff_raw_frag_{frag}"), &raw_frag_src)?,
                "rustc 2024 must accept raw-ident fragment specifier `r#{frag}`"
            );
            assert_eq!(
                validate_rust_source_custody_seal(&raw_frag_src),
                Err("uninspected-custody-seal-macro-metavar".to_owned()),
                "custody-seal scanner must fail closed on raw fragment specifier `r#{frag}`"
            );

            let raw_var_src =
                format!("macro_rules! inv_{frag} {{ ($r#x:{frag}) => {{ $r#x!(); }}; }}\n");
            assert_eq!(
                validate_rust_source_custody_seal(&raw_var_src),
                Err("uninspected-custody-seal-macro-metavar".to_owned()),
                "custody-seal scanner must fail closed on raw metavar invocation for `{frag}`"
            );
        }

        // 3. Generated unsupported `use` / glob / reserved-prefix constructs: compiler-accepted
        //    unsupported imports fail closed directly, and compiler-rejected reserved/malformed
        //    prefixes never mask trailing restricted tokens in either scanner.
        let compiler_accepted_unsupported = [
            (
                "nested_super_glob",
                "mod parent { pub const A: u8 = 1; pub const B: u8 = 2; mod child { use super::{A, *}; pub fn f() -> u8 { A + B } } }\n",
                "uninspected-custody-seal-glob-import",
            ),
            (
                "outer_glob_import",
                "mod target { pub const X: u8 = 1; }\nuse target::*;\npub fn f() -> u8 { X }\n",
                "uninspected-custody-seal-glob-import",
            ),
            (
                "pub_super_glob_reexport",
                "mod parent { pub const X: u8 = 1; pub mod child { pub use super::*; } }\n",
                "uninspected-custody-seal-glob-import",
            ),
        ];
        for (name, src, expected_err) in compiler_accepted_unsupported {
            assert!(
                rustc_accepts(name, src)?,
                "rustc 2024 must accept unsupported-import fixture `{name}`"
            );
            assert_eq!(
                validate_rust_source_custody_seal(src),
                Err(expected_err.to_owned()),
                "custody-seal scanner must fail closed on `{name}`"
            );
        }

        let reserved_or_malformed_prefixes = [
            ("guarded_str", "#\"a\\\"\"#"),
            ("ident_guarded_str", "foo#\"a\\\"\"#"),
            ("reserved_kw_prefix", "k#ident"),
            ("unclosed_use_capture", "use<'a"),
            ("bare_tick_capture", "use<'>"),
        ];
        for (name, prefix) in reserved_or_malformed_prefixes {
            let probe_src = format!("pub fn p() {{ m!({prefix}); }}\n");
            assert!(
                !rustc_accepts(&format!("diff_rejected_{name}"), &probe_src)?,
                "rustc 2024 must reject malformed/reserved prefix `{name}`"
            );
            let seal_smuggle = format!("pub fn p() {{ m!({prefix}); let _ = ASSERTED_SEAL; }}\n");
            assert!(
                validate_rust_source_custody_seal(&seal_smuggle).is_err(),
                "custody-seal scanner must fail closed on malformed/reserved prefix `{name}`"
            );
            let unsafe_smuggle = format!("pub fn p() {{ m!({prefix}); unsafe {{}} }}\n");
            assert_eq!(
                validate_rust_source_no_unsafe(&unsafe_smuggle),
                Err("unauthorized-unsafe-code".to_owned()),
                "unsafe scanner must still detect unsafe after malformed/reserved prefix `{name}`"
            );
        }

        Ok(())
    }

    #[test]
    fn edition_2018_lexer_does_not_treat_c_strings_or_raw_lifetimes_as_literals()
    -> Result<(), String> {
        fn collect<'a>(
            src: &'a str,
            edition_2021_plus: bool,
        ) -> Result<Vec<RustToken<'a>>, String> {
            let mut rest = src;
            let mut out = Vec::new();
            while let Some((tok, next)) = next_rust_token_for_edition(rest, edition_2021_plus)? {
                out.push(tok);
                rest = next;
            }
            Ok(out)
        }

        // In Edition 2018, `cr#"hello" #[macro_export] "#` is NOT a raw C-string literal; `rustc`
        // lexes `cr`, `#`, `"hello"`, `#`, `[`, `macro_export`, `]`, `"#`. In Edition 2021+ it is
        // one raw C-string literal.
        let raw_c = "cr#\"hello\" #[macro_export] \"#";
        let ed2021_raw_c = collect(raw_c, true)?;
        assert_eq!(ed2021_raw_c, vec![RustToken::Literal]);
        let ed2018_raw_c = collect(raw_c, false)?;
        assert!(
            ed2018_raw_c.contains(&RustToken::Ident {
                text: "macro_export",
                raw: false,
            }),
            "Edition 2018 must expose `macro_export` after `cr#`: {ed2018_raw_c:?}"
        );

        // In Edition 2018, `c"hello"` is ident `c` followed by string literal `"hello"`.
        assert_eq!(collect("c\"hello\"", true)?, vec![RustToken::Literal]);
        assert_eq!(
            collect("c\"hello\"", false)?,
            vec![
                RustToken::Ident {
                    text: "c",
                    raw: false,
                },
                RustToken::Literal,
            ]
        );

        // In Edition 2018, `'r#macro_export` is NOT a raw lifetime; `'r`, `#`, `macro_export`.
        assert_eq!(collect("'r#macro_export", true)?, vec![RustToken::Lifetime]);
        let ed2018_raw_lt = collect("'r#macro_export", false)?;
        assert_eq!(
            ed2018_raw_lt,
            vec![
                RustToken::Lifetime,
                RustToken::Punct('#'),
                RustToken::Ident {
                    text: "macro_export",
                    raw: false,
                },
            ]
        );

        // Byte raw strings (`br#"..."#`) and byte strings (`b"..."`) remain literals in 2018.
        assert_eq!(collect("br#\"ok\"#", false)?, vec![RustToken::Literal]);
        assert_eq!(collect("b\"ok\"", false)?, vec![RustToken::Literal]);
        assert_eq!(collect("'a", false)?, vec![RustToken::Lifetime]);

        Ok(())
    }
}

//! Repository `.cargo/config.toml` TOML parsing, allowlist validation, and nested-config checks.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use super::custody_seal::CUSTODY_SEAL_GATE_FEATURE;
use super::dependency_firewalls::ANCHOR_WITNESS_GATE_FEATURE;
use super::rust_lexer::{
    RustToken, next_rust_token, parse_plain_rust_string_literal, skip_rust_ws_and_comments,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CargoConfigValue {
    Str(String),
    Bool(bool),
    Array(Vec<Self>),
    Table,
    Other,
}

struct CargoTomlCursor<'a> {
    rest: &'a str,
}

fn decode_toml_hex_scalar(chars: &mut std::str::Chars<'_>, digits: usize) -> Result<char, String> {
    let mut code: u32 = 0;
    for _ in 0..digits {
        let digit = chars
            .next()
            .and_then(|ch| ch.to_digit(16))
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        code = code * 16 + digit;
    }
    char::from_u32(code).ok_or_else(|| "invalid-cargo-config-toml".to_owned())
}

fn decode_toml_basic_escape(
    chars: &mut std::str::Chars<'_>,
    out: &mut String,
) -> Result<(), String> {
    match chars.next() {
        Some('"') => out.push('"'),
        Some('\\') => out.push('\\'),
        Some('b') => out.push('\u{0008}'),
        Some('f') => out.push('\u{000C}'),
        Some('n') => out.push('\n'),
        Some('r') => out.push('\r'),
        Some('t') => out.push('\t'),
        Some('u') => out.push(decode_toml_hex_scalar(chars, 4)?),
        Some('U') => out.push(decode_toml_hex_scalar(chars, 8)?),
        _ => return Err("invalid-cargo-config-toml".to_owned()),
    }
    Ok(())
}

impl<'a> CargoTomlCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self { rest: input }
    }

    fn skip_inline_ws(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
            if let Some(after_hash) = self.rest.strip_prefix('#') {
                self.rest = after_hash.split_once('\n').map_or("", |(_, tail)| tail);
                continue;
            }
            return;
        }
    }

    fn expect_line_end(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        if self.rest.is_empty() {
            return Ok(());
        }
        if let Some(after_hash) = self.rest.strip_prefix('#') {
            self.rest = after_hash.split_once('\n').map_or("", |(_, tail)| tail);
            return Ok(());
        }
        if let Some(after_nl) = self.rest.strip_prefix('\n') {
            self.rest = after_nl;
            return Ok(());
        }
        if let Some(after_crlf) = self.rest.strip_prefix("\r\n") {
            self.rest = after_crlf;
            return Ok(());
        }
        Err("invalid-cargo-config-toml".to_owned())
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        if self.rest.starts_with("\"\"\"") {
            return Err("invalid-cargo-config-toml".to_owned());
        }
        let after_open = self
            .rest
            .strip_prefix('"')
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        let mut chars = after_open.chars();
        let mut out = String::new();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    self.rest = chars.as_str();
                    return Ok(out);
                }
                '\n' | '\r' => return Err("invalid-cargo-config-toml".to_owned()),
                '\\' => decode_toml_basic_escape(&mut chars, &mut out)?,
                other => out.push(other),
            }
        }
        Err("invalid-cargo-config-toml".to_owned())
    }

    fn parse_multiline_basic_string(&mut self) -> Result<String, String> {
        let after_open = self
            .rest
            .strip_prefix("\"\"\"")
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        let body = after_open
            .strip_prefix('\n')
            .or_else(|| after_open.strip_prefix("\r\n"))
            .unwrap_or(after_open);
        let mut chars = body.chars();
        let mut out = String::new();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    let mut quote_count: usize = 1;
                    let mut rem = chars.as_str();
                    while let Some(next_rem) = rem.strip_prefix('"') {
                        quote_count += 1;
                        rem = next_rem;
                    }
                    if quote_count >= 3 {
                        if quote_count > 5 {
                            return Err("invalid-cargo-config-toml".to_owned());
                        }
                        for _ in 0..(quote_count - 3) {
                            out.push('"');
                        }
                        self.rest = rem;
                        return Ok(out);
                    }
                    for _ in 0..quote_count {
                        out.push('"');
                    }
                    chars = rem.chars();
                }
                '\r' => {
                    if chars.next() != Some('\n') {
                        return Err("invalid-cargo-config-toml".to_owned());
                    }
                    out.push_str("\r\n");
                }
                '\\' => {
                    let after_bs = chars.as_str();
                    if matches!(
                        after_bs.as_bytes().first(),
                        Some(b' ' | b'\t' | b'\n' | b'\r')
                    ) {
                        let after_ws = after_bs.trim_start_matches([' ', '\t']);
                        let mut tail = after_ws
                            .strip_prefix('\n')
                            .or_else(|| after_ws.strip_prefix("\r\n"))
                            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
                        loop {
                            tail = tail.trim_start_matches([' ', '\t']);
                            if let Some(t) = tail
                                .strip_prefix('\n')
                                .or_else(|| tail.strip_prefix("\r\n"))
                            {
                                tail = t;
                            } else {
                                break;
                            }
                        }
                        chars = tail.chars();
                    } else {
                        decode_toml_basic_escape(&mut chars, &mut out)?;
                    }
                }
                other => out.push(other),
            }
        }
        Err("invalid-cargo-config-toml".to_owned())
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        if self.rest.starts_with("'''") {
            return Err("invalid-cargo-config-toml".to_owned());
        }
        let after_open = self
            .rest
            .strip_prefix('\'')
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        let Some(end) = after_open.find(['\'', '\n', '\r']) else {
            return Err("invalid-cargo-config-toml".to_owned());
        };
        if after_open.as_bytes()[end] != b'\'' {
            return Err("invalid-cargo-config-toml".to_owned());
        }
        self.rest = &after_open[end + 1..];
        Ok(after_open[..end].to_owned())
    }

    fn parse_multiline_literal_string(&mut self) -> Result<String, String> {
        let after_open = self
            .rest
            .strip_prefix("'''")
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        let body = after_open
            .strip_prefix('\n')
            .or_else(|| after_open.strip_prefix("\r\n"))
            .unwrap_or(after_open);
        let mut rem = body;
        let mut out = String::new();
        while !rem.is_empty() {
            if let Some(after_q) = rem.strip_prefix('\'') {
                let mut quote_count: usize = 1;
                let mut tail = after_q;
                while let Some(next_tail) = tail.strip_prefix('\'') {
                    quote_count += 1;
                    tail = next_tail;
                }
                if quote_count >= 3 {
                    if quote_count > 5 {
                        return Err("invalid-cargo-config-toml".to_owned());
                    }
                    for _ in 0..(quote_count - 3) {
                        out.push('\'');
                    }
                    self.rest = tail;
                    return Ok(out);
                }
                for _ in 0..quote_count {
                    out.push('\'');
                }
                rem = tail;
                continue;
            }
            if let Some(after_cr) = rem.strip_prefix('\r') {
                let Some(after_crlf) = after_cr.strip_prefix('\n') else {
                    return Err("invalid-cargo-config-toml".to_owned());
                };
                out.push_str("\r\n");
                rem = after_crlf;
                continue;
            }
            let Some(ch) = rem.chars().next() else {
                break;
            };
            out.push(ch);
            rem = &rem[ch.len_utf8()..];
        }
        Err("invalid-cargo-config-toml".to_owned())
    }

    fn parse_key_segment(&mut self) -> Result<String, String> {
        self.skip_inline_ws();
        if self.rest.starts_with('"') {
            return self.parse_basic_string();
        }
        if self.rest.starts_with('\'') {
            return self.parse_literal_string();
        }
        let end = self
            .rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if end == 0 {
            return Err("invalid-cargo-config-toml".to_owned());
        }
        let seg = self.rest[..end].to_owned();
        self.rest = &self.rest[end..];
        Ok(seg)
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, String> {
        let mut path = vec![self.parse_key_segment()?];
        loop {
            self.skip_inline_ws();
            if let Some(after_dot) = self.rest.strip_prefix('.') {
                self.rest = after_dot;
                path.push(self.parse_key_segment()?);
            } else {
                return Ok(path);
            }
        }
    }

    fn parse_value(&mut self) -> Result<CargoConfigValue, String> {
        if self.rest.starts_with("\"\"\"") {
            return Ok(CargoConfigValue::Str(self.parse_multiline_basic_string()?));
        }
        if self.rest.starts_with('"') {
            return Ok(CargoConfigValue::Str(self.parse_basic_string()?));
        }
        if self.rest.starts_with("'''") {
            return Ok(CargoConfigValue::Str(
                self.parse_multiline_literal_string()?,
            ));
        }
        if self.rest.starts_with('\'') {
            return Ok(CargoConfigValue::Str(self.parse_literal_string()?));
        }
        if let Some(after_open) = self.rest.strip_prefix('[') {
            self.rest = after_open;
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments();
                if let Some(after_close) = self.rest.strip_prefix(']') {
                    self.rest = after_close;
                    return Ok(CargoConfigValue::Array(items));
                }
                items.push(self.parse_value()?);
                self.skip_ws_and_comments();
                if let Some(after_comma) = self.rest.strip_prefix(',') {
                    self.rest = after_comma;
                } else if let Some(after_close) = self.rest.strip_prefix(']') {
                    self.rest = after_close;
                    return Ok(CargoConfigValue::Array(items));
                } else {
                    return Err("invalid-cargo-config-toml".to_owned());
                }
            }
        }
        if self.rest.starts_with('{') {
            let mut discarded = Vec::new();
            self.parse_inline_table(&[], &mut discarded)?;
            return Ok(CargoConfigValue::Other);
        }
        let end = self
            .rest
            .bytes()
            .take_while(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'#' | b'}'))
            .count();
        if end == 0 {
            return Err("invalid-cargo-config-toml".to_owned());
        }
        let raw = &self.rest[..end];
        self.rest = &self.rest[end..];
        match raw {
            "true" => Ok(CargoConfigValue::Bool(true)),
            "false" => Ok(CargoConfigValue::Bool(false)),
            _ => Ok(CargoConfigValue::Other),
        }
    }

    fn parse_inline_table(
        &mut self,
        prefix: &[String],
        out: &mut Vec<(Vec<String>, CargoConfigValue)>,
    ) -> Result<(), String> {
        let after_open = self
            .rest
            .strip_prefix('{')
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        self.rest = after_open;
        out.push((prefix.to_vec(), CargoConfigValue::Table));
        loop {
            self.skip_inline_ws();
            if let Some(after_close) = self.rest.strip_prefix('}') {
                self.rest = after_close;
                return Ok(());
            }
            let key = self.parse_dotted_key()?;
            self.skip_inline_ws();
            let after_eq = self
                .rest
                .strip_prefix('=')
                .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
            self.rest = after_eq;
            let mut child_path = prefix.to_vec();
            child_path.extend(key);
            self.parse_value_into(&child_path, out)?;
            self.skip_inline_ws();
            if let Some(after_comma) = self.rest.strip_prefix(',') {
                self.rest = after_comma;
            } else if let Some(after_close) = self.rest.strip_prefix('}') {
                self.rest = after_close;
                return Ok(());
            } else {
                return Err("invalid-cargo-config-toml".to_owned());
            }
        }
    }

    fn parse_value_into(
        &mut self,
        prefix: &[String],
        out: &mut Vec<(Vec<String>, CargoConfigValue)>,
    ) -> Result<(), String> {
        self.skip_inline_ws();
        if self.rest.starts_with('{') {
            return self.parse_inline_table(prefix, out);
        }
        let val = self.parse_value()?;
        out.push((prefix.to_vec(), val));
        Ok(())
    }
}

pub(super) fn parse_cargo_config_entries(
    toml_text: &str,
) -> Result<Vec<(Vec<String>, CargoConfigValue)>, String> {
    let mut cursor = CargoTomlCursor::new(toml_text);
    let mut current_table: Vec<String> = Vec::new();
    let mut entries = Vec::new();
    loop {
        cursor.skip_ws_and_comments();
        if cursor.rest.is_empty() {
            break;
        }
        if let Some(after_open) = cursor.rest.strip_prefix("[[") {
            cursor.rest = after_open;
            current_table = cursor.parse_dotted_key()?;
            cursor.skip_inline_ws();
            cursor.rest = cursor
                .rest
                .strip_prefix("]]")
                .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
            cursor.expect_line_end()?;
            entries.push((current_table.clone(), CargoConfigValue::Table));
            continue;
        }
        if let Some(after_open) = cursor.rest.strip_prefix('[') {
            cursor.rest = after_open;
            current_table = cursor.parse_dotted_key()?;
            cursor.skip_inline_ws();
            cursor.rest = cursor
                .rest
                .strip_prefix(']')
                .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
            cursor.expect_line_end()?;
            entries.push((current_table.clone(), CargoConfigValue::Table));
            continue;
        }
        let key = cursor.parse_dotted_key()?;
        cursor.skip_inline_ws();
        cursor.rest = cursor
            .rest
            .strip_prefix('=')
            .ok_or_else(|| "invalid-cargo-config-toml".to_owned())?;
        let mut full_path = current_table.clone();
        full_path.extend(key);
        cursor.parse_value_into(&full_path, &mut entries)?;
        cursor.expect_line_end()?;
    }
    Ok(entries)
}

pub(super) fn is_rustflags_env_var(name: &str) -> bool {
    if !name.is_ascii() {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    upper == "RUSTFLAGS"
        || upper == "CARGO_ENCODED_RUSTFLAGS"
        || upper == "CARGO_BUILD_RUSTFLAGS"
        || upper == "CARGO_HOST_RUSTFLAGS"
        || upper
            .strip_prefix("CARGO_TARGET_")
            .and_then(|s| s.strip_suffix("_RUSTFLAGS"))
            .is_some_and(|mid| !mid.is_empty())
        || upper
            .strip_prefix("CARGO_HOST_")
            .and_then(|s| s.strip_suffix("_RUSTFLAGS"))
            .is_some_and(|mid| !mid.is_empty())
}

pub(super) fn is_rustdocflags_env_var(name: &str) -> bool {
    if !name.is_ascii() {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    upper == "RUSTDOCFLAGS"
        || upper == "CARGO_ENCODED_RUSTDOCFLAGS"
        || upper == "CARGO_BUILD_RUSTDOCFLAGS"
        || upper
            .strip_prefix("CARGO_TARGET_")
            .and_then(|s| s.strip_suffix("_RUSTDOCFLAGS"))
            .is_some_and(|mid| !mid.is_empty())
}

pub(super) fn is_rustc_override_env_var(name: &str) -> bool {
    if !name.is_ascii() {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "RUSTC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTC_BOOTSTRAP"
            | "RUSTDOC"
            | "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS"
            | "CARGO_BUILD_RUSTC"
            | "CARGO_BUILD_RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
            | "CARGO_BUILD_RUSTDOC"
            | "CARGO_HOST_LINKER"
    ) || upper
        .strip_prefix("CARGO_UNSTABLE_")
        .is_some_and(|tail| !tail.is_empty())
        || upper
            .strip_prefix("CARGO_PROFILE_")
            .and_then(|s| s.strip_suffix("_RUSTFLAGS"))
            .is_some_and(|mid| !mid.is_empty())
        || upper
            .strip_prefix("CARGO_HOST_")
            .and_then(|s| s.strip_suffix("_LINKER"))
            .is_some_and(|mid| !mid.is_empty())
        || upper
            .strip_prefix("CARGO_TARGET_")
            .and_then(|s| {
                s.strip_suffix("_LINKER")
                    .or_else(|| s.strip_suffix("_RUNNER"))
            })
            .is_some_and(|mid| !mid.is_empty())
}

fn is_allowed_cargo_config_env_var(name: &str) -> bool {
    matches!(
        name,
        "RUST_BACKTRACE"
            | "CARGO_TERM_COLOR"
            | "CARGO_TERM_VERBOSE"
            | "CARGO_TERM_QUIET"
            | "NO_COLOR"
    )
}

fn is_custody_seal_cfg_spec(spec: &str) -> bool {
    let first = match next_rust_token(spec) {
        Ok(Some(tok)) => tok,
        Ok(None) => return false,
        Err(_) => return true,
    };
    let (RustToken::Ident { text, .. }, after_ident) = first else {
        return false;
    };
    if text == "test" {
        return true;
    }
    if text != "feature" {
        return false;
    }
    let second = match next_rust_token(after_ident) {
        Ok(Some(tok)) => tok,
        Ok(None) => return false,
        Err(_) => return true,
    };
    let (RustToken::Punct('='), after_eq) = second else {
        return false;
    };
    let rhs = skip_rust_ws_and_comments(after_eq);
    match parse_plain_rust_string_literal(rhs) {
        Some((val, tail)) => {
            val == CUSTODY_SEAL_GATE_FEATURE
                || val == ANCHOR_WITNESS_GATE_FEATURE
                || !skip_rust_ws_and_comments(tail).is_empty()
        }
        None => true,
    }
}

fn is_unsafe_code_lint_name(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let trimmed = lower.strip_prefix("rust::").unwrap_or(&lower);
    let mut normalized = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch == '-' {
            normalized.push('_');
        } else {
            normalized.push(ch);
        }
    }
    normalized == "unsafe_code"
}

fn is_valid_lint_spec(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.starts_with('-')
        && !spec.starts_with('@')
        && spec
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
}

fn is_valid_cfg_spec(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.starts_with('-')
        && !spec.starts_with('@')
        && spec.bytes().all(|b| (0x20..0x7F).contains(&b))
}

fn is_codegen_bool_value(val: &str) -> bool {
    matches!(val, "yes" | "no" | "true" | "false" | "on" | "off")
}

fn is_safe_codegen_ident(val: &str, allow_comma: bool) -> bool {
    !val.is_empty()
        && val.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'-' | b'.' | b'+')
                || (allow_comma && b == b',')
        })
}

fn validate_codegen_option(opt: &str) -> Result<(), String> {
    let (raw_key, val) = opt
        .split_once('=')
        .map_or((opt, None), |(k, v)| (k, Some(v)));
    let key = raw_key.replace('-', "_");
    let ok = match key.as_str() {
        "instrument_coverage" => matches!(
            val,
            None | Some(
                "all" | "yes" | "no" | "off" | "except-unused-generics" | "except-unused-functions"
            )
        ),
        "debuginfo" => matches!(
            val,
            Some(
                "0" | "1"
                    | "2"
                    | "none"
                    | "line-directives-only"
                    | "line-tables-only"
                    | "limited"
                    | "full"
            )
        ),
        "opt_level" => matches!(val, Some("0" | "1" | "2" | "3" | "s" | "z")),
        "codegen_units" => val.is_some_and(|v| v.parse::<u32>().is_ok_and(|n| n > 0)),
        "debug_assertions" | "overflow_checks" | "force_frame_pointers" | "embed_bitcode" => {
            val.is_none_or(is_codegen_bool_value)
        }
        "lto" => match val {
            None | Some("thin" | "fat") => true,
            Some(v) => is_codegen_bool_value(v),
        },
        "panic" => matches!(val, Some("unwind" | "abort")),
        "strip" => matches!(val, Some("none" | "debuginfo" | "symbols")),
        "split_debuginfo" => matches!(val, Some("off" | "packed" | "unpacked")),
        "target_cpu" => val.is_some_and(|v| is_safe_codegen_ident(v, false)),
        "target_feature" => val.is_some_and(|v| is_safe_codegen_ident(v, true)),
        "symbol_mangling_version" => matches!(val, Some("legacy" | "v0")),
        "control_flow_guard" => matches!(val, Some("off" | "checks" | "nochecks")),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("uninspected-custody-seal-rustflag".to_owned())
    }
}

fn validate_lint_flag_spec(spec: &str, is_forbid: bool) -> Result<(), String> {
    if !is_forbid && is_unsafe_code_lint_name(spec) {
        return Err("unauthorized-unsafe-lint-override".to_owned());
    }
    if !is_valid_lint_spec(spec) {
        return Err("uninspected-custody-seal-rustflag".to_owned());
    }
    Ok(())
}

fn validate_rustflags_tokens(tokens: &[&str]) -> Result<(), String> {
    let mut iter = tokens.iter().copied();
    while let Some(token) = iter.next() {
        if token.starts_with('@') {
            return Err("uninspected-custody-seal-rustflags-argfile".to_owned());
        }
        if token == "--cap-lints" || token.starts_with("--cap-lints=") {
            return Err("unauthorized-unsafe-lint-override".to_owned());
        }
        if matches!(
            token,
            "-A" | "--allow"
                | "-W"
                | "--warn"
                | "-D"
                | "--deny"
                | "-F"
                | "--forbid"
                | "--force-warn"
        ) {
            let Some(spec) = iter.next() else {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            };
            validate_lint_flag_spec(spec, matches!(token, "-F" | "--forbid"))?;
            continue;
        }
        if let Some((spec, is_forbid)) = token
            .strip_prefix("--allow=")
            .map(|s| (s, false))
            .or_else(|| token.strip_prefix("--warn=").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("--deny=").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("--force-warn=").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("--forbid=").map(|s| (s, true)))
            .or_else(|| token.strip_prefix("-A=").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("-W=").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("-D=").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("-F=").map(|s| (s, true)))
            .or_else(|| token.strip_prefix("-A").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("-W").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("-D").map(|s| (s, false)))
            .or_else(|| token.strip_prefix("-F").map(|s| (s, true)))
        {
            validate_lint_flag_spec(spec, is_forbid)?;
            continue;
        }
        if token == "--cfg" {
            let Some(spec) = iter.next() else {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            };
            if is_custody_seal_cfg_spec(spec) {
                return Err("unauthorized-custody-seal-rustflags-cfg".to_owned());
            }
            if !is_valid_cfg_spec(spec) {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if let Some(spec) = token.strip_prefix("--cfg=") {
            if is_custody_seal_cfg_spec(spec) {
                return Err("unauthorized-custody-seal-rustflags-cfg".to_owned());
            }
            if !is_valid_cfg_spec(spec) {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if token == "--check-cfg" {
            let Some(spec) = iter.next() else {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            };
            if !is_valid_cfg_spec(spec) {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if let Some(spec) = token.strip_prefix("--check-cfg=") {
            if !is_valid_cfg_spec(spec) {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if matches!(token, "-C" | "--codegen") {
            let Some(opt) = iter.next() else {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            };
            validate_codegen_option(opt)?;
            continue;
        }
        if let Some(opt) = token
            .strip_prefix("--codegen=")
            .or_else(|| token.strip_prefix("-C="))
            .or_else(|| token.strip_prefix("-C"))
        {
            validate_codegen_option(opt)?;
            continue;
        }
        if matches!(token, "-g" | "-O") {
            continue;
        }
        if token == "--color" {
            let Some(mode) = iter.next() else {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            };
            if !matches!(mode, "auto" | "always" | "never") {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if let Some(mode) = token.strip_prefix("--color=") {
            if !matches!(mode, "auto" | "always" | "never") {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if token == "--error-format" {
            let Some(fmt) = iter.next() else {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            };
            if !matches!(fmt, "human" | "json" | "short") {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        if let Some(fmt) = token.strip_prefix("--error-format=") {
            if !matches!(fmt, "human" | "json" | "short") {
                return Err("uninspected-custody-seal-rustflag".to_owned());
            }
            continue;
        }
        return Err("uninspected-custody-seal-rustflag".to_owned());
    }
    Ok(())
}

pub(super) fn validate_rustflags_env_value(var_name: &str, value: &str) -> Result<(), String> {
    if var_name.eq_ignore_ascii_case("CARGO_ENCODED_RUSTFLAGS")
        || var_name.eq_ignore_ascii_case("CARGO_ENCODED_RUSTDOCFLAGS")
    {
        if value.is_empty() {
            return Ok(());
        }
        let tokens: Vec<&str> = value.split('\x1f').collect();
        return validate_rustflags_tokens(&tokens);
    }
    let tokens: Vec<&str> = value.split_whitespace().collect();
    validate_rustflags_tokens(&tokens)
}

fn validate_cargo_config_rustflags_value(val: &CargoConfigValue) -> Result<(), String> {
    match val {
        CargoConfigValue::Str(raw) => {
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            validate_rustflags_tokens(&tokens)
        }
        CargoConfigValue::Array(items) => {
            let mut tokens = Vec::with_capacity(items.len());
            for item in items {
                let CargoConfigValue::Str(s) = item else {
                    return Err("invalid-cargo-config-rustflags".to_owned());
                };
                tokens.push(s.as_str());
            }
            validate_rustflags_tokens(&tokens)
        }
        CargoConfigValue::Bool(_) | CargoConfigValue::Other | CargoConfigValue::Table => {
            Err("invalid-cargo-config-rustflags".to_owned())
        }
    }
}

const EXPECTED_XTASK_CARGO_ALIAS: [&str; 5] = ["run", "--locked", "--package", "xtask", "--"];

fn validate_xtask_cargo_alias_value(val: &CargoConfigValue) -> Result<(), String> {
    match val {
        CargoConfigValue::Str(raw) => {
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            if tokens.as_slice() == EXPECTED_XTASK_CARGO_ALIAS {
                Ok(())
            } else {
                Err("uninspected-custody-seal-cargo-config-alias".to_owned())
            }
        }
        CargoConfigValue::Array(items) => {
            let mut tokens = Vec::with_capacity(items.len());
            for item in items {
                let CargoConfigValue::Str(s) = item else {
                    return Err("uninspected-custody-seal-cargo-config-alias".to_owned());
                };
                tokens.push(s.as_str());
            }
            if tokens.as_slice() == EXPECTED_XTASK_CARGO_ALIAS {
                Ok(())
            } else {
                Err("uninspected-custody-seal-cargo-config-alias".to_owned())
            }
        }
        CargoConfigValue::Bool(_) | CargoConfigValue::Other | CargoConfigValue::Table => {
            Err("uninspected-custody-seal-cargo-config-alias".to_owned())
        }
    }
}

/// Validate workspace `.cargo/config.toml` against a reviewed section and subkey allowlist
/// (`alias`, `build`, `host`, `target`, `env`, `registry`, `resolver`, `net`, `term`), failing
/// closed on any unreviewed top-level table (including `unstable`, `profile`, and `registries`),
/// Cargo `include`, `paths`, `source`, and `patch` directives, uninspected `[alias]` definitions
/// outside the locked `xtask` alias, unreviewed `[build]` (including `build.target-dir`), `[host]`,
/// `[target]`, `[env]`, `[registry]` (including `credential-provider`,
/// `global-credential-providers`, `token`, and `secret-key`), `[resolver]`, `[net]`, or `[term]`
/// keys (including arbitrary `[env]` entries such as dynamic-loader, `PATH`, or toolchain
/// variables), unreviewed `RUSTFLAGS` compiler options (allowing only reviewed lint,
/// `--cfg`/`--check-cfg`, non-linker `-C`/`--codegen`, `-g`/`-O`, and diagnostic flags),
/// `--cfg feature="custody-seal-gate"` and `--cfg test` injection, `unsafe_code` lint downgrades,
/// `@argfile` response files, and compiler, linker, runner, nightly, profile-rustflags, or
/// test-channel overrides.
///
/// Relationship to `.github/actions/verify-cargo-config/action.yml`: the pre-Cargo composite
/// action intentionally enforces a strict subset (the exact checked-in repository baseline
/// `[alias]`, `[registry]`, and `[resolver]` tables), while this validator permits a reviewed
/// superset of safe Cargo tables and keys while still rejecting `build.target-dir` and all
/// unreviewed overrides.
pub(crate) fn validate_custody_seal_cargo_config_rustflags(
    cargo_config_toml: &str,
) -> Result<(), String> {
    let entries = parse_cargo_config_entries(cargo_config_toml)?;
    for (path, val) in &entries {
        match path.as_slice() {
            [a, ..] if a == "include" => {
                return Err("uninspected-custody-seal-cargo-config-include".to_owned());
            }
            [a, ..] if a == "paths" => {
                return Err("uninspected-custody-seal-cargo-config-paths".to_owned());
            }
            [a, ..] if a == "source" => {
                return Err("uninspected-custody-seal-cargo-config-source".to_owned());
            }
            [a, ..] if a == "patch" => {
                return Err("uninspected-custody-seal-cargo-config-patch".to_owned());
            }
            [a] if a == "alias" && *val == CargoConfigValue::Table => {}
            [a, name] if a == "alias" && name == "xtask" => {
                validate_xtask_cargo_alias_value(val)?;
            }
            [a, ..] if a == "alias" => {
                return Err("uninspected-custody-seal-cargo-config-alias".to_owned());
            }
            [a] if a == "build" && *val == CargoConfigValue::Table => {}
            [a, b] if a == "build" && b == "rustflags" => {
                validate_cargo_config_rustflags_value(val)?;
            }
            [a, b]
                if a == "build"
                    && matches!(
                        b.as_str(),
                        "rustc" | "rustc-wrapper" | "rustc-workspace-wrapper" | "rustdoc"
                    ) =>
            {
                return Err("uninspected-custody-seal-rustc-override".to_owned());
            }
            [a, b] if a == "build" && b == "jobs" && *val == CargoConfigValue::Other => {}
            [a, b]
                if a == "build"
                    && b == "pipelining"
                    && matches!(val, CargoConfigValue::Bool(_)) => {}
            [a, b]
                if a == "build"
                    && b == "rustdocflags"
                    && matches!(val, CargoConfigValue::Str(_) | CargoConfigValue::Array(_)) =>
            {
                validate_cargo_config_rustflags_value(val)?;
            }
            [a] if a == "host" && *val == CargoConfigValue::Table => {}
            [a, b] if a == "host" && b == "rustflags" => {
                validate_cargo_config_rustflags_value(val)?;
            }
            [a, b] if a == "host" && b == "linker" => {
                return Err("uninspected-custody-seal-rustc-override".to_owned());
            }
            [a, _] if a == "host" && *val == CargoConfigValue::Table => {}
            [a, _, c] if a == "host" && c == "rustflags" => {
                validate_cargo_config_rustflags_value(val)?;
            }
            [a, _, c] if a == "host" && c == "linker" => {
                return Err("uninspected-custody-seal-rustc-override".to_owned());
            }
            [a] if a == "target" && *val == CargoConfigValue::Table => {}
            [a, _] if a == "target" && *val == CargoConfigValue::Table => {}
            [a, _, c] if a == "target" && c == "rustflags" => {
                validate_cargo_config_rustflags_value(val)?;
            }
            [a, _, c]
                if a == "target"
                    && c == "rustdocflags"
                    && matches!(val, CargoConfigValue::Str(_) | CargoConfigValue::Array(_)) =>
            {
                validate_cargo_config_rustflags_value(val)?;
            }
            [a, _, c] if a == "target" && matches!(c.as_str(), "linker" | "runner") => {
                return Err("uninspected-custody-seal-rustc-override".to_owned());
            }
            [a] if a == "env" && *val == CargoConfigValue::Table => {}
            [a, var, ..] if a == "env" && is_rustc_override_env_var(var) => {
                return Err("uninspected-custody-seal-rustc-override".to_owned());
            }
            [a, var]
                if a == "env" && (is_rustflags_env_var(var) || is_rustdocflags_env_var(var)) =>
            {
                if *val == CargoConfigValue::Table {
                    continue;
                }
                let CargoConfigValue::Str(raw) = val else {
                    return Err("invalid-cargo-config-rustflags".to_owned());
                };
                validate_rustflags_env_value(var, raw)?;
            }
            [a, var, field]
                if a == "env"
                    && (is_rustflags_env_var(var) || is_rustdocflags_env_var(var))
                    && field == "value" =>
            {
                let CargoConfigValue::Str(raw) = val else {
                    return Err("invalid-cargo-config-rustflags".to_owned());
                };
                validate_rustflags_env_value(var, raw)?;
            }
            [a, var, field]
                if a == "env"
                    && (is_rustflags_env_var(var) || is_rustdocflags_env_var(var))
                    && field == "force"
                    && matches!(val, CargoConfigValue::Bool(_)) => {}
            [a, var, ..]
                if a == "env" && (is_rustflags_env_var(var) || is_rustdocflags_env_var(var)) =>
            {
                return Err("invalid-cargo-config-rustflags".to_owned());
            }
            [a, var]
                if a == "env"
                    && is_allowed_cargo_config_env_var(var)
                    && matches!(val, CargoConfigValue::Table | CargoConfigValue::Str(_)) => {}
            [a, var, field]
                if a == "env"
                    && is_allowed_cargo_config_env_var(var)
                    && ((field == "value" && matches!(val, CargoConfigValue::Str(_)))
                        || (field == "force" && matches!(val, CargoConfigValue::Bool(_)))) => {}
            [a, ..] if a == "env" => {
                return Err("uninspected-custody-seal-cargo-config-env".to_owned());
            }
            [a] if a == "registry" && *val == CargoConfigValue::Table => {}
            [a, b]
                if a == "registry"
                    && b == "default"
                    && matches!(val, CargoConfigValue::Str(s) if s == "crates-io") => {}
            [a, b]
                if a == "registry"
                    && b == "global-min-publish-age"
                    && matches!(val, CargoConfigValue::Str(_)) => {}
            [a, b, ..]
                if a == "registry"
                    && matches!(
                        b.as_str(),
                        "credential-provider"
                            | "global-credential-providers"
                            | "token"
                            | "secret-key"
                    ) =>
            {
                return Err("uninspected-custody-seal-cargo-config-registry-credential".to_owned());
            }
            [a] if a == "resolver" && *val == CargoConfigValue::Table => {}
            [a, b]
                if a == "resolver"
                    && matches!(
                        b.as_str(),
                        "incompatible-rust-versions" | "incompatible-publish-age"
                    )
                    && matches!(val, CargoConfigValue::Str(_)) => {}
            [a] if a == "net" && *val == CargoConfigValue::Table => {}
            [a, b] if a == "net" && b == "retry" && *val == CargoConfigValue::Other => {}
            [a, b]
                if a == "net"
                    && matches!(b.as_str(), "git-fetch-with-cli" | "offline")
                    && matches!(val, CargoConfigValue::Bool(_)) => {}
            [a] if a == "term" && *val == CargoConfigValue::Table => {}
            [a, b]
                if a == "term"
                    && matches!(b.as_str(), "quiet" | "verbose" | "hyperlinks" | "unicode")
                    && matches!(val, CargoConfigValue::Bool(_)) => {}
            [a, b] if a == "term" && b == "color" && matches!(val, CargoConfigValue::Str(_)) => {}
            [a, b] if a == "term" && b == "progress" && *val == CargoConfigValue::Table => {}
            [a, b, c]
                if a == "term"
                    && b == "progress"
                    && ((c == "when" && matches!(val, CargoConfigValue::Str(_)))
                        || (c == "width" && *val == CargoConfigValue::Other)) => {}
            _ => {
                return Err("uninspected-custody-seal-cargo-config-section".to_owned());
            }
        }
    }
    Ok(())
}

const ALLOWED_ROOT_CARGO_DIR_ENTRIES: &[&str] = &["config.toml", "mutants.toml"];

fn validate_root_cargo_dir(cargo_dir: &Path) -> Result<(), String> {
    let dir_meta =
        fs::symlink_metadata(cargo_dir).map_err(|_| "missing-cargo-config-dir".to_owned())?;
    let dir_type = dir_meta.file_type();
    if dir_type.is_symlink() {
        return Err("symlink-in-cargo-config".to_owned());
    }
    if !dir_type.is_dir() {
        return Err("unexpected-cargo-dir-entry".to_owned());
    }

    let entries =
        fs::read_dir(cargo_dir).map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
    let mut has_config_toml = false;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err("unexpected-cargo-dir-entry".to_owned());
        };
        if name_str == "config" {
            return Err("unexpected-legacy-cargo-config".to_owned());
        }
        if !ALLOWED_ROOT_CARGO_DIR_ENTRIES.contains(&name_str) {
            return Err("unexpected-cargo-dir-entry".to_owned());
        }
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
        if file_type.is_symlink() {
            return Err("symlink-in-cargo-config".to_owned());
        }
        if !file_type.is_file() {
            return Err("unexpected-cargo-dir-entry".to_owned());
        }
        if name_str == "config.toml" {
            has_config_toml = true;
        }
    }
    if !has_config_toml {
        return Err("missing-cargo-config-toml".to_owned());
    }
    Ok(())
}

fn scan_dir_for_nested_cargo_configs(dir: &Path, is_root: bool) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
        let name = entry.file_name();
        let path = entry.path();
        if name == ".cargo" {
            if is_root {
                continue;
            }
            return Err("uninspected-nested-cargo-config".to_owned());
        }
        if is_root && name == ".git" {
            continue;
        }
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            scan_dir_for_nested_cargo_configs(&path, false)?;
        }
    }
    Ok(())
}

/// Fail closed on missing/symlinked root `.cargo`, unexpected entries or non-regular files inside
/// root `.cargo`, legacy `.cargo/config`, or any nested `.cargo` configuration directory anywhere
/// inside `repo_root` (including output directories).
pub(crate) fn validate_no_nested_cargo_configs(repo_root: &Path) -> Result<(), String> {
    validate_root_cargo_dir(&repo_root.join(".cargo"))?;
    scan_dir_for_nested_cargo_configs(repo_root, true)
}

fn is_pinned_rust_release_channel(channel: &str) -> bool {
    let mut parts = channel.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch]
        .into_iter()
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_toolchain_list_item(item: &str) -> bool {
    !item.is_empty()
        && item
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate `rust-toolchain.toml` content fail-closed and return its pinned release channel.
///
/// Only `[toolchain]` with reviewed keys (`channel`, `profile`, `components`, `targets`) is
/// permitted; `path` overrides, floating channels, duplicate keys, and unknown sections/keys are
/// rejected before any Cargo invocation.
pub(crate) fn validate_rust_toolchain_toml(content: &str) -> Result<String, String> {
    let entries = parse_cargo_config_entries(content)
        .map_err(|_| "invalid-rust-toolchain-toml".to_owned())?;
    let mut channel: Option<String> = None;
    let mut seen_keys = BTreeSet::new();
    for (path, val) in entries {
        if matches!(val, CargoConfigValue::Table) {
            if path.len() != 1 || path[0] != "toolchain" {
                return Err("uninspected-rust-toolchain-section".to_owned());
            }
            continue;
        }
        if path.len() != 2 || path[0] != "toolchain" {
            return Err("uninspected-rust-toolchain-section".to_owned());
        }
        if !seen_keys.insert(path[1].clone()) {
            return Err("duplicate-rust-toolchain-key".to_owned());
        }
        match path[1].as_str() {
            "path" => return Err("uninspected-rust-toolchain-path-override".to_owned()),
            "channel" => {
                let CargoConfigValue::Str(ch) = val else {
                    return Err("invalid-rust-toolchain-channel".to_owned());
                };
                if !is_pinned_rust_release_channel(&ch) {
                    return Err("invalid-rust-toolchain-channel".to_owned());
                }
                channel = Some(ch);
            }
            "profile" => {
                let CargoConfigValue::Str(profile) = val else {
                    return Err("invalid-rust-toolchain-profile".to_owned());
                };
                if !matches!(profile.as_str(), "minimal" | "default" | "complete") {
                    return Err("invalid-rust-toolchain-profile".to_owned());
                }
            }
            "components" | "targets" => {
                let CargoConfigValue::Array(items) = val else {
                    return Err("invalid-rust-toolchain-list".to_owned());
                };
                for item in items {
                    let CargoConfigValue::Str(s) = item else {
                        return Err("invalid-rust-toolchain-list".to_owned());
                    };
                    if !is_valid_toolchain_list_item(&s) {
                        return Err("invalid-rust-toolchain-list".to_owned());
                    }
                }
            }
            _ => return Err("uninspected-rust-toolchain-key".to_owned()),
        }
    }
    channel.ok_or_else(|| "missing-rust-toolchain-channel".to_owned())
}

fn scan_dir_for_rust_toolchain_overrides(dir: &Path, is_root: bool) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
    for entry in entries {
        let entry = entry.map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "unreadable-workspace-config-dir".to_owned())?;
        let name = entry.file_name();
        let path = entry.path();
        if name == "rust-toolchain" {
            return Err("unexpected-legacy-rust-toolchain".to_owned());
        }
        if name == "rust-toolchain.toml" {
            if is_root {
                continue;
            }
            return Err("uninspected-nested-rust-toolchain".to_owned());
        }
        if is_root && name == ".git" {
            continue;
        }
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            scan_dir_for_rust_toolchain_overrides(&path, false)?;
        }
    }
    Ok(())
}

/// Fail closed on missing/symlinked/non-regular root `rust-toolchain.toml`, legacy
/// `rust-toolchain` files, nested `rust-toolchain*` overrides, or unreviewed `[toolchain]`
/// settings (such as `path` overrides), returning the validated pinned release channel.
pub(crate) fn validate_rust_toolchain_configs(repo_root: &Path) -> Result<String, String> {
    let toolchain_path = repo_root.join("rust-toolchain.toml");
    let meta = fs::symlink_metadata(&toolchain_path)
        .map_err(|_| "missing-rust-toolchain-toml".to_owned())?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err("symlink-in-rust-toolchain".to_owned());
    }
    if !file_type.is_file() {
        return Err("unexpected-rust-toolchain-entry".to_owned());
    }
    scan_dir_for_rust_toolchain_overrides(repo_root, true)?;
    let content = fs::read_to_string(&toolchain_path)
        .map_err(|_| "unreadable-rust-toolchain-toml".to_owned())?;
    validate_rust_toolchain_toml(&content)
}

fn check_no_cargo_config_in_dir(dir: &Path) -> Result<(), String> {
    let cargo_dir = dir.join(".cargo");
    for file_name in ["config.toml", "config"] {
        let candidate = cargo_dir.join(file_name);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                return Err(format!(
                    "ambient-cargo-config-in-ancestor: {}",
                    candidate.display()
                ));
            }
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(err) => {
                return Err(format!(
                    "ambient-cargo-config-stat-failed: {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(())
}

/// Fail closed if `neutral_cwd` or any of its ancestors (both raw and canonicalized) contains a
/// `.cargo/config.toml` or legacy `.cargo/config` file that Cargo would merge with `--config`.
pub(crate) fn validate_neutral_cwd_ancestors(neutral_cwd: &Path) -> Result<(), String> {
    let canonical = fs::canonicalize(neutral_cwd).map_err(|err| {
        format!(
            "ambient-cargo-cwd-canonicalize-failed: {}: {err}",
            neutral_cwd.display()
        )
    })?;
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    for root in [neutral_cwd, canonical.as_path()] {
        for ancestor in root.ancestors() {
            if visited.insert(ancestor.to_path_buf()) {
                check_no_cargo_config_in_dir(ancestor)?;
            }
        }
    }
    Ok(())
}

fn is_allowed_ambient_registry_index(url: &str) -> bool {
    url.starts_with("sparse+https://") || url.starts_with("https://")
}

fn is_non_empty_string_or_string_array(val: &CargoConfigValue) -> bool {
    match val {
        CargoConfigValue::Str(s) => !s.is_empty(),
        CargoConfigValue::Array(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|item| matches!(item, CargoConfigValue::Str(s) if !s.is_empty()))
        }
        CargoConfigValue::Bool(_) | CargoConfigValue::Table | CargoConfigValue::Other => false,
    }
}

/// Validate an ambient `$CARGO_HOME/config{,.toml}` fail-closed so only benign read-only mirror
/// routing (`[registries.*]`, `[source.crates-io].replace-with` targeting a declared HTTPS
/// registry), TLS/HTTP transport knobs (`[http]`), network knobs (`[net]`), terminal presentation
/// (`[term]`, `[term.progress]`), reviewed local developer tooling keys (`[build]` wrappers/dirs
/// and `[target.<cfg>]` linker/runner/ar), and non-flag profile resource knobs (`[profile.*]`)
/// are permitted. Any `[patch]`, `[paths]`, local-directory/git source override, `[env]`,
/// `[alias]`, `[unstable]`, `[host]`, `rustc`/`rustflags`/`rustdocflags`, target build-script
/// override, or unknown entry is rejected.
pub(crate) fn validate_ambient_cargo_home_config_toml(toml_text: &str) -> Result<(), String> {
    let entries = parse_cargo_config_entries(toml_text)
        .map_err(|_| "invalid-ambient-cargo-home-config-toml".to_owned())?;

    let mut declared_https_registries: BTreeSet<String> = BTreeSet::new();
    for (path, val) in &entries {
        if path.len() == 3
            && path[0] == "registries"
            && !path[1].is_empty()
            && path[2] == "index"
            && let CargoConfigValue::Str(url) = val
            && is_allowed_ambient_registry_index(url)
        {
            declared_https_registries.insert(path[1].clone());
        }
    }

    for (path, val) in &entries {
        let key_path = path.join(".");
        if matches!(val, CargoConfigValue::Table) {
            let allowed_table = match path.as_slice() {
                [s] => matches!(
                    s.as_str(),
                    "registries"
                        | "registry"
                        | "source"
                        | "build"
                        | "profile"
                        | "http"
                        | "net"
                        | "target"
                        | "term"
                ),
                [s, name] => {
                    !name.is_empty()
                        && (matches!(s.as_str(), "registries" | "profile" | "target")
                            || (s == "source" && name == "crates-io")
                            || (s == "term" && name == "progress"))
                }
                _ => false,
            };
            if !allowed_table {
                return Err(format!(
                    "forbidden-ambient-cargo-home-config-key: {key_path}"
                ));
            }
            continue;
        }

        let allowed = match path.as_slice() {
            [s, reg, key] if s == "registries" && !reg.is_empty() => match key.as_str() {
                "protocol" => {
                    matches!(val, CargoConfigValue::Str(p) if matches!(p.as_str(), "sparse" | "git"))
                }
                "index" => {
                    matches!(val, CargoConfigValue::Str(u) if is_allowed_ambient_registry_index(u))
                }
                "credential-provider" => is_non_empty_string_or_string_array(val),
                _ => false,
            },
            [s, key] if s == "registry" && key == "global-credential-providers" => {
                matches!(
                    val,
                    CargoConfigValue::Array(items)
                        if !items.is_empty()
                            && items.iter().all(|item| matches!(item, CargoConfigValue::Str(v) if !v.is_empty()))
                )
            }
            [s, src, key] if s == "source" && src == "crates-io" && key == "replace-with" => {
                matches!(val, CargoConfigValue::Str(target) if declared_https_registries.contains(target))
            }
            [s, key] if s == "build" => match key.as_str() {
                "jobs" => matches!(val, CargoConfigValue::Other),
                "pipelining" | "incremental" => matches!(val, CargoConfigValue::Bool(_)),
                "rustc-wrapper" | "rustc-workspace-wrapper" | "target-dir" | "dep-info-basedir" => {
                    matches!(val, CargoConfigValue::Str(v) if !v.is_empty())
                }
                _ => false,
            },
            [s, profile, key] if s == "profile" && !profile.is_empty() => match key.as_str() {
                "codegen-units" | "debug" | "opt-level" => {
                    matches!(
                        val,
                        CargoConfigValue::Other
                            | CargoConfigValue::Bool(_)
                            | CargoConfigValue::Str(_)
                    )
                }
                "incremental" | "debug-assertions" | "overflow-checks" | "rpath" => {
                    matches!(val, CargoConfigValue::Bool(_))
                }
                "lto" => matches!(val, CargoConfigValue::Bool(_) | CargoConfigValue::Str(_)),
                "strip" => {
                    matches!(val, CargoConfigValue::Bool(_) | CargoConfigValue::Str(_))
                }
                "panic" | "split-debuginfo" => matches!(val, CargoConfigValue::Str(_)),
                _ => false,
            },
            [s, key] if s == "http" => match key.as_str() {
                "cainfo" => matches!(val, CargoConfigValue::Str(p) if !p.is_empty()),
                "check-revoke" | "multiplexing" => matches!(val, CargoConfigValue::Bool(_)),
                "timeout" | "low-speed-limit" => matches!(val, CargoConfigValue::Other),
                _ => false,
            },
            [s, key] if s == "net" => match key.as_str() {
                "offline" | "git-fetch-with-cli" => matches!(val, CargoConfigValue::Bool(_)),
                "retry" => matches!(val, CargoConfigValue::Other),
                _ => false,
            },
            [s, cfg, key] if s == "target" && !cfg.is_empty() => match key.as_str() {
                "linker" | "ar" => matches!(val, CargoConfigValue::Str(v) if !v.is_empty()),
                "runner" => is_non_empty_string_or_string_array(val),
                _ => false,
            },
            [s, key] if s.as_str() == "term" => match key.as_str() {
                "quiet" | "verbose" | "hyperlinks" | "unicode" => {
                    matches!(val, CargoConfigValue::Bool(_))
                }
                "color" => matches!(
                    val,
                    CargoConfigValue::Str(c) if matches!(c.as_str(), "auto" | "always" | "never")
                ),
                _ => false,
            },
            [s, sub, key] if (s.as_str(), sub.as_str()) == ("term", "progress") => {
                match key.as_str() {
                    "when" => matches!(
                        val,
                        CargoConfigValue::Str(w) if matches!(w.as_str(), "auto" | "always" | "never")
                    ),
                    "width" => matches!(val, CargoConfigValue::Other),
                    _ => false,
                }
            }
            _ => false,
        };
        if !allowed {
            return Err(format!(
                "forbidden-ambient-cargo-home-config-key: {key_path}"
            ));
        }
    }

    Ok(())
}

/// Fail closed if `$CARGO_HOME/config.toml` or `$CARGO_HOME/config` is non-regular, unreadable, or
/// violates the ambient Cargo home allowlist.
pub(crate) fn validate_ambient_cargo_home_dir(cargo_home: &Path) -> Result<(), String> {
    for file_name in ["config.toml", "config"] {
        let candidate = cargo_home.join(file_name);
        match fs::symlink_metadata(&candidate) {
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(err) => {
                return Err(format!(
                    "ambient-cargo-home-stat-failed: {}: {err}",
                    candidate.display()
                ));
            }
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(format!(
                        "ambient-cargo-home-non-regular-config: {}",
                        candidate.display()
                    ));
                }
                let content = fs::read_to_string(&candidate).map_err(|err| {
                    format!(
                        "ambient-cargo-home-read-failed: {}: {err}",
                        candidate.display()
                    )
                })?;
                validate_ambient_cargo_home_config_toml(&content)?;
            }
        }
    }
    Ok(())
}

/// Resolve the Cargo executable to spawn from a neutral working directory:
/// - absent or empty `CARGO` defaults to bare `"cargo"` (`PATH` lookup),
/// - bare program names (single normal path component) are kept for `PATH` lookup,
/// - path-containing relative overrides (e.g. `./bin/cargo` or `../bin/cargo`) are resolved
///   against `parent_cwd` before changing directory so `Command::current_dir` remains unambiguous,
/// - absolute paths are preserved unchanged.
pub(crate) fn resolve_cargo_executable(raw_cargo: Option<&OsStr>, parent_cwd: &Path) -> PathBuf {
    let Some(raw) = raw_cargo.filter(|v| !v.is_empty()) else {
        return PathBuf::from("cargo");
    };
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return path;
    }
    let mut comps = path.components();
    let is_bare_name = matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none();
    if is_bare_name {
        path
    } else {
        parent_cwd.join(path)
    }
}

/// Resolve and absolutize the ambient Cargo home directory from `CARGO_HOME` or `HOME`/`USERPROFILE`
/// relative to `parent_cwd`, failing closed when neither variable is set and non-empty so Cargo
/// cannot silently fall back to an uninspected account home directory.
pub(crate) fn resolve_ambient_cargo_home_abs(
    cargo_home: Option<&OsStr>,
    home: Option<&OsStr>,
    parent_cwd: &Path,
) -> Result<PathBuf, String> {
    if let Some(raw) = cargo_home.filter(|v| !v.is_empty()) {
        let path = PathBuf::from(raw);
        return Ok(if path.is_absolute() {
            path
        } else {
            parent_cwd.join(path)
        });
    }
    if let Some(raw_home) = home.filter(|v| !v.is_empty()) {
        let home_path = PathBuf::from(raw_home);
        let abs_home = if home_path.is_absolute() {
            home_path
        } else {
            parent_cwd.join(home_path)
        };
        return Ok(abs_home.join(".cargo"));
    }
    Err("unresolved-ambient-cargo-home: set CARGO_HOME or HOME".to_owned())
}

pub(super) fn is_relevant_cargo_or_rust_env_key(upper: &str) -> bool {
    upper == "CARGO" || upper.starts_with("CARGO_") || upper.starts_with("RUST")
}

/// Fail closed on forbidden Cargo dependency-override environment variables (`CARGO_PATHS`,
/// `CARGO_PATCH_*`, `CARGO_UNSTABLE_*`, `CARGO_PROFILE_*_RUSTFLAGS`, local/git `CARGO_SOURCE_*`,
/// non-HTTPS registry/source index overrides), uninspected `RUSTFLAGS`/`CARGO_*_RUSTFLAGS`/
/// `RUSTDOCFLAGS` values, or non-UTF-8 values on relevant `CARGO`/`CARGO_*`/`RUST*` settings,
/// while ignoring unrelated environment variables even when their names or values contain opaque
/// non-UTF-8 bytes.
pub(crate) fn validate_ambient_cargo_env_os<'a>(
    vars: impl IntoIterator<Item = (&'a OsStr, &'a OsStr)>,
) -> Result<(), String> {
    for (raw_name, raw_val) in vars {
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        if !name.is_ascii() {
            continue;
        }
        let upper = name.to_ascii_uppercase();
        if !is_relevant_cargo_or_rust_env_key(&upper) {
            continue;
        }
        if upper == "CARGO_PATHS"
            || upper.starts_with("CARGO_PATCH_")
            || upper.starts_with("CARGO_UNSTABLE_")
            || upper
                .strip_prefix("CARGO_PROFILE_")
                .and_then(|s| s.strip_suffix("_RUSTFLAGS"))
                .is_some_and(|mid| !mid.is_empty())
        {
            return Err(format!("forbidden-ambient-cargo-env: {name}"));
        }
        if let Some(rest) = upper.strip_prefix("CARGO_SOURCE_")
            && (rest.ends_with("_DIRECTORY")
                || rest.ends_with("_LOCAL_REGISTRY")
                || rest.ends_with("_GIT")
                || rest.ends_with("_BRANCH")
                || rest.ends_with("_TAG")
                || rest.ends_with("_REV"))
        {
            return Err(format!("forbidden-ambient-cargo-env: {name}"));
        }
        let Some(val) = raw_val.to_str() else {
            return Err(format!("invalid-non-utf8-ambient-cargo-env-value: {name}"));
        };
        if (upper.starts_with("CARGO_REGISTRIES_") && upper.ends_with("_INDEX")
            || upper.starts_with("CARGO_SOURCE_") && upper.ends_with("_REGISTRY"))
            && !is_allowed_ambient_registry_index(val)
        {
            return Err(format!("forbidden-ambient-cargo-env: {name}"));
        }
        if is_rustflags_env_var(&upper) || is_rustdocflags_env_var(&upper) {
            validate_rustflags_env_value(&upper, val)?;
        }
    }
    Ok(())
}

/// String-typed convenience wrapper over [`validate_ambient_cargo_env_os`].
#[cfg(test)]
pub(crate) fn validate_ambient_cargo_env<'a>(
    vars: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    validate_ambient_cargo_env_os(
        vars.into_iter()
            .map(|(k, v)| (OsStr::new(k), OsStr::new(v))),
    )
}

fn collect_non_table_entries(
    toml_text: &str,
    invalid_err: &str,
) -> Result<BTreeMap<Vec<String>, CargoConfigValue>, String> {
    let entries = parse_cargo_config_entries(toml_text).map_err(|_| invalid_err.to_owned())?;
    let mut leaves = BTreeMap::new();
    for (path, val) in entries {
        if !matches!(val, CargoConfigValue::Table) {
            leaves.insert(path, val);
        }
    }
    Ok(leaves)
}

/// Pinned LF-normalized SHA-256 digest of `ci/scripts/verify-cargo-config.py`.
pub(crate) const PINNED_VERIFY_CARGO_CONFIG_SCRIPT_SHA256: &str =
    "e3668c71a3660537d965a3d2f8bb5d263960464eb5c0c7ea7f62649103312dd6";

/// Pinned LF-normalized SHA-256 digest of `.github/actions/verify-cargo-config/action.yml`.
pub(crate) const PINNED_VERIFY_CARGO_CONFIG_ACTION_SHA256: &str =
    "7664006ad763b091b1b648e5726ee5bb901bf8a22e14cd2130c9a3440dd45513";

fn normalized_text_sha256_hex(raw: &str) -> Result<String, String> {
    let lf = raw.replace("\r\n", "\n");
    crate::hygiene::try_sha256_hex(lf.as_bytes())
        .map_err(|_| "sha256-input-length-exceeded".to_owned())
}

/// Cross-check that the shared pre-Cargo baseline (`ci/cargo-baseline.toml`) has
/// `schema_version = 1`, matches the checked-in `.cargo/config.toml` and `rust-toolchain.toml`
/// exactly, and that both `ci/scripts/verify-cargo-config.py` and
/// `.github/actions/verify-cargo-config/action.yml` match their reviewed pinned SHA-256 digests.
pub(crate) fn validate_cargo_baseline_consistency(
    baseline_toml: &str,
    cargo_config_toml: &str,
    rust_toolchain_toml: &str,
    pre_cargo_script_py: &str,
    pre_cargo_action_yml: &str,
) -> Result<(), String> {
    let mut has_schema_v1 = false;
    for raw in baseline_toml.lines() {
        let stripped = crate::evidence::strip_toml_comment(raw).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') {
            break;
        }
        if stripped
            .split_once('=')
            .is_some_and(|(k, v)| k.trim() == "schema_version" && v.trim() == "1")
        {
            has_schema_v1 = true;
            break;
        }
    }
    if !has_schema_v1 {
        return Err("invalid-cargo-baseline-schema".to_owned());
    }

    let baseline_leaves = collect_non_table_entries(baseline_toml, "invalid-cargo-baseline-toml")?;
    let mut expected_cargo = BTreeMap::new();
    let mut expected_toolchain = BTreeMap::new();
    for (path, val) in baseline_leaves {
        match path.as_slice() {
            [k] if k == "schema_version" => {}
            [root, rest @ ..] if root == "cargo_config" && !rest.is_empty() => {
                if matches!(val, CargoConfigValue::Other) {
                    return Err("invalid-cargo-baseline-schema".to_owned());
                }
                expected_cargo.insert(rest.to_vec(), val);
            }
            [root, rest @ ..] if root == "rust_toolchain" && !rest.is_empty() => {
                if matches!(val, CargoConfigValue::Other) {
                    return Err("invalid-cargo-baseline-schema".to_owned());
                }
                expected_toolchain.insert(rest.to_vec(), val);
            }
            _ => return Err("invalid-cargo-baseline-schema".to_owned()),
        }
    }

    let actual_cargo = collect_non_table_entries(cargo_config_toml, "invalid-cargo-config-toml")?;
    if expected_cargo.is_empty() || expected_cargo != actual_cargo {
        return Err("cargo-baseline-config-drift".to_owned());
    }

    let actual_toolchain =
        collect_non_table_entries(rust_toolchain_toml, "invalid-rust-toolchain-toml")?;
    if expected_toolchain.is_empty() || expected_toolchain != actual_toolchain {
        return Err("cargo-baseline-toolchain-drift".to_owned());
    }

    if normalized_text_sha256_hex(pre_cargo_script_py)? != PINNED_VERIFY_CARGO_CONFIG_SCRIPT_SHA256
    {
        return Err("pre-cargo-script-digest-mismatch".to_owned());
    }
    if normalized_text_sha256_hex(pre_cargo_action_yml)? != PINNED_VERIFY_CARGO_CONFIG_ACTION_SHA256
    {
        return Err("pre-cargo-action-digest-mismatch".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_support::create_private_temp_dir;

    fn io_ok<T>(res: std::io::Result<T>) -> Result<T, String> {
        res.map_err(|e| e.to_string())
    }

    #[test]
    fn custody_seal_cargo_config_and_rustflags_validation() -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-policy-cargo-config")?;
        let root = root_guard.path();
        // Benign `.cargo/config.toml` configurations pass across every allowlisted section
        // (`alias`, `build`, `host`, `target`, `env`, `registry`, `resolver`, `net`, `term`).
        let benign_config = "\
# workspace defaults
[alias]
xtask = \"run --locked --package xtask --\"

[registry]
global-min-publish-age = \"7 days\"

[resolver]
incompatible-publish-age = \"deny\"

[build]
jobs = 4
pipelining = true
rustdocflags = [\"-D\", \"warnings\"]
rustflags = [\"-D\", \"warnings\", \"--cfg\", \"kani\", \"--cfg=feature=\\\"other\\\"\", \"--check-cfg\", \"cfg(kani)\", \"--check-cfg=cfg(other)\"]

[target.'cfg(unix)']
rustflags = \"-C opt-level=2 -C debuginfo=line-tables-only -C codegen-units=4 -C lto=thin -C panic=unwind -C strip=none -C split-debuginfo=unpacked -C target-cpu=native -C target-feature=+crt-static,-avx2 -C symbol-mangling-version=v0 -C control-flow-guard=off -C instrument-coverage=all -C debug-assertions=on -C overflow-checks=yes -C force-frame-pointers=no -C embed-bitcode=false -g -O --color auto --color=always --error-format human --error-format=json -A dead_code -W clippy::all -F unsafe_code --forbid=unsafe_code\"

[env]
CARGO_TERM_COLOR = { value = \"always\", force = true }
CARGO_TERM_VERBOSE = \"false\"
CARGO_TERM_QUIET = \"false\"
RUST_BACKTRACE = { value = \"1\", force = false }
NO_COLOR = \"1\"
RUSTFLAGS = \"-D warnings\"
CARGO_ENCODED_RUSTFLAGS = \"-D\\u001fwarnings\\u001f--cfg\\u001ffeature=\\\"other\\\"\"

[net]
offline = true

[term]
color = \"always\"
";
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags(benign_config),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags(
                "[alias]\nxtask = [\"run\", \"--locked\", \"--package\", \"xtask\", \"--\"]\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags("[build]\nrustflags = []\n"),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags("[env]\nRUSTFLAGS = { force = true }\n"),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags("[env]\nRUST_BACKTRACE = \"full\"\n"),
            Ok(())
        );
        // Reviewed keys within allowlisted sections (`[build]`, `[host]`, `[target]`, `[env]`,
        // `[registry]`, `[resolver]`, `[net]`, `[term]`) must remain accepted.
        for benign_other in [
            "[build]\njobs = 4\n",
            "[build]\npipelining = false\n",
            "[build]\nrustdocflags = \"-D warnings\"\n",
            "[build]\nrustflags = \"\"\"\n-D warnings\n\"\"\"\n",
            "[build]\nrustflags = '''\n-D warnings\n'''\n",
            "[build] # section comment\nrustflags = \"--cfg custom_cfg --cfg test_custom\" # tail\n",
            "[build]\r\nrustflags = \"-D warnings\"",
            "[host]\nrustflags = \"-D warnings\"\n",
            "[host.x86_64-unknown-linux-gnu]\nrustflags = [\"-D\", \"warnings\"]\n",
            "[target]\n",
            "[target]\nx86_64-unknown-linux-gnu = { rustflags = [\"-D\", \"warnings\"] }\n",
            "[target.x86_64-unknown-linux-gnu]\nrustdocflags = \"-D warnings\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrustdocflags = [\"-D\", \"warnings\"]\n",
            "[env.RUSTFLAGS]\nvalue = \"-D warnings\"\n",
            "[env.RUST_BACKTRACE]\nvalue = \"1\"\nforce = true\n",
            "[registry]\ndefault = \"crates-io\"\nglobal-min-publish-age = \"7 days\"\n",
            "[resolver]\nincompatible-publish-age = \"deny\"\nincompatible-rust-versions = \"fallback\"\n",
            "[net]\nretry = 2\ngit-fetch-with-cli = true\noffline = false\n",
            "[term]\nquiet = false\nverbose = true\ncolor = \"auto\"\nhyperlinks = true\nunicode = true\n",
            "[term.progress]\nwhen = \"auto\"\nwidth = 80\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(benign_other),
                Ok(()),
                "unrelated Cargo config `{benign_other}` must pass"
            );
        }
        // Any top-level Cargo config section outside the reviewed allowlist (including
        // `[unstable]`, `[profile.*]`, `[registries]`, and unknown tables/keys) and any
        // unreviewed subkey across `[build]`, `[host]`, `[target]`, `[registry]`, `[resolver]`,
        // `[net]`, or `[term]` fails closed.
        for bad_section in [
            "[unstable]\nprofile-rustflags = true\n",
            "[profile.dev]\nrustflags = [\"-C\", \"opt-level=0\"]\n",
            "[profile.release]\nopt-level = 3\n",
            "[registries.mirror]\nindex = \"https://example.invalid\"\n",
            "[[registries]]\nname = 'mirror'\n",
            "[other]\nrustc = \"custom\"\n",
            "[unknown]\n",
            "[other.sub]\n",
            "[other.x86_64-unknown-linux-gnu]\nrustdocflags = \"-D warnings\"\n",
            "unknown = true\n",
            "build = \"bad\"\n",
            "[build]\ntarget-dir = \"/tmp/evil\"\n",
            "[build]\nincremental = true\n",
            "[build]\njobs = \"four\"\n",
            "[build]\npipelining = \"yes\"\n",
            "[build]\nrustdocflags = true\n",
            "host = \"bad\"\n",
            "[host]\nunknown = 1\n",
            "[host.x86_64-unknown-linux-gnu]\nunknown = 1\n",
            "[host.x86_64-unknown-linux-gnu.nested]\nvalue = \"x\"\n",
            "target = \"bad\"\n",
            "[target]\nunknown = 1\n",
            "[target.x86_64-unknown-linux-gnu]\nar = \"llvm-ar\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrustdocflags = true\n",
            "[target.x86_64-unknown-linux-gnu.rustdocflags]\nrustc-cfg = [\"foo\"]\n",
            "[target.x86_64-unknown-linux-gnu.libfoo]\nrustc-flags = \"-l static=foo\"\n",
            "[target.x86_64-unknown-linux-gnu.libfoo]\nrustc-cfg = [\"feature=\\\"custody-seal-gate\\\"\"]\n",
            "registry = \"crates-io\"\n",
            "[registry]\ndefault = \"private-mirror\"\n",
            "[registry]\ndefault = 1\n",
            "[registry]\nglobal-min-publish-age = 7\n",
            "[registry]\nunknown = \"x\"\n",
            "resolver = \"3\"\n",
            "[resolver]\nincompatible-publish-age = true\n",
            "[resolver]\nunknown = \"x\"\n",
            "net = true\n",
            "[net]\nretry = \"2\"\n",
            "[net]\ngit-fetch-with-cli = \"yes\"\n",
            "[net]\noffline = 1\n",
            "[net]\nrustc = \"custom\"\n",
            "[net]\nlinker = \"cc\"\n",
            "[net]\nrustflags = [\"@argfile\"]\n",
            "[net.x86_64-unknown-linux-gnu]\nlinker = \"cc\"\n",
            "[net.x86_64-unknown-linux-gnu]\nrunner = \"sh\"\n",
            "[net.x86_64-unknown-linux-gnu]\nrustflags = [\"@argfile\"]\n",
            "[net]\nRUSTFLAGS = \"@argfile\"\n",
            "[net.RUSTC]\nvalue = \"ok\"\n",
            "term = true\n",
            "[term]\nquiet = \"false\"\n",
            "[term]\ncolor = true\n",
            "[term]\nprogress = \"auto\"\n",
            "[term.progress]\nwhen = 1\n",
            "[term.progress]\nwidth = \"80\"\n",
            "[term.progress]\nunknown = true\n",
            "[term]\nitems = [{ path = \"a\", flag = true }, {}]\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_section),
                Err("uninspected-custody-seal-cargo-config-section".to_owned()),
                "unreviewed Cargo config section must fail closed:\n{bad_section}"
            );
        }
        // Registry credential-provider and token keys fail closed explicitly.
        for bad_reg_cred in [
            "[registry]\ncredential-provider = [\"/tmp/evil\"]\n",
            "[registry]\nglobal-credential-providers = [\"cargo:token\"]\n",
            "[registry]\ntoken = \"secret\"\n",
            "[registry]\nsecret-key = \"secret\"\n",
            "[registry.credential-provider]\ncmd = \"/tmp/evil\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_reg_cred),
                Err("uninspected-custody-seal-cargo-config-registry-credential".to_owned()),
                "registry credential config must fail closed:\n{bad_reg_cred}"
            );
        }
        // Any `[env]` key outside reviewed rustflags variables and the benign terminal/backtrace
        // allowlist (including dynamic-loader, PATH, toolchain, and arbitrary scalar/table keys)
        // fails closed.
        for bad_env in [
            "[env]\nLD_PRELOAD = \"/tmp/evil.so\"\n",
            "[env]\nLD_PRELOAD = { value = \"/tmp/evil.so\", force = true }\n",
            "[env.LD_LIBRARY_PATH]\nvalue = \"/tmp/lib\"\n",
            "[env]\nDYLD_INSERT_LIBRARIES = \"/tmp/evil.dylib\"\n",
            "[env]\nDYLD_LIBRARY_PATH = \"/tmp/lib\"\n",
            "[env]\nPATH = \"/tmp/evil:/usr/bin\"\n",
            "[env]\nPATHEXT = \".EXE\"\n",
            "[env]\nCARGO_HOME = \"/tmp/cargo\"\n",
            "[env]\nRUSTUP_HOME = \"/tmp/rustup\"\n",
            "[env]\nRUSTUP_TOOLCHAIN = \"nightly\"\n",
            "[env]\nRUSTC_LOG = \"debug\"\n",
            "[env]\nCC = \"/tmp/evil-cc\"\n",
            "[env]\nLD = \"/tmp/evil-ld\"\n",
            "[env]\nNOTE = {}\n",
            "[env]\nOTHER_VAR = \"@argfile\"\n",
            "[env]\nOTHER_NUM = 4\n",
            "[env]\nRUST_BACKTRACE = { value = \"1\", relative = true }\n",
            "[env]\nRUST_BACKTRACE = { value = 1 }\n",
            "[env]\nRUST_BACKTRACE = { force = \"yes\" }\n",
            "[env]\nRUST_BACKTRACE = 1\n",
            "env = \"bad\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_env),
                Err("uninspected-custody-seal-cargo-config-env".to_owned()),
                "unreviewed [env] entry in Cargo config must fail closed:\n{bad_env}"
            );
        }
        // Unreviewed subkeys on rustflags/rustdocflags `[env]` tables (such as `relative = true`) fail closed,
        // while benign rustdocflags values pass and malicious rustdocflags values fail closed.
        for ok_env_rd in [
            "[env]\nRUSTDOCFLAGS = \"-D warnings\"\n",
            "[env]\nCARGO_ENCODED_RUSTDOCFLAGS = \"-D\x1fwarnings\"\n",
            "[env]\nCARGO_BUILD_RUSTDOCFLAGS = { value = \"-D warnings\", force = true }\n",
            "[env]\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTDOCFLAGS = \"-D warnings\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(ok_env_rd),
                Ok(()),
                "benign [env] rustdocflags must pass:\n{ok_env_rd}"
            );
        }
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags(
                "[env]\nRUSTDOCFLAGS = \"--cfg feature=\\\"custody-seal-gate\\\"\"\n"
            ),
            Err("unauthorized-custody-seal-rustflags-cfg".to_owned())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags(
                "[env]\nCARGO_ENCODED_RUSTDOCFLAGS = \"--cfg\x1ffeature=\\\"custody-seal-gate\\\"\"\n"
            ),
            Err("unauthorized-custody-seal-rustflags-cfg".to_owned())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags(
                "[env]\nRUSTDOCFLAGS = \"-C linker=/tmp/evil\"\n"
            ),
            Err("uninspected-custody-seal-rustflag".to_owned())
        );
        for bad_env_rf in [
            "[env]\nRUSTFLAGS = { value = \"-D warnings\", relative = true }\n",
            "[env]\nRUSTFLAGS = { force = \"true\" }\n",
            "[env.RUSTFLAGS]\nextra = \"x\"\n",
            "[env]\nRUSTDOCFLAGS = { value = \"-D warnings\", relative = true }\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_env_rf),
                Err("invalid-cargo-config-rustflags".to_owned()),
                "malformed [env] rustflags table must fail closed:\n{bad_env_rf}"
            );
        }
        // Unreviewed `RUSTFLAGS` compiler options (linker, link-arg, native library, extern,
        // sysroot, unstable `-Z`, remap-path-prefix, crate-type, emit, output redirection, invalid
        // codegen/lint/cfg/color/error-format values, or trailing valueless flags) fail closed in
        // `.cargo/config.toml` (`[build]`, `[target.*]`, `[env]`, and `rustdocflags`) and in the
        // process environment.
        for bad_rf in [
            "-C linker=/tmp/evil-ld",
            "-C link-arg=-Wl,-z,relro",
            "-C link_arg=-Wl,-z,relro",
            "-C link-args=-Wl,-z,relro",
            "--codegen=linker=/tmp/evil-ld",
            "-C=link-arg=-foo",
            "-Clinker=/tmp/evil-ld",
            "-C linker-flavor=ld",
            "-C link-self-contained=no",
            "-C link-dead-code",
            "-C prefer-dynamic",
            "-C incremental=/tmp/inc",
            "-C codegen-units=0",
            "-C codegen-units=abc",
            "-C opt-level=4",
            "-C debuginfo=9",
            "-C instrument-coverage=bogus",
            "-C lto=bogus",
            "-C panic=bogus",
            "-C strip=bogus",
            "-C split-debuginfo=bogus",
            "-C target-cpu=native,extra",
            "-C target-cpu=/tmp/evil",
            "-C target-feature=/tmp/evil",
            "-C symbol-mangling-version=v9",
            "-C control-flow-guard=bogus",
            "-C =",
            "-C",
            "--codegen",
            "-l static=evil",
            "-L /tmp/libs",
            "--extern evil=/tmp/libevil.rlib",
            "--sysroot /tmp/sysroot",
            "-Z unstable-options",
            "--remap-path-prefix /a=/b",
            "--crate-type dylib",
            "--emit asm",
            "-o /tmp/out",
            "--out-dir /tmp/out",
            "-D",
            "-D -C",
            "-D=",
            "-D bad/lint",
            "--cfg",
            "--cfg -D",
            "--cfg @file",
            "--cfg=-D",
            "--cfg=@file",
            "--cfg=a\x07b",
            "--check-cfg",
            "--check-cfg -D",
            "--check-cfg=caf\u{00E9}",
            "--color",
            "--color bogus",
            "--color=bogus",
            "--error-format",
            "--error-format bogus",
            "--error-format=bogus",
            "--unknown-flag",
        ] {
            assert_eq!(
                validate_rustflags_env_value("RUSTFLAGS", bad_rf),
                Err("uninspected-custody-seal-rustflag".to_owned()),
                "unreviewed env RUSTFLAGS value must fail closed: {bad_rf:?}"
            );
            let cfg_build = format!("[build]\nrustflags = \"{bad_rf}\"\n");
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(&cfg_build),
                Err("uninspected-custody-seal-rustflag".to_owned()),
                "unreviewed [build] rustflags must fail closed: {bad_rf:?}"
            );
            let cfg_doc = format!("[build]\nrustdocflags = \"{bad_rf}\"\n");
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(&cfg_doc),
                Err("uninspected-custody-seal-rustflag".to_owned()),
                "unreviewed [build] rustdocflags must fail closed: {bad_rf:?}"
            );
            let cfg_target_doc =
                format!("[target.x86_64-unknown-linux-gnu]\nrustdocflags = \"{bad_rf}\"\n");
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(&cfg_target_doc),
                Err("uninspected-custody-seal-rustflag".to_owned()),
                "unreviewed [target.*] rustdocflags must fail closed: {bad_rf:?}"
            );
        }

        // Every Cargo config rustflags / env channel attempting `--cfg feature="custody-seal-gate"`
        // fails closed.
        for bad_cfg in [
            "[build]\nrustflags = [\"--cfg\", \"feature=\\\"custody-seal-gate\\\"\"]\n",
            "[build]\nrustflags = [\"--cfg=feature=\\\"custody-seal-gate\\\"\"]\n",
            "[build]\nrustflags = [\"--cfg\", 'feature = \"custody-seal-gate\"']\n",
            "[build]\nrustflags = [\"--cfg\", 'feature = r#\"custody-seal-gate\"#']\n",
            "[build]\nrustflags = [\"--cfg\", 'feature=\"custody\\x2dseal-gate\"']\n",
            "[build]\nrustflags = [\"--cfg\", 'feature=\"other\" extra']\n",
            "[build]\nrustflags = [\"--cfg=caf\u{00E9}\"]\n",
            "[build]\nrustflags = '--cfg feature=\"custody-seal-gate\"'\n",
            "build.rustflags = ['--cfg=feature=\"custody-seal-gate\"']\n",
            "[host]\nrustflags = ['--cfg', 'feature=\"custody-seal-gate\"']\n",
            "[host.x86_64-unknown-linux-gnu]\nrustflags = '--cfg=feature=\"custody-seal-gate\"'\n",
            "[target.'cfg(all())']\nrustflags = ['--cfg', 'feature=\"custody-seal-gate\"']\n",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = '--cfg=feature=\"custody-seal-gate\"'\n",
            "target.\"cfg(unix)\".rustflags = ['--cfg=feature=\"custody-seal-gate\"']\n",
            "[env]\nRUSTFLAGS = '--cfg feature=\"custody-seal-gate\"'\n",
            "[env]\nRUSTFLAGS = { value = '--cfg=feature=\"custody-seal-gate\"', force = true }\n",
            "[env.RUSTFLAGS]\nvalue = '--cfg feature=\"custody-seal-gate\"'\n",
            "[env]\nCARGO_ENCODED_RUSTFLAGS = \"--cfg\\u001ffeature=\\\"custody-seal-gate\\\"\"\n",
            "[env.CARGO_ENCODED_RUSTFLAGS]\nvalue = \"--cfg\\u001ffeature = \\\"custody-seal-gate\\\"\"\n",
            "[env]\nCARGO_BUILD_RUSTFLAGS = '--cfg=feature=\"custody-seal-gate\"'\n",
            "[env]\nCARGO_HOST_RUSTFLAGS = '--cfg=feature=\"custody-seal-gate\"'\n",
            "[env]\nCARGO_HOST_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = '--cfg feature=\"custody-seal-gate\"'\n",
            "[env]\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = '--cfg feature=\"custody-seal-gate\"'\n",
            "[build]\nrustflags = [\"--cfg\", \"test\"]\n",
            "[build]\nrustflags = [\"--cfg=test\"]\n",
            "[build]\nrustflags = [\"--cfg\", \"r#test\"]\n",
            "[build]\nrustflags = [\"--cfg\", 'test=\"1\"']\n",
            "[build]\nrustflags = \"\"\"\n--cfg\ntest\n\"\"\"\n",
            "[build]\nrustflags = '''\n--cfg feature=\"custody-seal-gate\"\n'''\n",
            "[build]\nrustdocflags = \"--cfg test\"\n",
            "[host]\nrustflags = [\"--cfg\", \"test\"]\n",
            "[host.x86_64-unknown-linux-gnu]\nrustflags = \"--cfg=test\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"--cfg=test\"]\n",
            "[target.x86_64-unknown-linux-gnu]\nrustdocflags = \"--cfg=test\"\n",
            "[env]\nRUSTFLAGS = \"--cfg test\"\n",
            "[env]\nRUSTFLAGS = { value = \"\"\"--cfg=test\"\"\", force = true }\n",
            "[env]\nCARGO_ENCODED_RUSTFLAGS = \"--cfg\\u001ftest\"\n",
            "[env]\nCARGO_BUILD_RUSTFLAGS = \"--cfg=test\"\n",
            "[env]\nCARGO_HOST_RUSTFLAGS = \"--cfg test\"\n",
            "[env]\nCARGO_HOST_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = \"--cfg=test\"\n",
            "[env]\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = \"--cfg test\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_cfg),
                Err("unauthorized-custody-seal-rustflags-cfg".to_owned()),
                "Cargo config cfg injection must fail closed:\n{bad_cfg}"
            );
        }
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags("[build]\nrustflags = [\"--test\"]\n"),
            Err("uninspected-custody-seal-rustflag".to_owned()),
            "`--test` compiler flag must fail closed"
        );

        // `@argfile` response files and workspace `rustc` wrapper overrides fail closed.
        for bad_argfile in [
            "[build]\nrustflags = [\"@flags.rsp\"]\n",
            "[target.'cfg(all())']\nrustflags = \"@flags.rsp\"\n",
            "[env]\nRUSTFLAGS = \"@flags.rsp\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_argfile),
                Err("uninspected-custody-seal-rustflags-argfile".to_owned()),
                "argfile in Cargo config must fail closed:\n{bad_argfile}"
            );
        }
        for bad_wrapper in [
            "[build]\nrustc = \"/tmp/fake-rustc\"\n",
            "[build]\nrustc-wrapper = \"/tmp/wrapper\"\n",
            "[build]\nrustc-workspace-wrapper = \"/tmp/wrapper\"\n",
            "[build]\nrustdoc = \"/tmp/fake-rustdoc\"\n",
            "[host]\nlinker = \"cc\"\n",
            "[host.x86_64-unknown-linux-gnu]\nlinker = \"cc\"\n",
            "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/fake-linker\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrunner = \"/tmp/fake-runner\"\n",
            "[target.'cfg(unix)']\nrunner = [\"/tmp/fake-runner\", \"--flag\"]\n",
            "[env]\nRUSTC = \"/tmp/fake-rustc\"\n",
            "[env]\nRUSTC_WRAPPER = \"/tmp/wrapper\"\n",
            "[env]\nRUSTC_WORKSPACE_WRAPPER = { value = \"/tmp/wrapper\", force = true }\n",
            "[env]\nRUSTDOC = \"/tmp/fake-rustdoc\"\n",
            "[env]\nCARGO_BUILD_RUSTDOC = \"/tmp/fake-rustdoc\"\n",
            "[env]\nRUSTC_BOOTSTRAP = \"1\"\n",
            "[env]\nRUSTC_BOOTSTRAP = { value = \"munio-contracts\", force = true }\n",
            "[env.RUSTC_BOOTSTRAP]\nvalue = \"1\"\n",
            "[env]\n__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS = \"nightly\"\n",
            "[env]\nCARGO_UNSTABLE_PROFILE_RUSTFLAGS = \"true\"\n",
            "[env]\nCARGO_PROFILE_DEV_RUSTFLAGS = \"-D warnings\"\n",
            "[env]\nCARGO_PROFILE_DEV_PACKAGE_FOO_RUSTFLAGS = \"-D warnings\"\n",
            "[env]\nCARGO_BUILD_RUSTC = \"/tmp/fake-rustc\"\n",
            "[env]\nCARGO_BUILD_RUSTC_WRAPPER = \"/tmp/wrapper\"\n",
            "[env]\nCARGO_BUILD_RUSTC_WORKSPACE_WRAPPER = \"/tmp/wrapper\"\n",
            "[env]\nCARGO_HOST_LINKER = \"/tmp/fake-linker\"\n",
            "[env]\nCARGO_HOST_X86_64_UNKNOWN_LINUX_GNU_LINKER = \"/tmp/fake-linker\"\n",
            "[env]\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = \"/tmp/fake-linker\"\n",
            "[env]\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER = \"/tmp/fake-runner\"\n",
            "[env.RUSTC]\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_wrapper),
                Err("uninspected-custody-seal-rustc-override".to_owned()),
                "rustc override in Cargo config must fail closed:\n{bad_wrapper}"
            );
        }
        // Cargo config `include` directives fail closed across every syntax form.
        for bad_include in [
            "include = \"extra.toml\"\n",
            "include = [\"extra.toml\"]\n",
            "include = [{ path = \"extra.toml\" }, { path = \"opt.toml\", optional = true }]\n",
            "include = { path = \"extra.toml\" }\n",
            "include = {}\n",
            "include.path = \"extra.toml\"\n",
            "[include]\n",
            "[[include]]\n",
            "[[include]]\npath = \"extra.toml\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_include),
                Err("uninspected-custody-seal-cargo-config-include".to_owned()),
                "Cargo config include directive must fail closed:\n{bad_include}"
            );
        }

        for bad_paths in ["paths = [\"../override\"]\n", "[paths]\n"] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_paths),
                Err("uninspected-custody-seal-cargo-config-paths".to_owned()),
                "Cargo config paths directive must fail closed:\n{bad_paths}"
            );
        }
        for bad_source in [
            "[source.crates-io]\nreplace-with = \"vendored\"\n",
            "[source.vendored]\ndirectory = \"vendor\"\n",
            "[source.local]\nlocal-registry = \"local-reg\"\n",
            "source.crates-io.replace-with = \"vendored\"\n",
            "[source]\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_source),
                Err("uninspected-custody-seal-cargo-config-source".to_owned()),
                "Cargo config source replacement directive must fail closed:\n{bad_source}"
            );
        }
        for bad_patch in [
            "[patch.crates-io]\nmunio-contracts = { path = \"../override\" }\n",
            "[patch]\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_patch),
                Err("uninspected-custody-seal-cargo-config-patch".to_owned()),
                "Cargo config patch directive must fail closed:\n{bad_patch}"
            );
        }
        for bad_alias in [
            "alias = \"run\"\n",
            "[alias]\ncheck = \"check --features custody-seal-gate\"\n",
            "[alias]\nother = \"run --locked --package xtask --\"\n",
            "[alias]\nxtask = \"run --package xtask --\"\n",
            "[alias]\nxtask = \"run --locked --package xtask --features custody-seal-gate --\"\n",
            "[alias]\nxtask = [\"run\", \"--package\", \"xtask\", \"--\"]\n",
            "[alias]\nxtask = [\"run\", 123]\n",
            "[alias]\nxtask = true\n",
            "[alias.xtask]\nvalue = \"run --locked --package xtask --\"\n",
            "alias.other = \"test\"\n",
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_alias),
                Err("uninspected-custody-seal-cargo-config-alias".to_owned()),
                "Cargo config uninspected alias must fail closed:\n{bad_alias}"
            );
        }
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags("[net]\nxtask = \"ignored\"\n"),
            Err("uninspected-custody-seal-cargo-config-section".to_owned()),
            "non-alias key named xtask must fail as unreviewed section key, not alias"
        );

        // Malformed TOML / wrong rustflags value types fail closed.
        for (bad_toml, expected) in [
            (
                "[build]\nrustflags = [123]\n",
                "invalid-cargo-config-rustflags",
            ),
            (
                "[build]\nrustflags = true\n",
                "invalid-cargo-config-rustflags",
            ),
            ("[build.rustflags]\n", "invalid-cargo-config-rustflags"),
            ("[env]\nRUSTFLAGS = 42\n", "invalid-cargo-config-rustflags"),
            (
                "[env]\nRUSTFLAGS = { value = 42 }\n",
                "invalid-cargo-config-rustflags",
            ),
            (
                "[build]\nrustflags = \"unterminated\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\"\"unterminated\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = '''unterminated\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\"\"six\"\"\"\"\"\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = '''six''''''\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\"\"bad\rline\"\"\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = '''bad\rline'''\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\"\"bad\\ x\"\"\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\n\"\"\"rustflags\"\"\" = \"-D warnings\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\n'''rustflags''' = \"-D warnings\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build] rustflags = \"-D warnings\"\n",
                "invalid-cargo-config-toml",
            ),
            ("[[registries]] name = \"m\"\n", "invalid-cargo-config-toml"),
            (
                "[build]\njobs = 1 pipelining = false\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\njobs = 1\rpipelining = false\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags =\n\"-D warnings\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\q\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\u12\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\uZZZZ\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\u+041\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\uD800\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\U1234\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\U00110000\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = \"\\U0000D800\"\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = 'unterminated\n",
                "invalid-cargo-config-toml",
            ),
            (
                "[build]\nrustflags = [\"a\" \"b\"]\n",
                "invalid-cargo-config-toml",
            ),
            ("[build\n", "invalid-cargo-config-toml"),
            ("[[build]\n", "invalid-cargo-config-toml"),
            ("= 1\n", "invalid-cargo-config-toml"),
            ("k 1\n", "invalid-cargo-config-toml"),
            ("k = { a 1 }\n", "invalid-cargo-config-toml"),
            ("k = { a = 1 b = 2 }\n", "invalid-cargo-config-toml"),
            ("k = ,\n", "invalid-cargo-config-toml"),
        ] {
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(bad_toml),
                Err(expected.to_owned()),
                "malformed Cargo config must fail closed:\n{bad_toml}"
            );
        }

        // Differential TOML parsing checks: inline tables in arrays, escapes (`\b`, `\f`,
        // `\uXXXX`, `\UXXXXXXXX`), multiline basic & literal strings (leading LF/CRLF trimming,
        // embedded quotes, trailing 4/5 quotes, line-ending backslashes), and multiline member
        // manifest descriptions.
        let diff_toml = concat!(
            "items = [{ path = \"a\", flag = true }, {}]\n",
            "esc = \"\\b\\f\\n\\r\\t\\\"\\\\\\u0041\\U0001F600\"\n",
            "mlb_lf = \"\"\"\nline1\n\"one\" \"\"two\"\" end\"\"\"\"\n",
            "mlb_crlf = \"\"\"\r\na\r\nb\"\"\"\"\"\n",
            "mlb_trim = \"\"\"\nhello \\ \t\n   \r\n  world\\\"\"\"\"\n",
            "mlb_trim_crlf = \"\"\"x\\\r\n  y\"\"\"\n",
            "mll_lf = '''\nraw \\n 'one' ''two'' end''''\n",
            "mll_crlf = '''\r\na\r\nb'''''\n",
        );
        let parsed = parse_cargo_config_entries(diff_toml)?;
        assert_eq!(
            parsed,
            vec![
                (
                    vec!["items".to_owned()],
                    CargoConfigValue::Array(vec![CargoConfigValue::Other, CargoConfigValue::Other]),
                ),
                (
                    vec!["esc".to_owned()],
                    CargoConfigValue::Str("\u{0008}\u{000C}\n\r\t\"\\A\u{1F600}".to_owned()),
                ),
                (
                    vec!["mlb_lf".to_owned()],
                    CargoConfigValue::Str("line1\n\"one\" \"\"two\"\" end\"".to_owned()),
                ),
                (
                    vec!["mlb_crlf".to_owned()],
                    CargoConfigValue::Str("a\r\nb\"\"".to_owned()),
                ),
                (
                    vec!["mlb_trim".to_owned()],
                    CargoConfigValue::Str("hello world\"".to_owned()),
                ),
                (
                    vec!["mlb_trim_crlf".to_owned()],
                    CargoConfigValue::Str("xy".to_owned()),
                ),
                (
                    vec!["mll_lf".to_owned()],
                    CargoConfigValue::Str("raw \\n 'one' ''two'' end'".to_owned()),
                ),
                (
                    vec!["mll_crlf".to_owned()],
                    CargoConfigValue::Str("a\r\nb''".to_owned()),
                ),
            ]
        );
        assert_eq!(
            crate::policy::unsafe_boundary::validate_member_lint_inheritance(
                "[package]\nname = \"demo\"\ndescription = \"\"\"\nMulti-line\ndescription\n\"\"\"\n[lints]\nworkspace = true\n"
            ),
            Ok(())
        );

        // Cargo config `[env]` variable classification and value validation.
        for non_rustflags_var in [
            "PATH",
            "CARGO_TARGET__RUSTFLAGS",
            "CARGO_HOST__RUSTFLAGS",
            "CARGO_TARGET_DIR",
            "NON_ASCII_é",
        ] {
            assert!(
                !is_rustflags_env_var(non_rustflags_var),
                "expected non-rustflags var: {non_rustflags_var}"
            );
        }
        for non_override_var in [
            "PATH",
            "CARGO_UNSTABLE_",
            "CARGO_HOST__LINKER",
            "CARGO_TARGET__LINKER",
            "CARGO_TARGET__RUNNER",
            "CARGO_PROFILE__RUSTFLAGS",
            "NON_ASCII_é",
        ] {
            assert!(
                !is_rustc_override_env_var(non_override_var),
                "expected non-override var: {non_override_var}"
            );
        }
        for (var_name, val) in [
            (
                "RUSTFLAGS",
                "-D warnings --cfg kani --cfg feature=\"other\"",
            ),
            ("CARGO_ENCODED_RUSTFLAGS", ""),
            (
                "CARGO_ENCODED_RUSTFLAGS",
                "-D\x1fwarnings\x1f--cfg\x1ffeature=\"other\"",
            ),
            ("CARGO_BUILD_RUSTFLAGS", "-C debuginfo=line-tables-only"),
            ("CARGO_HOST_RUSTFLAGS", "-C target-cpu=native"),
            (
                "CARGO_HOST_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "-C target-cpu=native",
            ),
            (
                "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS",
                "-C target-cpu=native",
            ),
        ] {
            assert!(
                is_rustflags_env_var(var_name),
                "expected rustflags var: {var_name}"
            );
            assert_eq!(
                validate_rustflags_env_value(var_name, val),
                Ok(()),
                "expected reviewed rustflags value to pass for {var_name}"
            );
        }
        for var_name in [
            "RUSTC",
            "rustc",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTDOC",
            "CARGO_BUILD_RUSTDOC",
            "RUSTC_BOOTSTRAP",
            "rustc_bootstrap",
            "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS",
            "CARGO_UNSTABLE_PROFILE_RUSTFLAGS",
            "cargo_unstable_build_std",
            "CARGO_PROFILE_DEV_RUSTFLAGS",
            "CARGO_PROFILE_DEV_PACKAGE_FOO_RUSTFLAGS",
            "CARGO_BUILD_RUSTC",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            "CARGO_HOST_LINKER",
            "cargo_host_linker",
            "CARGO_HOST_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "cargo_target_aarch64_apple_darwin_runner",
        ] {
            assert!(
                is_rustc_override_env_var(var_name),
                "expected compiler override var: {var_name}"
            );
            let cfg = format!("[env]\n{var_name} = \"/tmp/override\"\n");
            assert_eq!(
                validate_custody_seal_cargo_config_rustflags(&cfg),
                Err("uninspected-custody-seal-rustc-override".to_owned()),
                "config [env] compiler override {var_name} must fail closed"
            );
        }
        for (var_name, val) in [
            ("RUSTFLAGS", "--cfg feature=\"custody-seal-gate\""),
            ("rustflags", "--cfg=feature=\"custody-seal-gate\""),
            (
                "CARGO_ENCODED_RUSTFLAGS",
                "--cfg\x1ffeature = \"custody-seal-gate\"",
            ),
            (
                "CARGO_BUILD_RUSTFLAGS",
                "--cfg=feature=\"custody-seal-gate\"",
            ),
            (
                "CARGO_HOST_RUSTFLAGS",
                "--cfg=feature=\"custody-seal-gate\"",
            ),
            (
                "CARGO_HOST_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "--cfg feature=\"custody-seal-gate\"",
            ),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "--cfg feature=\"custody-seal-gate\"",
            ),
            (
                "cargo_target_x86_64_pc_windows_msvc_rustflags",
                "--cfg=feature=\"custody-seal-gate\"",
            ),
        ] {
            assert!(
                is_rustflags_env_var(var_name),
                "expected rustflags var: {var_name}"
            );
            assert_eq!(
                validate_rustflags_env_value(var_name, val),
                Err("unauthorized-custody-seal-rustflags-cfg".to_owned()),
                "rustflags value for {var_name} must fail closed"
            );
        }
        assert_eq!(
            validate_rustflags_env_value("RUSTFLAGS", "@flags.rsp"),
            Err("uninspected-custody-seal-rustflags-argfile".to_owned())
        );

        // Nested `.cargo` directories (including inside `target/` and custom output dirs),
        // legacy `.cargo/config`, and `.cargo` symlinks fail closed.
        let cfg_root = root.join("cfg-tree");
        io_ok(fs::create_dir_all(cfg_root.join(".cargo")))?;
        io_ok(fs::write(
            cfg_root.join(".cargo/config.toml"),
            "[build]\njobs = 2\n",
        ))?;
        io_ok(fs::create_dir_all(cfg_root.join(".git/.cargo")))?;
        io_ok(fs::create_dir_all(cfg_root.join("target/debug")))?;
        io_ok(fs::create_dir_all(cfg_root.join("custom-target/nested")))?;
        io_ok(fs::create_dir_all(cfg_root.join("crates/member")))?;
        assert_eq!(validate_no_nested_cargo_configs(&cfg_root), Ok(()));
        io_ok(fs::write(cfg_root.join(".cargo/config"), "[build]\n"))?;
        assert_eq!(
            validate_no_nested_cargo_configs(&cfg_root),
            Err("unexpected-legacy-cargo-config".to_owned())
        );
        io_ok(fs::remove_file(cfg_root.join(".cargo/config")))?;
        for nested_rel in [
            "crates/member/.cargo",
            "target/.cargo",
            "target/debug/sub/.cargo",
            "custom-target/.cargo",
            "custom-target/nested/deep/.cargo",
        ] {
            let nested_dir = cfg_root.join(nested_rel);
            io_ok(fs::create_dir_all(&nested_dir))?;
            assert_eq!(
                validate_no_nested_cargo_configs(&cfg_root),
                Err("uninspected-nested-cargo-config".to_owned()),
                "nested .cargo directory must fail closed: {nested_rel}"
            );
            io_ok(fs::remove_dir_all(&nested_dir))?;
        }
        #[cfg(unix)]
        {
            io_ok(fs::remove_file(cfg_root.join(".cargo/config.toml")))?;
            io_ok(std::os::unix::fs::symlink(
                cfg_root.join("crates"),
                cfg_root.join(".cargo/config.toml"),
            ))?;
            assert_eq!(
                validate_no_nested_cargo_configs(&cfg_root),
                Err("symlink-in-cargo-config".to_owned())
            );
            io_ok(fs::remove_dir_all(cfg_root.join(".cargo")))?;
            io_ok(std::os::unix::fs::symlink(
                cfg_root.join("crates"),
                cfg_root.join(".cargo"),
            ))?;
            assert_eq!(
                validate_no_nested_cargo_configs(&cfg_root),
                Err("symlink-in-cargo-config".to_owned())
            );
            io_ok(fs::remove_file(cfg_root.join(".cargo")))?;
        }

        Ok(())
    }

    #[test]
    fn root_cargo_dir_allowlist_and_regular_file_validation() -> Result<(), String> {
        let guard = create_private_temp_dir("munio-policy-root-cargo-dir")?;
        let root = guard.path();

        // Missing root `.cargo` directory fails closed.
        assert_eq!(
            validate_no_nested_cargo_configs(root),
            Err("missing-cargo-config-dir".to_owned())
        );

        // Root `.cargo` as a regular file fails closed.
        io_ok(fs::write(root.join(".cargo"), "not a dir\n"))?;
        assert_eq!(
            validate_no_nested_cargo_configs(root),
            Err("unexpected-cargo-dir-entry".to_owned())
        );
        io_ok(fs::remove_file(root.join(".cargo")))?;

        // Empty root `.cargo` (missing `config.toml`) fails closed.
        io_ok(fs::create_dir_all(root.join(".cargo")))?;
        assert_eq!(
            validate_no_nested_cargo_configs(root),
            Err("missing-cargo-config-toml".to_owned())
        );

        // Only `mutants.toml` without `config.toml` still fails closed.
        io_ok(fs::write(
            root.join(".cargo/mutants.toml"),
            "timeout_multiplier = 2.0\n",
        ))?;
        assert_eq!(
            validate_no_nested_cargo_configs(root),
            Err("missing-cargo-config-toml".to_owned())
        );

        // Valid `config.toml` + `mutants.toml` regular files pass.
        io_ok(fs::write(
            root.join(".cargo/config.toml"),
            "[net]\noffline = true\n",
        ))?;
        assert_eq!(validate_no_nested_cargo_configs(root), Ok(()));

        // Extra unexpected entry inside root `.cargo` fails closed.
        io_ok(fs::write(
            root.join(".cargo/extra.toml"),
            "[net]\noffline = true\n",
        ))?;
        assert_eq!(
            validate_no_nested_cargo_configs(root),
            Err("unexpected-cargo-dir-entry".to_owned())
        );
        io_ok(fs::remove_file(root.join(".cargo/extra.toml")))?;

        // Non-regular entry for an allowlisted filename (directory `.cargo/mutants.toml`) fails closed.
        io_ok(fs::remove_file(root.join(".cargo/mutants.toml")))?;
        io_ok(fs::create_dir_all(root.join(".cargo/mutants.toml")))?;
        assert_eq!(
            validate_no_nested_cargo_configs(root),
            Err("unexpected-cargo-dir-entry".to_owned())
        );
        io_ok(fs::remove_dir_all(root.join(".cargo/mutants.toml")))?;

        // Symlinked allowlisted entry `.cargo/mutants.toml` fails closed.
        #[cfg(unix)]
        {
            io_ok(fs::write(
                root.join("outside.toml"),
                "timeout_multiplier = 2.0\n",
            ))?;
            io_ok(std::os::unix::fs::symlink(
                root.join("outside.toml"),
                root.join(".cargo/mutants.toml"),
            ))?;
            assert_eq!(
                validate_no_nested_cargo_configs(root),
                Err("symlink-in-cargo-config".to_owned())
            );
            io_ok(fs::remove_file(root.join(".cargo/mutants.toml")))?;
            io_ok(std::os::unix::fs::symlink(
                root.join("outside.toml"),
                root.join("benign-link"),
            ))?;
        }

        assert_eq!(validate_no_nested_cargo_configs(root), Ok(()));
        Ok(())
    }

    #[test]
    fn rust_toolchain_toml_and_override_validation() -> Result<(), String> {
        let valid = "\
[toolchain]
channel = \"1.100.1\"
profile = \"minimal\"
components = [\"clippy\", \"rustfmt\", \"llvm-tools\"]
targets = [\"x86_64-pc-windows-msvc\"]
";
        assert_eq!(
            validate_rust_toolchain_toml(valid),
            Ok("1.100.1".to_owned())
        );
        for profile in ["minimal", "default", "complete"] {
            let doc = format!("[toolchain]\nchannel = \"1.100.1\"\nprofile = \"{profile}\"\n");
            assert_eq!(validate_rust_toolchain_toml(&doc), Ok("1.100.1".to_owned()));
        }

        // Reject path overrides, floating/malformed channels, bad profiles, bad lists, unknown/duplicate
        // keys, unknown sections, and malformed TOML.
        let invalid_cases = [
            (
                "[toolchain]\npath = \"/tmp/fake-toolchain\"\n",
                "uninspected-rust-toolchain-path-override",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\npath = \"/tmp/fake\"\n",
                "uninspected-rust-toolchain-path-override",
            ),
            (
                "[toolchain]\nprofile = \"minimal\"\n",
                "missing-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = \"stable\"\n",
                "invalid-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = \"nightly\"\n",
                "invalid-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = \"1.100\"\n",
                "invalid-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1-beta\"\n",
                "invalid-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = \"\"\n",
                "invalid-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = 1100\n",
                "invalid-rust-toolchain-channel",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\nprofile = \"custom\"\n",
                "invalid-rust-toolchain-profile",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\nprofile = true\n",
                "invalid-rust-toolchain-profile",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\ncomponents = \"clippy\"\n",
                "invalid-rust-toolchain-list",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [123]\n",
                "invalid-rust-toolchain-list",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"\"]\n",
                "invalid-rust-toolchain-list",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\ntargets = [\"../evil\"]\n",
                "invalid-rust-toolchain-list",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\nextra = \"x\"\n",
                "uninspected-rust-toolchain-key",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\nchannel = \"1.100.1\"\n",
                "duplicate-rust-toolchain-key",
            ),
            (
                "channel = \"1.100.1\"\n",
                "uninspected-rust-toolchain-section",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\n[other]\nk = \"v\"\n",
                "uninspected-rust-toolchain-section",
            ),
            (
                "[toolchain]\nchannel = \"1.100.1\"\n[toolchain.sub]\nk = \"v\"\n",
                "uninspected-rust-toolchain-section",
            ),
            (
                "[toolchain\nchannel = \"1.100.1\"\n",
                "invalid-rust-toolchain-toml",
            ),
        ];
        for (content, expected_err) in invalid_cases {
            assert_eq!(
                validate_rust_toolchain_toml(content),
                Err(expected_err.to_owned()),
                "unexpected result for rust-toolchain.toml case:\n{content}"
            );
        }

        // Filesystem checks via `validate_rust_toolchain_configs`.
        let guard = create_private_temp_dir("munio-policy-rust-toolchain")?;
        let root = guard.path();
        assert_eq!(
            validate_rust_toolchain_configs(root),
            Err("missing-rust-toolchain-toml".to_owned())
        );

        // Directory at `rust-toolchain.toml` fails closed.
        io_ok(fs::create_dir_all(root.join("rust-toolchain.toml")))?;
        assert_eq!(
            validate_rust_toolchain_configs(root),
            Err("unexpected-rust-toolchain-entry".to_owned())
        );
        io_ok(fs::remove_dir_all(root.join("rust-toolchain.toml")))?;

        // Symlinked `rust-toolchain.toml` fails closed.
        #[cfg(unix)]
        {
            io_ok(fs::write(root.join("real-toolchain.toml"), valid))?;
            io_ok(std::os::unix::fs::symlink(
                root.join("real-toolchain.toml"),
                root.join("rust-toolchain.toml"),
            ))?;
            assert_eq!(
                validate_rust_toolchain_configs(root),
                Err("symlink-in-rust-toolchain".to_owned())
            );
            io_ok(fs::remove_file(root.join("rust-toolchain.toml")))?;
            io_ok(fs::remove_file(root.join("real-toolchain.toml")))?;
        }

        // Valid root `rust-toolchain.toml` passes, including when `.git/` exists.
        io_ok(fs::write(root.join("rust-toolchain.toml"), valid))?;
        io_ok(fs::create_dir_all(root.join(".git")))?;
        io_ok(fs::write(root.join(".git/rust-toolchain"), "ignored\n"))?;
        assert_eq!(
            validate_rust_toolchain_configs(root),
            Ok("1.100.1".to_owned())
        );

        // Root legacy `rust-toolchain` fails closed.
        io_ok(fs::write(root.join("rust-toolchain"), "nightly\n"))?;
        assert_eq!(
            validate_rust_toolchain_configs(root),
            Err("unexpected-legacy-rust-toolchain".to_owned())
        );
        io_ok(fs::remove_file(root.join("rust-toolchain")))?;

        // Nested legacy `rust-toolchain` fails closed.
        io_ok(fs::create_dir_all(root.join("crates/sub")))?;
        io_ok(fs::write(
            root.join("crates/sub/rust-toolchain"),
            "nightly\n",
        ))?;
        assert_eq!(
            validate_rust_toolchain_configs(root),
            Err("unexpected-legacy-rust-toolchain".to_owned())
        );
        io_ok(fs::remove_file(root.join("crates/sub/rust-toolchain")))?;

        // Nested `rust-toolchain.toml` fails closed.
        io_ok(fs::write(
            root.join("crates/sub/rust-toolchain.toml"),
            valid,
        ))?;
        assert_eq!(
            validate_rust_toolchain_configs(root),
            Err("uninspected-nested-rust-toolchain".to_owned())
        );
        io_ok(fs::remove_file(root.join("crates/sub/rust-toolchain.toml")))?;

        #[cfg(unix)]
        {
            io_ok(std::os::unix::fs::symlink(
                root.join("rust-toolchain.toml"),
                root.join("benign-toolchain-link"),
            ))?;
        }

        assert_eq!(
            validate_rust_toolchain_configs(root),
            Ok("1.100.1".to_owned())
        );
        Ok(())
    }

    fn extract_braced_python_literal<'a>(
        action_yml: &'a str,
        marker: &str,
    ) -> Result<&'a str, String> {
        let start = action_yml
            .find(marker)
            .ok_or_else(|| format!("missing-action-literal:{marker}"))?
            + marker.len()
            - 1;
        let tail = &action_yml[start..];
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut end = None;
        for (idx, ch) in tail.char_indices() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                '"' => in_string = true,
                '{' => depth += 1,
                '}' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| format!("unbalanced-action-literal:{marker}"))?;
                    if depth == 0 {
                        end = Some(idx + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        Ok(&tail[..end.ok_or_else(|| format!("unterminated-action-literal:{marker}"))?])
    }

    fn strip_trailing_commas_for_json(src: &str) -> String {
        let mut normalized = String::with_capacity(src.len());
        let chars: Vec<char> = src.chars().collect();
        let mut i = 0usize;
        let mut in_str = false;
        let mut esc = false;
        while i < chars.len() {
            let ch = chars[i];
            if in_str {
                normalized.push(ch);
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if ch == '"' {
                in_str = true;
                normalized.push(ch);
                i += 1;
                continue;
            }
            if ch == ',' {
                let mut lookahead = i + 1;
                while lookahead < chars.len() && chars[lookahead].is_ascii_whitespace() {
                    lookahead += 1;
                }
                if lookahead < chars.len() && matches!(chars[lookahead], '}' | ']') {
                    i += 1;
                    continue;
                }
            }
            normalized.push(ch);
            i += 1;
        }
        normalized
    }

    fn extract_pre_cargo_action_allowed_entries(
        action_yml: &str,
    ) -> Result<BTreeSet<String>, String> {
        let set_src = extract_braced_python_literal(action_yml, "allowed_entries = {")?;
        let inner = set_src
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .ok_or_else(|| "invalid-allowed-entries-set".to_owned())?;
        let json_array = format!("[{}]", strip_trailing_commas_for_json(inner));
        let parsed = crate::evidence::parse_json_strict(&json_array)
            .map_err(|e| format!("invalid-allowed-entries-json: {e}"))?;
        let crate::evidence::JsonValue::Array(items) = parsed else {
            return Err("allowed-entries-not-array".to_owned());
        };
        let mut result = BTreeSet::new();
        for item in items {
            let crate::evidence::JsonValue::String(s) = item else {
                return Err("allowed-entries-item-not-string".to_owned());
            };
            result.insert(s);
        }
        Ok(result)
    }

    #[test]
    fn verify_cargo_config_action_baseline_matches_checked_in_config_and_policy_checker()
    -> Result<(), String> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| "missing-repo-root".to_owned())?;
        let baseline_toml = io_ok(fs::read_to_string(repo_root.join("ci/cargo-baseline.toml")))?;
        let script_py = io_ok(fs::read_to_string(
            repo_root.join("ci/scripts/verify-cargo-config.py"),
        ))?;
        let action_yml = io_ok(fs::read_to_string(
            repo_root.join(".github/actions/verify-cargo-config/action.yml"),
        ))?;
        let checked_in_toml = io_ok(fs::read_to_string(repo_root.join(".cargo/config.toml")))?;
        let checked_in_toolchain =
            io_ok(fs::read_to_string(repo_root.join("rust-toolchain.toml")))?;

        assert_eq!(
            validate_cargo_baseline_consistency(
                &baseline_toml,
                &checked_in_toml,
                &checked_in_toolchain,
                &script_py,
                &action_yml,
            ),
            Ok(())
        );
        // CRLF line endings in checked-out verifier files normalize to the same pinned digest.
        assert_eq!(
            validate_cargo_baseline_consistency(
                &baseline_toml,
                &checked_in_toml,
                &checked_in_toolchain,
                &script_py.replace('\n', "\r\n"),
                &action_yml.replace('\n', "\r\n"),
            ),
            Ok(())
        );
        assert_eq!(
            validate_custody_seal_cargo_config_rustflags(&checked_in_toml),
            Ok(())
        );
        let validated_channel = validate_rust_toolchain_toml(&checked_in_toolchain)?;
        assert!(is_pinned_rust_release_channel(&validated_channel));

        // Verify parity between verifier script `allowed_entries` and `ALLOWED_ROOT_CARGO_DIR_ENTRIES`.
        let action_allowed_entries = extract_pre_cargo_action_allowed_entries(&script_py)?;
        let policy_allowed_entries: BTreeSet<String> = ALLOWED_ROOT_CARGO_DIR_ENTRIES
            .iter()
            .map(|entry| (*entry).to_owned())
            .collect();
        assert_eq!(
            action_allowed_entries, policy_allowed_entries,
            "ci/scripts/verify-cargo-config.py allowed_entries drifted from ALLOWED_ROOT_CARGO_DIR_ENTRIES"
        );

        // Drift in baseline schema, Cargo config, toolchain, or verifier script/action fails closed.
        for bad_schema in [
            baseline_toml.replace("schema_version = 1", "schema_version = 2"),
            baseline_toml.replace("schema_version = 1\n", ""),
            format!(
                "[cargo_config]\nschema_version = 1\n{}",
                baseline_toml.replace("schema_version = 1\n", "")
            ),
            format!("extra_top = \"unexpected\"\n{baseline_toml}"),
            format!("cargo_config = \"bad\"\n{baseline_toml}"),
            format!("rust_toolchain = \"bad\"\n{baseline_toml}"),
            format!("{baseline_toml}\n[schema_version]\nextra = \"bad\"\n"),
        ] {
            assert_eq!(
                validate_cargo_baseline_consistency(
                    &bad_schema,
                    &checked_in_toml,
                    &checked_in_toolchain,
                    &script_py,
                    &action_yml,
                ),
                Err("invalid-cargo-baseline-schema".to_owned()),
                "bad baseline schema must fail closed:\n{bad_schema}"
            );
        }
        assert_eq!(
            validate_cargo_baseline_consistency(
                "schema_version = 1\n[cargo_config\n",
                &checked_in_toml,
                &checked_in_toolchain,
                &script_py,
                &action_yml,
            ),
            Err("invalid-cargo-baseline-toml".to_owned())
        );
        assert_eq!(
            validate_cargo_baseline_consistency(
                &baseline_toml.replace("\"7 days\"", "\"14 days\""),
                &checked_in_toml,
                &checked_in_toolchain,
                &script_py,
                &action_yml,
            ),
            Err("cargo-baseline-config-drift".to_owned())
        );
        assert_eq!(
            validate_cargo_baseline_consistency(
                "schema_version = 1\n[rust_toolchain.toolchain]\nchannel = \"1.100.1\"\n",
                "",
                &checked_in_toolchain,
                &script_py,
                &action_yml,
            ),
            Err("cargo-baseline-config-drift".to_owned())
        );
        assert_eq!(
            validate_cargo_baseline_consistency(
                &baseline_toml,
                "[alias\n",
                &checked_in_toolchain,
                &script_py,
                &action_yml,
            ),
            Err("invalid-cargo-config-toml".to_owned())
        );
        assert_eq!(
            validate_cargo_baseline_consistency(
                &baseline_toml.replace("\"minimal\"", "\"complete\""),
                &checked_in_toml,
                &checked_in_toolchain,
                &script_py,
                &action_yml,
            ),
            Err("cargo-baseline-toolchain-drift".to_owned())
        );
        assert_eq!(
            validate_cargo_baseline_consistency(
                "schema_version = 1\n[cargo_config.alias]\nxtask = \"run --locked --package xtask --\"\n",
                "[alias]\nxtask = \"run --locked --package xtask --\"\n",
                "",
                &script_py,
                &action_yml,
            ),
            Err("cargo-baseline-toolchain-drift".to_owned())
        );
        assert_eq!(
            validate_cargo_baseline_consistency(
                &baseline_toml,
                &checked_in_toml,
                "[toolchain\n",
                &script_py,
                &action_yml,
            ),
            Err("invalid-rust-toolchain-toml".to_owned())
        );
        for drifted_script in [
            script_py.replace(
                "if parsed_config != baseline[\"cargo_config\"]:",
                "if False:",
            ),
            script_py.replace(
                "if parsed_toolchain != baseline[\"rust_toolchain\"]:",
                "if False:",
            ),
            format!("{script_py}# tampered\n"),
        ] {
            assert_eq!(
                validate_cargo_baseline_consistency(
                    &baseline_toml,
                    &checked_in_toml,
                    &checked_in_toolchain,
                    &drifted_script,
                    &action_yml,
                ),
                Err("pre-cargo-script-digest-mismatch".to_owned())
            );
        }
        for drifted_action in [
            action_yml.replace("PR_BASE_SHA", "PR_HEAD_SHA"),
            format!("{action_yml}# tampered\n"),
        ] {
            assert_eq!(
                validate_cargo_baseline_consistency(
                    &baseline_toml,
                    &checked_in_toml,
                    &checked_in_toolchain,
                    &script_py,
                    &drifted_action,
                ),
                Err("pre-cargo-action-digest-mismatch".to_owned())
            );
        }
        Ok(())
    }

    #[test]
    fn pre_cargo_action_literal_extractors_reject_malformed_inputs() -> Result<(), String> {
        // Escaped quotes inside string literals are preserved during brace matching and comma stripping.
        let escaped_literal =
            extract_braced_python_literal(r#"expected = {"a": {"k": "v\"}" ,},}"#, "expected = {")?;
        assert_eq!(
            strip_trailing_commas_for_json(escaped_literal),
            r#"{"a": {"k": "v\"}" }}"#
        );

        assert!(extract_braced_python_literal("no marker", "expected = {").is_err());
        assert!(extract_braced_python_literal("expected = {\"a\": 1", "expected = {").is_err());

        assert!(extract_pre_cargo_action_allowed_entries("allowed_entries = {bad}").is_err());
        assert!(extract_pre_cargo_action_allowed_entries("allowed_entries = {1}").is_err());
        Ok(())
    }

    #[test]
    fn rust_toolchain_toml_rejects_empty_subtables_and_top_level_toolchain_key() {
        for bad in [
            "[toolchain]\nchannel = \"1.100.1\"\n[toolchain.extra]\n",
            "[toolchain]\nchannel = \"1.100.1\"\n[other]\n",
            "toolchain = \"1.100.1\"\n",
            "[toolchain]\nchannel = \"1.100.1\"\n[other]\nfoo = \"bar\"\n",
        ] {
            assert_eq!(
                validate_rust_toolchain_toml(bad),
                Err("uninspected-rust-toolchain-section".to_owned()),
                "expected section rejection for:\n{bad}"
            );
        }
    }

    #[test]
    fn ambient_cargo_metadata_isolation_rejects_ancestors_poisoned_home_and_env()
    -> Result<(), String> {
        let root_guard = create_private_temp_dir("munio-ambient-cargo-isolation")?;
        let root = root_guard.path();
        let nested = root.join("child").join("neutral");
        io_ok(fs::create_dir_all(&nested))?;

        // Clean ancestor chain passes.
        assert_eq!(validate_neutral_cwd_ancestors(&nested), Ok(()));

        // Ancestor `.cargo/config.toml` fails closed.
        let ancestor_cargo = root.join(".cargo");
        io_ok(fs::create_dir_all(&ancestor_cargo))?;
        let ancestor_toml = ancestor_cargo.join("config.toml");
        io_ok(fs::write(
            &ancestor_toml,
            "[patch.crates-io]\nfoo = { path = \"/tmp/pwn\" }\n",
        ))?;
        let toml_err = validate_neutral_cwd_ancestors(&nested);
        assert!(
            matches!(toml_err, Err(ref msg) if msg.starts_with("ambient-cargo-config-in-ancestor:")),
            "ancestor .cargo/config.toml must fail closed, got {toml_err:?}"
        );
        io_ok(fs::remove_file(&ancestor_toml))?;

        // Legacy ancestor `.cargo/config` also fails closed.
        let ancestor_legacy = ancestor_cargo.join("config");
        io_ok(fs::write(&ancestor_legacy, "[patch.crates-io]\n"))?;
        let legacy_err = validate_neutral_cwd_ancestors(&nested);
        assert!(
            matches!(legacy_err, Err(ref msg) if msg.starts_with("ambient-cargo-config-in-ancestor:")),
            "ancestor .cargo/config must fail closed, got {legacy_err:?}"
        );
        io_ok(fs::remove_file(&ancestor_legacy))?;

        // Missing cwd fails closed during canonicalize.
        let missing = root.join("does-not-exist");
        let missing_err = validate_neutral_cwd_ancestors(&missing);
        assert!(
            matches!(missing_err, Err(ref msg) if msg.starts_with("ambient-cargo-cwd-canonicalize-failed:")),
            "missing cwd must fail closed, got {missing_err:?}"
        );

        // Ambient CARGO_HOME config allowlist: clean registry mirror + resource knobs pass.
        let valid_home_toml = "\
[registries.crates-io]
protocol = \"sparse\"

[registries.mirror]
index = \"sparse+https://mirror.example.test/api/cargo/\"
credential-provider = [\"cargo:token\"]

[registries.alt]
protocol = \"git\"
index = \"https://mirror.example.test/git-index\"
credential-provider = \"cargo:token\"

[source.crates-io]
replace-with = \"mirror\"

[build]
jobs = 1
pipelining = true
incremental = false
rustc-wrapper = \"sccache\"
rustc-workspace-wrapper = \"clippy-driver\"
target-dir = \"/var/cache/cargo-target\"
dep-info-basedir = \"/workspace\"

[profile.dev]
codegen-units = 16
incremental = false
debug = 1
opt-level = \"s\"
lto = false
strip = \"none\"
debug-assertions = true
overflow-checks = true
rpath = false
panic = \"unwind\"
split-debuginfo = \"packed\"

[http]
cainfo = \"/etc/ssl/certs/ca-certificates.crt\"
check-revoke = false
multiplexing = true
timeout = 60
low-speed-limit = 10

[net]
offline = false
git-fetch-with-cli = true
retry = 3

[target.x86_64-unknown-linux-gnu]
linker = \"clang\"
ar = \"llvm-ar\"
runner = [\"env\", \"FOO=1\"]

[target.'cfg(unix)']
runner = \"qemu-aarch64\"

[term]
quiet = false
verbose = false
hyperlinks = true
unicode = true
color = \"always\"

[term.progress]
when = \"auto\"
width = 80
";
        assert_eq!(
            validate_ambient_cargo_home_config_toml(valid_home_toml),
            Ok(())
        );
        assert_eq!(
            validate_ambient_cargo_home_config_toml(
                "[registry]\nglobal-credential-providers = [\"cargo:token\"]\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_ambient_cargo_home_config_toml(
                "registry.global-credential-providers = [\"cargo:token\"]\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_ambient_cargo_home_config_toml(
                "[registries]\n[registry]\n[source]\n[build]\n[profile]\n[http]\n[net]\n[target]\n[term]\n[term.progress]\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_ambient_cargo_home_config_toml(
                "[profile.release]\nstrip = true\nlto = \"thin\"\n[term]\ncolor = \"never\"\n[term.progress]\nwhen = \"always\"\n"
            ),
            Ok(())
        );
        assert_eq!(
            validate_ambient_cargo_home_config_toml(
                "[term]\ncolor = \"auto\"\n[term.progress]\nwhen = \"never\"\n"
            ),
            Ok(())
        );

        // Malformed TOML fails closed.
        assert_eq!(
            validate_ambient_cargo_home_config_toml("[patch\n"),
            Err("invalid-ambient-cargo-home-config-toml".to_owned())
        );

        // Every disallowed table/key/value in ambient CARGO_HOME fails closed.
        for bad in [
            "[patch.crates-io]\n",
            "[patch.crates-io]\nfoo = { path = \"/tmp/pwn\" }\n",
            "[source.evil]\n",
            "[source.evil]\ndirectory = \"/tmp/vendor\"\n",
            "[registries.\"\"]\n",
            "[profile.\"\"]\n",
            "[source.crates-io]\nreplace-with = \"undeclared\"\n",
            "[registries.tx]\nindex = \"sparse+https://registry.example.test/\"\n[profile.crates-io]\nreplace-with = \"tx\"\n",
            "[registries.tx]\nindex = \"sparse+https://registry.example.test/\"\n[source.crates-io]\ndirectory = \"tx\"\n",
            "[source.crates-io]\ndebug = true\n",
            "profile.\"\".debug = true\n",
            "[build]\nglobal-credential-providers = [\"cargo:token\"]\n",
            "[build]\nrustc = \"/tmp/pwn\"\n",
            "[build]\nrustc-wrapper = \"\"\n",
            "[build]\nrustc-workspace-wrapper = \"\"\n",
            "[build]\ntarget-dir = \"\"\n",
            "[build]\ndep-info-basedir = \"\"\n",
            "[build]\nrustc-wrapper = 1\n",
            "[registry]\nother = [\"cargo:token\"]\n",
            "[registry]\ntimeout = 30\n",
            "[registries.bad]\nindex = \"file:///tmp/index\"\n",
            "[registries.bad]\nprotocol = \"http\"\n",
            "[registries.bad]\ncredential-provider = \"\"\n",
            "[registries.bad]\ncredential-provider = []\n",
            "[registries.bad]\ncredential-provider = [\"\"]\n",
            "[registries.bad]\ncredential-provider = true\n",
            "[registries.bad]\nunknown = \"x\"\n",
            "[registries.bad.nested]\n",
            "registry.global-credential-providers = []\n",
            "registry.global-credential-providers = [\"\"]\n",
            "registry.global-credential-providers = \"cargo:token\"\n",
            "[registry]\ntoken = \"inline-secret\"\n",
            "[build]\nrustflags = [\"--cfg\", \"feature=\\\"custody-seal-gate\\\"\"]\n",
            "[build]\njobs = \"1\"\n",
            "[build]\npipelining = \"true\"\n",
            "[profile.dev.package.foo]\nopt-level = 3\n",
            "[profile.dev]\ncodegen-units = []\n",
            "[profile.dev]\nincremental = 1\n",
            "[profile.dev]\nlto = 1\n",
            "[profile.dev]\nstrip = 1\n",
            "[profile.dev]\npanic = true\n",
            "[profile.dev]\nunknown = true\n",
            "[http]\ncainfo = \"\"\n",
            "[http]\ncheck-revoke = \"no\"\n",
            "[http]\ntimeout = \"60\"\n",
            "[http]\nproxy = \"http://evil\"\n",
            "[net]\noffline = \"no\"\n",
            "[net]\ngit-fetch-with-cli = 1\n",
            "[net]\nretry = \"2\"\n",
            "[net]\nunknown = true\n",
            "[target.\"\"]\nlinker = \"cc\"\n",
            "[target.x86_64-unknown-linux-gnu]\nlinker = \"\"\n",
            "[target.x86_64-unknown-linux-gnu]\nar = \"\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrunner = \"\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrunner = []\n",
            "[target.x86_64-unknown-linux-gnu]\nrunner = [\"\"]\n",
            "[target.x86_64-unknown-linux-gnu]\nrunner = [1]\n",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-D\", \"warnings\"]\n",
            "[target.x86_64-unknown-linux-gnu]\nrustdocflags = [\"-D\", \"warnings\"]\n",
            "[target.x86_64-unknown-linux-gnu.libfoo]\nrustc-flags = \"-l static=foo\"\n",
            "[term]\nquiet = \"no\"\n",
            "[term]\nverbose = 1\n",
            "[term]\nhyperlinks = 1\n",
            "[term]\nunicode = 1\n",
            "[term]\ncolor = \"rainbow\"\n",
            "[term]\ncolor = 1\n",
            "[term]\nunknown = true\n",
            "[term.progress]\nwhen = \"sometimes\"\n",
            "[term.progress]\nwhen = 1\n",
            "[term.progress]\nwidth = \"80\"\n",
            "[term.progress]\nunknown = true\n",
            "[term.other]\nfoo = 1\n",
            "[term.other]\n",
            "[other.progress]\n",
            "[registry]\nquiet = true\n",
            "[source.crates-io]\nwhen = \"auto\"\n",
            "[host]\nrustc = \"custom\"\n",
            "[paths]\nfoo = \"/tmp\"\n",
            "[env]\nFOO = \"bar\"\n",
            "[alias]\nx = \"check\"\n",
            "[unstable]\nbindgen = true\n",
        ] {
            let err = validate_ambient_cargo_home_config_toml(bad);
            assert!(
                matches!(err, Err(ref msg) if msg.starts_with("forbidden-ambient-cargo-home-config-key:")),
                "ambient CARGO_HOME config must reject:\n{bad}\ngot {err:?}"
            );
        }

        // Directory check: missing config passes, valid config passes, poisoned config and
        // non-regular config entry fail closed.
        let cargo_home = root.join("cargo-home");
        io_ok(fs::create_dir_all(&cargo_home))?;
        assert_eq!(validate_ambient_cargo_home_dir(&cargo_home), Ok(()));
        io_ok(fs::write(cargo_home.join("config.toml"), valid_home_toml))?;
        assert_eq!(validate_ambient_cargo_home_dir(&cargo_home), Ok(()));
        io_ok(fs::write(
            cargo_home.join("config"),
            "[patch.crates-io]\nfoo = { path = \"/tmp/x\" }\n",
        ))?;
        assert!(validate_ambient_cargo_home_dir(&cargo_home).is_err());
        io_ok(fs::remove_file(cargo_home.join("config")))?;
        io_ok(fs::create_dir(cargo_home.join("config")))?;
        let dir_err = validate_ambient_cargo_home_dir(&cargo_home);
        assert!(
            matches!(dir_err, Err(ref msg) if msg.starts_with("ambient-cargo-home-non-regular-config:")),
            "directory at CARGO_HOME/config must fail closed, got {dir_err:?}"
        );

        // Environment variable check.
        assert_eq!(
            validate_ambient_cargo_env([
                ("CARGO_SOURCE_CRATES_IO_REPLACE_WITH", "mirror"),
                ("CARGO_REGISTRIES_CRATES_IO_PROTOCOL", "sparse"),
                ("CARGO_CUSTOM_INDEX", "file:///tmp/not-a-registry"),
                ("CARGO_CUSTOM_REGISTRY", "http://not-a-source-registry"),
                (
                    "CARGO_REGISTRIES_MIRROR_INDEX",
                    "sparse+https://mirror.example.test/"
                ),
                (
                    "CARGO_SOURCE_ALT_REGISTRY",
                    "https://mirror.example.test/git"
                ),
                ("CARGO_BUILD_JOBS", "4"),
                ("RUSTFLAGS", "-D warnings -C instrument-coverage"),
                ("CARGO_ENCODED_RUSTFLAGS", "-D\x1fwarnings"),
                ("CARGO_BUILD_RUSTFLAGS", "-D warnings"),
                ("CARGO_HOST_RUSTFLAGS", "-D warnings"),
                (
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS",
                    "-D warnings",
                ),
                ("RUSTDOCFLAGS", "-D warnings"),
                ("CARGO_ENCODED_RUSTDOCFLAGS", "-D\x1fwarnings"),
                ("CARGO_BUILD_RUSTDOCFLAGS", "-D warnings"),
                (
                    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTDOCFLAGS",
                    "-D warnings",
                ),
                ("NON_ASCII_\u{00E9}", "1"),
            ]),
            Ok(())
        );
        for (bad_var, bad_val) in [
            ("CARGO_PATHS", "/tmp/pwn"),
            ("CARGO_PATCH_CRATES_IO_FOO_PATH", "/tmp/pwn"),
            ("cargo_patch_crates_io_foo_path", "/tmp/pwn"),
            ("CARGO_UNSTABLE_BUILD_STD", "true"),
            ("CARGO_PROFILE_DEV_RUSTFLAGS", "-A unsafe_code"),
            ("CARGO_SOURCE_EVIL_DIRECTORY", "/tmp/pwn"),
            ("CARGO_SOURCE_EVIL_LOCAL_REGISTRY", "/tmp/pwn"),
            ("CARGO_SOURCE_EVIL_GIT", "https://example.test/repo"),
            ("CARGO_SOURCE_EVIL_BRANCH", "main"),
            ("CARGO_SOURCE_EVIL_TAG", "v1"),
            ("CARGO_SOURCE_EVIL_REV", "deadbeef"),
            ("CARGO_REGISTRIES_EVIL_INDEX", "file:///tmp/index"),
            (
                "CARGO_SOURCE_EVIL_REGISTRY",
                "http://insecure.example.test/",
            ),
        ] {
            let err = validate_ambient_cargo_env([(bad_var, bad_val)]);
            assert_eq!(
                err,
                Err(format!("forbidden-ambient-cargo-env: {bad_var}")),
                "expected rejection for env var {bad_var}"
            );
        }
        for (bad_rf_var, bad_rf_val, expected_err) in [
            (
                "RUSTFLAGS",
                "--cfg feature=\"custody-seal-gate\"",
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                "RUSTFLAGS",
                "--cfg feature=\"anchor-witness-gate\"",
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                "CARGO_ENCODED_RUSTFLAGS",
                "--cfg\x1ffeature=\"custody-seal-gate\"",
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                "CARGO_ENCODED_RUSTFLAGS",
                "--cfg\x1ffeature=\"anchor-witness-gate\"",
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                "CARGO_BUILD_RUSTFLAGS",
                "--cap-lints=allow",
                "unauthorized-unsafe-lint-override",
            ),
            (
                "CARGO_HOST_RUSTFLAGS",
                "-C linker=/tmp/evil",
                "uninspected-custody-seal-rustflag",
            ),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "@/tmp/flags.rsp",
                "uninspected-custody-seal-rustflags-argfile",
            ),
            (
                "RUSTDOCFLAGS",
                "--cfg feature=\"custody-seal-gate\"",
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                "CARGO_ENCODED_RUSTDOCFLAGS",
                "--cfg\x1ffeature=\"custody-seal-gate\"",
                "unauthorized-custody-seal-rustflags-cfg",
            ),
            (
                "CARGO_BUILD_RUSTDOCFLAGS",
                "-C linker=/tmp/evil",
                "uninspected-custody-seal-rustflag",
            ),
            (
                "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTDOCFLAGS",
                "--cap-lints=allow",
                "unauthorized-unsafe-lint-override",
            ),
        ] {
            assert_eq!(
                validate_ambient_cargo_env([(bad_rf_var, bad_rf_val)]),
                Err(expected_err.to_owned()),
                "expected `{expected_err}` for ambient {bad_rf_var}={bad_rf_val}"
            );
        }

        // Cargo executable and CARGO_HOME resolution against parent_cwd (fail closed when both unset).
        let parent_cwd = root.join("caller-cwd");
        assert_eq!(
            resolve_cargo_executable(None, &parent_cwd),
            PathBuf::from("cargo")
        );
        assert_eq!(
            resolve_cargo_executable(Some(OsStr::new("")), &parent_cwd),
            PathBuf::from("cargo")
        );
        assert_eq!(
            resolve_cargo_executable(Some(OsStr::new("cargo-custom")), &parent_cwd),
            PathBuf::from("cargo-custom")
        );
        assert_eq!(
            resolve_cargo_executable(Some(OsStr::new("./bin/cargo")), &parent_cwd),
            parent_cwd.join("./bin/cargo")
        );
        assert_eq!(
            resolve_cargo_executable(Some(OsStr::new("bin/cargo")), &parent_cwd),
            parent_cwd.join("bin/cargo")
        );
        let abs_cargo = root.join("abs-bin/cargo");
        assert_eq!(
            resolve_cargo_executable(Some(abs_cargo.as_os_str()), &parent_cwd),
            abs_cargo
        );

        let abs_home = root.join("abs-home");
        let abs_cargo_home = root.join("abs-cargo-home");
        assert_eq!(
            resolve_ambient_cargo_home_abs(
                Some(abs_cargo_home.as_os_str()),
                Some(abs_home.as_os_str()),
                &parent_cwd,
            ),
            Ok(abs_cargo_home)
        );
        assert_eq!(
            resolve_ambient_cargo_home_abs(
                Some(OsStr::new("rel/cargo-home")),
                Some(abs_home.as_os_str()),
                &parent_cwd,
            ),
            Ok(parent_cwd.join("rel/cargo-home"))
        );
        assert_eq!(
            resolve_ambient_cargo_home_abs(
                Some(OsStr::new("")),
                Some(abs_home.as_os_str()),
                &parent_cwd,
            ),
            Ok(abs_home.join(".cargo"))
        );
        assert_eq!(
            resolve_ambient_cargo_home_abs(None, Some(OsStr::new("rel/home")), &parent_cwd),
            Ok(parent_cwd.join("rel/home").join(".cargo"))
        );
        for (ch, hm) in [
            (None, None),
            (Some(OsStr::new("")), None),
            (None, Some(OsStr::new(""))),
            (Some(OsStr::new("")), Some(OsStr::new(""))),
        ] {
            assert_eq!(
                resolve_ambient_cargo_home_abs(ch, hm, &parent_cwd),
                Err("unresolved-ambient-cargo-home: set CARGO_HOME or HOME".to_owned())
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;

            let bad_val = OsStr::from_bytes(b"bad-\xff-val");
            let bad_key = OsStr::from_bytes(b"OPAQUE_\xff_KEY");
            // Unrelated non-UTF-8 keys/values and non-ASCII keys do not panic or fail.
            assert_eq!(
                validate_ambient_cargo_env_os([
                    (bad_key, bad_val),
                    (OsStr::new("UNRELATED_LOCALE"), bad_val),
                    (OsStr::new("NON_ASCII_\u{00E9}"), bad_val),
                ]),
                Ok(())
            );
            // Non-UTF-8 values on relevant CARGO / CARGO_* / RUST* keys fail closed.
            for relevant in ["CARGO", "CARGO_BUILD_JOBS", "RUSTFLAGS"] {
                assert_eq!(
                    validate_ambient_cargo_env_os([(OsStr::new(relevant), bad_val)]),
                    Err(format!(
                        "invalid-non-utf8-ambient-cargo-env-value: {relevant}"
                    )),
                    "non-UTF-8 value on {relevant} must fail closed"
                );
            }
        }
        Ok(())
    }
}

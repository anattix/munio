//! Dependency minimum publish-age intake gate (`xtask deps-age`).
//!
//! Enforces that every newly added or version-bumped registry crate in `Cargo.lock` relative to a
//! base Git revision has been published for at least `[dependency_updates].minimum_publish_age_days`
//! days unless covered by a valid, unexpired, security-authorized `kind = "dependency-age"`
//! exception in `governance/exceptions.toml` whose RustSec advisory is verified in the local
//! `CARGO_HOME/advisory-dbs` database for that exact package.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::evidence::{JsonValue, parse_json_strict, strip_toml_comment};
use crate::policy::{
    ValidatedDependencyAgeException, civil_from_unix_days, validate_governance_exceptions,
};

const SECONDS_PER_DAY: u64 = 86_400;
const CRATES_IO_GIT_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE_INDEX: &str = "sparse+https://index.crates.io/";

/// Compute Unix days since `1970-01-01` from a validated Gregorian calendar date.
pub(crate) fn days_from_civil_utc(year: u32, month: u32, day: u32) -> Result<u64, String> {
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err("invalid-rfc3339-timestamp".to_owned()),
    };
    if year < 1970 || day == 0 || day > max_day {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix_days = era * 146_097 + doe - 719_468;
    u64::try_from(unix_days).map_err(|_| "invalid-rfc3339-timestamp".to_owned())
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|+00:00|-00:00)`) into whole
/// Unix epoch seconds.
pub(crate) fn parse_rfc3339_utc_unix(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let without_tz = if let Some(s) = trimmed.strip_suffix('Z') {
        s
    } else if let Some(s) = trimmed.strip_suffix("+00:00") {
        s
    } else if let Some(s) = trimmed.strip_suffix("-00:00") {
        s
    } else {
        return Err("invalid-rfc3339-timestamp".to_owned());
    };
    let core = match without_tz.split_once('.') {
        Some((head, frac)) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid-rfc3339-timestamp".to_owned());
            }
            head
        }
        None => without_tz,
    };
    let bytes = core.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let parse_u32 = |range: std::ops::Range<usize>| -> Result<u32, String> {
        let slice = core
            .get(range)
            .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())?;
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid-rfc3339-timestamp".to_owned());
        }
        slice
            .parse::<u32>()
            .map_err(|_| "invalid-rfc3339-timestamp".to_owned())
    };
    let year = parse_u32(0..4)?;
    let month = parse_u32(5..7)?;
    let day = parse_u32(8..10)?;
    let hour = parse_u32(11..13)?;
    let minute = parse_u32(14..16)?;
    let second = parse_u32(17..19)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let days = days_from_civil_utc(year, month, day)?;
    let day_secs = days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())?;
    let time_secs = u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second);
    day_secs
        .checked_add(time_secs)
        .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())
}

/// Strictly parsed TOML value used for `Cargo.lock` and RustSec advisory frontmatter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TomlValue {
    String(String),
    Integer(i64),
    Bool(bool),
    DateTime(String),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

struct TomlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TomlParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\n' => self.pos = self.pos.saturating_add(1),
                b'\r' => {
                    if self.bytes.get(self.pos.saturating_add(1)) != Some(&b'\n') {
                        return Err("malformed-toml".to_owned());
                    }
                    self.pos = self.pos.saturating_add(2);
                }
                b'#' => {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_comment()?;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn skip_comment(&mut self) -> Result<(), String> {
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            if b == b'\r' {
                if self.bytes.get(self.pos.saturating_add(1)) != Some(&b'\n') {
                    return Err("malformed-toml".to_owned());
                }
                break;
            }
            if b < 0x20 && b != b'\t' || b == 0x7F {
                return Err("malformed-toml".to_owned());
            }
            self.pos = self.pos.saturating_add(1);
        }
        Ok(())
    }

    fn expect_line_end(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        if self.peek() == Some(b'#') {
            self.pos = self.pos.saturating_add(1);
            self.skip_comment()?;
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos = self.pos.saturating_add(1);
                Ok(())
            }
            Some(b'\r') if self.bytes.get(self.pos.saturating_add(1)) == Some(&b'\n') => {
                self.pos = self.pos.saturating_add(2);
                Ok(())
            }
            _ => Err("malformed-toml".to_owned()),
        }
    }

    fn parse_hex_scalar(&mut self, digits: usize) -> Result<char, String> {
        let end = self.pos.saturating_add(digits);
        let slice = self
            .src
            .get(self.pos..end)
            .ok_or_else(|| "malformed-toml".to_owned())?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("malformed-toml".to_owned());
        }
        let code = u32::from_str_radix(slice, 16).map_err(|_| "malformed-toml".to_owned())?;
        self.pos = end;
        char::from_u32(code).ok_or_else(|| "malformed-toml".to_owned())
    }

    fn parse_basic_escape(&mut self) -> Result<char, String> {
        let esc = self.peek().ok_or_else(|| "malformed-toml".to_owned())?;
        self.pos = self.pos.saturating_add(1);
        match esc {
            b'b' => Ok('\u{0008}'),
            b't' => Ok('\t'),
            b'n' => Ok('\n'),
            b'f' => Ok('\u{000C}'),
            b'r' => Ok('\r'),
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'u' => self.parse_hex_scalar(4),
            b'U' => self.parse_hex_scalar(8),
            _ => Err("malformed-toml".to_owned()),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        if self.starts_with("\"\"\"") {
            return self.parse_multiline_basic_string();
        }
        self.pos = self.pos.saturating_add(1);
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    self.pos = self.pos.saturating_add(1);
                    out.push(self.parse_basic_escape()?);
                }
                b'\n' | b'\r' | 0x7F => return Err("malformed-toml".to_owned()),
                0x00..=0x1F if b != b'\t' => return Err("malformed-toml".to_owned()),
                _ => {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| "malformed-toml".to_owned())?;
                    out.push(ch);
                    self.pos = self.pos.saturating_add(ch.len_utf8());
                }
            }
        }
        Err("malformed-toml".to_owned())
    }

    fn parse_multiline_basic_string(&mut self) -> Result<String, String> {
        self.pos = self.pos.saturating_add(3);
        if self.peek() == Some(b'\n') {
            self.pos = self.pos.saturating_add(1);
        } else if self.starts_with("\r\n") {
            self.pos = self.pos.saturating_add(2);
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            if self.starts_with("\"\"\"") {
                self.pos = self.pos.saturating_add(3);
                let mut extra_quotes = 0usize;
                while self.peek() == Some(b'"') && extra_quotes < 2 {
                    out.push('"');
                    self.pos = self.pos.saturating_add(1);
                    extra_quotes = extra_quotes.saturating_add(1);
                }
                if self.peek() == Some(b'"') {
                    return Err("malformed-toml".to_owned());
                }
                return Ok(out);
            }
            let b = self.bytes[self.pos];
            if b == b'\\' {
                self.pos = self.pos.saturating_add(1);
                let mut look = self.pos;
                while matches!(self.bytes.get(look), Some(b' ' | b'\t')) {
                    look = look.saturating_add(1);
                }
                if matches!(self.bytes.get(look), Some(b'\n'))
                    || (self.bytes.get(look) == Some(&b'\r')
                        && self.bytes.get(look.saturating_add(1)) == Some(&b'\n'))
                {
                    self.pos = look;
                    while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                        if self.peek() == Some(b'\r') {
                            if self.bytes.get(self.pos.saturating_add(1)) != Some(&b'\n') {
                                return Err("malformed-toml".to_owned());
                            }
                            self.pos = self.pos.saturating_add(2);
                        } else {
                            self.pos = self.pos.saturating_add(1);
                        }
                    }
                    continue;
                }
                out.push(self.parse_basic_escape()?);
                continue;
            }
            if b == b'\r' {
                if self.bytes.get(self.pos.saturating_add(1)) != Some(&b'\n') {
                    return Err("malformed-toml".to_owned());
                }
                out.push('\n');
                self.pos = self.pos.saturating_add(2);
                continue;
            }
            if (b < 0x20 && !matches!(b, b'\t' | b'\n')) || b == 0x7F {
                return Err("malformed-toml".to_owned());
            }
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| "malformed-toml".to_owned())?;
            out.push(ch);
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
        Err("malformed-toml".to_owned())
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        if self.starts_with("'''") {
            return self.parse_multiline_literal_string();
        }
        self.pos = self.pos.saturating_add(1);
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\'' {
                let s = self.src[start..self.pos].to_owned();
                self.pos = self.pos.saturating_add(1);
                return Ok(s);
            }
            // Single-line literal strings forbid all control bytes except horizontal tab
            // (which already excludes LF 0x0A and CR 0x0D) plus DEL 0x7F.
            if (b < 0x20 && b != b'\t') || b == 0x7F {
                return Err("malformed-toml".to_owned());
            }
            self.pos = self.pos.saturating_add(1);
        }
        Err("malformed-toml".to_owned())
    }

    fn parse_multiline_literal_string(&mut self) -> Result<String, String> {
        self.pos = self.pos.saturating_add(3);
        if self.peek() == Some(b'\n') {
            self.pos = self.pos.saturating_add(1);
        } else if self.starts_with("\r\n") {
            self.pos = self.pos.saturating_add(2);
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            if self.starts_with("'''") {
                self.pos = self.pos.saturating_add(3);
                let mut extra = 0usize;
                while self.peek() == Some(b'\'') && extra < 2 {
                    out.push('\'');
                    self.pos = self.pos.saturating_add(1);
                    extra = extra.saturating_add(1);
                }
                if self.peek() == Some(b'\'') {
                    return Err("malformed-toml".to_owned());
                }
                return Ok(out);
            }
            let b = self.bytes[self.pos];
            if b == b'\r' {
                if self.bytes.get(self.pos.saturating_add(1)) != Some(&b'\n') {
                    return Err("malformed-toml".to_owned());
                }
                out.push('\n');
                self.pos = self.pos.saturating_add(2);
                continue;
            }
            if (b < 0x20 && !matches!(b, b'\t' | b'\n')) || b == 0x7F {
                return Err("malformed-toml".to_owned());
            }
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| "malformed-toml".to_owned())?;
            out.push(ch);
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
        Err("malformed-toml".to_owned())
    }

    fn parse_key_segment(&mut self) -> Result<String, String> {
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') if !self.starts_with("\"\"\"") => self.parse_basic_string(),
            Some(b'\'') if !self.starts_with("'''") => self.parse_literal_string(),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        self.pos = self.pos.saturating_add(1);
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err("malformed-toml".to_owned());
                }
                Ok(self.src[start..self.pos].to_owned())
            }
            None => Err("malformed-toml".to_owned()),
        }
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, String> {
        let mut path = vec![self.parse_key_segment()?];
        loop {
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.pos = self.pos.saturating_add(1);
                path.push(self.parse_key_segment()?);
            } else {
                break;
            }
        }
        Ok(path)
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlValue, String> {
        if depth > 64 {
            return Err("malformed-toml".to_owned());
        }
        self.pos = self.pos.saturating_add(1);
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos = self.pos.saturating_add(1);
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value(depth.saturating_add(1))?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b']') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err("malformed-toml".to_owned()),
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlValue, String> {
        if depth > 64 {
            return Err("malformed-toml".to_owned());
        }
        self.pos = self.pos.saturating_add(1);
        let mut table = BTreeMap::new();
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(TomlValue::Table(table));
        }
        loop {
            let key_path = self.parse_key_path()?;
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err("malformed-toml".to_owned());
            }
            self.pos = self.pos.saturating_add(1);
            self.skip_inline_ws();
            let val = self.parse_value(depth.saturating_add(1))?;
            insert_dotted_value(&mut table, &key_path, val)?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_inline_ws();
                }
                Some(b'}') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(TomlValue::Table(table));
                }
                _ => return Err("malformed-toml".to_owned()),
            }
        }
    }

    fn parse_bare_scalar(&mut self) -> Result<TomlValue, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}') {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err("malformed-toml".to_owned());
        }
        if token == "true" {
            return Ok(TomlValue::Bool(true));
        }
        if token == "false" {
            return Ok(TomlValue::Bool(false));
        }
        if is_toml_date_or_datetime(token) {
            return Ok(TomlValue::DateTime(token.to_owned()));
        }
        let cleaned = strip_integer_underscores(token)?;
        let parsed = cleaned
            .parse::<i64>()
            .map_err(|_| "malformed-toml".to_owned())?;
        Ok(TomlValue::Integer(parsed))
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlValue, String> {
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => self.parse_basic_string().map(TomlValue::String),
            Some(b'\'') => self.parse_literal_string().map(TomlValue::String),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_inline_table(depth),
            Some(_) => self.parse_bare_scalar(),
            None => Err("malformed-toml".to_owned()),
        }
    }
}

fn strip_integer_underscores(token: &str) -> Result<String, String> {
    let bytes = token.as_bytes();
    let (sign, digits) = match bytes.first() {
        Some(b'+' | b'-') => (&token[..1], &token[1..]),
        _ => ("", token),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return Err("malformed-toml".to_owned());
    }
    let mut out = String::with_capacity(token.len());
    out.push_str(sign);
    let mut prev_underscore = false;
    for b in digits.bytes() {
        if b == b'_' {
            if prev_underscore {
                return Err("malformed-toml".to_owned());
            }
            prev_underscore = true;
        } else if b.is_ascii_digit() {
            out.push(char::from(b));
            prev_underscore = false;
        } else {
            return Err("malformed-toml".to_owned());
        }
    }
    Ok(out)
}

fn is_toml_date_or_datetime(token: &str) -> bool {
    let b = token.as_bytes();
    if b.len() < 10 {
        return false;
    }
    let valid_date = b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit);
    if !valid_date {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    parse_rfc3339_utc_unix(token).is_ok()
}

fn insert_dotted_value(
    mut table: &mut BTreeMap<String, TomlValue>,
    path: &[String],
    val: TomlValue,
) -> Result<(), String> {
    let Some((last, prefix)) = path.split_last() else {
        return Err("malformed-toml".to_owned());
    };
    for seg in prefix {
        let entry = table
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        match entry {
            TomlValue::Table(child) => table = child,
            _ => return Err("malformed-toml".to_owned()),
        }
    }
    if table.contains_key(last) {
        return Err("malformed-toml".to_owned());
    }
    let _ = table.insert(last.clone(), val);
    Ok(())
}

fn descend_table_header<'a>(
    root: &'a mut BTreeMap<String, TomlValue>,
    path: &[String],
    is_array_table: bool,
) -> Result<&'a mut BTreeMap<String, TomlValue>, String> {
    let Some((last, prefix)) = path.split_last() else {
        return Err("malformed-toml".to_owned());
    };
    let mut current = root;
    for seg in prefix {
        let entry = current
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        current = match entry {
            TomlValue::Table(child) => child,
            TomlValue::Array(items) => match items.last_mut() {
                Some(TomlValue::Table(child)) => child,
                _ => return Err("malformed-toml".to_owned()),
            },
            _ => return Err("malformed-toml".to_owned()),
        };
    }
    if is_array_table {
        let entry = current
            .entry(last.clone())
            .or_insert_with(|| TomlValue::Array(Vec::new()));
        let TomlValue::Array(items) = entry else {
            return Err("malformed-toml".to_owned());
        };
        items.push(TomlValue::Table(BTreeMap::new()));
        match items.last_mut() {
            Some(TomlValue::Table(child)) => Ok(child),
            _ => Err("malformed-toml".to_owned()),
        }
    } else {
        let entry = current
            .entry(last.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        match entry {
            TomlValue::Table(child) => Ok(child),
            _ => Err("malformed-toml".to_owned()),
        }
    }
}

/// Strictly parse a TOML document into a typed table hierarchy.
pub(crate) fn parse_toml_document(input: &str) -> Result<BTreeMap<String, TomlValue>, String> {
    let mut parser = TomlParser::new(input);
    let mut root: BTreeMap<String, TomlValue> = BTreeMap::new();
    let mut active_header: Option<(Vec<String>, bool)> = None;
    let mut explicit_tables: BTreeSet<Vec<String>> = BTreeSet::new();

    loop {
        parser.skip_ws_and_comments()?;
        let Some(next) = parser.peek() else {
            break;
        };
        if next == b'[' {
            let is_array = parser.starts_with("[[");
            parser.pos = parser.pos.saturating_add(if is_array { 2 } else { 1 });
            let path = parser.parse_key_path()?;
            parser.skip_inline_ws();
            if is_array {
                if !parser.starts_with("]]") {
                    return Err("malformed-toml".to_owned());
                }
                parser.pos = parser.pos.saturating_add(2);
            } else {
                if parser.peek() != Some(b']') {
                    return Err("malformed-toml".to_owned());
                }
                parser.pos = parser.pos.saturating_add(1);
                if !explicit_tables.insert(path.clone()) {
                    return Err("malformed-toml".to_owned());
                }
            }
            parser.expect_line_end()?;
            let _ = descend_table_header(&mut root, &path, is_array)?;
            active_header = Some((path, is_array));
        } else {
            let key_path = parser.parse_key_path()?;
            parser.skip_inline_ws();
            if parser.peek() != Some(b'=') {
                return Err("malformed-toml".to_owned());
            }
            parser.pos = parser.pos.saturating_add(1);
            let value = parser.parse_value(0)?;
            parser.expect_line_end()?;
            let target = match active_header.as_ref() {
                None => &mut root,
                Some((header_path, is_array)) => {
                    locate_active_table_mut(&mut root, header_path, *is_array)?
                }
            };
            insert_dotted_value(target, &key_path, value)?;
        }
    }
    Ok(root)
}

fn locate_active_table_mut<'a>(
    root: &'a mut BTreeMap<String, TomlValue>,
    path: &[String],
    is_array_table: bool,
) -> Result<&'a mut BTreeMap<String, TomlValue>, String> {
    let Some((last, prefix)) = path.split_last() else {
        return Err("malformed-toml".to_owned());
    };
    let mut current = root;
    for seg in prefix {
        current = match current.get_mut(seg) {
            Some(TomlValue::Table(child)) => child,
            Some(TomlValue::Array(items)) => match items.last_mut() {
                Some(TomlValue::Table(child)) => child,
                _ => return Err("malformed-toml".to_owned()),
            },
            _ => return Err("malformed-toml".to_owned()),
        };
    }
    if is_array_table {
        match current.get_mut(last) {
            Some(TomlValue::Array(items)) => match items.last_mut() {
                Some(TomlValue::Table(child)) => Ok(child),
                _ => Err("malformed-toml".to_owned()),
            },
            _ => Err("malformed-toml".to_owned()),
        }
    } else {
        match current.get_mut(last) {
            Some(TomlValue::Table(child)) => Ok(child),
            _ => Err("malformed-toml".to_owned()),
        }
    }
}

/// Extract all `(name, version)` pairs for crates.io registry packages from a `Cargo.lock`
/// document using a strict TOML parser.
///
/// - Packages without `source` are local workspace/path crates and are skipped.
/// - Packages with `source = "registry+https://github.com/rust-lang/crates.io-index"` or
///   `source = "sparse+https://index.crates.io/"` are collected.
/// - Any other `source` (such as `git+...` or an alternate registry) fails closed with
///   `unsupported-dependency-source: <name> <version>`.
pub(crate) fn parse_cargo_lock_registry_packages(
    lock_toml: &str,
) -> Result<BTreeSet<(String, String)>, String> {
    let root = parse_toml_document(lock_toml).map_err(|_| "malformed-cargo-lock".to_owned())?;
    let mut out = BTreeSet::new();
    let Some(packages_val) = root.get("package") else {
        return Ok(out);
    };
    let TomlValue::Array(packages) = packages_val else {
        return Err("malformed-cargo-lock".to_owned());
    };
    for pkg_val in packages {
        let TomlValue::Table(pkg) = pkg_val else {
            return Err("malformed-cargo-lock".to_owned());
        };
        let Some(TomlValue::String(name)) = pkg.get("name") else {
            return Err("malformed-cargo-lock".to_owned());
        };
        let Some(TomlValue::String(version)) = pkg.get("version") else {
            return Err("malformed-cargo-lock".to_owned());
        };
        if name.is_empty() || version.is_empty() {
            return Err("malformed-cargo-lock".to_owned());
        }
        match pkg.get("source") {
            None => {}
            Some(TomlValue::String(src))
                if src == CRATES_IO_GIT_INDEX || src == CRATES_IO_SPARSE_INDEX =>
            {
                let _ = out.insert((name.clone(), version.clone()));
            }
            Some(TomlValue::String(_)) => {
                return Err(format!("unsupported-dependency-source: {name} {version}"));
            }
            Some(_) => return Err("malformed-cargo-lock".to_owned()),
        }
    }
    Ok(out)
}

/// Compute sorted `(name, version)` registry packages added or version-changed in `head` compared
/// to `base`.
pub(crate) fn added_or_changed_registry_packages(
    base: &BTreeSet<(String, String)>,
    head: &BTreeSet<(String, String)>,
) -> Vec<(String, String)> {
    head.difference(base).cloned().collect()
}

/// Parse `[dependency_updates].minimum_publish_age_days` from `ci/gates.toml`.
pub(crate) fn parse_minimum_publish_age_days(gates_toml: &str) -> Result<u64, String> {
    let mut section = "";
    let mut found: Option<u64> = None;
    for raw_line in gates_toml.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(|c| c == '[' || c == ']').trim();
            continue;
        }
        if section == "dependency_updates"
            && let Some((lhs, rhs)) = trimmed.split_once('=')
            && lhs.trim() == "minimum_publish_age_days"
        {
            let days = rhs
                .trim()
                .parse::<u64>()
                .map_err(|_| "invalid-minimum-publish-age".to_owned())?;
            if days == 0 || found.replace(days).is_some() {
                return Err("invalid-minimum-publish-age".to_owned());
            }
        }
    }
    found.ok_or_else(|| "invalid-minimum-publish-age".to_owned())
}

fn is_valid_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
}

fn is_valid_crate_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// Extract `[advisory].id` and `[advisory].package` from a RustSec advisory markdown file's
/// fenced `toml` metadata block, failing closed on withdrawn or malformed advisories.
pub(crate) fn parse_rustsec_advisory_metadata(markdown: &str) -> Result<(String, String), String> {
    let mut in_toml = false;
    let mut closed = false;
    let mut toml_buf = String::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !in_toml {
            if trimmed == "```toml" {
                in_toml = true;
            }
            continue;
        }
        if trimmed == "```" {
            closed = true;
            break;
        }
        toml_buf.push_str(line);
        toml_buf.push('\n');
    }
    if !in_toml || !closed {
        return Err("dependency-age-advisory-invalid".to_owned());
    }
    let doc =
        parse_toml_document(&toml_buf).map_err(|_| "dependency-age-advisory-invalid".to_owned())?;
    let Some(TomlValue::Table(advisory)) = doc.get("advisory") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    if advisory.contains_key("withdrawn") {
        return Err("dependency-age-advisory-withdrawn".to_owned());
    }
    let Some(TomlValue::String(id)) = advisory.get("id") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    let Some(TomlValue::String(pkg)) = advisory.get("package") else {
        return Err("dependency-age-advisory-invalid".to_owned());
    };
    if id.is_empty() || pkg.is_empty() {
        return Err("dependency-age-advisory-invalid".to_owned());
    }
    Ok((id.clone(), pkg.clone()))
}

/// Verify that `advisory` exists in the local `<CARGO_HOME>/advisory-dbs/advisory-db-*` RustSec
/// database, is not withdrawn, and declares `[advisory].id == advisory` and
/// `[advisory].package == package`.
pub(crate) fn verify_rustsec_advisory_for_package(
    cargo_home: Option<&Path>,
    package: &str,
    advisory: &str,
) -> Result<(), String> {
    if !is_valid_crate_name(package)
        || !advisory
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        || !advisory.starts_with("RUSTSEC-")
    {
        return Err(format!(
            "dependency-age-advisory-mismatch: {advisory} {package}"
        ));
    }
    let Some(home) = cargo_home else {
        return Err(format!(
            "dependency-age-advisory-unverified: {advisory} {package}"
        ));
    };
    let dbs_root = home.join("advisory-dbs");
    let entries = fs::read_dir(&dbs_root)
        .map_err(|_| format!("dependency-age-advisory-unverified: {advisory} {package}"))?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with("advisory-db-"))
        })
        .collect();
    dirs.sort();
    for db_dir in dirs {
        let candidate = db_dir
            .join("crates")
            .join(package)
            .join(format!("{advisory}.md"));
        let Ok(markdown) = fs::read_to_string(&candidate) else {
            continue;
        };
        let (parsed_id, parsed_pkg) = parse_rustsec_advisory_metadata(&markdown)
            .map_err(|_| format!("dependency-age-advisory-mismatch: {advisory} {package}"))?;
        if parsed_id == advisory && parsed_pkg == package {
            return Ok(());
        }
        return Err(format!(
            "dependency-age-advisory-mismatch: {advisory} {package}"
        ));
    }
    Err(format!(
        "dependency-age-advisory-unverified: {advisory} {package}"
    ))
}

/// Compute Cargo's sparse index relative path for `crate_name`.
pub(crate) fn sparse_index_rel_path(crate_name: &str) -> Result<PathBuf, String> {
    if !is_valid_crate_name(crate_name) {
        return Err("invalid-crate-name".to_owned());
    }
    let lower = crate_name.to_ascii_lowercase();
    let rel = match lower.len() {
        1 => PathBuf::from("1").join(&lower),
        2 => PathBuf::from("2").join(&lower),
        3 => PathBuf::from("3").join(&lower[..1]).join(&lower),
        _ => PathBuf::from(&lower[..2]).join(&lower[2..4]).join(&lower),
    };
    Ok(rel)
}

/// Extract the Unix `pubtime` for `(crate_name, version)` from a Cargo sparse index cache blob
/// (NUL-separated binary `.cache` file or newline-delimited sparse index JSON lines).
pub(crate) fn parse_sparse_index_pubtime(
    raw_bytes: &[u8],
    crate_name: &str,
    version: &str,
) -> Option<u64> {
    for chunk in raw_bytes.split(|&b| b == 0 || b == b'\n') {
        let Ok(text) = std::str::from_utf8(chunk) else {
            continue;
        };
        let trimmed = text.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(JsonValue::Object(obj)) = parse_json_strict(trimmed) else {
            continue;
        };
        let name_matches = matches!(
            obj.get("name"),
            Some(JsonValue::String(name)) if name.eq_ignore_ascii_case(crate_name)
        );
        let vers_matches = matches!(
            obj.get("vers"),
            Some(JsonValue::String(vers)) if vers == version
        );
        if name_matches
            && vers_matches
            && let Some(JsonValue::String(pubtime)) = obj.get("pubtime")
            && let Ok(ts) = parse_rfc3339_utc_unix(pubtime)
        {
            return Some(ts);
        }
    }
    None
}

/// Build the strict HTTPS crates.io API URL for a single crate version.
pub(crate) fn crates_io_version_url(crate_name: &str, version: &str) -> Result<String, String> {
    if !is_valid_crate_name(crate_name) || !is_valid_crate_version(version) {
        return Err("dependency-publish-age-unknown".to_owned());
    }
    Ok(format!(
        "https://crates.io/api/v1/crates/{crate_name}/{version}"
    ))
}

/// Construct the hardened `curl` argument list used for crates.io publish-time fallback queries.
pub(crate) fn crates_io_curl_args(url: &str) -> [&str; 11] {
    [
        "-fsSL",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "15",
        "--max-time",
        "30",
        "-H",
        "User-Agent: munio-xtask-deps-age",
        url,
    ]
}

/// Parse `version.created_at` from a crates.io `/api/v1/crates/<name>/<version>` JSON response.
pub(crate) fn parse_crates_io_version_created_at(body: &str) -> Result<u64, String> {
    let parsed =
        parse_json_strict(body).map_err(|_| "dependency-publish-age-unknown".to_owned())?;
    let JsonValue::Object(root) = parsed else {
        return Err("dependency-publish-age-unknown".to_owned());
    };
    let Some(JsonValue::Object(version)) = root.get("version") else {
        return Err("dependency-publish-age-unknown".to_owned());
    };
    let Some(JsonValue::String(created_at)) = version.get("created_at") else {
        return Err("dependency-publish-age-unknown".to_owned());
    };
    parse_rfc3339_utc_unix(created_at).map_err(|_| "dependency-publish-age-unknown".to_owned())
}

/// Resolve a crate version's publish timestamp from any sparse index cache under `cargo_home`.
pub(crate) fn lookup_pubtime_in_cargo_home(
    cargo_home: &Path,
    crate_name: &str,
    version: &str,
) -> Option<u64> {
    let rel = sparse_index_rel_path(crate_name).ok()?;
    let index_root = cargo_home.join("registry").join("index");
    let entries = fs::read_dir(&index_root).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with("index.crates.io-"))
        })
        .collect();
    dirs.sort();
    for index_dir in dirs {
        let cache_file = index_dir.join(".cache").join(&rel);
        if let Ok(bytes) = fs::read(&cache_file)
            && let Some(ts) = parse_sparse_index_pubtime(&bytes, crate_name, version)
        {
            return Some(ts);
        }
    }
    None
}

fn fetch_crates_io_pubtime_with_bin(
    curl_bin: &Path,
    crate_name: &str,
    version: &str,
) -> Result<u64, String> {
    let url = crates_io_version_url(crate_name, version)?;
    let args = crates_io_curl_args(&url);
    let output = Command::new(curl_bin)
        .args(args)
        .output()
        .map_err(|_| "dependency-publish-age-unknown".to_owned())?;
    if !output.status.success() {
        return Err("dependency-publish-age-unknown".to_owned());
    }
    let body = String::from_utf8(output.stdout)
        .map_err(|_| "dependency-publish-age-unknown".to_owned())?;
    parse_crates_io_version_created_at(&body)
}

fn read_git_file_at_rev_with_bin(
    git_bin: &Path,
    repo_root: &Path,
    diff_base: &str,
    rel_path: &str,
    err_code: &'static str,
) -> Result<String, String> {
    let spec = format!("{diff_base}:{rel_path}");
    let output = Command::new(git_bin)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "1")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(repo_root)
        .arg("show")
        .arg(&spec)
        .output()
        .map_err(|_| err_code.to_owned())?;
    if !output.status.success() {
        return Err(err_code.to_owned());
    }
    String::from_utf8(output.stdout).map_err(|_| err_code.to_owned())
}

/// Evaluate the minimum publish-age rule over `added_or_changed` registry packages, verifying any
/// matching `dependency-age` exception against the local RustSec advisory database before
/// allowing an exemption.
pub(crate) fn evaluate_dependency_publish_ages<F, V>(
    added_or_changed: &[(String, String)],
    min_age_days: u64,
    as_of_unix: u64,
    active_exceptions: &[ValidatedDependencyAgeException],
    mut verify_advisory: V,
    mut resolve_pubtime: F,
) -> Result<(), String>
where
    F: FnMut(&str, &str) -> Result<u64, String>,
    V: FnMut(&str, &str) -> Result<(), String>,
{
    let min_age_secs = min_age_days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-minimum-publish-age".to_owned())?;
    for (name, version) in added_or_changed {
        if let Some(exc) = active_exceptions
            .iter()
            .find(|exc| exc.package == *name && exc.version == *version)
        {
            verify_advisory(&exc.package, &exc.advisory)?;
            continue;
        }
        let pubtime_unix = resolve_pubtime(name, version)?;
        let required_unix = pubtime_unix
            .checked_add(min_age_secs)
            .ok_or_else(|| "dependency-publish-age-unknown".to_owned())?;
        if as_of_unix < required_unix {
            return Err(format!("dependency-publish-age: {name} {version}"));
        }
    }
    Ok(())
}

fn resolve_cargo_home_path_from(
    cargo_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    userprofile: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(ch) = cargo_home.filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(ch));
    }
    home.filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()))
        .map(|h| PathBuf::from(h).join(".cargo"))
}

fn resolve_cargo_home_path() -> Option<PathBuf> {
    resolve_cargo_home_path_from(
        std::env::var_os("CARGO_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Execute `xtask deps-age --check` against `repo_root` and `diff_base` using the live system
/// clock and local `CARGO_HOME` registry/advisory caches.
pub(crate) fn run_deps_age_check(
    repo_root: &Path,
    diff_base: &str,
    offline: bool,
) -> Result<(), String> {
    let as_of_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system-clock-before-unix-epoch".to_owned())?
        .as_secs();
    let cargo_home = resolve_cargo_home_path();
    run_deps_age_check_with_bins(
        repo_root,
        diff_base,
        as_of_unix,
        offline,
        cargo_home.as_deref(),
        Path::new("git"),
        Path::new("curl"),
    )
}

fn run_deps_age_check_with_bins(
    repo_root: &Path,
    diff_base: &str,
    as_of_unix: u64,
    offline: bool,
    cargo_home: Option<&Path>,
    git_bin: &Path,
    curl_bin: &Path,
) -> Result<(), String> {
    let as_of_days = i64::try_from(as_of_unix / SECONDS_PER_DAY)
        .map_err(|_| "system-clock-overflow".to_owned())?;
    let as_of_date = civil_from_unix_days(as_of_days);

    // Read policy thresholds and approved `dependency-age` exceptions strictly from `diff_base`
    // so a candidate PR cannot self-approve a bypass or weaken `minimum_publish_age_days` in the
    // same change that introduces a freshly published crate.
    let gates_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "ci/gates.toml",
        "git-diff-base-governance-unavailable",
    )?;
    let min_age_days = parse_minimum_publish_age_days(&gates_toml)?;

    let exceptions_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "governance/exceptions.toml",
        "git-diff-base-governance-unavailable",
    )?;
    let identities_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "governance/identities.toml",
        "git-diff-base-governance-unavailable",
    )?;
    let validated_exceptions =
        validate_governance_exceptions(repo_root, &exceptions_toml, &identities_toml, as_of_date)?;
    let active_dep_exceptions: Vec<ValidatedDependencyAgeException> = validated_exceptions
        .into_iter()
        .filter_map(|exc| exc.dependency_age)
        .collect();

    let head_lock_toml =
        fs::read_to_string(repo_root.join("Cargo.lock")).map_err(|e| format!("io-error: {e}"))?;
    let base_lock_toml = read_git_file_at_rev_with_bin(
        git_bin,
        repo_root,
        diff_base,
        "Cargo.lock",
        "git-diff-base-cargo-lock-unavailable",
    )?;
    let base_pkgs = parse_cargo_lock_registry_packages(&base_lock_toml)?;
    let head_pkgs = parse_cargo_lock_registry_packages(&head_lock_toml)?;
    let changed = added_or_changed_registry_packages(&base_pkgs, &head_pkgs);
    if changed.is_empty() {
        return Ok(());
    }

    evaluate_dependency_publish_ages(
        &changed,
        min_age_days,
        as_of_unix,
        &active_dep_exceptions,
        |package, advisory| verify_rustsec_advisory_for_package(cargo_home, package, advisory),
        |name, version| {
            if let Some(home) = cargo_home
                && let Some(ts) = lookup_pubtime_in_cargo_home(home, name, version)
            {
                return Ok(ts);
            }
            if offline {
                return Err("dependency-publish-age-unknown".to_owned());
            }
            fetch_crates_io_pubtime_with_bin(curl_bin, name, version)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Result<Self, String> {
            let base = std::env::var_os("MUNIO_TEST_TMPDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let pid = std::process::id();
            for _ in 0..64 {
                let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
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
                    Ok(()) => return Ok(Self(candidate)),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(format!("mkdir failed: {e}")),
                }
            }
            Err("mkdir exhausted".to_owned())
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rfc3339_utc_unix_parses_valid_dates_leap_years_and_rejects_invalid() {
        assert_eq!(parse_rfc3339_utc_unix("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(
            parse_rfc3339_utc_unix("2025-02-28T00:00:00Z"),
            Ok(1_740_700_800)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2024-02-29T23:59:59+00:00"),
            Ok(1_709_251_199)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2000-02-29T00:00:00-00:00"),
            Ok(951_782_400)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2026-09-10T01:11:38.500809Z"),
            Ok(1_789_002_698)
        );
        assert_eq!(
            parse_rfc3339_utc_unix("2026-04-30T12:34:56.123456789Z"),
            Ok(1_777_552_496)
        );
        for bad in [
            "",
            "2026-09-10",
            "2026-09-10T01:11:38+02:00",
            "2026-09-10T01:11:38.Z",
            "2026-09-10T01:11:38.1234567890Z",
            "2026-09-10T01:11:38.12aZ",
            "1969-12-31T23:59:59Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026/01-01T00:00:00Z",
            "2026-01/01T00:00:00Z",
            "2026/01/01T00:00:00Z",
            "2026-01-01 00:00:00Z",
            "202a-01-01T00:00:00Z",
            "2026-01-01T00-00:00Z",
            "2026-01-01T00:00-00Z",
        ] {
            assert_eq!(
                parse_rfc3339_utc_unix(bad),
                Err("invalid-rfc3339-timestamp".to_owned()),
                "expected invalid timestamp: {bad}"
            );
        }
    }

    #[test]
    fn strict_toml_parser_handles_strings_escapes_tables_arrays_dates_and_rejects_malformed()
    -> Result<(), String> {
        let doc = parse_toml_document(
            "title = \"a\\tb\\nc\\r\\f\\b\\\"\\\\\\u0041\\U00000042\"\r\n\
            lit = 'literal\\raw'\r\n\
            ml_basic = \"\"\"\r\nhello \\\r\n   world\"\"\"\"\"\r\n\
            ml_lit = '''\nline1\r\nline2''''\n\
            flag_t = true # comment\r\n\
            flag_f = false\n\
            num = -1_024\n\
            pos = +42\n\
            date = 2026-09-03\n\
            ts = 2026-09-03T12:00:00Z\n\
            empty_inline = {}\n\
            inline = { a.b = \"v\", 'c' = [1, 2,] }\n\
            \"quoted.key\".sub = 7\n\
            \n\
            [sec]\n\
            k = 1\n\
            \n\
            [[arr]]\n\
            name = \"one\"\n\
            [arr.nested]\n\
            v = true\n",
        )?;
        assert_eq!(
            doc.get("title"),
            Some(&TomlValue::String(
                "a\tb\nc\r\u{000C}\u{0008}\"\\AB".to_owned()
            ))
        );
        assert_eq!(
            doc.get("lit"),
            Some(&TomlValue::String("literal\\raw".to_owned()))
        );
        assert_eq!(
            doc.get("ml_basic"),
            Some(&TomlValue::String("hello world\"\"".to_owned()))
        );
        assert_eq!(
            doc.get("ml_lit"),
            Some(&TomlValue::String("line1\nline2'".to_owned()))
        );
        assert_eq!(doc.get("flag_t"), Some(&TomlValue::Bool(true)));
        assert_eq!(doc.get("flag_f"), Some(&TomlValue::Bool(false)));
        assert_eq!(doc.get("num"), Some(&TomlValue::Integer(-1024)));
        assert_eq!(doc.get("pos"), Some(&TomlValue::Integer(42)));
        assert_eq!(
            doc.get("date"),
            Some(&TomlValue::DateTime("2026-09-03".to_owned()))
        );
        assert_eq!(
            doc.get("ts"),
            Some(&TomlValue::DateTime("2026-09-03T12:00:00Z".to_owned()))
        );

        // EOF without trailing newline (value, header, and trailing comment) and raw tab in
        // strings/comments must all parse cleanly.
        assert_eq!(
            parse_toml_document("a = 1")?.get("a"),
            Some(&TomlValue::Integer(1))
        );
        assert!(parse_toml_document("[sec]")?.contains_key("sec"));
        assert_eq!(
            parse_toml_document("a = \"x\ty\" # ok\tcomment")?.get("a"),
            Some(&TomlValue::String("x\ty".to_owned()))
        );
        assert_eq!(
            parse_toml_document("a = 'x\ty'\nb = \"\"\"x\ty\"\"\"\nc = '''x\ty'''")?.get("a"),
            Some(&TomlValue::String("x\ty".to_owned()))
        );

        for bad in [
            "a = 1 b = 2\n",
            "[sec] k = 1\n",
            "[[arr]] k = 1\n",
            "a = \"unterminated",
            "a = \"bad\\q\"",
            "a = \"bad\\u00G0\"",
            "a = \"bad\\U00110000\"",
            "a = \"line\nbreak\"",
            "a = \"\"\"unterminated",
            "a = \"\"\"too\"\"\"\"\"\"many\"\"\"",
            "a = 'unterminated",
            "a = 'line\nbreak'",
            "a = '''unterminated",
            "a = '''too''''''",
            "a = 1__2",
            "a = _1",
            "a = 1_",
            "a = 12a",
            "a = 2026-09-03bad",
            "a = ",
            "a = 1\na = 2\n",
            "a = 1\na.b = 2\n",
            "[t]\nk = 1\n[t]\nm = 2\n",
            "[t\nk = 1\n",
            "[[t]\nk = 1\n",
            "a = [1 2]",
            "a = { k = 1, k = 2 }",
            "a = { k 1 }",
            "a = { k = 1",
            "a = 1 trailing\n",
            "no_equals_here\n",
            "a = 1\r",
            "# bad\x01comment\n",
            "# bad\x1Fcomment\n",
            "# bad\x7Fcomment\n",
            "a = \"bad\x01ctrl\"",
            "a = \"bad\x7Fdel\"",
            "a = 'bad\x01ctrl'",
            "a = 'bad\x7Fdel'",
            "a = \"\"\"bad\x01ctrl\"\"\"",
            "a = \"\"\"bad\x7Fdel\"\"\"",
            "a = '''bad\x01ctrl'''",
            "a = '''bad\x7Fdel'''",
            "a = \"\"\"bad\rcr\"\"\"",
            "a = '''bad\rcr'''",
            "a = 1\n[a]\nb = 2\n",
            "a = 1\n[[a]]\nb = 2\n",
        ] {
            assert_eq!(
                parse_toml_document(bad),
                Err("malformed-toml".to_owned()),
                "expected malformed-toml for: {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn cargo_lock_parsing_handles_multiline_sparse_and_rejects_unsupported_sources()
    -> Result<(), String> {
        let base_lock = r#"
version = 4

[[package]]
name = "munio-contracts"
version = "0.1.0"
dependencies = [
 "bitflags",
]

[[package]]
name = "bitflags"
version = "2.13.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"

[[package]]
name = "cfg-if"
version = "1.0.5"
source = "sparse+https://index.crates.io/"
"#;
        let head_lock = r#"
version = 4

[[package]]
name = "munio-contracts"
version = "0.2.0"

[[package]]
name = "bitflags"
version = "2.13.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbb"

[[package]]
name = "cfg-if"
version = "1.0.5"
source = "sparse+https://index.crates.io/"

[[package]]
name = "errno"
version = "0.3.15"
dependencies = ["cfg-if"]
source = """
registry+https://github.com/rust-lang/crates.io-index"""
"#;
        let base = parse_cargo_lock_registry_packages(base_lock)?;
        let head = parse_cargo_lock_registry_packages(head_lock)?;
        assert_eq!(base.len(), 2);
        assert_eq!(head.len(), 3);
        let diff = added_or_changed_registry_packages(&base, &head);
        assert_eq!(
            diff,
            vec![
                ("bitflags".to_owned(), "2.13.2".to_owned()),
                ("errno".to_owned(), "0.3.15".to_owned()),
            ]
        );

        // Git and alternate-registry sources fail closed.
        let git_dep = "version = 4\n[[package]]\nname = \"local-git\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/repo.git\"\n";
        assert_eq!(
            parse_cargo_lock_registry_packages(git_dep),
            Err("unsupported-dependency-source: local-git 0.1.0".to_owned())
        );
        let alt_reg = "version = 4\n[[package]]\nname = \"alt-crate\"\nversion = \"0.2.0\"\nsource = \"registry+https://alt.example/index\"\n";
        assert_eq!(
            parse_cargo_lock_registry_packages(alt_reg),
            Err("unsupported-dependency-source: alt-crate 0.2.0".to_owned())
        );

        for bad in [
            "package = \"not-an-array\"\n",
            "package = [1]\n",
            "[[package]]\nname = \"x\"\n",
            "[[package]]\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"\"\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"\"\n",
            "[[package]]\nname = \"x\"\nname = \"y\"\nversion = \"1.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nversion = \"2.0.0\"\n",
            "[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = 123\n",
            "[[package]]\nname = unquoted\nversion = \"1.0.0\"\n",
        ] {
            assert_eq!(
                parse_cargo_lock_registry_packages(bad),
                Err("malformed-cargo-lock".to_owned()),
                "expected malformed Cargo.lock: {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn rustsec_advisory_verification_checks_package_id_and_withdrawn_status() -> Result<(), String>
    {
        let valid_md = "\
```toml
[advisory]
id = \"RUSTSEC-2026-0042\"
package = \"fresh\"
date = 2026-09-01
```

# Summary
";
        assert_eq!(
            parse_rustsec_advisory_metadata(valid_md),
            Ok(("RUSTSEC-2026-0042".to_owned(), "fresh".to_owned()))
        );
        assert_eq!(
            parse_rustsec_advisory_metadata("no fence"),
            Err("dependency-age-advisory-invalid".to_owned())
        );
        assert_eq!(
            parse_rustsec_advisory_metadata("```toml\n[advisory]\nid = \"RUSTSEC-2026-0042\"\n"),
            Err("dependency-age-advisory-invalid".to_owned())
        );
        assert_eq!(
            parse_rustsec_advisory_metadata("```toml\n[other]\nid = \"x\"\n```\n"),
            Err("dependency-age-advisory-invalid".to_owned())
        );
        assert_eq!(
            parse_rustsec_advisory_metadata(
                "```toml\n[advisory]\nid = \"RUSTSEC-2026-0042\"\npackage = \"fresh\"\nwithdrawn = 2026-09-02\n```\n"
            ),
            Err("dependency-age-advisory-withdrawn".to_owned())
        );
        assert_eq!(
            parse_rustsec_advisory_metadata(
                "```toml\n[advisory]\nid = \"\"\npackage = \"fresh\"\n```\n"
            ),
            Err("dependency-age-advisory-invalid".to_owned())
        );

        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "../bad", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0042 ../bad".to_owned())
        );
        assert_eq!(
            verify_rustsec_advisory_for_package(None, "fresh", "CVE-2026-0042"),
            Err("dependency-age-advisory-mismatch: CVE-2026-0042 fresh".to_owned())
        );

        let dir = TempDir::new("munio-deps-age-advisory-db")?;
        // Missing advisory-dbs directory fails closed.
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );

        // Non-`advisory-db-*` directory is ignored.
        let other_dir = dir.path().join("advisory-dbs/other-db/crates/fresh");
        fs::create_dir_all(&other_dir).map_err(|e| e.to_string())?;
        fs::write(other_dir.join("RUSTSEC-2026-0042.md"), valid_md).map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0042"),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0042 fresh".to_owned())
        );

        // Matching advisory under `advisory-db-*` passes.
        let db_dir = dir
            .path()
            .join("advisory-dbs/advisory-db-test/crates/fresh");
        fs::create_dir_all(&db_dir).map_err(|e| e.to_string())?;
        fs::write(db_dir.join("RUSTSEC-2026-0042.md"), valid_md).map_err(|e| e.to_string())?;
        verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0042")?;

        // Mismatched package inside advisory TOML fails closed.
        fs::write(
            db_dir.join("RUSTSEC-2026-0043.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0043\"\npackage = \"different\"\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0043"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0043 fresh".to_owned())
        );

        // Withdrawn advisory fails closed.
        fs::write(
            db_dir.join("RUSTSEC-2026-0044.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0044\"\npackage = \"fresh\"\nwithdrawn = 2026-09-02\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            verify_rustsec_advisory_for_package(Some(dir.path()), "fresh", "RUSTSEC-2026-0044"),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0044 fresh".to_owned())
        );

        Ok(())
    }

    #[test]
    fn sparse_index_paths_and_cache_lookup_cover_all_name_lengths() -> Result<(), String> {
        assert_eq!(sparse_index_rel_path("a")?, PathBuf::from("1/a"));
        assert_eq!(sparse_index_rel_path("ab")?, PathBuf::from("2/ab"));
        assert_eq!(sparse_index_rel_path("Abc")?, PathBuf::from("3/a/abc"));
        assert_eq!(
            sparse_index_rel_path("BitFlags")?,
            PathBuf::from("bi/tf/bitflags")
        );
        assert_eq!(
            sparse_index_rel_path("my-crate")?,
            PathBuf::from("my/-c/my-crate")
        );
        assert_eq!(
            sparse_index_rel_path("my_crate")?,
            PathBuf::from("my/_c/my_crate")
        );
        for bad in ["", "1bad", "bad/name", "bad..name"] {
            assert_eq!(
                sparse_index_rel_path(bad),
                Err("invalid-crate-name".to_owned())
            );
        }

        let dir = TempDir::new("munio-deps-age-cache")?;
        let other_cache_dir = dir
            .path()
            .join("registry/index/other-registry/.cache/bi/tf");
        fs::create_dir_all(&other_cache_dir).map_err(|e| e.to_string())?;
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x03\x02etag\x00");
        blob.extend_from_slice(b"2.13.1\x00{\"name\":\"bitflags\",\"vers\":\"2.13.1\",\"pubtime\":\"2026-09-01T00:00:00Z\"}\x00");
        blob.extend_from_slice(b"2.13.2\x00{\"name\":\"bitflags\",\"vers\":\"2.13.2\",\"pubtime\":\"2026-09-10T01:11:38Z\"}\x00");
        fs::write(other_cache_dir.join("bitflags"), &blob).map_err(|e| e.to_string())?;
        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "bitflags", "2.13.2"),
            None
        );

        let cache_dir = dir
            .path()
            .join("registry/index/index.crates.io-1949cf8c6b5b557f/.cache/bi/tf");
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::write(cache_dir.join("bitflags"), &blob).map_err(|e| e.to_string())?;

        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "bitflags", "2.13.2"),
            Some(1_789_002_698)
        );
        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "bitflags", "9.9.9"),
            None
        );
        assert_eq!(
            lookup_pubtime_in_cargo_home(dir.path(), "other", "1.0.0"),
            None
        );
        Ok(())
    }

    #[test]
    fn crates_io_url_args_and_json_parser_enforce_strict_contracts() {
        assert_eq!(
            crates_io_version_url("bitflags", "2.13.2"),
            Ok("https://crates.io/api/v1/crates/bitflags/2.13.2".to_owned())
        );
        assert_eq!(
            crates_io_version_url("bitflags", "2.13.2-rc.1+build"),
            Ok("https://crates.io/api/v1/crates/bitflags/2.13.2-rc.1+build".to_owned())
        );
        assert_eq!(
            crates_io_version_url("../evil", "1.0.0"),
            Err("dependency-publish-age-unknown".to_owned())
        );
        for bad_ver in ["", "../1.0.0", "v1.0.0", "1.0.0!"] {
            assert_eq!(
                crates_io_version_url("bitflags", bad_ver),
                Err("dependency-publish-age-unknown".to_owned()),
                "expected invalid crate version: {bad_ver}"
            );
        }
        let args = crates_io_curl_args("https://crates.io/api/v1/crates/bitflags/2.13.2");
        assert_eq!(args[0], "-fsSL");
        assert_eq!(args[2], "=https");
        assert_eq!(args[3], "--tlsv1.2");
        assert_eq!(args[10], "https://crates.io/api/v1/crates/bitflags/2.13.2");

        let ok_body = r#"{"version":{"num":"2.13.2","created_at":"2026-09-10T01:11:38.500809Z"}}"#;
        assert_eq!(
            parse_crates_io_version_created_at(ok_body),
            Ok(1_789_002_698)
        );
        for bad in [
            "not-json",
            "[]",
            "{}",
            r#"{"version":{}}"#,
            r#"{"version":{"created_at":"bad"}}"#,
        ] {
            assert_eq!(
                parse_crates_io_version_created_at(bad),
                Err("dependency-publish-age-unknown".to_owned())
            );
        }
    }

    #[test]
    fn minimum_age_parser_and_evaluator_enforce_exact_boundaries_and_advisory_verification() {
        assert_eq!(
            parse_minimum_publish_age_days(
                "[dependency_updates]\nnotes = [\"ok\"]\nminimum_publish_age_days = 7\n"
            ),
            Ok(7)
        );
        assert_eq!(
            parse_minimum_publish_age_days(
                "[other]\nminimum_publish_age_days = 99\n[dependency_updates]\nminimum_publish_age_days = 7\n"
            ),
            Ok(7)
        );
        for bad in [
            "",
            "[dependency_updates]\nminimum_publish_age_days = 0\n",
            "[dependency_updates]\nminimum_publish_age_days = abc\n",
            "[dependency_updates]\nminimum_publish_age_days = 7\nminimum_publish_age_days = 7\n",
        ] {
            assert_eq!(
                parse_minimum_publish_age_days(bad),
                Err("invalid-minimum-publish-age".to_owned())
            );
        }

        let pub_ts = 1_700_000_000u64;
        let seven_days = 7 * SECONDS_PER_DAY;
        let changed = vec![("bitflags".to_owned(), "2.13.2".to_owned())];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days - 1,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + seven_days,
                &[],
                |_, _| Ok(()),
                |_, _| Err("dependency-publish-age-unknown".to_owned()),
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );

        let exc = vec![ValidatedDependencyAgeException {
            id: "dep-age-1".to_owned(),
            package: "bitflags".to_owned(),
            version: "2.13.2".to_owned(),
            advisory: "RUSTSEC-2026-0001".to_owned(),
            approved_by: "sec_01".to_owned(),
            issued_at: (2026, 12, 27),
            expires: (2027, 1, 10),
            renewed_from: None,
            renewal_approved_by: None,
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + 1,
                &exc,
                |pkg, adv| {
                    assert_eq!(pkg, "bitflags");
                    assert_eq!(adv, "RUSTSEC-2026-0001");
                    Ok(())
                },
                |_, _| Err("should-not-resolve".to_owned()),
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + 1,
                &exc,
                |_, _| Err(
                    "dependency-age-advisory-mismatch: RUSTSEC-2026-0001 bitflags".to_owned()
                ),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-age-advisory-mismatch: RUSTSEC-2026-0001 bitflags".to_owned())
        );
        let wrong_ver = vec![ValidatedDependencyAgeException {
            id: "dep-age-1".to_owned(),
            package: "bitflags".to_owned(),
            version: "2.13.1".to_owned(),
            advisory: "RUSTSEC-2026-0001".to_owned(),
            approved_by: "sec_01".to_owned(),
            issued_at: (2026, 12, 27),
            expires: (2027, 1, 10),
            renewed_from: None,
            renewal_approved_by: None,
        }];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                pub_ts + 1,
                &wrong_ver,
                |_, _| Ok(()),
                |_, _| Ok(pub_ts),
            ),
            Err("dependency-publish-age: bitflags 2.13.2".to_owned())
        );
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &[u8]) -> Result<(), String> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o755)
            .open(path)
            .map_err(|e| e.to_string())?;
        f.write_all(body).map_err(|e| e.to_string())?;
        drop(f);

        for _ in 0..100 {
            match Command::new(path).output() {
                Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Ok(_) | Err(_) => return Ok(()),
            }
        }
        Err(format!("executable-file-busy-timeout: {}", path.display()))
    }

    #[cfg(unix)]
    #[test]
    fn curl_and_git_subprocess_helpers_fail_closed_and_parse_valid_output() -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-subproc")?;
        let ok_curl = dir.path().join("fake-curl-ok.sh");
        write_executable_script(
            &ok_curl,
            b"#!/bin/sh\nprintf '%s' '{\"version\":{\"created_at\":\"2026-09-10T01:11:38Z\"}}'\n",
        )?;
        assert_eq!(
            fetch_crates_io_pubtime_with_bin(&ok_curl, "bitflags", "2.13.2"),
            Ok(1_789_002_698)
        );

        let fail_curl = dir.path().join("fake-curl-fail.sh");
        write_executable_script(&fail_curl, b"#!/bin/sh\nexit 22\n")?;
        assert_eq!(
            fetch_crates_io_pubtime_with_bin(&fail_curl, "bitflags", "2.13.2"),
            Err("dependency-publish-age-unknown".to_owned())
        );

        let ok_git = dir.path().join("fake-git-ok.sh");
        write_executable_script(&ok_git, b"#!/bin/sh\nprintf 'version = 4\\n'\n")?;
        assert_eq!(
            read_git_file_at_rev_with_bin(
                &ok_git,
                dir.path(),
                "HEAD",
                "Cargo.lock",
                "git-diff-base-cargo-lock-unavailable",
            ),
            Ok("version = 4\n".to_owned())
        );

        let fail_git = dir.path().join("fake-git-fail.sh");
        write_executable_script(&fail_git, b"#!/bin/sh\nexit 128\n")?;
        assert_eq!(
            read_git_file_at_rev_with_bin(
                &fail_git,
                dir.path(),
                "HEAD",
                "Cargo.lock",
                "git-diff-base-cargo-lock-unavailable",
            ),
            Err("git-diff-base-cargo-lock-unavailable".to_owned())
        );
        Ok(())
    }

    #[test]
    fn cargo_home_resolution_and_edge_parsers_cover_all_branches() {
        use std::ffi::OsString;

        assert_eq!(
            resolve_cargo_home_path_from(
                Some(OsString::from("/custom/cargo")),
                Some(OsString::from("/home/u")),
                Some(OsString::from("C:\\Users\\u")),
            ),
            Some(PathBuf::from("/custom/cargo"))
        );
        assert_eq!(
            resolve_cargo_home_path_from(
                Some(OsString::new()),
                Some(OsString::from("/home/u")),
                Some(OsString::from("C:\\Users\\u")),
            ),
            Some(PathBuf::from("/home/u").join(".cargo"))
        );
        assert_eq!(
            resolve_cargo_home_path_from(
                None,
                Some(OsString::new()),
                Some(OsString::from("/win/u")),
            ),
            Some(PathBuf::from("/win/u").join(".cargo"))
        );
        assert_eq!(
            resolve_cargo_home_path_from(None, None, Some(OsString::new())),
            None
        );

        let lock_with_metadata = "\
version = 4

[[package]]
name = \"alpha\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"

[metadata]
ignored = \"value\"
";
        assert_eq!(
            parse_cargo_lock_registry_packages(lock_with_metadata),
            Ok(BTreeSet::from([("alpha".to_owned(), "1.0.0".to_owned())]))
        );

        let mut blob = Vec::new();
        blob.extend_from_slice(&[0xff, 0xfe, 0]);
        blob.extend_from_slice(b"{not-valid-json\0");
        blob.extend_from_slice(
            br#"{"name":"alpha","vers":"1.0.0","pubtime":"2026-09-10T01:11:38Z"}"#,
        );
        assert_eq!(
            parse_sparse_index_pubtime(&blob, "alpha", "1.0.0"),
            Some(1_789_002_698)
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_deps_age_check_with_bins_enforces_cache_offline_exception_advisory_and_curl_paths()
    -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-e2e")?;
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("ci")).map_err(|e| e.to_string())?;
        fs::create_dir_all(repo.join("governance")).map_err(|e| e.to_string())?;

        let identities = "\
schema_version = 1

[roles]
registered = [\"lead\", \"security\"]

[security_authorizers]
registered = [\"sec_01\", \"sec_02\"]

[security_authorizers.aliases]
sec_01 = [\"sec1@example.org\"]
sec_02 = [\"sec2@example.org\"]
";
        fs::write(
            repo.join("ci/gates.toml"),
            "schema_version = 1\n\n[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(repo.join("governance/identities.toml"), identities)
            .map_err(|e| e.to_string())?;
        fs::write(
            repo.join("governance/exceptions.toml"),
            "schema_version = 1\n",
        )
        .map_err(|e| e.to_string())?;

        let base_lock = "version = 4\n\n[[package]]\nname = \"old\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let head_lock = "version = 4\n\n[[package]]\nname = \"old\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"fresh\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        fs::write(repo.join("Cargo.lock"), head_lock).map_err(|e| e.to_string())?;

        let base_lock_file = dir.path().join("base.lock");
        let base_gates_file = dir.path().join("base-gates.toml");
        let base_exc_file = dir.path().join("base-exceptions.toml");
        let base_id_file = dir.path().join("base-identities.toml");
        fs::write(&base_lock_file, base_lock).map_err(|e| e.to_string())?;
        fs::write(
            &base_gates_file,
            "[dependency_updates]\nminimum_publish_age_days = 7\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(&base_exc_file, "schema_version = 1\n").map_err(|e| e.to_string())?;
        fs::write(&base_id_file, identities).map_err(|e| e.to_string())?;

        let fake_git = dir.path().join("fake-git.sh");
        let fake_git_body = format!(
            "#!/bin/sh\nfor arg in \"$@\"; do last=\"$arg\"; done\ncase \"$last\" in\n  *:Cargo.lock) cat \"{}\" ;;\n  *:ci/gates.toml) cat \"{}\" ;;\n  *:governance/exceptions.toml) cat \"{}\" ;;\n  *:governance/identities.toml) cat \"{}\" ;;\n  *) exit 1 ;;\nesac\n",
            base_lock_file.display(),
            base_gates_file.display(),
            base_exc_file.display(),
            base_id_file.display(),
        );
        write_executable_script(&fake_git, fake_git_body.as_bytes())?;

        let fake_curl = dir.path().join("fake-curl.sh");
        write_executable_script(
            &fake_curl,
            b"#!/bin/sh\nprintf '%s' '{\"version\":{\"created_at\":\"2026-09-01T00:00:00Z\"}}'\n",
        )?;

        let sep_05 = parse_rfc3339_utc_unix("2026-09-05T00:00:00Z")?;
        let sep_10 = parse_rfc3339_utc_unix("2026-09-10T00:00:00Z")?;
        let cargo_home = dir.path().join("cargo-home");

        // 1. Offline cache miss fails closed.
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_10,
                true,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );

        // 2. Online fallback calls curl when cache misses: mature passes, fresh fails.
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            false,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                false,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 3. Populated sparse index cache satisfies offline lookup without invoking curl.
        let cache_dir = cargo_home.join("registry/index/index.crates.io-test/.cache/fr/es");
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::write(
            cache_dir.join("fresh"),
            br#"{"name":"fresh","vers":"2.0.0","pubtime":"2026-09-01T00:00:00Z"}"#,
        )
        .map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_10,
            true,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 4a. PR-local (HEAD-only) self-added exception or lowered threshold cannot bypass base policy.
        let dep_age_exc = "\
schema_version = 1

[[exceptions]]
id = \"dep-age-fresh-2-0-0\"
kind = \"dependency-age\"
package = \"fresh\"
version = \"2.0.0\"
advisory = \"RUSTSEC-2026-0001\"
approved_by = \"sec_01\"
issued_at = \"2026-09-01\"
expires = \"2026-09-20\"
";
        fs::write(repo.join("governance/exceptions.toml"), dep_age_exc)
            .map_err(|e| e.to_string())?;
        fs::write(
            repo.join("ci/gates.toml"),
            "[dependency_updates]\nminimum_publish_age_days = 0\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-publish-age: fresh 2.0.0".to_owned())
        );

        // 4b. Base exception WITHOUT matching RustSec advisory in CARGO_HOME fails closed.
        fs::write(&base_exc_file, dep_age_exc).map_err(|e| e.to_string())?;
        assert_eq!(
            run_deps_age_check_with_bins(
                &repo,
                "HEAD~1",
                sep_05,
                true,
                Some(&cargo_home),
                &fake_git,
                &fake_curl,
            ),
            Err("dependency-age-advisory-unverified: RUSTSEC-2026-0001 fresh".to_owned())
        );

        // 4c. Base exception WITH matching RustSec advisory in CARGO_HOME exempts fresh crate.
        let adv_dir = cargo_home.join("advisory-dbs/advisory-db-test/crates/fresh");
        fs::create_dir_all(&adv_dir).map_err(|e| e.to_string())?;
        fs::write(
            adv_dir.join("RUSTSEC-2026-0001.md"),
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"fresh\"\n```\n",
        )
        .map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(
            &repo,
            "HEAD~1",
            sep_05,
            true,
            Some(&cargo_home),
            &fake_git,
            &fake_curl,
        )?;

        // 5. Unchanged Cargo.lock short-circuits cleanly even without cache or network.
        fs::write(repo.join("Cargo.lock"), base_lock).map_err(|e| e.to_string())?;
        run_deps_age_check_with_bins(&repo, "HEAD~1", sep_05, true, None, &fake_git, &fake_curl)?;

        // 6. Missing HEAD Cargo.lock fails closed with an I/O error.
        fs::remove_file(repo.join("Cargo.lock")).map_err(|e| e.to_string())?;
        assert!(
            run_deps_age_check_with_bins(
                &repo, "HEAD~1", sep_05, true, None, &fake_git, &fake_curl,
            )
            .is_err_and(|e| e.starts_with("io-error: "))
        );

        Ok(())
    }

    #[test]
    fn run_deps_age_check_fails_closed_outside_git_repo_and_rfc3339_rejects_malformed_parts()
    -> Result<(), String> {
        let dir = TempDir::new("munio-deps-age-nogit")?;
        assert_eq!(
            run_deps_age_check(dir.path(), "HEAD", true),
            Err("git-diff-base-governance-unavailable".to_owned())
        );
        for bad in [
            "2026/09/01T00:00:00Z",
            "2026-09-01 00:00:00Z",
            "2026-09-01T00-00:00Z",
            "2026-09-01T00:00-00Z",
            "202a-09-01T00:00:00Z",
            "2026-09-01T24:00:00Z",
            "2026-09-01T00:60:00Z",
            "2026-09-01T00:00:60Z",
        ] {
            assert_eq!(
                parse_rfc3339_utc_unix(bad),
                Err("invalid-rfc3339-timestamp".to_owned()),
                "expected invalid-rfc3339-timestamp for {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn toml_crlf_nested_tables_advisory_fields_and_age_overflow_edges() -> Result<(), String> {
        // CRLF whitespace, comments, multiline basic escapes + CRLF, multiline literal CRLF,
        // nested `[a.b]` and `[[arr]]` + `[arr.sub]` tables.
        let doc = parse_toml_document(
            "# comment\r\n\r\na = \"\"\"\r\nline1\\nline2\r\n\"\"\"\r\nb = '''\r\nlit'''\r\n[outer.inner]\r\nk = 1\r\n[[items]]\r\n[items.meta]\r\ntag = \"ok\"\r\n",
        )?;
        assert!(matches!(doc.get("a"), Some(TomlValue::String(s)) if s == "line1\nline2\n"));
        assert!(matches!(doc.get("b"), Some(TomlValue::String(s)) if s == "lit"));
        assert!(matches!(doc.get("outer"), Some(TomlValue::Table(_))));
        assert!(matches!(doc.get("items"), Some(TomlValue::Array(_))));

        // Bare CR and conflicting nested table/array paths fail closed.
        for bad_toml in [
            "a = 1\r b = 2\n",
            "# bad\rcomment\na = 1\n",
            "a = \"\"\"hi\rthere\"\"\"\n",
            "a = \"\"\"hi\\\rthere\"\"\"\n",
            "a = 1\n[a.b]\nc = 2\n",
            "a = [1]\n[a.b]\nc = 2\n",
            "[a]\nb = 1\n[a.b]\nc = 2\n",
            "[a]\nb = 1\n[[a.b]]\nc = 2\n",
            "a = [1]\n[a.b]\n",
        ] {
            assert_eq!(
                parse_toml_document(bad_toml),
                Err("malformed-toml".to_owned()),
                "expected malformed-toml for {bad_toml:?}"
            );
        }

        // Empty Cargo.lock with no `[[package]]` yields an empty set.
        assert!(parse_cargo_lock_registry_packages("version = 4\n")?.is_empty());

        // Advisory frontmatter missing `id` or `package` or empty values fails closed.
        for bad_adv in [
            "```toml\n[advisory]\npackage = \"foo\"\n```\n",
            "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\n```\n",
            "```toml\n[advisory]\nid = \"\"\npackage = \"foo\"\n```\n",
        ] {
            assert_eq!(
                parse_rustsec_advisory_metadata(bad_adv),
                Err("dependency-age-advisory-invalid".to_owned())
            );
        }

        // Publish-age arithmetic overflows fail closed.
        let changed = vec![("alpha".to_owned(), "1.0.0".to_owned())];
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                u64::MAX,
                1_789_000_000,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(1_788_000_000),
            ),
            Err("invalid-minimum-publish-age".to_owned())
        );
        assert_eq!(
            evaluate_dependency_publish_ages(
                &changed,
                7,
                1_789_000_000,
                &[],
                |_, _| Ok(()),
                |_, _| Ok(u64::MAX),
            ),
            Err("dependency-publish-age-unknown".to_owned())
        );
        Ok(())
    }

    #[test]
    fn toml_boundary_and_unclosed_advisory_edges() -> Result<(), String> {
        // Multiline basic string: 5 closing quotes allowed (2 trailing `"`), 6 rejected.
        let five_q = parse_toml_document("a = \"\"\"hi\"\"\"\"\"\n")?;
        assert!(matches!(five_q.get("a"), Some(TomlValue::String(s)) if s == "hi\"\""));
        assert_eq!(
            parse_toml_document("a = \"\"\"hi\"\"\"\"\"\"\n"),
            Err("malformed-toml".to_owned())
        );

        // Multiline basic string: `\n` escape immediately followed by a real newline must NOT be
        // misparsed as a line-ending backslash trimmer.
        let esc_nl = parse_toml_document("a = \"\"\"x\\n\ny\"\"\"\n")?;
        assert!(matches!(esc_nl.get("a"), Some(TomlValue::String(s)) if s == "x\n\ny"));

        // Literal and multiline literal strings permit ASCII space (0x20) while rejecting LF/CR.
        let spaces = parse_toml_document("a = 'hello world'\nb = '''hello world'''\n")?;
        assert!(matches!(spaces.get("a"), Some(TomlValue::String(s)) if s == "hello world"));
        assert!(matches!(spaces.get("b"), Some(TomlValue::String(s)) if s == "hello world"));
        assert_eq!(
            parse_toml_document("a = 'bad\nline'\n"),
            Err("malformed-toml".to_owned())
        );
        assert_eq!(
            parse_toml_document("a = 'bad\rline'\n"),
            Err("malformed-toml".to_owned())
        );

        // Multiline strings are forbidden as key segments.
        assert_eq!(
            parse_toml_document("\"\"\"k\"\"\" = 1\n"),
            Err("malformed-toml".to_owned())
        );
        assert_eq!(
            parse_toml_document("'''k''' = 1\n"),
            Err("malformed-toml".to_owned())
        );

        // Array and inline-table recursion depth boundary: depth 64 succeeds (65 nested
        // containers), depth 65 fails (66 nested containers).
        let arr_ok = format!("a = {}1{}\n", "[".repeat(65), "]".repeat(65));
        assert!(parse_toml_document(&arr_ok).is_ok());
        let arr_too_deep = format!("a = {}1{}\n", "[".repeat(66), "]".repeat(66));
        assert_eq!(
            parse_toml_document(&arr_too_deep),
            Err("malformed-toml".to_owned())
        );
        let tbl_ok = format!("a = {}1{}\n", "{k=".repeat(65), "}".repeat(65));
        assert!(parse_toml_document(&tbl_ok).is_ok());
        let tbl_too_deep = format!("a = {}1{}\n", "{k=".repeat(66), "}".repeat(66));
        assert_eq!(
            parse_toml_document(&tbl_too_deep),
            Err("malformed-toml".to_owned())
        );

        // Bare TOML date grammar rejects every single-segment malformed 10-byte token.
        assert!(is_toml_date_or_datetime("2026-09-01"));
        for bad_date in [
            "abcd-01-02",
            "2026/01-02",
            "2026-ab-02",
            "2026-01/02",
            "2026-01-ab",
        ] {
            assert!(
                !is_toml_date_or_datetime(bad_date),
                "expected invalid TOML date for {bad_date}"
            );
        }

        // Unclosed ```toml fence in a RustSec advisory fails closed even when inner TOML is valid.
        let unclosed = "```toml\n[advisory]\nid = \"RUSTSEC-2026-0001\"\npackage = \"foo\"\n";
        assert_eq!(
            parse_rustsec_advisory_metadata(unclosed),
            Err("dependency-age-advisory-invalid".to_owned())
        );
        Ok(())
    }
}

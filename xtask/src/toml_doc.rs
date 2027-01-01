//! Shared strict TOML parser and UTC date/timestamp helpers for `xtask`.
//!
//! Provides a dependency-free, fail-closed TOML parser supporting strings (basic, literal, and
//! multiline), integers, booleans, ISO-8601 dates/RFC 3339 UTC timestamps, arrays, inline tables,
//! dotted keys, standard `[table]` headers, and `[[array.of.tables]]` headers.

use std::collections::{BTreeMap, BTreeSet};

/// Number of seconds in one UTC calendar day.
pub(crate) const SECONDS_PER_DAY: u64 = 86_400;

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

/// Strictly parsed TOML value produced by [`parse_toml_document`].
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

#[cfg(test)]
mod tests {
    use super::*;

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

        // EOF without trailing newline and raw tabs in strings/comments must parse cleanly.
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
    fn toml_crlf_nested_tables_and_boundary_edges() -> Result<(), String> {
        let doc = parse_toml_document(
            "# comment\r\n\r\na = \"\"\"\r\nline1\\nline2\r\n\"\"\"\r\nb = '''\r\nlit'''\r\n[outer.inner]\r\nk = 1\r\n[[items]]\r\n[items.meta]\r\ntag = \"ok\"\r\n",
        )?;
        assert!(matches!(doc.get("a"), Some(TomlValue::String(s)) if s == "line1\nline2\n"));
        assert!(matches!(doc.get("b"), Some(TomlValue::String(s)) if s == "lit"));
        assert!(matches!(doc.get("outer"), Some(TomlValue::Table(_))));
        assert!(matches!(doc.get("items"), Some(TomlValue::Array(_))));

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

        // Multiline basic string: 5 closing quotes allowed (2 trailing `"`), 6 rejected.
        let five_q = parse_toml_document("a = \"\"\"hi\"\"\"\"\"\n")?;
        assert!(matches!(five_q.get("a"), Some(TomlValue::String(s)) if s == "hi\"\""));
        assert_eq!(
            parse_toml_document("a = \"\"\"hi\"\"\"\"\"\"\n"),
            Err("malformed-toml".to_owned())
        );

        // `\n` escape followed by a real newline must NOT be misparsed as line-ending backslash.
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

        // Recursion depth boundary: depth 64 succeeds (65 nested containers), depth 65 fails.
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
        Ok(())
    }
}

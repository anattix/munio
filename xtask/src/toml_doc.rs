//! Shared strict TOML v1.0 parser and UTC date/timestamp helpers for `xtask`.
//!
//! Provides a dependency-free, fail-closed TOML v1.0 document parser supporting basic, literal, and
//! multiline strings, decimal and radix integers (`0x`, `0o`, `0b`), IEEE-754 floats (including
//! `inf`/`nan`), booleans, offset and local date-times/dates/times with Gregorian calendar
//! validation, static arrays, inline tables, dotted keys, standard `[table]` headers, and
//! `[[array.of.tables]]` headers. Tracks table provenance and array-of-tables identity per concrete
//! node and enforces a unified nesting depth bound (`MAX_TOML_DEPTH`) across headers, dotted keys,
//! arrays, and inline tables.

use std::collections::BTreeMap;

/// Number of seconds in one UTC calendar day.
pub(crate) const SECONDS_PER_DAY: u64 = 86_400;

/// Maximum container/table nesting depth permitted in a TOML document (root table = depth `0`).
pub(crate) const MAX_TOML_DEPTH: usize = 64;

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if is_leap_year(year) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

fn validate_calendar_date(year: u32, month: u32, day: u32) -> bool {
    days_in_month(year, month).is_some_and(|max_day| day >= 1 && day <= max_day)
}

fn parse_ascii_u32(slice: &str) -> Option<u32> {
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<u32>().ok()
}

/// Parse an ISO-8601 calendar date (`YYYY-MM-DD`) and require `year >= min_year`.
pub(crate) fn parse_iso_date_ymd(
    raw: &str,
    min_year: u32,
    err_code: &str,
) -> Result<(u32, u32, u32), String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(err_code.to_owned());
    }
    let year = parse_ascii_u32(&raw[0..4]).ok_or_else(|| err_code.to_owned())?;
    let month = parse_ascii_u32(&raw[5..7]).ok_or_else(|| err_code.to_owned())?;
    let day = parse_ascii_u32(&raw[8..10]).ok_or_else(|| err_code.to_owned())?;
    if year < min_year || !validate_calendar_date(year, month, day) {
        return Err(err_code.to_owned());
    }
    Ok((year, month, day))
}

/// Compute Unix days since `1970-01-01` from a validated Gregorian calendar date.
pub(crate) fn days_from_civil_utc(year: u32, month: u32, day: u32) -> Result<u64, String> {
    if !validate_calendar_date(year, month, day) {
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

/// Convert signed Unix days since `1970-01-01` into a Gregorian `(year, month, day)` UTC date.
pub(crate) fn civil_from_unix_days(days_since_epoch: i64) -> (u32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        u32::try_from(year).unwrap_or(1970),
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|+00:00|-00:00)`) with no
/// leading or trailing whitespace into whole Unix epoch seconds.
pub(crate) fn parse_rfc3339_utc_unix(raw: &str) -> Result<u64, String> {
    let without_tz = if let Some(s) = raw.strip_suffix('Z') {
        s
    } else if let Some(s) = raw.strip_suffix("+00:00") {
        s
    } else if let Some(s) = raw.strip_suffix("-00:00") {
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
    if bytes.len() != 19 || bytes[10] != b'T' {
        return Err("invalid-rfc3339-timestamp".to_owned());
    }
    let (year, month, day) = parse_iso_date_ymd(&core[0..10], 1970, "invalid-rfc3339-timestamp")?;
    let (hour, minute, second) =
        parse_hms(&core[11..19]).ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())?;
    let days = days_from_civil_utc(year, month, day)?;
    let day_secs = days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())?;
    let time_secs = u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second);
    day_secs
        .checked_add(time_secs)
        .ok_or_else(|| "invalid-rfc3339-timestamp".to_owned())
}

fn parse_hms(raw: &str) -> Option<(u32, u32, u32)> {
    let b = raw.as_bytes();
    if b.len() != 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let hour = parse_ascii_u32(&raw[0..2])?;
    let minute = parse_ascii_u32(&raw[3..5])?;
    let second = parse_ascii_u32(&raw[6..8])?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

fn is_valid_local_time(raw: &str) -> bool {
    let core = match raw.split_once('.') {
        Some((head, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            head
        }
        None => raw,
    };
    parse_hms(core).is_some()
}

fn is_valid_tz_offset(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 6 || !matches!(b[0], b'+' | b'-') || b[3] != b':' {
        return false;
    }
    let Some(hour) = parse_ascii_u32(&raw[1..3]) else {
        return false;
    };
    let Some(minute) = parse_ascii_u32(&raw[4..6]) else {
        return false;
    };
    hour <= 23 && minute <= 59
}

fn is_valid_toml_datetime_or_time(token: &str) -> bool {
    if is_valid_local_time(token) {
        return true;
    }
    if token.len() == 10 {
        return parse_iso_date_ymd(token, 0, "invalid").is_ok();
    }
    let b = token.as_bytes();
    if b.len() < 19 || !matches!(b[10], b'T' | b't' | b' ') {
        return false;
    }
    if parse_iso_date_ymd(&token[0..10], 0, "invalid").is_err() {
        return false;
    }
    let rest = &token[11..];
    if is_valid_local_time(rest) {
        return true;
    }
    if let Some(time_part) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
        return is_valid_local_time(time_part);
    }
    if rest.len() >= 14 {
        let split_at = rest.len() - 6;
        if rest.is_char_boundary(split_at) {
            let (time_part, tz_part) = rest.split_at(split_at);
            return is_valid_local_time(time_part) && is_valid_tz_offset(tz_part);
        }
    }
    false
}

/// Strictly parsed TOML v1.0 value produced by [`parse_toml_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TomlValue {
    String(String),
    Integer(i64),
    Float(String),
    Bool(bool),
    DateTime(String),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

/// Traverse a dot-separated table path inside a parsed TOML document.
///
/// Returns `Ok(Some(table))` when the path resolves to a table, `Ok(None)` when any segment is
/// absent, and `Err(())` when any segment resolves to a non-table value.
pub(crate) fn lookup_toml_table<'a>(
    doc: &'a BTreeMap<String, TomlValue>,
    dotted_path: &str,
) -> Result<Option<&'a BTreeMap<String, TomlValue>>, ()> {
    let mut current = doc;
    for segment in dotted_path.split('.') {
        match current.get(segment) {
            Some(TomlValue::Table(next)) => current = next,
            Some(_) => return Err(()),
            None => return Ok(None),
        }
    }
    Ok(Some(current))
}

/// Extract an optional string entry from a parsed TOML table, returning `Err(())` when the key is
/// present with a non-string value.
pub(crate) fn toml_table_string<'a>(
    table: &'a BTreeMap<String, TomlValue>,
    key: &str,
) -> Result<Option<&'a str>, ()> {
    match table.get(key) {
        None => Ok(None),
        Some(TomlValue::String(val)) => Ok(Some(val.as_str())),
        Some(_) => Err(()),
    }
}

/// Extract an optional string-array entry from a parsed TOML table, returning `Err(())` when the
/// key is present with a non-array value or contains any non-string element.
pub(crate) fn toml_table_string_array(
    table: &BTreeMap<String, TomlValue>,
    key: &str,
) -> Result<Option<Vec<String>>, ()> {
    let Some(val) = table.get(key) else {
        return Ok(None);
    };
    let TomlValue::Array(items) = val else {
        return Err(());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let TomlValue::String(s) = item else {
            return Err(());
        };
        out.push(s.clone());
    }
    Ok(Some(out))
}

/// Structured parse failure returned by [`parse_toml_document_detailed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TomlParseError {
    DuplicateTable,
    DuplicateKey,
    Malformed,
}

impl TomlParseError {
    /// Stable machine-readable reason code for this TOML parse error.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateTable => "duplicate-table",
            Self::DuplicateKey => "duplicate-key",
            Self::Malformed => "malformed-toml",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableOrigin {
    Root,
    ExplicitHeader,
    ImplicitSuper,
    DottedKey,
    InlineSealed,
}

struct AstTable {
    origin: TableOrigin,
    entries: BTreeMap<String, AstValue>,
}

impl AstTable {
    fn new(origin: TableOrigin) -> Self {
        Self {
            origin,
            entries: BTreeMap::new(),
        }
    }
}

enum AstValue {
    String(String),
    Integer(i64),
    Float(String),
    Bool(bool),
    DateTime(String),
    StaticArray(Vec<AstValue>),
    ArrayOfTables(Vec<AstTable>),
    Table(AstTable),
}

fn materialize_table(table: AstTable) -> BTreeMap<String, TomlValue> {
    table
        .entries
        .into_iter()
        .map(|(k, v)| (k, materialize_value(v)))
        .collect()
}

fn materialize_value(val: AstValue) -> TomlValue {
    match val {
        AstValue::String(s) => TomlValue::String(s),
        AstValue::Integer(i) => TomlValue::Integer(i),
        AstValue::Float(f) => TomlValue::Float(f),
        AstValue::Bool(b) => TomlValue::Bool(b),
        AstValue::DateTime(dt) => TomlValue::DateTime(dt),
        AstValue::StaticArray(items) => {
            TomlValue::Array(items.into_iter().map(materialize_value).collect())
        }
        AstValue::ArrayOfTables(tables) => TomlValue::Array(
            tables
                .into_iter()
                .map(|t| TomlValue::Table(materialize_table(t)))
                .collect(),
        ),
        AstValue::Table(table) => TomlValue::Table(materialize_table(table)),
    }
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

    fn parse_key_path(&mut self, max_segments: usize) -> Result<Vec<String>, String> {
        if max_segments == 0 {
            return Err("malformed-toml".to_owned());
        }
        let mut path = vec![self.parse_key_segment()?];
        loop {
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                if path.len() >= max_segments {
                    return Err("malformed-toml".to_owned());
                }
                self.pos = self.pos.saturating_add(1);
                path.push(self.parse_key_segment()?);
            } else {
                break;
            }
        }
        Ok(path)
    }

    fn parse_array(&mut self, parent_depth: usize) -> Result<AstValue, String> {
        let array_depth = parent_depth.saturating_add(1);
        if array_depth > MAX_TOML_DEPTH {
            return Err("malformed-toml".to_owned());
        }
        self.pos = self.pos.saturating_add(1);
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos = self.pos.saturating_add(1);
                return Ok(AstValue::StaticArray(items));
            }
            items.push(self.parse_value(array_depth)?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b']') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(AstValue::StaticArray(items));
                }
                _ => return Err("malformed-toml".to_owned()),
            }
        }
    }

    fn parse_inline_table(&mut self, parent_depth: usize) -> Result<AstValue, String> {
        let table_depth = parent_depth.saturating_add(1);
        if table_depth > MAX_TOML_DEPTH {
            return Err("malformed-toml".to_owned());
        }
        self.pos = self.pos.saturating_add(1);
        let mut table = AstTable::new(TableOrigin::Root);
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            table.origin = TableOrigin::InlineSealed;
            return Ok(AstValue::Table(table));
        }
        let max_key_segments = MAX_TOML_DEPTH.saturating_sub(table_depth).saturating_add(1);
        loop {
            let key_path = self.parse_key_path(max_key_segments)?;
            let val_depth = table_depth.saturating_add(key_path.len().saturating_sub(1));
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err("malformed-toml".to_owned());
            }
            self.pos = self.pos.saturating_add(1);
            self.skip_inline_ws();
            let val = self.parse_value(val_depth)?;
            insert_dotted_value(&mut table, &key_path, val)
                .map_err(|_| "malformed-toml".to_owned())?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_inline_ws();
                }
                Some(b'}') => {
                    self.pos = self.pos.saturating_add(1);
                    table.origin = TableOrigin::InlineSealed;
                    return Ok(AstValue::Table(table));
                }
                _ => return Err("malformed-toml".to_owned()),
            }
        }
    }

    fn parse_bare_scalar(&mut self) -> Result<AstValue, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}') {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }
        // TOML v1.0 allows a single ASCII space between date and time in date-time literals
        // (e.g. `1979-05-27 07:32:00Z`).
        if self.pos.saturating_sub(start) == 10
            && self.peek() == Some(b' ')
            && self
                .bytes
                .get(self.pos.saturating_add(1)..self.pos.saturating_add(4))
                .is_some_and(|w| w[0].is_ascii_digit() && w[1].is_ascii_digit() && w[2] == b':')
            && parse_iso_date_ymd(&self.src[start..self.pos], 0, "invalid").is_ok()
        {
            self.pos = self.pos.saturating_add(1);
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}') {
                    break;
                }
                self.pos = self.pos.saturating_add(1);
            }
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err("malformed-toml".to_owned());
        }
        if token == "true" {
            return Ok(AstValue::Bool(true));
        }
        if token == "false" {
            return Ok(AstValue::Bool(false));
        }
        if is_valid_toml_datetime_or_time(token) {
            return Ok(AstValue::DateTime(token.to_owned()));
        }
        parse_toml_number(token)
    }

    fn parse_value(&mut self, parent_depth: usize) -> Result<AstValue, String> {
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => self.parse_basic_string().map(AstValue::String),
            Some(b'\'') => self.parse_literal_string().map(AstValue::String),
            Some(b'[') => self.parse_array(parent_depth),
            Some(b'{') => self.parse_inline_table(parent_depth),
            Some(_) => self.parse_bare_scalar(),
            None => Err("malformed-toml".to_owned()),
        }
    }
}

fn strip_underscores_with_predicate<F>(digits: &str, is_digit: F) -> Result<String, String>
where
    F: Fn(u8) -> bool,
{
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return Err("malformed-toml".to_owned());
    }
    let mut out = String::with_capacity(digits.len());
    let mut prev_underscore = false;
    for b in digits.bytes() {
        if b == b'_' {
            if prev_underscore {
                return Err("malformed-toml".to_owned());
            }
            prev_underscore = true;
        } else if is_digit(b) {
            out.push(char::from(b));
            prev_underscore = false;
        } else {
            return Err("malformed-toml".to_owned());
        }
    }
    Ok(out)
}

fn validate_decimal_int_part(digits: &str) -> Result<String, String> {
    let cleaned = strip_underscores_with_predicate(digits, |b| b.is_ascii_digit())?;
    if cleaned.len() > 1 && cleaned.starts_with('0') {
        return Err("malformed-toml".to_owned());
    }
    Ok(cleaned)
}

fn parse_toml_number(token: &str) -> Result<AstValue, String> {
    if matches!(token, "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan") {
        return Ok(AstValue::Float(token.to_owned()));
    }
    if let Some(hex) = token.strip_prefix("0x") {
        let cleaned = strip_underscores_with_predicate(hex, |b| b.is_ascii_hexdigit())?;
        let val = i64::from_str_radix(&cleaned, 16).map_err(|_| "malformed-toml".to_owned())?;
        return Ok(AstValue::Integer(val));
    }
    if let Some(oct) = token.strip_prefix("0o") {
        let cleaned = strip_underscores_with_predicate(oct, |b| matches!(b, b'0'..=b'7'))?;
        let val = i64::from_str_radix(&cleaned, 8).map_err(|_| "malformed-toml".to_owned())?;
        return Ok(AstValue::Integer(val));
    }
    if let Some(bin) = token.strip_prefix("0b") {
        let cleaned = strip_underscores_with_predicate(bin, |b| matches!(b, b'0' | b'1'))?;
        let val = i64::from_str_radix(&cleaned, 2).map_err(|_| "malformed-toml".to_owned())?;
        return Ok(AstValue::Integer(val));
    }

    let (sign, rest) = match token.as_bytes().first() {
        Some(b'+' | b'-') => (&token[..1], &token[1..]),
        _ => ("", token),
    };
    if rest.contains('.') || rest.contains('e') || rest.contains('E') {
        return parse_toml_float(sign, rest).map(|()| AstValue::Float(token.to_owned()));
    }
    let cleaned = validate_decimal_int_part(rest)?;
    let mut full = String::with_capacity(sign.len() + cleaned.len());
    full.push_str(sign);
    full.push_str(&cleaned);
    let parsed = full
        .parse::<i64>()
        .map_err(|_| "malformed-toml".to_owned())?;
    Ok(AstValue::Integer(parsed))
}

fn parse_toml_float(sign: &str, rest: &str) -> Result<(), String> {
    let (mantissa, exp_opt) = match rest.find(['e', 'E']) {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };
    let (int_part, frac_opt) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    let cleaned_int = validate_decimal_int_part(int_part)?;
    let mut normalized = String::with_capacity(sign.len() + rest.len());
    normalized.push_str(sign);
    normalized.push_str(&cleaned_int);
    if let Some(frac) = frac_opt {
        let cleaned_frac = strip_underscores_with_predicate(frac, |b| b.is_ascii_digit())?;
        normalized.push('.');
        normalized.push_str(&cleaned_frac);
    }
    if let Some(exp) = exp_opt {
        let (exp_sign, exp_digits) = match exp.as_bytes().first() {
            Some(b'+' | b'-') => (&exp[..1], &exp[1..]),
            _ => ("", exp),
        };
        let cleaned_exp = strip_underscores_with_predicate(exp_digits, |b| b.is_ascii_digit())?;
        normalized.push('e');
        normalized.push_str(exp_sign);
        normalized.push_str(&cleaned_exp);
    }
    let _ = normalized
        .parse::<f64>()
        .map_err(|_| "malformed-toml".to_owned())?;
    Ok(())
}

fn insert_dotted_value(
    mut table: &mut AstTable,
    path: &[String],
    val: AstValue,
) -> Result<(), TomlParseError> {
    let Some((last, prefix)) = path.split_last() else {
        return Err(TomlParseError::Malformed);
    };
    for seg in prefix {
        let entry = table
            .entries
            .entry(seg.clone())
            .or_insert_with(|| AstValue::Table(AstTable::new(TableOrigin::DottedKey)));
        match entry {
            AstValue::Table(child)
                if matches!(
                    child.origin,
                    TableOrigin::DottedKey | TableOrigin::ImplicitSuper
                ) =>
            {
                child.origin = TableOrigin::DottedKey;
                table = child;
            }
            _ => return Err(TomlParseError::Malformed),
        }
    }
    if let Some(existing) = table.entries.get(last) {
        if matches!(existing, AstValue::Table(_) | AstValue::ArrayOfTables(_)) {
            return Err(TomlParseError::Malformed);
        }
        return Err(TomlParseError::DuplicateKey);
    }
    let _ = table.entries.insert(last.clone(), val);
    Ok(())
}

fn descend_table_header<'a>(
    root: &'a mut AstTable,
    path: &[String],
    is_array_table: bool,
) -> Result<&'a mut AstTable, TomlParseError> {
    let Some((last, prefix)) = path.split_last() else {
        return Err(TomlParseError::Malformed);
    };
    let mut current = root;
    for seg in prefix {
        let entry = current
            .entries
            .entry(seg.clone())
            .or_insert_with(|| AstValue::Table(AstTable::new(TableOrigin::ImplicitSuper)));
        current = match entry {
            AstValue::Table(child) if child.origin != TableOrigin::InlineSealed => child,
            AstValue::ArrayOfTables(items) => match items.last_mut() {
                Some(child) => child,
                None => return Err(TomlParseError::Malformed),
            },
            _ => return Err(TomlParseError::Malformed),
        };
    }
    if is_array_table {
        let entry = current
            .entries
            .entry(last.clone())
            .or_insert_with(|| AstValue::ArrayOfTables(Vec::new()));
        let AstValue::ArrayOfTables(items) = entry else {
            return Err(TomlParseError::Malformed);
        };
        items.push(AstTable::new(TableOrigin::ExplicitHeader));
        items.last_mut().ok_or(TomlParseError::Malformed)
    } else {
        let entry = current
            .entries
            .entry(last.clone())
            .or_insert_with(|| AstValue::Table(AstTable::new(TableOrigin::ImplicitSuper)));
        match entry {
            AstValue::Table(child) => match child.origin {
                TableOrigin::ImplicitSuper => {
                    child.origin = TableOrigin::ExplicitHeader;
                    Ok(child)
                }
                TableOrigin::ExplicitHeader => Err(TomlParseError::DuplicateTable),
                TableOrigin::Root | TableOrigin::DottedKey | TableOrigin::InlineSealed => {
                    Err(TomlParseError::Malformed)
                }
            },
            AstValue::ArrayOfTables(_) => Err(TomlParseError::DuplicateTable),
            _ => Err(TomlParseError::Malformed),
        }
    }
}

fn locate_active_table_mut<'a>(
    root: &'a mut AstTable,
    path: &[String],
    is_array_table: bool,
) -> Result<&'a mut AstTable, String> {
    let Some((last, prefix)) = path.split_last() else {
        return Err("malformed-toml".to_owned());
    };
    let mut current = root;
    for seg in prefix {
        current = match current.entries.get_mut(seg) {
            Some(AstValue::Table(child)) => child,
            Some(AstValue::ArrayOfTables(items)) => match items.last_mut() {
                Some(child) => child,
                None => return Err("malformed-toml".to_owned()),
            },
            _ => return Err("malformed-toml".to_owned()),
        };
    }
    if is_array_table {
        match current.entries.get_mut(last) {
            Some(AstValue::ArrayOfTables(items)) => {
                items.last_mut().ok_or_else(|| "malformed-toml".to_owned())
            }
            _ => Err("malformed-toml".to_owned()),
        }
    } else {
        match current.entries.get_mut(last) {
            Some(AstValue::Table(child)) => Ok(child),
            _ => Err("malformed-toml".to_owned()),
        }
    }
}

/// Strictly parse a TOML v1.0 document into a typed table hierarchy, distinguishing duplicate
/// table headers and duplicate keys from general syntax/type errors.
pub(crate) fn parse_toml_document_detailed(
    input: &str,
) -> Result<BTreeMap<String, TomlValue>, TomlParseError> {
    let mut parser = TomlParser::new(input);
    let mut root = AstTable::new(TableOrigin::Root);
    let mut active_header: Option<(Vec<String>, bool)> = None;

    loop {
        parser
            .skip_ws_and_comments()
            .map_err(|_| TomlParseError::Malformed)?;
        let Some(next) = parser.peek() else {
            break;
        };
        if next == b'[' {
            let is_array = parser.starts_with("[[");
            parser.pos = parser.pos.saturating_add(if is_array { 2 } else { 1 });
            let path = parser
                .parse_key_path(MAX_TOML_DEPTH)
                .map_err(|_| TomlParseError::Malformed)?;
            parser.skip_inline_ws();
            if is_array {
                if !parser.starts_with("]]") {
                    return Err(TomlParseError::Malformed);
                }
                parser.pos = parser.pos.saturating_add(2);
            } else {
                if parser.peek() != Some(b']') {
                    return Err(TomlParseError::Malformed);
                }
                parser.pos = parser.pos.saturating_add(1);
            }
            parser
                .expect_line_end()
                .map_err(|_| TomlParseError::Malformed)?;
            let _ = descend_table_header(&mut root, &path, is_array)?;
            active_header = Some((path, is_array));
        } else {
            let table_depth = active_header.as_ref().map_or(0, |(p, _)| p.len());
            let max_key_segments = MAX_TOML_DEPTH.saturating_sub(table_depth).saturating_add(1);
            let key_path = parser
                .parse_key_path(max_key_segments)
                .map_err(|_| TomlParseError::Malformed)?;
            let val_depth = table_depth.saturating_add(key_path.len().saturating_sub(1));
            parser.skip_inline_ws();
            if parser.peek() != Some(b'=') {
                return Err(TomlParseError::Malformed);
            }
            parser.pos = parser.pos.saturating_add(1);
            let value = parser
                .parse_value(val_depth)
                .map_err(|_| TomlParseError::Malformed)?;
            parser
                .expect_line_end()
                .map_err(|_| TomlParseError::Malformed)?;
            let target = match active_header.as_ref() {
                None => &mut root,
                Some((header_path, is_array)) => {
                    locate_active_table_mut(&mut root, header_path, *is_array)
                        .map_err(|_| TomlParseError::Malformed)?
                }
            };
            insert_dotted_value(target, &key_path, value)?;
        }
    }
    Ok(materialize_table(root))
}

/// Strictly parse a TOML v1.0 document into a typed table hierarchy.
pub(crate) fn parse_toml_document(input: &str) -> Result<BTreeMap<String, TomlValue>, String> {
    parse_toml_document_detailed(input).map_err(|err| err.as_str().to_owned())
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
        assert_eq!(civil_from_unix_days(0), (1970, 1, 1));
        assert_eq!(civil_from_unix_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_unix_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_unix_days(11_017), (2000, 3, 1));
        assert_eq!(civil_from_unix_days(20_794), (2026, 12, 7));
        assert_eq!(civil_from_unix_days(47_541), (2100, 3, 1));
        assert_eq!(civil_from_unix_days(157_054), (2400, 1, 1));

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
    fn strict_toml_parser_handles_full_v1_scalars_tables_and_rejects_malformed()
    -> Result<(), String> {
        let doc = parse_toml_document(
            "title = \"a\\tb\\nc\\r\\f\\b\\\"\\\\\\u0041\\U00000042\"\r\n\
            lit = 'literal\\raw'\r\n\
            ml_basic = \"\"\"\r\nhello \\\r\n   world\"\"\"\"\"\r\n\
            ml_lit = '''\nline1\r\nline2''''\n\
            flag_t = true # comment\r\n\
            flag_f = false\n\
            zero = 0\n\
            neg_zero = -0\n\
            pos_zero = +0\n\
            num = -1_024\n\
            pos = +42\n\
            hex = 0xdead_beef\n\
            oct = 0o755\n\
            bin = 0b1101_0110\n\
            flt = 0.9\n\
            flt_exp = -6.626e-34\n\
            flt_int_exp = 5e+22\n\
            flt_pos_inf = +inf\n\
            flt_neg_inf = -inf\n\
            flt_inf = inf\n\
            flt_nan = nan\n\
            flt_pos_nan = +nan\n\
            flt_neg_nan = -nan\n\
            date = 2026-09-03\n\
            time = 07:32:00.123456\n\
            ldt = 2026-09-03T12:00:00\n\
            ldt_space = 2026-09-03 12:00:00.5\n\
            ts_utc = 2026-09-03T12:00:00Z\n\
            ts_lower = 2026-09-03t12:00:00z\n\
            ts_off = 2026-09-03 12:00:00+02:30\n\
            ts_neg_off = 2026-09-03T12:00:00-07:00\n\
            empty_inline = {}\n\
            inline = { a.b = \"v\", a.d = 1, 'c' = [1, 2,] }\n\
            \"quoted.key\".sub = 7\n\
            \n\
            [sec]\n\
            k = 1\n\
            \n\
            [[arr]]\n\
            name = \"one\"\n\
            [arr.nested]\n\
            v = true\n\
            [[arr]]\n\
            name = \"two\"\n\
            [arr.nested]\n\
            v = false\n",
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
        assert_eq!(doc.get("zero"), Some(&TomlValue::Integer(0)));
        assert_eq!(doc.get("neg_zero"), Some(&TomlValue::Integer(0)));
        assert_eq!(doc.get("pos_zero"), Some(&TomlValue::Integer(0)));
        assert_eq!(doc.get("num"), Some(&TomlValue::Integer(-1024)));
        assert_eq!(doc.get("pos"), Some(&TomlValue::Integer(42)));
        assert_eq!(doc.get("hex"), Some(&TomlValue::Integer(0xdead_beef)));
        assert_eq!(doc.get("oct"), Some(&TomlValue::Integer(0o755)));
        assert_eq!(doc.get("bin"), Some(&TomlValue::Integer(0b1101_0110)));
        assert_eq!(doc.get("flt"), Some(&TomlValue::Float("0.9".to_owned())));
        assert_eq!(
            doc.get("flt_exp"),
            Some(&TomlValue::Float("-6.626e-34".to_owned()))
        );
        assert_eq!(
            doc.get("flt_int_exp"),
            Some(&TomlValue::Float("5e+22".to_owned()))
        );
        assert_eq!(
            doc.get("flt_pos_inf"),
            Some(&TomlValue::Float("+inf".to_owned()))
        );
        assert_eq!(
            doc.get("flt_nan"),
            Some(&TomlValue::Float("nan".to_owned()))
        );
        assert_eq!(
            doc.get("date"),
            Some(&TomlValue::DateTime("2026-09-03".to_owned()))
        );
        assert_eq!(
            doc.get("time"),
            Some(&TomlValue::DateTime("07:32:00.123456".to_owned()))
        );
        assert_eq!(
            doc.get("ldt"),
            Some(&TomlValue::DateTime("2026-09-03T12:00:00".to_owned()))
        );
        assert_eq!(
            doc.get("ldt_space"),
            Some(&TomlValue::DateTime("2026-09-03 12:00:00.5".to_owned()))
        );
        assert_eq!(
            doc.get("ts_utc"),
            Some(&TomlValue::DateTime("2026-09-03T12:00:00Z".to_owned()))
        );
        assert_eq!(
            doc.get("ts_lower"),
            Some(&TomlValue::DateTime("2026-09-03t12:00:00z".to_owned()))
        );
        assert_eq!(
            doc.get("ts_off"),
            Some(&TomlValue::DateTime("2026-09-03 12:00:00+02:30".to_owned()))
        );
        assert_eq!(
            doc.get("ts_neg_off"),
            Some(&TomlValue::DateTime("2026-09-03T12:00:00-07:00".to_owned()))
        );
        // Repeated `[arr.nested]` under distinct `[[arr]]` elements must both materialize cleanly.
        let Some(TomlValue::Array(arr_items)) = doc.get("arr") else {
            return Err("expected arr array".to_owned());
        };
        assert_eq!(arr_items.len(), 2);

        // Super-table opened after sub-table header and sub-table under dotted-key table are valid.
        let super_after_sub = parse_toml_document("[a.b]\nx = 1\n[a]\ny = 2\n")?;
        assert!(matches!(
            super_after_sub.get("a"),
            Some(TomlValue::Table(_))
        ));
        let sub_under_dotted = parse_toml_document("a.b = 1\n[a.c]\nd = 2\n")?;
        assert!(matches!(
            sub_under_dotted.get("a"),
            Some(TomlValue::Table(_))
        ));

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
            // Numeric grammar rejections (leading zeros, bad radix, bad float)
            "a = 01",
            "a = +01",
            "a = -01",
            "a = 00",
            "a = 0_0",
            "a = +0x1",
            "a = -0x1",
            "a = 0x",
            "a = 0x_1",
            "a = 0x1_",
            "a = 0x1__2",
            "a = 0xgg",
            "a = 0xffffffffffffffff",
            "a = 0o8",
            "a = 0b2",
            "a = .7",
            "a = 7.",
            "a = 3.e+20",
            "a = 01.5",
            "a = 1._5",
            "a = 1_.5",
            "a = 1.5_",
            "a = 1e",
            "a = 1e+",
            "a = 1e_2",
            "a = 1e2_",
            "a = 1.2.3",
            "a = 1__2",
            "a = _1",
            "a = 1_",
            "a = 12a",
            // Date/time calendar and offset rejections
            "a = 2026-02-29",
            "a = 2026-02-30",
            "a = 2100-02-29",
            "a = 2026-04-31",
            "a = 2026-00-01",
            "a = 2026-13-01",
            "a = 2026-01-00",
            "a = 2026-09-03bad",
            "a = 2026-09-03T24:00:00Z",
            "a = 2026-09-03T00:60:00Z",
            "a = 2026-09-03T00:00:60Z",
            "a = 2026-09-03T00:00:00+24:00",
            "a = 2026-09-03T00:00:00-00:60",
            "a = 2026-09-03T00:00:00+0200",
            "a = 2026-09-03 07:32:00.Z",
            "a = 24:00:00",
            "a = 07:32:00.",
            // Table provenance & array-of-tables vs static array rules
            "a = { b = 1 }\na.c = 2\n",
            "a = { b = 1 }\n[a]\nc = 2\n",
            "a = { b = 1 }\n[a.d]\nc = 2\n",
            "a = { b = { c = 1 }, b.d = 2 }\n",
            "a = { k = 1, }\n",
            "a.b = 1\n[a]\nc = 2\n",
            "[a.b]\nc = 1\n[a]\nb.d = 2\n",
            "[a.b.c]\nx = 1\n[a]\nb.y = 2\n[a.b]\nz = 3\n",
            "arr = []\n[[arr]]\nx = 1\n",
            "arr = [{}]\n[[arr]]\nx = 1\n",
            "arr = [{}]\n[arr.sub]\nx = 1\n",
            "[arr]\na = 1\n[[arr]]\nb = 2\n",
            // General syntax & control-char rejections
            "a = ",
            "a = 1\na.b = 2\n",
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
        for dup_table in [
            "[[arr]]\n[arr.meta]\na = 1\n[arr.meta]\nb = 2\n",
            "[[arr]]\na = 1\n[arr]\nb = 2\n",
            "[t]\nk = 1\n[t]\nm = 2\n",
        ] {
            assert_eq!(
                parse_toml_document(dup_table),
                Err("duplicate-table".to_owned()),
                "expected duplicate-table for: {dup_table:?}"
            );
        }
        assert_eq!(
            parse_toml_document("a = 1\na = 2\n"),
            Err("duplicate-key".to_owned())
        );
        Ok(())
    }

    #[test]
    fn toml_crlf_depth_bounds_and_real_repo_manifests() -> Result<(), String> {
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

        // Unified nesting depth boundary (`MAX_TOML_DEPTH = 64`):
        // 1. Nested arrays (64 ok, 65 rejected).
        let arr_ok = format!(
            "a = {}1{}\n",
            "[".repeat(MAX_TOML_DEPTH),
            "]".repeat(MAX_TOML_DEPTH)
        );
        assert!(parse_toml_document(&arr_ok).is_ok());
        let arr_too_deep = format!(
            "a = {}1{}\n",
            "[".repeat(MAX_TOML_DEPTH + 1),
            "]".repeat(MAX_TOML_DEPTH + 1)
        );
        assert_eq!(
            parse_toml_document(&arr_too_deep),
            Err("malformed-toml".to_owned())
        );

        // 2. Nested inline tables (64 ok, 65 rejected).
        let tbl_ok = format!(
            "a = {}1{}\n",
            "{k=".repeat(MAX_TOML_DEPTH),
            "}".repeat(MAX_TOML_DEPTH)
        );
        assert!(parse_toml_document(&tbl_ok).is_ok());
        let tbl_too_deep = format!(
            "a = {}1{}\n",
            "{k=".repeat(MAX_TOML_DEPTH + 1),
            "}".repeat(MAX_TOML_DEPTH + 1)
        );
        assert_eq!(
            parse_toml_document(&tbl_too_deep),
            Err("malformed-toml".to_owned())
        );

        // 3. Dotted key paths (64 intermediate tables = 65 segments ok; 66 segments rejected).
        let dotted_ok = format!("{}=1\n", vec!["k"; MAX_TOML_DEPTH + 1].join("."));
        assert!(parse_toml_document(&dotted_ok).is_ok());
        let dotted_too_deep = format!("{}=1\n", vec!["k"; MAX_TOML_DEPTH + 2].join("."));
        assert_eq!(
            parse_toml_document(&dotted_too_deep),
            Err("malformed-toml".to_owned())
        );

        // 4. Table headers (64 segments ok; 65 segments rejected).
        let hdr_ok = format!("[{}]\nk = 1\n", vec!["h"; MAX_TOML_DEPTH].join("."));
        assert!(parse_toml_document(&hdr_ok).is_ok());
        let hdr_too_deep = format!("[{}]\nk = 1\n", vec!["h"; MAX_TOML_DEPTH + 1].join("."));
        assert_eq!(
            parse_toml_document(&hdr_too_deep),
            Err("malformed-toml".to_owned())
        );

        // 5. Combined header + dotted key + nested array across the boundary.
        let half = MAX_TOML_DEPTH / 2;
        let combined_ok = format!(
            "[{}]\n{} = [1]\n",
            vec!["h"; half].join("."),
            vec!["k"; half].join(".")
        );
        assert!(parse_toml_document(&combined_ok).is_ok());
        let combined_too_deep = format!(
            "[{}]\n{} = [[1]]\n",
            vec!["h"; half].join("."),
            vec!["k"; half].join(".")
        );
        assert_eq!(
            parse_toml_document(&combined_too_deep),
            Err("malformed-toml".to_owned())
        );

        // 6. Dotted key inside an inline table respects remaining depth budget.
        let inline_dotted_too_deep = format!(
            "a = {{ {} = 1 }}\n",
            vec!["k"; MAX_TOML_DEPTH + 1].join(".")
        );
        assert_eq!(
            parse_toml_document(&inline_dotted_too_deep),
            Err("malformed-toml".to_owned())
        );

        // Verify real repository TOML manifests (including `deny.toml` containing float `0.9`)
        // parse cleanly with the shared parser.
        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(std::path::Path::to_path_buf)
            .ok_or_else(|| "missing-manifest-parent".to_owned())?;
        for rel in [
            "Cargo.toml",
            "deny.toml",
            "ci/gates.toml",
            "governance/exceptions.toml",
            "governance/identities.toml",
        ] {
            let content = std::fs::read_to_string(repo_root.join(rel))
                .map_err(|e| format!("read {rel}: {e}"))?;
            let parsed =
                parse_toml_document(&content).map_err(|e| format!("parse {rel} failed: {e}"))?;
            assert!(
                !parsed.is_empty(),
                "expected non-empty parsed map for {rel}"
            );
        }
        assert!(
            !parse_toml_document("d = 2026-01-01T12:34:56Z\n")
                .map_err(|e| format!("parse Z datetime failed: {e}"))?
                .is_empty()
        );
        assert!(parse_toml_document("d = 2026-01-01T12:34:56z\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01T12:34:56+02:30\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01T12:34:56-05:00\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01 12:34:56Z\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01 12:34:56\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01 # comment\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01 #0:\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01 #x:\n").is_ok());
        assert!(parse_toml_document("d = 2026-01-01 #1a\n").is_ok());
        assert_eq!(
            parse_toml_document("d = 2026-01-01T12:34:56+02:0\n"),
            Err("malformed-toml".to_owned())
        );
        assert_eq!(
            parse_toml_document("d = 2026-01-01T12:34:56*02:00\n"),
            Err("malformed-toml".to_owned())
        );
        assert_eq!(
            parse_toml_document("d = 2026-01-01T12:34:56+02-00\n"),
            Err("malformed-toml".to_owned())
        );
        assert_eq!(
            parse_toml_document_detailed("[[a]]\nx = 1\n[a]\ny = 2\n"),
            Err(TomlParseError::DuplicateTable)
        );
        assert_eq!(
            parse_iso_date_ymd("+026-01-01", 1970, "invalid-date"),
            Err("invalid-date".to_owned())
        );
        assert_eq!(days_from_civil_utc(1970, 1, 1), Ok(0));
        assert_eq!(
            days_from_civil_utc(1969, 12, 31),
            Err("invalid-rfc3339-timestamp".to_owned())
        );
        assert_eq!(
            days_from_civil_utc(2026, 2, 30),
            Err("invalid-rfc3339-timestamp".to_owned())
        );

        // `parse_rfc3339_utc_unix` rejects surrounding whitespace strictly.
        for padded in [
            " 2026-09-10T01:11:38Z",
            "2026-09-10T01:11:38Z ",
            "2026-09-10T01:11:38Z\n",
            "\t2026-09-10T01:11:38+00:00",
        ] {
            assert_eq!(
                parse_rfc3339_utc_unix(padded),
                Err("invalid-rfc3339-timestamp".to_owned()),
                "expected whitespace rejection for {padded:?}"
            );
        }

        // Shared table lookup and typed scalar/array extraction helpers.
        let sample = parse_toml_document(
            "flat = 1\n[gates.demo]\nname = \"ok\"\nitems = [\"a\", \"b\"]\ncount = 3\nmixed = [\"a\", 2]\n[gates.scalar]\n",
        )?;
        let demo = lookup_toml_table(&sample, "gates.demo")
            .map_err(|()| "expected table".to_owned())?
            .ok_or_else(|| "expected Some(table)".to_owned())?;
        assert_eq!(toml_table_string(demo, "name"), Ok(Some("ok")));
        assert_eq!(toml_table_string(demo, "missing"), Ok(None));
        assert_eq!(toml_table_string(demo, "count"), Err(()));
        assert_eq!(
            toml_table_string_array(demo, "items"),
            Ok(Some(vec!["a".to_owned(), "b".to_owned()]))
        );
        assert_eq!(toml_table_string_array(demo, "missing"), Ok(None));
        assert_eq!(toml_table_string_array(demo, "name"), Err(()));
        assert_eq!(toml_table_string_array(demo, "mixed"), Err(()));
        assert_eq!(lookup_toml_table(&sample, "gates.absent"), Ok(None));
        assert_eq!(lookup_toml_table(&sample, "absent.child"), Ok(None));
        assert_eq!(lookup_toml_table(&sample, "flat"), Err(()));
        assert_eq!(lookup_toml_table(&sample, "flat.child"), Err(()));
        assert_eq!(lookup_toml_table(&sample, "gates.demo.count"), Err(()));
        Ok(())
    }
}

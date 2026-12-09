//! MCJ-1 (RFC 8785 JCS integer-safe subset) canonical JSON parser, validator, and serializer.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::ids::format_escaped_bounded;

/// Minimum IEEE-754 exact integer admitted by MCJ-1 (`-(2^53 - 1)`).
pub const MCJ1_MIN_SAFE_INT: i64 = -9_007_199_254_740_991;

/// Maximum IEEE-754 exact integer admitted by MCJ-1 (`2^53 - 1`).
pub const MCJ1_MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Maximum nesting depth permitted by the bounded MCJ-1 parser.
pub const MCJ1_MAX_DEPTH: usize = 64;

/// Maximum total JSON value nodes admitted in a single MCJ-1 document.
pub const MCJ1_MAX_NODES: usize = 65_536;

/// Maximum cumulative decoded UTF-8 string bytes (keys and values) in a single MCJ-1 document.
pub const MCJ1_MAX_STRING_BYTES: usize = 1024 * 1024;

/// Typed error produced during MCJ-1 parsing or validation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mcj1Error {
    /// Unexpected end of input.
    UnexpectedEof,
    /// Unexpected token or syntax at byte offset.
    UnexpectedByte {
        /// Zero-based byte offset where the syntax error occurred.
        offset: usize,
    },
    /// Trailing non-whitespace bytes remained after the root JSON value.
    TrailingData,
    /// Duplicate key detected in a JSON object (stored as a bounded, escaped representation).
    DuplicateKey(String),
    /// Integer falls outside `[MCJ1_MIN_SAFE_INT, MCJ1_MAX_SAFE_INT]`.
    IntegerOutOfRange,
    /// Floating-point or exponent numbers are forbidden in MCJ-1.
    NonIntegerNumber,
    /// Invalid escape sequence or surrogate pair in a JSON string.
    InvalidEscape,
    /// Unescaped control character (`< 0x20`) in a JSON string.
    UnescapedControlChar,
    /// Nesting depth exceeded [`MCJ1_MAX_DEPTH`].
    MaxDepthExceeded,
    /// Parser resource budget exceeded (node count or total decoded string bytes).
    LimitExceeded {
        /// Identifier of the exceeded parser budget.
        limit: &'static str,
    },
}

impl fmt::Display for Mcj1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("mcj1: unexpected end of input"),
            Self::UnexpectedByte { offset } => {
                write!(f, "mcj1: unexpected byte at offset {offset}")
            }
            Self::TrailingData => f.write_str("mcj1: trailing data after root value"),
            Self::DuplicateKey(k) => {
                let safe = format_escaped_bounded(k, 64);
                write!(f, "mcj1: duplicate object key `{safe}`")
            }
            Self::IntegerOutOfRange => f.write_str("mcj1: integer outside safe 53-bit range"),
            Self::NonIntegerNumber => f.write_str("mcj1: floating-point numbers are not allowed"),
            Self::InvalidEscape => f.write_str("mcj1: invalid string escape sequence"),
            Self::UnescapedControlChar => f.write_str("mcj1: unescaped control character"),
            Self::MaxDepthExceeded => f.write_str("mcj1: maximum nesting depth exceeded"),
            Self::LimitExceeded { limit } => {
                write!(f, "mcj1: parser budget `{limit}` exceeded")
            }
        }
    }
}

impl core::error::Error for Mcj1Error {}

/// Canonical MCJ-1 JSON value tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact integer within `[MCJ1_MIN_SAFE_INT, MCJ1_MAX_SAFE_INT]`.
    Int(i64),
    /// UTF-8 string.
    String(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// JSON object keyed by UTF-8 string (serialized in RFC 8785 UTF-16 code-unit order).
    Object(BTreeMap<String, JsonValue>),
}

/// Shared node-count and cumulative decoded string-byte budget enforced identically by both
/// MCJ-1 parsing and MCJ-1 canonical serialization.
struct Budget {
    node_count: usize,
    string_bytes: usize,
    max_string_bytes: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self::with_max_string_bytes(MCJ1_MAX_STRING_BYTES)
    }
}

impl Budget {
    const fn with_max_string_bytes(max_string_bytes: usize) -> Self {
        Self {
            node_count: 0,
            string_bytes: 0,
            max_string_bytes,
        }
    }

    fn account_node(&mut self) -> Result<(), Mcj1Error> {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > MCJ1_MAX_NODES {
            return Err(Mcj1Error::LimitExceeded { limit: "max_nodes" });
        }
        Ok(())
    }

    fn account_string_bytes(&mut self, added: usize) -> Result<(), Mcj1Error> {
        let next = self.string_bytes.saturating_add(added);
        if next > self.max_string_bytes {
            return Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes",
            });
        }
        self.string_bytes = next;
        Ok(())
    }
}

const fn validate_depth_against(depth: usize, max_depth: usize) -> Result<(), Mcj1Error> {
    if depth > max_depth {
        Err(Mcj1Error::MaxDepthExceeded)
    } else {
        Ok(())
    }
}

const fn validate_depth(depth: usize) -> Result<(), Mcj1Error> {
    validate_depth_against(depth, MCJ1_MAX_DEPTH)
}

const fn validate_safe_int(n: i64) -> Result<i64, Mcj1Error> {
    if n < MCJ1_MIN_SAFE_INT || n > MCJ1_MAX_SAFE_INT {
        Err(Mcj1Error::IntegerOutOfRange)
    } else {
        Ok(n)
    }
}

impl JsonValue {
    /// Serialize this value into canonical MCJ-1 JSON text.
    ///
    /// Enforces the exact same depth ([`MCJ1_MAX_DEPTH`]), node-count ([`MCJ1_MAX_NODES`]),
    /// cumulative decoded string-byte ([`MCJ1_MAX_STRING_BYTES`], including object keys), and
    /// safe 53-bit integer bounds as [`parse`].
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error::IntegerOutOfRange`] if any integer node is outside the safe 53-bit range,
    /// [`Mcj1Error::MaxDepthExceeded`] if nesting exceeds [`MCJ1_MAX_DEPTH`], or
    /// [`Mcj1Error::LimitExceeded`] if node count or cumulative string bytes exceed MCJ-1 budgets.
    pub fn to_canonical_string(&self) -> Result<String, Mcj1Error> {
        self.to_canonical_string_with_max_string_bytes(MCJ1_MAX_STRING_BYTES)
    }

    /// Serialize this value into canonical MCJ-1 JSON text with an explicit cumulative decoded
    /// string-byte ceiling (`max_string_bytes`).
    ///
    /// Intended for outer wrapper envelopes (such as CLI inspection responses) that embed an
    /// already-validated MCJ-1 canonical document as a JSON string alongside response metadata.
    /// Depth ([`MCJ1_MAX_DEPTH`]), node-count ([`MCJ1_MAX_NODES`]), and safe 53-bit integer
    /// bounds remain strictly enforced.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error::IntegerOutOfRange`] if any integer node is outside the safe 53-bit range,
    /// [`Mcj1Error::MaxDepthExceeded`] if nesting exceeds [`MCJ1_MAX_DEPTH`], or
    /// [`Mcj1Error::LimitExceeded`] if node count exceeds [`MCJ1_MAX_NODES`] or cumulative string
    /// bytes exceed `max_string_bytes`.
    pub fn to_canonical_string_with_max_string_bytes(
        &self,
        max_string_bytes: usize,
    ) -> Result<String, Mcj1Error> {
        let mut out = String::new();
        let mut budget = Budget::with_max_string_bytes(max_string_bytes);
        self.write_canonical(&mut out, 0, &mut budget)?;
        Ok(out)
    }

    fn write_canonical(
        &self,
        out: &mut String,
        depth: usize,
        budget: &mut Budget,
    ) -> Result<(), Mcj1Error> {
        validate_depth(depth)?;
        budget.account_node()?;
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                let checked = validate_safe_int(*n)?;
                out.push_str(&checked.to_string());
            }
            Self::String(s) => {
                budget.account_string_bytes(s.len())?;
                write_canonical_string(s, out);
            }
            Self::Array(items) => {
                validate_depth(depth + 1)?;
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out, depth + 1, budget)?;
                }
                out.push(']');
            }
            Self::Object(map) => {
                validate_depth(depth + 1)?;
                let mut entries: Vec<(&String, &JsonValue)> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
                out.push('{');
                for (idx, (k, v)) in entries.into_iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    budget.account_string_bytes(k.len())?;
                    write_canonical_string(k, out);
                    out.push(':');
                    v.write_canonical(out, depth + 1, budget)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

/// Compare two UTF-8 strings by RFC 8785 §3.2.3 UTF-16 code-unit order.
#[must_use]
pub fn cmp_utf16_code_units(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parse a JSON document under strict MCJ-1 rules.
///
/// # Errors
///
/// Returns [`Mcj1Error`] on syntax errors, duplicate keys, non-integer numbers, out-of-range
/// integers, invalid escapes, or excessive nesting depth.
pub fn parse(input: &str) -> Result<JsonValue, Mcj1Error> {
    Parser::new(input).parse_root()
}

/// Parse and immediately re-serialize `input` into canonical MCJ-1 JSON text.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if `input` is not a valid MCJ-1 document.
pub fn canonicalize(input: &str) -> Result<String, Mcj1Error> {
    parse(input)?.to_canonical_string()
}

trait ParseSink {
    type Value;
    type Array: Default;
    type Object: Default;

    fn null(&mut self) -> Self::Value;
    fn bool(&mut self, value: bool) -> Self::Value;
    fn int(&mut self, value: i64) -> Self::Value;
    fn string(&mut self, value: String) -> Self::Value;
    fn array_push(&mut self, array: &mut Self::Array, item: Self::Value);
    fn array_finish(&mut self, array: Self::Array) -> Self::Value;
    fn object_insert(
        &mut self,
        object: &mut Self::Object,
        key: String,
        value: Self::Value,
    ) -> Result<(), Mcj1Error>;
    fn object_finish(&mut self, object: Self::Object) -> Self::Value;
}

struct AstSink;

impl ParseSink for AstSink {
    type Value = JsonValue;
    type Array = Vec<JsonValue>;
    type Object = BTreeMap<String, JsonValue>;

    fn null(&mut self) -> Self::Value {
        JsonValue::Null
    }

    fn bool(&mut self, value: bool) -> Self::Value {
        JsonValue::Bool(value)
    }

    fn int(&mut self, value: i64) -> Self::Value {
        JsonValue::Int(value)
    }

    fn string(&mut self, value: String) -> Self::Value {
        JsonValue::String(value)
    }

    fn array_push(&mut self, array: &mut Self::Array, item: Self::Value) {
        array.push(item);
    }

    fn array_finish(&mut self, array: Self::Array) -> Self::Value {
        JsonValue::Array(array)
    }

    fn object_insert(
        &mut self,
        object: &mut Self::Object,
        key: String,
        value: Self::Value,
    ) -> Result<(), Mcj1Error> {
        if object.contains_key(&key) {
            return Err(Mcj1Error::DuplicateKey(format_escaped_bounded(&key, 64)));
        }
        object.insert(key, value);
        Ok(())
    }

    fn object_finish(&mut self, object: Self::Object) -> Self::Value {
        JsonValue::Object(object)
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
    budget: Budget,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self::with_max_depth(src, MCJ1_MAX_DEPTH)
    }

    fn with_max_depth(src: &'a str, max_depth: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            max_depth,
            budget: Budget::default(),
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, Mcj1Error> {
        self.parse_root_with(&mut AstSink)
    }

    fn parse_root_with<S: ParseSink>(&mut self, sink: &mut S) -> Result<S::Value, Mcj1Error> {
        self.skip_ws();
        let val = self.parse_value_with(sink)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(Mcj1Error::TrailingData);
        }
        Ok(val)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        let count = self.bytes.get(self.pos..).map_or(0, |rest| {
            rest.iter()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count()
        });
        self.pos = self.pos.saturating_add(count);
    }

    fn parse_object_key_and_colon(&mut self) -> Result<String, Mcj1Error> {
        if self.peek() != Some(b'"') {
            return Err(Mcj1Error::UnexpectedByte { offset: self.pos });
        }
        let key = self.parse_string()?;
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(Mcj1Error::UnexpectedByte { offset: self.pos });
        }
        self.pos += 1;
        self.skip_ws();
        Ok(key)
    }

    fn parse_value_with<S: ParseSink>(&mut self, sink: &mut S) -> Result<S::Value, Mcj1Error> {
        enum ContainerFrame<A, O> {
            Array(A),
            Object { map: O, pending_key: String },
        }

        let mut frames: Vec<ContainerFrame<S::Array, S::Object>> = Vec::new();
        loop {
            let depth = frames.len();
            validate_depth_against(depth, self.max_depth)?;
            self.budget.account_node()?;
            let b = self.peek().ok_or(Mcj1Error::UnexpectedEof)?;
            let mut value = match b {
                b'n' => {
                    self.parse_literal_bytes(b"null")?;
                    sink.null()
                }
                b't' => {
                    self.parse_literal_bytes(b"true")?;
                    sink.bool(true)
                }
                b'f' => {
                    self.parse_literal_bytes(b"false")?;
                    sink.bool(false)
                }
                b'"' => sink.string(self.parse_string()?),
                b'[' => {
                    validate_depth_against(depth + 1, self.max_depth)?;
                    self.pos += 1;
                    self.skip_ws();
                    let arr = S::Array::default();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        sink.array_finish(arr)
                    } else {
                        frames.push(ContainerFrame::Array(arr));
                        continue;
                    }
                }
                b'{' => {
                    validate_depth_against(depth + 1, self.max_depth)?;
                    self.pos += 1;
                    self.skip_ws();
                    let map = S::Object::default();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        sink.object_finish(map)
                    } else {
                        let key = self.parse_object_key_and_colon()?;
                        frames.push(ContainerFrame::Object {
                            map,
                            pending_key: key,
                        });
                        continue;
                    }
                }
                b'-' | b'0'..=b'9' => sink.int(self.parse_int_value()?),
                _ => return Err(Mcj1Error::UnexpectedByte { offset: self.pos }),
            };

            loop {
                let Some(frame) = frames.pop() else {
                    return Ok(value);
                };
                match frame {
                    ContainerFrame::Array(mut arr) => {
                        sink.array_push(&mut arr, value);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.pos += 1;
                                self.skip_ws();
                                frames.push(ContainerFrame::Array(arr));
                                break;
                            }
                            Some(b']') => {
                                self.pos += 1;
                                value = sink.array_finish(arr);
                            }
                            Some(_) => return Err(Mcj1Error::UnexpectedByte { offset: self.pos }),
                            None => return Err(Mcj1Error::UnexpectedEof),
                        }
                    }
                    ContainerFrame::Object {
                        mut map,
                        pending_key,
                    } => {
                        sink.object_insert(&mut map, pending_key, value)?;
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.pos += 1;
                                self.skip_ws();
                                let key = self.parse_object_key_and_colon()?;
                                frames.push(ContainerFrame::Object {
                                    map,
                                    pending_key: key,
                                });
                                break;
                            }
                            Some(b'}') => {
                                self.pos += 1;
                                value = sink.object_finish(map);
                            }
                            Some(_) => return Err(Mcj1Error::UnexpectedByte { offset: self.pos }),
                            None => return Err(Mcj1Error::UnexpectedEof),
                        }
                    }
                }
            }
        }
    }

    fn parse_literal_bytes(&mut self, expected: &[u8]) -> Result<(), Mcj1Error> {
        let end = self.pos + expected.len();
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(())
        } else {
            Err(Mcj1Error::UnexpectedByte { offset: self.pos })
        }
    }

    fn parse_int_value(&mut self) -> Result<i64, Mcj1Error> {
        let neg = self.peek() == Some(b'-');
        if neg {
            self.pos += 1;
        }
        let digit_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(Mcj1Error::UnexpectedByte { offset: self.pos });
                }
            }
            Some(b'1'..=b'9') => {
                let digits = self.bytes.get(self.pos..).map_or(0, |rest| {
                    rest.iter().take_while(|b| b.is_ascii_digit()).count()
                });
                self.pos = self.pos.saturating_add(digits);
            }
            _ => return Err(Mcj1Error::UnexpectedByte { offset: self.pos }),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(Mcj1Error::NonIntegerNumber);
        }
        let mut acc: i64 = 0;
        for &b in &self.bytes[digit_start..self.pos] {
            let d = i64::from(b - b'0');
            acc = if neg {
                acc.checked_mul(10)
                    .and_then(|v| v.checked_sub(d))
                    .ok_or(Mcj1Error::IntegerOutOfRange)?
            } else {
                acc.checked_mul(10)
                    .and_then(|v| v.checked_add(d))
                    .ok_or(Mcj1Error::IntegerOutOfRange)?
            };
        }
        validate_safe_int(acc)
    }

    fn parse_string(&mut self) -> Result<String, Mcj1Error> {
        let mut out = String::new();
        self.parse_string_with(|ch| out.push(ch))?;
        Ok(out)
    }

    fn parse_string_with(&mut self, mut on_char: impl FnMut(char)) -> Result<(), Mcj1Error> {
        self.pos += 1; // opening '"'
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or(Mcj1Error::UnexpectedEof)?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000C}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(Mcj1Error::InvalidEscape);
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Mcj1Error::InvalidEscape);
                                }
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                char::from_u32(combined).ok_or(Mcj1Error::InvalidEscape)?
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(Mcj1Error::InvalidEscape);
                            } else {
                                char::from_u32(u32::from(code)).ok_or(Mcj1Error::InvalidEscape)?
                            }
                        }
                        _ => return Err(Mcj1Error::InvalidEscape),
                    };
                    self.budget.account_string_bytes(ch.len_utf8())?;
                    on_char(ch);
                }
                c if c < 0x20 => return Err(Mcj1Error::UnescapedControlChar),
                _ => {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or(Mcj1Error::UnexpectedEof)?;
                    let len = ch.len_utf8();
                    self.budget.account_string_bytes(len)?;
                    on_char(ch);
                    self.pos += len;
                }
            }
        }
        Err(Mcj1Error::UnexpectedEof)
    }

    fn parse_hex4(&mut self) -> Result<u16, Mcj1Error> {
        let hex_nibble = |b: u8| -> Result<u16, Mcj1Error> {
            match b {
                b'0'..=b'9' => Ok(u16::from(b - b'0')),
                b'a'..=b'f' => Ok(u16::from(b - b'a' + 10)),
                b'A'..=b'F' => Ok(u16::from(b - b'A' + 10)),
                _ => Err(Mcj1Error::InvalidEscape),
            }
        };
        let end = self.pos.checked_add(4).ok_or(Mcj1Error::InvalidEscape)?;
        let bytes = self
            .bytes
            .get(self.pos..end)
            .ok_or(Mcj1Error::InvalidEscape)?;
        let n0 = hex_nibble(bytes[0])?;
        let n1 = hex_nibble(bytes[1])?;
        let n2 = hex_nibble(bytes[2])?;
        let n3 = hex_nibble(bytes[3])?;
        self.pos = end;
        Ok((((n0 * 16) + n1) * 16 + n2) * 16 + n3)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn mcj1_safe_integer_bounds_and_roundtrip() {
        let n: i64 = kani::any();
        let checked = validate_safe_int(n);
        if (MCJ1_MIN_SAFE_INT..=MCJ1_MAX_SAFE_INT).contains(&n) {
            assert_eq!(checked, Ok(n));
        } else {
            assert_eq!(checked, Err(Mcj1Error::IntegerOutOfRange));
        }
        kani::cover!(checked.is_ok() && n < 0);
        kani::cover!(checked.is_ok() && n > 0);
        kani::cover!(checked == Err(Mcj1Error::IntegerOutOfRange));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn mcj1_depth_bound_enforced() {
        let depth: usize = kani::any();
        kani::assume(depth <= MCJ1_MAX_DEPTH + 4);
        let res = validate_depth(depth);
        if depth > MCJ1_MAX_DEPTH {
            assert_eq!(res, Err(Mcj1Error::MaxDepthExceeded));
        } else {
            assert_eq!(res, Ok(()));
        }
        kani::cover!(res.is_ok() && depth == MCJ1_MAX_DEPTH);
        kani::cover!(res == Err(Mcj1Error::MaxDepthExceeded));
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum VerifiedValue {
        Null,
        Bool(bool),
        Int(i64),
        String { len: usize, first: u8 },
        Array,
        Object,
    }

    struct VerifySink;

    impl ParseSink for VerifySink {
        type Value = VerifiedValue;
        type Array = ();
        type Object = ();

        fn null(&mut self) -> Self::Value {
            VerifiedValue::Null
        }

        fn bool(&mut self, value: bool) -> Self::Value {
            VerifiedValue::Bool(value)
        }

        fn int(&mut self, value: i64) -> Self::Value {
            VerifiedValue::Int(value)
        }

        fn string(&mut self, value: String) -> Self::Value {
            let bytes = value.as_bytes();
            VerifiedValue::String {
                len: bytes.len(),
                first: bytes.first().copied().unwrap_or(0),
            }
        }

        fn array_push(&mut self, _array: &mut Self::Array, _item: Self::Value) {}

        fn array_finish(&mut self, _array: Self::Array) -> Self::Value {
            VerifiedValue::Array
        }

        fn object_insert(
            &mut self,
            _object: &mut Self::Object,
            _key: String,
            _value: Self::Value,
        ) -> Result<(), Mcj1Error> {
            Ok(())
        }

        fn object_finish(&mut self, _object: Self::Object) -> Self::Value {
            VerifiedValue::Object
        }
    }

    fn format_small_int(n: i64, buf: &mut [u8; 4]) -> &str {
        let mut idx = 0usize;
        let mut mag = if n < 0 {
            buf[idx] = b'-';
            idx += 1;
            n.unsigned_abs()
        } else {
            n.unsigned_abs()
        };
        if mag >= 100 {
            buf[idx] = b'0' + (mag / 100) as u8;
            idx += 1;
            mag %= 100;
            buf[idx] = b'0' + (mag / 10) as u8;
            idx += 1;
            buf[idx] = b'0' + (mag % 10) as u8;
            idx += 1;
        } else if mag >= 10 {
            buf[idx] = b'0' + (mag / 10) as u8;
            idx += 1;
            buf[idx] = b'0' + (mag % 10) as u8;
            idx += 1;
        } else {
            buf[idx] = b'0' + mag as u8;
            idx += 1;
        }
        core::str::from_utf8(&buf[..idx]).unwrap_or("0")
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn mcj1_parse_int_short_ascii_never_panics_and_roundtrips() {
        let raw: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 3);
        kani::assume(raw[0] < 0x80 && raw[1] < 0x80 && raw[2] < 0x80);
        let mut parsed_neg = false;
        let mut parsed_pos = false;
        let mut rejected = false;
        if let Ok(s) = core::str::from_utf8(&raw[..len]) {
            let mut parser = Parser::new(s);
            if let Ok(n) = parser.parse_int_value() {
                assert!((MCJ1_MIN_SAFE_INT..=MCJ1_MAX_SAFE_INT).contains(&n));
                assert!((-99..=999).contains(&n));
                if n < 0 {
                    parsed_neg = true;
                } else if n > 0 {
                    parsed_pos = true;
                }
                let mut buf = [0u8; 4];
                let canon = format_small_int(n, &mut buf);
                let mut reparsed = Parser::new(canon);
                assert_eq!(reparsed.parse_int_value(), Ok(n));
                assert_eq!(reparsed.pos, canon.len());
            } else {
                rejected = true;
            }
        }
        kani::cover!(parsed_neg);
        kani::cover!(parsed_pos);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn mcj1_parse_string_short_ascii_never_panics() {
        let raw: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume((1..=4).contains(&len));
        kani::assume(raw[0] == b'"' && raw[1] < 0x80 && raw[2] < 0x80 && raw[3] < 0x80);
        let mut accepted_non_empty = false;
        let mut rejected = false;
        if let Ok(s) = core::str::from_utf8(&raw[..len]) {
            let mut parser = Parser::new(s);
            let mut count = 0usize;
            if parser
                .parse_string_with(|ch| {
                    count += 1;
                    assert!(ch.is_ascii());
                })
                .is_ok()
            {
                assert!(count <= 2);
                if count > 0 {
                    accepted_non_empty = true;
                }
            } else {
                rejected = true;
            }
        }
        kani::cover!(accepted_non_empty);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn mcj1_parse_hex4_accepts_only_valid_hex() {
        let raw: [u8; 4] = kani::any();
        kani::assume(raw[0] < 0x80 && raw[1] < 0x80 && raw[2] < 0x80 && raw[3] < 0x80);
        let mut accepted = false;
        let mut rejected = false;
        if let Ok(s) = core::str::from_utf8(&raw) {
            let mut parser = Parser::new(s);
            let res = parser.parse_hex4();
            let all_hex = raw.iter().all(u8::is_ascii_hexdigit);
            assert_eq!(res.is_ok(), all_hex);
            accepted = res.is_ok();
            rejected = res.is_err();
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn mcj1_parse_enforces_depth_limit_one() {
        let idx: u8 = kani::any();
        kani::assume(idx < 4);
        let (res, expect_ok) = match idx {
            0 => (
                Parser::with_max_depth("0", 1).parse_root_with(&mut VerifySink),
                true,
            ),
            1 => (
                Parser::with_max_depth("[0]", 1).parse_root_with(&mut VerifySink),
                true,
            ),
            2 => (
                Parser::with_max_depth("[[0]]", 1).parse_root_with(&mut VerifySink),
                false,
            ),
            _ => (
                Parser::with_max_depth("[[[0]]]", 1).parse_root_with(&mut VerifySink),
                false,
            ),
        };
        if expect_ok {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(Mcj1Error::MaxDepthExceeded));
        }
        kani::cover!(res.is_ok());
        kani::cover!(matches!(res, Err(Mcj1Error::MaxDepthExceeded)));
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn mcj1_parse_enforces_depth_limit_two() {
        let idx: u8 = kani::any();
        kani::assume(idx < 4);
        let (res, expect_ok) = match idx {
            0 => (
                Parser::with_max_depth("0", 2).parse_root_with(&mut VerifySink),
                true,
            ),
            1 => (
                Parser::with_max_depth("[0]", 2).parse_root_with(&mut VerifySink),
                true,
            ),
            2 => (
                Parser::with_max_depth("[[0]]", 2).parse_root_with(&mut VerifySink),
                true,
            ),
            _ => (
                Parser::with_max_depth("[[[0]]]", 2).parse_root_with(&mut VerifySink),
                false,
            ),
        };
        if expect_ok {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(Mcj1Error::MaxDepthExceeded));
        }
        kani::cover!(res.is_ok());
        kani::cover!(matches!(res, Err(Mcj1Error::MaxDepthExceeded)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_object_keys_in_utf16_code_unit_order() {
        // RFC 8785 §3.2.3: U+1F600 encodes as [0xD83D, 0xDE00] and U+E000 encodes as [0xE000].
        // In UTF-8, U+E000 (0xEE 0x80 0x80) < U+1F600 (0xF0 0x9F 0x98 0x80),
        // whereas in UTF-16 code-unit order, U+1F600 (0xD83D) < U+E000 (0xE000).
        let input = "{\"\u{E000}\":1,\"\u{1F600}\":2,\"b\":3,\"a\":4}";
        let expected = "{\"a\":4,\"b\":3,\"\u{1F600}\":2,\"\u{E000}\":1}";
        assert_eq!(canonicalize(input).as_deref(), Ok(expected));
    }

    #[test]
    fn enforces_mcj1_safe_integer_bounds_and_rejects_floats() {
        assert_eq!(
            canonicalize("9007199254740991").as_deref(),
            Ok("9007199254740991")
        );
        assert_eq!(
            canonicalize("-9007199254740991").as_deref(),
            Ok("-9007199254740991")
        );
        assert_eq!(canonicalize("-0").as_deref(), Ok("0"));
        assert_eq!(
            canonicalize("9007199254740992"),
            Err(Mcj1Error::IntegerOutOfRange)
        );
        assert_eq!(
            canonicalize("-9007199254740992"),
            Err(Mcj1Error::IntegerOutOfRange)
        );
        assert_eq!(canonicalize("1.5"), Err(Mcj1Error::NonIntegerNumber));
        assert_eq!(canonicalize("1e3"), Err(Mcj1Error::NonIntegerNumber));
    }

    #[test]
    fn rejects_duplicate_keys_trailing_data_and_invalid_escapes() {
        assert_eq!(
            canonicalize(r#"{"a":1,"a":2}"#),
            Err(Mcj1Error::DuplicateKey("a".to_string()))
        );
        assert_eq!(canonicalize("true false"), Err(Mcj1Error::TrailingData));
        assert_eq!(canonicalize(r#""\uD800""#), Err(Mcj1Error::InvalidEscape));
        assert_eq!(canonicalize(r#""\uDC00""#), Err(Mcj1Error::InvalidEscape));
        assert_eq!(
            canonicalize("\"\u{0007}\""),
            Err(Mcj1Error::UnescapedControlChar)
        );
        assert_eq!(
            canonicalize(r#""\uD83D\uDE00""#).as_deref(),
            Ok("\"\u{1F600}\"")
        );
        // Reject signed or non-hexadecimal Unicode escape digits in every position.
        for bad in [
            r#""\u+041""#,
            r#""\u-041""#,
            r#""\u0+41""#,
            r#""\u00+1""#,
            r#""\u004+""#,
            r#""\u004g""#,
        ] {
            assert_eq!(parse(bad), Err(Mcj1Error::InvalidEscape), "input: {bad}");
        }
        assert_eq!(canonicalize(r#""\u004a\u004A""#).as_deref(), Ok(r#""JJ""#));
    }

    #[test]
    fn handles_control_escapes_and_depth_limit() {
        let escaped = canonicalize(r#""\b\f\n\r\t\"\\\/\u0001""#);
        assert_eq!(escaped.as_deref(), Ok(r#""\b\f\n\r\t\"\\/\u0001""#));

        // Programmatically constructed tree at exact MCJ1_MAX_DEPTH round-trips cleanly.
        let mut at_limit = JsonValue::Null;
        for _ in 0..MCJ1_MAX_DEPTH {
            at_limit = JsonValue::Array(alloc::vec![at_limit]);
        }
        let encoded = at_limit.to_canonical_string();
        assert!(encoded.is_ok());
        if let Ok(s) = encoded {
            assert_eq!(parse(&s), Ok(at_limit.clone()));
        }

        // One level past MCJ1_MAX_DEPTH is rejected by both serializer and parser.
        let over_limit = JsonValue::Array(alloc::vec![at_limit]);
        assert_eq!(
            over_limit.to_canonical_string(),
            Err(Mcj1Error::MaxDepthExceeded)
        );

        let mut deep = String::new();
        for _ in 0..=MCJ1_MAX_DEPTH + 1 {
            deep.push('[');
        }
        for _ in 0..=MCJ1_MAX_DEPTH + 1 {
            deep.push(']');
        }
        assert_eq!(parse(&deep), Err(Mcj1Error::MaxDepthExceeded));
    }

    #[test]
    fn covers_primitives_arrays_spaces_and_object_depth() {
        assert_eq!(
            canonicalize(r#"[false, true, null, -42, 0, "a b\u001f"]"#).as_deref(),
            Ok(r#"[false,true,null,-42,0,"a b\u001f"]"#)
        );

        // Nested objects at exact MCJ1_MAX_DEPTH round-trip; one level deeper is rejected.
        let mut obj_at_limit = JsonValue::Bool(false);
        for _ in 0..MCJ1_MAX_DEPTH {
            let mut map = BTreeMap::new();
            map.insert("k".to_string(), obj_at_limit);
            obj_at_limit = JsonValue::Object(map);
        }
        let encoded = obj_at_limit.to_canonical_string();
        assert!(encoded.is_ok());
        if let Ok(s) = encoded {
            assert_eq!(parse(&s), Ok(obj_at_limit.clone()));
        }

        let mut obj_over_limit = BTreeMap::new();
        obj_over_limit.insert("k".to_string(), obj_at_limit);
        let obj_over_limit = JsonValue::Object(obj_over_limit);
        assert_eq!(
            obj_over_limit.to_canonical_string(),
            Err(Mcj1Error::MaxDepthExceeded)
        );
    }

    #[test]
    fn parser_enforces_exact_depth_64_for_arrays_objects_mixed_and_100k_nesting() {
        // Exact depth 64 objects accepted; 65 rejected.
        let mut obj64 = String::from("null");
        for _ in 0..MCJ1_MAX_DEPTH {
            obj64 = format!("{{\"k\":{obj64}}}");
        }
        assert!(parse(&obj64).is_ok());
        let obj65 = format!("{{\"k\":{obj64}}}");
        assert_eq!(parse(&obj65), Err(Mcj1Error::MaxDepthExceeded));

        // Exact depth 64 arrays accepted; 65 rejected.
        let mut arr64 = String::from("0");
        for _ in 0..MCJ1_MAX_DEPTH {
            arr64 = format!("[{arr64}]");
        }
        assert!(parse(&arr64).is_ok());
        let arr65 = format!("[{arr64}]");
        assert_eq!(parse(&arr65), Err(Mcj1Error::MaxDepthExceeded));

        // Exact depth 64 alternating array/object accepted; 65 rejected.
        let mut mixed64 = String::from("true");
        for idx in 0..MCJ1_MAX_DEPTH {
            if idx % 2 == 0 {
                mixed64 = format!("[{mixed64}]");
            } else {
                mixed64 = format!("{{\"m\":{mixed64}}}");
            }
        }
        assert!(parse(&mixed64).is_ok());
        let mixed65 = format!("{{\"m\":{mixed64}}}");
        assert_eq!(parse(&mixed65), Err(Mcj1Error::MaxDepthExceeded));

        // Exact depth 64 empty arrays accepted; 65 empty arrays rejected (parser & serializer).
        let empty_arr64_str = format!(
            "{}{}",
            "[".repeat(MCJ1_MAX_DEPTH),
            "]".repeat(MCJ1_MAX_DEPTH)
        );
        let empty_arr64 = parse(&empty_arr64_str);
        assert!(empty_arr64.is_ok());
        if let Ok(val) = empty_arr64 {
            assert_eq!(val.to_canonical_string(), Ok(empty_arr64_str.clone()));
            let over_val = JsonValue::Array(alloc::vec![val]);
            assert_eq!(
                over_val.to_canonical_string(),
                Err(Mcj1Error::MaxDepthExceeded)
            );
        }
        let empty_arr65_str = format!(
            "{}{}",
            "[".repeat(MCJ1_MAX_DEPTH + 1),
            "]".repeat(MCJ1_MAX_DEPTH + 1)
        );
        assert_eq!(parse(&empty_arr65_str), Err(Mcj1Error::MaxDepthExceeded));

        // Exact depth 64 empty objects accepted; 65 empty objects rejected (parser & serializer).
        let mut empty_obj64_str = String::from("{}");
        for _ in 1..MCJ1_MAX_DEPTH {
            empty_obj64_str = format!("{{\"k\":{empty_obj64_str}}}");
        }
        let empty_obj64 = parse(&empty_obj64_str);
        assert!(empty_obj64.is_ok());
        if let Ok(val) = empty_obj64 {
            assert_eq!(val.to_canonical_string(), Ok(empty_obj64_str.clone()));
            let mut over_map = BTreeMap::new();
            over_map.insert("k".to_string(), val);
            assert_eq!(
                JsonValue::Object(over_map).to_canonical_string(),
                Err(Mcj1Error::MaxDepthExceeded)
            );
        }
        let empty_obj65_str = format!("{{\"k\":{empty_obj64_str}}}");
        assert_eq!(parse(&empty_obj65_str), Err(Mcj1Error::MaxDepthExceeded));

        // Extreme nesting (100,000) fails fast with MaxDepthExceeded without stack overflow.
        let deep_arrays = "[".repeat(100_000);
        assert_eq!(parse(&deep_arrays), Err(Mcj1Error::MaxDepthExceeded));
        let deep_objects = "{\"a\":".repeat(100_000);
        assert_eq!(parse(&deep_objects), Err(Mcj1Error::MaxDepthExceeded));

        // DuplicateKey Display escapes control characters.
        let err = Mcj1Error::DuplicateKey("k\x1b[31m\r\n".to_string());
        let rendered = format!("{err}");
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\r'));

        // Cover error Display formatting and remaining parser syntax errors.
        for (input, expected) in [
            ("", Mcj1Error::UnexpectedEof),
            ("tru", Mcj1Error::UnexpectedByte { offset: 0 }),
            ("01", Mcj1Error::UnexpectedByte { offset: 1 }),
            ("-", Mcj1Error::UnexpectedByte { offset: 1 }),
            ("[1 2]", Mcj1Error::UnexpectedByte { offset: 3 }),
            ("[1", Mcj1Error::UnexpectedEof),
            ("{1:2}", Mcj1Error::UnexpectedByte { offset: 1 }),
            (r#"{"a" 1}"#, Mcj1Error::UnexpectedByte { offset: 5 }),
            (r#"{"a":1 2}"#, Mcj1Error::UnexpectedByte { offset: 7 }),
            (r#"{"a":1"#, Mcj1Error::UnexpectedEof),
            (r#""unterminated"#, Mcj1Error::UnexpectedEof),
            (r#""\"#, Mcj1Error::UnexpectedEof),
            (r#""\x""#, Mcj1Error::InvalidEscape),
            (r#""\uD83D\u0041""#, Mcj1Error::InvalidEscape),
            ("?", Mcj1Error::UnexpectedByte { offset: 0 }),
        ] {
            assert_eq!(parse(input), Err(expected.clone()), "input: {input}");
            assert!(!format!("{expected}").is_empty());
        }
        assert_eq!(parse("[]"), Ok(JsonValue::Array(Vec::new())));
        assert_eq!(parse("{}"), Ok(JsonValue::Object(BTreeMap::new())));
        assert_eq!(
            JsonValue::Int(MCJ1_MAX_SAFE_INT + 1).to_canonical_string(),
            Err(Mcj1Error::IntegerOutOfRange)
        );
        for err in [
            Mcj1Error::TrailingData,
            Mcj1Error::IntegerOutOfRange,
            Mcj1Error::NonIntegerNumber,
            Mcj1Error::InvalidEscape,
            Mcj1Error::UnescapedControlChar,
            Mcj1Error::MaxDepthExceeded,
            Mcj1Error::LimitExceeded { limit: "max_nodes" },
        ] {
            assert!(format!("{err}").starts_with("mcj1:"));
            let std_err: &dyn core::error::Error = &err;
            assert!(std_err.source().is_none());
        }
    }

    #[test]
    fn enforces_node_and_string_byte_budgets_on_large_flat_inputs() {
        // 16 MiB flat array of zeros (~8 million nodes) must fail fast at MCJ1_MAX_NODES.
        let mut huge_array = String::with_capacity(16 * 1024 * 1024 + 2);
        huge_array.push('[');
        for i in 0..8_388_608usize {
            if i > 0 {
                huge_array.push(',');
            }
            huge_array.push('0');
        }
        huge_array.push(']');
        assert!(huge_array.len() >= 16 * 1024 * 1024);
        assert_eq!(
            parse(&huge_array),
            Err(Mcj1Error::LimitExceeded { limit: "max_nodes" })
        );

        // Exactly MCJ1_MAX_NODES - 1 elements inside 1 root array = MCJ1_MAX_NODES nodes succeeds.
        let mut at_limit = String::with_capacity(MCJ1_MAX_NODES * 2);
        at_limit.push('[');
        for i in 0..(MCJ1_MAX_NODES - 1) {
            if i > 0 {
                at_limit.push(',');
            }
            at_limit.push('0');
        }
        at_limit.push(']');
        assert!(parse(&at_limit).is_ok());

        assert_eq!(MCJ1_MAX_STRING_BYTES, 1_048_576);

        // String at exact MCJ1_MAX_STRING_BYTES succeeds.
        let mut exact_str = String::with_capacity(MCJ1_MAX_STRING_BYTES + 2);
        exact_str.push('"');
        for _ in 0..MCJ1_MAX_STRING_BYTES {
            exact_str.push('a');
        }
        exact_str.push('"');
        assert!(parse(&exact_str).is_ok());

        // String exceeding MCJ1_MAX_STRING_BYTES is rejected.
        let mut over_str = String::with_capacity(MCJ1_MAX_STRING_BYTES + 4);
        over_str.push('"');
        for _ in 0..=MCJ1_MAX_STRING_BYTES {
            over_str.push('a');
        }
        over_str.push('"');
        assert_eq!(
            parse(&over_str),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes"
            })
        );

        // Multi-byte UTF-8 character crossing MCJ1_MAX_STRING_BYTES by > 1 byte is rejected.
        let mut over_multibyte = String::with_capacity(MCJ1_MAX_STRING_BYTES + 6);
        over_multibyte.push('"');
        for _ in 0..(MCJ1_MAX_STRING_BYTES - 1) {
            over_multibyte.push('a');
        }
        over_multibyte.push('é');
        over_multibyte.push('"');
        assert_eq!(
            parse(&over_multibyte),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes"
            })
        );

        // Escaped character pushing total string bytes past MCJ1_MAX_STRING_BYTES is also rejected.
        let mut over_escaped = String::with_capacity(MCJ1_MAX_STRING_BYTES + 6);
        over_escaped.push('"');
        for _ in 0..MCJ1_MAX_STRING_BYTES {
            over_escaped.push('a');
        }
        over_escaped.push_str("\\n\"");
        assert_eq!(
            parse(&over_escaped),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes"
            })
        );

        // Serializer enforces identical node and string-byte budgets (including object keys).
        let at_node_limit = JsonValue::Array(alloc::vec![JsonValue::Int(0); MCJ1_MAX_NODES - 1]);
        let serialized_at_nodes = at_node_limit.to_canonical_string();
        assert!(serialized_at_nodes.is_ok());
        if let Ok(s) = serialized_at_nodes {
            assert_eq!(parse(&s), Ok(at_node_limit));
        }

        let over_node_limit = JsonValue::Array(alloc::vec![JsonValue::Int(0); MCJ1_MAX_NODES]);
        assert_eq!(
            over_node_limit.to_canonical_string(),
            Err(Mcj1Error::LimitExceeded { limit: "max_nodes" })
        );

        let mut obj_at_str = BTreeMap::new();
        obj_at_str.insert(
            "k".repeat(16),
            JsonValue::String("v".repeat(MCJ1_MAX_STRING_BYTES - 16)),
        );
        let at_str_val = JsonValue::Object(obj_at_str);
        let serialized_at_str = at_str_val.to_canonical_string();
        assert!(serialized_at_str.is_ok());
        if let Ok(s) = serialized_at_str {
            assert_eq!(parse(&s), Ok(at_str_val));
        }

        let mut obj_over_str_key = BTreeMap::new();
        obj_over_str_key.insert(
            "k".repeat(17),
            JsonValue::String("v".repeat(MCJ1_MAX_STRING_BYTES - 16)),
        );
        assert_eq!(
            JsonValue::Object(obj_over_str_key).to_canonical_string(),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes"
            })
        );

        // Duplicate key error stores a bounded, escaped key so Display, Debug, and Clone are O(1).
        let huge_key = "k".repeat(500_000);
        let huge_dup = format!("{{\"{huge_key}\":1,\"{huge_key}\":2}}");
        let dup_err = parse(&huge_dup);
        assert!(dup_err.is_err());
        if let Err(err) = dup_err {
            let dbg = format!("{err:?}");
            let disp = format!("{err}");
            assert!(dbg.len() < 256, "Debug output unbounded: {}", dbg.len());
            assert!(disp.len() < 256, "Display output unbounded: {}", disp.len());
            assert_eq!(err.clone(), err);
        }
    }
}

//! MCJ-1 (RFC 8785 JCS integer-safe subset) canonical JSON parser, validator, and serializer.

use alloc::collections::BTreeMap;
use alloc::string::String;
#[cfg(test)]
use alloc::string::ToString;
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
pub(crate) struct Budget {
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
    pub(crate) const fn with_max_string_bytes(max_string_bytes: usize) -> Self {
        Self {
            node_count: 0,
            string_bytes: 0,
            max_string_bytes,
        }
    }

    pub(crate) fn account_node(&mut self) -> Result<(), Mcj1Error> {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > MCJ1_MAX_NODES {
            return Err(Mcj1Error::LimitExceeded { limit: "max_nodes" });
        }
        Ok(())
    }

    pub(crate) const fn remaining_string_bytes(&self) -> usize {
        self.max_string_bytes.saturating_sub(self.string_bytes)
    }

    pub(crate) fn account_string_bytes(&mut self, added: usize) -> Result<(), Mcj1Error> {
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

pub(crate) const fn validate_depth(depth: usize) -> Result<(), Mcj1Error> {
    validate_depth_against(depth, MCJ1_MAX_DEPTH)
}

pub(crate) const fn validate_safe_int(n: i64) -> Result<i64, Mcj1Error> {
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
        self.write_canonical_to(&mut out, 0, &mut budget)?;
        Ok(out)
    }

    pub(crate) fn write_canonical_to<W: CanonicalStringWriter>(
        &self,
        out: &mut W,
        depth: usize,
        budget: &mut Budget,
    ) -> Result<(), Mcj1Error> {
        validate_depth(depth)?;
        budget.account_node()?;
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => write_canonical_i64(*n, out)?,
            Self::String(s) => {
                budget.account_string_bytes(s.len())?;
                write_canonical_string(s, out);
            }
            Self::Array(items) => {
                validate_depth(depth + 1)?;
                out.push_char('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push_char(',');
                    }
                    item.write_canonical_to(out, depth + 1, budget)?;
                }
                out.push_char(']');
            }
            Self::Object(map) => {
                validate_depth(depth + 1)?;
                let mut entries: Vec<(&str, &JsonValue)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
                out.push_char('{');
                for (idx, (k, v)) in entries.into_iter().enumerate() {
                    if idx > 0 {
                        out.push_char(',');
                    }
                    budget.account_string_bytes(k.len())?;
                    write_canonical_string(k, out);
                    out.push_char(':');
                    v.write_canonical_to(out, depth + 1, budget)?;
                }
                out.push_char('}');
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

pub(crate) trait CanonicalStringWriter {
    fn push_char(&mut self, ch: char);
    fn push_str(&mut self, s: &str);
}

impl CanonicalStringWriter for String {
    fn push_char(&mut self, ch: char) {
        self.push(ch);
    }

    fn push_str(&mut self, s: &str) {
        Self::push_str(self, s);
    }
}

/// Zero-allocation byte-length counter implementing [`CanonicalStringWriter`] for two-pass exact
/// pre-allocation without resizing or copying canonical JSON buffers.
pub(crate) struct ByteCounter(pub(crate) usize);

impl CanonicalStringWriter for ByteCounter {
    fn push_char(&mut self, ch: char) {
        self.0 = self.0.saturating_add(ch.len_utf8());
    }

    fn push_str(&mut self, s: &str) {
        self.0 = self.0.saturating_add(s.len());
    }
}

pub(crate) fn write_canonical_i64<W: CanonicalStringWriter>(
    n: i64,
    out: &mut W,
) -> Result<(), Mcj1Error> {
    let checked = validate_safe_int(n)?;
    if checked < 0 {
        out.push_char('-');
    }
    let mut mag = checked.unsigned_abs();
    let mut digits = ['0'; 20];
    let mut len = 0usize;
    loop {
        let ch = match mag % 10 {
            0 => '0',
            1 => '1',
            2 => '2',
            3 => '3',
            4 => '4',
            5 => '5',
            6 => '6',
            7 => '7',
            8 => '8',
            _ => '9',
        };
        digits[len] = ch;
        len += 1;
        mag /= 10;
        if mag == 0 {
            break;
        }
    }
    for idx in (0..len).rev() {
        out.push_char(digits[idx]);
    }
    Ok(())
}

fn write_canonical_char<W: CanonicalStringWriter>(ch: char, out: &mut W) {
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{0008}' => out.push_str("\\b"),
        '\u{000C}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if (c as u32) < 0x20 => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let code = c as u8;
            out.push_str("\\u00");
            out.push_char(char::from(HEX[usize::from(code >> 4)]));
            out.push_char(char::from(HEX[usize::from(code & 0x0f)]));
        }
        c => out.push_char(c),
    }
}

pub(crate) fn write_canonical_string<W: CanonicalStringWriter>(s: &str, out: &mut W) {
    out.push_char('"');
    for ch in s.chars() {
        write_canonical_char(ch, out);
    }
    out.push_char('"');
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

/// Parse a JSON document under strict MCJ-1 rules directly into a caller-supplied [`Mcj1ParseSink`].
///
/// Unlike [`parse`], every heap allocation for decoded strings, object keys, arrays, objects, and
/// values is owned by `sink`. Whenever parsing fails for any reason (trailing data, duplicate
/// keys, invalid escapes, unescaped control characters, truncated input, or depth/node/string
/// budget exhaustion), the parser drops its active string buffer, pending object key, and
/// container stack before returning so sink-owned [`Drop`] implementations can scrub every
/// intermediate allocation.
///
/// # Errors
///
/// Returns [`Mcj1Error`] on syntax errors, duplicate keys, non-integer numbers, out-of-range
/// integers, invalid escapes, unescaped control characters, or resource/depth limit violations.
pub fn parse_with_sink<S: Mcj1ParseSink>(input: &str, sink: &mut S) -> Result<S::Value, Mcj1Error> {
    Parser::new(input).parse_root_with(sink)
}

/// Parse and immediately re-serialize `input` into canonical MCJ-1 JSON text.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if `input` is not a valid MCJ-1 document.
pub fn canonicalize(input: &str) -> Result<String, Mcj1Error> {
    parse(input)?.to_canonical_string()
}

/// Streaming construction sink for strict MCJ-1 parsing via [`parse_with_sink`].
///
/// Implementations control all allocations for decoded strings, pending object keys, partial
/// arrays, partial objects, and diagnostic behavior on duplicate keys.
pub trait Mcj1ParseSink {
    /// Parsed JSON value representation owned by the sink.
    type Value;
    /// Mutable string builder owned by the sink while unescaping a JSON string.
    type StringBuf;
    /// Decoded object-key representation produced from [`Self::StringBuf`].
    type Key;
    /// Mutable array container builder owned by the sink.
    type Array;
    /// Mutable object container builder owned by the sink.
    type Object;

    /// Construct a `null` value.
    fn null(&mut self) -> Self::Value;
    /// Construct a boolean value.
    fn bool(&mut self, value: bool) -> Self::Value;
    /// Construct a validated safe integer value.
    fn int(&mut self, value: i64) -> Self::Value;
    /// Allocate a string buffer sized for at most `max_decoded_bytes` UTF-8 bytes.
    ///
    /// The parser guarantees that the cumulative UTF-8 bytes pushed via [`Self::string_push`] for
    /// this string will never exceed `max_decoded_bytes`, allowing scrub-aware sinks to pre-size
    /// storage and avoid un-scrubbed intermediate buffer reallocations.
    fn string_begin(&mut self, max_decoded_bytes: usize) -> Self::StringBuf;
    /// Append one decoded Unicode scalar value to `buf`.
    fn string_push(&mut self, buf: &mut Self::StringBuf, ch: char);
    /// Finalize `buf` into a decoded object key.
    fn string_finish_key(&mut self, buf: Self::StringBuf) -> Self::Key;
    /// Finalize `buf` into a decoded JSON string value.
    fn string_finish_value(&mut self, buf: Self::StringBuf) -> Self::Value;
    /// Create an empty array container builder.
    fn array_begin(&mut self) -> Self::Array;
    /// Append `item` to `array`.
    fn array_push(&mut self, array: &mut Self::Array, item: Self::Value);
    /// Finalize `array` into a JSON array value.
    fn array_finish(&mut self, array: Self::Array) -> Self::Value;
    /// Create an empty object container builder.
    fn object_begin(&mut self) -> Self::Object;
    /// Insert `(key, value)` into `object`.
    ///
    /// # Errors
    ///
    /// Must return [`Mcj1Error::DuplicateKey`] if `key` is already present in `object`.
    fn object_insert(
        &mut self,
        object: &mut Self::Object,
        key: Self::Key,
        value: Self::Value,
    ) -> Result<(), Mcj1Error>;
    /// Finalize `object` into a JSON object value.
    fn object_finish(&mut self, object: Self::Object) -> Self::Value;
}

struct AstSink;

impl Mcj1ParseSink for AstSink {
    type Value = JsonValue;
    type StringBuf = String;
    type Key = String;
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

    fn string_begin(&mut self, max_decoded_bytes: usize) -> Self::StringBuf {
        String::with_capacity(max_decoded_bytes)
    }

    fn string_push(&mut self, buf: &mut Self::StringBuf, ch: char) {
        buf.push(ch);
    }

    fn string_finish_key(&mut self, buf: Self::StringBuf) -> Self::Key {
        buf
    }

    fn string_finish_value(&mut self, buf: Self::StringBuf) -> Self::Value {
        JsonValue::String(buf)
    }

    fn array_begin(&mut self) -> Self::Array {
        Default::default()
    }

    fn array_push(&mut self, array: &mut Self::Array, item: Self::Value) {
        array.push(item);
    }

    fn array_finish(&mut self, array: Self::Array) -> Self::Value {
        JsonValue::Array(array)
    }

    fn object_begin(&mut self) -> Self::Object {
        Default::default()
    }

    fn object_insert(
        &mut self,
        object: &mut Self::Object,
        key: Self::Key,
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

    fn parse_root_with<S: Mcj1ParseSink>(&mut self, sink: &mut S) -> Result<S::Value, Mcj1Error> {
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

    fn parse_object_key_and_colon<S: Mcj1ParseSink>(
        &mut self,
        sink: &mut S,
    ) -> Result<S::Key, Mcj1Error> {
        if self.peek() != Some(b'"') {
            return Err(Mcj1Error::UnexpectedByte { offset: self.pos });
        }
        let buf = self.parse_string_buf(sink)?;
        let key = sink.string_finish_key(buf);
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(Mcj1Error::UnexpectedByte { offset: self.pos });
        }
        self.pos += 1;
        self.skip_ws();
        Ok(key)
    }

    fn parse_value_with<S: Mcj1ParseSink>(&mut self, sink: &mut S) -> Result<S::Value, Mcj1Error> {
        enum ContainerFrame<A, O, K> {
            Array(A),
            Object { map: O, pending_key: K },
        }

        // Pre-allocate to `max_depth + 1` so container-stack pushes never reallocate and release
        // un-scrubbed pending-key or container handles before drop.
        let mut frames: Vec<ContainerFrame<S::Array, S::Object, S::Key>> =
            Vec::with_capacity(self.max_depth.saturating_add(1));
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
                b'"' => {
                    let buf = self.parse_string_buf(sink)?;
                    sink.string_finish_value(buf)
                }
                b'[' => {
                    validate_depth_against(depth + 1, self.max_depth)?;
                    self.pos += 1;
                    self.skip_ws();
                    let arr = sink.array_begin();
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
                    let map = sink.object_begin();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        sink.object_finish(map)
                    } else {
                        let key = self.parse_object_key_and_colon(sink)?;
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
                                let key = self.parse_object_key_and_colon(sink)?;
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

    fn scan_string_capacity_bound(&self) -> usize {
        let remaining_budget = self.budget.remaining_string_bytes();
        let start = self.pos.saturating_add(1);
        let tail = self.bytes.get(start..).unwrap_or(&[]);
        let mut escaped = false;
        for (offset, &b) in tail.iter().take(remaining_budget).enumerate() {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                return offset;
            }
        }
        tail.len().min(remaining_budget)
    }

    fn parse_string_buf<S: Mcj1ParseSink>(
        &mut self,
        sink: &mut S,
    ) -> Result<S::StringBuf, Mcj1Error> {
        let max_decoded_bytes = self.scan_string_capacity_bound();
        let mut buf = sink.string_begin(max_decoded_bytes);
        self.parse_string_with(|ch| sink.string_push(&mut buf, ch))?;
        Ok(buf)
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
                    let ch = parse_escape_bytes(self.bytes, &mut self.pos)?;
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
}

fn parse_escape_bytes(bytes: &[u8], pos: &mut usize) -> Result<char, Mcj1Error> {
    let esc = bytes.get(*pos).copied().ok_or(Mcj1Error::UnexpectedEof)?;
    *pos += 1;
    match esc {
        b'"' => Ok('"'),
        b'\\' => Ok('\\'),
        b'/' => Ok('/'),
        b'b' => Ok('\u{0008}'),
        b'f' => Ok('\u{000C}'),
        b'n' => Ok('\n'),
        b'r' => Ok('\r'),
        b't' => Ok('\t'),
        b'u' => {
            let code = parse_hex4_bytes(bytes, pos)?;
            if (0xD800..=0xDBFF).contains(&code) {
                if bytes.get(*pos..*pos + 2) != Some(b"\\u") {
                    return Err(Mcj1Error::InvalidEscape);
                }
                *pos += 2;
                let low = parse_hex4_bytes(bytes, pos)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(Mcj1Error::InvalidEscape);
                }
                let combined =
                    0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                char::from_u32(combined).ok_or(Mcj1Error::InvalidEscape)
            } else if (0xDC00..=0xDFFF).contains(&code) {
                Err(Mcj1Error::InvalidEscape)
            } else {
                char::from_u32(u32::from(code)).ok_or(Mcj1Error::InvalidEscape)
            }
        }
        _ => Err(Mcj1Error::InvalidEscape),
    }
}

fn parse_hex4_bytes(bytes: &[u8], pos: &mut usize) -> Result<u16, Mcj1Error> {
    let hex_nibble = |b: u8| -> Result<u16, Mcj1Error> {
        match b {
            b'0'..=b'9' => Ok(u16::from(b - b'0')),
            b'a'..=b'f' => Ok(u16::from(b - b'a' + 10)),
            b'A'..=b'F' => Ok(u16::from(b - b'A' + 10)),
            _ => Err(Mcj1Error::InvalidEscape),
        }
    };
    let end = pos.checked_add(4).ok_or(Mcj1Error::InvalidEscape)?;
    let slice = bytes.get(*pos..end).ok_or(Mcj1Error::InvalidEscape)?;
    let n0 = hex_nibble(slice[0])?;
    let n1 = hex_nibble(slice[1])?;
    let n2 = hex_nibble(slice[2])?;
    let n3 = hex_nibble(slice[3])?;
    *pos = end;
    Ok((((n0 * 16) + n1) * 16 + n2) * 16 + n3)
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

    impl Mcj1ParseSink for VerifySink {
        type Value = VerifiedValue;
        type StringBuf = (usize, u8);
        type Key = ();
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

        fn string_begin(&mut self, _max_decoded_bytes: usize) -> Self::StringBuf {
            (0, 0)
        }

        fn string_push(&mut self, buf: &mut Self::StringBuf, ch: char) {
            let mut enc = [0u8; 4];
            let bytes = ch.encode_utf8(&mut enc).as_bytes();
            if buf.0 == 0
                && let Some(&first) = bytes.first()
            {
                buf.1 = first;
            }
            buf.0 = buf.0.saturating_add(bytes.len());
        }

        fn string_finish_key(&mut self, _buf: Self::StringBuf) -> Self::Key {}

        fn string_finish_value(&mut self, buf: Self::StringBuf) -> Self::Value {
            VerifiedValue::String {
                len: buf.0,
                first: buf.1,
            }
        }

        fn array_begin(&mut self) -> Self::Array {}

        fn array_push(&mut self, _array: &mut Self::Array, _item: Self::Value) {}

        fn array_finish(&mut self, _array: Self::Array) -> Self::Value {
            VerifiedValue::Array
        }

        fn object_begin(&mut self) -> Self::Object {}

        fn object_insert(
            &mut self,
            _object: &mut Self::Object,
            _key: Self::Key,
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
            let mut pos = 0usize;
            let res = parse_hex4_bytes(s.as_bytes(), &mut pos);
            let all_hex = raw.iter().all(u8::is_ascii_hexdigit);
            assert_eq!(res.is_ok(), all_hex);
            if res.is_ok() {
                assert_eq!(pos, 4);
            }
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

    fn independent_utf16_units(ch: char) -> ([u16; 2], usize) {
        let cp = ch as u32;
        if cp <= 0xFFFF {
            ([cp as u16, 0], 1)
        } else {
            let adj = cp - 0x10000;
            let high = 0xD800 + ((adj >> 10) as u16);
            let low = 0xDC00 + ((adj & 0x3FF) as u16);
            ([high, low], 2)
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn mcj1_utf16_code_unit_order_char_pairs() {
        let a: char = kani::any();
        let b: char = kani::any();
        let mut buf_a = [0u8; 4];
        let mut buf_b = [0u8; 4];
        let sa = a.encode_utf8(&mut buf_a);
        let sb = b.encode_utf8(&mut buf_b);

        let (units_a, len_a) = independent_utf16_units(a);
        let (units_b, len_b) = independent_utf16_units(b);
        let expected = units_a[..len_a].cmp(&units_b[..len_b]);

        let ord = cmp_utf16_code_units(sa, sb);
        assert_eq!(ord, expected);
        assert_eq!(cmp_utf16_code_units(sb, sa), expected.reverse());
        // RFC 8785 §3.2.3 supplementary vs high-BMP ordering inversion:
        // U+10000..=U+10FFFF (leading surrogate 0xD800..=0xDBFF) sorts BEFORE U+E000..=U+FFFF.
        if (a as u32) >= 0x10000 && (b as u32) >= 0xE000 && (b as u32) <= 0xFFFF {
            assert_eq!(ord, Ordering::Less);
        }

        kani::cover!(
            ord == Ordering::Less
                && (a as u32) >= 0x10000
                && (b as u32) >= 0xE000
                && (b as u32) <= 0xFFFF
        );
        kani::cover!(ord == Ordering::Less && (a as u32) < 0xD800 && (b as u32) >= 0x10000);
        kani::cover!(ord == Ordering::Equal);
        kani::cover!(ord == Ordering::Greater);
    }

    struct StackString<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> StackString<N> {
        const fn new() -> Self {
            Self {
                buf: [0u8; N],
                len: 0,
            }
        }

        fn as_bytes(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }

    impl<const N: usize> CanonicalStringWriter for StackString<N> {
        fn push_char(&mut self, ch: char) {
            let mut tmp = [0u8; 4];
            let encoded = ch.encode_utf8(&mut tmp);
            self.push_str(encoded);
        }

        fn push_str(&mut self, s: &str) {
            let bytes = s.as_bytes();
            assert!(self.len + bytes.len() <= N);
            match bytes.len() {
                1 => {
                    self.buf[self.len] = bytes[0];
                }
                2 => {
                    self.buf[self.len] = bytes[0];
                    self.buf[self.len + 1] = bytes[1];
                }
                3 => {
                    self.buf[self.len] = bytes[0];
                    self.buf[self.len + 1] = bytes[1];
                    self.buf[self.len + 2] = bytes[2];
                }
                4 => {
                    self.buf[self.len] = bytes[0];
                    self.buf[self.len + 1] = bytes[1];
                    self.buf[self.len + 2] = bytes[2];
                    self.buf[self.len + 3] = bytes[3];
                }
                _ => unreachable!(),
            }
            self.len += bytes.len();
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn mcj1_canonical_string_escape_roundtrip_arbitrary_scalar() {
        let ch: char = kani::any();
        let mut encoded = StackString::<6>::new();
        write_canonical_char(ch, &mut encoded);

        let enc_bytes = encoded.as_bytes();
        assert!(!enc_bytes.is_empty() && enc_bytes.len() <= 6);
        if enc_bytes.len() > 0 {
            assert!(enc_bytes[0] >= 0x20);
        }
        if enc_bytes.len() > 1 {
            assert!(enc_bytes[1] >= 0x20);
        }
        if enc_bytes.len() > 2 {
            assert!(enc_bytes[2] >= 0x20);
        }
        if enc_bytes.len() > 3 {
            assert!(enc_bytes[3] >= 0x20);
        }
        if enc_bytes.len() > 4 {
            assert!(enc_bytes[4] >= 0x20);
        }
        if enc_bytes.len() > 5 {
            assert!(enc_bytes[5] >= 0x20);
        }

        let must_escape = (ch as u32) < 0x20 || ch == '"' || ch == '\\';
        if must_escape {
            assert_eq!(enc_bytes[0], b'\\');
            let mut pos = 1usize;
            let decoded = parse_escape_bytes(enc_bytes, &mut pos);
            assert_eq!(decoded, Ok(ch));
            assert_eq!(pos, enc_bytes.len());
        } else {
            assert!(enc_bytes.len() <= 4);
            assert_ne!(enc_bytes[0], b'"');
            assert_ne!(enc_bytes[0], b'\\');
            let encoded_str = core::str::from_utf8(enc_bytes);
            assert!(encoded_str.is_ok());
            if let Ok(text) = encoded_str {
                assert_eq!(text.chars().next(), Some(ch));
                assert_eq!(ch.len_utf8(), enc_bytes.len());
            }
        }

        kani::cover!(ch == '"' || ch == '\\');
        kani::cover!(matches!(ch, '\u{0008}' | '\u{000C}' | '\n' | '\r' | '\t'));
        kani::cover!(
            (ch as u32) < 0x20 && !matches!(ch, '\u{0008}' | '\u{000C}' | '\n' | '\r' | '\t')
        );
        kani::cover!((ch as u32) >= 0x10000);
    }

    fn write_hex4(code: u16, uppercase: bool, out: &mut [u8]) {
        let alphabet = if uppercase {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        out[0] = alphabet[usize::from((code >> 12) & 0xF)];
        out[1] = alphabet[usize::from((code >> 8) & 0xF)];
        out[2] = alphabet[usize::from((code >> 4) & 0xF)];
        out[3] = alphabet[usize::from(code & 0xF)];
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn mcj1_surrogate_pair_unicode_escape_decoding() {
        let first: u16 = kani::any();
        let second: u16 = kani::any();
        let has_second: bool = kani::any();
        let upper_first: bool = kani::any();
        let upper_second: bool = kani::any();

        let mut buf = [0u8; 12];
        buf[0] = b'\\';
        buf[1] = b'u';
        write_hex4(first, upper_first, &mut buf[2..6]);
        let len = if has_second {
            buf[6] = b'\\';
            buf[7] = b'u';
            write_hex4(second, upper_second, &mut buf[8..12]);
            12
        } else {
            6
        };

        let slice = &buf[..len];
        let mut pos = 1usize; // skip leading '\\'
        let mut decoded = ['\0'; 2];
        let mut count = 0usize;
        let res = match parse_escape_bytes(slice, &mut pos) {
            Ok(ch0) => {
                decoded[0] = ch0;
                count = 1;
                if pos < len {
                    assert_eq!(slice[pos], b'\\');
                    pos += 1;
                    match parse_escape_bytes(slice, &mut pos) {
                        Ok(ch1) => {
                            decoded[1] = ch1;
                            count = 2;
                            Ok(())
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    Ok(())
                }
            }
            Err(err) => Err(err),
        };

        let is_high = |u: u16| (0xD800..=0xDBFF).contains(&u);
        let is_low = |u: u16| (0xDC00..=0xDFFF).contains(&u);

        if is_high(first) {
            if has_second && is_low(second) {
                let expected_cp =
                    0x10000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(second) - 0xDC00);
                let Some(expected_ch) = char::from_u32(expected_cp) else {
                    unreachable!();
                };
                assert_eq!(res, Ok(()));
                assert_eq!(count, 1);
                assert_eq!(decoded[0], expected_ch);
                assert_eq!(pos, len);
            } else {
                assert_eq!(res, Err(Mcj1Error::InvalidEscape));
            }
        } else if is_low(first) {
            assert_eq!(res, Err(Mcj1Error::InvalidEscape));
        } else if !has_second {
            let Some(expected_ch) = char::from_u32(u32::from(first)) else {
                unreachable!();
            };
            assert_eq!(res, Ok(()));
            assert_eq!(count, 1);
            assert_eq!(decoded[0], expected_ch);
            assert_eq!(pos, len);
        } else if is_high(second) || is_low(second) {
            assert_eq!(res, Err(Mcj1Error::InvalidEscape));
        } else {
            let Some(c0) = char::from_u32(u32::from(first)) else {
                unreachable!();
            };
            let Some(c1) = char::from_u32(u32::from(second)) else {
                unreachable!();
            };
            assert_eq!(res, Ok(()));
            assert_eq!(count, 2);
            assert_eq!(decoded[0], c0);
            assert_eq!(decoded[1], c1);
            assert_eq!(pos, len);
        }

        kani::cover!(res.is_ok() && is_high(first) && has_second && is_low(second));
        kani::cover!(res == Err(Mcj1Error::InvalidEscape) && is_high(first) && !has_second);
        kani::cover!(
            res == Err(Mcj1Error::InvalidEscape) && is_high(first) && has_second && !is_low(second)
        );
        kani::cover!(res == Err(Mcj1Error::InvalidEscape) && is_low(first));
        kani::cover!(res.is_ok() && !is_high(first) && !is_low(first) && !has_second);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;
    use alloc::format;

    #[test]
    fn canonical_string_escapes_all_ascii_control_chars_and_roundtrips() {
        for code in 0u8..0x20 {
            let ch = char::from(code);
            let mut input = String::new();
            input.push(ch);
            let encoded = JsonValue::String(input.clone()).to_canonical_string();
            let expected = match ch {
                '\u{0008}' => "\"\\b\"".to_owned(),
                '\u{000C}' => "\"\\f\"".to_owned(),
                '\n' => "\"\\n\"".to_owned(),
                '\r' => "\"\\r\"".to_owned(),
                '\t' => "\"\\t\"".to_owned(),
                _ => format!("\"\\u{:04x}\"", u32::from(code)),
            };
            assert_eq!(encoded.as_deref(), Ok(expected.as_str()));
            assert_eq!(parse(expected.as_str()), Ok(JsonValue::String(input)));
        }
    }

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

    #[test]
    fn scan_string_capacity_bound_respects_escapes_and_remaining_budget() {
        struct RecordingSink {
            inner: AstSink,
            hints: Vec<usize>,
        }

        impl Mcj1ParseSink for RecordingSink {
            type StringBuf = String;
            type Key = String;
            type Value = JsonValue;
            type Array = Vec<JsonValue>;
            type Object = BTreeMap<String, JsonValue>;

            fn null(&mut self) -> Self::Value {
                self.inner.null()
            }
            fn bool(&mut self, value: bool) -> Self::Value {
                self.inner.bool(value)
            }
            fn int(&mut self, value: i64) -> Self::Value {
                self.inner.int(value)
            }
            fn string_begin(&mut self, max_decoded_bytes: usize) -> Self::StringBuf {
                self.hints.push(max_decoded_bytes);
                self.inner.string_begin(max_decoded_bytes)
            }
            fn string_push(&mut self, buf: &mut Self::StringBuf, ch: char) {
                self.inner.string_push(buf, ch);
            }
            fn string_finish_key(&mut self, buf: Self::StringBuf) -> Self::Key {
                self.inner.string_finish_key(buf)
            }
            fn string_finish_value(&mut self, buf: Self::StringBuf) -> Self::Value {
                self.inner.string_finish_value(buf)
            }
            fn array_begin(&mut self) -> Self::Array {
                self.inner.array_begin()
            }
            fn array_push(&mut self, array: &mut Self::Array, item: Self::Value) {
                self.inner.array_push(array, item);
            }
            fn array_finish(&mut self, array: Self::Array) -> Self::Value {
                self.inner.array_finish(array)
            }
            fn object_begin(&mut self) -> Self::Object {
                self.inner.object_begin()
            }
            fn object_insert(
                &mut self,
                object: &mut Self::Object,
                key: Self::Key,
                value: Self::Value,
            ) -> Result<(), Mcj1Error> {
                self.inner.object_insert(object, key, value)
            }
            fn object_finish(&mut self, object: Self::Object) -> Self::Value {
                self.inner.object_finish(object)
            }
        }

        // Direct Budget::remaining_string_bytes accounting check.
        let mut budget = Budget::with_max_string_bytes(MCJ1_MAX_STRING_BYTES);
        assert_eq!(budget.remaining_string_bytes(), MCJ1_MAX_STRING_BYTES);
        assert!(budget.account_string_bytes(10).is_ok());
        assert_eq!(budget.remaining_string_bytes(), MCJ1_MAX_STRING_BYTES - 10);

        // Plain string and escaped quote string report exact raw lengths.
        let mut sink = RecordingSink {
            inner: AstSink,
            hints: Vec::new(),
        };
        let parsed = parse_with_sink(r#"["hello","a\"b"]"#, &mut sink);
        assert!(parsed.is_ok());
        assert_eq!(sink.hints, alloc::vec![5, 4]);

        // Second string longer than remaining budget is capped to exact remaining budget.
        let first_len = MCJ1_MAX_STRING_BYTES - 3;
        let capped_input = format!("[\"{}\",\"abcdef\"]", "a".repeat(first_len));
        let mut capped_sink = RecordingSink {
            inner: AstSink,
            hints: Vec::new(),
        };
        let capped_res = parse_with_sink(&capped_input, &mut capped_sink);
        assert_eq!(
            capped_res,
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes"
            })
        );
        assert_eq!(capped_sink.hints, alloc::vec![first_len, 3]);

        // Unterminated string falls through to tail.len().min(remaining_budget).
        let mut eof_sink = RecordingSink {
            inner: AstSink,
            hints: Vec::new(),
        };
        let eof_res = parse_with_sink("\"xyz", &mut eof_sink);
        assert_eq!(eof_res, Err(Mcj1Error::UnexpectedEof));
        assert_eq!(eof_sink.hints, alloc::vec![3]);
    }
}

//! Proto3 wire codec, canonical `CanonicalCarrier` / `ErrorCarrier` / `ResponseCarrier`,
//! MCJ-1 `ErrorDetail`, and `google.rpc.Status` (`grpc-status-details-bin`) support.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::hint::black_box;

use munio_contracts::digest::{DOMAIN_AGENT_CARRIER_SHA256_TAG, DOMAIN_AGENT_CARRIER_SHA512_TAG};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, canonicalize, parse};
use munio_crypto::digest::{Sha256DomainHasher, Sha512StreamHasher};

use crate::error::ProtoError;
use crate::framing::{GrpcStatusCode, OutcomeAmbiguity, validate_error_precedence};
use crate::limits::{
    MAX_CRITICAL_EXTENSIONS, MAX_FIELD_STRING_BYTES, MAX_STATUS_DETAILS, MAX_UNKNOWN_FIELD_BYTES,
    MAX_UNKNOWN_FIELDS,
};
use crate::rpc::RpcPackage;

/// Maximum Proto3 field number (`2^29 - 1`).
pub const MAX_PROTO_FIELD_NUMBER: u32 = 536_870_911;

/// Reserved Proto3 field-number range start (inclusive).
pub const RESERVED_PROTO_FIELD_START: u32 = 19_000;

/// Reserved Proto3 field-number range end (inclusive).
pub const RESERVED_PROTO_FIELD_END: u32 = 19_999;

/// Supported Proto3 wire types (deprecated group wire types `3`/`4` and invalid `6`/`7` are
/// rejected fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WireType {
    /// Base-128 varint (`0`).
    Varint = 0,
    /// 64-bit little-endian fixed value (`1`).
    Fixed64 = 1,
    /// Varint-length-prefixed bytes (`2`).
    LengthDelimited = 2,
    /// 32-bit little-endian fixed value (`5`).
    Fixed32 = 5,
}

impl WireType {
    /// Parse a 3-bit Proto3 wire type identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MalformedProtobuf`] for deprecated group wire types (`3`, `4`) or
    /// undefined values (`6`, `7`).
    pub const fn from_u8(raw: u8) -> Result<Self, ProtoError> {
        match raw {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            5 => Ok(Self::Fixed32),
            _ => Err(ProtoError::MalformedProtobuf {
                reason: "unsupported_wire_type",
            }),
        }
    }
}

/// Losslessly preserved unknown Proto3 field bounded by [`MAX_UNKNOWN_FIELDS`] and
/// [`MAX_UNKNOWN_FIELD_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownField {
    /// Proto3 field tag number.
    pub tag: u32,
    /// Proto3 wire type.
    pub wire_type: WireType,
    /// Raw payload bytes (for [`WireType::Varint`] the varint bytes; for fixed types the 4 or 8
    /// raw bytes; for [`WireType::LengthDelimited`] the inner payload without the length prefix).
    pub raw_value: Vec<u8>,
}

impl UnknownField {
    /// Re-encode this unknown field into `out` in canonical tag+wire-type format.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        encode_tag(self.tag, self.wire_type, out);
        match self.wire_type {
            WireType::Varint | WireType::Fixed64 | WireType::Fixed32 => {
                out.extend_from_slice(&self.raw_value);
            }
            WireType::LengthDelimited => {
                encode_varint_u64(self.raw_value.len() as u64, out);
                out.extend_from_slice(&self.raw_value);
            }
        }
    }
}

/// Constant-time byte-slice equality comparison without early exit on content mismatch.
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    black_box(diff) == 0
}

/// Encode an unsigned 64-bit integer as a canonical minimal Proto3 base-128 varint.
pub fn encode_varint_u64(mut value: u64, out: &mut Vec<u8>) {
    for _ in 0..10 {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low + 0x80);
    }
}

/// Decode a canonical minimal Proto3 base-128 unsigned varint from `input`, returning
/// `(value, bytes_consumed)`.
///
/// Rejects truncated inputs, varints exceeding 10 bytes, overflow on the 10th byte (`> 1`), and
/// non-minimal overlong encodings (trailing zero high byte).
///
/// # Errors
///
/// Returns [`ProtoError::MalformedProtobuf`] when the varint is truncated, overflows `u64`, or is
/// non-canonical.
pub fn decode_varint_u64(input: &[u8]) -> Result<(u64, usize), ProtoError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (idx, &byte) in input.iter().enumerate() {
        if idx == 9 {
            if (byte & 0x80) != 0 {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "varint_too_long",
                });
            }
            if byte > 1 {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "varint_overflow",
                });
            }
        }
        let payload = u64::from(byte & 0x7f);
        if (byte & 0x80) == 0 {
            if idx > 0 && payload == 0 {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "non_canonical_varint",
                });
            }
            result |= payload << shift;
            return Ok((result, idx + 1));
        }
        result |= payload << shift;
        shift += 7;
    }
    Err(ProtoError::MalformedProtobuf {
        reason: "truncated_varint",
    })
}

fn encode_tag(tag: u32, wire_type: WireType, out: &mut Vec<u8>) {
    let key = (u64::from(tag) << 3) + u64::from(wire_type as u8);
    encode_varint_u64(key, out);
}

pub(crate) fn encode_bytes_field(tag: u32, bytes: &[u8], out: &mut Vec<u8>) {
    encode_tag(tag, WireType::LengthDelimited, out);
    encode_varint_u64(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn encode_string_field(tag: u32, s: &str, out: &mut Vec<u8>) {
    encode_bytes_field(tag, s.as_bytes(), out);
}

pub(crate) fn decode_key(input: &[u8]) -> Result<(u32, WireType, usize), ProtoError> {
    let (key, consumed) = decode_varint_u64(input)?;
    let raw_wt = (key & 0x07) as u8;
    let wire_type = WireType::from_u8(raw_wt)?;
    let raw_tag = key >> 3;
    let tag = u32::try_from(raw_tag).map_err(|_| ProtoError::MalformedProtobuf {
        reason: "invalid_field_number",
    })?;
    if tag == 0
        || tag > MAX_PROTO_FIELD_NUMBER
        || (RESERVED_PROTO_FIELD_START..=RESERVED_PROTO_FIELD_END).contains(&tag)
    {
        return Err(ProtoError::MalformedProtobuf {
            reason: "invalid_field_number",
        });
    }
    Ok((tag, wire_type, consumed))
}

pub(crate) fn read_wire_value(
    input: &[u8],
    wire_type: WireType,
) -> Result<(&[u8], usize), ProtoError> {
    match wire_type {
        WireType::Varint => {
            let (_, consumed) = decode_varint_u64(input)?;
            Ok((&input[..consumed], consumed))
        }
        WireType::Fixed64 => {
            if input.len() < 8 {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "truncated_fixed64",
                });
            }
            Ok((&input[..8], 8))
        }
        WireType::Fixed32 => {
            if input.len() < 4 {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "truncated_fixed32",
                });
            }
            Ok((&input[..4], 4))
        }
        WireType::LengthDelimited => {
            let (len_u64, len_bytes) = decode_varint_u64(input)?;
            let len = usize::try_from(len_u64).map_err(|_| ProtoError::MalformedProtobuf {
                reason: "length_overflow",
            })?;
            let end = len_bytes
                .checked_add(len)
                .ok_or(ProtoError::MalformedProtobuf {
                    reason: "length_overflow",
                })?;
            if end > input.len() {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "truncated_length_delimited",
                });
            }
            Ok((&input[len_bytes..end], end))
        }
    }
}

fn push_unknown_field_bounded(
    unknown_fields: &mut Vec<UnknownField>,
    unknown_count: &mut usize,
    unknown_bytes: &mut usize,
    tag: u32,
    wire_type: WireType,
    raw: &[u8],
) -> Result<(), ProtoError> {
    if *unknown_count >= MAX_UNKNOWN_FIELDS {
        return Err(ProtoError::LimitExceeded {
            limit: "max_unknown_fields",
        });
    }
    let next_bytes = unknown_bytes.saturating_add(raw.len());
    if next_bytes > MAX_UNKNOWN_FIELD_BYTES {
        return Err(ProtoError::LimitExceeded {
            limit: "max_unknown_field_bytes",
        });
    }
    *unknown_count += 1;
    *unknown_bytes = next_bytes;
    unknown_fields.push(UnknownField {
        tag,
        wire_type,
        raw_value: raw.to_vec(),
    });
    Ok(())
}

pub(crate) fn push_unknown_field(
    unknown_fields: &mut Vec<UnknownField>,
    unknown_bytes: &mut usize,
    tag: u32,
    wire_type: WireType,
    raw: &[u8],
) -> Result<(), ProtoError> {
    let mut unknown_count = unknown_fields.len();
    push_unknown_field_bounded(
        unknown_fields,
        &mut unknown_count,
        unknown_bytes,
        tag,
        wire_type,
        raw,
    )
}

/// Decoded `(field_tag, wire_type, raw_value_slice)` tuple yielded by [`ProtoFieldCursor`].
pub(crate) type RawProtoField<'a> = (u32, WireType, &'a [u8]);

/// Sequential Proto3 field decoder yielding [`RawProtoField`] tuples over a wire buffer
/// without repeating key/value slice advancement across message decoders.
pub(crate) struct ProtoFieldCursor<'a> {
    rest: &'a [u8],
}

impl<'a> ProtoFieldCursor<'a> {
    #[must_use]
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn next_field(&mut self) -> Result<Option<RawProtoField<'a>>, ProtoError> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let (tag, wire_type, key_len) = decode_key(self.rest)?;
        self.rest = &self.rest[key_len..];
        let (raw, val_len) = read_wire_value(self.rest, wire_type)?;
        self.rest = &self.rest[val_len..];
        Ok(Some((tag, wire_type, raw)))
    }
}

/// Raw exclusive oneof outcome (`tag 1 = success`, `tag 2 = error`) extracted from a Proto3
/// response carrier envelope before inner-message verification.
pub(crate) enum RawResponseOutcome<'a> {
    Success(&'a [u8]),
    Error(&'a [u8]),
}

/// Decode the outer oneof envelope shared by [`ResponseCarrier`] and
/// [`crate::cas::CasChunkResponseCarrier`], enforcing `max_bytes`, duplicate-tag rejection,
/// unknown-field budgets, and exclusive non-empty `success` vs `error` presence.
pub(crate) fn decode_response_outcome_fields(
    bytes: &[u8],
    max_bytes: u32,
) -> Result<(RawResponseOutcome<'_>, Vec<UnknownField>), ProtoError> {
    if bytes.len() > max_bytes as usize {
        return Err(ProtoError::MessageTooLarge {
            actual: bytes.len(),
            limit: max_bytes,
        });
    }

    let mut success_raw: Option<&[u8]> = None;
    let mut error_raw: Option<&[u8]> = None;
    let mut unknown_fields: Vec<UnknownField> = Vec::new();
    let mut unknown_bytes: usize = 0;

    let mut cursor = ProtoFieldCursor::new(bytes);
    while let Some((tag, wire_type, raw)) = cursor.next_field()? {
        match tag {
            1 => {
                if wire_type != WireType::LengthDelimited {
                    return Err(ProtoError::MalformedProtobuf {
                        reason: "unexpected_wire_type",
                    });
                }
                if success_raw.is_some() {
                    return Err(ProtoError::DuplicateCarrierField { tag: 1 });
                }
                success_raw = Some(raw);
            }
            2 => {
                if wire_type != WireType::LengthDelimited {
                    return Err(ProtoError::MalformedProtobuf {
                        reason: "unexpected_wire_type",
                    });
                }
                if error_raw.is_some() {
                    return Err(ProtoError::DuplicateCarrierField { tag: 2 });
                }
                error_raw = Some(raw);
            }
            _ => {
                push_unknown_field(&mut unknown_fields, &mut unknown_bytes, tag, wire_type, raw)?;
            }
        }
    }

    let raw_outcome = match (success_raw, error_raw) {
        (None, None) => return Err(ProtoError::EmptyResponseOutcome),
        (Some(_), Some(_)) => return Err(ProtoError::AmbiguousResponseOutcome),
        (Some(raw), None) => RawResponseOutcome::Success(raw),
        (None, Some(raw)) => RawResponseOutcome::Error(raw),
    };

    Ok((raw_outcome, unknown_fields))
}

fn parse_utf8_bounded(bytes: &[u8], field: &'static str) -> Result<String, ProtoError> {
    if bytes.len() > MAX_FIELD_STRING_BYTES {
        return Err(ProtoError::LimitExceeded { limit: field });
    }
    let text = core::str::from_utf8(bytes).map_err(|_| ProtoError::InvalidUtf8)?;
    Ok(text.to_string())
}

/// Digest algorithm admitted on `CanonicalCarrier.digest_algorithm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// FIPS 180-4 SHA-256 (`"sha256"`, 32 raw bytes).
    Sha256,
    /// FIPS 180-4 SHA-512 (`"sha512"`, 64 raw bytes).
    Sha512,
}

impl DigestAlgorithm {
    /// Canonical wire algorithm identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// Parse a canonical wire digest algorithm string.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::UnsupportedDigestAlgorithm`] for unrecognized algorithm names.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(ProtoError::UnsupportedDigestAlgorithm(
                crate::error::bound_diagnostic_string(other),
            )),
        }
    }

    /// Expected raw byte length of digests produced by this algorithm.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    /// Compute the domain-separated, metadata-bound unkeyed structural integrity digest over
    /// `(schema_id, request_id, critical_extensions, canonical_bytes)` using streaming hashing
    /// without allocating a combined preimage buffer.
    ///
    /// This digest detects accidental corruption and binds carrier metadata to `canonical_bytes`,
    /// but is an **unkeyed** hash and does **not** authenticate sender origin; origin
    /// authentication must come from transport mTLS / authenticated peer identity or separately
    /// verified outer hybrid signatures.
    ///
    /// The hashed preimage is:
    /// `domain_tag || u32_be(schema_id.len()) || schema_id || u32_be(request_id.len()) || request_id || u32_be(critical_extensions.len()) || [u32_be(ext.len()) || ext]* || u64_be(canonical_bytes.len()) || canonical_bytes`
    /// where `domain_tag` is [`DOMAIN_AGENT_CARRIER_SHA256_TAG`] for SHA-256 or
    /// [`DOMAIN_AGENT_CARRIER_SHA512_TAG`] for SHA-512.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] if any length or total input exceeds framing or
    /// FIPS 180-4 length limits.
    pub fn compute_carrier_digest(
        self,
        schema_id: &str,
        request_id: &str,
        critical_extensions: &[&str],
        canonical_bytes: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let schema_len = u32::try_from(schema_id.len()).map_err(|_| ProtoError::LimitExceeded {
            limit: "digest_input_bytes",
        })?;
        let req_len = u32::try_from(request_id.len()).map_err(|_| ProtoError::LimitExceeded {
            limit: "digest_input_bytes",
        })?;
        let ext_count =
            u32::try_from(critical_extensions.len()).map_err(|_| ProtoError::LimitExceeded {
                limit: "digest_input_bytes",
            })?;
        let payload_len =
            u64::try_from(canonical_bytes.len()).map_err(|_| ProtoError::LimitExceeded {
                limit: "digest_input_bytes",
            })?;
        let map_err = |_| ProtoError::LimitExceeded {
            limit: "digest_input_bytes",
        };

        match self {
            Self::Sha256 => {
                let mut h = Sha256DomainHasher::try_new(DOMAIN_AGENT_CARRIER_SHA256_TAG)
                    .map_err(map_err)?;
                h.try_update(&schema_len.to_be_bytes()).map_err(map_err)?;
                h.try_update(schema_id.as_bytes()).map_err(map_err)?;
                h.try_update(&req_len.to_be_bytes()).map_err(map_err)?;
                h.try_update(request_id.as_bytes()).map_err(map_err)?;
                h.try_update(&ext_count.to_be_bytes()).map_err(map_err)?;
                for &ext in critical_extensions {
                    let ext_len =
                        u32::try_from(ext.len()).map_err(|_| ProtoError::LimitExceeded {
                            limit: "digest_input_bytes",
                        })?;
                    h.try_update(&ext_len.to_be_bytes()).map_err(map_err)?;
                    h.try_update(ext.as_bytes()).map_err(map_err)?;
                }
                h.try_update(&payload_len.to_be_bytes()).map_err(map_err)?;
                h.try_update(canonical_bytes).map_err(map_err)?;
                let d = h.try_finalize().map_err(map_err)?;
                Ok(d.as_bytes().to_vec())
            }
            Self::Sha512 => {
                let mut h = Sha512StreamHasher::new();
                h.try_update(DOMAIN_AGENT_CARRIER_SHA512_TAG.as_bytes())
                    .map_err(map_err)?;
                h.try_update(&schema_len.to_be_bytes()).map_err(map_err)?;
                h.try_update(schema_id.as_bytes()).map_err(map_err)?;
                h.try_update(&req_len.to_be_bytes()).map_err(map_err)?;
                h.try_update(request_id.as_bytes()).map_err(map_err)?;
                h.try_update(&ext_count.to_be_bytes()).map_err(map_err)?;
                for &ext in critical_extensions {
                    let ext_len =
                        u32::try_from(ext.len()).map_err(|_| ProtoError::LimitExceeded {
                            limit: "digest_input_bytes",
                        })?;
                    h.try_update(&ext_len.to_be_bytes()).map_err(map_err)?;
                    h.try_update(ext.as_bytes()).map_err(map_err)?;
                }
                h.try_update(&payload_len.to_be_bytes()).map_err(map_err)?;
                h.try_update(canonical_bytes).map_err(map_err)?;
                let d = h.try_finalize().map_err(map_err)?;
                Ok(d.as_bytes().to_vec())
            }
        }
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verified `CanonicalCarrier` Protobuf message (`munio.agent.v1` and `munio.cas.v1`).
///
/// Carries canonical MCJ-1 JSON bytes (`canonical_bytes`) paired with an unkeyed structural
/// integrity digest (`digest_bytes`) verified under `digest_algorithm` and bound to `schema_id`,
/// `request_id`, and `critical_extensions`, while preserving unknown Proto3 fields losslessly.
///
/// # Security Boundary
///
/// `digest_bytes` is an unkeyed hash providing structural integrity and metadata-to-payload
/// binding only. It does **not** authenticate sender origin; callers must enforce origin
/// authentication via transport mTLS / authenticated peer identity or separately verified outer
/// hybrid signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalCarrier {
    schema_id: String,
    canonical_bytes: Vec<u8>,
    digest_algorithm: DigestAlgorithm,
    digest_bytes: Vec<u8>,
    request_id: String,
    critical_extensions: Vec<String>,
    unknown_fields: Vec<UnknownField>,
}

impl CanonicalCarrier {
    /// Canonicalize `raw_json` under MCJ-1, compute its unkeyed structural integrity digest, and
    /// build a [`CanonicalCarrier`].
    ///
    /// `critical_extensions` has set semantics represented in strict ascending byte-lexicographic
    /// order so equivalent extension sets always yield identical canonical carrier representations
    /// and metadata-bound digests; duplicate or non-ascending entries are rejected fail-closed.
    ///
    /// This digest does not authenticate sender origin; see [`CanonicalCarrier`] for the security
    /// boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`], [`ProtoError::LimitExceeded`],
    /// [`ProtoError::MalformedProtobuf`], or [`ProtoError::InvalidCanonicalJson`] when inputs
    /// violate carrier, extension-ordering, or MCJ-1 constraints.
    pub fn build_verified(
        schema_id: &str,
        raw_json: &str,
        digest_algorithm: DigestAlgorithm,
        request_id: &str,
        critical_extensions: &[&str],
    ) -> Result<Self, ProtoError> {
        if schema_id.is_empty() {
            return Err(ProtoError::MissingRequiredField { field: "schema_id" });
        }
        if schema_id.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded { limit: "schema_id" });
        }
        if request_id.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "request_id",
            });
        }
        if request_id.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded {
                limit: "request_id",
            });
        }
        if critical_extensions.len() > MAX_CRITICAL_EXTENSIONS {
            return Err(ProtoError::LimitExceeded {
                limit: "critical_extensions",
            });
        }
        let mut ext_owned: Vec<String> = Vec::with_capacity(critical_extensions.len());
        for &ext in critical_extensions {
            if ext.is_empty() {
                return Err(ProtoError::MissingRequiredField {
                    field: "critical_extensions",
                });
            }
            if ext.len() > MAX_FIELD_STRING_BYTES {
                return Err(ProtoError::LimitExceeded {
                    limit: "critical_extensions",
                });
            }
            if let Some(prev) = ext_owned.last() {
                match prev.as_bytes().cmp(ext.as_bytes()) {
                    Ordering::Equal => {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "duplicate_critical_extension",
                        });
                    }
                    Ordering::Greater => {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unsorted_critical_extensions",
                        });
                    }
                    Ordering::Less => {}
                }
            }
            ext_owned.push(ext.to_string());
        }

        let canonical = canonicalize(raw_json).map_err(|_| ProtoError::InvalidCanonicalJson {
            reason: "mcj1_parse_failed",
        })?;
        let canonical_bytes = canonical.into_bytes();
        let digest_bytes = digest_algorithm.compute_carrier_digest(
            schema_id,
            request_id,
            critical_extensions,
            &canonical_bytes,
        )?;

        Ok(Self {
            schema_id: schema_id.to_string(),
            canonical_bytes,
            digest_algorithm,
            digest_bytes,
            request_id: request_id.to_string(),
            critical_extensions: ext_owned,
            unknown_fields: Vec::new(),
        })
    }

    /// Encode this carrier into Proto3 wire bytes, preserving any retained unknown fields.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.canonical_bytes.len()
                + self.digest_bytes.len()
                + self.schema_id.len()
                + self.request_id.len()
                + 64,
        );
        encode_string_field(1, &self.schema_id, &mut out);
        encode_bytes_field(2, &self.canonical_bytes, &mut out);
        encode_string_field(3, self.digest_algorithm.as_str(), &mut out);
        encode_bytes_field(4, &self.digest_bytes, &mut out);
        encode_string_field(5, &self.request_id, &mut out);
        for ext in &self.critical_extensions {
            encode_string_field(6, ext, &mut out);
        }
        for unknown in &self.unknown_fields {
            unknown.encode_into(&mut out);
        }
        out
    }

    /// Decode a Proto3 `CanonicalCarrier` and verify its unkeyed structural integrity digest,
    /// canonical MCJ-1 payload, exact `schema_id == expected_schema`, and admitted
    /// `critical_extensions`.
    ///
    /// Because `digest_bytes` is an unkeyed hash, callers must enforce sender origin
    /// authentication separately (e.g., transport mTLS or verified outer hybrid signatures).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when size bounds, Proto3 structure, required fields, schema binding,
    /// critical extension support, canonical MCJ-1 bytes, or digest verification fail.
    pub fn decode_and_verify(
        bytes: &[u8],
        max_bytes: u32,
        expected_schema: &'static str,
        supported_critical_extensions: &[&str],
    ) -> Result<Self, ProtoError> {
        let carrier =
            Self::decode_any_schema_and_verify(bytes, max_bytes, supported_critical_extensions)?;
        if carrier.schema_id != expected_schema {
            return Err(ProtoError::SchemaMismatch {
                expected: expected_schema,
                actual: crate::error::bound_diagnostic_string(&carrier.schema_id),
            });
        }
        Ok(carrier)
    }

    /// Decode a Proto3 `CanonicalCarrier` and verify its unkeyed structural integrity digest,
    /// canonical MCJ-1 payload, and admitted `critical_extensions` without constraining
    /// `schema_id` to a single expected schema name.
    ///
    /// Because `digest_bytes` is an unkeyed hash, callers must enforce sender origin
    /// authentication separately (e.g., transport mTLS or verified outer hybrid signatures).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when size bounds, Proto3 structure, required fields, critical
    /// extension support, canonical MCJ-1 bytes, or digest verification fail.
    pub fn decode_any_schema_and_verify(
        bytes: &[u8],
        max_bytes: u32,
        supported_critical_extensions: &[&str],
    ) -> Result<Self, ProtoError> {
        if bytes.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: bytes.len(),
                limit: max_bytes,
            });
        }

        let mut schema_id: Option<String> = None;
        let mut canonical_bytes: Option<Vec<u8>> = None;
        let mut digest_algorithm_raw: Option<String> = None;
        let mut digest_bytes: Option<Vec<u8>> = None;
        let mut request_id: Option<String> = None;
        let mut critical_extensions: Vec<String> = Vec::new();
        let mut unknown_fields: Vec<UnknownField> = Vec::new();
        let mut unknown_bytes: usize = 0;

        let mut cursor = ProtoFieldCursor::new(bytes);
        while let Some((tag, wire_type, raw)) = cursor.next_field()? {
            match tag {
                1 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if schema_id.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 1 });
                    }
                    schema_id = Some(parse_utf8_bounded(raw, "schema_id")?);
                }
                2 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if canonical_bytes.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 2 });
                    }
                    canonical_bytes = Some(raw.to_vec());
                }
                3 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if digest_algorithm_raw.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 3 });
                    }
                    digest_algorithm_raw = Some(parse_utf8_bounded(raw, "digest_algorithm")?);
                }
                4 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if digest_bytes.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 4 });
                    }
                    digest_bytes = Some(raw.to_vec());
                }
                5 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if request_id.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 5 });
                    }
                    request_id = Some(parse_utf8_bounded(raw, "request_id")?);
                }
                6 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if critical_extensions.len() >= MAX_CRITICAL_EXTENSIONS {
                        return Err(ProtoError::LimitExceeded {
                            limit: "critical_extensions",
                        });
                    }
                    let ext = parse_utf8_bounded(raw, "critical_extensions")?;
                    if ext.is_empty() {
                        return Err(ProtoError::MissingRequiredField {
                            field: "critical_extensions",
                        });
                    }
                    if let Some(prev) = critical_extensions.last() {
                        match prev.as_bytes().cmp(ext.as_bytes()) {
                            Ordering::Equal => {
                                return Err(ProtoError::MalformedProtobuf {
                                    reason: "duplicate_critical_extension",
                                });
                            }
                            Ordering::Greater => {
                                return Err(ProtoError::MalformedProtobuf {
                                    reason: "unsorted_critical_extensions",
                                });
                            }
                            Ordering::Less => {}
                        }
                    }
                    critical_extensions.push(ext);
                }
                _ => {
                    push_unknown_field(
                        &mut unknown_fields,
                        &mut unknown_bytes,
                        tag,
                        wire_type,
                        raw,
                    )?;
                }
            }
        }

        let schema_id = schema_id
            .filter(|s| !s.is_empty())
            .ok_or(ProtoError::MissingRequiredField { field: "schema_id" })?;
        let canonical_bytes =
            canonical_bytes
                .filter(|b| !b.is_empty())
                .ok_or(ProtoError::MissingRequiredField {
                    field: "canonical_bytes",
                })?;
        let digest_algorithm_raw = digest_algorithm_raw.filter(|s| !s.is_empty()).ok_or(
            ProtoError::MissingRequiredField {
                field: "digest_algorithm",
            },
        )?;
        let digest_bytes =
            digest_bytes
                .filter(|b| !b.is_empty())
                .ok_or(ProtoError::MissingRequiredField {
                    field: "digest_bytes",
                })?;
        let request_id =
            request_id
                .filter(|s| !s.is_empty())
                .ok_or(ProtoError::MissingRequiredField {
                    field: "request_id",
                })?;

        for ext in &critical_extensions {
            if !supported_critical_extensions.contains(&ext.as_str()) {
                return Err(ProtoError::UnknownCriticalExtension(
                    crate::error::bound_diagnostic_string(ext),
                ));
            }
        }

        let digest_algorithm = DigestAlgorithm::parse(&digest_algorithm_raw)?;
        if digest_bytes.len() != digest_algorithm.digest_len() {
            return Err(ProtoError::DigestMismatch);
        }

        let ext_refs: Vec<&str> = critical_extensions.iter().map(String::as_str).collect();
        let expected_digest = digest_algorithm.compute_carrier_digest(
            &schema_id,
            &request_id,
            &ext_refs,
            &canonical_bytes,
        )?;
        if !ct_eq_bytes(&digest_bytes, &expected_digest) {
            return Err(ProtoError::DigestMismatch);
        }

        let canonical_str =
            core::str::from_utf8(&canonical_bytes).map_err(|_| ProtoError::InvalidUtf8)?;
        let re_canonical =
            canonicalize(canonical_str).map_err(|_| ProtoError::InvalidCanonicalJson {
                reason: "mcj1_parse_failed",
            })?;
        if re_canonical.as_bytes() != canonical_bytes.as_slice() {
            return Err(ProtoError::InvalidCanonicalJson {
                reason: "not_canonical_mcj1",
            });
        }

        Ok(Self {
            schema_id,
            canonical_bytes,
            digest_algorithm,
            digest_bytes,
            request_id,
            critical_extensions,
            unknown_fields,
        })
    }

    /// Schema identifier carried in field `1`.
    #[must_use]
    pub fn schema_id(&self) -> &str {
        &self.schema_id
    }

    /// Verified canonical MCJ-1 UTF-8 bytes carried in field `2`.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Verified canonical MCJ-1 payload as `&str`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidUtf8`] if the payload is not valid UTF-8 (unreachable for
    /// verified carriers constructed via [`Self::build_verified`] or [`Self::decode_and_verify`]).
    pub fn canonical_str(&self) -> Result<&str, ProtoError> {
        core::str::from_utf8(&self.canonical_bytes).map_err(|_| ProtoError::InvalidUtf8)
    }

    /// Parse the verified canonical MCJ-1 payload into a [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidUtf8`] or [`ProtoError::InvalidCanonicalJson`] on parse
    /// failure.
    pub fn parse_json(&self) -> Result<JsonValue, ProtoError> {
        let text = self.canonical_str()?;
        parse(text).map_err(|_| ProtoError::InvalidCanonicalJson {
            reason: "mcj1_parse_failed",
        })
    }

    /// Verified digest algorithm carried in field `3`.
    #[must_use]
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }

    /// Verified raw digest bytes carried in field `4`.
    #[must_use]
    pub fn digest_bytes(&self) -> &[u8] {
        &self.digest_bytes
    }

    /// Request identifier carried in field `5`.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Critical extension identifiers carried in repeated field `6`.
    #[must_use]
    pub fn critical_extensions(&self) -> &[String] {
        &self.critical_extensions
    }

    /// Unknown Proto3 fields preserved losslessly across decode/encode.
    ///
    /// # Integrity Boundary
    ///
    /// Preserved unknown fields are **outside** the [`DigestAlgorithm::compute_carrier_digest`]
    /// preimage and receive no cryptographic or structural integrity guarantee from
    /// [`CanonicalCarrier`]. Callers must never use unknown fields to drive authorization,
    /// policy, or other security-sensitive decisions.
    #[must_use]
    pub fn unknown_fields(&self) -> &[UnknownField] {
        &self.unknown_fields
    }
}

/// Closed five-variant retry taxonomy required by `ErrorDetail.retry_class`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryClass {
    /// Do not retry without changing the request or state (`"never"`).
    Never,
    /// Retry with bounded jittered exponential backoff (`"backoff"`).
    Backoff,
    /// Re-authenticate or re-enroll before retrying (`"after_reauth"`).
    AfterReauth,
    /// Wait for operator intervention or policy approval (`"after_operator"`).
    AfterOperator,
    /// Query durable server/target state before deciding whether to retry (`"query_outcome"`).
    QueryOutcome,
}

impl RetryClass {
    /// All five registered retry classes in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Never,
        Self::Backoff,
        Self::AfterReauth,
        Self::AfterOperator,
        Self::QueryOutcome,
    ];

    /// Canonical wire string for this retry class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Backoff => "backoff",
            Self::AfterReauth => "after_reauth",
            Self::AfterOperator => "after_operator",
            Self::QueryOutcome => "query_outcome",
        }
    }

    /// Parse a canonical wire retry class string.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidRetryClass`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        match raw {
            "never" => Ok(Self::Never),
            "backoff" => Ok(Self::Backoff),
            "after_reauth" => Ok(Self::AfterReauth),
            "after_operator" => Ok(Self::AfterOperator),
            "query_outcome" => Ok(Self::QueryOutcome),
            other => Err(ProtoError::InvalidRetryClass(
                crate::error::bound_diagnostic_string(other),
            )),
        }
    }
}

impl fmt::Display for RetryClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical MCJ-1 `ErrorDetail` payload carried inside `ErrorCarrier.error_detail_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorDetail {
    /// Stable machine error category/code.
    pub code: String,
    /// Stable localization/template key.
    pub message_key: String,
    /// Structured diagnostic details object.
    pub details: BTreeMap<String, JsonValue>,
    /// End-to-end correlation identifier.
    pub correlation_id: String,
    /// Closed retry guidance class.
    pub retry_class: RetryClass,
    /// Optional non-negative retry delay hint in milliseconds.
    pub retry_after_ms: Option<u64>,
}

impl ErrorDetail {
    /// Validate required fields and MCJ-1 safe-integer bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] or [`ProtoError::LimitExceeded`] when any
    /// required field is empty or exceeds bounds.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.code.is_empty() {
            return Err(ProtoError::MissingRequiredField { field: "code" });
        }
        if self.code.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded { limit: "code" });
        }
        if self.message_key.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "message_key",
            });
        }
        if self.message_key.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded {
                limit: "message_key",
            });
        }
        if self.correlation_id.is_empty() {
            return Err(ProtoError::MissingRequiredField {
                field: "correlation_id",
            });
        }
        if self.correlation_id.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded {
                limit: "correlation_id",
            });
        }
        if let Some(delay) = self.retry_after_ms
            && delay > MCJ1_MAX_SAFE_INT as u64
        {
            return Err(ProtoError::LimitExceeded {
                limit: "retry_after_ms",
            });
        }
        Ok(())
    }

    /// Encode this error detail into canonical MCJ-1 JSON UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when field validation or MCJ-1 serialization fails.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert("code".to_string(), JsonValue::String(self.code.clone()));
        obj.insert(
            "message_key".to_string(),
            JsonValue::String(self.message_key.clone()),
        );
        obj.insert(
            "details".to_string(),
            JsonValue::Object(self.details.clone()),
        );
        obj.insert(
            "correlation_id".to_string(),
            JsonValue::String(self.correlation_id.clone()),
        );
        obj.insert(
            "retry_class".to_string(),
            JsonValue::String(self.retry_class.as_str().to_string()),
        );
        if let Some(delay) = self.retry_after_ms {
            let delay_i64 = i64::try_from(delay).map_err(|_| ProtoError::LimitExceeded {
                limit: "retry_after_ms",
            })?;
            obj.insert("retry_after_ms".to_string(), JsonValue::Int(delay_i64));
        }
        let canonical = JsonValue::Object(obj).to_canonical_string().map_err(|_| {
            ProtoError::InvalidCanonicalJson {
                reason: "mcj1_serialize_failed",
            }
        })?;
        Ok(canonical.into_bytes())
    }

    /// Parse and validate canonical MCJ-1 JSON bytes into an [`ErrorDetail`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on invalid UTF-8, non-canonical MCJ-1 JSON, missing/wrong-typed
    /// fields, or invalid `retry_class`.
    pub fn from_canonical_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        let text = core::str::from_utf8(bytes).map_err(|_| ProtoError::InvalidUtf8)?;
        let value = parse(text).map_err(|_| ProtoError::InvalidCanonicalJson {
            reason: "mcj1_parse_failed",
        })?;
        let re_canonical =
            value
                .to_canonical_string()
                .map_err(|_| ProtoError::InvalidCanonicalJson {
                    reason: "mcj1_serialize_failed",
                })?;
        if re_canonical.as_bytes() != bytes {
            return Err(ProtoError::InvalidCanonicalJson {
                reason: "not_canonical_mcj1",
            });
        }
        let JsonValue::Object(mut map) = value else {
            return Err(ProtoError::InvalidCanonicalJson {
                reason: "error_detail_not_object",
            });
        };

        let code = take_required_string(&mut map, "code")?;
        let message_key = take_required_string(&mut map, "message_key")?;
        let correlation_id = take_required_string(&mut map, "correlation_id")?;
        let retry_class_raw = take_required_string(&mut map, "retry_class")?;
        let retry_class = RetryClass::parse(&retry_class_raw)?;

        let details = match map.remove("details") {
            Some(JsonValue::Object(d)) => d,
            Some(_) => {
                return Err(ProtoError::InvalidCanonicalJson {
                    reason: "details_not_object",
                });
            }
            None => return Err(ProtoError::MissingRequiredField { field: "details" }),
        };

        let retry_after_ms = match map.remove("retry_after_ms") {
            None => None,
            Some(JsonValue::Int(n)) if n >= 0 => Some(n.cast_unsigned()),
            Some(_) => {
                return Err(ProtoError::InvalidCanonicalJson {
                    reason: "invalid_retry_after_ms",
                });
            }
        };

        if !map.is_empty() {
            return Err(ProtoError::InvalidCanonicalJson {
                reason: "unknown_error_detail_field",
            });
        }

        let detail = Self {
            code,
            message_key,
            details,
            correlation_id,
            retry_class,
            retry_after_ms,
        };
        detail.validate()?;
        Ok(detail)
    }
}

fn take_required_string(
    map: &mut BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<String, ProtoError> {
    match map.remove(field) {
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(s),
        Some(JsonValue::String(_)) | None => Err(ProtoError::MissingRequiredField { field }),
        Some(_) => Err(ProtoError::InvalidCanonicalJson {
            reason: "expected_string_field",
        }),
    }
}

/// Verified `ErrorCarrier` Protobuf message (`tag 7 = error_detail_bytes`).
///
/// Tags `1..=6` are `reserved` in `api/proto/munio/{agent,cas}/v1/*.proto` solely to prevent
/// accidental schema reuse with `CanonicalCarrier` fields. Wire decoding intentionally retains
/// Proto3 unknown-field preservation for tags other than `7` (including `1..=6`) as inert,
/// unauthenticated round-trip data that must never drive trust or authorization decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorCarrier {
    error_detail_bytes: Vec<u8>,
    unknown_fields: Vec<UnknownField>,
}

impl ErrorCarrier {
    /// Construct an [`ErrorCarrier`] from a validated [`ErrorDetail`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when `detail` fails validation or canonical MCJ-1 encoding.
    pub fn from_detail(detail: &ErrorDetail) -> Result<Self, ProtoError> {
        let error_detail_bytes = detail.to_canonical_json_bytes()?;
        Ok(Self {
            error_detail_bytes,
            unknown_fields: Vec::new(),
        })
    }

    /// Encode this `ErrorCarrier` into Proto3 wire bytes (`field 7` + preserved unknown fields).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.error_detail_bytes.len() + 16);
        encode_bytes_field(7, &self.error_detail_bytes, &mut out);
        for unknown in &self.unknown_fields {
            unknown.encode_into(&mut out);
        }
        out
    }

    /// Decode and verify a Proto3 `ErrorCarrier`, returning both the carrier and parsed
    /// [`ErrorDetail`].
    ///
    /// Tags other than `7` (including schema-reserved tags `1..=6`, which are reserved in `.proto`
    /// definitions to prevent schema reuse rather than wire-rejected) are preserved as inert,
    /// unvalidated [`UnknownField`] entries under the standard unknown-field limits.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when size limits, Proto3 structure, duplicate tag `7`, missing
    /// `error_detail_bytes`, or canonical MCJ-1 `ErrorDetail` validation fail.
    pub fn decode_and_verify(
        bytes: &[u8],
        max_bytes: u32,
    ) -> Result<(Self, ErrorDetail), ProtoError> {
        if bytes.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: bytes.len(),
                limit: max_bytes,
            });
        }

        let mut error_detail_bytes: Option<Vec<u8>> = None;
        let mut unknown_fields: Vec<UnknownField> = Vec::new();
        let mut unknown_bytes: usize = 0;

        let mut cursor = ProtoFieldCursor::new(bytes);
        while let Some((tag, wire_type, raw)) = cursor.next_field()? {
            if tag == 7 {
                if wire_type != WireType::LengthDelimited {
                    return Err(ProtoError::MalformedProtobuf {
                        reason: "unexpected_wire_type",
                    });
                }
                if error_detail_bytes.is_some() {
                    return Err(ProtoError::DuplicateCarrierField { tag: 7 });
                }
                error_detail_bytes = Some(raw.to_vec());
            } else {
                push_unknown_field(&mut unknown_fields, &mut unknown_bytes, tag, wire_type, raw)?;
            }
        }

        let error_detail_bytes = error_detail_bytes.filter(|b| !b.is_empty()).ok_or(
            ProtoError::MissingRequiredField {
                field: "error_detail_bytes",
            },
        )?;
        let detail = ErrorDetail::from_canonical_json_bytes(&error_detail_bytes)?;
        Ok((
            Self {
                error_detail_bytes,
                unknown_fields,
            },
            detail,
        ))
    }

    /// Raw canonical MCJ-1 `ErrorDetail` UTF-8 bytes carried in field `7`.
    #[must_use]
    pub fn error_detail_bytes(&self) -> &[u8] {
        &self.error_detail_bytes
    }

    /// Unknown Proto3 fields preserved losslessly across decode/encode.
    ///
    /// # Integrity Boundary
    ///
    /// `ErrorCarrier::decode_and_verify` validates only the canonical MCJ-1 `ErrorDetail` in
    /// field `7`; preserved unknown fields are unauthenticated and unvalidated by this type and
    /// must never drive authorization or trusted behavior.
    #[must_use]
    pub fn unknown_fields(&self) -> &[UnknownField] {
        &self.unknown_fields
    }
}

/// Verified `ResponseCarrier` Protobuf message (`oneof outcome { 1=success, 2=error }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseOutcome {
    /// Successful canonical response payload (`tag 1`).
    Success(CanonicalCarrier),
    /// Structured application error response (`tag 2`).
    Error {
        /// Encoded Proto3 `ErrorCarrier`.
        carrier: ErrorCarrier,
        /// Verified parsed `ErrorDetail`.
        detail: ErrorDetail,
    },
}

/// Decoded `ResponseCarrier` carrying an exclusive [`ResponseOutcome`] plus preserved unknown
/// fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseCarrier {
    outcome: ResponseOutcome,
    unknown_fields: Vec<UnknownField>,
}

impl ResponseCarrier {
    /// Wrap a verified [`CanonicalCarrier`] as a success response.
    #[must_use]
    pub const fn success(carrier: CanonicalCarrier) -> Self {
        Self {
            outcome: ResponseOutcome::Success(carrier),
            unknown_fields: Vec::new(),
        }
    }

    /// Wrap a verified [`ErrorDetail`] as an application error response.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when `detail` fails validation or MCJ-1 serialization.
    pub fn error(detail: ErrorDetail) -> Result<Self, ProtoError> {
        let carrier = ErrorCarrier::from_detail(&detail)?;
        Ok(Self {
            outcome: ResponseOutcome::Error { carrier, detail },
            unknown_fields: Vec::new(),
        })
    }

    /// Encode this `ResponseCarrier` into Proto3 wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.outcome {
            ResponseOutcome::Success(carrier) => {
                let inner = carrier.encode();
                encode_bytes_field(1, &inner, &mut out);
            }
            ResponseOutcome::Error { carrier, .. } => {
                let inner = carrier.encode();
                encode_bytes_field(2, &inner, &mut out);
            }
        }
        for unknown in &self.unknown_fields {
            unknown.encode_into(&mut out);
        }
        out
    }

    /// Decode and verify a Proto3 `ResponseCarrier`, rejecting empty outcomes, ambiguous outcomes
    /// carrying both `success` and `error`, duplicate oneof tags, and invalid inner carriers.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on size overflow, malformed Proto3 framing, empty/ambiguous oneof,
    /// or inner carrier verification failure.
    pub fn decode_and_verify(
        bytes: &[u8],
        max_bytes: u32,
        expected_schema: &'static str,
        supported_critical_extensions: &[&str],
    ) -> Result<Self, ProtoError> {
        let (raw_outcome, unknown_fields) = decode_response_outcome_fields(bytes, max_bytes)?;
        let outcome = match raw_outcome {
            RawResponseOutcome::Success(raw) => {
                let carrier = CanonicalCarrier::decode_and_verify(
                    raw,
                    max_bytes,
                    expected_schema,
                    supported_critical_extensions,
                )?;
                ResponseOutcome::Success(carrier)
            }
            RawResponseOutcome::Error(raw) => {
                let (carrier, detail) = ErrorCarrier::decode_and_verify(raw, max_bytes)?;
                ResponseOutcome::Error { carrier, detail }
            }
        };

        Ok(Self {
            outcome,
            unknown_fields,
        })
    }

    /// Borrow the verified exclusive [`ResponseOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> &ResponseOutcome {
        &self.outcome
    }

    /// Unknown Proto3 fields preserved losslessly across decode/encode.
    ///
    /// # Integrity Boundary
    ///
    /// Outer unknown fields on `ResponseCarrier` are outside the inner carrier digest preimage
    /// and receive no integrity guarantee from [`ResponseCarrier::decode_and_verify`]; they must
    /// never drive authorization or trusted behavior.
    #[must_use]
    pub fn unknown_fields(&self) -> &[UnknownField] {
        &self.unknown_fields
    }
}

/// Minimal Proto3 `google.protobuf.Any` message (`tag 1 = type_url`, `tag 2 = value`), preserving
/// unknown Proto3 fields losslessly and rejecting duplicate singular tags or oversized fields
/// fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtobufAny {
    type_url: String,
    value: Vec<u8>,
    unknown_fields: Vec<UnknownField>,
}

impl ProtobufAny {
    /// Construct a validated `google.protobuf.Any` message after enforcing
    /// `type_url.len() <= MAX_FIELD_STRING_BYTES`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] (`"type_url"`) when `type_url` exceeds
    /// [`MAX_FIELD_STRING_BYTES`].
    pub fn new(type_url: impl Into<String>, value: Vec<u8>) -> Result<Self, ProtoError> {
        let type_url = type_url.into();
        if type_url.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded { limit: "type_url" });
        }
        Ok(Self {
            type_url,
            value,
            unknown_fields: Vec::new(),
        })
    }

    /// Type URL (e.g. `"type.googleapis.com/munio.agent.v1.ErrorCarrier"`).
    #[must_use]
    pub fn type_url(&self) -> &str {
        &self.type_url
    }

    /// Serialized Proto3 payload bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Unknown Proto3 fields preserved losslessly across decode/encode.
    ///
    /// Preserved unknown fields receive no cryptographic integrity guarantee from [`ProtobufAny`]
    /// and must never drive authorization or trusted behavior.
    #[must_use]
    pub fn unknown_fields(&self) -> &[UnknownField] {
        &self.unknown_fields
    }

    fn encode_raw(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.type_url.len() + self.value.len() + 16);
        if !self.type_url.is_empty() {
            encode_string_field(1, &self.type_url, &mut out);
        }
        if !self.value.is_empty() {
            encode_bytes_field(2, &self.value, &mut out);
        }
        for unknown in &self.unknown_fields {
            unknown.encode_into(&mut out);
        }
        out
    }

    /// Encode this `google.protobuf.Any` message into Proto3 wire bytes within `max_bytes`,
    /// preserving any retained unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MessageTooLarge`] when the encoded wire length exceeds `max_bytes`.
    pub fn encode(&self, max_bytes: u32) -> Result<Vec<u8>, ProtoError> {
        let out = self.encode_raw();
        if out.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: out.len(),
                limit: max_bytes,
            });
        }
        Ok(out)
    }

    /// Decode a `google.protobuf.Any` message from Proto3 wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on size limit violation, malformed wire data, duplicate singular
    /// tags, unknown-field budget overflow, or invalid UTF-8.
    pub fn decode(bytes: &[u8], max_bytes: u32) -> Result<Self, ProtoError> {
        let mut unknown_count = 0usize;
        let mut unknown_bytes = 0usize;
        Self::decode_with_unknown_budget(bytes, max_bytes, &mut unknown_count, &mut unknown_bytes)
    }

    fn decode_with_unknown_budget(
        bytes: &[u8],
        max_bytes: u32,
        unknown_count: &mut usize,
        unknown_bytes: &mut usize,
    ) -> Result<Self, ProtoError> {
        if bytes.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: bytes.len(),
                limit: max_bytes,
            });
        }
        let mut type_url: Option<String> = None;
        let mut value: Option<Vec<u8>> = None;
        let mut unknown_fields: Vec<UnknownField> = Vec::new();
        let mut cursor = ProtoFieldCursor::new(bytes);
        while let Some((tag, wire_type, raw)) = cursor.next_field()? {
            match tag {
                1 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if type_url.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 1 });
                    }
                    type_url = Some(parse_utf8_bounded(raw, "type_url")?);
                }
                2 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if value.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 2 });
                    }
                    value = Some(raw.to_vec());
                }
                _ => {
                    push_unknown_field_bounded(
                        &mut unknown_fields,
                        unknown_count,
                        unknown_bytes,
                        tag,
                        wire_type,
                        raw,
                    )?;
                }
            }
        }
        Ok(Self {
            type_url: type_url.unwrap_or_default(),
            value: value.unwrap_or_default(),
            unknown_fields,
        })
    }
}

/// Minimal Proto3 `google.rpc.Status` message encoded inside the `grpc-status-details-bin`
/// trailer (`tag 1 = code`, `tag 2 = message`, `tag 3 = repeated google.protobuf.Any details`),
/// preserving unknown Proto3 fields losslessly and rejecting duplicate singular tags or budget
/// violations fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleRpcStatus {
    code: GrpcStatusCode,
    message: String,
    details: Vec<ProtobufAny>,
    unknown_fields: Vec<UnknownField>,
}

impl GoogleRpcStatus {
    /// Construct a validated `google.rpc.Status` message after enforcing
    /// [`MAX_FIELD_STRING_BYTES`] on `message`, [`MAX_STATUS_DETAILS`] on `details`, and the
    /// shared aggregate unknown-field count ([`MAX_UNKNOWN_FIELDS`]) and byte
    /// ([`MAX_UNKNOWN_FIELD_BYTES`]) budgets across all nested [`ProtobufAny`] details.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] when `message`, `details`, or aggregate nested
    /// unknown-field budgets exceed their limits.
    pub fn new(
        code: GrpcStatusCode,
        message: impl Into<String>,
        details: Vec<ProtobufAny>,
    ) -> Result<Self, ProtoError> {
        let message = message.into();
        if message.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded { limit: "message" });
        }
        if details.len() > MAX_STATUS_DETAILS {
            return Err(ProtoError::LimitExceeded {
                limit: "status_details",
            });
        }
        let mut total_unknown_count: usize = 0;
        let mut total_unknown_bytes: usize = 0;
        for any in &details {
            total_unknown_count = total_unknown_count.saturating_add(any.unknown_fields.len());
            if total_unknown_count > MAX_UNKNOWN_FIELDS {
                return Err(ProtoError::LimitExceeded {
                    limit: "max_unknown_fields",
                });
            }
            for unknown in &any.unknown_fields {
                total_unknown_bytes = total_unknown_bytes.saturating_add(unknown.raw_value.len());
                if total_unknown_bytes > MAX_UNKNOWN_FIELD_BYTES {
                    return Err(ProtoError::LimitExceeded {
                        limit: "max_unknown_field_bytes",
                    });
                }
            }
        }
        Ok(Self {
            code,
            message,
            details,
            unknown_fields: Vec::new(),
        })
    }

    /// Construct a `google.rpc.Status` carrying an embedded `ErrorCarrier` after validating
    /// `message` byte length against [`MAX_FIELD_STRING_BYTES`] and error precedence between
    /// `code`, `detail`, and `ambiguity`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] (`"message"`) when `message.len()` exceeds
    /// [`MAX_FIELD_STRING_BYTES`], or [`ProtoError`] when `validate_error_precedence` or
    /// `ErrorCarrier` encoding fails.
    pub fn from_error_detail(
        code: GrpcStatusCode,
        package: RpcPackage,
        message: &str,
        detail: &ErrorDetail,
        ambiguity: OutcomeAmbiguity,
    ) -> Result<Self, ProtoError> {
        validate_error_precedence(code, detail, ambiguity)?;
        let carrier = ErrorCarrier::from_detail(detail)?;
        let any = ProtobufAny::new(package.error_carrier_type_url(), carrier.encode())?;
        Self::new(code, message, alloc::vec![any])
    }

    /// Canonical gRPC status code (`0..=16`).
    #[must_use]
    pub const fn code(&self) -> GrpcStatusCode {
        self.code
    }

    /// Human-readable status summary.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Attached structured detail payloads.
    #[must_use]
    pub fn details(&self) -> &[ProtobufAny] {
        &self.details
    }

    /// Unknown Proto3 fields preserved losslessly across decode/encode.
    ///
    /// # Integrity Boundary
    ///
    /// Unknown fields are preserved solely for Proto3 wire-format round-trip fidelity and are NOT
    /// authenticated or integrity-covered by any signature on embedded payloads. Security-sensitive
    /// consumers MUST ignore unknown fields when making authorization or trust decisions.
    #[must_use]
    pub fn unknown_fields(&self) -> &[UnknownField] {
        &self.unknown_fields
    }

    /// Encode this `google.rpc.Status` into Proto3 wire bytes suitable for
    /// `grpc-status-details-bin` within `max_bytes`, preserving any retained unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MessageTooLarge`] when the encoded wire length exceeds `max_bytes`.
    pub fn encode(&self, max_bytes: u32) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::new();
        let code_i32 = self.code.as_i32();
        if code_i32 != 0 {
            encode_tag(1, WireType::Varint, &mut out);
            encode_varint_u64(u64::from(code_i32.cast_unsigned()), &mut out);
        }
        if !self.message.is_empty() {
            encode_string_field(2, &self.message, &mut out);
        }
        for any in &self.details {
            let encoded_any = any.encode_raw();
            encode_bytes_field(3, &encoded_any, &mut out);
        }
        for unknown in &self.unknown_fields {
            unknown.encode_into(&mut out);
        }
        if out.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: out.len(),
                limit: max_bytes,
            });
        }
        Ok(out)
    }

    /// Decode a `google.rpc.Status` from `grpc-status-details-bin` bytes.
    ///
    /// Enforces [`MAX_STATUS_DETAILS`] on `details` and shares a single aggregate unknown-field
    /// count ([`MAX_UNKNOWN_FIELDS`]) and byte ([`MAX_UNKNOWN_FIELD_BYTES`]) budget across the
    /// outer `GoogleRpcStatus` and all nested [`ProtobufAny`] details.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on size limit violation, malformed Proto3 structure, duplicate
    /// singular tags, detail or aggregate unknown-field budget overflow, or unknown gRPC status
    /// code outside `0..=16`.
    pub fn decode(bytes: &[u8], max_bytes: u32) -> Result<Self, ProtoError> {
        if bytes.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: bytes.len(),
                limit: max_bytes,
            });
        }
        let mut raw_code: Option<i32> = None;
        let mut message: Option<String> = None;
        let mut details = Vec::new();
        let mut unknown_fields: Vec<UnknownField> = Vec::new();
        let mut total_unknown_count: usize = 0;
        let mut total_unknown_bytes: usize = 0;
        let mut cursor = ProtoFieldCursor::new(bytes);
        while let Some((tag, wire_type, raw)) = cursor.next_field()? {
            match tag {
                1 => {
                    if wire_type != WireType::Varint {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if raw_code.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 1 });
                    }
                    let (v, _) = decode_varint_u64(raw)?;
                    let v_i32 = i32::try_from(v).map_err(|_| ProtoError::InvalidStatusCode(-1))?;
                    raw_code = Some(v_i32);
                }
                2 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if message.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 2 });
                    }
                    message = Some(parse_utf8_bounded(raw, "message")?);
                }
                3 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if details.len() >= MAX_STATUS_DETAILS {
                        return Err(ProtoError::LimitExceeded {
                            limit: "status_details",
                        });
                    }
                    details.push(ProtobufAny::decode_with_unknown_budget(
                        raw,
                        max_bytes,
                        &mut total_unknown_count,
                        &mut total_unknown_bytes,
                    )?);
                }
                _ => {
                    push_unknown_field_bounded(
                        &mut unknown_fields,
                        &mut total_unknown_count,
                        &mut total_unknown_bytes,
                        tag,
                        wire_type,
                        raw,
                    )?;
                }
            }
        }
        let code = GrpcStatusCode::from_i32(raw_code.unwrap_or(0))?;
        Ok(Self {
            code,
            message: message.unwrap_or_default(),
            details,
            unknown_fields,
        })
    }

    /// Extract and verify the single `ErrorCarrier` matching `package` from `self.details`,
    /// enforcing [`validate_error_precedence`] against `self.code` and `ambiguity`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when multiple matching `ErrorCarrier` details exist, inner
    /// verification fails, or `ErrorDetail` contradicts `self.code` and `ambiguity`.
    pub fn extract_verified_error_detail(
        &self,
        package: RpcPackage,
        max_bytes: u32,
        ambiguity: OutcomeAmbiguity,
    ) -> Result<Option<ErrorDetail>, ProtoError> {
        let target_url = package.error_carrier_type_url();
        let mut found: Option<ErrorDetail> = None;
        for any in &self.details {
            if any.type_url == target_url {
                if found.is_some() {
                    return Err(ProtoError::AmbiguousResponseOutcome);
                }
                let (_, detail) = ErrorCarrier::decode_and_verify(&any.value, max_bytes)?;
                validate_error_precedence(self.code, &detail, ambiguity)?;
                found = Some(detail);
            }
        }
        Ok(found)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(22)]
    fn kani_varint_roundtrip_and_canonical_bounds() {
        let value: u64 = kani::any();
        let mut encoded = Vec::with_capacity(10);
        encode_varint_u64(value, &mut encoded);
        assert!(!encoded.is_empty() && encoded.len() <= 10);
        let decoded = decode_varint_u64(&encoded);
        assert_eq!(decoded, Ok((value, encoded.len())));

        // Any 2-byte non-minimal encoding (0x80 | low, 0x00) must be rejected.
        let low: u8 = kani::any();
        let overlong = [low | 0x80, 0x00];
        let err = decode_varint_u64(&overlong);
        assert!(matches!(
            err,
            Err(ProtoError::MalformedProtobuf {
                reason: "non_canonical_varint"
            })
        ));
        kani::cover!(value == 0, "zero varint");
        kani::cover!(value == u64::MAX, "max u64 varint");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::DEFAULT_MAX_MESSAGE_BYTES;

    fn sample_error_detail() -> ErrorDetail {
        let mut details = BTreeMap::new();
        details.insert("field".to_string(), JsonValue::String("suite".to_string()));
        ErrorDetail {
            code: "precondition_failed".to_string(),
            message_key: "err.precondition".to_string(),
            details,
            correlation_id: "corr-42".to_string(),
            retry_class: RetryClass::AfterOperator,
            retry_after_ms: Some(1500),
        }
    }

    #[test]
    fn varint_roundtrip_and_malformed_rejections() {
        for value in [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            u32::MAX as u64,
            u64::MAX >> 1,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            encode_varint_u64(value, &mut buf);
            assert_eq!(decode_varint_u64(&buf), Ok((value, buf.len())));
        }

        // Non-minimal overlong encoding rejected.
        assert_eq!(
            decode_varint_u64(&[0x80, 0x00]),
            Err(ProtoError::MalformedProtobuf {
                reason: "non_canonical_varint"
            })
        );
        // Truncated varint rejected.
        assert_eq!(
            decode_varint_u64(&[0x81]),
            Err(ProtoError::MalformedProtobuf {
                reason: "truncated_varint"
            })
        );
        // Overflow on 10th byte rejected.
        assert_eq!(
            decode_varint_u64(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
            Err(ProtoError::MalformedProtobuf {
                reason: "varint_overflow"
            })
        );
        // >10 bytes rejected.
        assert_eq!(
            decode_varint_u64(&[0x80; 11]),
            Err(ProtoError::MalformedProtobuf {
                reason: "varint_too_long"
            })
        );
        // WireType validation.
        assert_eq!(WireType::from_u8(0), Ok(WireType::Varint));
        assert_eq!(WireType::from_u8(1), Ok(WireType::Fixed64));
        assert_eq!(WireType::from_u8(2), Ok(WireType::LengthDelimited));
        assert_eq!(WireType::from_u8(5), Ok(WireType::Fixed32));
        for bad in [3u8, 4, 6, 7] {
            assert_eq!(
                WireType::from_u8(bad),
                Err(ProtoError::MalformedProtobuf {
                    reason: "unsupported_wire_type"
                })
            );
        }
        // Constant-time byte compare.
        assert!(ct_eq_bytes(b"abc", b"abc"));
        assert!(!ct_eq_bytes(b"abc", b"abd"));
        assert!(!ct_eq_bytes(b"abc", b"ab"));
    }

    #[test]
    fn canonical_carrier_roundtrip_unknown_preservation_and_fail_closed_checks() {
        for alg in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha512] {
            let carrier = CanonicalCarrier::build_verified(
                "AgentHello",
                r#"{ "z": 1, "a": true }"#,
                alg,
                "req-123",
                &["ext.a"],
            );
            assert!(carrier.is_ok());
            if let Ok(c) = carrier {
                assert_eq!(c.schema_id(), "AgentHello");
                assert_eq!(c.canonical_bytes(), br#"{"a":true,"z":1}"#);
                assert_eq!(c.canonical_str(), Ok(r#"{"a":true,"z":1}"#));
                assert_eq!(c.digest_algorithm(), alg);
                assert_eq!(c.digest_bytes().len(), alg.digest_len());
                assert_eq!(c.request_id(), "req-123");
                assert_eq!(c.critical_extensions(), &["ext.a".to_string()]);
                assert!(c.parse_json().is_ok());

                let mut wire = c.encode();
                // Append unknown varint (tag 90), fixed64 (tag 91), fixed32 (tag 92), bytes (tag 93).
                let unknowns = [
                    UnknownField {
                        tag: 90,
                        wire_type: WireType::Varint,
                        raw_value: alloc::vec![0x07],
                    },
                    UnknownField {
                        tag: 91,
                        wire_type: WireType::Fixed64,
                        raw_value: alloc::vec![1, 2, 3, 4, 5, 6, 7, 8],
                    },
                    UnknownField {
                        tag: 92,
                        wire_type: WireType::Fixed32,
                        raw_value: alloc::vec![9, 10, 11, 12],
                    },
                    UnknownField {
                        tag: 93,
                        wire_type: WireType::LengthDelimited,
                        raw_value: b"opaque".to_vec(),
                    },
                ];
                for u in &unknowns {
                    u.encode_into(&mut wire);
                }

                let decoded = CanonicalCarrier::decode_and_verify(
                    &wire,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "AgentHello",
                    &["ext.a"],
                );
                assert!(decoded.is_ok());
                if let Ok(d) = decoded {
                    assert_eq!(d.unknown_fields(), &unknowns);
                    assert_eq!(d.encode(), wire);
                }

                // Unknown critical extension rejected.
                assert_eq!(
                    CanonicalCarrier::decode_and_verify(
                        &wire,
                        DEFAULT_MAX_MESSAGE_BYTES,
                        "AgentHello",
                        &[],
                    ),
                    Err(ProtoError::UnknownCriticalExtension("ext.a".to_string()))
                );

                // Wrong schema rejected.
                assert_eq!(
                    CanonicalCarrier::decode_and_verify(
                        &wire,
                        DEFAULT_MAX_MESSAGE_BYTES,
                        "WorkItem",
                        &["ext.a"],
                    ),
                    Err(ProtoError::SchemaMismatch {
                        expected: "WorkItem",
                        actual: "AgentHello".to_string(),
                    })
                );

                // Size cap rejected.
                assert_eq!(
                    CanonicalCarrier::decode_and_verify(&wire, 8, "AgentHello", &["ext.a"]),
                    Err(ProtoError::MessageTooLarge {
                        actual: wire.len(),
                        limit: 8
                    })
                );
            }
        }

        // Tampered digest rejected.
        if let Ok(c) = CanonicalCarrier::build_verified(
            "AgentHello",
            r#"{"k":1}"#,
            DigestAlgorithm::Sha256,
            "req-1",
            &[],
        ) {
            let mut tampered = c.clone();
            tampered.digest_bytes[0] ^= 0xff;
            assert_eq!(
                CanonicalCarrier::decode_and_verify(
                    &tampered.encode(),
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "AgentHello",
                    &[],
                ),
                Err(ProtoError::DigestMismatch)
            );

            // Tampering metadata fields (`schema_id`, `request_id`, `critical_extensions`
            // order or membership) MUST fail digest verification fail-closed.
            if let Ok(ext_carrier) = CanonicalCarrier::build_verified(
                "AgentHello",
                r#"{"k":1}"#,
                DigestAlgorithm::Sha256,
                "req-1",
                &["ext.a", "ext.b"],
            ) {
                let mut swapped_schema = ext_carrier.clone();
                swapped_schema.schema_id = "WorkItem".to_string();
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &swapped_schema.encode(),
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &["ext.a", "ext.b"],
                    ),
                    Err(ProtoError::DigestMismatch)
                );

                let mut swapped_req = ext_carrier.clone();
                swapped_req.request_id = "req-2".to_string();
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &swapped_req.encode(),
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &["ext.a", "ext.b"],
                    ),
                    Err(ProtoError::DigestMismatch)
                );

                // Non-ascending extension order is rejected even with a matching recomputed digest.
                let mut reordered_ext = ext_carrier.clone();
                reordered_ext.critical_extensions =
                    alloc::vec!["ext.b".to_string(), "ext.a".to_string()];
                reordered_ext.digest_bytes = DigestAlgorithm::Sha256
                    .compute_carrier_digest(
                        "AgentHello",
                        "req-1",
                        &["ext.b", "ext.a"],
                        reordered_ext.canonical_bytes(),
                    )
                    .unwrap_or_default();
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &reordered_ext.encode(),
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &["ext.a", "ext.b"],
                    ),
                    Err(ProtoError::MalformedProtobuf {
                        reason: "unsorted_critical_extensions",
                    })
                );

                // Substituting a different valid ascending extension set fails digest verification.
                let mut swapped_ext = ext_carrier.clone();
                swapped_ext.critical_extensions =
                    alloc::vec!["ext.a".to_string(), "ext.c".to_string()];
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &swapped_ext.encode(),
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &["ext.a", "ext.b", "ext.c"],
                    ),
                    Err(ProtoError::DigestMismatch)
                );

                let mut stripped_ext = ext_carrier;
                stripped_ext.critical_extensions = alloc::vec!["ext.a".to_string()];
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &stripped_ext.encode(),
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &["ext.a", "ext.b"],
                    ),
                    Err(ProtoError::DigestMismatch)
                );
            }

            // Non-canonical JSON with recomputed matching metadata-bound digest still rejected!
            let non_canonical = b"{ \"k\": 1 }".to_vec();
            let matching_digest = DigestAlgorithm::Sha256
                .compute_carrier_digest("AgentHello", "req-1", &[], &non_canonical)
                .unwrap_or_default();
            let bad_json_carrier = CanonicalCarrier {
                schema_id: "AgentHello".to_string(),
                canonical_bytes: non_canonical,
                digest_algorithm: DigestAlgorithm::Sha256,
                digest_bytes: matching_digest,
                request_id: "req-1".to_string(),
                critical_extensions: Vec::new(),
                unknown_fields: Vec::new(),
            };
            assert_eq!(
                CanonicalCarrier::decode_and_verify(
                    &bad_json_carrier.encode(),
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "AgentHello",
                    &[],
                ),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "not_canonical_mcj1"
                })
            );

            // Duplicate singular tag rejected.
            let mut dup = c.encode();
            encode_string_field(1, "AgentHello", &mut dup);
            assert_eq!(
                CanonicalCarrier::decode_and_verify(
                    &dup,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "AgentHello",
                    &[],
                ),
                Err(ProtoError::DuplicateCarrierField { tag: 1 })
            );
        }

        // Build validation rejections.
        assert_eq!(
            CanonicalCarrier::build_verified("", "{}", DigestAlgorithm::Sha256, "r", &[]),
            Err(ProtoError::MissingRequiredField { field: "schema_id" })
        );
        assert_eq!(
            CanonicalCarrier::build_verified("S", "{}", DigestAlgorithm::Sha256, "", &[]),
            Err(ProtoError::MissingRequiredField {
                field: "request_id"
            })
        );
        assert_eq!(
            CanonicalCarrier::build_verified(
                "S",
                "{}",
                DigestAlgorithm::Sha256,
                "r",
                &["dup", "dup"]
            ),
            Err(ProtoError::MalformedProtobuf {
                reason: "duplicate_critical_extension"
            })
        );
        assert_eq!(
            DigestAlgorithm::parse("blake3"),
            Err(ProtoError::UnsupportedDigestAlgorithm("blake3".to_string()))
        );
    }

    #[test]
    fn error_detail_response_carrier_and_google_rpc_status_roundtrip() {
        for rc in RetryClass::ALL {
            assert_eq!(RetryClass::parse(rc.as_str()), Ok(rc));
        }
        assert_eq!(
            RetryClass::parse("soon"),
            Err(ProtoError::InvalidRetryClass("soon".to_string()))
        );

        let detail = sample_error_detail();
        let encoded_detail = detail.to_canonical_json_bytes();
        assert!(encoded_detail.is_ok());
        if let Ok(bytes) = encoded_detail {
            assert_eq!(
                ErrorDetail::from_canonical_json_bytes(&bytes),
                Ok(detail.clone())
            );
            // Whitespace makes JSON non-canonical -> rejected.
            let mut spaced = b" ".to_vec();
            spaced.extend_from_slice(&bytes);
            assert_eq!(
                ErrorDetail::from_canonical_json_bytes(&spaced),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "not_canonical_mcj1"
                })
            );
        }

        // ResponseCarrier success & error roundtrip + empty/ambiguous rejection.
        if let Ok(carrier) = CanonicalCarrier::build_verified(
            "DurableAck",
            r#"{"ack":1}"#,
            DigestAlgorithm::Sha256,
            "req-9",
            &[],
        ) {
            let resp = ResponseCarrier::success(carrier.clone());
            let wire = resp.encode();
            let decoded = ResponseCarrier::decode_and_verify(
                &wire,
                DEFAULT_MAX_MESSAGE_BYTES,
                "DurableAck",
                &[],
            );
            assert_eq!(decoded, Ok(resp));

            if let Ok(err_resp) = ResponseCarrier::error(detail.clone()) {
                let err_wire = err_resp.encode();
                let decoded_err = ResponseCarrier::decode_and_verify(
                    &err_wire,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "DurableAck",
                    &[],
                );
                assert_eq!(decoded_err, Ok(err_resp));

                // Combining both tags 1 and 2 fails closed with AmbiguousResponseOutcome.
                let mut both = wire.clone();
                both.extend_from_slice(&err_wire);
                assert_eq!(
                    ResponseCarrier::decode_and_verify(
                        &both,
                        DEFAULT_MAX_MESSAGE_BYTES,
                        "DurableAck",
                        &[],
                    ),
                    Err(ProtoError::AmbiguousResponseOutcome)
                );
            }
        }

        assert_eq!(
            ResponseCarrier::decode_and_verify(&[], DEFAULT_MAX_MESSAGE_BYTES, "DurableAck", &[]),
            Err(ProtoError::EmptyResponseOutcome)
        );

        // GoogleRpcStatus roundtrip & extraction.
        let status = GoogleRpcStatus::from_error_detail(
            GrpcStatusCode::FailedPrecondition,
            RpcPackage::MunioAgentV1,
            "precondition failed",
            &detail,
            OutcomeAmbiguity::Definite,
        );
        assert!(status.is_ok());
        if let Ok(st) = status {
            let encoded = st.encode(DEFAULT_MAX_MESSAGE_BYTES);
            assert!(encoded.is_ok());
            if let Ok(encoded) = encoded {
                let decoded = GoogleRpcStatus::decode(&encoded, DEFAULT_MAX_MESSAGE_BYTES);
                assert_eq!(decoded, Ok(st.clone()));
            }
            assert_eq!(st.code(), GrpcStatusCode::FailedPrecondition);
            assert_eq!(st.message(), "precondition failed");
            assert_eq!(st.details().len(), 1);
            assert_eq!(
                st.details()[0].type_url(),
                RpcPackage::MunioAgentV1.error_carrier_type_url()
            );
            assert!(!st.details()[0].value().is_empty());
            assert!(st.details()[0].unknown_fields().is_empty());
            assert!(st.unknown_fields().is_empty());
            assert_eq!(
                st.extract_verified_error_detail(
                    RpcPackage::MunioAgentV1,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    OutcomeAmbiguity::Definite,
                ),
                Ok(Some(detail.clone()))
            );
            assert_eq!(
                st.extract_verified_error_detail(
                    RpcPackage::MunioCasV1,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    OutcomeAmbiguity::Definite,
                ),
                Ok(None)
            );

            // Duplicate matching ErrorCarrier details rejected.
            let first = st.details()[0].clone();
            let dup_st =
                GoogleRpcStatus::new(st.code(), st.message(), alloc::vec![first.clone(), first]);
            assert!(dup_st.is_ok());
            if let Ok(dup_st) = dup_st {
                assert_eq!(
                    dup_st.extract_verified_error_detail(
                        RpcPackage::MunioAgentV1,
                        DEFAULT_MAX_MESSAGE_BYTES,
                        OutcomeAmbiguity::Definite,
                    ),
                    Err(ProtoError::AmbiguousResponseOutcome)
                );
            }
        }

        // Post-submission ambiguous CANCELLED allows QueryOutcome with matching error code.
        let mut query_detail = detail.clone();
        query_detail.code = "observation_canceled".to_string();
        query_detail.retry_class = RetryClass::QueryOutcome;
        let ambiguous_status = GoogleRpcStatus::from_error_detail(
            GrpcStatusCode::Cancelled,
            RpcPackage::MunioAgentV1,
            "cancelled after submit",
            &query_detail,
            OutcomeAmbiguity::PostSubmissionAmbiguous,
        );
        assert!(ambiguous_status.is_ok());
        if let Ok(st) = ambiguous_status {
            assert_eq!(
                st.extract_verified_error_detail(
                    RpcPackage::MunioAgentV1,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    OutcomeAmbiguity::PostSubmissionAmbiguous,
                ),
                Ok(Some(query_detail.clone()))
            );
        }

        // Definite CANCELLED allows non-QueryOutcome retry classes, but extracting the same
        // status under PostSubmissionAmbiguous fails closed.
        let mut definite_cancel = detail.clone();
        definite_cancel.code = "observation_canceled".to_string();
        definite_cancel.retry_class = RetryClass::Never;
        let definite_status = GoogleRpcStatus::from_error_detail(
            GrpcStatusCode::Cancelled,
            RpcPackage::MunioAgentV1,
            "cancelled before submit",
            &definite_cancel,
            OutcomeAmbiguity::Definite,
        );
        assert!(definite_status.is_ok());
        if let Ok(st) = definite_status {
            assert_eq!(
                st.extract_verified_error_detail(
                    RpcPackage::MunioAgentV1,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    OutcomeAmbiguity::Definite,
                ),
                Ok(Some(definite_cancel))
            );
            assert!(
                st.extract_verified_error_detail(
                    RpcPackage::MunioAgentV1,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    OutcomeAmbiguity::PostSubmissionAmbiguous,
                )
                .is_err()
            );
        }

        // Contradictory GoogleRpcStatus rejected at construction.
        assert!(
            GoogleRpcStatus::from_error_detail(
                GrpcStatusCode::Unauthenticated,
                RpcPackage::MunioAgentV1,
                "wrong",
                &detail,
                OutcomeAmbiguity::Definite,
            )
            .is_err()
        );
    }

    #[test]
    fn reserved_and_zero_field_numbers_and_unknown_budgets_rejected() {
        // Tag 0 rejected.
        let mut tag0 = Vec::new();
        encode_varint_u64(0, &mut tag0);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&tag0, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "invalid_field_number"
            })
        );
        // Reserved tag 19000 rejected.
        let mut tag_res = Vec::new();
        encode_varint_u64(19_000u64 << 3, &mut tag_res);
        tag_res.push(1);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&tag_res, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "invalid_field_number"
            })
        );
        // Exceeding MAX_UNKNOWN_FIELDS rejected.
        let mut too_many = Vec::new();
        for i in 0..=MAX_UNKNOWN_FIELDS {
            let tag = 100u32 + (i as u32);
            encode_tag(tag, WireType::Varint, &mut too_many);
            too_many.push(1);
        }
        assert_eq!(
            ErrorCarrier::decode_and_verify(&too_many, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "max_unknown_fields"
            })
        );

        // Field number > u32::MAX, > MAX_PROTO_FIELD_NUMBER, and reserved end 19_999 rejected.
        let mut tag_u64 = Vec::new();
        encode_varint_u64(1u64 << 35, &mut tag_u64);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&tag_u64, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "invalid_field_number"
            })
        );
        let mut tag_max = Vec::new();
        encode_varint_u64(u64::from(MAX_PROTO_FIELD_NUMBER + 1) << 3, &mut tag_max);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&tag_max, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "invalid_field_number"
            })
        );
        let mut tag_res_end = Vec::new();
        encode_varint_u64(u64::from(RESERVED_PROTO_FIELD_END) << 3, &mut tag_res_end);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&tag_res_end, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "invalid_field_number"
            })
        );

        // Truncated Fixed64, Fixed32, LengthDelimited, and length_overflow.
        let mut trunc_f64 = Vec::new();
        encode_tag(100, WireType::Fixed64, &mut trunc_f64);
        trunc_f64.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&trunc_f64, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "truncated_fixed64"
            })
        );
        let mut trunc_f32 = Vec::new();
        encode_tag(100, WireType::Fixed32, &mut trunc_f32);
        trunc_f32.extend_from_slice(&[1, 2]);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&trunc_f32, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "truncated_fixed32"
            })
        );
        let mut trunc_ld = Vec::new();
        encode_tag(100, WireType::LengthDelimited, &mut trunc_ld);
        encode_varint_u64(10, &mut trunc_ld);
        trunc_ld.extend_from_slice(b"short");
        assert_eq!(
            ErrorCarrier::decode_and_verify(&trunc_ld, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "truncated_length_delimited"
            })
        );
        let mut overflow_ld = Vec::new();
        encode_tag(100, WireType::LengthDelimited, &mut overflow_ld);
        encode_varint_u64(u64::MAX, &mut overflow_ld);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&overflow_ld, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "length_overflow"
            })
        );

        // Exceeding MAX_UNKNOWN_FIELD_BYTES rejected.
        let mut big_unknown = Vec::new();
        encode_bytes_field(
            100,
            &alloc::vec![0x55u8; MAX_UNKNOWN_FIELD_BYTES + 1],
            &mut big_unknown,
        );
        assert_eq!(
            ErrorCarrier::decode_and_verify(&big_unknown, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "max_unknown_field_bytes"
            })
        );
    }

    #[test]
    fn canonical_carrier_exhaustive_validation_and_wire_error_paths() {
        let oversized = "x".repeat(MAX_FIELD_STRING_BYTES + 1);

        // Display impls.
        assert_eq!(alloc::format!("{}", DigestAlgorithm::Sha256), "sha256");
        assert_eq!(alloc::format!("{}", DigestAlgorithm::Sha512), "sha512");
        for rc in RetryClass::ALL {
            assert_eq!(alloc::format!("{rc}"), rc.as_str());
        }

        // build_verified bounds & errors.
        assert_eq!(
            CanonicalCarrier::build_verified(&oversized, "{}", DigestAlgorithm::Sha256, "r", &[]),
            Err(ProtoError::LimitExceeded { limit: "schema_id" })
        );
        assert_eq!(
            CanonicalCarrier::build_verified("S", "{}", DigestAlgorithm::Sha256, &oversized, &[]),
            Err(ProtoError::LimitExceeded {
                limit: "request_id"
            })
        );
        let too_many_exts: Vec<&str> = (0..=MAX_CRITICAL_EXTENSIONS).map(|_| "e").collect();
        assert_eq!(
            CanonicalCarrier::build_verified(
                "S",
                "{}",
                DigestAlgorithm::Sha256,
                "r",
                &too_many_exts
            ),
            Err(ProtoError::LimitExceeded {
                limit: "critical_extensions"
            })
        );
        assert_eq!(
            CanonicalCarrier::build_verified("S", "{}", DigestAlgorithm::Sha256, "r", &[""]),
            Err(ProtoError::MissingRequiredField {
                field: "critical_extensions"
            })
        );
        assert_eq!(
            CanonicalCarrier::build_verified(
                "S",
                "{}",
                DigestAlgorithm::Sha256,
                "r",
                &[oversized.as_str()]
            ),
            Err(ProtoError::LimitExceeded {
                limit: "critical_extensions"
            })
        );
        assert_eq!(
            CanonicalCarrier::build_verified(
                "S",
                "{}",
                DigestAlgorithm::Sha256,
                "r",
                &["ext.a", "ext.a"]
            ),
            Err(ProtoError::MalformedProtobuf {
                reason: "duplicate_critical_extension"
            })
        );
        assert_eq!(
            CanonicalCarrier::build_verified(
                "S",
                "{}",
                DigestAlgorithm::Sha256,
                "r",
                &["ext.b", "ext.a"]
            ),
            Err(ProtoError::MalformedProtobuf {
                reason: "unsorted_critical_extensions"
            })
        );
        assert_eq!(
            CanonicalCarrier::build_verified("S", "{bad", DigestAlgorithm::Sha256, "r", &[]),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "mcj1_parse_failed"
            })
        );

        // Wrong wire type on tags 1..=6.
        for tag in 1u32..=6 {
            let mut bad_wt = Vec::new();
            encode_tag(tag, WireType::Varint, &mut bad_wt);
            bad_wt.push(1);
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &bad_wt,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &[],
                ),
                Err(ProtoError::MalformedProtobuf {
                    reason: "unexpected_wire_type"
                })
            );
        }

        // Invalid UTF-8 and oversized string on tag 1.
        let mut bad_utf8 = Vec::new();
        encode_bytes_field(1, &[0xff, 0xfe], &mut bad_utf8);
        assert_eq!(
            CanonicalCarrier::decode_any_schema_and_verify(
                &bad_utf8,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
            ),
            Err(ProtoError::InvalidUtf8)
        );
        let mut big_str = Vec::new();
        encode_string_field(1, &oversized, &mut big_str);
        assert_eq!(
            CanonicalCarrier::decode_any_schema_and_verify(
                &big_str,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
            ),
            Err(ProtoError::LimitExceeded { limit: "schema_id" })
        );

        // Duplicate singular tags 2, 3, 4, 5.
        if let Ok(base) =
            CanonicalCarrier::build_verified("S", "{}", DigestAlgorithm::Sha256, "r", &[])
        {
            for tag in [2u32, 3, 4, 5] {
                let mut dup = base.encode();
                encode_bytes_field(tag, b"x", &mut dup);
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &dup,
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &[],
                    ),
                    Err(ProtoError::DuplicateCarrierField { tag })
                );
            }

            // Tag 6 empty, duplicate, and exceeding MAX_CRITICAL_EXTENSIONS on decode.
            let mut empty_ext = base.encode();
            encode_string_field(6, "", &mut empty_ext);
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &empty_ext,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &[],
                ),
                Err(ProtoError::MissingRequiredField {
                    field: "critical_extensions"
                })
            );
            let mut dup_ext = base.encode();
            encode_string_field(6, "ext.1", &mut dup_ext);
            encode_string_field(6, "ext.1", &mut dup_ext);
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &dup_ext,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &["ext.1"],
                ),
                Err(ProtoError::MalformedProtobuf {
                    reason: "duplicate_critical_extension"
                })
            );
            let mut too_many_ext_wire = base.encode();
            for i in 0..=MAX_CRITICAL_EXTENSIONS {
                encode_string_field(6, &alloc::format!("e{i:02}"), &mut too_many_ext_wire);
            }
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &too_many_ext_wire,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &[],
                ),
                Err(ProtoError::LimitExceeded {
                    limit: "critical_extensions"
                })
            );

            // Missing required fields one by one (omit tag 1, 2, 3, 4, or 5).
            let digest = base.digest_bytes().to_vec();
            let cases: [(&'static str, &[u32]); 5] = [
                ("schema_id", &[2, 3, 4, 5]),
                ("canonical_bytes", &[1, 3, 4, 5]),
                ("digest_algorithm", &[1, 2, 4, 5]),
                ("digest_bytes", &[1, 2, 3, 5]),
                ("request_id", &[1, 2, 3, 4]),
            ];
            for (expected_field, present) in cases {
                let mut buf = Vec::new();
                for &t in present {
                    match t {
                        1 => encode_string_field(1, "S", &mut buf),
                        2 => encode_bytes_field(2, b"{}", &mut buf),
                        3 => encode_string_field(3, "sha256", &mut buf),
                        4 => encode_bytes_field(4, &digest, &mut buf),
                        5 => encode_string_field(5, "r", &mut buf),
                        _ => {}
                    }
                }
                assert_eq!(
                    CanonicalCarrier::decode_any_schema_and_verify(
                        &buf,
                        DEFAULT_MAX_MESSAGE_BYTES,
                        &[],
                    ),
                    Err(ProtoError::MissingRequiredField {
                        field: expected_field
                    })
                );
            }

            // Wrong digest length rejected.
            let mut wrong_len = base.clone();
            wrong_len.digest_bytes = alloc::vec![1, 2, 3];
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &wrong_len.encode(),
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &[],
                ),
                Err(ProtoError::DigestMismatch)
            );

            // Non-UTF-8 canonical bytes with matching metadata-bound digest rejected.
            let raw_bad_utf8 = alloc::vec![0xffu8, 0xfe];
            let raw_bad_digest = DigestAlgorithm::Sha256
                .compute_carrier_digest("S", "r", &[], &raw_bad_utf8)
                .unwrap_or_default();
            let bad_utf8_carrier = CanonicalCarrier {
                schema_id: "S".to_string(),
                canonical_bytes: raw_bad_utf8,
                digest_algorithm: DigestAlgorithm::Sha256,
                digest_bytes: raw_bad_digest,
                request_id: "r".to_string(),
                critical_extensions: Vec::new(),
                unknown_fields: Vec::new(),
            };
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &bad_utf8_carrier.encode(),
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &[],
                ),
                Err(ProtoError::InvalidUtf8)
            );

            // Invalid JSON canonical bytes with matching metadata-bound digest rejected.
            let raw_bad_json = b"{not-json".to_vec();
            let raw_bad_json_digest = DigestAlgorithm::Sha256
                .compute_carrier_digest("S", "r", &[], &raw_bad_json)
                .unwrap_or_default();
            let bad_json_carrier = CanonicalCarrier {
                schema_id: "S".to_string(),
                canonical_bytes: raw_bad_json,
                digest_algorithm: DigestAlgorithm::Sha256,
                digest_bytes: raw_bad_json_digest,
                request_id: "r".to_string(),
                critical_extensions: Vec::new(),
                unknown_fields: Vec::new(),
            };
            assert_eq!(
                CanonicalCarrier::decode_any_schema_and_verify(
                    &bad_json_carrier.encode(),
                    DEFAULT_MAX_MESSAGE_BYTES,
                    &[],
                ),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "mcj1_parse_failed"
                })
            );
        }
    }

    #[test]
    fn error_detail_error_carrier_response_carrier_any_and_status_edge_cases() {
        let oversized = "a".repeat(MAX_FIELD_STRING_BYTES + 1);
        let base = sample_error_detail();

        // ErrorDetail::validate error paths.
        let mut d = base.clone();
        d.code.clear();
        assert_eq!(
            d.validate(),
            Err(ProtoError::MissingRequiredField { field: "code" })
        );
        d.code = oversized.clone();
        assert_eq!(
            d.validate(),
            Err(ProtoError::LimitExceeded { limit: "code" })
        );
        d = base.clone();
        d.message_key.clear();
        assert_eq!(
            d.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "message_key"
            })
        );
        d.message_key = oversized.clone();
        assert_eq!(
            d.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "message_key"
            })
        );
        d = base.clone();
        d.correlation_id.clear();
        assert_eq!(
            d.validate(),
            Err(ProtoError::MissingRequiredField {
                field: "correlation_id"
            })
        );
        d.correlation_id = oversized;
        assert_eq!(
            d.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "correlation_id"
            })
        );
        d = base.clone();
        d.retry_after_ms = Some((MCJ1_MAX_SAFE_INT as u64) + 1);
        assert_eq!(
            d.validate(),
            Err(ProtoError::LimitExceeded {
                limit: "retry_after_ms"
            })
        );

        // ErrorDetail with retry_after_ms: None roundtrip.
        let mut no_delay = base.clone();
        no_delay.retry_after_ms = None;
        if let Ok(bytes) = no_delay.to_canonical_json_bytes() {
            assert_eq!(ErrorDetail::from_canonical_json_bytes(&bytes), Ok(no_delay));
        }

        // ErrorDetail::from_canonical_json_bytes rejection paths.
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(&[0xff]),
            Err(ProtoError::InvalidUtf8)
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(b"{broken"),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "mcj1_parse_failed"
            })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(b"[1,2]"),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "error_detail_not_object"
            })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(
                br#"{"code":1,"correlation_id":"c","details":{},"message_key":"m","retry_class":"never"}"#
            ),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "expected_string_field"
            })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(
                br#"{"code":"","correlation_id":"c","details":{},"message_key":"m","retry_class":"never"}"#
            ),
            Err(ProtoError::MissingRequiredField { field: "code" })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(
                br#"{"code":"e","correlation_id":"c","message_key":"m","retry_class":"never"}"#
            ),
            Err(ProtoError::MissingRequiredField { field: "details" })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(
                br#"{"code":"e","correlation_id":"c","details":[],"message_key":"m","retry_class":"never"}"#
            ),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "details_not_object"
            })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(
                br#"{"code":"e","correlation_id":"c","details":{},"message_key":"m","retry_after_ms":-1,"retry_class":"never"}"#
            ),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "invalid_retry_after_ms"
            })
        );
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(
                br#"{"code":"e","correlation_id":"c","details":{},"extra":1,"message_key":"m","retry_class":"never"}"#
            ),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "unknown_error_detail_field"
            })
        );

        // ErrorCarrier size limit, wire type, duplicate tag 7, missing tag 7, unknown fields.
        if let Ok(ec) = ErrorCarrier::from_detail(&base) {
            assert!(!ec.error_detail_bytes().is_empty());
            assert!(ec.unknown_fields().is_empty());
            let mut wire = ec.encode();
            assert_eq!(
                ErrorCarrier::decode_and_verify(&wire, 4),
                Err(ProtoError::MessageTooLarge {
                    actual: wire.len(),
                    limit: 4
                })
            );
            // Unknown field preserved & re-encoded.
            let unk = UnknownField {
                tag: 77,
                wire_type: WireType::Varint,
                raw_value: alloc::vec![5],
            };
            unk.encode_into(&mut wire);
            let decoded_unk = ErrorCarrier::decode_and_verify(&wire, DEFAULT_MAX_MESSAGE_BYTES);
            assert!(decoded_unk.is_ok());
            if let Ok((dec_ec, _)) = decoded_unk {
                assert_eq!(dec_ec.unknown_fields(), &[unk]);
                assert_eq!(dec_ec.encode(), wire);
            }
            // Duplicate tag 7.
            let mut dup7 = ec.encode();
            encode_bytes_field(7, ec.error_detail_bytes(), &mut dup7);
            assert_eq!(
                ErrorCarrier::decode_and_verify(&dup7, DEFAULT_MAX_MESSAGE_BYTES),
                Err(ProtoError::DuplicateCarrierField { tag: 7 })
            );
        }
        let mut bad_wt7 = Vec::new();
        encode_tag(7, WireType::Varint, &mut bad_wt7);
        bad_wt7.push(1);
        assert_eq!(
            ErrorCarrier::decode_and_verify(&bad_wt7, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MalformedProtobuf {
                reason: "unexpected_wire_type"
            })
        );
        assert_eq!(
            ErrorCarrier::decode_and_verify(&[], DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::MissingRequiredField {
                field: "error_detail_bytes"
            })
        );

        // ResponseCarrier size limit, wire types, duplicates, unknown fields & accessors.
        if let Ok(carrier) = CanonicalCarrier::build_verified(
            "DurableAck",
            r#"{"ack":1}"#,
            DigestAlgorithm::Sha256,
            "req-9",
            &[],
        ) {
            let resp = ResponseCarrier::success(carrier);
            let mut wire = resp.encode();
            assert!(matches!(resp.outcome(), ResponseOutcome::Success(_)));
            assert!(resp.unknown_fields().is_empty());
            assert_eq!(
                ResponseCarrier::decode_and_verify(&wire, 4, "DurableAck", &[]),
                Err(ProtoError::MessageTooLarge {
                    actual: wire.len(),
                    limit: 4
                })
            );
            let unk = UnknownField {
                tag: 88,
                wire_type: WireType::Fixed32,
                raw_value: alloc::vec![1, 2, 3, 4],
            };
            unk.encode_into(&mut wire);
            if let Ok(dec) = ResponseCarrier::decode_and_verify(
                &wire,
                DEFAULT_MAX_MESSAGE_BYTES,
                "DurableAck",
                &[],
            ) {
                assert_eq!(dec.unknown_fields(), &[unk]);
                assert_eq!(dec.encode(), wire);
            }
            let mut dup1 = resp.encode();
            dup1.extend_from_slice(&resp.encode());
            assert_eq!(
                ResponseCarrier::decode_and_verify(
                    &dup1,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "DurableAck",
                    &[]
                ),
                Err(ProtoError::DuplicateCarrierField { tag: 1 })
            );
        }
        if let Ok(err_resp) = ResponseCarrier::error(base.clone()) {
            let mut dup2 = err_resp.encode();
            dup2.extend_from_slice(&err_resp.encode());
            assert_eq!(
                ResponseCarrier::decode_and_verify(
                    &dup2,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "DurableAck",
                    &[]
                ),
                Err(ProtoError::DuplicateCarrierField { tag: 2 })
            );
        }
        for tag in [1u32, 2] {
            let mut bad = Vec::new();
            encode_tag(tag, WireType::Varint, &mut bad);
            bad.push(1);
            assert_eq!(
                ResponseCarrier::decode_and_verify(
                    &bad,
                    DEFAULT_MAX_MESSAGE_BYTES,
                    "DurableAck",
                    &[]
                ),
                Err(ProtoError::MalformedProtobuf {
                    reason: "unexpected_wire_type"
                })
            );
        }

        // ProtobufAny edge cases: empty encode/decode, size limit, wrong wire type, duplicate
        // singular tags, and unknown-field preservation.
        let empty_any = match ProtobufAny::new("", Vec::new()) {
            Ok(a) => a,
            Err(_) => return,
        };
        assert_eq!(empty_any.encode(16), Ok(Vec::new()));
        assert_eq!(ProtobufAny::decode(&[], 16), Ok(empty_any));
        assert_eq!(
            ProtobufAny::decode(&[0u8; 5], 4),
            Err(ProtoError::MessageTooLarge {
                actual: 5,
                limit: 4
            })
        );
        for tag in [1u32, 2] {
            let mut bad = Vec::new();
            encode_tag(tag, WireType::Varint, &mut bad);
            bad.push(1);
            assert_eq!(
                ProtobufAny::decode(&bad, 64),
                Err(ProtoError::MalformedProtobuf {
                    reason: "unexpected_wire_type"
                })
            );
            let mut dup = Vec::new();
            encode_bytes_field(tag, b"a", &mut dup);
            encode_bytes_field(tag, b"b", &mut dup);
            assert_eq!(
                ProtobufAny::decode(&dup, 64),
                Err(ProtoError::DuplicateCarrierField { tag })
            );
        }
        let any_unk = UnknownField {
            tag: 9,
            wire_type: WireType::Varint,
            raw_value: alloc::vec![1],
        };
        let mut any_with_unk = match ProtobufAny::new("t", b"v".to_vec()) {
            Ok(a) => match a.encode(64) {
                Ok(b) => b,
                Err(_) => return,
            },
            Err(_) => return,
        };
        any_unk.encode_into(&mut any_with_unk);
        let decoded_any = ProtobufAny::decode(&any_with_unk, 64);
        assert_eq!(
            decoded_any,
            Ok(ProtobufAny {
                type_url: "t".to_string(),
                value: b"v".to_vec(),
                unknown_fields: alloc::vec![any_unk],
            })
        );
        if let Ok(a) = decoded_any {
            assert_eq!(a.encode(64), Ok(any_with_unk));
        }

        // GoogleRpcStatus edge cases: Ok/empty encode, size limit, wire types, duplicate singular
        // tags, invalid code, detail cap, unknown-field preservation.
        let ok_status = match GoogleRpcStatus::new(GrpcStatusCode::Ok, "", Vec::new()) {
            Ok(s) => s,
            Err(_) => return,
        };
        assert_eq!(ok_status.encode(16), Ok(Vec::new()));
        assert_eq!(GoogleRpcStatus::decode(&[], 16), Ok(ok_status));
        assert_eq!(
            GoogleRpcStatus::decode(&[0u8; 5], 4),
            Err(ProtoError::MessageTooLarge {
                actual: 5,
                limit: 4
            })
        );
        let mut st_bad1 = Vec::new();
        encode_bytes_field(1, b"x", &mut st_bad1);
        assert_eq!(
            GoogleRpcStatus::decode(&st_bad1, 64),
            Err(ProtoError::MalformedProtobuf {
                reason: "unexpected_wire_type"
            })
        );
        let mut st_dup1 = Vec::new();
        encode_tag(1, WireType::Varint, &mut st_dup1);
        st_dup1.push(1);
        encode_tag(1, WireType::Varint, &mut st_dup1);
        st_dup1.push(2);
        assert_eq!(
            GoogleRpcStatus::decode(&st_dup1, 64),
            Err(ProtoError::DuplicateCarrierField { tag: 1 })
        );
        let mut st_dup2 = Vec::new();
        encode_string_field(2, "a", &mut st_dup2);
        encode_string_field(2, "b", &mut st_dup2);
        assert_eq!(
            GoogleRpcStatus::decode(&st_dup2, 64),
            Err(ProtoError::DuplicateCarrierField { tag: 2 })
        );
        for tag in [2u32, 3] {
            let mut bad = Vec::new();
            encode_tag(tag, WireType::Varint, &mut bad);
            bad.push(1);
            assert_eq!(
                GoogleRpcStatus::decode(&bad, 64),
                Err(ProtoError::MalformedProtobuf {
                    reason: "unexpected_wire_type"
                })
            );
        }
        let mut st_overflow = Vec::new();
        encode_tag(1, WireType::Varint, &mut st_overflow);
        encode_varint_u64(u64::from(u32::MAX), &mut st_overflow);
        assert_eq!(
            GoogleRpcStatus::decode(&st_overflow, 64),
            Err(ProtoError::InvalidStatusCode(-1))
        );
        let mut st_exact_details = Vec::new();
        for _ in 0..MAX_STATUS_DETAILS {
            encode_bytes_field(3, &[], &mut st_exact_details);
        }
        let decoded_exact_details =
            GoogleRpcStatus::decode(&st_exact_details, DEFAULT_MAX_MESSAGE_BYTES);
        assert!(decoded_exact_details.is_ok());
        if let Ok(status) = decoded_exact_details {
            assert_eq!(status.details.len(), MAX_STATUS_DETAILS);
        }
        let mut st_too_many_details = st_exact_details;
        encode_bytes_field(3, &[], &mut st_too_many_details);
        assert_eq!(
            GoogleRpcStatus::decode(&st_too_many_details, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "status_details"
            })
        );

        // Shared aggregate unknown-field count budget across outer GoogleRpcStatus and nested
        // ProtobufAny details: exact MAX_UNKNOWN_FIELDS succeeds; MAX_UNKNOWN_FIELDS + 1 fails.
        let make_any_with_unknowns = |count: usize, payload_len: usize| -> Vec<u8> {
            let mut buf = Vec::new();
            let val = alloc::vec![0xCDu8; payload_len];
            for i in 0..count {
                let tag = 10u32 + (i as u32);
                if payload_len == 0 {
                    encode_tag(tag, WireType::Varint, &mut buf);
                    buf.push(1);
                } else {
                    encode_bytes_field(tag, &val, &mut buf);
                }
            }
            buf
        };
        let mut st_exact_shared_count = Vec::new();
        for i in 0..32usize {
            encode_tag(
                100 + (i as u32),
                WireType::Varint,
                &mut st_exact_shared_count,
            );
            st_exact_shared_count.push(1);
        }
        let any16 = make_any_with_unknowns(16, 0);
        encode_bytes_field(3, &any16, &mut st_exact_shared_count);
        encode_bytes_field(3, &any16, &mut st_exact_shared_count);
        let decoded_shared_ok =
            GoogleRpcStatus::decode(&st_exact_shared_count, DEFAULT_MAX_MESSAGE_BYTES);
        assert!(decoded_shared_ok.is_ok());
        if let Ok(s) = decoded_shared_ok {
            assert_eq!(s.unknown_fields.len(), 32);
            assert_eq!(s.details.len(), 2);
            assert_eq!(s.details[0].unknown_fields.len(), 16);
            assert_eq!(s.details[1].unknown_fields.len(), 16);
        }

        // One extra outer unknown pushes outer+inner to MAX_UNKNOWN_FIELDS + 1.
        let mut st_over_shared_outer_inner = st_exact_shared_count;
        encode_tag(200, WireType::Varint, &mut st_over_shared_outer_inner);
        st_over_shared_outer_inner.push(1);
        assert_eq!(
            GoogleRpcStatus::decode(&st_over_shared_outer_inner, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "max_unknown_fields"
            })
        );

        // Two nested ProtobufAny details alone exceeding MAX_UNKNOWN_FIELDS (33 + 32 = 65).
        let mut st_over_nested_count = Vec::new();
        encode_bytes_field(3, &make_any_with_unknowns(33, 0), &mut st_over_nested_count);
        encode_bytes_field(3, &make_any_with_unknowns(32, 0), &mut st_over_nested_count);
        assert_eq!(
            GoogleRpcStatus::decode(&st_over_nested_count, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "max_unknown_fields"
            })
        );

        // Shared aggregate unknown-field byte budget across outer + nested ProtobufAny details:
        // exact MAX_UNKNOWN_FIELD_BYTES succeeds; +1 byte fails fail-closed.
        let half_bytes = MAX_UNKNOWN_FIELD_BYTES / 2;
        let outer_half = alloc::vec![0x5Au8; half_bytes];
        let any_half = make_any_with_unknowns(1, MAX_UNKNOWN_FIELD_BYTES - half_bytes);
        let mut st_exact_shared_bytes = Vec::new();
        encode_bytes_field(100, &outer_half, &mut st_exact_shared_bytes);
        encode_bytes_field(3, &any_half, &mut st_exact_shared_bytes);
        assert!(GoogleRpcStatus::decode(&st_exact_shared_bytes, DEFAULT_MAX_MESSAGE_BYTES).is_ok());

        let mut st_over_shared_bytes = st_exact_shared_bytes;
        encode_bytes_field(101, &[0xFF], &mut st_over_shared_bytes);
        assert_eq!(
            GoogleRpcStatus::decode(&st_over_shared_bytes, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "max_unknown_field_bytes"
            })
        );

        // Two nested ProtobufAny details alone exceeding MAX_UNKNOWN_FIELD_BYTES.
        let mut st_over_nested_bytes = Vec::new();
        encode_bytes_field(
            3,
            &make_any_with_unknowns(1, half_bytes),
            &mut st_over_nested_bytes,
        );
        encode_bytes_field(
            3,
            &make_any_with_unknowns(1, (MAX_UNKNOWN_FIELD_BYTES - half_bytes) + 1),
            &mut st_over_nested_bytes,
        );
        assert_eq!(
            GoogleRpcStatus::decode(&st_over_nested_bytes, DEFAULT_MAX_MESSAGE_BYTES),
            Err(ProtoError::LimitExceeded {
                limit: "max_unknown_field_bytes"
            })
        );
        let st_unk_field = UnknownField {
            tag: 99,
            wire_type: WireType::Varint,
            raw_value: alloc::vec![1],
        };
        let mut st_unk = Vec::new();
        st_unk_field.encode_into(&mut st_unk);
        let decoded_st_unk = GoogleRpcStatus::decode(&st_unk, 64);
        assert_eq!(
            decoded_st_unk,
            Ok(GoogleRpcStatus {
                code: GrpcStatusCode::Ok,
                message: String::new(),
                details: Vec::new(),
                unknown_fields: alloc::vec![st_unk_field],
            })
        );
        if let Ok(s) = decoded_st_unk {
            assert_eq!(s.encode(64), Ok(st_unk));
        }
    }

    #[test]
    fn wire_exact_boundaries_and_empty_required_retry_class() {
        // decode_key at exact MAX_PROTO_FIELD_NUMBER.
        let mut max_tag_buf = Vec::new();
        encode_tag(MAX_PROTO_FIELD_NUMBER, WireType::Varint, &mut max_tag_buf);
        assert_eq!(
            decode_key(&max_tag_buf),
            Ok((MAX_PROTO_FIELD_NUMBER, WireType::Varint, max_tag_buf.len()))
        );

        // read_wire_value at exact 8 bytes (Fixed64) and exact 4 bytes (Fixed32).
        assert_eq!(
            read_wire_value(&[1, 2, 3, 4, 5, 6, 7, 8], WireType::Fixed64),
            Ok((&[1u8, 2, 3, 4, 5, 6, 7, 8][..], 8))
        );
        assert_eq!(
            read_wire_value(&[9, 10, 11, 12], WireType::Fixed32),
            Ok((&[9u8, 10, 11, 12][..], 4))
        );

        // push_unknown_field at exact MAX_UNKNOWN_FIELD_BYTES.
        let mut unk_fields = Vec::new();
        let mut unk_bytes = 0usize;
        let max_unk_payload = alloc::vec![0xABu8; MAX_UNKNOWN_FIELD_BYTES];
        assert_eq!(
            push_unknown_field(
                &mut unk_fields,
                &mut unk_bytes,
                99,
                WireType::LengthDelimited,
                &max_unk_payload,
            ),
            Ok(())
        );
        assert_eq!(unk_bytes, MAX_UNKNOWN_FIELD_BYTES);

        // parse_utf8_bounded at exact MAX_FIELD_STRING_BYTES.
        let max_str = "a".repeat(MAX_FIELD_STRING_BYTES);
        assert_eq!(
            parse_utf8_bounded(max_str.as_bytes(), "test"),
            Ok(max_str.clone())
        );

        // CanonicalCarrier::build_verified at exact string and critical_extensions limits.
        let max_exts_owned: Vec<String> = (0..MAX_CRITICAL_EXTENSIONS)
            .map(|i| {
                if i == 0 {
                    max_str.clone()
                } else {
                    alloc::format!("ext-{i:02}")
                }
            })
            .collect();
        let max_ext_refs: Vec<&str> = max_exts_owned.iter().map(String::as_str).collect();
        let carrier = CanonicalCarrier::build_verified(
            &max_str,
            r#"{"k":1}"#,
            DigestAlgorithm::Sha256,
            &max_str,
            &max_ext_refs,
        );
        assert!(carrier.is_ok());
        if let Ok(c) = carrier {
            let enc = c.encode();
            let enc_len = u32::try_from(enc.len()).unwrap_or(u32::MAX);
            // Exact max_bytes boundary on decode_any_schema_and_verify.
            assert!(
                CanonicalCarrier::decode_any_schema_and_verify(&enc, enc_len, &max_ext_refs)
                    .is_ok()
            );
        }

        // ErrorDetail::validate at exact string and retry_after_ms limits.
        let max_detail = ErrorDetail {
            code: max_str.clone(),
            message_key: max_str.clone(),
            details: BTreeMap::new(),
            correlation_id: max_str,
            retry_class: RetryClass::Never,
            retry_after_ms: Some(MCJ1_MAX_SAFE_INT as u64),
        };
        assert_eq!(max_detail.validate(), Ok(()));

        // Empty retry_class string must fail in take_required_string with MissingRequiredField.
        let empty_retry_json = br#"{"code":"bad","correlation_id":"c1","details":{},"message_key":"m1","retry_class":""}"#;
        assert_eq!(
            ErrorDetail::from_canonical_json_bytes(empty_retry_json),
            Err(ProtoError::MissingRequiredField {
                field: "retry_class"
            })
        );

        // Exact max_bytes boundary on ErrorCarrier, ResponseCarrier, ProtobufAny, GoogleRpcStatus.
        let detail = ErrorDetail {
            code: "denied".to_string(),
            message_key: "err.denied".to_string(),
            details: BTreeMap::new(),
            correlation_id: "corr-exact".to_string(),
            retry_class: RetryClass::Never,
            retry_after_ms: None,
        };
        if let Ok(ec) = ErrorCarrier::from_detail(&detail) {
            let ec_bytes = ec.encode();
            let ec_len = u32::try_from(ec_bytes.len()).unwrap_or(u32::MAX);
            assert!(ErrorCarrier::decode_and_verify(&ec_bytes, ec_len).is_ok());
        }
        if let Ok(resp) = ResponseCarrier::error(detail) {
            let resp_bytes = resp.encode();
            let resp_len = u32::try_from(resp_bytes.len()).unwrap_or(u32::MAX);
            assert!(ResponseCarrier::decode_and_verify(&resp_bytes, resp_len, "s", &[]).is_ok());
        }
        let any = match ProtobufAny::new(
            "type.googleapis.com/munio.agent.v1.ErrorCarrier",
            alloc::vec![1, 2, 3],
        ) {
            Ok(a) => a,
            Err(_) => return,
        };
        let any_bytes = match any.encode(DEFAULT_MAX_MESSAGE_BYTES) {
            Ok(b) => b,
            Err(_) => return,
        };
        let any_len = u32::try_from(any_bytes.len()).unwrap_or(u32::MAX);
        assert_eq!(any.encode(any_len), Ok(any_bytes.clone()));
        assert_eq!(
            any.encode(any_len - 1),
            Err(ProtoError::MessageTooLarge {
                actual: any_bytes.len(),
                limit: any_len - 1,
            })
        );
        assert_eq!(ProtobufAny::decode(&any_bytes, any_len), Ok(any));

        let st = match GoogleRpcStatus::new(GrpcStatusCode::PermissionDenied, "denied", Vec::new())
        {
            Ok(s) => s,
            Err(_) => return,
        };
        let st_bytes = match st.encode(DEFAULT_MAX_MESSAGE_BYTES) {
            Ok(b) => b,
            Err(_) => return,
        };
        let st_len = u32::try_from(st_bytes.len()).unwrap_or(u32::MAX);
        assert_eq!(st.encode(st_len), Ok(st_bytes.clone()));
        assert_eq!(
            st.encode(st_len - 1),
            Err(ProtoError::MessageTooLarge {
                actual: st_bytes.len(),
                limit: st_len - 1,
            })
        );
        assert_eq!(GoogleRpcStatus::decode(&st_bytes, st_len), Ok(st));

        // GoogleRpcStatus constructor and decoder message length boundaries at 4,096 and 4,097
        // UTF-8 bytes, for both ASCII and multibyte UTF-8 text.
        let status_detail = ErrorDetail {
            code: "authorization".to_string(),
            message_key: "err.authorization".to_string(),
            details: BTreeMap::new(),
            correlation_id: "corr-msg-bound".to_string(),
            retry_class: RetryClass::Never,
            retry_after_ms: None,
        };
        let ascii_4096 = "m".repeat(MAX_FIELD_STRING_BYTES);
        let ascii_4097 = "m".repeat(MAX_FIELD_STRING_BYTES + 1);
        // 2-byte UTF-8 ('é' = 2 bytes): 2,048 chars = 4,096 bytes; + 'a' = 4,097 bytes.
        let mut utf8_2byte_4096 = "é".repeat(MAX_FIELD_STRING_BYTES / 2);
        assert_eq!(utf8_2byte_4096.len(), MAX_FIELD_STRING_BYTES);
        let mut utf8_2byte_4097 = utf8_2byte_4096.clone();
        utf8_2byte_4097.push('a');
        assert_eq!(utf8_2byte_4097.len(), MAX_FIELD_STRING_BYTES + 1);
        // 3-byte UTF-8 ('€' = 3 bytes): 1,365 * 3 + 1 = 4,096 bytes; 1,365 * 3 + 2 = 4,097 bytes.
        let mut utf8_3byte_4096 = "€".repeat(1365);
        utf8_3byte_4096.push('x');
        assert_eq!(utf8_3byte_4096.len(), MAX_FIELD_STRING_BYTES);
        let mut utf8_3byte_4097 = "€".repeat(1365);
        utf8_3byte_4097.push('é');
        assert_eq!(utf8_3byte_4097.len(), MAX_FIELD_STRING_BYTES + 1);

        for ok_msg in [
            ascii_4096.as_str(),
            utf8_2byte_4096.as_str(),
            utf8_3byte_4096.as_str(),
        ] {
            let built = GoogleRpcStatus::from_error_detail(
                GrpcStatusCode::PermissionDenied,
                RpcPackage::MunioAgentV1,
                ok_msg,
                &status_detail,
                OutcomeAmbiguity::Definite,
            );
            assert!(built.is_ok());
            if let Ok(built_st) = built {
                let encoded = built_st.encode(DEFAULT_MAX_MESSAGE_BYTES);
                assert!(encoded.is_ok());
                if let Ok(encoded) = encoded {
                    let decoded = GoogleRpcStatus::decode(&encoded, DEFAULT_MAX_MESSAGE_BYTES);
                    assert_eq!(decoded, Ok(built_st));
                }
            }
        }
        // Keep utf8_2byte_4096 live without mut warning.
        utf8_2byte_4096.clear();

        for over_msg in [
            ascii_4097.as_str(),
            utf8_2byte_4097.as_str(),
            utf8_3byte_4097.as_str(),
        ] {
            assert_eq!(
                GoogleRpcStatus::from_error_detail(
                    GrpcStatusCode::PermissionDenied,
                    RpcPackage::MunioAgentV1,
                    over_msg,
                    &status_detail,
                    OutcomeAmbiguity::Definite,
                ),
                Err(ProtoError::LimitExceeded { limit: "message" })
            );
            assert_eq!(
                GoogleRpcStatus::new(GrpcStatusCode::PermissionDenied, over_msg, Vec::new()),
                Err(ProtoError::LimitExceeded { limit: "message" })
            );
            // Receiver decode also rejects 4,097-byte wire messages even under a large outer cap.
            let mut raw_over = Vec::new();
            encode_tag(1, WireType::Varint, &mut raw_over);
            encode_varint_u64(
                u64::from(GrpcStatusCode::PermissionDenied.as_i32().cast_unsigned()),
                &mut raw_over,
            );
            encode_string_field(2, over_msg, &mut raw_over);
            assert_eq!(
                GoogleRpcStatus::decode(&raw_over, DEFAULT_MAX_MESSAGE_BYTES),
                Err(ProtoError::LimitExceeded { limit: "message" })
            );
        }

        // ProtobufAny::new enforces MAX_FIELD_STRING_BYTES on type_url.
        assert!(ProtobufAny::new(ascii_4096.clone(), Vec::new()).is_ok());
        assert_eq!(
            ProtobufAny::new(ascii_4097, Vec::new()),
            Err(ProtoError::LimitExceeded { limit: "type_url" })
        );

        // GoogleRpcStatus::new enforces MAX_STATUS_DETAILS and aggregate nested unknown-field
        // count and byte budgets across decoded ProtobufAny details.
        let empty_detail = match ProtobufAny::new("", Vec::new()) {
            Ok(a) => a,
            Err(_) => return,
        };
        assert!(
            GoogleRpcStatus::new(
                GrpcStatusCode::Internal,
                &ascii_4096,
                alloc::vec![empty_detail.clone(); MAX_STATUS_DETAILS],
            )
            .is_ok()
        );
        assert_eq!(
            GoogleRpcStatus::new(
                GrpcStatusCode::Internal,
                "too many",
                alloc::vec![empty_detail; MAX_STATUS_DETAILS + 1],
            ),
            Err(ProtoError::LimitExceeded {
                limit: "status_details"
            })
        );

        let build_decoded_any_with_unknowns =
            |count: usize, payload_len: usize| -> Option<ProtobufAny> {
                let mut buf = Vec::new();
                let val = alloc::vec![0xCDu8; payload_len];
                for i in 0..count {
                    let tag = 10u32 + (i as u32);
                    if payload_len == 0 {
                        encode_tag(tag, WireType::Varint, &mut buf);
                        buf.push(1);
                    } else {
                        encode_bytes_field(tag, &val, &mut buf);
                    }
                }
                ProtobufAny::decode(&buf, DEFAULT_MAX_MESSAGE_BYTES).ok()
            };
        if let (Some(any32), Some(any33)) = (
            build_decoded_any_with_unknowns(32, 0),
            build_decoded_any_with_unknowns(33, 0),
        ) {
            assert_eq!(any32.unknown_fields().len(), 32);
            assert!(
                GoogleRpcStatus::new(
                    GrpcStatusCode::Internal,
                    "exact count",
                    alloc::vec![any32.clone(), any32.clone()],
                )
                .is_ok()
            );
            assert_eq!(
                GoogleRpcStatus::new(
                    GrpcStatusCode::Internal,
                    "over count",
                    alloc::vec![any33, any32],
                ),
                Err(ProtoError::LimitExceeded {
                    limit: "max_unknown_fields"
                })
            );
        }

        // GoogleRpcStatus::unknown_fields exposes preserved unknown wire fields.
        let mut status_with_unknown = Vec::new();
        encode_tag(1, WireType::Varint, &mut status_with_unknown);
        encode_varint_u64(
            u64::from(GrpcStatusCode::Internal.as_i32().cast_unsigned()),
            &mut status_with_unknown,
        );
        encode_string_field(2, "with-unknown", &mut status_with_unknown);
        encode_tag(9, WireType::Varint, &mut status_with_unknown);
        encode_varint_u64(7, &mut status_with_unknown);
        let decoded_status_res =
            GoogleRpcStatus::decode(&status_with_unknown, DEFAULT_MAX_MESSAGE_BYTES);
        assert!(decoded_status_res.is_ok());
        if let Ok(decoded_status) = decoded_status_res {
            assert_eq!(decoded_status.unknown_fields().len(), 1);
            assert_eq!(decoded_status.unknown_fields()[0].tag, 9);
        }
        let half_unk = MAX_UNKNOWN_FIELD_BYTES / 2;
        if let (Some(any_half_a), Some(any_half_b), Some(any_half_plus_one)) = (
            build_decoded_any_with_unknowns(1, half_unk),
            build_decoded_any_with_unknowns(1, MAX_UNKNOWN_FIELD_BYTES - half_unk),
            build_decoded_any_with_unknowns(1, (MAX_UNKNOWN_FIELD_BYTES - half_unk) + 1),
        ) {
            assert!(
                GoogleRpcStatus::new(
                    GrpcStatusCode::Internal,
                    "exact bytes",
                    alloc::vec![any_half_a.clone(), any_half_b],
                )
                .is_ok()
            );
            assert_eq!(
                GoogleRpcStatus::new(
                    GrpcStatusCode::Internal,
                    "over bytes",
                    alloc::vec![any_half_a, any_half_plus_one],
                ),
                Err(ProtoError::LimitExceeded {
                    limit: "max_unknown_field_bytes"
                })
            );
        }

        // Oversized multibyte diagnostic values are bounded at construction across wire errors
        // (both stored String length and derived Debug rendering).
        let long_multibyte = "€".repeat(80); // 240 UTF-8 bytes > MAX_DIAGNOSTIC_VALUE_BYTES (128).
        let alg_err = DigestAlgorithm::parse(&long_multibyte);
        assert!(
            matches!(alg_err, Err(ProtoError::UnsupportedDigestAlgorithm(_))),
            "expected bounded UnsupportedDigestAlgorithm, got {alg_err:?}"
        );
        if let Err(ProtoError::UnsupportedDigestAlgorithm(ref stored)) = alg_err {
            assert!(stored.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
            assert!(stored.ends_with("..."));
            assert!(alloc::format!("{alg_err:?}").len() < long_multibyte.len());
        }

        let retry_err = RetryClass::parse(&long_multibyte);
        assert!(
            matches!(retry_err, Err(ProtoError::InvalidRetryClass(_))),
            "expected bounded InvalidRetryClass, got {retry_err:?}"
        );
        if let Err(ProtoError::InvalidRetryClass(ref stored)) = retry_err {
            assert!(stored.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
            assert!(stored.ends_with("..."));
            assert!(alloc::format!("{retry_err:?}").len() < long_multibyte.len());
        }

        let schema_carrier_res = CanonicalCarrier::build_verified(
            &long_multibyte,
            r#"{"k":1}"#,
            DigestAlgorithm::Sha256,
            "req-long-schema",
            &[],
        );
        assert!(schema_carrier_res.is_ok());
        if let Ok(long_schema_carrier) = schema_carrier_res {
            let schema_err = CanonicalCarrier::decode_and_verify(
                &long_schema_carrier.encode(),
                DEFAULT_MAX_MESSAGE_BYTES,
                "ExpectedSchema",
                &[],
            );
            assert!(
                matches!(schema_err, Err(ProtoError::SchemaMismatch { .. })),
                "expected bounded SchemaMismatch, got {schema_err:?}"
            );
            if let Err(ProtoError::SchemaMismatch { ref actual, .. }) = schema_err {
                assert!(actual.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
                assert!(actual.ends_with("..."));
                assert!(alloc::format!("{schema_err:?}").len() < long_multibyte.len());
            }
        }

        let ext_carrier_res = CanonicalCarrier::build_verified(
            "ExpectedSchema",
            r#"{"k":1}"#,
            DigestAlgorithm::Sha256,
            "req-long-ext",
            &[long_multibyte.as_str()],
        );
        assert!(ext_carrier_res.is_ok());
        if let Ok(long_ext_carrier) = ext_carrier_res {
            let ext_err = CanonicalCarrier::decode_any_schema_and_verify(
                &long_ext_carrier.encode(),
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
            );
            assert!(
                matches!(ext_err, Err(ProtoError::UnknownCriticalExtension(_))),
                "expected bounded UnknownCriticalExtension, got {ext_err:?}"
            );
            if let Err(ProtoError::UnknownCriticalExtension(ref stored)) = ext_err {
                assert!(stored.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
                assert!(stored.ends_with("..."));
                assert!(alloc::format!("{ext_err:?}").len() < long_multibyte.len());
            }
        }
    }

    #[test]
    fn carrier_digest_matches_independent_kat_vectors() {
        let to_hex = |bytes: &[u8]| -> String {
            let mut out = String::with_capacity(bytes.len() * 2);
            for &b in bytes {
                use core::fmt::Write;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        };

        let d256 = DigestAlgorithm::Sha256.compute_carrier_digest(
            "AgentHello",
            "req-kat-1",
            &["ext.a", "ext.b"],
            br#"{"a":1,"b":2}"#,
        );
        assert!(d256.is_ok());
        if let Ok(bytes) = d256 {
            assert_eq!(
                to_hex(&bytes),
                "6c39c84c8fa6427b42553e44e02b2b6cfa6d91837bd03535c08346ff813cb7c6"
            );
        }

        let d512 = DigestAlgorithm::Sha512.compute_carrier_digest(
            "AgentHello",
            "req-kat-1",
            &["ext.a", "ext.b"],
            br#"{"a":1,"b":2}"#,
        );
        assert!(d512.is_ok());
        if let Ok(bytes) = d512 {
            assert_eq!(
                to_hex(&bytes),
                "3b83a4c5da2b62c1c9edcfb2dc7be8ada9938982b32138b45d2607b1efabecf4657da12afe2bea53dcd1c7b0b9abd7c5f930aba0ff29c8066795a2f741419098"
            );
        }
    }
}

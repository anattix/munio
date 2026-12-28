//! Clean-room Apache-2.0 protobuf wire codec, `DynamicValue` representation, gRPC health service,
//! and `tfplugin6` RPC message envelopes.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::mcj1;

use crate::error::{AttributePath, AttributeStep, Diagnostic, ProviderError};

/// Maximum wire size accepted for a single decoded protobuf frame (4 MiB).
pub const MAX_PROTO_MESSAGE_BYTES: usize = 4_194_304;

/// Maximum nesting depth permitted in a [`DynamicValue`].
pub const MAX_DYNAMIC_VALUE_DEPTH: usize = 32;

/// Maximum total value nodes permitted when decoding a [`DynamicValue`].
pub const MAX_DYNAMIC_VALUE_NODES: usize = 4096;

/// Protobuf wire types admitted by the clean-room codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireType {
    /// Base-128 variable-length integer (`0`).
    Varint = 0,
    /// Little-endian 64-bit fixed value (`1`).
    Fixed64 = 1,
    /// Varint length followed by raw bytes (`2`).
    LengthDelimited = 2,
    /// Little-endian 32-bit fixed value (`5`).
    Fixed32 = 5,
}

impl WireType {
    /// Parse a 3-bit wire type tag.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::LengthDelimited),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }
}

/// Decoded raw protobuf field slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoFieldValue<'a> {
    /// Decoded varint value.
    Varint(u64),
    /// Decoded 64-bit little-endian fixed integer.
    Fixed64(u64),
    /// Borrowed length-delimited byte slice.
    LengthDelimited(&'a [u8]),
    /// Decoded 32-bit little-endian fixed integer.
    Fixed32(u32),
}

/// Single decoded protobuf field `(field_number, value)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoField<'a> {
    /// Positive protobuf field number (`>= 1`).
    pub field_number: u32,
    /// Decoded wire value.
    pub value: ProtoFieldValue<'a>,
}

/// Encode an unsigned 64-bit integer using standard protobuf base-128 varint framing.
pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            break;
        }
        out.push(low + 0x80);
    }
}

/// Decode a base-128 varint, returning `(value, bytes_consumed)`.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] on truncation or overflow beyond 64 bits.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), ProviderError> {
    let mut value = 0u64;
    for (idx, &byte) in input.iter().enumerate() {
        if idx == 9 && (byte & 0xfe) != 0 {
            return Err(ProviderError::ProtocolFraming("varint overflows u64"));
        }
        let shift = idx * 7;
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((value, idx + 1));
        }
    }
    Err(ProviderError::ProtocolFraming("truncated varint"))
}

/// Encode a protobuf field tag `(field_number << 3) | wire_type`.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] if `field_number == 0` or exceeds 29-bit range.
pub fn encode_tag(
    field_number: u32,
    wire_type: WireType,
    out: &mut Vec<u8>,
) -> Result<(), ProviderError> {
    if field_number == 0 || field_number > 0x1fff_ffff {
        return Err(ProviderError::ProtocolFraming(
            "protobuf field number out of valid range",
        ));
    }
    let tag = (u64::from(field_number) << 3) + u64::from(wire_type as u8);
    encode_varint(tag, out);
    Ok(())
}

/// Decode a protobuf field tag, returning `(field_number, wire_type, bytes_consumed)`.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] if the field number is zero, exceeds 29 bits, or
/// carries an unsupported wire type.
pub fn decode_tag(input: &[u8]) -> Result<(u32, WireType, usize), ProviderError> {
    let (raw, consumed) = decode_varint(input)?;
    let wire_bits = (raw & 0x07) as u8;
    let wire_type = WireType::from_u8(wire_bits).ok_or(ProviderError::ProtocolFraming(
        "unsupported protobuf wire type",
    ))?;
    let field_u64 = raw >> 3;
    let field_number = u32::try_from(field_u64)
        .ok()
        .filter(|&n| (1..=0x1fff_ffff).contains(&n))
        .ok_or(ProviderError::ProtocolFraming(
            "protobuf field number out of valid range",
        ))?;
    Ok((field_number, wire_type, consumed))
}

/// Append a length-delimited field to `out`.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] if the field number is invalid or payload exceeds
/// [`MAX_PROTO_MESSAGE_BYTES`].
pub fn encode_bytes_field(
    field_number: u32,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ProviderError> {
    if payload.len() > MAX_PROTO_MESSAGE_BYTES {
        return Err(ProviderError::ProtocolFraming(
            "protobuf field exceeds maximum frame size",
        ));
    }
    encode_tag(field_number, WireType::LengthDelimited, out)?;
    encode_varint(
        u64::try_from(payload.len())
            .map_err(|_| ProviderError::ProtocolFraming("payload length overflow"))?,
        out,
    );
    out.extend_from_slice(payload);
    Ok(())
}

/// Append a varint field to `out`.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] if the field number is invalid.
pub fn encode_varint_field(
    field_number: u32,
    value: u64,
    out: &mut Vec<u8>,
) -> Result<(), ProviderError> {
    encode_tag(field_number, WireType::Varint, out)?;
    encode_varint(value, out);
    Ok(())
}

/// Decode all fields of a bounded protobuf message.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] if the message exceeds [`MAX_PROTO_MESSAGE_BYTES`]
/// or contains truncated/malformed wire fields.
pub fn decode_fields(input: &[u8]) -> Result<Vec<ProtoField<'_>>, ProviderError> {
    if input.len() > MAX_PROTO_MESSAGE_BYTES {
        return Err(ProviderError::ProtocolFraming(
            "protobuf message exceeds maximum frame size",
        ));
    }
    let mut fields = Vec::new();
    let mut offset = 0usize;
    while offset < input.len() {
        let (field_number, wire_type, tag_len) = decode_tag(&input[offset..])?;
        offset += tag_len;
        let value = match wire_type {
            WireType::Varint => {
                let (v, n) = decode_varint(&input[offset..])?;
                offset += n;
                ProtoFieldValue::Varint(v)
            }
            WireType::Fixed64 => {
                let end = offset + 8;
                let slice = input
                    .get(offset..end)
                    .ok_or(ProviderError::ProtocolFraming("truncated fixed64 field"))?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(slice);
                offset = end;
                ProtoFieldValue::Fixed64(u64::from_le_bytes(arr))
            }
            WireType::LengthDelimited => {
                let (len_u64, n) = decode_varint(&input[offset..])?;
                offset += n;
                let len = usize::try_from(len_u64).map_err(|_| {
                    ProviderError::ProtocolFraming("length-delimited field overflow")
                })?;
                let end = offset
                    .checked_add(len)
                    .ok_or(ProviderError::ProtocolFraming("length-delimited overflow"))?;
                let slice = input
                    .get(offset..end)
                    .ok_or(ProviderError::ProtocolFraming(
                        "truncated length-delimited field",
                    ))?;
                offset = end;
                ProtoFieldValue::LengthDelimited(slice)
            }
            WireType::Fixed32 => {
                let end = offset + 4;
                let slice = input
                    .get(offset..end)
                    .ok_or(ProviderError::ProtocolFraming("truncated fixed32 field"))?;
                let mut arr = [0u8; 4];
                arr.copy_from_slice(slice);
                offset = end;
                ProtoFieldValue::Fixed32(u32::from_le_bytes(arr))
            }
        };
        fields.push(ProtoField {
            field_number,
            value,
        });
    }
    Ok(fields)
}

/// Typed `tfplugin6` dynamic value supporting explicit `Null`, `Unknown`, scalars, lists, and maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicValue {
    /// Explicit null / unset value.
    Null,
    /// Value not yet known during plan (computed during apply).
    Unknown,
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer scalar.
    Int(i64),
    /// UTF-8 string scalar.
    String(String),
    /// Ordered list of dynamic values.
    List(Vec<DynamicValue>),
    /// Deterministically sorted key-value map.
    Map(BTreeMap<String, DynamicValue>),
}

impl DynamicValue {
    /// Return `true` when this value is [`DynamicValue::Null`].
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Return `true` when this value is [`DynamicValue::Unknown`].
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Return `true` when this value or any nested element is [`DynamicValue::Unknown`].
    #[must_use]
    pub fn contains_unknown(&self) -> bool {
        match self {
            Self::Unknown => true,
            Self::List(items) => items.iter().any(Self::contains_unknown),
            Self::Map(entries) => entries.values().any(Self::contains_unknown),
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::String(_) => false,
        }
    }

    /// Borrow as string slice if [`DynamicValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Extract boolean value if [`DynamicValue::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Extract integer value if [`DynamicValue::Int`].
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Borrow as list slice if [`DynamicValue::List`].
    #[must_use]
    pub fn as_list(&self) -> Option<&[DynamicValue]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Borrow as sorted map if [`DynamicValue::Map`].
    #[must_use]
    pub fn as_map(&self) -> Option<&BTreeMap<String, DynamicValue>> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// Return a copy where every map attribute listed in `sensitive_attributes` is replaced by
    /// `"<redacted>"`.
    #[must_use]
    pub fn redact_sensitive(&self, sensitive_attributes: &BTreeSet<String>) -> Self {
        match self {
            Self::List(items) => Self::List(
                items
                    .iter()
                    .map(|item| item.redact_sensitive(sensitive_attributes))
                    .collect(),
            ),
            Self::Map(entries) => {
                let mut out = BTreeMap::new();
                for (k, v) in entries {
                    if sensitive_attributes.contains(k) && !v.is_null() && !v.is_unknown() {
                        out.insert(k.clone(), Self::String("<redacted>".to_owned()));
                    } else {
                        out.insert(k.clone(), v.redact_sensitive(sensitive_attributes));
                    }
                }
                Self::Map(out)
            }
            other => other.clone(),
        }
    }

    /// Encode this value into a deterministic protobuf wire payload (bounded depth).
    ///
    /// Wire schema:
    /// - field 1 (varint): discriminant (`0=Null, 1=Unknown, 2=Bool, 3=Int, 4=String, 5=List, 6=Map`)
    /// - field 2 (varint): bool (`0`/`1`) or zigzag-encoded i64
    /// - field 3 (bytes): UTF-8 string
    /// - field 4 (bytes, repeated): encoded list item
    /// - field 5 (bytes, repeated): map entry message (field 1: key UTF-8, field 2: encoded value)
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::ProtocolFraming`] if nesting exceeds [`MAX_DYNAMIC_VALUE_DEPTH`].
    pub fn encode_proto(&self) -> Result<Vec<u8>, ProviderError> {
        let mut buf = Vec::new();
        self.encode_proto_depth(&mut buf, 0)?;
        Ok(buf)
    }

    fn encode_proto_depth(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), ProviderError> {
        if depth > MAX_DYNAMIC_VALUE_DEPTH {
            return Err(ProviderError::ProtocolFraming(
                "dynamic value exceeds maximum nesting depth",
            ));
        }
        match self {
            Self::Null => encode_varint_field(1, 0, out),
            Self::Unknown => encode_varint_field(1, 1, out),
            Self::Bool(b) => {
                encode_varint_field(1, 2, out)?;
                encode_varint_field(2, u64::from(*b), out)
            }
            Self::Int(v) => {
                encode_varint_field(1, 3, out)?;
                encode_varint_field(2, zigzag_encode(*v), out)
            }
            Self::String(s) => {
                encode_varint_field(1, 4, out)?;
                encode_bytes_field(3, s.as_bytes(), out)
            }
            Self::List(items) => {
                encode_varint_field(1, 5, out)?;
                for item in items {
                    let mut child = Vec::new();
                    item.encode_proto_depth(&mut child, depth + 1)?;
                    encode_bytes_field(4, &child, out)?;
                }
                Ok(())
            }
            Self::Map(entries) => {
                encode_varint_field(1, 6, out)?;
                for (k, v) in entries {
                    let mut entry_buf = Vec::new();
                    encode_bytes_field(1, k.as_bytes(), &mut entry_buf)?;
                    let mut val_buf = Vec::new();
                    v.encode_proto_depth(&mut val_buf, depth + 1)?;
                    encode_bytes_field(2, &val_buf, &mut entry_buf)?;
                    encode_bytes_field(5, &entry_buf, out)?;
                }
                Ok(())
            }
        }
    }

    /// Decode a deterministic protobuf wire payload into a [`DynamicValue`].
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::ProtocolFraming`] on malformed bytes, unknown tags, UTF-8 errors,
    /// or nesting/node-count overflow.
    pub fn decode_proto(input: &[u8]) -> Result<Self, ProviderError> {
        let mut budget = MAX_DYNAMIC_VALUE_NODES;
        Self::decode_proto_depth(input, 0, &mut budget)
    }

    fn decode_proto_depth(
        input: &[u8],
        depth: usize,
        node_budget: &mut usize,
    ) -> Result<Self, ProviderError> {
        if depth > MAX_DYNAMIC_VALUE_DEPTH {
            return Err(ProviderError::ProtocolFraming(
                "dynamic value exceeds maximum nesting depth",
            ));
        }
        if *node_budget == 0 {
            return Err(ProviderError::ProtocolFraming(
                "dynamic value exceeds maximum node count",
            ));
        }
        *node_budget -= 1;

        let fields = decode_fields(input)?;
        let mut kind: Option<u64> = None;
        let mut scalar_varint: Option<u64> = None;
        let mut string_bytes: Option<&[u8]> = None;
        let mut list_items: Vec<&[u8]> = Vec::new();
        let mut map_entries: Vec<&[u8]> = Vec::new();

        for field in fields {
            match (field.field_number, field.value) {
                (1, ProtoFieldValue::Varint(k)) if kind.is_none() => kind = Some(k),
                (2, ProtoFieldValue::Varint(v)) if scalar_varint.is_none() => {
                    scalar_varint = Some(v);
                }
                (3, ProtoFieldValue::LengthDelimited(b)) if string_bytes.is_none() => {
                    string_bytes = Some(b);
                }
                (4, ProtoFieldValue::LengthDelimited(b)) => list_items.push(b),
                (5, ProtoFieldValue::LengthDelimited(b)) => map_entries.push(b),
                _ => {
                    return Err(ProviderError::ProtocolFraming(
                        "unexpected or duplicate field in DynamicValue",
                    ));
                }
            }
        }

        match kind {
            Some(0) => {
                if scalar_varint.is_some()
                    || string_bytes.is_some()
                    || !list_items.is_empty()
                    || !map_entries.is_empty()
                {
                    return Err(ProviderError::ProtocolFraming(
                        "null DynamicValue cannot carry payload fields",
                    ));
                }
                Ok(Self::Null)
            }
            Some(1) => {
                if scalar_varint.is_some()
                    || string_bytes.is_some()
                    || !list_items.is_empty()
                    || !map_entries.is_empty()
                {
                    return Err(ProviderError::ProtocolFraming(
                        "unknown DynamicValue cannot carry payload fields",
                    ));
                }
                Ok(Self::Unknown)
            }
            Some(2) => {
                let raw = scalar_varint.ok_or(ProviderError::ProtocolFraming(
                    "bool DynamicValue missing value",
                ))?;
                match raw {
                    0 => Ok(Self::Bool(false)),
                    1 => Ok(Self::Bool(true)),
                    _ => Err(ProviderError::ProtocolFraming(
                        "bool DynamicValue must be 0 or 1",
                    )),
                }
            }
            Some(3) => {
                let raw = scalar_varint.ok_or(ProviderError::ProtocolFraming(
                    "int DynamicValue missing value",
                ))?;
                Ok(Self::Int(zigzag_decode(raw)))
            }
            Some(4) => {
                let raw = string_bytes.ok_or(ProviderError::ProtocolFraming(
                    "string DynamicValue missing value",
                ))?;
                let text = std::str::from_utf8(raw).map_err(|_| {
                    ProviderError::ProtocolFraming("string DynamicValue is not valid UTF-8")
                })?;
                Ok(Self::String(text.to_owned()))
            }
            Some(5) => {
                let mut out = Vec::with_capacity(list_items.len());
                for item in list_items {
                    out.push(Self::decode_proto_depth(item, depth + 1, node_budget)?);
                }
                Ok(Self::List(out))
            }
            Some(6) => {
                let mut out = BTreeMap::new();
                for entry in map_entries {
                    let sub_fields = decode_fields(entry)?;
                    let mut key: Option<String> = None;
                    let mut val: Option<DynamicValue> = None;
                    for sf in sub_fields {
                        match (sf.field_number, sf.value) {
                            (1, ProtoFieldValue::LengthDelimited(kb)) if key.is_none() => {
                                let k = std::str::from_utf8(kb).map_err(|_| {
                                    ProviderError::ProtocolFraming("map key is not valid UTF-8")
                                })?;
                                key = Some(k.to_owned());
                            }
                            (2, ProtoFieldValue::LengthDelimited(vb)) if val.is_none() => {
                                val = Some(Self::decode_proto_depth(vb, depth + 1, node_budget)?);
                            }
                            _ => {
                                return Err(ProviderError::ProtocolFraming(
                                    "malformed map entry in DynamicValue",
                                ));
                            }
                        }
                    }
                    let (Some(k), Some(v)) = (key, val) else {
                        return Err(ProviderError::ProtocolFraming(
                            "map entry missing key or value",
                        ));
                    };
                    if out.insert(k, v).is_some() {
                        return Err(ProviderError::ProtocolFraming(
                            "duplicate map key in DynamicValue",
                        ));
                    }
                }
                Ok(Self::Map(out))
            }
            _ => Err(ProviderError::ProtocolFraming(
                "missing or unknown DynamicValue discriminant",
            )),
        }
    }

    /// Render a known (non-`Unknown`) [`DynamicValue`] as canonical MCJ-1 JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::ProtocolFraming`] if the value contains [`DynamicValue::Unknown`]
    /// or fails MCJ-1 canonicalization (for example integer outside IEEE-754 safe range).
    pub fn to_canonical_json(&self) -> Result<String, ProviderError> {
        let mut raw = String::new();
        self.write_json(&mut raw)?;
        mcj1::canonicalize(&raw).map_err(|_| {
            ProviderError::ProtocolFraming("value cannot be represented as canonical MCJ-1 JSON")
        })
    }

    fn write_json(&self, out: &mut String) -> Result<(), ProviderError> {
        match self {
            Self::Null => out.push_str("null"),
            Self::Unknown => {
                return Err(ProviderError::ProtocolFraming(
                    "cannot serialize unknown value to canonical JSON",
                ));
            }
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(v) => out.push_str(&v.to_string()),
            Self::String(s) => write_json_escaped(s, out),
            Self::List(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_json(out)?;
                }
                out.push(']');
            }
            Self::Map(entries) => {
                out.push('{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_escaped(k, out);
                    out.push(':');
                    v.write_json(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

const fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

const fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

fn write_json_escaped(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

/// Standard `grpc.health.v1.HealthCheckResponse.ServingStatus` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HealthStatus {
    /// Health status is unknown (`0`).
    Unknown = 0,
    /// Service is serving (`1`).
    Serving = 1,
    /// Service is not serving (`2`).
    NotServing = 2,
    /// Requested service name is not registered (`3`).
    ServiceUnknown = 3,
}

/// Health service state machine registered alongside `tfplugin6.Provider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStateMachine {
    serving: bool,
}

impl Default for HealthStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthStateMachine {
    /// Well-known gRPC service name for `tfplugin6.Provider`.
    pub const PROVIDER_SERVICE: &'static str = "tfplugin6.Provider";

    /// Create a healthy serving state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self { serving: true }
    }

    /// Mark the provider as stopped (`NotServing`).
    pub fn mark_stopped(&mut self) {
        self.serving = false;
    }

    /// Evaluate a `grpc.health.v1.Health/Check` request for `service`.
    #[must_use]
    pub fn check(&self, service: &str) -> HealthStatus {
        if service.is_empty() || service == Self::PROVIDER_SERVICE {
            if self.serving {
                HealthStatus::Serving
            } else {
                HealthStatus::NotServing
            }
        } else {
            HealthStatus::ServiceUnknown
        }
    }
}

/// Request payload for `ValidateProviderConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateProviderConfigRequest {
    /// Proposed provider configuration value.
    pub config: DynamicValue,
}

/// Response payload for `ValidateProviderConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateProviderConfigResponse {
    /// Diagnostics emitted during validation.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ConfigureProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureProviderRequest {
    /// OpenTofu/Terraform version string reported by the host.
    pub client_version: String,
    /// Provider configuration map.
    pub config: DynamicValue,
}

/// Response payload for `ConfigureProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureProviderResponse {
    /// Diagnostics emitted during configuration.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ValidateResourceConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateResourceConfigRequest {
    /// Resource type name (for example `munio_policy_revision`).
    pub type_name: String,
    /// Resource configuration value.
    pub config: DynamicValue,
}

/// Response payload for `ValidateResourceConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateResourceConfigResponse {
    /// Diagnostics emitted during validation.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ValidateDataResourceConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateDataResourceConfigRequest {
    /// Data source type name (for example `munio_capabilities`).
    pub type_name: String,
    /// Data source configuration value.
    pub config: DynamicValue,
}

/// Response payload for `ValidateDataResourceConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateDataResourceConfigResponse {
    /// Diagnostics emitted during validation.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `PlanResourceChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanResourceChangeRequest {
    /// Resource type name.
    pub type_name: String,
    /// Prior state (`DynamicValue::Null` on create).
    pub prior_state: DynamicValue,
    /// Proposed new state (`DynamicValue::Null` on destroy).
    pub proposed_new_state: DynamicValue,
    /// Raw user configuration value.
    pub config: DynamicValue,
}

/// Response payload for `PlanResourceChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanResourceChangeResponse {
    /// Planned state after the change.
    pub planned_state: DynamicValue,
    /// Attribute paths whose change forces replacement (immutable revision creation).
    pub requires_replace: Vec<AttributePath>,
    /// Opaque private state bytes attached to the plan (for example exact approved delete plan id).
    pub planned_private: Vec<u8>,
    /// Diagnostics emitted during planning.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ApplyResourceChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResourceChangeRequest {
    /// Resource type name.
    pub type_name: String,
    /// Prior state (`DynamicValue::Null` on create).
    pub prior_state: DynamicValue,
    /// Planned state (`DynamicValue::Null` on destroy).
    pub planned_state: DynamicValue,
    /// Raw user configuration value.
    pub config: DynamicValue,
    /// Opaque private state bytes carried from `PlanResourceChange`.
    pub planned_private: Vec<u8>,
}

/// Response payload for `ApplyResourceChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResourceChangeResponse {
    /// New persisted state (`DynamicValue::Null` after destroy).
    pub new_state: DynamicValue,
    /// Diagnostics emitted during apply.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ReadResource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResourceRequest {
    /// Resource type name.
    pub type_name: String,
    /// Current state stored in OpenTofu state file.
    pub current_state: DynamicValue,
}

/// Response payload for `ReadResource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResourceResponse {
    /// Refreshed remote state (`DynamicValue::Null` if deleted out of band).
    pub new_state: DynamicValue,
    /// Diagnostics emitted during refresh (including drift warnings).
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ImportResourceState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportResourceStateRequest {
    /// Resource type name.
    pub type_name: String,
    /// Canonical import identifier (`<resource_id>` or `<tenant_id>/<resource_id>`).
    pub id: String,
}

/// Single imported resource entry returned by `ImportResourceState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedResource {
    /// Resource type name.
    pub type_name: String,
    /// Imported state value.
    pub state: DynamicValue,
}

/// Response payload for `ImportResourceState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportResourceStateResponse {
    /// Imported resource entries.
    pub imported_resources: Vec<ImportedResource>,
    /// Diagnostics emitted during import.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `UpgradeResourceState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeResourceStateRequest {
    /// Resource type name.
    pub type_name: String,
    /// Prior state schema version number.
    pub version: u64,
    /// Prior state value to migrate.
    pub raw_state: DynamicValue,
}

/// Response payload for `UpgradeResourceState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeResourceStateResponse {
    /// Upgraded state matching the current schema version.
    pub upgraded_state: DynamicValue,
    /// Diagnostics emitted during state upgrade.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `ReadDataSource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDataSourceRequest {
    /// Data source type name.
    pub type_name: String,
    /// Query configuration map.
    pub config: DynamicValue,
}

/// Response payload for `ReadDataSource`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDataSourceResponse {
    /// Resulting data source state.
    pub state: DynamicValue,
    /// Diagnostics emitted during read.
    pub diagnostics: Vec<Diagnostic>,
}

/// Request payload for `StopProvider`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StopProviderRequest;

/// Response payload for `StopProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopProviderResponse {
    /// Optional error message (`None` on clean shutdown).
    pub error: Option<String>,
}

/// Encode a `tfplugin6` diagnostic into protobuf wire bytes.
///
/// # Errors
///
/// Returns [`ProviderError::ProtocolFraming`] if any field exceeds framing limits.
pub fn encode_diagnostic_proto(diag: &Diagnostic) -> Result<Vec<u8>, ProviderError> {
    let mut out = Vec::new();
    encode_varint_field(1, diag.severity.proto_code(), &mut out)?;
    encode_bytes_field(2, diag.summary.as_bytes(), &mut out)?;
    encode_bytes_field(3, diag.detail.as_bytes(), &mut out)?;
    if !diag.attribute.is_empty() {
        let mut path_buf = Vec::new();
        for step in diag.attribute.steps() {
            let mut step_buf = Vec::new();
            match step {
                AttributeStep::AttributeName(name) => {
                    encode_bytes_field(1, name.as_bytes(), &mut step_buf)?;
                }
                AttributeStep::ElementKeyString(key) => {
                    encode_bytes_field(2, key.as_bytes(), &mut step_buf)?;
                }
                AttributeStep::ElementKeyInt(idx) => {
                    encode_varint_field(3, zigzag_encode(*idx), &mut step_buf)?;
                }
            }
            encode_bytes_field(1, &step_buf, &mut path_buf)?;
        }
        encode_bytes_field(4, &path_buf, &mut out)?;
    }
    Ok(out)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(cadical)]
    fn kani_varint_roundtrip_arbitrary_u64() {
        let value: u64 = kani::any();
        let mut buf = Vec::with_capacity(10);
        encode_varint(value, &mut buf);
        assert!((1..=10).contains(&buf.len()));
        let decoded = decode_varint(&buf);
        kani::cover!(value == 0);
        kani::cover!(value == 128);
        kani::cover!(value == u64::MAX);
        assert_eq!(decoded, Ok((value, buf.len())));
    }

    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(cadical)]
    fn kani_proto_tag_rejects_zero_and_invalid_wire_types() {
        let field_number: u32 = kani::any();
        let raw_wire: u8 = kani::any();
        kani::assume(raw_wire < 8);
        let raw_tag = (u64::from(field_number) << 3) | u64::from(raw_wire);
        let mut buf = Vec::with_capacity(10);
        encode_varint(raw_tag, &mut buf);
        let res = decode_tag(&buf);
        let valid_wire = matches!(raw_wire, 0 | 1 | 2 | 5);
        let valid_field = field_number >= 1 && field_number <= 0x1fff_ffff;
        kani::cover!(valid_wire && valid_field);
        kani::cover!(!valid_wire);
        kani::cover!(field_number == 0);
        if valid_wire && valid_field {
            assert!(res.is_ok());
        } else {
            assert!(res.is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DiagnosticCode;

    #[test]
    fn proto_wire_codec_roundtrips_all_wire_types_and_rejects_invalid() -> Result<(), ProviderError>
    {
        for value in [0u64, 1, 127, 128, 16_384, u64::from(u32::MAX), u64::MAX] {
            let mut buf = Vec::new();
            encode_varint(value, &mut buf);
            assert_eq!(decode_varint(&buf)?, (value, buf.len()));
        }

        // Truncated and overflowing varints rejected.
        assert!(decode_varint(&[]).is_err());
        assert!(decode_varint(&[0x80]).is_err());
        let overflow = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert!(decode_varint(&overflow).is_err());

        // Tag bounds & wire types.
        let mut bad_tag = Vec::new();
        assert!(encode_tag(0, WireType::Varint, &mut bad_tag).is_err());
        assert!(encode_tag(0x2000_0000, WireType::Varint, &mut bad_tag).is_err());
        for bad_wire in [3u8, 4, 6, 7] {
            assert_eq!(WireType::from_u8(bad_wire), None);
        }

        // Full multi-wire-type message decode.
        let mut msg = Vec::new();
        encode_varint_field(1, 42, &mut msg)?;
        encode_tag(2, WireType::Fixed64, &mut msg)?;
        msg.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        encode_bytes_field(3, b"munio", &mut msg)?;
        encode_tag(4, WireType::Fixed32, &mut msg)?;
        msg.extend_from_slice(&0x1122_3344u32.to_le_bytes());

        let fields = decode_fields(&msg)?;
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].field_number, 1);
        assert_eq!(fields[0].value, ProtoFieldValue::Varint(42));
        assert_eq!(
            fields[1].value,
            ProtoFieldValue::Fixed64(0x0102_0304_0506_0708)
        );
        assert_eq!(fields[2].value, ProtoFieldValue::LengthDelimited(b"munio"));
        assert_eq!(fields[3].value, ProtoFieldValue::Fixed32(0x1122_3344));

        // Truncated fixed64 / fixed32 / length-delimited rejected.
        let mut trunc_f64 = Vec::new();
        encode_tag(1, WireType::Fixed64, &mut trunc_f64)?;
        trunc_f64.extend_from_slice(&[1, 2, 3]);
        assert!(decode_fields(&trunc_f64).is_err());

        let mut trunc_f32 = Vec::new();
        encode_tag(1, WireType::Fixed32, &mut trunc_f32)?;
        trunc_f32.extend_from_slice(&[1, 2]);
        assert!(decode_fields(&trunc_f32).is_err());

        let mut trunc_ld = Vec::new();
        encode_tag(1, WireType::LengthDelimited, &mut trunc_ld)?;
        encode_varint(10, &mut trunc_ld);
        trunc_ld.extend_from_slice(b"short");
        assert!(decode_fields(&trunc_ld).is_err());

        // Oversized payload rejected.
        let big = vec![0u8; MAX_PROTO_MESSAGE_BYTES + 1];
        assert!(decode_fields(&big).is_err());
        let mut out = Vec::new();
        assert!(encode_bytes_field(1, &big, &mut out).is_err());

        Ok(())
    }

    #[test]
    fn dynamic_value_proto_json_and_redaction_work() -> Result<(), ProviderError> {
        let mut map = BTreeMap::new();
        map.insert("null_field".to_owned(), DynamicValue::Null);
        map.insert("unknown_field".to_owned(), DynamicValue::Unknown);
        map.insert("flag".to_owned(), DynamicValue::Bool(true));
        map.insert("neg".to_owned(), DynamicValue::Int(-12345));
        map.insert(
            "text".to_owned(),
            DynamicValue::String("line1\n\"quoted\"\\tab\t\r\u{0007}".to_owned()),
        );
        map.insert(
            "items".to_owned(),
            DynamicValue::List(vec![
                DynamicValue::String("a".to_owned()),
                DynamicValue::Int(7),
            ]),
        );
        let val = DynamicValue::Map(map);
        assert!(val.contains_unknown());
        assert!(!val.is_null());
        assert!(!val.is_unknown());
        assert_eq!(
            val.as_map()
                .and_then(|m| m.get("flag"))
                .and_then(DynamicValue::as_bool),
            Some(true)
        );
        assert_eq!(
            val.as_map()
                .and_then(|m| m.get("neg"))
                .and_then(DynamicValue::as_i64),
            Some(-12345)
        );
        assert_eq!(
            val.as_map()
                .and_then(|m| m.get("items"))
                .and_then(DynamicValue::as_list)
                .map(<[DynamicValue]>::len),
            Some(2)
        );

        let encoded = val.encode_proto()?;
        let decoded = DynamicValue::decode_proto(&encoded)?;
        assert_eq!(decoded, val);

        // Redacting sensitive attributes masks only non-null, non-unknown sensitive fields.
        let sensitive = BTreeSet::from([
            "text".to_owned(),
            "null_field".to_owned(),
            "unknown_field".to_owned(),
        ]);
        let redacted = val.redact_sensitive(&sensitive);
        let redacted_map = redacted
            .as_map()
            .ok_or(ProviderError::ProtocolFraming("expected map"))?;
        assert_eq!(
            redacted_map.get("text").and_then(DynamicValue::as_str),
            Some("<redacted>")
        );
        assert_eq!(redacted_map.get("null_field"), Some(&DynamicValue::Null));
        assert_eq!(
            redacted_map.get("unknown_field"),
            Some(&DynamicValue::Unknown)
        );

        // Unknown cannot serialize to canonical JSON; known subset does.
        assert!(val.to_canonical_json().is_err());
        let mut known_map = BTreeMap::new();
        known_map.insert("b".to_owned(), DynamicValue::Bool(false));
        known_map.insert(
            "a".to_owned(),
            DynamicValue::List(vec![
                DynamicValue::Null,
                DynamicValue::Int(42),
                DynamicValue::String("ok\n\r\t\"\\\u{0001}".to_owned()),
            ]),
        );
        let canonical = DynamicValue::Map(known_map).to_canonical_json()?;
        assert!(canonical.starts_with("{\"a\":[null,42,"));
        assert!(canonical.ends_with(",\"b\":false}"));

        // Depth limit enforced on encode and decode.
        let mut deep = DynamicValue::Null;
        for _ in 0..=MAX_DYNAMIC_VALUE_DEPTH {
            deep = DynamicValue::List(vec![deep]);
        }
        assert!(deep.encode_proto().is_err());

        // Malformed DynamicValue wire messages rejected.
        assert!(DynamicValue::decode_proto(&[]).is_err());
        let mut bad_bool = Vec::new();
        encode_varint_field(1, 2, &mut bad_bool)?;
        encode_varint_field(2, 2, &mut bad_bool)?;
        assert!(DynamicValue::decode_proto(&bad_bool).is_err());

        let mut bad_null = Vec::new();
        encode_varint_field(1, 0, &mut bad_null)?;
        encode_varint_field(2, 1, &mut bad_null)?;
        assert!(DynamicValue::decode_proto(&bad_null).is_err());

        let mut bad_unknown = Vec::new();
        encode_varint_field(1, 1, &mut bad_unknown)?;
        encode_varint_field(2, 1, &mut bad_unknown)?;
        assert!(DynamicValue::decode_proto(&bad_unknown).is_err());

        let mut bad_utf8 = Vec::new();
        encode_varint_field(1, 4, &mut bad_utf8)?;
        encode_bytes_field(3, &[0xff, 0xfe], &mut bad_utf8)?;
        assert!(DynamicValue::decode_proto(&bad_utf8).is_err());

        // Duplicate map key rejected.
        let mut dup_map = Vec::new();
        encode_varint_field(1, 6, &mut dup_map)?;
        let mut entry = Vec::new();
        encode_bytes_field(1, b"k", &mut entry)?;
        encode_bytes_field(2, &DynamicValue::Null.encode_proto()?, &mut entry)?;
        encode_bytes_field(5, &entry, &mut dup_map)?;
        encode_bytes_field(5, &entry, &mut dup_map)?;
        assert!(DynamicValue::decode_proto(&dup_map).is_err());

        // Accessor None branches on mismatched types.
        assert_eq!(DynamicValue::Null.as_bool(), None);
        assert_eq!(DynamicValue::Null.as_i64(), None);
        assert_eq!(DynamicValue::Null.as_str(), None);
        assert_eq!(DynamicValue::Null.as_list(), None);
        assert_eq!(DynamicValue::Null.as_map(), None);

        // Reject out-of-range protobuf field numbers (0 and > 2^29 - 1).
        let mut zero_tag = Vec::new();
        encode_varint(0, &mut zero_tag);
        assert!(decode_fields(&zero_tag).is_err());
        let mut huge_tag = Vec::new();
        encode_varint((0x2000_0000_u64) << 3, &mut huge_tag);
        assert!(decode_fields(&huge_tag).is_err());

        // Reject unsafe JS-precision integers in canonical JSON (> 2^53 - 1).
        assert!(DynamicValue::Int(i64::MAX).to_canonical_json().is_err());
        assert!(DynamicValue::Int(i64::MIN).to_canonical_json().is_err());

        // Reject depth exceeded on decode and node-count exceeded on decode.
        let mut nested_wire = DynamicValue::Null.encode_proto()?;
        for _ in 0..=MAX_DYNAMIC_VALUE_DEPTH {
            let mut parent = Vec::new();
            encode_varint_field(1, 5, &mut parent)?;
            encode_bytes_field(4, &nested_wire, &mut parent)?;
            nested_wire = parent;
        }
        assert!(DynamicValue::decode_proto(&nested_wire).is_err());

        let mut wide_list = Vec::new();
        encode_varint_field(1, 5, &mut wide_list)?;
        let null_item = DynamicValue::Null.encode_proto()?;
        for _ in 0..=MAX_DYNAMIC_VALUE_NODES {
            encode_bytes_field(4, &null_item, &mut wide_list)?;
        }
        assert!(DynamicValue::decode_proto(&wide_list).is_err());

        // Reject malformed DynamicValue wire edge cases (unknown kind, duplicate/missing fields, bad map entries).
        let mut bad_kind = Vec::new();
        encode_varint_field(1, 99, &mut bad_kind)?;
        assert!(DynamicValue::decode_proto(&bad_kind).is_err());

        let mut missing_bool = Vec::new();
        encode_varint_field(1, 2, &mut missing_bool)?;
        assert!(DynamicValue::decode_proto(&missing_bool).is_err());

        let mut missing_int = Vec::new();
        encode_varint_field(1, 3, &mut missing_int)?;
        assert!(DynamicValue::decode_proto(&missing_int).is_err());

        let mut missing_str = Vec::new();
        encode_varint_field(1, 4, &mut missing_str)?;
        assert!(DynamicValue::decode_proto(&missing_str).is_err());

        let mut extra_field = Vec::new();
        encode_varint_field(1, 2, &mut extra_field)?;
        encode_varint_field(2, 1, &mut extra_field)?;
        encode_varint_field(9, 1, &mut extra_field)?;
        assert!(DynamicValue::decode_proto(&extra_field).is_err());

        let mut dup_kind = Vec::new();
        encode_varint_field(1, 0, &mut dup_kind)?;
        encode_varint_field(1, 0, &mut dup_kind)?;
        assert!(DynamicValue::decode_proto(&dup_kind).is_err());

        let mut bad_map_entry_field = Vec::new();
        encode_varint_field(1, 6, &mut bad_map_entry_field)?;
        let mut bad_e = Vec::new();
        encode_varint_field(9, 1, &mut bad_e)?;
        encode_bytes_field(5, &bad_e, &mut bad_map_entry_field)?;
        assert!(DynamicValue::decode_proto(&bad_map_entry_field).is_err());

        let mut bad_map_missing_val = Vec::new();
        encode_varint_field(1, 6, &mut bad_map_missing_val)?;
        let mut no_val_e = Vec::new();
        encode_bytes_field(1, b"k", &mut no_val_e)?;
        encode_bytes_field(5, &no_val_e, &mut bad_map_missing_val)?;
        assert!(DynamicValue::decode_proto(&bad_map_missing_val).is_err());

        let mut bad_map_utf8_key = Vec::new();
        encode_varint_field(1, 6, &mut bad_map_utf8_key)?;
        let mut bad_key_e = Vec::new();
        encode_bytes_field(1, &[0xff, 0xfe], &mut bad_key_e)?;
        encode_bytes_field(2, &null_item, &mut bad_key_e)?;
        encode_bytes_field(5, &bad_key_e, &mut bad_map_utf8_key)?;
        assert!(DynamicValue::decode_proto(&bad_map_utf8_key).is_err());

        // Exact tag ceiling, message size ceiling, and contains_unknown false/true checks.
        let mut max_tag_buf = Vec::new();
        encode_tag(0x1fff_ffff, WireType::Varint, &mut max_tag_buf)?;
        assert_eq!(decode_tag(&max_tag_buf)?.0, 0x1fff_ffff);

        let exact_max_payload = vec![0u8; MAX_PROTO_MESSAGE_BYTES];
        let mut exact_max_field = Vec::new();
        encode_bytes_field(1, &exact_max_payload, &mut exact_max_field)?;
        assert!(
            encode_bytes_field(1, &vec![0u8; MAX_PROTO_MESSAGE_BYTES + 1], &mut Vec::new())
                .is_err()
        );
        let exact_max_msg = [0x08u8, 0x00].repeat(MAX_PROTO_MESSAGE_BYTES / 2);
        assert_eq!(exact_max_msg.len(), MAX_PROTO_MESSAGE_BYTES);
        assert_eq!(
            decode_fields(&exact_max_msg)?.len(),
            MAX_PROTO_MESSAGE_BYTES / 2
        );
        assert!(decode_fields(&vec![0x08u8; MAX_PROTO_MESSAGE_BYTES + 1]).is_err());
        assert!(decode_fields(&vec![0x08u8; MAX_PROTO_MESSAGE_BYTES + 2]).is_err());

        assert!(!DynamicValue::Null.contains_unknown());
        assert!(!DynamicValue::Bool(false).contains_unknown());
        assert!(!DynamicValue::Int(1).contains_unknown());
        assert!(!DynamicValue::String("ok".to_owned()).contains_unknown());
        assert!(!DynamicValue::List(vec![DynamicValue::Null]).contains_unknown());
        assert!(DynamicValue::Unknown.contains_unknown());
        assert!(DynamicValue::List(vec![DynamicValue::Unknown]).contains_unknown());

        // Bool(false) roundtrip and JSON control-char vs space (0x20) escaping.
        let false_wire = DynamicValue::Bool(false).encode_proto()?;
        assert_eq!(
            DynamicValue::decode_proto(&false_wire)?,
            DynamicValue::Bool(false)
        );
        let esc_json = DynamicValue::String("a \x01".to_owned()).to_canonical_json()?;
        assert_eq!(esc_json, "\"a \\u0001\"");
        let mut raw_escaped = String::new();
        write_json_escaped("a \x01", &mut raw_escaped);
        assert_eq!(raw_escaped, "\"a \\u0001\"");

        // Exact nesting depth boundary (32 ok, 33 and 34 rejected) for both List and Map.
        let mut deep_list = DynamicValue::Null;
        let mut deep_map = DynamicValue::Null;
        for _ in 0..MAX_DYNAMIC_VALUE_DEPTH {
            deep_list = DynamicValue::List(vec![deep_list]);
            let mut m = BTreeMap::new();
            m.insert("k".to_owned(), deep_map);
            deep_map = DynamicValue::Map(m);
        }
        let list_32 = deep_list.encode_proto()?;
        assert_eq!(DynamicValue::decode_proto(&list_32)?, deep_list);
        let map_32 = deep_map.encode_proto()?;
        assert_eq!(DynamicValue::decode_proto(&map_32)?, deep_map);

        let list_33_val = DynamicValue::List(vec![deep_list.clone()]);
        assert!(list_33_val.encode_proto().is_err());
        let list_34_val = DynamicValue::List(vec![list_33_val]);
        assert!(list_34_val.encode_proto().is_err());
        let mut m33 = BTreeMap::new();
        m33.insert("k".to_owned(), deep_map);
        let map_33_val = DynamicValue::Map(m33);
        assert!(map_33_val.encode_proto().is_err());

        // Wire-level depth 33 and 34 for List and Map decode.
        let mut w_list_33 = Vec::new();
        encode_varint_field(1, 5, &mut w_list_33)?;
        encode_bytes_field(4, &list_32, &mut w_list_33)?;
        assert!(DynamicValue::decode_proto(&w_list_33).is_err());
        let mut w_list_34 = Vec::new();
        encode_varint_field(1, 5, &mut w_list_34)?;
        encode_bytes_field(4, &w_list_33, &mut w_list_34)?;
        assert!(DynamicValue::decode_proto(&w_list_34).is_err());

        let mut w_map_33 = Vec::new();
        encode_varint_field(1, 6, &mut w_map_33)?;
        let mut me33 = Vec::new();
        encode_bytes_field(1, b"k", &mut me33)?;
        encode_bytes_field(2, &map_32, &mut me33)?;
        encode_bytes_field(5, &me33, &mut w_map_33)?;
        assert!(DynamicValue::decode_proto(&w_map_33).is_err());

        // Duplicate scalar/string/map-key/map-val fields and Null/Unknown payload checks.
        let mut dup_scalar = Vec::new();
        encode_varint_field(1, 3, &mut dup_scalar)?;
        encode_varint_field(2, 1, &mut dup_scalar)?;
        encode_varint_field(2, 2, &mut dup_scalar)?;
        assert!(DynamicValue::decode_proto(&dup_scalar).is_err());

        let mut dup_str = Vec::new();
        encode_varint_field(1, 4, &mut dup_str)?;
        encode_bytes_field(3, b"a", &mut dup_str)?;
        encode_bytes_field(3, b"b", &mut dup_str)?;
        assert!(DynamicValue::decode_proto(&dup_str).is_err());

        let mut dup_map_key_field = Vec::new();
        encode_varint_field(1, 6, &mut dup_map_key_field)?;
        let mut dk = Vec::new();
        encode_bytes_field(1, b"a", &mut dk)?;
        encode_bytes_field(1, b"b", &mut dk)?;
        encode_bytes_field(2, &null_item, &mut dk)?;
        encode_bytes_field(5, &dk, &mut dup_map_key_field)?;
        assert!(DynamicValue::decode_proto(&dup_map_key_field).is_err());

        let mut dup_map_val_field = Vec::new();
        encode_varint_field(1, 6, &mut dup_map_val_field)?;
        let mut dv = Vec::new();
        encode_bytes_field(1, b"a", &mut dv)?;
        encode_bytes_field(2, &null_item, &mut dv)?;
        encode_bytes_field(2, &null_item, &mut dv)?;
        encode_bytes_field(5, &dv, &mut dup_map_val_field)?;
        assert!(DynamicValue::decode_proto(&dup_map_val_field).is_err());

        for kind_code in [0u64, 1u64] {
            let mut with_varint = Vec::new();
            encode_varint_field(1, kind_code, &mut with_varint)?;
            encode_varint_field(2, 1, &mut with_varint)?;
            assert!(DynamicValue::decode_proto(&with_varint).is_err());

            let mut with_str = Vec::new();
            encode_varint_field(1, kind_code, &mut with_str)?;
            encode_bytes_field(3, b"x", &mut with_str)?;
            assert!(DynamicValue::decode_proto(&with_str).is_err());

            let mut with_list = Vec::new();
            encode_varint_field(1, kind_code, &mut with_list)?;
            encode_bytes_field(4, &null_item, &mut with_list)?;
            assert!(DynamicValue::decode_proto(&with_list).is_err());

            let mut with_map = Vec::new();
            encode_varint_field(1, kind_code, &mut with_map)?;
            encode_bytes_field(5, &null_item, &mut with_map)?;
            assert!(DynamicValue::decode_proto(&with_map).is_err());
        }

        Ok(())
    }

    #[test]
    fn health_state_machine_and_diagnostic_encoding() -> Result<(), ProviderError> {
        let mut health = HealthStateMachine::default();
        assert_eq!(health.check(""), HealthStatus::Serving);
        assert_eq!(
            health.check(HealthStateMachine::PROVIDER_SERVICE),
            HealthStatus::Serving
        );
        assert_eq!(
            health.check("unknown.Service"),
            HealthStatus::ServiceUnknown
        );

        health.mark_stopped();
        assert_eq!(health.check(""), HealthStatus::NotServing);
        assert_eq!(
            health.check(HealthStateMachine::PROVIDER_SERVICE),
            HealthStatus::NotServing
        );

        let diag = Diagnostic::error(
            DiagnosticCode::InvalidAttribute,
            "bad attribute",
            "must be non-empty",
            AttributePath::attribute("rings")
                .with_key_int(0)
                .with_key_string("name"),
        );
        let wire = encode_diagnostic_proto(&diag)?;
        let fields = decode_fields(&wire)?;
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].value, ProtoFieldValue::Varint(1));
        Ok(())
    }
}

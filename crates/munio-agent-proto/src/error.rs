//! Typed fail-closed error surface for `munio-agent-proto`.

use alloc::string::String;
use core::fmt;

/// Maximum UTF-8 byte length emitted for any single dynamic value inside [`ProtoError`]
/// diagnostics or bounded error payloads (such as unrecognized RPC paths).
pub const MAX_DIAGNOSTIC_VALUE_BYTES: usize = 128;

const DIAGNOSTIC_TRUNCATION_SUFFIX: &str = "...";

/// Bound an untrusted diagnostic string to at most [`MAX_DIAGNOSTIC_VALUE_BYTES`] UTF-8 bytes
/// without splitting multi-byte scalar values, appending `"..."` if truncated.
pub(crate) fn bound_diagnostic_string(raw: &str) -> String {
    if raw.len() <= MAX_DIAGNOSTIC_VALUE_BYTES {
        return String::from(raw);
    }
    let content_budget = MAX_DIAGNOSTIC_VALUE_BYTES - DIAGNOSTIC_TRUNCATION_SUFFIX.len();
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        let next_end = idx + ch.len_utf8();
        if next_end > content_budget {
            break;
        }
        end = next_end;
    }
    let mut out = String::with_capacity(end + DIAGNOSTIC_TRUNCATION_SUFFIX.len());
    out.push_str(&raw[..end]);
    out.push_str(DIAGNOSTIC_TRUNCATION_SUFFIX);
    out
}

const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

/// Write `raw` for human/log diagnostics with control, backslash, and directional-override
/// characters escaped and the final escaped UTF-8 output strictly capped at
/// [`MAX_DIAGNOSTIC_VALUE_BYTES`] bytes without splitting multi-byte UTF-8 characters or escape
/// sequences.
fn write_bounded_escaped(f: &mut fmt::Formatter<'_>, raw: &str) -> fmt::Result {
    let content_budget = MAX_DIAGNOSTIC_VALUE_BYTES - DIAGNOSTIC_TRUNCATION_SUFFIX.len();
    let mut out = String::with_capacity(raw.len().min(MAX_DIAGNOSTIC_VALUE_BYTES));
    let mut safe_prefix_len = 0usize;
    let mut unit = String::with_capacity(12);

    for ch in raw.chars() {
        unit.clear();
        if ch == '\\' {
            unit.push_str("\\\\");
        } else if ch.is_control() || is_bidi_control(ch) {
            for esc in ch.escape_default() {
                unit.push(esc);
            }
        } else {
            unit.push(ch);
        }

        if out.len() + unit.len() > MAX_DIAGNOSTIC_VALUE_BYTES {
            out.truncate(safe_prefix_len);
            out.push_str(DIAGNOSTIC_TRUNCATION_SUFFIX);
            return f.write_str(&out);
        }
        out.push_str(&unit);
        if out.len() <= content_budget {
            safe_prefix_len = out.len();
        }
    }

    f.write_str(&out)
}

/// Typed error returned by `munio-agent-proto` framing, carrier, RPC, session, and CAS validation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtoError {
    /// A framed or encoded message exceeded the active `max_message_bytes` admission limit.
    MessageTooLarge {
        /// Observed byte length.
        actual: usize,
        /// Active maximum admitted byte length.
        limit: u32,
    },
    /// A control record exceeded the active `max_control_bytes` admission limit.
    ControlRecordTooLarge {
        /// Observed byte length.
        actual: usize,
        /// Active maximum admitted control-record byte length.
        limit: u32,
    },
    /// A gRPC message frame carried a non-zero compression flag while compression is disabled.
    CompressedFrameForbidden {
        /// Observed compression flag byte.
        flag: u8,
    },
    /// A gRPC message frame header or payload was truncated or had unexpected trailing bytes.
    InvalidFrame {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A Protobuf wire payload was malformed, truncated, or violated field/varint rules.
    MalformedProtobuf {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A UTF-8 string field contained invalid UTF-8 bytes.
    InvalidUtf8,
    /// A singular carrier field appeared more than once on the wire.
    DuplicateCarrierField {
        /// Protobuf field tag that was duplicated.
        tag: u32,
    },
    /// A Munio wire carrier contained an unrecognized or schema-reserved Protobuf field tag.
    UnknownCarrierField {
        /// Unrecognized Protobuf field tag.
        tag: u32,
    },
    /// A required field was absent or empty.
    MissingRequiredField {
        /// Field name.
        field: &'static str,
    },
    /// A carrier declared an unsupported or unrecognized digest algorithm identifier.
    UnsupportedDigestAlgorithm(String),
    /// A carrier's digest bytes did not match the canonical payload bytes or expected byte length.
    DigestMismatch,
    /// A carrier's payload bytes were not valid canonical MCJ-1 JSON.
    InvalidCanonicalJson {
        /// Bounded diagnostic reason.
        reason: &'static str,
    },
    /// A carrier or session hello required a critical extension not supported by the receiver.
    UnknownCriticalExtension(String),
    /// A carrier's `schema_id` did not match the RPC's expected request or response schema.
    SchemaMismatch {
        /// Expected schema identifier.
        expected: &'static str,
        /// Observed schema identifier.
        actual: String,
    },
    /// An RPC path is not registered in `munio.agent.v1` or `munio.cas.v1`.
    UnknownRpcPath(String),
    /// A `ResponseCarrier` contained neither `success` nor `error`.
    EmptyResponseOutcome,
    /// A `ResponseCarrier` carried both `success` and `error` outcomes.
    AmbiguousResponseOutcome,
    /// A server stream attempted to emit another item or terminal outcome after termination.
    StreamAlreadyTerminated,
    /// A gRPC status code integer is outside the canonical `0..=16` range.
    InvalidStatusCode(i32),
    /// An `ErrorDetail.code` contradicted the enclosing gRPC status category.
    StatusCategoryMismatch {
        /// Enclosing gRPC status name.
        status: &'static str,
        /// Observed `ErrorDetail.code`.
        detail_code: String,
    },
    /// An `ErrorDetail.retry_class` string was not one of the five closed retry classes.
    InvalidRetryClass(String),
    /// A decimal counter string did not match `^(0|[1-9][0-9]*)$` or overflowed `u64`.
    InvalidCounter,
    /// Session negotiation failed to satisfy signed policy floors or binding intersection.
    ProtocolIncompatible {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A configured or tracked admission limit was invalid or exceeded.
    LimitExceeded {
        /// Static machine-readable limit identifier.
        limit: &'static str,
    },
    /// A cryptographic profile, suite, assurance label, or exception reference violated policy.
    CryptoPolicyViolation {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A CAS chunk, manifest, or Merkle node failed cryptographic integrity verification.
    CasIntegrityFailure {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A CAS manifest or chunk violated the fixed 1 MiB chunk-size and layout contract.
    CasLayoutViolation {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A CAS capability scope did not authorize the requested tenant, object, or timestamp.
    CasCapabilityDenied {
        /// Static machine-readable reason identifier.
        reason: &'static str,
    },
    /// A CAS peer was quarantined after serving corrupt data.
    PeerQuarantined(String),
    /// A relay envelope exceeded the bounded hop ceiling.
    RelayHopLimitExceeded {
        /// Observed hop count.
        hops: u8,
        /// Active maximum hop limit.
        limit: u8,
    },
    /// A relay envelope encountered a duplicate loop identifier.
    RelayLoopDetected(String),
}

impl ProtoError {
    /// Stable machine-readable error code for structured diagnostics and telemetry.
    #[must_use]
    pub const fn as_code(&self) -> &'static str {
        match self {
            Self::MessageTooLarge { .. } => "message_too_large",
            Self::ControlRecordTooLarge { .. } => "control_record_too_large",
            Self::CompressedFrameForbidden { .. } => "compressed_frame_forbidden",
            Self::InvalidFrame { .. } => "invalid_frame",
            Self::MalformedProtobuf { .. } => "malformed_protobuf",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::DuplicateCarrierField { .. } => "duplicate_carrier_field",
            Self::UnknownCarrierField { .. } => "unknown_carrier_field",
            Self::MissingRequiredField { .. } => "missing_required_field",
            Self::UnsupportedDigestAlgorithm(_) => "unsupported_digest_algorithm",
            Self::DigestMismatch => "digest_mismatch",
            Self::InvalidCanonicalJson { .. } => "invalid_canonical_json",
            Self::UnknownCriticalExtension(_) => "unknown_critical_extension",
            Self::SchemaMismatch { .. } => "schema_mismatch",
            Self::UnknownRpcPath(_) => "unknown_rpc_path",
            Self::EmptyResponseOutcome => "empty_response_outcome",
            Self::AmbiguousResponseOutcome => "ambiguous_response_outcome",
            Self::StreamAlreadyTerminated => "stream_already_terminated",
            Self::InvalidStatusCode(_) => "invalid_status_code",
            Self::StatusCategoryMismatch { .. } => "status_category_mismatch",
            Self::InvalidRetryClass(_) => "invalid_retry_class",
            Self::InvalidCounter => "invalid_counter",
            Self::ProtocolIncompatible { .. } => "protocol_incompatible",
            Self::LimitExceeded { .. } => "limit_exceeded",
            Self::CryptoPolicyViolation { .. } => "crypto_profile_unavailable",
            Self::CasIntegrityFailure { .. } => "cas_integrity_failure",
            Self::CasLayoutViolation { .. } => "cas_layout_violation",
            Self::CasCapabilityDenied { .. } => "cas_capability_denied",
            Self::PeerQuarantined(_) => "peer_quarantined",
            Self::RelayHopLimitExceeded { .. } => "relay_hop_limit_exceeded",
            Self::RelayLoopDetected(_) => "relay_loop_detected",
        }
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooLarge { actual, limit } => {
                write!(f, "message length {actual} exceeds limit {limit}")
            }
            Self::ControlRecordTooLarge { actual, limit } => {
                write!(f, "control record length {actual} exceeds limit {limit}")
            }
            Self::CompressedFrameForbidden { flag } => {
                write!(f, "compressed gRPC frame forbidden (flag={flag:#04x})")
            }
            Self::InvalidFrame { reason } => write!(f, "invalid gRPC frame: {reason}"),
            Self::MalformedProtobuf { reason } => {
                write!(f, "malformed protobuf wire data: {reason}")
            }
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in wire string field"),
            Self::DuplicateCarrierField { tag } => {
                write!(f, "duplicate singular carrier protobuf field tag {tag}")
            }
            Self::UnknownCarrierField { tag } => {
                write!(f, "unknown carrier protobuf field tag {tag}")
            }
            Self::MissingRequiredField { field } => {
                write!(f, "missing required wire field `{field}`")
            }
            Self::UnsupportedDigestAlgorithm(alg) => {
                f.write_str("unsupported carrier digest algorithm `")?;
                write_bounded_escaped(f, alg)?;
                f.write_str("`")
            }
            Self::DigestMismatch => f.write_str("carrier digest does not match canonical payload"),
            Self::InvalidCanonicalJson { reason } => {
                write!(f, "invalid canonical MCJ-1 payload: {reason}")
            }
            Self::UnknownCriticalExtension(ext) => {
                f.write_str("unsupported critical extension `")?;
                write_bounded_escaped(f, ext)?;
                f.write_str("`")
            }
            Self::SchemaMismatch { expected, actual } => {
                write!(f, "carrier schema mismatch: expected `{expected}`, got `")?;
                write_bounded_escaped(f, actual)?;
                f.write_str("`")
            }
            Self::UnknownRpcPath(path) => {
                f.write_str("unknown RPC path `")?;
                write_bounded_escaped(f, path)?;
                f.write_str("`")
            }
            Self::EmptyResponseOutcome => f.write_str("response carrier contains no outcome"),
            Self::AmbiguousResponseOutcome => {
                f.write_str("response carrier contains both success and error outcomes")
            }
            Self::StreamAlreadyTerminated => {
                f.write_str("stream already emitted a terminal outcome")
            }
            Self::InvalidStatusCode(code) => write!(f, "invalid gRPC status code {code}"),
            Self::StatusCategoryMismatch {
                status,
                detail_code,
            } => {
                f.write_str("error detail code `")?;
                write_bounded_escaped(f, detail_code)?;
                write!(f, "` contradicts gRPC status `{status}`")
            }
            Self::InvalidRetryClass(raw) => {
                f.write_str("invalid retry_class `")?;
                write_bounded_escaped(f, raw)?;
                f.write_str("`")
            }
            Self::InvalidCounter => {
                f.write_str("invalid counter: must match ^(0|[1-9][0-9]*)$ within u64 range")
            }
            Self::ProtocolIncompatible { reason } => {
                write!(f, "protocol_incompatible: {reason}")
            }
            Self::LimitExceeded { limit } => write!(f, "wire limit exceeded: {limit}"),
            Self::CryptoPolicyViolation { reason } => {
                write!(f, "crypto_profile_unavailable: {reason}")
            }
            Self::CasIntegrityFailure { reason } => write!(f, "CAS integrity failure: {reason}"),
            Self::CasLayoutViolation { reason } => write!(f, "CAS layout violation: {reason}"),
            Self::CasCapabilityDenied { reason } => {
                write!(f, "CAS capability denied: {reason}")
            }
            Self::PeerQuarantined(peer) => {
                f.write_str("CAS peer `")?;
                write_bounded_escaped(f, peer)?;
                f.write_str("` is quarantined")
            }
            Self::RelayHopLimitExceeded { hops, limit } => {
                write!(f, "relay hop count {hops} exceeds maximum {limit}")
            }
            Self::RelayLoopDetected(id) => {
                f.write_str("relay loop detected at hop `")?;
                write_bounded_escaped(f, id)?;
                f.write_str("`")
            }
        }
    }
}

impl core::error::Error for ProtoError {}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn all_error_variants_have_distinct_codes_and_non_empty_display() {
        let samples = [
            (
                ProtoError::MessageTooLarge {
                    actual: 100,
                    limit: 64,
                },
                "message_too_large",
            ),
            (
                ProtoError::ControlRecordTooLarge {
                    actual: 100,
                    limit: 64,
                },
                "control_record_too_large",
            ),
            (
                ProtoError::CompressedFrameForbidden { flag: 1 },
                "compressed_frame_forbidden",
            ),
            (
                ProtoError::InvalidFrame { reason: "short" },
                "invalid_frame",
            ),
            (
                ProtoError::MalformedProtobuf { reason: "varint" },
                "malformed_protobuf",
            ),
            (ProtoError::InvalidUtf8, "invalid_utf8"),
            (
                ProtoError::DuplicateCarrierField { tag: 1 },
                "duplicate_carrier_field",
            ),
            (
                ProtoError::UnknownCarrierField { tag: 99 },
                "unknown_carrier_field",
            ),
            (
                ProtoError::MissingRequiredField { field: "schema_id" },
                "missing_required_field",
            ),
            (
                ProtoError::UnsupportedDigestAlgorithm("md5".to_string()),
                "unsupported_digest_algorithm",
            ),
            (ProtoError::DigestMismatch, "digest_mismatch"),
            (
                ProtoError::InvalidCanonicalJson {
                    reason: "non-canonical",
                },
                "invalid_canonical_json",
            ),
            (
                ProtoError::UnknownCriticalExtension("ext.v9".to_string()),
                "unknown_critical_extension",
            ),
            (
                ProtoError::SchemaMismatch {
                    expected: "AgentHello",
                    actual: "Other".to_string(),
                },
                "schema_mismatch",
            ),
            (
                ProtoError::UnknownRpcPath("/bad".to_string()),
                "unknown_rpc_path",
            ),
            (ProtoError::EmptyResponseOutcome, "empty_response_outcome"),
            (
                ProtoError::AmbiguousResponseOutcome,
                "ambiguous_response_outcome",
            ),
            (
                ProtoError::StreamAlreadyTerminated,
                "stream_already_terminated",
            ),
            (ProtoError::InvalidStatusCode(99), "invalid_status_code"),
            (
                ProtoError::StatusCategoryMismatch {
                    status: "UNAUTHENTICATED",
                    detail_code: "not_found".to_string(),
                },
                "status_category_mismatch",
            ),
            (
                ProtoError::InvalidRetryClass("later".to_string()),
                "invalid_retry_class",
            ),
            (ProtoError::InvalidCounter, "invalid_counter"),
            (
                ProtoError::ProtocolIncompatible {
                    reason: "no_binding",
                },
                "protocol_incompatible",
            ),
            (
                ProtoError::LimitExceeded { limit: "streams" },
                "limit_exceeded",
            ),
            (
                ProtoError::CryptoPolicyViolation {
                    reason: "suite_mismatch",
                },
                "crypto_profile_unavailable",
            ),
            (
                ProtoError::CasIntegrityFailure {
                    reason: "chunk_digest",
                },
                "cas_integrity_failure",
            ),
            (
                ProtoError::CasLayoutViolation {
                    reason: "chunk_size",
                },
                "cas_layout_violation",
            ),
            (
                ProtoError::CasCapabilityDenied { reason: "expired" },
                "cas_capability_denied",
            ),
            (
                ProtoError::PeerQuarantined("peer-1".to_string()),
                "peer_quarantined",
            ),
            (
                ProtoError::RelayHopLimitExceeded { hops: 5, limit: 4 },
                "relay_hop_limit_exceeded",
            ),
            (
                ProtoError::RelayLoopDetected("relay-a".to_string()),
                "relay_loop_detected",
            ),
        ];

        for (err, expected_code) in samples {
            assert_eq!(err.as_code(), expected_code);
            let rendered = format!("{err}");
            assert!(!rendered.is_empty());
        }
    }

    #[test]
    fn diagnostic_display_escapes_control_and_bidi_chars_and_bounds_final_output() {
        // Control characters, backslashes, and bidi controls are escaped across all dynamic arms.
        let rlo = char::from_u32(0x202E).unwrap_or('?');
        assert_eq!(rlo as u32, 0x202E);
        let mut injected = String::from("a\\b\r\n\t\x1b[31m\0");
        injected.push(rlo);
        injected.push('Z');
        let err = ProtoError::UnknownRpcPath(injected.clone());
        let rendered = format!("{err}");
        let expected_rlo_escaped: String = rlo.escape_default().collect();
        assert_eq!(
            rendered,
            format!(
                "unknown RPC path `a\\\\b\\r\\n\\t\\u{{1b}}[31m\\u{{0}}{expected_rlo_escaped}Z`"
            )
        );
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\0'));
        assert!(!rendered.contains(rlo));

        // Verify every bidi control code point and immediate boundary neighbors.
        for cp in [0x061C, 0x200E, 0x200F, 0x202A, 0x202E, 0x2066, 0x2069] {
            assert_eq!(
                char::from_u32(cp).map(is_bidi_control),
                Some(true),
                "expected {cp:#x} to be bidi control"
            );
        }
        for cp in [
            0x061B, 0x061D, 0x200D, 0x2010, 0x2029, 0x202F, 0x2065, 0x206A,
        ] {
            assert_eq!(
                char::from_u32(cp).map(is_bidi_control),
                Some(false),
                "expected {cp:#x} not to be bidi control"
            );
        }

        // Exact MAX_DIAGNOSTIC_VALUE_BYTES fits without truncation suffix.
        let exact = "x".repeat(MAX_DIAGNOSTIC_VALUE_BYTES);
        assert_eq!(
            format!("{}", ProtoError::PeerQuarantined(exact.clone())),
            format!("CAS peer `{exact}` is quarantined")
        );
        assert_eq!(bound_diagnostic_string(&exact), exact);

        // One byte over MAX_DIAGNOSTIC_VALUE_BYTES truncates cleanly to <= 128 bytes with "...".
        let over = "x".repeat(MAX_DIAGNOSTIC_VALUE_BYTES + 1);
        let bounded = bound_diagnostic_string(&over);
        assert_eq!(bounded.len(), MAX_DIAGNOSTIC_VALUE_BYTES);
        assert!(bounded.ends_with("..."));
        assert_eq!(
            format!("{}", ProtoError::RelayLoopDetected(over)),
            format!("relay loop detected at hop `{bounded}`")
        );

        // Multi-byte UTF-8 boundary (3-byte '€' repeated) truncates on valid char boundary.
        let euros = "€".repeat(50);
        let bounded_euros = bound_diagnostic_string(&euros);
        assert!(bounded_euros.len() <= MAX_DIAGNOSTIC_VALUE_BYTES);
        assert!(bounded_euros.ends_with("..."));
        assert_eq!(bounded_euros.len(), 41 * 3 + 3);
        let rendered_euros = format!("{}", ProtoError::InvalidRetryClass(euros));
        assert_eq!(
            rendered_euros,
            format!("invalid retry_class `{bounded_euros}`")
        );

        // Escape-expanded control sequence overflow (each \x1b expands to 6 bytes "\u{1b}"):
        // final escaped value MUST stay <= MAX_DIAGNOSTIC_VALUE_BYTES without splitting "\u{1b}".
        let many_esc = "\x1b".repeat(30);
        let rendered_esc = format!("{}", ProtoError::UnsupportedDigestAlgorithm(many_esc));
        let prefix = "unsupported carrier digest algorithm `";
        let suffix = "`";
        assert!(rendered_esc.starts_with(prefix));
        assert!(rendered_esc.ends_with(suffix));
        let inner = &rendered_esc[prefix.len()..rendered_esc.len() - suffix.len()];
        assert!(inner.len() <= MAX_DIAGNOSTIC_VALUE_BYTES);
        assert!(inner.ends_with("..."));
        // 20 * 6 = 120 bytes <= 125 content budget, + 3 ("...") = 123 bytes.
        assert_eq!(inner, format!("{}...", "\\u{1b}".repeat(20)));

        // Verify remaining dynamic variants also escape control chars.
        let ctrl = "bad\nval".to_string();
        assert_eq!(
            format!("{}", ProtoError::UnknownCriticalExtension(ctrl.clone())),
            "unsupported critical extension `bad\\nval`"
        );
        assert_eq!(
            format!(
                "{}",
                ProtoError::SchemaMismatch {
                    expected: "AgentHello",
                    actual: ctrl.clone()
                }
            ),
            "carrier schema mismatch: expected `AgentHello`, got `bad\\nval`"
        );
        assert_eq!(
            format!(
                "{}",
                ProtoError::StatusCategoryMismatch {
                    status: "INTERNAL",
                    detail_code: ctrl
                }
            ),
            "error detail code `bad\\nval` contradicts gRPC status `INTERNAL`"
        );
    }
}

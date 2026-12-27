//! Typed fail-closed error surface for `munio-agent-proto`.

use alloc::string::String;
use core::fmt;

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
            Self::MissingRequiredField { field } => {
                write!(f, "missing required wire field `{field}`")
            }
            Self::UnsupportedDigestAlgorithm(alg) => {
                write!(f, "unsupported carrier digest algorithm `{alg}`")
            }
            Self::DigestMismatch => f.write_str("carrier digest does not match canonical payload"),
            Self::InvalidCanonicalJson { reason } => {
                write!(f, "invalid canonical MCJ-1 payload: {reason}")
            }
            Self::UnknownCriticalExtension(ext) => {
                write!(f, "unsupported critical extension `{ext}`")
            }
            Self::SchemaMismatch { expected, actual } => {
                write!(
                    f,
                    "carrier schema mismatch: expected `{expected}`, got `{actual}`"
                )
            }
            Self::UnknownRpcPath(path) => write!(f, "unknown RPC path `{path}`"),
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
            } => write!(
                f,
                "error detail code `{detail_code}` contradicts gRPC status `{status}`"
            ),
            Self::InvalidRetryClass(raw) => write!(f, "invalid retry_class `{raw}`"),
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
            Self::PeerQuarantined(peer) => write!(f, "CAS peer `{peer}` is quarantined"),
            Self::RelayHopLimitExceeded { hops, limit } => {
                write!(f, "relay hop count {hops} exceeds maximum {limit}")
            }
            Self::RelayLoopDetected(id) => write!(f, "relay loop detected at hop `{id}`"),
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
}
